//! Dựng két trên máy mới từ gói chuyển hoặc bản sao lưu.
//!
//! Tệp tới theo thứ tự bất kỳ, bị ngắt thì ghi tiếp. Tệp `keys` được ghi sau
//! cùng, nên tới lúc đó máy này **chưa có két**: không có trạng thái "khôi phục
//! một phần mà trông như đủ" (AC-26).

use std::collections::{BTreeMap, HashSet};
use std::io::{self, Write};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use duovault_vault_crypto::file::{EncryptedDigest, ReadAt};
use duovault_vault_crypto::grant::DevicePublicKeys;
use duovault_vault_crypto::manifest::Manifest;
use duovault_vault_crypto::transfer::{PairedVault, ReceivedVault};
use duovault_vault_crypto::vault::{Checklist, Vault};
use duovault_vault_crypto::{Error as CryptoError, FileId};

use crate::Error;
use crate::disk::{Dir, Disk, Held};
use crate::files::{
    key_epochs, name_in_epoch, object_name, part_name, remove_if_present, scoped_name, syncing_name,
};
use crate::import::KEEP_FREE;
use crate::ring::KeyRing;
use crate::store::{
    AnchorStore, Establish, Secrets, SignedCatalog, Store, establish, restore_preflight, sync_moved,
};

mod sealed {
    use super::{Checklist, EncryptedDigest, FileId, ReceivedVault};

    pub trait Sealed {
        fn digest(&self, file: &FileId) -> Option<EncryptedDigest>;
    }

    impl Sealed for Checklist {
        fn digest(&self, file: &FileId) -> Option<EncryptedDigest> {
            Self::digest(self, file)
        }
    }

    impl Sealed for ReceivedVault {
        fn digest(&self, file: &FileId) -> Option<EncryptedDigest> {
            self.checklist().digest(file)
        }
    }
}

/// Thứ biết mã băm đúng của từng tệp: chỉ hai kiểu của `vault-crypto`.
pub trait Checker: sealed::Sealed {
    /// # Errors
    /// Khi tệp không khớp danh mục.
    fn check(&mut self, file: &FileId, source: &impl ReadAt) -> Result<(), CryptoError>;
}

impl Checker for Checklist {
    fn check(&mut self, file: &FileId, source: &impl ReadAt) -> Result<(), CryptoError> {
        self.verify(file, source)
    }
}

impl Checker for ReceivedVault {
    fn check(&mut self, file: &FileId, source: &impl ReadAt) -> Result<(), CryptoError> {
        self.verify_object(file, source)
    }
}

/// Một tệp đang ở đâu trong lần khôi phục.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Progress {
    Missing,
    /// Đã có chừng này byte; gửi tiếp từ đó.
    Partial(u64),
    /// Có đủ byte từ lần chạy trước, phải kiểm lại bằng [`Restore::recheck`].
    Stored,
    Accepted,
}

pub struct Restore<D: Disk> {
    disk: D,
    held: Arc<Held>,
    manifest: Manifest,
    observed: Option<Vec<u8>>,
    expected: BTreeMap<FileId, EncryptedDigest>,
    accepted: HashSet<FileId>,
    writing: Writing,
}

/// Tệp đang có người ghi. Hai người ghi cùng tệp thì người thứ hai có thể ghi
/// thêm **sau khi** tệp đã được kiểm.
type Writing = Arc<Mutex<HashSet<FileId>>>;

fn lock(writing: &Writing) -> MutexGuard<'_, HashSet<FileId>> {
    writing.lock().unwrap_or_else(PoisonError::into_inner)
}

impl<D: Disk> Restore<D> {
    /// Bắt đầu hoặc tiếp tục. Tệp của một lần khôi phục khác bị xóa.
    ///
    /// # Errors
    /// [`Error::AlreadyExists`] khi máy đã có két; [`Error::StorageFull`];
    /// [`Error::InUse`] khi lần khôi phục khác, hoặc một [`RestoringObject`] của
    /// nó, còn sống.
    pub fn begin(disk: D, manifest: &Manifest, anchors: &impl AnchorStore) -> Result<Self, Error> {
        let held = disk.lease().take()?;
        let observed = anchors.load()?;
        restore_preflight(observed.as_deref(), manifest.anchor())?;
        let epoch = manifest.head().scope.epoch();
        if manifest
            .entries()
            .iter()
            .any(|entry| entry.file.scope != manifest.head().scope)
        {
            return Err(CryptoError::ContextMismatch.into());
        }
        if !key_epochs(&disk)?.is_empty() {
            return Err(Error::AlreadyExists);
        }
        let expected: BTreeMap<_, _> = manifest
            .entries()
            .iter()
            .map(|entry| (entry.file.file, entry.digest))
            .collect();
        // Mất điện giữa lúc đổi tên có thể để lại hai tên cho một tệp, và xóa tên
        // này làm hỏng tên kia. Không biết giữ bên nào thì tải lại.
        for file in expected.keys() {
            let names = [
                (Dir::Incoming, scoped_name(epoch, &part_name(file))),
                (Dir::Incoming, scoped_name(epoch, &syncing_name(file))),
                (Dir::Objects, scoped_name(epoch, &object_name(file))),
            ];
            let mut found = 0;
            for (dir, name) in &names {
                found += u8::from(length(&disk, *dir, name)?.is_some());
            }
            if found > 1 {
                for (dir, name) in &names {
                    remove_if_present(&disk, *dir, name)?;
                }
            }
        }
        let objects: BTreeMap<_, _> = expected
            .iter()
            .map(|(file, len)| (scoped_name(epoch, &object_name(file)), len.encrypted_len))
            .collect();
        let parts: BTreeMap<_, _> = expected
            .iter()
            .map(|(file, len)| (scoped_name(epoch, &part_name(file)), len.encrypted_len))
            .collect();
        let mut have = 0u64;
        for (dir, wanted) in [(Dir::Objects, &objects), (Dir::Incoming, &parts)] {
            for (name, len) in disk.list(dir)? {
                if !name_in_epoch(epoch, &name) {
                    continue;
                }
                if wanted.get(&name).is_some_and(|expected| len <= *expected) {
                    have = have.saturating_add(len);
                } else {
                    remove_if_present(&disk, dir, &name)?;
                }
            }
        }
        let need = expected
            .values()
            .fold(KEEP_FREE, |sum, digest| {
                sum.saturating_add(digest.encrypted_len)
            })
            .saturating_sub(have);
        if disk.available().is_some_and(|free| free < need) {
            return Err(Error::StorageFull);
        }
        Ok(Self {
            disk,
            held,
            manifest: manifest.clone(),
            observed,
            expected,
            accepted: HashSet::new(),
            writing: Writing::default(),
        })
    }

    /// Bỏ một lần khôi phục dở dang.
    ///
    /// # Errors
    /// [`Error::AlreadyExists`] khi máy đã có két: hàm này không xóa két;
    /// [`Error::InUse`].
    pub fn discard(disk: &D, anchors: &impl AnchorStore) -> Result<(), Error> {
        let _held = disk.lease().take()?;
        if !key_epochs(disk)?.is_empty() {
            return Err(Error::AlreadyExists);
        }
        if anchors.load()?.is_some() {
            return Err(Error::Unanchored);
        }
        for dir in [Dir::Objects, Dir::Incoming] {
            for (name, _) in disk.list(dir)? {
                remove_if_present(disk, dir, &name)?;
            }
            disk.sync_dir(dir)?;
        }
        Ok(())
    }

    pub fn files(&self) -> impl ExactSizeIterator<Item = &FileId> {
        self.expected.keys()
    }

    /// # Errors
    /// [`Error::NotFound`] khi tệp không có trong danh mục.
    pub fn progress(&self, file: &FileId) -> Result<Progress, Error> {
        let expected = self.expected.get(file).ok_or(Error::NotFound)?;
        if self.accepted.contains(file) {
            return Ok(Progress::Accepted);
        }
        if length(
            &self.disk,
            Dir::Objects,
            &scoped_name(self.manifest.head().scope.epoch(), &object_name(file)),
        )? == Some(expected.encrypted_len)
        {
            return Ok(Progress::Stored);
        }
        Ok(
            match length(
                &self.disk,
                Dir::Incoming,
                &scoped_name(self.manifest.head().scope.epoch(), &part_name(file)),
            )? {
                None | Some(0) => Progress::Missing,
                Some(len) => Progress::Partial(len),
            },
        )
    }

    /// Nhận tiếp bản mã của một tệp từ byte [`RestoringObject::written`].
    ///
    /// # Errors
    /// [`Error::NotFound`] khi tệp không có trong danh mục;
    /// [`Error::AlreadyExists`] khi tệp đã kiểm xong; [`Error::InUse`] khi đang có
    /// một [`RestoringObject`] khác của tệp này.
    pub fn receive(&self, file: &FileId) -> Result<RestoringObject<D>, Error> {
        let expected = self
            .expected
            .get(file)
            .ok_or(Error::NotFound)?
            .encrypted_len;
        if self.accepted.contains(file) {
            return Err(Error::AlreadyExists);
        }
        if !lock(&self.writing).insert(*file) {
            return Err(Error::InUse);
        }
        let turn = Turn {
            file: *file,
            writing: self.writing.clone(),
            _held: self.held.clone(),
        };
        let name = scoped_name(self.manifest.head().scope.epoch(), &part_name(file));
        let (writer, written) = match self.disk.append(Dir::Incoming, &name) {
            Ok(found) => found,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                (self.disk.create(Dir::Incoming, &name)?, 0)
            }
            Err(error) => return Err(error.into()),
        };
        Ok(RestoringObject {
            writer,
            written,
            expected,
            turn,
        })
    }

    /// Đưa tệp xuống đĩa bền, đọc lại, đối chiếu mã băm trong danh mục.
    ///
    /// # Errors
    /// [`CryptoError::Incomplete`] khi còn thiếu byte (phần đã nhận được giữ);
    /// lỗi của [`Checker`] khi nội dung sai, hoặc [`Error::Io`] khi chưa đưa được
    /// xuống đĩa bền, và phần đã nhận bị xóa để tải lại;
    /// [`CryptoError::ContextMismatch`] khi `object` của lần khôi phục khác, hoặc
    /// `checker` theo danh mục khác.
    pub fn accept(
        &mut self,
        object: RestoringObject<D>,
        checker: &mut impl Checker,
    ) -> Result<(), Error> {
        if !Arc::ptr_eq(&object.turn.writing, &self.writing) {
            return Err(CryptoError::ContextMismatch.into());
        }
        let RestoringObject {
            mut writer,
            written,
            expected,
            turn,
        } = object;
        if written != expected {
            return Err(CryptoError::Incomplete.into());
        }
        // Giữ lượt tới khi tệp đã rời `incoming`.
        let file = turn.file;
        let epoch = self.manifest.head().scope.epoch();
        let (part, syncing) = (
            scoped_name(epoch, &part_name(&file)),
            scoped_name(epoch, &syncing_name(&file)),
        );
        // `sync` lỗi thì lần sau có thể báo thành công dù byte đã mất, còn đọc lại
        // thì vẫn thấy đúng từ bộ nhớ đệm. Đổi tên trước, để dù xóa cũng lỗi hay
        // app chết ngay lúc này thì tệp vẫn không được nối tiếp.
        self.disk
            .rename((Dir::Incoming, &part), (Dir::Incoming, &syncing))?;
        // Persist the discard marker before attempting a file sync which may
        // fail. Otherwise a power loss can resurrect the earlier .part name.
        self.disk.sync_dir(Dir::Incoming)?;
        if let Err(error) = self.disk.sync(&mut writer) {
            let _ = self.disk.remove(Dir::Incoming, &syncing);
            return Err(error.into());
        }
        drop(writer);
        self.disk
            .rename((Dir::Incoming, &syncing), (Dir::Incoming, &part))?;
        self.check(Dir::Incoming, &part, &file, checker)?;
        self.disk.rename(
            (Dir::Incoming, &part),
            (Dir::Objects, &scoped_name(epoch, &object_name(&file))),
        )?;
        drop(turn);
        // Tên tệp được đưa xuống đĩa bền một lần, trong `finish`.
        self.accepted.insert(file);
        Ok(())
    }

    /// Kiểm lại một tệp [`Progress::Stored`] sau khi app mở lại.
    ///
    /// # Errors
    /// Lỗi của [`Checker`]; khi đó tệp bị xóa để tải lại.
    pub fn recheck(&mut self, file: &FileId, checker: &mut impl Checker) -> Result<(), Error> {
        if self.progress(file)? != Progress::Stored {
            return Err(Error::NotFound);
        }
        self.check(
            Dir::Objects,
            &scoped_name(self.manifest.head().scope.epoch(), &object_name(file)),
            file,
            checker,
        )?;
        self.accepted.insert(*file);
        Ok(())
    }

    fn check(
        &self,
        dir: Dir,
        name: &str,
        file: &FileId,
        checker: &mut impl Checker,
    ) -> Result<(), Error> {
        if checker.digest(file) != self.expected.get(file).copied() {
            return Err(CryptoError::ContextMismatch.into());
        }
        let stored = self.disk.open(dir, name)?;
        checker.check(file, &stored).map_err(|error| {
            // Lỗi đọc có thể tạm thời; chỉ xóa khi biết chắc nội dung sai.
            if error != CryptoError::Io {
                let _ = self.disk.remove(dir, name);
            }
            error.into()
        })
    }

    /// Ghi danh mục rồi khóa; từ đây máy này có két.
    ///
    /// Chỉ gửi biên nhận cho máy cũ khi hàm này trả `Ok` **và**
    /// [`Store::is_settled`]. `Ok` mà chưa đủ thì máy này mới có một bản khóa: gọi
    /// [`Store::retry_pending`], và máy cũ vẫn phải giữ két.
    ///
    /// `signers` gồm máy này và máy đã ký danh mục. Thứ được đối chiếu là đúng
    /// chuỗi byte đã ký sẽ được ghi, không phải bản đã đọc sẵn trong `vault`; và
    /// đúng hai khóa sẽ được ghi phải mở được khóa và siêu dữ liệu của mọi tệp.
    ///
    /// # Errors
    /// [`CryptoError::Incomplete`] khi còn tệp chưa kiểm trong lần chạy này;
    /// [`CryptoError::ContextMismatch`] khi `vault` khác danh mục lúc bắt đầu, dù
    /// chỉ khác siêu dữ liệu; [`CryptoError::Authentication`] khi sai khóa két;
    /// [`Error::InUse`] khi còn một [`RestoringObject`]; [`Error::ReopenRequired`]
    /// khi không rõ đã xong chưa. Với mọi lỗi khác thì máy này chưa có két.
    pub fn finish<A: AnchorStore>(
        self,
        vault: Vault,
        secrets: &Secrets<'_>,
        anchors: A,
        signers: &[DevicePublicKeys],
    ) -> Result<Store<D, A>, Error> {
        self.finish_inner(vault, secrets, anchors, signers, false)
    }

    /// Commit an authenticated pairing receipt candidate. Only the sealed
    /// `PairedVault` produced by a completed authentic pairing can use this
    /// path; an ordinary restored `Vault` is never silently elevated.
    ///
    /// # Errors
    /// Same as ordinary restore, including a changed/rolled-back trust marker.
    pub fn finish_paired<A: AnchorStore>(
        self,
        paired: PairedVault,
        secrets: &Secrets<'_>,
        anchors: A,
        signers: &[DevicePublicKeys],
    ) -> Result<Store<D, A>, Error> {
        self.finish_inner(paired.into_vault(), secrets, anchors, signers, true)
    }

    fn finish_inner<A: AnchorStore>(
        self,
        vault: Vault,
        secrets: &Secrets<'_>,
        anchors: A,
        signers: &[DevicePublicKeys],
        paired: bool,
    ) -> Result<Store<D, A>, Error> {
        let scope = vault.key.scope();
        let catalog = SignedCatalog::open(
            vault.signed_manifest,
            &vault.key,
            &vault.wrapped_metadata_key,
            signers,
        )?;
        if catalog.manifest != self.manifest {
            return Err(CryptoError::ContextMismatch.into());
        }
        if self.accepted.len() != self.expected.len() {
            return Err(CryptoError::Incomplete.into());
        }
        if !lock(&self.writing).is_empty() {
            return Err(Error::InUse);
        }
        if anchors.load()? != self.observed {
            return Err(Error::ReopenRequired);
        }
        restore_preflight(self.observed.as_deref(), catalog.manifest.anchor())?;
        // Gồm cả tệp được đổi tên ở lần chạy trước.
        sync_moved(&self.disk)?;
        let ring = KeyRing::new(scope, vault.wrapped_metadata_key);
        establish(
            self.disk,
            self.held,
            vault.key,
            ring,
            catalog,
            secrets,
            anchors,
            signers,
            Establish::Restore {
                observed: self.observed,
                paired,
            },
        )
    }
}

fn length<D: Disk>(disk: &D, dir: Dir, name: &str) -> Result<Option<u64>, Error> {
    match disk.open(dir, name) {
        Ok(file) => Ok(Some(file.len()?)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

/// Bản mã đang tới. Hủy giữa chừng thì phần đã ghi được giữ để nối tiếp.
pub struct RestoringObject<D: Disk> {
    writer: D::Writer,
    written: u64,
    expected: u64,
    turn: Turn,
}

/// Lượt ghi một tệp. Giữ cả quyền làm chủ thư mục, nên không lần khôi phục nào
/// bắt đầu được khi tệp này còn đang mở để ghi.
struct Turn {
    file: FileId,
    writing: Writing,
    _held: Arc<Held>,
}

impl Drop for Turn {
    fn drop(&mut self) {
        lock(&self.writing).remove(&self.file);
    }
}

impl<D: Disk> RestoringObject<D> {
    #[must_use]
    pub const fn written(&self) -> u64 {
        self.written
    }

    /// # Errors
    /// [`CryptoError::LengthMismatch`] khi vượt độ dài trong danh mục;
    /// [`Error::StorageFull`] hoặc [`Error::Io`].
    pub fn write(&mut self, bytes: &[u8]) -> Result<(), Error> {
        let next = self.written + bytes.len() as u64;
        if next > self.expected {
            return Err(CryptoError::LengthMismatch.into());
        }
        self.writer.write_all(bytes)?;
        self.written = next;
        Ok(())
    }
}
