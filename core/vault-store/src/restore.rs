//! Dựng két trên máy mới từ gói chuyển hoặc bản sao lưu.
//!
//! Tệp tới theo thứ tự bất kỳ, bị ngắt thì ghi tiếp. Tệp `keys` được ghi sau
//! cùng, nên tới lúc đó máy này **chưa có két**: không có trạng thái "khôi phục
//! một phần mà trông như đủ" (AC-26).

use std::collections::{BTreeMap, HashSet};
use std::io::{self, Write};

use duovault_vault_crypto::file::ReadAt;
use duovault_vault_crypto::grant::DevicePublicKeys;
use duovault_vault_crypto::manifest::Manifest;
use duovault_vault_crypto::transfer::ReceivedVault;
use duovault_vault_crypto::vault::{Checklist, Vault};
use duovault_vault_crypto::{Error as CryptoError, FileId};

use crate::Error;
use crate::disk::{Dir, Disk};
use crate::files::{KEYS, object_name, part_name, remove_if_present};
use crate::import::KEEP_FREE;
use crate::ring::KeyRing;
use crate::store::{AnchorStore, Secrets, Store, establish};

/// Thứ biết mã băm đúng của từng tệp. Chỉ hai kiểu của `vault-crypto` có nghĩa.
pub trait Checker {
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
    expected: BTreeMap<FileId, u64>,
    accepted: HashSet<FileId>,
}

impl<D: Disk> Restore<D> {
    /// Bắt đầu hoặc tiếp tục. Tệp của một lần khôi phục khác bị xóa.
    ///
    /// # Errors
    /// [`Error::AlreadyExists`] khi máy đã có két; [`Error::StorageFull`].
    pub fn begin(disk: D, manifest: &Manifest) -> Result<Self, Error> {
        if KEYS.exists(&disk)? {
            return Err(Error::AlreadyExists);
        }
        let expected: BTreeMap<_, _> = manifest
            .entries()
            .iter()
            .map(|entry| (entry.file.file, entry.digest.encrypted_len))
            .collect();
        let objects: BTreeMap<_, _> = expected
            .iter()
            .map(|(file, len)| (object_name(file), *len))
            .collect();
        let parts: BTreeMap<_, _> = expected
            .iter()
            .map(|(file, len)| (part_name(file), *len))
            .collect();
        let mut have = 0u64;
        for (dir, wanted) in [(Dir::Objects, &objects), (Dir::Incoming, &parts)] {
            for (name, len) in disk.list(dir)? {
                if wanted.get(&name).is_some_and(|expected| len <= *expected) {
                    have = have.saturating_add(len);
                } else {
                    remove_if_present(&disk, dir, &name)?;
                }
            }
        }
        let need = expected
            .values()
            .fold(KEEP_FREE, |sum, len| sum.saturating_add(*len))
            .saturating_sub(have);
        if disk.available().is_some_and(|free| free < need) {
            return Err(Error::StorageFull);
        }
        Ok(Self {
            disk,
            expected,
            accepted: HashSet::new(),
        })
    }

    /// Bỏ một lần khôi phục dở dang.
    ///
    /// # Errors
    /// [`Error::AlreadyExists`] khi máy đã có két: hàm này không xóa két.
    pub fn discard(disk: &D) -> Result<(), Error> {
        if KEYS.exists(disk)? {
            return Err(Error::AlreadyExists);
        }
        for dir in [Dir::Objects, Dir::Incoming] {
            for (name, _) in disk.list(dir)? {
                remove_if_present(disk, dir, &name)?;
            }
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
        if length(&self.disk, Dir::Objects, &object_name(file))? == Some(*expected) {
            return Ok(Progress::Stored);
        }
        Ok(match length(&self.disk, Dir::Incoming, &part_name(file))? {
            None | Some(0) => Progress::Missing,
            Some(len) => Progress::Partial(len),
        })
    }

    /// Nhận tiếp bản mã của một tệp từ byte [`RestoringObject::written`].
    ///
    /// # Errors
    /// [`Error::NotFound`] khi tệp không có trong danh mục.
    pub fn receive(&self, file: &FileId) -> Result<RestoringObject<D>, Error> {
        let expected = *self.expected.get(file).ok_or(Error::NotFound)?;
        let name = part_name(file);
        let (writer, written) = match self.disk.append(Dir::Incoming, &name) {
            Ok(found) => found,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                (self.disk.create(Dir::Incoming, &name)?, 0)
            }
            Err(error) => return Err(error.into()),
        };
        Ok(RestoringObject {
            writer,
            file: *file,
            written,
            expected,
        })
    }

    /// Đưa tệp xuống đĩa bền, đọc lại, đối chiếu mã băm trong danh mục.
    ///
    /// # Errors
    /// [`CryptoError::Incomplete`] khi còn thiếu byte (phần đã nhận được giữ);
    /// lỗi của [`Checker`] khi nội dung sai, và phần đã nhận bị xóa để tải lại.
    pub fn accept(
        &mut self,
        mut object: RestoringObject<D>,
        checker: &mut impl Checker,
    ) -> Result<(), Error> {
        self.disk.sync(&mut object.writer)?;
        let (file, complete) = (object.file, object.written == object.expected);
        drop(object);
        if !complete {
            return Err(CryptoError::Incomplete.into());
        }
        let part = part_name(&file);
        self.check(Dir::Incoming, &part, &file, checker)?;
        self.disk
            .rename((Dir::Incoming, &part), (Dir::Objects, &object_name(&file)))?;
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
        self.check(Dir::Objects, &object_name(file), file, checker)?;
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
        let stored = self.disk.open(dir, name)?;
        checker.check(file, &stored).map_err(|error| {
            // Lỗi đọc có thể tạm thời; chỉ xóa khi biết chắc nội dung sai.
            if error != CryptoError::Io {
                let _ = self.disk.remove(dir, name);
            }
            error.into()
        })
    }

    /// Ghi danh mục rồi khóa; từ đây máy này có két. Chỉ gửi biên nhận cho máy cũ
    /// sau khi hàm này trả `Ok`.
    ///
    /// `signers` gồm máy này và máy đã ký danh mục.
    ///
    /// # Errors
    /// [`CryptoError::Incomplete`] khi còn tệp chưa kiểm trong lần chạy này;
    /// [`CryptoError::ContextMismatch`] khi `vault` khác danh mục lúc bắt đầu.
    pub fn finish<A: AnchorStore>(
        self,
        vault: Vault,
        secrets: &Secrets<'_>,
        anchors: A,
        signers: &[DevicePublicKeys],
    ) -> Result<Store<D, A>, Error> {
        let entries = vault.manifest.entries();
        let same = entries.len() == self.expected.len()
            && entries
                .iter()
                .all(|e| self.expected.get(&e.file.file) == Some(&e.digest.encrypted_len));
        if !same {
            return Err(CryptoError::ContextMismatch.into());
        }
        if self.accepted.len() != self.expected.len() {
            return Err(CryptoError::Incomplete.into());
        }
        // Gồm cả tệp được đổi tên ở lần chạy trước.
        self.disk.sync_dir(Dir::Objects)?;
        let ring = KeyRing::new(vault.key.scope(), vault.wrapped_metadata_key);
        establish(
            self.disk,
            vault.key,
            ring,
            vault.signed_manifest,
            secrets,
            anchors,
            signers,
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
    file: FileId,
    written: u64,
    expected: u64,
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
