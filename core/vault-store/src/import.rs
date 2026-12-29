//! Nhập một tệp: mã hóa thẳng xuống đĩa, đọc lại, rồi mới vào danh mục.

use std::io::{self, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use duovault_vault_crypto::file::{
    ChunkSize, ContentKind, ContentSuite, EncryptedFile, FileContext, FileEncryptor, Layout,
};
use duovault_vault_crypto::keys::FileKey;
use duovault_vault_crypto::manifest::Entry;
use duovault_vault_crypto::{Error as CryptoError, FileId};

use crate::Error;
use crate::disk::{Dir, Disk, Held};
use crate::files::{part_name, scoped_name};
use crate::store::Store;

/// Chừa lại cho hệ điều hành và cho lần ghi danh mục. Chưa đo trên máy thật.
pub(crate) const KEEP_FREE: u64 = 16 * 1024 * 1024;
/// Hỏi lại chỗ trống sau mỗi lượng ghi này.
const RECHECK_EVERY: u64 = 8 * 1024 * 1024;

/// Tệp sắp nhập. `content_len` phải đúng: thiếu hay thừa một byte là lỗi.
#[derive(Clone, Copy)]
pub struct NewFile<'a> {
    pub kind: ContentKind,
    pub suite: ContentSuite,
    pub chunk: ChunkSize,
    pub content_len: u64,
    /// Tên, ngày chụp, liên kết tới bản gốc… do app quy định; được mã hóa.
    pub metadata: &'a [u8],
}

impl std::fmt::Debug for NewFile<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NewFile { .. }")
    }
}

/// Chỗ đã hứa cho mọi lần nhập đang chạy mà chưa ghi tới.
#[derive(Clone, Default)]
pub(crate) struct Budget {
    promised: Arc<AtomicU64>,
}

impl Budget {
    pub(crate) fn reserve<D: Disk>(
        &self,
        disk: &D,
        bytes: u64,
        floor: u64,
    ) -> Result<Reservation, Error> {
        let promised = self.promised.fetch_add(bytes, Ordering::SeqCst);
        let reservation = Reservation {
            promised: self.promised.clone(),
            left: bytes,
        };
        let need = promised.saturating_add(bytes).saturating_add(floor);
        if disk.available().is_some_and(|free| free < need) {
            return Err(Error::StorageFull);
        }
        Ok(reservation)
    }
}

pub(crate) struct Reservation {
    promised: Arc<AtomicU64>,
    left: u64,
}

impl Reservation {
    fn spend(&mut self, bytes: u64) {
        let bytes = bytes.min(self.left);
        self.left -= bytes;
        self.promised.fetch_sub(bytes, Ordering::SeqCst);
    }

    fn promised(&self) -> u64 {
        self.promised.load(Ordering::SeqCst)
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        self.promised.fetch_sub(self.left, Ordering::SeqCst);
    }
}

/// Tệp trong `incoming/`, tự xóa trừ khi đã được chuyển đi. Giữ quyền làm chủ
/// thư mục tới khi xóa xong: két mở lại trong lúc này sẽ dọn mất tệp đang ghi.
struct Part<D: Disk> {
    disk: D,
    file: FileId,
    epoch: u64,
    held: Arc<Held>,
}

impl<D: Disk> Drop for Part<D> {
    fn drop(&mut self) {
        // Đã đổi tên thì không còn gì ở đây; xóa lỗi thì lần mở két sau dọn.
        let _ = self.disk.remove(
            Dir::Incoming,
            &scoped_name(self.epoch, &part_name(&self.file)),
        );
    }
}

/// Bộ mã hóa chỉ báo chung "lỗi ghi"; lý do thật nằm ở đây để người dùng biết là
/// hết chỗ.
type Reason = Arc<Mutex<Option<Error>>>;

struct Spool<D: Disk> {
    file: D::Writer,
    disk: D,
    space: Reservation,
    floor: u64,
    since_check: u64,
    reason: Reason,
}

impl<D: Disk> Spool<D> {
    fn put(&mut self, bytes: &[u8]) -> Result<usize, Error> {
        if self.since_check >= RECHECK_EVERY {
            self.since_check = 0;
            let need = self.space.promised().saturating_add(self.floor);
            if self.disk.available().is_some_and(|free| free < need) {
                return Err(Error::StorageFull);
            }
        }
        let written = self.file.write(bytes)?;
        self.space.spend(written as u64);
        self.since_check += written as u64;
        Ok(written)
    }
}

impl<D: Disk> Write for Spool<D> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.put(bytes).map_err(|error| {
            *self.reason.lock().unwrap_or_else(PoisonError::into_inner) = Some(error);
            io::ErrorKind::Other.into()
        })
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

/// Lần nhập đang chạy. Bỏ giữa chừng thì tệp tạm bị xóa và két không đổi. Không
/// giữ [`Store`], nên vẫn xem được két trong lúc nhập video dài; nhưng két đã đóng
/// thì phải hủy lần nhập này mới mở lại được ([`Error::InUse`]).
pub struct Import<D: Disk> {
    // Đóng tệp trước khi `part` xóa nó.
    encryptor: FileEncryptor<Spool<D>>,
    key: FileKey,
    context: FileContext,
    wrapped_key: Vec<u8>,
    sealed_metadata: Vec<u8>,
    written: u64,
    total: u64,
    reason: Reason,
    part: Part<D>,
}

impl<D: Disk> Import<D> {
    #[must_use]
    pub const fn file(&self) -> FileId {
        self.context.file
    }

    /// Số byte nội dung đã nhận và tổng, để hiện tiến trình.
    #[must_use]
    pub const fn progress(&self) -> (u64, u64) {
        (self.written, self.total)
    }

    /// # Errors
    /// [`Error::StorageFull`], [`Error::Io`], hoặc
    /// [`CryptoError::LengthMismatch`] khi vượt độ dài đã khai.
    pub fn write(&mut self, content: &[u8]) -> Result<(), Error> {
        self.encryptor
            .write(content)
            .map_err(|error| explain(&self.reason, error))?;
        self.written += content.len() as u64;
        Ok(())
    }

    /// Đưa xuống đĩa bền rồi **đọc lại và xác thực toàn bộ** từ tệp. Chưa vào
    /// két: còn phải gọi [`Store::commit_imports`].
    ///
    /// # Errors
    /// Như [`Self::write`]; [`CryptoError::Authentication`] khi đĩa trả lại byte
    /// khác thứ đã ghi.
    pub fn seal(self) -> Result<SealedImport<D>, Error> {
        let (digest, mut spool) = self
            .encryptor
            .finish()
            .map_err(|error| explain(&self.reason, error))?;
        let disk = &self.part.disk;
        disk.sync(&mut spool.file)?;
        drop(spool);
        let stored = disk.open(
            Dir::Incoming,
            &scoped_name(self.context.scope.epoch(), &part_name(&self.context.file)),
        )?;
        EncryptedFile::open(stored, &self.key, &self.context)?.verify_all()?;
        Ok(SealedImport {
            entry: Entry {
                file: self.context,
                digest,
                wrapped_key: self.wrapped_key,
                sealed_metadata: self.sealed_metadata,
            },
            part: self.part,
        })
    }
}

fn explain(reason: &Reason, error: CryptoError) -> Error {
    reason
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .unwrap_or(Error::Crypto(error))
}

/// Tệp đã nằm bền trên đĩa và đọc lại đúng, chờ vào danh mục.
pub struct SealedImport<D: Disk> {
    pub(crate) entry: Entry,
    part: Part<D>,
}

impl<D: Disk> SealedImport<D> {
    #[must_use]
    pub const fn file(&self) -> FileId {
        self.entry.file.file
    }

    pub(crate) fn belongs_to(&self, held: &Arc<Held>) -> bool {
        Arc::ptr_eq(&self.part.held, held)
    }
}

pub(crate) fn start<D: Disk, A>(
    store: &Store<D, A>,
    new: &NewFile<'_>,
    floor: u64,
) -> Result<Import<D>, Error> {
    let context = FileContext {
        scope: store.key.scope(),
        file: FileId::generate()?,
        object_version: 1,
        kind: new.kind,
    };
    let sealed_metadata = store.metadata_key.seal(&context, new.metadata)?;
    let encrypted_len = Layout::new(new.content_len, new.chunk)?.encrypted_len();
    let space = store
        .held
        .budget
        .reserve(&store.disk, encrypted_len, floor)?;
    let file = store.disk.create(
        Dir::Incoming,
        &scoped_name(context.scope.epoch(), &part_name(&context.file)),
    )?;
    let part = Part {
        disk: store.disk.clone(),
        file: context.file,
        epoch: context.scope.epoch(),
        held: store.held.clone(),
    };
    let reason = Reason::default();
    let spool = Spool {
        file,
        disk: store.disk.clone(),
        space,
        floor,
        since_check: 0,
        reason: reason.clone(),
    };
    let (encryptor, key) =
        FileEncryptor::create(context, new.suite, new.chunk, new.content_len, spool)
            .map_err(|error| explain(&reason, error))?;
    Ok(Import {
        wrapped_key: store.key.wrap_file_key(&key, &context)?,
        encryptor,
        key,
        context,
        sealed_metadata,
        written: 0,
        total: new.content_len,
        reason,
        part,
    })
}
