//! Ranh giới với hệ tệp. Tách ra để kiểm thử cắt điện ở **từng** thao tác, thứ
//! không làm được trên đĩa thật.

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, FileExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use duovault_vault_crypto::file::ReadAt;
use rustix::fs::{FlockOperation, flock};
use rustix::io::Errno;

use crate::Error;
use crate::import::Budget;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Dir {
    Root,
    /// Tệp đã kiểm. Tên là ID ngẫu nhiên.
    Objects,
    /// Tệp đang ghi dở.
    Incoming,
}

/// Mỗi thư mục két chỉ có một chủ mỗi lúc, kể cả trong cùng tiến trình: hai két
/// đang mở trên một thư mục sẽ ghi đè danh mục của nhau và dọn mất tệp của nhau.
/// Mọi bản sao của một [`Disk`] phải trả về cùng một `Lease`.
#[derive(Clone, Default)]
pub struct Lease(Arc<Folder>);

#[derive(Default)]
struct Folder {
    taken: AtomicBool,
    // Nằm ở đây chứ không ở đĩa: người ghi có thể sống lâu hơn mọi bản sao của
    // đĩa, và tới lúc đó thư mục vẫn chưa được mở lại. Tiến trình chết thì mất.
    _lock: Option<File>,
}

/// Quyền làm chủ, trả lại khi két và mọi lần nhập hay khôi phục của nó đã xong.
pub(crate) struct Held {
    lease: Lease,
    pub(crate) budget: Budget,
}

impl Lease {
    fn locked(lock: File) -> Self {
        Self(Arc::new(Folder {
            taken: AtomicBool::new(false),
            _lock: Some(lock),
        }))
    }

    pub(crate) fn take(self) -> Result<Arc<Held>, Error> {
        if self.0.taken.swap(true, Ordering::SeqCst) {
            Err(Error::InUse)
        } else {
            Ok(Arc::new(Held {
                lease: self,
                budget: Budget::default(),
            }))
        }
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        self.lease.0.taken.store(false, Ordering::SeqCst);
    }
}

/// Hệ tệp tối thiểu. Chỉ hai thao tác cho tính bền: [`Disk::sync`] với nội dung
/// tệp và [`Disk::sync_dir`] với tên tệp; thiếu một trong hai thì mất điện có thể
/// làm mất dữ liệu dù mọi lần gọi đều báo thành công.
pub trait Disk: Clone {
    type Writer: Write;
    type Reader: ReadAt;

    /// Tạo tệp mới; lỗi nếu đã có.
    ///
    /// # Errors
    /// Lỗi của hệ tệp, như mọi hàm dưới đây.
    fn create(&self, dir: Dir, name: &str) -> io::Result<Self::Writer>;
    /// Mở tệp đang có để ghi tiếp vào cuối, kèm độ dài hiện tại.
    ///
    /// # Errors
    /// [`io::ErrorKind::NotFound`].
    fn append(&self, dir: Dir, name: &str) -> io::Result<(Self::Writer, u64)>;
    /// Đưa nội dung xuống đĩa bền.
    ///
    /// # Errors
    /// Sau một lần lỗi, nội dung tệp không còn đáng tin: phải bỏ tệp và ghi lại,
    /// không gọi lại hàm này.
    fn sync(&self, file: &mut Self::Writer) -> io::Result<()>;
    /// # Errors
    /// [`io::ErrorKind::NotFound`].
    fn open(&self, dir: Dir, name: &str) -> io::Result<Self::Reader>;
    /// Nguyên tử, ghi đè đích. Xuyên thư mục thì phải [`Self::sync_dir`] **cả
    /// hai**, đích trước.
    ///
    /// # Errors
    /// Khi lỗi, không được giả định là chưa đổi tên.
    fn rename(&self, from: (Dir, &str), to: (Dir, &str)) -> io::Result<()>;
    /// # Errors
    /// [`io::ErrorKind::NotFound`].
    fn remove(&self, dir: Dir, name: &str) -> io::Result<()>;
    /// Tên và độ dài mọi tệp thường trong thư mục.
    ///
    /// # Errors
    /// Lỗi của hệ tệp.
    fn list(&self, dir: Dir) -> io::Result<Vec<(String, u64)>>;
    /// Đưa các lần tạo, đổi tên và xóa trong thư mục xuống đĩa bền.
    ///
    /// # Errors
    /// Lỗi của hệ tệp.
    fn sync_dir(&self, dir: Dir) -> io::Result<()>;
    /// Số byte app còn được ghi, `None` khi không biết. Lấy từ API nền tảng: iOS
    /// có thể tự dọn chỗ cho app nên con số của hệ tệp không đúng.
    fn available(&self) -> Option<u64>;
    /// Quyền làm chủ của thư mục này.
    fn lease(&self) -> Lease;
}

/// Thư mục riêng của app. Lớp gọi chọn nơi không bị sao lưu lên cloud của hệ điều
/// hành và bật lớp bảo vệ dữ liệu của nền tảng.
#[derive(Clone)]
pub struct StdDisk(Arc<Inner>);

struct Inner {
    root: PathBuf,
    available: Box<dyn Fn() -> Option<u64> + Send + Sync>,
    lease: Lease,
}

const LOCK: &str = "lock";

impl StdDisk {
    /// # Errors
    /// [`Error::InUse`] khi tiến trình khác đang mở; lỗi của hệ tệp.
    pub fn open(
        root: impl Into<PathBuf>,
        available: impl Fn() -> Option<u64> + Send + Sync + 'static,
    ) -> Result<Self, Error> {
        let root = root.into();
        create_dir(&root)?;
        let lock = options().create(true).open(root.join(LOCK))?;
        // Không dùng `File::try_lock`: thư viện chuẩn 1.90 trả `Unsupported` trên
        // Android. Đây là cùng một khóa `flock` nó dùng ở các hệ khác.
        flock(&lock, FlockOperation::NonBlockingLockExclusive).map_err(|error| match error {
            Errno::WOULDBLOCK => Error::InUse,
            error => io::Error::from(error).into(),
        })?;
        let disk = Self(Arc::new(Inner {
            root,
            available: Box::new(available),
            lease: Lease::locked(lock),
        }));
        // Chưa có thư mục con là lần mở đầu chưa xong: có thể chính app vừa tạo cả
        // chuỗi thư mục cha, nên cả chuỗi phải bền trước khi có gì bên trong.
        if !disk.dir(Dir::Incoming).exists() {
            for dir in above(&disk.0.root)? {
                sync_path(&dir)?;
            }
        }
        for dir in [Dir::Objects, Dir::Incoming] {
            create_dir(&disk.dir(dir))?;
        }
        disk.sync_dir(Dir::Root)?;
        Ok(disk)
    }

    fn dir(&self, dir: Dir) -> PathBuf {
        match dir {
            Dir::Root => self.0.root.clone(),
            Dir::Objects => self.0.root.join("objects"),
            Dir::Incoming => self.0.root.join("incoming"),
        }
    }

    fn path(&self, dir: Dir, name: &str) -> PathBuf {
        self.dir(dir).join(name)
    }
}

fn options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.write(true).mode(0o600);
    options
}

fn create_dir(path: &Path) -> io::Result<()> {
    DirBuilder::new().recursive(true).mode(0o700).create(path)?;
    // `recursive` coi một liên kết tới thư mục là đã có sẵn.
    if fs::symlink_metadata(path)?.is_dir() {
        Ok(())
    } else {
        Err(io::ErrorKind::InvalidData.into())
    }
}

/// Kho không bao giờ tạo liên kết, nên gặp liên kết là có người đặt vào: không
/// ghi hay đọc xuyên qua nó.
fn regular(path: PathBuf) -> io::Result<PathBuf> {
    if fs::symlink_metadata(&path)?.is_file() {
        Ok(path)
    } else {
        Err(io::ErrorKind::InvalidData.into())
    }
}

/// Các thư mục chứa đường dẫn tới `root`, gần nhất trước. Dừng ở ranh giới của hộp
/// cát hoặc của ổ đĩa: từ đó trở lên không do app tạo.
fn above(root: &Path) -> io::Result<Vec<PathBuf>> {
    let root = root.canonicalize()?;
    let device = fs::metadata(&root)?.dev();
    let mut found = Vec::new();
    for dir in root.ancestors().skip(1) {
        match File::open(dir).and_then(|dir| dir.metadata()) {
            Ok(meta) if meta.dev() == device => found.push(dir.to_owned()),
            Ok(_) => break,
            // Thư mục cha trực tiếp thì bắt buộc: két nằm trong đó.
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied && !found.is_empty() => {
                break;
            }
            Err(error) => return Err(error),
        }
    }
    Ok(found)
}

fn sync_path(path: &Path) -> io::Result<()> {
    File::open(path)?.sync_all()
}

impl Disk for StdDisk {
    type Writer = File;
    type Reader = StoredFile;

    fn create(&self, dir: Dir, name: &str) -> io::Result<File> {
        options().create_new(true).open(self.path(dir, name))
    }

    fn append(&self, dir: Dir, name: &str) -> io::Result<(File, u64)> {
        let file = OpenOptions::new()
            .append(true)
            .open(regular(self.path(dir, name))?)?;
        let len = file.metadata()?.len();
        Ok((file, len))
    }

    /// Trên iOS và macOS thư viện chuẩn dùng `F_FULLFSYNC`, xả cả bộ đệm của ổ.
    fn sync(&self, file: &mut File) -> io::Result<()> {
        file.sync_all()
    }

    fn open(&self, dir: Dir, name: &str) -> io::Result<StoredFile> {
        File::open(regular(self.path(dir, name))?).map(StoredFile)
    }

    fn rename(&self, from: (Dir, &str), to: (Dir, &str)) -> io::Result<()> {
        fs::rename(self.path(from.0, from.1), self.path(to.0, to.1))
    }

    fn remove(&self, dir: Dir, name: &str) -> io::Result<()> {
        fs::remove_file(self.path(dir, name))
    }

    fn list(&self, dir: Dir) -> io::Result<Vec<(String, u64)>> {
        let mut files = Vec::new();
        for entry in fs::read_dir(self.dir(dir))? {
            let entry = entry?;
            let meta = entry.metadata()?;
            // Tên không phải UTF-8 không do kho này tạo ra.
            if let (true, Ok(name)) = (meta.is_file(), entry.file_name().into_string()) {
                files.push((name, meta.len()));
            }
        }
        Ok(files)
    }

    fn sync_dir(&self, dir: Dir) -> io::Result<()> {
        sync_path(&self.dir(dir))
    }

    fn available(&self) -> Option<u64> {
        (self.0.available)()
    }

    fn lease(&self) -> Lease {
        self.0.lease.clone()
    }
}

/// Tệp mã hóa đã lưu.
#[derive(Debug)]
pub struct StoredFile(File);

impl ReadAt for StoredFile {
    fn len(&self) -> Result<u64, duovault_vault_crypto::Error> {
        self.0
            .metadata()
            .map(|meta| meta.len())
            .map_err(|_| duovault_vault_crypto::Error::Io)
    }

    fn read_exact_at(
        &self,
        offset: u64,
        out: &mut [u8],
    ) -> Result<(), duovault_vault_crypto::Error> {
        FileExt::read_exact_at(&self.0, out, offset).map_err(|_| duovault_vault_crypto::Error::Io)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_new_parent_folder_is_made_durable() {
        let base = std::env::temp_dir().join(format!("duovault-above-{}", std::process::id()));
        let root = base.join("a/b/vault");
        drop(StdDisk::open(&root, || None).unwrap());
        let base = base.canonicalize().unwrap();
        let found = above(&root).unwrap();
        for dir in [&base.join("a/b"), &base.join("a"), &base] {
            assert!(found.contains(dir), "{}", dir.display());
        }
        assert!(found.contains(&base.parent().unwrap().to_owned()));
        fs::remove_dir_all(base).unwrap();
    }
}
