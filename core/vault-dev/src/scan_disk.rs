//! Chỉ quan sát lần mở để quét. Store gộp tệp mất và sai độ dài thành
//! Damaged, còn `verify_all` đọc qua `ReadAt`. Giữ nguyên cả hai API đó.
use std::fs::File;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, ThreadId};

use duovault_vault_crypto::{Error, file::ReadAt};
use duovault_vault_store::disk::{Dir, Disk, Lease, StdDisk, StoredFile};

#[derive(Clone)]
pub(crate) struct DevDisk {
    disk: StdDisk,
    pub(crate) reads: ScanReads,
}

impl DevDisk {
    pub(crate) fn new(disk: StdDisk) -> Self {
        Self {
            disk,
            reads: ScanReads::default(),
        }
    }
}

#[derive(Clone, Default)]
pub(crate) struct ScanReads(Arc<Mutex<Option<Opening>>>);

struct Opening {
    thread: ThreadId,
    epoch: Arc<AtomicU64>,
    session: u64,
    missing: bool,
}

impl ScanReads {
    /// Chỉ gọi khi giữ Open. Một lần nhập có thể dùng bản sao Disk trên
    /// luồng khác cùng lúc, nên chỉ gắn tín hiệu dừng cho đúng người đọc.
    pub(crate) fn observe<T>(
        &self,
        epoch: Arc<AtomicU64>,
        session: u64,
        open: impl FnOnce() -> T,
    ) -> (T, bool) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Some(Opening {
            thread: thread::current().id(),
            epoch,
            session,
            missing: false,
        });
        let result = open();
        let observed = self.0.lock().unwrap_or_else(PoisonError::into_inner).take();
        (result, observed.is_some_and(|entry| entry.missing))
    }
}

pub(crate) struct Reader {
    inner: StoredFile,
    scan: Option<(Arc<AtomicU64>, u64)>,
}

impl Reader {
    fn active(&self) -> Result<(), Error> {
        if self
            .scan
            .as_ref()
            .is_some_and(|(epoch, session)| epoch.load(Ordering::SeqCst) != *session)
        {
            return Err(Error::Io);
        }
        Ok(())
    }
}

impl ReadAt for Reader {
    fn len(&self) -> Result<u64, Error> {
        self.active()?;
        self.inner.len()
    }

    fn read_exact_at(&self, offset: u64, out: &mut [u8]) -> Result<(), Error> {
        self.active()?;
        self.inner.read_exact_at(offset, out)?;
        self.active()
    }
}

impl Disk for DevDisk {
    type Writer = File;
    type Reader = Reader;

    fn open(&self, dir: Dir, name: &str) -> io::Result<Reader> {
        let file = self.disk.open(dir, name);
        let mut observing = self.reads.0.lock().unwrap_or_else(PoisonError::into_inner);
        let scan = observing
            .as_mut()
            .filter(|o| o.thread == thread::current().id())
            .map(|o| {
                o.missing = matches!(&file, Err(e) if e.kind() == io::ErrorKind::NotFound);
                (o.epoch.clone(), o.session)
            });
        file.map(|inner| Reader { inner, scan })
    }

    fn create(&self, dir: Dir, name: &str) -> io::Result<File> {
        self.disk.create(dir, name)
    }
    fn append(&self, dir: Dir, name: &str) -> io::Result<(File, u64)> {
        self.disk.append(dir, name)
    }
    fn sync(&self, file: &mut File) -> io::Result<()> {
        self.disk.sync(file)
    }
    fn rename(&self, from: (Dir, &str), to: (Dir, &str)) -> io::Result<()> {
        self.disk.rename(from, to)
    }
    fn remove(&self, dir: Dir, name: &str) -> io::Result<()> {
        self.disk.remove(dir, name)
    }
    fn list(&self, dir: Dir) -> io::Result<Vec<(String, u64)>> {
        self.disk.list(dir)
    }
    fn sync_dir(&self, dir: Dir) -> io::Result<()> {
        self.disk.sync_dir(dir)
    }
    fn available(&self) -> Option<u64> {
        self.disk.available()
    }
    fn lease(&self) -> Lease {
        self.disk.lease()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_scan_reader_refuses_the_next_chunk_after_lock() {
        let root = std::env::temp_dir().join(format!("duovault-scan-disk-{}", std::process::id()));
        let disk = DevDisk::new(StdDisk::open(&root, || None).expect("open"));
        disk.create(Dir::Objects, "empty").expect("create");
        let epoch = Arc::new(AtomicU64::new(0));
        let (scan, missing) = disk
            .reads
            .observe(epoch.clone(), 0, || disk.open(Dir::Objects, "empty"));
        assert!(!missing);
        let scan = scan.expect("observed");
        let other = disk.open(Dir::Objects, "empty").expect("unobserved");
        assert_eq!(scan.read_exact_at(0, &mut []), Ok(()));
        epoch.fetch_add(1, Ordering::SeqCst);
        assert_eq!(scan.read_exact_at(0, &mut []), Err(Error::Io));
        assert_eq!(other.read_exact_at(0, &mut []), Ok(()));
        std::fs::remove_dir_all(root).expect("remove fixture");
    }
}
