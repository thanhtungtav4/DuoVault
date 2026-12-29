#![allow(dead_code, clippy::unwrap_used, clippy::cast_possible_truncation)]
//! Đĩa mô phỏng: nội dung chưa `sync` và tên chưa `sync_dir` có thể mất, mất một
//! phần, hoặc còn nguyên sau khi cắt điện, và mỗi thao tác đều có thể là thao tác
//! cuối cùng.

use std::collections::BTreeMap;
use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use duovault_vault_crypto::file::{ChunkSize, ContentKind, ContentSuite, ReadAt};
use duovault_vault_crypto::grant::{DeviceIdentity, DevicePublicKeys};
use duovault_vault_crypto::slots::{DeviceWrapKey, PasswordCost, RecoveryKey};
use duovault_vault_crypto::{ContainerId, DeviceId, Error as CryptoError, FileId};
use duovault_vault_store::disk::{Dir, Disk, Lease};
use duovault_vault_store::{
    AnchorStore, Error, LockedVault, NewFile, Report, SealedImport, Secrets, Signing, Store,
};

type Name = (Dir, String);

#[derive(Clone, Default)]
struct Inode {
    data: Vec<u8>,
    synced: Vec<u8>,
    /// `sync` đã lỗi một lần. Hệ điều hành có thể bỏ phần chưa ghi mà vẫn cho đọc
    /// từ bộ nhớ đệm, và các lần `sync` sau báo thành công.
    lost: bool,
}

/// Thay đổi trong **một** thư mục, nguyên tử. Đổi tên xuyên thư mục là hai thay
/// đổi rời nhau: POSIX không hứa thư mục này bền thì thư mục kia cũng bền.
#[derive(Clone)]
struct Pending(Dir, Vec<(Name, Option<usize>)>);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// Mất điện ngay trước thao tác này.
    Crash,
    /// Thao tác báo lỗi và không có tác dụng.
    Fails,
    /// Mọi thao tác từ đây đều lỗi, tới [`ModelDisk::heal`]: lỗi ghi rồi xóa cũng
    /// lỗi, hoặc app chết trước khi kịp xóa.
    Stuck,
    /// Thao tác **có** tác dụng nhưng báo lỗi.
    LiesAboutFailing,
    /// Từ đây mọi lần ghi đều hết chỗ.
    Full,
}

/// Sau khi cắt điện, thứ chưa `sync` còn lại bao nhiêu.
#[derive(Clone, Copy, Debug)]
pub enum Survives {
    Nothing,
    Everything,
    Some(u64),
}

#[derive(Clone, Default)]
struct State {
    inodes: Vec<Inode>,
    live: BTreeMap<Name, usize>,
    durable: BTreeMap<Name, usize>,
    pending: Vec<Pending>,
    steps: u64,
    fault: Option<(u64, Fault)>,
    dead: bool,
    full: bool,
    free: Option<u64>,
    corrupt_rotation_stage: bool,
    rotation_corruption_fired: bool,
    /// Vùng đĩa hỏng: mở được nhưng đọc thì lỗi.
    unreadable: Vec<usize>,
    // Count reads of particular object inodes, including failed reads.
    read_bytes: BTreeMap<usize, u64>,
    /// Không mở được, ví dụ khi hệ điều hành đang khóa tệp.
    locked: Vec<Name>,
}

#[derive(Clone, Default)]
pub struct ModelDisk(Arc<Mutex<State>>, Lease);

pub struct ModelWriter {
    disk: ModelDisk,
    inode: usize,
}

/// Đọc thẳng inode đang sống, như một tệp đang mở thật.
pub struct ModelReader {
    disk: ModelDisk,
    inode: usize,
}

enum Outcome {
    Run,
    RunThenFail,
}

fn failure() -> io::Error {
    io::Error::other("injected")
}

/// xorshift: đủ để chọn tập con, và lặp lại được.
fn next(seed: &mut u64) -> u64 {
    *seed ^= *seed << 13;
    *seed ^= *seed >> 7;
    *seed ^= *seed << 17;
    *seed
}

impl ModelDisk {
    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap()
    }

    /// Bản sao độc lập, để chạy nhiều kịch bản từ cùng một két.
    pub fn fork(&self) -> Self {
        let mut state = self.state().clone();
        state.steps = 0;
        state.fault = None;
        Self(Arc::new(Mutex::new(state)), Lease::default())
    }

    pub fn inject(&self, step: u64, fault: Fault) {
        let mut state = self.state();
        state.steps = 0;
        state.fault = Some((step, fault));
    }

    pub fn heal(&self) {
        let mut state = self.state();
        state.fault = None;
        state.full = false;
    }

    /// Lỗi đã gài có xảy ra chưa.
    pub fn fired(&self) -> bool {
        let state = self.state();
        state.fault.is_some_and(|(at, _)| state.steps > at)
    }

    pub fn bytes_read(&self, dir: Dir, name: &str) -> u64 {
        let state = self.state();
        let inode = state.live[&(dir, name.to_owned())];
        state.read_bytes.get(&inode).copied().unwrap_or(0)
    }

    pub fn steps(&self) -> u64 {
        self.state().steps
    }

    /// Corrupt exactly the next durable epoch-qualified incoming ciphertext
    /// object, after sync but before its real readback.
    pub fn corrupt_rotation_stage(&self) {
        self.state().corrupt_rotation_stage = true;
    }

    pub fn rotation_corruption_fired(&self) -> bool {
        self.state().rotation_corruption_fired
    }

    pub fn set_free(&self, free: Option<u64>) {
        self.state().free = free;
    }

    /// Đĩa mà máy thấy khi bật lại.
    pub fn after_power_loss(&self, survives: Survives) -> Self {
        let old = self.state();
        let mut seed = match survives {
            Survives::Some(seed) => seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1,
            _ => 1,
        };
        let mut names = old.durable.clone();
        for Pending(_, changes) in &old.pending {
            let kept = match survives {
                Survives::Nothing => false,
                Survives::Everything => true,
                Survives::Some(_) => next(&mut seed).is_multiple_of(2),
            };
            if kept {
                for (name, target) in changes {
                    match target {
                        Some(inode) => names.insert(name.clone(), *inode),
                        None => names.remove(name),
                    };
                }
            }
        }
        let inodes = old
            .inodes
            .iter()
            .map(|inode| {
                let data = match survives {
                    _ if inode.lost => inode.synced.clone(),
                    Survives::Nothing => inode.synced.clone(),
                    Survives::Everything => inode.data.clone(),
                    Survives::Some(_) if inode.data == inode.synced => inode.synced.clone(),
                    Survives::Some(_) => {
                        // Độ dài đã tới nơi nhưng một phần khối thì chưa.
                        let mut data = inode.data.clone();
                        let keep = next(&mut seed) as usize % (data.len() + 1);
                        let kept = keep.max(inode.synced.len()).min(data.len());
                        data[kept..].fill(0);
                        data
                    }
                };
                Inode {
                    synced: data.clone(),
                    data,
                    lost: false,
                }
            })
            .collect();
        let state = State {
            inodes,
            live: names.clone(),
            durable: names,
            free: old.free,
            ..State::default()
        };
        Self(Arc::new(Mutex::new(state)), Lease::default())
    }

    pub fn names(&self, dir: Dir) -> Vec<String> {
        let state = self.state();
        let found = state.live.keys().filter(|(at, _)| *at == dir);
        found.map(|(_, name)| name.clone()).collect()
    }

    pub fn read(&self, dir: Dir, name: &str) -> Vec<u8> {
        let state = self.state();
        state.inodes[state.live[&(dir, name.to_owned())]]
            .data
            .clone()
    }

    /// Sửa tệp ngoài tầm kho két: đĩa hỏng, người khác chép đè.
    pub fn overwrite(&self, dir: Dir, name: &str, data: Vec<u8>) {
        let mut state = self.state();
        state.inodes.push(Inode {
            synced: data.clone(),
            data,
            lost: false,
        });
        let inode = state.inodes.len() - 1;
        state.live.insert((dir, name.to_owned()), inode);
        state.durable.insert((dir, name.to_owned()), inode);
    }

    /// Lật một bit ngay trong tệp, cả bản đã bền.
    pub fn flip(&self, dir: Dir, name: &str, at: usize) {
        let mut state = self.state();
        let inode = state.live[&(dir, name.to_owned())];
        let inode = &mut state.inodes[inode];
        inode.data[at] ^= 1;
        if let Some(byte) = inode.synced.get_mut(at) {
            *byte ^= 1;
        }
    }

    /// Đọc tệp này sẽ lỗi, dù mở được.
    pub fn spoil(&self, dir: Dir, name: &str) {
        let mut state = self.state();
        let inode = state.live[&(dir, name.to_owned())];
        state.unreadable.push(inode);
    }

    /// Mở tệp này sẽ lỗi, cho tới [`Self::unlock`].
    pub fn lock(&self, dir: Dir, name: &str) {
        self.state().locked.push((dir, name.to_owned()));
    }

    pub fn unlock(&self) {
        self.state().locked.clear();
    }

    pub fn delete(&self, dir: Dir, name: &str) {
        let mut state = self.state();
        state.live.remove(&(dir, name.to_owned()));
        state.durable.remove(&(dir, name.to_owned()));
    }

    /// Mọi byte từng được ghi, kể cả trong tệp đã xóa.
    pub fn ever_wrote(&self, needle: &[u8]) -> bool {
        let state = self.state();
        state
            .inodes
            .iter()
            .any(|inode| inode.data.windows(needle.len()).any(|part| part == needle))
    }

    fn step(&self) -> io::Result<(MutexGuard<'_, State>, Outcome)> {
        let mut state = self.state();
        if state.dead {
            return Err(failure());
        }
        let now = state.steps;
        state.steps += 1;
        match state.fault {
            Some((at, Fault::Stuck)) if at < now => Err(failure()),
            Some((at, fault)) if at == now => match fault {
                Fault::Crash => {
                    state.dead = true;
                    Err(failure())
                }
                Fault::Fails | Fault::Stuck => Err(failure()),
                Fault::LiesAboutFailing => Ok((state, Outcome::RunThenFail)),
                Fault::Full => {
                    state.full = true;
                    Ok((state, Outcome::Run))
                }
            },
            _ => Ok((state, Outcome::Run)),
        }
    }

    fn change(&self, changes: Vec<(Name, Option<usize>)>) -> io::Result<()> {
        let (mut state, outcome) = self.step()?;
        // Đổi tên bền một nửa để lại hai tên mà inode vẫn đếm một liên kết: xóa
        // một tên là thu hồi inode, tên kia chỉ còn vỏ.
        if let [(name, None)] = changes.as_slice()
            && let Some(inode) = state.live.get(name).copied()
            && state.live.values().filter(|at| **at == inode).count() > 1
        {
            state.inodes[inode] = Inode::default();
        }
        for (name, target) in &changes {
            let old = match target {
                Some(inode) => state.live.insert(name.clone(), *inode),
                None => state.live.remove(name),
            };
            // Không còn tên nào trỏ tới thì chỗ của nó được trả lại.
            if let Some(old) = old.filter(|old| {
                !state.live.values().any(|inode| inode == old)
                    && !changes.iter().any(|(_, target)| target == &Some(*old))
            }) {
                let len = state.inodes[old].data.len() as u64;
                state.free = state.free.map(|free| free + len);
            }
        }
        // Đích trước nguồn; mỗi thư mục một thay đổi riêng.
        for dir in [Dir::Objects, Dir::Incoming, Dir::Root] {
            let part: Vec<_> = changes
                .iter()
                .filter(|((at, _), _)| *at == dir)
                .cloned()
                .collect();
            if !part.is_empty() {
                state.pending.push(Pending(dir, part));
            }
        }
        finish(&outcome)
    }

    fn find(&self, dir: Dir, name: &str) -> io::Result<usize> {
        let state = self.state();
        if state.dead {
            return Err(failure());
        }
        state
            .live
            .get(&(dir, name.to_owned()))
            .copied()
            .ok_or_else(|| io::ErrorKind::NotFound.into())
    }
}

fn finish(outcome: &Outcome) -> io::Result<()> {
    match outcome {
        Outcome::Run => Ok(()),
        Outcome::RunThenFail => Err(failure()),
    }
}

impl Write for ModelWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let (mut state, outcome) = self.disk.step()?;
        if state.full {
            return Err(io::ErrorKind::StorageFull.into());
        }
        if let Some(free) = &mut state.free {
            *free = free
                .checked_sub(bytes.len() as u64)
                .ok_or(io::ErrorKind::StorageFull)?;
        }
        state.inodes[self.inode].data.extend_from_slice(bytes);
        finish(&outcome).map(|()| bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl ReadAt for ModelReader {
    fn len(&self) -> Result<u64, CryptoError> {
        Ok(self.disk.state().inodes[self.inode].data.len() as u64)
    }

    fn read_exact_at(&self, offset: u64, out: &mut [u8]) -> Result<(), CryptoError> {
        let mut state = self.disk.state();
        *state.read_bytes.entry(self.inode).or_default() += out.len() as u64;
        if state.unreadable.contains(&self.inode) {
            return Err(CryptoError::Io);
        }
        state.inodes[self.inode]
            .data
            .as_slice()
            .read_exact_at(offset, out)
    }
}

impl Disk for ModelDisk {
    type Writer = ModelWriter;
    type Reader = ModelReader;

    fn create(&self, dir: Dir, name: &str) -> io::Result<ModelWriter> {
        if self.find(dir, name).is_ok() {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        let inode = {
            let mut state = self.state();
            state.inodes.push(Inode::default());
            state.inodes.len() - 1
        };
        self.change(vec![((dir, name.to_owned()), Some(inode))])?;
        Ok(ModelWriter {
            disk: self.clone(),
            inode,
        })
    }

    fn append(&self, dir: Dir, name: &str) -> io::Result<(ModelWriter, u64)> {
        let inode = self.find(dir, name)?;
        let len = self.state().inodes[inode].data.len() as u64;
        let disk = self.clone();
        Ok((ModelWriter { disk, inode }, len))
    }

    fn sync(&self, file: &mut ModelWriter) -> io::Result<()> {
        let step = self.step();
        let (mut state, outcome) = match step {
            Ok(step) => step,
            Err(error) => {
                self.state().inodes[file.inode].lost = true;
                return Err(error);
            }
        };
        let corrupt = state.corrupt_rotation_stage
            && state.live.iter().any(|((dir, name), inode)| {
                *dir == Dir::Incoming
                    && name.starts_with('@')
                    && name.ends_with(".part")
                    && *inode == file.inode
            });
        if corrupt {
            state.corrupt_rotation_stage = false;
            state.rotation_corruption_fired = true;
        }
        let inode = &mut state.inodes[file.inode];
        if corrupt && let Some(last) = inode.data.last_mut() {
            *last ^= 1;
        }
        if !inode.lost {
            inode.synced = inode.data.clone();
        }
        finish(&outcome)
    }

    fn open(&self, dir: Dir, name: &str) -> io::Result<ModelReader> {
        if self.state().locked.contains(&(dir, name.to_owned())) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let inode = self.find(dir, name)?;
        let disk = self.clone();
        Ok(ModelReader { disk, inode })
    }

    fn rename(&self, from: (Dir, &str), to: (Dir, &str)) -> io::Result<()> {
        let inode = self.find(from.0, from.1)?;
        self.change(vec![
            ((from.0, from.1.to_owned()), None),
            ((to.0, to.1.to_owned()), Some(inode)),
        ])
    }

    fn remove(&self, dir: Dir, name: &str) -> io::Result<()> {
        self.find(dir, name)?;
        self.change(vec![((dir, name.to_owned()), None)])
    }

    fn list(&self, dir: Dir) -> io::Result<Vec<(String, u64)>> {
        let state = self.state();
        if state.dead {
            return Err(failure());
        }
        Ok(state
            .live
            .iter()
            .filter(|((at, _), _)| *at == dir)
            .map(|((_, name), inode)| (name.clone(), state.inodes[*inode].data.len() as u64))
            .collect())
    }

    fn sync_dir(&self, dir: Dir) -> io::Result<()> {
        let (mut state, outcome) = self.step()?;
        let pending = std::mem::take(&mut state.pending);
        for op in pending {
            if op.0 == dir {
                for (name, target) in op.1 {
                    match target {
                        Some(inode) => state.durable.insert(name, inode),
                        None => state.durable.remove(&name),
                    };
                }
            } else {
                state.pending.push(op);
            }
        }
        finish(&outcome)
    }

    fn available(&self) -> Option<u64> {
        self.state().free
    }

    fn lease(&self) -> Lease {
        self.1.clone()
    }
}

/// Keychain giả: sống qua lần cắt điện, nhưng lần ghi vào nó cũng có thể hỏng.
#[derive(Clone)]
pub struct ModelAnchors {
    pub saved: Arc<Mutex<Option<Vec<u8>>>>,
    /// Keychain từ chối ghi, ví dụ khi máy vừa khóa.
    pub refuse: Arc<AtomicBool>,
    pub refuse_read: Arc<AtomicBool>,
    disk: ModelDisk,
}

impl ModelAnchors {
    pub fn new(disk: &ModelDisk) -> Self {
        Self {
            saved: Arc::default(),
            refuse: Arc::default(),
            refuse_read: Arc::default(),
            disk: disk.clone(),
        }
    }

    pub fn on(&self, disk: &ModelDisk) -> Self {
        Self {
            saved: Arc::new(Mutex::new(self.saved.lock().unwrap().clone())),
            refuse: Arc::default(),
            refuse_read: Arc::default(),
            disk: disk.clone(),
        }
    }
}

impl AnchorStore for ModelAnchors {
    fn load(&self) -> Result<Option<Vec<u8>>, Error> {
        if self.refuse_read.load(Ordering::SeqCst) {
            return Err(Error::Io);
        }
        Ok(self.saved.lock().unwrap().clone())
    }

    fn compare_and_swap(&self, expected: Option<&[u8]>, replacement: &[u8]) -> Result<bool, Error> {
        let outcome = self.disk.step()?.1;
        if self.refuse.load(Ordering::SeqCst) {
            return Err(Error::Io);
        }
        let mut saved = self.saved.lock().unwrap();
        if saved.as_deref() != expected {
            return Ok(false);
        }
        *saved = Some(replacement.to_vec());
        finish(&outcome)?;
        Ok(true)
    }
}

pub const NOW: u64 = 1_800_000_000;
pub const PASSWORD: &str = "mật khẩu giả";

/// Một máy: khóa phần cứng, danh tính, khóa khôi phục.
pub struct Phone {
    pub identity: DeviceIdentity,
    pub wrap: DeviceWrapKey,
    pub recovery: RecoveryKey,
}

impl Phone {
    pub fn new(id: u8) -> Self {
        let id = DeviceId::new([id; 16]).unwrap();
        Self {
            identity: DeviceIdentity::generate(id).unwrap(),
            wrap: DeviceWrapKey::generate(id).unwrap(),
            recovery: RecoveryKey::generate().unwrap(),
        }
    }

    pub fn secrets(&self) -> Secrets<'_> {
        Secrets {
            password: PASSWORD,
            cost: PasswordCost::MINIMUM,
            recovery: &self.recovery,
            device: Some(&self.wrap),
        }
    }

    pub fn signing(&self) -> Signing<'_> {
        Signing {
            identity: &self.identity,
            now: NOW,
        }
    }

    pub fn keys(&self) -> Vec<DevicePublicKeys> {
        vec![self.identity.public().clone()]
    }

    pub fn create<D: Disk, A: AnchorStore>(
        &self,
        disk: D,
        anchors: A,
    ) -> Result<Store<D, A>, Error> {
        Store::create(disk, vault_id(), &self.secrets(), self.signing(), anchors)
    }

    pub fn open<D: Disk, A: AnchorStore>(
        &self,
        disk: D,
        anchors: A,
    ) -> Result<(Store<D, A>, Report), Error> {
        let locked = LockedVault::open(disk, &anchors, &self.keys())?;
        let key = locked.key_from_device(&self.wrap)?;
        locked.open_with(key, anchors, &self.keys())
    }
}

pub fn vault_id() -> ContainerId {
    ContainerId::new([9; 16]).unwrap()
}

/// Nội dung không lặp, khác nhau theo `tag`.
pub fn content(tag: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (i.wrapping_mul(31) ^ (i >> 8) ^ (i >> 16)) as u8 ^ tag)
        .collect()
}

pub fn new_file(len: usize, metadata: &[u8]) -> NewFile<'_> {
    NewFile {
        kind: ContentKind::Original,
        suite: ContentSuite::Aes256Gcm,
        chunk: ChunkSize::KiB64,
        content_len: len as u64,
        metadata,
    }
}

pub fn seal<D: Disk, A: AnchorStore>(
    store: &Store<D, A>,
    name: &str,
    content: &[u8],
) -> Result<SealedImport<D>, Error> {
    let mut import = store.start_import(&new_file(content.len(), name.as_bytes()))?;
    for part in content.chunks(50_000) {
        import.write(part)?;
    }
    import.seal()
}

pub fn import<D: Disk, A: AnchorStore>(
    store: &mut Store<D, A>,
    signing: Signing<'_>,
    files: &[(&str, &[u8])],
) -> Result<Vec<FileId>, Error> {
    let sealed = files
        .iter()
        .map(|(name, content)| seal(store, name, content))
        .collect::<Result<Vec<_>, _>>()?;
    let ids = sealed.iter().map(SealedImport::file).collect();
    store.commit_imports(sealed, signing)?;
    Ok(ids)
}

/// Tên → nội dung của mọi tệp, đọc thật từ đĩa.
pub fn contents<D: Disk, A: AnchorStore>(store: &Store<D, A>) -> BTreeMap<String, Vec<u8>> {
    store
        .files()
        .iter()
        .map(|entry| {
            let id = entry.file.file;
            store.check(&id).unwrap();
            let mut file = store.open(&id).unwrap();
            let mut content = vec![0; file.layout().content_len() as usize];
            assert_eq!(file.read_at(0, &mut content).unwrap(), content.len());
            let name = String::from_utf8(store.metadata(&id).unwrap().to_vec()).unwrap();
            (name, content)
        })
        .collect()
}

pub fn hex(file: &FileId) -> String {
    file.as_bytes().iter().map(|b| format!("{b:02x}")).collect()
}
