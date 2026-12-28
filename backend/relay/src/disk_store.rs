//! Opaque durable part storage, without authorization or an HTTP route.
//! Caller owns the DB reservation/fence and the authorized cleanup decision.
//! One dedicated Unix directory, writable only by the service account. The
//! owner lock forbids independent instances; no FD escapes this adapter.
use std::fmt;
use std::fs::{self, DirBuilder, File, Metadata, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use duovault_domain::ids::{AccountId, VaultTransferId};
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// IDs locate bytes; never prove authorization. No path or user filename.
#[derive(Clone, Copy)]
pub struct PartKey {
    pub account: AccountId,
    pub transfer: VaultTransferId,
    part: Uuid,
}
impl PartKey {
    #[must_use]
    pub fn from_ids(account: AccountId, transfer: VaultTransferId, part: Uuid) -> Option<Self> {
        (!part.is_nil()).then_some(Self {
            account,
            transfer,
            part,
        })
    }
}
impl fmt::Debug for PartKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PartKey(..)")
    }
}

/// Hard operational safety bound for this adapter. A future route may impose
/// a smaller approved chunk, never a larger one. Not an admission/egress cap.
pub const MAX_PART_BYTES: u64 = duovault_domain::cto_policy::RELAY_STORE_FORWARD_CHUNK_BYTES;

/// Metadata bound by the caller's pending journal, not a manifest proof.
#[derive(Clone, Copy)]
pub struct PartMetadata {
    pub len: u64,
    pub sha256: [u8; 32],
}
impl fmt::Debug for PartMetadata {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PartMetadata(..)")
    }
}

/// Static errors only: no paths, IDs or payloads in Debug/Display.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiskError {
    Unavailable,
    InvalidNamespace,
    Conflict,
    NotFound,
    InvalidRange,
}
impl fmt::Display for DiskError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("opaque storage operation failed")
    }
}
impl std::error::Error for DiskError {}
impl From<io::Error> for DiskError {
    fn from(_: io::Error) -> Self {
        Self::Unavailable
    }
}

/// No exposed file handle and no concurrent access to the adapter. A service
/// must run blocking IO off its async executor, with bounded buffers and live
/// DB/PoP authorization. These primitives do not meter, grant access, or mint
/// `VerifiedRelayStoredAssertion`/cleanup assertions.
pub trait OpaquePartStore {
    /// Publish only a fully reserved body; exact immutable bytes only.
    /// # Errors
    /// Invalid metadata, conflict, unavailable disk or unsafe namespace.
    fn publish(
        &mut self,
        key: PartKey,
        meta: PartMetadata,
        reserved: &[u8],
    ) -> Result<(), DiskError>;
    /// Reconcile an authorized journal only if final publication exists.
    /// A stage-only inode may have experienced a failed fsync: discard and
    /// upload again, never trust a second sync on a new FD.
    /// # Errors
    /// Missing/incomplete/conflicting bytes or unavailable disk.
    fn recover(&mut self, key: PartKey, meta: PartMetadata) -> Result<(), DiskError>;
    /// Discard an incomplete uncommitted part after the caller fences its
    /// prior reservation. No meter refund; never delete a published part.
    /// # Errors
    /// Published bytes, unsafe namespace or unavailable disk.
    fn discard_partial(&mut self, key: PartKey) -> Result<(), DiskError>;
    /// Read a caller-reserved bounded range of one immutable committed part.
    /// # Errors
    /// Out of bounds, integrity mismatch or unavailable disk.
    fn read_range(
        &mut self,
        key: PartKey,
        meta: PartMetadata,
        offset: u64,
        out: &mut [u8],
    ) -> Result<(), DiskError>;
    /// Delete only this account/transfer namespace and confirm durable absence.
    /// No secure-erasure claim. Caller must first deny/drain work and own fence.
    /// # Errors
    /// Unsafe namespace, deletion or directory sync failure.
    fn erase_session(
        &mut self,
        account: AccountId,
        transfer: VaultTransferId,
    ) -> Result<(), DiskError>;
}

pub struct DiskPartStore {
    root: PathBuf,
    // Dropping the owner file releases the OS lock, including process exit.
    _owner: File,
}
impl fmt::Debug for DiskPartStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DiskPartStore(..)")
    }
}

fn stat(path: &Path) -> Result<Option<Metadata>, DiskError> {
    match fs::symlink_metadata(path) {
        Ok(m) => Ok(Some(m)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(DiskError::Unavailable),
    }
}
fn private_dir(m: &Metadata) -> bool {
    m.is_dir() && m.permissions().mode() & 0o777 == 0o700
}
fn private_file(m: &Metadata) -> bool {
    m.is_file() && m.permissions().mode() & 0o777 == 0o600
}
fn sync_dir(path: &Path) -> Result<(), DiskError> {
    File::open(path)?.sync_all().map_err(Into::into)
}
fn ensure_private_dir(path: &Path) -> Result<(), DiskError> {
    match stat(path)? {
        Some(m) if private_dir(&m) => sync_dir(path.parent().ok_or(DiskError::InvalidNamespace)?),
        Some(_) => Err(DiskError::InvalidNamespace),
        None => {
            // Caller supplies trusted parent. No request-derived path or symlink.
            DirBuilder::new().mode(0o700).create(path)?;
            sync_dir(path.parent().ok_or(DiskError::InvalidNamespace)?)?;
            Ok(())
        }
    }
}
fn same_inode(a: &Metadata, b: &Metadata) -> bool {
    a.dev() == b.dev() && a.ino() == b.ino()
}
fn open_part(path: &Path) -> Result<File, DiskError> {
    let before = stat(path)?.ok_or(DiskError::NotFound)?;
    if !private_file(&before) || !(1..=2).contains(&before.nlink()) {
        return Err(DiskError::InvalidNamespace);
    }
    let file = File::open(path)?;
    let after = file.metadata()?;
    if !private_file(&after) || !same_inode(&before, &after) {
        return Err(DiskError::InvalidNamespace);
    }
    Ok(file)
}
fn verify(file: &mut File, meta: PartMetadata) -> Result<(), DiskError> {
    if meta.len == 0 || meta.len > MAX_PART_BYTES || file.metadata()?.len() != meta.len {
        return Err(DiskError::Conflict);
    }
    file.seek(SeekFrom::Start(0))?;
    let mut sha = Sha256::new();
    let mut buf = [0u8; 16 * 1024];
    let mut remaining = meta.len;
    while remaining > 0 {
        let count =
            usize::try_from(remaining.min(buf.len() as u64)).map_err(|_| DiskError::Conflict)?;
        file.read_exact(&mut buf[..count])?;
        sha.update(&buf[..count]);
        remaining -= count as u64;
    }
    if <[u8; 32]>::from(sha.finalize()) != meta.sha256 {
        return Err(DiskError::Conflict);
    }
    Ok(())
}
/// Local filesystem observation. Neither a reservation nor a policy cap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapacityObservation {
    pub available_bytes: u64,
    pub available_inodes: u64,
}

/// Conservative admission precheck, to run while the caller owns the SQL
/// global budget lock and the disk owner. Counting the whole outstanding
/// allocation again against current free bytes can refuse early, but never
/// makes an already-written byte available to another reservation. No default
/// capacity or fallback for unknown space, checked arithmetic throughout.
#[must_use]
pub fn can_reserve_capacity(
    observation: CapacityObservation,
    outstanding_bytes: u64,
    allocation_bytes: u64,
    configured_limit_bytes: u64,
    pg_margin_bytes: u64,
    outstanding_inodes: u64,
    allocation_inodes: u64,
) -> bool {
    if allocation_bytes == 0
        || configured_limit_bytes == 0
        || pg_margin_bytes == 0
        || allocation_inodes == 0
        || observation.available_bytes == 0
        || observation.available_inodes == 0
    {
        return false;
    }
    let Some(total) = outstanding_bytes.checked_add(allocation_bytes) else {
        return false;
    };
    let Some(required_free) = total.checked_add(pg_margin_bytes) else {
        return false;
    };
    let Some(required_inodes) = outstanding_inodes.checked_add(allocation_inodes) else {
        return false;
    };
    total <= configured_limit_bytes
        && required_free <= observation.available_bytes
        && required_inodes <= observation.available_inodes
}

impl DiskPartStore {
    /// `root` must be on a service-owned local filesystem. Parent components
    /// must not be writable by untrusted principals; the service account and
    /// its own processes are in the trusted boundary, not a sandbox boundary.
    /// # Errors
    /// Unsafe permissions, exclusive owner already present, or IO failure.
    pub fn open(root: &Path) -> Result<Self, DiskError> {
        if !root.is_absolute() {
            return Err(DiskError::InvalidNamespace);
        }
        ensure_private_dir(root)?;
        let root = root.canonicalize()?;
        let path = root.join(".owner");
        if stat(&path)?.is_some_and(|m| !private_file(&m) || m.nlink() != 1) {
            return Err(DiskError::InvalidNamespace);
        }
        let owner = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(&path)?;
        let m = owner.metadata()?;
        if !private_file(&m)
            || m.nlink() != 1
            || !stat(&path)?.is_some_and(|current| same_inode(&m, &current))
        {
            return Err(DiskError::InvalidNamespace);
        }
        owner.try_lock().map_err(|_| DiskError::Unavailable)?;
        sync_dir(&root)?;
        Ok(Self {
            root,
            _owner: owner,
        })
    }
    /// Read actual service filesystem capacity from the already-held owner
    /// descriptor rather than following another path. A failure is fatal
    /// to new admission; this snapshot alone never grants a reservation.
    /// # Errors
    /// Unavailable/invalid filesystem observation or overflow.
    pub fn observe_capacity(&self) -> Result<CapacityObservation, DiskError> {
        let stats = rustix::fs::fstatvfs(&self._owner).map_err(|_| DiskError::Unavailable)?;
        let available_bytes = stats
            .f_bavail
            .checked_mul(stats.f_frsize)
            .ok_or(DiskError::Unavailable)?;
        if stats.f_frsize == 0 {
            return Err(DiskError::Unavailable);
        }
        Ok(CapacityObservation {
            available_bytes,
            available_inodes: stats.f_favail,
        })
    }
    fn session(&self, account: AccountId, transfer: VaultTransferId) -> PathBuf {
        self.root.join(format!(
            "{}-{}",
            account.as_uuid().simple(),
            transfer.as_uuid().simple()
        ))
    }
    fn paths(&self, key: PartKey) -> (PathBuf, PathBuf, PathBuf) {
        let dir = self.session(key.account, key.transfer);
        let stage = dir.join(format!("{}.pending", key.part.simple()));
        let final_path = dir.join(format!("{}.part", key.part.simple()));
        (dir, stage, final_path)
    }
    fn checked_dir(dir: &Path) -> Result<(), DiskError> {
        match stat(dir)? {
            Some(m) if private_dir(&m) => Ok(()),
            Some(_) => Err(DiskError::InvalidNamespace),
            None => Err(DiskError::NotFound),
        }
    }
    fn recover_published(
        dir: &Path,
        stage: &Path,
        final_path: &Path,
        meta: PartMetadata,
    ) -> Result<(), DiskError> {
        if meta.len == 0 || meta.len > MAX_PART_BYTES {
            return Err(DiskError::Conflict);
        }
        let Some(final_meta) = stat(final_path)? else {
            // No link proves the only writer successfully fsynced the inode.
            // A prior EIO can leave correct bytes in page cache; another sync
            // on a new FD may return success without repairing those bytes.
            return if stat(stage)?.is_some() {
                Err(DiskError::Conflict)
            } else {
                Err(DiskError::NotFound)
            };
        };
        let mut file = open_part(final_path)?;
        let partial = stat(stage)?;
        match partial.as_ref() {
            Some(m)
                if !private_file(m) || !same_inode(m, &final_meta) || final_meta.nlink() != 2 =>
            {
                return Err(DiskError::InvalidNamespace);
            }
            None if final_meta.nlink() != 1 => return Err(DiskError::InvalidNamespace),
            _ => {}
        }
        // Publication can only follow successful sync on the original writer
        // FD, closed before link. Never rely on re-sync as proof of data.
        verify(&mut file, meta)?;
        drop(file);
        sync_dir(dir)?;
        if partial.is_some() {
            fs::remove_file(stage)?;
            sync_dir(dir)?;
        }
        Ok(())
    }

    fn publish_with_io(
        &mut self,
        key: PartKey,
        meta: PartMetadata,
        reserved: &[u8],
        sync_stage: impl FnOnce(&File) -> io::Result<()>,
        unlink_failed_stage: impl FnOnce(&Path) -> io::Result<()>,
    ) -> Result<(), DiskError> {
        if meta.len == 0
            || meta.len > MAX_PART_BYTES
            || u64::try_from(reserved.len()).ok() != Some(meta.len)
            || <[u8; 32]>::from(Sha256::digest(reserved)) != meta.sha256
        {
            return Err(DiskError::Conflict);
        }
        let (dir, stage, final_path) = self.paths(key);
        ensure_private_dir(&dir)?;
        if stat(&final_path)?.is_some() {
            return Self::recover_published(&dir, &stage, &final_path, meta);
        }
        if stat(&stage)?.is_some() {
            return Err(DiskError::Conflict);
        }
        let mut writer = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&stage)?;
        // Crucially, publish can never link an inode whose write or original
        // fsync failed. Best-effort unlink; if crash/deletion fails, stage-only
        // recovery refuses regardless of hash or a later successful fsync.
        if writer
            .write_all(reserved)
            .and_then(|()| sync_stage(&writer))
            .is_err()
        {
            drop(writer);
            if unlink_failed_stage(&stage).is_ok() {
                let _ = sync_dir(&dir);
            }
            return Err(DiskError::Unavailable);
        }
        drop(writer);
        let mut file = open_part(&stage)?;
        if file.metadata()?.nlink() != 1 {
            return Err(DiskError::InvalidNamespace);
        }
        verify(&mut file, meta)?;
        drop(file);
        sync_dir(&dir)?;
        // Same-directory atomic no-clobber publication; original FD is synced
        // and closed, so a present final link is the durable-byte evidence.
        fs::hard_link(&stage, &final_path)?;
        sync_dir(&dir)?;
        fs::remove_file(&stage)?;
        sync_dir(&dir)
    }
}
impl DiskPartStore {
    fn erase_with_io(
        &mut self,
        account: AccountId,
        transfer: VaultTransferId,
        mut unlink: impl FnMut(&Path) -> io::Result<()>,
    ) -> Result<(), DiskError> {
        let dir = self.session(account, transfer);
        match stat(&dir)? {
            None => return sync_dir(&self.root),
            Some(m) if private_dir(&m) => {}
            Some(_) => return Err(DiskError::InvalidNamespace),
        }
        // Check the entire namespace before removing anything. No recursive
        // removal and no silently skipping unexpected entries or symlinks.
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_str().ok_or(DiskError::InvalidNamespace)?;
            let (id, suffix) = name.split_once('.').ok_or(DiskError::InvalidNamespace)?;
            if id.len() != 32
                || !matches!(suffix, "part" | "pending")
                || Uuid::parse_str(id)
                    .ok()
                    .is_none_or(|u| u.is_nil() || u.simple().to_string() != id)
            {
                return Err(DiskError::InvalidNamespace);
            }
            let m = stat(&entry.path())?.ok_or(DiskError::InvalidNamespace)?;
            if !private_file(&m) || !(1..=2).contains(&m.nlink()) {
                return Err(DiskError::InvalidNamespace);
            }
            if m.nlink() == 2 {
                let other = dir.join(format!(
                    "{id}.{}",
                    if suffix == "part" { "pending" } else { "part" }
                ));
                if !stat(&other)?
                    .is_some_and(|other| private_file(&other) && same_inode(&m, &other))
                {
                    return Err(DiskError::InvalidNamespace);
                }
            }
        }
        // No reader or writer handle survives these synchronous methods.
        for entry in fs::read_dir(&dir)? {
            unlink(&entry?.path())?;
        }
        sync_dir(&dir)?;
        fs::remove_dir(&dir)?;
        sync_dir(&self.root)?;
        if stat(&dir)?.is_some() {
            return Err(DiskError::Unavailable);
        }
        Ok(())
    }
}

impl OpaquePartStore for DiskPartStore {
    fn publish(
        &mut self,
        key: PartKey,
        meta: PartMetadata,
        reserved: &[u8],
    ) -> Result<(), DiskError> {
        self.publish_with_io(key, meta, reserved, File::sync_all, |path| {
            fs::remove_file(path)
        })
    }
    fn recover(&mut self, key: PartKey, meta: PartMetadata) -> Result<(), DiskError> {
        if meta.len == 0 || meta.len > MAX_PART_BYTES {
            return Err(DiskError::Conflict);
        }
        let (dir, stage, final_path) = self.paths(key);
        Self::checked_dir(&dir)?;
        Self::recover_published(&dir, &stage, &final_path, meta)
    }
    fn discard_partial(&mut self, key: PartKey) -> Result<(), DiskError> {
        let (dir, stage, final_path) = self.paths(key);
        match stat(&dir)? {
            None => return sync_dir(&self.root),
            Some(m) if private_dir(&m) => {}
            Some(_) => return Err(DiskError::InvalidNamespace),
        }
        if stat(&final_path)?.is_some() {
            return Err(DiskError::Conflict);
        }
        if let Some(m) = stat(&stage)? {
            if !private_file(&m) || m.nlink() != 1 {
                return Err(DiskError::InvalidNamespace);
            }
            fs::remove_file(stage)?;
        }
        sync_dir(&dir)
    }
    fn read_range(
        &mut self,
        key: PartKey,
        meta: PartMetadata,
        offset: u64,
        out: &mut [u8],
    ) -> Result<(), DiskError> {
        let len = u64::try_from(out.len()).map_err(|_| DiskError::InvalidRange)?;
        if len == 0
            || meta.len > MAX_PART_BYTES
            || offset.checked_add(len).is_none_or(|end| end > meta.len)
        {
            return Err(DiskError::InvalidRange);
        }
        let (dir, _, final_path) = self.paths(key);
        Self::checked_dir(&dir)?;
        let mut file = open_part(&final_path)?;
        // A crash between publish and cleaning staging requires recover first.
        if file.metadata()?.nlink() != 1 {
            return Err(DiskError::Conflict);
        }
        verify(&mut file, meta)?;
        file.seek(SeekFrom::Start(offset))?;
        file.read_exact(out)?;
        Ok(())
    }
    fn erase_session(
        &mut self,
        account: AccountId,
        transfer: VaultTransferId,
    ) -> Result<(), DiskError> {
        self.erase_with_io(account, transfer, |p| fs::remove_file(p))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    struct FakeRoot(PathBuf);
    impl FakeRoot {
        fn new() -> Self {
            Self(std::env::temp_dir().join(format!("dot-relay-test-{}", Uuid::new_v4())))
        }
    }
    impl Drop for FakeRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn key() -> PartKey {
        PartKey::from_ids(AccountId::new(), VaultTransferId::new(), Uuid::new_v4()).unwrap()
    }
    fn meta(bytes: &[u8]) -> PartMetadata {
        PartMetadata {
            len: bytes.len() as u64,
            sha256: Sha256::digest(bytes).into(),
        }
    }
    fn raw_stage(store: &DiskPartStore, key: PartKey, bytes: &[u8]) {
        let (dir, stage, _) = store.paths(key);
        ensure_private_dir(&dir).unwrap();
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(stage)
            .unwrap();
        file.write_all(bytes).unwrap();
        file.sync_all().unwrap();
        drop(file);
        sync_dir(&dir).unwrap();
    }

    // Actual child process shares only a fake temp root and fixed synthetic
    // bytes. Parent kills this child at a deterministic filesystem boundary.
    const CHILD_TASK: &str = "DUETVAULT_RELAY_DISK_TEST_CHILD";
    const CHILD_ROOT: &str = "DUETVAULT_RELAY_DISK_TEST_ROOT";
    const CHILD_BYTES: &[u8] = b"synthetic child ciphertext";

    fn child_key() -> PartKey {
        PartKey::from_ids(
            AccountId::from_uuid(Uuid::from_u128(11)).unwrap(),
            VaultTransferId::from_uuid(Uuid::from_u128(12)).unwrap(),
            Uuid::from_u128(13),
        )
        .unwrap()
    }

    #[test]
    #[ignore = "spawned by process_kill_reopens_owner_and_recovers_part"]
    fn child_at_part_boundary() {
        let mode = std::env::var(CHILD_TASK).unwrap();
        let root = PathBuf::from(std::env::var(CHILD_ROOT).unwrap());
        assert_eq!(root.parent(), Some(std::env::temp_dir().as_path()));
        assert!(
            root.file_name()
                .and_then(|name| name.to_str())
                .and_then(|name| name.strip_prefix("dot-relay-test-"))
                .is_some_and(|id| Uuid::parse_str(id).is_ok())
        );
        let store = DiskPartStore::open(&root).unwrap();
        let key = child_key();
        if mode == "partial" {
            raw_stage(&store, key, &CHILD_BYTES[..7]);
        } else if mode == "synced_unlinked" {
            raw_stage(&store, key, CHILD_BYTES);
        } else {
            assert_eq!(mode, "linked");
            raw_stage(&store, key, CHILD_BYTES);
            let (dir, stage, final_path) = store.paths(key);
            fs::hard_link(stage, final_path).unwrap();
            sync_dir(&dir).unwrap();
        }
        fs::write(root.join("child-ready"), b"ready").unwrap();
        // Never relinquish the owner lock voluntarily. This is a true kill.
        loop {
            std::thread::park_timeout(std::time::Duration::from_secs(1));
        }
    }

    struct KillChild(std::process::Child);
    impl Drop for KillChild {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[test]
    fn process_kill_reopens_owner_and_recovers_part() {
        use std::{
            process::{Command, Stdio},
            time::{Duration, Instant},
        };
        for mode in ["partial", "synced_unlinked", "linked"] {
            let root = FakeRoot::new();
            let mut child = KillChild(
                Command::new(std::env::current_exe().unwrap())
                    .args([
                        "--exact",
                        "disk_store::tests::child_at_part_boundary",
                        "--ignored",
                        "--nocapture",
                    ])
                    .env(CHILD_TASK, mode)
                    .env(CHILD_ROOT, &root.0)
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .unwrap(),
            );
            let until = Instant::now() + Duration::from_secs(5);
            while !root.0.join("child-ready").is_file() {
                assert!(
                    child.0.try_wait().unwrap().is_none(),
                    "fixture child exited early"
                );
                assert!(
                    Instant::now() < until,
                    "fixture child did not reach boundary"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
            assert_eq!(
                DiskPartStore::open(&root.0).unwrap_err(),
                DiskError::Unavailable
            );
            child.0.kill().unwrap();
            assert!(!child.0.wait().unwrap().success());
            let key = child_key();
            let mut reopened = DiskPartStore::open(&root.0).unwrap();
            if mode != "linked" {
                assert_eq!(
                    reopened.recover(key, meta(CHILD_BYTES)),
                    Err(DiskError::Conflict)
                );
                reopened.discard_partial(key).unwrap();
                reopened
                    .publish(key, meta(CHILD_BYTES), CHILD_BYTES)
                    .unwrap();
            } else {
                reopened.recover(key, meta(CHILD_BYTES)).unwrap();
            }
            let mut out = vec![0; CHILD_BYTES.len()];
            reopened
                .read_range(key, meta(CHILD_BYTES), 0, &mut out)
                .unwrap();
            assert_eq!(out, CHILD_BYTES);
            reopened.erase_session(key.account, key.transfer).unwrap();
        }
    }

    #[test]
    fn failed_unlink_after_real_partial_erase_is_not_success_and_retry_confirms_absence() {
        let root = FakeRoot::new();
        let mut store = DiskPartStore::open(&root.0).unwrap();
        let first = key();
        let second = PartKey::from_ids(first.account, first.transfer, Uuid::new_v4()).unwrap();
        store
            .publish(first, meta(b"first synthetic"), b"first synthetic")
            .unwrap();
        store
            .publish(second, meta(b"second synthetic"), b"second synthetic")
            .unwrap();
        let mut removed = 0;
        let result = store.erase_with_io(first.account, first.transfer, |p| {
            if removed == 0 {
                fs::remove_file(p)?;
                removed += 1;
                Ok(())
            } else {
                Err(io::Error::other("injected unlink failure"))
            }
        });
        assert_eq!(result, Err(DiskError::Unavailable));
        assert_eq!(removed, 1);
        assert_eq!(
            fs::read_dir(store.session(first.account, first.transfer))
                .unwrap()
                .count(),
            1
        );
        drop(store);
        let mut reopened = DiskPartStore::open(&root.0).unwrap();
        reopened
            .erase_session(first.account, first.transfer)
            .unwrap();
        assert!(
            stat(&reopened.session(first.account, first.transfer))
                .unwrap()
                .is_none()
        );
        reopened
            .erase_session(first.account, first.transfer)
            .unwrap();
    }

    #[test]
    fn capacity_probe_reads_actual_owned_filesystem_and_checked_bounds() {
        let root = FakeRoot::new();
        let store = DiskPartStore::open(&root.0).unwrap();
        let observed = store.observe_capacity().unwrap();
        assert!(observed.available_bytes > 0);
        assert!(observed.available_inodes > 0);
        let exact = CapacityObservation {
            available_bytes: 110,
            available_inodes: 10,
        };
        assert!(can_reserve_capacity(exact, 60, 40, 100, 10, 6, 4));
        assert!(!can_reserve_capacity(exact, 60, 41, 101, 10, 6, 4));
        assert!(!can_reserve_capacity(exact, 60, 40, 99, 10, 6, 4));
        assert!(!can_reserve_capacity(exact, 60, 40, 100, 10, 6, 5));
        assert!(!can_reserve_capacity(exact, u64::MAX, 1, u64::MAX, 1, 0, 1));
        assert!(!can_reserve_capacity(exact, 0, 1, 100, 0, 0, 1));
        assert!(!can_reserve_capacity(exact, 0, 1, 100, 1, u64::MAX, 1));
    }
    #[test]
    fn exclusive_owner_reopen_and_immutable_range() {
        let root = FakeRoot::new();
        let key = key();
        let data = b"synthetic opaque bytes";
        let mut store = DiskPartStore::open(&root.0).unwrap();
        assert_eq!(
            DiskPartStore::open(&root.0).unwrap_err(),
            DiskError::Unavailable
        );
        store.publish(key, meta(data), data).unwrap();
        store.publish(key, meta(data), data).unwrap();
        assert_eq!(
            store.publish(key, meta(b"different"), b"different"),
            Err(DiskError::Conflict)
        );
        drop(store);
        let mut reopened = DiskPartStore::open(&root.0).unwrap();
        reopened.recover(key, meta(data)).unwrap();
        let mut buf = [0; 6];
        reopened.read_range(key, meta(data), 10, &mut buf).unwrap();
        assert_eq!(&buf, &data[10..16]);
        assert_eq!(
            reopened.read_range(key, meta(data), data.len() as u64 - 1, &mut buf),
            Err(DiskError::InvalidRange)
        );
        assert_eq!(
            reopened.read_range(key, meta(data), u64::MAX, &mut buf),
            Err(DiskError::InvalidRange)
        );
        assert_eq!(reopened.discard_partial(key), Err(DiskError::Conflict));
    }
    #[test]
    fn recover_staging_and_after_link_before_cleanup() {
        let root = FakeRoot::new();
        let key = key();
        let data = b"synthetic ciphertext";
        let store = DiskPartStore::open(&root.0).unwrap();
        raw_stage(&store, key, data);
        let (dir, stage, final_path) = store.paths(key);
        fs::hard_link(&stage, &final_path).unwrap();
        sync_dir(&dir).unwrap();
        drop(store);
        let mut reopened = DiskPartStore::open(&root.0).unwrap();
        let mut buf = [0; 4];
        assert_eq!(
            reopened.read_range(key, meta(data), 0, &mut buf),
            Err(DiskError::Conflict)
        );
        reopened.recover(key, meta(data)).unwrap();
        assert!(!stage.exists());
        reopened.read_range(key, meta(data), 0, &mut buf).unwrap();
        assert_eq!(&buf, &data[..4]);
        let second = PartKey::from_ids(key.account, key.transfer, Uuid::new_v4()).unwrap();
        raw_stage(&reopened, second, data);
        drop(reopened);
        let mut reopened = DiskPartStore::open(&root.0).unwrap();
        assert_eq!(
            reopened.recover(second, meta(data)),
            Err(DiskError::Conflict)
        );
        reopened.discard_partial(second).unwrap();
        reopened.publish(second, meta(data), data).unwrap();
        reopened
            .read_range(second, meta(data), 0, &mut buf)
            .unwrap();
        assert_eq!(&buf, &data[..4]);
    }
    #[test]
    fn failed_original_sync_cannot_be_rescued_by_cached_hash_or_later_sync() {
        let root = FakeRoot::new();
        let key = key();
        let data = b"synthetic ciphertext";
        let mut store = DiskPartStore::open(&root.0).unwrap();
        // Simulate EIO and failed unlink (or process death between them).
        assert_eq!(
            store.publish_with_io(
                key,
                meta(data),
                data,
                |_| Err(io::Error::from_raw_os_error(5)),
                |_| Err(io::Error::from_raw_os_error(5))
            ),
            Err(DiskError::Unavailable)
        );
        let (_, stage, final_path) = store.paths(key);
        assert!(!final_path.exists());
        assert_eq!(fs::read(&stage).unwrap(), data);
        // Model the Linux failure mode: the new FD sync says OK and the
        // cached bytes hash correctly, but prior sync failure is irreversible.
        // The adapter must never accept this stage-only inode even then.
        File::open(&stage).unwrap().sync_all().unwrap();
        drop(store);
        let mut reopened = DiskPartStore::open(&root.0).unwrap();
        assert_eq!(reopened.recover(key, meta(data)), Err(DiskError::Conflict));
        assert!(!final_path.exists());
        reopened.discard_partial(key).unwrap();
        reopened.publish(key, meta(data), data).unwrap();
        assert!(final_path.exists());
        // Also confirm successful best-effort cleanup on the failed sync.
        let other = PartKey::from_ids(key.account, key.transfer, Uuid::new_v4()).unwrap();
        assert_eq!(
            reopened.publish_with_io(
                other,
                meta(data),
                data,
                |_| Err(io::Error::from_raw_os_error(5)),
                |p| fs::remove_file(p)
            ),
            Err(DiskError::Unavailable)
        );
        let (_, stage, final_path) = reopened.paths(other);
        assert!(!stage.exists() && !final_path.exists());
        assert_eq!(
            reopened.recover(other, meta(data)),
            Err(DiskError::NotFound)
        );
    }
    #[test]
    fn part_adapter_enforces_one_mib_bound() {
        let root = FakeRoot::new();
        let key = key();
        let mut store = DiskPartStore::open(&root.0).unwrap();
        let bytes = vec![7u8; MAX_PART_BYTES as usize];
        store.publish(key, meta(&bytes), &bytes).unwrap();
        let oversized = PartMetadata {
            len: MAX_PART_BYTES + 1,
            sha256: [1; 32],
        };
        assert_eq!(
            store.publish(key, oversized, &bytes),
            Err(DiskError::Conflict)
        );
        assert_eq!(store.recover(key, oversized), Err(DiskError::Conflict));
        assert_eq!(
            store.read_range(key, oversized, 0, &mut [0; 1]),
            Err(DiskError::InvalidRange)
        );
    }
    #[test]
    fn interrupted_part_requires_discard_and_other_account_is_untouched() {
        let root = FakeRoot::new();
        let key = key();
        let other = PartKey::from_ids(AccountId::new(), key.transfer, key.part).unwrap();
        let data = b"synthetic ciphertext";
        let mut store = DiskPartStore::open(&root.0).unwrap();
        raw_stage(&store, key, &data[..4]);
        store.publish(other, meta(data), data).unwrap();
        drop(store);
        let mut reopened = DiskPartStore::open(&root.0).unwrap();
        assert_eq!(reopened.recover(key, meta(data)), Err(DiskError::Conflict));
        assert_eq!(
            reopened.publish(key, meta(data), data),
            Err(DiskError::Conflict)
        );
        reopened.discard_partial(key).unwrap();
        reopened.discard_partial(key).unwrap();
        reopened.publish(key, meta(data), data).unwrap();
        reopened.erase_session(key.account, key.transfer).unwrap();
        reopened.erase_session(key.account, key.transfer).unwrap();
        let mut buf = [0; 4];
        assert_eq!(
            reopened.read_range(key, meta(data), 0, &mut buf),
            Err(DiskError::NotFound)
        );
        reopened.read_range(other, meta(data), 0, &mut buf).unwrap();
        assert_eq!(&buf, &data[..4]);
    }
    #[test]
    fn unexpected_symlink_blocks_delete_and_corruption_blocks_read() {
        let root = FakeRoot::new();
        let key = key();
        let data = b"synthetic ciphertext";
        let mut store = DiskPartStore::open(&root.0).unwrap();
        store.publish(key, meta(data), data).unwrap();
        let (dir, _, final_path) = store.paths(key);
        let external = root.0.join("untouched");
        fs::write(&external, b"sentinel").unwrap();
        let strange = dir.join(format!("{}.part", Uuid::new_v4().simple()));
        symlink(&external, &strange).unwrap();
        assert_eq!(
            store.erase_session(key.account, key.transfer),
            Err(DiskError::InvalidNamespace)
        );
        assert_eq!(fs::read(&external).unwrap(), b"sentinel");
        assert_eq!(fs::read(&final_path).unwrap(), data);
        fs::remove_file(strange).unwrap();
        fs::write(&final_path, vec![42; data.len()]).unwrap();
        let mut buf = [0; 4];
        assert_eq!(
            store.read_range(key, meta(data), 0, &mut buf),
            Err(DiskError::Conflict)
        );
        store.erase_session(key.account, key.transfer).unwrap();
        assert_eq!(fs::read(external).unwrap(), b"sentinel");
    }
}
