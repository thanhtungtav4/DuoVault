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
pub const MAX_PART_BYTES: u64 = 1024 * 1024;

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
            fs::remove_file(entry?.path())?;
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
