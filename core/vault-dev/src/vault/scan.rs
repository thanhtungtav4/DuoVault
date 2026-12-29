use std::collections::{BTreeSet, HashMap, VecDeque};

use super::{
    Anchors, ContentKind, CryptoError, DevDisk, DevVault, FileId, Metadata, Open, Store,
    StoreError, VaultError,
};

/// Mỗi ảnh tính một lần, kể cả khi cả hai tệp đều có vấn đề.
/// Đã xong khi checked + unavailable == total. Số lành = checked - damaged - missing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, uniffi::Record)]
pub struct ScanProgress {
    pub total: u64,
    pub checked: u64,
    pub damaged: u64,
    pub missing: u64,
    pub unavailable: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Health {
    Healthy,
    Damaged,
    Missing,
    Unavailable,
}

impl Health {
    fn classify(result: Result<(), StoreError>, missing: bool) -> Self {
        match result {
            Ok(()) => Self::Healthy,
            Err(StoreError::Damaged) if missing => Self::Missing,
            Err(
                StoreError::Damaged
                | StoreError::Crypto(
                    CryptoError::Authentication
                    | CryptoError::ContextMismatch
                    | CryptoError::Malformed
                    | CryptoError::LengthMismatch
                    | CryptoError::LimitExceeded
                    | CryptoError::UnsupportedSuite
                    | CryptoError::UnsupportedVersion,
                ),
            ) => Self::Damaged,
            // Không suy ra hỏng từ lỗi I/O, kể cả lỗi ở giữa tệp.
            Err(_) => Self::Unavailable,
        }
    }
}

/// Chỉ giữ ID và kết quả trong Open. Đọc liên kết ảnh nhỏ từng cái, không
/// giải mã hết siêu dữ liệu hay giữ một trình đọc qua hai lần gọi.
#[derive(Default)]
pub(super) struct Scan {
    thumbnails: VecDeque<FileId>,
    pending: BTreeSet<FileId>,
    done: HashMap<FileId, Health>,
    damaged: u64,
    missing: u64,
    unavailable: u64,
}

impl Scan {
    pub(super) fn new(store: &Store<DevDisk, Anchors>) -> Self {
        let mut scan = Self::default();
        for entry in store.files() {
            let id = entry.file.file;
            match entry.file.kind {
                ContentKind::Original => {
                    scan.pending.insert(id);
                }
                ContentKind::Thumbnail => scan.thumbnails.push_back(id),
                ContentKind::Optimized => {}
            }
        }
        scan
    }

    pub(super) fn add(&mut self, id: FileId, thumbnail: FileId) {
        self.pending.insert(id);
        self.thumbnails.push_back(thumbnail);
    }

    pub(super) fn remove(&mut self, id: FileId, gone: &[FileId]) {
        self.thumbnails.retain(|thumb| !gone.contains(thumb));
        self.pending.remove(&id);
        if let Some(health) = self.done.remove(&id)
            && let Some(count) = self.issue(health)
        {
            *count -= 1;
        }
    }

    fn finish(&mut self, id: FileId, thumbnail: Option<FileId>, health: Health) {
        // Ảnh đã bị xóa hoặc bước khác đã kiểm xong trong lúc đọc.
        if !self.pending.remove(&id) {
            return;
        }
        if thumbnail.is_some() {
            self.thumbnails.pop_front();
        }
        self.done.insert(id, health);
        if let Some(count) = self.issue(health) {
            *count += 1;
        }
    }

    fn issue(&mut self, health: Health) -> Option<&mut u64> {
        match health {
            Health::Healthy => None,
            Health::Missing => Some(&mut self.missing),
            Health::Damaged => Some(&mut self.damaged),
            Health::Unavailable => Some(&mut self.unavailable),
        }
    }

    fn progress(&self) -> ScanProgress {
        ScanProgress {
            total: (self.pending.len() + self.done.len()) as u64,
            checked: self.done.len() as u64 - self.unavailable,
            damaged: self.damaged,
            missing: self.missing,
            unavailable: self.unavailable,
        }
    }
}

impl Open {
    fn next_photo(&self) -> Result<Option<(FileId, Option<FileId>)>, VaultError> {
        if let Some(&thumb) = self.scan.thumbnails.front() {
            let Metadata::ThumbnailOf(id) = Metadata::decode(&self.store.metadata(&thumb)?)? else {
                return Err(VaultError::Damaged);
            };
            if !self.scan.pending.contains(&id) {
                return Err(VaultError::Damaged);
            }
            Ok(Some((id, Some(thumb))))
        } else {
            Ok(self.scan.pending.first().map(|&id| (id, None)))
        }
    }
}

#[uniffi::export]
impl DevVault {
    /// Kiểm tối đa một ảnh và ảnh thu nhỏ. Dừng bằng cách ngừng gọi, gọi
    /// tiếp với cùng phiên để tiếp tục. Khóa rồi mở lại sẽ kiểm từ đầu.
    ///
    /// # Errors
    /// [`VaultError::Locked`] nếu phiên đổi, hoặc lỗi liên kết trong danh mục.
    pub fn scan_step(&self, session: u64) -> Result<ScanProgress, VaultError> {
        let next = self.with(session, |open| open.next_photo())?;
        let result = if let Some((id, thumbnail)) = next {
            let health = match self.verify_file(session, id)? {
                Health::Healthy => match thumbnail {
                    Some(thumb) => self.verify_file(session, thumb)?,
                    None => Health::Missing,
                },
                issue => issue,
            };
            Some((id, thumbnail, health))
        } else {
            None
        };
        let progress = self.with(session, |open| {
            if let Some((id, thumb, health)) = result {
                open.scan.finish(id, thumb, health);
            }
            Ok(open.scan.progress())
        })?;
        self.still(session)?;
        Ok(progress)
    }
}

impl DevVault {
    fn verify_file(&self, session: u64, id: FileId) -> Result<Health, VaultError> {
        let (opened, missing) = self.with(session, |open| {
            Ok(open.reads.observe(self.epoch.clone(), session, || {
                open.store.prepare_check(&id)
            }))
        })?;
        self.still(session)?;
        #[cfg(test)]
        if let Some(hook) = self
            .after_scan_open
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            hook();
        }
        // Như Store::check, kiểm digest đã ký trên cùng lần đọc AEAD, kể cả
        // phần đệm. Reader mang phiên; phần xác thực không giữ khóa Open.
        let verified = opened.and_then(duovault_vault_store::PreparedCheck::verify);
        self.still(session)?;
        Ok(Health::classify(verified, missing))
    }
}
