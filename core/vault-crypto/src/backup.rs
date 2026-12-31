//! Phần đầu của bản sao lưu két (FR-13). Tệp nằm cạnh nó, nguyên bản mã.
//!
//! ```text
//! mở đầu 8 | phạm vi 25 | phiên bản sao lưu u64 | thời điểm u64
//! | phiên bản khe mật khẩu u64 | phiên bản khóa khôi phục u64
//! | khe mật khẩu | khe khôi phục | hộp kín bằng khóa két
//! ```
//!
//! Ghi phần đầu **sau cùng**, khi mọi tệp đã lên đủ: bản dở dang không có phần
//! đầu nên không bao giờ trông như bản hoàn chỉnh.
//!
//! Khe nằm trong bản sao lưu, nên bản cũ vẫn mở được bằng mật khẩu cũ. Đổi mật
//! khẩu hoặc khóa khôi phục thì phải tạo phần đầu mới rồi xóa phần đầu cũ, kể cả
//! bản đang ghim.

use crate::codec::{Reader, Writer};
use crate::keys::{ContainerKey, WRAPPED_KEY_LEN};
use crate::sealed::{self, Label, Purpose};
use crate::slots::{PASSWORD_SLOT_LEN, RecoveryKey, open_with_password};
use crate::vault::{Vault, VaultSource};
use crate::{ContainerId, ContainerKind, Error, Scope};

const MAGIC: [u8; 4] = *b"DVBK";
const SUITE: u16 = 1;
const SLOTS_AT: usize = 8 + Scope::ENCODED_LEN + 8 * 4;
const HEADER_LEN: usize = SLOTS_AT + PASSWORD_SLOT_LEN + WRAPPED_KEY_LEN;
/// Trần cả phần đầu, để không chạy Argon2id cho thứ chắc chắn hỏng.
pub const MAX_BACKUP_LEN: usize = HEADER_LEN + Purpose::Backup.max_sealed();

/// Các khe hiện hành của két, chép nguyên vào bản sao lưu.
#[derive(Debug, Clone, Copy)]
pub struct BackupSlots<'a> {
    pub password: &'a [u8],
    pub password_version: u64,
    pub recovery: &'a [u8],
    pub recovery_version: u64,
}

/// Tạo phần đầu. `version` phải lớn hơn mọi bản trước của két này.
///
/// # Errors
/// Lỗi của [`VaultSource`] khi két không tự mở lại được; [`Error::Malformed`]
/// khi khe sai độ dài hoặc `version` bằng 0.
pub fn create(
    vault: &VaultSource<'_>,
    slots: &BackupSlots<'_>,
    version: u64,
    created_at: u64,
) -> Result<Vec<u8>, Error> {
    if version == 0
        || slots.password.len() != PASSWORD_SLOT_LEN
        || slots.recovery.len() != WRAPPED_KEY_LEN
    {
        return Err(Error::Malformed);
    }
    vault.check()?;
    let scope = vault.key.scope();
    let mut out = Writer::begin(MAGIC, SUITE);
    scope.encode(&mut out);
    out.u64(version)
        .u64(created_at)
        .u64(slots.password_version)
        .u64(slots.recovery_version)
        .bytes(slots.password)
        .bytes(slots.recovery);
    let mut plain = Writer::default();
    vault.encode(&mut plain)?;
    let label = label(scope, version, out.as_slice());
    let sealed = sealed::seal(vault.key.expose(), &label, plain.as_slice())?;
    out.bytes(&sealed);
    Ok(out.finish())
}

/// Phần đầu đã đọc nhưng **chưa xác thực**: các trường chỉ để hiển thị cho người
/// dùng chọn bản, tới khi mở bằng mật khẩu hoặc khóa khôi phục.
#[derive(Debug, Clone, Copy)]
pub struct Backup<'a> {
    raw: &'a [u8],
    scope: Scope,
    version: u64,
    created_at: u64,
    password_version: u64,
    recovery_version: u64,
}

impl<'a> Backup<'a> {
    /// `vault` là ID két của tài khoản này.
    ///
    /// # Errors
    /// [`Error::Malformed`], [`Error::LimitExceeded`], hoặc
    /// [`Error::ContextMismatch`] khi thuộc két khác.
    pub fn read(raw: &'a [u8], vault: ContainerId) -> Result<Self, Error> {
        if raw.len() > MAX_BACKUP_LEN {
            return Err(Error::LimitExceeded);
        }
        let mut input = Reader::new(raw);
        if input.begin(MAGIC)? != SUITE {
            return Err(Error::UnsupportedSuite);
        }
        let backup = Self {
            raw,
            scope: Scope::decode(&mut input)?,
            version: input.u64()?,
            created_at: input.u64()?,
            password_version: input.u64()?,
            recovery_version: input.u64()?,
        };
        if backup.version == 0 || raw.len() < HEADER_LEN + sealed::OVERHEAD {
            return Err(Error::Malformed);
        }
        if backup.scope.kind() != ContainerKind::Vault || backup.scope.id() != vault {
            return Err(Error::ContextMismatch);
        }
        Ok(backup)
    }

    #[must_use]
    pub const fn version(&self) -> u64 {
        self.version
    }

    #[must_use]
    pub const fn created_at(&self) -> u64 {
        self.created_at
    }

    /// Mở bằng mật khẩu. `oldest_allowed` là phiên bản cao nhất đã biết qua máy
    /// khác hoặc kênh tin cậy; 0 khi không biết, và khi đó bản này có thể là bản
    /// cũ do kho lưu trữ đưa lại. Luôn hiện thời điểm sao lưu cho người dùng.
    ///
    /// # Errors
    /// [`Error::Authentication`] khi sai mật khẩu hoặc bị sửa;
    /// [`Error::RolledBack`] khi cũ hơn `oldest_allowed`.
    pub fn open_with_password(&self, password: &str, oldest_allowed: u64) -> Result<Vault, Error> {
        let slot = &self.raw[SLOTS_AT..SLOTS_AT + PASSWORD_SLOT_LEN];
        let key = open_with_password(slot, password, self.scope, self.password_version)?;
        self.open(key, oldest_allowed)
    }

    /// # Errors
    /// Như [`Self::open_with_password`].
    pub fn open_with_recovery_key(
        &self,
        recovery: &RecoveryKey,
        oldest_allowed: u64,
    ) -> Result<Vault, Error> {
        let slot = &self.raw[SLOTS_AT + PASSWORD_SLOT_LEN..HEADER_LEN];
        let key = recovery.open_vault_key(slot, self.scope, self.recovery_version)?;
        self.open(key, oldest_allowed)
    }

    fn open(&self, key: ContainerKey, oldest_allowed: u64) -> Result<Vault, Error> {
        let (header, sealed) = self.raw.split_at(HEADER_LEN);
        let label = label(self.scope, self.version, header);
        let plain = sealed::open(key.expose(), &label, sealed)?;
        if self.version < oldest_allowed {
            return Err(Error::RolledBack);
        }
        Vault::decode(key, Reader::new(&plain))
    }
}

fn label(scope: Scope, version: u64, header: &[u8]) -> Label<'_> {
    Label {
        purpose: Purpose::Backup,
        scope,
        subject: *scope.id().as_bytes(),
        version,
        bound: header,
    }
}

#[cfg(test)]
#[path = "h5_backup_exposure.rs"]
mod h5_backup_exposure;
