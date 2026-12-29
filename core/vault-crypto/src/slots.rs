//! Ba đường độc lập mở cùng một khóa két (spec §4.3a): mật khẩu két, khóa khôi
//! phục, khóa phần cứng của máy. Mất một đường vẫn mở được bằng đường khác.
//!
//! Khe cũ không tự hết hiệu lực: ai giữ được bản khe cũ và mật khẩu cũ vẫn mở
//! được khóa két đó. Đổi mật khẩu vì nghi lộ phải xoay cả khóa két và khóa tệp
//! (security-rules §5.11), không chỉ tạo khe mới.

use argon2::{Algorithm, Argon2, Params, Version};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::codec::{Reader, Writer};
use crate::keys::{ContainerKey, Secret, WRAPPED_KEY_LEN, opaque_debug};
use crate::sealed::{self, Label, Purpose};
use crate::{ContainerKind, DeviceId, Error, Scope, random};

const MAGIC: [u8; 4] = *b"DVPS";
const ARGON2ID_V19: u16 = 1;
const PASSWORD_HEADER_LEN: usize = 8 + 12 + 16;
pub(crate) const PASSWORD_SLOT_LEN: usize = PASSWORD_HEADER_LEN + WRAPPED_KEY_LEN;
const MAX_PASSWORD_BYTES: usize = 1024;

/// Kiểm hình dạng đầu vào giống hệt đường dẫn xuất, không dẫn xuất khóa và
/// không thay đổi chính sách độ mạnh của mật khẩu phía app.
/// # Errors
/// [`Error::WeakParameters`] khi rỗng; [`Error::LimitExceeded`] khi quá trần byte.
pub fn validate_password_input(password: &str) -> Result<(), Error> {
    if password.is_empty() {
        return Err(Error::WeakParameters);
    }
    if password.len() > MAX_PASSWORD_BYTES {
        return Err(Error::LimitExceeded);
    }
    Ok(())
}

/// Tham số Argon2id. Trần dưới theo OWASP; trần trên để một khe bị tráo không
/// làm máy hết bộ nhớ. Giá trị dùng thật đo ở G3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasswordCost {
    memory_kib: u32,
    passes: u32,
    lanes: u32,
}

impl PasswordCost {
    pub const MINIMUM: Self = Self {
        memory_kib: 19 * 1024,
        passes: 2,
        lanes: 1,
    };
    /// Khuyến nghị thứ hai của RFC 9106 §4, tạm dùng tới benchmark G3.
    pub const PROVISIONAL: Self = Self {
        memory_kib: 64 * 1024,
        passes: 3,
        lanes: 4,
    };

    /// # Errors
    /// [`Error::WeakParameters`] dưới mức tối thiểu, [`Error::LimitExceeded`]
    /// trên 256 MiB, 4 lượt hoặc 4 làn. Trần áp cho cả khe đọc từ đĩa và
    /// bản sao lưu: khe bị tráo không được làm máy yếu hết bộ nhớ. G3 có thể hạ.
    pub const fn new(memory_kib: u32, passes: u32, lanes: u32) -> Result<Self, Error> {
        if memory_kib < Self::MINIMUM.memory_kib || passes < Self::MINIMUM.passes || lanes == 0 {
            return Err(Error::WeakParameters);
        }
        if memory_kib > 256 * 1024 || passes > 4 || lanes > 4 {
            return Err(Error::LimitExceeded);
        }
        Ok(Self {
            memory_kib,
            passes,
            lanes,
        })
    }

    fn derive(self, password: &str, salt: &[u8; 16]) -> Result<Secret, Error> {
        validate_password_input(password)?;
        // iOS và Android có thể gõ cùng chữ "ế" thành chuỗi byte khác nhau; NFC
        // đưa về một dạng. NFC dài tối đa gấp ba UTF-8 gốc nên không cấp phát lại.
        let mut normalized = Zeroizing::new(String::with_capacity(password.len() * 3));
        normalized.extend(password.nfc());
        let params = Params::new(self.memory_kib, self.passes, self.lanes, Some(32))
            .map_err(|_| Error::WeakParameters)?;
        let mut key = Zeroizing::new([0u8; 32]);
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into(normalized.as_bytes(), salt, key.as_mut())
            .map_err(|_| Error::LimitExceeded)?;
        Secret::from_slice(key.as_ref())
    }

    fn header(self, salt: &[u8; 16]) -> Vec<u8> {
        let mut out = Writer::begin(MAGIC, ARGON2ID_V19);
        out.u32(self.memory_kib)
            .u32(self.passes)
            .u32(self.lanes)
            .bytes(salt);
        out.finish()
    }
}

/// Khe mật khẩu. `slot_version` tăng mỗi lần đổi mật khẩu.
///
/// # Errors
/// [`Error::WeakParameters`] khi mật khẩu rỗng; [`Error::ContextMismatch`] khi
/// khóa không phải khóa két. Độ mạnh mật khẩu do lớp gọi kiểm.
pub fn seal_with_password(
    vault: &ContainerKey,
    password: &str,
    cost: PasswordCost,
    slot_version: u64,
) -> Result<Vec<u8>, Error> {
    let salt = random()?;
    let mut out = cost.header(&salt);
    let kek = cost.derive(password, &salt)?;
    let label = password_label(vault.scope(), slot_version, &out)?;
    let sealed = sealed::seal(kek.expose(), &label, vault.expose())?;
    out.extend_from_slice(&sealed);
    Ok(out)
}

/// # Errors
/// [`Error::Authentication`] khi sai mật khẩu hoặc khe bị sửa.
pub fn open_with_password(
    slot: &[u8],
    password: &str,
    scope: Scope,
    slot_version: u64,
) -> Result<ContainerKey, Error> {
    let (header, sealed) = slot
        .split_at_checked(PASSWORD_HEADER_LEN)
        .ok_or(Error::Malformed)?;
    let mut input = Reader::new(header);
    if input.begin(MAGIC)? != ARGON2ID_V19 {
        return Err(Error::UnsupportedSuite);
    }
    let cost = PasswordCost::new(input.u32()?, input.u32()?, input.u32()?)?;
    let salt = input.array()?;
    // Kiểm hình dạng trước khi trả giá Argon2id.
    if sealed.len() != sealed::OVERHEAD + 32 {
        return Err(Error::Malformed);
    }
    let label = password_label(scope, slot_version, header)?;
    let kek = cost.derive(password, &salt)?;
    open_slot(&kek, &label, sealed)
}

/// Khóa khôi phục 256 bit trong Recovery Kit.
pub struct RecoveryKey(Secret);
opaque_debug!(RecoveryKey);

/// Crockford Base32: không có I, L, O, U để chép tay khỏi nhầm.
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const CHECKSUM_LABEL: &[u8] = b"duetvault/recovery-key/v1/checksum\0";

impl RecoveryKey {
    /// # Errors
    /// [`Error::Random`].
    pub fn generate() -> Result<Self, Error> {
        Secret::generate().map(Self)
    }

    #[cfg(test)]
    pub(crate) fn fixed(bytes: [u8; 32]) -> Self {
        Self(Secret::from_slice(&bytes).unwrap())
    }

    /// 14 nhóm 4 ký tự; 24 bit cuối là mã kiểm lỗi chép, không phải bảo mật.
    #[must_use]
    pub fn to_display(&self) -> Zeroizing<String> {
        let mut bytes = Zeroizing::new([0u8; 35]);
        bytes[..32].copy_from_slice(self.0.expose());
        bytes[32..].copy_from_slice(&checksum(self.0.expose()));
        let mut text = Zeroizing::new(String::with_capacity(56 + 13));
        for (group, five) in bytes.chunks_exact(5).enumerate() {
            // Mỗi 5 byte là đúng 8 ký tự.
            let word = five
                .iter()
                .fold(0u64, |word, byte| word << 8 | u64::from(*byte));
            if group > 0 {
                text.push('-');
            }
            for position in 0..8 {
                if position == 4 {
                    text.push('-');
                }
                let digit = (word >> (35 - 5 * position)) & 31;
                #[allow(clippy::cast_possible_truncation)] // dưới 32
                text.push(char::from(ALPHABET[digit as usize]));
            }
        }
        text
    }

    /// Nhận chữ thường, dấu cách, gạch nối và các ký tự hay nhầm (O, I, L).
    ///
    /// # Errors
    /// [`Error::Malformed`] khi sai độ dài, ký tự lạ hoặc sai mã kiểm.
    pub fn from_display(text: &str) -> Result<Self, Error> {
        let mut bytes = Zeroizing::new([0u8; 35]);
        let mut bits = 0usize;
        for symbol in text.bytes().filter(|byte| !matches!(byte, b'-' | b' ')) {
            let symbol = match symbol.to_ascii_uppercase() {
                b'O' => b'0',
                b'I' | b'L' => b'1',
                other => other,
            };
            let digit = ALPHABET
                .iter()
                .position(|candidate| *candidate == symbol)
                .ok_or(Error::Malformed)?;
            for shift in (0..5).rev() {
                let byte = bytes.get_mut(bits / 8).ok_or(Error::Malformed)?;
                *byte = *byte << 1 | u8::from(digit >> shift & 1 == 1);
                bits += 1;
            }
        }
        let (key, check) = bytes.split_at(32);
        let key = Secret::from_slice(key)?;
        if bits != 280 || !bool::from(checksum(key.expose()).ct_eq(check)) {
            return Err(Error::Malformed);
        }
        Ok(Self(key))
    }

    /// # Errors
    /// [`Error::ContextMismatch`] khi khóa không phải khóa két.
    pub fn seal_vault_key(&self, vault: &ContainerKey, key_version: u64) -> Result<Vec<u8>, Error> {
        let label = recovery_label(vault.scope(), key_version)?;
        sealed::seal(self.0.expose(), &label, vault.expose())
    }

    /// # Errors
    /// [`Error::Authentication`] khi sai khóa hoặc khe bị sửa.
    pub fn open_vault_key(
        &self,
        slot: &[u8],
        scope: Scope,
        key_version: u64,
    ) -> Result<ContainerKey, Error> {
        open_slot(&self.0, &recovery_label(scope, key_version)?, slot)
    }
}

fn checksum(key: &[u8; 32]) -> [u8; 3] {
    let digest = Sha256::new().chain_update(CHECKSUM_LABEL).chain_update(key);
    let digest = digest.finalize();
    [digest[0], digest[1], digest[2]]
}

/// Khóa 256 bit mà Secure Enclave hoặc Android Keystore bảo vệ sau sinh trắc học.
/// App đưa vào sau khi phần cứng mở; lõi chép và tự xóa bản của mình.
pub struct DeviceWrapKey {
    device: DeviceId,
    secret: Secret,
}
opaque_debug!(DeviceWrapKey);

impl DeviceWrapKey {
    /// # Errors
    /// [`Error::Random`].
    pub fn generate(device: DeviceId) -> Result<Self, Error> {
        Ok(Self {
            device,
            secret: Secret::generate()?,
        })
    }

    /// # Errors
    /// [`Error::Malformed`] khi không đủ 32 byte.
    pub fn from_hardware(device: DeviceId, bytes: &[u8]) -> Result<Self, Error> {
        Ok(Self {
            device,
            secret: Secret::from_slice(bytes)?,
        })
    }

    /// Để app giao cho phần cứng bọc ngay khi vừa sinh.
    #[must_use]
    pub fn expose_for_hardware(&self) -> &[u8; 32] {
        self.secret.expose()
    }

    #[must_use]
    pub const fn device(&self) -> DeviceId {
        self.device
    }

    pub(crate) fn secret(&self) -> &Secret {
        &self.secret
    }

    /// # Errors
    /// [`Error::ContextMismatch`] khi khóa không phải khóa két.
    pub fn seal_vault_key(&self, vault: &ContainerKey) -> Result<Vec<u8>, Error> {
        let label = self.label(vault.scope())?;
        sealed::seal(self.secret.expose(), &label, vault.expose())
    }

    /// # Errors
    /// [`Error::Authentication`] khi sai khóa hoặc khe bị sửa.
    pub fn open_vault_key(&self, slot: &[u8], scope: Scope) -> Result<ContainerKey, Error> {
        open_slot(&self.secret, &self.label(scope)?, slot)
    }

    fn label(&self, scope: Scope) -> Result<Label<'static>, Error> {
        vault_label(
            Purpose::VaultKeyByDevice,
            scope,
            *self.device.as_bytes(),
            scope.epoch(),
            &[],
        )
    }
}

fn open_slot(kek: &Secret, label: &Label<'_>, sealed: &[u8]) -> Result<ContainerKey, Error> {
    let bytes = sealed::open(kek.expose(), label, sealed)?;
    ContainerKey::from_slice(label.scope, &bytes)
}

fn password_label(scope: Scope, version: u64, header: &[u8]) -> Result<Label<'_>, Error> {
    let subject = *scope.id().as_bytes();
    vault_label(Purpose::VaultKeyByPassword, scope, subject, version, header)
}

fn recovery_label(scope: Scope, version: u64) -> Result<Label<'static>, Error> {
    let subject = *scope.id().as_bytes();
    vault_label(Purpose::VaultKeyByRecovery, scope, subject, version, &[])
}

fn vault_label(
    purpose: Purpose,
    scope: Scope,
    subject: [u8; 16],
    version: u64,
    bound: &[u8],
) -> Result<Label<'_>, Error> {
    if scope.kind() != ContainerKind::Vault {
        return Err(Error::ContextMismatch);
    }
    Ok(Label {
        purpose,
        scope,
        subject,
        version,
        bound,
    })
}
