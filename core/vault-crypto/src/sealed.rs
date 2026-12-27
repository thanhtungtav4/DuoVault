//! Hộp kín cho dữ liệu nhỏ: khóa được bọc và siêu dữ liệu.
//!
//! ```text
//! mở đầu | mục đích | phạm vi | chủ thể | phiên bản | salt 32 | nonce 24 | cam kết 32 | bản mã + tag
//! ```
//!
//! Khóa của mỗi hộp suy bằng HKDF từ khóa bọc, salt ngẫu nhiên và mọi trường
//! đứng trước cam kết. Cam kết khóa là bắt buộc vì `XChaCha20-Poly1305` tự nó không
//! cam kết khóa: server tráo khe mật khẩu có thể thử nhiều mật khẩu một lần
//! qua việc máy mở được hay không (partitioning oracle, USENIX Security 2021).

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::codec::{Reader, Writer};
use crate::keys::MAX_SEALED_METADATA_LEN;
use crate::manifest::MAX_MANIFEST_LEN;
use crate::{Error, Scope, random};

const MAGIC: [u8; 4] = *b"DVSB";
const SUITE: u16 = 1; // HKDF-SHA256 + XChaCha20-Poly1305
const KEY_LABEL: &[u8] = b"duetvault/sealed/v1/key\0";
const BOX_LABEL: &[u8] = b"duetvault/sealed/v1/box\0";
const HEADER_LEN: usize = 8 + 1 + Scope::ENCODED_LEN + 16 + 8 + 32 + 24 + 32;
pub(crate) const OVERHEAD: usize = HEADER_LEN + 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum Purpose {
    FileKey = 1,
    MetadataKey = 2,
    Metadata = 3,
    VaultKeyByPassword = 4,
    VaultKeyByRecovery = 5,
    VaultKeyByDevice = 6,
    DeviceIdentity = 7,
    TransferPackage = 8,
    IncomingTransfer = 9,
    Backup = 10,
}

impl Purpose {
    /// Trần bản rõ, kiểm trước mọi phép mật mã để hộp do server đưa không bắt
    /// máy khách làm việc vô ích.
    pub(crate) const fn max_sealed(self) -> usize {
        self.max_plaintext() + OVERHEAD
    }

    const fn max_plaintext(self) -> usize {
        match self {
            Self::Metadata => MAX_SEALED_METADATA_LEN - OVERHEAD,
            // Danh mục cộng khóa công khai và vài khóa đã bọc.
            Self::TransferPackage | Self::Backup => MAX_MANIFEST_LEN + 4096,
            _ => 4096,
        }
    }
}

/// Hộp này chứa gì, của ai. Người mở phải tự biết trước và đưa vào.
#[derive(Clone, Copy)]
pub(crate) struct Label<'a> {
    pub purpose: Purpose,
    pub scope: Scope,
    pub subject: [u8; 16],
    pub version: u64,
    /// Dữ liệu nằm ngoài hộp nhưng phải khớp, ví dụ tham số Argon2id.
    pub bound: &'a [u8],
}

pub(crate) struct Material {
    pub salt: [u8; 32],
    pub nonce: [u8; 24],
}

impl Label<'_> {
    fn header(&self, material: &Material) -> Writer {
        let mut out = Writer::begin(MAGIC, SUITE);
        out.u8(self.purpose as u8);
        self.scope.encode(&mut out);
        out.bytes(&self.subject)
            .u64(self.version)
            .bytes(&material.salt)
            .bytes(&material.nonce);
        out
    }

    /// Khóa dùng một lần và cam kết; `header` chưa có cam kết.
    fn derive(
        &self,
        key: &[u8; 32],
        salt: &[u8],
        header: &[u8],
    ) -> Result<Zeroizing<[u8; 64]>, Error> {
        let mut okm = Zeroizing::new([0; 64]);
        let bound_len = (self.bound.len() as u64).to_be_bytes();
        Hkdf::<Sha256>::new(Some(salt), key)
            .expand_multi_info(&[KEY_LABEL, header, &bound_len, self.bound], okm.as_mut())
            .map_err(|_| Error::LimitExceeded)?;
        Ok(okm)
    }
}

pub(crate) fn seal(key: &[u8; 32], label: &Label<'_>, plaintext: &[u8]) -> Result<Vec<u8>, Error> {
    let material = Material {
        salt: random()?,
        nonce: random()?,
    };
    seal_with(key, label, plaintext, &material)
}

pub(crate) fn seal_with(
    key: &[u8; 32],
    label: &Label<'_>,
    plaintext: &[u8],
    material: &Material,
) -> Result<Vec<u8>, Error> {
    if plaintext.len() > label.purpose.max_plaintext() {
        return Err(Error::LimitExceeded);
    }
    let mut out = label.header(material);
    let okm = label.derive(key, &material.salt, out.as_slice())?;
    out.bytes(&okm[32..]);
    let ciphertext = cipher(&okm)?
        .encrypt(
            &XNonce::from(material.nonce),
            Payload {
                msg: plaintext,
                aad: &[BOX_LABEL, out.as_slice()].concat(),
            },
        )
        .map_err(|_| Error::LimitExceeded)?;
    out.bytes(&ciphertext);
    Ok(out.finish())
}

pub(crate) fn open(
    key: &[u8; 32],
    label: &Label<'_>,
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut input = Reader::new(sealed);
    if input.begin(MAGIC)? != SUITE {
        return Err(Error::UnsupportedSuite);
    }
    let purpose = input.u8()?;
    let scope = Scope::decode(&mut input)?;
    let subject: [u8; 16] = input.array()?;
    let version = input.u64()?;
    if purpose != label.purpose as u8
        || scope != label.scope
        || subject != label.subject
        || version != label.version
    {
        return Err(Error::ContextMismatch);
    }
    if sealed.len() > OVERHEAD + label.purpose.max_plaintext() {
        return Err(Error::LimitExceeded);
    }
    let salt: [u8; 32] = input.array()?;
    let nonce: [u8; 24] = input.array()?;
    let commitment: [u8; 32] = input.array()?;
    let okm = label.derive(key, &salt, &sealed[..HEADER_LEN - 32])?;
    if !bool::from(okm[32..].ct_eq(&commitment)) {
        return Err(Error::Authentication);
    }
    cipher(&okm)?
        .decrypt(
            &XNonce::from(nonce),
            Payload {
                msg: input.rest(),
                aad: &[BOX_LABEL, &sealed[..HEADER_LEN]].concat(),
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| Error::Authentication)
}

fn cipher(okm: &[u8; 64]) -> Result<XChaCha20Poly1305, Error> {
    XChaCha20Poly1305::new_from_slice(&okm[..32]).map_err(|_| Error::Malformed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ContainerId, ContainerKind};

    #[test]
    fn oversized_boxes_are_refused_before_any_crypto() {
        let label = Label {
            purpose: Purpose::FileKey,
            scope: Scope::new(ContainerKind::Vault, ContainerId::new([1; 16]).unwrap(), 1).unwrap(),
            subject: [1; 16],
            version: 1,
            bound: b"",
        };
        let key = [4; 32];
        let mut sealed = seal(&key, &label, &[0; 4096]).unwrap();
        open(&key, &label, &sealed).unwrap();
        sealed.push(0);
        assert_eq!(
            open(&key, &label, &sealed).err(),
            Some(Error::LimitExceeded)
        );
        assert_eq!(
            seal(&key, &label, &[0; 4097]).err(),
            Some(Error::LimitExceeded)
        );
    }

    /// Hộp mở được bằng hai khóa phải bị chặn ở cam kết, trước khi thử AEAD.
    #[test]
    fn commitment_is_checked_even_when_the_tag_is_valid() {
        let label = Label {
            purpose: Purpose::VaultKeyByPassword,
            scope: Scope::new(ContainerKind::Vault, ContainerId::new([1; 16]).unwrap(), 1).unwrap(),
            subject: [1; 16],
            version: 1,
            bound: b"argon2",
        };
        let material = Material {
            salt: [2; 32],
            nonce: [3; 24],
        };
        let key = [4; 32];
        let mut out = label.header(&material);
        let okm = label.derive(&key, &material.salt, out.as_slice()).unwrap();
        out.bytes(&[0; 32]);
        let payload = Payload {
            msg: b"fake",
            aad: &[BOX_LABEL, out.as_slice()].concat(),
        };
        let nonce = XNonce::from(material.nonce);
        let ciphertext = cipher(&okm).unwrap().encrypt(&nonce, payload).unwrap();
        out.bytes(&ciphertext);
        assert_eq!(
            open(&key, &label, &out.finish()).err(),
            Some(Error::Authentication)
        );
    }
}
