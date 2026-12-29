//! Tệp `keys`: ba khe mở khóa két và khóa siêu dữ liệu đã bọc.
//!
//! ```text
//! DVKR | 0x8001 | 1 | ID két 16 | epoch u64 | khóa siêu dữ liệu đã bọc
//! | khe thiết bị | khe mật khẩu | khe khôi phục | SHA-256 32
//! khe = phiên bản u64 | độ dài u32 | hộp kín; độ dài 0 khi không có
//! ```
//!
//! Không có khóa rõ nào ở đây. Mã băm cuối chỉ để nhận ra đĩa hỏng mà dùng bản
//! sao, thay vì báo nhầm "sai mật khẩu"; chống sửa là việc của từng hộp kín: ID két
//! và epoch nằm trong dữ liệu liên kết của mọi hộp, phiên bản khe thì chỉ ở khe
//! mật khẩu và khe khôi phục. Phiên bản khe thiết bị chỉ để đếm.

use duovault_vault_crypto::keys::{ContainerKey, WRAPPED_KEY_LEN};
use duovault_vault_crypto::slots::{
    DeviceWrapKey, PasswordCost, RecoveryKey, open_with_password, seal_with_password,
};
use duovault_vault_crypto::{ContainerId, ContainerKind, PROTOTYPE_VERSION, Scope};
use sha2::{Digest, Sha256};

use crate::Error;

const MAGIC: [u8; 4] = *b"DVKR";
const LAYOUT: u16 = 1;
const MAX_SLOT_LEN: usize = 1024;
pub(crate) const MAX_RING_LEN: usize = 8 + 24 + WRAPPED_KEY_LEN + 3 * (12 + MAX_SLOT_LEN) + 32;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Slot {
    /// Tăng mỗi lần thay, kể cả khi gỡ.
    pub version: u64,
    pub sealed: Vec<u8>,
}

impl Slot {
    /// Không máy nào đếm tới trần: gặp nó là tệp bị sửa.
    fn next(&self) -> Result<u64, Error> {
        self.version.checked_add(1).ok_or(Error::Damaged)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct KeyRing {
    pub scope: Scope,
    pub metadata_key: Vec<u8>,
    pub device: Slot,
    pub password: Slot,
    pub recovery: Slot,
}

impl KeyRing {
    pub(crate) fn new(scope: Scope, metadata_key: Vec<u8>) -> Self {
        Self {
            scope,
            metadata_key,
            device: Slot::default(),
            password: Slot::default(),
            recovery: Slot::default(),
        }
    }

    /// Mỗi khe mới được mở thử ngay: khe hỏng chỉ lộ ra lúc cần là mất két.
    pub(crate) fn set_password(
        &mut self,
        key: &ContainerKey,
        password: &str,
        cost: PasswordCost,
    ) -> Result<(), Error> {
        let version = self.password.next()?;
        let sealed = seal_with_password(key, password, cost, version)?;
        open_with_password(&sealed, password, self.scope, version)?;
        self.password = Slot { version, sealed };
        Ok(())
    }

    pub(crate) fn set_recovery(
        &mut self,
        key: &ContainerKey,
        recovery: &RecoveryKey,
    ) -> Result<(), Error> {
        let version = self.recovery.next()?;
        let sealed = recovery.seal_vault_key(key, version)?;
        recovery.open_vault_key(&sealed, self.scope, version)?;
        self.recovery = Slot { version, sealed };
        Ok(())
    }

    pub(crate) fn set_device(
        &mut self,
        key: &ContainerKey,
        device: Option<&DeviceWrapKey>,
    ) -> Result<(), Error> {
        let sealed = match device {
            Some(device) => {
                let sealed = device.seal_vault_key(key)?;
                device.open_vault_key(&sealed, self.scope)?;
                sealed
            }
            None => Vec::new(),
        };
        let version = self.device.next()?;
        self.device = Slot { version, sealed };
        Ok(())
    }

    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(MAX_RING_LEN);
        out.extend_from_slice(&MAGIC);
        out.extend_from_slice(&PROTOTYPE_VERSION.to_be_bytes());
        out.extend_from_slice(&LAYOUT.to_be_bytes());
        out.extend_from_slice(self.scope.id().as_bytes());
        out.extend_from_slice(&self.scope.epoch().to_be_bytes());
        out.extend_from_slice(&self.metadata_key);
        for slot in [&self.device, &self.password, &self.recovery] {
            #[allow(clippy::cast_possible_truncation)] // hộp kín vài trăm byte
            let len = slot.sealed.len() as u32;
            out.extend_from_slice(&slot.version.to_be_bytes());
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(&slot.sealed);
        }
        let digest = Sha256::digest(&out);
        out.extend_from_slice(&digest);
        out
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let (body, digest) = bytes.split_last_chunk::<32>().ok_or(Error::Damaged)?;
        if Sha256::digest(body).as_slice() != digest {
            return Err(Error::Damaged);
        }
        let mut input = body;
        if take::<4>(&mut input)? != MAGIC {
            return Err(Error::Damaged);
        }
        if u16::from_be_bytes(take(&mut input)?) != PROTOTYPE_VERSION
            || u16::from_be_bytes(take(&mut input)?) != LAYOUT
        {
            return Err(duovault_vault_crypto::Error::UnsupportedVersion.into());
        }
        let id = ContainerId::new(take(&mut input)?)?;
        let epoch = u64::from_be_bytes(take(&mut input)?);
        let ring = Self {
            scope: Scope::new(ContainerKind::Vault, id, epoch)?,
            metadata_key: take::<WRAPPED_KEY_LEN>(&mut input)?.to_vec(),
            device: slot(&mut input)?,
            password: slot(&mut input)?,
            recovery: slot(&mut input)?,
        };
        if input.is_empty() {
            Ok(ring)
        } else {
            Err(Error::Damaged)
        }
    }
}

fn take<const N: usize>(input: &mut &[u8]) -> Result<[u8; N], Error> {
    let (head, rest) = input.split_first_chunk().ok_or(Error::Damaged)?;
    *input = rest;
    Ok(*head)
}

fn slot(input: &mut &[u8]) -> Result<Slot, Error> {
    let version = u64::from_be_bytes(take(input)?);
    let len = u32::from_be_bytes(take(input)?) as usize;
    if len > MAX_SLOT_LEN {
        return Err(Error::Damaged);
    }
    let (sealed, rest) = input.split_at_checked(len).ok_or(Error::Damaged)?;
    *input = rest;
    Ok(Slot {
        version,
        sealed: sealed.to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_edit_and_every_length_is_noticed() {
        let id = ContainerId::new([9; 16]).unwrap();
        let mut ring = KeyRing::new(
            Scope::new(ContainerKind::Vault, id, 3).unwrap(),
            vec![7; WRAPPED_KEY_LEN],
        );
        ring.password = Slot {
            version: 2,
            sealed: vec![1; 200],
        };
        let bytes = ring.encode();
        assert!(bytes.len() <= MAX_RING_LEN);
        assert_eq!(KeyRing::decode(&bytes).unwrap(), ring);
        for at in 0..bytes.len() {
            let mut edited = bytes.clone();
            edited[at] ^= 1;
            assert!(KeyRing::decode(&edited).is_err(), "byte {at}");
            assert!(KeyRing::decode(&bytes[..at]).is_err(), "length {at}");
        }
        let mut full = ring.clone();
        full.device.version = u64::MAX;
        let mut full = KeyRing::decode(&full.encode()).unwrap();
        let key = ContainerKey::generate(full.scope).unwrap();
        assert_eq!(full.set_device(&key, None), Err(Error::Damaged));
        assert_eq!(full.device.version, u64::MAX);
        // Mã băm đúng nhưng nội dung sai: không hoảng loạn, không cấp phát theo số khai.
        for (at, value) in [(8 + 24 + WRAPPED_KEY_LEN + 8, 0xff), (0, 0), (5, 0), (7, 9)] {
            let mut body = bytes[..bytes.len() - 32].to_vec();
            body[at] = value;
            let digest = Sha256::digest(&body);
            body.extend_from_slice(&digest);
            assert!(KeyRing::decode(&body).is_err(), "byte {at}");
        }
    }
}

#[cfg(test)]
#[path = "../../test-vectors/parser_cases.rs"]
mod parser_cases;

#[cfg(test)]
#[test]
fn seeded_key_ring_reader_roundtrips_with_valid_checksum() {
    let id = ContainerId::new([9; 16]).unwrap();
    let mut ring = KeyRing::new(
        Scope::new(ContainerKind::Vault, id, 3).unwrap(),
        vec![7; WRAPPED_KEY_LEN],
    );
    ring.password = Slot {
        version: 2,
        sealed: vec![1; 200],
    };
    let encoded = ring.encode();
    let body = &encoded[..encoded.len() - 32];
    // Tamper with body and recompute the non-authenticating checksum, so
    // malformed input reaches the actual field parser, not just SHA-256.
    parser_cases::exercise(body, |bytes| {
        let mut candidate = bytes.to_vec();
        candidate.extend_from_slice(&Sha256::digest(bytes));
        if let Ok(decoded) = KeyRing::decode(&candidate) {
            assert_eq!(decoded.encode(), candidate);
        }
    });
}
