//! Gói chuyển két và biên nhận, dùng sau khi đã [ghép cặp](crate::pairing).
//!
//! Gói chứa khóa két, khóa siêu dữ liệu và danh mục, bọc bằng khóa ngẫu nhiên
//! trao lúc ghép cặp. Không có khe mật khẩu trong gói, nên bản lưu tạm trên relay
//! không cho dò mật khẩu ngoại tuyến. Tệp gửi riêng, nguyên bản mã.

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::codec::{Reader, Writer};
use crate::file::ReadAt;
use crate::grant::{DeviceIdentity, DevicePublicKeys, SIGNATURE_LEN};
use crate::keys::{ContainerKey, Secret, opaque_debug};
use crate::manifest::{ANCHOR_LEN, Anchor, Manifest};
use crate::sealed::{self, Label, Purpose};
use crate::slots::DeviceWrapKey;
use crate::vault::{Checklist, Vault, VaultSource, encode_with_key};
use crate::{ContainerId, ContainerKind, DeviceId, Error, FileId, Scope, TransferId};

const TERMS_MAGIC: [u8; 4] = *b"DVTT";
const RECEIPT_MAGIC: [u8; 4] = *b"DVRC";
const SUITE: u16 = 1;
const TERMS_LABEL: &[u8] = b"duetvault/transfer/v1/terms\0";
const RECEIPT_LABEL: &[u8] = b"duetvault/transfer/v1/receipt\0";
pub const RECEIPT_LEN: usize = 8 + 32 + SIGNATURE_LEN;

/// Chuyển đúng bản két nào, tới máy nào. Không chứa bí mật.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Terms {
    transfer: TransferId,
    session: [u8; 32],
    destination: [u8; 32],
    anchor: Anchor,
    objects: u32,
    object_bytes: u64,
}

impl Terms {
    pub(crate) const ENCODED_LEN: usize = 8 + 16 + 32 + 32 + ANCHOR_LEN + 4 + 8;

    #[must_use]
    pub const fn transfer(&self) -> TransferId {
        self.transfer
    }

    /// Mã băm bắt tay của lần ghép cặp. ID phiên do server cấp có thể bị cấp
    /// lại; giá trị này thì không, nên biên nhận không dùng được cho lần khác.
    #[must_use]
    pub const fn session(&self) -> [u8; 32] {
        self.session
    }

    /// Mã băm khóa công khai của máy nhận.
    #[must_use]
    pub const fn destination(&self) -> [u8; 32] {
        self.destination
    }

    #[must_use]
    pub const fn anchor(&self) -> &Anchor {
        &self.anchor
    }

    #[must_use]
    pub const fn objects(&self) -> u32 {
        self.objects
    }

    /// Tổng bản mã của mọi tệp, để khai với server và kiểm chỗ trống.
    #[must_use]
    pub const fn object_bytes(&self) -> u64 {
        self.object_bytes
    }

    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Writer::begin(TERMS_MAGIC, SUITE);
        out.bytes(self.transfer.as_bytes())
            .bytes(&self.session)
            .bytes(&self.destination)
            .bytes(&self.anchor.to_bytes())
            .u32(self.objects)
            .u64(self.object_bytes);
        out.finish()
    }

    /// # Errors
    /// [`Error::Malformed`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let mut input = Reader::new(bytes);
        if input.begin(TERMS_MAGIC)? != SUITE {
            return Err(Error::UnsupportedSuite);
        }
        let terms = Self {
            transfer: TransferId::new(input.array()?)?,
            session: input.array()?,
            destination: input.array()?,
            anchor: Anchor::from_bytes(input.take(ANCHOR_LEN)?)?,
            objects: input.u32()?,
            object_bytes: input.u64()?,
        };
        input.end()?;
        if terms.anchor.scope().kind() != ContainerKind::Vault {
            return Err(Error::Malformed);
        }
        Ok(terms)
    }

    fn describe(session: Session, destination: [u8; 32], vault: &Vault) -> Result<Self, Error> {
        let entries = vault.manifest.entries();
        let object_bytes = entries
            .iter()
            .try_fold(0u64, |sum, entry| {
                sum.checked_add(entry.digest.encrypted_len)
            })
            .ok_or(Error::LimitExceeded)?;
        Ok(Self {
            transfer: session.transfer,
            session: session.handshake_hash,
            destination,
            anchor: vault.anchor,
            objects: u32::try_from(entries.len()).map_err(|_| Error::LimitExceeded)?,
            object_bytes,
        })
    }

    const fn session_id(&self) -> Session {
        Session {
            transfer: self.transfer,
            handshake_hash: self.session,
        }
    }

    fn hash(&self) -> [u8; 32] {
        Sha256::new()
            .chain_update(TERMS_LABEL)
            .chain_update(self.to_bytes())
            .finalize()
            .into()
    }

    /// Máy cũ kiểm biên nhận trước khi coi két đã sang máy mới. Biên nhận
    /// **không** cho phép xóa két cũ: việc đó chờ promote và cửa sổ hủy 24 giờ.
    ///
    /// `self` phải là điều khoản máy cũ tự giữ từ [`OutgoingTransfer`], không phải
    /// bản do relay đưa lại.
    ///
    /// # Errors
    /// [`Error::ContextMismatch`] hoặc [`Error::Authentication`].
    pub fn verify_receipt(
        &self,
        receipt: &[u8],
        destination: &DevicePublicKeys,
    ) -> Result<(), Error> {
        let (body, signature) = receipt
            .split_at_checked(RECEIPT_LEN - SIGNATURE_LEN)
            .ok_or(Error::Malformed)?;
        let signature = signature.try_into().map_err(|_| Error::Malformed)?;
        let mut input = Reader::new(body);
        if input.begin(RECEIPT_MAGIC)? != SUITE {
            return Err(Error::UnsupportedSuite);
        }
        if input.array::<32>()? != self.hash() || self.destination != destination.fingerprint() {
            return Err(Error::ContextMismatch);
        }
        destination.verify(RECEIPT_LABEL, body, signature)
    }
}

/// Thứ máy cũ gửi đi. Không chứa khóa ở dạng rõ.
#[derive(Debug)]
pub struct OutgoingTransfer {
    /// Tin 3 của ghép cặp. Phải tới máy mới khi hai máy còn ở cạnh nhau.
    pub message: Vec<u8>,
    /// Tải lên relay hoặc gửi thẳng, có thể sau.
    pub package: Vec<u8>,
    pub terms: Terms,
}

/// Đúng một lần ghép cặp.
#[derive(Clone, Copy)]
pub(crate) struct Session {
    pub transfer: TransferId,
    pub handshake_hash: [u8; 32],
}

pub(crate) fn pack(
    key: &Secret,
    session: Session,
    destination: &DevicePublicKeys,
    source: &VaultSource<'_>,
) -> Result<(Terms, Vec<u8>), Error> {
    let terms = Terms::describe(session, destination.fingerprint(), &source.check()?)?;
    let bound = terms.to_bytes();
    let package = sealed::seal(
        key.expose(),
        &package_label(&terms, &bound),
        &encode_with_key(source)?,
    )?;
    Ok((terms, package))
}

fn package_label<'a>(terms: &Terms, bound: &'a [u8]) -> Label<'a> {
    Label {
        purpose: Purpose::TransferPackage,
        scope: terms.anchor.scope(),
        subject: *terms.transfer.as_bytes(),
        version: terms.anchor.sequence(),
        bound,
    }
}

/// Phiên nhận đã được người dùng xác nhận mã. Lưu được qua lần tắt mở app để
/// nhận bản lưu tạm sau.
pub struct IncomingTransfer {
    key: Secret,
    terms: Terms,
    source: DevicePublicKeys,
}
opaque_debug!(IncomingTransfer);

impl IncomingTransfer {
    pub(crate) const fn new(key: Secret, terms: Terms, source: DevicePublicKeys) -> Self {
        Self { key, terms, source }
    }

    #[must_use]
    pub const fn terms(&self) -> &Terms {
        &self.terms
    }

    #[must_use]
    pub const fn source(&self) -> &DevicePublicKeys {
        &self.source
    }

    /// # Errors
    /// [`Error::Random`].
    pub fn seal(&self, key: &DeviceWrapKey) -> Result<Vec<u8>, Error> {
        let mut plain = Zeroizing::new(Vec::with_capacity(
            32 + Terms::ENCODED_LEN + DevicePublicKeys::ENCODED_LEN,
        ));
        plain.extend_from_slice(self.key.expose());
        plain.extend_from_slice(&self.terms.to_bytes());
        plain.extend_from_slice(&self.source.to_bytes());
        let label = state_label(key.device(), self.terms.transfer)?;
        sealed::seal(key.secret().expose(), &label, &plain)
    }

    /// # Errors
    /// [`Error::ContextMismatch`] hoặc [`Error::Authentication`].
    pub fn open(sealed: &[u8], key: &DeviceWrapKey, transfer: TransferId) -> Result<Self, Error> {
        let label = state_label(key.device(), transfer)?;
        let plain = sealed::open(key.secret().expose(), &label, sealed)?;
        let mut input = Reader::new(&plain);
        let package_key = Secret::from_slice(input.take(32)?)?;
        let terms = Terms::from_bytes(input.take(Terms::ENCODED_LEN)?)?;
        if terms.transfer() != transfer {
            return Err(Error::ContextMismatch);
        }
        Ok(Self {
            key: package_key,
            terms,
            source: DevicePublicKeys::from_bytes(input.rest())?,
        })
    }

    /// Mở gói và kiểm nó đúng bản két đã thỏa thuận lúc ghép cặp.
    ///
    /// # Errors
    /// [`Error::Authentication`] khi gói bị sửa hoặc thuộc phiên khác.
    pub fn open_package(&self, package: &[u8]) -> Result<ReceivedVault, Error> {
        let bound = self.terms.to_bytes();
        let label = package_label(&self.terms, &bound);
        let plain = sealed::open(self.key.expose(), &label, package)?;
        let mut input = Reader::new(&plain);
        let key = ContainerKey::from_slice(self.terms.anchor.scope(), input.take(32)?)?;
        let vault = Vault::decode(key, input)?;
        let described = Terms::describe(self.terms.session_id(), self.terms.destination, &vault)?;
        if described != self.terms {
            return Err(Error::Authentication);
        }
        Ok(ReceivedVault {
            checklist: vault.checklist(),
            terms: self.terms.clone(),
            vault,
        })
    }
}

/// Két đã nhận khóa nhưng chưa chắc đủ tệp.
#[derive(Debug)]
pub struct ReceivedVault {
    vault: Vault,
    checklist: Checklist,
    terms: Terms,
}

/// Két vừa nhận qua phiên ghép cặp đã đối chiếu mã, đủ mọi tệp. Chỉ
/// [`ReceivedVault::finish`] tạo được, nên khôi phục từ sao lưu không thể nhận là
/// đã ghép cặp để bỏ qua bước xác nhận mốc.
#[derive(Debug)]
pub struct PairedVault(Vault);

impl PairedVault {
    #[must_use]
    pub const fn vault(&self) -> &Vault {
        &self.0
    }

    /// Lấy két ra và **bỏ** bằng chứng ghép cặp.
    #[must_use]
    pub fn into_vault(self) -> Vault {
        self.0
    }
}

impl ReceivedVault {
    /// # Errors
    /// Xem [`Checklist::verify`].
    pub fn verify_object(&mut self, file: &FileId, source: &impl ReadAt) -> Result<(), Error> {
        self.checklist.verify(file, source)
    }

    #[must_use]
    pub const fn manifest(&self) -> &Manifest {
        &self.vault.manifest
    }

    #[must_use]
    pub const fn checklist(&self) -> &Checklist {
        &self.checklist
    }

    /// Trao két và ký biên nhận, chỉ khi mọi tệp đã kiểm. Lớp gọi phải đưa tệp
    /// xuống đĩa bền (`fsync`) **trước** khi kiểm, và kiểm đúng bản đã ghi.
    ///
    /// # Errors
    /// [`Error::Incomplete`]; [`Error::ContextMismatch`] khi không phải máy nhận.
    pub fn finish(self, identity: &DeviceIdentity) -> Result<(PairedVault, Vec<u8>), Error> {
        self.checklist.finish()?;
        if self.terms.destination != identity.public().fingerprint() {
            return Err(Error::ContextMismatch);
        }
        let mut receipt = Writer::begin(RECEIPT_MAGIC, SUITE);
        receipt.bytes(&self.terms.hash());
        let signature = identity.sign(RECEIPT_LABEL, receipt.as_slice());
        receipt.bytes(&signature);
        Ok((PairedVault(self.vault), receipt.finish()))
    }
}

fn state_label(device: DeviceId, transfer: TransferId) -> Result<Label<'static>, Error> {
    Ok(Label {
        purpose: Purpose::IncomingTransfer,
        scope: Scope::new(
            ContainerKind::Vault,
            ContainerId::new(*device.as_bytes())?,
            1,
        )?,
        subject: *transfer.as_bytes(),
        version: 1,
        bound: &[],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pairing::tests::Owner;

    /// Máy cũ khai số tệp hoặc dung lượng khác với danh mục nó gửi.
    #[test]
    fn a_package_must_match_the_agreed_terms() {
        let owner = Owner::new();
        let phone = DeviceIdentity::generate(DeviceId::new([2; 16]).unwrap()).unwrap();
        let session = Session {
            transfer: TransferId::new([5; 16]).unwrap(),
            handshake_hash: [6; 32],
        };
        let key = Secret::generate().unwrap();
        let (honest, _) = pack(&key, session, phone.public(), &owner.source()).unwrap();
        let open = |terms: Terms| {
            let bound = terms.to_bytes();
            let plain = encode_with_key(&owner.source()).unwrap();
            let package =
                sealed::seal(key.expose(), &package_label(&terms, &bound), &plain).unwrap();
            let key = Secret::from_slice(key.expose()).unwrap();
            IncomingTransfer::new(key, terms, owner.identity.public().clone())
                .open_package(&package)
                .map(drop)
        };
        open(honest.clone()).unwrap();
        for wrong in [
            Terms {
                objects: honest.objects + 1,
                ..honest.clone()
            },
            Terms {
                object_bytes: honest.object_bytes + 1,
                ..honest.clone()
            },
        ] {
            assert_eq!(open(wrong), Err(Error::Authentication));
        }
    }
}

#[cfg(test)]
#[path = "h5_transfer_exposure.rs"]
mod h5_transfer_exposure;

#[cfg(test)]
#[path = "transfer_conformance_controls.rs"]
mod conformance_controls;
