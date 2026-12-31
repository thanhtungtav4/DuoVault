//! Cấp khóa space của một epoch cho một thiết bị thành viên.
//!
//! HPKE chế độ `Base` không chứng thực người gửi: server biết khóa công khai của
//! người nhận có thể tự gửi một khóa space của nó. Vì vậy mỗi gói cấp khóa còn
//! mang chữ ký của thiết bị cấp, và người nhận phải đưa vào khóa công khai **đã
//! đối chiếu** của thiết bị đó (FR-05).

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hpke_rs::hpke_types::{AeadAlgorithm, KdfAlgorithm, KemAlgorithm};
use hpke_rs::libcrux::HpkeLibcrux;
use hpke_rs::{Hpke, HpkePrivateKey, HpkePublicKey, Mode};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::codec::{Reader, Writer};
use crate::keys::{ContainerKey, Secret, opaque_debug};
use crate::sealed::{self, Label, Purpose};
use crate::slots::DeviceWrapKey;
use crate::{ContainerId, ContainerKind, DeviceId, Error, Scope};

const GRANT_MAGIC: [u8; 4] = *b"DVGR";
const PUBLIC_MAGIC: [u8; 4] = *b"DVPK";
/// X-Wing (X25519 + ML-KEM-768), HKDF-SHA256, ChaCha20-Poly1305, ký Ed25519.
const SUITE: u16 = 1;
pub(crate) const KEM_PUBLIC_LEN: usize = 1216;
pub(crate) const ENCAPSULATED_LEN: usize = 1120;
const SEALED_KEY_LEN: usize = 32 + 16;
pub(crate) const SIGNATURE_LEN: usize = 64;

const GRANT_LABEL: &[u8] = b"duetvault/grant/v1/hpke\0";
const GRANT_SIGN_LABEL: &[u8] = b"duetvault/grant/v1/sign\0";
const FINGERPRINT_LABEL: &[u8] = b"duetvault/device/v1/fingerprint\0";

/// Khóa công khai của một thiết bị.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevicePublicKeys {
    device: DeviceId,
    signing: VerifyingKey,
    kem: Vec<u8>,
}

impl DevicePublicKeys {
    pub(crate) const ENCODED_LEN: usize = 8 + 16 + 32 + KEM_PUBLIC_LEN;

    #[must_use]
    pub const fn device(&self) -> DeviceId {
        self.device
    }

    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Writer::begin(PUBLIC_MAGIC, SUITE);
        out.bytes(self.device.as_bytes())
            .bytes(self.signing.as_bytes())
            .bytes(&self.kem);
        out.finish()
    }

    /// # Errors
    /// [`Error::Malformed`] khi sai độ dài, điểm ký Ed25519 sai/yếu, hệ số ML-KEM
    /// ngoài khoảng (FIPS 203 §7.2) hoặc điểm X25519 bậc nhỏ.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let mut input = Reader::new(bytes);
        if input.begin(PUBLIC_MAGIC)? != SUITE {
            return Err(Error::UnsupportedSuite);
        }
        let device = DeviceId::new(input.array()?)?;
        let signing = VerifyingKey::from_bytes(&input.array()?).map_err(|_| Error::Malformed)?;
        if signing.is_weak() {
            return Err(Error::Malformed);
        }
        let kem = input.take(KEM_PUBLIC_LEN)?.to_vec();
        input.end()?;
        check_kem(&kem)?;
        Ok(Self {
            device,
            signing,
            kem,
        })
    }

    /// Mã băm hai người đối chiếu qua kênh khác. Phủ cả hai khóa và ID thiết bị.
    #[must_use]
    pub fn fingerprint(&self) -> [u8; 32] {
        Sha256::new()
            .chain_update(FINGERPRINT_LABEL)
            .chain_update(self.to_bytes())
            .finalize()
            .into()
    }

    pub(crate) fn verify(
        &self,
        label: &[u8],
        message: &[u8],
        signature: &[u8; SIGNATURE_LEN],
    ) -> Result<(), Error> {
        self.signing
            .verify_strict(
                &signed_bytes(label, message),
                &Signature::from_bytes(signature),
            )
            .map_err(|_| Error::Authentication)
    }
}

/// Tin 3 của ghép cặp mang khóa chuyển dạng rõ, nên bản ghép tạm phải tự xóa.
fn signed_bytes(label: &[u8], message: &[u8]) -> Zeroizing<Vec<u8>> {
    Zeroizing::new([label, message].concat())
}

/// Current state of the intended recipient in the caller's independently
/// verified owner view. Unknown is not active.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantMemberStatus {
    Active,
    Revoked,
    Unknown,
}

/// Required typed membership assertion from the owner's independently
/// verified local view, never inferred from an untrusted backend reply or
/// the grant being made. It does not prove roster provenance or freshness;
/// the caller must verify current authority and obtain the requested
/// membership version independently. This prototype has no live roster verifier.
pub struct MemberGrantSnapshot {
    scope: Scope,
    membership_version: u64,
    issuer: [u8; 32],
    recipient: [u8; 32],
    status: GrantMemberStatus,
}
impl MemberGrantSnapshot {
    /// Represent facts from the caller's verified owner view. This is a
    /// typed assertion boundary, not a cryptographic attestation. Do not
    /// construct it if current local membership authority is unavailable.
    #[must_use]
    pub fn from_owner_view(
        scope: Scope,
        membership_version: u64,
        issuer: &DevicePublicKeys,
        recipient: &DevicePublicKeys,
        status: GrantMemberStatus,
    ) -> Self {
        Self {
            scope,
            membership_version,
            issuer: issuer.fingerprint(),
            recipient: recipient.fingerprint(),
            status,
        }
    }
}

/// Khóa bí mật của thiết bị này.
///
/// Khóa KEM luôn dựng lại từ hạt giống bằng `DeriveKeyPair` của HPKE: thư viện
/// chỉ cho xuất khóa bí mật khi bật `hazmat`, cờ kéo theo `Clone` và `Debug`.
pub struct DeviceIdentity {
    signing: SigningKey,
    kem_seed: Secret,
    kem: HpkePrivateKey,
    public: DevicePublicKeys,
}
opaque_debug!(DeviceIdentity);

impl DeviceIdentity {
    /// # Errors
    /// [`Error::Random`].
    pub fn generate(device: DeviceId) -> Result<Self, Error> {
        Self::derive(device, &Secret::generate()?, Secret::generate()?)
    }

    pub(crate) fn derive(
        device: DeviceId,
        signing_seed: &Secret,
        kem_seed: Secret,
    ) -> Result<Self, Error> {
        let (kem, kem_public) = derive_kem(&kem_seed)?;
        let signing = SigningKey::from_bytes(signing_seed.expose());
        Ok(Self {
            public: DevicePublicKeys {
                device,
                signing: signing.verifying_key(),
                kem: kem_public,
            },
            signing,
            kem_seed,
            kem,
        })
    }

    #[must_use]
    pub const fn public(&self) -> &DevicePublicKeys {
        &self.public
    }

    /// Bọc để lưu trên chính máy này.
    ///
    /// # Errors
    /// [`Error::ContextMismatch`] khi khóa bọc thuộc thiết bị khác.
    pub fn seal(&self, key: &DeviceWrapKey) -> Result<Vec<u8>, Error> {
        if key.device() != self.public.device {
            return Err(Error::ContextMismatch);
        }
        let mut plain = Zeroizing::new(Vec::with_capacity(64 + KEM_PUBLIC_LEN));
        plain.extend_from_slice(self.signing.as_bytes());
        plain.extend_from_slice(self.kem_seed.expose());
        plain.extend_from_slice(&self.public.kem);
        sealed::seal(
            key.secret().expose(),
            &identity_label(key.device())?,
            &plain,
        )
    }

    /// # Errors
    /// [`Error::Authentication`] khi sai khóa hoặc dữ liệu bị sửa.
    pub fn open(sealed: &[u8], key: &DeviceWrapKey) -> Result<Self, Error> {
        let device = key.device();
        let plain = sealed::open(key.secret().expose(), &identity_label(device)?, sealed)?;
        let mut input = Reader::new(&plain);
        let signing_seed = Secret::from_slice(input.take(32)?)?;
        let kem_seed = Secret::from_slice(input.take(32)?)?;
        let identity = Self::derive(device, &signing_seed, kem_seed)?;
        // Bản thư viện sau dẫn xuất khác đi thì phải lỗi ở đây, không âm thầm đổi khóa.
        if identity.public.kem != input.rest() {
            return Err(Error::Malformed);
        }
        Ok(identity)
    }

    pub(crate) fn sign(&self, label: &[u8], message: &[u8]) -> [u8; SIGNATURE_LEN] {
        self.signing.sign(&signed_bytes(label, message)).to_bytes()
    }

    /// Cấp khóa space cho `recipient` chỉ với view hiện hành đã xác minh độc lập.
    /// The typed snapshot is required; provenance/freshness remain caller duties.
    /// ```compile_fail
    /// use duovault_vault_crypto::{grant::{DeviceIdentity,DevicePublicKeys},keys::ContainerKey};
    /// fn no_membership(owner:&DeviceIdentity, key:&ContainerKey, recipient:&DevicePublicKeys) {
    ///     let _=owner.grant(key,recipient,1);
    /// }
    /// ```
    ///
    /// # Errors
    /// [`Error::ContextMismatch`] khi khóa không phải khóa space hoặc phiên
    /// bản membership bằng 0, snapshot lệch scope/version/issuer/recipient
    /// hoặc recipient không Active.
    pub fn grant(
        &self,
        space: &ContainerKey,
        recipient: &DevicePublicKeys,
        membership_version: u64,
        current: &MemberGrantSnapshot,
    ) -> Result<Vec<u8>, Error> {
        if space.scope().kind() != ContainerKind::Space
            || membership_version == 0
            || current.scope != space.scope()
            || current.membership_version != membership_version
            || current.issuer != self.public.fingerprint()
            || current.recipient != recipient.fingerprint()
            || current.status != GrantMemberStatus::Active
        {
            return Err(Error::ContextMismatch);
        }
        let mut out = GrantHeader {
            scope: space.scope(),
            membership_version,
            granter: self.public.device,
            recipient: recipient.device,
            recipient_fingerprint: recipient.fingerprint(),
        }
        .encode();
        let info = [GRANT_LABEL, out.as_slice()].concat();
        let (encapsulated, wrapped) = hpke()?
            .seal(
                &HpkePublicKey::new(recipient.kem.clone()),
                &info,
                &[],
                space.expose(),
                None,
                None,
                None,
            )
            .map_err(|_| Error::Malformed)?;
        out.bytes(&encapsulated).bytes(&wrapped);
        let signature = self.sign(GRANT_SIGN_LABEL, out.as_slice());
        out.bytes(&signature);
        Ok(out.finish())
    }

    /// Nhận khóa space. `granter` là khóa công khai đã đối chiếu của người cấp.
    /// `expected_scope` là đúng space/epoch đang tin, và
    /// `minimum_membership_version` là mốc dương từ snapshot đáng tin độc lập.
    /// Không dùng chính gói nhận được để tạo hai tham số này. Lớp gọi phải
    /// xác minh nguồn snapshot và quyền cấp trước khi gọi.
    ///
    /// # Errors
    /// [`Error::ContextMismatch`] khi gói không dành cho máy, space hay người
    /// cấp này, epoch lệch, hoặc membership thấp hơn mốc dương đã cho;
    /// [`Error::Authentication`] khi chữ ký hoặc bản mã sai.
    pub fn accept_grant(
        &self,
        grant: &[u8],
        expected_scope: Scope,
        minimum_membership_version: u64,
        granter: &DevicePublicKeys,
    ) -> Result<AcceptedGrant, Error> {
        let signed_len = grant
            .len()
            .checked_sub(SIGNATURE_LEN)
            .ok_or(Error::Malformed)?;
        let (signed, signature) = grant.split_at(signed_len);
        let mut input = Reader::new(signed);
        let header = GrantHeader::decode(&mut input)?;
        let encapsulated = input.take(ENCAPSULATED_LEN)?;
        let sealed = input.take(SEALED_KEY_LEN)?;
        input.end()?;
        if header.scope != expected_scope
            || minimum_membership_version == 0
            || header.membership_version < minimum_membership_version
            || header.granter != granter.device
            || header.recipient != self.public.device
            || header.recipient_fingerprint != self.public.fingerprint()
        {
            return Err(Error::ContextMismatch);
        }
        granter.verify(
            GRANT_SIGN_LABEL,
            signed,
            signature.try_into().map_err(|_| Error::Malformed)?,
        )?;
        let info = [GRANT_LABEL, header.encode().as_slice()].concat();
        let key = Zeroizing::new(
            hpke()?
                .open(
                    encapsulated,
                    &self.kem,
                    &info,
                    &[],
                    sealed,
                    None,
                    None,
                    None,
                )
                .map_err(|_| Error::Authentication)?,
        );
        Ok(AcceptedGrant {
            key: ContainerKey::from_slice(header.scope, &key)?,
            membership_version: header.membership_version,
        })
    }
}

/// Khóa đã kiểm đúng scope và không thấp hơn mốc membership được cung cấp.
/// Lớp gọi vẫn chịu trách nhiệm nguồn mốc, quyền hiện hành và lưu mốc bền.
#[derive(Debug)]
pub struct AcceptedGrant {
    pub key: ContainerKey,
    pub membership_version: u64,
}

struct GrantHeader {
    scope: Scope,
    membership_version: u64,
    granter: DeviceId,
    recipient: DeviceId,
    recipient_fingerprint: [u8; 32],
}

impl GrantHeader {
    fn encode(&self) -> Writer {
        let mut out = Writer::begin(GRANT_MAGIC, SUITE);
        self.scope.encode(&mut out);
        out.u64(self.membership_version)
            .bytes(self.granter.as_bytes())
            .bytes(self.recipient.as_bytes())
            .bytes(&self.recipient_fingerprint);
        out
    }

    fn decode(input: &mut Reader<'_>) -> Result<Self, Error> {
        if input.begin(GRANT_MAGIC)? != SUITE {
            return Err(Error::UnsupportedSuite);
        }
        let scope = Scope::decode(input)?;
        if scope.kind() != ContainerKind::Space {
            return Err(Error::Malformed);
        }
        Ok(Self {
            scope,
            membership_version: input.u64()?,
            granter: DeviceId::new(input.array()?)?,
            recipient: DeviceId::new(input.array()?)?,
            recipient_fingerprint: input.array()?,
        })
    }
}

pub(crate) fn derive_kem(seed: &Secret) -> Result<(HpkePrivateKey, Vec<u8>), Error> {
    let (private, public) = hpke()?
        .derive_key_pair(seed.expose())
        .map_err(|_| Error::Malformed)?
        .into_keys();
    let public = public.as_slice().to_vec();
    if public.len() != KEM_PUBLIC_LEN {
        return Err(Error::Malformed);
    }
    Ok((private, public))
}

/// Đóng gói thử rồi bỏ kết quả: thư viện tự kiểm khóa khi đóng gói, nên không phải
/// viết lại phép kiểm ở đây. Khóa hỏng lộ ra lúc nhận, không phải lúc cấp.
fn check_kem(public: &[u8]) -> Result<(), Error> {
    hpke()?
        .send_export(
            &HpkePublicKey::new(public.to_vec()),
            &[],
            None,
            None,
            None,
            &[],
            32,
        )
        .map(|(_, exported)| drop(Zeroizing::new(exported)))
        .map_err(|_| Error::Malformed)
}

pub(crate) fn hpke() -> Result<Hpke<HpkeLibcrux>, Error> {
    Hpke::try_new(
        Mode::Base,
        KemAlgorithm::XWingDraft06,
        KdfAlgorithm::HkdfSha256,
        AeadAlgorithm::ChaCha20Poly1305,
    )
    .map_err(|_| Error::Random)
}

/// Danh tính không thuộc két hay space nào; dùng ID thiết bị làm phạm vi, và
/// mục đích riêng ngăn dùng lẫn với khe khóa két.
fn identity_label(device: DeviceId) -> Result<Label<'static>, Error> {
    Ok(Label {
        purpose: Purpose::DeviceIdentity,
        scope: Scope::new(
            ContainerKind::Vault,
            ContainerId::new(*device.as_bytes())?,
            1,
        )?,
        subject: *device.as_bytes(),
        version: 1,
        bound: &[],
    })
}

#[cfg(test)]
#[test]
fn seeded_unsigned_grant_header_roundtrips() {
    use crate::parser_cases;
    let scope = Scope::new(ContainerKind::Space, ContainerId::new([9; 16]).unwrap(), 1).unwrap();
    let header = GrantHeader {
        scope,
        membership_version: 1,
        granter: DeviceId::new([1; 16]).unwrap(),
        recipient: DeviceId::new([2; 16]).unwrap(),
        recipient_fingerprint: [3; 32],
    };
    let encoded = header.encode().finish();
    parser_cases::exercise(&encoded, |candidate| {
        let mut reader = Reader::new(candidate);
        if let Ok(parsed) = GrantHeader::decode(&mut reader)
            && reader.end().is_ok()
        {
            assert_eq!(parsed.encode().finish(), candidate);
        }
    });
}

#[cfg(test)]
#[path = "h5_grant_exposure.rs"]
mod h5_grant_exposure;

#[cfg(test)]
#[path = "grant_conformance_controls.rs"]
mod conformance_controls;
