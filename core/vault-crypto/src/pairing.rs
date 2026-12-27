//! Ghép cặp hai máy của cùng một người để chuyển két (FR-02a).
//!
//! ```text
//! máy mới                                    máy cũ (đang giữ két)
//! tạo lời mời, hiện QR      ── QR ──────────▶ quét; lời mời tải qua server
//!                           ◀─ tin 1 ──────── X-Wing tới khóa dùng một lần + Noise e
//! Noise e, ee               ── tin 2 ───────▶
//! hiện mã đối chiếu                           hiện mã đối chiếu
//!                           ◀─ tin 3 ──────── khóa chuyển, điều khoản, chữ ký
//! ```
//!
//! `Noise_NNpsk0_25519_ChaChaPoly_SHA256`. PSK = HKDF(bí mật trong QR, bí mật
//! X-Wing), nên người nghe lén phải phá cả X25519 lẫn ML-KEM **và** có ảnh QR.
//!
//! Máy cũ nhận diện máy mới qua mã băm lời mời trong QR. Chiều ngược lại yếu
//! hơn: ai chụp được QR có thể đóng vai máy cũ và đẩy sang một két lạ. Vì vậy
//! máy mới chỉ nhận sau khi người dùng thấy cùng một mã trên cả hai máy.

use hpke_rs::{HpkePrivateKey, HpkePublicKey};
use sha2::{Digest, Sha256};
use snow::{Builder, HandshakeState, TransportState};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::codec::{Reader, Writer};
use crate::grant::{
    DeviceIdentity, DevicePublicKeys, ENCAPSULATED_LEN, KEM_PUBLIC_LEN, SIGNATURE_LEN, derive_kem,
    hpke,
};
use crate::keys::{Secret, opaque_debug};
use crate::transfer::{IncomingTransfer, OutgoingTransfer, Terms};
use crate::vault::VaultSource;
use crate::{Error, TransferId};

pub const QR_LEN: usize = 8 + 16 + 32 + 32;
/// Hạn ghép cặp (FR-02a). Server cũng phải giữ hạn này: giờ máy khách sửa được.
pub const PAIRING_SECONDS: u64 = 15 * 60;

/// X-Wing, HKDF-SHA256, Noise `NNpsk0` với X25519, ChaCha20-Poly1305 và SHA-256.
const SUITE: u16 = 1;
const OFFER_MAGIC: [u8; 4] = *b"DVPO";
const QR_MAGIC: [u8; 4] = *b"DVQR";
const FIRST_MAGIC: [u8; 4] = *b"DVP1";
const REPLY_MAGIC: [u8; 4] = *b"DVP2";
const FINAL_MAGIC: [u8; 4] = *b"DVP3";
const NOISE: &str = "Noise_NNpsk0_25519_ChaChaPoly_SHA256";
/// Khóa tạm 32 byte và tag của nội dung rỗng.
const NOISE_LEN: usize = 32 + 16;
const OFFER_BODY_LEN: usize = 8 + 16 + 8 + DevicePublicKeys::ENCODED_LEN + KEM_PUBLIC_LEN;
const FINAL_BODY_LEN: usize = 32 + Terms::ENCODED_LEN + DevicePublicKeys::ENCODED_LEN;

const OFFER_SIGN_LABEL: &[u8] = b"duetvault/pairing/v1/offer\0";
const OFFER_HASH_LABEL: &[u8] = b"duetvault/pairing/v1/offer-hash\0";
const KEM_LABEL: &[u8] = b"duetvault/pairing/v1/kem\0";
const PSK_LABEL: &[u8] = b"duetvault/pairing/v1/psk\0";
const PROLOGUE_LABEL: &[u8] = b"duetvault/pairing/v1/prologue\0";
const CODE_LABEL: &[u8] = b"duetvault/pairing/v1/code\0";
const SOURCE_SIGN_LABEL: &[u8] = b"duetvault/pairing/v1/source\0";

/// Mã hai người so trên hai màn hình: tám chữ số, hai nhóm bốn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmationCode(String);

impl ConfirmationCode {
    fn new(handshake_hash: &[u8]) -> Result<Self, Error> {
        let digest = Sha256::new()
            .chain_update(CODE_LABEL)
            .chain_update(handshake_hash)
            .finalize();
        let number = Reader::new(&digest).u64()? % 100_000_000;
        Ok(Self(format!(
            "{:04} {:04}",
            number / 10_000,
            number % 10_000
        )))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Lời mời đang chờ trên máy mới. Chỉ nằm trong bộ nhớ và dùng đúng một lần:
/// tin đầu tiên, kể cả tin hỏng, đều tiêu hao nó.
pub struct PairingOffer {
    transfer: TransferId,
    expires_at: u64,
    offer: Vec<u8>,
    offer_hash: [u8; 32],
    secret: Secret,
    kem: HpkePrivateKey,
}
opaque_debug!(PairingOffer);

impl PairingOffer {
    /// # Errors
    /// [`Error::Random`].
    pub fn create(
        identity: &DeviceIdentity,
        transfer: TransferId,
        now: u64,
    ) -> Result<Self, Error> {
        Self::with_material(
            identity,
            transfer,
            now.saturating_add(PAIRING_SECONDS),
            Secret::generate()?,
            &Secret::generate()?,
        )
    }

    pub(crate) fn with_material(
        identity: &DeviceIdentity,
        transfer: TransferId,
        expires_at: u64,
        secret: Secret,
        kem_seed: &Secret,
    ) -> Result<Self, Error> {
        let (kem, kem_public) = derive_kem(kem_seed)?;
        let mut out = Writer::begin(OFFER_MAGIC, SUITE);
        out.bytes(transfer.as_bytes())
            .u64(expires_at)
            .bytes(&identity.public().to_bytes())
            .bytes(&kem_public);
        let signature = identity.sign(OFFER_SIGN_LABEL, out.as_slice());
        out.bytes(&signature);
        let offer = out.finish();
        Ok(Self {
            transfer,
            expires_at,
            offer_hash: hash(OFFER_HASH_LABEL, &offer),
            offer,
            secret,
            kem,
        })
    }

    /// Phần công khai, gửi qua server hoặc mạng cục bộ.
    #[must_use]
    pub fn offer(&self) -> &[u8] {
        &self.offer
    }

    /// Nội dung QR. Là bí mật: chỉ hiện trên màn hình, không ghi log, không gửi.
    #[must_use]
    pub fn qr(&self) -> Zeroizing<Vec<u8>> {
        let mut head = Writer::begin(QR_MAGIC, SUITE);
        head.bytes(self.transfer.as_bytes()).bytes(&self.offer_hash);
        let mut out = Zeroizing::new(Vec::with_capacity(QR_LEN));
        out.extend_from_slice(head.as_slice());
        out.extend_from_slice(self.secret.expose());
        out
    }

    /// Nhận tin 1, trả tin 2.
    ///
    /// # Errors
    /// [`Error::Expired`]; [`Error::Authentication`] khi bên kia không có QR này.
    pub fn respond(self, first: &[u8], now: u64) -> Result<(DestinationPairing, Vec<u8>), Error> {
        self.respond_with(first, now, None)
    }

    pub(crate) fn respond_with(
        self,
        first: &[u8],
        now: u64,
        ephemeral: Option<&[u8; 32]>,
    ) -> Result<(DestinationPairing, Vec<u8>), Error> {
        if now >= self.expires_at {
            return Err(Error::Expired);
        }
        let mut input = begin(first, FIRST_MAGIC)?;
        let encapsulated = input.take(ENCAPSULATED_LEN)?;
        let message: [u8; NOISE_LEN] = input.array()?;
        input.end()?;
        let shared = Zeroizing::new(
            hpke()?
                .receiver_export(
                    encapsulated,
                    &self.kem,
                    &[KEM_LABEL, &self.offer_hash].concat(),
                    None,
                    None,
                    None,
                    &[],
                    32,
                )
                .map_err(|_| Error::Authentication)?,
        );
        let mut noise = handshake(
            &self.secret,
            &shared,
            &self.offer_hash,
            encapsulated,
            ephemeral,
            false,
        )?;
        noise
            .read_message(&message, &mut [0; NOISE_LEN])
            .map_err(|_| Error::Authentication)?;
        let mut reply = [0; NOISE_LEN];
        noise
            .write_message(&[], &mut reply)
            .map_err(|_| Error::Random)?;
        let mut out = Writer::begin(REPLY_MAGIC, SUITE);
        out.bytes(&reply);
        let handshake_hash = noise_hash(&noise)?;
        Ok((
            DestinationPairing {
                transfer: self.transfer,
                code: ConfirmationCode::new(&handshake_hash)?,
                handshake_hash,
                channel: noise.into_transport_mode().map_err(|_| Error::Malformed)?,
            },
            out.finish(),
        ))
    }
}

/// Máy mới, chờ tin 3.
pub struct DestinationPairing {
    transfer: TransferId,
    code: ConfirmationCode,
    handshake_hash: [u8; 32],
    channel: TransportState,
}
opaque_debug!(DestinationPairing);

impl DestinationPairing {
    #[must_use]
    pub const fn code(&self) -> &ConfirmationCode {
        &self.code
    }

    /// # Errors
    /// [`Error::Authentication`] khi tin hoặc chữ ký sai;
    /// [`Error::ContextMismatch`] khi điều khoản dành cho phiên hay máy khác.
    pub fn receive(
        mut self,
        message: &[u8],
        identity: &DeviceIdentity,
    ) -> Result<UnconfirmedTransfer, Error> {
        let sealed = begin(message, FINAL_MAGIC)?.rest();
        if sealed.len() != FINAL_BODY_LEN + SIGNATURE_LEN + 16 {
            return Err(Error::Malformed);
        }
        let mut plain = Zeroizing::new(vec![0; sealed.len()]);
        let len = self
            .channel
            .read_message(sealed, &mut plain)
            .map_err(|_| Error::Authentication)?;
        let (body, signature) = plain[..len]
            .split_at_checked(FINAL_BODY_LEN)
            .ok_or(Error::Malformed)?;
        let mut input = Reader::new(body);
        let key = Secret::from_slice(input.take(32)?)?;
        let terms = Terms::from_bytes(input.take(Terms::ENCODED_LEN)?)?;
        let source = DevicePublicKeys::from_bytes(input.rest())?;
        source.verify(
            SOURCE_SIGN_LABEL,
            &source_message(&self.handshake_hash, body),
            signature.try_into().map_err(|_| Error::Malformed)?,
        )?;
        if terms.transfer() != self.transfer
            || terms.destination() != identity.public().fingerprint()
            || source.device() == identity.public().device()
        {
            return Err(Error::ContextMismatch);
        }
        Ok(UnconfirmedTransfer {
            code: self.code,
            transfer: IncomingTransfer::new(key, terms, source),
        })
    }
}

/// Kênh đã thông nhưng **chưa** biết bên kia có đúng là máy cũ không.
#[derive(Debug)]
pub struct UnconfirmedTransfer {
    code: ConfirmationCode,
    transfer: IncomingTransfer,
}

impl UnconfirmedTransfer {
    #[must_use]
    pub const fn code(&self) -> &ConfirmationCode {
        &self.code
    }

    /// Khóa của bên gửi, để đối chiếu với danh sách thiết bị của tài khoản.
    #[must_use]
    pub const fn source(&self) -> &DevicePublicKeys {
        self.transfer.source()
    }

    /// Chỉ gọi khi người dùng đã thấy mã này trên **màn hình máy cũ**.
    #[must_use]
    pub fn confirm(self) -> IncomingTransfer {
        self.transfer
    }
}

/// Máy cũ, sau khi quét QR.
pub struct SourcePairing {
    transfer: TransferId,
    destination: DevicePublicKeys,
    noise: HandshakeState,
}
opaque_debug!(SourcePairing);

impl SourcePairing {
    /// Kiểm lời mời theo QR và tạo tin 1. Lớp gọi phải xác thực lại người dùng
    /// trước bước này (FR-02a).
    ///
    /// # Errors
    /// [`Error::Authentication`] khi lời mời không khớp QR; [`Error::Expired`].
    pub fn scan(qr: &[u8], offer: &[u8], now: u64) -> Result<(Self, Vec<u8>), Error> {
        Self::scan_with(qr, offer, now, None)
    }

    fn scan_with(
        qr: &[u8],
        offer: &[u8],
        now: u64,
        ephemeral: Option<&[u8; 32]>,
    ) -> Result<(Self, Vec<u8>), Error> {
        let mut input = begin(qr, QR_MAGIC)?;
        let transfer = TransferId::new(input.array()?)?;
        let expected: [u8; 32] = input.array()?;
        let secret = Secret::from_slice(input.rest())?;
        let offer_hash = hash(OFFER_HASH_LABEL, offer);
        if !bool::from(offer_hash.ct_eq(&expected)) {
            return Err(Error::Authentication);
        }
        let (body, signature) = offer
            .split_at_checked(OFFER_BODY_LEN)
            .ok_or(Error::Malformed)?;
        let mut input = begin(body, OFFER_MAGIC)?;
        if TransferId::new(input.array()?)? != transfer {
            return Err(Error::ContextMismatch);
        }
        let expires_at = input.u64()?;
        let destination = DevicePublicKeys::from_bytes(input.take(DevicePublicKeys::ENCODED_LEN)?)?;
        destination.verify(
            OFFER_SIGN_LABEL,
            body,
            signature.try_into().map_err(|_| Error::Malformed)?,
        )?;
        if now >= expires_at {
            return Err(Error::Expired);
        }
        let (encapsulated, shared) = hpke()?
            .send_export(
                &HpkePublicKey::new(input.rest().to_vec()),
                &[KEM_LABEL, &offer_hash].concat(),
                None,
                None,
                None,
                &[],
                32,
            )
            .map_err(|_| Error::Malformed)?;
        let shared = Zeroizing::new(shared);
        let mut noise = handshake(
            &secret,
            &shared,
            &offer_hash,
            &encapsulated,
            ephemeral,
            true,
        )?;
        let mut first = [0; NOISE_LEN];
        noise
            .write_message(&[], &mut first)
            .map_err(|_| Error::Random)?;
        let mut out = Writer::begin(FIRST_MAGIC, SUITE);
        out.bytes(&encapsulated).bytes(&first);
        let pairing = Self {
            transfer,
            destination,
            noise,
        };
        Ok((pairing, out.finish()))
    }

    /// # Errors
    /// [`Error::Authentication`] khi tin 2 không đến từ máy đã hiện QR.
    pub fn read_reply(mut self, reply: &[u8]) -> Result<VerifiedDestination, Error> {
        let mut input = begin(reply, REPLY_MAGIC)?;
        let message: [u8; NOISE_LEN] = input.array()?;
        input.end()?;
        self.noise
            .read_message(&message, &mut [0; NOISE_LEN])
            .map_err(|_| Error::Authentication)?;
        let handshake_hash = noise_hash(&self.noise)?;
        Ok(VerifiedDestination {
            transfer: self.transfer,
            destination: self.destination,
            code: ConfirmationCode::new(&handshake_hash)?,
            handshake_hash,
            channel: self
                .noise
                .into_transport_mode()
                .map_err(|_| Error::Malformed)?,
        })
    }
}

/// Máy cũ, đã chắc bên kia là máy hiện QR.
pub struct VerifiedDestination {
    transfer: TransferId,
    destination: DevicePublicKeys,
    code: ConfirmationCode,
    handshake_hash: [u8; 32],
    channel: TransportState,
}
opaque_debug!(VerifiedDestination);

impl VerifiedDestination {
    #[must_use]
    pub const fn code(&self) -> &ConfirmationCode {
        &self.code
    }

    /// Lớp gọi phải đối chiếu đây là thiết bị đã xác minh của cùng tài khoản.
    #[must_use]
    pub const fn destination(&self) -> &DevicePublicKeys {
        &self.destination
    }

    /// Tạo tin 3 và gói chuyển. Chỉ gọi sau khi người dùng đồng ý với đúng máy.
    ///
    /// # Errors
    /// Lỗi của [`VaultSource`] khi két không tự mở lại được, hoặc
    /// [`Error::Random`].
    pub fn send(
        mut self,
        identity: &DeviceIdentity,
        vault: &VaultSource<'_>,
    ) -> Result<OutgoingTransfer, Error> {
        let key = Secret::generate()?;
        let (terms, package) =
            crate::transfer::pack(&key, self.transfer, &self.destination, vault)?;
        let mut body = Zeroizing::new(Vec::with_capacity(FINAL_BODY_LEN + SIGNATURE_LEN));
        body.extend_from_slice(key.expose());
        body.extend_from_slice(&terms.to_bytes());
        body.extend_from_slice(&identity.public().to_bytes());
        let signature = identity.sign(
            SOURCE_SIGN_LABEL,
            &source_message(&self.handshake_hash, &body),
        );
        body.extend_from_slice(&signature);
        let mut sealed = vec![0; body.len() + 16];
        self.channel
            .write_message(&body, &mut sealed)
            .map_err(|_| Error::Malformed)?;
        let mut message = Writer::begin(FINAL_MAGIC, SUITE);
        message.bytes(&sealed);
        Ok(OutgoingTransfer {
            message: message.finish(),
            package,
            terms,
        })
    }
}

fn begin(bytes: &[u8], magic: [u8; 4]) -> Result<Reader<'_>, Error> {
    let mut input = Reader::new(bytes);
    if input.begin(magic)? != SUITE {
        return Err(Error::UnsupportedSuite);
    }
    Ok(input)
}

fn handshake(
    secret: &Secret,
    shared: &[u8],
    offer_hash: &[u8; 32],
    encapsulated: &[u8],
    ephemeral: Option<&[u8; 32]>,
    initiator: bool,
) -> Result<HandshakeState, Error> {
    let mut psk = Zeroizing::new([0; 32]);
    hkdf::Hkdf::<Sha256>::new(Some(secret.expose()), shared)
        .expand_multi_info(&[PSK_LABEL, offer_hash, encapsulated], psk.as_mut())
        .map_err(|_| Error::Malformed)?;
    let prologue = [PROLOGUE_LABEL, offer_hash, encapsulated].concat();
    let params = NOISE.parse().map_err(|_| Error::UnsupportedSuite)?;
    let mut builder = Builder::new(params)
        .psk(0, &psk)
        .and_then(|builder| builder.prologue(&prologue))
        .map_err(|_| Error::Malformed)?;
    if let Some(key) = ephemeral {
        builder = builder.fixed_ephemeral_key_for_testing_only(key);
    }
    if initiator {
        builder.build_initiator()
    } else {
        builder.build_responder()
    }
    .map_err(|_| Error::Malformed)
}

fn noise_hash(noise: &HandshakeState) -> Result<[u8; 32], Error> {
    noise
        .get_handshake_hash()
        .try_into()
        .map_err(|_| Error::Malformed)
}

/// Chữ ký buộc danh tính máy cũ vào đúng kênh này: không chép sang phiên khác được.
fn source_message(handshake_hash: &[u8; 32], body: &[u8]) -> Zeroizing<Vec<u8>> {
    Zeroizing::new([handshake_hash, body].concat())
}

fn hash(label: &[u8], bytes: &[u8]) -> [u8; 32] {
    Sha256::new()
        .chain_update(label)
        .chain_update(bytes)
        .finalize()
        .into()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::keys::ContainerKey;
    use crate::manifest::{Change, Manifest};
    use crate::{ContainerId, ContainerKind, DeviceId, Scope};

    pub(crate) struct Owner {
        pub(crate) identity: DeviceIdentity,
        key: ContainerKey,
        metadata: Vec<u8>,
        manifest: Vec<u8>,
    }

    impl Owner {
        pub(crate) fn new() -> Self {
            let identity = device(1);
            let id = ContainerId::new([9; 16]).unwrap();
            let scope = Scope::new(ContainerKind::Vault, id, 1).unwrap();
            let key = ContainerKey::generate(scope).unwrap();
            let change = Change {
                scope,
                policy_version: 1,
                membership_version: 1,
                created_at: 1,
            };
            Self {
                metadata: key.create_metadata_key().unwrap().1,
                manifest: Manifest::sign(&identity, None, change, Vec::new()).unwrap(),
                identity,
                key,
            }
        }

        pub(crate) fn source(&self) -> VaultSource<'_> {
            VaultSource {
                key: &self.key,
                wrapped_metadata_key: &self.metadata,
                manifest: &self.manifest,
                signer: self.identity.public(),
            }
        }
    }

    fn device(id: u8) -> DeviceIdentity {
        DeviceIdentity::generate(DeviceId::new([id; 16]).unwrap()).unwrap()
    }

    fn transfer(id: u8) -> TransferId {
        TransferId::new([id; 16]).unwrap()
    }

    /// Máy lạ tự hiện QR nhưng ghi khóa công khai của một máy đã xác minh. Nó giữ
    /// khóa KEM dùng một lần, nên không có chữ ký này thì nó nhận được cả két.
    #[test]
    fn a_phone_cannot_offer_under_another_identity() {
        let (verified, thief) = (device(2), device(3));
        let mut offer = PairingOffer::create(&verified, transfer(5), 0).unwrap();
        offer.offer.truncate(OFFER_BODY_LEN);
        let forged = thief.sign(OFFER_SIGN_LABEL, &offer.offer);
        offer.offer.extend_from_slice(&forged);
        offer.offer_hash = hash(OFFER_HASH_LABEL, &offer.offer);
        assert_eq!(
            SourcePairing::scan(&offer.qr(), offer.offer(), 0).err(),
            Some(Error::Authentication)
        );
    }

    fn receive_from(
        claimed: &DevicePublicKeys,
        signer: &DeviceIdentity,
        sent_as: TransferId,
        signed_hash: Option<[u8; 32]>,
    ) -> Result<(), Error> {
        let (owner, phone) = (Owner::new(), device(2));
        let offer = PairingOffer::create(&phone, transfer(5), 0).unwrap();
        let (source, first) = SourcePairing::scan(&offer.qr(), offer.offer(), 0).unwrap();
        let (destination, reply) = offer.respond(&first, 0).unwrap();
        let mut source = source.read_reply(&reply).unwrap();
        let key = Secret::generate().unwrap();
        let (terms, _) =
            crate::transfer::pack(&key, sent_as, phone.public(), &owner.source()).unwrap();
        let mut body = [
            key.expose().as_slice(),
            &terms.to_bytes(),
            &claimed.to_bytes(),
        ]
        .concat();
        let hash = signed_hash.unwrap_or(source.handshake_hash);
        let signature = signer.sign(SOURCE_SIGN_LABEL, &source_message(&hash, &body));
        body.extend_from_slice(&signature);
        let mut sealed = vec![0; body.len() + 16];
        source.channel.write_message(&body, &mut sealed).unwrap();
        let mut message = Writer::begin(FINAL_MAGIC, SUITE);
        message.bytes(&sealed);
        destination.receive(&message.finish(), &phone).map(drop)
    }

    #[test]
    fn a_source_must_prove_its_identity_in_this_session() {
        let (old_phone, thief) = (device(1), device(3));
        let known = old_phone.public();
        receive_from(known, &old_phone, transfer(5), None).unwrap();
        // Người chụp QR mạo nhận là máy cũ của tài khoản.
        assert_eq!(
            receive_from(known, &thief, transfer(5), None),
            Err(Error::Authentication)
        );
        // Chữ ký thật của máy cũ, chép từ một phiên khác.
        assert_eq!(
            receive_from(known, &old_phone, transfer(5), Some([1; 32])),
            Err(Error::Authentication)
        );
        assert_eq!(
            receive_from(known, &old_phone, transfer(6), None),
            Err(Error::ContextMismatch)
        );
    }
}
