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
//!
//! Mã phải chịu được kẻ đứng giữa có đủ thời gian tính toán: nó chỉ có 10^8 giá
//! trị, nên ai được chọn đầu vào sau cùng sẽ thử tới khi hai màn hình trùng nhau.
//! Lời mời vì vậy cam kết trước một số ngẫu nhiên, tin 2 mới mở ra, và mã chỉ
//! phụ thuộc lời mời, tin 1 và số đó. Máy mới đã bị buộc trước khi thấy tin 1;
//! máy cũ gửi tin 1 khi chưa biết số. Mỗi lần quét kẻ gian chỉ đoán được một lần.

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
use crate::transfer::{IncomingTransfer, OutgoingTransfer, Session, Terms};
use crate::vault::VaultSource;
use crate::{Error, TransferId};

pub const QR_LEN: usize = 8 + 16 + 32 + 32;
/// Hạn ghép cặp (FR-02a). Server cũng phải giữ hạn này: giờ máy khách sửa được.
pub const PAIRING_SECONDS: u64 = 15 * 60;
/// Hạn xa nhất máy cũ chấp nhận: gấp đôi, để đồng hồ hai máy lệch nhau vẫn ghép
/// được.
const MAX_OFFER_SECONDS: u64 = 2 * PAIRING_SECONDS;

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
const REPLY_LEN: usize = NOISE_LEN + 32;
const OFFER_BODY_LEN: usize = 8 + 16 + 8 + 32 + DevicePublicKeys::ENCODED_LEN + KEM_PUBLIC_LEN;
const FINAL_BODY_LEN: usize = 32 + Terms::ENCODED_LEN + DevicePublicKeys::ENCODED_LEN;

const OFFER_SIGN_LABEL: &[u8] = b"duetvault/pairing/v1/offer\0";
const OFFER_HASH_LABEL: &[u8] = b"duetvault/pairing/v1/offer-hash\0";
const COMMIT_LABEL: &[u8] = b"duetvault/pairing/v1/commit\0";
const KEM_LABEL: &[u8] = b"duetvault/pairing/v1/kem\0";
const PSK_LABEL: &[u8] = b"duetvault/pairing/v1/psk\0";
const PROLOGUE_LABEL: &[u8] = b"duetvault/pairing/v1/prologue\0";
const CODE_LABEL: &[u8] = b"duetvault/pairing/v1/code\0";
const SOURCE_SIGN_LABEL: &[u8] = b"duetvault/pairing/v1/source\0";

/// Mã hai người so trên hai màn hình: tám chữ số, hai nhóm bốn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmationCode(String);

impl ConfirmationCode {
    /// Cố ý không nhận mã băm bắt tay: nó chứa khóa tạm mà máy mới chọn sau khi
    /// đã thấy tin 1.
    fn new(offer_hash: &[u8; 32], first: &[u8], nonce: &Secret) -> Result<Self, Error> {
        let digest = Sha256::new()
            .chain_update(CODE_LABEL)
            .chain_update(offer_hash)
            .chain_update(first)
            .chain_update(nonce.expose())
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

// In-memory authorization only, never encoded on the wire. The transcript
// binds even sessions with identical transfer IDs and displayed SAS values.
#[derive(Clone, Copy)]
struct ScreenContext {
    transfer: TransferId,
    transcript: [u8; 32],
    source: [u8; 32],
    destination: [u8; 32],
    expires_at: u64,
}
struct ScreenBinding {
    context: ScreenContext,
    confirmed_at: u64,
}
impl ScreenBinding {
    fn permits(&self, expected: ScreenContext, now: u64) -> bool {
        self.context.transfer == expected.transfer
            && self.context.transcript == expected.transcript
            && self.context.source == expected.source
            && self.context.destination == expected.destination
            && self.context.expires_at == expected.expires_at
            && self.confirmed_at <= now
    }
}

/// One-use evidence of the source-side explicit screen-confirmation action.
/// A caller can still call the action without a human actually looking.
/// This is not a proof of human presence or reauthentication.
///
/// ```compile_fail
/// use duovault_vault_crypto::pairing::SendConsent;
/// let _ = SendConsent { binding: panic!() };
/// ```
/// ```compile_fail
/// use duovault_vault_crypto::pairing::SendConsent;
/// fn duplicate(proof: SendConsent) { let _ = proof.clone(); }
/// ```
/// ```compile_fail
/// use duovault_vault_crypto::pairing::SendConsent;
/// fn requires_copy<T: Copy>() {}
/// requires_copy::<SendConsent>();
/// ```
/// ```compile_fail
/// use duovault_vault_crypto::pairing::SendConsent;
/// fn consume(_: SendConsent) {}
/// fn replay(p: SendConsent) { consume(p); consume(p); }
/// ```
pub struct SendConsent {
    binding: ScreenBinding,
}
opaque_debug!(SendConsent);

/// Separate one-use destination-side confirmation; cannot authorize send.
/// ```compile_fail
/// use duovault_vault_crypto::pairing::ReceiveConsent;
/// let _ = ReceiveConsent { binding: panic!() };
/// ```
/// ```compile_fail
/// use duovault_vault_crypto::pairing::ReceiveConsent;
/// fn duplicate(proof: ReceiveConsent) { let _ = proof.clone(); }
/// ```
/// ```compile_fail
/// use duovault_vault_crypto::pairing::ReceiveConsent;
/// fn requires_copy<T: Copy>() {}
/// requires_copy::<ReceiveConsent>();
/// ```
/// ```compile_fail
/// use duovault_vault_crypto::pairing::ReceiveConsent;
/// fn consume(_: ReceiveConsent) {}
/// fn replay(p: ReceiveConsent) { consume(p); consume(p); }
/// ```
pub struct ReceiveConsent {
    binding: ScreenBinding,
}
opaque_debug!(ReceiveConsent);

/// Lời mời đang chờ trên máy mới. Chỉ nằm trong bộ nhớ và dùng đúng một lần:
/// tin đầu tiên, kể cả tin hỏng, đều tiêu hao nó.
pub struct PairingOffer {
    transfer: TransferId,
    expires_at: u64,
    offer: Vec<u8>,
    offer_hash: [u8; 32],
    secret: Secret,
    nonce: Secret,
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
            Secret::generate()?,
            &Secret::generate()?,
        )
    }

    pub(crate) fn with_material(
        identity: &DeviceIdentity,
        transfer: TransferId,
        expires_at: u64,
        secret: Secret,
        nonce: Secret,
        kem_seed: &Secret,
    ) -> Result<Self, Error> {
        let (kem, kem_public) = derive_kem(kem_seed)?;
        let mut out = Writer::begin(OFFER_MAGIC, SUITE);
        out.bytes(transfer.as_bytes())
            .u64(expires_at)
            .bytes(&hash(COMMIT_LABEL, nonce.expose()))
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
            nonce,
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
        let mut reply = [0; REPLY_LEN];
        noise
            .write_message(self.nonce.expose(), &mut reply)
            .map_err(|_| Error::Random)?;
        let mut out = Writer::begin(REPLY_MAGIC, SUITE);
        out.bytes(&reply);
        let handshake_hash = noise_hash(&noise)?;
        Ok((
            DestinationPairing {
                transfer: self.transfer,
                expires_at: self.expires_at,
                code: ConfirmationCode::new(&self.offer_hash, first, &self.nonce)?,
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
    expires_at: u64,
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
    /// [`Error::ContextMismatch`] khi điều khoản dành cho phiên hay máy khác;
    /// [`Error::Expired`].
    pub fn receive(
        mut self,
        message: &[u8],
        identity: &DeviceIdentity,
        now: u64,
    ) -> Result<UnconfirmedTransfer, Error> {
        if now >= self.expires_at {
            return Err(Error::Expired);
        }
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
            || terms.session() != self.handshake_hash
            || terms.destination() != identity.public().fingerprint()
            || source.device() == identity.public().device()
        {
            return Err(Error::ContextMismatch);
        }
        Ok(UnconfirmedTransfer {
            code: self.code,
            expires_at: self.expires_at,
            screen_confirmed: false,
            transfer: IncomingTransfer::new(key, terms, source),
        })
    }
}

/// Kênh đã thông nhưng **chưa** biết bên kia có đúng là máy cũ không.
#[derive(Debug)]
pub struct UnconfirmedTransfer {
    code: ConfirmationCode,
    expires_at: u64,
    screen_confirmed: bool,
    transfer: IncomingTransfer,
}

impl UnconfirmedTransfer {
    #[must_use]
    pub const fn code(&self) -> &ConfirmationCode {
        &self.code
    }

    /// Khóa của bên gửi, để hiện tên máy cho người dùng.
    #[must_use]
    pub const fn source(&self) -> &DevicePublicKeys {
        self.transfer.source()
    }

    fn screen_context(&self) -> ScreenContext {
        ScreenContext {
            transfer: self.transfer.terms().transfer(),
            transcript: self.transfer.terms().session(),
            source: self.transfer.source().fingerprint(),
            destination: self.transfer.terms().destination(),
            expires_at: self.expires_at,
        }
    }

    /// Record the explicit action after comparing the displayed code and
    /// selecting the independently verified source. Only one successful
    /// confirmation per state; the resulting token is consumed by confirm.
    /// # Errors
    /// Expired, repeated action, wrong selected source or mismatched code.
    pub fn confirm_screen(
        &mut self,
        compared_code: &str,
        selected_source: &DevicePublicKeys,
        now: u64,
    ) -> Result<ReceiveConsent, Error> {
        if now >= self.expires_at {
            return Err(Error::Expired);
        }
        if self.screen_confirmed || selected_source != self.source() {
            return Err(Error::ContextMismatch);
        }
        if self.code.as_str() != compared_code {
            return Err(Error::Authentication);
        }
        self.screen_confirmed = true;
        Ok(ReceiveConsent {
            binding: ScreenBinding {
                context: self.screen_context(),
                confirmed_at: now,
            },
        })
    }

    /// Consume the matching one-use screen confirmation. `account` is the
    /// independently verified device-key list, not evidence of screen consent.
    /// ```compile_fail
    /// use duovault_vault_crypto::{pairing::UnconfirmedTransfer, grant::DevicePublicKeys};
    /// fn no_consent(state: UnconfirmedTransfer, account: &[DevicePublicKeys]) {
    ///     let _ = state.confirm(account, 1);
    /// }
    /// ```
    ///
    /// # Errors
    /// [`Error::ContextMismatch`] khi bên gửi không thuộc `account`;
    /// [`Error::Expired`].
    // Ownership is intentional: consume the non-cloneable confirmation token.
    #[allow(clippy::needless_pass_by_value)]
    pub fn confirm(
        self,
        account: &[DevicePublicKeys],
        consent: ReceiveConsent,
        now: u64,
    ) -> Result<IncomingTransfer, Error> {
        if now >= self.expires_at {
            return Err(Error::Expired);
        }
        if !self.screen_confirmed || !consent.binding.permits(self.screen_context(), now) {
            return Err(Error::ContextMismatch);
        }
        if account.contains(self.transfer.source()) {
            Ok(self.transfer)
        } else {
            Err(Error::ContextMismatch)
        }
    }
}

/// Máy cũ, sau khi quét QR.
pub struct SourcePairing {
    transfer: TransferId,
    expires_at: u64,
    offer_hash: [u8; 32],
    commitment: [u8; 32],
    first: Vec<u8>,
    destination: DevicePublicKeys,
    noise: HandshakeState,
}
opaque_debug!(SourcePairing);

impl SourcePairing {
    /// Kiểm lời mời theo QR và tạo tin 1. Lớp gọi phải xác thực lại người dùng
    /// trước bước này (FR-02a).
    ///
    /// # Errors
    /// [`Error::Authentication`] khi lời mời không khớp QR; [`Error::Expired`] khi
    /// lời mời đã hết hạn hoặc tự ghi hạn quá xa.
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
        let commitment = input.array()?;
        let destination = DevicePublicKeys::from_bytes(input.take(DevicePublicKeys::ENCODED_LEN)?)?;
        destination.verify(
            OFFER_SIGN_LABEL,
            body,
            signature.try_into().map_err(|_| Error::Malformed)?,
        )?;
        // Máy mới tự ghi hạn, nên máy cũ phải tự đặt trần.
        if now >= expires_at || expires_at - now > MAX_OFFER_SECONDS {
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
        let first = out.finish();
        let pairing = Self {
            transfer,
            expires_at,
            offer_hash,
            commitment,
            first: first.clone(),
            destination,
            noise,
        };
        Ok((pairing, first))
    }

    /// # Errors
    /// [`Error::Authentication`] khi tin 2 không đến từ máy đã hiện QR, hoặc số
    /// mở ra khác số đã cam kết; [`Error::Expired`].
    pub fn read_reply(mut self, reply: &[u8], now: u64) -> Result<VerifiedDestination, Error> {
        if now >= self.expires_at {
            return Err(Error::Expired);
        }
        let mut input = begin(reply, REPLY_MAGIC)?;
        let message: [u8; REPLY_LEN] = input.array()?;
        input.end()?;
        let mut plain = Zeroizing::new([0; REPLY_LEN]);
        let len = self
            .noise
            .read_message(&message, plain.as_mut())
            .map_err(|_| Error::Authentication)?;
        let nonce = Secret::from_slice(&plain[..len])?;
        if !bool::from(hash(COMMIT_LABEL, nonce.expose()).ct_eq(&self.commitment)) {
            return Err(Error::Authentication);
        }
        let handshake_hash = noise_hash(&self.noise)?;
        Ok(VerifiedDestination {
            transfer: self.transfer,
            destination: self.destination,
            expires_at: self.expires_at,
            code: ConfirmationCode::new(&self.offer_hash, &self.first, &nonce)?,
            screen_confirmed: false,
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
    expires_at: u64,
    destination: DevicePublicKeys,
    code: ConfirmationCode,
    screen_confirmed: bool,
    handshake_hash: [u8; 32],
    channel: TransportState,
}
opaque_debug!(VerifiedDestination);

impl VerifiedDestination {
    #[must_use]
    pub const fn code(&self) -> &ConfirmationCode {
        &self.code
    }

    /// Khóa của máy nhận, để hiện tên máy cho người dùng.
    #[must_use]
    pub const fn destination(&self) -> &DevicePublicKeys {
        &self.destination
    }

    fn screen_context(&self, source: &DevicePublicKeys) -> ScreenContext {
        ScreenContext {
            transfer: self.transfer,
            transcript: self.handshake_hash,
            source: source.fingerprint(),
            destination: self.destination.fingerprint(),
            expires_at: self.expires_at,
        }
    }

    /// Record the explicit action after the user compares both displays and
    /// selects this local source. The caller still owns actual human interaction.
    /// # Errors
    /// Expired, repeated confirmation or mismatched code.
    pub fn confirm_screen(
        &mut self,
        compared_code: &str,
        selected_source: &DevicePublicKeys,
        now: u64,
    ) -> Result<SendConsent, Error> {
        if now >= self.expires_at {
            return Err(Error::Expired);
        }
        if self.screen_confirmed {
            return Err(Error::ContextMismatch);
        }
        if self.code.as_str() != compared_code {
            return Err(Error::Authentication);
        }
        self.screen_confirmed = true;
        Ok(SendConsent {
            binding: ScreenBinding {
                context: self.screen_context(selected_source),
                confirmed_at: now,
            },
        })
    }

    /// Tạo tin 3 và gói chuyển với token xác nhận đúng phiên đã tiêu hao.
    /// `account` là khóa các thiết bị đã xác minh của tài khoản.
    /// ```compile_fail
    /// use duovault_vault_crypto::{pairing::VerifiedDestination,grant::{DeviceIdentity,DevicePublicKeys},vault::VaultSource};
    /// fn no_consent(state: VerifiedDestination, source: &DeviceIdentity, vault: &VaultSource<'_>, account: &[DevicePublicKeys]) {
    ///     let _ = state.send(source, vault, account, 1);
    /// }
    /// ```
    ///
    /// # Errors
    /// [`Error::ContextMismatch`] khi máy nhận không thuộc `account`;
    /// [`Error::Expired`];
    /// Lỗi của [`VaultSource`] khi két không tự mở lại được, hoặc
    /// [`Error::Random`].
    // Ownership is intentional: consume the non-cloneable confirmation token.
    #[allow(clippy::needless_pass_by_value)]
    pub fn send(
        mut self,
        identity: &DeviceIdentity,
        vault: &VaultSource<'_>,
        account: &[DevicePublicKeys],
        consent: SendConsent,
        now: u64,
    ) -> Result<OutgoingTransfer, Error> {
        if now >= self.expires_at {
            return Err(Error::Expired);
        }
        if !self.screen_confirmed
            || !consent
                .binding
                .permits(self.screen_context(identity.public()), now)
        {
            return Err(Error::ContextMismatch);
        }
        if !account.contains(&self.destination) {
            return Err(Error::ContextMismatch);
        }
        let key = Secret::generate()?;
        let session = Session {
            transfer: self.transfer,
            handshake_hash: self.handshake_hash,
        };
        let (terms, package) = crate::transfer::pack(&key, session, &self.destination, vault)?;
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
    use crate::manifest::{Anchor, Change, Manifest};
    use crate::{ContainerId, ContainerKind, DeviceId, Scope};

    pub(crate) struct Owner {
        pub(crate) identity: DeviceIdentity,
        key: ContainerKey,
        metadata: Vec<u8>,
        manifest: Vec<u8>,
        anchor: Anchor,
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
            let manifest = Manifest::sign(&identity, None, change, Vec::new()).unwrap();
            Self {
                anchor: Manifest::open(&manifest, &scope, None, &[], |_| Some(identity.public()))
                    .unwrap()
                    .1,
                metadata: key.create_metadata_key().unwrap().1,
                manifest,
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
                anchor: &self.anchor,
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
        agreed_hash: Option<[u8; 32]>,
    ) -> Result<(), Error> {
        let (owner, phone) = (Owner::new(), device(2));
        let offer = PairingOffer::create(&phone, transfer(5), 0).unwrap();
        let (source, first) = SourcePairing::scan(&offer.qr(), offer.offer(), 0).unwrap();
        let (destination, reply) = offer.respond(&first, 0).unwrap();
        let mut source = source.read_reply(&reply, 0).unwrap();
        let session = Session {
            transfer: sent_as,
            handshake_hash: agreed_hash.unwrap_or(source.handshake_hash),
        };
        let key = Secret::generate().unwrap();
        let (terms, _) =
            crate::transfer::pack(&key, session, phone.public(), &owner.source()).unwrap();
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
        destination.receive(&message.finish(), &phone, 0).map(drop)
    }

    #[test]
    fn a_source_must_prove_its_identity_in_this_session() {
        let (old_phone, thief) = (device(1), device(3));
        let known = old_phone.public();
        receive_from(known, &old_phone, transfer(5), None, None).unwrap();
        // Người chụp QR mạo nhận là máy cũ của tài khoản.
        assert_eq!(
            receive_from(known, &thief, transfer(5), None, None),
            Err(Error::Authentication)
        );
        // Chữ ký thật của máy cũ, chép từ một phiên khác.
        assert_eq!(
            receive_from(known, &old_phone, transfer(5), Some([1; 32]), None),
            Err(Error::Authentication)
        );
        assert_eq!(
            receive_from(known, &old_phone, transfer(6), None, None),
            Err(Error::ContextMismatch)
        );
        // Điều khoản của một phiên khác cùng ID.
        assert_eq!(
            receive_from(known, &old_phone, transfer(5), None, Some([1; 32])),
            Err(Error::ContextMismatch)
        );
    }

    /// Kẻ tráo QR giữ cả lời mời giả, nên trả lời máy cũ bao nhiêu khóa tạm tùy
    /// ý cũng được. Mã không đổi theo khóa tạm thì không có gì để dò.
    #[test]
    fn a_reply_cannot_be_ground_to_a_chosen_code() {
        let thief = device(3);
        let fresh = |nonce| {
            PairingOffer::with_material(
                &thief,
                transfer(5),
                PAIRING_SECONDS,
                Secret::from_slice(&[7; 32]).unwrap(),
                Secret::from_slice(&[nonce; 32]).unwrap(),
                &Secret::from_slice(&[8; 32]).unwrap(),
            )
            .unwrap()
        };
        let shown = fresh(1);
        let scan = || SourcePairing::scan_with(&shown.qr(), shown.offer(), 0, Some(&[9; 32]));
        let (source, first) = scan().unwrap();
        let mut replies = Vec::new();
        let codes: Vec<_> = (1..=16)
            .map(|ephemeral| {
                let (pairing, reply) = fresh(1)
                    .respond_with(&first, 0, Some(&[ephemeral; 32]))
                    .unwrap();
                assert!(!replies.contains(&reply));
                replies.push(reply);
                pairing.code
            })
            .collect();
        assert!(codes.iter().all(|code| *code == codes[0]));
        assert_eq!(source.read_reply(&replies[7], 0).unwrap().code, codes[0]);

        // Đổi số sau khi đã thấy tin 1: mở ra không khớp cam kết.
        let (source, first) = scan().unwrap();
        let mut changed = fresh(1);
        changed.nonce = Secret::from_slice(&[2; 32]).unwrap();
        let (pairing, reply) = changed.respond(&first, 0).unwrap();
        assert_ne!(pairing.code, codes[0]);
        assert_eq!(
            source.read_reply(&reply, 0).err(),
            Some(Error::Authentication)
        );
    }

    /// Chiều kia: người có ảnh QR chọn tin 1, nhưng số của máy mới chưa mở.
    #[test]
    fn the_code_depends_on_every_input() {
        let nonce = |byte| Secret::from_slice(&[byte; 32]).unwrap();
        let code = |offer, first: &[u8], n| ConfirmationCode::new(&[offer; 32], first, &nonce(n));
        let base = code(1, b"first", 1).unwrap();
        for other in [
            code(2, b"first", 1),
            code(1, b"other", 1),
            code(1, b"first", 2),
        ] {
            assert_ne!(other.unwrap(), base);
        }
    }
}

#[cfg(test)]
#[path = "h5_pairing_exposure.rs"]
mod h5_pairing_exposure;

#[cfg(test)]
#[path = "pairing_conformance.rs"]
mod conformance;
#[cfg(test)]
#[path = "pairing_conformance_controls.rs"]
mod conformance_controls;
#[cfg(test)]
#[path = "pairing_conformance_model.rs"]
mod conformance_model;

#[cfg(test)]
mod v4_consent_tests {
    use super::*;
    use crate::ContainerKind;
    use crate::file::ContentSuite;
    use crate::h5_exposure::{Fixture, NOW, device, scope};

    #[test]
    fn every_screen_binding_axis_is_independently_checked() {
        let expected = ScreenContext {
            transfer: TransferId::new([1; 16]).unwrap(),
            transcript: [2; 32],
            source: [3; 32],
            destination: [4; 32],
            expires_at: 100,
        };
        let binding = ScreenBinding {
            context: expected,
            confirmed_at: 10,
        };
        assert!(binding.permits(expected, 10));
        for axis in 0..5 {
            let mut wrong = expected;
            match axis {
                0 => wrong.transfer = TransferId::new([8; 16]).unwrap(),
                1 => wrong.transcript = [8; 32],
                2 => wrong.source = [8; 32],
                3 => wrong.destination = [8; 32],
                4 => wrong.expires_at = 101,
                _ => unreachable!(),
            }
            assert!(
                !ScreenBinding {
                    context: wrong,
                    confirmed_at: 10
                }
                .permits(expected, 10),
                "axis {axis}"
            );
        }
        assert!(
            !ScreenBinding {
                context: expected,
                confirmed_at: 11
            }
            .permits(expected, 10)
        );
    }
    fn connect(phone: &DeviceIdentity) -> (VerifiedDestination, DestinationPairing) {
        let offer = PairingOffer::create(phone, TransferId::new([44; 16]).unwrap(), NOW).unwrap();
        let (source, first) = SourcePairing::scan(&offer.qr(), offer.offer(), NOW).unwrap();
        let (destination, reply) = offer.respond(&first, NOW).unwrap();
        (source.read_reply(&reply, NOW).unwrap(), destination)
    }
    #[test]
    fn state_requires_its_own_explicit_confirmation_even_with_matching_binding() {
        let f = Fixture::new(scope(ContainerKind::Vault, 17, 1), ContentSuite::Aes256Gcm);
        let phone = DeviceIdentity::generate(device(5)).unwrap();
        let known = [f.identity.public().clone(), phone.public().clone()];
        let (source, _) = connect(&phone);
        let proof = SendConsent {
            binding: ScreenBinding {
                context: source.screen_context(f.identity.public()),
                confirmed_at: NOW,
            },
        };
        assert_eq!(
            source
                .send(&f.identity, &f.source(), &known, proof, NOW)
                .err(),
            Some(Error::ContextMismatch)
        );
        let (mut source, destination) = connect(&phone);
        let proof = source
            .confirm_screen(destination.code().as_str(), f.identity.public(), NOW)
            .unwrap();
        let sent = source
            .send(&f.identity, &f.source(), &known, proof, NOW)
            .unwrap();
        let incoming = destination.receive(&sent.message, &phone, NOW).unwrap();
        let proof = ReceiveConsent {
            binding: ScreenBinding {
                context: incoming.screen_context(),
                confirmed_at: NOW,
            },
        };
        assert_eq!(
            incoming.confirm(&known, proof, NOW).err(),
            Some(Error::ContextMismatch)
        );
    }
    #[test]
    fn late_source_confirmation_itself_refuses() {
        let phone = DeviceIdentity::generate(device(5)).unwrap();
        let owner = DeviceIdentity::generate(device(1)).unwrap();
        let (mut source, destination) = connect(&phone);
        assert_eq!(
            source
                .confirm_screen(
                    destination.code().as_str(),
                    owner.public(),
                    NOW + PAIRING_SECONDS
                )
                .err(),
            Some(Error::Expired)
        );
    }
}
