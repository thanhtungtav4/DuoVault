//! Logic trạng thái khoá thiết bị + phiên gắn thiết bị của spike S11a:
//! ghi danh khoá thiết bị bằng proof-of-possession (PoP), cấp/thu hồi phiên
//! gắn thiết bị, nonce chống phát lại và xác minh yêu cầu ký.
//!
//! Quy tắc đã chốt cho lát này:
//! - ghi danh thiết bị cần bằng chứng mục đích `DeviceEnrollment` đúng
//!   issuer/rp/epoch/phiên khởi tạo (tiêu thụ theo `move`) để mở ceremony
//!   PoP 5 phút; không có biến thể phiên OTP cho ghi danh thiết bị, và phiên
//!   OTP không đổi thành phiên thiết bị; thu hồi credential/tài khoản qua
//!   registry dùng chung cắt bằng chứng/ceremony/phiên epoch cũ;
//! - thiết bị mới luôn `trusted = false`; passkey UV, chữ ký thiết bị hay
//!   OTP không tự nâng tin cậy — chỉ [`DeviceAuthService::promote_device_trusted`]
//!   tường minh mới nâng, hạ cấp/thu hồi có hiệu lực từ yêu cầu kế tiếp vì
//!   trạng thái được đọc từ bản ghi hiện tại khi xác minh;
//! - chữ ký thiết bị đơn thuần không đúc được phiên: phiên chỉ cấp khi nhận
//!   bằng chứng mục đích `SessionIssue` còn tươi tại commit (entropy/tagger
//!   chậm không kéo dài được) và thiết bị thuộc cùng tài khoản; token phiên
//!   32 byte chỉ lưu thẻ gồm service_id/rp, TTL tiêm vào (60..=3600 giây);
//!   trần thiết bị/phiên mỗi tài khoản là hằng spike;
//! - mỗi yêu cầu ký cần nonce một lần (5 phút, trần pending theo phiên), đốt
//!   **trước** tagger/verifier/đồng hồ; payload ký canonical tiền tố độ dài
//!   `u64` LE + domain/version (ghi danh gồm service_id/rp), byte hiện diện
//!   cho `Option`, discriminant cho enum; path không `//`/dot-segment/
//!   `%2f`/`%5c`/`%2e`; `VerifiedRequest` mang body + content_type đã ký,
//!   `Debug` che query/body;
//! - mọi finish/xác minh có cấu trúc hợp lệ gọi verifier đúng một lần và
//!   tính đúng một thẻ token, kể cả không tồn tại/đã thu hồi/không khớp
//!   (bản ghi giả), để số lần gọi không thành oracle; malformed cấu trúc
//!   không gọi verifier, không tính thẻ, không tiêu thụ ceremony/nonce.
//!
//! Giới hạn: crate không tự cài đặt mật mã (security-rules §1).
//! [`DeviceSignatureVerifier`] (sản phẩm: P-256 qua thư viện đã duyệt ở
//! ADR-0006), [`Tagger`], [`RandomSource`] và [`Clock`] đều do lớp gọi tiêm
//! vào; fake trong test không phải mật mã. Rate limit, CSDL nguyên tử, dọn
//! store, refresh phiên và chính sách promotion (FR-02) chưa nằm trong lát
//! này — xem `spikes/s11/README.md` (kèm cổng chặn production).

use std::collections::{HashMap, HashSet};
use std::fmt;

use thiserror::Error;

use crate::otp::{AccountId, Clock, EntropyUnavailable, RandomSource, Tag, Tagger};
use crate::passkey::{
    BeginCeremonyError, CeremonyBegin, CeremonyId, CeremonyKind, CeremonyState, CeremonyStore,
    CoseAlgorithm, CredentialId, InitiatingSessionId, IssuedCeremony, MAX_PUBLIC_KEY_BYTES,
    MAX_SIGNATURE_BYTES, PasskeyAuthentication, ProofPurpose, RevocationRegistry,
    VerificationFailed, canonical_public_key, constant_time_eq, draw_fresh, is_valid_rp_id,
    is_valid_service_id, proof_is_fresh, valid_len,
};

/// Domain thẻ token phiên gắn thiết bị.
pub const DEVICE_SESSION_TOKEN_DOMAIN: &[u8] = b"duovault-spike-s11/device-session-token/v1";
/// Domain payload ký ghi danh thiết bị.
pub const DEVICE_ENROLLMENT_DOMAIN: &[u8] = b"duovault-spike-s11/device-enrollment/v1";
/// Domain payload ký yêu cầu.
pub const DEVICE_REQUEST_DOMAIN: &[u8] = b"duovault-spike-s11/device-request/v1";
/// Tuổi thọ nonce yêu cầu: 5 phút.
pub const REQUEST_NONCE_TTL_SECONDS: i64 = 5 * 60;
/// Trần nonce đang pending cho một phiên (hằng số spike).
pub const MAX_PENDING_NONCES_PER_SESSION: usize = 32;
/// TTL phiên gắn thiết bị tối thiểu, giây.
pub const MIN_SESSION_TTL_SECONDS: i64 = 60;
/// TTL phiên gắn thiết bị tối đa, giây.
pub const MAX_SESSION_TTL_SECONDS: i64 = 3600;
/// Tuổi tối đa của [`PasskeyAuthentication`] khi dùng để ghi danh/cấp phiên.
pub const PROOF_MAX_AGE_SECONDS: i64 = 5 * 60;
/// Độ dài tối đa `path_and_query`, byte.
pub const MAX_PATH_AND_QUERY_BYTES: usize = 2048;
/// Độ dài tối đa `content_type`, byte.
pub const MAX_CONTENT_TYPE_BYTES: usize = 128;
/// Độ dài tối đa body yêu cầu ký, byte (1 MiB, nguyên văn).
pub const MAX_BODY_BYTES: usize = 1024 * 1024;
/// Trần thiết bị cho một tài khoản (hằng spike, gồm bản đã thu hồi;
/// thông số production do Lead/PO chốt).
pub const MAX_DEVICES_PER_ACCOUNT: usize = 16;
/// Trần phiên gắn thiết bị đang active cho một tài khoản (hằng spike).
pub const MAX_ACTIVE_SESSIONS_PER_ACCOUNT: usize = 32;

const ID_BYTES: usize = 16;
const TOKEN_BYTES: usize = 32;
const NONCE_BYTES: usize = 32;
const MAX_DRAWS: usize = 64;
const DUMMY_ACCOUNT_BYTES: &[u8] = b"dummy-account-0000";
const DUMMY_PUBLIC_KEY: [u8; 65] = [0x04; 65];
const DUMMY_CHALLENGE: [u8; 32] = [0xa5; 32];
const DUMMY_NONCE: [u8; NONCE_BYTES] = [0xa5; NONCE_BYTES];

macro_rules! id_type {
    ($name:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Copy, PartialEq, Eq, Hash)]
        pub struct $name([u8; ID_BYTES]);

        impl $name {
            /// Bọc 16 byte ID (ví dụ khi nhận lại từ lớp vận chuyển). ID
            /// toàn 0 không bao giờ được service cấp; trình ra sẽ không
            /// tìm thấy bản ghi.
            #[must_use]
            pub const fn from_bytes(bytes: [u8; ID_BYTES]) -> Self {
                Self(bytes)
            }

            /// Byte ID thô.
            #[must_use]
            pub const fn as_bytes(&self) -> &[u8; ID_BYTES] {
                &self.0
            }

            /// Dạng hex thường, để lớp gọi vận chuyển/log ID nội bộ.
            #[must_use]
            pub fn to_hex(&self) -> String {
                let mut out = String::with_capacity(ID_BYTES * 2);
                for byte in self.0 {
                    out.push(char::from_digit(u32::from(byte >> 4), 16).unwrap_or('0'));
                    out.push(char::from_digit(u32::from(byte & 0x0f), 16).unwrap_or('0'));
                }
                out
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({})", stringify!($name), self.to_hex())
            }
        }
    };
}

id_type!(DeviceId, "ID thiết bị đã ghi danh, 128 bit ngẫu nhiên.");
id_type!(
    DeviceSessionId,
    "ID phiên gắn thiết bị, 128 bit ngẫu nhiên."
);
id_type!(RequestNonceId, "ID nonce yêu cầu, 128 bit ngẫu nhiên.");

/// Token phiên gắn thiết bị gốc, chỉ trả cho client một lần khi cấp. Store
/// chỉ lưu thẻ. Không `Clone`, `Debug` che giá trị, xoá bộ nhớ khi drop
/// (best-effort; sản phẩm dùng `secrecy`/`Zeroizing`).
pub struct DeviceSessionToken([u8; TOKEN_BYTES]);

impl DeviceSessionToken {
    /// Byte token để trả cho client qua kênh an toàn. Không ghi vào log.
    #[must_use]
    pub const fn expose_for_delivery(&self) -> &[u8; TOKEN_BYTES] {
        &self.0
    }
}

impl fmt::Debug for DeviceSessionToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DeviceSessionToken(<redacted>)")
    }
}

impl Drop for DeviceSessionToken {
    fn drop(&mut self) {
        self.0.fill(0);
        std::hint::black_box(&self.0);
    }
}

/// Claims ghi danh thiết bị: khoá công khai + chữ ký PoP trên payload
/// [`device_enrollment_payload`]. `Debug` che khoá và chữ ký.
#[derive(Clone, PartialEq, Eq)]
pub struct EnrollmentClaims {
    /// Khoá công khai thiết bị thô, 1..=1024 byte.
    pub public_key: Vec<u8>,
    /// Thuật toán của khoá; chỉ ES256 được phép.
    pub algorithm: CoseAlgorithm,
    /// Chữ ký PoP, 1..=512 byte; verifier tiêm vào kiểm chứng.
    pub signature: Vec<u8>,
}

impl fmt::Debug for EnrollmentClaims {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnrollmentClaims")
            .field("public_key", &"<redacted>")
            .field("algorithm", &self.algorithm)
            .field("signature", &"<redacted>")
            .finish()
    }
}

/// Phương thức HTTP của yêu cầu ký; discriminant cố định trong payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HttpMethod {
    /// GET, discriminant 1.
    Get,
    /// POST, discriminant 2.
    Post,
    /// PUT, discriminant 3.
    Put,
    /// PATCH, discriminant 4.
    Patch,
    /// DELETE, discriminant 5.
    Delete,
}

impl HttpMethod {
    const fn discriminant(self) -> u8 {
        match self {
            Self::Get => 1,
            Self::Post => 2,
            Self::Put => 3,
            Self::Patch => 4,
            Self::Delete => 5,
        }
    }
}

/// Các phần của yêu cầu được ký. `path_and_query` phải bắt đầu bằng `/`,
/// ASCII in được, tối đa 2048 byte, không fragment/khoảng trắng/ký tự điều
/// khiển; `content_type` tối đa 128 byte; body nguyên văn tối đa 1 MiB —
/// giới hạn này là của spike, yêu cầu lớn hơn phải chia nhỏ hoặc chốt lại ở
/// lát API sản phẩm. `Debug` chỉ hiện độ dài body.
#[derive(Clone, PartialEq, Eq)]
pub struct SignedRequestParts {
    /// Phương thức HTTP.
    pub method: HttpMethod,
    /// Đường dẫn + query, ví dụ `/vault/items?limit=10`.
    pub path_and_query: String,
    /// Content-Type nếu có.
    pub content_type: Option<String>,
    /// Body nguyên văn.
    pub body: Vec<u8>,
}

impl SignedRequestParts {
    /// Kiểm tra cấu trúc các phần yêu cầu.
    ///
    /// # Errors
    ///
    /// Xem [`PayloadError`].
    pub fn validate(&self) -> Result<(), PayloadError> {
        let path = self.path_and_query.as_bytes();
        if path.is_empty()
            || path.len() > MAX_PATH_AND_QUERY_BYTES
            || !self.path_and_query.starts_with('/')
            || !path
                .iter()
                .all(|byte| (0x21..=0x7e).contains(byte) && *byte != b'#' && *byte != b'\\')
            || !is_canonical_path(&self.path_and_query)
        {
            return Err(PayloadError::InvalidPath);
        }
        if let Some(content_type) = &self.content_type {
            let bytes = content_type.as_bytes();
            if bytes.is_empty()
                || bytes.len() > MAX_CONTENT_TYPE_BYTES
                || bytes.first() == Some(&b' ')
                || bytes.last() == Some(&b' ')
                || !bytes.iter().all(|byte| (0x20..=0x7e).contains(byte))
            {
                return Err(PayloadError::InvalidContentType);
            }
        }
        if self.body.len() > MAX_BODY_BYTES {
            return Err(PayloadError::BodyTooLarge);
        }
        Ok(())
    }
}

impl fmt::Debug for SignedRequestParts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignedRequestParts")
            .field("method", &self.method)
            .field(
                "path_and_query",
                &redacted_path_and_query(&self.path_and_query),
            )
            .field("content_type", &self.content_type)
            .field("body_len", &self.body.len())
            .finish()
    }
}

/// Path canonical cho payload ký: phần path (trước `?`) không chứa `//`,
/// dot-segment (`.`/`..`, kể cả dạng mã hoá) hay `%2f`/`%5c`/`%2e` — tầng
/// routing phía sau chuẩn hoá khác đi không được thực thi tài nguyên khác
/// path đã ký.
fn is_canonical_path(path_and_query: &str) -> bool {
    let path = path_and_query.split('?').next().unwrap_or(path_and_query);
    let lower = path.to_ascii_lowercase();
    if lower.contains("%2f") || lower.contains("%5c") || lower.contains("%2e") {
        return false;
    }
    // Đoạn đầu rỗng do dấu `/` mở đầu; mọi đoạn sau phải không rỗng và
    // không phải dot-segment.
    path.split('/')
        .skip(1)
        .all(|segment| !segment.is_empty() && segment != "." && segment != "..")
}

/// Path cho `Debug`: giữ path, che query (có thể chứa bí mật).
fn redacted_path_and_query(path_and_query: &str) -> String {
    match path_and_query.split_once('?') {
        Some((path, _query)) => format!("{path}?<redacted>"),
        None => path_and_query.to_string(),
    }
}

/// Payload ký không dựng được vì trường ngoài biên cấu trúc.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum PayloadError {
    #[error("invalid service id")]
    InvalidServiceId,
    #[error("invalid path and query")]
    InvalidPath,
    #[error("invalid content type")]
    InvalidContentType,
    #[error("body too large")]
    BodyTooLarge,
}

fn push_part(payload: &mut Vec<u8>, part: &[u8]) {
    payload.extend_from_slice(&u64::try_from(part.len()).unwrap_or(u64::MAX).to_le_bytes());
    payload.extend_from_slice(part);
}

/// Payload canonical để ký PoP ghi danh thiết bị: mỗi trường tiền tố độ dài
/// `u64` LE, theo thứ tự domain/version, service_id, rp_id, ceremony,
/// challenge, tài khoản, thuật toán (COSE id `i32` LE), khoá công khai.
/// Tiền tố độ dài làm payload không nhập nhằng ranh giới trường; service/rp
/// trong payload chống phát lại chữ ký ghi danh sang service khác.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn device_enrollment_payload(
    service_id: &str,
    rp_id: &str,
    ceremony_id: CeremonyId,
    challenge: &[u8; 32],
    account_id: &AccountId,
    algorithm: CoseAlgorithm,
    public_key: &[u8],
) -> Vec<u8> {
    let mut payload = Vec::new();
    push_part(&mut payload, DEVICE_ENROLLMENT_DOMAIN);
    push_part(&mut payload, service_id.as_bytes());
    push_part(&mut payload, rp_id.as_bytes());
    push_part(&mut payload, ceremony_id.as_bytes());
    push_part(&mut payload, challenge);
    push_part(&mut payload, account_id.as_str().as_bytes());
    push_part(&mut payload, &algorithm.cose_id().to_le_bytes());
    push_part(&mut payload, public_key);
    payload
}

/// Payload canonical để ký yêu cầu: mỗi trường tiền tố độ dài `u64` LE,
/// theo thứ tự domain/version, service, tài khoản, phiên, thiết bị, nonce
/// ID, nonce, phương thức (discriminant 1 byte), path, `content_type`
/// (byte hiện diện 0/1 rồi giá trị nếu có), body nguyên văn.
///
/// # Errors
///
/// Xem [`PayloadError`]; `service_id` phải hợp lệ chặt (xem cấu hình) và các
/// phần yêu cầu phải qua [`SignedRequestParts::validate`].
#[allow(clippy::too_many_arguments)]
pub fn device_request_payload(
    service_id: &str,
    account_id: &AccountId,
    session_id: DeviceSessionId,
    device_id: DeviceId,
    nonce_id: RequestNonceId,
    nonce: &[u8; NONCE_BYTES],
    parts: &SignedRequestParts,
) -> Result<Vec<u8>, PayloadError> {
    if !is_valid_service_id(service_id) {
        return Err(PayloadError::InvalidServiceId);
    }
    parts.validate()?;
    let mut payload = Vec::new();
    push_part(&mut payload, DEVICE_REQUEST_DOMAIN);
    push_part(&mut payload, service_id.as_bytes());
    push_part(&mut payload, account_id.as_str().as_bytes());
    push_part(&mut payload, session_id.as_bytes());
    push_part(&mut payload, device_id.as_bytes());
    push_part(&mut payload, nonce_id.as_bytes());
    push_part(&mut payload, nonce);
    push_part(&mut payload, &[parts.method.discriminant()]);
    push_part(&mut payload, parts.path_and_query.as_bytes());
    match &parts.content_type {
        None => payload.push(0),
        Some(content_type) => {
            payload.push(1);
            push_part(&mut payload, content_type.as_bytes());
        }
    }
    push_part(&mut payload, &parts.body);
    Ok(payload)
}

/// Bộ kiểm chứng chữ ký thiết bị tiêm vào. Sản phẩm: P-256 qua thư viện đã
/// duyệt (ADR-0006); spike không tự cài đặt mật mã và fake trong test không
/// phải mật mã. Service tự kiểm mọi trạng thái xung quanh; verifier hằng
/// `Ok` vẫn không tự nâng `trusted` hay đúc phiên, nhưng chữ ký giả với
/// trạng thái khớp sẽ qua — chọn implementation đã duyệt là cổng production.
pub trait DeviceSignatureVerifier {
    /// Kiểm `signature` trên `payload` bằng khoá công khai + thuật toán.
    /// Trên nhánh không có bản ghi, khoá/thuật toán/payload là bản giả để
    /// lời gọi vẫn xảy ra đúng một lần.
    ///
    /// # Errors
    ///
    /// Trả [`VerificationFailed`] khi chữ ký không hợp lệ.
    fn verify(
        &self,
        public_key: &[u8],
        algorithm: CoseAlgorithm,
        payload: &[u8],
        signature: &[u8],
    ) -> Result<(), VerificationFailed>;
}

/// Thiết bị vừa ghi danh. Trường riêng tư + getter để code ngoài module
/// không lật được `trusted_device`; thiết bị mới luôn chưa đáng tin.
///
/// ```compile_fail
/// use duovault_spike_s11::device::RegisteredDevice;
/// fn flip_trusted(device: &mut RegisteredDevice) {
///     device.trusted_device = true;
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredDevice {
    device_id: DeviceId,
    account_id: AccountId,
    trusted_device: bool,
    enrolled_at_unix_seconds: i64,
}

impl RegisteredDevice {
    /// ID thiết bị.
    #[must_use]
    pub const fn device_id(&self) -> DeviceId {
        self.device_id
    }

    /// Tài khoản sở hữu thiết bị.
    #[must_use]
    pub const fn account_id(&self) -> &AccountId {
        &self.account_id
    }

    /// Luôn `false` khi mới ghi danh; chỉ promote tường minh mới nâng.
    #[must_use]
    pub const fn trusted_device(&self) -> bool {
        self.trusted_device
    }

    /// Giây Unix ghi danh hoàn tất.
    #[must_use]
    pub const fn enrolled_at_unix_seconds(&self) -> i64 {
        self.enrolled_at_unix_seconds
    }
}

/// Thông tin thiết bị đã lưu cho lớp gọi quản trị. Trường riêng tư + getter;
/// không chứa khoá công khai.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceInfo {
    device_id: DeviceId,
    account_id: AccountId,
    trusted_device: bool,
    revoked: bool,
    enrolled_at_unix_seconds: i64,
}

impl DeviceInfo {
    /// ID thiết bị.
    #[must_use]
    pub const fn device_id(&self) -> DeviceId {
        self.device_id
    }

    /// Tài khoản sở hữu thiết bị.
    #[must_use]
    pub const fn account_id(&self) -> &AccountId {
        &self.account_id
    }

    /// Thiết bị có đang đáng tin hay không (bản ghi hiện tại).
    #[must_use]
    pub const fn trusted_device(&self) -> bool {
        self.trusted_device
    }

    /// Thiết bị đã bị thu hồi hay chưa.
    #[must_use]
    pub const fn revoked(&self) -> bool {
        self.revoked
    }

    /// Giây Unix ghi danh hoàn tất.
    #[must_use]
    pub const fn enrolled_at_unix_seconds(&self) -> i64 {
        self.enrolled_at_unix_seconds
    }
}

/// Phiên gắn thiết bị vừa cấp. Trường riêng tư + getter; token chỉ trả một
/// lần, store chỉ lưu thẻ.
#[derive(Debug)]
pub struct IssuedDeviceSession {
    session_id: DeviceSessionId,
    account_id: AccountId,
    device_id: DeviceId,
    token: DeviceSessionToken,
    trusted_device: bool,
    issued_at_unix_seconds: i64,
    expires_at_unix_seconds: i64,
}

impl IssuedDeviceSession {
    /// ID phiên để client trình lại kèm token.
    #[must_use]
    pub const fn session_id(&self) -> DeviceSessionId {
        self.session_id
    }

    /// Tài khoản của phiên.
    #[must_use]
    pub const fn account_id(&self) -> &AccountId {
        &self.account_id
    }

    /// Thiết bị phiên gắn với.
    #[must_use]
    pub const fn device_id(&self) -> DeviceId {
        self.device_id
    }

    /// Token gốc để trả cho client một lần qua kênh an toàn; không ghi log.
    #[must_use]
    pub const fn token(&self) -> &DeviceSessionToken {
        &self.token
    }

    /// Trạng thái tin cậy của thiết bị tại thời điểm cấp phiên.
    #[must_use]
    pub const fn trusted_device(&self) -> bool {
        self.trusted_device
    }

    /// Giây Unix phiên được cấp.
    #[must_use]
    pub const fn issued_at_unix_seconds(&self) -> i64 {
        self.issued_at_unix_seconds
    }

    /// Giây Unix phiên hết hạn; đúng mốc này là đã hết hạn.
    #[must_use]
    pub const fn expires_at_unix_seconds(&self) -> i64 {
        self.expires_at_unix_seconds
    }
}

/// Phiên gắn thiết bị đã xác thực token. Trường riêng tư + getter;
/// `trusted_device` đọc từ bản ghi thiết bị hiện tại tại thời điểm xác
/// thực. Tầng dưới vẫn phải xác thực lại token/chữ ký cho thao tác nhạy cảm
/// thay vì tin một giá trị được truyền tay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedSession {
    session_id: DeviceSessionId,
    account_id: AccountId,
    device_id: DeviceId,
    credential_id: CredentialId,
    trusted_device: bool,
    issued_at_unix_seconds: i64,
    expires_at_unix_seconds: i64,
}

impl AuthenticatedSession {
    /// ID phiên đã xác thực.
    #[must_use]
    pub const fn session_id(&self) -> DeviceSessionId {
        self.session_id
    }

    /// Tài khoản của phiên.
    #[must_use]
    pub const fn account_id(&self) -> &AccountId {
        &self.account_id
    }

    /// Thiết bị phiên gắn với.
    #[must_use]
    pub const fn device_id(&self) -> DeviceId {
        self.device_id
    }

    /// Credential passkey đã cấp phiên này.
    #[must_use]
    pub const fn credential_id(&self) -> &CredentialId {
        &self.credential_id
    }

    /// Trạng thái tin cậy hiện tại của thiết bị.
    #[must_use]
    pub const fn trusted_device(&self) -> bool {
        self.trusted_device
    }

    /// Giây Unix phiên được cấp.
    #[must_use]
    pub const fn issued_at_unix_seconds(&self) -> i64 {
        self.issued_at_unix_seconds
    }

    /// Giây Unix phiên hết hạn.
    #[must_use]
    pub const fn expires_at_unix_seconds(&self) -> i64 {
        self.expires_at_unix_seconds
    }
}

/// Nonce yêu cầu vừa cấp cho một phiên. Trường riêng tư + getter; `Debug`
/// che giá trị nonce. Client ký payload [`device_request_payload`] chứa
/// nonce này đúng một lần.
pub struct IssuedRequestNonce {
    nonce_id: RequestNonceId,
    nonce: [u8; NONCE_BYTES],
    session_id: DeviceSessionId,
    device_id: DeviceId,
    account_id: AccountId,
    expires_at_unix_seconds: i64,
}

impl IssuedRequestNonce {
    /// ID nonce để trình lại khi xác minh yêu cầu.
    #[must_use]
    pub const fn nonce_id(&self) -> RequestNonceId {
        self.nonce_id
    }

    /// Giá trị nonce 32 byte để đưa vào payload ký. Không ghi vào log.
    #[must_use]
    pub const fn nonce(&self) -> &[u8; NONCE_BYTES] {
        &self.nonce
    }

    /// Phiên nonce gắn với.
    #[must_use]
    pub const fn session_id(&self) -> DeviceSessionId {
        self.session_id
    }

    /// Thiết bị của phiên.
    #[must_use]
    pub const fn device_id(&self) -> DeviceId {
        self.device_id
    }

    /// Tài khoản của phiên.
    #[must_use]
    pub const fn account_id(&self) -> &AccountId {
        &self.account_id
    }

    /// Giây Unix nonce hết hạn; đúng mốc này là đã hết hạn.
    #[must_use]
    pub const fn expires_at_unix_seconds(&self) -> i64 {
        self.expires_at_unix_seconds
    }
}

impl fmt::Debug for IssuedRequestNonce {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedRequestNonce")
            .field("nonce_id", &self.nonce_id)
            .field("nonce", &"<redacted>")
            .field("session_id", &self.session_id)
            .field("device_id", &self.device_id)
            .field("account_id", &self.account_id)
            .field("expires_at_unix_seconds", &self.expires_at_unix_seconds)
            .finish()
    }
}

/// Yêu cầu đã xác minh chữ ký thiết bị + token phiên + nonce một lần.
/// Trường riêng tư + getter; `trusted_device` là trạng thái tại thời điểm
/// xác minh. Giá trị này không phải xác thực lại cho thao tác phá hủy: lớp
/// gọi phải kiểm tra lại quyền/trạng thái hiện tại và step-up khi cần, thay
/// vì tin một `VerifiedRequest` cũ được truyền tay.
///
/// ```compile_fail
/// use duovault_spike_s11::device::VerifiedRequest;
/// fn flip_trusted(request: &mut VerifiedRequest) {
///     request.trusted_device = true;
/// }
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct VerifiedRequest {
    account_id: AccountId,
    session_id: DeviceSessionId,
    device_id: DeviceId,
    trusted_device: bool,
    method: HttpMethod,
    path_and_query: String,
    content_type: Option<String>,
    body: Vec<u8>,
    verified_at_unix_seconds: i64,
}

impl VerifiedRequest {
    /// Tài khoản của yêu cầu.
    #[must_use]
    pub const fn account_id(&self) -> &AccountId {
        &self.account_id
    }

    /// Phiên yêu cầu thuộc về.
    #[must_use]
    pub const fn session_id(&self) -> DeviceSessionId {
        self.session_id
    }

    /// Thiết bị đã ký yêu cầu.
    #[must_use]
    pub const fn device_id(&self) -> DeviceId {
        self.device_id
    }

    /// Trạng thái tin cậy của thiết bị tại thời điểm xác minh.
    #[must_use]
    pub const fn trusted_device(&self) -> bool {
        self.trusted_device
    }

    /// Phương thức HTTP đã ký.
    #[must_use]
    pub const fn method(&self) -> HttpMethod {
        self.method
    }

    /// Đường dẫn + query đã ký.
    #[must_use]
    pub fn path_and_query(&self) -> &str {
        &self.path_and_query
    }

    /// Content-Type đã ký, nếu có.
    #[must_use]
    pub fn content_type(&self) -> Option<&str> {
        self.content_type.as_deref()
    }

    /// Body nguyên văn đã ký. Lớp gọi phải thực thi đúng body này, không
    /// đọc lại body từ nguồn khác sau xác minh.
    #[must_use]
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    /// Giây Unix xác minh hoàn tất (đồng hồ đọc lại sau verifier).
    #[must_use]
    pub const fn verified_at_unix_seconds(&self) -> i64 {
        self.verified_at_unix_seconds
    }
}

impl fmt::Debug for VerifiedRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedRequest")
            .field("account_id", &self.account_id)
            .field("session_id", &self.session_id)
            .field("device_id", &self.device_id)
            .field("trusted_device", &self.trusted_device)
            .field("method", &self.method)
            .field(
                "path_and_query",
                &redacted_path_and_query(&self.path_and_query),
            )
            .field("content_type", &self.content_type)
            .field("body_len", &self.body.len())
            .field("verified_at_unix_seconds", &self.verified_at_unix_seconds)
            .finish()
    }
}

/// Số bản ghi mới bị thu hồi trong một thao tác thu hồi hàng loạt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RevocationCounts {
    devices_revoked: usize,
    sessions_revoked: usize,
}

impl RevocationCounts {
    /// Số thiết bị mới bị thu hồi.
    #[must_use]
    pub const fn devices_revoked(&self) -> usize {
        self.devices_revoked
    }

    /// Số phiên mới bị thu hồi.
    #[must_use]
    pub const fn sessions_revoked(&self) -> usize {
        self.sessions_revoked
    }
}

/// Cấu hình dịch vụ thiết bị: `service_id` đưa vào payload ký yêu cầu và TTL
/// phiên gắn thiết bị. Kiểm biên khi dựng service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceAuthConfig {
    /// Định danh dịch vụ/issuer kỳ vọng của bằng chứng passkey, hợp lệ
    /// chặt `[a-z0-9._-]{1,64}` không dấu phân cách liên tiếp/ở hai đầu.
    pub service_id: String,
    /// rp_id kỳ vọng của bằng chứng passkey (host thường, không public
    /// suffix/IP).
    pub rp_id: String,
    /// TTL phiên gắn thiết bị, 60..=3600 giây.
    pub session_ttl_seconds: i64,
}

/// Cấu hình thiết bị không hợp lệ; service không được dựng.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum DeviceConfigError {
    #[error("service id must be a strict service id")]
    InvalidServiceId,
    #[error("rp_id must be a plain lowercase host, not a public suffix or IP")]
    InvalidRpId,
    #[error("session ttl must be within 60..=3600 seconds")]
    InvalidSessionTtl,
}

/// Lỗi thiết bị/phiên/nonce, phân biệt trạng thái **nội bộ**. API chưa xác
/// thực **phải** ánh xạ mọi biến thể thành một thông báo chung duy nhất
/// (spec §13, §4.4); đo thời gian đầu-cuối cũng là nghĩa vụ của lớp API.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum DeviceError {
    #[error("malformed claims or request")]
    Malformed,
    #[error("ceremony not found")]
    CeremonyNotFound,
    #[error("ceremony already consumed")]
    CeremonyAlreadyConsumed,
    #[error("ceremony superseded by a newer ceremony")]
    CeremonySuperseded,
    #[error("ceremony expired")]
    CeremonyExpired,
    #[error("ceremony kind mismatch")]
    CeremonyKindMismatch,
    #[error("unsupported algorithm")]
    UnsupportedAlgorithm,
    #[error("device key already registered")]
    DuplicateDeviceKey,
    #[error("device not found")]
    DeviceNotFound,
    #[error("device revoked")]
    DeviceRevoked,
    #[error("device belongs to another account")]
    DeviceAccountMismatch,
    #[error("passkey authentication is stale")]
    StaleAuthentication,
    #[error("passkey proof not accepted for this service/purpose/epoch")]
    ProofNotAccepted,
    #[error("initiating session mismatch")]
    InitiatingSessionMismatch,
    #[error("ceremony revoked")]
    CeremonyRevoked,
    #[error("too many devices for account")]
    TooManyDevices,
    #[error("too many active sessions for account")]
    TooManySessions,
    #[error("session not found")]
    SessionNotFound,
    #[error("session revoked")]
    SessionRevoked,
    #[error("session expired")]
    SessionExpired,
    #[error("invalid session token")]
    InvalidSessionToken,
    #[error("nonce not found")]
    NonceNotFound,
    #[error("nonce already used")]
    NonceAlreadyUsed,
    #[error("nonce revoked")]
    NonceRevoked,
    #[error("nonce expired")]
    NonceExpired,
    #[error("nonce belongs to another session")]
    NonceSessionMismatch,
    #[error("too many pending nonces for session")]
    TooManyPendingNonces,
    #[error(transparent)]
    Verification(#[from] VerificationFailed),
    #[error(transparent)]
    Entropy(#[from] EntropyUnavailable),
    #[error("clock out of range")]
    ClockOutOfRange,
}

impl From<BeginCeremonyError> for DeviceError {
    fn from(error: BeginCeremonyError) -> Self {
        match error {
            BeginCeremonyError::Entropy(entropy) => Self::Entropy(entropy),
            BeginCeremonyError::ClockOutOfRange => Self::ClockOutOfRange,
            BeginCeremonyError::RegistrationNotAuthorized => Self::StaleAuthentication,
        }
    }
}

struct DeviceRecord {
    account_id: AccountId,
    public_key: Vec<u8>,
    algorithm: CoseAlgorithm,
    trusted: bool,
    revoked: bool,
    enrolled_at_unix_seconds: i64,
}

struct DeviceSessionRecord {
    account_id: AccountId,
    device_id: DeviceId,
    credential_id: Vec<u8>,
    account_epoch: u64,
    credential_epoch: u64,
    token_tag: Tag,
    issued_at_unix_seconds: i64,
    expires_at_unix_seconds: i64,
    revoked: bool,
}

impl fmt::Debug for DeviceRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceRecord")
            .field("account_id", &self.account_id)
            .field("public_key", &"<redacted>")
            .field("algorithm", &self.algorithm)
            .field("trusted", &self.trusted)
            .field("revoked", &self.revoked)
            .field("enrolled_at_unix_seconds", &self.enrolled_at_unix_seconds)
            .finish()
    }
}

impl fmt::Debug for DeviceSessionRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceSessionRecord")
            .field("account_id", &self.account_id)
            .field("device_id", &self.device_id)
            .field("credential_id", &"<redacted>")
            .field("account_epoch", &self.account_epoch)
            .field("credential_epoch", &self.credential_epoch)
            .field("token_tag", &self.token_tag)
            .field("issued_at_unix_seconds", &self.issued_at_unix_seconds)
            .field("expires_at_unix_seconds", &self.expires_at_unix_seconds)
            .field("revoked", &self.revoked)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NonceState {
    Active,
    Consumed,
    Revoked,
}

struct NonceRecord {
    session_id: DeviceSessionId,
    nonce: [u8; NONCE_BYTES],
    expires_at_unix_seconds: i64,
    state: NonceState,
}

impl fmt::Debug for NonceRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NonceRecord")
            .field("session_id", &self.session_id)
            .field("nonce", &"<redacted>")
            .field("expires_at_unix_seconds", &self.expires_at_unix_seconds)
            .field("state", &self.state)
            .finish()
    }
}

#[derive(Clone)]
struct SessionSnapshot {
    account_id: AccountId,
    device_id: DeviceId,
    credential_id: Vec<u8>,
    account_epoch: u64,
    credential_epoch: u64,
    issued_at_unix_seconds: i64,
    expires_at_unix_seconds: i64,
    revoked: bool,
}

struct SessionCheck {
    snapshot: Option<SessionSnapshot>,
    token_matches: bool,
}

impl SessionCheck {
    fn error(&self, now: i64) -> Option<DeviceError> {
        let Some(snapshot) = &self.snapshot else {
            return Some(DeviceError::SessionNotFound);
        };
        if snapshot.revoked {
            return Some(DeviceError::SessionRevoked);
        }
        if now >= snapshot.expires_at_unix_seconds {
            return Some(DeviceError::SessionExpired);
        }
        if !self.token_matches {
            return Some(DeviceError::InvalidSessionToken);
        }
        None
    }
}

/// Dịch vụ khoá thiết bị + phiên gắn thiết bị trong bộ nhớ, một tiến
/// trình. Thu hồi theo tài khoản/credential/thiết bị đi qua chỉ mục, không
/// quét toàn store. [`RevocationRegistry`] dùng chung với
/// `passkey::PasskeyService` mô phỏng một giao dịch CSDL: thu hồi
/// credential/tài khoản ở phía passkey cắt ngay bằng chứng, ceremony ghi
/// danh và phiên mang epoch cũ ở phía thiết bị (quét áp dụng thu hồi ở đầu
/// mỗi thao tác `&mut`, kiểm registry tại commit mọi đường tiêu thụ).
/// Nhiều tiến trình/CSDL thật cần giao dịch nguyên tử (chưa chứng minh).
pub struct DeviceAuthService<R, T, C, V> {
    random: R,
    tagger: T,
    clock: C,
    verifier: V,
    service_id: String,
    rp_id: String,
    session_ttl_seconds: i64,
    registry: RevocationRegistry,
    ceremonies: CeremonyStore,
    devices: HashMap<DeviceId, DeviceRecord>,
    devices_by_account: HashMap<AccountId, HashSet<DeviceId>>,
    device_by_public_key: HashMap<Vec<u8>, DeviceId>,
    sessions: HashMap<DeviceSessionId, DeviceSessionRecord>,
    sessions_by_account: HashMap<AccountId, HashSet<DeviceSessionId>>,
    sessions_by_device: HashMap<DeviceId, HashSet<DeviceSessionId>>,
    sessions_by_credential: HashMap<Vec<u8>, HashSet<DeviceSessionId>>,
    nonces: HashMap<RequestNonceId, NonceRecord>,
    nonces_by_session: HashMap<DeviceSessionId, HashSet<RequestNonceId>>,
    nonce_values_seen: HashSet<[u8; NONCE_BYTES]>,
}

impl<R: RandomSource, T: Tagger, C: Clock, V: DeviceSignatureVerifier>
    DeviceAuthService<R, T, C, V>
{
    /// Tạo dịch vụ với các trait tiêm vào, cấu hình đã kiểm biên và registry
    /// thu hồi dùng chung với service passkey (cùng issuer/rp).
    ///
    /// # Errors
    ///
    /// Xem [`DeviceConfigError`].
    pub fn new(
        random: R,
        tagger: T,
        clock: C,
        verifier: V,
        config: DeviceAuthConfig,
        registry: RevocationRegistry,
    ) -> Result<Self, DeviceConfigError> {
        if !is_valid_service_id(&config.service_id) {
            return Err(DeviceConfigError::InvalidServiceId);
        }
        if !is_valid_rp_id(&config.rp_id) {
            return Err(DeviceConfigError::InvalidRpId);
        }
        if !(MIN_SESSION_TTL_SECONDS..=MAX_SESSION_TTL_SECONDS)
            .contains(&config.session_ttl_seconds)
        {
            return Err(DeviceConfigError::InvalidSessionTtl);
        }
        if !registry.bind(&config.service_id, &config.rp_id) {
            return Err(DeviceConfigError::InvalidRpId);
        }
        Ok(Self {
            random,
            tagger,
            clock,
            verifier,
            service_id: config.service_id,
            rp_id: config.rp_id,
            session_ttl_seconds: config.session_ttl_seconds,
            registry,
            ceremonies: CeremonyStore::default(),
            devices: HashMap::new(),
            devices_by_account: HashMap::new(),
            device_by_public_key: HashMap::new(),
            sessions: HashMap::new(),
            sessions_by_account: HashMap::new(),
            sessions_by_device: HashMap::new(),
            sessions_by_credential: HashMap::new(),
            nonces: HashMap::new(),
            nonces_by_session: HashMap::new(),
            nonce_values_seen: HashSet::new(),
        })
    }

    /// Áp dụng thu hồi từ registry dùng chung: đốt ceremony ghi danh đang
    /// chờ mà credential ủy quyền/epoch tài khoản không còn khớp, thu hồi
    /// phiên mà credential đã thu hồi/epoch đổi. Production thực hiện việc
    /// này trong cùng giao dịch CSDL với thu hồi; spike quét ở đầu mỗi
    /// thao tác `&mut` và kiểm registry tại commit nên không đường tiêu
    /// thụ nào qua được epoch cũ dù chưa quét.
    pub fn apply_pending_revocations(&mut self) {
        let stale_ceremonies: Vec<CeremonyId> = self
            .ceremonies
            .ceremonies
            .iter()
            .filter(|(_, record)| {
                record.state == CeremonyState::Active
                    && record.account_id.as_ref().is_some_and(|account_id| {
                        self.registry.account_epoch(account_id) != record.account_epoch
                            || match (
                                &record.authorizing_credential_id,
                                record.authorizing_credential_epoch,
                            ) {
                                (Some(credential_id), Some(epoch)) => {
                                    self.registry.active_epochs(account_id, credential_id)
                                        != Some((record.account_epoch, epoch))
                                }
                                _ => false,
                            }
                    })
            })
            .map(|(id, _)| *id)
            .collect();
        for ceremony_id in stale_ceremonies {
            if let Some(record) = self.ceremonies.ceremonies.get_mut(&ceremony_id)
                && record.state == CeremonyState::Active
            {
                record.state = CeremonyState::Revoked;
            }
        }
        let stale_sessions: Vec<DeviceSessionId> = self
            .sessions
            .iter()
            .filter(|(_, record)| {
                !record.revoked
                    && self
                        .registry
                        .active_epochs(&record.account_id, &record.credential_id)
                        != Some((record.account_epoch, record.credential_epoch))
            })
            .map(|(id, _)| *id)
            .collect();
        for session_id in stale_sessions {
            self.revoke_session_record(session_id);
        }
    }

    /// Kiểm bằng chứng passkey cho đúng mục đích tại thời điểm `now`:
    /// issuer/rp khớp cấu hình, mục đích khớp, còn tươi, epoch khớp
    /// registry hiện tại (credential chưa thu hồi).
    fn check_proof(
        &self,
        proof: &PasskeyAuthentication,
        purpose: ProofPurpose,
        now: i64,
    ) -> Result<(), DeviceError> {
        if proof.purpose() != purpose
            || proof.issuer_id() != self.service_id
            || proof.rp_id() != self.rp_id
            || !self.registry.proof_is_current(proof)
        {
            return Err(DeviceError::ProofNotAccepted);
        }
        if !proof_is_fresh(proof, now) {
            return Err(DeviceError::StaleAuthentication);
        }
        Ok(())
    }

    /// Mở ceremony ghi danh thiết bị bằng bằng chứng passkey mục đích
    /// `DeviceEnrollment` còn tươi, đúng issuer/rp/epoch, tiêu thụ bằng
    /// chứng theo giá trị `move`, gắn phiên khởi tạo phía server. Không có
    /// biến thể phiên OTP cho ghi danh thiết bị. Ceremony ghi danh đang
    /// active cũ của cùng tài khoản bị supersede; begin hỏng không
    /// supersede ceremony cũ.
    ///
    /// # Errors
    ///
    /// [`DeviceError::ProofNotAccepted`]/[`DeviceError::StaleAuthentication`]
    /// khi bằng chứng không còn hiệu lực, [`DeviceError::Entropy`],
    /// [`DeviceError::ClockOutOfRange`].
    pub fn begin_device_enrollment(
        &mut self,
        proof: PasskeyAuthentication,
        initiating_session: InitiatingSessionId,
    ) -> Result<IssuedCeremony, DeviceError> {
        self.apply_pending_revocations();
        if proof.initiating_session() != initiating_session {
            return Err(DeviceError::InitiatingSessionMismatch);
        }
        let now = self.clock.now_unix_seconds();
        self.check_proof(&proof, ProofPurpose::DeviceEnrollment, now)?;
        if self
            .devices_by_account
            .get(proof.account_id())
            .map_or(0, HashSet::len)
            >= MAX_DEVICES_PER_ACCOUNT
        {
            return Err(DeviceError::TooManyDevices);
        }
        Ok(self.ceremonies.begin(
            &mut self.random,
            &self.clock,
            CeremonyBegin {
                kind: CeremonyKind::DeviceEnrollment,
                account_id: Some(proof.account_id().clone()),
                purpose: ProofPurpose::DeviceEnrollment,
                initiating_session,
                issuer_id: self.service_id.clone(),
                rp_id: self.rp_id.clone(),
                account_epoch: proof.account_epoch(),
                authorizing_credential_id: Some(proof.credential_id().as_bytes().to_vec()),
                authorizing_credential_epoch: Some(proof.credential_epoch()),
                initial_token_id: None,
            },
        )?)
    }

    /// Hoàn tất ghi danh từ đúng phiên khởi tạo: kiểm chữ ký PoP trên
    /// payload canonical (gồm service_id/rp_id), gọi verifier đúng một lần
    /// khi cấu trúc hợp lệ, đọc lại đồng hồ sau verifier và sau entropy
    /// trước commit, kiểm lại epoch thu hồi/trùng khoá canonical/trần
    /// thiết bị tại commit. Ceremony đốt **trước** verifier/entropy nên
    /// panic không làm ceremony dùng lại được. Khoá trùng (kể cả chéo tài
    /// khoản, kể cả đã thu hồi, kể cả biến thể encoding thêm byte 0) bị từ
    /// chối. Thiết bị mới luôn `trusted = false`.
    ///
    /// # Errors
    ///
    /// Xem [`DeviceError`]; API chưa xác thực phải gộp thành thông báo chung.
    pub fn finish_device_enrollment(
        &mut self,
        ceremony_id: CeremonyId,
        initiating_session: InitiatingSessionId,
        claims: EnrollmentClaims,
    ) -> Result<RegisteredDevice, DeviceError> {
        if !valid_len(&claims.public_key, MAX_PUBLIC_KEY_BYTES)
            || !valid_len(&claims.signature, MAX_SIGNATURE_BYTES)
        {
            return Err(DeviceError::Malformed);
        }
        self.apply_pending_revocations();
        let ceremony = self.ceremonies.get(ceremony_id).cloned();
        self.ceremonies.burn(ceremony_id);
        let now = self.clock.now_unix_seconds();
        let pre_error =
            self.enrollment_pre_error(ceremony.as_ref(), initiating_session, &claims, now);
        let payload_account = ceremony
            .as_ref()
            .and_then(|record| record.account_id.clone())
            .unwrap_or_else(|| {
                AccountId::new("dummy-account-0000")
                    .unwrap_or_else(|_| AccountId::new("dummy").expect("dummy account id is valid"))
            });
        let payload = device_enrollment_payload(
            &self.service_id,
            &self.rp_id,
            ceremony_id,
            ceremony
                .as_ref()
                .map_or(&DUMMY_CHALLENGE, |record| &record.challenge),
            &payload_account,
            claims.algorithm,
            &claims.public_key,
        );
        let verification = self.verifier.verify(
            &claims.public_key,
            claims.algorithm,
            &payload,
            &claims.signature,
        );
        if let Some(error) = pre_error {
            return Err(error);
        }
        verification?;
        let ceremony = ceremony.ok_or(DeviceError::CeremonyNotFound)?;
        let account_id = ceremony
            .account_id
            .clone()
            .ok_or(DeviceError::DeviceAccountMismatch)?;
        if let Some(error) = self.enrollment_commit_error(&ceremony, &account_id, &claims) {
            return Err(error);
        }
        if self.clock.now_unix_seconds() >= ceremony.expires_at_unix_seconds {
            return Err(DeviceError::CeremonyExpired);
        }
        let devices = &self.devices;
        let device_id = DeviceId(draw_fresh(&mut self.random, |bytes| {
            devices.contains_key(&DeviceId(*bytes))
        })?);
        let enrolled_at = self.clock.now_unix_seconds();
        if enrolled_at >= ceremony.expires_at_unix_seconds {
            return Err(DeviceError::CeremonyExpired);
        }
        if let Some(error) = self.enrollment_commit_error(&ceremony, &account_id, &claims) {
            return Err(error);
        }
        self.devices_by_account
            .entry(account_id.clone())
            .or_default()
            .insert(device_id);
        self.device_by_public_key
            .insert(canonical_public_key(&claims.public_key).to_vec(), device_id);
        self.devices.insert(
            device_id,
            DeviceRecord {
                account_id: account_id.clone(),
                public_key: claims.public_key,
                algorithm: claims.algorithm,
                trusted: false,
                revoked: false,
                enrolled_at_unix_seconds: enrolled_at,
            },
        );
        Ok(RegisteredDevice {
            device_id,
            account_id,
            trusted_device: false,
            enrolled_at_unix_seconds: enrolled_at,
        })
    }

    fn enrollment_commit_error(
        &self,
        ceremony: &crate::passkey::CeremonyRecord,
        account_id: &AccountId,
        claims: &EnrollmentClaims,
    ) -> Option<DeviceError> {
        if ceremony.issuer_id != self.service_id || ceremony.rp_id != self.rp_id {
            return Some(DeviceError::ProofNotAccepted);
        }
        if self.registry.account_epoch(account_id) != ceremony.account_epoch {
            return Some(DeviceError::CeremonyRevoked);
        }
        if let (Some(credential_id), Some(epoch)) = (
            &ceremony.authorizing_credential_id,
            ceremony.authorizing_credential_epoch,
        ) && self.registry.active_epochs(account_id, credential_id)
            != Some((ceremony.account_epoch, epoch))
        {
            return Some(DeviceError::CeremonyRevoked);
        }
        if self
            .device_by_public_key
            .contains_key(canonical_public_key(&claims.public_key))
        {
            return Some(DeviceError::DuplicateDeviceKey);
        }
        if self
            .devices_by_account
            .get(account_id)
            .map_or(0, HashSet::len)
            >= MAX_DEVICES_PER_ACCOUNT
        {
            return Some(DeviceError::TooManyDevices);
        }
        None
    }

    /// Nâng thiết bị thành đáng tin, tường minh. Đây là đường duy nhất nâng
    /// tin cậy; chính sách ai được promote (FR-02) là cổng chặn production.
    ///
    /// # Errors
    ///
    /// [`DeviceError::DeviceNotFound`] hoặc [`DeviceError::DeviceRevoked`].
    pub fn promote_device_trusted(&mut self, device_id: DeviceId) -> Result<(), DeviceError> {
        let record = self
            .devices
            .get_mut(&device_id)
            .ok_or(DeviceError::DeviceNotFound)?;
        if record.revoked {
            return Err(DeviceError::DeviceRevoked);
        }
        record.trusted = true;
        Ok(())
    }

    /// Hạ thiết bị xuống chưa đáng tin; có hiệu lực từ yêu cầu kế tiếp.
    ///
    /// # Errors
    ///
    /// [`DeviceError::DeviceNotFound`].
    pub fn demote_device_trusted(&mut self, device_id: DeviceId) -> Result<(), DeviceError> {
        let record = self
            .devices
            .get_mut(&device_id)
            .ok_or(DeviceError::DeviceNotFound)?;
        record.trusted = false;
        Ok(())
    }

    /// Thông tin thiết bị hiện tại, nếu có.
    #[must_use]
    pub fn device_info(&self, device_id: DeviceId) -> Option<DeviceInfo> {
        self.devices.get(&device_id).map(|record| DeviceInfo {
            device_id,
            account_id: record.account_id.clone(),
            trusted_device: record.trusted,
            revoked: record.revoked,
            enrolled_at_unix_seconds: record.enrolled_at_unix_seconds,
        })
    }

    /// Cấp phiên gắn thiết bị từ bằng chứng passkey mục đích
    /// `SessionIssue` còn tươi, đúng issuer/rp/epoch, tiêu thụ bằng chứng
    /// theo giá trị `move` nên không dùng lại được:
    ///
    /// ```compile_fail
    /// use duovault_spike_s11::passkey::PasskeyAuthentication;
    /// fn consume(proof: PasskeyAuthentication) {}
    /// fn reuse(proof: PasskeyAuthentication) {
    ///     consume(proof);
    ///     consume(proof);
    /// }
    /// ```
    ///
    /// Phiên OTP không đổi thành phiên thiết bị:
    ///
    /// ```compile_fail
    /// use duovault_spike_s11::otp::IssuedSession;
    /// use duovault_spike_s11::passkey::PasskeyAuthentication;
    /// fn convert(session: IssuedSession) -> PasskeyAuthentication {
    ///     session
    /// }
    /// ```
    ///
    /// Thiết bị phải thuộc cùng tài khoản với bằng chứng và chưa bị thu
    /// hồi; trần phiên active/tài khoản là hằng spike. Entropy/tagger chậm
    /// không kéo dài được bằng chứng: đồng hồ đọc lại tại commit, kiểm lại
    /// độ tươi + epoch + thiết bị, `issued_at`/hạn tính từ mốc commit.
    /// Lỗi sau khi tiêu thụ bằng chứng thì không cấp phiên; người dùng xác
    /// thực passkey lại.
    ///
    /// # Errors
    ///
    /// Xem [`DeviceError`].
    pub fn issue_device_session(
        &mut self,
        proof: PasskeyAuthentication,
        device_id: DeviceId,
    ) -> Result<IssuedDeviceSession, DeviceError> {
        self.apply_pending_revocations();
        let now = self.clock.now_unix_seconds();
        self.check_proof(&proof, ProofPurpose::SessionIssue, now)?;
        let device = self
            .devices
            .get(&device_id)
            .ok_or(DeviceError::DeviceNotFound)?;
        if device.revoked {
            return Err(DeviceError::DeviceRevoked);
        }
        if device.account_id != *proof.account_id() {
            return Err(DeviceError::DeviceAccountMismatch);
        }
        let account_id = proof.account_id().clone();
        let active_sessions = self
            .sessions_by_account
            .get(&account_id)
            .map(|ids| {
                ids.iter()
                    .filter(|id| {
                        self.sessions.get(id).is_some_and(|record| {
                            !record.revoked && now < record.expires_at_unix_seconds
                        })
                    })
                    .count()
            })
            .unwrap_or(0);
        if active_sessions >= MAX_ACTIVE_SESSIONS_PER_ACCOUNT {
            return Err(DeviceError::TooManySessions);
        }
        let credential_id = proof.credential_id().as_bytes().to_vec();
        let sessions = &self.sessions;
        let session_id = DeviceSessionId(draw_fresh(&mut self.random, |bytes| {
            sessions.contains_key(&DeviceSessionId(*bytes))
        })?);
        let token_bytes = self.draw_session_token()?;
        let token_tag = self.token_tag(
            session_id,
            account_id.as_str().as_bytes(),
            device_id,
            &token_bytes,
        );
        // Commit: đọc lại đồng hồ, kiểm lại bằng chứng/thiết bị tại mốc này.
        let issued_at = self.clock.now_unix_seconds();
        self.check_proof(&proof, ProofPurpose::SessionIssue, issued_at)?;
        let device = self
            .devices
            .get(&device_id)
            .ok_or(DeviceError::DeviceNotFound)?;
        if device.revoked {
            return Err(DeviceError::DeviceRevoked);
        }
        if device.account_id != account_id {
            return Err(DeviceError::DeviceAccountMismatch);
        }
        let trusted_device = device.trusted;
        let expires_at = issued_at
            .checked_add(self.session_ttl_seconds)
            .ok_or(DeviceError::ClockOutOfRange)?;
        self.sessions_by_account
            .entry(account_id.clone())
            .or_default()
            .insert(session_id);
        self.sessions_by_device
            .entry(device_id)
            .or_default()
            .insert(session_id);
        self.sessions_by_credential
            .entry(credential_id.clone())
            .or_default()
            .insert(session_id);
        self.sessions.insert(
            session_id,
            DeviceSessionRecord {
                account_id: account_id.clone(),
                device_id,
                credential_id,
                account_epoch: proof.account_epoch(),
                credential_epoch: proof.credential_epoch(),
                token_tag,
                issued_at_unix_seconds: issued_at,
                expires_at_unix_seconds: expires_at,
                revoked: false,
            },
        );
        Ok(IssuedDeviceSession {
            session_id,
            account_id,
            device_id,
            token: DeviceSessionToken(token_bytes),
            trusted_device,
            issued_at_unix_seconds: issued_at,
            expires_at_unix_seconds: expires_at,
        })
    }

    /// Xác thực token phiên gắn thiết bị. Mọi nhánh đều tính đúng một thẻ
    /// token (thẻ giả khi không có bản ghi) để số lần tính thẻ không phân
    /// biệt trạng thái. Phiên mà credential đã thu hồi/epoch đổi bị từ chối
    /// ngay cả khi chưa quét thu hồi.
    ///
    /// # Errors
    ///
    /// Xem [`DeviceError`]; API chưa xác thực phải gộp thành thông báo chung.
    pub fn authenticate_device_session(
        &self,
        session_id: DeviceSessionId,
        presented_token: &[u8; TOKEN_BYTES],
    ) -> Result<AuthenticatedSession, DeviceError> {
        let check = self.check_session_token(session_id, presented_token);
        let now = self.clock.now_unix_seconds();
        if let Some(error) = check.error(now) {
            return Err(error);
        }
        let snapshot = check.snapshot.ok_or(DeviceError::SessionNotFound)?;
        if self
            .registry
            .active_epochs(&snapshot.account_id, &snapshot.credential_id)
            != Some((snapshot.account_epoch, snapshot.credential_epoch))
        {
            return Err(DeviceError::SessionRevoked);
        }
        let device = self
            .devices
            .get(&snapshot.device_id)
            .ok_or(DeviceError::DeviceNotFound)?;
        if device.revoked {
            return Err(DeviceError::DeviceRevoked);
        }
        Ok(AuthenticatedSession {
            session_id,
            account_id: snapshot.account_id,
            device_id: snapshot.device_id,
            credential_id: CredentialId::from_bytes(snapshot.credential_id)
                .map_err(|_| DeviceError::SessionNotFound)?,
            trusted_device: device.trusted,
            issued_at_unix_seconds: snapshot.issued_at_unix_seconds,
            expires_at_unix_seconds: snapshot.expires_at_unix_seconds,
        })
    }

    /// Cấp nonce yêu cầu cho phiên đang active có token khớp, credential
    /// chưa thu hồi và thiết bị chưa bị thu hồi. Trần
    /// [`MAX_PENDING_NONCES_PER_SESSION`] nonce pending cho một phiên;
    /// nonce hết hạn/đã dùng không tính vào trần. Đồng hồ đọc lại sau
    /// tagger và sau entropy; hạn nonce tính từ mốc commit.
    ///
    /// # Errors
    ///
    /// Xem [`DeviceError`].
    pub fn issue_request_nonce(
        &mut self,
        session_id: DeviceSessionId,
        presented_token: &[u8; TOKEN_BYTES],
    ) -> Result<IssuedRequestNonce, DeviceError> {
        self.apply_pending_revocations();
        let check = self.check_session_token(session_id, presented_token);
        let now = self.clock.now_unix_seconds();
        if let Some(error) = check.error(now) {
            return Err(error);
        }
        let snapshot = check.snapshot.ok_or(DeviceError::SessionNotFound)?;
        if self
            .registry
            .active_epochs(&snapshot.account_id, &snapshot.credential_id)
            != Some((snapshot.account_epoch, snapshot.credential_epoch))
        {
            return Err(DeviceError::SessionRevoked);
        }
        let device = self
            .devices
            .get(&snapshot.device_id)
            .ok_or(DeviceError::DeviceNotFound)?;
        if device.revoked {
            return Err(DeviceError::DeviceRevoked);
        }
        // Dọn chỉ mục pending của riêng phiên này: bản ghi hết hạn/đã dùng
        // vẫn ở store chính để phân biệt replay, nhưng không tính vào trần.
        let pending: Vec<RequestNonceId> = self
            .nonces_by_session
            .get(&session_id)
            .map(|ids| {
                ids.iter()
                    .copied()
                    .filter(|id| {
                        self.nonces.get(id).is_some_and(|record| {
                            record.state == NonceState::Active
                                && now < record.expires_at_unix_seconds
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        if pending.len() >= MAX_PENDING_NONCES_PER_SESSION {
            return Err(DeviceError::TooManyPendingNonces);
        }
        self.nonces_by_session
            .insert(session_id, pending.into_iter().collect());
        let nonces = &self.nonces;
        let nonce_id = RequestNonceId(draw_fresh(&mut self.random, |bytes| {
            nonces.contains_key(&RequestNonceId(*bytes))
        })?);
        let seen = &self.nonce_values_seen;
        let nonce = draw_fresh(&mut self.random, |bytes| seen.contains(bytes))?;
        // Commit: entropy chậm đẩy qua hạn phiên thì không cấp nonce.
        let issued_at = self.clock.now_unix_seconds();
        if issued_at >= snapshot.expires_at_unix_seconds {
            return Err(DeviceError::SessionExpired);
        }
        if self
            .registry
            .active_epochs(&snapshot.account_id, &snapshot.credential_id)
            != Some((snapshot.account_epoch, snapshot.credential_epoch))
        {
            return Err(DeviceError::SessionRevoked);
        }
        let expires_at = issued_at
            .checked_add(REQUEST_NONCE_TTL_SECONDS)
            .ok_or(DeviceError::ClockOutOfRange)?;
        self.nonce_values_seen.insert(nonce);
        self.nonces_by_session
            .entry(session_id)
            .or_default()
            .insert(nonce_id);
        self.nonces.insert(
            nonce_id,
            NonceRecord {
                session_id,
                nonce,
                expires_at_unix_seconds: expires_at,
                state: NonceState::Active,
            },
        );
        Ok(IssuedRequestNonce {
            nonce_id,
            nonce,
            session_id,
            device_id: snapshot.device_id,
            account_id: snapshot.account_id,
            expires_at_unix_seconds: expires_at,
        })
    }

    /// Xác minh yêu cầu ký: token phiên khớp, nonce một lần còn hạn thuộc
    /// đúng phiên, chữ ký thiết bị trên payload canonical. Cấu trúc hợp lệ
    /// thì nonce bị đốt **trước** tagger/verifier/đồng hồ (panic của
    /// implementation tiêm vào không làm nonce dùng lại được), đúng một thẻ
    /// token + một lần gọi verifier kể cả không tồn tại/đã thu hồi/không
    /// khớp, đồng hồ đọc lại sau verifier trước commit và hạn phiên/nonce/
    /// epoch xét tại mốc commit. Malformed cấu trúc không gọi verifier,
    /// không tính thẻ, không đốt nonce.
    ///
    /// # Errors
    ///
    /// Xem [`DeviceError`]; API chưa xác thực phải gộp thành thông báo chung.
    pub fn verify_signed_request(
        &mut self,
        session_id: DeviceSessionId,
        presented_token: &[u8; TOKEN_BYTES],
        nonce_id: RequestNonceId,
        parts: SignedRequestParts,
        signature: &[u8],
    ) -> Result<VerifiedRequest, DeviceError> {
        if parts.validate().is_err() || !valid_len(signature, MAX_SIGNATURE_BYTES) {
            return Err(DeviceError::Malformed);
        }
        self.apply_pending_revocations();
        // Ảnh chụp nonce rồi đốt ngay, trước tagger/verifier/đồng hồ.
        let nonce_record = self.nonces.get(&nonce_id);
        let nonce_state = nonce_record.map(|record| record.state);
        let nonce_session = nonce_record.map(|record| record.session_id);
        let nonce_expires_at = nonce_record.map(|record| record.expires_at_unix_seconds);
        let nonce_value = nonce_record.map_or(DUMMY_NONCE, |record| record.nonce);
        if let Some(record) = self.nonces.get_mut(&nonce_id)
            && record.state == NonceState::Active
        {
            record.state = NonceState::Consumed;
        }
        let check = self.check_session_token(session_id, presented_token);
        let device_id = check
            .snapshot
            .as_ref()
            .map_or(DeviceId([0; ID_BYTES]), |snapshot| snapshot.device_id);
        let account_id = check.snapshot.as_ref().map_or_else(
            || AccountId::new("dummy-account-0000").expect("dummy account id is valid"),
            |snapshot| snapshot.account_id.clone(),
        );
        let payload = device_request_payload(
            &self.service_id,
            &account_id,
            session_id,
            device_id,
            nonce_id,
            &nonce_value,
            &parts,
        )
        .map_err(|_| DeviceError::Malformed)?;
        let device = self.devices.get(&device_id);
        let (public_key, algorithm) = device.map_or(
            (DUMMY_PUBLIC_KEY.as_slice(), CoseAlgorithm::Es256),
            |record| (record.public_key.as_slice(), record.algorithm),
        );
        let verification = self
            .verifier
            .verify(public_key, algorithm, &payload, signature);
        // Đọc lại đồng hồ sau verifier; hạn phiên/nonce/epoch xét tại mốc này.
        let now = self.clock.now_unix_seconds();
        let device_now = self.devices.get(&device_id);
        let registry_error = check.snapshot.as_ref().and_then(|snapshot| {
            (self
                .registry
                .active_epochs(&snapshot.account_id, &snapshot.credential_id)
                != Some((snapshot.account_epoch, snapshot.credential_epoch)))
            .then_some(DeviceError::SessionRevoked)
        });
        let error = check
            .error(now)
            .or(registry_error)
            .or_else(|| match device_now {
                None => Some(DeviceError::DeviceNotFound),
                Some(record) if record.revoked => Some(DeviceError::DeviceRevoked),
                Some(record) if record.account_id != account_id => {
                    Some(DeviceError::DeviceAccountMismatch)
                }
                Some(_) => None,
            })
            .or_else(|| match nonce_state {
                None => Some(DeviceError::NonceNotFound),
                Some(NonceState::Consumed) => Some(DeviceError::NonceAlreadyUsed),
                Some(NonceState::Revoked) => Some(DeviceError::NonceRevoked),
                Some(NonceState::Active) if nonce_session != Some(session_id) => {
                    Some(DeviceError::NonceSessionMismatch)
                }
                Some(NonceState::Active) if now >= nonce_expires_at.unwrap_or(i64::MIN) => {
                    Some(DeviceError::NonceExpired)
                }
                Some(NonceState::Active) => None,
            })
            .or_else(|| verification.err().map(DeviceError::from));
        if let Some(error) = error {
            return Err(error);
        }
        let trusted_device = device_now.is_some_and(|record| record.trusted);
        Ok(VerifiedRequest {
            account_id,
            session_id,
            device_id,
            trusted_device,
            method: parts.method,
            path_and_query: parts.path_and_query,
            content_type: parts.content_type,
            body: parts.body,
            verified_at_unix_seconds: now,
        })
    }

    /// Thu hồi một phiên và các nonce liên quan.
    ///
    /// # Errors
    ///
    /// [`DeviceError::SessionNotFound`].
    pub fn revoke_session(&mut self, session_id: DeviceSessionId) -> Result<(), DeviceError> {
        if !self.sessions.contains_key(&session_id) {
            return Err(DeviceError::SessionNotFound);
        }
        self.revoke_session_record(session_id);
        Ok(())
    }

    /// Thu hồi mọi phiên của một tài khoản qua chỉ mục và đốt ceremony ghi
    /// danh đang chờ của tài khoản; trả số phiên mới bị thu hồi.
    pub fn revoke_sessions_for_account(&mut self, account_id: &AccountId) -> usize {
        self.ceremonies.revoke_account_ceremonies(account_id);
        let ids: Vec<DeviceSessionId> = self
            .sessions_by_account
            .get(account_id)
            .map(|set| set.iter().copied().collect())
            .unwrap_or_default();
        ids.into_iter()
            .filter(|id| self.revoke_session_record(*id))
            .count()
    }

    /// Thu hồi mọi phiên được cấp bằng một credential qua chỉ mục và đốt
    /// ceremony ghi danh đang chờ được ủy quyền bởi credential đó; trả số
    /// phiên mới bị thu hồi. Thu hồi credential ở module `passkey` qua
    /// registry dùng chung cũng tự cắt các phiên/ceremony này.
    pub fn revoke_sessions_for_credential(&mut self, credential_id: &CredentialId) -> usize {
        self.ceremonies
            .revoke_credential_ceremonies(credential_id.as_bytes());
        let ids: Vec<DeviceSessionId> = self
            .sessions_by_credential
            .get(credential_id.as_bytes())
            .map(|set| set.iter().copied().collect())
            .unwrap_or_default();
        ids.into_iter()
            .filter(|id| self.revoke_session_record(*id))
            .count()
    }

    /// Thu hồi một thiết bị cùng mọi phiên/nonce liên quan qua chỉ mục.
    ///
    /// # Errors
    ///
    /// [`DeviceError::DeviceNotFound`].
    pub fn revoke_device(&mut self, device_id: DeviceId) -> Result<RevocationCounts, DeviceError> {
        let record = self
            .devices
            .get_mut(&device_id)
            .ok_or(DeviceError::DeviceNotFound)?;
        let devices_revoked = usize::from(!record.revoked);
        record.revoked = true;
        record.trusted = false;
        let ids: Vec<DeviceSessionId> = self
            .sessions_by_device
            .get(&device_id)
            .map(|set| set.iter().copied().collect())
            .unwrap_or_default();
        let sessions_revoked = ids
            .into_iter()
            .filter(|id| self.revoke_session_record(*id))
            .count();
        Ok(RevocationCounts {
            devices_revoked,
            sessions_revoked,
        })
    }

    /// Thu hồi mọi thiết bị + phiên của một tài khoản qua chỉ mục và đốt
    /// ceremony ghi danh đang chờ của tài khoản.
    pub fn revoke_account(&mut self, account_id: &AccountId) -> RevocationCounts {
        self.ceremonies.revoke_account_ceremonies(account_id);
        let device_ids: Vec<DeviceId> = self
            .devices_by_account
            .get(account_id)
            .map(|set| set.iter().copied().collect())
            .unwrap_or_default();
        let mut devices_revoked = 0;
        for device_id in device_ids {
            if let Some(record) = self.devices.get_mut(&device_id)
                && !record.revoked
            {
                record.revoked = true;
                record.trusted = false;
                devices_revoked += 1;
            }
        }
        let sessions_revoked = self.revoke_sessions_for_account(account_id);
        RevocationCounts {
            devices_revoked,
            sessions_revoked,
        }
    }

    fn enrollment_pre_error(
        &self,
        ceremony: Option<&crate::passkey::CeremonyRecord>,
        initiating_session: InitiatingSessionId,
        claims: &EnrollmentClaims,
        now: i64,
    ) -> Option<DeviceError> {
        let ceremony = match ceremony {
            None => return Some(DeviceError::CeremonyNotFound),
            Some(record) => record,
        };
        match ceremony.state {
            CeremonyState::Consumed => return Some(DeviceError::CeremonyAlreadyConsumed),
            CeremonyState::Superseded => return Some(DeviceError::CeremonySuperseded),
            CeremonyState::Revoked => return Some(DeviceError::CeremonyRevoked),
            CeremonyState::Active => {}
        }
        if now >= ceremony.expires_at_unix_seconds {
            return Some(DeviceError::CeremonyExpired);
        }
        if ceremony.kind != CeremonyKind::DeviceEnrollment {
            return Some(DeviceError::CeremonyKindMismatch);
        }
        if ceremony.initiating_session != initiating_session {
            return Some(DeviceError::InitiatingSessionMismatch);
        }
        if ceremony.purpose != ProofPurpose::DeviceEnrollment
            || ceremony.issuer_id != self.service_id
            || ceremony.rp_id != self.rp_id
        {
            return Some(DeviceError::ProofNotAccepted);
        }
        let Some(account_id) = &ceremony.account_id else {
            return Some(DeviceError::DeviceAccountMismatch);
        };
        if self.registry.account_epoch(account_id) != ceremony.account_epoch {
            return Some(DeviceError::CeremonyRevoked);
        }
        if let (Some(credential_id), Some(epoch)) = (
            &ceremony.authorizing_credential_id,
            ceremony.authorizing_credential_epoch,
        ) && self.registry.active_epochs(account_id, credential_id)
            != Some((ceremony.account_epoch, epoch))
        {
            return Some(DeviceError::CeremonyRevoked);
        }
        if !claims.algorithm.is_allowed() {
            return Some(DeviceError::UnsupportedAlgorithm);
        }
        if self
            .device_by_public_key
            .contains_key(canonical_public_key(&claims.public_key))
        {
            return Some(DeviceError::DuplicateDeviceKey);
        }
        if self
            .devices_by_account
            .get(account_id)
            .map_or(0, HashSet::len)
            >= MAX_DEVICES_PER_ACCOUNT
        {
            return Some(DeviceError::TooManyDevices);
        }
        None
    }

    /// Tính đúng một thẻ token và so sánh thời gian hằng với thẻ đã lưu
    /// (bản ghi giả khi không có phiên), không đổi trạng thái.
    fn check_session_token(
        &self,
        session_id: DeviceSessionId,
        presented_token: &[u8; TOKEN_BYTES],
    ) -> SessionCheck {
        let record = self.sessions.get(&session_id);
        let (account_bytes, device_id, stored_tag) = record.map_or(
            (
                DUMMY_ACCOUNT_BYTES,
                DeviceId([0; ID_BYTES]),
                Tag::from_bytes([0; 32]),
            ),
            |record| {
                (
                    record.account_id.as_str().as_bytes(),
                    record.device_id,
                    record.token_tag,
                )
            },
        );
        let presented_tag = self.token_tag(session_id, account_bytes, device_id, presented_token);
        let token_matches = constant_time_eq(presented_tag.as_bytes(), stored_tag.as_bytes());
        SessionCheck {
            snapshot: record.map(|record| SessionSnapshot {
                account_id: record.account_id.clone(),
                device_id: record.device_id,
                credential_id: record.credential_id.clone(),
                account_epoch: record.account_epoch,
                credential_epoch: record.credential_epoch,
                issued_at_unix_seconds: record.issued_at_unix_seconds,
                expires_at_unix_seconds: record.expires_at_unix_seconds,
                revoked: record.revoked,
            }),
            token_matches,
        }
    }

    fn token_tag(
        &self,
        session_id: DeviceSessionId,
        account_bytes: &[u8],
        device_id: DeviceId,
        token: &[u8; TOKEN_BYTES],
    ) -> Tag {
        let mut context = Vec::new();
        push_part(&mut context, DEVICE_SESSION_TOKEN_DOMAIN);
        push_part(&mut context, self.service_id.as_bytes());
        push_part(&mut context, self.rp_id.as_bytes());
        push_part(&mut context, session_id.as_bytes());
        push_part(&mut context, account_bytes);
        push_part(&mut context, device_id.as_bytes());
        self.tagger.tag(&context, token)
    }

    /// Rút token 32 byte khác toàn 0; trần rút rồi fail-closed.
    fn draw_session_token(&mut self) -> Result<[u8; TOKEN_BYTES], EntropyUnavailable> {
        for _ in 0..MAX_DRAWS {
            let mut token = [0u8; TOKEN_BYTES];
            if let Err(error) = self.random.fill_bytes(&mut token) {
                token.fill(0);
                std::hint::black_box(&token);
                return Err(error);
            }
            if token != [0u8; TOKEN_BYTES] {
                return Ok(token);
            }
        }
        Err(EntropyUnavailable)
    }

    /// Đánh dấu phiên thu hồi + nonce liên quan; trả `true` nếu mới thu hồi.
    fn revoke_session_record(&mut self, session_id: DeviceSessionId) -> bool {
        let newly_revoked = match self.sessions.get_mut(&session_id) {
            Some(record) if !record.revoked => {
                record.revoked = true;
                true
            }
            _ => false,
        };
        if let Some(nonce_ids) = self.nonces_by_session.get(&session_id) {
            let ids: Vec<RequestNonceId> = nonce_ids.iter().copied().collect();
            for nonce_id in ids {
                if let Some(record) = self.nonces.get_mut(&nonce_id)
                    && record.state == NonceState::Active
                {
                    record.state = NonceState::Revoked;
                }
            }
        }
        newly_revoked
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::otp::OtpService;
    use crate::passkey::{
        AuthenticationClaims, AuthenticationExpectation, ClientDataType, PasskeyService,
        PasskeyVerifier, RegistrationAuthorization, RegistrationClaims, RegistrationExpectation,
    };
    use std::cell::Cell;
    use std::collections::VecDeque;
    use std::rc::Rc;

    const NOW: i64 = 1_700_000_000;
    const SERVICE_ID: &str = "duovault-api";

    /// Nguồn ngẫu nhiên kịch bản: trả byte đúng thứ tự đã nạp, hết thì lỗi.
    #[derive(Default)]
    struct ScriptedRandom {
        bytes: VecDeque<u8>,
        failing: bool,
    }

    impl ScriptedRandom {
        fn push_repeat(&mut self, byte: u8, count: usize) {
            self.bytes.extend(std::iter::repeat_n(byte, count));
        }

        fn script_ceremony(&mut self, seed: u8) {
            self.bytes.clear();
            self.push_repeat(seed, ID_BYTES);
            self.push_repeat(seed.wrapping_add(0x40), 32);
        }

        fn script_id(&mut self, seed: u8) {
            self.bytes.clear();
            self.push_repeat(seed, ID_BYTES);
        }
    }

    impl RandomSource for ScriptedRandom {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), EntropyUnavailable> {
            if self.failing || self.bytes.len() < dest.len() {
                return Err(EntropyUnavailable);
            }
            for slot in dest {
                *slot = self.bytes.pop_front().ok_or(EntropyUnavailable)?;
            }
            Ok(())
        }
    }

    struct FakeClock(Rc<Cell<i64>>);

    impl Clock for FakeClock {
        fn now_unix_seconds(&self) -> i64 {
            self.0.get()
        }
    }

    /// Nguồn ngẫu nhiên kịch bản có thể đẩy đồng hồ khi rút, mô phỏng
    /// entropy chậm (security PoC). KHÔNG phải CSPRNG.
    struct ClockAdvancingRandom {
        inner: ScriptedRandom,
        clock: Rc<Cell<i64>>,
        advance_by_on_next_fill: Cell<i64>,
    }

    impl RandomSource for ClockAdvancingRandom {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), EntropyUnavailable> {
            let advance_by = self.advance_by_on_next_fill.take();
            if advance_by != 0 {
                self.clock.set(self.clock.get() + advance_by);
            }
            self.inner.fill_bytes(dest)
        }
    }

    /// Test double cho [`Tagger`], đếm số lần tính thẻ. KHÔNG phải HMAC,
    /// không phải mật mã, tuyệt đối không dùng ngoài test.
    struct CountingTagger {
        calls: Cell<usize>,
        constant: Cell<bool>,
        panic_next: Cell<bool>,
    }

    impl Tagger for CountingTagger {
        fn tag(&self, context: &[u8], secret: &[u8]) -> Tag {
            self.calls.set(self.calls.get() + 1);
            if self.panic_next.take() {
                panic!("fake tagger panic (security PoC)");
            }
            if self.constant.get() {
                return Tag::from_bytes([0; 32]);
            }
            let mut state: u64 = 0xcbf2_9ce4_8422_2325;
            for byte in context.iter().chain([0xff].iter()).chain(secret.iter()) {
                state ^= u64::from(*byte);
                state = state.wrapping_mul(0x0000_0100_0000_01b3);
            }
            let mut out = [0u8; 32];
            for chunk in out.chunks_mut(8) {
                state ^= state >> 33;
                state = state.wrapping_mul(0xff51_afd7_ed55_8ccd);
                state ^= state >> 33;
                chunk.copy_from_slice(&state.to_le_bytes()[..chunk.len()]);
            }
            Tag::from_bytes(out)
        }
    }

    /// Chữ ký giả xác định từ khoá + payload. KHÔNG phải mật mã, không phải
    /// ECDSA, tuyệt đối không dùng ngoài test — chỉ để kiểm logic trạng thái
    /// và tính gắn payload của chữ ký.
    fn sign_fake(public_key: &[u8], payload: &[u8]) -> Vec<u8> {
        let mut state: u64 = 0x8422_2325_cbf2_9ce4;
        for byte in public_key.iter().chain([0xfe].iter()).chain(payload.iter()) {
            state ^= u64::from(*byte);
            state = state.wrapping_mul(0x0000_0100_0000_01b3);
        }
        let mut out = Vec::with_capacity(32);
        while out.len() < 32 {
            state ^= state >> 33;
            state = state.wrapping_mul(0xff51_afd7_ed55_8ccd);
            state ^= state >> 33;
            out.extend_from_slice(&state.to_le_bytes());
        }
        out.truncate(32);
        out
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum VerifierMode {
        CheckSignature,
        AlwaysOk,
        AlwaysFail,
    }

    /// Test double cho [`DeviceSignatureVerifier`], đếm số lần gọi. KHÔNG
    /// phải mật mã, tuyệt đối không dùng ngoài test.
    struct FakeDeviceVerifier {
        calls: Cell<usize>,
        mode: Cell<VerifierMode>,
        clock: Rc<Cell<i64>>,
        advance_to: Cell<Option<i64>>,
        panic_next: Cell<bool>,
    }

    impl DeviceSignatureVerifier for FakeDeviceVerifier {
        fn verify(
            &self,
            public_key: &[u8],
            _algorithm: CoseAlgorithm,
            payload: &[u8],
            signature: &[u8],
        ) -> Result<(), VerificationFailed> {
            self.calls.set(self.calls.get() + 1);
            if self.panic_next.take() {
                panic!("fake verifier panic (security PoC)");
            }
            if let Some(target) = self.advance_to.take() {
                self.clock.set(target);
            }
            match self.mode.get() {
                VerifierMode::AlwaysOk => Ok(()),
                VerifierMode::AlwaysFail => Err(VerificationFailed),
                VerifierMode::CheckSignature => {
                    if sign_fake(public_key, payload) == signature {
                        Ok(())
                    } else {
                        Err(VerificationFailed)
                    }
                }
            }
        }
    }

    /// Test double cho [`PasskeyVerifier`] hằng Ok. KHÔNG phải mật mã.
    struct FakePasskeyVerifier;

    impl PasskeyVerifier for FakePasskeyVerifier {
        fn verify_registration(
            &self,
            _expectation: &RegistrationExpectation<'_>,
            _claims: &RegistrationClaims,
        ) -> Result<(), VerificationFailed> {
            Ok(())
        }

        fn verify_authentication(
            &self,
            _expectation: &AuthenticationExpectation<'_>,
            _claims: &AuthenticationClaims,
            _stored_public_key: &[u8],
            _stored_algorithm: CoseAlgorithm,
        ) -> Result<(), VerificationFailed> {
            Ok(())
        }
    }

    type TestPasskeyService =
        PasskeyService<ScriptedRandom, CountingTagger, FakeClock, FakePasskeyVerifier>;

    fn init() -> InitiatingSessionId {
        InitiatingSessionId::from_bytes([0x5e; ID_BYTES])
    }

    fn other_init() -> InitiatingSessionId {
        InitiatingSessionId::from_bytes([0x5f; ID_BYTES])
    }
    type TestDeviceService =
        DeviceAuthService<ScriptedRandom, CountingTagger, FakeClock, FakeDeviceVerifier>;

    struct Harness {
        passkey: TestPasskeyService,
        device: TestDeviceService,
        registry: RevocationRegistry,
        clock: Rc<Cell<i64>>,
        seed: Cell<u8>,
    }

    fn account(value: &str) -> AccountId {
        AccountId::new(value).unwrap()
    }

    fn device_key(byte: u8) -> Vec<u8> {
        vec![byte; 65]
    }

    fn default_parts() -> SignedRequestParts {
        SignedRequestParts {
            method: HttpMethod::Post,
            path_and_query: "/vault/items?limit=10".to_string(),
            content_type: Some("application/json".to_string()),
            body: br#"{"name":"fake"}"#.to_vec(),
        }
    }

    impl Harness {
        fn new() -> Self {
            Self::with_ttl(900)
        }

        fn with_ttl(session_ttl_seconds: i64) -> Self {
            let clock = Rc::new(Cell::new(NOW));
            let registry = RevocationRegistry::new();
            let passkey = PasskeyService::new(
                ScriptedRandom::default(),
                CountingTagger {
                    calls: Cell::new(0),
                    constant: Cell::new(false),
                    panic_next: Cell::new(false),
                },
                FakeClock(Rc::clone(&clock)),
                FakePasskeyVerifier,
                SERVICE_ID,
                "example.com",
                vec!["https://example.com".to_string()],
                registry.clone(),
            )
            .unwrap();
            let device = DeviceAuthService::new(
                ScriptedRandom::default(),
                CountingTagger {
                    calls: Cell::new(0),
                    constant: Cell::new(false),
                    panic_next: Cell::new(false),
                },
                FakeClock(Rc::clone(&clock)),
                FakeDeviceVerifier {
                    calls: Cell::new(0),
                    mode: Cell::new(VerifierMode::CheckSignature),
                    clock: Rc::clone(&clock),
                    advance_to: Cell::new(None),
                    panic_next: Cell::new(false),
                },
                DeviceAuthConfig {
                    service_id: SERVICE_ID.to_string(),
                    rp_id: "example.com".to_string(),
                    session_ttl_seconds,
                },
                registry.clone(),
            )
            .unwrap();
            Self {
                passkey,
                device,
                registry,
                clock,
                seed: Cell::new(1),
            }
        }

        fn next_seed(&self) -> u8 {
            let seed = self.seed.get();
            self.seed.set(seed.wrapping_add(1));
            seed
        }

        fn register(&mut self, account_name: &str, credential_byte: u8) {
            let seed = self.next_seed();
            self.passkey.random.bytes.clear();
            self.passkey
                .random
                .push_repeat(seed.wrapping_add(0x30), ID_BYTES);
            self.passkey.random.push_repeat(seed.wrapping_add(0x50), 32);
            let token = self
                .passkey
                .issue_initial_registration_token(account(account_name), 900)
                .unwrap();
            self.passkey.random.script_ceremony(seed);
            let issued = self
                .passkey
                .begin_registration(
                    RegistrationAuthorization::initial_account_creation(token),
                    init(),
                )
                .unwrap();
            self.passkey.random.script_id(seed.wrapping_add(0x80));
            self.passkey
                .finish_registration(
                    issued.ceremony_id(),
                    init(),
                    RegistrationClaims {
                        credential_id: vec![credential_byte; 16],
                        public_key: vec![credential_byte; 65],
                        algorithm: CoseAlgorithm::Es256,
                        challenge: *issued.challenge(),
                        rp_id: "example.com".to_string(),
                        origin: "https://example.com".to_string(),
                        ceremony_type: ClientDataType::Create,
                        user_present: true,
                        user_verified: true,
                        sign_count: 0,
                        discoverable: true,
                        backup_eligible: false,
                        backup_state: false,
                        signature: vec![0x5a; 64],
                    },
                )
                .unwrap();
        }

        fn register_additional(
            &mut self,
            account_name: &str,
            existing_credential_byte: u8,
            sign_count: u32,
            credential_byte: u8,
        ) {
            let proof = self.authenticate_purpose(
                account_name,
                existing_credential_byte,
                sign_count,
                ProofPurpose::CredentialEnrollment,
            );
            let seed = self.next_seed();
            self.passkey.random.script_ceremony(seed);
            let issued = self
                .passkey
                .begin_registration(
                    RegistrationAuthorization::existing_authentication(proof),
                    init(),
                )
                .unwrap();
            self.passkey.random.script_id(seed.wrapping_add(0x80));
            self.passkey
                .finish_registration(
                    issued.ceremony_id(),
                    init(),
                    RegistrationClaims {
                        credential_id: vec![credential_byte; 16],
                        public_key: vec![credential_byte; 65],
                        algorithm: CoseAlgorithm::Es256,
                        challenge: *issued.challenge(),
                        rp_id: "example.com".to_string(),
                        origin: "https://example.com".to_string(),
                        ceremony_type: ClientDataType::Create,
                        user_present: true,
                        user_verified: true,
                        sign_count: 0,
                        discoverable: true,
                        backup_eligible: false,
                        backup_state: false,
                        signature: vec![0x5a; 64],
                    },
                )
                .unwrap();
        }

        fn authenticate(
            &mut self,
            account_name: &str,
            credential_byte: u8,
            sign_count: u32,
        ) -> PasskeyAuthentication {
            self.authenticate_purpose(
                account_name,
                credential_byte,
                sign_count,
                ProofPurpose::SessionIssue,
            )
        }

        fn authenticate_purpose(
            &mut self,
            account_name: &str,
            credential_byte: u8,
            sign_count: u32,
            purpose: ProofPurpose,
        ) -> PasskeyAuthentication {
            let seed = self.next_seed();
            self.passkey.random.script_ceremony(seed);
            let issued = self
                .passkey
                .begin_authentication(account(account_name), purpose, init())
                .unwrap();
            self.passkey.random.script_id(seed.wrapping_add(0x80));
            self.passkey
                .finish_authentication(
                    issued.ceremony_id(),
                    init(),
                    AuthenticationClaims {
                        credential_id: vec![credential_byte; 16],
                        challenge: *issued.challenge(),
                        rp_id: "example.com".to_string(),
                        origin: "https://example.com".to_string(),
                        ceremony_type: ClientDataType::Get,
                        user_present: true,
                        user_verified: true,
                        sign_count,
                        backup_eligible: false,
                        backup_state: false,
                        user_handle: None,
                        signature: vec![0x5a; 64],
                    },
                )
                .unwrap()
        }

        fn begin_enrollment(
            &mut self,
            account_name: &str,
            credential_byte: u8,
            sign_count: u32,
        ) -> IssuedCeremony {
            let proof = self.authenticate_purpose(
                account_name,
                credential_byte,
                sign_count,
                ProofPurpose::DeviceEnrollment,
            );
            let seed = self.next_seed();
            self.device.random.script_ceremony(seed);
            self.device.begin_device_enrollment(proof, init()).unwrap()
        }

        fn enrollment_claims(
            &self,
            issued: &IssuedCeremony,
            account_name: &str,
            key_byte: u8,
        ) -> EnrollmentClaims {
            let public_key = device_key(key_byte);
            let payload = device_enrollment_payload(
                SERVICE_ID,
                "example.com",
                issued.ceremony_id(),
                issued.challenge(),
                &account(account_name),
                CoseAlgorithm::Es256,
                &public_key,
            );
            EnrollmentClaims {
                signature: sign_fake(&public_key, &payload),
                public_key,
                algorithm: CoseAlgorithm::Es256,
            }
        }

        fn enroll(
            &mut self,
            account_name: &str,
            credential_byte: u8,
            sign_count: u32,
            key_byte: u8,
        ) -> RegisteredDevice {
            let issued = self.begin_enrollment(account_name, credential_byte, sign_count);
            let claims = self.enrollment_claims(&issued, account_name, key_byte);
            let seed = self.next_seed();
            self.device.random.script_id(seed.wrapping_add(0x80));
            self.device
                .finish_device_enrollment(issued.ceremony_id(), init(), claims)
                .unwrap()
        }

        fn session(
            &mut self,
            account_name: &str,
            credential_byte: u8,
            sign_count: u32,
            device_id: DeviceId,
        ) -> IssuedDeviceSession {
            let proof = self.authenticate(account_name, credential_byte, sign_count);
            let seed = self.next_seed();
            self.device.random.bytes.clear();
            self.device.random.push_repeat(seed, ID_BYTES);
            self.device
                .random
                .push_repeat(seed.wrapping_add(0x90).max(1), TOKEN_BYTES);
            self.device.issue_device_session(proof, device_id).unwrap()
        }

        fn nonce(&mut self, session: &IssuedDeviceSession) -> IssuedRequestNonce {
            let seed = self.next_seed();
            self.device.random.bytes.clear();
            self.device.random.push_repeat(seed, ID_BYTES);
            self.device
                .random
                .push_repeat(seed.wrapping_add(0x60), NONCE_BYTES);
            self.device
                .issue_request_nonce(session.session_id(), session.token().expose_for_delivery())
                .unwrap()
        }

        fn sign_request(
            &self,
            session: &IssuedDeviceSession,
            nonce: &IssuedRequestNonce,
            parts: &SignedRequestParts,
            key_byte: u8,
        ) -> Vec<u8> {
            let payload = device_request_payload(
                SERVICE_ID,
                nonce.account_id(),
                session.session_id(),
                session.device_id(),
                nonce.nonce_id(),
                nonce.nonce(),
                parts,
            )
            .unwrap();
            sign_fake(&device_key(key_byte), &payload)
        }

        fn verify(
            &mut self,
            session: &IssuedDeviceSession,
            nonce: &IssuedRequestNonce,
            parts: SignedRequestParts,
            key_byte: u8,
        ) -> Result<VerifiedRequest, DeviceError> {
            let signature = self.sign_request(session, nonce, &parts, key_byte);
            self.device.verify_signed_request(
                session.session_id(),
                session.token().expose_for_delivery(),
                nonce.nonce_id(),
                parts,
                &signature,
            )
        }

        /// Đăng ký credential + ghi danh thiết bị + cấp phiên cho acct-fake-1.
        fn setup_session(&mut self) -> (RegisteredDevice, IssuedDeviceSession) {
            self.register("acct-fake-1", 0x11);
            let device = self.enroll("acct-fake-1", 0x11, 1, 0xaa);
            let session = self.session("acct-fake-1", 0x11, 2, device.device_id());
            (device, session)
        }
    }

    #[test]
    fn happy_enrollment_session_nonce_and_signed_request_untrusted() {
        let mut h = Harness::new();
        let (device, session) = h.setup_session();
        assert!(!device.trusted_device());
        assert_eq!(device.account_id().clone(), account("acct-fake-1"));
        assert!(!session.trusted_device());
        assert_eq!(session.expires_at_unix_seconds(), NOW + 900);

        let info = h
            .device
            .authenticate_device_session(
                session.session_id(),
                session.token().expose_for_delivery(),
            )
            .unwrap();
        assert!(!info.trusted_device());
        assert_eq!(info.device_id(), device.device_id());

        let nonce = h.nonce(&session);
        assert_eq!(
            nonce.expires_at_unix_seconds(),
            NOW + REQUEST_NONCE_TTL_SECONDS
        );
        let verified = h.verify(&session, &nonce, default_parts(), 0xaa).unwrap();
        assert!(!verified.trusted_device());
        assert_eq!(verified.account_id().clone(), account("acct-fake-1"));
        assert_eq!(verified.method(), HttpMethod::Post);
        assert_eq!(verified.path_and_query(), "/vault/items?limit=10");
        // Chữ ký/UV không tự nâng tin cậy.
        assert!(
            !h.device
                .device_info(device.device_id())
                .unwrap()
                .trusted_device()
        );
    }

    #[test]
    fn promote_demote_revoke_trusted_effective_next_request() {
        let mut h = Harness::new();
        let (device, session) = h.setup_session();

        h.device.promote_device_trusted(device.device_id()).unwrap();
        let nonce = h.nonce(&session);
        let verified = h.verify(&session, &nonce, default_parts(), 0xaa).unwrap();
        assert!(verified.trusted_device());

        // Hạ cấp có hiệu lực yêu cầu kế tiếp; bản đã xác minh giữ snapshot.
        h.device.demote_device_trusted(device.device_id()).unwrap();
        assert!(verified.trusted_device());
        let nonce = h.nonce(&session);
        let verified = h.verify(&session, &nonce, default_parts(), 0xaa).unwrap();
        assert!(!verified.trusted_device());

        // Thu hồi thiết bị: phiên + nonce liên quan chết ngay.
        h.device.promote_device_trusted(device.device_id()).unwrap();
        let nonce = h.nonce(&session);
        let counts = h.device.revoke_device(device.device_id()).unwrap();
        assert_eq!(counts.devices_revoked(), 1);
        assert_eq!(counts.sessions_revoked(), 1);
        assert_eq!(
            h.verify(&session, &nonce, default_parts(), 0xaa)
                .unwrap_err(),
            DeviceError::SessionRevoked
        );
        assert_eq!(
            h.device.promote_device_trusted(device.device_id()),
            Err(DeviceError::DeviceRevoked)
        );
        assert_eq!(
            h.device
                .promote_device_trusted(DeviceId::from_bytes([0x99; 16])),
            Err(DeviceError::DeviceNotFound)
        );
    }

    #[test]
    fn enrollment_rejects_bad_pop_duplicate_key_and_bad_algorithm() {
        let mut h = Harness::new();
        h.register("acct-fake-1", 0x11);
        h.register("acct-fake-2", 0x22);
        let device = h.enroll("acct-fake-1", 0x11, 1, 0xaa);
        assert!(!device.trusted_device());

        // PoP sai: ký bằng khoá khác với khoá trình ra.
        let issued = h.begin_enrollment("acct-fake-1", 0x11, 2);
        let mut claims = h.enrollment_claims(&issued, "acct-fake-1", 0xbb);
        claims.signature = sign_fake(&device_key(0xcc), b"payload-khac");
        let calls_before = h.device.verifier.calls.get();
        assert_eq!(
            h.device
                .finish_device_enrollment(issued.ceremony_id(), init(), claims)
                .unwrap_err(),
            DeviceError::Verification(VerificationFailed)
        );
        assert_eq!(h.device.verifier.calls.get(), calls_before + 1);
        // Ceremony đã đốt.
        let claims = h.enrollment_claims(&issued, "acct-fake-1", 0xbb);
        assert_eq!(
            h.device
                .finish_device_enrollment(issued.ceremony_id(), init(), claims)
                .unwrap_err(),
            DeviceError::CeremonyAlreadyConsumed
        );

        // Khoá trùng cùng tài khoản và chéo tài khoản đều bị từ chối.
        for (account_name, credential_byte, sign_count) in
            [("acct-fake-1", 0x11, 3), ("acct-fake-2", 0x22, 1)]
        {
            let issued = h.begin_enrollment(account_name, credential_byte, sign_count);
            let claims = h.enrollment_claims(&issued, account_name, 0xaa);
            assert_eq!(
                h.device
                    .finish_device_enrollment(issued.ceremony_id(), init(), claims)
                    .unwrap_err(),
                DeviceError::DuplicateDeviceKey
            );
        }

        // Thuật toán ngoài allowlist.
        let issued = h.begin_enrollment("acct-fake-1", 0x11, 4);
        let mut claims = h.enrollment_claims(&issued, "acct-fake-1", 0xbb);
        claims.algorithm = CoseAlgorithm::EdDsa;
        assert_eq!(
            h.device
                .finish_device_enrollment(issued.ceremony_id(), init(), claims)
                .unwrap_err(),
            DeviceError::UnsupportedAlgorithm
        );
    }

    #[test]
    fn enrollment_ceremony_lifecycle_malformed_expired_superseded_entropy() {
        let mut h = Harness::new();
        h.register("acct-fake-1", 0x11);

        // Malformed không đốt ceremony, không gọi verifier.
        let issued = h.begin_enrollment("acct-fake-1", 0x11, 1);
        for bad_claims in [
            EnrollmentClaims {
                public_key: Vec::new(),
                algorithm: CoseAlgorithm::Es256,
                signature: vec![0x01; 32],
            },
            EnrollmentClaims {
                public_key: vec![0xaa; MAX_PUBLIC_KEY_BYTES + 1],
                algorithm: CoseAlgorithm::Es256,
                signature: vec![0x01; 32],
            },
            EnrollmentClaims {
                public_key: device_key(0xaa),
                algorithm: CoseAlgorithm::Es256,
                signature: vec![0x01; MAX_SIGNATURE_BYTES + 1],
            },
        ] {
            let calls_before = h.device.verifier.calls.get();
            assert_eq!(
                h.device
                    .finish_device_enrollment(issued.ceremony_id(), init(), bad_claims)
                    .unwrap_err(),
                DeviceError::Malformed
            );
            assert_eq!(h.device.verifier.calls.get(), calls_before);
        }
        let claims = h.enrollment_claims(&issued, "acct-fake-1", 0xaa);
        let seed = h.next_seed();
        h.device.random.script_id(seed.wrapping_add(0x80));
        h.device
            .finish_device_enrollment(issued.ceremony_id(), init(), claims)
            .unwrap();

        // Supersede cùng tài khoản; begin entropy hỏng không supersede cũ.
        let old = h.begin_enrollment("acct-fake-1", 0x11, 2);
        let proof = h.authenticate_purpose("acct-fake-1", 0x11, 3, ProofPurpose::DeviceEnrollment);
        h.device.random.failing = true;
        assert_eq!(
            h.device.begin_device_enrollment(proof, init()).unwrap_err(),
            DeviceError::Entropy(EntropyUnavailable)
        );
        h.device.random.failing = false;
        let new = h.begin_enrollment("acct-fake-1", 0x11, 4);
        let claims = h.enrollment_claims(&old, "acct-fake-1", 0xbb);
        assert_eq!(
            h.device
                .finish_device_enrollment(old.ceremony_id(), init(), claims)
                .unwrap_err(),
            DeviceError::CeremonySuperseded
        );

        // Hết hạn đúng mốc + verifier chậm qua hạn.
        h.clock.set(NOW + 300);
        let claims = h.enrollment_claims(&new, "acct-fake-1", 0xbb);
        assert_eq!(
            h.device
                .finish_device_enrollment(new.ceremony_id(), init(), claims)
                .unwrap_err(),
            DeviceError::CeremonyExpired
        );
        h.clock.set(NOW);
        let issued = h.begin_enrollment("acct-fake-1", 0x11, 5);
        h.device.verifier.advance_to.set(Some(NOW + 300));
        let claims = h.enrollment_claims(&issued, "acct-fake-1", 0xbb);
        assert_eq!(
            h.device
                .finish_device_enrollment(issued.ceremony_id(), init(), claims)
                .unwrap_err(),
            DeviceError::CeremonyExpired
        );
        h.clock.set(NOW);

        // Ceremony không tồn tại: đúng 1 verifier.
        let ghost = CeremonyId::from_bytes([0x99; 16]);
        let calls_before = h.device.verifier.calls.get();
        assert_eq!(
            h.device
                .finish_device_enrollment(
                    ghost,
                    init(),
                    EnrollmentClaims {
                        public_key: device_key(0xdd),
                        algorithm: CoseAlgorithm::Es256,
                        signature: vec![0x01; 32],
                    },
                )
                .unwrap_err(),
            DeviceError::CeremonyNotFound
        );
        assert_eq!(h.device.verifier.calls.get(), calls_before + 1);
    }

    #[test]
    fn cross_service_ceremony_ids_are_not_found_with_one_verifier_call() {
        // Spike giữ store ceremony riêng cho passkey/thiết bị; sản phẩm dùng
        // một CSDL nguyên tử (cổng chặn production). Trình chéo store bị từ
        // chối như không tồn tại, vẫn đúng 1 lần gọi verifier mỗi phía.
        let mut h = Harness::new();
        h.register("acct-fake-1", 0x11);
        let enrollment = h.begin_enrollment("acct-fake-1", 0x11, 1);
        assert_eq!(
            h.passkey
                .finish_authentication(
                    enrollment.ceremony_id(),
                    init(),
                    AuthenticationClaims {
                        credential_id: vec![0x11; 16],
                        challenge: *enrollment.challenge(),
                        rp_id: "example.com".to_string(),
                        origin: "https://example.com".to_string(),
                        ceremony_type: ClientDataType::Get,
                        user_present: true,
                        user_verified: true,
                        sign_count: 2,
                        backup_eligible: false,
                        backup_state: false,
                        user_handle: None,
                        signature: vec![0x5a; 64],
                    },
                )
                .unwrap_err(),
            crate::passkey::PasskeyError::CeremonyNotFound
        );
        let seed = h.next_seed();
        h.passkey.random.script_ceremony(seed);
        let authentication = h
            .passkey
            .begin_authentication(account("acct-fake-1"), ProofPurpose::SessionIssue, init())
            .unwrap();
        let calls_before = h.device.verifier.calls.get();
        assert_eq!(
            h.device
                .finish_device_enrollment(
                    authentication.ceremony_id(),
                    init(),
                    EnrollmentClaims {
                        public_key: device_key(0xaa),
                        algorithm: CoseAlgorithm::Es256,
                        signature: vec![0x01; 32],
                    },
                )
                .unwrap_err(),
            DeviceError::CeremonyNotFound
        );
        assert_eq!(h.device.verifier.calls.get(), calls_before + 1);
    }

    #[test]
    fn session_issue_checks_device_account_freshness_and_config_bounds() {
        // Biên TTL cấu hình + service_id.
        for ttl in [59, 3601, 0, -1] {
            let clock = Rc::new(Cell::new(NOW));
            let result = DeviceAuthService::new(
                ScriptedRandom::default(),
                CountingTagger {
                    calls: Cell::new(0),
                    constant: Cell::new(false),
                    panic_next: Cell::new(false),
                },
                FakeClock(Rc::clone(&clock)),
                FakeDeviceVerifier {
                    calls: Cell::new(0),
                    mode: Cell::new(VerifierMode::CheckSignature),
                    clock,
                    advance_to: Cell::new(None),
                    panic_next: Cell::new(false),
                },
                DeviceAuthConfig {
                    service_id: SERVICE_ID.to_string(),
                    rp_id: "example.com".to_string(),
                    session_ttl_seconds: ttl,
                },
                RevocationRegistry::new(),
            );
            assert_eq!(result.err().unwrap(), DeviceConfigError::InvalidSessionTtl);
        }
        for ttl in [60, 3600] {
            assert!(Harness::with_ttl(ttl).device.session_ttl_seconds == ttl);
        }
        let clock = Rc::new(Cell::new(NOW));
        let result = DeviceAuthService::new(
            ScriptedRandom::default(),
            CountingTagger {
                calls: Cell::new(0),
                constant: Cell::new(false),
                panic_next: Cell::new(false),
            },
            FakeClock(Rc::clone(&clock)),
            FakeDeviceVerifier {
                calls: Cell::new(0),
                mode: Cell::new(VerifierMode::CheckSignature),
                clock,
                advance_to: Cell::new(None),
                panic_next: Cell::new(false),
            },
            DeviceAuthConfig {
                service_id: "Bad Service!".to_string(),
                rp_id: "example.com".to_string(),
                session_ttl_seconds: 900,
            },
            RevocationRegistry::new(),
        );
        assert_eq!(result.err().unwrap(), DeviceConfigError::InvalidServiceId);
        // service_id chặt: dấu phân cách ở đầu/cuối/liên tiếp đều bị từ chối.
        for bad_service_id in ["-api", "api-", "a..b", "a.-b", ".api", "api."] {
            assert!(!is_valid_service_id(bad_service_id), "{bad_service_id}");
        }
        assert!(is_valid_service_id("duovault-api.v2_1"));

        let mut h = Harness::new();
        h.register("acct-fake-1", 0x11);
        h.register("acct-fake-2", 0x22);
        let device = h.enroll("acct-fake-1", 0x11, 1, 0xaa);

        // Thiết bị của tài khoản khác / không tồn tại.
        let proof = h.authenticate("acct-fake-2", 0x22, 1);
        assert_eq!(
            h.device
                .issue_device_session(proof, device.device_id())
                .unwrap_err(),
            DeviceError::DeviceAccountMismatch
        );
        let proof = h.authenticate("acct-fake-1", 0x11, 2);
        assert_eq!(
            h.device
                .issue_device_session(proof, DeviceId::from_bytes([0x99; 16]))
                .unwrap_err(),
            DeviceError::DeviceNotFound
        );

        // Bằng chứng đúng 300 giây tuổi còn dùng được; 301 giây thì stale.
        let proof = h.authenticate("acct-fake-1", 0x11, 3);
        h.clock.set(NOW + PROOF_MAX_AGE_SECONDS);
        let seed = h.next_seed();
        h.device.random.bytes.clear();
        h.device.random.push_repeat(seed, ID_BYTES);
        h.device.random.push_repeat(0x77, TOKEN_BYTES);
        let session = h
            .device
            .issue_device_session(proof, device.device_id())
            .unwrap();
        assert_eq!(
            session.expires_at_unix_seconds(),
            NOW + PROOF_MAX_AGE_SECONDS + 900
        );
        h.clock.set(NOW);
        let proof = h.authenticate("acct-fake-1", 0x11, 4);
        h.clock.set(NOW + PROOF_MAX_AGE_SECONDS + 1);
        assert_eq!(
            h.device
                .issue_device_session(proof, device.device_id())
                .unwrap_err(),
            DeviceError::StaleAuthentication
        );
        h.clock.set(NOW);

        // Entropy hỏng khi cấp phiên: không có phiên nào được tạo.
        let proof = h.authenticate("acct-fake-1", 0x11, 5);
        h.device.random.failing = true;
        assert_eq!(
            h.device
                .issue_device_session(proof, device.device_id())
                .unwrap_err(),
            DeviceError::Entropy(EntropyUnavailable)
        );
        h.device.random.failing = false;
        assert_eq!(h.device.sessions.len(), 1);
    }

    #[test]
    fn session_expiry_boundary_and_wrong_token() {
        let mut h = Harness::with_ttl(60);
        let (_device, session) = h.setup_session();
        let mut wrong_token = *session.token().expose_for_delivery();
        wrong_token[0] ^= 0x01;
        assert_eq!(
            h.device
                .authenticate_device_session(session.session_id(), &wrong_token)
                .unwrap_err(),
            DeviceError::InvalidSessionToken
        );
        h.clock.set(NOW + 59);
        assert!(
            h.device
                .authenticate_device_session(
                    session.session_id(),
                    session.token().expose_for_delivery(),
                )
                .is_ok()
        );
        h.clock.set(NOW + 60);
        assert_eq!(
            h.device
                .authenticate_device_session(
                    session.session_id(),
                    session.token().expose_for_delivery(),
                )
                .unwrap_err(),
            DeviceError::SessionExpired
        );
        // Cấp nonce cho phiên hết hạn cũng bị từ chối.
        assert_eq!(
            h.device
                .issue_request_nonce(session.session_id(), session.token().expose_for_delivery(),)
                .unwrap_err(),
            DeviceError::SessionExpired
        );
    }

    #[test]
    fn nonce_replay_expiry_cross_session_and_pending_cap() {
        let mut h = Harness::new();
        let (device, session) = h.setup_session();
        let other_session = h.session("acct-fake-1", 0x11, 3, device.device_id());

        // Replay nonce đã dùng.
        let nonce = h.nonce(&session);
        h.verify(&session, &nonce, default_parts(), 0xaa).unwrap();
        assert_eq!(
            h.verify(&session, &nonce, default_parts(), 0xaa)
                .unwrap_err(),
            DeviceError::NonceAlreadyUsed
        );

        // Nonce của phiên này trình qua phiên khác bị từ chối và bị đốt.
        let nonce = h.nonce(&session);
        let signature = h.sign_request(&other_session, &nonce, &default_parts(), 0xaa);
        assert_eq!(
            h.device
                .verify_signed_request(
                    other_session.session_id(),
                    other_session.token().expose_for_delivery(),
                    nonce.nonce_id(),
                    default_parts(),
                    &signature,
                )
                .unwrap_err(),
            DeviceError::NonceSessionMismatch
        );
        assert_eq!(
            h.verify(&session, &nonce, default_parts(), 0xaa)
                .unwrap_err(),
            DeviceError::NonceAlreadyUsed
        );

        // Hết hạn đúng mốc 5 phút (phiên TTL 900 giây còn hiệu lực).
        let nonce = h.nonce(&session);
        h.clock.set(NOW + REQUEST_NONCE_TTL_SECONDS - 1);
        h.verify(&session, &nonce, default_parts(), 0xaa).unwrap();
        h.clock.set(NOW);
        let nonce = h.nonce(&session);
        h.clock.set(NOW + REQUEST_NONCE_TTL_SECONDS);
        assert_eq!(
            h.verify(&session, &nonce, default_parts(), 0xaa)
                .unwrap_err(),
            DeviceError::NonceExpired
        );
        h.clock.set(NOW);

        // Trần pending: 32 nonce chờ thì nonce thứ 33 bị từ chối; dùng một
        // nonce xong cấp tiếp được.
        let mut pending = Vec::new();
        for _ in 0..MAX_PENDING_NONCES_PER_SESSION {
            pending.push(h.nonce(&session));
        }
        assert_eq!(
            h.device
                .issue_request_nonce(session.session_id(), session.token().expose_for_delivery(),)
                .unwrap_err(),
            DeviceError::TooManyPendingNonces
        );
        let first = pending.remove(0);
        h.verify(&session, &first, default_parts(), 0xaa).unwrap();
        let _extra = h.nonce(&session);

        // Nonce hết hạn không tính vào trần pending.
        h.clock.set(NOW + REQUEST_NONCE_TTL_SECONDS + 1);
        let _after_expiry = h.nonce(&session);
        h.clock.set(NOW);
    }

    fn to_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn payload_golden_vectors_and_field_ambiguity() {
        let enrollment = device_enrollment_payload(
            SERVICE_ID,
            "example.com",
            CeremonyId::from_bytes([0x11; 16]),
            &[0x22; 32],
            &account("acct-fake-1"),
            CoseAlgorithm::Es256,
            &[0x33; 4],
        );
        assert_eq!(
            to_hex(&enrollment),
            "270000000000000064756f7661756c742d7370696b652d7331312f6465766963652d656e726f6c6c6d656e742f76310c0000000000000064756f7661756c742d6170690b000000000000006578616d706c652e636f6d100000000000000011111111111111111111111111111111200000000000000022222222222222222222222222222222222222222222222222222222222222220b00000000000000616363742d66616b652d310400000000000000f9ffffff040000000000000033333333"
        );
        let request = device_request_payload(
            SERVICE_ID,
            &account("acct-fake-1"),
            DeviceSessionId::from_bytes([0x11; 16]),
            DeviceId::from_bytes([0x22; 16]),
            RequestNonceId::from_bytes([0x33; 16]),
            &[0x44; 32],
            &SignedRequestParts {
                method: HttpMethod::Post,
                path_and_query: "/vault/items?limit=10".to_string(),
                content_type: Some("application/json".to_string()),
                body: br#"{"name":"fake"}"#.to_vec(),
            },
        )
        .unwrap();
        assert_eq!(
            to_hex(&request),
            "240000000000000064756f7661756c742d7370696b652d7331312f6465766963652d726571756573742f76310c0000000000000064756f7661756c742d6170690b00000000000000616363742d66616b652d311000000000000000111111111111111111111111111111111000000000000000222222222222222222222222222222221000000000000000333333333333333333333333333333332000000000000000444444444444444444444444444444444444444444444444444444444444444401000000000000000215000000000000002f7661756c742f6974656d733f6c696d69743d31300110000000000000006170706c69636174696f6e2f6a736f6e0f000000000000007b226e616d65223a2266616b65227d"
        );

        // Nhập nhằng ranh giới trường: dịch byte qua trường kề nhau cho
        // payload khác nhau nhờ tiền tố độ dài + byte hiện diện Option.
        let base = |path: &str, content_type: Option<&str>, body: &[u8]| {
            device_request_payload(
                SERVICE_ID,
                &account("acct-fake-1"),
                DeviceSessionId::from_bytes([0x11; 16]),
                DeviceId::from_bytes([0x22; 16]),
                RequestNonceId::from_bytes([0x33; 16]),
                &[0x44; 32],
                &SignedRequestParts {
                    method: HttpMethod::Post,
                    path_and_query: path.to_string(),
                    content_type: content_type.map(str::to_string),
                    body: body.to_vec(),
                },
            )
            .unwrap()
        };
        assert_ne!(base("/ab", Some("c"), b""), base("/a", Some("bc"), b""));
        assert_ne!(base("/a", None, b"bc"), base("/a", Some("b"), b"c"));
        assert_ne!(base("/a", None, b""), base("/a", Some("x"), b""));
        assert_ne!(
            base("/a", Some("text/plain"), b"xy"),
            base("/a", Some("text/plainx"), b"y")
        );
    }

    #[test]
    fn payload_mutation_of_each_field_fails_verification() {
        let mut h = Harness::new();
        let (_device, session) = h.setup_session();
        let parts = default_parts();

        // Ký payload đã đột biến từng trường, trình yêu cầu gốc: chữ ký
        // không khớp payload service dựng lại.
        type Mutation<'a> = (
            &'a str,
            Box<dyn Fn(&Harness, &IssuedRequestNonce) -> Vec<u8> + 'a>,
        );
        let mutations: Vec<Mutation<'_>> = vec![
            (
                "service_id",
                Box::new(|_h, nonce| {
                    device_request_payload(
                        "other-service",
                        nonce.account_id(),
                        session.session_id(),
                        session.device_id(),
                        nonce.nonce_id(),
                        nonce.nonce(),
                        &parts,
                    )
                    .unwrap()
                }),
            ),
            (
                "account",
                Box::new(|_h, nonce| {
                    device_request_payload(
                        SERVICE_ID,
                        &account("acct-fake-2"),
                        session.session_id(),
                        session.device_id(),
                        nonce.nonce_id(),
                        nonce.nonce(),
                        &parts,
                    )
                    .unwrap()
                }),
            ),
            (
                "session",
                Box::new(|_h, nonce| {
                    device_request_payload(
                        SERVICE_ID,
                        nonce.account_id(),
                        DeviceSessionId::from_bytes([0x99; 16]),
                        session.device_id(),
                        nonce.nonce_id(),
                        nonce.nonce(),
                        &parts,
                    )
                    .unwrap()
                }),
            ),
            (
                "device",
                Box::new(|_h, nonce| {
                    device_request_payload(
                        SERVICE_ID,
                        nonce.account_id(),
                        session.session_id(),
                        DeviceId::from_bytes([0x99; 16]),
                        nonce.nonce_id(),
                        nonce.nonce(),
                        &parts,
                    )
                    .unwrap()
                }),
            ),
            (
                "nonce_id",
                Box::new(|_h, nonce| {
                    device_request_payload(
                        SERVICE_ID,
                        nonce.account_id(),
                        session.session_id(),
                        session.device_id(),
                        RequestNonceId::from_bytes([0x99; 16]),
                        nonce.nonce(),
                        &parts,
                    )
                    .unwrap()
                }),
            ),
            (
                "nonce",
                Box::new(|_h, nonce| {
                    device_request_payload(
                        SERVICE_ID,
                        nonce.account_id(),
                        session.session_id(),
                        session.device_id(),
                        nonce.nonce_id(),
                        &[0x99; 32],
                        &parts,
                    )
                    .unwrap()
                }),
            ),
            (
                "method",
                Box::new(|_h, nonce| {
                    let mut mutated = parts.clone();
                    mutated.method = HttpMethod::Get;
                    device_request_payload(
                        SERVICE_ID,
                        nonce.account_id(),
                        session.session_id(),
                        session.device_id(),
                        nonce.nonce_id(),
                        nonce.nonce(),
                        &mutated,
                    )
                    .unwrap()
                }),
            ),
            (
                "path",
                Box::new(|_h, nonce| {
                    let mut mutated = parts.clone();
                    mutated.path_and_query = "/vault/items?limit=11".to_string();
                    device_request_payload(
                        SERVICE_ID,
                        nonce.account_id(),
                        session.session_id(),
                        session.device_id(),
                        nonce.nonce_id(),
                        nonce.nonce(),
                        &mutated,
                    )
                    .unwrap()
                }),
            ),
            (
                "content_type none",
                Box::new(|_h, nonce| {
                    let mut mutated = parts.clone();
                    mutated.content_type = None;
                    device_request_payload(
                        SERVICE_ID,
                        nonce.account_id(),
                        session.session_id(),
                        session.device_id(),
                        nonce.nonce_id(),
                        nonce.nonce(),
                        &mutated,
                    )
                    .unwrap()
                }),
            ),
            (
                "content_type value",
                Box::new(|_h, nonce| {
                    let mut mutated = parts.clone();
                    mutated.content_type = Some("text/plain".to_string());
                    device_request_payload(
                        SERVICE_ID,
                        nonce.account_id(),
                        session.session_id(),
                        session.device_id(),
                        nonce.nonce_id(),
                        nonce.nonce(),
                        &mutated,
                    )
                    .unwrap()
                }),
            ),
            (
                "body",
                Box::new(|_h, nonce| {
                    let mut mutated = parts.clone();
                    mutated.body = br#"{"name":"other"}"#.to_vec();
                    device_request_payload(
                        SERVICE_ID,
                        nonce.account_id(),
                        session.session_id(),
                        session.device_id(),
                        nonce.nonce_id(),
                        nonce.nonce(),
                        &mutated,
                    )
                    .unwrap()
                }),
            ),
        ];
        for (name, mutate) in mutations {
            let nonce = h.nonce(&session);
            let mutated_payload = mutate(&h, &nonce);
            let signature = sign_fake(&device_key(0xaa), &mutated_payload);
            assert_eq!(
                h.device
                    .verify_signed_request(
                        session.session_id(),
                        session.token().expose_for_delivery(),
                        nonce.nonce_id(),
                        parts.clone(),
                        &signature,
                    )
                    .unwrap_err(),
                DeviceError::Verification(VerificationFailed),
                "mutation {name}"
            );
            // Nonce đã đốt dù chữ ký sai.
            assert_eq!(
                h.verify(&session, &nonce, parts.clone(), 0xaa).unwrap_err(),
                DeviceError::NonceAlreadyUsed,
                "mutation {name}"
            );
        }
    }

    #[test]
    fn malformed_request_no_verifier_no_tag_nonce_not_burned() {
        let mut h = Harness::new();
        let (_device, session) = h.setup_session();
        let nonce = h.nonce(&session);
        let good_signature = h.sign_request(&session, &nonce, &default_parts(), 0xaa);

        let malformed_parts: Vec<SignedRequestParts> = vec![
            SignedRequestParts {
                path_and_query: "vault/items".to_string(),
                ..default_parts()
            },
            SignedRequestParts {
                path_and_query: "/vault/items#fragment".to_string(),
                ..default_parts()
            },
            SignedRequestParts {
                path_and_query: "/vault items".to_string(),
                ..default_parts()
            },
            SignedRequestParts {
                path_and_query: "/vault/\u{1}items".to_string(),
                ..default_parts()
            },
            SignedRequestParts {
                path_and_query: "/vault/tệp".to_string(),
                ..default_parts()
            },
            SignedRequestParts {
                path_and_query: format!("/{}", "a".repeat(MAX_PATH_AND_QUERY_BYTES)),
                ..default_parts()
            },
            SignedRequestParts {
                content_type: Some("a".repeat(MAX_CONTENT_TYPE_BYTES + 1)),
                ..default_parts()
            },
            SignedRequestParts {
                content_type: Some("text/\u{1}plain".to_string()),
                ..default_parts()
            },
            SignedRequestParts {
                body: vec![0u8; MAX_BODY_BYTES + 1],
                ..default_parts()
            },
        ];
        for parts in malformed_parts {
            let verifier_before = h.device.verifier.calls.get();
            let tagger_before = h.device.tagger.calls.get();
            assert_eq!(
                h.device
                    .verify_signed_request(
                        session.session_id(),
                        session.token().expose_for_delivery(),
                        nonce.nonce_id(),
                        parts,
                        &good_signature,
                    )
                    .unwrap_err(),
                DeviceError::Malformed
            );
            assert_eq!(h.device.verifier.calls.get(), verifier_before);
            assert_eq!(h.device.tagger.calls.get(), tagger_before);
        }
        // Chữ ký malformed cũng vậy.
        for bad_signature in [Vec::new(), vec![0u8; MAX_SIGNATURE_BYTES + 1]] {
            let verifier_before = h.device.verifier.calls.get();
            assert_eq!(
                h.device
                    .verify_signed_request(
                        session.session_id(),
                        session.token().expose_for_delivery(),
                        nonce.nonce_id(),
                        default_parts(),
                        &bad_signature,
                    )
                    .unwrap_err(),
                DeviceError::Malformed
            );
            assert_eq!(h.device.verifier.calls.get(), verifier_before);
        }
        // Nonce chưa bị đốt: yêu cầu đúng vẫn qua, kể cả biên độ dài tối đa.
        let boundary_parts = SignedRequestParts {
            method: HttpMethod::Put,
            path_and_query: format!("/{}", "a".repeat(MAX_PATH_AND_QUERY_BYTES - 1)),
            content_type: Some("a".repeat(MAX_CONTENT_TYPE_BYTES)),
            body: vec![0x42; MAX_BODY_BYTES],
        };
        h.verify(&session, &nonce, boundary_parts, 0xaa).unwrap();
    }

    #[test]
    fn exactly_one_verifier_and_one_token_tag_on_failure_branches() {
        let mut h = Harness::new();
        let (device, session) = h.setup_session();
        let nonce = h.nonce(&session);
        let signature = h.sign_request(&session, &nonce, &default_parts(), 0xaa);
        let token = *session.token().expose_for_delivery();
        let mut wrong_token = token;
        wrong_token[0] ^= 0x01;

        // Mỗi nhánh lỗi cấu trúc hợp lệ: đúng 1 verifier + 1 thẻ token.
        let cases: Vec<(
            &str,
            DeviceSessionId,
            [u8; TOKEN_BYTES],
            RequestNonceId,
            DeviceError,
        )> = vec![
            (
                "session not found",
                DeviceSessionId::from_bytes([0x99; 16]),
                token,
                nonce.nonce_id(),
                DeviceError::SessionNotFound,
            ),
            (
                "token mismatch",
                session.session_id(),
                wrong_token,
                nonce.nonce_id(),
                DeviceError::InvalidSessionToken,
            ),
            (
                "nonce not found",
                session.session_id(),
                token,
                RequestNonceId::from_bytes([0x98; 16]),
                DeviceError::NonceNotFound,
            ),
        ];
        for (name, session_id, presented_token, nonce_id, expected) in cases {
            let verifier_before = h.device.verifier.calls.get();
            let tagger_before = h.device.tagger.calls.get();
            assert_eq!(
                h.device
                    .verify_signed_request(
                        session_id,
                        &presented_token,
                        nonce_id,
                        default_parts(),
                        &signature,
                    )
                    .unwrap_err(),
                expected,
                "case {name}"
            );
            assert_eq!(
                h.device.verifier.calls.get(),
                verifier_before + 1,
                "case {name}"
            );
            assert_eq!(
                h.device.tagger.calls.get(),
                tagger_before + 1,
                "case {name}"
            );
        }

        // Phiên đã thu hồi / thiết bị đã thu hồi cũng đúng 1 + 1.
        let nonce2 = h.nonce(&session);
        let signature2 = h.sign_request(&session, &nonce2, &default_parts(), 0xaa);
        h.device.revoke_device(device.device_id()).unwrap();
        let verifier_before = h.device.verifier.calls.get();
        let tagger_before = h.device.tagger.calls.get();
        assert_eq!(
            h.device
                .verify_signed_request(
                    session.session_id(),
                    &token,
                    nonce2.nonce_id(),
                    default_parts(),
                    &signature2,
                )
                .unwrap_err(),
            DeviceError::SessionRevoked
        );
        assert_eq!(h.device.verifier.calls.get(), verifier_before + 1);
        assert_eq!(h.device.tagger.calls.get(), tagger_before + 1);
    }

    #[test]
    fn revocations_by_session_account_credential_and_account_wide() {
        let mut h = Harness::new();
        h.register("acct-fake-1", 0x11);
        h.register_additional("acct-fake-1", 0x11, 1, 0x22);
        let device = h.enroll("acct-fake-1", 0x11, 2, 0xaa);
        let session_a = h.session("acct-fake-1", 0x11, 3, device.device_id());
        let session_b = h.session("acct-fake-1", 0x22, 1, device.device_id());
        let nonce_a = h.nonce(&session_a);
        let nonce_b = h.nonce(&session_b);

        // Thu hồi theo credential: chỉ phiên cấp bằng credential đó chết,
        // nonce liên quan bị thu hồi.
        let credential_id = CredentialId::from_bytes(vec![0x11; 16]).unwrap();
        assert_eq!(h.device.revoke_sessions_for_credential(&credential_id), 1);
        assert_eq!(
            h.verify(&session_a, &nonce_a, default_parts(), 0xaa)
                .unwrap_err(),
            DeviceError::SessionRevoked
        );
        h.verify(&session_b, &nonce_b, default_parts(), 0xaa)
            .unwrap();

        // Thu hồi một phiên.
        let session_c = h.session("acct-fake-1", 0x22, 2, device.device_id());
        h.device.revoke_session(session_c.session_id()).unwrap();
        assert_eq!(
            h.device
                .authenticate_device_session(
                    session_c.session_id(),
                    session_c.token().expose_for_delivery(),
                )
                .unwrap_err(),
            DeviceError::SessionRevoked
        );
        assert_eq!(
            h.device
                .revoke_session(DeviceSessionId::from_bytes([0x99; 16])),
            Err(DeviceError::SessionNotFound)
        );

        // Thu hồi theo tài khoản: mọi phiên còn lại chết (session_b + d).
        let session_d = h.session("acct-fake-1", 0x22, 3, device.device_id());
        assert_eq!(
            h.device
                .revoke_sessions_for_account(&account("acct-fake-1")),
            2
        );
        assert_eq!(
            h.device
                .authenticate_device_session(
                    session_d.session_id(),
                    session_d.token().expose_for_delivery(),
                )
                .unwrap_err(),
            DeviceError::SessionRevoked
        );

        // Thu hồi toàn tài khoản: thiết bị + phiên.
        let session_e = h.session("acct-fake-1", 0x22, 4, device.device_id());
        let counts = h.device.revoke_account(&account("acct-fake-1"));
        assert_eq!(counts.devices_revoked(), 1);
        assert_eq!(counts.sessions_revoked(), 1);
        assert!(h.device.device_info(device.device_id()).unwrap().revoked());
        assert_eq!(
            h.device
                .authenticate_device_session(
                    session_e.session_id(),
                    session_e.token().expose_for_delivery(),
                )
                .unwrap_err(),
            DeviceError::SessionRevoked
        );
    }

    #[test]
    fn otp_token_cannot_cross_into_device_session_and_vice_versa() {
        let mut h = Harness::new();
        let (device, session) = h.setup_session();

        // Phiên OTP thật từ module otp.
        let clock = Rc::new(Cell::new(NOW));
        let mut otp_random = ScriptedRandom::default();
        otp_random.bytes.extend(483_920u32.to_le_bytes());
        otp_random.push_repeat(0x31, 16);
        otp_random.push_repeat(0x32, 16);
        otp_random
            .bytes
            .extend(b"SENTINEL-OTP-TOKEN-0123456789ab!".iter().copied());
        let mut otp = OtpService::new(
            otp_random,
            CountingTagger {
                calls: Cell::new(0),
                constant: Cell::new(false),
                panic_next: Cell::new(false),
            },
            FakeClock(Rc::clone(&clock)),
        );
        let issued = otp.issue_challenge(account("acct-fake-1")).unwrap();
        let otp_session = otp
            .verify_and_issue_session(issued.challenge_id(), "483920")
            .unwrap();
        assert!(!otp_session.trusted_device());

        // Token OTP trình vào phiên thiết bị bị từ chối; token thiết bị
        // trình vào phiên OTP cũng bị từ chối.
        assert_eq!(
            h.device
                .authenticate_device_session(
                    session.session_id(),
                    otp_session.token().expose_for_delivery(),
                )
                .unwrap_err(),
            DeviceError::InvalidSessionToken
        );
        assert!(
            otp.authenticate_session(
                otp_session.session_id(),
                session.token().expose_for_delivery(),
            )
            .is_err()
        );
        // OTP không nâng tin cậy thiết bị.
        assert!(
            !h.device
                .device_info(device.device_id())
                .unwrap()
                .trusted_device()
        );
    }

    #[test]
    fn security_poc_constant_verifier_and_tagger_still_bounded() {
        // PoC: verifier hằng Ok chấp nhận chữ ký rác khi trạng thái khớp —
        // implementation đã duyệt là cổng production — nhưng trusted vẫn
        // false và nonce/token vẫn bị kiểm tra.
        let mut h = Harness::new();
        let (device, session) = h.setup_session();
        h.device.verifier.mode.set(VerifierMode::AlwaysOk);
        let nonce = h.nonce(&session);
        let verified = h
            .device
            .verify_signed_request(
                session.session_id(),
                session.token().expose_for_delivery(),
                nonce.nonce_id(),
                default_parts(),
                &[0x00; 32],
            )
            .unwrap();
        assert!(!verified.trusted_device());
        assert!(
            !h.device
                .device_info(device.device_id())
                .unwrap()
                .trusted_device()
        );
        // Token sai vẫn bị chặn dù verifier hằng Ok.
        let nonce = h.nonce(&session);
        assert_eq!(
            h.device
                .verify_signed_request(
                    session.session_id(),
                    &[0x00; TOKEN_BYTES],
                    nonce.nonce_id(),
                    default_parts(),
                    &[0x00; 32],
                )
                .unwrap_err(),
            DeviceError::InvalidSessionToken
        );

        // Verifier hằng Fail thì yêu cầu đúng cũng bị từ chối.
        h.device.verifier.mode.set(VerifierMode::AlwaysFail);
        let nonce = h.nonce(&session);
        assert_eq!(
            h.verify(&session, &nonce, default_parts(), 0xaa)
                .unwrap_err(),
            DeviceError::Verification(VerificationFailed)
        );

        // PoC: tagger hằng (từ lúc cấp phiên) làm token sai qua được —
        // trait tiêm vào phải là implementation đã duyệt (ADR-0006), cổng
        // chặn production.
        let mut h2 = Harness::new();
        h2.device.tagger.constant.set(true);
        let (_device2, session2) = h2.setup_session();
        assert!(
            h2.device
                .authenticate_device_session(session2.session_id(), &[0x00; TOKEN_BYTES])
                .is_ok()
        );
    }

    #[test]
    fn debug_and_store_do_not_leak_token_nonce_or_signature() {
        let mut h = Harness::new();
        h.register("acct-fake-1", 0x11);
        let device = h.enroll("acct-fake-1", 0x11, 1, 0xaa);
        // Phiên với token sentinel để dò trong store/Debug.
        let proof = h.authenticate("acct-fake-1", 0x11, 2);
        h.device.random.bytes.clear();
        h.device.random.push_repeat(0x71, ID_BYTES);
        h.device
            .random
            .bytes
            .extend(b"SENTINEL-DEVICE-TOKEN-0123456789".iter().copied());
        let session = h
            .device
            .issue_device_session(proof, device.device_id())
            .unwrap();
        let nonce = h.nonce(&session);
        let issued = h.begin_enrollment("acct-fake-1", 0x11, 3);
        let mut claims = h.enrollment_claims(&issued, "acct-fake-1", 0xbb);
        claims.signature = b"SENTINEL-SIGNATURE".to_vec();

        assert_eq!(
            format!("{:?}", session.token()),
            "DeviceSessionToken(<redacted>)"
        );
        assert!(format!("{nonce:?}").contains("<redacted>"));
        assert!(!format!("{claims:?}").contains("SENTINEL"));
        let store_debug = format!(
            "{:?} {:?} {:?}",
            h.device.sessions, h.device.nonces, h.device.devices
        );
        assert!(!store_debug.contains("SENTINEL"));
        // Store chỉ giữ thẻ token: byte token gốc không xuất hiện trong
        // ảnh chụp mọi trường phiên.
        let mut snapshot = Vec::new();
        for (id, record) in &h.device.sessions {
            snapshot.extend_from_slice(id.as_bytes());
            snapshot.extend_from_slice(record.account_id.as_str().as_bytes());
            snapshot.extend_from_slice(record.device_id.as_bytes());
            snapshot.extend_from_slice(record.token_tag.as_bytes());
        }
        assert!(!snapshot.windows(8).any(|window| window == b"SENTINEL"));
    }

    #[test]
    fn security_poc_store_grows_unbounded_with_tombstones() {
        // PoC giữ nguyên khẳng định hoãn: phiên/nonce/thiết bị đã thu hồi
        // không bao giờ bị dọn, store phình không trần (dọn store + rate
        // limit là cổng chặn production).
        let mut h = Harness::new();
        let (device, session) = h.setup_session();
        let nonce = h.nonce(&session);
        h.verify(&session, &nonce, default_parts(), 0xaa).unwrap();
        h.device.revoke_account(&account("acct-fake-1"));
        assert_eq!(h.device.devices.len(), 1);
        assert_eq!(h.device.sessions.len(), 1);
        assert_eq!(h.device.nonces.len(), 1);
        assert!(h.device.device_info(device.device_id()).unwrap().revoked());
    }

    #[test]
    fn security_poc_revoked_credential_proof_full_takeover_chain() {
        // PoC ĐẢO: bằng chứng đúc trước khi thu hồi mang epoch cũ; registry
        // dùng chung cắt cả ba đường tiêu thụ (trồng credential, ghi danh
        // thiết bị, cấp phiên) sau khi credential gốc bị thu hồi.
        let mut h = Harness::new();
        h.register("acct-fake-1", 0x11);
        let victim_device = h.enroll("acct-fake-1", 0x11, 1, 0xaa);
        let enroll_credential_proof =
            h.authenticate_purpose("acct-fake-1", 0x11, 2, ProofPurpose::CredentialEnrollment);
        let enroll_device_proof =
            h.authenticate_purpose("acct-fake-1", 0x11, 3, ProofPurpose::DeviceEnrollment);
        let session_proof = h.authenticate("acct-fake-1", 0x11, 4);

        let victim_credential = CredentialId::from_bytes(vec![0x11; 16]).unwrap();
        h.passkey.revoke_credential(&victim_credential).unwrap();
        assert_eq!(
            h.device.revoke_sessions_for_credential(&victim_credential),
            0
        );

        assert_eq!(
            h.passkey
                .begin_registration(
                    RegistrationAuthorization::existing_authentication(enroll_credential_proof),
                    init(),
                )
                .unwrap_err(),
            crate::passkey::BeginCeremonyError::RegistrationNotAuthorized
        );
        assert_eq!(
            h.device
                .begin_device_enrollment(enroll_device_proof, init())
                .unwrap_err(),
            DeviceError::ProofNotAccepted
        );
        assert_eq!(
            h.device
                .issue_device_session(session_proof, victim_device.device_id())
                .unwrap_err(),
            DeviceError::ProofNotAccepted
        );
        assert!(
            h.passkey
                .credential_info(&CredentialId::from_bytes(vec![0x22; 16]).unwrap())
                .is_none()
        );
        assert_eq!(h.device.devices.len(), 1);
        assert_eq!(h.device.sessions.len(), 0);
    }

    #[test]
    fn security_poc_pending_enrollment_survives_account_revocation() {
        // PoC ĐẢO: revoke_account đốt ceremony ghi danh đang chờ; finish
        // sau đó bị CeremonyRevoked, không tạo thiết bị active mới.
        let mut h = Harness::new();
        h.register("acct-fake-1", 0x11);
        let _device = h.enroll("acct-fake-1", 0x11, 1, 0xaa);
        let issued = h.begin_enrollment("acct-fake-1", 0x11, 2);
        let claims = h.enrollment_claims(&issued, "acct-fake-1", 0xbb);

        let counts = h.device.revoke_account(&account("acct-fake-1"));
        assert_eq!(counts.devices_revoked(), 1);

        assert_eq!(
            h.device
                .finish_device_enrollment(issued.ceremony_id(), init(), claims)
                .unwrap_err(),
            DeviceError::CeremonyRevoked
        );
        assert_eq!(h.device.devices.len(), 1);
    }

    #[test]
    fn security_poc_proof_from_other_rp_issues_device_session() {
        // PoC ĐẢO: bằng chứng gắn issuer/rp/epoch; bằng chứng đúc ở service
        // rp/issuer/registry khác bị từ chối khi cấp phiên thiết bị.
        let mut h = Harness::new();
        h.register("acct-fake-1", 0x11);
        let device = h.enroll("acct-fake-1", 0x11, 1, 0xaa);

        let mut other = PasskeyService::new(
            ScriptedRandom::default(),
            CountingTagger {
                calls: Cell::new(0),
                constant: Cell::new(false),
                panic_next: Cell::new(false),
            },
            FakeClock(Rc::clone(&h.clock)),
            FakePasskeyVerifier,
            "other-service",
            "other.example",
            vec!["https://other.example".to_string()],
            RevocationRegistry::new(),
        )
        .unwrap();
        other.random.bytes.clear();
        other.random.push_repeat(0x61, ID_BYTES);
        other.random.push_repeat(0x81, 32);
        let other_token = other
            .issue_initial_registration_token(account("acct-fake-1"), 900)
            .unwrap();
        other.random.script_ceremony(0x31);
        let other_issued = other
            .begin_registration(
                RegistrationAuthorization::initial_account_creation(other_token),
                init(),
            )
            .unwrap();
        other.random.script_id(0xb1);
        let foreign_proof = other
            .finish_registration(
                other_issued.ceremony_id(),
                init(),
                RegistrationClaims {
                    credential_id: vec![0x33; 16],
                    public_key: vec![0x33; 65],
                    algorithm: CoseAlgorithm::Es256,
                    challenge: *other_issued.challenge(),
                    rp_id: "other.example".to_string(),
                    origin: "https://other.example".to_string(),
                    ceremony_type: ClientDataType::Create,
                    user_present: true,
                    user_verified: true,
                    sign_count: 0,
                    discoverable: true,
                    backup_eligible: false,
                    backup_state: false,
                    signature: vec![0x5a; 64],
                },
            )
            .unwrap();

        assert_eq!(
            h.device
                .issue_device_session(foreign_proof, device.device_id())
                .unwrap_err(),
            DeviceError::ProofNotAccepted
        );
        assert_eq!(h.device.sessions.len(), 0);
    }

    #[test]
    fn security_poc_verifier_panic_leaves_nonce_reusable() {
        // PoC ĐẢO: nonce đốt trước verifier nên panic vẫn làm nonce chết;
        // trình lại bị NonceAlreadyUsed.
        let mut h = Harness::new();
        let (_device, session) = h.setup_session();
        let nonce = h.nonce(&session);
        let parts = default_parts();
        let signature = h.sign_request(&session, &nonce, &parts, 0xaa);
        h.device.verifier.panic_next.set(true);
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            h.device.verify_signed_request(
                session.session_id(),
                session.token().expose_for_delivery(),
                nonce.nonce_id(),
                parts.clone(),
                &signature,
            )
        }));
        assert!(panicked.is_err());
        assert_eq!(
            h.device.nonces.get(&nonce.nonce_id()).map(|r| r.state),
            Some(NonceState::Consumed)
        );
        assert_eq!(
            h.device
                .verify_signed_request(
                    session.session_id(),
                    session.token().expose_for_delivery(),
                    nonce.nonce_id(),
                    parts,
                    &signature,
                )
                .unwrap_err(),
            DeviceError::NonceAlreadyUsed
        );
    }

    #[test]
    fn security_poc_slow_entropy_issues_session_after_proof_stale() {
        // PoC ĐẢO: đồng hồ đọc lại tại commit cấp phiên và kiểm lại độ tươi
        // bằng chứng; entropy chậm 1800 giây bị StaleAuthentication, không
        // phiên nào được tạo.
        let mut h = Harness::new();
        h.register("acct-fake-1", 0x11);
        let mut dev = DeviceAuthService::new(
            ClockAdvancingRandom {
                inner: ScriptedRandom::default(),
                clock: Rc::clone(&h.clock),
                advance_by_on_next_fill: Cell::new(0),
            },
            CountingTagger {
                calls: Cell::new(0),
                constant: Cell::new(false),
                panic_next: Cell::new(false),
            },
            FakeClock(Rc::clone(&h.clock)),
            FakeDeviceVerifier {
                calls: Cell::new(0),
                mode: Cell::new(VerifierMode::CheckSignature),
                clock: Rc::clone(&h.clock),
                advance_to: Cell::new(None),
                panic_next: Cell::new(false),
            },
            DeviceAuthConfig {
                service_id: SERVICE_ID.to_string(),
                rp_id: "example.com".to_string(),
                session_ttl_seconds: MAX_SESSION_TTL_SECONDS,
            },
            h.registry.clone(),
        )
        .unwrap();

        let proof = h.authenticate_purpose("acct-fake-1", 0x11, 1, ProofPurpose::DeviceEnrollment);
        dev.random.inner.script_ceremony(0x41);
        let issued = dev.begin_device_enrollment(proof, init()).unwrap();
        let public_key = device_key(0xaa);
        let payload = device_enrollment_payload(
            SERVICE_ID,
            "example.com",
            issued.ceremony_id(),
            issued.challenge(),
            &account("acct-fake-1"),
            CoseAlgorithm::Es256,
            &public_key,
        );
        dev.random.inner.script_id(0xc1);
        let device = dev
            .finish_device_enrollment(
                issued.ceremony_id(),
                init(),
                EnrollmentClaims {
                    signature: sign_fake(&public_key, &payload),
                    public_key,
                    algorithm: CoseAlgorithm::Es256,
                },
            )
            .unwrap();

        let proof = h.authenticate("acct-fake-1", 0x11, 2);
        dev.random.advance_by_on_next_fill.set(1800);
        dev.random.inner.bytes.clear();
        dev.random.inner.push_repeat(0x51, ID_BYTES);
        dev.random.inner.push_repeat(0x52, TOKEN_BYTES);
        assert_eq!(
            dev.issue_device_session(proof, device.device_id())
                .unwrap_err(),
            DeviceError::StaleAuthentication
        );
        assert_eq!(h.clock.get(), NOW + 1800);
        assert_eq!(dev.sessions.len(), 0);
    }

    #[test]
    fn security_poc_device_key_encoding_variant_bypasses_duplicate_check() {
        // PoC ĐẢO: kiểm trùng khoá thiết bị dùng dạng canonical giả định
        // (bỏ byte 0 hai đầu) nên biến thể thêm byte 0 bị DuplicateDeviceKey.
        // Parse P-256 thật (nén/không nén/SPKI/COSE) là cổng production.
        let mut h = Harness::new();
        h.register("acct-fake-1", 0x11);
        h.register("acct-fake-2", 0x22);
        let _device = h.enroll("acct-fake-1", 0x11, 1, 0xaa);

        let issued = h.begin_enrollment("acct-fake-2", 0x22, 1);
        let mut variant_key = device_key(0xaa);
        variant_key.push(0x00);
        let payload = device_enrollment_payload(
            SERVICE_ID,
            "example.com",
            issued.ceremony_id(),
            issued.challenge(),
            &account("acct-fake-2"),
            CoseAlgorithm::Es256,
            &variant_key,
        );
        assert_eq!(
            h.device
                .finish_device_enrollment(
                    issued.ceremony_id(),
                    init(),
                    EnrollmentClaims {
                        signature: sign_fake(&variant_key, &payload),
                        public_key: variant_key,
                        algorithm: CoseAlgorithm::Es256,
                    },
                )
                .unwrap_err(),
            DeviceError::DuplicateDeviceKey
        );
        assert_eq!(h.device.devices.len(), 1);
    }

    #[test]
    fn security_poc_signed_path_normalization_and_debug_query_leak() {
        // PoC ĐẢO: path //, dot-segment kể cả mã hoá, %2f/%5c/%2e bị từ
        // chối; Debug che query.
        for bad_path in [
            "//evil.example/admin",
            "/vault//items",
            "/vault/./items",
            "/vault/../admin",
            "/vault/%2e%2e/admin",
            "/vault/%2f..%5cadmin",
            "/vault/items%2f..",
            "/vault/%5cadmin",
            "/.",
            "/..",
        ] {
            let parts = SignedRequestParts {
                method: HttpMethod::Get,
                path_and_query: bad_path.to_string(),
                content_type: None,
                body: Vec::new(),
            };
            assert_eq!(
                parts.validate(),
                Err(PayloadError::InvalidPath),
                "path {bad_path}"
            );
        }
        let parts = SignedRequestParts {
            method: HttpMethod::Get,
            path_and_query: "/vault/items?token=SENTINEL-QUERY".to_string(),
            content_type: None,
            body: Vec::new(),
        };
        parts.validate().unwrap();
        assert!(!format!("{parts:?}").contains("SENTINEL-QUERY"));
    }

    #[test]
    fn security_poc_internal_store_debug_leaks_nonce_and_key_bytes() {
        // PoC ĐẢO: bản ghi nội bộ Debug thủ công che byte nonce/khoá/token
        // tag/credential; store Debug không lộ byte thô.
        let mut h = Harness::new();
        let (_device, session) = h.setup_session();
        let nonce = h.nonce(&session);
        let store_debug = format!(
            "{:?} {:?} {:?} {:?}",
            h.device.nonces, h.device.devices, h.device.sessions, h.device.ceremonies.ceremonies
        );
        assert!(!store_debug.contains(&format!("{:?}", nonce.nonce())));
        assert!(!store_debug.contains(&format!("{:?}", device_key(0xaa))));
        assert!(store_debug.contains("<redacted>"));
    }

    #[test]
    fn proof_purpose_and_initiating_session_are_enforced() {
        let mut h = Harness::new();
        h.register("acct-fake-1", 0x11);
        let device = h.enroll("acct-fake-1", 0x11, 1, 0xaa);
        // Bằng chứng SessionIssue không ghi danh thiết bị được.
        let proof = h.authenticate("acct-fake-1", 0x11, 2);
        assert_eq!(
            h.device.begin_device_enrollment(proof, init()).unwrap_err(),
            DeviceError::ProofNotAccepted
        );
        // Bằng chứng DeviceEnrollment không cấp phiên được.
        let proof = h.authenticate_purpose("acct-fake-1", 0x11, 3, ProofPurpose::DeviceEnrollment);
        assert_eq!(
            h.device
                .issue_device_session(proof, device.device_id())
                .unwrap_err(),
            DeviceError::ProofNotAccepted
        );
        // Begin ghi danh khác phiên khởi tạo của bằng chứng bị từ chối.
        let proof = h.authenticate_purpose("acct-fake-1", 0x11, 4, ProofPurpose::DeviceEnrollment);
        assert_eq!(
            h.device
                .begin_device_enrollment(proof, other_init())
                .unwrap_err(),
            DeviceError::InitiatingSessionMismatch
        );
        // Finish ghi danh sai phiên khởi tạo bị từ chối và đốt ceremony.
        let issued = h.begin_enrollment("acct-fake-1", 0x11, 5);
        let claims = h.enrollment_claims(&issued, "acct-fake-1", 0xbb);
        assert_eq!(
            h.device
                .finish_device_enrollment(issued.ceremony_id(), other_init(), claims.clone())
                .unwrap_err(),
            DeviceError::InitiatingSessionMismatch
        );
        assert_eq!(
            h.device
                .finish_device_enrollment(issued.ceremony_id(), init(), claims)
                .unwrap_err(),
            DeviceError::CeremonyAlreadyConsumed
        );
    }

    #[test]
    fn tagger_panic_burns_nonce() {
        let mut h = Harness::new();
        let (_device, session) = h.setup_session();
        let nonce = h.nonce(&session);
        let parts = default_parts();
        let signature = h.sign_request(&session, &nonce, &parts, 0xaa);
        h.device.tagger.panic_next.set(true);
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            h.device.verify_signed_request(
                session.session_id(),
                session.token().expose_for_delivery(),
                nonce.nonce_id(),
                parts.clone(),
                &signature,
            )
        }));
        assert!(panicked.is_err());
        assert_eq!(
            h.device
                .verify_signed_request(
                    session.session_id(),
                    session.token().expose_for_delivery(),
                    nonce.nonce_id(),
                    parts,
                    &signature,
                )
                .unwrap_err(),
            DeviceError::NonceAlreadyUsed
        );
    }

    #[test]
    fn verified_request_carries_signed_body_and_content_type() {
        let mut h = Harness::new();
        let (_device, session) = h.setup_session();
        let nonce = h.nonce(&session);
        let parts = SignedRequestParts {
            method: HttpMethod::Post,
            path_and_query: "/vault/items?token=SENTINEL-QUERY".to_string(),
            content_type: Some("application/json".to_string()),
            body: b"SENTINEL-BODY".to_vec(),
        };
        let verified = h.verify(&session, &nonce, parts, 0xaa).unwrap();
        assert_eq!(verified.body(), b"SENTINEL-BODY");
        assert_eq!(verified.content_type(), Some("application/json"));
        assert_eq!(
            verified.path_and_query(),
            "/vault/items?token=SENTINEL-QUERY"
        );
        let debug = format!("{verified:?}");
        assert!(!debug.contains("SENTINEL"));
        assert!(debug.contains("body_len"));
    }

    #[test]
    fn device_and_session_caps_per_account() {
        let mut h = Harness::new();
        h.register("acct-fake-1", 0x11);
        let mut sign_count = 0;
        let mut first_device = None;
        for index in 0..MAX_DEVICES_PER_ACCOUNT {
            sign_count += 1;
            let key_byte = 0x10 + u8::try_from(index).unwrap();
            let device = h.enroll("acct-fake-1", 0x11, sign_count, key_byte);
            if first_device.is_none() {
                first_device = Some(device.device_id());
            }
        }
        sign_count += 1;
        let proof = h.authenticate_purpose(
            "acct-fake-1",
            0x11,
            sign_count,
            ProofPurpose::DeviceEnrollment,
        );
        assert_eq!(
            h.device.begin_device_enrollment(proof, init()).unwrap_err(),
            DeviceError::TooManyDevices
        );

        let device_id = first_device.unwrap();
        for _ in 0..MAX_ACTIVE_SESSIONS_PER_ACCOUNT {
            sign_count += 1;
            let _session = h.session("acct-fake-1", 0x11, sign_count, device_id);
        }
        sign_count += 1;
        let proof = h.authenticate("acct-fake-1", 0x11, sign_count);
        assert_eq!(
            h.device.issue_device_session(proof, device_id).unwrap_err(),
            DeviceError::TooManySessions
        );
    }

    #[test]
    fn session_issued_at_is_commit_time_after_slow_entropy() {
        // Entropy chậm 60 giây (bằng chứng vẫn tươi): issued_at/hạn tính từ
        // mốc commit, không lùi về mốc bắt đầu.
        let mut h = Harness::new();
        h.register("acct-fake-1", 0x11);
        let mut dev = DeviceAuthService::new(
            ClockAdvancingRandom {
                inner: ScriptedRandom::default(),
                clock: Rc::clone(&h.clock),
                advance_by_on_next_fill: Cell::new(0),
            },
            CountingTagger {
                calls: Cell::new(0),
                constant: Cell::new(false),
                panic_next: Cell::new(false),
            },
            FakeClock(Rc::clone(&h.clock)),
            FakeDeviceVerifier {
                calls: Cell::new(0),
                mode: Cell::new(VerifierMode::CheckSignature),
                clock: Rc::clone(&h.clock),
                advance_to: Cell::new(None),
                panic_next: Cell::new(false),
            },
            DeviceAuthConfig {
                service_id: SERVICE_ID.to_string(),
                rp_id: "example.com".to_string(),
                session_ttl_seconds: 900,
            },
            h.registry.clone(),
        )
        .unwrap();
        let proof = h.authenticate_purpose("acct-fake-1", 0x11, 1, ProofPurpose::DeviceEnrollment);
        dev.random.inner.script_ceremony(0x41);
        let issued = dev.begin_device_enrollment(proof, init()).unwrap();
        let public_key = device_key(0xaa);
        let payload = device_enrollment_payload(
            SERVICE_ID,
            "example.com",
            issued.ceremony_id(),
            issued.challenge(),
            &account("acct-fake-1"),
            CoseAlgorithm::Es256,
            &public_key,
        );
        dev.random.inner.script_id(0xc1);
        let device = dev
            .finish_device_enrollment(
                issued.ceremony_id(),
                init(),
                EnrollmentClaims {
                    signature: sign_fake(&public_key, &payload),
                    public_key,
                    algorithm: CoseAlgorithm::Es256,
                },
            )
            .unwrap();
        let proof = h.authenticate("acct-fake-1", 0x11, 2);
        dev.random.advance_by_on_next_fill.set(60);
        dev.random.inner.bytes.clear();
        dev.random.inner.push_repeat(0x51, ID_BYTES);
        dev.random.inner.push_repeat(0x52, TOKEN_BYTES);
        let session = dev.issue_device_session(proof, device.device_id()).unwrap();
        assert_eq!(session.issued_at_unix_seconds(), NOW + 60);
        assert_eq!(session.expires_at_unix_seconds(), NOW + 60 + 900);
    }

    #[test]
    fn passkey_revocation_cuts_live_session_nonce_and_enrollment_selectively() {
        // Hồi quy registry dùng chung: thu hồi MỘT credential ở phía
        // passkey phải cắt phiên/nonce/ceremony ghi danh đang sống được cấp
        // bằng credential đó (không cần gọi revoke_* phía thiết bị), trong
        // khi phiên/nonce/bằng chứng của credential còn lại vẫn sống.
        let mut h = Harness::new();
        h.register("acct-fake-1", 0x11);
        h.register_additional("acct-fake-1", 0x11, 1, 0x22);
        let device = h.enroll("acct-fake-1", 0x11, 2, 0xaa);
        let session_a = h.session("acct-fake-1", 0x11, 3, device.device_id());
        let session_b = h.session("acct-fake-1", 0x22, 1, device.device_id());
        let nonce_a = h.nonce(&session_a);
        let nonce_b = h.nonce(&session_b);
        let issued = h.begin_enrollment("acct-fake-1", 0x11, 4);
        let claims = h.enrollment_claims(&issued, "acct-fake-1", 0xbb);
        // Bằng chứng của credential còn lại, đúc trước khi thu hồi.
        let proof_b = h.authenticate("acct-fake-1", 0x22, 2);

        let revoked = CredentialId::from_bytes(vec![0x11; 16]).unwrap();
        h.passkey.revoke_credential(&revoked).unwrap();

        assert_eq!(
            h.device
                .authenticate_device_session(
                    session_a.session_id(),
                    session_a.token().expose_for_delivery(),
                )
                .unwrap_err(),
            DeviceError::SessionRevoked
        );
        assert_eq!(
            h.verify(&session_a, &nonce_a, default_parts(), 0xaa)
                .unwrap_err(),
            DeviceError::SessionRevoked
        );
        assert_eq!(
            h.device
                .finish_device_enrollment(issued.ceremony_id(), init(), claims)
                .unwrap_err(),
            DeviceError::CeremonyRevoked
        );
        assert_eq!(h.device.devices.len(), 1);

        // Credential còn lại không bị thu hồi lây.
        h.device
            .authenticate_device_session(
                session_b.session_id(),
                session_b.token().expose_for_delivery(),
            )
            .unwrap();
        h.verify(&session_b, &nonce_b, default_parts(), 0xaa)
            .unwrap();
        let seed = h.next_seed();
        h.device.random.bytes.clear();
        h.device.random.push_repeat(seed, ID_BYTES);
        h.device
            .random
            .push_repeat(seed.wrapping_add(0x90).max(1), TOKEN_BYTES);
        h.device
            .issue_device_session(proof_b, device.device_id())
            .unwrap();
    }
}
