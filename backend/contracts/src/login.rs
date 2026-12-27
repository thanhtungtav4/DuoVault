//! Kiểu request/response của đăng nhập bằng mã OTP (ADR-0014). Chưa route nào
//! mở; module này chỉ chốt dạng trên dây.
//!
//! | Route | Request | Thành công | Lỗi |
//! |---|---|---|---|
//! | `POST /v1/auth/otp/requests` | [`OtpRequest`] | `202` [`OtpRequestAccepted`] | 400, 413, 503 |
//! | `POST /v1/auth/otp/verifications` | [`OtpVerification`] | `200` [`OtpVerified`] | 404 `otp.not_available`, 400, 413, 503 |
//! | `GET /v1/session` | [`SessionToken::from_authorization_header`] | `200` [`SessionStatus`] | 404 `auth.not_available`, 413, 503 |
//! | `DELETE /v1/session` | [`SessionToken::from_authorization_header`] | `204` không thân | như trên |
//!
//! - Request chỉ parse qua `from_json_bytes`: có trần, từ chối trường lạ,
//!   trùng, thiếu và thân dạng mảng. Kiểu request cố ý không `Deserialize`, để
//!   không đi vòng qua các kiểm tra đó bằng extractor của framework.
//! - [`LoginRequestError`] không mang nội dung đầu vào: lỗi của `serde_json`
//!   lặp lại giá trị sai kiểu nên bị bỏ ngay tại đây.
//! - Email, mã, token, `login_request`, `installation_id` không in ra qua
//!   `Debug`, không `Display`, không `Clone` (security-rules §4).
//! - Mốc giờ là số nguyên giây Unix (UTC) theo giờ server.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use uuid::{Uuid, Variant};
use zeroize::Zeroizing;

use crate::{BodyCapDecision, REQUEST_INVALID, REQUEST_TOO_LARGE, check_body_cap};

/// Trần thân `POST /v1/auth/otp/requests`: email dài nhất, UUID và cú pháp
/// JSON chỉ cần khoảng 330 byte.
pub const MAX_OTP_REQUEST_BODY_BYTES: usize = 1024;
/// Trần thân `POST /v1/auth/otp/verifications`.
pub const MAX_OTP_VERIFICATION_BODY_BYTES: usize = 512;
/// Hai route `/v1/session` không nhận thân.
pub const MAX_SESSION_REQUEST_BODY_BYTES: usize = 0;

/// Độ dài tối đa (byte) của địa chỉ email (RFC 5321 §4.5.3.1.3, trừ `<>`).
pub const MAX_EMAIL_BYTES: usize = 254;
/// Số chữ số của mã OTP, **chỉ cho dev với dữ liệu giả**: độ dài thật do G2
/// chốt (ADR-0014 mục 6).
pub const DEV_ONLY_OTP_CODE_DIGITS: usize = 6;
/// Độ dài (byte) của token phiên và `login_request`: 256 bit ngẫu nhiên.
pub const OPAQUE_BYTES: usize = 32;

const OPAQUE_HEX_LEN: usize = OPAQUE_BYTES * 2;
const UUID_TEXT_LEN: usize = 36;

/// Lý do từ chối một request, không kèm đầu vào nên ghi log được.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginRequestError {
    TooLarge,
    Invalid,
}

impl LoginRequestError {
    /// Mã công khai tương ứng trong registry.
    #[must_use]
    pub const fn public_code(self) -> &'static str {
        match self {
            Self::TooLarge => REQUEST_TOO_LARGE,
            Self::Invalid => REQUEST_INVALID,
        }
    }
}

impl fmt::Display for LoginRequestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.public_code())
    }
}

impl std::error::Error for LoginRequestError {}

macro_rules! redacted_debug {
    ($($name:ident),+ $(,)?) => {$(
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "(<redacted>)"))
            }
        }
    )+};
}

redacted_debug!(
    LoginEmail,
    InstallationId,
    OtpCode,
    LoginRequestRef,
    SessionToken
);

/// Email đúng như máy khách gửi, mới chỉ kiểm độ dài; chưa kiểm dạng địa chỉ
/// và chưa chuẩn hóa.
pub struct LoginEmail(Zeroizing<String>);

impl LoginEmail {
    fn parse(value: Zeroizing<String>) -> Option<Self> {
        (1..=MAX_EMAIL_BYTES)
            .contains(&value.len())
            .then_some(Self(value))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// UUID v4 do máy khách tự chọn và đổi được tùy ý: **chỉ** là khóa đếm tần suất
/// không đáng tin, không bao giờ là danh tính thiết bị hay `device_id`.
/// Đòi v4 nên UUID rỗng hay giá trị chung bị từ chối.
pub struct InstallationId(Uuid);

impl InstallationId {
    fn parse(value: &str) -> Option<Self> {
        // Chỉ dạng 36 ký tự có gạch nối; chữ hoa được vì iOS in UUID chữ hoa.
        if value.len() != UUID_TEXT_LEN {
            return None;
        }
        let id = Uuid::try_parse(value).ok()?;
        (id.get_version_num() == 4 && id.get_variant() == Variant::RFC4122).then_some(Self(id))
    }

    /// Byte để băm thành khóa bộ đếm tần suất.
    #[must_use]
    pub fn as_rate_limit_key(&self) -> &[u8; 16] {
        self.0.as_bytes()
    }
}

/// Mã OTP: đúng [`DEV_ONLY_OTP_CODE_DIGITS`] chữ số ASCII.
pub struct OtpCode(Zeroizing<[u8; DEV_ONLY_OTP_CODE_DIGITS]>);

impl OtpCode {
    fn parse(value: &str) -> Option<Self> {
        let digits = Zeroizing::new(value.as_bytes().try_into().ok()?);
        let code = Self(digits);
        code.0.iter().all(u8::is_ascii_digit).then_some(code)
    }

    /// Các chữ số ở dạng ASCII.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_slice()
    }
}

/// 256 bit mờ, trên dây là đúng 64 ký tự hex thường: mỗi giá trị chỉ có một
/// cách viết.
struct Opaque(Zeroizing<[u8; OPAQUE_BYTES]>);

impl Opaque {
    fn parse(text: &[u8]) -> Option<Self> {
        if text.len() != OPAQUE_HEX_LEN {
            return None;
        }
        let mut bytes = Zeroizing::new([0; OPAQUE_BYTES]);
        for (byte, pair) in bytes.iter_mut().zip(text.chunks_exact(2)) {
            *byte = (hex_value(pair[0])? << 4) | hex_value(pair[1])?;
        }
        Some(Self(bytes))
    }

    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        let mut text = Zeroizing::new(String::with_capacity(OPAQUE_HEX_LEN));
        for byte in self.0.iter() {
            text.push(char::from(DIGITS[usize::from(byte >> 4)]));
            text.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
        }
        serializer.serialize_str(&text)
    }
}

const fn hex_value(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        _ => None,
    }
}

macro_rules! opaque_value {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        pub struct $name(Opaque);

        impl $name {
            /// Bọc 256 bit lấy từ nguồn ngẫu nhiên của hệ điều hành (qua lõi).
            #[must_use]
            pub const fn from_random(bytes: Zeroizing<[u8; OPAQUE_BYTES]>) -> Self {
                Self(Opaque(bytes))
            }

            #[must_use]
            pub fn as_bytes(&self) -> &[u8; OPAQUE_BYTES] {
                &self.0.0
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                self.0.serialize(serializer)
            }
        }
    };
}

opaque_value! {
    /// Tham chiếu mờ tới một lần xin mã; không phải `challenge_id`.
    LoginRequestRef
}

opaque_value! {
    /// Token phiên. Server chỉ lưu thẻ có khóa của nó, không lưu giá trị này.
    SessionToken
}

impl SessionToken {
    /// Đọc giá trị header `Authorization: Bearer <64 hex>`.
    ///
    /// `None` với mọi dạng khác; lớp gọi trả `auth.not_available`, và cũng phải
    /// từ chối khi header xuất hiện nhiều hơn một lần.
    #[must_use]
    pub fn from_authorization_header(value: &[u8]) -> Option<Self> {
        // Tên scheme không phân biệt hoa thường (RFC 9110 §11.1).
        let (scheme, token) = value.split_at_checked(b"Bearer ".len())?;
        if !scheme.eq_ignore_ascii_case(b"Bearer ") {
            return None;
        }
        Opaque::parse(token).map(Self)
    }
}

/// `{"email", "installation_id"}`.
#[derive(Debug)]
pub struct OtpRequest {
    pub email: LoginEmail,
    pub installation_id: InstallationId,
}

impl OtpRequest {
    /// # Errors
    ///
    /// [`LoginRequestError`] khi vượt [`MAX_OTP_REQUEST_BODY_BYTES`] hoặc sai dạng.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, LoginRequestError> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            #[serde(deserialize_with = "secret_string")]
            email: Zeroizing<String>,
            #[serde(deserialize_with = "secret_string")]
            installation_id: Zeroizing<String>,
        }
        let wire: Wire = parse_object(bytes, MAX_OTP_REQUEST_BODY_BYTES)?;
        Ok(Self {
            email: LoginEmail::parse(wire.email).ok_or(LoginRequestError::Invalid)?,
            installation_id: InstallationId::parse(&wire.installation_id)
                .ok_or(LoginRequestError::Invalid)?,
        })
    }
}

/// `{"login_request", "code", "installation_id"}`.
#[derive(Debug)]
pub struct OtpVerification {
    pub login_request: LoginRequestRef,
    pub code: OtpCode,
    pub installation_id: InstallationId,
}

impl OtpVerification {
    /// # Errors
    ///
    /// [`LoginRequestError`] khi vượt [`MAX_OTP_VERIFICATION_BODY_BYTES`] hoặc
    /// sai dạng.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, LoginRequestError> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            #[serde(deserialize_with = "secret_string")]
            login_request: Zeroizing<String>,
            #[serde(deserialize_with = "secret_string")]
            code: Zeroizing<String>,
            #[serde(deserialize_with = "secret_string")]
            installation_id: Zeroizing<String>,
        }
        let wire: Wire = parse_object(bytes, MAX_OTP_VERIFICATION_BODY_BYTES)?;
        Ok(Self {
            login_request: Opaque::parse(wire.login_request.as_bytes())
                .map(LoginRequestRef)
                .ok_or(LoginRequestError::Invalid)?,
            code: OtpCode::parse(&wire.code).ok_or(LoginRequestError::Invalid)?,
            installation_id: InstallationId::parse(&wire.installation_id)
                .ok_or(LoginRequestError::Invalid)?,
        })
    }
}

fn secret_string<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Zeroizing<String>, D::Error> {
    String::deserialize(deserializer).map(Zeroizing::new)
}

/// Parse một object JSON có trần. `derive(Deserialize)` nhận cả mảng theo thứ
/// tự trường, nên ký tự mở đầu phải là `{`.
fn parse_object<T: serde::de::DeserializeOwned>(
    bytes: &[u8],
    max: usize,
) -> Result<T, LoginRequestError> {
    if check_body_cap(bytes.len() as u64, max as u64) == BodyCapDecision::TooLarge {
        return Err(LoginRequestError::TooLarge);
    }
    let first = bytes.iter().find(|byte| !b" \t\r\n".contains(byte));
    if first != Some(&b'{') {
        return Err(LoginRequestError::Invalid);
    }
    serde_json::from_slice(bytes).map_err(|_| LoginRequestError::Invalid)
}

/// Thân `202`, giống nhau dù email có tài khoản hay không.
/// App phải giữ `login_request` đi cùng mã đang chờ, khóa nút gửi lại
/// đến `resend_after_seconds`. Xin lại sớm có thể nhận ref giả mới,
/// trong khi mã đã gửi vẫn chỉ thuộc ref trước đó.
#[derive(Debug, Serialize)]
pub struct OtpRequestAccepted {
    pub login_request: LoginRequestRef,
    pub expires_in_seconds: u32,
    pub resend_after_seconds: u32,
}

/// Mức phiên, enum đóng. `otp_only` chỉ được xem tình trạng phiên và đăng xuất.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionLevel {
    OtpOnly,
}

#[derive(Debug, Serialize)]
pub struct OtpVerified {
    pub session_token: SessionToken,
    pub session: IssuedSession,
}

#[derive(Debug, Serialize)]
pub struct IssuedSession {
    pub level: SessionLevel,
    pub expires_at: i64,
}

#[derive(Debug, Serialize)]
pub struct SessionStatus {
    pub level: SessionLevel,
    pub expires_at: i64,
    pub server_time: i64,
}

#[cfg(test)]
mod tests;
