//! Băm có khóa (HMAC-SHA-256) và ngẫu nhiên của hệ điều hành, **chỉ cho server**.
//!
//! Backend không được gọi crate mật mã trực tiếp (security-rules §1.3), nên
//! mọi thẻ của đăng nhập OTP đi qua đây: tra email, mã OTP, token phiên, tham
//! chiếu xin mã và khóa bộ đếm tần suất (ADR-0014 mục 6). Đây là crate riêng,
//! `duovault-core` không phụ thuộc nó, nên nó không có trong thư viện và
//! binding di động (`tests/mobile_boundary.rs`).
//!
//! # Tạm thời tới cổng G2
//!
//! Thuật toán, độ dài khóa, cách mã hóa thông điệp và nơi giữ khóa **chưa được
//! chốt**: G2 (B-S3) quyết sau thẩm định độc lập. Tới lúc đó chỉ dùng với dữ
//! liệu giả; mọi thẻ đã tạo là dùng rồi bỏ, không có đường chuyển đổi. Cố ý
//! không có lựa chọn thuật toán: đổi thuật toán là đổi crate này.
//!
//! # Thông điệp được băm
//!
//! ```text
//! "duetvault/server-digest/v1" 00 <nhãn mục đích> 00 { độ dài u64 BE | byte } mỗi trường
//! ```
//!
//! Mỗi mục đích có khóa riêng **và** nhãn riêng, nên lỡ cấu hình trùng khóa thì
//! thẻ của mục đích này vẫn không dùng được cho mục đích kia. Độ dài đứng trước
//! từng trường nên `["ab", "c"]` và `["a", "bc"]` cho thẻ khác nhau.
//!
//! # Giới hạn đã biết
//!
//! - Khóa được xóa khỏi bộ nhớ khi hủy, nhưng `hmac` 0.12 không xóa trạng thái
//!   trung gian suy từ khóa mà nó để trên stack.
//! - Ngoại lệ có điều kiện của server login: khi facade cần khóa, `DigestKey`
//!   được phép tồn tại suốt đời process chỉ ở dev với dữ liệu giả tới
//!   G2/B-S3 (security-rules §2.2); startup hiện kiểm rồi drop khóa.
//!   Zeroize khi drop không che được process env, core dump, swap hay mọi
//!   bản sao trung gian. Staging/production phải dùng secret store và có
//!   kiểm soát bộ nhớ được G2 chốt trước khi bật; không phải quyết định
//!   mật mã hoặc cơ chế xoay khóa thật.

//! - Mã OTP ngắn chỉ an toàn chừng nào khóa còn bí mật: ai có cả CSDL và khóa
//!   thì dò được hết mã.
#![forbid(unsafe_code)]
#![warn(clippy::pedantic)]

use std::fmt;

use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::Zeroizing;

/// Độ dài khóa bắt buộc, bằng đầu ra của SHA-256.
pub const KEY_BYTES: usize = 32;
/// Độ dài thẻ; không cắt ngắn.
pub const TAG_BYTES: usize = 32;

const DOMAIN: &[u8] = b"duetvault/server-digest/v1\0";

/// Việc mà một khóa được dùng; danh sách đóng.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DigestPurpose {
    /// Tra danh tính theo email đã chuẩn hóa.
    EmailLookup,
    /// Mã OTP. Trường đầu phải là giá trị riêng của lần xin mã, để hai lần có
    /// cùng mã không cho cùng thẻ.
    OtpCode,
    /// Token phiên.
    SessionToken,
    /// Tham chiếu mờ tới lần xin mã.
    LoginRequest,
    /// Khóa của một bộ đếm tần suất. Trường đầu phải là tên trục.
    RateLimitKey,
}

impl DigestPurpose {
    pub const ALL: [Self; 5] = [
        Self::EmailLookup,
        Self::OtpCode,
        Self::SessionToken,
        Self::LoginRequest,
        Self::RateLimitKey,
    ];

    /// Nhãn nằm trong thông điệp được băm; đổi nhãn là đổi mọi thẻ.
    const fn label(self) -> &'static [u8] {
        match self {
            Self::EmailLookup => b"email-lookup\0",
            Self::OtpCode => b"otp-code\0",
            Self::SessionToken => b"session-token\0",
            Self::LoginRequest => b"login-request\0",
            Self::RateLimitKey => b"rate-limit-key\0",
        }
    }
}

/// Phiên bản khóa, lưu cạnh thẻ. Trong `1..=i32::MAX` để vừa cột `int`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct KeyVersion(i32);

impl KeyVersion {
    #[must_use]
    pub const fn new(version: i32) -> Option<Self> {
        if version >= 1 {
            Some(Self(version))
        } else {
            None
        }
    }

    #[must_use]
    pub const fn get(self) -> i32 {
        self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum KeyError {
    #[error("a digest key must be exactly 32 bytes")]
    WrongLength,
}

/// Khóa của đúng một mục đích. Tự xóa khi hủy; không `Clone`, không in giá trị.
///
/// ```compile_fail
/// fn needs_clone<T: Clone>() {}
/// needs_clone::<duovault_server_digest::DigestKey>();
/// ```
pub struct DigestKey {
    purpose: DigestPurpose,
    version: KeyVersion,
    // Trên heap: chuyển chủ chỉ chép con trỏ, không để lại bản sao khóa.
    material: Zeroizing<Box<[u8]>>,
}

impl fmt::Debug for DigestKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DigestKey")
            .field("purpose", &self.purpose)
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}

impl DigestKey {
    /// Chép `material`; lớp gọi tự xóa bản của mình.
    ///
    /// # Errors
    ///
    /// [`KeyError::WrongLength`] khi không đúng [`KEY_BYTES`] byte.
    pub fn new(
        purpose: DigestPurpose,
        version: KeyVersion,
        material: &[u8],
    ) -> Result<Self, KeyError> {
        if material.len() != KEY_BYTES {
            return Err(KeyError::WrongLength);
        }
        Ok(Self {
            purpose,
            version,
            material: Zeroizing::new(material.into()),
        })
    }

    #[must_use]
    pub const fn purpose(&self) -> DigestPurpose {
        self.purpose
    }

    #[must_use]
    pub const fn version(&self) -> KeyVersion {
        self.version
    }

    /// Hai khóa có cùng giá trị không, để cấu hình từ chối khóa trùng.
    #[must_use]
    pub fn has_same_material(&self, other: &Self) -> bool {
        self.material.ct_eq(&other.material).into()
    }

    /// Thẻ của một dãy trường. Thứ tự và ranh giới trường đều có nghĩa.
    #[must_use]
    pub fn digest(&self, fields: &[&[u8]]) -> DigestTag {
        DigestTag {
            version: self.version,
            bytes: self.mac(fields).finalize().into_bytes().into(),
        }
    }

    /// So thẻ đã lưu với `fields` trong thời gian hằng. Thẻ của phiên bản khóa
    /// khác luôn sai; phiên bản không phải bí mật.
    #[must_use]
    pub fn verify(&self, fields: &[&[u8]], expected: &DigestTag) -> bool {
        let matches = self.mac(fields).verify_slice(&expected.bytes).is_ok();
        matches && expected.version == self.version
    }

    fn mac(&self, fields: &[&[u8]]) -> Hmac<Sha256> {
        let mut mac = hmac_sha256(&self.material);
        mac.update(DOMAIN);
        mac.update(self.purpose.label());
        for field in fields {
            mac.update(&(field.len() as u64).to_be_bytes());
            mac.update(field);
        }
        mac
    }
}

fn hmac_sha256(key: &[u8]) -> Hmac<Sha256> {
    Hmac::new_from_slice(key).expect("HMAC accepts a key of any length")
}

/// Thẻ đã tính hoặc đọc lại từ CSDL.
///
/// Cố ý không so sánh bằng `==` được; dùng [`DigestKey::verify`], hoặc để CSDL
/// tra theo chỉ mục:
///
/// ```compile_fail
/// fn needs_eq<T: PartialEq>() {}
/// needs_eq::<duovault_server_digest::DigestTag>();
/// ```
#[derive(Clone)]
pub struct DigestTag {
    version: KeyVersion,
    bytes: [u8; TAG_BYTES],
}

impl fmt::Debug for DigestTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DigestTag")
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}

impl DigestTag {
    /// Dựng lại từ hai cột đã lưu; `None` khi không đúng [`TAG_BYTES`] byte.
    #[must_use]
    pub fn from_stored(version: KeyVersion, bytes: &[u8]) -> Option<Self> {
        let bytes = bytes.try_into().ok()?;
        Some(Self { version, bytes })
    }

    #[must_use]
    pub const fn version(&self) -> KeyVersion {
        self.version
    }

    /// Byte để ghi vào CSDL. Cấm ghi log.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; TAG_BYTES] {
        &self.bytes
    }
}

/// Hệ điều hành không cho byte ngẫu nhiên; lớp gọi phải dừng, không thay thế.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("the operating system random source failed")]
pub struct RandomError;

/// 256 bit từ CSPRNG của hệ điều hành, cho token phiên và tham chiếu xin mã.
///
/// # Errors
///
/// [`RandomError`] khi nguồn ngẫu nhiên lỗi.
pub fn random_256() -> Result<Zeroizing<[u8; 32]>, RandomError> {
    let mut bytes = Zeroizing::new([0; 32]);
    getrandom::fill(bytes.as_mut_slice()).map_err(|_| RandomError)?;
    Ok(bytes)
}

/// Độ dài mã dev tạm thời trước G2, không phải chính sách production.
const DEV_OTP_DIGITS: usize = 6;
// 32 bytes/block, 250/256 acceptance. Bound OS-source calls; fail closed
// on exhaustion rather than use a biased fallback or loop indefinitely.
const MAX_DEV_OTP_RANDOM_BLOCKS: usize = 4;

/// Mã dev gồm sáu chữ số ASCII, kể cả 0 ở đầu. Không Clone/Display;
/// Debug không in mã, bộ nhớ được zeroize khi drop.
pub struct DevOtpCode(Zeroizing<[u8; DEV_OTP_DIGITS]>);

impl fmt::Debug for DevOtpCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DevOtpCode(<redacted>)")
    }
}

impl DevOtpCode {
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; DEV_OTP_DIGITS] {
        &self.0
    }
}

fn dev_decimal_digit(byte: u8) -> Option<u8> {
    // 250 accepted values, exactly 25 preimages per decimal digit.
    // Reject 250..=255 instead of mapping all 256 values modulo 10.
    (byte < 250).then_some(b'0' + byte % 10)
}

fn sample_dev_otp(
    mut random_block: impl FnMut() -> Result<Zeroizing<[u8; 32]>, RandomError>,
) -> Result<DevOtpCode, RandomError> {
    let mut code = Zeroizing::new([0; DEV_OTP_DIGITS]);
    let mut filled = 0;
    for _ in 0..MAX_DEV_OTP_RANDOM_BLOCKS {
        let block = random_block()?;
        for &byte in block.iter() {
            if let Some(digit) = dev_decimal_digit(byte) {
                code[filled] = digit;
                filled += 1;
                if filled == DEV_OTP_DIGITS {
                    return Ok(DevOtpCode(code));
                }
            }
        }
    }
    Err(RandomError)
}

/// Sinh mã ASCII 6 chữ số từ nguồn ngẫu nhiên hệ điều hành, không lệch
/// xác suất. **Chỉ dev/dữ liệu giả**; độ dài/chính sách thật do G2 chốt.
/// # Errors
/// [`RandomError`] nếu nguồn ngẫu nhiên lỗi hoặc hết giới hạn lấy mẫu.
pub fn random_dev_otp_code() -> Result<DevOtpCode, RandomError> {
    sample_dev_otp(random_256)
}

#[cfg(test)]
mod tests;
