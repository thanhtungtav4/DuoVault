//! Kiểu dữ liệu dùng chung giữa app nghiệp vụ, token-broker, proxy, relay và app di động.
//!
//! Chỉ chứa kiểu và cách (de)serialize, không chứa logic nghiệp vụ (coding-standards §2).
//! Phạm vi hiện tại gồm lỗi API công khai, health, ánh xạ transport thuần
//! của lỗi (HTTP status/`Retry-After`/trần body, xem module `transport`) và
//! kiểu request/response của đăng nhập OTP ([`login`]);
//! không chứa vé truy cập, khóa hay ánh xạ lỗi domain sang lỗi API (lớp gọi
//! tự ánh xạ qua `public_code` của domain rồi dựng
//! [`ApiError::from_public_code`]).
//!
//! # Quy tắc phiên bản và tương thích
//!
//! - Phiên bản API là [`API_VERSION`] và nằm trên đường dẫn (`/v1/...`); thân
//!   phản hồi **không** có trường `version` của API. (Trường `version` của
//!   [`HealthResponse`] là phiên bản của dịch vụ, không phải của API.)
//! - Khi deserialize phản hồi, trường lạ (unknown field) bị **bỏ qua** để client
//!   cũ đọc được phản hồi mới hơn; trường bắt buộc thiếu, trùng lặp hoặc sai
//!   kiểu vẫn bị từ chối.
//! - Khi parse **request**, trường lạ bị **từ chối** (xem [`login`]).
#![forbid(unsafe_code)]

use std::fmt;

use serde::de::{self, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

pub mod login;
mod transport;

pub use transport::{
    BodyCapDecision, ErrorTransport, MAX_RETRY_AFTER_SECONDS, RetryAfterSeconds, check_body_cap,
};

/// Phiên bản API hiện tại; dùng trên đường dẫn, không lặp lại trong thân phản hồi.
pub const API_VERSION: &str = "v1";

/// Độ dài tối đa (byte) của mã lỗi công khai.
pub const MAX_ERROR_CODE_LEN: usize = 64;
/// Độ dài tối đa (byte) của `message` trong thân lỗi.
pub const MAX_MESSAGE_LEN: usize = 256;
/// Độ dài tối đa (byte) của từng trường chuỗi trong [`HealthResponse`].
pub const MAX_HEALTH_FIELD_LEN: usize = 64;
/// Độ dài tối đa (byte) của toàn bộ thân lỗi JSON khi parse bằng
/// [`ApiErrorBody::from_json_bytes`].
pub const MAX_ERROR_BODY_BYTES: usize = 4096;
/// Độ dài tối đa (byte) của toàn bộ thân health JSON khi parse bằng
/// [`HealthResponse::from_json_bytes`].
pub const MAX_HEALTH_BODY_BYTES: usize = 4096;

// --- Mã lỗi domain + app (đúng các `public_code` hiện có của backend/domain và facade app) ---

pub const ACCESS_TICKET_NOT_AVAILABLE: &str = "access_ticket.not_available";
pub const AUTH_NOT_AVAILABLE: &str = "auth.not_available";
pub const ACCOUNT_AUDIT_LOG_NOT_AVAILABLE: &str = "account.audit_log_not_available";
pub const ACCOUNT_CLOSURE_NOT_AVAILABLE: &str = "account.closure_not_available";
pub const ACCOUNT_CREATION_NOT_AVAILABLE: &str = "account.creation_not_available";
pub const ACCOUNT_LOCK_NOT_AVAILABLE: &str = "account_lock.not_available";
pub const CLOUD_CONNECTION_NOT_AVAILABLE: &str = "cloud.connection_not_available";
pub const DEVICE_DIRECTIVE_NOT_AVAILABLE: &str = "device.directive_not_available";
pub const DEVICE_REGISTRY_NOT_AVAILABLE: &str = "device_registry.not_available";
pub const EMAIL_CHANGE_NOT_AVAILABLE: &str = "email_change.not_available";
pub const INVITE_INVALID: &str = "invite.invalid";
pub const INVITE_JOIN_LIMIT_REACHED: &str = "invite.join_limit_reached";
pub const LEASE_NOT_AVAILABLE: &str = "lease.not_available";
pub const NOTIFICATION_DELIVERY_NOT_AVAILABLE: &str = "notification.delivery_not_available";
pub const OPERATION_LEDGER_NOT_AVAILABLE: &str = "operation.ledger_not_available";
pub const OTP_NOT_AVAILABLE: &str = "otp.not_available";
pub const QUOTA_APP_QUOTA_EXCEEDED: &str = "quota.app_quota_exceeded";
pub const QUOTA_LEDGER_NOT_AVAILABLE: &str = "quota.ledger_not_available";
pub const QUOTA_PROVIDER_CAPACITY_EXCEEDED: &str = "quota.provider_capacity_exceeded";
pub const RECOVERY_KEY_NOT_AVAILABLE: &str = "recovery_key.not_available";
pub const SENSITIVE_ACTION_NOT_AVAILABLE: &str = "sensitive_action.not_available";
pub const SPACE_AUDIT_LOG_NOT_AVAILABLE: &str = "space.audit_log_not_available";
pub const SPACE_CLOUD_MIGRATION_NOT_AVAILABLE: &str = "space.cloud_migration_not_available";
pub const SPACE_CONFIGURATION_NOT_AVAILABLE: &str = "space.configuration_not_available";
pub const SPACE_CREATION_NOT_AVAILABLE: &str = "space.creation_not_available";
pub const SPACE_ITEM_NOT_AVAILABLE: &str = "space.item_not_available";
pub const SPACE_LIFECYCLE_NOT_AVAILABLE: &str = "space.lifecycle_not_available";
pub const SPACE_MEMBERSHIP_NOT_AVAILABLE: &str = "space.membership_not_available";
pub const SPACE_OPERATION_LEDGER_NOT_AVAILABLE: &str = "space.operation_ledger_not_available";
pub const SPACE_OWNED_LIMIT_REACHED: &str = "space.owned_limit_reached";
pub const SPACE_UPLOAD_NOT_AVAILABLE: &str = "space.upload_not_available";
pub const VAULT_BACKUP_NOT_AVAILABLE: &str = "vault.backup_not_available";
pub const VAULT_TRANSFER_NOT_AVAILABLE: &str = "vault.transfer_not_available";

// --- Mã lỗi transport (không thuộc domain) ---

pub const REQUEST_INVALID: &str = "request.invalid";
pub const REQUEST_TOO_LARGE: &str = "request.too_large";
pub const REQUEST_UNSUPPORTED_VERSION: &str = "request.unsupported_version";
pub const SERVICE_UNAVAILABLE: &str = "service.unavailable";

/// Một mục trong registry mã lỗi công khai đóng.
///
/// `message` là chuỗi tĩnh generic cho người phát triển, không chứa dữ liệu
/// người dùng và không được hiển thị cho người dùng cuối; client tự dịch theo
/// `code`. Chỉ [`SERVICE_UNAVAILABLE`] có `retryable = true`, và `http_status`
/// là hàm thuần của `code` (xem module `transport`). Trường đều private:
/// không dựng mục registry ngoài [`PUBLIC_ERROR_REGISTRY`] được, nên không
/// tự chế status cho một mã được:
///
/// ```compile_fail
/// use duovault_contracts::PublicErrorSpec;
/// let _ = PublicErrorSpec {
///     code: "future.code",
///     message: "fake",
///     retryable: true,
///     http_status: 200,
/// };
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublicErrorSpec {
    code: &'static str,
    message: &'static str,
    retryable: bool,
    http_status: u16,
}

impl PublicErrorSpec {
    #[must_use]
    pub const fn code(self) -> &'static str {
        self.code
    }

    #[must_use]
    pub const fn message(self) -> &'static str {
        self.message
    }

    #[must_use]
    pub const fn retryable(self) -> bool {
        self.retryable
    }

    /// HTTP status của mã: hàm thuần của `code`, chỉ một trong
    /// `400, 404, 409, 413, 503` (kiểm lúc biên dịch ở `registry_is_valid`).
    #[must_use]
    pub const fn http_status(self) -> u16 {
        self.http_status
    }
}

const fn spec(code: &'static str, message: &'static str, http_status: u16) -> PublicErrorSpec {
    PublicErrorSpec {
        code,
        message,
        retryable: false,
        http_status,
    }
}

/// Registry đóng mọi mã lỗi công khai server được phép phát hành:
/// 32 mã domain + 1 mã app (facade login) hiện có + 4 mã transport. Mã ngoài bảng này không dựng được
/// [`ApiError`] phía server.
pub const PUBLIC_ERROR_REGISTRY: [PublicErrorSpec; 37] = [
    spec(AUTH_NOT_AVAILABLE, "Auth is not available.", 404),
    spec(
        ACCESS_TICKET_NOT_AVAILABLE,
        "The access ticket is not available.",
        404,
    ),
    spec(
        ACCOUNT_AUDIT_LOG_NOT_AVAILABLE,
        "The account audit log is not available.",
        404,
    ),
    spec(
        ACCOUNT_CLOSURE_NOT_AVAILABLE,
        "Account closure is not available.",
        404,
    ),
    spec(
        ACCOUNT_CREATION_NOT_AVAILABLE,
        "Account creation is not available.",
        404,
    ),
    spec(
        ACCOUNT_LOCK_NOT_AVAILABLE,
        "The account lock is not available.",
        404,
    ),
    spec(
        CLOUD_CONNECTION_NOT_AVAILABLE,
        "The cloud connection is not available.",
        404,
    ),
    spec(
        DEVICE_DIRECTIVE_NOT_AVAILABLE,
        "The device directive is not available.",
        404,
    ),
    spec(
        DEVICE_REGISTRY_NOT_AVAILABLE,
        "The device registry is not available.",
        404,
    ),
    spec(
        EMAIL_CHANGE_NOT_AVAILABLE,
        "Email change is not available.",
        404,
    ),
    spec(INVITE_INVALID, "The invite is invalid.", 404),
    spec(
        INVITE_JOIN_LIMIT_REACHED,
        "The invite join limit was reached.",
        409,
    ),
    spec(LEASE_NOT_AVAILABLE, "The lease is not available.", 404),
    spec(
        NOTIFICATION_DELIVERY_NOT_AVAILABLE,
        "Notification delivery is not available.",
        404,
    ),
    spec(
        OPERATION_LEDGER_NOT_AVAILABLE,
        "The operation ledger is not available.",
        404,
    ),
    spec(
        OTP_NOT_AVAILABLE,
        "The one-time code is not available.",
        404,
    ),
    spec(QUOTA_APP_QUOTA_EXCEEDED, "The app quota was exceeded.", 409),
    spec(
        QUOTA_LEDGER_NOT_AVAILABLE,
        "The quota ledger is not available.",
        404,
    ),
    spec(
        QUOTA_PROVIDER_CAPACITY_EXCEEDED,
        "The provider capacity was exceeded.",
        409,
    ),
    spec(
        RECOVERY_KEY_NOT_AVAILABLE,
        "The recovery key is not available.",
        404,
    ),
    spec(
        SENSITIVE_ACTION_NOT_AVAILABLE,
        "The sensitive action is not available.",
        404,
    ),
    spec(
        SPACE_AUDIT_LOG_NOT_AVAILABLE,
        "The space audit log is not available.",
        404,
    ),
    spec(
        SPACE_CLOUD_MIGRATION_NOT_AVAILABLE,
        "Space cloud migration is not available.",
        404,
    ),
    spec(
        SPACE_CONFIGURATION_NOT_AVAILABLE,
        "The space configuration is not available.",
        404,
    ),
    spec(
        SPACE_CREATION_NOT_AVAILABLE,
        "Space creation is not available.",
        404,
    ),
    spec(
        SPACE_ITEM_NOT_AVAILABLE,
        "The space item is not available.",
        404,
    ),
    spec(
        SPACE_LIFECYCLE_NOT_AVAILABLE,
        "The space lifecycle operation is not available.",
        404,
    ),
    spec(
        SPACE_MEMBERSHIP_NOT_AVAILABLE,
        "The space membership is not available.",
        404,
    ),
    spec(
        SPACE_OPERATION_LEDGER_NOT_AVAILABLE,
        "The space operation ledger is not available.",
        404,
    ),
    spec(
        SPACE_OWNED_LIMIT_REACHED,
        "The owned space limit was reached.",
        409,
    ),
    spec(
        SPACE_UPLOAD_NOT_AVAILABLE,
        "The space upload is not available.",
        404,
    ),
    spec(
        VAULT_BACKUP_NOT_AVAILABLE,
        "The vault backup is not available.",
        404,
    ),
    spec(
        VAULT_TRANSFER_NOT_AVAILABLE,
        "The vault transfer is not available.",
        404,
    ),
    spec(REQUEST_INVALID, "The request is invalid.", 400),
    spec(REQUEST_TOO_LARGE, "The request is too large.", 413),
    spec(
        REQUEST_UNSUPPORTED_VERSION,
        "The requested API version is not supported.",
        404,
    ),
    PublicErrorSpec {
        code: SERVICE_UNAVAILABLE,
        message: "The service is temporarily unavailable.",
        retryable: true,
        http_status: 503,
    },
];

const fn const_str_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// Registry phải tự nhất quán ngay lúc biên dịch: mã đúng định dạng
/// `[a-z0-9_]+.[a-z0-9_]+`, không trùng, `message` ASCII in được trong trần,
/// chỉ [`SERVICE_UNAVAILABLE`] được `retryable`, `http_status` thuộc
/// `{400, 404, 409, 413, 503}` và `retryable` ⇔ status `503` ⇔ mã
/// [`SERVICE_UNAVAILABLE`]. Sai một mục là lỗi biên
/// dịch, không chờ test. Khi domain thêm `public_code` mới phải thêm mục ở
/// đây cùng lúc; thiếu mục thì `from_public_code` trả `None` (fail-closed,
/// server không phát hành được mã chưa đăng ký).
const fn registry_is_valid() -> bool {
    let mut i = 0;
    while i < PUBLIC_ERROR_REGISTRY.len() {
        let entry = PUBLIC_ERROR_REGISTRY[i];
        if !is_valid_error_code(entry.code) {
            return false;
        }
        let message = entry.message.as_bytes();
        if message.is_empty() || message.len() > MAX_MESSAGE_LEN {
            return false;
        }
        let mut j = 0;
        while j < message.len() {
            if message[j] < 0x20 || message[j] > 0x7e {
                return false;
            }
            j += 1;
        }
        if entry.retryable != const_str_eq(entry.code, SERVICE_UNAVAILABLE) {
            return false;
        }
        if !matches!(entry.http_status, 400 | 404 | 409 | 413 | 503) {
            return false;
        }
        if entry.retryable != (entry.http_status == 503) {
            return false;
        }
        if (entry.http_status == 503) != const_str_eq(entry.code, SERVICE_UNAVAILABLE) {
            return false;
        }
        let mut k = i + 1;
        while k < PUBLIC_ERROR_REGISTRY.len() {
            if const_str_eq(entry.code, PUBLIC_ERROR_REGISTRY[k].code) {
                return false;
            }
            k += 1;
        }
        i += 1;
    }
    true
}

const _: () = assert!(
    registry_is_valid(),
    "PUBLIC_ERROR_REGISTRY must have unique well-formed codes, printable messages, only service.unavailable retryable, and http_status one of 400/404/409/413/503 with retryable iff 503 iff service.unavailable"
);

fn registry_spec(code: &str) -> Option<PublicErrorSpec> {
    PUBLIC_ERROR_REGISTRY
        .iter()
        .copied()
        .find(|entry| entry.code == code)
}

/// Lỗi serialize khi mã lạ nhận từ client bị tái phát hành như lỗi server.
const UNKNOWN_CODE_SERIALIZE_ERROR: &str = "unknown public error code cannot be issued by a server";

/// Mã lỗi đúng định dạng `[a-z0-9_]+.[a-z0-9_]+` (đúng một dấu chấm, hai
/// phần đều không rỗng) và không vượt [`MAX_ERROR_CODE_LEN`] byte. Không cắt
/// ngắn: vượt là sai. Là `const fn` để registry tự kiểm bằng đúng quy tắc
/// này lúc biên dịch, không duy trì bản sao thứ hai có thể lệch nhau.
const fn is_valid_error_code(code: &str) -> bool {
    let code = code.as_bytes();
    if code.is_empty() || code.len() > MAX_ERROR_CODE_LEN {
        return false;
    }
    let mut dots = 0;
    let mut i = 0;
    while i < code.len() {
        let b = code[i];
        if b == b'.' {
            dots += 1;
            if i == 0 || i == code.len() - 1 {
                return false;
            }
        } else if !(b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_') {
            return false;
        }
        i += 1;
    }
    dots == 1
}

/// Ký tự không được xuất hiện trong `message`/trường health nhận từ dây:
/// ký tự điều khiển (Cc, gồm NUL/ESC/newline), mọi ký tự format (Cf:
/// bidi/zero-width/tag vô hình) và separator dòng/đoạn (Zl/Zp). Nhóm Cf/Zl/Zp
/// không phải Cc nên `char::is_control` bỏ sót, nhưng chúng đảo chiều hiển
/// thị và giấu nội dung trong log/UI (Trojan Source), nên phải từ chối như
/// ký tự điều khiển. Danh sách dưới là toàn bộ Cf của Unicode 16; khi nâng
/// phiên bản Unicode phải rà lại range Cf mới.
fn is_unsafe_text_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00ad}' // SOFT HYPHEN
            | '\u{0600}'..='\u{0605}' // ARABIC NUMBER SIGN..ARABIC NUMBER MARK ABOVE
            | '\u{061c}' // ARABIC LETTER MARK
            | '\u{06dd}' // ARABIC END OF AYAH
            | '\u{070f}' // SYRIAC ABBREVIATION MARK
            | '\u{0890}'..='\u{0891}' // ARABIC POUND/PIASTRE MARK ABOVE
            | '\u{08e2}' // ARABIC DISPUTED END OF AYAH
            | '\u{180e}' // MONGOLIAN VOWEL SEPARATOR
            | '\u{200b}'..='\u{200f}' // zero-width + LRM/RLM
            | '\u{2028}'..='\u{202e}' // LINE/PARAGRAPH SEPARATOR + bidi embedding/override
            | '\u{2060}'..='\u{2064}' // WORD JOINER + invisible operators
            | '\u{2066}'..='\u{206f}' // bidi isolates + deprecated format
            | '\u{feff}' // BOM / ZERO WIDTH NO-BREAK SPACE
            | '\u{fff9}'..='\u{fffb}' // interlinear annotation
            | '\u{110bd}' // KAITHI NUMBER SIGN
            | '\u{110cd}' // KAITHI NUMBER SIGN ABOVE
            | '\u{13430}'..='\u{1343f}' // EGYPTIAN HIEROGLYPH format controls
            | '\u{1bca0}'..='\u{1bca3}' // SHORTHAND FORMAT controls
            | '\u{1d173}'..='\u{1d17a}' // MUSICAL SYMBOL format controls
            | '\u{e0001}' // LANGUAGE TAG
            | '\u{e0020}'..='\u{e007f}' // tag characters (vô hình)
        )
}

/// Chuỗi nhận từ dây (`message` của lỗi, từng trường health) hợp lệ: không
/// rỗng, không vượt trần byte riêng của loại trường đó, không chứa ký tự
/// unsafe. Không cắt ngắn: vượt trần là sai.
fn is_valid_safe_text(value: &str, max_len: usize) -> bool {
    !value.is_empty() && value.len() <= max_len && !value.chars().any(is_unsafe_text_char)
}

// --- Helper Deserialize dùng chung cho ba kiểu thân phản hồi ---
//
// Giữ nguyên ngữ nghĩa của visitor thủ công: trường trùng bị từ chối trước
// khi đọc giá trị của nó, trường lạ bị bỏ qua để tương thích về phía trước,
// trường bắt buộc thiếu báo `missing_field` theo thứ tự từng kiểu kiểm tra.

/// Đọc một trường đã biết vào `slot`; trường xuất hiện lần hai là
/// `duplicate_field`, báo trước khi tiêu thụ giá trị trùng.
fn read_field_once<'de, T, A>(
    slot: &mut Option<T>,
    name: &'static str,
    map: &mut A,
) -> Result<(), A::Error>
where
    T: Deserialize<'de>,
    A: MapAccess<'de>,
{
    if slot.is_some() {
        return Err(de::Error::duplicate_field(name));
    }
    *slot = Some(map.next_value()?);
    Ok(())
}

/// Bỏ qua một trường lạ (kể cả giá trị lồng nhau) để client cũ đọc được
/// phản hồi của server mới hơn.
fn skip_unknown_field<'de, A>(map: &mut A) -> Result<(), A::Error>
where
    A: MapAccess<'de>,
{
    map.next_value::<de::IgnoredAny>().map(|_| ())
}

/// Lấy trường bắt buộc đã đọc, hoặc báo `missing_field` nếu vắng mặt.
fn take_required_field<T, E>(slot: Option<T>, name: &'static str) -> Result<T, E>
where
    E: de::Error,
{
    slot.ok_or_else(|| de::Error::missing_field(name))
}

/// Lỗi API công khai: `{ "code", "message", "retryable" }` (coding-standards §4),
/// ví dụ mã thật [`LEASE_NOT_AVAILABLE`].
///
/// Trường đều private. Phía server chỉ dựng được qua
/// [`ApiError::from_public_code`] với mã tĩnh thuộc [`PUBLIC_ERROR_REGISTRY`];
/// `message` và `retryable` suy ra từ registry, không nhận tự do:
///
/// ```compile_fail
/// use duovault_contracts::ApiError;
/// let code = String::from("lease.not_available");
/// let _ = ApiError::from_public_code(&code);
/// ```
///
/// ```compile_fail
/// use duovault_contracts::ApiError;
/// let mut error = ApiError::from_public_code("lease.not_available").unwrap();
/// error.message = String::from("chi tiet noi bo");
/// ```
///
/// ```compile_fail
/// use duovault_contracts::ApiError;
/// let mut error = ApiError::from_public_code("lease.not_available").unwrap();
/// error.retryable = true;
/// ```
///
/// Phía client deserialize chấp nhận cả mã lạ đúng định dạng (ví dụ server mới
/// hơn) như mã opaque với `retryable = false` bất kể giá trị trên dây; mã đã
/// biết được chuẩn hóa `message`/`retryable` theo registry, không tin giá trị
/// trên dây. Mã lạ không serialize lại được, nên không thể tái phát hành như
/// lỗi của server. `message` chỉ dành cho người phát triển: **cấm hiển thị cho
/// người dùng cuối**, client tự dịch theo `code` và tự quyết định nội dung
/// hiển thị (kể cả với mã lạ).
#[derive(Clone, PartialEq, Eq)]
pub struct ApiError {
    code: String,
    message: String,
    retryable: bool,
}

impl ApiError {
    /// Dựng lỗi phía server từ mã tĩnh thuộc registry đóng.
    ///
    /// Trả `None` với mọi mã ngoài registry (kể cả mã đúng định dạng nhưng lạ).
    #[must_use]
    pub fn from_public_code(code: &'static str) -> Option<Self> {
        registry_spec(code).map(Self::from_spec)
    }

    /// Dựng lỗi chuẩn từ một mục registry (dùng khi phát hành phía server và
    /// khi chuẩn hóa mã đã biết nhận từ dây).
    fn from_spec(entry: PublicErrorSpec) -> Self {
        Self {
            code: entry.code.to_owned(),
            message: entry.message.to_owned(),
            retryable: entry.retryable,
        }
    }

    #[must_use]
    pub fn code(&self) -> &str {
        &self.code
    }

    /// Mô tả tĩnh generic cho người phát triển; cấm hiển thị cho người dùng cuối.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }

    #[must_use]
    pub const fn retryable(&self) -> bool {
        self.retryable
    }

    #[must_use]
    pub fn into_body(self) -> ApiErrorBody {
        ApiErrorBody { error: self }
    }
}

impl fmt::Debug for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Không in message: nội dung trên dây không đáng tin để ghi log.
        f.debug_struct("ApiError")
            .field("code", &self.code)
            .field("message", &"<redacted>")
            .field("retryable", &self.retryable)
            .finish()
    }
}

impl Serialize for ApiError {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        // Chỉ mã thuộc registry mới phát hành được, và luôn theo message/
        // retryable chuẩn của registry. Mã lạ nhận từ client deserialize
        // không serialize lại được.
        let entry = registry_spec(&self.code)
            .ok_or_else(|| serde::ser::Error::custom(UNKNOWN_CODE_SERIALIZE_ERROR))?;
        use serde::ser::SerializeStruct;
        let mut state = serializer.serialize_struct("ApiError", 3)?;
        state.serialize_field("code", entry.code)?;
        state.serialize_field("message", entry.message)?;
        state.serialize_field("retryable", &entry.retryable)?;
        state.end()
    }
}

impl<'de> Deserialize<'de> for ApiError {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ApiErrorVisitor;

        impl<'de> Visitor<'de> for ApiErrorVisitor {
            type Value = ApiError;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an API error object with code, message and retryable")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<ApiError, A::Error> {
                let mut code: Option<String> = None;
                let mut message: Option<String> = None;
                let mut retryable: Option<bool> = None;
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "code" => read_field_once(&mut code, "code", &mut map)?,
                        "message" => read_field_once(&mut message, "message", &mut map)?,
                        "retryable" => read_field_once(&mut retryable, "retryable", &mut map)?,
                        _ => skip_unknown_field(&mut map)?,
                    }
                }
                let code = take_required_field(code, "code")?;
                let message = take_required_field(message, "message")?;
                let _wire_retryable = take_required_field(retryable, "retryable")?;
                if !is_valid_error_code(&code) {
                    return Err(de::Error::custom("invalid public error code"));
                }
                if !is_valid_safe_text(&message, MAX_MESSAGE_LEN) {
                    return Err(de::Error::custom("invalid error message"));
                }
                // Không tin message/retryable trên dây: mã đã biết chuẩn hóa
                // theo registry, mã lạ giữ opaque và không bao giờ retryable.
                Ok(match registry_spec(&code) {
                    Some(entry) => ApiError::from_spec(entry),
                    None => ApiError {
                        code,
                        message,
                        retryable: false,
                    },
                })
            }
        }

        deserializer.deserialize_map(ApiErrorVisitor)
    }
}

/// Thân phản hồi lỗi chung của mọi API: `{ "error": { "code", "message", "retryable" } }`
/// (coding-standards §4). Không có trường phiên bản API trong thân.
///
/// Client parse thân nhận từ mạng qua [`ApiErrorBody::from_json_bytes`] để
/// có trần độ dài; deserialize trực tiếp chỉ an toàn khi transport đã tự cap
/// body. Server serialize vào buffer và chỉ gửi khi serialize thành công,
/// không stream thẳng ra socket. Trường `error` private, chỉ dựng qua
/// [`ApiError::into_body`] hoặc deserialize:
///
/// ```compile_fail
/// use duovault_contracts::{ApiError, ApiErrorBody};
/// let error = ApiError::from_public_code("lease.not_available").unwrap();
/// let _ = ApiErrorBody { error };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiErrorBody {
    error: ApiError,
}

impl Serialize for ApiErrorBody {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        // Kiểm mã thuộc registry TRƯỚC khi ghi byte nào: mã lạ nhận từ
        // client không tái phát hành được và cũng không để lại thân dở
        // (`{"error":`) trong writer cho caller lỡ gửi đi.
        if registry_spec(&self.error.code).is_none() {
            return Err(serde::ser::Error::custom(UNKNOWN_CODE_SERIALIZE_ERROR));
        }
        use serde::ser::SerializeStruct;
        let mut state = serializer.serialize_struct("ApiErrorBody", 1)?;
        state.serialize_field("error", &self.error)?;
        state.end()
    }
}

/// Lỗi khi parse thân JSON của contracts bằng helper có trần độ dài
/// ([`ApiErrorBody::from_json_bytes`], [`HealthResponse::from_json_bytes`]).
/// Không chứa nội dung đầu vào, nên ghi log được.
#[derive(Debug)]
pub enum ContractBodyParseError {
    /// Thân vượt trần byte của helper; bị từ chối trước khi parse.
    TooLarge { len: usize, max: usize },
    /// JSON không hợp lệ hoặc không đúng hợp đồng của kiểu đích.
    Json(serde_json::Error),
}

/// Tên cũ của [`ContractBodyParseError`] cho thân lỗi.
pub type ApiErrorBodyParseError = ContractBodyParseError;

impl fmt::Display for ContractBodyParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge { len, max } => {
                write!(f, "body of {len} bytes exceeds the {max}-byte limit")
            }
            Self::Json(error) => write!(f, "invalid body JSON: {error}"),
        }
    }
}

impl std::error::Error for ContractBodyParseError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::TooLarge { .. } => None,
            Self::Json(error) => Some(error),
        }
    }
}

/// Parse thân JSON với trần byte kiểm **trước** khi parse; dùng chung cho
/// thân lỗi và thân health, mỗi loại truyền trần riêng của nó. Vượt trần bị
/// từ chối, không cắt ngắn.
fn parse_capped_body<T>(bytes: &[u8], max: usize) -> Result<T, ContractBodyParseError>
where
    T: serde::de::DeserializeOwned,
{
    if bytes.len() > max {
        return Err(ContractBodyParseError::TooLarge {
            len: bytes.len(),
            max,
        });
    }
    serde_json::from_slice(bytes).map_err(ContractBodyParseError::Json)
}

impl ApiErrorBody {
    #[must_use]
    pub const fn error(&self) -> &ApiError {
        &self.error
    }

    /// Parse thân lỗi từ byte JSON, kiểm trần [`MAX_ERROR_BODY_BYTES`]
    /// **trước** khi parse; vượt trần bị từ chối, không cắt ngắn.
    ///
    /// Helper này không phụ thuộc framework transport nào. Nó chỉ là lớp
    /// phòng thủ thứ hai: transport vẫn phải tự đặt trần độ dài body riêng
    /// khi đọc từ mạng, không được dựa vào helper này để chặn body lớn.
    ///
    /// # Errors
    ///
    /// Trả [`ApiErrorBodyParseError::TooLarge`] nếu thân vượt trần, hoặc
    /// [`ApiErrorBodyParseError::Json`] nếu JSON/hợp đồng không hợp lệ.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, ApiErrorBodyParseError> {
        parse_capped_body(bytes, MAX_ERROR_BODY_BYTES)
    }
}

impl<'de> Deserialize<'de> for ApiErrorBody {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ApiErrorBodyVisitor;

        impl<'de> Visitor<'de> for ApiErrorBodyVisitor {
            type Value = ApiErrorBody;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an API error body object with an error field")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<ApiErrorBody, A::Error> {
                let mut error: Option<ApiError> = None;
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "error" => read_field_once(&mut error, "error", &mut map)?,
                        _ => skip_unknown_field(&mut map)?,
                    }
                }
                let error = take_required_field(error, "error")?;
                Ok(ApiErrorBody { error })
            }
        }

        deserializer.deserialize_map(ApiErrorBodyVisitor)
    }
}

/// Phản hồi của `GET /v1/health` ở mọi dịch vụ.
///
/// Trường đều private; phía server dựng qua [`HealthResponse::ok`] với chuỗi
/// tĩnh, phía client parse qua [`HealthResponse::from_json_bytes`] để có trần
/// toàn thân và trần [`MAX_HEALTH_FIELD_LEN`] cho từng trường (kể cả `status`,
/// là chuỗi tự do có trần chứ không phải enum đóng, để trạng thái tương lai
/// vẫn đọc được). Trường health từ chối ký tự điều khiển/format/bidi như
/// `message` của lỗi. Lưu ý health không có xác thực: `service`/`version`
/// là thông tin công khai theo thiết kế và client không được tin một phản
/// hồi health để kết luận danh tính dịch vụ:
///
/// ```compile_fail
/// use duovault_contracts::HealthResponse;
/// let _ = HealthResponse {
///     status: String::from("ok"),
///     service: String::from("app"),
///     version: String::from("0.1.0"),
/// };
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HealthResponse {
    status: String,
    service: String,
    version: String,
}

impl HealthResponse {
    /// Dựng phản hồi health `ok` từ tên và phiên bản dịch vụ tĩnh, trả
    /// `None` nếu `service`/`version` rỗng, dài hơn
    /// [`MAX_HEALTH_FIELD_LEN`] byte hoặc chứa ký tự điều khiển/format/bidi.
    /// Dùng bản này để kiểm tra một lần lúc khởi động và fail-fast ở đó,
    /// thay vì panic trong handler của từng request.
    #[must_use]
    pub fn try_ok(service: &'static str, version: &'static str) -> Option<Self> {
        if !is_valid_safe_text(service, MAX_HEALTH_FIELD_LEN)
            || !is_valid_safe_text(version, MAX_HEALTH_FIELD_LEN)
        {
            return None;
        }
        Some(Self {
            status: "ok".to_owned(),
            service: service.to_owned(),
            version: version.to_owned(),
        })
    }

    /// Dựng phản hồi health `ok` từ tên và phiên bản dịch vụ tĩnh.
    ///
    /// # Panics
    ///
    /// Panic nếu `service`/`version` không hợp lệ (xem
    /// [`HealthResponse::try_ok`]): đây là hằng số lúc biên dịch của dịch
    /// vụ, sai là lỗi lập trình phải lộ ngay, không cắt ngắn âm thầm. Dựng
    /// một lần lúc khởi động (hoặc dùng `try_ok` để fail-fast có kiểm soát),
    /// không dựng lại trong handler từng request.
    #[must_use]
    pub fn ok(service: &'static str, version: &'static str) -> Self {
        Self::try_ok(service, version).expect(
            "health service name and version must be 1..=64 bytes without control or format characters",
        )
    }

    /// Parse thân health từ byte JSON, kiểm trần [`MAX_HEALTH_BODY_BYTES`]
    /// **trước** khi parse; vượt trần bị từ chối, không cắt ngắn. Như thân
    /// lỗi, đây là lớp phòng thủ thứ hai: transport vẫn phải tự đặt trần
    /// body riêng khi đọc từ mạng.
    ///
    /// # Errors
    ///
    /// Trả [`ContractBodyParseError::TooLarge`] nếu thân vượt trần, hoặc
    /// [`ContractBodyParseError::Json`] nếu JSON/hợp đồng không hợp lệ.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, ContractBodyParseError> {
        parse_capped_body(bytes, MAX_HEALTH_BODY_BYTES)
    }

    #[must_use]
    pub fn status(&self) -> &str {
        &self.status
    }

    #[must_use]
    pub fn service(&self) -> &str {
        &self.service
    }

    /// Phiên bản của dịch vụ (không phải phiên bản API).
    #[must_use]
    pub fn version(&self) -> &str {
        &self.version
    }
}

impl<'de> Deserialize<'de> for HealthResponse {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct HealthResponseVisitor;

        impl<'de> Visitor<'de> for HealthResponseVisitor {
            type Value = HealthResponse;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a health response object with status, service and version")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<HealthResponse, A::Error> {
                let mut status: Option<String> = None;
                let mut service: Option<String> = None;
                let mut version: Option<String> = None;
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "status" => read_field_once(&mut status, "status", &mut map)?,
                        "service" => read_field_once(&mut service, "service", &mut map)?,
                        "version" => read_field_once(&mut version, "version", &mut map)?,
                        _ => skip_unknown_field(&mut map)?,
                    }
                }
                let status = take_required_field(status, "status")?;
                let service = take_required_field(service, "service")?;
                let version = take_required_field(version, "version")?;
                if !is_valid_safe_text(&status, MAX_HEALTH_FIELD_LEN)
                    || !is_valid_safe_text(&service, MAX_HEALTH_FIELD_LEN)
                    || !is_valid_safe_text(&version, MAX_HEALTH_FIELD_LEN)
                {
                    return Err(de::Error::custom("invalid health response field"));
                }
                Ok(HealthResponse {
                    status,
                    service,
                    version,
                })
            }
        }

        deserializer.deserialize_map(HealthResponseVisitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn body_json(code: &str, message: &str, retryable: bool) -> String {
        serde_json::json!({
            "error": { "code": code, "message": message, "retryable": retryable }
        })
        .to_string()
    }

    #[test]
    fn api_version_is_v1_and_error_body_has_no_version_field() {
        assert_eq!(API_VERSION, "v1");
        let body = ApiError::from_public_code(LEASE_NOT_AVAILABLE)
            .unwrap()
            .into_body();
        let json = serde_json::to_value(&body).unwrap();
        assert!(json.get("version").is_none());
        assert!(json["error"].get("version").is_none());
    }

    #[test]
    fn golden_error_json() {
        let body = ApiError::from_public_code(LEASE_NOT_AVAILABLE)
            .unwrap()
            .into_body();
        assert_eq!(
            serde_json::to_string(&body).unwrap(),
            r#"{"error":{"code":"lease.not_available","message":"The lease is not available.","retryable":false}}"#
        );
        let body = ApiError::from_public_code(SERVICE_UNAVAILABLE)
            .unwrap()
            .into_body();
        assert_eq!(
            serde_json::to_string(&body).unwrap(),
            r#"{"error":{"code":"service.unavailable","message":"The service is temporarily unavailable.","retryable":true}}"#
        );
        // Golden đọc ngược: đúng wire format cũ, không đổi.
        let parsed = ApiErrorBody::from_json_bytes(
            br#"{"error":{"code":"lease.not_available","message":"The lease is not available.","retryable":false}}"#,
        )
        .unwrap();
        assert_eq!(parsed.error().code(), "lease.not_available");
        assert_eq!(parsed.error().message(), "The lease is not available.");
        assert!(!parsed.error().retryable());
    }

    #[test]
    fn registry_is_exactly_32_domain_plus_1_app_plus_4_transport_codes() {
        let expected: BTreeSet<&str> = [
            // 1 mã app (facade login) + 32 mã domain hiện có
            // (grep public_code backend/domain/src).
            "auth.not_available",
            "access_ticket.not_available",
            "account.audit_log_not_available",
            "account.closure_not_available",
            "account.creation_not_available",
            "account_lock.not_available",
            "cloud.connection_not_available",
            "device.directive_not_available",
            "device_registry.not_available",
            "email_change.not_available",
            "invite.invalid",
            "invite.join_limit_reached",
            "lease.not_available",
            "notification.delivery_not_available",
            "operation.ledger_not_available",
            "otp.not_available",
            "quota.app_quota_exceeded",
            "quota.ledger_not_available",
            "quota.provider_capacity_exceeded",
            "recovery_key.not_available",
            "sensitive_action.not_available",
            "space.audit_log_not_available",
            "space.cloud_migration_not_available",
            "space.configuration_not_available",
            "space.creation_not_available",
            "space.item_not_available",
            "space.lifecycle_not_available",
            "space.membership_not_available",
            "space.operation_ledger_not_available",
            "space.owned_limit_reached",
            "space.upload_not_available",
            "vault.backup_not_available",
            "vault.transfer_not_available",
            // 4 mã transport.
            "request.invalid",
            "request.too_large",
            "request.unsupported_version",
            "service.unavailable",
        ]
        .into_iter()
        .collect();
        assert_eq!(expected.len(), 37);
        assert_eq!(PUBLIC_ERROR_REGISTRY.len(), 37);

        let actual: BTreeSet<&str> = PUBLIC_ERROR_REGISTRY.iter().map(|e| e.code()).collect();
        // BTreeSet khử trùng: bằng nhau + đủ 37 phần tử nghĩa là không trùng.
        assert_eq!(actual, expected);

        for entry in PUBLIC_ERROR_REGISTRY {
            assert!(is_valid_error_code(entry.code()), "{}", entry.code());
            assert!(
                is_valid_safe_text(entry.message(), MAX_MESSAGE_LEN),
                "{}",
                entry.code()
            );
            assert_eq!(
                entry.retryable(),
                entry.code() == SERVICE_UNAVAILABLE,
                "{}",
                entry.code()
            );
            let error = ApiError::from_public_code(entry.code()).unwrap();
            assert_eq!(error.code(), entry.code());
            assert_eq!(error.message(), entry.message());
            assert_eq!(error.retryable(), entry.retryable());
        }
    }

    #[test]
    fn from_public_code_rejects_codes_outside_registry() {
        for code in [
            "space.lease_expired", // ví dụ cũ, không phải mã thật
            "future.unknown_code",
            "request.rate_limited",
            "",
            "nodot",
            "LEASE.NOT_AVAILABLE",
            // Gần đúng của hai mã mới: không khớp mờ, không mã thay thế.
            "account_lock.not_available2",
            "account-lock.not_available",
            "account.lock_not_available",
            "account_lock.invalid",
            "ACCOUNT_LOCK.NOT_AVAILABLE",
            "otp.not_available2",
            "otp.not-available",
            "otp.invalid",
            "one_time_code.not_available",
            "OTP.NOT_AVAILABLE",
        ] {
            assert!(ApiError::from_public_code(code).is_none(), "{code}");
        }
    }

    #[test]
    fn malformed_codes_are_rejected_on_deserialize() {
        for code in [
            "",
            "nodot",
            ".not_available",
            "lease.",
            "a.b.c",
            "lease..not_available",
            "Lease.not_available",
            "lease.Not_Available",
            "lease.not-available",
            "lease.not available",
            "lease.not_available ",
            " lease.not_available",
            "lease.not_available\n",
            "lease.not_available\t",
            "léase.not_available",
            "lease.not_available!",
            ".",
            "..",
        ] {
            let json = body_json(code, "generic", false);
            assert!(
                ApiErrorBody::from_json_bytes(json.as_bytes()).is_err(),
                "code {code:?} must be rejected"
            );
        }
        // Biên định dạng hợp lệ: chữ số và gạch dưới ở cả hai phần.
        for code in ["a.b", "0._", "_9.9_", "group_1.name_2"] {
            let json = body_json(code, "generic", false);
            let parsed = ApiErrorBody::from_json_bytes(json.as_bytes()).unwrap();
            assert_eq!(parsed.error().code(), code);
        }
    }

    #[test]
    fn length_limits_reject_without_truncating() {
        // Mã đúng định dạng nhưng 65 byte > trần 64.
        let long_code = format!("{}.{}", "a".repeat(32), "b".repeat(32));
        assert_eq!(long_code.len(), MAX_ERROR_CODE_LEN + 1);
        let json = body_json(&long_code, "generic", false);
        assert!(ApiErrorBody::from_json_bytes(json.as_bytes()).is_err());
        // Đúng trần 64 byte thì nhận.
        let max_code = format!("{}.{}", "a".repeat(31), "b".repeat(32));
        assert_eq!(max_code.len(), MAX_ERROR_CODE_LEN);
        let json = body_json(&max_code, "generic", false);
        assert!(ApiErrorBody::from_json_bytes(json.as_bytes()).is_ok());

        // Message 257 byte bị từ chối, 256 byte được nhận.
        let json = body_json("future.code", &"m".repeat(MAX_MESSAGE_LEN + 1), false);
        assert!(ApiErrorBody::from_json_bytes(json.as_bytes()).is_err());
        let json = body_json("future.code", &"m".repeat(MAX_MESSAGE_LEN), false);
        assert!(ApiErrorBody::from_json_bytes(json.as_bytes()).is_ok());
        // Message rỗng / chứa ký tự điều khiển bị từ chối.
        for message in ["", "line\nbreak", "tab\tchar"] {
            let json = body_json("future.code", message, false);
            assert!(ApiErrorBody::from_json_bytes(json.as_bytes()).is_err());
        }
    }

    #[test]
    fn body_size_limit_is_checked_before_parsing() {
        // Thân hợp lệ đúng trần: đệm bằng trường lạ bị bỏ qua.
        let skeleton =
            r#"{"error":{"code":"lease.not_available","message":"x","retryable":false},"pad":""}"#;
        let pad_len = MAX_ERROR_BODY_BYTES - skeleton.len();
        let exact = format!(
            r#"{{"error":{{"code":"lease.not_available","message":"x","retryable":false}},"pad":"{}"}}"#,
            "p".repeat(pad_len)
        );
        assert_eq!(exact.len(), MAX_ERROR_BODY_BYTES);
        assert!(ApiErrorBody::from_json_bytes(exact.as_bytes()).is_ok());

        let over = format!("{exact} ");
        assert_eq!(over.len(), MAX_ERROR_BODY_BYTES + 1);
        match ApiErrorBody::from_json_bytes(over.as_bytes()) {
            Err(ApiErrorBodyParseError::TooLarge { len, max }) => {
                assert_eq!(len, MAX_ERROR_BODY_BYTES + 1);
                assert_eq!(max, MAX_ERROR_BODY_BYTES);
            }
            other => panic!("expected TooLarge, got {other:?}"),
        }
        // JSON rác quá trần cũng báo TooLarge (kiểm trước khi parse).
        let garbage = vec![b'x'; MAX_ERROR_BODY_BYTES + 1];
        assert!(matches!(
            ApiErrorBody::from_json_bytes(&garbage),
            Err(ApiErrorBodyParseError::TooLarge { .. })
        ));
        // JSON rác trong trần báo Json.
        assert!(matches!(
            ApiErrorBody::from_json_bytes(b"not json"),
            Err(ApiErrorBodyParseError::Json(_))
        ));
    }

    #[test]
    fn g4_unknown_code_cannot_append_to_existing_response() {
        for retryable in [false, true] {
            let json = body_json("future.unknown_code", "future", retryable);
            let parsed = ApiErrorBody::from_json_bytes(json.as_bytes()).unwrap();
            let mut writer = b"prefix".to_vec();
            let err = serde_json::to_writer(&mut writer, &parsed).unwrap_err();
            assert_eq!(err.to_string(), UNKNOWN_CODE_SERIALIZE_ERROR);
            assert_eq!(writer, b"prefix");
            assert_eq!(parsed.error().code(), "future.unknown_code");
            assert!(!parsed.error().retryable());
            assert_eq!(
                crate::transport::ErrorTransport::for_error(parsed.error()),
                None
            );
            let known = ApiError::from_public_code(SERVICE_UNAVAILABLE)
                .unwrap()
                .into_body();
            serde_json::to_writer(&mut writer, &known).unwrap();
            assert_eq!(&writer[6..], serde_json::to_vec(&known).unwrap());
        }
    }

    #[test]
    fn unknown_code_parses_opaque_not_retryable_and_cannot_be_reissued() {
        let json = body_json("future.unknown_code", "from a newer server", true);
        let parsed = ApiErrorBody::from_json_bytes(json.as_bytes()).unwrap();
        assert_eq!(parsed.error().code(), "future.unknown_code");
        assert_eq!(parsed.error().message(), "from a newer server");
        // Trên dây ghi true nhưng mã lạ không bao giờ retryable.
        assert!(!parsed.error().retryable());
        // Không tái phát hành như lỗi server được.
        assert!(serde_json::to_string(&parsed).is_err());
        assert!(serde_json::to_string(parsed.error()).is_err());
        assert!(ApiError::from_public_code("future.unknown_code").is_none());
    }

    #[test]
    fn known_code_is_normalized_from_registry_not_the_wire() {
        // Message/retryable giả trên dây bị thay bằng giá trị registry.
        let json = body_json(LEASE_NOT_AVAILABLE, "spoofed detail", true);
        let parsed = ApiErrorBody::from_json_bytes(json.as_bytes()).unwrap();
        assert_eq!(parsed.error().message(), "The lease is not available.");
        assert!(!parsed.error().retryable());
        // Ngược lại: service.unavailable trên dây ghi false vẫn retryable.
        let json = body_json(SERVICE_UNAVAILABLE, "spoofed", false);
        let parsed = ApiErrorBody::from_json_bytes(json.as_bytes()).unwrap();
        assert!(parsed.error().retryable());
        assert_eq!(
            parsed.error().message(),
            "The service is temporarily unavailable."
        );
    }

    #[test]
    fn unknown_fields_are_ignored_at_every_level() {
        let json = r#"{
            "trace_id": "fake-trace",
            "error": {
                "code": "lease.not_available",
                "message": "x",
                "retryable": false,
                "detail": {"nested": [1, 2, 3]}
            },
            "version": "v99"
        }"#;
        let parsed = ApiErrorBody::from_json_bytes(json.as_bytes()).unwrap();
        assert_eq!(parsed.error().code(), LEASE_NOT_AVAILABLE);

        let health: HealthResponse = serde_json::from_str(
            r#"{"status":"ok","service":"app","version":"0.1.0","uptime_s":42}"#,
        )
        .unwrap();
        assert_eq!(health, HealthResponse::ok("app", "0.1.0"));
    }

    #[test]
    fn missing_duplicate_and_wrong_type_fields_are_rejected() {
        for json in [
            r#"{}"#,
            r#"{"error":null}"#,
            r#"{"error":{"message":"x","retryable":false}}"#,
            r#"{"error":{"code":"lease.not_available","retryable":false}}"#,
            r#"{"error":{"code":"lease.not_available","message":"x"}}"#,
            r#"{"error":{"code":1,"message":"x","retryable":false}}"#,
            r#"{"error":{"code":"lease.not_available","message":"x","retryable":"no"}}"#,
            r#"{"error":{"code":"lease.not_available","code":"lease.not_available","message":"x","retryable":false}}"#,
            r#"{"error":{"code":"lease.not_available","message":"x","retryable":false},"error":{"code":"lease.not_available","message":"x","retryable":false}}"#,
        ] {
            assert!(
                ApiErrorBody::from_json_bytes(json.as_bytes()).is_err(),
                "{json}"
            );
        }
        for json in [
            r#"{"service":"app","version":"0.1.0"}"#,
            r#"{"status":"ok","version":"0.1.0"}"#,
            r#"{"status":"ok","service":"app"}"#,
            r#"{"status":1,"service":"app","version":"0.1.0"}"#,
            r#"{"status":"ok","status":"ok","service":"app","version":"0.1.0"}"#,
        ] {
            assert!(
                serde_json::from_str::<HealthResponse>(json).is_err(),
                "{json}"
            );
        }
    }

    #[test]
    fn health_golden_and_getters() {
        let health = HealthResponse::ok("app", "0.1.0");
        assert_eq!(health.status(), "ok");
        assert_eq!(health.service(), "app");
        assert_eq!(health.version(), "0.1.0");
        assert_eq!(
            serde_json::to_string(&health).unwrap(),
            r#"{"status":"ok","service":"app","version":"0.1.0"}"#
        );
        // Status là chuỗi có trần, không phải enum đóng.
        let degraded: HealthResponse =
            serde_json::from_str(r#"{"status":"degraded","service":"app","version":"0.1.0"}"#)
                .unwrap();
        assert_eq!(degraded.status(), "degraded");
    }

    #[test]
    fn health_field_limits_are_enforced_on_deserialize() {
        let long = "s".repeat(MAX_HEALTH_FIELD_LEN + 1);
        for json in [
            format!(r#"{{"status":"{long}","service":"app","version":"0.1.0"}}"#),
            format!(r#"{{"status":"ok","service":"{long}","version":"0.1.0"}}"#),
            format!(r#"{{"status":"ok","service":"app","version":"{long}"}}"#),
            r#"{"status":"","service":"app","version":"0.1.0"}"#.to_owned(),
            r#"{"status":"ok","service":"","version":"0.1.0"}"#.to_owned(),
            "{\"status\":\"ok\",\"service\":\"ap\\np\",\"version\":\"0.1.0\"}".to_owned(),
        ] {
            assert!(
                serde_json::from_str::<HealthResponse>(&json).is_err(),
                "{json}"
            );
        }
        let max = "s".repeat(MAX_HEALTH_FIELD_LEN);
        let json = format!(r#"{{"status":"{max}","service":"{max}","version":"{max}"}}"#);
        assert!(serde_json::from_str::<HealthResponse>(&json).is_ok());
    }

    #[test]
    #[should_panic(expected = "health service name")]
    fn health_ok_panics_on_overlong_static_service() {
        let _ = HealthResponse::ok(
            "service-name-that-is-far-longer-than-sixty-four-bytes-in-total-length",
            "0.1.0",
        );
    }

    // --- Security Bug Hunter PoC (dữ liệu giả) ---

    #[test]
    fn security_poc_bidi_zero_width_and_separators_rejected() {
        // Ký tự format/bidi/zero-width/separator không phải Cc nên
        // char::is_control bỏ sót: chúng đảo chiều hiển thị, giấu nội dung
        // trong log/UI (Trojan Source) dù không có newline.
        for bad in [
            '\u{202e}',  // RIGHT-TO-LEFT OVERRIDE
            '\u{202a}',  // LEFT-TO-RIGHT EMBEDDING
            '\u{2066}',  // LEFT-TO-RIGHT ISOLATE
            '\u{200b}',  // ZERO WIDTH SPACE
            '\u{200f}',  // RIGHT-TO-LEFT MARK
            '\u{2060}',  // WORD JOINER
            '\u{feff}',  // BOM / ZERO WIDTH NO-BREAK SPACE
            '\u{00ad}',  // SOFT HYPHEN
            '\u{2028}',  // LINE SEPARATOR
            '\u{2029}',  // PARAGRAPH SEPARATOR
            '\u{e0041}', // TAG LATIN CAPITAL LETTER A (vô hình)
        ] {
            let json = body_json("future.unknown_code", &format!("fake{bad}text"), false);
            assert!(
                ApiErrorBody::from_json_bytes(json.as_bytes()).is_err(),
                "message chứa U+{:04X} phải bị từ chối",
                bad as u32
            );
            for health in [
                format!(r#"{{"status":"ok{bad}","service":"app","version":"0.1.0"}}"#),
                format!(r#"{{"status":"ok","service":"app{bad}","version":"0.1.0"}}"#),
                format!(r#"{{"status":"ok","service":"app","version":"0.1.0{bad}"}}"#),
            ] {
                assert!(
                    serde_json::from_str::<HealthResponse>(&health).is_err(),
                    "health chứa U+{:04X} phải bị từ chối: {health}",
                    bad as u32
                );
            }
        }
        // Chữ unicode thường (tiếng Việt) vẫn qua được.
        let json = body_json("future.unknown_code", "lỗi giả lập", false);
        assert!(ApiErrorBody::from_json_bytes(json.as_bytes()).is_ok());
    }

    #[test]
    fn security_poc_unknown_code_serialize_writes_nothing_to_writer() {
        // Mã lạ không tái phát hành được — và khi serialize thất bại,
        // writer không được chứa thân dở dang để caller lỡ gửi đi.
        let json = body_json("future.unknown_code", "fake", true);
        let parsed = ApiErrorBody::from_json_bytes(json.as_bytes()).unwrap();
        let mut buf: Vec<u8> = Vec::new();
        assert!(serde_json::to_writer(&mut buf, &parsed).is_err());
        assert!(
            buf.is_empty(),
            "writer chứa thân dở: {:?}",
            String::from_utf8_lossy(&buf)
        );
        let mut buf: Vec<u8> = Vec::new();
        assert!(serde_json::to_writer(&mut buf, parsed.error()).is_err());
        assert!(buf.is_empty());
        assert!(serde_json::to_value(&parsed).is_err());
    }

    #[test]
    fn security_poc_escaped_known_code_normalized_and_escaped_duplicate_rejected() {
        // \u006c = 'l': code thoát unicode vẫn là mã đã biết, phải chuẩn hóa
        // message/retryable theo registry, không tin dây.
        let json =
            r#"{"error":{"code":"\u006cease.not_available","message":"spoofed","retryable":true}}"#;
        let parsed = ApiErrorBody::from_json_bytes(json.as_bytes()).unwrap();
        assert_eq!(parsed.error().code(), LEASE_NOT_AVAILABLE);
        assert_eq!(parsed.error().message(), "The lease is not available.");
        assert!(!parsed.error().retryable());
        // Khóa trùng qua escape (\u0063 = 'c') vẫn là duplicate_field.
        let json = r#"{"error":{"code":"lease.not_available","\u0063ode":"service.unavailable","message":"x","retryable":true}}"#;
        assert!(ApiErrorBody::from_json_bytes(json.as_bytes()).is_err());
        // Homoglyph / hoa thường không thành mã đã biết.
        for code in ["l\u{0435}ase.not_available", "Lease.not_available"] {
            let json = body_json(code, "fake", true);
            assert!(
                ApiErrorBody::from_json_bytes(json.as_bytes()).is_err(),
                "{code}"
            );
        }
    }

    #[test]
    fn security_poc_parse_error_and_debug_do_not_echo_input() {
        let fake_secret = "fake-secret-12345";
        let json = format!(
            r#"{{"error":{{"code":"bad code","message":"{fake_secret}","retryable":false}}}}"#
        );
        let err = ApiErrorBody::from_json_bytes(json.as_bytes()).unwrap_err();
        assert!(!format!("{err}").contains(fake_secret), "{err}");
        assert!(!format!("{err:?}").contains(fake_secret), "{err:?}");
        let json = body_json("future.unknown_code", fake_secret, false);
        let parsed = ApiErrorBody::from_json_bytes(json.as_bytes()).unwrap();
        assert!(!format!("{:?}", parsed).contains(fake_secret));
    }

    #[test]
    fn security_poc_deep_unknown_nesting_and_bad_unicode_rejected_without_crash() {
        // Unknown field lồng sâu trong trần 4096: phải Err (giới hạn đệ quy
        // của serde_json), không stack overflow/abort.
        let depth = 1000;
        let json = format!(
            r#"{{"error":{{"code":"lease.not_available","message":"x","retryable":false}},"pad":{}}}"#,
            "[".repeat(depth) + &"]".repeat(depth)
        );
        assert!(json.len() <= MAX_ERROR_BODY_BYTES);
        // serde_json bỏ qua unknown field bằng vòng lặp (không đệ quy) và
        // thân đã bị cap 4096 trước khi parse, nên lồng sâu trong trần
        // không gây stack overflow; lồng tới mức vượt trần thì TooLarge.
        assert!(ApiErrorBody::from_json_bytes(json.as_bytes()).is_ok());
        let depth = MAX_ERROR_BODY_BYTES;
        let json = format!(
            r#"{{"error":{{"code":"lease.not_available","message":"x","retryable":false}},"pad":{}}}"#,
            "[".repeat(depth) + &"]".repeat(depth)
        );
        assert!(matches!(
            ApiErrorBody::from_json_bytes(json.as_bytes()),
            Err(ApiErrorBodyParseError::TooLarge { .. })
        ));
        // Surrogate lẻ, UTF-8 hỏng, NUL/ESC thoát: Err, không panic.
        let json = r#"{"error":{"code":"future.code","message":"\ud800","retryable":false}}"#;
        assert!(ApiErrorBody::from_json_bytes(json.as_bytes()).is_err());
        assert!(ApiErrorBody::from_json_bytes(b"{\"error\":\xff}").is_err());
        for message in ["a\u{0}b", "a\u{1b}[31mb", "a\u{7f}b"] {
            let json = body_json("future.code", message, false);
            assert!(ApiErrorBody::from_json_bytes(json.as_bytes()).is_err());
        }
        // Biên byte với ký tự đa byte: 128 x 'é' = 256 byte qua, thêm 1 ký tự bị chối.
        let json = body_json("future.code", &"é".repeat(128), false);
        assert!(ApiErrorBody::from_json_bytes(json.as_bytes()).is_ok());
        let json = body_json("future.code", &"é".repeat(129), false);
        assert!(ApiErrorBody::from_json_bytes(json.as_bytes()).is_err());
    }

    #[test]
    fn security_poc_health_body_cap_and_try_ok_without_panic() {
        // Thân health có trần riêng kiểm trước khi parse, như thân lỗi.
        let skeleton = r#"{"status":"ok","service":"app","version":"0.1.0","pad":""}"#;
        let exact = format!(
            r#"{{"status":"ok","service":"app","version":"0.1.0","pad":"{}"}}"#,
            "p".repeat(MAX_HEALTH_BODY_BYTES - skeleton.len())
        );
        assert_eq!(exact.len(), MAX_HEALTH_BODY_BYTES);
        assert!(HealthResponse::from_json_bytes(exact.as_bytes()).is_ok());
        let over = format!("{exact} ");
        assert!(matches!(
            HealthResponse::from_json_bytes(over.as_bytes()),
            Err(ContractBodyParseError::TooLarge { .. })
        ));
        // try_ok không panic với hằng số sai: caller fail-fast lúc khởi động.
        assert!(HealthResponse::try_ok("app", "0.1.0").is_some());
        for (service, version) in [
            ("", "0.1.0"),
            ("app", ""),
            ("app\u{202e}", "0.1.0"),
            ("app", "0.1.0\n"),
        ] {
            assert!(HealthResponse::try_ok(service, version).is_none());
        }
        let long = "s".repeat(MAX_HEALTH_FIELD_LEN + 1);
        // Leak chỉ trong test để có &'static str quá trần.
        let long: &'static str = Box::leak(long.into_boxed_str());
        assert!(HealthResponse::try_ok(long, "0.1.0").is_none());
    }

    // --- QA độc lập (qa_*): biên registry/wire/giới hạn/mã lạ/health/bidi ---

    #[test]
    fn qa_registry_constants_registered_and_all_wire_golden_roundtrip() {
        // Mọi hằng số công khai phải là mã trong registry (không hằng số mồ côi,
        // không mục registry thiếu hằng số) và serialize đúng wire golden.
        let constants: [&str; 37] = [
            AUTH_NOT_AVAILABLE,
            ACCESS_TICKET_NOT_AVAILABLE,
            ACCOUNT_AUDIT_LOG_NOT_AVAILABLE,
            ACCOUNT_CLOSURE_NOT_AVAILABLE,
            ACCOUNT_CREATION_NOT_AVAILABLE,
            ACCOUNT_LOCK_NOT_AVAILABLE,
            CLOUD_CONNECTION_NOT_AVAILABLE,
            DEVICE_DIRECTIVE_NOT_AVAILABLE,
            DEVICE_REGISTRY_NOT_AVAILABLE,
            EMAIL_CHANGE_NOT_AVAILABLE,
            INVITE_INVALID,
            INVITE_JOIN_LIMIT_REACHED,
            LEASE_NOT_AVAILABLE,
            NOTIFICATION_DELIVERY_NOT_AVAILABLE,
            OPERATION_LEDGER_NOT_AVAILABLE,
            OTP_NOT_AVAILABLE,
            QUOTA_APP_QUOTA_EXCEEDED,
            QUOTA_LEDGER_NOT_AVAILABLE,
            QUOTA_PROVIDER_CAPACITY_EXCEEDED,
            RECOVERY_KEY_NOT_AVAILABLE,
            SENSITIVE_ACTION_NOT_AVAILABLE,
            SPACE_AUDIT_LOG_NOT_AVAILABLE,
            SPACE_CLOUD_MIGRATION_NOT_AVAILABLE,
            SPACE_CONFIGURATION_NOT_AVAILABLE,
            SPACE_CREATION_NOT_AVAILABLE,
            SPACE_ITEM_NOT_AVAILABLE,
            SPACE_LIFECYCLE_NOT_AVAILABLE,
            SPACE_MEMBERSHIP_NOT_AVAILABLE,
            SPACE_OPERATION_LEDGER_NOT_AVAILABLE,
            SPACE_OWNED_LIMIT_REACHED,
            SPACE_UPLOAD_NOT_AVAILABLE,
            VAULT_BACKUP_NOT_AVAILABLE,
            VAULT_TRANSFER_NOT_AVAILABLE,
            REQUEST_INVALID,
            REQUEST_TOO_LARGE,
            REQUEST_UNSUPPORTED_VERSION,
            SERVICE_UNAVAILABLE,
        ];
        let constant_set: BTreeSet<&str> = constants.into_iter().collect();
        let registry_set: BTreeSet<&str> = PUBLIC_ERROR_REGISTRY.iter().map(|e| e.code()).collect();
        assert_eq!(constant_set.len(), 37);
        assert_eq!(constant_set, registry_set);
        // Message registry phân biệt từng mã, ASCII in được, kết thúc bằng dấu chấm.
        let messages: BTreeSet<&str> = PUBLIC_ERROR_REGISTRY.iter().map(|e| e.message()).collect();
        assert_eq!(messages.len(), 37);

        for entry in PUBLIC_ERROR_REGISTRY {
            assert!(entry.message().is_ascii() && entry.message().ends_with('.'));
            let error = ApiError::from_public_code(entry.code()).unwrap();
            let golden = format!(
                r#"{{"error":{{"code":"{}","message":"{}","retryable":{}}}}}"#,
                entry.code(),
                entry.message(),
                entry.retryable()
            );
            assert_eq!(
                serde_json::to_string(&error.clone().into_body()).unwrap(),
                golden,
                "{}",
                entry.code()
            );
            // ApiError đứng một mình cũng đúng thứ tự trường code/message/retryable.
            assert_eq!(
                serde_json::to_string(&error).unwrap(),
                format!(
                    r#"{{"code":"{}","message":"{}","retryable":{}}}"#,
                    entry.code(),
                    entry.message(),
                    entry.retryable()
                )
            );
            // Đọc ngược golden cho đúng object ban đầu (roundtrip không mất mát).
            let parsed = ApiErrorBody::from_json_bytes(golden.as_bytes()).unwrap();
            assert_eq!(parsed.error(), &error);
            assert_eq!(parsed, error.into_body());
        }
    }

    #[test]
    fn qa_every_field_and_body_limit_exact_vs_over() {
        // Code: đúng 64 byte qua (kể cả khi message cũng đúng trần), 65 bị chối.
        let max_code = format!("{}.{}", "a".repeat(31), "b".repeat(32));
        let json = body_json(&max_code, &"m".repeat(MAX_MESSAGE_LEN), true);
        let parsed = ApiErrorBody::from_json_bytes(json.as_bytes()).unwrap();
        assert_eq!(parsed.error().code(), max_code);
        assert_eq!(parsed.error().message().len(), MAX_MESSAGE_LEN);
        assert!(!parsed.error().retryable());
        // Code 64 byte nhưng một phần rỗng / dấu chấm ở biên vẫn sai định dạng.
        for code in [
            format!("{}.", "a".repeat(63)),
            format!(".{}", "b".repeat(63)),
        ] {
            assert_eq!(code.len(), MAX_ERROR_CODE_LEN);
            assert!(
                ApiErrorBody::from_json_bytes(body_json(&code, "x", false).as_bytes()).is_err()
            );
        }
        // Message đa byte đúng/vượt trần tính theo byte, không theo ký tự.
        let json = body_json("future.code", &"ế".repeat(85), false); // 255 byte
        assert!(ApiErrorBody::from_json_bytes(json.as_bytes()).is_ok());
        let json = body_json("future.code", &format!("{}a", "ế".repeat(85)), false); // 256
        assert!(ApiErrorBody::from_json_bytes(json.as_bytes()).is_ok());
        let json = body_json("future.code", &format!("{}ab", "ế".repeat(85)), false); // 257
        assert!(ApiErrorBody::from_json_bytes(json.as_bytes()).is_err());
        // Deserialize trực tiếp (không qua helper) vẫn áp trần trường.
        let json = body_json("future.code", &"m".repeat(MAX_MESSAGE_LEN + 1), false);
        assert!(serde_json::from_str::<ApiErrorBody>(&json).is_err());

        // Health: từng trường đúng 64 byte đa byte qua, 65 byte bị chối.
        let max_field = "é".repeat(32); // 64 byte
        let over_field = format!("{max_field}a"); // 65 byte
        for (status, service, version) in [
            (max_field.as_str(), "app", "0.1.0"),
            ("ok", max_field.as_str(), "0.1.0"),
            ("ok", "app", max_field.as_str()),
        ] {
            let json =
                serde_json::json!({"status": status, "service": service, "version": version})
                    .to_string();
            assert!(
                HealthResponse::from_json_bytes(json.as_bytes()).is_ok(),
                "{json}"
            );
        }
        for (status, service, version) in [
            (over_field.as_str(), "app", "0.1.0"),
            ("ok", over_field.as_str(), "0.1.0"),
            ("ok", "app", over_field.as_str()),
        ] {
            let json =
                serde_json::json!({"status": status, "service": service, "version": version})
                    .to_string();
            assert!(
                HealthResponse::from_json_bytes(json.as_bytes()).is_err(),
                "{json}"
            );
        }

        // Thân đúng trần nhưng JSON rác -> Json (không phải TooLarge), cả hai helper.
        let garbage = vec![b'x'; MAX_ERROR_BODY_BYTES];
        assert!(matches!(
            ApiErrorBody::from_json_bytes(&garbage),
            Err(ApiErrorBodyParseError::Json(_))
        ));
        let garbage = vec![b'x'; MAX_HEALTH_BODY_BYTES];
        assert!(matches!(
            HealthResponse::from_json_bytes(&garbage),
            Err(ContractBodyParseError::Json(_))
        ));
        // Rỗng / chỉ khoảng trắng / BOM / dữ liệu thừa sau JSON -> Json.
        for body in [
            &b""[..],
            b"  \n\t ",
            b"\xef\xbb\xbf{}",
            br#"{"error":{"code":"lease.not_available","message":"x","retryable":false}} trailing"#,
            br#"{"error":{"code":"lease.not_available","message":"x","retryable":false}}{}"#,
        ] {
            assert!(
                matches!(
                    ApiErrorBody::from_json_bytes(body),
                    Err(ApiErrorBodyParseError::Json(_))
                ),
                "{body:?}"
            );
        }
        // Khoảng trắng bao quanh trong trần vẫn hợp lệ.
        let padded = format!("  {}  ", body_json(LEASE_NOT_AVAILABLE, "x", false));
        assert!(ApiErrorBody::from_json_bytes(padded.as_bytes()).is_ok());
    }

    #[test]
    fn qa_unknown_code_unknown_field_and_wrong_shape_matrix() {
        // Trường lạ mọi kiểu JSON ở cả hai cấp thân lỗi và trong health.
        let json = r#"{"a":null,"b":true,"c":1.5,"d":"s","e":[1,{"x":2}],"f":{"y":[]},
            "error":{"code":"future.code","message":"m","retryable":true,
                     "error":{"code":"lease.not_available"},"version":"v9","z":null}}"#;
        let parsed = ApiErrorBody::from_json_bytes(json.as_bytes()).unwrap();
        assert_eq!(parsed.error().code(), "future.code");
        assert!(!parsed.error().retryable());
        let health = HealthResponse::from_json_bytes(
            br#"{"status":"ok","service":"app","version":"1","a":null,"b":[true],"c":{"d":1}}"#,
        )
        .unwrap();
        assert_eq!(health, HealthResponse::ok("app", "1"));

        // Khóa sai hoa/thường là trường lạ -> thiếu trường bắt buộc -> bị chối.
        for json in [
            r#"{"Error":{"code":"lease.not_available","message":"x","retryable":false}}"#,
            r#"{"error":{"Code":"lease.not_available","message":"x","retryable":false}}"#,
            r#"{"error":{"code":"lease.not_available","Message":"x","retryable":false}}"#,
            r#"{"error":{"code":"lease.not_available","message":"x","Retryable":false}}"#,
        ] {
            assert!(
                ApiErrorBody::from_json_bytes(json.as_bytes()).is_err(),
                "{json}"
            );
        }
        for json in [
            r#"{"Status":"ok","service":"app","version":"1"}"#,
            r#"{"status":"ok","Service":"app","version":"1"}"#,
            r#"{"status":"ok","service":"app","Version":"1"}"#,
        ] {
            assert!(
                HealthResponse::from_json_bytes(json.as_bytes()).is_err(),
                "{json}"
            );
        }

        // Thân không phải object / error không phải object / sai kiểu từng trường.
        for json in [
            "null",
            "true",
            "42",
            r#""error""#,
            "[]",
            r#"[{"error":{}}]"#,
            r#"{"error":[]}"#,
            r#"{"error":"lease.not_available"}"#,
            r#"{"error":{"code":null,"message":"x","retryable":false}}"#,
            r#"{"error":{"code":["lease.not_available"],"message":"x","retryable":false}}"#,
            r#"{"error":{"code":"lease.not_available","message":null,"retryable":false}}"#,
            r#"{"error":{"code":"lease.not_available","message":42,"retryable":false}}"#,
            r#"{"error":{"code":"lease.not_available","message":"x","retryable":1}}"#,
            r#"{"error":{"code":"lease.not_available","message":"x","retryable":0}}"#,
            r#"{"error":{"code":"lease.not_available","message":"x","retryable":null}}"#,
            // Trùng trường kể cả khi có trường lạ xen giữa.
            r#"{"error":{"code":"lease.not_available","pad":1,"code":"service.unavailable","message":"x","retryable":false}}"#,
            r#"{"pad":1,"error":{"code":"lease.not_available","message":"x","retryable":false},"pad2":2,"error":{"code":"lease.not_available","message":"x","retryable":false}}"#,
        ] {
            assert!(
                ApiErrorBody::from_json_bytes(json.as_bytes()).is_err(),
                "{json}"
            );
        }
        for json in [
            "null",
            "[]",
            r#"{"status":null,"service":"app","version":"1"}"#,
            r#"{"status":"ok","service":42,"version":"1"}"#,
            r#"{"status":"ok","service":"app","version":["1"]}"#,
            r#"{"status":"ok","service":"app","service":"app","version":"1"}"#,
            r#"{"status":"ok","service":"app","version":"1","version":"2"}"#,
            // Khóa trùng qua escape ở cấp health (\u0073 = 's').
            r#"{"status":"ok","\u0073tatus":"ok","service":"app","version":"1"}"#,
        ] {
            assert!(
                HealthResponse::from_json_bytes(json.as_bytes()).is_err(),
                "{json}"
            );
        }

        // Mã đã biết vẫn phải qua kiểm tra message trên dây trước khi chuẩn hóa.
        for message in ["", "a\u{202e}b", "a\nb"] {
            let json = body_json(LEASE_NOT_AVAILABLE, message, false);
            assert!(ApiErrorBody::from_json_bytes(json.as_bytes()).is_err());
        }
        let json = body_json(LEASE_NOT_AVAILABLE, &"m".repeat(MAX_MESSAGE_LEN + 1), false);
        assert!(ApiErrorBody::from_json_bytes(json.as_bytes()).is_err());
    }

    #[test]
    fn qa_all_format_cf_and_control_chars_rejected_everywhere() {
        // Toàn bộ category Cf (Unicode 16, 170 ký tự): kiểm mọi biên range.
        // Thiếu một range là ký tự format vô hình lọt vào message/health.
        let cf_boundaries = [
            '\u{00ad}',
            '\u{0600}',
            '\u{0605}',
            '\u{061c}',
            '\u{06dd}',
            '\u{070f}',
            '\u{0890}',
            '\u{0891}',
            '\u{08e2}',
            '\u{180e}',
            '\u{200b}',
            '\u{200f}',
            '\u{202a}',
            '\u{202e}',
            '\u{2060}',
            '\u{2064}',
            '\u{2066}',
            '\u{206f}',
            '\u{feff}',
            '\u{fff9}',
            '\u{fffb}',
            '\u{110bd}',
            '\u{110cd}',
            '\u{13430}',
            '\u{1343f}',
            '\u{1bca0}',
            '\u{1bca3}',
            '\u{1d173}',
            '\u{1d17a}',
            '\u{e0001}',
            '\u{e0020}',
            '\u{e007f}',
            // Zl/Zp và Cc biên (C0, DEL, C1).
            '\u{2028}',
            '\u{2029}',
            '\u{0000}',
            '\u{001f}',
            '\u{007f}',
            '\u{0080}',
            '\u{009f}',
        ];
        for bad in cf_boundaries {
            assert!(
                is_unsafe_text_char(bad),
                "U+{:04X} phải bị coi là unsafe",
                bad as u32
            );
            let json = body_json("future.code", &format!("a{bad}b"), false);
            assert!(
                ApiErrorBody::from_json_bytes(json.as_bytes()).is_err(),
                "message U+{:04X}",
                bad as u32
            );
            for health in [
                format!(r#"{{"status":"o{bad}k","service":"app","version":"1"}}"#),
                format!(r#"{{"status":"ok","service":"a{bad}pp","version":"1"}}"#),
                format!(r#"{{"status":"ok","service":"app","version":"1{bad}"}}"#),
            ] {
                assert!(
                    HealthResponse::from_json_bytes(health.as_bytes()).is_err(),
                    "health U+{:04X}: {health}",
                    bad as u32
                );
            }
            // try_ok cũng từ chối ở cả service lẫn version (không panic).
            let leaked: &'static str = Box::leak(format!("app{bad}").into_boxed_str());
            assert!(
                HealthResponse::try_ok(leaked, "1").is_none(),
                "U+{:04X}",
                bad as u32
            );
            assert!(
                HealthResponse::try_ok("app", leaked).is_none(),
                "U+{:04X}",
                bad as u32
            );
        }
        // Văn bản hợp lệ không bị chối oan: tiếng Việt, chữ Ả Rập/Do Thái
        // (RTL tự nhiên, không ký tự điều khiển), dấu kết hợp, emoji đơn.
        for message in [
            "lỗi giả lập",
            "خطأ تجريبي",
            "שגיאה לדוגמה",
            "cafe\u{0301}",
            "fake ☕",
        ] {
            let json = body_json("future.code", message, false);
            assert!(
                ApiErrorBody::from_json_bytes(json.as_bytes()).is_ok(),
                "{message}"
            );
        }
    }

    #[test]
    fn qa_health_try_ok_from_json_bytes_and_reserialize_boundaries() {
        // try_ok đúng trần 64 byte (ASCII và đa byte) ở cả hai trường.
        let max_ascii: &'static str = Box::leak("s".repeat(MAX_HEALTH_FIELD_LEN).into_boxed_str());
        let max_multi: &'static str = Box::leak("é".repeat(32).into_boxed_str());
        let over_multi: &'static str = Box::leak(format!("{}a", "é".repeat(32)).into_boxed_str());
        let health = HealthResponse::try_ok(max_ascii, max_multi).unwrap();
        assert_eq!(health.status(), "ok");
        assert_eq!(health.service().len(), MAX_HEALTH_FIELD_LEN);
        assert_eq!(health.version().len(), MAX_HEALTH_FIELD_LEN);
        assert!(HealthResponse::try_ok(over_multi, "1").is_none());
        assert!(HealthResponse::try_ok("app", over_multi).is_none());
        assert!(HealthResponse::try_ok(" ", "1").is_some()); // khoảng trắng thường hợp lệ

        // from_json_bytes: dữ liệu thừa, JSON rác trong trần, thân rỗng.
        for body in [
            &b""[..],
            br#"{"status":"ok","service":"app","version":"1"} x"#,
            br#"{"status":"ok","service":"app","version":"1"}{}"#,
            b"not json",
        ] {
            assert!(
                matches!(
                    HealthResponse::from_json_bytes(body),
                    Err(ContractBodyParseError::Json(_))
                ),
                "{body:?}"
            );
        }
        // Status lạ (tương lai) đọc được và serialize lại đúng golden.
        let parsed = HealthResponse::from_json_bytes(
            br#"{"status":"degraded","service":"relay","version":"2.0","extra":1}"#,
        )
        .unwrap();
        assert_eq!(
            serde_json::to_string(&parsed).unwrap(),
            r#"{"status":"degraded","service":"relay","version":"2.0"}"#
        );
        // Thứ tự trường trên dây không quan trọng khi đọc.
        let parsed = HealthResponse::from_json_bytes(
            br#"{"version":"2.0","service":"relay","status":"ok"}"#,
        )
        .unwrap();
        assert_eq!(parsed, HealthResponse::ok("relay", "2.0"));
        // Deserialize trực tiếp vẫn áp trần trường health.
        let long = "s".repeat(MAX_HEALTH_FIELD_LEN + 1);
        let json = format!(r#"{{"status":"ok","service":"{long}","version":"1"}}"#);
        assert!(serde_json::from_str::<HealthResponse>(&json).is_err());
    }

    #[test]
    #[should_panic(expected = "health service name")]
    fn qa_health_ok_panics_on_invalid_static_version() {
        let _ = HealthResponse::ok("app", "1.0\u{202e}");
    }

    #[test]
    fn qa_serialize_writer_exact_bytes_and_unknown_writes_nothing() {
        // Writer nhận đúng golden byte cho thân lỗi, ApiError và health.
        let body = ApiError::from_public_code(SERVICE_UNAVAILABLE)
            .unwrap()
            .into_body();
        let mut buf: Vec<u8> = Vec::new();
        serde_json::to_writer(&mut buf, &body).unwrap();
        assert_eq!(
            buf,
            br#"{"error":{"code":"service.unavailable","message":"The service is temporarily unavailable.","retryable":true}}"#
        );
        let mut buf: Vec<u8> = Vec::new();
        serde_json::to_writer(&mut buf, &HealthResponse::ok("app", "0.1.0")).unwrap();
        assert_eq!(buf, br#"{"status":"ok","service":"app","version":"0.1.0"}"#);

        // Mã đã biết nhưng message/retryable trên dây bị giả: serialize lại
        // ra bản chuẩn registry, không ra giá trị giả.
        let spoofed = ApiErrorBody::from_json_bytes(
            body_json(LEASE_NOT_AVAILABLE, "fake-secret-detail", true).as_bytes(),
        )
        .unwrap();
        let mut buf: Vec<u8> = Vec::new();
        serde_json::to_writer(&mut buf, &spoofed).unwrap();
        assert_eq!(
            buf,
            br#"{"error":{"code":"lease.not_available","message":"The lease is not available.","retryable":false}}"#
        );

        // Mã lạ: mọi đường serialize đều Err, writer rỗng, lỗi không echo
        // code/message nhận từ dây.
        let unknown = ApiErrorBody::from_json_bytes(
            body_json("future.secret_code", "fake-secret-detail", true).as_bytes(),
        )
        .unwrap();
        for attempt in [
            serde_json::to_string(&unknown).map(|_| ()),
            serde_json::to_string_pretty(&unknown).map(|_| ()),
            serde_json::to_value(&unknown).map(|_| ()),
            serde_json::to_string(unknown.error()).map(|_| ()),
        ] {
            let err = attempt.unwrap_err();
            assert!(!err.to_string().contains("secret"), "{err}");
        }
        let mut buf: Vec<u8> = Vec::new();
        assert!(serde_json::to_writer(&mut buf, &unknown).is_err());
        assert!(buf.is_empty());
        let mut buf: Vec<u8> = Vec::new();
        assert!(serde_json::to_writer_pretty(&mut buf, &unknown).is_err());
        assert!(buf.is_empty());
    }

    #[test]
    fn qa_parse_error_display_source_and_fields() {
        use std::error::Error as _;

        let err = ApiErrorBody::from_json_bytes(&vec![b'x'; MAX_ERROR_BODY_BYTES + 7]).unwrap_err();
        assert_eq!(
            err.to_string(),
            format!(
                "body of {} bytes exceeds the {MAX_ERROR_BODY_BYTES}-byte limit",
                MAX_ERROR_BODY_BYTES + 7
            )
        );
        assert!(err.source().is_none());

        let err = HealthResponse::from_json_bytes(b"not json").unwrap_err();
        assert!(err.to_string().starts_with("invalid body JSON: "), "{err}");
        assert!(err.source().is_some());

        match HealthResponse::from_json_bytes(&vec![b'x'; MAX_HEALTH_BODY_BYTES + 1]) {
            Err(ContractBodyParseError::TooLarge { len, max }) => {
                assert_eq!(len, MAX_HEALTH_BODY_BYTES + 1);
                assert_eq!(max, MAX_HEALTH_BODY_BYTES);
            }
            other => panic!("expected TooLarge, got {other:?}"),
        }
    }

    #[test]
    fn debug_redacts_message() {
        let json = body_json("future.unknown_code", "do-not-log-me", false);
        let parsed = ApiErrorBody::from_json_bytes(json.as_bytes()).unwrap();
        let debug = format!("{:?}", parsed.error());
        assert!(!debug.contains("do-not-log-me"), "{debug}");
        assert!(debug.contains("future.unknown_code"), "{debug}");
    }
}
