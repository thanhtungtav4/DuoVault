//! Logic trạng thái passkey (WebAuthn) của spike S11a: đăng ký credential,
//! xác thực, ceremony một lần, bộ đếm chữ ký (sign counter) chống clone.
//!
//! Quy tắc đã chốt cho lát này:
//! - ceremony 128 bit + challenge 32 byte, TTL 5 phút (đúng mốc hết hạn là
//!   đã hết), mỗi ceremony chỉ dùng một lần và gắn issuer/rp/mục đích duy
//!   nhất/phiên khởi tạo/epoch thu hồi: cấu trúc claims hợp lệ thì ceremony
//!   bị đốt **trước** verifier/entropy/đồng hồ dù thành/bại, finish phải
//!   cùng phiên khởi tạo; claims malformed không tiêu thụ ceremony, không
//!   gọi verifier;
//! - đăng ký đầu tiên chỉ bằng token tạo tài khoản một lần tầng trên cấp
//!   (gắn tài khoản + hết hạn cứng kiểm tại commit + epoch thu hồi tài khoản
//!   tại lúc cấp, chỉ lưu thẻ; thu hồi tài khoản huỷ token chưa dùng và cắt
//!   token epoch cũ ở begin/commit; từng có credential — kể cả qua instance
//!   khác cùng registry — thì không mở lại, khôi phục chờ PO); thêm
//!   credential chỉ bằng bằng chứng mục đích
//!   `CredentialEnrollment` còn tươi đúng issuer/rp/epoch. Xác thực thành
//!   công trả [`PasskeyAuthentication`] (theo giá trị `move`, không `Clone`,
//!   mang issuer/rp/mục đích/phiên khởi tạo/epoch, không tự cấp token/phiên);
//! - thu hồi tăng epoch trong [`RevocationRegistry`] dùng chung với dịch vụ
//!   thiết bị (mô phỏng một giao dịch CSDL) và đốt ceremony đang chờ, cắt
//!   mọi bằng chứng epoch cũ ở cả hai service;
//! - credential ID + khoá công khai (canonical giả định) duy nhất toàn cục,
//!   trần credential/tài khoản là hằng spike, tài khoản lấy từ bản ghi;
//!   usernameless chỉ discoverable; thuật toán chỉ ES256; BE bất biến, BS
//!   chỉ khi BE;
//! - `user_verified = true` là điều kiện bắt buộc để cấp bằng chứng (giả
//!   định chờ PO chốt — xem README);
//! - mọi `finish_*` có cấu trúc hợp lệ gọi verifier đúng một lần, kể cả khi
//!   ceremony/credential không tồn tại, đã thu hồi hay không khớp, để số lần
//!   gọi verifier không thành oracle phân biệt trạng thái.
//!
//! Giới hạn: crate không tự cài đặt mật mã (security-rules §1) và không phân
//! tích CBOR/attestation thật. [`PasskeyVerifier`] (sản phẩm: thư viện
//! WebAuthn/P-256 đã duyệt ở ADR-0006, kiểm attestation + chữ ký trên
//! authenticatorData/clientDataJSON gốc), [`RandomSource`] và [`Clock`] đều
//! do lớp gọi tiêm vào; claims ở đây là dữ liệu đã phân tích mà lớp gọi
//! trình ra — sản phẩm phải phân tích từ byte gốc và không tin claims do
//! client tự khai. Fake trong test không phải mật mã. Rate limit, lưu trữ
//! CSDL nguyên tử, dọn store và ánh xạ lỗi ra API chưa nằm trong lát này —
//! xem `spikes/s11/README.md` (kèm cổng chặn production).

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::{Arc, Mutex};

use thiserror::Error;

use crate::otp::{AccountId, Clock, EntropyUnavailable, RandomSource, Tag, Tagger};

/// Tuổi thọ ceremony (đăng ký/xác thực/ghi danh thiết bị): 5 phút.
pub const CEREMONY_TTL_SECONDS: i64 = 5 * 60;
/// Độ dài challenge của ceremony, byte.
pub const CHALLENGE_BYTES: usize = 32;
/// Độ dài tối đa credential ID, byte (tối thiểu 1).
pub const MAX_CREDENTIAL_ID_BYTES: usize = 1024;
/// Độ dài tối đa khoá công khai credential/thiết bị, byte (tối thiểu 1).
pub const MAX_PUBLIC_KEY_BYTES: usize = 1024;
/// Độ dài tối đa chữ ký/attestation trình ra, byte (tối thiểu 1).
pub const MAX_SIGNATURE_BYTES: usize = 512;
/// Trần credential cho một tài khoản (hằng spike, gồm bản đã thu hồi để
/// chống farming tombstone; thông số production do Lead/PO chốt).
pub const MAX_CREDENTIALS_PER_ACCOUNT: usize = 16;
/// TTL tối thiểu của token tạo tài khoản một lần, giây.
pub const MIN_INITIAL_TOKEN_TTL_SECONDS: i64 = 60;
/// TTL tối đa của token tạo tài khoản một lần, giây.
pub const MAX_INITIAL_TOKEN_TTL_SECONDS: i64 = 3600;
/// Domain thẻ token tạo tài khoản một lần.
pub const INITIAL_REGISTRATION_TOKEN_DOMAIN: &[u8] =
    b"duovault-spike-s11/initial-registration-token/v1";

const ID_BYTES: usize = 16;
/// Trần số lần rút lại khi nguồn ngẫu nhiên trả toàn 0/trùng, để nguồn hỏng
/// không làm vòng lặp vô hạn (fail-closed sau trần này).
const MAX_DRAWS: usize = 64;
/// Trần độ dài chuỗi rp_id trong claims; dài hơn coi là malformed cấu trúc.
const MAX_RP_ID_BYTES: usize = 253;
/// Trần độ dài chuỗi origin trong claims; dài hơn coi là malformed cấu trúc.
const MAX_ORIGIN_BYTES: usize = 2048;
/// Khoá công khai giả cho lần gọi verifier trên nhánh không có bản ghi thật,
/// độ dài như điểm P-256 không nén để lượng việc tương đương nhánh thật.
const DUMMY_PUBLIC_KEY: [u8; 65] = [0x04; 65];
const DUMMY_CHALLENGE: [u8; CHALLENGE_BYTES] = [0xa5; CHALLENGE_BYTES];

/// Loại ceremony. Ceremony chỉ dùng được cho đúng loại của nó; trình nhầm
/// loại bị từ chối và vẫn bị đốt (cấu trúc claims hợp lệ).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CeremonyKind {
    /// Đăng ký credential passkey mới.
    Registration,
    /// Xác thực bằng credential đã đăng ký.
    Authentication,
    /// Ghi danh khoá thiết bị (proof-of-possession, xem module `device`).
    DeviceEnrollment,
}

/// Thuật toán COSE của credential/khoá thiết bị. Allowlist của spike chỉ có
/// ES256; các biến thể khác tồn tại để claims trình ra bị từ chối tường minh
/// thay vì âm thầm chấp nhận.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CoseAlgorithm {
    /// ES256 (ECDSA P-256 + SHA-256), COSE id -7. Thuật toán duy nhất được phép.
    Es256,
    /// EdDSA, COSE id -8. Không nằm trong allowlist.
    EdDsa,
    /// RS256, COSE id -257. Không nằm trong allowlist.
    Rs256,
    /// COSE id khác chưa biết. Không nằm trong allowlist.
    Other(i32),
}

impl CoseAlgorithm {
    /// Ánh xạ COSE algorithm id sang biến thể.
    #[must_use]
    pub const fn from_cose_id(id: i32) -> Self {
        match id {
            -7 => Self::Es256,
            -8 => Self::EdDsa,
            -257 => Self::Rs256,
            other => Self::Other(other),
        }
    }

    /// COSE algorithm id của biến thể.
    #[must_use]
    pub const fn cose_id(self) -> i32 {
        match self {
            Self::Es256 => -7,
            Self::EdDsa => -8,
            Self::Rs256 => -257,
            Self::Other(id) => id,
        }
    }

    /// Chỉ ES256 nằm trong allowlist của spike.
    #[must_use]
    pub const fn is_allowed(self) -> bool {
        matches!(self, Self::Es256)
    }
}

/// Giá trị `type` trong clientDataJSON mà claims trình ra.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ClientDataType {
    /// `webauthn.create` — ceremony đăng ký.
    Create,
    /// `webauthn.get` — ceremony xác thực.
    Get,
}

/// Mục đích duy nhất của một bằng chứng passkey, khai tại lúc begin
/// ceremony xác thực. Bằng chứng chỉ tiêu thụ được cho đúng mục đích này:
/// bằng chứng đăng nhập (`SessionIssue`) không tự trồng credential hay ghi
/// danh thiết bị được.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProofPurpose {
    /// Cấp phiên gắn thiết bị.
    SessionIssue,
    /// Đăng ký thêm credential (step-up).
    CredentialEnrollment,
    /// Ghi danh khoá thiết bị.
    DeviceEnrollment,
}

/// `service_id`/`issuer_id` hợp lệ chặt: `[a-z0-9._-]{1,64}`, bắt đầu/kết
/// thúc bằng chữ-số, không hai dấu phân cách liên tiếp. Không chuẩn hoá.
pub(crate) fn is_valid_service_id(service_id: &str) -> bool {
    let bytes = service_id.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    let alnum = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    alnum(bytes[0])
        && alnum(bytes[bytes.len() - 1])
        && bytes
            .iter()
            .all(|byte| alnum(*byte) || matches!(byte, b'.' | b'_' | b'-'))
        && !bytes
            .windows(2)
            .any(|pair| !alnum(pair[0]) && !alnum(pair[1]))
}

/// Dạng byte canonical giả định của khoá công khai cho kiểm trùng ở lát
/// logic thuần: bỏ byte 0 ở hai đầu (biến thể encoding thêm padding).
/// Parse P-256 thật (nén/không nén/SPKI/COSE, điểm trên đường cong) là
/// cổng chặn production — xem README.
pub(crate) fn canonical_public_key(public_key: &[u8]) -> &[u8] {
    let start = public_key
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(public_key.len());
    let end = public_key
        .iter()
        .rposition(|byte| *byte != 0)
        .map_or(start, |index| index + 1);
    &public_key[start..end]
}

#[derive(Default)]
struct RevocationRegistryInner {
    issuer_id: Option<String>,
    rp_id: Option<String>,
    account_epochs: HashMap<AccountId, u64>,
    credentials: HashMap<Vec<u8>, RegistryCredential>,
    version: u64,
}

#[derive(Clone)]
struct RegistryCredential {
    account_id: AccountId,
    /// Khoá công khai dạng canonical giả định, để duy nhất toàn cục xuyên
    /// instance cùng registry (parse P-256 thật là cổng production).
    canonical_public_key: Vec<u8>,
    epoch: u64,
    revoked: bool,
}

/// Registry thu hồi dùng chung giữa [`PasskeyService`] (nguồn sự thật
/// credential/ever-registered xuyên instance cùng issuer/rp) và dịch vụ
/// thiết bị tiêu thụ bằng chứng. Trong spike đây là
/// handle bộ nhớ dùng chung (`Arc<Mutex<_>>`) mô phỏng **một giao dịch
/// CSDL** ở production: thu hồi credential/tài khoản tăng epoch và cắt
/// ngay mọi bằng chứng/ceremony/phiên mang epoch cũ ở cả hai service.
/// Handle này là nội bộ phía server, không bao giờ đưa cho client; wiring
/// sai registry là lỗi cấu hình phía server, không phải đầu vào client.
#[derive(Clone, Default)]
pub struct RevocationRegistry {
    inner: Arc<Mutex<RevocationRegistryInner>>,
}

impl RevocationRegistry {
    /// Registry trống, chưa gắn issuer/rp; service passkey đầu tiên dựng
    /// với registry này sẽ gắn nó.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Phiên bản registry, tăng mỗi lần đăng ký/thu hồi.
    #[must_use]
    pub fn version(&self) -> u64 {
        self.lock().version
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, RevocationRegistryInner> {
        // Poison chỉ xảy ra khi một thread panic giữa lúc giữ khoá; trạng
        // thái vẫn là HashMap nhất quán nên tiếp tục dùng thay vì panic dây
        // chuyền (fail-closed ở các kiểm tra epoch phía trên).
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) fn bind(&self, issuer_id: &str, rp_id: &str) -> bool {
        let mut inner = self.lock();
        match (&inner.issuer_id, &inner.rp_id) {
            (None, None) => {
                inner.issuer_id = Some(issuer_id.to_string());
                inner.rp_id = Some(rp_id.to_string());
                true
            }
            (Some(issuer), Some(rp)) => issuer == issuer_id && rp == rp_id,
            _ => false,
        }
    }

    /// Ghi credential mới vào registry; trả `false` (fail-closed, không ghi
    /// đè, không reset epoch/trạng thái thu hồi) khi credential ID hoặc
    /// khoá công khai canonical đã tồn tại — kể cả đã thu hồi hay do
    /// instance passkey khác cùng registry đăng ký. Credential ID/khoá đã
    /// dùng không bao giờ sống lại qua registry.
    pub(crate) fn register_credential(
        &self,
        account_id: &AccountId,
        credential_id: &[u8],
        canonical_public_key: &[u8],
    ) -> bool {
        let mut inner = self.lock();
        if inner.credentials.contains_key(credential_id)
            || inner
                .credentials
                .values()
                .any(|record| record.canonical_public_key == canonical_public_key)
        {
            return false;
        }
        inner.credentials.insert(
            credential_id.to_vec(),
            RegistryCredential {
                account_id: account_id.clone(),
                canonical_public_key: canonical_public_key.to_vec(),
                epoch: 0,
                revoked: false,
            },
        );
        inner.version = inner.version.saturating_add(1);
        true
    }

    /// Khoá công khai canonical đã có trong registry dùng chung hay chưa
    /// (kể cả credential đã thu hồi, kể cả của tài khoản/instance khác).
    pub(crate) fn public_key_registered(&self, canonical_public_key: &[u8]) -> bool {
        self.lock()
            .credentials
            .values()
            .any(|record| record.canonical_public_key == canonical_public_key)
    }

    /// Số credential của tài khoản trong registry dùng chung (gồm đã thu
    /// hồi, xuyên instance), cho trần credential/tài khoản.
    pub(crate) fn account_credential_count(&self, account_id: &AccountId) -> usize {
        self.lock()
            .credentials
            .values()
            .filter(|record| record.account_id == *account_id)
            .count()
    }

    /// Tài khoản từng có credential trong registry dùng chung hay chưa (kể
    /// cả đã thu hồi, kể cả đăng ký qua instance passkey khác). Đây là
    /// nguồn sự thật cho cổng Initial: store cục bộ trống của một instance
    /// mới không mở lại được đăng ký đầu tiên.
    pub(crate) fn ever_registered_account(&self, account_id: &AccountId) -> bool {
        self.lock()
            .credentials
            .values()
            .any(|record| record.account_id == *account_id)
    }

    /// Credential ID đã có trong registry dùng chung hay chưa (kể cả đã
    /// thu hồi, kể cả của tài khoản/instance khác).
    pub(crate) fn credential_registered(&self, credential_id: &[u8]) -> bool {
        self.lock().credentials.contains_key(credential_id)
    }

    pub(crate) fn revoke_credential(&self, credential_id: &[u8]) {
        let mut inner = self.lock();
        if let Some(record) = inner.credentials.get_mut(credential_id)
            && !record.revoked
        {
            record.revoked = true;
            record.epoch = record.epoch.saturating_add(1);
            inner.version = inner.version.saturating_add(1);
        }
    }

    pub(crate) fn revoke_account(&self, account_id: &AccountId) {
        let mut inner = self.lock();
        let epoch = inner.account_epochs.entry(account_id.clone()).or_insert(0);
        *epoch = epoch.saturating_add(1);
        for record in inner.credentials.values_mut() {
            if record.account_id == *account_id && !record.revoked {
                record.revoked = true;
                record.epoch = record.epoch.saturating_add(1);
            }
        }
        inner.version = inner.version.saturating_add(1);
    }

    pub(crate) fn account_epoch(&self, account_id: &AccountId) -> u64 {
        self.lock()
            .account_epochs
            .get(account_id)
            .copied()
            .unwrap_or(0)
    }

    /// `(account_epoch, credential_epoch)` hiện tại nếu credential tồn tại,
    /// thuộc đúng tài khoản và chưa bị thu hồi; ngược lại `None`.
    pub(crate) fn active_epochs(
        &self,
        account_id: &AccountId,
        credential_id: &[u8],
    ) -> Option<(u64, u64)> {
        let inner = self.lock();
        let record = inner.credentials.get(credential_id)?;
        if record.revoked || record.account_id != *account_id {
            return None;
        }
        Some((
            inner.account_epochs.get(account_id).copied().unwrap_or(0),
            record.epoch,
        ))
    }

    /// Bằng chứng còn khớp registry hiện tại (issuer/rp/epoch/chưa thu hồi).
    pub(crate) fn proof_is_current(&self, proof: &PasskeyAuthentication) -> bool {
        let inner = self.lock();
        if inner.issuer_id.as_deref() != Some(proof.issuer_id.as_str())
            || inner.rp_id.as_deref() != Some(proof.rp_id.as_str())
        {
            return false;
        }
        let Some(record) = inner.credentials.get(proof.credential_id.as_bytes()) else {
            return false;
        };
        !record.revoked
            && record.account_id == proof.account_id
            && record.epoch == proof.credential_epoch
            && inner
                .account_epochs
                .get(&proof.account_id)
                .copied()
                .unwrap_or(0)
                == proof.account_epoch
    }
}

impl fmt::Debug for RevocationRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let inner = self.lock();
        f.debug_struct("RevocationRegistry")
            .field("issuer_id", &inner.issuer_id)
            .field("rp_id", &inner.rp_id)
            .field("accounts", &inner.account_epochs.len())
            .field("credentials", &inner.credentials.len())
            .field("version", &inner.version)
            .finish()
    }
}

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

id_type!(CeremonyId, "ID ceremony, 128 bit ngẫu nhiên.");
id_type!(
    AuthenticationId,
    "ID của một lần xác thực passkey thành công, 128 bit ngẫu nhiên."
);
id_type!(
    InitiatingSessionId,
    "ID phiên phía server đã khởi tạo ceremony, 128 bit. Finish phải trình lại đúng phiên này; cầm ceremony_id + challenge (gửi xuống client) là chưa đủ."
);
id_type!(
    InitialTokenId,
    "ID token tạo tài khoản một lần, 128 bit ngẫu nhiên."
);

/// Credential ID của passkey, 1..=1024 byte. `Debug` che giá trị: credential
/// ID là định danh bền của authenticator, không ghi vào log qua `{:?}`.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct CredentialId(Vec<u8>);

impl CredentialId {
    /// Bọc credential ID thô; chỉ nhận độ dài 1..=1024 byte.
    ///
    /// # Errors
    ///
    /// Trả [`MalformedClaims`] khi độ dài ngoài khoảng trên.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, MalformedClaims> {
        if bytes.is_empty() || bytes.len() > MAX_CREDENTIAL_ID_BYTES {
            return Err(MalformedClaims);
        }
        Ok(Self(bytes))
    }

    /// Byte credential ID thô, để lớp gọi lưu trữ/ánh xạ có chủ đích.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for CredentialId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CredentialId(<redacted>)")
    }
}

/// Claims sai cấu trúc (độ dài trường ngoài biên). Claims malformed không
/// tiêu thụ ceremony và không gọi verifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("malformed claims")]
pub struct MalformedClaims;

/// Ceremony vừa tạo: lớp gọi chuyển challenge cho client/authenticator rồi
/// trình lại `ceremony_id` kèm claims khi finish. Trường riêng tư + getter;
/// `Debug` che challenge.
pub struct IssuedCeremony {
    ceremony_id: CeremonyId,
    kind: CeremonyKind,
    account_id: Option<AccountId>,
    challenge: [u8; CHALLENGE_BYTES],
    expires_at_unix_seconds: i64,
    purpose: ProofPurpose,
    initiating_session: InitiatingSessionId,
    issuer_id: String,
    rp_id: String,
}

impl IssuedCeremony {
    /// ID ceremony để trình lại khi finish.
    #[must_use]
    pub const fn ceremony_id(&self) -> CeremonyId {
        self.ceremony_id
    }

    /// Loại ceremony.
    #[must_use]
    pub const fn kind(&self) -> CeremonyKind {
        self.kind
    }

    /// Tài khoản ceremony gắn với; `None` cho usernameless.
    #[must_use]
    pub const fn account_id(&self) -> Option<&AccountId> {
        self.account_id.as_ref()
    }

    /// Challenge 32 byte để đưa vào WebAuthn options / payload ký. Không
    /// ghi vào log.
    #[must_use]
    pub const fn challenge(&self) -> &[u8; CHALLENGE_BYTES] {
        &self.challenge
    }

    /// Giây Unix mà ceremony hết hạn; đúng mốc này là đã hết hạn.
    #[must_use]
    pub const fn expires_at_unix_seconds(&self) -> i64 {
        self.expires_at_unix_seconds
    }

    /// Mục đích duy nhất của bằng chứng ceremony này cấp ra.
    #[must_use]
    pub const fn purpose(&self) -> ProofPurpose {
        self.purpose
    }

    /// Phiên phía server đã khởi tạo ceremony; finish phải cùng phiên.
    #[must_use]
    pub const fn initiating_session(&self) -> InitiatingSessionId {
        self.initiating_session
    }

    /// Issuer/service đã cấp ceremony.
    #[must_use]
    pub fn issuer_id(&self) -> &str {
        &self.issuer_id
    }

    /// rp_id ceremony gắn với.
    #[must_use]
    pub fn rp_id(&self) -> &str {
        &self.rp_id
    }
}

impl fmt::Debug for IssuedCeremony {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedCeremony")
            .field("ceremony_id", &self.ceremony_id)
            .field("kind", &self.kind)
            .field("account_id", &self.account_id)
            .field("challenge", &"<redacted>")
            .field("expires_at_unix_seconds", &self.expires_at_unix_seconds)
            .field("purpose", &self.purpose)
            .field("initiating_session", &self.initiating_session)
            .field("issuer_id", &self.issuer_id)
            .field("rp_id", &self.rp_id)
            .finish()
    }
}

/// Token tạo tài khoản một lần do tầng trên cấp (sau khi luồng tạo tài
/// khoản của tầng trên đã xác thực, ví dụ OTP email — spike không kiểm
/// chứng luồng đó). Gắn đúng một tài khoản, có hạn cứng (kiểm lại tại
/// commit finish, không chỉ tại begin), mang epoch thu hồi tài khoản tại
/// lúc cấp (thu hồi tài khoản huỷ token chưa dùng và cắt token epoch cũ),
/// dùng đúng một lần để mở ceremony đăng ký đầu tiên; service chỉ lưu
/// **thẻ** của bí mật token.
/// Không còn credential active không tự mở lại đăng ký đầu tiên: tài khoản
/// từng có credential (kể cả đã thu hồi toàn bộ) không dùng được token này
/// — khôi phục sau thu hồi toàn bộ là luồng riêng chờ PO chốt (cổng chặn
/// production trong README). `Debug` che bí mật; không `Clone`.
pub struct InitialRegistrationToken {
    token_id: InitialTokenId,
    account_id: AccountId,
    secret: [u8; 32],
    expires_at_unix_seconds: i64,
}

impl InitialRegistrationToken {
    /// Dựng lại token client trình ra (ID + tài khoản khai + bí mật); mọi
    /// trường đều bị đối chiếu bản ghi/thẻ đã lưu khi begin.
    #[must_use]
    pub const fn from_presented(
        token_id: InitialTokenId,
        account_id: AccountId,
        secret: [u8; 32],
    ) -> Self {
        Self {
            token_id,
            account_id,
            secret,
            expires_at_unix_seconds: 0,
        }
    }

    /// ID token.
    #[must_use]
    pub const fn token_id(&self) -> InitialTokenId {
        self.token_id
    }

    /// Tài khoản token gắn với (khai; bị đối chiếu bản ghi khi begin).
    #[must_use]
    pub const fn account_id(&self) -> &AccountId {
        &self.account_id
    }

    /// Bí mật token để tầng trên chuyển cho client một lần qua kênh an
    /// toàn. Không ghi vào log.
    #[must_use]
    pub const fn expose_secret_for_delivery(&self) -> &[u8; 32] {
        &self.secret
    }

    /// Giây Unix token hết hạn (0 khi dựng từ dữ liệu client trình ra;
    /// hạn thật lấy từ bản ghi đã lưu).
    #[must_use]
    pub const fn expires_at_unix_seconds(&self) -> i64 {
        self.expires_at_unix_seconds
    }
}

impl fmt::Debug for InitialRegistrationToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InitialRegistrationToken")
            .field("token_id", &self.token_id)
            .field("account_id", &self.account_id)
            .field("secret", &"<redacted>")
            .field("expires_at_unix_seconds", &self.expires_at_unix_seconds)
            .finish()
    }
}

impl Drop for InitialRegistrationToken {
    fn drop(&mut self) {
        self.secret.fill(0);
        std::hint::black_box(&self.secret);
    }
}

/// Lỗi cấp token tạo tài khoản một lần.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum InitialTokenError {
    #[error(transparent)]
    Entropy(#[from] EntropyUnavailable),
    #[error("clock out of range")]
    ClockOutOfRange,
    #[error("initial token ttl out of range")]
    InvalidTtl,
    #[error("account already has or had a credential")]
    AccountAlreadyRegistered,
}

/// Ủy quyền tường minh để đăng ký credential: token tạo tài khoản một lần
/// tầng trên cấp (chỉ cho tài khoản chưa từng có credential), hoặc bằng
/// chứng passkey mục đích `CredentialEnrollment` còn tươi đúng issuer/rp/
/// epoch/phiên khởi tạo khi thêm credential. Không có biến thể "phiên OTP"
/// cho đăng ký/ghi danh thiết bị; xác thực người gọi cấp token và luồng
/// khôi phục sau thu hồi toàn bộ là cổng chặn production (xem README).
#[derive(Debug)]
pub enum RegistrationAuthorization {
    /// Đăng ký credential đầu tiên bằng token tạo tài khoản một lần tầng
    /// trên cấp, gắn tài khoản + hết hạn + dùng một lần.
    InitialAccountCreation(InitialRegistrationToken),
    /// Thêm credential bằng bằng chứng passkey hiện hữu của cùng tài khoản.
    ExistingAuthentication(PasskeyAuthentication),
}

impl RegistrationAuthorization {
    /// Ủy quyền đăng ký credential đầu tiên bằng token một lần.
    #[must_use]
    pub const fn initial_account_creation(token: InitialRegistrationToken) -> Self {
        Self::InitialAccountCreation(token)
    }

    /// Ủy quyền thêm credential bằng bằng chứng passkey hiện hữu.
    #[must_use]
    pub const fn existing_authentication(proof: PasskeyAuthentication) -> Self {
        Self::ExistingAuthentication(proof)
    }

    /// Tài khoản được ủy quyền đăng ký.
    #[must_use]
    pub const fn account_id(&self) -> &AccountId {
        match self {
            Self::InitialAccountCreation(token) => token.account_id(),
            Self::ExistingAuthentication(proof) => proof.account_id(),
        }
    }
}

/// Claims đăng ký mà lớp gọi trình ra sau khi phân tích response WebAuthn.
/// Mọi trường đều bị kiểm tra đối chiếu expectation của ceremony; byte thô
/// (credential ID/khoá/chữ ký) bị kiểm tra độ dài cấu trúc trong
/// `finish_registration`. `Debug` che credential ID, khoá, challenge, chữ ký.
#[derive(Clone, PartialEq, Eq)]
pub struct RegistrationClaims {
    /// Credential ID thô, 1..=1024 byte.
    pub credential_id: Vec<u8>,
    /// Khoá công khai thô, 1..=1024 byte.
    pub public_key: Vec<u8>,
    /// Thuật toán của khoá; chỉ ES256 được phép.
    pub algorithm: CoseAlgorithm,
    /// Challenge trong clientDataJSON.
    pub challenge: [u8; CHALLENGE_BYTES],
    /// rp_id trong authenticatorData (dạng host thường).
    pub rp_id: String,
    /// Origin trong clientDataJSON, khớp tuyệt đối một origin được phép.
    pub origin: String,
    /// `type` trong clientDataJSON; đăng ký phải là `Create`.
    pub ceremony_type: ClientDataType,
    /// Cờ user-present (UP).
    pub user_present: bool,
    /// Cờ user-verified (UV); bắt buộc `true` để cấp bằng chứng.
    pub user_verified: bool,
    /// Bộ đếm chữ ký ban đầu của credential.
    pub sign_count: u32,
    /// Credential có discoverable (resident key) hay không.
    pub discoverable: bool,
    /// Cờ backup-eligible (BE); bất biến sau đăng ký; BS chỉ khi BE.
    pub backup_eligible: bool,
    /// Cờ backup-state (BS); bất biến sau đăng ký; BS chỉ khi BE.
    pub backup_state: bool,
    /// Byte attestation/chữ ký, 1..=512 byte; verifier tiêm vào kiểm chứng.
    pub signature: Vec<u8>,
}

impl fmt::Debug for RegistrationClaims {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegistrationClaims")
            .field("credential_id", &"<redacted>")
            .field("public_key", &"<redacted>")
            .field("algorithm", &self.algorithm)
            .field("challenge", &"<redacted>")
            .field("rp_id", &self.rp_id)
            .field("origin", &self.origin)
            .field("ceremony_type", &self.ceremony_type)
            .field("user_present", &self.user_present)
            .field("user_verified", &self.user_verified)
            .field("sign_count", &self.sign_count)
            .field("discoverable", &self.discoverable)
            .field("backup_eligible", &self.backup_eligible)
            .field("backup_state", &self.backup_state)
            .field("signature", &"<redacted>")
            .finish()
    }
}

/// Claims xác thực mà lớp gọi trình ra sau khi phân tích assertion WebAuthn.
/// Tài khoản luôn lấy từ bản ghi credential đã lưu; `user_handle` nếu có
/// phải khớp bản ghi, không bao giờ dùng để chọn tài khoản. `Debug` che
/// credential ID, challenge, chữ ký.
#[derive(Clone, PartialEq, Eq)]
pub struct AuthenticationClaims {
    /// Credential ID thô, 1..=1024 byte.
    pub credential_id: Vec<u8>,
    /// Challenge trong clientDataJSON.
    pub challenge: [u8; CHALLENGE_BYTES],
    /// rp_id trong authenticatorData (dạng host thường).
    pub rp_id: String,
    /// Origin trong clientDataJSON, khớp tuyệt đối một origin được phép.
    pub origin: String,
    /// `type` trong clientDataJSON; xác thực phải là `Get`.
    pub ceremony_type: ClientDataType,
    /// Cờ user-present (UP).
    pub user_present: bool,
    /// Cờ user-verified (UV); bắt buộc `true` để cấp bằng chứng.
    pub user_verified: bool,
    /// Bộ đếm chữ ký của lần xác thực này.
    pub sign_count: u32,
    /// Cờ backup-eligible (BE) hiện tại; bất biến sau đăng ký; BS chỉ khi BE.
    pub backup_eligible: bool,
    /// Cờ backup-state (BS) hiện tại; bất biến sau đăng ký; BS chỉ khi BE.
    pub backup_state: bool,
    /// User handle authenticator trả về (usernameless), nếu có.
    pub user_handle: Option<AccountId>,
    /// Byte chữ ký assertion, 1..=512 byte; verifier tiêm vào kiểm chứng.
    pub signature: Vec<u8>,
}

impl fmt::Debug for AuthenticationClaims {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthenticationClaims")
            .field("credential_id", &"<redacted>")
            .field("challenge", &"<redacted>")
            .field("rp_id", &self.rp_id)
            .field("origin", &self.origin)
            .field("ceremony_type", &self.ceremony_type)
            .field("user_present", &self.user_present)
            .field("user_verified", &self.user_verified)
            .field("sign_count", &self.sign_count)
            .field("backup_eligible", &self.backup_eligible)
            .field("backup_state", &self.backup_state)
            .field("user_handle", &self.user_handle)
            .field("signature", &"<redacted>")
            .finish()
    }
}

/// Expectation đăng ký service dựng từ ceremony + cấu hình, đưa cho
/// [`PasskeyVerifier`]. Trên nhánh ceremony không tồn tại đây là bản ghi giả
/// để verifier vẫn được gọi đúng một lần. `Debug` che challenge.
pub struct RegistrationExpectation<'a> {
    ceremony_id: CeremonyId,
    account_id: Option<&'a AccountId>,
    challenge: [u8; CHALLENGE_BYTES],
    rp_id: &'a str,
    allowed_origins: &'a [String],
}

impl RegistrationExpectation<'_> {
    /// ID ceremony đang finish.
    #[must_use]
    pub const fn ceremony_id(&self) -> CeremonyId {
        self.ceremony_id
    }

    /// Tài khoản ceremony gắn với, nếu có.
    #[must_use]
    pub const fn account_id(&self) -> Option<&AccountId> {
        self.account_id
    }

    /// Challenge kỳ vọng.
    #[must_use]
    pub const fn challenge(&self) -> &[u8; CHALLENGE_BYTES] {
        &self.challenge
    }

    /// rp_id kỳ vọng (host thường).
    #[must_use]
    pub const fn rp_id(&self) -> &str {
        self.rp_id
    }

    /// Danh sách origin được phép, khớp tuyệt đối.
    #[must_use]
    pub const fn allowed_origins(&self) -> &[String] {
        self.allowed_origins
    }

    /// `type` kỳ vọng của đăng ký.
    #[must_use]
    pub const fn ceremony_type(&self) -> ClientDataType {
        ClientDataType::Create
    }
}

impl fmt::Debug for RegistrationExpectation<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegistrationExpectation")
            .field("ceremony_id", &self.ceremony_id)
            .field("account_id", &self.account_id)
            .field("challenge", &"<redacted>")
            .field("rp_id", &self.rp_id)
            .field("allowed_origins", &self.allowed_origins)
            .finish()
    }
}

/// Expectation xác thực service dựng từ ceremony + cấu hình, đưa cho
/// [`PasskeyVerifier`] kèm khoá/thuật toán đã lưu của credential. Trên nhánh
/// không có bản ghi đây là bản ghi giả + khoá giả. `Debug` che challenge.
pub struct AuthenticationExpectation<'a> {
    ceremony_id: CeremonyId,
    account_id: Option<&'a AccountId>,
    challenge: [u8; CHALLENGE_BYTES],
    rp_id: &'a str,
    allowed_origins: &'a [String],
}

impl AuthenticationExpectation<'_> {
    /// ID ceremony đang finish.
    #[must_use]
    pub const fn ceremony_id(&self) -> CeremonyId {
        self.ceremony_id
    }

    /// Tài khoản ceremony gắn với; `None` cho usernameless.
    #[must_use]
    pub const fn account_id(&self) -> Option<&AccountId> {
        self.account_id
    }

    /// Challenge kỳ vọng.
    #[must_use]
    pub const fn challenge(&self) -> &[u8; CHALLENGE_BYTES] {
        &self.challenge
    }

    /// rp_id kỳ vọng (host thường).
    #[must_use]
    pub const fn rp_id(&self) -> &str {
        self.rp_id
    }

    /// Danh sách origin được phép, khớp tuyệt đối.
    #[must_use]
    pub const fn allowed_origins(&self) -> &[String] {
        self.allowed_origins
    }

    /// `type` kỳ vọng của xác thực.
    #[must_use]
    pub const fn ceremony_type(&self) -> ClientDataType {
        ClientDataType::Get
    }
}

impl fmt::Debug for AuthenticationExpectation<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthenticationExpectation")
            .field("ceremony_id", &self.ceremony_id)
            .field("account_id", &self.account_id)
            .field("challenge", &"<redacted>")
            .field("rp_id", &self.rp_id)
            .field("allowed_origins", &self.allowed_origins)
            .finish()
    }
}

/// Verifier tiêm vào không chấp nhận attestation/chữ ký.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("passkey verification failed")]
pub struct VerificationFailed;

/// Bộ kiểm chứng passkey tiêm vào. Sản phẩm: thư viện WebAuthn/P-256 đã
/// duyệt (ADR-0006) kiểm attestation và chữ ký trên byte gốc; spike không
/// tự cài đặt mật mã và fake trong test không phải mật mã. Service tự kiểm
/// mọi trường claims đối chiếu expectation trước/sau lời gọi này; verifier
/// hằng `Ok` vẫn không qua được các kiểm tra trạng thái của service, nhưng
/// chữ ký giả với claims khớp sẽ qua — chọn implementation đã duyệt là cổng
/// chặn production.
pub trait PasskeyVerifier {
    /// Kiểm attestation đăng ký đối chiếu expectation + claims.
    ///
    /// # Errors
    ///
    /// Trả [`VerificationFailed`] khi attestation/chữ ký không hợp lệ.
    fn verify_registration(
        &self,
        expectation: &RegistrationExpectation<'_>,
        claims: &RegistrationClaims,
    ) -> Result<(), VerificationFailed>;

    /// Kiểm chữ ký assertion bằng khoá + thuật toán **đã lưu** của
    /// credential (bản ghi giả + khoá giả trên nhánh không tìm thấy, để lời
    /// gọi vẫn xảy ra đúng một lần).
    ///
    /// # Errors
    ///
    /// Trả [`VerificationFailed`] khi chữ ký không hợp lệ.
    fn verify_authentication(
        &self,
        expectation: &AuthenticationExpectation<'_>,
        claims: &AuthenticationClaims,
        stored_public_key: &[u8],
        stored_algorithm: CoseAlgorithm,
    ) -> Result<(), VerificationFailed>;
}

/// Bằng chứng một lần đăng ký/xác thực passkey thành công với UV. Trường
/// riêng tư + getter, không `Clone`: chỉ [`PasskeyService`] dựng được, và
/// tiêu thụ theo giá trị `move` (ví dụ cấp phiên gắn thiết bị ở module
/// `device`) nên không dùng lại được. Bằng chứng này không tự cấp
/// token/phiên và không làm thiết bị thành đáng tin.
///
/// ```compile_fail
/// use duovault_spike_s11::otp::AccountId;
/// use duovault_spike_s11::passkey::{AuthenticationId, CredentialId, PasskeyAuthentication};
/// let forged = PasskeyAuthentication {
///     authentication_id: AuthenticationId::from_bytes([0x01; 16]),
///     account_id: AccountId::new("acct-fake-1").unwrap(),
///     credential_id: CredentialId::from_bytes(vec![0x02; 16]).unwrap(),
///     authenticated_at_unix_seconds: 0,
///     user_verified: true,
///     backup_eligible: false,
///     backup_state: false,
///     issuer_id: "duovault-api".to_string(),
///     rp_id: "example.com".to_string(),
///     purpose: duovault_spike_s11::passkey::ProofPurpose::SessionIssue,
///     initiating_session: duovault_spike_s11::passkey::InitiatingSessionId::from_bytes([0x03; 16]),
///     account_epoch: 0,
///     credential_epoch: 0,
/// };
/// ```
pub struct PasskeyAuthentication {
    authentication_id: AuthenticationId,
    account_id: AccountId,
    credential_id: CredentialId,
    authenticated_at_unix_seconds: i64,
    user_verified: bool,
    backup_eligible: bool,
    backup_state: bool,
    issuer_id: String,
    rp_id: String,
    purpose: ProofPurpose,
    initiating_session: InitiatingSessionId,
    account_epoch: u64,
    credential_epoch: u64,
}

impl PasskeyAuthentication {
    /// ID của lần xác thực này, để đối chiếu log/audit.
    #[must_use]
    pub const fn authentication_id(&self) -> AuthenticationId {
        self.authentication_id
    }

    /// Tài khoản đã xác thực, lấy từ bản ghi credential.
    #[must_use]
    pub const fn account_id(&self) -> &AccountId {
        &self.account_id
    }

    /// Credential đã dùng.
    #[must_use]
    pub const fn credential_id(&self) -> &CredentialId {
        &self.credential_id
    }

    /// Giây Unix xác thực hoàn tất (đồng hồ đọc lại trước commit).
    #[must_use]
    pub const fn authenticated_at_unix_seconds(&self) -> i64 {
        self.authenticated_at_unix_seconds
    }

    /// Luôn `true`: UV là điều kiện cấp bằng chứng ở lát này.
    #[must_use]
    pub const fn user_verified(&self) -> bool {
        self.user_verified
    }

    /// BE tại thời điểm xác thực (bất biến).
    #[must_use]
    pub const fn backup_eligible(&self) -> bool {
        self.backup_eligible
    }

    /// BS ghi nhận tại thời điểm xác thực; chỉ `true` khi BE `true`.
    #[must_use]
    pub const fn backup_state(&self) -> bool {
        self.backup_state
    }

    /// Issuer/service đã cấp bằng chứng; service tiêu thụ phải khớp.
    #[must_use]
    pub fn issuer_id(&self) -> &str {
        &self.issuer_id
    }

    /// rp_id bằng chứng gắn với; service tiêu thụ phải khớp.
    #[must_use]
    pub fn rp_id(&self) -> &str {
        &self.rp_id
    }

    /// Mục đích duy nhất bằng chứng được tiêu thụ cho.
    #[must_use]
    pub const fn purpose(&self) -> ProofPurpose {
        self.purpose
    }

    /// Phiên phía server đã khởi tạo ceremony cấp bằng chứng này.
    #[must_use]
    pub const fn initiating_session(&self) -> InitiatingSessionId {
        self.initiating_session
    }

    /// Epoch thu hồi tài khoản tại thời điểm cấp bằng chứng.
    #[must_use]
    pub const fn account_epoch(&self) -> u64 {
        self.account_epoch
    }

    /// Epoch thu hồi credential tại thời điểm cấp bằng chứng.
    #[must_use]
    pub const fn credential_epoch(&self) -> u64 {
        self.credential_epoch
    }
}

impl fmt::Debug for PasskeyAuthentication {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasskeyAuthentication")
            .field("authentication_id", &self.authentication_id)
            .field("account_id", &self.account_id)
            .field("credential_id", &self.credential_id)
            .field(
                "authenticated_at_unix_seconds",
                &self.authenticated_at_unix_seconds,
            )
            .field("user_verified", &self.user_verified)
            .field("backup_eligible", &self.backup_eligible)
            .field("backup_state", &self.backup_state)
            .field("issuer_id", &self.issuer_id)
            .field("rp_id", &self.rp_id)
            .field("purpose", &self.purpose)
            .field("initiating_session", &self.initiating_session)
            .field("account_epoch", &self.account_epoch)
            .field("credential_epoch", &self.credential_epoch)
            .finish()
    }
}

/// Thông tin credential đã lưu, cho lớp gọi hiển thị/quản trị. Trường riêng
/// tư + getter; `Debug` che credential ID và không chứa khoá công khai.
#[derive(Clone, PartialEq, Eq)]
pub struct CredentialInfo {
    credential_id: CredentialId,
    account_id: AccountId,
    algorithm: CoseAlgorithm,
    discoverable: bool,
    backup_eligible: bool,
    backup_state: bool,
    sign_count: u32,
    anomaly_count: u64,
    revoked: bool,
    revocation_epoch: u64,
}

impl CredentialInfo {
    /// Credential ID.
    #[must_use]
    pub const fn credential_id(&self) -> &CredentialId {
        &self.credential_id
    }

    /// Tài khoản sở hữu credential.
    #[must_use]
    pub const fn account_id(&self) -> &AccountId {
        &self.account_id
    }

    /// Thuật toán đã lưu (luôn ES256 ở lát này).
    #[must_use]
    pub const fn algorithm(&self) -> CoseAlgorithm {
        self.algorithm
    }

    /// Credential có discoverable hay không.
    #[must_use]
    pub const fn discoverable(&self) -> bool {
        self.discoverable
    }

    /// BE đã lưu (bất biến).
    #[must_use]
    pub const fn backup_eligible(&self) -> bool {
        self.backup_eligible
    }

    /// BS ghi nhận gần nhất; chỉ true khi BE true.
    #[must_use]
    pub const fn backup_state(&self) -> bool {
        self.backup_state
    }

    /// Bộ đếm chữ ký đã lưu.
    #[must_use]
    pub const fn sign_count(&self) -> u32 {
        self.sign_count
    }

    /// Số lần bộ đếm lùi/đứng yên bị từ chối (dấu hiệu clone); credential
    /// không tự bị thu hồi vì anomaly — chính sách clone là cổng production.
    #[must_use]
    pub const fn anomaly_count(&self) -> u64 {
        self.anomaly_count
    }

    /// Credential đã bị thu hồi hay chưa.
    #[must_use]
    pub const fn revoked(&self) -> bool {
        self.revoked
    }

    /// Epoch thu hồi hiện tại của credential.
    #[must_use]
    pub const fn revocation_epoch(&self) -> u64 {
        self.revocation_epoch
    }
}

impl fmt::Debug for CredentialInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialInfo")
            .field("credential_id", &self.credential_id)
            .field("account_id", &self.account_id)
            .field("algorithm", &self.algorithm)
            .field("discoverable", &self.discoverable)
            .field("backup_eligible", &self.backup_eligible)
            .field("backup_state", &self.backup_state)
            .field("sign_count", &self.sign_count)
            .field("anomaly_count", &self.anomaly_count)
            .field("revoked", &self.revoked)
            .field("revocation_epoch", &self.revocation_epoch)
            .finish()
    }
}

/// Cấu hình passkey không hợp lệ; service không được dựng.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum PasskeyConfigError {
    #[error("allowed origins must not be empty")]
    EmptyOrigins,
    #[error("issuer_id must be a strict service id")]
    InvalidIssuerId,
    #[error("revocation registry is bound to another issuer/rp")]
    RegistryMismatch,
    #[error("rp_id must be a plain lowercase host")]
    InvalidRpId,
    #[error("origin must be https://host[:port] with a plain lowercase host")]
    InvalidOrigin,
    #[error("origin host must equal rp_id or be its subdomain")]
    OriginRpMismatch,
}

/// Lỗi tạo ceremony.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum BeginCeremonyError {
    #[error(transparent)]
    Entropy(#[from] EntropyUnavailable),
    #[error("clock out of range")]
    ClockOutOfRange,
    #[error("registration not authorized")]
    RegistrationNotAuthorized,
}

/// Lỗi finish ceremony / quản trị credential, phân biệt trạng thái **nội
/// bộ**. Phân biệt này giúp dò tìm nếu lộ ra ngoài nên API chưa xác thực
/// **phải** ánh xạ mọi biến thể thành một thông báo chung duy nhất (spec
/// §13, §4.4); đo thời gian đầu-cuối cũng là nghĩa vụ của lớp API.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum PasskeyError {
    #[error("malformed claims")]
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
    #[error("account mismatch")]
    AccountMismatch,
    #[error("credential not found")]
    CredentialNotFound,
    #[error("credential revoked")]
    CredentialRevoked,
    #[error("credential already registered")]
    CredentialAlreadyRegistered,
    #[error("public key already registered")]
    DuplicatePublicKey,
    #[error("too many credentials for account")]
    TooManyCredentials,
    #[error("backup flags invalid or backup-eligible changed")]
    BackupFlagViolation,
    #[error("initiating session mismatch")]
    InitiatingSessionMismatch,
    #[error("ceremony revoked")]
    CeremonyRevoked,
    #[error("registration not authorized")]
    RegistrationNotAuthorized,
    #[error("authorizing credential revoked or epoch changed")]
    AuthorizingCredentialRevoked,
    #[error("credential is not discoverable")]
    CredentialNotDiscoverable,
    #[error("user handle mismatch")]
    UserHandleMismatch,
    #[error("challenge mismatch")]
    ChallengeMismatch,
    #[error("rp_id mismatch")]
    RpIdMismatch,
    #[error("origin not allowed")]
    OriginNotAllowed,
    #[error("ceremony type mismatch")]
    CeremonyTypeMismatch,
    #[error("user presence required")]
    UserPresenceRequired,
    #[error("user verification required")]
    UserVerificationRequired,
    #[error("unsupported algorithm")]
    UnsupportedAlgorithm,
    #[error("sign counter did not increase")]
    CounterRollback,
    #[error(transparent)]
    Verification(#[from] VerificationFailed),
    #[error(transparent)]
    Entropy(#[from] EntropyUnavailable),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CeremonyState {
    Active,
    Consumed,
    Superseded,
    Revoked,
}

#[derive(Clone)]
pub(crate) struct CeremonyRecord {
    pub(crate) kind: CeremonyKind,
    pub(crate) account_id: Option<AccountId>,
    pub(crate) challenge: [u8; CHALLENGE_BYTES],
    pub(crate) expires_at_unix_seconds: i64,
    pub(crate) state: CeremonyState,
    pub(crate) purpose: ProofPurpose,
    pub(crate) initiating_session: InitiatingSessionId,
    pub(crate) issuer_id: String,
    pub(crate) rp_id: String,
    pub(crate) account_epoch: u64,
    pub(crate) authorizing_credential_id: Option<Vec<u8>>,
    pub(crate) authorizing_credential_epoch: Option<u64>,
    pub(crate) initial_token_id: Option<InitialTokenId>,
}

impl fmt::Debug for CeremonyRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CeremonyRecord")
            .field("kind", &self.kind)
            .field("account_id", &self.account_id)
            .field("challenge", &"<redacted>")
            .field("expires_at_unix_seconds", &self.expires_at_unix_seconds)
            .field("state", &self.state)
            .field("purpose", &self.purpose)
            .field("initiating_session", &self.initiating_session)
            .field("issuer_id", &self.issuer_id)
            .field("rp_id", &self.rp_id)
            .field("account_epoch", &self.account_epoch)
            .field(
                "authorizing_credential_id",
                &self
                    .authorizing_credential_id
                    .as_ref()
                    .map(|_| "<redacted>"),
            )
            .field(
                "authorizing_credential_epoch",
                &self.authorizing_credential_epoch,
            )
            .field("initial_token_id", &self.initial_token_id)
            .finish()
    }
}

/// Tham số mở ceremony: mọi ceremony đều gắn issuer/rp/purpose/phiên khởi
/// tạo và ảnh chụp epoch thu hồi tại thời điểm mở.
pub(crate) struct CeremonyBegin {
    pub(crate) kind: CeremonyKind,
    pub(crate) account_id: Option<AccountId>,
    pub(crate) purpose: ProofPurpose,
    pub(crate) initiating_session: InitiatingSessionId,
    pub(crate) issuer_id: String,
    pub(crate) rp_id: String,
    pub(crate) account_epoch: u64,
    pub(crate) authorizing_credential_id: Option<Vec<u8>>,
    pub(crate) authorizing_credential_epoch: Option<u64>,
    pub(crate) initial_token_id: Option<InitialTokenId>,
}

/// Store ceremony dùng chung cho passkey và ghi danh thiết bị (mỗi service
/// giữ một store riêng trong spike; sản phẩm dùng một CSDL nguyên tử).
/// Supersede cùng `(account, kind)` qua chỉ mục O(1); ceremony usernameless
/// không supersede và không bị supersede. Thu hồi đốt mọi ceremony đang chờ
/// của tài khoản/credential ủy quyền qua chỉ mục. Bản ghi cuối được giữ lại
/// (tombstone) nên store phình không trần — cổng chặn production.
#[derive(Default)]
pub(crate) struct CeremonyStore {
    pub(crate) ceremonies: HashMap<CeremonyId, CeremonyRecord>,
    latest_by_account_kind: HashMap<(AccountId, CeremonyKind), CeremonyId>,
    ceremonies_by_account: HashMap<AccountId, HashSet<CeremonyId>>,
    ceremonies_by_authorizing_credential: HashMap<Vec<u8>, HashSet<CeremonyId>>,
    challenges_seen: HashSet<[u8; CHALLENGE_BYTES]>,
}

impl CeremonyStore {
    pub(crate) fn begin<R: RandomSource, C: Clock>(
        &mut self,
        random: &mut R,
        clock: &C,
        params: CeremonyBegin,
    ) -> Result<IssuedCeremony, BeginCeremonyError> {
        let now = clock.now_unix_seconds();
        let expires_at = now
            .checked_add(CEREMONY_TTL_SECONDS)
            .ok_or(BeginCeremonyError::ClockOutOfRange)?;
        // Rút entropy trước mọi thay đổi trạng thái: begin hỏng (entropy/
        // đồng hồ) không supersede ceremony cũ còn hiệu lực.
        let ceremonies = &self.ceremonies;
        let ceremony_id = CeremonyId(draw_fresh(random, |bytes| {
            ceremonies.contains_key(&CeremonyId(*bytes))
        })?);
        let challenges_seen = &self.challenges_seen;
        let challenge = draw_fresh(random, |bytes| challenges_seen.contains(bytes))?;

        if let Some(account) = &params.account_id
            && let Some(previous_id) = self
                .latest_by_account_kind
                .insert((account.clone(), params.kind), ceremony_id)
            && let Some(previous) = self.ceremonies.get_mut(&previous_id)
            && previous.state == CeremonyState::Active
        {
            previous.state = CeremonyState::Superseded;
        }
        if let Some(account) = &params.account_id {
            self.ceremonies_by_account
                .entry(account.clone())
                .or_default()
                .insert(ceremony_id);
        }
        if let Some(credential_id) = &params.authorizing_credential_id {
            self.ceremonies_by_authorizing_credential
                .entry(credential_id.clone())
                .or_default()
                .insert(ceremony_id);
        }
        self.challenges_seen.insert(challenge);
        let issued = IssuedCeremony {
            ceremony_id,
            kind: params.kind,
            account_id: params.account_id.clone(),
            challenge,
            expires_at_unix_seconds: expires_at,
            purpose: params.purpose,
            initiating_session: params.initiating_session,
            issuer_id: params.issuer_id.clone(),
            rp_id: params.rp_id.clone(),
        };
        self.ceremonies.insert(
            ceremony_id,
            CeremonyRecord {
                kind: params.kind,
                account_id: params.account_id,
                challenge,
                expires_at_unix_seconds: expires_at,
                state: CeremonyState::Active,
                purpose: params.purpose,
                initiating_session: params.initiating_session,
                issuer_id: params.issuer_id,
                rp_id: params.rp_id,
                account_epoch: params.account_epoch,
                authorizing_credential_id: params.authorizing_credential_id,
                authorizing_credential_epoch: params.authorizing_credential_epoch,
                initial_token_id: params.initial_token_id,
            },
        );
        Ok(issued)
    }

    pub(crate) fn get(&self, ceremony_id: CeremonyId) -> Option<&CeremonyRecord> {
        self.ceremonies.get(&ceremony_id)
    }

    /// Đốt ceremony còn active (chuyển sang đã tiêu thụ). Ceremony đã ở
    /// trạng thái cuối giữ nguyên trạng thái đó. Finish gọi hàm này
    /// **trước** verifier/tagger/entropy/đồng hồ để panic của implementation
    /// tiêm vào không làm ceremony dùng lại được.
    pub(crate) fn burn(&mut self, ceremony_id: CeremonyId) {
        if let Some(record) = self.ceremonies.get_mut(&ceremony_id)
            && record.state == CeremonyState::Active
        {
            record.state = CeremonyState::Consumed;
        }
    }

    /// Đốt mọi ceremony đang chờ của tài khoản (thu hồi tài khoản/credential
    /// của tài khoản đó); trả số ceremony mới bị đốt.
    pub(crate) fn revoke_account_ceremonies(&mut self, account_id: &AccountId) -> usize {
        let ids: Vec<CeremonyId> = self
            .ceremonies_by_account
            .get(account_id)
            .map(|set| set.iter().copied().collect())
            .unwrap_or_default();
        self.revoke_ceremonies(ids)
    }

    /// Đốt mọi ceremony đang chờ được ủy quyền bởi credential này.
    pub(crate) fn revoke_credential_ceremonies(&mut self, credential_id: &[u8]) -> usize {
        let ids: Vec<CeremonyId> = self
            .ceremonies_by_authorizing_credential
            .get(credential_id)
            .map(|set| set.iter().copied().collect())
            .unwrap_or_default();
        self.revoke_ceremonies(ids)
    }

    fn revoke_ceremonies(&mut self, ids: Vec<CeremonyId>) -> usize {
        let mut revoked = 0;
        for id in ids {
            if let Some(record) = self.ceremonies.get_mut(&id)
                && record.state == CeremonyState::Active
            {
                record.state = CeremonyState::Revoked;
                revoked += 1;
            }
        }
        revoked
    }
}

/// Rút mảng byte khác toàn 0 và chưa trùng, trần [`MAX_DRAWS`] lần rồi
/// fail-closed. Dùng cho ID 128 bit và challenge/nonce 32 byte.
pub(crate) fn draw_fresh<const N: usize, R: RandomSource>(
    random: &mut R,
    already_used: impl Fn(&[u8; N]) -> bool,
) -> Result<[u8; N], EntropyUnavailable> {
    for _ in 0..MAX_DRAWS {
        let mut bytes = [0u8; N];
        if let Err(error) = random.fill_bytes(&mut bytes) {
            bytes.fill(0);
            std::hint::black_box(&bytes);
            return Err(error);
        }
        if bytes != [0u8; N] && !already_used(&bytes) {
            return Ok(bytes);
        }
    }
    Err(EntropyUnavailable)
}

/// Host thường: nhãn chữ thường/số/gạch nối ngăn bởi dấu chấm, không scheme,
/// port, path, gạch dưới hay chữ hoa. Không âm thầm chuẩn hoá.
fn is_plain_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= MAX_RP_ID_BYTES
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        })
}

/// Public suffix phổ biến (danh sách nhỏ của spike; production dùng Public
/// Suffix List thật — cổng chặn). rp_id đúng bằng một mục này bị từ chối.
const COMMON_PUBLIC_SUFFIXES: &[&str] = &[
    "com",
    "net",
    "org",
    "io",
    "dev",
    "app",
    "vn",
    "co.uk",
    "org.uk",
    "com.vn",
    "net.vn",
    "org.vn",
    "edu.vn",
    "gov.vn",
    "github.io",
    "appspot.com",
    "s3.amazonaws.com",
    "herokuapp.com",
    "netlify.app",
    "vercel.app",
];

/// rp_id hợp lệ: host thường, ít nhất hai nhãn, không phải địa chỉ IP
/// (mọi nhãn đều là số) và không phải public suffix phổ biến.
pub(crate) fn is_valid_rp_id(rp_id: &str) -> bool {
    is_plain_host(rp_id)
        && rp_id.contains('.')
        && !rp_id
            .split('.')
            .all(|label| label.bytes().all(|byte| byte.is_ascii_digit()))
        && !COMMON_PUBLIC_SUFFIXES.contains(&rp_id)
}

/// Phân tích origin dạng `https://host[:port]` tuyệt đối; trả host nếu hợp lệ.
fn parse_origin_host(origin: &str) -> Option<&str> {
    let rest = origin.strip_prefix("https://")?;
    if rest.is_empty()
        || rest
            .bytes()
            .any(|byte| matches!(byte, b'/' | b'?' | b'#' | b'@' | b' ' | b'\\') || byte < 0x20)
    {
        return None;
    }
    let host = match rest.rsplit_once(':') {
        Some((host, port)) => {
            if port.is_empty()
                || port.len() > 5
                || !port.bytes().all(|byte| byte.is_ascii_digit())
                || !port
                    .parse::<u32>()
                    .is_ok_and(|value| (1..=65535).contains(&value))
            {
                return None;
            }
            host
        }
        None => rest,
    };
    is_plain_host(host).then_some(host)
}

struct CredentialRecord {
    account_id: AccountId,
    public_key: Vec<u8>,
    algorithm: CoseAlgorithm,
    discoverable: bool,
    backup_eligible: bool,
    backup_state: bool,
    sign_count: u32,
    anomaly_count: u64,
    revoked: bool,
    revocation_epoch: u64,
}

impl fmt::Debug for CredentialRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialRecord")
            .field("account_id", &self.account_id)
            .field("public_key", &"<redacted>")
            .field("algorithm", &self.algorithm)
            .field("discoverable", &self.discoverable)
            .field("backup_eligible", &self.backup_eligible)
            .field("backup_state", &self.backup_state)
            .field("sign_count", &self.sign_count)
            .field("anomaly_count", &self.anomaly_count)
            .field("revoked", &self.revoked)
            .field("revocation_epoch", &self.revocation_epoch)
            .finish()
    }
}

struct InitialTokenRecord {
    account_id: AccountId,
    tag: Tag,
    expires_at_unix_seconds: i64,
    /// Epoch thu hồi tài khoản tại lúc cấp token. Thu hồi tài khoản tăng
    /// epoch nên token cấp trước thu hồi bị cắt ở cả begin lẫn commit,
    /// kể cả khi thu hồi xảy ra ở instance khác cùng registry.
    account_epoch: u64,
    used_by_ceremony: Option<CeremonyId>,
    /// Token bị huỷ bởi thu hồi tài khoản khi chưa dùng.
    revoked: bool,
}

impl fmt::Debug for InitialTokenRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InitialTokenRecord")
            .field("account_id", &self.account_id)
            .field("tag", &self.tag)
            .field("expires_at_unix_seconds", &self.expires_at_unix_seconds)
            .field("account_epoch", &self.account_epoch)
            .field("used_by_ceremony", &self.used_by_ceremony)
            .field("revoked", &self.revoked)
            .finish()
    }
}

/// Dịch vụ passkey trong bộ nhớ, một tiến trình. Mọi thao tác qua `&mut
/// self` nên đốt ceremony, cập nhật bộ đếm và cấp bằng chứng không xen kẽ
/// nhau trong một tiến trình; nhiều tiến trình/CSDL thật cần giao dịch
/// nguyên tử (chưa chứng minh ở spike này). [`RevocationRegistry`] dùng
/// chung với dịch vụ thiết bị mô phỏng một giao dịch CSDL cho thu hồi.
pub struct PasskeyService<R, T, C, V> {
    pub(crate) random: R,
    pub(crate) tagger: T,
    clock: C,
    pub(crate) verifier: V,
    issuer_id: String,
    rp_id: String,
    allowed_origins: Vec<String>,
    registry: RevocationRegistry,
    pub(crate) ceremonies: CeremonyStore,
    credentials: HashMap<Vec<u8>, CredentialRecord>,
    credentials_by_account: HashMap<AccountId, HashSet<Vec<u8>>>,
    credentials_by_public_key: HashMap<Vec<u8>, Vec<u8>>,
    initial_tokens: HashMap<InitialTokenId, InitialTokenRecord>,
    authentication_ids_seen: HashSet<AuthenticationId>,
}

impl<R: RandomSource, T: Tagger, C: Clock, V: PasskeyVerifier> PasskeyService<R, T, C, V> {
    /// Tạo dịch vụ với issuer/service id chặt, rp_id (host thường, không
    /// public suffix/IP), danh sách origin được phép (`https://host[:port]`,
    /// khớp tuyệt đối, host bằng rp_id hoặc là subdomain của rp_id),
    /// registry thu hồi dùng chung và các trait tiêm vào. Danh sách origin
    /// rỗng thì không dựng được service; registry đã gắn issuer/rp khác
    /// cũng không dựng được.
    ///
    /// # Errors
    ///
    /// Xem [`PasskeyConfigError`].
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        random: R,
        tagger: T,
        clock: C,
        verifier: V,
        issuer_id: impl Into<String>,
        rp_id: impl Into<String>,
        allowed_origins: Vec<String>,
        registry: RevocationRegistry,
    ) -> Result<Self, PasskeyConfigError> {
        let issuer_id = issuer_id.into();
        if !is_valid_service_id(&issuer_id) {
            return Err(PasskeyConfigError::InvalidIssuerId);
        }
        let rp_id = rp_id.into();
        if !is_valid_rp_id(&rp_id) {
            return Err(PasskeyConfigError::InvalidRpId);
        }
        if allowed_origins.is_empty() {
            return Err(PasskeyConfigError::EmptyOrigins);
        }
        for origin in &allowed_origins {
            let host = parse_origin_host(origin).ok_or(PasskeyConfigError::InvalidOrigin)?;
            if host != rp_id
                && !host
                    .strip_suffix(&rp_id)
                    .is_some_and(|prefix| prefix.ends_with('.'))
            {
                return Err(PasskeyConfigError::OriginRpMismatch);
            }
        }
        if !registry.bind(&issuer_id, &rp_id) {
            return Err(PasskeyConfigError::RegistryMismatch);
        }
        Ok(Self {
            random,
            tagger,
            clock,
            verifier,
            issuer_id,
            rp_id,
            allowed_origins,
            registry,
            ceremonies: CeremonyStore::default(),
            credentials: HashMap::new(),
            credentials_by_account: HashMap::new(),
            credentials_by_public_key: HashMap::new(),
            initial_tokens: HashMap::new(),
            authentication_ids_seen: HashSet::new(),
        })
    }

    /// Issuer/service id của service.
    #[must_use]
    pub fn issuer_id(&self) -> &str {
        &self.issuer_id
    }

    /// rp_id của service.
    #[must_use]
    pub fn rp_id(&self) -> &str {
        &self.rp_id
    }

    /// Cấp token tạo tài khoản một lần cho tài khoản **chưa từng** có
    /// credential — kiểm cả store cục bộ lẫn registry dùng chung, nên
    /// instance passkey thứ hai cùng registry không cấp được Initial cho
    /// tài khoản đã đăng ký/thu hồi ở instance đầu. Chỉ tầng trên đã xác
    /// thực luồng tạo tài khoản mới được gọi (spike không kiểm chứng được
    /// người gọi — cổng production: hàm này không được lộ ra API chưa xác
    /// thực). Service chỉ lưu thẻ của bí mật token kèm epoch thu hồi tài
    /// khoản hiện tại; token gắn tài khoản, hết hạn cứng sau `ttl_seconds`
    /// (kiểm tại begin và commit), dùng đúng một lần để mở ceremony đăng
    /// ký đầu tiên.
    ///
    /// # Errors
    ///
    /// Xem [`InitialTokenError`].
    pub fn issue_initial_registration_token(
        &mut self,
        account_id: AccountId,
        ttl_seconds: i64,
    ) -> Result<InitialRegistrationToken, InitialTokenError> {
        if !(MIN_INITIAL_TOKEN_TTL_SECONDS..=MAX_INITIAL_TOKEN_TTL_SECONDS).contains(&ttl_seconds) {
            return Err(InitialTokenError::InvalidTtl);
        }
        if self.ever_registered(&account_id) {
            return Err(InitialTokenError::AccountAlreadyRegistered);
        }
        let now = self.clock.now_unix_seconds();
        let expires_at = now
            .checked_add(ttl_seconds)
            .ok_or(InitialTokenError::ClockOutOfRange)?;
        let tokens = &self.initial_tokens;
        let token_id = InitialTokenId(draw_fresh(&mut self.random, |bytes| {
            tokens.contains_key(&InitialTokenId(*bytes))
        })?);
        let secret = draw_fresh(&mut self.random, |_| false)?;
        let tag = self.initial_token_tag(token_id, &account_id, &secret);
        let account_epoch = self.registry.account_epoch(&account_id);
        self.initial_tokens.insert(
            token_id,
            InitialTokenRecord {
                account_id: account_id.clone(),
                tag,
                expires_at_unix_seconds: expires_at,
                account_epoch,
                used_by_ceremony: None,
                revoked: false,
            },
        );
        Ok(InitialRegistrationToken {
            token_id,
            account_id,
            secret,
            expires_at_unix_seconds: expires_at,
        })
    }

    fn initial_token_tag(
        &self,
        token_id: InitialTokenId,
        account_id: &AccountId,
        secret: &[u8; 32],
    ) -> Tag {
        let mut context = Vec::new();
        for part in [
            INITIAL_REGISTRATION_TOKEN_DOMAIN,
            self.issuer_id.as_bytes(),
            self.rp_id.as_bytes(),
            token_id.as_bytes().as_slice(),
            account_id.as_str().as_bytes(),
        ] {
            context.extend_from_slice(&u64::try_from(part.len()).unwrap_or(u64::MAX).to_le_bytes());
            context.extend_from_slice(part);
        }
        self.tagger.tag(&context, secret)
    }

    /// Bắt đầu ceremony đăng ký cho tài khoản đã được ủy quyền tường minh,
    /// gắn phiên khởi tạo phía server. Đăng ký đầu tiên chỉ bằng token tạo
    /// tài khoản một lần còn hạn, đúng tài khoản, chưa dùng/chưa bị huỷ,
    /// epoch token khớp epoch thu hồi tài khoản hiện tại trong registry
    /// (token cấp trước thu hồi tài khoản bị từ chối), và tài khoản chưa
    /// từng có credential ở store cục bộ lẫn registry dùng chung; thêm
    /// credential chỉ bằng bằng chứng mục
    /// đích `CredentialEnrollment` còn tươi, đúng issuer/rp, credential
    /// chưa thu hồi và epoch khớp registry hiện tại. Ceremony đăng ký đang
    /// active cũ của cùng tài khoản bị supersede; begin hỏng không
    /// supersede ceremony cũ. Bằng chứng/token bị tiêu thụ theo `move` kể
    /// cả khi begin hỏng entropy.
    ///
    /// # Errors
    ///
    /// [`BeginCeremonyError::RegistrationNotAuthorized`] khi ủy quyền không
    /// còn hiệu lực; [`BeginCeremonyError::Entropy`] hoặc
    /// [`BeginCeremonyError::ClockOutOfRange`].
    pub fn begin_registration(
        &mut self,
        authorization: RegistrationAuthorization,
        initiating_session: InitiatingSessionId,
    ) -> Result<IssuedCeremony, BeginCeremonyError> {
        let now = self.clock.now_unix_seconds();
        let (account_id, authorizing_credential_id, authorizing_epoch, initial_token_id) =
            match &authorization {
                RegistrationAuthorization::InitialAccountCreation(token) => {
                    // Tính đúng một thẻ kể cả token không tồn tại.
                    let presented_tag =
                        self.initial_token_tag(token.token_id, &token.account_id, &token.secret);
                    let record = self.initial_tokens.get(&token.token_id);
                    let tag_matches = record.is_some_and(|record| {
                        constant_time_eq(presented_tag.as_bytes(), record.tag.as_bytes())
                    });
                    let ever_registered = self.ever_registered(&token.account_id);
                    let current_epoch = self.registry.account_epoch(&token.account_id);
                    let valid = record.is_some_and(|record| {
                        record.account_id == token.account_id
                            && record.used_by_ceremony.is_none()
                            && !record.revoked
                            && record.account_epoch == current_epoch
                            && now < record.expires_at_unix_seconds
                    }) && tag_matches
                        && !ever_registered;
                    if !valid {
                        return Err(BeginCeremonyError::RegistrationNotAuthorized);
                    }
                    (token.account_id.clone(), None, None, Some(token.token_id))
                }
                RegistrationAuthorization::ExistingAuthentication(proof) => {
                    if proof.purpose != ProofPurpose::CredentialEnrollment
                        || proof.initiating_session != initiating_session
                        || proof.issuer_id != self.issuer_id
                        || proof.rp_id != self.rp_id
                        || !self.registry.proof_is_current(proof)
                        || !proof_is_fresh(proof, now)
                    {
                        return Err(BeginCeremonyError::RegistrationNotAuthorized);
                    }
                    (
                        proof.account_id.clone(),
                        Some(proof.credential_id.as_bytes().to_vec()),
                        Some(proof.credential_epoch),
                        None,
                    )
                }
            };
        if self.effective_credential_count(&account_id) >= MAX_CREDENTIALS_PER_ACCOUNT {
            return Err(BeginCeremonyError::RegistrationNotAuthorized);
        }
        let account_epoch = self.registry.account_epoch(&account_id);
        let issued = self.ceremonies.begin(
            &mut self.random,
            &self.clock,
            CeremonyBegin {
                kind: CeremonyKind::Registration,
                account_id: Some(account_id),
                purpose: ProofPurpose::SessionIssue,
                initiating_session,
                issuer_id: self.issuer_id.clone(),
                rp_id: self.rp_id.clone(),
                account_epoch,
                authorizing_credential_id,
                authorizing_credential_epoch: authorizing_epoch,
                initial_token_id,
            },
        )?;
        if let Some(token_id) = initial_token_id
            && let Some(record) = self.initial_tokens.get_mut(&token_id)
        {
            record.used_by_ceremony = Some(issued.ceremony_id());
        }
        Ok(issued)
    }

    /// Bắt đầu ceremony xác thực gắn tài khoản, mục đích duy nhất của bằng
    /// chứng và phiên khởi tạo. Tài khoản đúng định dạng luôn được dựng
    /// ceremony, kể cả khi chưa có credential nào, để không lộ tài khoản
    /// tồn tại qua hành vi begin.
    ///
    /// # Errors
    ///
    /// Như [`PasskeyService::begin_registration`].
    pub fn begin_authentication(
        &mut self,
        account_id: AccountId,
        purpose: ProofPurpose,
        initiating_session: InitiatingSessionId,
    ) -> Result<IssuedCeremony, BeginCeremonyError> {
        let account_epoch = self.registry.account_epoch(&account_id);
        self.ceremonies.begin(
            &mut self.random,
            &self.clock,
            CeremonyBegin {
                kind: CeremonyKind::Authentication,
                account_id: Some(account_id),
                purpose,
                initiating_session,
                issuer_id: self.issuer_id.clone(),
                rp_id: self.rp_id.clone(),
                account_epoch,
                authorizing_credential_id: None,
                authorizing_credential_epoch: None,
                initial_token_id: None,
            },
        )
    }

    /// Bắt đầu ceremony xác thực usernameless (discoverable credential),
    /// gắn mục đích và phiên khởi tạo. Không supersede ceremony nào và
    /// không bị supersede; vì vậy kẻ tấn công gọi lặp lại sẽ làm store
    /// phình (PoC farming trong test, rate limit là cổng chặn production).
    ///
    /// # Errors
    ///
    /// Như [`PasskeyService::begin_registration`].
    pub fn begin_authentication_usernameless(
        &mut self,
        purpose: ProofPurpose,
        initiating_session: InitiatingSessionId,
    ) -> Result<IssuedCeremony, BeginCeremonyError> {
        self.ceremonies.begin(
            &mut self.random,
            &self.clock,
            CeremonyBegin {
                kind: CeremonyKind::Authentication,
                account_id: None,
                purpose,
                initiating_session,
                issuer_id: self.issuer_id.clone(),
                rp_id: self.rp_id.clone(),
                account_epoch: 0,
                authorizing_credential_id: None,
                authorizing_credential_epoch: None,
                initial_token_id: None,
            },
        )
    }

    fn credential_count(&self, account_id: &AccountId) -> usize {
        self.credentials_by_account
            .get(account_id)
            .map_or(0, HashSet::len)
    }

    /// Tài khoản từng có credential ở store cục bộ **hoặc** registry dùng
    /// chung (instance khác cùng issuer/rp, kể cả đã thu hồi toàn bộ).
    /// Cổng Initial (cấp token, begin, commit) luôn dùng kiểm tra này,
    /// không chỉ nhìn store cục bộ.
    fn ever_registered(&self, account_id: &AccountId) -> bool {
        self.credential_count(account_id) > 0 || self.registry.ever_registered_account(account_id)
    }

    /// Số credential của tài khoản cho trần/tài khoản: lớn hơn trong hai
    /// nguồn store cục bộ và registry dùng chung, để instance thứ hai
    /// không nhân trần lên theo số instance.
    fn effective_credential_count(&self, account_id: &AccountId) -> usize {
        self.credential_count(account_id)
            .max(self.registry.account_credential_count(account_id))
    }

    /// Hoàn tất đăng ký từ đúng phiên khởi tạo: kiểm mọi trường claims đối
    /// chiếu ceremony/cấu hình, gọi verifier đúng một lần (cấu trúc hợp
    /// lệ), đọc lại đồng hồ sau verifier và sau entropy trước commit.
    /// Ceremony bị đốt **trước** verifier/entropy/đồng hồ nên panic của
    /// implementation tiêm vào không làm ceremony dùng lại được; claims
    /// malformed không đốt ceremony, không gọi verifier. Tại commit kiểm
    /// lại epoch thu hồi/token một lần (chưa bị huỷ, epoch token khớp,
    /// **hạn token là hạn cứng**: hết hạn sau begin vẫn bị từ chối tại
    /// commit, tài khoản vẫn chưa từng có credential ở registry)/trùng
    /// credential ID ở store cục bộ lẫn registry (ID đã thu hồi không
    /// sống lại, registry không ghi đè/reset epoch) + khoá công khai
    /// canonical/trần credential/cờ BE-BS. Thành công lưu credential và
    /// trả [`PasskeyAuthentication`] mục đích `SessionIssue`.
    ///
    /// # Errors
    ///
    /// Xem [`PasskeyError`]; API chưa xác thực phải gộp thành thông báo
    /// chung.
    pub fn finish_registration(
        &mut self,
        ceremony_id: CeremonyId,
        initiating_session: InitiatingSessionId,
        claims: RegistrationClaims,
    ) -> Result<PasskeyAuthentication, PasskeyError> {
        if !valid_len(&claims.credential_id, MAX_CREDENTIAL_ID_BYTES)
            || !valid_len(&claims.public_key, MAX_PUBLIC_KEY_BYTES)
            || !valid_len(&claims.signature, MAX_SIGNATURE_BYTES)
            || claims.rp_id.len() > MAX_RP_ID_BYTES
            || claims.origin.len() > MAX_ORIGIN_BYTES
        {
            return Err(PasskeyError::Malformed);
        }
        // Ảnh chụp ceremony rồi đốt ngay, trước verifier/entropy/đồng hồ.
        let ceremony = self.ceremonies.get(ceremony_id).cloned();
        self.ceremonies.burn(ceremony_id);
        let now = self.clock.now_unix_seconds();
        let pre_error =
            self.registration_pre_error(ceremony.as_ref(), initiating_session, &claims, now);
        let expectation = RegistrationExpectation {
            ceremony_id,
            account_id: ceremony
                .as_ref()
                .and_then(|record| record.account_id.as_ref()),
            challenge: ceremony
                .as_ref()
                .map_or(DUMMY_CHALLENGE, |record| record.challenge),
            rp_id: &self.rp_id,
            allowed_origins: &self.allowed_origins,
        };
        let verification = self.verifier.verify_registration(&expectation, &claims);
        if let Some(error) = pre_error {
            return Err(error);
        }
        verification?;
        let ceremony = ceremony.ok_or(PasskeyError::CeremonyNotFound)?;
        let account_id = ceremony
            .account_id
            .clone()
            .ok_or(PasskeyError::AccountMismatch)?;
        // Kiểm lại tại commit: thu hồi/token/trùng/trần có thể đã đổi.
        if let Some(error) = self.registration_commit_error(
            ceremony_id,
            &ceremony,
            &account_id,
            &claims,
            self.clock.now_unix_seconds(),
        ) {
            return Err(error);
        }
        if self.clock.now_unix_seconds() >= ceremony.expires_at_unix_seconds {
            return Err(PasskeyError::CeremonyExpired);
        }
        let authentication_id = self.draw_authentication_id()?;
        let authenticated_at = self.clock.now_unix_seconds();
        if authenticated_at >= ceremony.expires_at_unix_seconds {
            return Err(PasskeyError::CeremonyExpired);
        }
        if let Some(error) = self.registration_commit_error(
            ceremony_id,
            &ceremony,
            &account_id,
            &claims,
            authenticated_at,
        ) {
            return Err(error);
        }
        // Registry trước, fail-closed: credential ID đã tồn tại/đã thu hồi
        // trong registry dùng chung thì không ghi đè, không reset epoch và
        // không lưu bản ghi cục bộ.
        if !self.registry.register_credential(
            &account_id,
            &claims.credential_id,
            canonical_public_key(&claims.public_key),
        ) {
            return Err(PasskeyError::CredentialAlreadyRegistered);
        }
        let (account_epoch, credential_epoch) = self
            .registry
            .active_epochs(&account_id, &claims.credential_id)
            .ok_or(PasskeyError::AuthorizingCredentialRevoked)?;
        self.credentials_by_account
            .entry(account_id.clone())
            .or_default()
            .insert(claims.credential_id.clone());
        self.credentials_by_public_key.insert(
            canonical_public_key(&claims.public_key).to_vec(),
            claims.credential_id.clone(),
        );
        self.credentials.insert(
            claims.credential_id.clone(),
            CredentialRecord {
                account_id: account_id.clone(),
                public_key: claims.public_key,
                algorithm: claims.algorithm,
                discoverable: claims.discoverable,
                backup_eligible: claims.backup_eligible,
                backup_state: claims.backup_state,
                sign_count: claims.sign_count,
                anomaly_count: 0,
                revoked: false,
                revocation_epoch: 0,
            },
        );
        Ok(PasskeyAuthentication {
            authentication_id,
            account_id,
            credential_id: CredentialId(claims.credential_id),
            authenticated_at_unix_seconds: authenticated_at,
            user_verified: true,
            backup_eligible: claims.backup_eligible,
            backup_state: claims.backup_state,
            issuer_id: self.issuer_id.clone(),
            rp_id: self.rp_id.clone(),
            purpose: ceremony.purpose,
            initiating_session: ceremony.initiating_session,
            account_epoch,
            credential_epoch,
        })
    }

    fn registration_commit_error(
        &self,
        ceremony_id: CeremonyId,
        ceremony: &CeremonyRecord,
        account_id: &AccountId,
        claims: &RegistrationClaims,
        now: i64,
    ) -> Option<PasskeyError> {
        if ceremony.issuer_id != self.issuer_id || ceremony.rp_id != self.rp_id {
            return Some(PasskeyError::RegistrationNotAuthorized);
        }
        if self.registry.account_epoch(account_id) != ceremony.account_epoch {
            return Some(PasskeyError::AuthorizingCredentialRevoked);
        }
        if let Some(token_id) = ceremony.initial_token_id {
            // Hạn token là hạn cứng tại commit: token hết hạn sau begin
            // (TTL token có thể ngắn hơn TTL ceremony), bị huỷ bởi thu hồi
            // tài khoản, hoặc epoch token lệch epoch hiện tại đều bị từ
            // chối dù ceremony còn hạn. Ever-registered kiểm cả registry
            // dùng chung (instance khác có thể đã trồng credential).
            let token_ok = self.initial_tokens.get(&token_id).is_some_and(|record| {
                record.account_id == *account_id
                    && record.used_by_ceremony == Some(ceremony_id)
                    && !record.revoked
                    && record.account_epoch == ceremony.account_epoch
                    && now < record.expires_at_unix_seconds
            });
            if !token_ok || self.ever_registered(account_id) {
                return Some(PasskeyError::RegistrationNotAuthorized);
            }
        }
        if let (Some(credential_id), Some(epoch)) = (
            &ceremony.authorizing_credential_id,
            ceremony.authorizing_credential_epoch,
        ) && self.registry.active_epochs(account_id, credential_id)
            != Some((ceremony.account_epoch, epoch))
        {
            return Some(PasskeyError::AuthorizingCredentialRevoked);
        }
        if self.credentials.contains_key(&claims.credential_id)
            || self.registry.credential_registered(&claims.credential_id)
        {
            return Some(PasskeyError::CredentialAlreadyRegistered);
        }
        if self
            .credentials_by_public_key
            .contains_key(canonical_public_key(&claims.public_key))
            || self
                .registry
                .public_key_registered(canonical_public_key(&claims.public_key))
        {
            return Some(PasskeyError::DuplicatePublicKey);
        }
        if self.effective_credential_count(account_id) >= MAX_CREDENTIALS_PER_ACCOUNT {
            return Some(PasskeyError::TooManyCredentials);
        }
        if claims.backup_state && !claims.backup_eligible {
            return Some(PasskeyError::BackupFlagViolation);
        }
        None
    }

    /// Hoàn tất xác thực từ đúng phiên khởi tạo: kiểm mọi trường claims đối
    /// chiếu ceremony, cấu hình và bản ghi credential; verifier nhận khoá +
    /// thuật toán đã lưu và được gọi đúng một lần khi cấu trúc hợp lệ (bản
    /// ghi giả khi không tìm thấy). Ceremony đốt trước verifier/entropy.
    /// Tài khoản lấy từ bản ghi credential. BE bất biến, BS chỉ khi BE.
    /// Bộ đếm chữ ký chỉ cập nhật trong cùng commit cấp bằng chứng: `0 ->
    /// 0` giữ 0, `0 -> n>0` và `n>0 -> m>n` cập nhật, `n>0 -> m<=n` (kể cả
    /// `MAX -> MAX`) bị từ chối, tăng anomaly, không tự thu hồi — đường
    /// thoát khi credential kẹt ở MAX/anomaly là cổng chờ PO. Lỗi entropy
    /// giữ nguyên bộ đếm nhưng ceremony đã bị đốt. `authenticated_at` là
    /// mốc commit (đồng hồ đọc lại sau entropy).
    ///
    /// # Errors
    ///
    /// Xem [`PasskeyError`]; API chưa xác thực phải gộp thành thông báo
    /// chung.
    pub fn finish_authentication(
        &mut self,
        ceremony_id: CeremonyId,
        initiating_session: InitiatingSessionId,
        claims: AuthenticationClaims,
    ) -> Result<PasskeyAuthentication, PasskeyError> {
        if !valid_len(&claims.credential_id, MAX_CREDENTIAL_ID_BYTES)
            || !valid_len(&claims.signature, MAX_SIGNATURE_BYTES)
            || claims.rp_id.len() > MAX_RP_ID_BYTES
            || claims.origin.len() > MAX_ORIGIN_BYTES
        {
            return Err(PasskeyError::Malformed);
        }
        let ceremony = self.ceremonies.get(ceremony_id).cloned();
        self.ceremonies.burn(ceremony_id);
        let now = self.clock.now_unix_seconds();
        let credential = self.credentials.get(&claims.credential_id);
        let credential_snapshot = credential.map(|record| {
            (
                record.account_id.clone(),
                record.public_key.clone(),
                record.algorithm,
                record.sign_count,
                record.revocation_epoch,
                record.revoked,
            )
        });
        let pre_error = self.authentication_pre_error(
            ceremony.as_ref(),
            credential,
            initiating_session,
            &claims,
            now,
        );
        let expectation = AuthenticationExpectation {
            ceremony_id,
            account_id: ceremony
                .as_ref()
                .and_then(|record| record.account_id.as_ref()),
            challenge: ceremony
                .as_ref()
                .map_or(DUMMY_CHALLENGE, |record| record.challenge),
            rp_id: &self.rp_id,
            allowed_origins: &self.allowed_origins,
        };
        let (stored_public_key, stored_algorithm) = credential_snapshot.as_ref().map_or(
            (DUMMY_PUBLIC_KEY.as_slice(), CoseAlgorithm::Es256),
            |snapshot| (snapshot.1.as_slice(), snapshot.2),
        );
        let verification = self.verifier.verify_authentication(
            &expectation,
            &claims,
            stored_public_key,
            stored_algorithm,
        );
        if let Some(error) = pre_error {
            return Err(error);
        }
        verification?;
        let ceremony = ceremony.ok_or(PasskeyError::CeremonyNotFound)?;
        if self.clock.now_unix_seconds() >= ceremony.expires_at_unix_seconds {
            return Err(PasskeyError::CeremonyExpired);
        }
        // Bộ đếm chỉ xét sau khi chữ ký hợp lệ: claims chưa xác thực không
        // được tăng anomaly của credential nạn nhân.
        let stored_count = credential_snapshot
            .as_ref()
            .map_or(0, |snapshot| snapshot.3);
        if stored_count > 0 && claims.sign_count <= stored_count {
            if let Some(record) = self.credentials.get_mut(&claims.credential_id) {
                record.anomaly_count = record.anomaly_count.saturating_add(1);
            }
            return Err(PasskeyError::CounterRollback);
        }
        let authentication_id = self.draw_authentication_id()?;
        let authenticated_at = self.clock.now_unix_seconds();
        if authenticated_at >= ceremony.expires_at_unix_seconds {
            return Err(PasskeyError::CeremonyExpired);
        }
        // Kiểm lại thu hồi/epoch tại commit.
        let (account_id, _, _, _, snapshot_epoch, _) =
            credential_snapshot.ok_or(PasskeyError::CredentialNotFound)?;
        let Some((account_epoch, credential_epoch)) = self
            .registry
            .active_epochs(&account_id, &claims.credential_id)
        else {
            return Err(PasskeyError::CredentialRevoked);
        };
        if credential_epoch != snapshot_epoch {
            return Err(PasskeyError::CredentialRevoked);
        }
        if ceremony.account_id.is_some() && account_epoch != ceremony.account_epoch {
            return Err(PasskeyError::AuthorizingCredentialRevoked);
        }
        let record = self
            .credentials
            .get_mut(&claims.credential_id)
            .ok_or(PasskeyError::CredentialNotFound)?;
        if record.revoked {
            return Err(PasskeyError::CredentialRevoked);
        }
        record.sign_count = claims.sign_count;
        record.backup_state = claims.backup_state;
        Ok(PasskeyAuthentication {
            authentication_id,
            account_id,
            credential_id: CredentialId(claims.credential_id),
            authenticated_at_unix_seconds: authenticated_at,
            user_verified: true,
            backup_eligible: claims.backup_eligible,
            backup_state: claims.backup_state,
            issuer_id: self.issuer_id.clone(),
            rp_id: self.rp_id.clone(),
            purpose: ceremony.purpose,
            initiating_session: ceremony.initiating_session,
            account_epoch,
            credential_epoch,
        })
    }

    /// Thu hồi một credential: tăng epoch thu hồi trong registry dùng
    /// chung (cắt mọi bằng chứng/phiên mang epoch cũ ở cả hai service) và
    /// đốt mọi ceremony đang chờ của tài khoản. Credential ID đã thu hồi
    /// vẫn bị chiếm chỗ toàn cục trong registry, không đăng ký lại được
    /// kể cả qua instance passkey khác cùng registry.
    ///
    /// # Errors
    ///
    /// [`PasskeyError::CredentialNotFound`] khi không có credential này.
    pub fn revoke_credential(&mut self, credential_id: &CredentialId) -> Result<(), PasskeyError> {
        let account_id = {
            let record = self
                .credentials
                .get_mut(credential_id.as_bytes())
                .ok_or(PasskeyError::CredentialNotFound)?;
            if !record.revoked {
                record.revoked = true;
                record.revocation_epoch = record.revocation_epoch.saturating_add(1);
            }
            record.account_id.clone()
        };
        self.registry.revoke_credential(credential_id.as_bytes());
        self.ceremonies.revoke_account_ceremonies(&account_id);
        Ok(())
    }

    /// Thu hồi mọi credential của một tài khoản qua chỉ mục: tăng epoch
    /// tài khoản + từng credential trong registry, đốt mọi ceremony đang
    /// chờ của tài khoản và **huỷ mọi token Initial chưa dùng** của tài
    /// khoản (token đã mở ceremony cũng bị cắt bởi epoch tại commit); trả
    /// số credential mới bị thu hồi. Token cấp trước thu hồi không trồng
    /// được credential sau thu hồi, kể cả khi tài khoản chưa từng có
    /// credential. Đăng ký lại sau thu hồi toàn bộ không tự mở: cần luồng
    /// khôi phục riêng chờ PO.
    pub fn revoke_credentials_for_account(&mut self, account_id: &AccountId) -> usize {
        let mut revoked = 0;
        if let Some(ids) = self.credentials_by_account.get(account_id) {
            let ids: Vec<Vec<u8>> = ids.iter().cloned().collect();
            for id in ids {
                if let Some(record) = self.credentials.get_mut(&id)
                    && !record.revoked
                {
                    record.revoked = true;
                    record.revocation_epoch = record.revocation_epoch.saturating_add(1);
                    revoked += 1;
                }
            }
        }
        self.registry.revoke_account(account_id);
        self.ceremonies.revoke_account_ceremonies(account_id);
        for record in self.initial_tokens.values_mut() {
            if record.account_id == *account_id && record.used_by_ceremony.is_none() {
                record.revoked = true;
            }
        }
        revoked
    }

    /// Thông tin credential đã lưu, nếu có.
    #[must_use]
    pub fn credential_info(&self, credential_id: &CredentialId) -> Option<CredentialInfo> {
        self.credentials
            .get(credential_id.as_bytes())
            .map(|record| CredentialInfo {
                credential_id: credential_id.clone(),
                account_id: record.account_id.clone(),
                algorithm: record.algorithm,
                discoverable: record.discoverable,
                backup_eligible: record.backup_eligible,
                backup_state: record.backup_state,
                sign_count: record.sign_count,
                anomaly_count: record.anomaly_count,
                revoked: record.revoked,
                revocation_epoch: record.revocation_epoch,
            })
    }

    fn draw_authentication_id(&mut self) -> Result<AuthenticationId, EntropyUnavailable> {
        let seen = &self.authentication_ids_seen;
        let id = AuthenticationId(draw_fresh(&mut self.random, |bytes| {
            seen.contains(&AuthenticationId(*bytes))
        })?);
        self.authentication_ids_seen.insert(id);
        Ok(id)
    }

    fn registration_pre_error(
        &self,
        ceremony: Option<&CeremonyRecord>,
        initiating_session: InitiatingSessionId,
        claims: &RegistrationClaims,
        now: i64,
    ) -> Option<PasskeyError> {
        let ceremony = match ceremony {
            None => return Some(PasskeyError::CeremonyNotFound),
            Some(record) => record,
        };
        if let Some(error) = ceremony_state_error(ceremony, CeremonyKind::Registration, now) {
            return Some(error);
        }
        if ceremony.initiating_session != initiating_session {
            return Some(PasskeyError::InitiatingSessionMismatch);
        }
        let Some(account_id) = &ceremony.account_id else {
            return Some(PasskeyError::AccountMismatch);
        };
        if ceremony.issuer_id != self.issuer_id || ceremony.rp_id != self.rp_id {
            return Some(PasskeyError::RegistrationNotAuthorized);
        }
        if self.registry.account_epoch(account_id) != ceremony.account_epoch {
            return Some(PasskeyError::AuthorizingCredentialRevoked);
        }
        if let (Some(credential_id), Some(epoch)) = (
            &ceremony.authorizing_credential_id,
            ceremony.authorizing_credential_epoch,
        ) && self.registry.active_epochs(account_id, credential_id)
            != Some((ceremony.account_epoch, epoch))
        {
            return Some(PasskeyError::AuthorizingCredentialRevoked);
        }
        if claims.challenge != ceremony.challenge {
            return Some(PasskeyError::ChallengeMismatch);
        }
        if let Some(error) = self.common_claims_error(
            &claims.rp_id,
            &claims.origin,
            claims.ceremony_type,
            ClientDataType::Create,
            claims.user_present,
            claims.user_verified,
        ) {
            return Some(error);
        }
        if !claims.algorithm.is_allowed() {
            return Some(PasskeyError::UnsupportedAlgorithm);
        }
        if claims.backup_state && !claims.backup_eligible {
            return Some(PasskeyError::BackupFlagViolation);
        }
        if self.credentials.contains_key(&claims.credential_id)
            || self.registry.credential_registered(&claims.credential_id)
        {
            return Some(PasskeyError::CredentialAlreadyRegistered);
        }
        if self
            .credentials_by_public_key
            .contains_key(canonical_public_key(&claims.public_key))
            || self
                .registry
                .public_key_registered(canonical_public_key(&claims.public_key))
        {
            return Some(PasskeyError::DuplicatePublicKey);
        }
        if self.effective_credential_count(account_id) >= MAX_CREDENTIALS_PER_ACCOUNT {
            return Some(PasskeyError::TooManyCredentials);
        }
        None
    }

    fn authentication_pre_error(
        &self,
        ceremony: Option<&CeremonyRecord>,
        credential: Option<&CredentialRecord>,
        initiating_session: InitiatingSessionId,
        claims: &AuthenticationClaims,
        now: i64,
    ) -> Option<PasskeyError> {
        let ceremony = match ceremony {
            None => return Some(PasskeyError::CeremonyNotFound),
            Some(record) => record,
        };
        if let Some(error) = ceremony_state_error(ceremony, CeremonyKind::Authentication, now) {
            return Some(error);
        }
        if ceremony.initiating_session != initiating_session {
            return Some(PasskeyError::InitiatingSessionMismatch);
        }
        if ceremony.issuer_id != self.issuer_id || ceremony.rp_id != self.rp_id {
            return Some(PasskeyError::RpIdMismatch);
        }
        let credential = match credential {
            None => return Some(PasskeyError::CredentialNotFound),
            Some(record) => record,
        };
        if credential.revoked
            || self
                .registry
                .active_epochs(&credential.account_id, &claims.credential_id)
                .is_none()
        {
            return Some(PasskeyError::CredentialRevoked);
        }
        match &ceremony.account_id {
            Some(account) if *account != credential.account_id => {
                return Some(PasskeyError::AccountMismatch);
            }
            Some(_)
                if self.registry.account_epoch(&credential.account_id)
                    != ceremony.account_epoch =>
            {
                return Some(PasskeyError::AuthorizingCredentialRevoked);
            }
            None if !credential.discoverable => {
                return Some(PasskeyError::CredentialNotDiscoverable);
            }
            _ => {}
        }
        if let Some(user_handle) = &claims.user_handle
            && *user_handle != credential.account_id
        {
            return Some(PasskeyError::UserHandleMismatch);
        }
        if claims.challenge != ceremony.challenge {
            return Some(PasskeyError::ChallengeMismatch);
        }
        if claims.backup_eligible != credential.backup_eligible
            || (claims.backup_state && !claims.backup_eligible)
        {
            return Some(PasskeyError::BackupFlagViolation);
        }
        self.common_claims_error(
            &claims.rp_id,
            &claims.origin,
            claims.ceremony_type,
            ClientDataType::Get,
            claims.user_present,
            claims.user_verified,
        )
    }

    fn common_claims_error(
        &self,
        rp_id: &str,
        origin: &str,
        ceremony_type: ClientDataType,
        expected_type: ClientDataType,
        user_present: bool,
        user_verified: bool,
    ) -> Option<PasskeyError> {
        if rp_id != self.rp_id {
            return Some(PasskeyError::RpIdMismatch);
        }
        if !self.allowed_origins.iter().any(|allowed| allowed == origin) {
            return Some(PasskeyError::OriginNotAllowed);
        }
        if ceremony_type != expected_type {
            return Some(PasskeyError::CeremonyTypeMismatch);
        }
        if !user_present {
            return Some(PasskeyError::UserPresenceRequired);
        }
        if !user_verified {
            return Some(PasskeyError::UserVerificationRequired);
        }
        None
    }
}

pub(crate) fn proof_is_fresh(proof: &PasskeyAuthentication, now: i64) -> bool {
    now.checked_sub(proof.authenticated_at_unix_seconds)
        .is_some_and(|age| (0..=CEREMONY_TTL_SECONDS).contains(&age))
}

/// So sánh thời gian hằng trên thẻ 32 byte. Sản phẩm nên thay bằng
/// `subtle::ConstantTimeEq` đã duyệt (security-rules §1.5).
pub(crate) fn constant_time_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

fn ceremony_state_error(
    ceremony: &CeremonyRecord,
    expected_kind: CeremonyKind,
    now: i64,
) -> Option<PasskeyError> {
    match ceremony.state {
        CeremonyState::Consumed => return Some(PasskeyError::CeremonyAlreadyConsumed),
        CeremonyState::Superseded => return Some(PasskeyError::CeremonySuperseded),
        CeremonyState::Revoked => return Some(PasskeyError::CeremonyRevoked),
        CeremonyState::Active => {}
    }
    if now >= ceremony.expires_at_unix_seconds {
        return Some(PasskeyError::CeremonyExpired);
    }
    if ceremony.kind != expected_kind {
        return Some(PasskeyError::CeremonyKindMismatch);
    }
    None
}

pub(crate) fn valid_len(bytes: &[u8], max: usize) -> bool {
    !bytes.is_empty() && bytes.len() <= max
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::collections::VecDeque;
    use std::rc::Rc;

    const NOW: i64 = 1_700_000_000;
    const RP_ID: &str = "example.com";
    const ORIGIN: &str = "https://example.com";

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

        /// Byte cho một lần begin ceremony: ID 16 rồi challenge 32.
        fn script_ceremony(&mut self, id_byte: u8, challenge_byte: u8) {
            self.push_repeat(id_byte, ID_BYTES);
            self.push_repeat(challenge_byte, CHALLENGE_BYTES);
        }

        /// Byte cho ID bằng chứng khi finish thành công.
        fn script_proof(&mut self, byte: u8) {
            self.push_repeat(byte, ID_BYTES);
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

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum VerifierMode {
        AlwaysOk,
        AlwaysFail,
    }

    /// Test double cho [`PasskeyVerifier`], đếm số lần gọi và ghi lại
    /// khoá/thuật toán đã lưu được đưa vào. KHÔNG phải mật mã, không kiểm
    /// chữ ký thật, tuyệt đối không dùng ngoài test.
    struct FakePasskeyVerifier {
        calls: Cell<usize>,
        mode: Cell<VerifierMode>,
        clock: Rc<Cell<i64>>,
        advance_to: Cell<Option<i64>>,
        panic_next: Cell<bool>,
        last_stored_key: RefCell<Vec<u8>>,
        last_stored_algorithm: Cell<Option<CoseAlgorithm>>,
    }

    impl FakePasskeyVerifier {
        fn on_call(&self) -> Result<(), VerificationFailed> {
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
            }
        }
    }

    impl PasskeyVerifier for FakePasskeyVerifier {
        fn verify_registration(
            &self,
            _expectation: &RegistrationExpectation<'_>,
            _claims: &RegistrationClaims,
        ) -> Result<(), VerificationFailed> {
            self.on_call()
        }

        fn verify_authentication(
            &self,
            _expectation: &AuthenticationExpectation<'_>,
            _claims: &AuthenticationClaims,
            stored_public_key: &[u8],
            stored_algorithm: CoseAlgorithm,
        ) -> Result<(), VerificationFailed> {
            *self.last_stored_key.borrow_mut() = stored_public_key.to_vec();
            self.last_stored_algorithm.set(Some(stored_algorithm));
            self.on_call()
        }
    }

    /// Test double cho [`Tagger`]. KHÔNG phải HMAC/mật mã.
    struct FakeTagger;

    impl Tagger for FakeTagger {
        fn tag(&self, context: &[u8], secret: &[u8]) -> Tag {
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

    type TestService = PasskeyService<ScriptedRandom, FakeTagger, FakeClock, FakePasskeyVerifier>;

    fn init() -> InitiatingSessionId {
        InitiatingSessionId::from_bytes([0x5e; ID_BYTES])
    }

    fn other_init() -> InitiatingSessionId {
        InitiatingSessionId::from_bytes([0x5f; ID_BYTES])
    }

    fn service() -> (TestService, Rc<Cell<i64>>) {
        let clock = Rc::new(Cell::new(NOW));
        let svc = PasskeyService::new(
            ScriptedRandom::default(),
            FakeTagger,
            FakeClock(Rc::clone(&clock)),
            FakePasskeyVerifier {
                calls: Cell::new(0),
                mode: Cell::new(VerifierMode::AlwaysOk),
                clock: Rc::clone(&clock),
                advance_to: Cell::new(None),
                panic_next: Cell::new(false),
                last_stored_key: RefCell::new(Vec::new()),
                last_stored_algorithm: Cell::new(None),
            },
            "duovault-api",
            RP_ID,
            vec![
                ORIGIN.to_string(),
                "https://app.example.com:8443".to_string(),
            ],
            RevocationRegistry::new(),
        )
        .unwrap();
        (svc, clock)
    }

    /// Instance passkey thứ hai cùng issuer/rp dùng chung registry/clock.
    fn service_with_registry(clock: &Rc<Cell<i64>>, registry: RevocationRegistry) -> TestService {
        PasskeyService::new(
            ScriptedRandom::default(),
            FakeTagger,
            FakeClock(Rc::clone(clock)),
            FakePasskeyVerifier {
                calls: Cell::new(0),
                mode: Cell::new(VerifierMode::AlwaysOk),
                clock: Rc::clone(clock),
                advance_to: Cell::new(None),
                panic_next: Cell::new(false),
                last_stored_key: RefCell::new(Vec::new()),
                last_stored_algorithm: Cell::new(None),
            },
            "duovault-api",
            RP_ID,
            vec![ORIGIN.to_string()],
            registry,
        )
        .unwrap()
    }

    fn account(value: &str) -> AccountId {
        AccountId::new(value).unwrap()
    }

    fn cred_id(byte: u8) -> Vec<u8> {
        vec![byte; 16]
    }

    fn pub_key(byte: u8) -> Vec<u8> {
        vec![byte; 65]
    }

    fn registration_claims(
        issued: &IssuedCeremony,
        credential_byte: u8,
        sign_count: u32,
        discoverable: bool,
    ) -> RegistrationClaims {
        RegistrationClaims {
            credential_id: cred_id(credential_byte),
            public_key: pub_key(credential_byte),
            algorithm: CoseAlgorithm::Es256,
            challenge: *issued.challenge(),
            rp_id: RP_ID.to_string(),
            origin: ORIGIN.to_string(),
            ceremony_type: ClientDataType::Create,
            user_present: true,
            user_verified: true,
            sign_count,
            discoverable,
            backup_eligible: true,
            backup_state: false,
            signature: vec![0x5a; 64],
        }
    }

    fn authentication_claims(
        issued: &IssuedCeremony,
        credential_byte: u8,
        sign_count: u32,
    ) -> AuthenticationClaims {
        AuthenticationClaims {
            credential_id: cred_id(credential_byte),
            challenge: *issued.challenge(),
            rp_id: RP_ID.to_string(),
            origin: ORIGIN.to_string(),
            ceremony_type: ClientDataType::Get,
            user_present: true,
            user_verified: true,
            sign_count,
            backup_eligible: true,
            backup_state: false,
            user_handle: None,
            signature: vec![0x5a; 64],
        }
    }

    /// Cấp token tạo tài khoản một lần với entropy kịch bản theo `seed`.
    fn initial_token(
        svc: &mut TestService,
        account_name: &str,
        seed: u8,
    ) -> InitialRegistrationToken {
        svc.random.push_repeat(seed.wrapping_add(0x30), ID_BYTES);
        svc.random.push_repeat(seed.wrapping_add(0x50), 32);
        svc.issue_initial_registration_token(account(account_name), 900)
            .unwrap()
    }

    /// Mở ceremony đăng ký đầu tiên bằng token một lần.
    fn begin_initial_registration(
        svc: &mut TestService,
        account_name: &str,
        seed: u8,
    ) -> IssuedCeremony {
        let token = initial_token(svc, account_name, seed);
        svc.random.script_ceremony(seed, seed.wrapping_add(0x40));
        svc.begin_registration(
            RegistrationAuthorization::initial_account_creation(token),
            init(),
        )
        .unwrap()
    }

    /// Đăng ký một credential qua luồng đầy đủ; `seed` phải khác nhau giữa
    /// các ceremony để ID/challenge không trùng.
    fn register(
        svc: &mut TestService,
        account_name: &str,
        credential_byte: u8,
        sign_count: u32,
        discoverable: bool,
        seed: u8,
    ) -> PasskeyAuthentication {
        svc.random.bytes.clear();
        let token = initial_token(svc, account_name, seed);
        svc.random.script_ceremony(seed, seed.wrapping_add(0x40));
        let issued = svc
            .begin_registration(
                RegistrationAuthorization::initial_account_creation(token),
                init(),
            )
            .unwrap();
        svc.random.script_proof(seed.wrapping_add(0x80));
        svc.finish_registration(
            issued.ceremony_id(),
            init(),
            registration_claims(&issued, credential_byte, sign_count, discoverable),
        )
        .unwrap()
    }

    /// Xác thực qua luồng đầy đủ với ceremony gắn tài khoản.
    fn authenticate(
        svc: &mut TestService,
        account_name: &str,
        credential_byte: u8,
        sign_count: u32,
        seed: u8,
    ) -> Result<PasskeyAuthentication, PasskeyError> {
        authenticate_purpose(
            svc,
            account_name,
            credential_byte,
            sign_count,
            seed,
            ProofPurpose::SessionIssue,
        )
    }

    fn authenticate_purpose(
        svc: &mut TestService,
        account_name: &str,
        credential_byte: u8,
        sign_count: u32,
        seed: u8,
        purpose: ProofPurpose,
    ) -> Result<PasskeyAuthentication, PasskeyError> {
        svc.random.bytes.clear();
        svc.random.script_ceremony(seed, seed.wrapping_add(0x40));
        let issued = svc
            .begin_authentication(account(account_name), purpose, init())
            .unwrap();
        svc.random.script_proof(seed.wrapping_add(0x80));
        svc.finish_authentication(
            issued.ceremony_id(),
            init(),
            authentication_claims(&issued, credential_byte, sign_count),
        )
    }

    /// Mở ceremony đăng ký thêm credential bằng bằng chứng hiện hữu.
    fn begin_registration_existing(
        svc: &mut TestService,
        account_name: &str,
        existing_credential_byte: u8,
        sign_count: u32,
        seed: u8,
    ) -> IssuedCeremony {
        let proof = authenticate_purpose(
            svc,
            account_name,
            existing_credential_byte,
            sign_count,
            seed,
            ProofPurpose::CredentialEnrollment,
        )
        .unwrap();
        svc.random
            .script_ceremony(seed.wrapping_add(0x20), seed.wrapping_add(0x60));
        svc.begin_registration(
            RegistrationAuthorization::existing_authentication(proof),
            init(),
        )
        .unwrap()
    }

    /// Đăng ký thêm credential cho tài khoản đã có credential.
    fn register_additional(
        svc: &mut TestService,
        account_name: &str,
        existing_credential_byte: u8,
        sign_count: u32,
        credential_byte: u8,
        discoverable: bool,
        seed: u8,
    ) {
        let issued = begin_registration_existing(
            svc,
            account_name,
            existing_credential_byte,
            sign_count,
            seed,
        );
        svc.random.script_proof(seed.wrapping_add(0xa0));
        svc.finish_registration(
            issued.ceremony_id(),
            init(),
            registration_claims(&issued, credential_byte, 0, discoverable),
        )
        .unwrap();
    }

    #[test]
    fn happy_registration_then_authentication_updates_counter_and_records_flags() {
        let (mut svc, _clock) = service();
        let proof = register(&mut svc, "acct-fake-1", 0x11, 0, true, 0x01);
        assert_eq!(proof.account_id().clone(), account("acct-fake-1"));
        assert_eq!(proof.credential_id().as_bytes(), cred_id(0x11).as_slice());
        assert!(proof.user_verified());
        assert!(proof.backup_eligible());
        assert!(!proof.backup_state());
        assert_eq!(proof.authenticated_at_unix_seconds(), NOW);

        let info = svc
            .credential_info(&CredentialId::from_bytes(cred_id(0x11)).unwrap())
            .unwrap();
        assert_eq!(info.algorithm(), CoseAlgorithm::Es256);
        assert!(info.discoverable());
        assert_eq!(info.sign_count(), 0);
        assert_eq!(info.anomaly_count(), 0);
        assert!(!info.revoked());

        let proof = authenticate(&mut svc, "acct-fake-1", 0x11, 7, 0x02).unwrap();
        assert_eq!(proof.account_id().clone(), account("acct-fake-1"));
        // Verifier nhận đúng khoá + thuật toán đã lưu.
        assert_eq!(*svc.verifier.last_stored_key.borrow(), pub_key(0x11));
        assert_eq!(
            svc.verifier.last_stored_algorithm.get(),
            Some(CoseAlgorithm::Es256)
        );
        let info = svc
            .credential_info(&CredentialId::from_bytes(cred_id(0x11)).unwrap())
            .unwrap();
        assert_eq!(info.sign_count(), 7);
    }

    #[test]
    fn second_credential_for_same_account_can_login() {
        // Hồi quy: credential thứ hai của cùng tài khoản phải đăng nhập được,
        // không bị credential đầu tiên che mất.
        let (mut svc, _clock) = service();
        register(&mut svc, "acct-fake-1", 0x11, 0, true, 0x01);
        register_additional(&mut svc, "acct-fake-1", 0x11, 1, 0x22, false, 0x02);
        let proof = authenticate(&mut svc, "acct-fake-1", 0x22, 1, 0x03).unwrap();
        assert_eq!(proof.credential_id().as_bytes(), cred_id(0x22).as_slice());
        let proof = authenticate(&mut svc, "acct-fake-1", 0x11, 2, 0x04).unwrap();
        assert_eq!(proof.credential_id().as_bytes(), cred_id(0x11).as_slice());
    }

    #[test]
    fn two_accounts_are_isolated() {
        let (mut svc, _clock) = service();
        register(&mut svc, "acct-fake-1", 0x11, 0, true, 0x01);
        register(&mut svc, "acct-fake-2", 0x22, 0, true, 0x02);
        // Credential của tài khoản 2 trong ceremony của tài khoản 1 bị từ chối.
        let error = authenticate(&mut svc, "acct-fake-1", 0x22, 1, 0x03).unwrap_err();
        assert_eq!(error, PasskeyError::AccountMismatch);
        // Mỗi tài khoản đăng nhập bằng credential của mình.
        assert_eq!(
            authenticate(&mut svc, "acct-fake-1", 0x11, 1, 0x04)
                .unwrap()
                .account_id()
                .clone(),
            account("acct-fake-1")
        );
        assert_eq!(
            authenticate(&mut svc, "acct-fake-2", 0x22, 1, 0x05)
                .unwrap()
                .account_id()
                .clone(),
            account("acct-fake-2")
        );
    }

    #[test]
    fn usernameless_only_for_discoverable_and_account_comes_from_record() {
        let (mut svc, _clock) = service();
        register(&mut svc, "acct-fake-1", 0x11, 0, true, 0x01);
        register_additional(&mut svc, "acct-fake-1", 0x11, 1, 0x22, false, 0x02);

        svc.random.script_ceremony(0x03, 0x43);
        let issued = svc
            .begin_authentication_usernameless(ProofPurpose::SessionIssue, init())
            .unwrap();
        assert!(issued.account_id().is_none());
        let mut claims = authentication_claims(&issued, 0x11, 2);
        claims.user_handle = Some(account("acct-fake-1"));
        svc.random.script_proof(0x83);
        let proof = svc
            .finish_authentication(issued.ceremony_id(), init(), claims)
            .unwrap();
        assert_eq!(proof.account_id().clone(), account("acct-fake-1"));

        // Credential không discoverable không dùng usernameless được.
        svc.random.script_ceremony(0x04, 0x44);
        let issued = svc
            .begin_authentication_usernameless(ProofPurpose::SessionIssue, init())
            .unwrap();
        let error = svc
            .finish_authentication(
                issued.ceremony_id(),
                init(),
                authentication_claims(&issued, 0x22, 1),
            )
            .unwrap_err();
        assert_eq!(error, PasskeyError::CredentialNotDiscoverable);

        // User handle không khớp bản ghi bị từ chối, không đổi tài khoản.
        svc.random.script_ceremony(0x05, 0x45);
        let issued = svc
            .begin_authentication_usernameless(ProofPurpose::SessionIssue, init())
            .unwrap();
        let mut claims = authentication_claims(&issued, 0x11, 3);
        claims.user_handle = Some(account("acct-fake-2"));
        let error = svc
            .finish_authentication(issued.ceremony_id(), init(), claims)
            .unwrap_err();
        assert_eq!(error, PasskeyError::UserHandleMismatch);
    }

    #[test]
    fn config_rejects_empty_origins_bad_rp_and_bad_origin() {
        let clock = Rc::new(Cell::new(NOW));
        let make = |rp_id: &str, origins: Vec<String>| {
            PasskeyService::new(
                ScriptedRandom::default(),
                FakeTagger,
                FakeClock(Rc::clone(&clock)),
                FakePasskeyVerifier {
                    calls: Cell::new(0),
                    mode: Cell::new(VerifierMode::AlwaysOk),
                    clock: Rc::clone(&clock),
                    advance_to: Cell::new(None),
                    panic_next: Cell::new(false),
                    last_stored_key: RefCell::new(Vec::new()),
                    last_stored_algorithm: Cell::new(None),
                },
                "duovault-api",
                rp_id,
                origins,
                RevocationRegistry::new(),
            )
        };
        assert_eq!(
            make(RP_ID, vec![]).err().unwrap(),
            PasskeyConfigError::EmptyOrigins
        );
        for bad_rp in [
            "https://example.com",
            "Example.com",
            "example.com:8443",
            "exam_ple.com",
            "-example.com",
            "example..com",
            "",
            // Public suffix phổ biến / một nhãn / địa chỉ IP.
            "com",
            "co.uk",
            "github.io",
            "localhost",
            "127.0.0.1",
            "192.168.0.1",
        ] {
            assert_eq!(
                make(bad_rp, vec![ORIGIN.to_string()]).err().unwrap(),
                PasskeyConfigError::InvalidRpId,
                "rp_id {bad_rp:?}"
            );
        }
        for bad_origin in [
            "http://example.com",
            "https://example.com/",
            "https://example.com/path",
            "https://user@example.com",
            "https://EXAMPLE.com",
            "https://example.com:0",
            "https://example.com:99999",
            "example.com",
        ] {
            assert_eq!(
                make(RP_ID, vec![bad_origin.to_string()]).err().unwrap(),
                PasskeyConfigError::InvalidOrigin,
                "origin {bad_origin:?}"
            );
        }
        assert_eq!(
            make(RP_ID, vec!["https://other.com".to_string()])
                .err()
                .unwrap(),
            PasskeyConfigError::OriginRpMismatch
        );
        assert_eq!(
            make(RP_ID, vec!["https://notexample.com".to_string()])
                .err()
                .unwrap(),
            PasskeyConfigError::OriginRpMismatch
        );
        // Subdomain của rp_id kèm port là hợp lệ.
        assert!(make(RP_ID, vec!["https://app.example.com:8443".to_string()]).is_ok());
    }

    #[test]
    fn begin_authentication_always_creates_ceremony_for_wellformed_account() {
        let (mut svc, _clock) = service();
        svc.random.script_ceremony(0x01, 0x41);
        let issued = svc
            .begin_authentication(account("acct-unknown"), ProofPurpose::SessionIssue, init())
            .unwrap();
        assert_eq!(issued.kind(), CeremonyKind::Authentication);
        assert_eq!(issued.expires_at_unix_seconds(), NOW + CEREMONY_TTL_SECONDS);
        // Finish với credential không tồn tại: đúng 1 lần gọi verifier.
        let calls_before = svc.verifier.calls.get();
        let error = svc
            .finish_authentication(
                issued.ceremony_id(),
                init(),
                authentication_claims(&issued, 0x99, 1),
            )
            .unwrap_err();
        assert_eq!(error, PasskeyError::CredentialNotFound);
        assert_eq!(svc.verifier.calls.get(), calls_before + 1);
        // Verifier nhận khoá giả trên nhánh không tìm thấy.
        assert_eq!(
            *svc.verifier.last_stored_key.borrow(),
            DUMMY_PUBLIC_KEY.to_vec()
        );
    }

    #[test]
    fn ceremony_replay_expired_superseded_and_cross_kind_are_rejected_and_burned() {
        let (mut svc, clock) = service();
        register(&mut svc, "acct-fake-1", 0x11, 0, true, 0x01);

        // Replay: ceremony đã tiêu thụ không dùng lại được, vẫn 1 verifier.
        svc.random.script_ceremony(0x02, 0x42);
        let issued = svc
            .begin_authentication(account("acct-fake-1"), ProofPurpose::SessionIssue, init())
            .unwrap();
        svc.random.script_proof(0x82);
        svc.finish_authentication(
            issued.ceremony_id(),
            init(),
            authentication_claims(&issued, 0x11, 1),
        )
        .unwrap();
        let calls_before = svc.verifier.calls.get();
        assert_eq!(
            svc.finish_authentication(
                issued.ceremony_id(),
                init(),
                authentication_claims(&issued, 0x11, 2),
            )
            .unwrap_err(),
            PasskeyError::CeremonyAlreadyConsumed
        );
        assert_eq!(svc.verifier.calls.get(), calls_before + 1);

        // Hết hạn đúng mốc: còn 1 giây thì được, đúng mốc thì hết.
        svc.random.script_ceremony(0x03, 0x43);
        let early = svc
            .begin_authentication(account("acct-fake-1"), ProofPurpose::SessionIssue, init())
            .unwrap();
        svc.random.script_ceremony(0x04, 0x44);
        let boundary = svc
            .begin_authentication(account("acct-fake-2"), ProofPurpose::SessionIssue, init())
            .unwrap();
        clock.set(NOW + CEREMONY_TTL_SECONDS - 1);
        svc.random.script_proof(0x83);
        svc.finish_authentication(
            early.ceremony_id(),
            init(),
            authentication_claims(&early, 0x11, 2),
        )
        .unwrap();
        clock.set(NOW + CEREMONY_TTL_SECONDS);
        assert_eq!(
            svc.finish_authentication(
                boundary.ceremony_id(),
                init(),
                authentication_claims(&boundary, 0x11, 3),
            )
            .unwrap_err(),
            PasskeyError::CeremonyExpired
        );
        clock.set(NOW);

        // Supersede cùng (account, kind): ceremony cũ bị thay thế.
        svc.random.script_ceremony(0x05, 0x45);
        let old = svc
            .begin_authentication(account("acct-fake-1"), ProofPurpose::SessionIssue, init())
            .unwrap();
        svc.random.script_ceremony(0x06, 0x46);
        let new = svc
            .begin_authentication(account("acct-fake-1"), ProofPurpose::SessionIssue, init())
            .unwrap();
        assert_eq!(
            svc.finish_authentication(
                old.ceremony_id(),
                init(),
                authentication_claims(&old, 0x11, 3)
            )
            .unwrap_err(),
            PasskeyError::CeremonySuperseded
        );
        svc.random.script_proof(0x86);
        svc.finish_authentication(
            new.ceremony_id(),
            init(),
            authentication_claims(&new, 0x11, 3),
        )
        .unwrap();

        // Khác kind không supersede nhau; trình chéo kind bị từ chối và đốt.
        let registration = begin_registration_existing(&mut svc, "acct-fake-1", 0x11, 4, 0x07);
        svc.random.script_ceremony(0x08, 0x48);
        let authentication = svc
            .begin_authentication(account("acct-fake-1"), ProofPurpose::SessionIssue, init())
            .unwrap();
        assert_eq!(
            svc.finish_authentication(
                registration.ceremony_id(),
                init(),
                authentication_claims(&registration, 0x11, 4),
            )
            .unwrap_err(),
            PasskeyError::CeremonyKindMismatch
        );
        // Ceremony đăng ký đã bị đốt bởi lần trình chéo kind.
        assert_eq!(
            svc.finish_registration(
                registration.ceremony_id(),
                init(),
                registration_claims(&registration, 0x33, 0, true),
            )
            .unwrap_err(),
            PasskeyError::CeremonyAlreadyConsumed
        );
        assert_eq!(
            svc.finish_registration(
                authentication.ceremony_id(),
                init(),
                registration_claims(&authentication, 0x33, 0, true),
            )
            .unwrap_err(),
            PasskeyError::CeremonyKindMismatch
        );

        // Ceremony không tồn tại: đúng 1 lần gọi verifier.
        let calls_before = svc.verifier.calls.get();
        let ghost = IssuedCeremony {
            ceremony_id: CeremonyId::from_bytes([0x99; ID_BYTES]),
            kind: CeremonyKind::Authentication,
            account_id: Some(account("acct-fake-1")),
            challenge: [0x99; CHALLENGE_BYTES],
            expires_at_unix_seconds: NOW + CEREMONY_TTL_SECONDS,
            purpose: ProofPurpose::SessionIssue,
            initiating_session: init(),
            issuer_id: "duovault-api".to_string(),
            rp_id: RP_ID.to_string(),
        };
        assert_eq!(
            svc.finish_authentication(
                ghost.ceremony_id(),
                init(),
                authentication_claims(&ghost, 0x11, 5),
            )
            .unwrap_err(),
            PasskeyError::CeremonyNotFound
        );
        assert_eq!(svc.verifier.calls.get(), calls_before + 1);
    }

    #[test]
    fn claims_field_mismatches_are_rejected_burn_ceremony_and_call_verifier_once() {
        let (mut svc, _clock) = service();
        register(&mut svc, "acct-fake-1", 0x11, 0, true, 0x01);

        // Mỗi trường claims sai đều bị từ chối dù verifier hằng Ok, ceremony
        // bị đốt, verifier được gọi đúng 1 lần.
        type Mutation = (
            &'static str,
            Box<dyn Fn(&mut AuthenticationClaims)>,
            PasskeyError,
        );
        let mutations: Vec<Mutation> = vec![
            (
                "challenge",
                Box::new(|claims| claims.challenge = [0xee; CHALLENGE_BYTES]),
                PasskeyError::ChallengeMismatch,
            ),
            (
                "rp_id",
                Box::new(|claims| claims.rp_id = "other.com".to_string()),
                PasskeyError::RpIdMismatch,
            ),
            (
                "origin",
                Box::new(|claims| claims.origin = "https://other.com".to_string()),
                PasskeyError::OriginNotAllowed,
            ),
            (
                "origin trailing slash",
                Box::new(|claims| claims.origin = "https://example.com/".to_string()),
                PasskeyError::OriginNotAllowed,
            ),
            (
                "type",
                Box::new(|claims| claims.ceremony_type = ClientDataType::Create),
                PasskeyError::CeremonyTypeMismatch,
            ),
            (
                "user_present",
                Box::new(|claims| claims.user_present = false),
                PasskeyError::UserPresenceRequired,
            ),
            (
                "user_verified",
                Box::new(|claims| claims.user_verified = false),
                PasskeyError::UserVerificationRequired,
            ),
        ];
        let mut seed = 0x10u8;
        for (name, mutate, expected) in mutations {
            svc.random.script_ceremony(seed, seed.wrapping_add(0x40));
            let issued = svc
                .begin_authentication(account("acct-fake-1"), ProofPurpose::SessionIssue, init())
                .unwrap();
            let mut claims = authentication_claims(&issued, 0x11, 1);
            mutate(&mut claims);
            let calls_before = svc.verifier.calls.get();
            assert_eq!(
                svc.finish_authentication(issued.ceremony_id(), init(), claims)
                    .unwrap_err(),
                expected,
                "mutation {name}"
            );
            assert_eq!(
                svc.verifier.calls.get(),
                calls_before + 1,
                "mutation {name}"
            );
            // Ceremony đã đốt: trình lại claims đúng cũng bị từ chối.
            assert_eq!(
                svc.finish_authentication(
                    issued.ceremony_id(),
                    init(),
                    authentication_claims(&issued, 0x11, 1),
                )
                .unwrap_err(),
                PasskeyError::CeremonyAlreadyConsumed,
                "mutation {name}"
            );
            seed += 1;
        }
        // Bộ đếm không đổi sau mọi lần thất bại.
        let info = svc
            .credential_info(&CredentialId::from_bytes(cred_id(0x11)).unwrap())
            .unwrap();
        assert_eq!(info.sign_count(), 0);
        assert_eq!(info.anomaly_count(), 0);
    }

    #[test]
    fn registration_rejects_duplicate_credential_id_globally_and_bad_algorithm() {
        let (mut svc, _clock) = service();
        register(&mut svc, "acct-fake-1", 0x11, 0, true, 0x01);

        // Trùng credential ID cùng tài khoản và chéo tài khoản đều bị từ chối.
        for (account_name, seed) in [("acct-fake-1", 0x02u8), ("acct-fake-2", 0x03)] {
            let issued = if account_name == "acct-fake-1" {
                begin_registration_existing(&mut svc, account_name, 0x11, 1, seed)
            } else {
                begin_initial_registration(&mut svc, account_name, seed)
            };
            let calls_before = svc.verifier.calls.get();
            assert_eq!(
                svc.finish_registration(
                    issued.ceremony_id(),
                    init(),
                    registration_claims(&issued, 0x11, 0, true),
                )
                .unwrap_err(),
                PasskeyError::CredentialAlreadyRegistered
            );
            assert_eq!(svc.verifier.calls.get(), calls_before + 1);
        }

        // Thuật toán ngoài allowlist bị từ chối.
        for (algorithm, seed, sign_count) in [
            (CoseAlgorithm::EdDsa, 0x04u8, 2u32),
            (CoseAlgorithm::Rs256, 0x05, 3),
            (CoseAlgorithm::Other(-35), 0x06, 4),
        ] {
            let issued =
                begin_registration_existing(&mut svc, "acct-fake-1", 0x11, sign_count, seed);
            let mut claims = registration_claims(&issued, 0x44, 0, true);
            claims.algorithm = algorithm;
            assert_eq!(
                svc.finish_registration(issued.ceremony_id(), init(), claims)
                    .unwrap_err(),
                PasskeyError::UnsupportedAlgorithm
            );
        }
        assert_eq!(CoseAlgorithm::from_cose_id(-7), CoseAlgorithm::Es256);
        assert_eq!(CoseAlgorithm::Es256.cose_id(), -7);
    }

    #[test]
    fn sign_counter_rules_six_cases() {
        let (mut svc, _clock) = service();
        // Đăng ký với bộ đếm 0.
        register(&mut svc, "acct-fake-1", 0x11, 0, true, 0x01);
        let info = |svc: &TestService| {
            svc.credential_info(&CredentialId::from_bytes(cred_id(0x11)).unwrap())
                .unwrap()
        };
        // 0 -> 0: chấp nhận, giữ 0.
        authenticate(&mut svc, "acct-fake-1", 0x11, 0, 0x02).unwrap();
        assert_eq!(info(&svc).sign_count(), 0);
        // 0 -> 5: cập nhật.
        authenticate(&mut svc, "acct-fake-1", 0x11, 5, 0x03).unwrap();
        assert_eq!(info(&svc).sign_count(), 5);
        // 5 -> 6: cập nhật.
        authenticate(&mut svc, "acct-fake-1", 0x11, 6, 0x04).unwrap();
        assert_eq!(info(&svc).sign_count(), 6);
        // 6 -> 6: từ chối, anomaly tăng, không cập nhật, không tự thu hồi.
        assert_eq!(
            authenticate(&mut svc, "acct-fake-1", 0x11, 6, 0x05).unwrap_err(),
            PasskeyError::CounterRollback
        );
        assert_eq!(info(&svc).sign_count(), 6);
        assert_eq!(info(&svc).anomaly_count(), 1);
        assert!(!info(&svc).revoked());
        // 6 -> 3: từ chối.
        assert_eq!(
            authenticate(&mut svc, "acct-fake-1", 0x11, 3, 0x06).unwrap_err(),
            PasskeyError::CounterRollback
        );
        assert_eq!(info(&svc).anomaly_count(), 2);
        // Sau rollback, bộ đếm tăng thật vẫn đăng nhập được (không tự thu hồi).
        authenticate(&mut svc, "acct-fake-1", 0x11, 7, 0x07).unwrap();
        assert_eq!(info(&svc).sign_count(), 7);

        // MAX -> MAX: từ chối như mọi trường hợp đứng yên.
        register(&mut svc, "acct-fake-2", 0x22, u32::MAX, true, 0x08);
        assert_eq!(
            authenticate(&mut svc, "acct-fake-2", 0x22, u32::MAX, 0x09).unwrap_err(),
            PasskeyError::CounterRollback
        );
        let max_info = svc
            .credential_info(&CredentialId::from_bytes(cred_id(0x22)).unwrap())
            .unwrap();
        assert_eq!(max_info.sign_count(), u32::MAX);
        assert_eq!(max_info.anomaly_count(), 1);
        assert!(!max_info.revoked());
    }

    #[test]
    fn verifier_slow_past_expiry_is_rejected_without_counter_update() {
        let (mut svc, _clock) = service();
        register(&mut svc, "acct-fake-1", 0x11, 0, true, 0x01);
        svc.random.script_ceremony(0x02, 0x42);
        let issued = svc
            .begin_authentication(account("acct-fake-1"), ProofPurpose::SessionIssue, init())
            .unwrap();
        // Verifier chậm: đồng hồ nhảy tới đúng mốc hết hạn trong lúc kiểm.
        svc.verifier
            .advance_to
            .set(Some(NOW + CEREMONY_TTL_SECONDS));
        assert_eq!(
            svc.finish_authentication(
                issued.ceremony_id(),
                init(),
                authentication_claims(&issued, 0x11, 1),
            )
            .unwrap_err(),
            PasskeyError::CeremonyExpired
        );
        let info = svc
            .credential_info(&CredentialId::from_bytes(cred_id(0x11)).unwrap())
            .unwrap();
        assert_eq!(info.sign_count(), 0);
    }

    #[test]
    fn entropy_failure_at_finish_burns_ceremony_and_keeps_counter() {
        let (mut svc, _clock) = service();
        register(&mut svc, "acct-fake-1", 0x11, 5, true, 0x01);
        svc.random.script_ceremony(0x02, 0x42);
        let issued = svc
            .begin_authentication(account("acct-fake-1"), ProofPurpose::SessionIssue, init())
            .unwrap();
        // Không nạp byte cho ID bằng chứng: entropy cấp bằng chứng hỏng.
        assert_eq!(
            svc.finish_authentication(
                issued.ceremony_id(),
                init(),
                authentication_claims(&issued, 0x11, 6),
            )
            .unwrap_err(),
            PasskeyError::Entropy(EntropyUnavailable)
        );
        let info = svc
            .credential_info(&CredentialId::from_bytes(cred_id(0x11)).unwrap())
            .unwrap();
        assert_eq!(info.sign_count(), 5);
        // Ceremony đã đốt dù entropy hỏng.
        assert_eq!(
            svc.finish_authentication(
                issued.ceremony_id(),
                init(),
                authentication_claims(&issued, 0x11, 6),
            )
            .unwrap_err(),
            PasskeyError::CeremonyAlreadyConsumed
        );
    }

    #[test]
    fn entropy_failure_at_begin_does_not_supersede_existing_ceremony() {
        let (mut svc, _clock) = service();
        register(&mut svc, "acct-fake-1", 0x11, 0, true, 0x01);
        svc.random.script_ceremony(0x02, 0x42);
        let issued = svc
            .begin_authentication(account("acct-fake-1"), ProofPurpose::SessionIssue, init())
            .unwrap();
        svc.random.failing = true;
        assert_eq!(
            svc.begin_authentication(account("acct-fake-1"), ProofPurpose::SessionIssue, init())
                .unwrap_err(),
            BeginCeremonyError::Entropy(EntropyUnavailable)
        );
        svc.random.failing = false;
        // Ceremony cũ vẫn dùng được.
        svc.random.script_proof(0x82);
        svc.finish_authentication(
            issued.ceremony_id(),
            init(),
            authentication_claims(&issued, 0x11, 1),
        )
        .unwrap();
    }

    #[test]
    fn malformed_claims_do_not_consume_ceremony_or_call_verifier() {
        let (mut svc, _clock) = service();
        register(&mut svc, "acct-fake-1", 0x11, 0, true, 0x01);
        svc.random.script_ceremony(0x02, 0x42);
        let issued = svc
            .begin_authentication(account("acct-fake-1"), ProofPurpose::SessionIssue, init())
            .unwrap();
        type MalformedMutation = Box<dyn Fn(&mut AuthenticationClaims)>;
        let malformed: Vec<MalformedMutation> = vec![
            Box::new(|claims| claims.credential_id = Vec::new()),
            Box::new(|claims| claims.credential_id = vec![0x11; MAX_CREDENTIAL_ID_BYTES + 1]),
            Box::new(|claims| claims.signature = Vec::new()),
            Box::new(|claims| claims.signature = vec![0x5a; MAX_SIGNATURE_BYTES + 1]),
            Box::new(|claims| claims.rp_id = "a".repeat(MAX_RP_ID_BYTES + 1)),
            Box::new(|claims| claims.origin = "a".repeat(MAX_ORIGIN_BYTES + 1)),
        ];
        for mutate in malformed {
            let mut claims = authentication_claims(&issued, 0x11, 1);
            mutate(&mut claims);
            let calls_before = svc.verifier.calls.get();
            assert_eq!(
                svc.finish_authentication(issued.ceremony_id(), init(), claims)
                    .unwrap_err(),
                PasskeyError::Malformed
            );
            assert_eq!(svc.verifier.calls.get(), calls_before);
        }
        // Ceremony chưa bị đốt: claims đúng vẫn qua.
        svc.random.script_proof(0x82);
        svc.finish_authentication(
            issued.ceremony_id(),
            init(),
            authentication_claims(&issued, 0x11, 1),
        )
        .unwrap();

        // Đăng ký malformed tương tự: khoá công khai quá dài/rỗng.
        let issued = begin_registration_existing(&mut svc, "acct-fake-1", 0x11, 2, 0x03);
        for bad_key in [Vec::new(), vec![0x22; MAX_PUBLIC_KEY_BYTES + 1]] {
            let mut claims = registration_claims(&issued, 0x22, 0, true);
            claims.public_key = bad_key;
            let calls_before = svc.verifier.calls.get();
            assert_eq!(
                svc.finish_registration(issued.ceremony_id(), init(), claims)
                    .unwrap_err(),
                PasskeyError::Malformed
            );
            assert_eq!(svc.verifier.calls.get(), calls_before);
        }
        svc.random.script_proof(0xa3);
        svc.finish_registration(
            issued.ceremony_id(),
            init(),
            registration_claims(&issued, 0x22, 0, true),
        )
        .unwrap();
    }

    #[test]
    fn revoked_credential_is_rejected_and_id_stays_taken() {
        let (mut svc, _clock) = service();
        register(&mut svc, "acct-fake-1", 0x11, 0, true, 0x01);
        register_additional(&mut svc, "acct-fake-1", 0x11, 1, 0x22, true, 0x02);
        let credential_id = CredentialId::from_bytes(cred_id(0x11)).unwrap();
        svc.revoke_credential(&credential_id).unwrap();
        // Thu hồi lại vẫn Ok (idempotent); credential không tồn tại thì lỗi.
        svc.revoke_credential(&credential_id).unwrap();
        assert_eq!(
            svc.revoke_credential(&CredentialId::from_bytes(cred_id(0x99)).unwrap())
                .unwrap_err(),
            PasskeyError::CredentialNotFound
        );
        let calls_before = svc.verifier.calls.get();
        assert_eq!(
            authenticate(&mut svc, "acct-fake-1", 0x11, 1, 0x03).unwrap_err(),
            PasskeyError::CredentialRevoked
        );
        assert_eq!(svc.verifier.calls.get(), calls_before + 1);
        // ID đã thu hồi không đăng ký lại được, kể cả cho tài khoản khác.
        let issued = begin_initial_registration(&mut svc, "acct-fake-2", 0x04);
        assert_eq!(
            svc.finish_registration(
                issued.ceremony_id(),
                init(),
                registration_claims(&issued, 0x11, 0, true),
            )
            .unwrap_err(),
            PasskeyError::CredentialAlreadyRegistered
        );
        // Thu hồi theo tài khoản qua chỉ mục.
        assert_eq!(
            svc.revoke_credentials_for_account(&account("acct-fake-1")),
            1
        );
        assert_eq!(
            authenticate(&mut svc, "acct-fake-1", 0x22, 1, 0x05).unwrap_err(),
            PasskeyError::CredentialRevoked
        );
    }

    #[test]
    fn backup_flags_be_immutable_bs_requires_be() {
        let (mut svc, _clock) = service();
        register(&mut svc, "acct-fake-1", 0x11, 0, true, 0x01);
        // BS bật khi BE=true: chấp nhận và ghi nhận.
        svc.random.script_ceremony(0x02, 0x42);
        let issued = svc
            .begin_authentication(account("acct-fake-1"), ProofPurpose::SessionIssue, init())
            .unwrap();
        let mut claims = authentication_claims(&issued, 0x11, 1);
        claims.backup_state = true;
        svc.random.script_proof(0x82);
        let proof = svc
            .finish_authentication(issued.ceremony_id(), init(), claims)
            .unwrap();
        assert!(proof.backup_eligible());
        assert!(proof.backup_state());
        // BE đổi giữa các lần xác thực: từ chối.
        svc.random.script_ceremony(0x03, 0x43);
        let issued = svc
            .begin_authentication(account("acct-fake-1"), ProofPurpose::SessionIssue, init())
            .unwrap();
        let mut claims = authentication_claims(&issued, 0x11, 2);
        claims.backup_eligible = false;
        claims.backup_state = false;
        assert_eq!(
            svc.finish_authentication(issued.ceremony_id(), init(), claims)
                .unwrap_err(),
            PasskeyError::BackupFlagViolation
        );
        // BS=true mà BE=false ngay khi đăng ký: từ chối.
        let issued = begin_initial_registration(&mut svc, "acct-fake-2", 0x04);
        let mut claims = registration_claims(&issued, 0x22, 0, true);
        claims.backup_eligible = false;
        claims.backup_state = true;
        assert_eq!(
            svc.finish_registration(issued.ceremony_id(), init(), claims)
                .unwrap_err(),
            PasskeyError::BackupFlagViolation
        );
        assert!(
            svc.credential_info(&CredentialId::from_bytes(cred_id(0x22)).unwrap())
                .is_none()
        );
    }

    #[test]
    fn zero_and_duplicate_draws_are_redrawn_with_cap() {
        let (mut svc, _clock) = service();
        // ID toàn 0 rồi ID thật; challenge toàn 0 rồi challenge thật.
        svc.random.push_repeat(0, ID_BYTES);
        svc.random.push_repeat(0x01, ID_BYTES);
        svc.random.push_repeat(0, CHALLENGE_BYTES);
        svc.random.push_repeat(0x41, CHALLENGE_BYTES);
        let first = svc
            .begin_authentication(account("acct-fake-1"), ProofPurpose::SessionIssue, init())
            .unwrap();
        assert_eq!(first.ceremony_id().as_bytes(), &[0x01; ID_BYTES]);
        assert_eq!(first.challenge(), &[0x41; CHALLENGE_BYTES]);
        // ID trùng và challenge trùng đều rút lại.
        svc.random.push_repeat(0x01, ID_BYTES);
        svc.random.push_repeat(0x02, ID_BYTES);
        svc.random.push_repeat(0x41, CHALLENGE_BYTES);
        svc.random.push_repeat(0x42, CHALLENGE_BYTES);
        let second = svc
            .begin_authentication(account("acct-fake-2"), ProofPurpose::SessionIssue, init())
            .unwrap();
        assert_eq!(second.ceremony_id().as_bytes(), &[0x02; ID_BYTES]);
        assert_eq!(second.challenge(), &[0x42; CHALLENGE_BYTES]);

        // Nguồn hỏng trả toàn 0 mãi: fail-closed sau trần rút, ceremony cũ
        // của cùng tài khoản không bị supersede.
        for _ in 0..64 {
            svc.random.push_repeat(0, ID_BYTES);
        }
        assert_eq!(
            svc.begin_authentication(account("acct-fake-1"), ProofPurpose::SessionIssue, init())
                .unwrap_err(),
            BeginCeremonyError::Entropy(EntropyUnavailable)
        );
        assert_eq!(
            svc.ceremonies
                .get(first.ceremony_id())
                .map(|record| record.state),
            Some(CeremonyState::Active)
        );
    }

    #[test]
    fn clock_out_of_range_fails_closed_without_supersede() {
        let (mut svc, clock) = service();
        register(&mut svc, "acct-fake-1", 0x11, 0, true, 0x01);
        svc.random.script_ceremony(0x02, 0x42);
        let issued = svc
            .begin_authentication(account("acct-fake-1"), ProofPurpose::SessionIssue, init())
            .unwrap();
        clock.set(i64::MAX - 10);
        assert_eq!(
            svc.begin_authentication(account("acct-fake-1"), ProofPurpose::SessionIssue, init())
                .unwrap_err(),
            BeginCeremonyError::ClockOutOfRange
        );
        clock.set(NOW);
        svc.random.script_proof(0x82);
        svc.finish_authentication(
            issued.ceremony_id(),
            init(),
            authentication_claims(&issued, 0x11, 1),
        )
        .unwrap();
    }

    #[test]
    fn debug_and_store_do_not_leak_secrets() {
        let (mut svc, _clock) = service();
        let proof = register(&mut svc, "acct-fake-1", 0x11, 0, true, 0x01);
        svc.random.script_ceremony(0x02, 0x42);
        let issued = svc
            .begin_authentication(account("acct-fake-1"), ProofPurpose::SessionIssue, init())
            .unwrap();
        let mut claims = authentication_claims(&issued, 0x11, 1);
        claims.signature = b"SENTINEL-SIGNATURE".to_vec();
        let claims_debug = format!("{claims:?}");
        assert!(!claims_debug.contains("SENTINEL"));
        assert!(claims_debug.contains("<redacted>"));
        let issued_debug = format!("{issued:?}");
        assert!(issued_debug.contains("<redacted>"));
        assert!(!format!("{proof:?}").contains("1111111111111111"));
        assert_eq!(
            format!("{:?}", CredentialId::from_bytes(cred_id(0x11)).unwrap()),
            "CredentialId(<redacted>)"
        );
        // Store không giữ chữ ký trình ra.
        svc.random.script_proof(0x82);
        svc.finish_authentication(issued.ceremony_id(), init(), claims)
            .unwrap();
        let store_debug = format!("{:?}", svc.credentials);
        assert!(!store_debug.contains("SENTINEL"));
    }

    #[test]
    fn registration_authorization_rules() {
        let (mut svc, clock) = service();
        register(&mut svc, "acct-fake-1", 0x11, 0, true, 0x01);
        // Token một lần không cấp được cho tài khoản đã có credential, và
        // token cấp trước khi đăng ký cũng không mở lại đăng ký đầu tiên.
        svc.random.push_repeat(0x31, ID_BYTES);
        svc.random.push_repeat(0x51, 32);
        assert_eq!(
            svc.issue_initial_registration_token(account("acct-fake-1"), 900)
                .err()
                .unwrap(),
            InitialTokenError::AccountAlreadyRegistered
        );
        // Bằng chứng hiện hữu đã cũ cũng bị từ chối.
        let proof = authenticate_purpose(
            &mut svc,
            "acct-fake-1",
            0x11,
            1,
            0x02,
            ProofPurpose::CredentialEnrollment,
        )
        .unwrap();
        clock.set(NOW + CEREMONY_TTL_SECONDS + 1);
        assert_eq!(
            svc.begin_registration(
                RegistrationAuthorization::existing_authentication(proof),
                init(),
            )
            .unwrap_err(),
            BeginCeremonyError::RegistrationNotAuthorized
        );
        clock.set(NOW);
        // Entropy hỏng khi finish đăng ký: credential không được lưu,
        // ceremony bị đốt.
        let issued = begin_registration_existing(&mut svc, "acct-fake-1", 0x11, 2, 0x03);
        svc.random.failing = true;
        assert_eq!(
            svc.finish_registration(
                issued.ceremony_id(),
                init(),
                registration_claims(&issued, 0x22, 0, true),
            )
            .unwrap_err(),
            PasskeyError::Entropy(EntropyUnavailable)
        );
        svc.random.failing = false;
        assert!(
            svc.credential_info(&CredentialId::from_bytes(cred_id(0x22)).unwrap())
                .is_none()
        );
        assert_eq!(
            svc.finish_registration(
                issued.ceremony_id(),
                init(),
                registration_claims(&issued, 0x22, 0, true),
            )
            .unwrap_err(),
            PasskeyError::CeremonyAlreadyConsumed
        );
    }

    #[test]
    fn security_poc_constant_verifier_still_bounded_by_state_checks() {
        // PoC: verifier hằng Ok chấp nhận chữ ký rác khi mọi claims khớp —
        // chọn implementation đã duyệt là cổng production. Nhưng kiểm tra
        // trạng thái của service vẫn chặn challenge sai/thu hồi/hết hạn.
        let (mut svc, _clock) = service();
        register(&mut svc, "acct-fake-1", 0x11, 0, true, 0x01);
        svc.random.script_ceremony(0x02, 0x42);
        let issued = svc
            .begin_authentication(account("acct-fake-1"), ProofPurpose::SessionIssue, init())
            .unwrap();
        let mut claims = authentication_claims(&issued, 0x11, 1);
        claims.signature = vec![0x00; 64];
        svc.random.script_proof(0x82);
        assert!(
            svc.finish_authentication(issued.ceremony_id(), init(), claims)
                .is_ok()
        );

        svc.random.script_ceremony(0x03, 0x43);
        let issued = svc
            .begin_authentication(account("acct-fake-1"), ProofPurpose::SessionIssue, init())
            .unwrap();
        let mut claims = authentication_claims(&issued, 0x11, 2);
        claims.challenge = [0xee; CHALLENGE_BYTES];
        assert_eq!(
            svc.finish_authentication(issued.ceremony_id(), init(), claims)
                .unwrap_err(),
            PasskeyError::ChallengeMismatch
        );
        // Verifier hằng Fail thì claims đúng cũng bị từ chối và đốt ceremony.
        svc.verifier.mode.set(VerifierMode::AlwaysFail);
        svc.random.script_ceremony(0x04, 0x44);
        let issued = svc
            .begin_authentication(account("acct-fake-1"), ProofPurpose::SessionIssue, init())
            .unwrap();
        assert_eq!(
            svc.finish_authentication(
                issued.ceremony_id(),
                init(),
                authentication_claims(&issued, 0x11, 2),
            )
            .unwrap_err(),
            PasskeyError::Verification(VerificationFailed)
        );
    }

    #[test]
    fn security_poc_usernameless_ceremony_farming_grows_store() {
        // PoC giữ nguyên khẳng định hoãn: usernameless không supersede nên
        // gọi lặp lại tích lũy ceremony active không trần (rate limit/dọn
        // store là cổng chặn production).
        let (mut svc, _clock) = service();
        for seed in 0x10u8..0x10 + 32 {
            svc.random.script_ceremony(seed, seed.wrapping_add(0x40));
            svc.begin_authentication_usernameless(ProofPurpose::SessionIssue, init())
                .unwrap();
        }
        assert_eq!(svc.ceremonies.ceremonies.len(), 32);
        assert!(
            svc.ceremonies
                .ceremonies
                .values()
                .all(|record| record.state == CeremonyState::Active)
        );
    }

    #[test]
    fn security_poc_store_grows_unbounded_with_tombstones() {
        // PoC giữ nguyên khẳng định hoãn: ceremony/credential đã dùng/thu hồi
        // không bao giờ bị dọn.
        let (mut svc, _clock) = service();
        register(&mut svc, "acct-fake-1", 0x11, 0, true, 0x01);
        authenticate(&mut svc, "acct-fake-1", 0x11, 1, 0x02).unwrap();
        authenticate(&mut svc, "acct-fake-1", 0x11, 2, 0x03).unwrap();
        assert_eq!(svc.ceremonies.ceremonies.len(), 3);
        assert_eq!(svc.credentials.len(), 1);
        svc.revoke_credentials_for_account(&account("acct-fake-1"));
        assert_eq!(svc.credentials.len(), 1);
    }

    #[test]
    fn security_poc_revoked_credential_proof_plants_persistent_credential() {
        // PoC ĐẢO: bằng chứng đúc trước khi thu hồi mang epoch cũ; thu hồi
        // tăng epoch trong registry nên begin_registration từ chối, không
        // trồng được credential sống lâu dài.
        let (mut svc, _clock) = service();
        register(&mut svc, "acct-fake-1", 0x11, 0, true, 0x01);
        let proof = authenticate_purpose(
            &mut svc,
            "acct-fake-1",
            0x11,
            1,
            0x02,
            ProofPurpose::CredentialEnrollment,
        )
        .unwrap();
        svc.revoke_credential(&CredentialId::from_bytes(cred_id(0x11)).unwrap())
            .unwrap();

        assert_eq!(
            svc.begin_registration(
                RegistrationAuthorization::existing_authentication(proof),
                init(),
            )
            .unwrap_err(),
            BeginCeremonyError::RegistrationNotAuthorized
        );
        assert!(
            svc.credential_info(&CredentialId::from_bytes(cred_id(0x22)).unwrap())
                .is_none()
        );
    }

    #[test]
    fn security_poc_initial_registration_reopens_after_all_credentials_revoked() {
        // PoC ĐẢO: thu hồi toàn bộ credential không mở lại đăng ký đầu
        // tiên. Token không cấp được nữa, token cấp sẵn từ trước cũng bị
        // từ chối vì tài khoản từng có credential. Khôi phục là luồng
        // riêng chờ PO (cổng README).
        let (mut svc, _clock) = service();
        // Token cấp sẵn trước khi tài khoản có credential.
        let spare_token = initial_token(&mut svc, "acct-fake-1", 0x09);
        register(&mut svc, "acct-fake-1", 0x11, 0, true, 0x01);
        assert_eq!(
            svc.revoke_credentials_for_account(&account("acct-fake-1")),
            1
        );

        assert_eq!(
            svc.begin_registration(
                RegistrationAuthorization::initial_account_creation(spare_token),
                init(),
            )
            .unwrap_err(),
            BeginCeremonyError::RegistrationNotAuthorized
        );
        svc.random.push_repeat(0x32, ID_BYTES);
        svc.random.push_repeat(0x52, 32);
        assert_eq!(
            svc.issue_initial_registration_token(account("acct-fake-1"), 900)
                .err()
                .unwrap(),
            InitialTokenError::AccountAlreadyRegistered
        );
        assert!(
            svc.credential_info(&CredentialId::from_bytes(cred_id(0x22)).unwrap())
                .is_none()
        );
    }

    #[test]
    fn security_poc_pending_registration_survives_credential_revocation() {
        // PoC ĐẢO: thu hồi đốt ceremony đăng ký đang chờ của tài khoản;
        // finish sau thu hồi bị từ chối CeremonyRevoked.
        let (mut svc, _clock) = service();
        register(&mut svc, "acct-fake-1", 0x11, 0, true, 0x01);
        let issued = begin_registration_existing(&mut svc, "acct-fake-1", 0x11, 1, 0x02);
        svc.revoke_credentials_for_account(&account("acct-fake-1"));

        assert_eq!(
            svc.finish_registration(
                issued.ceremony_id(),
                init(),
                registration_claims(&issued, 0x22, 0, true),
            )
            .unwrap_err(),
            PasskeyError::CeremonyRevoked
        );
        assert!(
            svc.credential_info(&CredentialId::from_bytes(cred_id(0x22)).unwrap())
                .is_none()
        );
    }

    #[test]
    fn security_poc_proof_from_other_service_plants_credential() {
        // PoC ĐẢO: bằng chứng gắn issuer/rp/epoch registry; bằng chứng đúc
        // ở service khác (issuer/rp/registry khác, kẻ tấn công tự đăng ký
        // cùng account_id) bị từ chối khi trồng credential.
        let (mut svc, clock) = service();
        register(&mut svc, "acct-fake-1", 0x11, 0, true, 0x01);

        let mut other = PasskeyService::new(
            ScriptedRandom::default(),
            FakeTagger,
            FakeClock(Rc::clone(&clock)),
            FakePasskeyVerifier {
                calls: Cell::new(0),
                mode: Cell::new(VerifierMode::AlwaysOk),
                clock: Rc::clone(&clock),
                advance_to: Cell::new(None),
                panic_next: Cell::new(false),
                last_stored_key: RefCell::new(Vec::new()),
                last_stored_algorithm: Cell::new(None),
            },
            "other-service",
            "other.example",
            vec!["https://other.example".to_string()],
            RevocationRegistry::new(),
        )
        .unwrap();
        let other_token = initial_token(&mut other, "acct-fake-1", 0x21);
        other.random.script_ceremony(0x21, 0x61);
        let other_issued = other
            .begin_registration(
                RegistrationAuthorization::initial_account_creation(other_token),
                init(),
            )
            .unwrap();
        let mut other_claims = registration_claims(&other_issued, 0x33, 0, true);
        other_claims.rp_id = "other.example".to_string();
        other_claims.origin = "https://other.example".to_string();
        other.random.script_proof(0xa1);
        let foreign_proof = other
            .finish_registration(other_issued.ceremony_id(), init(), other_claims)
            .unwrap();
        assert_eq!(foreign_proof.issuer_id(), "other-service");
        assert_eq!(foreign_proof.rp_id(), "other.example");

        assert_eq!(
            svc.begin_registration(
                RegistrationAuthorization::existing_authentication(foreign_proof),
                init(),
            )
            .unwrap_err(),
            BeginCeremonyError::RegistrationNotAuthorized
        );
        assert!(
            svc.credential_info(&CredentialId::from_bytes(cred_id(0x22)).unwrap())
                .is_none()
        );
    }

    #[test]
    fn security_poc_registration_finish_needs_only_bearer_ceremony() {
        // PoC ĐẢO: finish phải trình đúng phiên khởi tạo phía server. Cầm
        // ceremony_id + challenge nhưng sai phiên thì bị từ chối và
        // ceremony bị đốt, phiên đúng trình sau cũng không dùng lại được.
        let (mut svc, _clock) = service();
        register(&mut svc, "acct-fake-1", 0x11, 0, true, 0x01);
        let issued = begin_registration_existing(&mut svc, "acct-fake-1", 0x11, 1, 0x02);

        assert_eq!(
            svc.finish_registration(
                issued.ceremony_id(),
                other_init(),
                registration_claims(&issued, 0x66, 0, true),
            )
            .unwrap_err(),
            PasskeyError::InitiatingSessionMismatch
        );
        assert_eq!(
            svc.finish_registration(
                issued.ceremony_id(),
                init(),
                registration_claims(&issued, 0x66, 0, true),
            )
            .unwrap_err(),
            PasskeyError::CeremonyAlreadyConsumed
        );
        assert!(
            svc.credential_info(&CredentialId::from_bytes(cred_id(0x66)).unwrap())
                .is_none()
        );
    }

    #[test]
    fn security_poc_verifier_panic_leaves_ceremony_reusable() {
        // PoC ĐẢO: ceremony đốt trước verifier nên verifier panic vẫn làm
        // ceremony chết; trình lại bị CeremonyAlreadyConsumed.
        let (mut svc, _clock) = service();
        register(&mut svc, "acct-fake-1", 0x11, 0, true, 0x01);
        svc.random.script_ceremony(0x02, 0x42);
        let issued = svc
            .begin_authentication(account("acct-fake-1"), ProofPurpose::SessionIssue, init())
            .unwrap();
        let claims = authentication_claims(&issued, 0x11, 1);
        svc.verifier.panic_next.set(true);
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            svc.finish_authentication(issued.ceremony_id(), init(), claims.clone())
        }));
        assert!(panicked.is_err());
        assert_eq!(
            svc.ceremonies
                .get(issued.ceremony_id())
                .map(|record| record.state),
            Some(CeremonyState::Consumed)
        );
        assert_eq!(
            svc.finish_authentication(issued.ceremony_id(), init(), claims)
                .unwrap_err(),
            PasskeyError::CeremonyAlreadyConsumed
        );
    }

    #[test]
    fn security_poc_same_public_key_registered_to_two_accounts() {
        // PoC ĐẢO: khoá công khai trùng xuyên tài khoản bị từ chối, kể cả
        // biến thể encoding thêm byte 0 ở cuối (canonical giả định; parse
        // P-256 thật là cổng production).
        let (mut svc, _clock) = service();
        register(&mut svc, "acct-fake-1", 0x11, 0, true, 0x01);

        let issued = begin_initial_registration(&mut svc, "acct-fake-2", 0x02);
        let mut claims = registration_claims(&issued, 0x22, 0, true);
        claims.public_key = pub_key(0x11);
        assert_eq!(
            svc.finish_registration(issued.ceremony_id(), init(), claims)
                .unwrap_err(),
            PasskeyError::DuplicatePublicKey
        );

        let issued = begin_initial_registration(&mut svc, "acct-fake-2", 0x03);
        let mut claims = registration_claims(&issued, 0x22, 0, true);
        claims.public_key = pub_key(0x11);
        claims.public_key.push(0x00);
        assert_eq!(
            svc.finish_registration(issued.ceremony_id(), init(), claims)
                .unwrap_err(),
            PasskeyError::DuplicatePublicKey
        );
        assert!(
            svc.credential_info(&CredentialId::from_bytes(cred_id(0x22)).unwrap())
                .is_none()
        );
    }

    #[test]
    fn initial_token_one_time_expiry_and_account_binding() {
        let (mut svc, clock) = service();
        // Token dùng đúng một lần: dùng lại cùng ID/bí mật bị từ chối.
        let token = initial_token(&mut svc, "acct-fake-1", 0x01);
        let presented = InitialRegistrationToken::from_presented(
            token.token_id(),
            account("acct-fake-1"),
            *token.expose_secret_for_delivery(),
        );
        svc.random.script_ceremony(0x01, 0x41);
        let issued = svc
            .begin_registration(
                RegistrationAuthorization::initial_account_creation(token),
                init(),
            )
            .unwrap();
        svc.random.script_proof(0x81);
        svc.finish_registration(
            issued.ceremony_id(),
            init(),
            registration_claims(&issued, 0x11, 0, true),
        )
        .unwrap();
        assert_eq!(
            svc.begin_registration(
                RegistrationAuthorization::initial_account_creation(presented),
                init(),
            )
            .unwrap_err(),
            BeginCeremonyError::RegistrationNotAuthorized
        );

        // Token sai tài khoản / sai bí mật / hết hạn đều bị từ chối.
        let token = initial_token(&mut svc, "acct-fake-2", 0x02);
        let wrong_account = InitialRegistrationToken::from_presented(
            token.token_id(),
            account("acct-fake-3"),
            *token.expose_secret_for_delivery(),
        );
        assert_eq!(
            svc.begin_registration(
                RegistrationAuthorization::initial_account_creation(wrong_account),
                init(),
            )
            .unwrap_err(),
            BeginCeremonyError::RegistrationNotAuthorized
        );
        let wrong_secret = InitialRegistrationToken::from_presented(
            token.token_id(),
            account("acct-fake-2"),
            [0x77; 32],
        );
        assert_eq!(
            svc.begin_registration(
                RegistrationAuthorization::initial_account_creation(wrong_secret),
                init(),
            )
            .unwrap_err(),
            BeginCeremonyError::RegistrationNotAuthorized
        );
        clock.set(NOW + 900);
        assert_eq!(
            svc.begin_registration(
                RegistrationAuthorization::initial_account_creation(token),
                init(),
            )
            .unwrap_err(),
            BeginCeremonyError::RegistrationNotAuthorized
        );
        clock.set(NOW);
        // TTL ngoài biên không cấp được.
        assert_eq!(
            svc.issue_initial_registration_token(account("acct-fake-9"), 59)
                .err()
                .unwrap(),
            InitialTokenError::InvalidTtl
        );
    }

    #[test]
    fn proof_purpose_is_single_use_scope() {
        let (mut svc, _clock) = service();
        register(&mut svc, "acct-fake-1", 0x11, 0, true, 0x01);
        // Bằng chứng SessionIssue không trồng credential được.
        let proof = authenticate(&mut svc, "acct-fake-1", 0x11, 1, 0x02).unwrap();
        assert_eq!(proof.purpose(), ProofPurpose::SessionIssue);
        assert_eq!(
            svc.begin_registration(
                RegistrationAuthorization::existing_authentication(proof),
                init(),
            )
            .unwrap_err(),
            BeginCeremonyError::RegistrationNotAuthorized
        );
        // Bằng chứng DeviceEnrollment cũng không.
        let proof = authenticate_purpose(
            &mut svc,
            "acct-fake-1",
            0x11,
            2,
            0x03,
            ProofPurpose::DeviceEnrollment,
        )
        .unwrap();
        assert_eq!(
            svc.begin_registration(
                RegistrationAuthorization::existing_authentication(proof),
                init(),
            )
            .unwrap_err(),
            BeginCeremonyError::RegistrationNotAuthorized
        );
    }

    #[test]
    fn credential_cap_per_account() {
        let (mut svc, clock) = service();
        register(&mut svc, "acct-fake-1", 0x11, 0, true, 0x01);
        for index in 0..(MAX_CREDENTIALS_PER_ACCOUNT - 1) {
            let credential_byte = 0x20 + u8::try_from(index).unwrap();
            let sign_count = u32::try_from(index + 1).unwrap();
            let seed = 0x10 + u8::try_from(index * 2).unwrap();
            register_additional(
                &mut svc,
                "acct-fake-1",
                0x11,
                sign_count,
                credential_byte,
                true,
                seed,
            );
        }
        // Credential thứ 17 bị từ chối ngay tại begin.
        let proof = authenticate_purpose(
            &mut svc,
            "acct-fake-1",
            0x11,
            u32::try_from(MAX_CREDENTIALS_PER_ACCOUNT).unwrap(),
            0x60,
            ProofPurpose::CredentialEnrollment,
        )
        .unwrap();
        assert_eq!(
            svc.begin_registration(
                RegistrationAuthorization::existing_authentication(proof),
                init(),
            )
            .unwrap_err(),
            BeginCeremonyError::RegistrationNotAuthorized
        );
        // Trần không nhân theo instance: instance thứ hai cùng registry
        // (store cục bộ trống) cũng bị từ chối credential thứ 17.
        let proof = authenticate_purpose(
            &mut svc,
            "acct-fake-1",
            0x11,
            u32::try_from(MAX_CREDENTIALS_PER_ACCOUNT + 1).unwrap(),
            0x62,
            ProofPurpose::CredentialEnrollment,
        )
        .unwrap();
        let mut other = service_with_registry(&clock, svc.registry.clone());
        assert_eq!(
            other
                .begin_registration(
                    RegistrationAuthorization::existing_authentication(proof),
                    init(),
                )
                .unwrap_err(),
            BeginCeremonyError::RegistrationNotAuthorized
        );
    }

    #[test]
    fn security_poc_initial_token_minted_before_account_revocation_still_plants_credential() {
        // PoC ĐẢO: token Initial mang epoch thu hồi tài khoản tại lúc cấp
        // và thu hồi tài khoản huỷ token chưa dùng, nên token cấp TRƯỚC
        // thu hồi không mở được đăng ký SAU thu hồi dù tài khoản chưa
        // từng có credential.
        let (mut svc, clock) = service();
        let token = initial_token(&mut svc, "acct-fake-1", 0x09);
        assert_eq!(
            svc.revoke_credentials_for_account(&account("acct-fake-1")),
            0
        );
        assert_eq!(
            svc.begin_registration(
                RegistrationAuthorization::initial_account_creation(token),
                init(),
            )
            .unwrap_err(),
            BeginCeremonyError::RegistrationNotAuthorized
        );
        assert!(
            svc.credential_info(&CredentialId::from_bytes(cred_id(0x66)).unwrap())
                .is_none()
        );

        // Thu hồi tài khoản ở instance khác cùng registry sau khi begin
        // cũng cắt tại commit: ceremony cục bộ không bị đốt từ xa, nhưng
        // epoch registry đã lệch epoch token/ceremony.
        let token = initial_token(&mut svc, "acct-fake-1", 0x0a);
        svc.random.script_ceremony(0x02, 0x42);
        let issued = svc
            .begin_registration(
                RegistrationAuthorization::initial_account_creation(token),
                init(),
            )
            .unwrap();
        let mut other = service_with_registry(&clock, svc.registry.clone());
        assert_eq!(
            other.revoke_credentials_for_account(&account("acct-fake-1")),
            0
        );
        assert_eq!(
            svc.finish_registration(
                issued.ceremony_id(),
                init(),
                registration_claims(&issued, 0x66, 0, true),
            )
            .unwrap_err(),
            PasskeyError::AuthorizingCredentialRevoked
        );
        assert!(
            svc.credential_info(&CredentialId::from_bytes(cred_id(0x66)).unwrap())
                .is_none()
        );
        assert!(
            !svc.registry
                .ever_registered_account(&account("acct-fake-1"))
        );
    }

    #[test]
    fn security_poc_second_passkey_instance_same_registry_revives_revoked_credential() {
        // PoC ĐẢO: instance passkey thứ hai cùng issuer/rp dùng chung
        // registry không hồi sinh được credential đã thu hồi: cổng
        // Initial nhìn ever-registered trong registry (không chỉ store
        // cục bộ trống), credential ID đã tồn tại/đã thu hồi trong
        // registry bị từ chối fail-closed và epoch thu hồi không bị reset.
        let (mut svc, clock) = service();
        register(&mut svc, "acct-fake-1", 0x11, 0, true, 0x01);
        assert_eq!(
            svc.revoke_credentials_for_account(&account("acct-fake-1")),
            1
        );

        let mut other = service_with_registry(&clock, svc.registry.clone());
        // Initial cho đúng tài khoản đã thu hồi toàn bộ: không cấp được.
        assert_eq!(
            other
                .issue_initial_registration_token(account("acct-fake-1"), 900)
                .err()
                .unwrap(),
            InitialTokenError::AccountAlreadyRegistered
        );
        // Đăng ký tài khoản khác với đúng credential ID đã thu hồi cũng
        // bị từ chối tại finish, registry giữ nguyên epoch/trạng thái.
        let token = initial_token(&mut other, "acct-fake-2", 0x21);
        other.random.script_ceremony(0x21, 0x61);
        let issued = other
            .begin_registration(
                RegistrationAuthorization::initial_account_creation(token),
                init(),
            )
            .unwrap();
        assert_eq!(
            other
                .finish_registration(
                    issued.ceremony_id(),
                    init(),
                    registration_claims(&issued, 0x11, 0, true),
                )
                .unwrap_err(),
            PasskeyError::CredentialAlreadyRegistered
        );
        assert!(
            other
                .credential_info(&CredentialId::from_bytes(cred_id(0x11)).unwrap())
                .is_none()
        );
        // Credential ID khác nhưng đúng khoá công khai đã thu hồi cũng bị
        // từ chối xuyên instance (duy nhất toàn cục qua registry).
        let token = initial_token(&mut other, "acct-fake-2", 0x22);
        other.random.script_ceremony(0x22, 0x62);
        let issued = other
            .begin_registration(
                RegistrationAuthorization::initial_account_creation(token),
                init(),
            )
            .unwrap();
        let mut claims = registration_claims(&issued, 0x33, 0, true);
        claims.public_key = pub_key(0x11);
        assert_eq!(
            other
                .finish_registration(issued.ceremony_id(), init(), claims)
                .unwrap_err(),
            PasskeyError::DuplicatePublicKey
        );
        assert_eq!(
            svc.registry
                .active_epochs(&account("acct-fake-1"), &cred_id(0x11)),
            None
        );
        let registry = svc.registry.lock();
        let record = registry.credentials.get(&cred_id(0x11)).unwrap();
        assert_eq!(record.account_id, account("acct-fake-1"));
        assert_eq!(record.epoch, 1);
        assert!(record.revoked);
    }

    #[test]
    fn initial_token_expiry_is_hard_deadline_at_finish_commit() {
        // Hạn token là hạn cứng tại commit: TTL token tối thiểu (60 giây)
        // ngắn hơn TTL ceremony (5 phút) nên token có thể hết hạn sau
        // begin trong lúc ceremony còn hạn; finish lúc đó bị từ chối dù
        // verifier đã chạy và đồng hồ chỉ qua hạn trong lúc verifier.
        let (mut svc, clock) = service();
        svc.random.push_repeat(0x31, ID_BYTES);
        svc.random.push_repeat(0x51, 32);
        let token = svc
            .issue_initial_registration_token(account("acct-fake-1"), MIN_INITIAL_TOKEN_TTL_SECONDS)
            .unwrap();
        svc.random.script_ceremony(0x01, 0x41);
        let issued = svc
            .begin_registration(
                RegistrationAuthorization::initial_account_creation(token),
                init(),
            )
            .unwrap();
        // Đúng mốc hết hạn token là đã hết hạn; ceremony còn hạn.
        svc.verifier
            .advance_to
            .set(Some(NOW + MIN_INITIAL_TOKEN_TTL_SECONDS));
        assert_eq!(
            svc.finish_registration(
                issued.ceremony_id(),
                init(),
                registration_claims(&issued, 0x11, 0, true),
            )
            .unwrap_err(),
            PasskeyError::RegistrationNotAuthorized
        );
        assert!(
            svc.credential_info(&CredentialId::from_bytes(cred_id(0x11)).unwrap())
                .is_none()
        );
        assert!(
            !svc.registry
                .ever_registered_account(&account("acct-fake-1"))
        );

        // Còn 1 giây trước hạn token thì commit vẫn qua.
        clock.set(NOW);
        svc.random.push_repeat(0x32, ID_BYTES);
        svc.random.push_repeat(0x52, 32);
        let token = svc
            .issue_initial_registration_token(account("acct-fake-2"), MIN_INITIAL_TOKEN_TTL_SECONDS)
            .unwrap();
        svc.random.script_ceremony(0x02, 0x42);
        let issued = svc
            .begin_registration(
                RegistrationAuthorization::initial_account_creation(token),
                init(),
            )
            .unwrap();
        clock.set(NOW + MIN_INITIAL_TOKEN_TTL_SECONDS - 1);
        svc.random.script_proof(0x82);
        svc.finish_registration(
            issued.ceremony_id(),
            init(),
            registration_claims(&issued, 0x22, 0, true),
        )
        .unwrap();
    }

    #[test]
    fn second_passkey_instance_same_registry_cannot_issue_initial_token() {
        // Ever-registered truy vấn registry dùng chung: instance thứ hai
        // (store cục bộ trống) không cấp được Initial cho tài khoản đã có
        // credential ở instance đầu, cả khi credential còn active lẫn sau
        // thu hồi toàn bộ; tài khoản chưa từng đăng ký vẫn cấp được.
        let (mut svc, clock) = service();
        register(&mut svc, "acct-fake-1", 0x11, 0, true, 0x01);
        let mut other = service_with_registry(&clock, svc.registry.clone());
        assert_eq!(
            other
                .issue_initial_registration_token(account("acct-fake-1"), 900)
                .err()
                .unwrap(),
            InitialTokenError::AccountAlreadyRegistered
        );
        assert_eq!(
            svc.revoke_credentials_for_account(&account("acct-fake-1")),
            1
        );
        assert_eq!(
            other
                .issue_initial_registration_token(account("acct-fake-1"), 900)
                .err()
                .unwrap(),
            InitialTokenError::AccountAlreadyRegistered
        );
        let _token = initial_token(&mut other, "acct-fake-2", 0x21);
    }
}
