//! Logic trạng thái OTP của spike S11: tạo challenge, xác thực, cấp phiên.
//!
//! Quy tắc đã chốt cho lát này:
//! - mã 6 số từ nguồn ngẫu nhiên tiêm vào, store chỉ lưu thẻ gắn với
//!   challenge + tài khoản, không bao giờ lưu mã gốc;
//! - hết hạn sau [`CHALLENGE_TTL_SECONDS`] giây (đúng mốc hết hạn là đã hết);
//! - so sánh thẻ thời gian hằng, tối đa [`MAX_ATTEMPTS`] lần thử, lần sai thứ
//!   5 khoá challenge; mã dùng đúng một lần (tiêu thụ nguyên tử trong mô hình
//!   một tiến trình qua `&mut self`);
//! - token phiên chỉ lưu thẻ, `trusted_device = false`.
//!
//! Giới hạn: crate không tự cài đặt mật mã (security-rules §1). [`Tagger`]
//! (sản phẩm: HMAC bằng khoá server qua thư viện được duyệt ở ADR-0006),
//! [`RandomSource`] (sản phẩm: CSPRNG hệ điều hành qua `getrandom`/`OsRng`)
//! và [`Clock`] đều do lớp gọi tiêm vào; fake trong test không phải mật mã.
//! Chống đồng thời nhiều tiến trình/CSDL thật, rate limit tạo challenge, hạn
//! dùng/thu hồi phiên và dọn challenge hết hạn chưa nằm trong lát này — xem
//! `spikes/s11/README.md` (kèm cổng chặn production cho từng mục hoãn).
//!
//! Tham chiếu spec (`spec/spec-ung-dung-ket-anh-video.md`): FR-01 (nhập
//! email, xác nhận OTP khi tạo tài khoản); AC-02 (OTP đúng trên máy lạ không
//! cấp khoá — vì vậy phiên ở đây luôn `trusted_device = false` và lớp gọi
//! phải cưỡng chế hệ quả đó); §4.4 (giới hạn lạm dụng OTP/đăng nhập, phiên
//! gắn khoá thiết bị và token ngắn hạn ở sản phẩm, không lộ email tồn tại
//! qua lỗi hay thời gian phản hồi); §13 (OTP sai/hết hạn ở API chưa xác thực
//! chỉ trả thông báo chung — lỗi nội bộ phân biệt của module này không được
//! đưa nguyên văn ra ngoài).

use std::collections::HashMap;
use std::fmt;

use thiserror::Error;

/// Số chữ số của mã OTP.
pub const CODE_DIGITS: usize = 6;
/// Tuổi thọ challenge: 5 phút.
pub const CHALLENGE_TTL_SECONDS: i64 = 5 * 60;
/// Số lần thử tối đa; lần sai thứ 5 khoá challenge.
pub const MAX_ATTEMPTS: u8 = 5;

const ID_BYTES: usize = 16;
const TOKEN_BYTES: usize = 32;
const TAG_BYTES: usize = 32;
/// Bội số lớn nhất của 10^6 còn vừa `u32`; giá trị ngẫu nhiên từ mốc này trở
/// lên bị loại để mã 6 số không thiên lệch modulo.
const CODE_REJECTION_LIMIT: u32 = 4_294_000_000;
/// Trần số lần rút lại khi nguồn ngẫu nhiên trả giá trị bị loại hoặc ID trùng,
/// để nguồn hỏng không làm vòng lặp vô hạn.
const MAX_DRAWS: usize = 64;
/// Độ dài tối đa của [`AccountId`]: đủ cho UUID/ULID kèm tiền tố ngắn, chặn
/// chuỗi tuỳ ý (email, alias dài) lọt vào store/log.
const MAX_ACCOUNT_ID_BYTES: usize = 64;

const OTP_TAG_DOMAIN: &[u8] = b"duovault-spike-s11/otp-code/v1";
const SESSION_TAG_DOMAIN: &[u8] = b"duovault-spike-s11/session-token/v1";
/// Tài khoản giả cho thẻ giả trên nhánh không tìm thấy bản ghi; độ dài
/// trong khoảng ID nội bộ hợp lệ để ngữ cảnh tính thẻ có kích thước tương
/// đương nhánh thật.
const DUMMY_ACCOUNT_BYTES: &[u8] = b"dummy-account-0000";

/// Nguồn ngẫu nhiên tiêm vào. Sản phẩm phải là CSPRNG của hệ điều hành
/// (security-rules §1.4); spike không tự sinh ngẫu nhiên.
pub trait RandomSource {
    /// Điền đầy `dest` bằng byte ngẫu nhiên, hoặc báo lỗi nếu không có entropy.
    ///
    /// # Errors
    ///
    /// Trả [`EntropyUnavailable`] khi nguồn không cấp được entropy; lớp gọi
    /// phải dừng thao tác (fail-closed), không dùng giá trị dự phòng.
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), EntropyUnavailable>;
}

/// Nguồn ngẫu nhiên không cấp được entropy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("entropy source unavailable")]
pub struct EntropyUnavailable;

/// Bộ gắn thẻ tiêm vào. Sản phẩm: HMAC bằng khoá bí mật phía server qua thư
/// viện được duyệt (ADR-0006, chốt ở G2) — mã 6 số có không gian nhỏ nên thẻ
/// không khoá sẽ bị dò ngoại tuyến. Spike không tự cài đặt HMAC.
pub trait Tagger {
    /// Gắn thẻ cho `secret` trong ngữ cảnh `context` (đã gồm domain, ID và
    /// tài khoản, phân tách độ dài). Cùng đầu vào phải cho cùng thẻ.
    fn tag(&self, context: &[u8], secret: &[u8]) -> Tag;
}

/// Đồng hồ tiêm vào, giây Unix. Sản phẩm dùng giờ server đáng tin (spike S10);
/// đồng hồ lùi sẽ kéo dài tuổi challenge.
pub trait Clock {
    /// Thời điểm hiện tại, giây Unix.
    fn now_unix_seconds(&self) -> i64;
}

/// Thẻ (tag) 32 byte do [`Tagger`] sinh. Không in giá trị ra `Debug`: thẻ của
/// mã 6 số vẫn là dữ liệu nhạy cảm nếu khoá HMAC lộ.
#[derive(Clone, Copy)]
pub struct Tag([u8; TAG_BYTES]);

impl Tag {
    /// Bọc 32 byte thẻ do implementation [`Tagger`] tính ra.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; TAG_BYTES]) -> Self {
        Self(bytes)
    }

    /// Byte thẻ thô, để lưu trữ phía server.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; TAG_BYTES] {
        &self.0
    }

    /// So sánh thời gian hằng trên độ dài cố định: duyệt đủ 32 byte, không
    /// thoát sớm. Sản phẩm nên thay bằng `subtle::ConstantTimeEq` đã duyệt
    /// (security-rules §1.5).
    fn constant_time_eq(&self, other: &Self) -> bool {
        let mut diff = 0u8;
        for (a, b) in self.0.iter().zip(other.0.iter()) {
            diff |= a ^ b;
        }
        std::hint::black_box(diff) == 0
    }
}

impl fmt::Debug for Tag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Tag(<redacted>)")
    }
}

/// ID tài khoản nội bộ dạng mờ (opaque), định dạng chặt `[a-z0-9_-]{1,64}`.
/// Không dùng email/số điện thoại (security-rules §4): lớp gọi phải ánh xạ
/// email về ID nội bộ chuẩn hoá (chữ thường) trước khi gọi. Alias khác
/// hoa/thường, có khoảng trắng, ký tự zero-width/định dạng Unicode hay dạng
/// email đều bị **từ chối** thay vì âm thầm chuẩn hoá, để hai chuỗi trông
/// giống nhau không thành hai tài khoản song song trong store (nhân số lần
/// đoán, phá rate limit theo tài khoản ở lát sau). `Debug` che giá trị để
/// ID không lọt vào log qua `{:?}`; [`AccountId::as_str`] vẫn công khai cho
/// lớp gọi lưu trữ/ánh xạ có chủ đích.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct AccountId(String);

impl AccountId {
    /// Tạo ID tài khoản nội bộ; chỉ nhận `[a-z0-9_-]`, dài 1..=64 byte.
    ///
    /// # Errors
    ///
    /// Trả [`InvalidAccountId`] khi `value` rỗng, quá dài hoặc chứa ký tự
    /// ngoài tập trên (gồm chữ hoa, khoảng trắng, `@`, ký tự điều khiển và
    /// ký tự định dạng Unicode).
    pub fn new(value: impl Into<String>) -> Result<Self, InvalidAccountId> {
        let value = value.into();
        let valid = !value.is_empty()
            && value.len() <= MAX_ACCOUNT_ID_BYTES
            && value.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-')
            });
        if !valid {
            return Err(InvalidAccountId);
        }
        Ok(Self(value))
    }

    /// Chuỗi ID nội bộ.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for AccountId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AccountId(<redacted>)")
    }
}

/// ID tài khoản không hợp lệ.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("invalid account id")]
pub struct InvalidAccountId;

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

id_type!(ChallengeId, "ID challenge OTP, 128 bit ngẫu nhiên.");
id_type!(SessionId, "ID phiên, 128 bit ngẫu nhiên.");

/// Mã OTP gốc, chỉ tồn tại để lớp gọi gửi đi (email ở sản phẩm; spike không
/// gửi email thật). Không `Clone`, `Debug` che giá trị, xoá bộ nhớ khi drop
/// (best-effort; sản phẩm dùng `secrecy`/`Zeroizing`, security-rules §2).
pub struct OtpCode([u8; CODE_DIGITS]);

impl OtpCode {
    /// Mã 6 số để gửi cho người dùng. Không ghi vào log (security-rules §4).
    #[must_use]
    pub fn expose_for_delivery(&self) -> &str {
        // Bất biến: chỉ dựng từ các byte chữ số ASCII trong `draw_code`.
        std::str::from_utf8(&self.0).unwrap_or("")
    }
}

impl fmt::Debug for OtpCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OtpCode(<redacted>)")
    }
}

impl Drop for OtpCode {
    fn drop(&mut self) {
        self.0.fill(0);
        std::hint::black_box(&self.0);
    }
}

/// Token phiên gốc, chỉ trả cho client một lần khi cấp. Store chỉ lưu thẻ.
/// Không `Clone`, `Debug` che giá trị, xoá bộ nhớ khi drop (best-effort).
pub struct SessionToken([u8; TOKEN_BYTES]);

impl SessionToken {
    /// Byte token để trả cho client qua kênh an toàn. Không ghi vào log.
    #[must_use]
    pub const fn expose_for_delivery(&self) -> &[u8; TOKEN_BYTES] {
        &self.0
    }
}

impl fmt::Debug for SessionToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionToken(<redacted>)")
    }
}

impl Drop for SessionToken {
    fn drop(&mut self) {
        self.0.fill(0);
        std::hint::black_box(&self.0);
    }
}

/// Challenge vừa tạo: lớp gọi gửi mã cho người dùng rồi bỏ bản gốc. Trường
/// riêng tư + getter để code ngoài module không tráo được mã/tài khoản/hạn
/// trước khi gửi; chỉ [`OtpService`] dựng được giá trị này.
///
/// ```compile_fail
/// use duovault_spike_s11::otp::{AccountId, IssuedChallenge};
/// fn swap_account(challenge: &mut IssuedChallenge) {
///     challenge.account_id = AccountId::new("acct-fake-2").unwrap();
/// }
/// ```
#[derive(Debug)]
pub struct IssuedChallenge {
    challenge_id: ChallengeId,
    account_id: AccountId,
    code: OtpCode,
    expires_at_unix_seconds: i64,
}

impl IssuedChallenge {
    /// ID challenge để lớp gọi trả cho client trình lại khi xác thực.
    #[must_use]
    pub const fn challenge_id(&self) -> ChallengeId {
        self.challenge_id
    }

    /// Tài khoản challenge được cấp cho.
    #[must_use]
    pub const fn account_id(&self) -> &AccountId {
        &self.account_id
    }

    /// Mã gốc để gửi cho người dùng qua kênh của lớp gọi; không ghi log.
    #[must_use]
    pub const fn code(&self) -> &OtpCode {
        &self.code
    }

    /// Giây Unix mà challenge hết hạn; đúng mốc này là đã hết hạn.
    #[must_use]
    pub const fn expires_at_unix_seconds(&self) -> i64 {
        self.expires_at_unix_seconds
    }
}

/// Phiên vừa cấp sau khi xác thực OTP đúng. Trường riêng tư + getter để
/// code ngoài module không lật được `trusted_device` (AC-02: OTP trên máy
/// lạ không cấp khoá/tin cậy); chỉ [`OtpService`] dựng được giá trị này.
///
/// ```compile_fail
/// use duovault_spike_s11::otp::IssuedSession;
/// fn flip_trusted(session: &mut IssuedSession) {
///     session.trusted_device = true;
/// }
/// ```
#[derive(Debug)]
pub struct IssuedSession {
    session_id: SessionId,
    account_id: AccountId,
    token: SessionToken,
    trusted_device: bool,
    issued_at_unix_seconds: i64,
}

impl IssuedSession {
    /// ID phiên để lớp gọi trả cho client trình lại kèm token.
    #[must_use]
    pub const fn session_id(&self) -> SessionId {
        self.session_id
    }

    /// Tài khoản phiên được cấp cho.
    #[must_use]
    pub const fn account_id(&self) -> &AccountId {
        &self.account_id
    }

    /// Token gốc để trả cho client một lần qua kênh an toàn; không ghi log.
    #[must_use]
    pub const fn token(&self) -> &SessionToken {
        &self.token
    }

    /// OTP qua email không làm thiết bị thành đáng tin: luôn `false` ở lát
    /// này, và lớp gọi phải cưỡng chế hệ quả (không cấp khoá/thao tác nhạy
    /// cảm chỉ bằng phiên này — AC-02, spec §4.4).
    #[must_use]
    pub const fn trusted_device(&self) -> bool {
        self.trusted_device
    }

    /// Giây Unix phiên được cấp (đồng hồ đọc lại ngay trước khi cấp).
    #[must_use]
    pub const fn issued_at_unix_seconds(&self) -> i64 {
        self.issued_at_unix_seconds
    }
}

/// Thông tin phiên khi token trình ra khớp thẻ đã lưu. Trường riêng tư +
/// getter: code ngoài module không tự dựng được `SessionInfo` giả với
/// `trusted_device = true`; chỉ [`OtpService::authenticate_session`] dựng
/// được, sau khi thẻ token khớp. Tầng dưới vẫn phải xác thực lại token
/// thay vì tin một giá trị `SessionInfo` được truyền tay.
///
/// ```compile_fail
/// use duovault_spike_s11::otp::{AccountId, SessionId, SessionInfo};
/// let forged = SessionInfo {
///     session_id: SessionId::from_bytes([0x01; 16]),
///     account_id: AccountId::new("acct-fake-1").unwrap(),
///     trusted_device: true,
///     issued_at_unix_seconds: 0,
/// };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionInfo {
    session_id: SessionId,
    account_id: AccountId,
    trusted_device: bool,
    issued_at_unix_seconds: i64,
}

impl SessionInfo {
    /// ID phiên đã xác thực.
    #[must_use]
    pub const fn session_id(&self) -> SessionId {
        self.session_id
    }

    /// Tài khoản của phiên đã xác thực.
    #[must_use]
    pub const fn account_id(&self) -> &AccountId {
        &self.account_id
    }

    /// Luôn `false` ở lát này (xem [`IssuedSession::trusted_device`]).
    #[must_use]
    pub const fn trusted_device(&self) -> bool {
        self.trusted_device
    }

    /// Giây Unix phiên được cấp.
    #[must_use]
    pub const fn issued_at_unix_seconds(&self) -> i64 {
        self.issued_at_unix_seconds
    }
}

/// Lỗi tạo challenge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum IssueError {
    #[error(transparent)]
    Entropy(#[from] EntropyUnavailable),
    #[error("clock out of range")]
    ClockOutOfRange,
}

/// Lỗi xác thực OTP, phân biệt trạng thái challenge **nội bộ** (cho logic
/// server/log đã che dữ liệu). Phân biệt này có thể giúp dò tìm nếu lộ ra
/// ngoài — kể cả qua `attempts_remaining` hay thời gian phản hồi — nên API
/// chưa xác thực **phải** ánh xạ mọi biến thể thành một thông báo chung
/// duy nhất (spec §13: OTP sai/hết hạn trả thông báo chung; §4.4: không lộ
/// email/tài khoản tồn tại qua lỗi hay thời gian). Module này tính thẻ giả
/// trên các nhánh lỗi để số lần tính thẻ đồng đều, nhưng ánh xạ thông báo
/// và đo thời gian đầu-cuối là nghĩa vụ của lớp API sản phẩm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum VerifyError {
    #[error("challenge not found")]
    ChallengeNotFound,
    #[error("code must be exactly 6 digits")]
    MalformedCode,
    #[error("invalid code, {attempts_remaining} attempts remaining")]
    InvalidCode { attempts_remaining: u8 },
    #[error("challenge locked after too many failed attempts")]
    Locked,
    #[error("challenge expired")]
    Expired,
    #[error("challenge already consumed")]
    AlreadyConsumed,
    #[error("challenge superseded by a newer challenge")]
    Superseded,
    #[error(transparent)]
    Entropy(#[from] EntropyUnavailable),
}

/// Lỗi kiểm tra token phiên, phân biệt nội bộ; API chưa xác thực phải gộp
/// thành thông báo chung như [`VerifyError`] (spec §13, §4.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum SessionError {
    #[error("session not found")]
    SessionNotFound,
    #[error("invalid session token")]
    InvalidToken,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChallengeState {
    Active,
    Consumed,
    Locked,
    Superseded,
}

#[derive(Debug)]
struct ChallengeRecord {
    account_id: AccountId,
    code_tag: Tag,
    expires_at_unix_seconds: i64,
    attempts_used: u8,
    state: ChallengeState,
}

#[derive(Debug)]
struct SessionRecord {
    account_id: AccountId,
    token_tag: Tag,
    trusted_device: bool,
    issued_at_unix_seconds: i64,
}

/// Dịch vụ OTP trong bộ nhớ, một tiến trình. Mọi thao tác qua `&mut self` nên
/// đếm lần thử, tiêu thụ challenge và cấp phiên không xen kẽ nhau trong một
/// tiến trình; nhiều tiến trình/CSDL thật cần cập nhật có điều kiện trong một
/// giao dịch (chưa chứng minh ở spike này).
pub struct OtpService<R, T, C> {
    random: R,
    tagger: T,
    clock: C,
    challenges: HashMap<ChallengeId, ChallengeRecord>,
    /// Chỉ mục challenge mới nhất theo tài khoản để supersede trong O(1)
    /// thay vì quét toàn store mỗi lần issue. Bản ghi được trỏ tới có thể
    /// đã ở trạng thái cuối (consumed/locked/superseded) — supersede chỉ
    /// áp dụng khi nó còn `Active`. Chỉ mục không thay việc dọn challenge
    /// hết hạn/trần store, vẫn hoãn (xem README).
    latest_challenge_by_account: HashMap<AccountId, ChallengeId>,
    sessions: HashMap<SessionId, SessionRecord>,
}

impl<R: RandomSource, T: Tagger, C: Clock> OtpService<R, T, C> {
    /// Tạo dịch vụ với nguồn ngẫu nhiên, bộ gắn thẻ và đồng hồ tiêm vào.
    pub fn new(random: R, tagger: T, clock: C) -> Self {
        Self {
            random,
            tagger,
            clock,
            challenges: HashMap::new(),
            latest_challenge_by_account: HashMap::new(),
            sessions: HashMap::new(),
        }
    }

    /// Tạo challenge cho tài khoản. Challenge đang active cũ của cùng tài
    /// khoản bị thay thế (superseded) để không nhân số lần đoán song song.
    /// Chỉ thẻ của mã được lưu; mã gốc nằm trong [`IssuedChallenge`] để lớp
    /// gọi gửi đi.
    ///
    /// # Errors
    ///
    /// [`IssueError::Entropy`] khi nguồn ngẫu nhiên hỏng (không tạo challenge),
    /// [`IssueError::ClockOutOfRange`] khi đồng hồ tràn khi cộng TTL.
    pub fn issue_challenge(
        &mut self,
        account_id: AccountId,
    ) -> Result<IssuedChallenge, IssueError> {
        let now = self.clock.now_unix_seconds();
        let expires_at = now
            .checked_add(CHALLENGE_TTL_SECONDS)
            .ok_or(IssueError::ClockOutOfRange)?;
        let code = self.draw_code()?;
        let challenge_id = self.draw_fresh_challenge_id()?;
        let context = tag_context(OTP_TAG_DOMAIN, &challenge_id.0, &account_id);
        let code_tag = self.tagger.tag(&context, &code.0);

        // Supersede qua chỉ mục theo tài khoản (O(1)); chỉ khi mọi bước có
        // thể lỗi ở trên đã xong nên issue hỏng không đụng challenge cũ.
        if let Some(previous_id) = self
            .latest_challenge_by_account
            .insert(account_id.clone(), challenge_id)
            && let Some(previous) = self.challenges.get_mut(&previous_id)
            && previous.state == ChallengeState::Active
        {
            previous.state = ChallengeState::Superseded;
        }
        self.challenges.insert(
            challenge_id,
            ChallengeRecord {
                account_id: account_id.clone(),
                code_tag,
                expires_at_unix_seconds: expires_at,
                attempts_used: 0,
                state: ChallengeState::Active,
            },
        );
        Ok(IssuedChallenge {
            challenge_id,
            account_id,
            code,
            expires_at_unix_seconds: expires_at,
        })
    }

    /// Xác thực mã người dùng nhập. Đúng mã: challenge bị tiêu thụ và phiên
    /// được cấp trong cùng lời gọi này (token chỉ lưu thẻ,
    /// `trusted_device = false`). Sai mã: tăng bộ đếm lần thử; lần sai thứ
    /// [`MAX_ATTEMPTS`] khoá challenge. Mã sai định dạng không tính là lần
    /// thử (không lộ thông tin bí mật, tránh khoá oan vì gõ thừa ký tự).
    ///
    /// Mọi nhánh lỗi đều tính đúng một thẻ (thẻ giả trên nhánh không có
    /// challenge/trạng thái cuối/hết hạn/malformed) để số lần tính thẻ
    /// không phân biệt được trạng thái (spec §4.4); ngoại lệ duy nhất là
    /// `Expired` khi mã đã đúng và đồng hồ qua hạn đúng lúc tính thẻ
    /// token (hai thẻ: mã + token), không phải oracle đoán mã; thông báo ra ngoài vẫn
    /// phải gộp thành một thông báo chung (spec §13, xem [`VerifyError`]).
    /// Đồng hồ được đọc lại sau khi rút entropy cấp phiên và ngay trước
    /// khi tiêu thụ: challenge hết hạn trong lúc cấp phiên thì bị từ chối
    /// `Expired`, không cấp phiên, không tiêu thụ challenge.
    ///
    /// # Errors
    ///
    /// Xem [`VerifyError`]. Lỗi entropy khi cấp phiên để challenge vẫn active
    /// (chưa tiêu thụ) để người dùng thử lại, thay vì mất mã đã nhập đúng.
    pub fn verify_and_issue_session(
        &mut self,
        challenge_id: ChallengeId,
        submitted_code: &str,
    ) -> Result<IssuedSession, VerifyError> {
        let now = self.clock.now_unix_seconds();
        let parsed = parse_code(submitted_code);
        // Bí mật cho thẻ giả: mã đã parse nếu có, không thì hằng số cùng độ
        // dài, để công việc tính thẻ như nhánh mã hợp lệ.
        let dummy_secret = parsed.unwrap_or([b'0'; CODE_DIGITS]);
        let Some(record) = self.challenges.get(&challenge_id) else {
            self.dummy_tag_work(
                OTP_TAG_DOMAIN,
                &challenge_id.0,
                DUMMY_ACCOUNT_BYTES,
                &dummy_secret,
                &Tag::from_bytes([0; TAG_BYTES]),
            );
            return Err(VerifyError::ChallengeNotFound);
        };
        let account_id = record.account_id.clone();
        let code_tag = record.code_tag;
        let expires_at = record.expires_at_unix_seconds;
        let terminal_error = match record.state {
            ChallengeState::Consumed => Some(VerifyError::AlreadyConsumed),
            ChallengeState::Locked => Some(VerifyError::Locked),
            ChallengeState::Superseded => Some(VerifyError::Superseded),
            ChallengeState::Active => None,
        };
        if let Some(error) = terminal_error {
            self.dummy_tag_work(
                OTP_TAG_DOMAIN,
                &challenge_id.0,
                account_id.as_str().as_bytes(),
                &dummy_secret,
                &code_tag,
            );
            return Err(error);
        }
        if now >= expires_at {
            self.dummy_tag_work(
                OTP_TAG_DOMAIN,
                &challenge_id.0,
                account_id.as_str().as_bytes(),
                &dummy_secret,
                &code_tag,
            );
            return Err(VerifyError::Expired);
        }
        let Some(mut submitted) = parsed else {
            self.dummy_tag_work(
                OTP_TAG_DOMAIN,
                &challenge_id.0,
                account_id.as_str().as_bytes(),
                &dummy_secret,
                &code_tag,
            );
            return Err(VerifyError::MalformedCode);
        };
        let context = tag_context(OTP_TAG_DOMAIN, &challenge_id.0, &account_id);
        let submitted_tag = self.tagger.tag(&context, &submitted);
        submitted.fill(0);
        std::hint::black_box(&submitted);
        if !submitted_tag.constant_time_eq(&code_tag) {
            let record = self
                .challenges
                .get_mut(&challenge_id)
                .ok_or(VerifyError::ChallengeNotFound)?;
            record.attempts_used = record.attempts_used.saturating_add(1);
            if record.attempts_used >= MAX_ATTEMPTS {
                record.state = ChallengeState::Locked;
                return Err(VerifyError::Locked);
            }
            return Err(VerifyError::InvalidCode {
                attempts_remaining: MAX_ATTEMPTS - record.attempts_used,
            });
        }

        // Mã đúng. Sinh phiên trước (phần có thể lỗi/chậm), rồi mới tiêu
        // thụ + lưu phiên liền nhau không có thao tác lỗi ở giữa.
        let session_id = self.draw_fresh_session_id()?;
        let mut token_bytes = self.draw_session_token()?;
        // TOCTOU hết hạn: entropy/tải chậm có thể đẩy đồng hồ qua hạn sau
        // lần kiểm tra ở đầu. Đọc lại ngay sau khi rút entropy (trước thẻ
        // token, để nhánh Expired này vẫn chỉ tính một thẻ như mọi nhánh
        // lỗi) và lần nữa ngay trước khi tiêu thụ.
        if self.clock.now_unix_seconds() >= expires_at {
            token_bytes.fill(0);
            std::hint::black_box(&token_bytes);
            return Err(VerifyError::Expired);
        }
        let token_context = tag_context(SESSION_TAG_DOMAIN, &session_id.0, &account_id);
        let token_tag = self.tagger.tag(&token_context, &token_bytes);
        let issued_at = self.clock.now_unix_seconds();
        if issued_at >= expires_at {
            token_bytes.fill(0);
            std::hint::black_box(&token_bytes);
            return Err(VerifyError::Expired);
        }

        if let Some(record) = self.challenges.get_mut(&challenge_id) {
            record.state = ChallengeState::Consumed;
        }
        self.sessions.insert(
            session_id,
            SessionRecord {
                account_id: account_id.clone(),
                token_tag,
                trusted_device: false,
                issued_at_unix_seconds: issued_at,
            },
        );
        Ok(IssuedSession {
            session_id,
            account_id,
            token: SessionToken(token_bytes),
            trusted_device: false,
            issued_at_unix_seconds: issued_at,
        })
    }

    /// Kiểm tra token phiên trình ra so với thẻ đã lưu (thời gian hằng).
    /// Nhánh không có phiên cũng tính một thẻ giả để số lần tính thẻ như
    /// nhánh token sai/đúng. Spike chưa có hạn dùng/thu hồi phiên — token
    /// là bearer vô hạn, chặn production (xem README).
    ///
    /// # Errors
    ///
    /// [`SessionError::SessionNotFound`] hoặc [`SessionError::InvalidToken`];
    /// API chưa xác thực phải gộp thành thông báo chung (spec §13).
    pub fn authenticate_session(
        &self,
        session_id: SessionId,
        presented_token: &[u8; TOKEN_BYTES],
    ) -> Result<SessionInfo, SessionError> {
        let Some(record) = self.sessions.get(&session_id) else {
            self.dummy_tag_work(
                SESSION_TAG_DOMAIN,
                &session_id.0,
                DUMMY_ACCOUNT_BYTES,
                presented_token,
                &Tag::from_bytes([0; TAG_BYTES]),
            );
            return Err(SessionError::SessionNotFound);
        };
        let context = tag_context(SESSION_TAG_DOMAIN, &session_id.0, &record.account_id);
        let presented_tag = self.tagger.tag(&context, presented_token);
        if !presented_tag.constant_time_eq(&record.token_tag) {
            return Err(SessionError::InvalidToken);
        }
        Ok(SessionInfo {
            session_id,
            account_id: record.account_id.clone(),
            trusted_device: record.trusted_device,
            issued_at_unix_seconds: record.issued_at_unix_seconds,
        })
    }

    /// Tính một thẻ giả + so sánh thời gian hằng rồi bỏ kết quả, để nhánh
    /// lỗi làm cùng lượng công việc tính thẻ như nhánh kiểm tra thật
    /// (chống oracle thời gian phân biệt tồn tại/trạng thái, spec §4.4).
    /// Không đổi trạng thái, không tính lần thử.
    fn dummy_tag_work(
        &self,
        domain: &[u8],
        id: &[u8; ID_BYTES],
        account_bytes: &[u8],
        secret: &[u8],
        compare_against: &Tag,
    ) {
        let context = tag_context_bytes(domain, id, account_bytes);
        let dummy_tag = self.tagger.tag(&context, secret);
        std::hint::black_box(dummy_tag.constant_time_eq(compare_against));
    }

    fn draw_code(&mut self) -> Result<OtpCode, EntropyUnavailable> {
        for _ in 0..MAX_DRAWS {
            let mut bytes = [0u8; 4];
            self.random.fill_bytes(&mut bytes)?;
            let value = u32::from_le_bytes(bytes);
            if value >= CODE_REJECTION_LIMIT {
                continue;
            }
            let mut number = value % 1_000_000;
            let mut digits = [b'0'; CODE_DIGITS];
            for digit in digits.iter_mut().rev() {
                *digit = b'0' + u8::try_from(number % 10).unwrap_or(0);
                number /= 10;
            }
            return Ok(OtpCode(digits));
        }
        Err(EntropyUnavailable)
    }

    fn draw_fresh_challenge_id(&mut self) -> Result<ChallengeId, EntropyUnavailable> {
        let challenges = &self.challenges;
        draw_fresh_id(&mut self.random, |bytes| {
            challenges.contains_key(&ChallengeId(*bytes))
        })
        .map(ChallengeId)
    }

    fn draw_fresh_session_id(&mut self) -> Result<SessionId, EntropyUnavailable> {
        let sessions = &self.sessions;
        draw_fresh_id(&mut self.random, |bytes| {
            sessions.contains_key(&SessionId(*bytes))
        })
        .map(SessionId)
    }

    /// Rút token phiên 32 byte; token toàn 0 (dấu hiệu nguồn entropy hỏng)
    /// bị loại và rút lại, hết trần rút thì fail-closed. Lỗi entropy giữa
    /// chừng xoá phần byte đã điền dở dang trước khi trả lỗi.
    fn draw_session_token(&mut self) -> Result<[u8; TOKEN_BYTES], EntropyUnavailable> {
        for _ in 0..MAX_DRAWS {
            let mut token_bytes = [0u8; TOKEN_BYTES];
            if let Err(error) = self.random.fill_bytes(&mut token_bytes) {
                token_bytes.fill(0);
                std::hint::black_box(&token_bytes);
                return Err(error);
            }
            if token_bytes != [0u8; TOKEN_BYTES] {
                return Ok(token_bytes);
            }
        }
        Err(EntropyUnavailable)
    }
}

/// Rút ID 128 bit chưa trùng trong store tương ứng và khác toàn 0 (ID toàn
/// 0 là giá trị đoán trước được, dấu hiệu nguồn entropy hỏng — không bao
/// giờ cấp); nguồn hỏng/trùng/toàn 0 mãi thì fail-closed sau [`MAX_DRAWS`]
/// lần.
fn draw_fresh_id<R: RandomSource>(
    random: &mut R,
    already_used: impl Fn(&[u8; ID_BYTES]) -> bool,
) -> Result<[u8; ID_BYTES], EntropyUnavailable> {
    for _ in 0..MAX_DRAWS {
        let mut bytes = [0u8; ID_BYTES];
        random.fill_bytes(&mut bytes)?;
        if bytes != [0u8; ID_BYTES] && !already_used(&bytes) {
            return Ok(bytes);
        }
    }
    Err(EntropyUnavailable)
}

/// Ngữ cảnh gắn thẻ: domain + ID + tài khoản, mỗi phần tiền tố độ dài để
/// không nhập nhằng ranh giới (ví dụ tài khoản `ab`+`c` so với `a`+`bc`).
fn tag_context(domain: &[u8], id: &[u8; ID_BYTES], account_id: &AccountId) -> Vec<u8> {
    tag_context_bytes(domain, id, account_id.as_str().as_bytes())
}

fn tag_context_bytes(domain: &[u8], id: &[u8; ID_BYTES], account: &[u8]) -> Vec<u8> {
    let mut context = Vec::with_capacity(domain.len() + ID_BYTES + account.len() + 24);
    for part in [domain, id.as_slice(), account] {
        context.extend_from_slice(&u64::try_from(part.len()).unwrap_or(u64::MAX).to_le_bytes());
        context.extend_from_slice(part);
    }
    context
}

/// Mã nhập vào phải đúng 6 chữ số ASCII; giữ nguyên số 0 ở đầu.
fn parse_code(submitted: &str) -> Option<[u8; CODE_DIGITS]> {
    let bytes = submitted.as_bytes();
    if bytes.len() != CODE_DIGITS || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut code = [0u8; CODE_DIGITS];
    code.copy_from_slice(bytes);
    Some(code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::collections::VecDeque;

    const NOW: i64 = 1_700_000_000;
    const TOKEN_SENTINEL: &[u8; TOKEN_BYTES] = b"SENTINEL-TOKEN-0123456789abcdef!";

    /// Nguồn ngẫu nhiên kịch bản: trả byte đúng thứ tự đã nạp, hết thì lỗi.
    #[derive(Default)]
    struct ScriptedRandom {
        bytes: VecDeque<u8>,
    }

    impl ScriptedRandom {
        fn push_u32(&mut self, value: u32) {
            self.bytes.extend(value.to_le_bytes());
        }

        fn push_bytes(&mut self, bytes: &[u8]) {
            self.bytes.extend(bytes.iter().copied());
        }

        /// Nạp đủ byte cho một lần tạo challenge: giá trị mã rồi ID challenge.
        fn script_issue(&mut self, code_value: u32, id_byte: u8) {
            self.push_u32(code_value);
            self.push_bytes(&[id_byte; ID_BYTES]);
        }

        /// Nạp đủ byte cho một lần cấp phiên: ID phiên rồi token sentinel.
        fn script_session(&mut self, id_byte: u8) {
            self.script_session_with_token(id_byte, TOKEN_SENTINEL);
        }

        /// Nạp đủ byte cho một lần cấp phiên với token chỉ định.
        fn script_session_with_token(&mut self, id_byte: u8, token: &[u8; TOKEN_BYTES]) {
            self.push_bytes(&[id_byte; ID_BYTES]);
            self.push_bytes(token);
        }
    }

    impl RandomSource for ScriptedRandom {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), EntropyUnavailable> {
            if self.bytes.len() < dest.len() {
                return Err(EntropyUnavailable);
            }
            for slot in dest {
                *slot = self.bytes.pop_front().ok_or(EntropyUnavailable)?;
            }
            Ok(())
        }
    }

    /// Test double xác định cho [`Tagger`]. KHÔNG phải HMAC, không phải mật
    /// mã, tuyệt đối không dùng ngoài test — chỉ để kiểm chứng logic trạng
    /// thái và tính gắn ngữ cảnh của thẻ.
    struct FakeTagger;

    impl Tagger for FakeTagger {
        fn tag(&self, context: &[u8], secret: &[u8]) -> Tag {
            let mut state: u64 = 0xcbf2_9ce4_8422_2325;
            for byte in context.iter().chain([0xff].iter()).chain(secret.iter()) {
                state ^= u64::from(*byte);
                state = state.wrapping_mul(0x0000_0100_0000_01b3);
            }
            let mut out = [0u8; TAG_BYTES];
            for chunk in out.chunks_mut(8) {
                state ^= state >> 33;
                state = state.wrapping_mul(0xff51_afd7_ed55_8ccd);
                state ^= state >> 33;
                chunk.copy_from_slice(&state.to_le_bytes()[..chunk.len()]);
            }
            Tag::from_bytes(out)
        }
    }

    struct FakeClock(Cell<i64>);

    impl Clock for FakeClock {
        fn now_unix_seconds(&self) -> i64 {
            self.0.get()
        }
    }

    type TestService = OtpService<ScriptedRandom, FakeTagger, FakeClock>;

    fn service() -> TestService {
        OtpService::new(
            ScriptedRandom::default(),
            FakeTagger,
            FakeClock(Cell::new(NOW)),
        )
    }

    fn account(value: &str) -> AccountId {
        AccountId::new(value).unwrap()
    }

    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        haystack
            .windows(needle.len())
            .any(|window| window == needle)
    }

    /// Ảnh chụp mọi byte store đang giữ, để kiểm tra sentinel không lọt vào.
    fn store_snapshot(service: &TestService) -> Vec<u8> {
        let mut out = Vec::new();
        for (id, record) in &service.challenges {
            out.extend_from_slice(id.as_bytes());
            out.extend_from_slice(record.account_id.as_str().as_bytes());
            out.extend_from_slice(record.code_tag.as_bytes());
            out.extend_from_slice(&record.expires_at_unix_seconds.to_le_bytes());
            out.push(record.attempts_used);
            out.extend_from_slice(format!("{:?}", record.state).as_bytes());
        }
        for (id, record) in &service.sessions {
            out.extend_from_slice(id.as_bytes());
            out.extend_from_slice(record.account_id.as_str().as_bytes());
            out.extend_from_slice(record.token_tag.as_bytes());
            out.push(u8::from(record.trusted_device));
            out.extend_from_slice(&record.issued_at_unix_seconds.to_le_bytes());
        }
        out
    }

    #[test]
    fn correct_code_issues_untrusted_session_that_authenticates() {
        let mut svc = service();
        svc.random.script_issue(483_920, 0x11);
        let issued = svc.issue_challenge(account("acct-fake-1")).unwrap();
        assert_eq!(issued.code().expose_for_delivery(), "483920");
        assert_eq!(
            issued.expires_at_unix_seconds(),
            NOW + CHALLENGE_TTL_SECONDS
        );

        svc.random.script_session(0x51);
        let session = svc
            .verify_and_issue_session(issued.challenge_id(), "483920")
            .unwrap();
        assert_eq!(session.account_id().clone(), account("acct-fake-1"));
        assert!(!session.trusted_device());
        assert_eq!(session.token().expose_for_delivery(), TOKEN_SENTINEL);

        let info = svc
            .authenticate_session(session.session_id(), TOKEN_SENTINEL)
            .unwrap();
        assert_eq!(info.account_id().clone(), account("acct-fake-1"));
        assert!(!info.trusted_device());
        assert_eq!(info.issued_at_unix_seconds(), NOW);
    }

    #[test]
    fn wrong_code_counts_attempts_and_correct_code_still_works() {
        let mut svc = service();
        svc.random.script_issue(483_920, 0x11);
        let issued = svc.issue_challenge(account("acct-fake-1")).unwrap();

        assert_eq!(
            svc.verify_and_issue_session(issued.challenge_id(), "000000")
                .unwrap_err(),
            VerifyError::InvalidCode {
                attempts_remaining: 4
            }
        );
        assert_eq!(
            svc.verify_and_issue_session(issued.challenge_id(), "111111")
                .unwrap_err(),
            VerifyError::InvalidCode {
                attempts_remaining: 3
            }
        );

        svc.random.script_session(0x51);
        assert!(
            svc.verify_and_issue_session(issued.challenge_id(), "483920")
                .is_ok()
        );
    }

    #[test]
    fn fifth_wrong_attempt_locks_challenge() {
        let mut svc = service();
        svc.random.script_issue(483_920, 0x11);
        let issued = svc.issue_challenge(account("acct-fake-1")).unwrap();

        for remaining in [4, 3, 2, 1] {
            assert_eq!(
                svc.verify_and_issue_session(issued.challenge_id(), "000000")
                    .unwrap_err(),
                VerifyError::InvalidCode {
                    attempts_remaining: remaining
                }
            );
        }
        // Lần sai thứ 5 khoá; mã đúng sau đó cũng bị từ chối.
        assert_eq!(
            svc.verify_and_issue_session(issued.challenge_id(), "000000")
                .unwrap_err(),
            VerifyError::Locked
        );
        assert_eq!(
            svc.verify_and_issue_session(issued.challenge_id(), "483920")
                .unwrap_err(),
            VerifyError::Locked
        );
    }

    #[test]
    fn valid_one_second_before_deadline_and_expired_exactly_at_it() {
        let mut svc = service();
        svc.random.script_issue(111_111, 0x11);
        let early = svc.issue_challenge(account("acct-fake-1")).unwrap();
        svc.random.script_issue(222_222, 0x22);
        let boundary = svc.issue_challenge(account("acct-fake-2")).unwrap();

        svc.clock.0.set(NOW + CHALLENGE_TTL_SECONDS - 1);
        svc.random.script_session(0x51);
        assert!(
            svc.verify_and_issue_session(early.challenge_id(), "111111")
                .is_ok()
        );

        svc.clock.0.set(NOW + CHALLENGE_TTL_SECONDS);
        assert_eq!(
            svc.verify_and_issue_session(boundary.challenge_id(), "222222")
                .unwrap_err(),
            VerifyError::Expired
        );
        svc.clock.0.set(NOW + CHALLENGE_TTL_SECONDS + 1);
        assert_eq!(
            svc.verify_and_issue_session(boundary.challenge_id(), "222222")
                .unwrap_err(),
            VerifyError::Expired
        );
    }

    #[test]
    fn replay_of_consumed_code_is_rejected() {
        let mut svc = service();
        svc.random.script_issue(483_920, 0x11);
        let issued = svc.issue_challenge(account("acct-fake-1")).unwrap();
        svc.random.script_session(0x51);
        assert!(
            svc.verify_and_issue_session(issued.challenge_id(), "483920")
                .is_ok()
        );
        assert_eq!(
            svc.verify_and_issue_session(issued.challenge_id(), "483920")
                .unwrap_err(),
            VerifyError::AlreadyConsumed
        );
        assert_eq!(svc.sessions.len(), 1);
    }

    #[test]
    fn code_from_another_challenge_is_rejected() {
        let mut svc = service();
        svc.random.script_issue(111_111, 0x11);
        let first = svc.issue_challenge(account("acct-fake-1")).unwrap();
        svc.random.script_issue(222_222, 0x22);
        let second = svc.issue_challenge(account("acct-fake-2")).unwrap();

        // Mã của challenge thứ hai không mở được challenge thứ nhất, và tính
        // là một lần thử sai trên challenge thứ nhất.
        assert_eq!(
            svc.verify_and_issue_session(first.challenge_id(), "222222")
                .unwrap_err(),
            VerifyError::InvalidCode {
                attempts_remaining: 4
            }
        );
        svc.random.script_session(0x51);
        assert!(
            svc.verify_and_issue_session(first.challenge_id(), "111111")
                .is_ok()
        );
        svc.random.script_session(0x52);
        assert!(
            svc.verify_and_issue_session(second.challenge_id(), "222222")
                .is_ok()
        );
    }

    #[test]
    fn same_digits_for_different_challenges_have_different_tags() {
        let mut svc = service();
        svc.random.script_issue(483_920, 0x11);
        let first = svc.issue_challenge(account("acct-fake-1")).unwrap();
        svc.random.script_issue(483_920, 0x22);
        let second = svc.issue_challenge(account("acct-fake-2")).unwrap();

        let first_tag = svc.challenges[&first.challenge_id()].code_tag;
        let second_tag = svc.challenges[&second.challenge_id()].code_tag;
        assert_ne!(first_tag.as_bytes(), second_tag.as_bytes());
    }

    #[test]
    fn store_never_contains_plaintext_code_or_token() {
        let mut svc = service();
        svc.random.script_issue(483_920, 0x11);
        let issued = svc.issue_challenge(account("acct-fake-1")).unwrap();
        assert!(!contains(&store_snapshot(&svc), b"483920"));

        svc.random.script_session(0x51);
        let session = svc
            .verify_and_issue_session(issued.challenge_id(), "483920")
            .unwrap();
        let snapshot = store_snapshot(&svc);
        assert!(!contains(&snapshot, b"483920"));
        assert!(!contains(&snapshot, TOKEN_SENTINEL));
        // Debug của bí mật và của bản ghi store cũng không lộ giá trị gốc.
        assert_eq!(format!("{:?}", issued.code()), "OtpCode(<redacted>)");
        assert_eq!(format!("{:?}", session.token()), "SessionToken(<redacted>)");
        let records_debug = format!("{:?} {:?}", svc.challenges, svc.sessions);
        assert!(!records_debug.contains("483920"));
        assert!(!records_debug.contains("SENTINEL"));
    }

    #[test]
    fn new_challenge_supersedes_previous_for_same_account() {
        let mut svc = service();
        svc.random.script_issue(111_111, 0x11);
        let old = svc.issue_challenge(account("acct-fake-1")).unwrap();
        svc.random.script_issue(222_222, 0x22);
        let new = svc.issue_challenge(account("acct-fake-1")).unwrap();

        assert_eq!(
            svc.verify_and_issue_session(old.challenge_id(), "111111")
                .unwrap_err(),
            VerifyError::Superseded
        );
        svc.random.script_session(0x51);
        assert!(
            svc.verify_and_issue_session(new.challenge_id(), "222222")
                .is_ok()
        );
    }

    #[test]
    fn malformed_code_does_not_count_as_attempt() {
        let mut svc = service();
        svc.random.script_issue(483_920, 0x11);
        let issued = svc.issue_challenge(account("acct-fake-1")).unwrap();

        for malformed in ["", "12345", "1234567", "12a456", " 483920"] {
            assert_eq!(
                svc.verify_and_issue_session(issued.challenge_id(), malformed)
                    .unwrap_err(),
                VerifyError::MalformedCode
            );
        }
        assert_eq!(
            svc.verify_and_issue_session(issued.challenge_id(), "000000")
                .unwrap_err(),
            VerifyError::InvalidCode {
                attempts_remaining: 4
            }
        );
    }

    #[test]
    fn unknown_challenge_and_session_are_rejected() {
        let mut svc = service();
        assert_eq!(
            svc.verify_and_issue_session(ChallengeId::from_bytes([0x99; ID_BYTES]), "483920")
                .unwrap_err(),
            VerifyError::ChallengeNotFound
        );
        assert_eq!(
            svc.authenticate_session(SessionId::from_bytes([0x99; ID_BYTES]), TOKEN_SENTINEL)
                .unwrap_err(),
            SessionError::SessionNotFound
        );
    }

    #[test]
    fn wrong_session_token_is_rejected() {
        let mut svc = service();
        svc.random.script_issue(483_920, 0x11);
        let issued = svc.issue_challenge(account("acct-fake-1")).unwrap();
        svc.random.script_session(0x51);
        let session = svc
            .verify_and_issue_session(issued.challenge_id(), "483920")
            .unwrap();

        let mut wrong = *TOKEN_SENTINEL;
        wrong[0] ^= 0x01;
        assert_eq!(
            svc.authenticate_session(session.session_id(), &wrong)
                .unwrap_err(),
            SessionError::InvalidToken
        );
    }

    #[test]
    fn rejection_sampling_skips_biased_values_and_keeps_leading_zeros() {
        let mut svc = service();
        svc.random.push_u32(u32::MAX);
        svc.random.push_u32(CODE_REJECTION_LIMIT);
        svc.random.script_issue(123, 0x11);
        let issued = svc.issue_challenge(account("acct-fake-1")).unwrap();
        assert_eq!(issued.code().expose_for_delivery(), "000123");
    }

    #[test]
    fn entropy_failure_on_issue_fails_closed() {
        let mut svc = service();
        assert_eq!(
            svc.issue_challenge(account("acct-fake-1")).unwrap_err(),
            IssueError::Entropy(EntropyUnavailable)
        );
        assert!(svc.challenges.is_empty());
    }

    #[test]
    fn entropy_failure_on_session_issue_leaves_challenge_active() {
        let mut svc = service();
        svc.random.script_issue(483_920, 0x11);
        let issued = svc.issue_challenge(account("acct-fake-1")).unwrap();

        // Hết byte kịch bản khi sinh phiên: challenge chưa bị tiêu thụ.
        assert_eq!(
            svc.verify_and_issue_session(issued.challenge_id(), "483920")
                .unwrap_err(),
            VerifyError::Entropy(EntropyUnavailable)
        );
        assert!(svc.sessions.is_empty());

        svc.random.script_session(0x51);
        assert!(
            svc.verify_and_issue_session(issued.challenge_id(), "483920")
                .is_ok()
        );
    }

    #[test]
    fn invalid_account_id_is_rejected() {
        assert_eq!(AccountId::new("").unwrap_err(), InvalidAccountId);
        assert_eq!(AccountId::new("a\nb").unwrap_err(), InvalidAccountId);
        assert_eq!(
            AccountId::new("x".repeat(MAX_ACCOUNT_ID_BYTES + 1)).unwrap_err(),
            InvalidAccountId
        );
        assert!(AccountId::new("acct-fake-1").is_ok());
        // Biên độ dài và charset chặt [a-z0-9_-]: chữ hoa/email/khoảng
        // trắng bị từ chối (chi tiết alias ở PoC Security).
        assert!(AccountId::new("x".repeat(MAX_ACCOUNT_ID_BYTES)).is_ok());
        assert_eq!(AccountId::new("ACCT-FAKE-1").unwrap_err(), InvalidAccountId);
        assert_eq!(
            AccountId::new("victim-fake@example.invalid").unwrap_err(),
            InvalidAccountId
        );
    }

    // ---- Tester bổ sung: entropy lỗi từng giai đoạn, trùng ID ----

    #[test]
    fn entropy_failure_drawing_code_keeps_previous_challenge_active() {
        let mut svc = service();
        svc.random.script_issue(111_111, 0x11);
        let old = svc.issue_challenge(account("acct-fake-1")).unwrap();

        // Hết entropy ngay ở bước rút mã: challenge cũ không bị supersede,
        // không record mới.
        assert_eq!(
            svc.issue_challenge(account("acct-fake-1")).unwrap_err(),
            IssueError::Entropy(EntropyUnavailable)
        );
        assert_eq!(svc.challenges.len(), 1);
        assert_eq!(
            svc.challenges[&old.challenge_id()].state,
            ChallengeState::Active
        );

        svc.random.script_session(0x51);
        assert!(
            svc.verify_and_issue_session(old.challenge_id(), "111111")
                .is_ok()
        );
    }

    #[test]
    fn entropy_failure_drawing_challenge_id_keeps_previous_challenge_active() {
        let mut svc = service();
        svc.random.script_issue(111_111, 0x11);
        let old = svc.issue_challenge(account("acct-fake-1")).unwrap();

        // Chỉ đủ entropy rút mã, thiếu ở bước rút ID challenge: không tạo
        // record mới và challenge cũ chưa bị supersede.
        svc.random.push_u32(222_222);
        assert_eq!(
            svc.issue_challenge(account("acct-fake-1")).unwrap_err(),
            IssueError::Entropy(EntropyUnavailable)
        );
        assert_eq!(svc.challenges.len(), 1);
        assert_eq!(
            svc.challenges[&old.challenge_id()].state,
            ChallengeState::Active
        );
        assert_eq!(svc.challenges[&old.challenge_id()].attempts_used, 0);

        // Thử lại thành công thì mới supersede challenge cũ.
        svc.random.script_issue(222_222, 0x22);
        let new = svc.issue_challenge(account("acct-fake-1")).unwrap();
        assert_eq!(
            svc.verify_and_issue_session(old.challenge_id(), "111111")
                .unwrap_err(),
            VerifyError::Superseded
        );
        svc.random.script_session(0x51);
        assert!(
            svc.verify_and_issue_session(new.challenge_id(), "222222")
                .is_ok()
        );
    }

    #[test]
    fn entropy_failure_drawing_token_after_session_id_leaves_challenge_active() {
        let mut svc = service();
        svc.random.script_issue(483_920, 0x11);
        let issued = svc.issue_challenge(account("acct-fake-1")).unwrap();

        // Đủ entropy cho ID phiên nhưng hết ở bước rút token.
        svc.random.push_bytes(&[0x51; ID_BYTES]);
        assert_eq!(
            svc.verify_and_issue_session(issued.challenge_id(), "483920")
                .unwrap_err(),
            VerifyError::Entropy(EntropyUnavailable)
        );
        assert!(svc.sessions.is_empty());
        assert_eq!(
            svc.challenges[&issued.challenge_id()].state,
            ChallengeState::Active
        );
        assert_eq!(svc.challenges[&issued.challenge_id()].attempts_used, 0);

        // Mã đúng vẫn dùng lại được; chỉ một phiên được cấp.
        svc.random.script_session(0x52);
        let session = svc
            .verify_and_issue_session(issued.challenge_id(), "483920")
            .unwrap();
        assert_eq!(session.session_id().as_bytes(), &[0x52; ID_BYTES]);
        assert_eq!(svc.sessions.len(), 1);
        assert_eq!(
            svc.challenges[&issued.challenge_id()].state,
            ChallengeState::Consumed
        );
    }

    #[test]
    fn rejection_sampling_exhaustion_fails_closed_after_max_draws() {
        let mut svc = service();
        for _ in 0..MAX_DRAWS {
            svc.random.push_u32(CODE_REJECTION_LIMIT);
        }
        // Giá trị hợp lệ nằm sau trần rút: không được chạm tới.
        svc.random.script_issue(483_920, 0x11);
        assert_eq!(
            svc.issue_challenge(account("acct-fake-1")).unwrap_err(),
            IssueError::Entropy(EntropyUnavailable)
        );
        assert!(svc.challenges.is_empty());
        assert_eq!(svc.random.bytes.len(), 4 + ID_BYTES);

        // Phần entropy còn lại vẫn dùng được cho lần tạo sau.
        let issued = svc.issue_challenge(account("acct-fake-1")).unwrap();
        assert_eq!(issued.code().expose_for_delivery(), "483920");
    }

    #[test]
    fn rejection_sampling_accepts_after_max_draws_minus_one_rejections() {
        let mut svc = service();
        for _ in 0..MAX_DRAWS - 1 {
            svc.random.push_u32(u32::MAX);
        }
        svc.random.script_issue(483_920, 0x11);
        let issued = svc.issue_challenge(account("acct-fake-1")).unwrap();
        assert_eq!(issued.code().expose_for_delivery(), "483920");
    }

    #[test]
    fn duplicate_challenge_id_is_redrawn_until_fresh() {
        let mut svc = service();
        svc.random.script_issue(111_111, 0x11);
        let first = svc.issue_challenge(account("acct-fake-1")).unwrap();

        svc.random.push_u32(222_222);
        svc.random.push_bytes(&[0x11; ID_BYTES]); // trùng ID đã có
        svc.random.push_bytes(&[0x22; ID_BYTES]); // rút lại được ID mới
        let second = svc.issue_challenge(account("acct-fake-2")).unwrap();
        assert_eq!(second.challenge_id().as_bytes(), &[0x22; ID_BYTES]);
        assert_eq!(svc.challenges.len(), 2);
        // Challenge đầu (khác tài khoản) không bị ghi đè hay supersede.
        assert_eq!(
            svc.challenges[&first.challenge_id()].state,
            ChallengeState::Active
        );
        svc.random.script_session(0x51);
        assert!(
            svc.verify_and_issue_session(first.challenge_id(), "111111")
                .is_ok()
        );
    }

    #[test]
    fn duplicate_challenge_id_forever_fails_closed_and_keeps_old_active() {
        let mut svc = service();
        svc.random.script_issue(111_111, 0x11);
        let first = svc.issue_challenge(account("acct-fake-1")).unwrap();

        svc.random.push_u32(222_222);
        for _ in 0..MAX_DRAWS {
            svc.random.push_bytes(&[0x11; ID_BYTES]);
        }
        assert_eq!(
            svc.issue_challenge(account("acct-fake-2")).unwrap_err(),
            IssueError::Entropy(EntropyUnavailable)
        );
        assert_eq!(svc.challenges.len(), 1);
        assert_eq!(
            svc.challenges[&first.challenge_id()].state,
            ChallengeState::Active
        );

        svc.random.script_session(0x51);
        assert!(
            svc.verify_and_issue_session(first.challenge_id(), "111111")
                .is_ok()
        );
    }

    #[test]
    fn duplicate_session_id_is_redrawn_until_fresh() {
        let mut svc = service();
        svc.random.script_issue(111_111, 0x11);
        let first = svc.issue_challenge(account("acct-fake-1")).unwrap();
        svc.random.script_session(0x51);
        assert!(
            svc.verify_and_issue_session(first.challenge_id(), "111111")
                .is_ok()
        );

        svc.random.script_issue(222_222, 0x22);
        let second = svc.issue_challenge(account("acct-fake-2")).unwrap();
        svc.random.push_bytes(&[0x51; ID_BYTES]); // trùng ID phiên đã có
        svc.random.script_session(0x52); // rút lại ID mới rồi token
        let session = svc
            .verify_and_issue_session(second.challenge_id(), "222222")
            .unwrap();
        assert_eq!(session.session_id().as_bytes(), &[0x52; ID_BYTES]);
        assert_eq!(svc.sessions.len(), 2);
        assert!(
            svc.authenticate_session(session.session_id(), TOKEN_SENTINEL)
                .is_ok()
        );
    }

    #[test]
    fn duplicate_session_id_forever_fails_closed_and_challenge_stays_active() {
        let mut svc = service();
        svc.random.script_issue(111_111, 0x11);
        let first = svc.issue_challenge(account("acct-fake-1")).unwrap();
        svc.random.script_session(0x51);
        assert!(
            svc.verify_and_issue_session(first.challenge_id(), "111111")
                .is_ok()
        );

        svc.random.script_issue(222_222, 0x22);
        let second = svc.issue_challenge(account("acct-fake-2")).unwrap();
        for _ in 0..MAX_DRAWS {
            svc.random.push_bytes(&[0x51; ID_BYTES]);
        }
        assert_eq!(
            svc.verify_and_issue_session(second.challenge_id(), "222222")
                .unwrap_err(),
            VerifyError::Entropy(EntropyUnavailable)
        );
        // Phiên cũ không bị ghi đè, challenge chưa bị tiêu thụ.
        assert_eq!(svc.sessions.len(), 1);
        assert_eq!(
            svc.challenges[&second.challenge_id()].state,
            ChallengeState::Active
        );
        assert_eq!(svc.challenges[&second.challenge_id()].attempts_used, 0);

        svc.random.script_session(0x52);
        assert!(
            svc.verify_and_issue_session(second.challenge_id(), "222222")
                .is_ok()
        );
        assert_eq!(svc.sessions.len(), 2);
    }

    // ---- Tester bổ sung: biên sinh mã, tách bạch ngữ cảnh ----

    #[test]
    fn code_zero_is_zero_padded_and_verifies() {
        let mut svc = service();
        svc.random.script_issue(0, 0x11);
        let issued = svc.issue_challenge(account("acct-fake-1")).unwrap();
        assert_eq!(issued.code().expose_for_delivery(), "000000");

        assert_eq!(
            svc.verify_and_issue_session(issued.challenge_id(), "000001")
                .unwrap_err(),
            VerifyError::InvalidCode {
                attempts_remaining: 4
            }
        );
        svc.random.script_session(0x51);
        assert!(
            svc.verify_and_issue_session(issued.challenge_id(), "000000")
                .is_ok()
        );
    }

    #[test]
    fn code_max_999999_verifies() {
        let mut svc = service();
        svc.random.script_issue(999_999, 0x11);
        let issued = svc.issue_challenge(account("acct-fake-1")).unwrap();
        assert_eq!(issued.code().expose_for_delivery(), "999999");

        svc.random.script_session(0x51);
        assert!(
            svc.verify_and_issue_session(issued.challenge_id(), "999999")
                .is_ok()
        );
    }

    #[test]
    fn code_just_below_rejection_limit_is_accepted() {
        let mut svc = service();
        // CODE_REJECTION_LIMIT - 1 là giá trị lớn nhất còn được chấp nhận;
        // modulo 10^6 cho 999999. Nếu bị loại nhầm, byte ID sẽ bị ăn làm
        // lần rút mã tiếp theo và mã/ID đều lệch.
        svc.random.push_u32(CODE_REJECTION_LIMIT - 1);
        svc.random.push_bytes(&[0x11; ID_BYTES]);
        let issued = svc.issue_challenge(account("acct-fake-1")).unwrap();
        assert_eq!(issued.code().expose_for_delivery(), "999999");
        assert_eq!(issued.challenge_id().as_bytes(), &[0x11; ID_BYTES]);
        assert!(svc.random.bytes.is_empty());

        svc.random.script_session(0x51);
        assert!(
            svc.verify_and_issue_session(issued.challenge_id(), "999999")
                .is_ok()
        );
    }

    #[test]
    fn correct_code_on_fifth_attempt_after_four_wrong_succeeds() {
        let mut svc = service();
        svc.random.script_issue(483_920, 0x11);
        let issued = svc.issue_challenge(account("acct-fake-1")).unwrap();

        for remaining in [4, 3, 2, 1] {
            assert_eq!(
                svc.verify_and_issue_session(issued.challenge_id(), "000000")
                    .unwrap_err(),
                VerifyError::InvalidCode {
                    attempts_remaining: remaining
                }
            );
        }
        // Lần thử thứ 5 đúng mã: không bị khoá.
        svc.random.script_session(0x51);
        assert!(
            svc.verify_and_issue_session(issued.challenge_id(), "483920")
                .is_ok()
        );
        assert_eq!(svc.sessions.len(), 1);
        assert_eq!(
            svc.challenges[&issued.challenge_id()].state,
            ChallengeState::Consumed
        );
    }

    #[test]
    fn same_code_same_account_different_challenges_have_different_tags() {
        let mut svc = service();
        svc.random.script_issue(483_920, 0x11);
        let old = svc.issue_challenge(account("acct-fake-1")).unwrap();
        svc.random.script_issue(483_920, 0x22);
        let new = svc.issue_challenge(account("acct-fake-1")).unwrap();

        // Cùng mã, cùng tài khoản, khác challenge: thẻ vẫn khác nhau vì
        // ngữ cảnh gắn ID challenge; challenge cũ bị supersede.
        assert_ne!(
            svc.challenges[&old.challenge_id()].code_tag.as_bytes(),
            svc.challenges[&new.challenge_id()].code_tag.as_bytes()
        );
        assert_eq!(
            svc.verify_and_issue_session(old.challenge_id(), "483920")
                .unwrap_err(),
            VerifyError::Superseded
        );
        svc.random.script_session(0x51);
        assert!(
            svc.verify_and_issue_session(new.challenge_id(), "483920")
                .is_ok()
        );
    }

    #[test]
    fn same_code_different_accounts_both_verify_independently() {
        let mut svc = service();
        svc.random.script_issue(483_920, 0x11);
        let first = svc.issue_challenge(account("acct-fake-1")).unwrap();
        svc.random.script_issue(483_920, 0x22);
        let second = svc.issue_challenge(account("acct-fake-2")).unwrap();

        assert_ne!(
            svc.challenges[&first.challenge_id()].code_tag.as_bytes(),
            svc.challenges[&second.challenge_id()].code_tag.as_bytes()
        );
        svc.random.script_session(0x51);
        let session_first = svc
            .verify_and_issue_session(first.challenge_id(), "483920")
            .unwrap();
        assert_eq!(session_first.account_id().clone(), account("acct-fake-1"));
        svc.random.script_session(0x52);
        let session_second = svc
            .verify_and_issue_session(second.challenge_id(), "483920")
            .unwrap();
        assert_eq!(session_second.account_id().clone(), account("acct-fake-2"));
        assert_eq!(svc.sessions.len(), 2);
    }

    #[test]
    fn session_token_from_other_session_is_rejected_and_correct_still_works() {
        let token_a = [0xa1; TOKEN_BYTES];
        let token_b = [0xb2; TOKEN_BYTES];
        let mut svc = service();
        svc.random.script_issue(111_111, 0x11);
        let first = svc.issue_challenge(account("acct-fake-1")).unwrap();
        svc.random.script_issue(222_222, 0x22);
        let second = svc.issue_challenge(account("acct-fake-2")).unwrap();
        svc.random.script_session_with_token(0x51, &token_a);
        let session_a = svc
            .verify_and_issue_session(first.challenge_id(), "111111")
            .unwrap();
        svc.random.script_session_with_token(0x52, &token_b);
        let session_b = svc
            .verify_and_issue_session(second.challenge_id(), "222222")
            .unwrap();

        // Token của phiên này trình cho phiên kia đều bị từ chối.
        assert_eq!(
            svc.authenticate_session(session_a.session_id(), &token_b)
                .unwrap_err(),
            SessionError::InvalidToken
        );
        assert_eq!(
            svc.authenticate_session(session_b.session_id(), &token_a)
                .unwrap_err(),
            SessionError::InvalidToken
        );
        // Token sai không khoá phiên: token đúng sau đó vẫn vào được.
        let mut wrong = token_a;
        wrong[0] ^= 0x01;
        assert_eq!(
            svc.authenticate_session(session_a.session_id(), &wrong)
                .unwrap_err(),
            SessionError::InvalidToken
        );
        let info_a = svc
            .authenticate_session(session_a.session_id(), &token_a)
            .unwrap();
        assert_eq!(info_a.account_id().clone(), account("acct-fake-1"));
        let info_b = svc
            .authenticate_session(session_b.session_id(), &token_b)
            .unwrap();
        assert_eq!(info_b.account_id().clone(), account("acct-fake-2"));
    }

    // ---- Tester bổ sung: supersede ----

    #[test]
    fn supersede_does_not_touch_other_account() {
        let mut svc = service();
        svc.random.script_issue(111_111, 0x11);
        let old_a = svc.issue_challenge(account("acct-fake-1")).unwrap();
        svc.random.script_issue(222_222, 0x22);
        let challenge_b = svc.issue_challenge(account("acct-fake-2")).unwrap();
        svc.random.script_issue(333_333, 0x33);
        let new_a = svc.issue_challenge(account("acct-fake-1")).unwrap();

        assert_eq!(
            svc.challenges[&challenge_b.challenge_id()].state,
            ChallengeState::Active
        );
        assert_eq!(
            svc.verify_and_issue_session(old_a.challenge_id(), "111111")
                .unwrap_err(),
            VerifyError::Superseded
        );
        svc.random.script_session(0x51);
        assert!(
            svc.verify_and_issue_session(challenge_b.challenge_id(), "222222")
                .is_ok()
        );
        svc.random.script_session(0x52);
        assert!(
            svc.verify_and_issue_session(new_a.challenge_id(), "333333")
                .is_ok()
        );
    }

    #[test]
    fn supersede_after_locked_preserves_locked_state() {
        let mut svc = service();
        svc.random.script_issue(111_111, 0x11);
        let locked = svc.issue_challenge(account("acct-fake-1")).unwrap();
        for _ in 0..MAX_ATTEMPTS {
            let _ = svc.verify_and_issue_session(locked.challenge_id(), "000000");
        }
        assert_eq!(
            svc.challenges[&locked.challenge_id()].state,
            ChallengeState::Locked
        );

        svc.random.script_issue(222_222, 0x22);
        let new = svc.issue_challenge(account("acct-fake-1")).unwrap();
        // Challenge đã khoá giữ nguyên trạng thái Locked, không thành
        // Superseded; challenge mới dùng bình thường.
        assert_eq!(
            svc.verify_and_issue_session(locked.challenge_id(), "111111")
                .unwrap_err(),
            VerifyError::Locked
        );
        svc.random.script_session(0x51);
        assert!(
            svc.verify_and_issue_session(new.challenge_id(), "222222")
                .is_ok()
        );
    }

    #[test]
    fn supersede_after_consumed_preserves_consumed_state() {
        let mut svc = service();
        svc.random.script_issue(111_111, 0x11);
        let consumed = svc.issue_challenge(account("acct-fake-1")).unwrap();
        svc.random.script_session(0x51);
        assert!(
            svc.verify_and_issue_session(consumed.challenge_id(), "111111")
                .is_ok()
        );

        svc.random.script_issue(222_222, 0x22);
        let new = svc.issue_challenge(account("acct-fake-1")).unwrap();
        assert_eq!(
            svc.verify_and_issue_session(consumed.challenge_id(), "111111")
                .unwrap_err(),
            VerifyError::AlreadyConsumed
        );
        svc.random.script_session(0x52);
        assert!(
            svc.verify_and_issue_session(new.challenge_id(), "222222")
                .is_ok()
        );
        assert_eq!(svc.sessions.len(), 2);
    }

    #[test]
    fn supersede_after_expiry_replaces_expired_active_challenge() {
        let mut svc = service();
        svc.random.script_issue(111_111, 0x11);
        let expired = svc.issue_challenge(account("acct-fake-1")).unwrap();

        svc.clock.0.set(NOW + CHALLENGE_TTL_SECONDS);
        assert_eq!(
            svc.verify_and_issue_session(expired.challenge_id(), "111111")
                .unwrap_err(),
            VerifyError::Expired
        );

        // Tạo challenge mới sau khi challenge cũ hết hạn: bản ghi cũ (vẫn
        // Active về trạng thái) bị supersede nên lỗi trả về là Superseded,
        // challenge mới có hạn riêng và dùng được ngay.
        svc.random.script_issue(222_222, 0x22);
        let new = svc.issue_challenge(account("acct-fake-1")).unwrap();
        assert_eq!(
            new.expires_at_unix_seconds(),
            NOW + 2 * CHALLENGE_TTL_SECONDS
        );
        assert_eq!(
            svc.verify_and_issue_session(expired.challenge_id(), "111111")
                .unwrap_err(),
            VerifyError::Superseded
        );
        svc.random.script_session(0x51);
        assert!(
            svc.verify_and_issue_session(new.challenge_id(), "222222")
                .is_ok()
        );
    }

    #[test]
    fn old_code_after_supersede_does_not_count_attempt_on_new_challenge() {
        let mut svc = service();
        svc.random.script_issue(111_111, 0x11);
        let old = svc.issue_challenge(account("acct-fake-1")).unwrap();
        svc.random.script_issue(222_222, 0x22);
        let new = svc.issue_challenge(account("acct-fake-1")).unwrap();

        // Trình mã cũ đúng vào challenge cũ: Superseded, và không tính
        // lần thử nào lên challenge mới.
        assert_eq!(
            svc.verify_and_issue_session(old.challenge_id(), "111111")
                .unwrap_err(),
            VerifyError::Superseded
        );
        assert_eq!(svc.challenges[&new.challenge_id()].attempts_used, 0);

        // Lần sai đầu tiên trên challenge mới còn 4 lần (không phải 3).
        assert_eq!(
            svc.verify_and_issue_session(new.challenge_id(), "111111")
                .unwrap_err(),
            VerifyError::InvalidCode {
                attempts_remaining: 4
            }
        );
        svc.random.script_session(0x51);
        assert!(
            svc.verify_and_issue_session(new.challenge_id(), "222222")
                .is_ok()
        );
    }

    // ---- Tester bổ sung: đồng hồ tràn, hết hạn, malformed ----

    #[test]
    fn clock_overflow_issue_fails_and_store_and_entropy_unchanged() {
        let mut svc = service();
        svc.random.script_issue(111_111, 0x11);
        let active = svc.issue_challenge(account("acct-fake-1")).unwrap();
        svc.random.script_issue(222_222, 0x22);
        let consumed = svc.issue_challenge(account("acct-fake-2")).unwrap();
        svc.random.script_session(0x51);
        assert!(
            svc.verify_and_issue_session(consumed.challenge_id(), "222222")
                .is_ok()
        );

        // Nạp sẵn entropy: lỗi đồng hồ phải xảy ra trước khi rút entropy
        // hay đụng vào store.
        svc.random.script_issue(333_333, 0x33);
        svc.clock.0.set(i64::MAX);
        assert_eq!(
            svc.issue_challenge(account("acct-fake-3")).unwrap_err(),
            IssueError::ClockOutOfRange
        );
        assert_eq!(svc.challenges.len(), 2);
        assert_eq!(svc.sessions.len(), 1);
        assert_eq!(svc.random.bytes.len(), 4 + ID_BYTES);
        assert_eq!(
            svc.challenges[&active.challenge_id()].state,
            ChallengeState::Active
        );
        assert_eq!(svc.challenges[&active.challenge_id()].attempts_used, 0);
        assert_eq!(
            svc.challenges[&consumed.challenge_id()].state,
            ChallengeState::Consumed
        );
    }

    #[test]
    fn clock_at_exact_overflow_boundary() {
        let mut svc = service();
        // Mốc cuối còn cộng được TTL: hết hạn đúng i64::MAX.
        svc.clock.0.set(i64::MAX - CHALLENGE_TTL_SECONDS);
        svc.random.script_issue(111_111, 0x11);
        let issued = svc.issue_challenge(account("acct-fake-1")).unwrap();
        assert_eq!(issued.expires_at_unix_seconds(), i64::MAX);

        // Hơn một giây là tràn: fail-closed, không tạo thêm record.
        svc.clock.0.set(i64::MAX - CHALLENGE_TTL_SECONDS + 1);
        svc.random.script_issue(222_222, 0x22);
        assert_eq!(
            svc.issue_challenge(account("acct-fake-2")).unwrap_err(),
            IssueError::ClockOutOfRange
        );
        assert_eq!(svc.challenges.len(), 1);
        assert_eq!(svc.random.bytes.len(), 4 + ID_BYTES);

        // Challenge ở biên vẫn xác thực được trước mốc hết hạn i64::MAX.
        svc.random.bytes.clear();
        svc.random.script_session(0x51);
        assert!(
            svc.verify_and_issue_session(issued.challenge_id(), "111111")
                .is_ok()
        );
    }

    #[test]
    fn wrong_code_exactly_at_expiry_is_expired_without_counting_attempt() {
        let mut svc = service();
        svc.random.script_issue(483_920, 0x11);
        let issued = svc.issue_challenge(account("acct-fake-1")).unwrap();

        svc.clock.0.set(NOW + CHALLENGE_TTL_SECONDS);
        assert_eq!(
            svc.verify_and_issue_session(issued.challenge_id(), "000000")
                .unwrap_err(),
            VerifyError::Expired
        );
        assert_eq!(svc.challenges[&issued.challenge_id()].attempts_used, 0);
        assert_eq!(
            svc.challenges[&issued.challenge_id()].state,
            ChallengeState::Active
        );
        assert!(svc.sessions.is_empty());
    }

    #[test]
    fn malformed_code_on_terminal_or_expired_challenge_reports_state_first() {
        let mut svc = service();
        // Challenge bị khoá.
        svc.random.script_issue(111_111, 0x11);
        let locked = svc.issue_challenge(account("acct-fake-1")).unwrap();
        for _ in 0..MAX_ATTEMPTS {
            let _ = svc.verify_and_issue_session(locked.challenge_id(), "000000");
        }
        // Challenge đã tiêu thụ.
        svc.random.script_issue(222_222, 0x22);
        let consumed = svc.issue_challenge(account("acct-fake-2")).unwrap();
        svc.random.script_session(0x51);
        assert!(
            svc.verify_and_issue_session(consumed.challenge_id(), "222222")
                .is_ok()
        );
        // Challenge bị supersede.
        svc.random.script_issue(333_333, 0x33);
        let superseded = svc.issue_challenge(account("acct-fake-3")).unwrap();
        svc.random.script_issue(444_444, 0x44);
        let _replacement = svc.issue_challenge(account("acct-fake-3")).unwrap();
        // Challenge còn active nhưng sẽ hết hạn.
        svc.random.script_issue(555_555, 0x55);
        let expired = svc.issue_challenge(account("acct-fake-4")).unwrap();

        svc.clock.0.set(NOW + CHALLENGE_TTL_SECONDS);
        // Trạng thái/hết hạn được báo trước lỗi định dạng, và mã malformed
        // không làm tăng bộ đếm ở bất kỳ challenge nào.
        assert_eq!(
            svc.verify_and_issue_session(locked.challenge_id(), "12x456")
                .unwrap_err(),
            VerifyError::Locked
        );
        assert_eq!(
            svc.verify_and_issue_session(consumed.challenge_id(), "12x456")
                .unwrap_err(),
            VerifyError::AlreadyConsumed
        );
        assert_eq!(
            svc.verify_and_issue_session(superseded.challenge_id(), "12x456")
                .unwrap_err(),
            VerifyError::Superseded
        );
        assert_eq!(
            svc.verify_and_issue_session(expired.challenge_id(), "12x456")
                .unwrap_err(),
            VerifyError::Expired
        );
        assert_eq!(svc.challenges[&locked.challenge_id()].attempts_used, 5);
        assert_eq!(svc.challenges[&consumed.challenge_id()].attempts_used, 0);
        assert_eq!(svc.challenges[&superseded.challenge_id()].attempts_used, 0);
        assert_eq!(svc.challenges[&expired.challenge_id()].attempts_used, 0);
    }

    #[test]
    fn unicode_and_signed_and_newline_codes_are_malformed_without_counting() {
        let mut svc = service();
        svc.random.script_issue(483_920, 0x11);
        let issued = svc.issue_challenge(account("acct-fake-1")).unwrap();

        // Chỉ 6 chữ số ASCII mới hợp lệ: dấu +/-, xuống dòng, khoảng trắng
        // giữa mã, chữ số toàn chiều rộng và chữ số Ả Rập đều malformed.
        for malformed in [
            "+48392",
            "-48392",
            "48392\n",
            "483920\n",
            "483 20",
            "４８３９２０",
            "٤٨٣٩٢٠",
        ] {
            assert_eq!(
                svc.verify_and_issue_session(issued.challenge_id(), malformed)
                    .unwrap_err(),
                VerifyError::MalformedCode,
                "input {malformed:?} must be malformed"
            );
        }
        assert_eq!(svc.challenges[&issued.challenge_id()].attempts_used, 0);
        assert_eq!(
            svc.verify_and_issue_session(issued.challenge_id(), "000000")
                .unwrap_err(),
            VerifyError::InvalidCode {
                attempts_remaining: 4
            }
        );
        svc.random.script_session(0x51);
        assert!(
            svc.verify_and_issue_session(issued.challenge_id(), "483920")
                .is_ok()
        );
    }

    // ---- Tester bổ sung: Debug/Display không lộ bí mật ----

    #[test]
    fn debug_of_issued_challenge_and_session_redacts_secrets() {
        let mut svc = service();
        svc.random.script_issue(483_920, 0x11);
        let issued = svc.issue_challenge(account("acct-fake-1")).unwrap();

        let challenge_debug = format!("{issued:?}");
        assert!(challenge_debug.contains("OtpCode(<redacted>)"));
        // AccountId cũng che trong Debug, không lọt vào log.
        assert!(challenge_debug.contains("AccountId(<redacted>)"));
        assert!(!challenge_debug.contains("acct-fake-1"));
        assert!(!challenge_debug.contains("483920"));

        svc.random.script_session(0x51);
        let session = svc
            .verify_and_issue_session(issued.challenge_id(), "483920")
            .unwrap();
        let session_debug = format!("{session:?}");
        assert!(session_debug.contains("SessionToken(<redacted>)"));
        assert!(session_debug.contains("trusted_device: false"));
        assert!(!session_debug.contains("SENTINEL"));
        assert!(!session_debug.contains("483920"));
    }

    #[test]
    fn error_display_and_debug_never_contain_code_or_token() {
        let mut rendered = Vec::new();
        for error in [
            IssueError::Entropy(EntropyUnavailable),
            IssueError::ClockOutOfRange,
        ] {
            rendered.push(format!("{error} {error:?}"));
        }
        for error in [
            VerifyError::ChallengeNotFound,
            VerifyError::MalformedCode,
            VerifyError::InvalidCode {
                attempts_remaining: 4,
            },
            VerifyError::Locked,
            VerifyError::Expired,
            VerifyError::AlreadyConsumed,
            VerifyError::Superseded,
            VerifyError::Entropy(EntropyUnavailable),
        ] {
            rendered.push(format!("{error} {error:?}"));
        }
        for error in [SessionError::SessionNotFound, SessionError::InvalidToken] {
            rendered.push(format!("{error} {error:?}"));
        }

        assert_eq!(rendered.len(), 12);
        for text in &rendered {
            assert!(!text.is_empty());
            assert!(!text.contains("483920"), "error leaks code: {text}");
            assert!(!text.contains("SENTINEL"), "error leaks token: {text}");
        }
    }

    // ---- Tester bổ sung: chuỗi thao tác giả ngẫu nhiên xác định ----

    /// Chuỗi thao tác xác định (xorshift tự cài trong test, không thêm
    /// dependency) trộn tạo challenge / nhập đúng / nhập sai / malformed /
    /// xác thực phiên trên 3 tài khoản, đồng hồ tiến dần qua mốc hết hạn.
    /// Sau mỗi thao tác kiểm tra bất biến: tối đa 1 challenge active mỗi
    /// tài khoản, attempts <= MAX_ATTEMPTS, challenge consumed không cấp
    /// phiên lần hai, số phiên đúng bằng số lần nhập đúng thành công và
    /// phiên chỉ sinh khi mã nhập khớp mã đã cấp cho đúng challenge đó.
    #[test]
    fn deterministic_operation_sequence_preserves_invariants() {
        fn xorshift(state: &mut u64) -> u64 {
            *state ^= *state << 13;
            *state ^= *state >> 7;
            *state ^= *state << 17;
            *state
        }

        let mut svc = service();
        // Nạp sẵn entropy xác định dư dả để chuỗi không chết vì hết byte
        // kịch bản; phần còn lại ở cuối chứng minh điều đó.
        let mut entropy_state: u64 = 0x853c_49e6_748f_ea9b;
        for _ in 0..32_768 {
            let value = xorshift(&mut entropy_state);
            svc.random.bytes.extend(value.to_le_bytes());
        }

        let accounts = ["acct-fake-1", "acct-fake-2", "acct-fake-3"];
        let mut issued: Vec<(ChallengeId, &'static str, String)> = Vec::new();
        let mut sessions_issued: Vec<(SessionId, &'static str, [u8; TOKEN_BYTES])> = Vec::new();
        let mut successes_per_challenge: HashMap<ChallengeId, usize> = HashMap::new();
        let (mut issues, mut successes, mut verify_errors) = (0usize, 0usize, 0usize);
        let (mut wrong_submissions, mut malformed_submissions, mut auth_checks) =
            (0usize, 0usize, 0usize);

        let mut rng: u64 = 0x9e37_79b9_7f4a_7c15;
        for step in 0..800usize {
            let roll = xorshift(&mut rng);
            let op = (roll >> 32) % 10;
            let pick = (roll >> 16) as usize;
            let mut verify_target: Option<((ChallengeId, &'static str, String), String)> = None;

            match op {
                // Tạo challenge cho một tài khoản (supersede bản active cũ).
                0..=2 => {
                    let acct = accounts[pick % accounts.len()];
                    let challenge = svc.issue_challenge(account(acct)).unwrap();
                    issued.push((
                        challenge.challenge_id(),
                        acct,
                        challenge.code().expose_for_delivery().to_owned(),
                    ));
                    issues += 1;
                }
                // Nhập đúng mã của challenge mới nhất.
                3..=5 => {
                    if let Some(latest) = issued.last().cloned() {
                        let code = latest.2.clone();
                        verify_target = Some((latest, code));
                    }
                }
                // Nhập sai mã của một challenge bất kỳ đã cấp.
                6 => {
                    if !issued.is_empty() {
                        let target = issued[pick % issued.len()].clone();
                        let mut wrong = target.2.clone().into_bytes();
                        wrong[0] = b'0' + (wrong[0] - b'0' + 1) % 10;
                        verify_target = Some((target, String::from_utf8(wrong).unwrap()));
                        wrong_submissions += 1;
                    }
                }
                // Nhập đúng mã của một challenge bất kỳ (thường đã
                // supersede/consumed/hết hạn).
                7 => {
                    if !issued.is_empty() {
                        let target = issued[pick % issued.len()].clone();
                        let code = target.2.clone();
                        verify_target = Some((target, code));
                    }
                }
                // Mã malformed không bao giờ cấp phiên.
                8 => {
                    if !issued.is_empty() {
                        let target = issued[pick % issued.len()].clone();
                        let sessions_before = svc.sessions.len();
                        assert!(
                            svc.verify_and_issue_session(target.0, "12x456").is_err(),
                            "malformed code must never issue a session"
                        );
                        assert_eq!(svc.sessions.len(), sessions_before);
                        malformed_submissions += 1;
                    }
                }
                // Xác thực phiên bằng token đúng hoặc token bị lật một bit.
                _ => {
                    if sessions_issued.is_empty() {
                        svc.clock.0.set(svc.clock.0.get() + 1);
                    } else {
                        let (session_id, acct, token) =
                            sessions_issued[pick % sessions_issued.len()];
                        let use_correct = roll & 1 == 0;
                        let mut presented = token;
                        if !use_correct {
                            presented[0] ^= 0x01;
                        }
                        match svc.authenticate_session(session_id, &presented) {
                            Ok(info) => {
                                assert!(use_correct, "wrong token authenticated");
                                assert_eq!(info.session_id(), session_id);
                                assert_eq!(info.account_id().as_str(), acct);
                                assert!(!info.trusted_device());
                            }
                            Err(error) => {
                                assert!(!use_correct, "correct token rejected: {error}");
                                assert_eq!(error, SessionError::InvalidToken);
                            }
                        }
                        auth_checks += 1;
                    }
                }
            }

            if let Some(((challenge_id, acct, code), submitted)) = verify_target {
                let sessions_before = svc.sessions.len();
                match svc.verify_and_issue_session(challenge_id, &submitted) {
                    Ok(session) => {
                        // Phiên chỉ sinh sau mã đúng của đúng challenge/tài khoản.
                        assert_eq!(submitted, code);
                        assert_eq!(session.account_id().as_str(), acct);
                        assert!(!session.trusted_device());
                        let count = successes_per_challenge.entry(challenge_id).or_insert(0);
                        *count += 1;
                        assert_eq!(*count, 1, "consumed challenge issued a second session");
                        assert_eq!(
                            svc.challenges[&challenge_id].state,
                            ChallengeState::Consumed
                        );
                        assert_eq!(svc.sessions.len(), sessions_before + 1);
                        sessions_issued.push((
                            session.session_id(),
                            acct,
                            *session.token().expose_for_delivery(),
                        ));
                        successes += 1;
                    }
                    Err(error) => {
                        assert_ne!(error, VerifyError::Entropy(EntropyUnavailable));
                        assert_eq!(svc.sessions.len(), sessions_before);
                        if submitted == code {
                            // Mã đúng mà bị từ chối chỉ vì trạng thái/hết hạn.
                            assert!(
                                matches!(
                                    error,
                                    VerifyError::Locked
                                        | VerifyError::Expired
                                        | VerifyError::AlreadyConsumed
                                        | VerifyError::Superseded
                                ),
                                "correct code rejected with {error:?}"
                            );
                        }
                        verify_errors += 1;
                    }
                }
            }

            // Đồng hồ tiến dần: tổng cộng vượt TTL nên challenge cũ hết hạn
            // trong lúc chuỗi vẫn chạy.
            if step % 64 == 63 {
                svc.clock.0.set(svc.clock.0.get() + 37);
            }

            // Bất biến sau mỗi thao tác.
            for acct in accounts {
                let active = svc
                    .challenges
                    .values()
                    .filter(|record| {
                        record.account_id.as_str() == acct && record.state == ChallengeState::Active
                    })
                    .count();
                assert!(active <= 1, "account {acct} has {active} active challenges");
            }
            for (challenge_id, record) in &svc.challenges {
                assert!(record.attempts_used <= MAX_ATTEMPTS);
                if record.state == ChallengeState::Locked {
                    assert_eq!(record.attempts_used, MAX_ATTEMPTS);
                }
                if record.state == ChallengeState::Consumed {
                    assert_eq!(successes_per_challenge.get(challenge_id), Some(&1));
                }
            }
            assert_eq!(svc.sessions.len(), successes);
            assert!(svc.sessions.values().all(|record| !record.trusted_device));
        }

        // Chuỗi phải thật sự chạm tới các nhánh chính, không chạy rỗng.
        assert!(issues > 120, "issues={issues}");
        assert!(successes > 25, "successes={successes}");
        assert!(verify_errors > 50, "verify_errors={verify_errors}");
        assert!(wrong_submissions > 25, "wrong={wrong_submissions}");
        assert!(
            malformed_submissions > 25,
            "malformed={malformed_submissions}"
        );
        assert!(auth_checks > 25, "auth_checks={auth_checks}");
        assert!(!svc.random.bytes.is_empty(), "entropy script exhausted");
    }

    // ---- Security Reviewer: PoC và trạng thái sau vòng Refactor ----
    //
    // Hai nhóm, ghi rõ trong từng test:
    // - ĐÃ SỬA ở lát này: kỳ vọng đã đảo thành hành vi an toàn (alias
    //   AccountId, TOCTOU hết hạn, thẻ giả chống oracle thời gian, entropy
    //   toàn 0, đóng gói trường/trusted_device; chỉ mục supersede O(1) nằm
    //   trong PoC store). Tên test đổi theo kỳ vọng mới, không xoá test.
    // - HOÃN, chặn production: kỳ vọng giữ nguyên hành vi nguy hiểm hiện
    //   tại (rate limit reissue, phiên bearer vô hạn, trait Tagger yếu,
    //   dọn/trần store) kèm lát xử lý ở README — không đảo kỳ vọng giả.

    use std::rc::Rc;

    /// PoC (Cao, chặn production): khoá sau 5 lần sai không có tác dụng tích
    /// luỹ — xin challenge mới ngay lập tức (cùng một thời điểm đồng hồ,
    /// không cooldown/trần tích luỹ) là có thêm 5 lần đoán, lặp vô hạn.
    /// 20 vòng = 100 lần đoán được chấp nhận tính thử. Kèm theo: bất kỳ ai
    /// gọi được `issue_challenge` cho tài khoản nạn nhân cũng supersede mã
    /// hợp lệ của nạn nhân (DoS khoá oan + dồn email nếu lớp gọi gửi mã).
    /// Kỳ vọng an toàn khi sửa: trần tích luỹ theo tài khoản/IP + cooldown
    /// khiến vòng lặp này bị từ chối/làm chậm sau một ngưỡng nhỏ.
    /// HOÃN tới lát backend auth production (thông số rate limit/cooldown
    /// cần Lead/PO chốt riêng, Refactor không tự đặt) — kỳ vọng dưới đây
    /// giữ nguyên hành vi hiện tại, chặn production (README).
    #[test]
    fn security_poc_unlimited_reissue_resets_attempt_budget_and_supersedes_victim() {
        let mut svc = service();
        let mut guesses = 0usize;
        for cycle in 0..20u8 {
            // cycle + 1: ID toàn 0 bị từ chối từ vòng Refactor (entropy hỏng).
            svc.random.script_issue(483_920, cycle + 1);
            let issued = svc.issue_challenge(account("acct-fake-1")).unwrap();
            for _ in 0..MAX_ATTEMPTS {
                let _ = svc.verify_and_issue_session(issued.challenge_id(), "000000");
                guesses += 1;
            }
            assert_eq!(
                svc.challenges[&issued.challenge_id()].state,
                ChallengeState::Locked
            );
            // Đồng hồ không hề tiến: không cooldown nào chặn vòng tiếp theo.
            assert_eq!(svc.clock.0.get(), NOW);
        }
        assert_eq!(guesses, 100);

        // Mã hợp lệ của nạn nhân bị supersede bởi một lần issue khác cho
        // cùng tài khoản, không cần biết mã cũ.
        svc.random.script_issue(111_111, 0xaa);
        let victim = svc.issue_challenge(account("acct-fake-2")).unwrap();
        svc.random.script_issue(222_222, 0xbb);
        let _attacker_triggered = svc.issue_challenge(account("acct-fake-2")).unwrap();
        assert_eq!(
            svc.verify_and_issue_session(victim.challenge_id(), "111111")
                .unwrap_err(),
            VerifyError::Superseded
        );
    }

    /// PoC (Cao, chặn production): token phiên là bearer vô hạn — 10 năm sau
    /// vẫn xác thực được, không gắn thiết bị (API không có tham số thiết
    /// bị), không thu hồi, và đăng nhập mới không vô hiệu phiên cũ nên mọi
    /// token từng cấp đều sống mãi. Kỳ vọng an toàn khi sửa: hạn ngắn +
    /// gắn khoá thiết bị + thu hồi (TM-004), phiên cũ bị vô hiệu theo
    /// chính sách.
    /// HOÃN tới lát phiên production (thông số hạn/thu hồi/gắn thiết bị
    /// cần chốt riêng) — kỳ vọng dưới đây giữ nguyên hành vi hiện tại,
    /// chặn production; lớp gọi phải cưỡng chế `trusted_device = false`
    /// (AC-02, spec §4.4) trong lúc chờ (README).
    #[test]
    fn security_poc_session_token_never_expires_and_sessions_accumulate() {
        let mut svc = service();
        svc.random.script_issue(111_111, 0x11);
        let first = svc.issue_challenge(account("acct-fake-1")).unwrap();
        svc.random.script_session(0x51);
        let session_a = svc
            .verify_and_issue_session(first.challenge_id(), "111111")
            .unwrap();

        svc.random.script_issue(222_222, 0x22);
        let second = svc.issue_challenge(account("acct-fake-1")).unwrap();
        svc.random.script_session(0x52);
        let session_b = svc
            .verify_and_issue_session(second.challenge_id(), "222222")
            .unwrap();

        // 10 năm sau: cả hai phiên vẫn xác thực, không cần thiết bị nào.
        svc.clock.0.set(NOW + 10 * 365 * 24 * 60 * 60);
        assert!(
            svc.authenticate_session(session_a.session_id(), TOKEN_SENTINEL)
                .is_ok()
        );
        assert!(
            svc.authenticate_session(session_b.session_id(), TOKEN_SENTINEL)
                .is_ok()
        );
        assert_eq!(svc.sessions.len(), 2);
    }

    /// Tagger hằng số: implementation nguy hiểm nhất vẫn thoả trait.
    struct ConstantTagger;

    impl Tagger for ConstantTagger {
        fn tag(&self, _context: &[u8], _secret: &[u8]) -> Tag {
            Tag::from_bytes([0; TAG_BYTES])
        }
    }

    /// PoC (trait yếu): `Tagger` không bị niêm phong (sealed), không yêu cầu
    /// khoá/phiên bản khoá, `Tag::from_bytes` công khai — một implementation
    /// hằng số (hoặc băm không khoá, hoặc bỏ qua context) biên dịch được và
    /// khiến MỌI mã OTP và MỌI token đều qua. An toàn của lát này phụ thuộc
    /// hoàn toàn vào việc lớp gọi tiêm đúng HMAC có khoá của ADR-0006; kiểu
    /// dữ liệu không ngăn được implementation sai. Kỳ vọng an toàn khi sửa:
    /// chỉ implementation đã duyệt mới dựng được dịch vụ sản phẩm (sealed
    /// trait / constructor của crate mật mã), kèm key-version trong thẻ.
    /// HOÃN tới lát mật mã production theo ADR-0006/G2 — kỳ vọng dưới đây
    /// giữ nguyên hành vi hiện tại, chặn production: chỉ implementation
    /// HMAC đã duyệt (khoá theo môi trường, có key-version) mới được tiêm
    /// vào dịch vụ thật (README).
    #[test]
    fn security_poc_constant_tagger_allows_any_code_and_any_token() {
        let mut svc = OtpService::new(
            ScriptedRandom::default(),
            ConstantTagger,
            FakeClock(Cell::new(NOW)),
        );
        svc.random.script_issue(483_920, 0x11);
        let issued = svc.issue_challenge(account("acct-fake-1")).unwrap();
        svc.random.script_session(0x51);
        // Mã sai hoàn toàn vẫn cấp phiên.
        let session = svc
            .verify_and_issue_session(issued.challenge_id(), "000000")
            .unwrap();
        // Token tuỳ ý vẫn xác thực.
        assert!(
            svc.authenticate_session(session.session_id(), &[0xff; TOKEN_BYTES])
                .is_ok()
        );
    }

    /// ĐÃ SỬA (đảo kỳ vọng PoC alias AccountId): trước đây alias khoảng
    /// trắng đuôi, khác hoa/thường, zero-width và dạng email đều được
    /// chấp nhận thành tài khoản khác nhau với challenge active song song,
    /// và Debug in nguyên AccountId (email lọt log). Nay `AccountId` chỉ
    /// nhận `[a-z0-9_-]{1,64}`: mọi alias trên bị **từ chối** (không âm
    /// thầm chuẩn hoá), nên không tạo được challenge song song cho cùng
    /// một tài khoản thật; lớp gọi phải ánh xạ email về ID nội bộ chuẩn
    /// hoá trước. Debug che giá trị.
    #[test]
    fn security_poc_account_id_aliases_are_rejected_and_debug_redacts() {
        for alias in [
            "acct-fake-1 ",
            " acct-fake-1",
            "ACCT-FAKE-1",
            "Acct-Fake-1",
            "acct\u{200b}-fake-1",
            "acct\u{202e}-fake-1",
            "victim-fake@example.invalid",
            "acct.fake.1",
            "acct/fake/1",
            "",
        ] {
            assert_eq!(
                AccountId::new(alias).unwrap_err(),
                InvalidAccountId,
                "alias {alias:?} must be rejected"
            );
        }
        assert!(AccountId::new("acct-fake-1").is_ok());
        assert!(AccountId::new("a_0-9-z").is_ok());

        // Chỉ ID chuẩn hoá mới tạo được challenge, và Debug của
        // IssuedChallenge/AccountId không in giá trị ID.
        let mut svc = service();
        svc.random.script_issue(111_111, 0x11);
        let issued = svc.issue_challenge(account("acct-fake-1")).unwrap();
        assert_eq!(
            svc.challenges
                .values()
                .filter(|record| record.state == ChallengeState::Active)
                .count(),
            1
        );
        let debug = format!("{issued:?} {:?}", issued.account_id());
        assert!(debug.contains("AccountId(<redacted>)"));
        assert!(!debug.contains("acct-fake-1"));
    }

    /// Đồng hồ chia sẻ để nguồn ngẫu nhiên "chậm" đẩy thời gian tiến lên
    /// trong lúc rút entropy cấp phiên.
    struct SharedClock(Rc<Cell<i64>>);

    impl Clock for SharedClock {
        fn now_unix_seconds(&self) -> i64 {
            self.0.get()
        }
    }

    struct SlowEntropyRandom {
        inner: ScriptedRandom,
        clock: Rc<Cell<i64>>,
        armed: bool,
    }

    impl RandomSource for SlowEntropyRandom {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), EntropyUnavailable> {
            if self.armed {
                // Entropy chặn lâu: đồng hồ nhảy qua mốc hết hạn challenge.
                self.clock
                    .set(self.clock.get() + CHALLENGE_TTL_SECONDS + 60);
            }
            self.inner.fill_bytes(dest)
        }
    }

    /// ĐÃ SỬA (đảo kỳ vọng PoC TOCTOU hết hạn): trước đây verify đọc đồng
    /// hồ một lần ở đầu, nên entropy cấp phiên chậm đẩy thời gian qua hạn
    /// mà phiên vẫn được cấp với `issued_at` lùi về trước mốc hết hạn.
    /// Nay đồng hồ được đọc lại sau khi rút entropy và ngay trước khi
    /// tiêu thụ: hết hạn trong lúc cấp phiên thì `Expired`, không cấp
    /// phiên, challenge không bị tiêu thụ và không tính lần thử.
    #[test]
    fn security_poc_verify_rejects_session_if_entropy_draw_crosses_expiry() {
        let clock = Rc::new(Cell::new(NOW));
        let mut svc = OtpService::new(
            SlowEntropyRandom {
                inner: ScriptedRandom::default(),
                clock: Rc::clone(&clock),
                armed: false,
            },
            FakeTagger,
            SharedClock(Rc::clone(&clock)),
        );
        svc.random.inner.script_issue(483_920, 0x11);
        let issued = svc.issue_challenge(account("acct-fake-1")).unwrap();

        // Bắt đầu verify 1 giây trước hạn; rút entropy đẩy đồng hồ qua hạn.
        clock.set(NOW + CHALLENGE_TTL_SECONDS - 1);
        svc.random.inner.script_session(0x51);
        svc.random.armed = true;
        assert_eq!(
            svc.verify_and_issue_session(issued.challenge_id(), "483920")
                .unwrap_err(),
            VerifyError::Expired
        );
        assert!(clock.get() > issued.expires_at_unix_seconds());
        assert!(svc.sessions.is_empty());
        assert_eq!(
            svc.challenges[&issued.challenge_id()].state,
            ChallengeState::Active
        );
        assert_eq!(svc.challenges[&issued.challenge_id()].attempts_used, 0);
    }

    /// Tagger đếm số lần tính thẻ để đo chênh lệch công việc giữa các
    /// nhánh lỗi mà không cần đo thời gian thật (vốn nhiễu).
    struct CountingTagger(Cell<usize>);

    impl Tagger for CountingTagger {
        fn tag(&self, context: &[u8], secret: &[u8]) -> Tag {
            self.0.set(self.0.get() + 1);
            FakeTagger.tag(context, secret)
        }
    }

    /// ĐÃ SỬA (đảo kỳ vọng PoC oracle thời gian/công việc): trước đây các
    /// nhánh NotFound/Malformed/Locked/Expired trả về mà không tính thẻ,
    /// còn InvalidCode/InvalidToken tính một thẻ (HMAC ở sản phẩm), nên
    /// thời gian phản hồi phân biệt được challenge/session có tồn tại và
    /// đang ở trạng thái nào dù thông báo đã gộp (spec §13, §4.4). Nay
    /// mọi nhánh lỗi của verify/authenticate tính đúng một thẻ (thẻ giả
    /// khi không có bản ghi/trạng thái cuối/hết hạn/malformed; ngoại lệ
    /// `Expired` sau mã đúng lúc tính thẻ token là hai thẻ, xem test
    /// `expiry_crossed_during_token_tagging_rejects_without_consuming`) và mã
    /// malformed vẫn không tính lần thử. Nhánh thành công verify tính
    /// hai thẻ (mã + token phiên) — khác biệt vốn có của việc cấp phiên,
    /// không phải oracle trạng thái lỗi. Đo bằng đếm thẻ, không đo thời
    /// gian thật (nhiễu); sản phẩm vẫn phải đo đầu-cuối ở lớp API.
    #[test]
    fn security_poc_every_error_path_computes_exactly_one_tag() {
        let mut svc = OtpService::new(
            ScriptedRandom::default(),
            CountingTagger(Cell::new(0)),
            FakeClock(Cell::new(NOW)),
        );
        svc.random.script_issue(483_920, 0x11);
        let issued = svc.issue_challenge(account("acct-fake-1")).unwrap();

        let tag_calls =
            |svc: &OtpService<ScriptedRandom, CountingTagger, FakeClock>| svc.tagger.0.get();
        let reset = |svc: &OtpService<ScriptedRandom, CountingTagger, FakeClock>| {
            svc.tagger.0.set(0);
        };

        reset(&svc);
        assert_eq!(
            svc.verify_and_issue_session(ChallengeId::from_bytes([0x99; ID_BYTES]), "483920")
                .unwrap_err(),
            VerifyError::ChallengeNotFound
        );
        assert_eq!(tag_calls(&svc), 1, "ChallengeNotFound computes dummy tag");

        reset(&svc);
        assert_eq!(
            svc.verify_and_issue_session(issued.challenge_id(), "12x456")
                .unwrap_err(),
            VerifyError::MalformedCode
        );
        assert_eq!(tag_calls(&svc), 1, "MalformedCode computes dummy tag");
        assert_eq!(svc.challenges[&issued.challenge_id()].attempts_used, 0);

        reset(&svc);
        assert_eq!(
            svc.verify_and_issue_session(issued.challenge_id(), "000000")
                .unwrap_err(),
            VerifyError::InvalidCode {
                attempts_remaining: 4
            }
        );
        assert_eq!(tag_calls(&svc), 1, "InvalidCode computes one tag");

        reset(&svc);
        assert_eq!(
            svc.authenticate_session(SessionId::from_bytes([0x99; ID_BYTES]), TOKEN_SENTINEL)
                .unwrap_err(),
            SessionError::SessionNotFound
        );
        assert_eq!(tag_calls(&svc), 1, "SessionNotFound computes dummy tag");

        // Khoá challenge rồi thăm dò lại: vẫn đúng một thẻ giả.
        for _ in 0..MAX_ATTEMPTS - 1 {
            let _ = svc.verify_and_issue_session(issued.challenge_id(), "000000");
        }
        reset(&svc);
        assert_eq!(
            svc.verify_and_issue_session(issued.challenge_id(), "483920")
                .unwrap_err(),
            VerifyError::Locked
        );
        assert_eq!(tag_calls(&svc), 1, "Locked computes dummy tag");

        // Challenge bị supersede và challenge đã tiêu thụ: một thẻ giả.
        svc.random.script_issue(111_111, 0x22);
        let superseded = svc.issue_challenge(account("acct-fake-2")).unwrap();
        svc.random.script_issue(222_222, 0x33);
        let replacement = svc.issue_challenge(account("acct-fake-2")).unwrap();
        reset(&svc);
        assert_eq!(
            svc.verify_and_issue_session(superseded.challenge_id(), "111111")
                .unwrap_err(),
            VerifyError::Superseded
        );
        assert_eq!(tag_calls(&svc), 1, "Superseded computes dummy tag");

        svc.random.script_session(0x51);
        reset(&svc);
        let session = svc
            .verify_and_issue_session(replacement.challenge_id(), "222222")
            .unwrap();
        assert_eq!(tag_calls(&svc), 2, "success tags code and session token");

        reset(&svc);
        assert_eq!(
            svc.verify_and_issue_session(replacement.challenge_id(), "222222")
                .unwrap_err(),
            VerifyError::AlreadyConsumed
        );
        assert_eq!(tag_calls(&svc), 1, "AlreadyConsumed computes dummy tag");

        // Token sai và token đúng đều đúng một thẻ.
        let mut wrong_token = *TOKEN_SENTINEL;
        wrong_token[0] ^= 0x01;
        reset(&svc);
        assert_eq!(
            svc.authenticate_session(session.session_id(), &wrong_token)
                .unwrap_err(),
            SessionError::InvalidToken
        );
        assert_eq!(tag_calls(&svc), 1, "InvalidToken computes one tag");
        reset(&svc);
        assert!(
            svc.authenticate_session(session.session_id(), TOKEN_SENTINEL)
                .is_ok()
        );
        assert_eq!(tag_calls(&svc), 1, "authenticate success computes one tag");

        // Challenge hết hạn: một thẻ giả, không tính lần thử.
        svc.random.script_issue(333_333, 0x44);
        let expiring = svc.issue_challenge(account("acct-fake-3")).unwrap();
        svc.clock.0.set(NOW + CHALLENGE_TTL_SECONDS);
        reset(&svc);
        assert_eq!(
            svc.verify_and_issue_session(expiring.challenge_id(), "333333")
                .unwrap_err(),
            VerifyError::Expired
        );
        assert_eq!(tag_calls(&svc), 1, "Expired computes dummy tag");
        assert_eq!(svc.challenges[&expiring.challenge_id()].attempts_used, 0);
    }

    /// PoC (DoS bộ nhớ; phần CPU đã sửa): supersede nay qua chỉ mục theo
    /// tài khoản O(1) thay vì quét toàn store O(n) mỗi lần issue, nhưng
    /// store vẫn không bao giờ dọn — challenge hết hạn 30 ngày vẫn nằm
    /// nguyên và bộ nhớ tăng không trần khi không có rate limit/dọn dẹp.
    /// HOÃN phần dọn hết hạn + trần số challenge/phiên tới lát lưu trữ
    /// backend production — kỳ vọng dưới đây giữ nguyên hành vi hiện tại
    /// về tăng trưởng store, chặn production (README).
    #[test]
    fn security_poc_store_grows_unbounded_and_never_prunes_expired() {
        let mut svc = service();
        for index in 0..300u32 {
            svc.random.push_u32(111_111);
            let mut id = [0u8; ID_BYTES];
            // +1 và byte mốc: ID toàn 0 bị từ chối từ vòng Refactor.
            id[..4].copy_from_slice(&(index + 1).to_le_bytes());
            id[4] = 0x5a;
            svc.random.push_bytes(&id);
            svc.issue_challenge(account(&format!("acct-fake-{index}")))
                .unwrap();
        }
        assert_eq!(svc.challenges.len(), 300);
        assert_eq!(svc.latest_challenge_by_account.len(), 300);

        // 30 ngày sau mọi challenge đều hết hạn nhưng không bản ghi nào bị
        // dọn; thăm dò vẫn phân biệt được Expired với NotFound.
        svc.clock.0.set(NOW + 30 * 24 * 60 * 60);
        assert_eq!(svc.challenges.len(), 300);
        let mut first_id = [0u8; ID_BYTES];
        first_id[..4].copy_from_slice(&1u32.to_le_bytes());
        first_id[4] = 0x5a;
        assert_eq!(
            svc.verify_and_issue_session(ChallengeId::from_bytes(first_id), "111111")
                .unwrap_err(),
            VerifyError::Expired
        );

        svc.random.script_issue(222_222, 0xee);
        svc.issue_challenge(account("acct-fake-new")).unwrap();
        assert_eq!(svc.challenges.len(), 301);
    }

    /// ĐÃ SỬA (đảo kỳ vọng PoC entropy toàn 0): trước đây nguồn trả toàn
    /// số 0 vẫn được chấp nhận — challenge ID 0, session ID 0 và token
    /// toàn 0 đều đoán trước được. Nay ID/token toàn 0 bị loại và rút
    /// lại; nguồn toàn 0 mãi thì fail-closed sau trần rút, không tạo
    /// challenge/phiên. Mã `000000` tự nó hợp lệ nên không chặn riêng mã.
    /// Kiểm tra sức khoẻ CSPRNG đầy đủ vẫn là việc của implementation
    /// sản phẩm (README).
    #[test]
    fn security_poc_all_zero_entropy_is_redrawn_or_fails_closed() {
        // ID challenge toàn 0 bị rút lại; mã 000000 vẫn cấp bình thường.
        let mut svc = service();
        svc.random.script_issue(0, 0x00);
        svc.random.push_bytes(&[0x11; ID_BYTES]);
        let issued = svc.issue_challenge(account("acct-fake-1")).unwrap();
        assert_eq!(issued.code().expose_for_delivery(), "000000");
        assert_eq!(issued.challenge_id().as_bytes(), &[0x11; ID_BYTES]);

        // ID phiên toàn 0 và token toàn 0 đều bị rút lại.
        svc.random.push_bytes(&[0u8; ID_BYTES]);
        svc.random.push_bytes(&[0x51; ID_BYTES]);
        svc.random.push_bytes(&[0u8; TOKEN_BYTES]);
        svc.random.push_bytes(TOKEN_SENTINEL);
        let session = svc
            .verify_and_issue_session(issued.challenge_id(), "000000")
            .unwrap();
        assert_eq!(session.session_id().as_bytes(), &[0x51; ID_BYTES]);
        assert_eq!(session.token().expose_for_delivery(), TOKEN_SENTINEL);
        assert_eq!(
            svc.authenticate_session(session.session_id(), &[0u8; TOKEN_BYTES])
                .unwrap_err(),
            SessionError::InvalidToken
        );
        assert!(
            svc.authenticate_session(session.session_id(), TOKEN_SENTINEL)
                .is_ok()
        );

        // Nguồn toàn 0 mãi khi tạo challenge: fail-closed, store trống,
        // challenge cũ (nếu có) không bị supersede.
        let mut svc = service();
        svc.random.script_issue(111_111, 0x11);
        let old = svc.issue_challenge(account("acct-fake-1")).unwrap();
        svc.random.push_u32(222_222);
        for _ in 0..MAX_DRAWS {
            svc.random.push_bytes(&[0u8; ID_BYTES]);
        }
        assert_eq!(
            svc.issue_challenge(account("acct-fake-1")).unwrap_err(),
            IssueError::Entropy(EntropyUnavailable)
        );
        assert_eq!(svc.challenges.len(), 1);
        assert_eq!(
            svc.challenges[&old.challenge_id()].state,
            ChallengeState::Active
        );

        // Token toàn 0 mãi khi cấp phiên: fail-closed, challenge vẫn
        // active và mã đúng dùng lại được khi entropy hồi phục.
        let mut svc = service();
        svc.random.script_issue(483_920, 0x11);
        let issued = svc.issue_challenge(account("acct-fake-1")).unwrap();
        svc.random.push_bytes(&[0x51; ID_BYTES]);
        for _ in 0..MAX_DRAWS {
            svc.random.push_bytes(&[0u8; TOKEN_BYTES]);
        }
        assert_eq!(
            svc.verify_and_issue_session(issued.challenge_id(), "483920")
                .unwrap_err(),
            VerifyError::Entropy(EntropyUnavailable)
        );
        assert!(svc.sessions.is_empty());
        assert_eq!(
            svc.challenges[&issued.challenge_id()].state,
            ChallengeState::Active
        );
        svc.random.script_session(0x52);
        assert!(
            svc.verify_and_issue_session(issued.challenge_id(), "483920")
                .is_ok()
        );
    }

    /// ĐÃ SỬA (đảo kỳ vọng PoC kiểu kết quả giả mạo được): trước đây
    /// `SessionInfo`/`IssuedSession`/`IssuedChallenge` là struct trường
    /// công khai — code ngoài module tự dựng được
    /// `SessionInfo { trusted_device: true, .. }`, lật cờ của phiên thật
    /// hoặc tráo mã/tài khoản challenge (leo thang tin cậy nếu tầng dưới
    /// tin giá trị truyền tay, AC-02). Nay trường riêng tư + getter, chỉ
    /// service dựng được. Test trong module này là module con nên vẫn
    /// thấy trường riêng tư của module cha — bằng chứng không dựng/lật
    /// được từ **ngoài** module nằm ở các doctest `compile_fail` trên
    /// ba kiểu đó; test này khẳng định giá trị qua getter luôn
    /// `trusted_device = false` và khớp bản ghi store.
    #[test]
    fn security_poc_session_info_and_trusted_flag_cannot_be_forged() {
        let mut svc = service();
        svc.random.script_issue(111_111, 0x11);
        let issued = svc.issue_challenge(account("acct-fake-1")).unwrap();
        assert_eq!(issued.account_id().clone(), account("acct-fake-1"));
        assert_eq!(issued.code().expose_for_delivery(), "111111");

        svc.random.script_session(0x51);
        let session = svc
            .verify_and_issue_session(issued.challenge_id(), "111111")
            .unwrap();
        assert!(!session.trusted_device());

        let info = svc
            .authenticate_session(session.session_id(), TOKEN_SENTINEL)
            .unwrap();
        assert!(!info.trusted_device());
        assert_eq!(info.session_id(), session.session_id());
        assert_eq!(info.account_id().clone(), account("acct-fake-1"));
        // Clone cũng không đổi được cờ tin cậy.
        assert!(!info.clone().trusted_device());
    }

    /// Tagger "chậm": khi được vũ trang, lần tính thẻ thứ hai (thẻ token
    /// phiên, sau thẻ mã) đẩy đồng hồ tới đúng mốc hết hạn.
    struct SlowTokenTagger {
        clock: Rc<Cell<i64>>,
        armed: Cell<bool>,
        armed_calls: Cell<usize>,
        total_calls: Cell<usize>,
    }

    impl Tagger for SlowTokenTagger {
        fn tag(&self, context: &[u8], secret: &[u8]) -> Tag {
            self.total_calls.set(self.total_calls.get() + 1);
            if self.armed.get() {
                let calls = self.armed_calls.get() + 1;
                self.armed_calls.set(calls);
                if calls == 2 {
                    self.clock.set(NOW + CHALLENGE_TTL_SECONDS);
                }
            }
            FakeTagger.tag(context, secret)
        }
    }

    /// Tester hồi quy bổ sung: nhánh đọc lại đồng hồ lần hai, ngay trước
    /// khi tiêu thụ (sau khi tính thẻ token). Đồng hồ qua hạn trong lúc
    /// tính thẻ token thì vẫn `Expired`, không cấp phiên, challenge không
    /// bị tiêu thụ và không tính lần thử. Nhánh lỗi này tính **hai** thẻ
    /// (mã đúng + token) — ngoại lệ duy nhất của khẳng định "mọi nhánh
    /// lỗi đúng một thẻ" ở PoC đếm thẻ/README, vì an toàn hết hạn được ưu
    /// tiên hơn đồng đều công việc; chỉ xảy ra khi mã đã đúng và đồng hồ
    /// qua hạn đúng trong lúc tính thẻ token. Khẳng định trong tài liệu
    /// cần thu hẹp theo ngoại lệ này (Lead/Refactor sửa chữ, không sửa
    /// logic).
    #[test]
    fn expiry_crossed_during_token_tagging_rejects_without_consuming() {
        let clock = Rc::new(Cell::new(NOW));
        let mut svc = OtpService::new(
            ScriptedRandom::default(),
            SlowTokenTagger {
                clock: Rc::clone(&clock),
                armed: Cell::new(false),
                armed_calls: Cell::new(0),
                total_calls: Cell::new(0),
            },
            SharedClock(Rc::clone(&clock)),
        );
        svc.random.script_issue(483_920, 0x11);
        let issued = svc.issue_challenge(account("acct-fake-1")).unwrap();

        clock.set(NOW + CHALLENGE_TTL_SECONDS - 1);
        svc.random.script_session(0x51);
        svc.tagger.total_calls.set(0);
        svc.tagger.armed.set(true);
        assert_eq!(
            svc.verify_and_issue_session(issued.challenge_id(), "483920")
                .unwrap_err(),
            VerifyError::Expired
        );
        assert_eq!(svc.tagger.total_calls.get(), 2);
        assert!(svc.sessions.is_empty());
        assert_eq!(
            svc.challenges[&issued.challenge_id()].state,
            ChallengeState::Active
        );
        assert_eq!(svc.challenges[&issued.challenge_id()].attempts_used, 0);
    }
}
