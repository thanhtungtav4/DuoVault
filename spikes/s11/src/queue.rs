//! Logic trạng thái queue/workflow của spike S11b: job nhiều phase bền qua
//! lease, checkpoint, ngủ dài, chờ signal, deploy/restart và deadline cứng.
//!
//! Ngữ nghĩa đã chốt cho lát này:
//! - **At-least-once**: một phase `Work` có thể được giao lại sau khi lease
//!   hết hạn (worker bị SIGKILL, deploy, mất ack). Module này **không** hứa
//!   exactly-once và không có handler callback: lớp gọi `claim`, tự thực thi
//!   hiệu ứng bên ngoài với `execution_key` ổn định của claim, rồi
//!   `complete_phase` để checkpoint/ack, `fail_phase` để nack, hoặc
//!   `release` khi deploy. Effectively-once chỉ đạt được khi downstream tự
//!   dedupe theo `execution_key` (hoặc hiệu ứng của nó idempotent theo khoá
//!   đó) **và** checkpoint phase đã hoàn thành không bao giờ claim lại.
//! - Payload đóng: chỉ tham chiếu slug mờ + epoch/policy version, không có
//!   chỗ cho `Vec`/`String` tự do, JSON, email, token hay plaintext. Nội dung
//!   thật nằm ở store của lớp gọi, tra bằng tham chiếu sau khi kiểm epoch.
//! - Mọi thao tác qua `&mut self` (mô hình một tiến trình). Hai instance
//!   không chia sẻ store vẫn claim trùng được — production cần một CSDL
//!   nguyên tử với cập nhật có điều kiện theo fencing (xem README).
//!
//! Dữ liệu test là dữ liệu giả. Giới hạn và cổng chặn production ở
//! `spikes/s11/README.md`.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;

use thiserror::Error;

use crate::otp::{AccountId, Clock, EntropyUnavailable, RandomSource};

/// Trần cứng số phase trong một plan.
pub const MAX_PHASES_HARD_CAP: usize = 32;
/// Trần cứng số lần thử thất bại cho một phase.
pub const MAX_ATTEMPTS_HARD_CAP: u32 = 20;
/// Trần cứng delay/sleep: 31 ngày.
pub const MAX_DELAY_OR_SLEEP_SECONDS: i64 = 31 * 24 * 60 * 60;
/// Trần cứng deadline tương đối: 366 ngày.
pub const MAX_DEADLINE_AFTER_SECONDS: i64 = 366 * 24 * 60 * 60;

const ID_BYTES: usize = 16;
/// Trần số lần rút lại khi nguồn ngẫu nhiên trả ID toàn 0 hoặc trùng.
const MAX_ID_DRAWS: usize = 64;
const MAX_SLUG_BYTES: usize = 64;
const MIN_IDEMPOTENCY_KEY_BYTES: usize = 16;
const MAX_IDEMPOTENCY_KEY_BYTES: usize = 128;
const SNAPSHOT_FORMAT_VERSION: u32 = 1;
/// Trần event giữ trong bộ nhớ chờ `drain_events`; đầy thì bỏ event cũ nhất.
/// Production cần outbox bền, không dựa vào hàng đợi event này cho audit.
const MAX_BUFFERED_EVENTS: usize = 4096;
const EXECUTION_KEY_DOMAIN: &[u8] = b"duovault-spike-s11/queue-execution/v2";
/// Fencing không bao giờ chạm `u64::MAX`: `MAX - 1` là mốc cạn (job không
/// claim thêm được, claim bỏ qua), snapshot mang `MAX` là hỏng. Nhờ vậy mọi
/// chuyển trạng thái nội bộ đều chụp/restore được, không sinh snapshot mà
/// chính validate của mình từ chối.
const FENCING_EXHAUSTED: u64 = u64::MAX - 1;

const fn next_fencing(token: u64) -> u64 {
    if token >= FENCING_EXHAUSTED {
        token
    } else {
        token + 1
    }
}

fn is_slug(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_SLUG_BYTES
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
}

fn is_idempotency_key(value: &str) -> bool {
    (MIN_IDEMPOTENCY_KEY_BYTES..=MAX_IDEMPOTENCY_KEY_BYTES).contains(&value.len())
        && value.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

/// Giá trị placeholder/sentinel dùng chung, đoán được: không được dùng làm
/// tham chiếu hay khoá idempotency thật (hai job khác nhau dùng cùng
/// placeholder sẽ dedupe nhầm vào nhau).
fn is_reserved_placeholder(value: &str) -> bool {
    ["sentinel", "placeholder", "dummy", "example"]
        .iter()
        .any(|needle| value.contains(needle))
}

/// Tham chiếu mờ dạng slug `[a-z0-9_-]{1,64}` tới subject/object/token ở
/// store của lớp gọi. Không phải email, token hay plaintext: định dạng chặt
/// từ chối các dạng đó, và `Debug` che giá trị để tham chiếu không lọt log.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct OpaqueRef(String);

impl OpaqueRef {
    /// Tạo tham chiếu slug; từ chối rỗng, quá dài, ngoài `[a-z0-9_-]` và
    /// giá trị placeholder/sentinel.
    ///
    /// # Errors
    ///
    /// Trả [`InvalidOpaqueRef`] khi không đúng định dạng trên.
    pub fn new(value: impl Into<String>) -> Result<Self, InvalidOpaqueRef> {
        let value = value.into();
        if !is_slug(&value) || is_reserved_placeholder(&value) {
            return Err(InvalidOpaqueRef);
        }
        Ok(Self(value))
    }

    /// Chuỗi tham chiếu, để lớp gọi tra store của mình khi thực thi phase.
    /// Không ghi vào log.
    #[must_use]
    pub fn expose_for_execution(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for OpaqueRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OpaqueRef(<redacted>)")
    }
}

/// Tham chiếu không hợp lệ.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("invalid opaque reference")]
pub struct InvalidOpaqueRef;

/// Khoá idempotency do lớp gọi cấp, `[a-z0-9._-]{16,128}`, phạm vi
/// `(account, kind, key)`. `Debug` che giá trị. Khoá phải đủ entropy/khó
/// đoán ở lớp gọi; placeholder/sentinel bị từ chối.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct IdempotencyKey(String);

impl IdempotencyKey {
    /// Tạo khoá idempotency.
    ///
    /// # Errors
    ///
    /// Trả [`InvalidIdempotencyKey`] khi sai độ dài/charset hoặc là
    /// placeholder/sentinel.
    pub fn new(value: impl Into<String>) -> Result<Self, InvalidIdempotencyKey> {
        let value = value.into();
        if !is_idempotency_key(&value) || is_reserved_placeholder(&value) {
            return Err(InvalidIdempotencyKey);
        }
        Ok(Self(value))
    }
}

impl fmt::Debug for IdempotencyKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IdempotencyKey(<redacted>)")
    }
}

/// Khoá idempotency không hợp lệ.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("invalid idempotency key")]
pub struct InvalidIdempotencyKey;

/// ID job 128 bit ngẫu nhiên. ID toàn 0 là sentinel, không bao giờ được cấp
/// và bị từ chối khi trình lại. `Debug` che giá trị.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct JobId([u8; ID_BYTES]);

impl JobId {
    /// Bọc 16 byte ID nhận lại từ lớp vận chuyển.
    ///
    /// # Errors
    ///
    /// Trả [`InvalidJobId`] khi ID toàn 0.
    pub fn try_from_bytes(bytes: [u8; ID_BYTES]) -> Result<Self, InvalidJobId> {
        if bytes == [0; ID_BYTES] {
            return Err(InvalidJobId);
        }
        Ok(Self(bytes))
    }

    /// Byte ID thô, để lớp gọi vận chuyển/lưu trữ có chủ đích.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; ID_BYTES] {
        &self.0
    }

    /// Dạng hex thường, để lớp gọi vận chuyển ID nội bộ.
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

impl fmt::Debug for JobId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JobId(<redacted>)")
    }
}

/// ID job không hợp lệ (toàn 0).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("invalid job id")]
pub struct InvalidJobId;

/// Loại job, enum đóng. Thêm loại mới là thay đổi code + version, không phải
/// chuỗi tự do từ client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum JobKind {
    AccountDeletion,
    OwnershipTransfer,
    MediaPurge,
    NotificationDispatch,
    VaultRewrap,
}

impl JobKind {
    const fn stable_name(self) -> &'static [u8] {
        match self {
            Self::AccountDeletion => b"account-deletion",
            Self::OwnershipTransfer => b"ownership-transfer",
            Self::MediaPurge => b"media-purge",
            Self::NotificationDispatch => b"notification-dispatch",
            Self::VaultRewrap => b"vault-rewrap",
        }
    }
}

/// Loại phase công việc, enum đóng.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PhaseKind {
    Prepare,
    Execute,
    Verify,
    Cleanup,
    Notify,
}

impl PhaseKind {
    const fn stable_name(self) -> &'static [u8] {
        match self {
            Self::Prepare => b"prepare",
            Self::Execute => b"execute",
            Self::Verify => b"verify",
            Self::Cleanup => b"cleanup",
            Self::Notify => b"notify",
        }
    }
}

/// Loại signal bên ngoài có thể đánh thức workflow, enum đóng.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignalKind {
    OwnerConfirmed,
    CounterpartyAccepted,
    AdminApproved,
    ExternalCallback,
}

impl SignalKind {
    const fn stable_name(self) -> &'static [u8] {
        match self {
            Self::OwnerConfirmed => b"owner-confirmed",
            Self::CounterpartyAccepted => b"counterparty-accepted",
            Self::AdminApproved => b"admin-approved",
            Self::ExternalCallback => b"external-callback",
        }
    }
}

/// Một bước trong plan workflow. `Work` được claim và thực thi bởi worker;
/// `Sleep`/`WaitSignal` tự tiến khi tới hạn/nhận đúng signal, không claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhaseSpec {
    Work(PhaseKind),
    Sleep { seconds: i64 },
    WaitSignal { signal: SignalKind },
}

impl PhaseSpec {
    /// Phase công việc.
    #[must_use]
    pub const fn work(kind: PhaseKind) -> Self {
        Self::Work(kind)
    }

    /// Phase ngủ `seconds` giây (kiểm biên khi enqueue).
    #[must_use]
    pub const fn sleep(seconds: i64) -> Self {
        Self::Sleep { seconds }
    }

    /// Phase chờ signal.
    #[must_use]
    pub const fn wait_signal(signal: SignalKind) -> Self {
        Self::WaitSignal { signal }
    }

    /// Loại công việc nếu là phase `Work`.
    #[must_use]
    pub const fn work_kind(self) -> Option<PhaseKind> {
        match self {
            Self::Work(kind) => Some(kind),
            Self::Sleep { .. } | Self::WaitSignal { .. } => None,
        }
    }
}

/// Payload đóng của job: chỉ tham chiếu slug mờ và số epoch/policy. Không có
/// trường `Vec`/`String` tự do nên không nhét được JSON, email, token hay
/// plaintext vào queue; lớp gọi tra nội dung thật bằng tham chiếu và phải
/// kiểm `subject_epoch`/`policy_version` còn khớp trước khi gây hiệu ứng.
///
/// ```compile_fail
/// use duovault_spike_s11::queue::JobPayload;
/// let payload = JobPayload {
///     subject: "user@example.com".to_string(),
///     plaintext: vec![1, 2, 3],
/// };
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct JobPayload {
    subject: OpaqueRef,
    object_ref: Option<OpaqueRef>,
    token_ref: Option<OpaqueRef>,
    subject_epoch: u64,
    policy_version: u32,
}

impl JobPayload {
    /// Dựng payload đóng. `policy_version` phải ≥ 1.
    ///
    /// # Errors
    ///
    /// Trả [`InvalidPayload`] khi `policy_version == 0`.
    pub fn new(
        subject: OpaqueRef,
        object_ref: Option<OpaqueRef>,
        token_ref: Option<OpaqueRef>,
        subject_epoch: u64,
        policy_version: u32,
    ) -> Result<Self, InvalidPayload> {
        if policy_version == 0 {
            return Err(InvalidPayload);
        }
        Ok(Self {
            subject,
            object_ref,
            token_ref,
            subject_epoch,
            policy_version,
        })
    }

    /// Tham chiếu subject.
    #[must_use]
    pub const fn subject(&self) -> &OpaqueRef {
        &self.subject
    }

    /// Tham chiếu object, nếu có.
    #[must_use]
    pub const fn object_ref(&self) -> Option<&OpaqueRef> {
        self.object_ref.as_ref()
    }

    /// Tham chiếu token (chỉ là tham chiếu, không phải token), nếu có.
    #[must_use]
    pub const fn token_ref(&self) -> Option<&OpaqueRef> {
        self.token_ref.as_ref()
    }

    /// Epoch của subject tại lúc enqueue; worker phải đối chiếu epoch hiện
    /// tại trước hiệu ứng (thu hồi/đổi chủ làm epoch cũ hết hiệu lực).
    #[must_use]
    pub const fn subject_epoch(&self) -> u64 {
        self.subject_epoch
    }

    /// Version chính sách áp cho job.
    #[must_use]
    pub const fn policy_version(&self) -> u32 {
        self.policy_version
    }
}

impl fmt::Debug for JobPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JobPayload")
            .field("subject", &"<redacted>")
            .field(
                "object_ref",
                &self.object_ref.as_ref().map(|_| "<redacted>"),
            )
            .field("token_ref", &self.token_ref.as_ref().map(|_| "<redacted>"))
            .field("subject_epoch", &self.subject_epoch)
            .field("policy_version", &self.policy_version)
            .finish()
    }
}

/// Payload không hợp lệ.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("invalid job payload")]
pub struct InvalidPayload;

/// Trạng thái job.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobStatus {
    Ready,
    Leased,
    Sleeping,
    WaitingSignal,
    Completed,
    DeadLettered,
    Cancelled,
    Expired,
}

impl JobStatus {
    /// Trạng thái cuối, không claim/signal được nữa.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Completed | Self::DeadLettered | Self::Cancelled | Self::Expired
        )
    }
}

/// Mã thất bại đóng; không mang message tự do (message downstream có thể
/// chứa dữ liệu nhạy cảm). Biến thể permanent đưa job thẳng vào dead-letter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureCode {
    TransientNetwork,
    DownstreamUnavailable,
    RateLimited,
    LeaseExpired,
    InvalidReference,
    PermissionRevoked,
    UnsupportedVersion,
    PermanentDownstream,
}

impl FailureCode {
    /// Thất bại vĩnh viễn: retry không có ích, dead-letter ngay.
    #[must_use]
    pub const fn is_permanent(self) -> bool {
        matches!(
            self,
            Self::InvalidReference
                | Self::PermissionRevoked
                | Self::UnsupportedVersion
                | Self::PermanentDownstream
        )
    }
}

/// Khoảng version job mà một worker hỗ trợ. Worker cũ không claim được job
/// version mới hơn khoảng của nó (job chờ worker mới, không bị giao cho code
/// không hiểu plan/payload của nó).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkerCapabilities {
    min_version: u32,
    max_version: u32,
}

impl WorkerCapabilities {
    /// Dựng khoảng version hỗ trợ, `1 <= min <= max`.
    ///
    /// # Errors
    ///
    /// Trả [`InvalidWorkerCapabilities`] khi khoảng rỗng hoặc chứa 0.
    pub fn new(min_version: u32, max_version: u32) -> Result<Self, InvalidWorkerCapabilities> {
        if min_version == 0 || min_version > max_version {
            return Err(InvalidWorkerCapabilities);
        }
        Ok(Self {
            min_version,
            max_version,
        })
    }

    /// Worker hỗ trợ đúng một version.
    ///
    /// # Errors
    ///
    /// Trả [`InvalidWorkerCapabilities`] khi `version == 0`.
    pub fn exactly(version: u32) -> Result<Self, InvalidWorkerCapabilities> {
        Self::new(version, version)
    }

    fn supports(self, version: u32) -> bool {
        (self.min_version..=self.max_version).contains(&version)
    }
}

/// Khoảng version worker không hợp lệ.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("invalid worker capabilities")]
pub struct InvalidWorkerCapabilities;

/// Nguồn jitter tiêm vào cho backoff. Giá trị trả về bị kẹp vào
/// `0..=upper_bound_seconds` nên implementation hỏng không kéo dài hay rút
/// ngắn backoff ngoài biên. Delay được tính **trước** mọi mutate của lần
/// thất bại, nên implementation panic cũng không để job kẹt ở trạng thái
/// dở dang: job giữ nguyên lease/fencing/attempt cũ, snapshot vẫn
/// restore được và thao tác gọi lại được.
pub trait JitterSource {
    /// Jitter tính bằng giây, lý tưởng trong `0..=upper_bound_seconds`.
    fn jitter_seconds(&mut self, upper_bound_seconds: i64) -> i64;
}

/// Cấu hình queue. Mặc định là thông số spike; production chốt lại ở
/// Lead/PO (xem README). Mọi trường được kiểm biên khi dựng service và khi
/// restore snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueueConfig {
    /// Thời hạn lease mỗi claim, 5..=3600 giây.
    pub lease_seconds: i64,
    /// Số lần thất bại tối đa cho một phase trước dead-letter, 1..=20.
    /// Cũng là trần số lần `release` cho một phase trước khi release bị
    /// tính như một lần thất bại.
    pub max_attempts: u32,
    /// Backoff mũ: `base * 2^(failed-1)`, kẹp ở `backoff_max_seconds`.
    pub backoff_base_seconds: i64,
    /// Trần backoff và trần Retry-After được tôn trọng.
    pub backoff_max_seconds: i64,
    /// Trần số phase mỗi plan, 1..=32.
    pub max_phases: usize,
    /// Trần tổng số job đang lưu (gồm dead-letter và tombstone chưa purge).
    pub max_total_jobs: usize,
    /// Trần số job đang lưu cho một tài khoản.
    pub max_jobs_per_account: usize,
    /// Trần job đang leased toàn cục.
    pub max_inflight_global: usize,
    /// Trần job đang leased cho một tài khoản.
    pub max_inflight_per_account: usize,
    /// Trần job đang leased cho một `JobKind`.
    pub max_inflight_per_kind: usize,
    /// Trần enqueue mới/conflict cho một tài khoản trong một cửa sổ rate.
    pub rate_per_account: u32,
    /// Trần enqueue mới/conflict toàn cục trong một cửa sổ rate.
    pub rate_global: u32,
    /// Độ dài cửa sổ rate, giây.
    pub rate_window_seconds: i64,
    /// Tombstone terminal (trừ dead-letter) được giữ ít nhất chừng này giây
    /// trước khi purge được; trong thời gian đó enqueue trùng vẫn trả
    /// `Existing`.
    pub retention_seconds: i64,
    /// Trần delay khi enqueue, tối đa 31 ngày.
    pub max_delay_seconds: i64,
    /// Trần mỗi phase `Sleep`, tối đa 31 ngày.
    pub max_sleep_seconds: i64,
}

impl Default for QueueConfig {
    fn default() -> Self {
        Self {
            lease_seconds: 30,
            max_attempts: 5,
            backoff_base_seconds: 5,
            backoff_max_seconds: 3600,
            max_phases: MAX_PHASES_HARD_CAP,
            max_total_jobs: 10_000,
            max_jobs_per_account: 100,
            max_inflight_global: 64,
            max_inflight_per_account: 8,
            max_inflight_per_kind: 16,
            rate_per_account: 60,
            rate_global: 600,
            rate_window_seconds: 60,
            retention_seconds: 7 * 24 * 60 * 60,
            max_delay_seconds: MAX_DELAY_OR_SLEEP_SECONDS,
            max_sleep_seconds: MAX_DELAY_OR_SLEEP_SECONDS,
        }
    }
}

impl QueueConfig {
    /// Kiểm biên mọi trường.
    ///
    /// # Errors
    ///
    /// Trả [`ConfigError`] theo nhóm trường sai; không echo giá trị.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if !(5..=3600).contains(&self.lease_seconds) {
            return Err(ConfigError::InvalidLease);
        }
        if !(1..=MAX_ATTEMPTS_HARD_CAP).contains(&self.max_attempts) {
            return Err(ConfigError::InvalidMaxAttempts);
        }
        if self.backoff_base_seconds < 1
            || self.backoff_max_seconds < self.backoff_base_seconds
            || self.backoff_max_seconds > MAX_DELAY_OR_SLEEP_SECONDS
        {
            return Err(ConfigError::InvalidBackoff);
        }
        if self.max_phases == 0 || self.max_phases > MAX_PHASES_HARD_CAP {
            return Err(ConfigError::InvalidMaxPhases);
        }
        if self.max_total_jobs == 0
            || self.max_total_jobs > 1_000_000
            || self.max_jobs_per_account == 0
            || self.max_jobs_per_account > self.max_total_jobs
        {
            return Err(ConfigError::InvalidStoreCaps);
        }
        if self.max_inflight_global == 0
            || self.max_inflight_global > self.max_total_jobs
            || self.max_inflight_per_account == 0
            || self.max_inflight_per_account > self.max_inflight_global
            || self.max_inflight_per_kind == 0
            || self.max_inflight_per_kind > self.max_inflight_global
        {
            return Err(ConfigError::InvalidInflightCaps);
        }
        if self.rate_per_account == 0
            || self.rate_global == 0
            || self.rate_per_account > 1_000_000
            || self.rate_global > 1_000_000
            || !(1..=86_400).contains(&self.rate_window_seconds)
        {
            return Err(ConfigError::InvalidRateLimit);
        }
        if !(0..=365 * 24 * 60 * 60).contains(&self.retention_seconds) {
            return Err(ConfigError::InvalidRetention);
        }
        if !(0..=MAX_DELAY_OR_SLEEP_SECONDS).contains(&self.max_delay_seconds)
            || !(0..=MAX_DELAY_OR_SLEEP_SECONDS).contains(&self.max_sleep_seconds)
        {
            return Err(ConfigError::InvalidDelayOrSleep);
        }
        Ok(())
    }
}

/// Cấu hình queue không hợp lệ.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ConfigError {
    #[error("invalid lease configuration")]
    InvalidLease,
    #[error("invalid max attempts configuration")]
    InvalidMaxAttempts,
    #[error("invalid backoff configuration")]
    InvalidBackoff,
    #[error("invalid max phases configuration")]
    InvalidMaxPhases,
    #[error("invalid store cap configuration")]
    InvalidStoreCaps,
    #[error("invalid in-flight cap configuration")]
    InvalidInflightCaps,
    #[error("invalid rate limit configuration")]
    InvalidRateLimit,
    #[error("invalid retention configuration")]
    InvalidRetention,
    #[error("invalid delay or sleep configuration")]
    InvalidDelayOrSleep,
}

/// Yêu cầu enqueue một job. `delay_seconds` không nằm trong fingerprint
/// idempotency: retry cùng khoá với delay khác vẫn là cùng một job.
pub struct EnqueueRequest {
    pub account_id: AccountId,
    pub kind: JobKind,
    /// Version plan/payload của job, ≥ 1.
    pub version: u32,
    pub payload: JobPayload,
    /// Plan 1..=32 phase theo thứ tự ordinal.
    pub phases: Vec<PhaseSpec>,
    pub idempotency_key: IdempotencyKey,
    pub delay_seconds: i64,
    /// Deadline cứng tính từ lúc enqueue; quá mốc này job `Expired` dù đang
    /// leased/sleeping/waiting, ack muộn không cứu được.
    pub deadline_after_seconds: Option<i64>,
}

impl fmt::Debug for EnqueueRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnqueueRequest")
            .field("account_id", &"<redacted>")
            .field("kind", &self.kind)
            .field("version", &self.version)
            .field("payload", &self.payload)
            .field("phase_count", &self.phases.len())
            .field("idempotency_key", &"<redacted>")
            .field("delay_seconds", &self.delay_seconds)
            .field("deadline_after_seconds", &self.deadline_after_seconds)
            .finish()
    }
}

/// Khoá dedupe ổn định cho một lần thực thi phase, suy ra canonical
/// (length-prefix từng trường con) từ `(account, kind, idempotency_key,
/// phase_ordinal, phase_kind)` **cộng fingerprint của job**: version, toàn
/// bộ payload (subject/object/token ref kèm byte hiện diện, subject epoch,
/// policy version) và toàn bộ plan (từng phase kèm tham số). Replay cùng
/// phase sau crash/lease hết hạn cho cùng khoá; hai instance cùng
/// fingerprint cũng cho cùng khoá để downstream dedupe chéo instance.
/// Ngược lại, incarnation mới dùng lại cùng idempotency key sau purge nhưng
/// khác version/payload/epoch/plan cho khoá khác, nên hiệu ứng của
/// incarnation mới không bị dedupe nhầm thành hiệu ứng cũ. Delay và
/// deadline tương đối không nằm trong khoá (không đổi danh tính hiệu ứng).
/// Downstream phải dedupe theo khoá này để đạt effectively-once. `Debug`
/// che giá trị.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct ExecutionKey(Vec<u8>);

impl ExecutionKey {
    fn derive(
        account_id: &AccountId,
        kind: JobKind,
        idempotency_key: &IdempotencyKey,
        phase_ordinal: u16,
        phase_kind: PhaseKind,
        fingerprint: &Fingerprint,
    ) -> Self {
        let mut out = Vec::new();
        let mut push_field = |bytes: &[u8]| {
            out.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
            out.extend_from_slice(bytes);
        };
        push_field(EXECUTION_KEY_DOMAIN);
        push_field(account_id.as_str().as_bytes());
        push_field(kind.stable_name());
        push_field(idempotency_key.0.as_bytes());
        push_field(&u32::from(phase_ordinal).to_le_bytes());
        push_field(phase_kind.stable_name());
        // Fingerprint canonical: version + payload + plan.
        push_field(&fingerprint.version.to_le_bytes());
        let payload = &fingerprint.payload;
        push_field(payload.subject.0.as_bytes());
        for optional_ref in [&payload.object_ref, &payload.token_ref] {
            match optional_ref {
                Some(reference) => {
                    push_field(&[1]);
                    push_field(reference.0.as_bytes());
                }
                None => push_field(&[0]),
            }
        }
        push_field(&payload.subject_epoch.to_le_bytes());
        push_field(&payload.policy_version.to_le_bytes());
        push_field(&(fingerprint.phases.len() as u64).to_le_bytes());
        for spec in &fingerprint.phases {
            match spec {
                PhaseSpec::Work(kind) => {
                    push_field(b"work");
                    push_field(kind.stable_name());
                }
                PhaseSpec::Sleep { seconds } => {
                    push_field(b"sleep");
                    push_field(&seconds.to_le_bytes());
                }
                PhaseSpec::WaitSignal { signal } => {
                    push_field(b"wait-signal");
                    push_field(signal.stable_name());
                }
            }
        }
        Self(out)
    }

    /// Byte canonical để downstream lưu làm khoá dedupe. Không ghi log.
    #[must_use]
    pub fn expose_for_downstream_dedupe(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for ExecutionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ExecutionKey(<redacted>)")
    }
}

/// Biên nhận enqueue: ID job và trạng thái hiện tại. `Debug` chỉ hiện trạng
/// thái.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct EnqueueReceipt {
    job_id: JobId,
    status: JobStatus,
}

impl EnqueueReceipt {
    /// ID job (mới tạo hoặc job cũ khi trùng idempotency).
    #[must_use]
    pub const fn job_id(&self) -> JobId {
        self.job_id
    }

    /// Trạng thái job tại lúc trả biên nhận.
    #[must_use]
    pub const fn status(&self) -> JobStatus {
        self.status
    }
}

impl fmt::Debug for EnqueueReceipt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnqueueReceipt")
            .field("job_id", &"<redacted>")
            .field("status", &self.status)
            .finish()
    }
}

/// Kết quả enqueue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnqueueOutcome {
    /// Job mới được tạo.
    Created(EnqueueReceipt),
    /// Trùng `(account, kind, idempotency_key)` và fingerprint: trả job cũ,
    /// không tốn rate/entropy, không bị chặn bởi trần store.
    Existing(EnqueueReceipt),
}

impl EnqueueOutcome {
    /// Biên nhận của cả hai nhánh.
    #[must_use]
    pub const fn receipt(&self) -> EnqueueReceipt {
        match self {
            Self::Created(receipt) | Self::Existing(receipt) => *receipt,
        }
    }
}

/// Biên nhận claim một phase `Work`. Trường riêng tư: chỉ service dựng
/// được, worker không tự chế fencing/lease được. Giữ biên nhận để
/// heartbeat/complete/fail/release; sau lease hết hạn, cancel, deadline
/// hoặc restart, biên nhận cũ bị từ chối `StaleLease` theo fencing.
#[derive(Clone)]
pub struct ClaimReceipt {
    job_id: JobId,
    account_id: AccountId,
    kind: JobKind,
    version: u32,
    payload: JobPayload,
    phase_ordinal: u16,
    phase_kind: PhaseKind,
    execution_key: ExecutionKey,
    fencing_token: u64,
    lease_expires_at: i64,
    deadline_at: Option<i64>,
    delivery_count: u64,
}

impl ClaimReceipt {
    /// ID job được claim.
    #[must_use]
    pub const fn job_id(&self) -> JobId {
        self.job_id
    }

    /// Tài khoản của job.
    #[must_use]
    pub const fn account_id(&self) -> &AccountId {
        &self.account_id
    }

    /// Loại job.
    #[must_use]
    pub const fn kind(&self) -> JobKind {
        self.kind
    }

    /// Version job.
    #[must_use]
    pub const fn version(&self) -> u32 {
        self.version
    }

    /// Payload đóng của job.
    #[must_use]
    pub const fn payload(&self) -> &JobPayload {
        &self.payload
    }

    /// Ordinal của phase đang claim (0-based, theo plan).
    #[must_use]
    pub const fn phase_ordinal(&self) -> u16 {
        self.phase_ordinal
    }

    /// Loại phase đang claim.
    #[must_use]
    pub const fn phase_kind(&self) -> PhaseKind {
        self.phase_kind
    }

    /// Khoá dedupe ổn định cho hiệu ứng của phase này.
    #[must_use]
    pub const fn execution_key(&self) -> &ExecutionKey {
        &self.execution_key
    }

    /// Fencing token của lease này; tăng mỗi lần claim/cancel/hết lease.
    #[must_use]
    pub const fn fencing_token(&self) -> u64 {
        self.fencing_token
    }

    /// Mốc lease hết hạn; đúng mốc này lease đã hết.
    #[must_use]
    pub const fn lease_expires_at(&self) -> i64 {
        self.lease_expires_at
    }

    /// Deadline cứng của job, nếu có.
    #[must_use]
    pub const fn deadline_at(&self) -> Option<i64> {
        self.deadline_at
    }

    /// Số lần job đã được giao (claim) tính cả lần này.
    #[must_use]
    pub const fn delivery_count(&self) -> u64 {
        self.delivery_count
    }
}

impl fmt::Debug for ClaimReceipt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClaimReceipt")
            .field("kind", &self.kind)
            .field("version", &self.version)
            .field("phase_ordinal", &self.phase_ordinal)
            .field("phase_kind", &self.phase_kind)
            .field("delivery_count", &self.delivery_count)
            .finish_non_exhaustive()
    }
}

/// Kết quả heartbeat.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeartbeatOutcome {
    /// Mốc lease hết hạn mới, không vượt deadline cứng.
    pub lease_expires_at: i64,
}

/// Kết quả `complete_phase`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompleteOutcome {
    /// Checkpoint đã ghi, job tiến sang phase kế tiếp hoặc trạng thái cuối.
    Checkpointed {
        status: JobStatus,
        next_phase_ordinal: Option<u16>,
    },
    /// Cùng biên nhận đã checkpoint phase này trước đó; không ghi lại.
    AlreadyRecorded,
}

/// Kết quả `fail_phase`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailOutcome {
    /// Sẽ retry cùng phase sau backoff.
    RetryScheduled { available_at: i64 },
    /// Hết lượt thử hoặc lỗi permanent: vào dead-letter, không tự hồi sinh.
    DeadLettered { failure_code: FailureCode },
    /// Cùng biên nhận + cùng mã với lần thất bại **gần nhất** đã ghi;
    /// không đếm lại. Chỉ lần thất bại cuối được nhớ: biên nhận của lần
    /// thất bại cũ hơn (đã bị lần thất bại mới hơn thay thế) hoặc cùng
    /// biên nhận nhưng khác mã đều là `StaleLease`, không phải
    /// `AlreadyRecorded`.
    AlreadyRecorded,
}

/// Kết quả `release` (worker deploy/tắt có trật tự).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReleaseOutcome {
    /// Trả job về hàng đợi sau backoff ngắn, không tính lần thất bại.
    Released { available_at: i64 },
    /// Release quá trần cho phase này nên bị tính như một lần thất bại và
    /// áp backoff mũ; `dead_lettered` khi đó cũng là lần thất bại cuối.
    ReleaseLimitCountedAsFailure {
        available_at: Option<i64>,
        dead_lettered: bool,
    },
}

/// Kết quả cancel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CancelOutcome {
    Cancelled,
    /// Job đã cancelled trước đó.
    AlreadyRecorded,
    /// Job đã ở trạng thái cuối khác; cancel không đổi được.
    AlreadyTerminal {
        status: JobStatus,
    },
}

/// Kết quả deliver signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignalOutcome {
    /// Đúng signal đang chờ: workflow tiến đúng một phase.
    Advanced {
        status: JobStatus,
        next_phase_ordinal: Option<u16>,
    },
    /// Cùng khoá sự kiện signal đã được tiêu thụ trước đó **cho chính job
    /// này** (khoá sự kiện signal có phạm vi theo job, không phải toàn cục
    /// hay theo tài khoản: cùng khoá dùng cho job khác là sự kiện độc lập).
    AlreadyRecorded,
}

/// Ảnh chụp trạng thái một job cho lớp gọi nội bộ. Không chứa tài khoản,
/// tham chiếu, khoá hay payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JobView {
    status: JobStatus,
    kind: JobKind,
    version: u32,
    current_phase_ordinal: Option<u16>,
    current_phase_kind: Option<PhaseKind>,
    delivery_count: u64,
    failed_attempts: u64,
    total_attempts: u64,
    available_at: i64,
    lease_expires_at: Option<i64>,
    deadline_at: Option<i64>,
    dead_letter_failure_code: Option<FailureCode>,
}

impl JobView {
    #[must_use]
    pub const fn status(&self) -> JobStatus {
        self.status
    }
    #[must_use]
    pub const fn kind(&self) -> JobKind {
        self.kind
    }
    #[must_use]
    pub const fn version(&self) -> u32 {
        self.version
    }
    /// Ordinal phase hiện tại; `None` khi job đã completed.
    #[must_use]
    pub const fn current_phase_ordinal(&self) -> Option<u16> {
        self.current_phase_ordinal
    }
    /// Loại phase hiện tại nếu là `Work`.
    #[must_use]
    pub const fn current_phase_kind(&self) -> Option<PhaseKind> {
        self.current_phase_kind
    }
    /// Tổng số lần claim đã giao.
    #[must_use]
    pub const fn delivery_count(&self) -> u64 {
        self.delivery_count
    }
    /// Tổng số lần thất bại (nack + lease hết hạn + release quá trần).
    #[must_use]
    pub const fn failed_attempts(&self) -> u64 {
        self.failed_attempts
    }
    /// Tổng số lần giao đã kết thúc bằng checkpoint hoặc thất bại
    /// (release không tính).
    #[must_use]
    pub const fn total_attempts(&self) -> u64 {
        self.total_attempts
    }
    #[must_use]
    pub const fn available_at(&self) -> i64 {
        self.available_at
    }
    #[must_use]
    pub const fn lease_expires_at(&self) -> Option<i64> {
        self.lease_expires_at
    }
    #[must_use]
    pub const fn deadline_at(&self) -> Option<i64> {
        self.deadline_at
    }
    /// Mã thất bại của dead-letter, không có message.
    #[must_use]
    pub const fn dead_letter_failure_code(&self) -> Option<FailureCode> {
        self.dead_letter_failure_code
    }
}

/// Loại event, allowlist đóng.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueEventKind {
    Enqueued,
    Claimed,
    PhaseCheckpointed,
    JobCompleted,
    PhaseFailed,
    LeaseExpired,
    Released,
    DeadLettered,
    Cancelled,
    SignalAdvanced,
    Expired,
    Purged,
}

/// Event nội bộ: chỉ loại event, ID job, ordinal, mã thất bại và thời điểm.
/// Không chứa tài khoản/tham chiếu/khoá/biên nhận; `Debug` còn che ID.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct QueueEvent {
    kind: QueueEventKind,
    job_id: JobId,
    phase_ordinal: Option<u16>,
    failure_code: Option<FailureCode>,
    at_unix_seconds: i64,
}

impl QueueEvent {
    #[must_use]
    pub const fn kind(&self) -> QueueEventKind {
        self.kind
    }
    #[must_use]
    pub const fn job_id(&self) -> JobId {
        self.job_id
    }
    #[must_use]
    pub const fn phase_ordinal(&self) -> Option<u16> {
        self.phase_ordinal
    }
    #[must_use]
    pub const fn failure_code(&self) -> Option<FailureCode> {
        self.failure_code
    }
    #[must_use]
    pub const fn at_unix_seconds(&self) -> i64 {
        self.at_unix_seconds
    }
}

impl fmt::Debug for QueueEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QueueEvent")
            .field("kind", &self.kind)
            .field("phase_ordinal", &self.phase_ordinal)
            .field("failure_code", &self.failure_code)
            .finish_non_exhaustive()
    }
}

/// Lỗi enqueue. Không biến thể nào echo giá trị đầu vào.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum EnqueueError {
    #[error("invalid job version")]
    InvalidVersion,
    #[error("invalid phase plan")]
    InvalidPlan,
    #[error("invalid delay")]
    InvalidDelay,
    #[error("invalid deadline")]
    InvalidDeadline,
    #[error("idempotency key already used with a different job")]
    IdempotencyConflict,
    #[error("enqueue rate limit exceeded")]
    RateLimited,
    #[error("queue store is full")]
    StoreFull,
    #[error("queue store is full for this account")]
    AccountStoreFull,
    #[error("clock out of range")]
    ClockOutOfRange,
    #[error("sequence exhausted")]
    SequenceExhausted,
    #[error(transparent)]
    Entropy(#[from] EntropyUnavailable),
}

/// Lỗi thao tác trên lease/job. `NotFound` dùng chung cho job không tồn tại
/// và job của tài khoản khác để không thành oracle chéo tài khoản.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum QueueError {
    #[error("job not found")]
    NotFound,
    #[error("stale lease")]
    StaleLease,
    #[error("job is not waiting for a signal")]
    NotWaitingSignal,
    #[error("unexpected signal kind")]
    WrongSignalKind,
    #[error("invalid failure code")]
    InvalidFailureCode,
    #[error("clock out of range")]
    ClockOutOfRange,
    #[error("fencing token exhausted")]
    FencingExhausted,
}

/// Lỗi restore snapshot: fail-closed, không dựng service một phần và không
/// echo nội dung snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum RestoreError {
    #[error("unsupported snapshot format version")]
    UnsupportedSnapshotVersion,
    #[error("corrupted queue snapshot")]
    CorruptedSnapshot,
    #[error(transparent)]
    Config(#[from] ConfigError),
}

#[derive(Clone, PartialEq, Eq)]
struct Fingerprint {
    version: u32,
    payload: JobPayload,
    phases: Vec<PhaseSpec>,
    deadline_after_seconds: Option<i64>,
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct IdempotencyScope {
    account_id: AccountId,
    kind: JobKind,
    key: IdempotencyKey,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct RateState {
    window_start: i64,
    count: u32,
}

impl RateState {
    const fn new() -> Self {
        Self {
            window_start: 0,
            count: 0,
        }
    }

    fn effective_count(self, now: i64, window_seconds: i64) -> u32 {
        if now >= self.window_start.saturating_add(window_seconds) {
            0
        } else {
            self.count
        }
    }

    fn consume(&mut self, now: i64, window_seconds: i64) {
        if now >= self.window_start.saturating_add(window_seconds) {
            self.window_start = now;
            self.count = 0;
        }
        self.count = self.count.saturating_add(1);
    }
}

#[derive(Clone)]
struct JobRecord {
    job_id: JobId,
    account_id: AccountId,
    kind: JobKind,
    version: u32,
    payload: JobPayload,
    phases: Vec<PhaseSpec>,
    idempotency_key: IdempotencyKey,
    fingerprint: Fingerprint,
    status: JobStatus,
    current_phase: usize,
    created_seq: u64,
    created_at: i64,
    available_at: i64,
    deadline_at: Option<i64>,
    deadline_after_seconds: Option<i64>,
    lease_expires_at: Option<i64>,
    wake_at: Option<i64>,
    waiting_since: Option<i64>,
    fencing_token: u64,
    delivery_count: u64,
    failed_attempts: u64,
    total_attempts: u64,
    phase_failed_attempts: u32,
    phase_release_count: u32,
    completed_fencing: Vec<Option<u64>>,
    last_failure: Option<(u16, u64, FailureCode)>,
    consumed_signal_keys: Vec<IdempotencyKey>,
    dead_letter_failure_code: Option<FailureCode>,
    terminal_at: Option<i64>,
}

impl JobRecord {
    fn current_spec(&self) -> Option<PhaseSpec> {
        self.phases.get(self.current_phase).copied()
    }

    fn scope(&self) -> IdempotencyScope {
        IdempotencyScope {
            account_id: self.account_id.clone(),
            kind: self.kind,
            key: self.idempotency_key.clone(),
        }
    }

    fn view(&self) -> JobView {
        JobView {
            status: self.status,
            kind: self.kind,
            version: self.version,
            current_phase_ordinal: if self.status == JobStatus::Completed {
                None
            } else {
                u16::try_from(self.current_phase).ok()
            },
            current_phase_kind: self.current_spec().and_then(PhaseSpec::work_kind),
            delivery_count: self.delivery_count,
            failed_attempts: self.failed_attempts,
            total_attempts: self.total_attempts,
            available_at: self.available_at,
            lease_expires_at: self.lease_expires_at,
            deadline_at: self.deadline_at,
            dead_letter_failure_code: self.dead_letter_failure_code,
        }
    }
}

impl fmt::Debug for JobRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JobRecord")
            .field("kind", &self.kind)
            .field("version", &self.version)
            .field("status", &self.status)
            .field("current_phase", &self.current_phase)
            .field("delivery_count", &self.delivery_count)
            .field("failed_attempts", &self.failed_attempts)
            .finish_non_exhaustive()
    }
}

/// Snapshot toàn bộ trạng thái queue để mô phỏng lưu bền/restart. Trường
/// riêng tư; `Debug` chỉ hiện số lượng. Restore kiểm tra fail-closed và
/// **bỏ mọi claim đang leased** (restart): job leased trở về `Ready` với
/// fencing tăng, biên nhận cũ thành stale, phase replay cùng
/// `execution_key`.
///
/// Snapshot là `Clone` chỉ để test/lưu trữ tiện tay: clone rồi restore hai
/// bản là **fork** hai service độc lập cùng claim cùng `execution_key`
/// (downstream dedupe vẫn giữ effectively-once, nhưng checkpoint/fencing
/// hai nhánh không hoà giải được). Lớp gọi phải coi snapshot như bản ghi
/// dùng một lần trong một store nguyên tử có CAS/version, không restore
/// hai nhánh sống song song — cổng production trong README.
#[derive(Clone)]
pub struct QueueSnapshot {
    format_version: u32,
    config: QueueConfig,
    jobs: Vec<JobRecord>,
    idempotency: Vec<(IdempotencyScope, JobId)>,
    next_created_seq: u64,
    high_water_unix_seconds: i64,
    rate_global: RateState,
    rate_by_account: Vec<(AccountId, RateState)>,
    events: Vec<QueueEvent>,
}

impl fmt::Debug for QueueSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QueueSnapshot")
            .field("job_count", &self.jobs.len())
            .field("idempotency_count", &self.idempotency.len())
            .field("event_count", &self.events.len())
            .finish_non_exhaustive()
    }
}

fn push_event(events: &mut VecDeque<QueueEvent>, event: QueueEvent) {
    if events.len() >= MAX_BUFFERED_EVENTS {
        events.pop_front();
    }
    events.push_back(event);
}

fn event(
    kind: QueueEventKind,
    job_id: JobId,
    phase_ordinal: Option<u16>,
    failure_code: Option<FailureCode>,
    at_unix_seconds: i64,
) -> QueueEvent {
    QueueEvent {
        kind,
        job_id,
        phase_ordinal,
        failure_code,
        at_unix_seconds,
    }
}

/// Backoff mũ checked, kẹp trần, cộng jitter đã kẹp, tôn trọng Retry-After
/// tới trần. Trả delay giây trong `0..=backoff_max_seconds`.
fn backoff_delay<J: JitterSource>(
    config: &QueueConfig,
    failed_attempts_for_phase: u32,
    retry_after_seconds: Option<i64>,
    jitter: &mut J,
) -> i64 {
    let exponent = failed_attempts_for_phase.saturating_sub(1).min(31);
    let multiplier = 1i64.checked_shl(exponent).unwrap_or(i64::MAX);
    let base = config
        .backoff_base_seconds
        .checked_mul(multiplier)
        .unwrap_or(i64::MAX)
        .min(config.backoff_max_seconds);
    let jitter_seconds = jitter.jitter_seconds(base).clamp(0, base);
    let mut delay = base
        .saturating_add(jitter_seconds)
        .min(config.backoff_max_seconds);
    if let Some(retry_after) = retry_after_seconds {
        delay = delay.max(retry_after.clamp(0, config.backoff_max_seconds));
    }
    delay
}

/// Tiến qua các phase không cần claim (`Sleep`/`WaitSignal`) bắt đầu tại
/// `entry_at`. Trả `true` nếu job vừa completed.
fn advance_non_work(job: &mut JobRecord, entry_at: i64) -> bool {
    let Some(spec) = job.current_spec() else {
        job.status = JobStatus::Completed;
        job.lease_expires_at = None;
        job.wake_at = None;
        job.waiting_since = None;
        return true;
    };
    match spec {
        PhaseSpec::Work(_) => {
            job.status = JobStatus::Ready;
            job.available_at = entry_at;
            job.lease_expires_at = None;
            job.wake_at = None;
            job.waiting_since = None;
            false
        }
        PhaseSpec::Sleep { seconds } => {
            job.status = JobStatus::Sleeping;
            job.wake_at = Some(entry_at.saturating_add(seconds));
            job.lease_expires_at = None;
            job.waiting_since = None;
            false
        }
        PhaseSpec::WaitSignal { .. } => {
            job.status = JobStatus::WaitingSignal;
            job.waiting_since = Some(entry_at);
            job.lease_expires_at = None;
            job.wake_at = None;
            false
        }
    }
}

/// Ghi một lần thất bại cho phase hiện tại (nack, lease hết hạn, release quá
/// trần). Trả `true` nếu job vào dead-letter.
///
/// Panic-safety: delay/backoff (đường duy nhất gọi jitter tiêm vào) được
/// tính xong **trước** mọi mutate, và caller chỉ ghi `last_failure`/reset
/// bộ đếm release sau khi hàm này trả về. Jitter panic thì job giữ nguyên
/// trạng thái lease/fencing/attempt cũ — không kẹt `Leased` mất
/// `lease_expires_at`, snapshot vẫn restore được, gọi lại vẫn đúng.
fn record_failure<J: JitterSource>(
    job: &mut JobRecord,
    config: &QueueConfig,
    code: FailureCode,
    retry_after_seconds: Option<i64>,
    failure_at: i64,
    jitter: &mut J,
) -> bool {
    let next_phase_failed_attempts = job.phase_failed_attempts.saturating_add(1);
    let dead = code.is_permanent() || next_phase_failed_attempts >= config.max_attempts;
    // Tính delay trước khi mutate bất cứ trường nào: jitter panic ở đây
    // để job nguyên vẹn.
    let delay = if dead {
        None
    } else {
        Some(backoff_delay(
            config,
            next_phase_failed_attempts,
            retry_after_seconds,
            jitter,
        ))
    };
    job.phase_failed_attempts = next_phase_failed_attempts;
    job.failed_attempts = job.failed_attempts.saturating_add(1);
    job.total_attempts = job.total_attempts.saturating_add(1);
    job.lease_expires_at = None;
    job.fencing_token = next_fencing(job.fencing_token);
    match delay {
        None => {
            job.status = JobStatus::DeadLettered;
            job.dead_letter_failure_code = Some(code);
            job.terminal_at = Some(failure_at);
            job.wake_at = None;
            job.waiting_since = None;
            true
        }
        Some(delay) => {
            job.status = JobStatus::Ready;
            job.available_at = failure_at.saturating_add(delay);
            false
        }
    }
}

/// Áp các chuyển trạng thái theo thời gian cho một job theo **trình tự
/// thời gian xảy ra**, không theo lúc reap muộn: sleep xong trước deadline
/// thì phần đã hoàn thành trước deadline được giữ (chuỗi sleep tính từ
/// từng mốc wake, `terminal_at` của job completed bằng wake cuối), lease
/// hết hạn trước deadline tính thất bại tại mốc hết lease, rồi deadline
/// cứng mới cắt phần còn lại tại đúng mốc deadline. Sleep/lease kết thúc
/// đúng tại deadline thì deadline thắng (chưa xong *trước* deadline).
fn reap_job<J: JitterSource>(
    job: &mut JobRecord,
    config: &QueueConfig,
    jitter: &mut J,
    now: i64,
    events: &mut VecDeque<QueueEvent>,
) {
    if job.status.is_terminal() {
        return;
    }
    // 1) Sleep đã tới hạn và xong trước deadline: tiến từng phase từ mốc
    // wake của nó, kể cả khi reap diễn ra sau deadline.
    while job.status == JobStatus::Sleeping {
        let Some(wake_at) = job.wake_at else { break };
        if now < wake_at || job.deadline_at.is_some_and(|deadline| wake_at >= deadline) {
            break;
        }
        job.current_phase = job.current_phase.saturating_add(1);
        job.phase_failed_attempts = 0;
        job.phase_release_count = 0;
        job.wake_at = None;
        job.last_failure = None;
        if advance_non_work(job, wake_at) {
            job.terminal_at = Some(wake_at);
            push_event(
                events,
                event(
                    QueueEventKind::JobCompleted,
                    job.job_id,
                    None,
                    None,
                    wake_at,
                ),
            );
            return;
        }
    }
    // 2) Lease hết hạn trước deadline: tính thất bại đúng một lần cho epoch
    // lease đó tại mốc hết lease (jitter panic để job nguyên leased, xem
    // record_failure). Dead-letter tại mốc đó thì deadline không cắt nữa.
    if job.status == JobStatus::Leased
        && let Some(lease_expires_at) = job.lease_expires_at
        && now >= lease_expires_at
        && job
            .deadline_at
            .is_none_or(|deadline| lease_expires_at < deadline)
    {
        let ordinal = u16::try_from(job.current_phase).ok();
        let fencing = job.fencing_token;
        let dead = record_failure(
            job,
            config,
            FailureCode::LeaseExpired,
            None,
            lease_expires_at,
            jitter,
        );
        job.last_failure = ordinal.map(|o| (o, fencing, FailureCode::LeaseExpired));
        push_event(
            events,
            event(
                if dead {
                    QueueEventKind::DeadLettered
                } else {
                    QueueEventKind::LeaseExpired
                },
                job.job_id,
                ordinal,
                Some(FailureCode::LeaseExpired),
                lease_expires_at,
            ),
        );
        if dead {
            return;
        }
    }
    // 3) Deadline cứng cắt phần chưa xong tại đúng mốc deadline.
    if let Some(deadline_at) = job.deadline_at
        && now >= deadline_at
    {
        job.status = JobStatus::Expired;
        job.terminal_at = Some(deadline_at);
        job.lease_expires_at = None;
        job.wake_at = None;
        job.waiting_since = None;
        job.fencing_token = next_fencing(job.fencing_token);
        push_event(
            events,
            event(
                QueueEventKind::Expired,
                job.job_id,
                u16::try_from(job.current_phase).ok(),
                None,
                deadline_at,
            ),
        );
    }
}

/// Dịch vụ queue/workflow trong bộ nhớ, một tiến trình. Entropy, đồng hồ và
/// jitter tiêm qua trait; mọi thao tác qua `&mut self` nên claim/checkpoint/
/// fencing không xen kẽ trong một tiến trình. Đa tiến trình cần CSDL nguyên
/// tử (cổng production trong README).
pub struct QueueService<R, C, J> {
    config: QueueConfig,
    random: R,
    clock: C,
    jitter: J,
    jobs: HashMap<JobId, JobRecord>,
    idempotency: HashMap<IdempotencyScope, JobId>,
    next_created_seq: u64,
    /// Mốc thời gian lớn nhất đã quan sát. Đồng hồ lùi không kéo lease,
    /// cửa sổ rate hay deadline về quá khứ: thời gian hiệu dụng không bao
    /// giờ nhỏ hơn mốc này.
    high_water_unix_seconds: i64,
    rate_global: RateState,
    rate_by_account: HashMap<AccountId, RateState>,
    events: VecDeque<QueueEvent>,
}

impl<R: RandomSource, C: Clock, J: JitterSource> QueueService<R, C, J> {
    /// Tạo service với cấu hình đã kiểm biên.
    ///
    /// # Errors
    ///
    /// Trả [`ConfigError`] khi cấu hình ngoài biên.
    pub fn new(config: QueueConfig, random: R, clock: C, jitter: J) -> Result<Self, ConfigError> {
        config.validate()?;
        Ok(Self {
            config,
            random,
            clock,
            jitter,
            jobs: HashMap::new(),
            idempotency: HashMap::new(),
            next_created_seq: 1,
            high_water_unix_seconds: 0,
            rate_global: RateState::new(),
            rate_by_account: HashMap::new(),
            events: VecDeque::new(),
        })
    }

    /// Cấu hình đang dùng.
    #[must_use]
    pub const fn config(&self) -> QueueConfig {
        self.config
    }

    /// Số job đang lưu, gồm dead-letter và tombstone chưa purge.
    #[must_use]
    pub fn job_count(&self) -> usize {
        self.jobs.len()
    }

    /// Lấy và xoá các event đã tích luỹ (allowlist, không chứa dữ liệu nhạy
    /// cảm). Lớp gọi phải drain định kỳ; hàng đợi đầy thì bỏ event cũ nhất.
    pub fn drain_events(&mut self) -> Vec<QueueEvent> {
        self.events.drain(..).collect()
    }

    /// Đọc đồng hồ đúng một lần, từ chối thời gian âm, áp high-water.
    fn effective_now(&mut self) -> Result<i64, QueueError> {
        let raw = self.clock.now_unix_seconds();
        if raw < 0 {
            return Err(QueueError::ClockOutOfRange);
        }
        self.high_water_unix_seconds = self.high_water_unix_seconds.max(raw);
        Ok(self.high_water_unix_seconds)
    }

    fn reap_all(&mut self, now: i64) {
        let config = self.config;
        for job in self.jobs.values_mut() {
            reap_job(job, &config, &mut self.jitter, now, &mut self.events);
        }
    }

    fn reap_one(&mut self, job_id: JobId, now: i64) {
        let config = self.config;
        if let Some(job) = self.jobs.get_mut(&job_id) {
            reap_job(job, &config, &mut self.jitter, now, &mut self.events);
        }
    }

    /// Kiểm phần request nằm trong fingerprint (version/plan/deadline
    /// tương đối) trước khi tra idempotency.
    fn validate_fingerprint_request(&self, request: &EnqueueRequest) -> Result<(), EnqueueError> {
        if request.version == 0 {
            return Err(EnqueueError::InvalidVersion);
        }
        if request.phases.is_empty() || request.phases.len() > self.config.max_phases {
            return Err(EnqueueError::InvalidPlan);
        }
        for spec in &request.phases {
            if let PhaseSpec::Sleep { seconds } = spec
                && (*seconds < 1 || *seconds > self.config.max_sleep_seconds)
            {
                return Err(EnqueueError::InvalidPlan);
            }
        }
        if let Some(deadline_after) = request.deadline_after_seconds
            && !(1..=MAX_DEADLINE_AFTER_SECONDS).contains(&deadline_after)
        {
            return Err(EnqueueError::InvalidDeadline);
        }
        Ok(())
    }

    /// Kiểm delay **sau** nhánh trùng đúng fingerprint: delay không nằm
    /// trong fingerprint nên retry trùng với delay khác — kể cả delay
    /// `>= deadline_after` hay vượt trần delay — vẫn trả `Existing`, không
    /// bị validate delay chặn. Chỉ job mới/conflict mới qua kiểm này.
    fn validate_delay(&self, request: &EnqueueRequest) -> Result<(), EnqueueError> {
        if request.delay_seconds < 0 || request.delay_seconds > self.config.max_delay_seconds {
            return Err(EnqueueError::InvalidDelay);
        }
        if let Some(deadline_after) = request.deadline_after_seconds
            && deadline_after <= request.delay_seconds
        {
            return Err(EnqueueError::InvalidDeadline);
        }
        Ok(())
    }

    /// Dọn mục rate theo tài khoản đã hết cửa sổ để map không phình mãi
    /// theo số tài khoản từng enqueue.
    fn cleanup_rate_map(&mut self, now: i64) {
        let window = self.config.rate_window_seconds;
        self.rate_by_account
            .retain(|_, state| now < state.window_start.saturating_add(window));
    }

    /// Purge tối đa `batch_limit` tombstone terminal đã quá retention
    /// (trừ dead-letter), kèm mục idempotency. Caller reap trước.
    fn purge_expired_terminal(&mut self, now: i64, batch_limit: usize) -> usize {
        let retention = self.config.retention_seconds;
        let mut purgeable: Vec<(i64, u64, JobId)> = self
            .jobs
            .values()
            .filter(|job| {
                matches!(
                    job.status,
                    JobStatus::Completed | JobStatus::Cancelled | JobStatus::Expired
                ) && job
                    .terminal_at
                    .is_some_and(|terminal_at| terminal_at.saturating_add(retention) <= now)
            })
            .map(|job| (job.terminal_at.unwrap_or(now), job.created_seq, job.job_id))
            .collect();
        purgeable.sort_unstable_by_key(|(terminal_at, seq, _)| (*terminal_at, *seq));
        let mut purged = 0usize;
        for (_, _, job_id) in purgeable.into_iter().take(batch_limit) {
            if let Some(job) = self.jobs.remove(&job_id) {
                self.idempotency.remove(&job.scope());
                purged += 1;
                push_event(
                    &mut self.events,
                    event(QueueEventKind::Purged, job_id, None, None, now),
                );
            }
        }
        purged
    }

    fn consume_enqueue_rate(
        &mut self,
        account_id: &AccountId,
        now: i64,
    ) -> Result<(), EnqueueError> {
        let window = self.config.rate_window_seconds;
        let account_count = self
            .rate_by_account
            .get(account_id)
            .map_or(0, |state| state.effective_count(now, window));
        let global_count = self.rate_global.effective_count(now, window);
        if account_count >= self.config.rate_per_account || global_count >= self.config.rate_global
        {
            return Err(EnqueueError::RateLimited);
        }
        self.rate_global.consume(now, window);
        self.rate_by_account
            .entry(account_id.clone())
            .or_insert_with(RateState::new)
            .consume(now, window);
        Ok(())
    }

    /// Enqueue một job, hoặc trả job cũ khi trùng idempotency.
    ///
    /// Thứ tự kiểm tra có chủ đích: trùng đúng fingerprint trả `Existing`
    /// ngay (không tốn rate/entropy, không bị trần store hay validate
    /// delay chặn — delay không nằm trong fingerprint); job mới và
    /// conflict đều qua rate limit trước, nên khi hết rate, caller không
    /// phân biệt được conflict với job mới (không thành oracle dò khoá).
    /// Rate bị tiêu thụ cho cả lần enqueue mới thất bại sau đó (đầy store,
    /// hết entropy) để chống dò/lạm dụng. Trước khi kiểm trần store, job
    /// mới reap toàn bộ queue và purge tombstone đã quá retention, nên
    /// tombstone purge được không chặn enqueue mới; map rate theo tài
    /// khoản cũng được dọn mục hết cửa sổ ở mỗi enqueue.
    ///
    /// # Errors
    ///
    /// Xem [`EnqueueError`]; không lỗi nào echo đầu vào.
    pub fn enqueue(&mut self, request: EnqueueRequest) -> Result<EnqueueOutcome, EnqueueError> {
        self.validate_fingerprint_request(&request)?;
        let now = self
            .effective_now()
            .map_err(|_| EnqueueError::ClockOutOfRange)?;
        self.cleanup_rate_map(now);
        let scope = IdempotencyScope {
            account_id: request.account_id.clone(),
            kind: request.kind,
            key: request.idempotency_key.clone(),
        };
        let fingerprint = Fingerprint {
            version: request.version,
            payload: request.payload.clone(),
            phases: request.phases.clone(),
            deadline_after_seconds: request.deadline_after_seconds,
        };
        if let Some(existing_id) = self.idempotency.get(&scope).copied() {
            let is_exact = self
                .jobs
                .get(&existing_id)
                .is_some_and(|job| job.fingerprint == fingerprint);
            if is_exact {
                self.reap_one(existing_id, now);
                let status = self
                    .jobs
                    .get(&existing_id)
                    .map_or(JobStatus::Expired, |job| job.status);
                return Ok(EnqueueOutcome::Existing(EnqueueReceipt {
                    job_id: existing_id,
                    status,
                }));
            }
            self.validate_delay(&request)?;
            self.consume_enqueue_rate(&request.account_id, now)?;
            return Err(EnqueueError::IdempotencyConflict);
        }
        self.validate_delay(&request)?;
        self.consume_enqueue_rate(&request.account_id, now)?;
        // Reap + purge tombstone quá retention trước trần store: job vừa
        // completed/expired theo trình tự thời gian và tombstone cũ không
        // còn chiếm chỗ của job mới. Dead-letter không purge.
        self.reap_all(now);
        let _ = self.purge_expired_terminal(now, usize::MAX);
        if self.jobs.len() >= self.config.max_total_jobs {
            return Err(EnqueueError::StoreFull);
        }
        let account_jobs = self
            .jobs
            .values()
            .filter(|job| job.account_id == request.account_id)
            .count();
        if account_jobs >= self.config.max_jobs_per_account {
            return Err(EnqueueError::AccountStoreFull);
        }
        let entry_at = now
            .checked_add(request.delay_seconds)
            .ok_or(EnqueueError::ClockOutOfRange)?;
        let deadline_at = match request.deadline_after_seconds {
            Some(deadline_after) => Some(
                now.checked_add(deadline_after)
                    .ok_or(EnqueueError::ClockOutOfRange)?,
            ),
            None => None,
        };
        // Tổng sleep trong plan phải cộng được từ mốc bắt đầu, tránh wake
        // tràn số âm thầm.
        let mut cursor = entry_at;
        for spec in &request.phases {
            if let PhaseSpec::Sleep { seconds } = spec {
                cursor = cursor
                    .checked_add(*seconds)
                    .ok_or(EnqueueError::ClockOutOfRange)?;
            }
        }
        if self.next_created_seq == u64::MAX {
            return Err(EnqueueError::SequenceExhausted);
        }
        let job_id = self.draw_job_id()?;
        let created_seq = self.next_created_seq;
        self.next_created_seq += 1;
        let phase_count = request.phases.len();
        let mut job = JobRecord {
            job_id,
            account_id: request.account_id,
            kind: request.kind,
            version: request.version,
            payload: request.payload,
            phases: request.phases,
            idempotency_key: request.idempotency_key,
            fingerprint,
            status: JobStatus::Ready,
            current_phase: 0,
            created_seq,
            created_at: now,
            available_at: entry_at,
            deadline_at,
            deadline_after_seconds: request.deadline_after_seconds,
            lease_expires_at: None,
            wake_at: None,
            waiting_since: None,
            fencing_token: 0,
            delivery_count: 0,
            failed_attempts: 0,
            total_attempts: 0,
            phase_failed_attempts: 0,
            phase_release_count: 0,
            completed_fencing: vec![None; phase_count],
            last_failure: None,
            consumed_signal_keys: Vec::new(),
            dead_letter_failure_code: None,
            terminal_at: None,
        };
        advance_non_work(&mut job, entry_at);
        self.idempotency.insert(scope, job_id);
        self.jobs.insert(job_id, job);
        push_event(
            &mut self.events,
            event(QueueEventKind::Enqueued, job_id, Some(0), None, now),
        );
        let status = self
            .jobs
            .get(&job_id)
            .map_or(JobStatus::Ready, |job| job.status);
        Ok(EnqueueOutcome::Created(EnqueueReceipt { job_id, status }))
    }

    fn draw_job_id(&mut self) -> Result<JobId, EnqueueError> {
        for _ in 0..MAX_ID_DRAWS {
            let mut bytes = [0u8; ID_BYTES];
            self.random.fill_bytes(&mut bytes)?;
            if bytes == [0; ID_BYTES] {
                continue;
            }
            let job_id = JobId(bytes);
            if !self.jobs.contains_key(&job_id) {
                return Ok(job_id);
            }
        }
        Err(EntropyUnavailable.into())
    }

    /// Claim phase `Work` sẵn sàng nhất theo FIFO `(available_at,
    /// created_seq)`, trong khoảng version worker hỗ trợ và các trần
    /// in-flight toàn cục/tài khoản/loại. Job của tài khoản/loại đã chạm
    /// trần bị bỏ qua để job khác tiến lên, không chặn đầu hàng; job cạn
    /// fencing (`>= u64::MAX - 1`) cũng bị bỏ qua như vậy, không chặn
    /// claim của job khác và không bao giờ được giao với fencing tái dùng.
    /// Đồng hồ đọc đúng một lần; lease hết hạn/deadline/sleep tới hạn
    /// được reap trước khi chọn.
    ///
    /// # Errors
    ///
    /// [`QueueError::ClockOutOfRange`] khi đồng hồ âm/tràn.
    pub fn claim(
        &mut self,
        worker: WorkerCapabilities,
    ) -> Result<Option<ClaimReceipt>, QueueError> {
        let now = self.effective_now()?;
        self.reap_all(now);
        let lease_until = now
            .checked_add(self.config.lease_seconds)
            .ok_or(QueueError::ClockOutOfRange)?;

        let mut inflight_global = 0usize;
        let mut inflight_by_account: HashMap<AccountId, usize> = HashMap::new();
        let mut inflight_by_kind: HashMap<JobKind, usize> = HashMap::new();
        for job in self.jobs.values() {
            if job.status == JobStatus::Leased {
                inflight_global += 1;
                *inflight_by_account
                    .entry(job.account_id.clone())
                    .or_insert(0) += 1;
                *inflight_by_kind.entry(job.kind).or_insert(0) += 1;
            }
        }
        if inflight_global >= self.config.max_inflight_global {
            return Ok(None);
        }

        let mut candidates: Vec<(i64, u64, JobId)> = self
            .jobs
            .values()
            .filter(|job| {
                job.status == JobStatus::Ready
                    && job.available_at <= now
                    && job.fencing_token < FENCING_EXHAUSTED
                    && job.delivery_count < u64::MAX
                    && worker.supports(job.version)
                    && job.current_spec().is_some_and(|s| s.work_kind().is_some())
            })
            .map(|job| (job.available_at, job.created_seq, job.job_id))
            .collect();
        candidates.sort_unstable_by_key(|(available_at, seq, _)| (*available_at, *seq));

        let mut chosen = None;
        for (_, _, job_id) in candidates {
            let Some(job) = self.jobs.get(&job_id) else {
                continue;
            };
            if inflight_by_account
                .get(&job.account_id)
                .copied()
                .unwrap_or(0)
                >= self.config.max_inflight_per_account
            {
                continue;
            }
            if inflight_by_kind.get(&job.kind).copied().unwrap_or(0)
                >= self.config.max_inflight_per_kind
            {
                continue;
            }
            chosen = Some(job_id);
            break;
        }
        let Some(job_id) = chosen else {
            return Ok(None);
        };
        let job = self.jobs.get_mut(&job_id).ok_or(QueueError::NotFound)?;
        let phase_kind = job
            .current_spec()
            .and_then(PhaseSpec::work_kind)
            .ok_or(QueueError::NotFound)?;
        job.fencing_token = job
            .fencing_token
            .checked_add(1)
            .ok_or(QueueError::FencingExhausted)?;
        job.delivery_count = job.delivery_count.saturating_add(1);
        job.status = JobStatus::Leased;
        job.lease_expires_at = Some(match job.deadline_at {
            Some(deadline_at) => lease_until.min(deadline_at),
            None => lease_until,
        });
        let phase_ordinal = u16::try_from(job.current_phase).unwrap_or(u16::MAX);
        let receipt = ClaimReceipt {
            job_id,
            account_id: job.account_id.clone(),
            kind: job.kind,
            version: job.version,
            payload: job.payload.clone(),
            phase_ordinal,
            phase_kind,
            execution_key: ExecutionKey::derive(
                &job.account_id,
                job.kind,
                &job.idempotency_key,
                phase_ordinal,
                phase_kind,
                &job.fingerprint,
            ),
            fencing_token: job.fencing_token,
            lease_expires_at: job.lease_expires_at.unwrap_or(lease_until),
            deadline_at: job.deadline_at,
            delivery_count: job.delivery_count,
        };
        push_event(
            &mut self.events,
            event(
                QueueEventKind::Claimed,
                job_id,
                Some(phase_ordinal),
                None,
                now,
            ),
        );
        Ok(Some(receipt))
    }
}

impl<R: RandomSource, C: Clock, J: JitterSource> QueueService<R, C, J> {
    /// Kiểm biên nhận còn là lease hiện hành không, sau khi reap job đó.
    /// Mọi lệch lạc (job mất, khác tài khoản/ordinal, fencing cũ, lease đã
    /// hết, job đã terminal) đều là `StaleLease` trừ các nhánh
    /// `AlreadyRecorded` được kiểm trước ở complete/fail.
    fn validate_lease(&mut self, receipt: &ClaimReceipt, now: i64) -> Result<(), QueueError> {
        self.reap_one(receipt.job_id, now);
        let job = self
            .jobs
            .get(&receipt.job_id)
            .ok_or(QueueError::StaleLease)?;
        let ordinal_matches =
            u16::try_from(job.current_phase).is_ok_and(|o| o == receipt.phase_ordinal);
        if job.account_id != receipt.account_id
            || job.kind != receipt.kind
            || job.status != JobStatus::Leased
            || job.fencing_token != receipt.fencing_token
            || !ordinal_matches
            || job.lease_expires_at.is_none_or(|expiry| now >= expiry)
        {
            return Err(QueueError::StaleLease);
        }
        Ok(())
    }

    /// Gia hạn lease của biên nhận còn hiệu lực tới `now + lease`, không
    /// vượt deadline cứng. Đúng mốc hết lease là đã hết: heartbeat sau đó
    /// (kể cả zombie fencing cũ) bị `StaleLease`. Lát này **không có trần
    /// tổng** cho heartbeat/tổng thời gian lease của một lần giao: worker
    /// còn sống có thể heartbeat mãi (tới deadline nếu có) và giữ job
    /// vô hạn — trần tổng là cổng production chờ Lead/PO chốt (README).
    ///
    /// # Errors
    ///
    /// [`QueueError::StaleLease`] hoặc [`QueueError::ClockOutOfRange`].
    pub fn heartbeat(&mut self, receipt: &ClaimReceipt) -> Result<HeartbeatOutcome, QueueError> {
        let now = self.effective_now()?;
        self.validate_lease(receipt, now)?;
        let lease_until = now
            .checked_add(self.config.lease_seconds)
            .ok_or(QueueError::ClockOutOfRange)?;
        let job = self
            .jobs
            .get_mut(&receipt.job_id)
            .ok_or(QueueError::StaleLease)?;
        let new_expiry = match job.deadline_at {
            Some(deadline_at) => lease_until.min(deadline_at),
            None => lease_until,
        };
        job.lease_expires_at = Some(new_expiry);
        Ok(HeartbeatOutcome {
            lease_expires_at: new_expiry,
        })
    }

    /// Checkpoint/ack phase đang claim: ghi phase đã hoàn thành rồi mới
    /// tiến sang phase kế tiếp (sleep/wait/work) hoặc `Completed`. Phase đã
    /// checkpoint không bao giờ claim lại, kể cả sau snapshot/restore. Gọi
    /// lại cùng biên nhận trả `AlreadyRecorded`; biên nhận zombie của cùng
    /// phase nhưng fencing khác vẫn `StaleLease`.
    ///
    /// # Errors
    ///
    /// [`QueueError::StaleLease`] hoặc [`QueueError::ClockOutOfRange`].
    pub fn complete_phase(
        &mut self,
        receipt: &ClaimReceipt,
    ) -> Result<CompleteOutcome, QueueError> {
        let now = self.effective_now()?;
        self.reap_one(receipt.job_id, now);
        if let Some(job) = self.jobs.get(&receipt.job_id) {
            let recorded = job.account_id == receipt.account_id
                && job.kind == receipt.kind
                && job
                    .completed_fencing
                    .get(usize::from(receipt.phase_ordinal))
                    .copied()
                    .flatten()
                    == Some(receipt.fencing_token);
            if recorded {
                return Ok(CompleteOutcome::AlreadyRecorded);
            }
        }
        self.validate_lease(receipt, now)?;
        let job = self
            .jobs
            .get_mut(&receipt.job_id)
            .ok_or(QueueError::StaleLease)?;
        if let Some(slot) = job
            .completed_fencing
            .get_mut(usize::from(receipt.phase_ordinal))
        {
            *slot = Some(receipt.fencing_token);
        }
        job.total_attempts = job.total_attempts.saturating_add(1);
        job.lease_expires_at = None;
        job.fencing_token = next_fencing(job.fencing_token);
        job.current_phase = job.current_phase.saturating_add(1);
        job.phase_failed_attempts = 0;
        job.phase_release_count = 0;
        job.last_failure = None;
        let completed = advance_non_work(job, now);
        if completed {
            job.terminal_at = Some(now);
        }
        let status = job.status;
        let next_phase_ordinal = if completed {
            None
        } else {
            u16::try_from(job.current_phase).ok()
        };
        push_event(
            &mut self.events,
            event(
                if completed {
                    QueueEventKind::JobCompleted
                } else {
                    QueueEventKind::PhaseCheckpointed
                },
                receipt.job_id,
                Some(receipt.phase_ordinal),
                None,
                now,
            ),
        );
        Ok(CompleteOutcome::Checkpointed {
            status,
            next_phase_ordinal,
        })
    }

    /// Nack phase đang claim với mã thất bại đóng. Lỗi permanent hoặc hết
    /// `max_attempts` cho phase này thì dead-letter; còn lại retry cùng
    /// phase sau backoff mũ + jitter kẹp, tôn trọng `retry_after_seconds`
    /// tới trần backoff. Gọi lại cùng biên nhận + cùng mã với lần thất
    /// bại **gần nhất** trả `AlreadyRecorded`, không đếm lại; lần thất bại
    /// cũ hơn đã bị thay thế (hoặc cùng biên nhận khác mã) là
    /// `StaleLease`. `FailureCode::LeaseExpired` là mã
    /// nội bộ của service, worker trình ra bị từ chối.
    ///
    /// # Errors
    ///
    /// [`QueueError::StaleLease`], [`QueueError::InvalidFailureCode`] hoặc
    /// [`QueueError::ClockOutOfRange`].
    pub fn fail_phase(
        &mut self,
        receipt: &ClaimReceipt,
        failure_code: FailureCode,
        retry_after_seconds: Option<i64>,
    ) -> Result<FailOutcome, QueueError> {
        if failure_code == FailureCode::LeaseExpired {
            return Err(QueueError::InvalidFailureCode);
        }
        let now = self.effective_now()?;
        self.reap_one(receipt.job_id, now);
        if let Some(job) = self.jobs.get(&receipt.job_id) {
            let recorded = job.account_id == receipt.account_id
                && job.kind == receipt.kind
                && job.last_failure
                    == Some((receipt.phase_ordinal, receipt.fencing_token, failure_code));
            if recorded {
                return Ok(FailOutcome::AlreadyRecorded);
            }
        }
        self.validate_lease(receipt, now)?;
        let config = self.config;
        let job = self
            .jobs
            .get_mut(&receipt.job_id)
            .ok_or(QueueError::StaleLease)?;
        let dead = record_failure(
            job,
            &config,
            failure_code,
            retry_after_seconds,
            now,
            &mut self.jitter,
        );
        // Chỉ ghi last_failure sau khi record_failure xong: jitter panic
        // không để lại dấu vết dở dang.
        job.last_failure = Some((receipt.phase_ordinal, receipt.fencing_token, failure_code));
        let available_at = job.available_at;
        push_event(
            &mut self.events,
            event(
                if dead {
                    QueueEventKind::DeadLettered
                } else {
                    QueueEventKind::PhaseFailed
                },
                receipt.job_id,
                Some(receipt.phase_ordinal),
                Some(failure_code),
                now,
            ),
        );
        if dead {
            Ok(FailOutcome::DeadLettered { failure_code })
        } else {
            Ok(FailOutcome::RetryScheduled { available_at })
        }
    }

    /// Trả phase đang claim về hàng đợi khi worker deploy/tắt có trật tự.
    /// Không tính lần thất bại, nhưng áp backoff ngắn chống vòng lặp nóng
    /// và trần release cho một phase (`max_attempts`): release vượt trần bị
    /// tính như một lần thất bại với backoff mũ.
    ///
    /// # Errors
    ///
    /// [`QueueError::StaleLease`] hoặc [`QueueError::ClockOutOfRange`].
    pub fn release(&mut self, receipt: &ClaimReceipt) -> Result<ReleaseOutcome, QueueError> {
        let now = self.effective_now()?;
        self.validate_lease(receipt, now)?;
        let config = self.config;
        let job = self
            .jobs
            .get_mut(&receipt.job_id)
            .ok_or(QueueError::StaleLease)?;
        if job.phase_release_count >= config.max_attempts {
            let dead = record_failure(
                job,
                &config,
                FailureCode::LeaseExpired,
                None,
                now,
                &mut self.jitter,
            );
            // Reset/ghi dấu vết sau record_failure: jitter panic giữ
            // nguyên trần release và lease để gọi lại đúng.
            job.phase_release_count = 0;
            job.last_failure = Some((
                receipt.phase_ordinal,
                receipt.fencing_token,
                FailureCode::LeaseExpired,
            ));
            let available_at = if dead { None } else { Some(job.available_at) };
            push_event(
                &mut self.events,
                event(
                    if dead {
                        QueueEventKind::DeadLettered
                    } else {
                        QueueEventKind::PhaseFailed
                    },
                    receipt.job_id,
                    Some(receipt.phase_ordinal),
                    Some(FailureCode::LeaseExpired),
                    now,
                ),
            );
            return Ok(ReleaseOutcome::ReleaseLimitCountedAsFailure {
                available_at,
                dead_lettered: dead,
            });
        }
        job.phase_release_count = job.phase_release_count.saturating_add(1);
        job.lease_expires_at = None;
        job.fencing_token = next_fencing(job.fencing_token);
        job.status = JobStatus::Ready;
        job.available_at = now.saturating_add(config.backoff_base_seconds);
        let available_at = job.available_at;
        push_event(
            &mut self.events,
            event(
                QueueEventKind::Released,
                receipt.job_id,
                Some(receipt.phase_ordinal),
                None,
                now,
            ),
        );
        Ok(ReleaseOutcome::Released { available_at })
    }

    /// Huỷ job của đúng tài khoản: tăng fencing để cắt claim đang bay và
    /// signal về sau. Cancel là hợp tác (cooperative): hiệu ứng worker đã
    /// gây ra trước khi biết cancel không tự hoàn tác được; worker phải
    /// kiểm epoch/policy và downstream dedupe theo `execution_key`.
    ///
    /// # Errors
    ///
    /// [`QueueError::NotFound`] cho job không tồn tại hoặc của tài khoản
    /// khác (không phân biệt), [`QueueError::ClockOutOfRange`].
    pub fn cancel(
        &mut self,
        account_id: &AccountId,
        job_id: JobId,
    ) -> Result<CancelOutcome, QueueError> {
        let now = self.effective_now()?;
        self.reap_one(job_id, now);
        let job = self.jobs.get_mut(&job_id).ok_or(QueueError::NotFound)?;
        if job.account_id != *account_id {
            return Err(QueueError::NotFound);
        }
        match job.status {
            JobStatus::Cancelled => Ok(CancelOutcome::AlreadyRecorded),
            status if status.is_terminal() => Ok(CancelOutcome::AlreadyTerminal { status }),
            _ => {
                let ordinal = u16::try_from(job.current_phase).ok();
                job.fencing_token = next_fencing(job.fencing_token);
                job.status = JobStatus::Cancelled;
                job.terminal_at = Some(now);
                job.lease_expires_at = None;
                job.wake_at = None;
                job.waiting_since = None;
                push_event(
                    &mut self.events,
                    event(QueueEventKind::Cancelled, job_id, ordinal, None, now),
                );
                Ok(CancelOutcome::Cancelled)
            }
        }
    }

    /// Giao signal cho job đang `WaitingSignal`. Đúng loại signal và đúng
    /// tài khoản mới tiến đúng một phase; khoá sự kiện signal đã tiêu thụ
    /// **cho chính job này** thì giao lại trả `AlreadyRecorded` và không
    /// tiến thêm, kể cả khi phase kế tiếp cũng chờ cùng loại signal.
    /// Khoá sự kiện có phạm vi theo job: cùng khoá giao cho job khác là
    /// sự kiện độc lập. Signal sai loại không tiêu thụ khoá sự kiện.
    ///
    /// # Errors
    ///
    /// [`QueueError::NotFound`] (gồm job của tài khoản khác),
    /// [`QueueError::NotWaitingSignal`], [`QueueError::WrongSignalKind`],
    /// [`QueueError::ClockOutOfRange`].
    pub fn deliver_signal(
        &mut self,
        account_id: &AccountId,
        job_id: JobId,
        signal: SignalKind,
        signal_event_key: &IdempotencyKey,
    ) -> Result<SignalOutcome, QueueError> {
        let now = self.effective_now()?;
        self.reap_one(job_id, now);
        let job = self.jobs.get_mut(&job_id).ok_or(QueueError::NotFound)?;
        if job.account_id != *account_id {
            return Err(QueueError::NotFound);
        }
        if job.consumed_signal_keys.contains(signal_event_key) {
            return Ok(SignalOutcome::AlreadyRecorded);
        }
        if job.status != JobStatus::WaitingSignal
            || job.waiting_since.is_none_or(|since| now < since)
        {
            return Err(QueueError::NotWaitingSignal);
        }
        let expected = match job.current_spec() {
            Some(PhaseSpec::WaitSignal { signal: expected }) => expected,
            _ => return Err(QueueError::NotWaitingSignal),
        };
        if expected != signal {
            return Err(QueueError::WrongSignalKind);
        }
        let ordinal = u16::try_from(job.current_phase).ok();
        job.consumed_signal_keys.push(signal_event_key.clone());
        job.current_phase = job.current_phase.saturating_add(1);
        job.phase_failed_attempts = 0;
        job.phase_release_count = 0;
        job.waiting_since = None;
        let completed = advance_non_work(job, now);
        if completed {
            job.terminal_at = Some(now);
        }
        let status = job.status;
        let next_phase_ordinal = if completed {
            None
        } else {
            u16::try_from(job.current_phase).ok()
        };
        push_event(
            &mut self.events,
            event(
                if completed {
                    QueueEventKind::JobCompleted
                } else {
                    QueueEventKind::SignalAdvanced
                },
                job_id,
                ordinal,
                None,
                now,
            ),
        );
        Ok(SignalOutcome::Advanced {
            status,
            next_phase_ordinal,
        })
    }

    /// Xem trạng thái job của đúng tài khoản; job của tài khoản khác trả
    /// `None` như không tồn tại.
    ///
    /// # Errors
    ///
    /// [`QueueError::ClockOutOfRange`] khi đồng hồ âm.
    pub fn job_view(
        &mut self,
        account_id: &AccountId,
        job_id: JobId,
    ) -> Result<Option<JobView>, QueueError> {
        let now = self.effective_now()?;
        self.reap_one(job_id, now);
        Ok(self
            .jobs
            .get(&job_id)
            .filter(|job| job.account_id == *account_id)
            .map(JobRecord::view))
    }

    /// Purge tối đa `batch_limit` tombstone terminal đã quá retention
    /// (Completed/Cancelled/Expired), kèm mục idempotency của chúng; sau
    /// purge, cùng khoá idempotency enqueue được job mới. Dead-letter
    /// **không** purge ở lát này và vẫn tính vào trần store, để không hồi
    /// sinh job độc hại và không mất dấu vết điều tra. Enqueue job mới
    /// cũng tự purge tombstone quá retention trước khi kiểm trần store.
    /// Trả số job đã purge.
    ///
    /// # Errors
    ///
    /// [`QueueError::ClockOutOfRange`] khi đồng hồ âm.
    pub fn purge_terminal(&mut self, batch_limit: usize) -> Result<usize, QueueError> {
        let now = self.effective_now()?;
        self.reap_all(now);
        let purged = self.purge_expired_terminal(now, batch_limit);
        self.cleanup_rate_map(now);
        Ok(purged)
    }
}

impl<R: RandomSource, C: Clock, J: JitterSource> QueueService<R, C, J> {
    /// Chụp toàn bộ trạng thái: jobs, idempotency, seq, fencing, lease,
    /// checkpoint, sleep/signal, deadline, attempt, dead-letter, rate và
    /// high-water đồng hồ. Reap theo thời gian hiện tại trước khi chụp.
    ///
    /// # Errors
    ///
    /// [`QueueError::ClockOutOfRange`] khi đồng hồ âm.
    pub fn snapshot(&mut self) -> Result<QueueSnapshot, QueueError> {
        let now = self.effective_now()?;
        self.reap_all(now);
        let mut jobs: Vec<JobRecord> = self.jobs.values().cloned().collect();
        jobs.sort_by_key(|job| job.created_seq);
        let idempotency = jobs.iter().map(|job| (job.scope(), job.job_id)).collect();
        let mut rate_by_account: Vec<(AccountId, RateState)> = self
            .rate_by_account
            .iter()
            .map(|(account, state)| (account.clone(), *state))
            .collect();
        rate_by_account.sort_by(|a, b| a.0.as_str().cmp(b.0.as_str()));
        Ok(QueueSnapshot {
            format_version: SNAPSHOT_FORMAT_VERSION,
            config: self.config,
            jobs,
            idempotency,
            next_created_seq: self.next_created_seq,
            high_water_unix_seconds: self.high_water_unix_seconds,
            rate_global: self.rate_global,
            rate_by_account,
            events: self.events.iter().copied().collect(),
        })
    }

    /// Khôi phục service từ snapshot sau restart. Kiểm tra fail-closed mọi
    /// bất biến (cấu hình, trần, chỉ mục idempotency khớp jobs, seq/fencing,
    /// trạng thái/phase, lease/deadline, attempt, rate, high-water);
    /// snapshot hỏng không dựng service một phần. Claim đang leased bị bỏ:
    /// job về `Ready` claim lại ngay cùng phase/`execution_key`, fencing
    /// tăng nên biên nhận trước restart thành stale. Checkpoint, sleep,
    /// signal đã tiêu thụ, deadline, attempt, dead-letter, rate và
    /// high-water giữ nguyên.
    ///
    /// # Errors
    ///
    /// Xem [`RestoreError`].
    pub fn restore(
        snapshot: QueueSnapshot,
        random: R,
        clock: C,
        jitter: J,
    ) -> Result<Self, RestoreError> {
        if snapshot.format_version != SNAPSHOT_FORMAT_VERSION {
            return Err(RestoreError::UnsupportedSnapshotVersion);
        }
        snapshot.config.validate()?;
        validate_snapshot(&snapshot)?;
        let high_water = snapshot.high_water_unix_seconds;
        let mut jobs = HashMap::new();
        for mut job in snapshot.jobs {
            if job.status == JobStatus::Leased {
                job.status = JobStatus::Ready;
                job.lease_expires_at = None;
                // Giữ available_at gốc (đã tới hạn từ lần claim trước) để
                // thứ tự FIFO không đổi qua restart.
                job.fencing_token = next_fencing(job.fencing_token);
            }
            jobs.insert(job.job_id, job);
        }
        let idempotency = snapshot.idempotency.into_iter().collect();
        let rate_by_account = snapshot.rate_by_account.into_iter().collect();
        Ok(Self {
            config: snapshot.config,
            random,
            clock,
            jitter,
            jobs,
            idempotency,
            next_created_seq: snapshot.next_created_seq,
            high_water_unix_seconds: high_water,
            rate_global: snapshot.rate_global,
            rate_by_account,
            events: snapshot.events.into_iter().collect(),
        })
    }
}

fn validate_snapshot(snapshot: &QueueSnapshot) -> Result<(), RestoreError> {
    let config = &snapshot.config;
    let corrupt = RestoreError::CorruptedSnapshot;
    // Rate toàn cục: chưa consume lần nào thì (0, 0); đã consume thì
    // count >= 1 và cửa sổ bắt đầu không muộn hơn high-water.
    let rate_global_consistent = (snapshot.rate_global.count == 0
        && snapshot.rate_global.window_start == 0)
        || (snapshot.rate_global.count >= 1
            && snapshot.rate_global.count <= config.rate_global
            && snapshot.rate_global.window_start >= 0
            && snapshot.rate_global.window_start <= snapshot.high_water_unix_seconds);
    if snapshot.high_water_unix_seconds < 0
        || snapshot.next_created_seq == 0
        || snapshot.jobs.len() > config.max_total_jobs
        || snapshot.idempotency.len() != snapshot.jobs.len()
        || snapshot.events.len() > MAX_BUFFERED_EVENTS
        || !rate_global_consistent
    {
        return Err(corrupt);
    }
    let mut job_ids = HashSet::new();
    let mut seqs = HashSet::new();
    let mut jobs_per_account: HashMap<&str, usize> = HashMap::new();
    let mut leased_global = 0usize;
    let mut leased_per_account: HashMap<&str, usize> = HashMap::new();
    let mut leased_per_kind: HashMap<JobKind, usize> = HashMap::new();
    for job in &snapshot.jobs {
        validate_job_snapshot(job, config)?;
        if !job_ids.insert(job.job_id)
            || !seqs.insert(job.created_seq)
            || job.created_seq == 0
            || job.created_seq >= snapshot.next_created_seq
            || job.created_at > snapshot.high_water_unix_seconds
            || job
                .terminal_at
                .is_some_and(|at| at > snapshot.high_water_unix_seconds)
        {
            return Err(corrupt);
        }
        let account_count = jobs_per_account.entry(job.account_id.as_str()).or_insert(0);
        *account_count += 1;
        if *account_count > config.max_jobs_per_account {
            return Err(corrupt);
        }
        if job.status == JobStatus::Leased {
            leased_global += 1;
            *leased_per_account
                .entry(job.account_id.as_str())
                .or_insert(0) += 1;
            *leased_per_kind.entry(job.kind).or_insert(0) += 1;
        }
    }
    if leased_global > config.max_inflight_global
        || leased_per_account
            .values()
            .any(|count| *count > config.max_inflight_per_account)
        || leased_per_kind
            .values()
            .any(|count| *count > config.max_inflight_per_kind)
    {
        return Err(corrupt);
    }
    // Chỉ mục idempotency phải khớp đúng tập jobs, không thừa/thiếu/trùng.
    let mut indexed_jobs = HashSet::new();
    let mut indexed_scopes = HashSet::new();
    for (scope, job_id) in &snapshot.idempotency {
        if !indexed_jobs.insert(*job_id) || !indexed_scopes.insert(scope.clone()) {
            return Err(corrupt);
        }
        let matches_job = snapshot
            .jobs
            .iter()
            .any(|job| job.job_id == *job_id && job.scope() == *scope);
        if !matches_job {
            return Err(corrupt);
        }
    }
    // Mục rate theo tài khoản chỉ sinh ra khi consume: count >= 1.
    let mut rate_accounts = HashSet::new();
    for (account, state) in &snapshot.rate_by_account {
        if !rate_accounts.insert(account.as_str())
            || !is_slug(account.as_str())
            || state.count == 0
            || state.count > config.rate_per_account
            || state.window_start < 0
            || state.window_start > snapshot.high_water_unix_seconds
        {
            return Err(corrupt);
        }
    }
    for queued_event in &snapshot.events {
        // Tổ hợp (kind, ordinal, failure_code) khả thi duy nhất mà service
        // phát ra; ordinal luôn trong trần phase của cấu hình.
        let ordinal_ok = queued_event
            .phase_ordinal
            .is_some_and(|ordinal| usize::from(ordinal) < config.max_phases);
        let shape_ok = match queued_event.kind {
            QueueEventKind::Enqueued
            | QueueEventKind::Claimed
            | QueueEventKind::PhaseCheckpointed
            | QueueEventKind::Released
            | QueueEventKind::SignalAdvanced
            | QueueEventKind::Cancelled
            | QueueEventKind::Expired => ordinal_ok && queued_event.failure_code.is_none(),
            QueueEventKind::PhaseFailed
            | QueueEventKind::LeaseExpired
            | QueueEventKind::DeadLettered => ordinal_ok && queued_event.failure_code.is_some(),
            QueueEventKind::JobCompleted | QueueEventKind::Purged => {
                queued_event.phase_ordinal.is_none() && queued_event.failure_code.is_none()
            }
        };
        if queued_event.job_id.0 == [0; ID_BYTES]
            || queued_event.at_unix_seconds < 0
            || queued_event.at_unix_seconds > snapshot.high_water_unix_seconds
            || !shape_ok
        {
            return Err(corrupt);
        }
    }
    Ok(())
}

/// Kiểm mọi bất biến **khả thi** của một job mà service tự sinh ra được:
/// snapshot không thể là kết quả của bất kỳ chuỗi thao tác hợp lệ nào thì
/// fail-closed. Gồm deadline đúng `created_at + deadline_after`, fencing
/// không chạm `u64::MAX`, phase chưa dead-letter thì
/// `phase_failed_attempts < max_attempts`, `total = failed + checkpoint`,
/// signal key đã tiêu thụ đúng số phase chờ đã qua, và quan hệ
/// available/terminal/waiting/wake/lease theo trạng thái.
fn validate_job_snapshot(job: &JobRecord, config: &QueueConfig) -> Result<(), RestoreError> {
    let corrupt = RestoreError::CorruptedSnapshot;
    let payload = &job.payload;
    let refs_valid = is_slug(payload.subject.0.as_str())
        && !is_reserved_placeholder(&payload.subject.0)
        && payload
            .object_ref
            .as_ref()
            .is_none_or(|r| is_slug(&r.0) && !is_reserved_placeholder(&r.0))
        && payload
            .token_ref
            .as_ref()
            .is_none_or(|r| is_slug(&r.0) && !is_reserved_placeholder(&r.0));
    if job.job_id.0 == [0; ID_BYTES]
        || !is_slug(job.account_id.as_str())
        || job.version == 0
        || payload.policy_version == 0
        || !refs_valid
        || !is_idempotency_key(&job.idempotency_key.0)
        || is_reserved_placeholder(&job.idempotency_key.0)
        || job.phases.is_empty()
        || job.phases.len() > config.max_phases
        || job.current_phase > job.phases.len()
        || job.completed_fencing.len() != job.phases.len()
        || job.created_seq == 0
        || job.created_at < 0
        || job.available_at < job.created_at
        || job.fencing_token == u64::MAX
        || job.fencing_token < job.delivery_count
        || job.phase_release_count > config.max_attempts
    {
        return Err(corrupt);
    }
    for spec in &job.phases {
        if let PhaseSpec::Sleep { seconds } = spec
            && (*seconds < 1 || *seconds > config.max_sleep_seconds)
        {
            return Err(corrupt);
        }
    }
    let expected_fingerprint = Fingerprint {
        version: job.version,
        payload: job.payload.clone(),
        phases: job.phases.clone(),
        deadline_after_seconds: job.deadline_after_seconds,
    };
    if job.fingerprint != expected_fingerprint {
        return Err(corrupt);
    }
    // Deadline tuyệt đối phải đúng created + deadline_after (checked).
    match (job.deadline_after_seconds, job.deadline_at) {
        (None, None) => {}
        (Some(deadline_after), Some(deadline_at)) => {
            if !(1..=MAX_DEADLINE_AFTER_SECONDS).contains(&deadline_after)
                || job.created_at.checked_add(deadline_after) != Some(deadline_at)
            {
                return Err(corrupt);
            }
        }
        _ => return Err(corrupt),
    }
    // Checkpoint: đúng các phase Work đã qua, fencing >= 1, tăng dần và
    // không vượt fencing hiện tại.
    let mut checkpoint_count: u64 = 0;
    let mut last_checkpoint_fencing: u64 = 0;
    for (ordinal, spec) in job.phases.iter().enumerate() {
        let checkpoint = job.completed_fencing[ordinal];
        let should_have_checkpoint = ordinal < job.current_phase && spec.work_kind().is_some();
        if should_have_checkpoint != checkpoint.is_some() {
            return Err(corrupt);
        }
        if let Some(fencing) = checkpoint {
            if fencing == 0 || fencing <= last_checkpoint_fencing || fencing > job.fencing_token {
                return Err(corrupt);
            }
            last_checkpoint_fencing = fencing;
            checkpoint_count += 1;
        }
    }
    // Signal key đã tiêu thụ: đúng số phase WaitSignal đã qua (mỗi signal
    // tiến đúng một phase chờ), không trùng, đúng định dạng.
    let wait_phases_passed = job.phases[..job.current_phase]
        .iter()
        .filter(|spec| matches!(spec, PhaseSpec::WaitSignal { .. }))
        .count();
    let mut signal_keys = HashSet::new();
    if job.consumed_signal_keys.len() != wait_phases_passed
        || job.consumed_signal_keys.iter().any(|key| {
            !signal_keys.insert(key.0.as_str())
                || !is_idempotency_key(&key.0)
                || is_reserved_placeholder(&key.0)
        })
    {
        return Err(corrupt);
    }
    // Attempt: total = failed + checkpoint; delivery còn dư lần đang
    // leased; failed gồm phase hiện tại và mỗi phase Work đã checkpoint
    // đóng góp tối đa max_attempts - 1 lần thất bại.
    let leased_extra: u64 = if job.status == JobStatus::Leased {
        1
    } else {
        0
    };
    if u128::from(job.total_attempts)
        != u128::from(job.failed_attempts) + u128::from(checkpoint_count)
        || job.delivery_count < job.total_attempts.saturating_add(leased_extra)
        || job.failed_attempts < u64::from(job.phase_failed_attempts)
        || u128::from(job.failed_attempts)
            > u128::from(checkpoint_count) * u128::from(config.max_attempts - 1)
                + u128::from(job.phase_failed_attempts)
    {
        return Err(corrupt);
    }
    // Phase thất bại: chạm max_attempts là dead-letter ngay, nên mọi
    // trạng thái khác phải dưới trần; dead-letter có ít nhất một lần
    // thất bại và mã không permanent chỉ dead-letter khi chạm trần.
    let phase_failed_consistent = match job.status {
        JobStatus::DeadLettered => {
            job.phase_failed_attempts >= 1
                && job.phase_failed_attempts <= config.max_attempts
                && job.dead_letter_failure_code.is_some_and(|code| {
                    code.is_permanent() || job.phase_failed_attempts == config.max_attempts
                })
        }
        _ => job.phase_failed_attempts < config.max_attempts,
    };
    if !phase_failed_consistent {
        return Err(corrupt);
    }
    // Bộ đếm theo phase chỉ sống ở phase Work hiện tại; vào sleep/wait
    // hoặc completed là đã reset về 0.
    let current = job.current_spec();
    let current_is_work = current.is_some_and(|spec| spec.work_kind().is_some());
    if !current_is_work && (job.phase_failed_attempts != 0 || job.phase_release_count != 0) {
        return Err(corrupt);
    }
    // last_failure: chỉ lần gần nhất của phase Work hiện tại; completed và
    // phase không phải Work không còn dấu vết; dead-letter khớp mã chết.
    let last_failure_consistent = match (job.status, job.last_failure) {
        (JobStatus::Completed, None) => true,
        (JobStatus::DeadLettered, Some((ordinal, fencing, code))) => {
            usize::from(ordinal) == job.current_phase
                && fencing >= 1
                && fencing <= job.fencing_token
                && job.dead_letter_failure_code == Some(code)
        }
        (_, Some((ordinal, fencing, _))) => {
            current_is_work
                && usize::from(ordinal) == job.current_phase
                && fencing >= 1
                && fencing <= job.fencing_token
        }
        (_, None) => job.status != JobStatus::DeadLettered,
    };
    if !last_failure_consistent {
        return Err(corrupt);
    }
    // Terminal: có mặt đúng ở trạng thái cuối, không trước lúc tạo;
    // Expired đúng mốc deadline, các terminal khác xong trước deadline.
    let terminal_consistent = match (job.status, job.terminal_at) {
        (status, Some(terminal_at)) if status.is_terminal() => {
            terminal_at >= job.created_at
                && match (status, job.deadline_at) {
                    (JobStatus::Expired, Some(deadline_at)) => terminal_at == deadline_at,
                    (JobStatus::Expired, None) => false,
                    (_, Some(deadline_at)) => terminal_at < deadline_at,
                    (_, None) => true,
                }
        }
        (status, None) => !status.is_terminal(),
        _ => false,
    };
    if !terminal_consistent {
        return Err(corrupt);
    }
    // Trường theo trạng thái: lease/wake/waiting/dead-letter code có mặt
    // đúng trạng thái của chúng, với quan hệ thời gian khả thi.
    let status_consistent = match job.status {
        JobStatus::Ready => {
            job.lease_expires_at.is_none()
                && job.wake_at.is_none()
                && job.waiting_since.is_none()
                && job.dead_letter_failure_code.is_none()
                && current_is_work
        }
        JobStatus::Leased => {
            job.lease_expires_at.is_some_and(|expiry| {
                expiry > job.available_at
                    && job.deadline_at.is_none_or(|deadline| expiry <= deadline)
            }) && job.wake_at.is_none()
                && job.waiting_since.is_none()
                && job.dead_letter_failure_code.is_none()
                && current_is_work
                && job.delivery_count >= 1
        }
        JobStatus::Sleeping => {
            // Mốc vào sleep = wake - seconds: không trước lúc tạo/available
            // và trước deadline (sleep vào sau deadline đã bị Expired cắt).
            let sleep_entry_ok = match (current, job.wake_at) {
                (Some(PhaseSpec::Sleep { seconds }), Some(wake_at)) => {
                    wake_at.checked_sub(seconds).is_some_and(|entry_at| {
                        entry_at >= job.created_at
                            && entry_at >= job.available_at
                            && job.deadline_at.is_none_or(|deadline| entry_at < deadline)
                    })
                }
                _ => false,
            };
            sleep_entry_ok
                && job.lease_expires_at.is_none()
                && job.waiting_since.is_none()
                && job.dead_letter_failure_code.is_none()
        }
        JobStatus::WaitingSignal => {
            job.waiting_since.is_some_and(|since| {
                since >= job.created_at
                    && since >= job.available_at
                    && job.deadline_at.is_none_or(|deadline| since < deadline)
            }) && job.lease_expires_at.is_none()
                && job.wake_at.is_none()
                && job.dead_letter_failure_code.is_none()
                && matches!(current, Some(PhaseSpec::WaitSignal { .. }))
        }
        JobStatus::Completed => {
            job.current_phase == job.phases.len()
                && job.lease_expires_at.is_none()
                && job.wake_at.is_none()
                && job.waiting_since.is_none()
                && job.dead_letter_failure_code.is_none()
        }
        JobStatus::DeadLettered => {
            current_is_work
                && job.lease_expires_at.is_none()
                && job.wake_at.is_none()
                && job.waiting_since.is_none()
                && job.dead_letter_failure_code.is_some()
        }
        JobStatus::Cancelled | JobStatus::Expired => {
            job.current_phase < job.phases.len()
                && job.lease_expires_at.is_none()
                && job.wake_at.is_none()
                && job.waiting_since.is_none()
                && job.dead_letter_failure_code.is_none()
        }
    };
    if !status_consistent {
        return Err(corrupt);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::rc::Rc;

    const NOW: i64 = 1_700_000_000;

    #[derive(Clone)]
    struct FakeClock {
        now: Rc<Cell<i64>>,
        reads: Rc<Cell<usize>>,
    }

    impl Clock for FakeClock {
        fn now_unix_seconds(&self) -> i64 {
            self.reads.set(self.reads.get() + 1);
            self.now.get()
        }
    }

    struct FakeRandom {
        script: VecDeque<u8>,
        next: u8,
        draws: usize,
        fail: bool,
    }

    impl Default for FakeRandom {
        fn default() -> Self {
            Self {
                script: VecDeque::new(),
                next: 1,
                draws: 0,
                fail: false,
            }
        }
    }

    impl RandomSource for FakeRandom {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), EntropyUnavailable> {
            self.draws += 1;
            if self.fail {
                return Err(EntropyUnavailable);
            }
            if !self.script.is_empty() {
                for byte in dest.iter_mut() {
                    *byte = self.script.pop_front().unwrap_or(self.next);
                }
                return Ok(());
            }
            dest.fill(self.next);
            self.next = self.next.wrapping_add(1);
            if self.next == 0 {
                self.next = 1;
            }
            Ok(())
        }
    }

    #[derive(Default)]
    struct FakeJitter {
        value: i64,
        panic: bool,
    }

    impl JitterSource for FakeJitter {
        fn jitter_seconds(&mut self, _upper_bound_seconds: i64) -> i64 {
            assert!(!self.panic, "fake jitter panic");
            self.value
        }
    }

    type Svc = QueueService<FakeRandom, FakeClock, FakeJitter>;

    fn service_with(config: QueueConfig) -> (Svc, Rc<Cell<i64>>, Rc<Cell<usize>>) {
        let now = Rc::new(Cell::new(NOW));
        let reads = Rc::new(Cell::new(0));
        let clock = FakeClock {
            now: now.clone(),
            reads: reads.clone(),
        };
        let svc =
            QueueService::new(config, FakeRandom::default(), clock, FakeJitter::default()).unwrap();
        (svc, now, reads)
    }

    fn service() -> (Svc, Rc<Cell<i64>>, Rc<Cell<usize>>) {
        service_with(QueueConfig::default())
    }

    fn account(name: &str) -> AccountId {
        AccountId::new(name).unwrap()
    }

    fn payload() -> JobPayload {
        JobPayload::new(
            OpaqueRef::new("subject-1").unwrap(),
            Some(OpaqueRef::new("object-1").unwrap()),
            None,
            1,
            1,
        )
        .unwrap()
    }

    fn payload_with(subject: &str, subject_epoch: u64) -> JobPayload {
        JobPayload::new(
            OpaqueRef::new(subject).unwrap(),
            Some(OpaqueRef::new("object-1").unwrap()),
            None,
            subject_epoch,
            1,
        )
        .unwrap()
    }

    fn fingerprint(version: u32, payload: JobPayload, phases: Vec<PhaseSpec>) -> Fingerprint {
        Fingerprint {
            version,
            payload,
            phases,
            deadline_after_seconds: None,
        }
    }

    fn key(number: u32) -> IdempotencyKey {
        IdempotencyKey::new(format!("idem-key-{number:04}-abcdefgh")).unwrap()
    }

    fn request(
        account_name: &str,
        kind: JobKind,
        version: u32,
        phases: Vec<PhaseSpec>,
        key_number: u32,
    ) -> EnqueueRequest {
        EnqueueRequest {
            account_id: account(account_name),
            kind,
            version,
            payload: payload(),
            phases,
            idempotency_key: key(key_number),
            delay_seconds: 0,
            deadline_after_seconds: None,
        }
    }

    fn work_request(account_name: &str, key_number: u32) -> EnqueueRequest {
        request(
            account_name,
            JobKind::AccountDeletion,
            1,
            vec![PhaseSpec::work(PhaseKind::Execute)],
            key_number,
        )
    }

    fn enqueue_ok(svc: &mut Svc, req: EnqueueRequest) -> EnqueueReceipt {
        svc.enqueue(req).unwrap().receipt()
    }

    fn claim_ok(svc: &mut Svc) -> ClaimReceipt {
        svc.claim(WorkerCapabilities::exactly(1).unwrap())
            .unwrap()
            .unwrap()
    }

    fn restore(svc: &mut Svc, now: &Rc<Cell<i64>>) -> Svc {
        let snapshot = svc.snapshot().unwrap();
        QueueService::restore(
            snapshot,
            FakeRandom::default(),
            FakeClock {
                now: now.clone(),
                reads: Rc::new(Cell::new(0)),
            },
            FakeJitter::default(),
        )
        .unwrap()
    }

    /// Downstream giả dedupe theo execution_key: hiệu ứng chỉ ghi một lần
    /// cho mỗi khoá, replay trả `false`.
    #[derive(Default)]
    struct DedupLedger {
        applied: HashMap<Vec<u8>, usize>,
    }

    impl DedupLedger {
        fn apply(&mut self, receipt: &ClaimReceipt) -> bool {
            let key = receipt
                .execution_key()
                .expose_for_downstream_dedupe()
                .to_vec();
            if self.applied.contains_key(&key) {
                return false;
            }
            self.applied.insert(key, 1);
            true
        }

        fn effect_count(&self) -> usize {
            self.applied.values().sum()
        }
    }

    #[test]
    fn config_defaults_are_spike_values_and_validation_rejects_out_of_range() {
        let config = QueueConfig::default();
        assert_eq!(config.lease_seconds, 30);
        assert_eq!(config.max_attempts, 5);
        assert_eq!(config.backoff_base_seconds, 5);
        assert_eq!(config.backoff_max_seconds, 3600);
        assert_eq!(config.max_phases, 32);
        assert_eq!(config.max_total_jobs, 10_000);
        assert_eq!(config.max_jobs_per_account, 100);
        assert_eq!(config.max_inflight_global, 64);
        assert_eq!(config.max_inflight_per_account, 8);
        assert_eq!(config.max_inflight_per_kind, 16);
        assert_eq!(config.rate_per_account, 60);
        assert_eq!(config.rate_global, 600);
        assert_eq!(config.rate_window_seconds, 60);
        assert_eq!(config.retention_seconds, 7 * 24 * 60 * 60);
        assert_eq!(config.max_delay_seconds, MAX_DELAY_OR_SLEEP_SECONDS);
        assert_eq!(config.max_sleep_seconds, MAX_DELAY_OR_SLEEP_SECONDS);
        config.validate().unwrap();

        for mutate in [
            (|c: &mut QueueConfig| c.lease_seconds = 4) as fn(&mut QueueConfig),
            |c| c.lease_seconds = 3601,
            |c| c.max_attempts = 0,
            |c| c.max_attempts = 21,
            |c| c.backoff_base_seconds = 0,
            |c| c.backoff_max_seconds = 4,
            |c| c.max_phases = 33,
            |c| c.max_jobs_per_account = 10_001,
            |c| c.max_inflight_per_account = 65,
            |c| c.rate_per_account = 0,
            |c| c.rate_window_seconds = 0,
            |c| c.retention_seconds = -1,
            |c| c.max_sleep_seconds = MAX_DELAY_OR_SLEEP_SECONDS + 1,
        ] {
            let mut invalid = QueueConfig::default();
            mutate(&mut invalid);
            assert!(invalid.validate().is_err());
        }
    }

    #[test]
    fn payload_is_closed_slug_only_and_debug_redacts_refs() {
        for invalid in [
            "",
            "User@Example.com",
            "has space",
            "UPPER",
            "token=abc123",
            "sentinel-ref-1",
            "placeholder-1",
        ] {
            assert!(OpaqueRef::new(invalid).is_err(), "{invalid}");
        }
        assert!(OpaqueRef::new("a".repeat(65)).is_err());
        assert!(JobPayload::new(OpaqueRef::new("subject-1").unwrap(), None, None, 0, 0).is_err());

        let payload = JobPayload::new(
            OpaqueRef::new("subject-secret-xyz").unwrap(),
            Some(OpaqueRef::new("object-secret-xyz").unwrap()),
            Some(OpaqueRef::new("tokenref-secret-xyz").unwrap()),
            7,
            3,
        )
        .unwrap();
        assert_eq!(payload.subject_epoch(), 7);
        assert_eq!(payload.policy_version(), 3);
        let debug = format!("{payload:?}");
        assert!(!debug.contains("secret-xyz"), "{debug}");
    }

    #[test]
    fn enqueue_idempotency_existing_conflict_and_delay_not_in_fingerprint() {
        let (mut svc, _now, _reads) = service();
        let first = enqueue_ok(&mut svc, work_request("acct-1", 1));
        let draws = svc.random.draws;

        let mut retry = work_request("acct-1", 1);
        retry.delay_seconds = 3600;
        let outcome = svc.enqueue(retry).unwrap();
        assert!(matches!(outcome, EnqueueOutcome::Existing(_)));
        assert_eq!(outcome.receipt().job_id(), first.job_id());
        assert_eq!(svc.random.draws, draws, "duplicate must not draw entropy");
        assert_eq!(svc.job_count(), 1);

        let mut conflict = work_request("acct-1", 1);
        conflict.phases = vec![PhaseSpec::work(PhaseKind::Cleanup)];
        assert_eq!(
            svc.enqueue(conflict).unwrap_err(),
            EnqueueError::IdempotencyConflict
        );

        // Cùng khoá nhưng khác tài khoản hoặc khác kind là job độc lập.
        enqueue_ok(&mut svc, work_request("acct-2", 1));
        enqueue_ok(
            &mut svc,
            request(
                "acct-1",
                JobKind::MediaPurge,
                1,
                vec![PhaseSpec::work(PhaseKind::Execute)],
                1,
            ),
        );
        assert_eq!(svc.job_count(), 3);
    }

    #[test]
    fn enqueue_validation_rejects_bad_plan_sleep_delay_deadline_version() {
        let (mut svc, _now, _reads) = service();
        let mut req = work_request("acct-1", 1);
        req.version = 0;
        assert_eq!(svc.enqueue(req).unwrap_err(), EnqueueError::InvalidVersion);

        let mut req = work_request("acct-1", 2);
        req.phases = Vec::new();
        assert_eq!(svc.enqueue(req).unwrap_err(), EnqueueError::InvalidPlan);

        let mut req = work_request("acct-1", 3);
        req.phases = vec![PhaseSpec::work(PhaseKind::Execute); 33];
        assert_eq!(svc.enqueue(req).unwrap_err(), EnqueueError::InvalidPlan);

        for (number, sleep) in [(4, 0), (5, MAX_DELAY_OR_SLEEP_SECONDS + 1)] {
            let mut req = work_request("acct-1", number);
            req.phases = vec![PhaseSpec::sleep(sleep)];
            assert_eq!(svc.enqueue(req).unwrap_err(), EnqueueError::InvalidPlan);
        }

        let mut req = work_request("acct-1", 6);
        req.delay_seconds = -1;
        assert_eq!(svc.enqueue(req).unwrap_err(), EnqueueError::InvalidDelay);
        let mut req = work_request("acct-1", 7);
        req.delay_seconds = MAX_DELAY_OR_SLEEP_SECONDS + 1;
        assert_eq!(svc.enqueue(req).unwrap_err(), EnqueueError::InvalidDelay);

        let mut req = work_request("acct-1", 8);
        req.delay_seconds = 100;
        req.deadline_after_seconds = Some(100);
        assert_eq!(svc.enqueue(req).unwrap_err(), EnqueueError::InvalidDeadline);
        assert_eq!(svc.job_count(), 0);
    }

    #[test]
    fn entropy_all_zero_and_duplicate_ids_redrawn_with_cap() {
        let (mut svc, _now, _reads) = service();
        svc.random.script.extend([0u8; 16]);
        svc.random.script.extend([7u8; 16]);
        let first = enqueue_ok(&mut svc, work_request("acct-1", 1));
        assert_eq!(first.job_id().as_bytes(), &[7u8; 16]);

        for _ in 0..64 {
            svc.random.script.extend([7u8; 16]);
        }
        let draws_before = svc.random.draws;
        assert_eq!(
            svc.enqueue(work_request("acct-1", 2)).unwrap_err(),
            EnqueueError::Entropy(EntropyUnavailable)
        );
        assert_eq!(svc.random.draws - draws_before, 64);
        assert_eq!(svc.job_count(), 1);
    }

    #[test]
    fn claim_fifo_by_available_at_then_created_seq() {
        let (mut svc, now, _reads) = service();
        let mut delayed = work_request("acct-1", 1);
        delayed.delay_seconds = 10;
        let delayed = enqueue_ok(&mut svc, delayed);
        let second = enqueue_ok(&mut svc, work_request("acct-1", 2));
        let third = enqueue_ok(&mut svc, work_request("acct-1", 3));

        assert_eq!(claim_ok(&mut svc).job_id(), second.job_id());
        assert_eq!(claim_ok(&mut svc).job_id(), third.job_id());
        assert!(
            svc.claim(WorkerCapabilities::exactly(1).unwrap())
                .unwrap()
                .is_none()
        );

        now.set(NOW + 5);
        let fourth = enqueue_ok(&mut svc, work_request("acct-1", 4));
        now.set(NOW + 10);
        // available_at sớm hơn thắng dù created_seq lớn hơn.
        assert_eq!(claim_ok(&mut svc).job_id(), fourth.job_id());
        assert_eq!(claim_ok(&mut svc).job_id(), delayed.job_id());
    }

    #[test]
    fn claim_inflight_caps_global_account_kind_and_skips_capped_account() {
        let config = QueueConfig {
            max_inflight_global: 10,
            max_inflight_per_account: 1,
            max_inflight_per_kind: 10,
            ..Default::default()
        };
        let (mut svc, _now, _reads) = service_with(config);
        let a1 = enqueue_ok(&mut svc, work_request("acct-1", 1));
        enqueue_ok(&mut svc, work_request("acct-1", 2));
        let b1 = enqueue_ok(&mut svc, work_request("acct-2", 3));
        assert_eq!(claim_ok(&mut svc).job_id(), a1.job_id());
        // acct-1 chạm trần: bỏ qua, acct-2 tiến lên.
        assert_eq!(claim_ok(&mut svc).job_id(), b1.job_id());
        assert!(
            svc.claim(WorkerCapabilities::exactly(1).unwrap())
                .unwrap()
                .is_none()
        );

        let config = QueueConfig {
            max_inflight_global: 10,
            max_inflight_per_account: 10,
            max_inflight_per_kind: 1,
            ..Default::default()
        };
        let (mut svc, _now, _reads) = service_with(config);
        enqueue_ok(&mut svc, work_request("acct-1", 1));
        enqueue_ok(&mut svc, work_request("acct-2", 2));
        let other_kind = enqueue_ok(
            &mut svc,
            request(
                "acct-2",
                JobKind::MediaPurge,
                1,
                vec![PhaseSpec::work(PhaseKind::Execute)],
                3,
            ),
        );
        claim_ok(&mut svc);
        assert_eq!(claim_ok(&mut svc).job_id(), other_kind.job_id());

        let config = QueueConfig {
            max_inflight_global: 1,
            max_inflight_per_account: 1,
            max_inflight_per_kind: 1,
            ..Default::default()
        };
        let (mut svc, _now, _reads) = service_with(config);
        enqueue_ok(&mut svc, work_request("acct-1", 1));
        enqueue_ok(&mut svc, work_request("acct-2", 2));
        claim_ok(&mut svc);
        assert!(
            svc.claim(WorkerCapabilities::exactly(1).unwrap())
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn heartbeat_extends_lease_and_exact_expiry_is_stale() {
        let (mut svc, now, _reads) = service();
        let receipt_job = enqueue_ok(&mut svc, work_request("acct-1", 1));
        let claim = claim_ok(&mut svc);
        assert_eq!(claim.lease_expires_at(), NOW + 30);

        now.set(NOW + 29);
        let heartbeat = svc.heartbeat(&claim).unwrap();
        assert_eq!(heartbeat.lease_expires_at, NOW + 59);

        now.set(NOW + 59);
        assert_eq!(svc.heartbeat(&claim).unwrap_err(), QueueError::StaleLease);
        let view = svc
            .job_view(&account("acct-1"), receipt_job.job_id())
            .unwrap()
            .unwrap();
        assert_eq!(view.status(), JobStatus::Ready);
        assert_eq!(view.failed_attempts(), 1);
        // Retry sau backoff tính từ mốc lease hết hạn.
        assert_eq!(view.available_at(), NOW + 59 + 5);
    }

    #[test]
    fn complete_phase_checkpoints_in_order_and_repeat_is_already_recorded() {
        let (mut svc, _now, _reads) = service();
        enqueue_ok(
            &mut svc,
            request(
                "acct-1",
                JobKind::AccountDeletion,
                1,
                vec![
                    PhaseSpec::work(PhaseKind::Prepare),
                    PhaseSpec::work(PhaseKind::Execute),
                ],
                1,
            ),
        );
        let first = claim_ok(&mut svc);
        assert_eq!(first.phase_ordinal(), 0);
        assert_eq!(
            svc.complete_phase(&first).unwrap(),
            CompleteOutcome::Checkpointed {
                status: JobStatus::Ready,
                next_phase_ordinal: Some(1),
            }
        );
        assert_eq!(
            svc.complete_phase(&first).unwrap(),
            CompleteOutcome::AlreadyRecorded
        );

        let second = claim_ok(&mut svc);
        assert_eq!(second.phase_ordinal(), 1);
        assert_ne!(second.execution_key(), first.execution_key());
        assert_eq!(
            svc.complete_phase(&second).unwrap(),
            CompleteOutcome::Checkpointed {
                status: JobStatus::Completed,
                next_phase_ordinal: None,
            }
        );
        assert_eq!(
            svc.complete_phase(&second).unwrap(),
            CompleteOutcome::AlreadyRecorded
        );
        assert!(
            svc.claim(WorkerCapabilities::exactly(1).unwrap())
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn fail_backoff_exponential_jitter_clamped_and_retry_after_clamped() {
        let config = QueueConfig {
            backoff_base_seconds: 5,
            backoff_max_seconds: 12,
            ..Default::default()
        };
        let (mut svc, now, _reads) = service_with(config);
        svc.jitter.value = 9999;
        enqueue_ok(&mut svc, work_request("acct-1", 1));
        let claim = claim_ok(&mut svc);
        // base 5 + jitter kẹp 5 = 10, dưới trần 12.
        assert_eq!(
            svc.fail_phase(&claim, FailureCode::TransientNetwork, None)
                .unwrap(),
            FailOutcome::RetryScheduled {
                available_at: NOW + 10
            }
        );
        now.set(NOW + 10);
        let claim = claim_ok(&mut svc);
        // Retry-After khổng lồ bị kẹp ở trần 12.
        assert_eq!(
            svc.fail_phase(&claim, FailureCode::RateLimited, Some(999_999))
                .unwrap(),
            FailOutcome::RetryScheduled {
                available_at: NOW + 10 + 12
            }
        );

        let (mut svc, _now, _reads) = service();
        svc.jitter.value = -100;
        enqueue_ok(&mut svc, work_request("acct-1", 1));
        let claim = claim_ok(&mut svc);
        // Jitter âm bị kẹp về 0: delay đúng base 5.
        assert_eq!(
            svc.fail_phase(&claim, FailureCode::TransientNetwork, Some(-50))
                .unwrap(),
            FailOutcome::RetryScheduled {
                available_at: NOW + 5
            }
        );
    }

    #[test]
    fn permanent_failure_and_max_attempts_dead_letter_without_resurrect() {
        let config = QueueConfig {
            max_attempts: 2,
            ..Default::default()
        };
        let (mut svc, now, _reads) = service_with(config);
        let permanent = enqueue_ok(&mut svc, work_request("acct-1", 1));
        let claim = claim_ok(&mut svc);
        assert_eq!(
            svc.fail_phase(&claim, FailureCode::PermissionRevoked, None)
                .unwrap(),
            FailOutcome::DeadLettered {
                failure_code: FailureCode::PermissionRevoked
            }
        );
        assert_eq!(
            svc.fail_phase(&claim, FailureCode::PermissionRevoked, None)
                .unwrap(),
            FailOutcome::AlreadyRecorded
        );
        let view = svc
            .job_view(&account("acct-1"), permanent.job_id())
            .unwrap()
            .unwrap();
        assert_eq!(view.status(), JobStatus::DeadLettered);
        assert_eq!(
            view.dead_letter_failure_code(),
            Some(FailureCode::PermissionRevoked)
        );
        // Enqueue trùng tombstone dead-letter không hồi sinh job.
        let outcome = svc.enqueue(work_request("acct-1", 1)).unwrap();
        assert!(matches!(outcome, EnqueueOutcome::Existing(_)));
        assert_eq!(outcome.receipt().status(), JobStatus::DeadLettered);

        enqueue_ok(&mut svc, work_request("acct-1", 2));
        let claim = claim_ok(&mut svc);
        assert!(matches!(
            svc.fail_phase(&claim, FailureCode::TransientNetwork, None)
                .unwrap(),
            FailOutcome::RetryScheduled { .. }
        ));
        now.set(NOW + 5);
        let claim = claim_ok(&mut svc);
        assert_eq!(
            svc.fail_phase(&claim, FailureCode::TransientNetwork, None)
                .unwrap(),
            FailOutcome::DeadLettered {
                failure_code: FailureCode::TransientNetwork
            }
        );
        assert!(
            svc.claim(WorkerCapabilities::exactly(1).unwrap())
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn lease_expiry_counts_failure_once_per_epoch_and_replays_same_key() {
        let (mut svc, now, _reads) = service();
        let job = enqueue_ok(&mut svc, work_request("acct-1", 1));
        let first = claim_ok(&mut svc);
        now.set(NOW + 30);
        // Nhiều lần quan sát sau hết lease chỉ tính một lần thất bại.
        for _ in 0..3 {
            let view = svc
                .job_view(&account("acct-1"), job.job_id())
                .unwrap()
                .unwrap();
            assert_eq!(view.failed_attempts(), 1);
            assert_eq!(view.total_attempts(), 1);
            assert_eq!(view.delivery_count(), 1);
        }
        assert_eq!(svc.heartbeat(&first).unwrap_err(), QueueError::StaleLease);
        assert_eq!(
            svc.complete_phase(&first).unwrap_err(),
            QueueError::StaleLease
        );
        assert_eq!(
            svc.fail_phase(&first, FailureCode::TransientNetwork, None)
                .unwrap_err(),
            QueueError::StaleLease
        );
        assert_eq!(svc.release(&first).unwrap_err(), QueueError::StaleLease);
        assert_eq!(
            svc.fail_phase(&first, FailureCode::LeaseExpired, None)
                .unwrap_err(),
            QueueError::InvalidFailureCode
        );
        now.set(NOW + 35);
        let replay = claim_ok(&mut svc);
        assert_eq!(replay.phase_ordinal(), first.phase_ordinal());
        assert_eq!(replay.execution_key(), first.execution_key());
        assert!(replay.fencing_token() > first.fencing_token());
        assert_eq!(replay.delivery_count(), 2);
    }

    #[test]
    fn release_backoff_and_release_cap_counts_as_failure() {
        let config = QueueConfig {
            max_attempts: 2,
            ..Default::default()
        };
        let (mut svc, now, _reads) = service_with(config);
        let job = enqueue_ok(&mut svc, work_request("acct-1", 1));

        let claim = claim_ok(&mut svc);
        assert_eq!(
            svc.release(&claim).unwrap(),
            ReleaseOutcome::Released {
                available_at: NOW + 5
            }
        );
        assert_eq!(svc.release(&claim).unwrap_err(), QueueError::StaleLease);
        now.set(NOW + 5);
        let claim = claim_ok(&mut svc);
        assert_eq!(
            svc.release(&claim).unwrap(),
            ReleaseOutcome::Released {
                available_at: NOW + 10
            }
        );
        now.set(NOW + 10);
        let claim = claim_ok(&mut svc);
        assert_eq!(
            svc.release(&claim).unwrap(),
            ReleaseOutcome::ReleaseLimitCountedAsFailure {
                available_at: Some(NOW + 15),
                dead_lettered: false,
            }
        );
        let view = svc
            .job_view(&account("acct-1"), job.job_id())
            .unwrap()
            .unwrap();
        assert_eq!(view.failed_attempts(), 1);
        assert_eq!(view.delivery_count(), 3);
        now.set(NOW + 15);
        let claim = claim_ok(&mut svc);
        assert!(matches!(
            svc.complete_phase(&claim).unwrap(),
            CompleteOutcome::Checkpointed { .. }
        ));
    }

    #[test]
    fn sleep_and_wait_signal_phases_advance_in_order() {
        let (mut svc, now, _reads) = service();
        let job = enqueue_ok(
            &mut svc,
            request(
                "acct-1",
                JobKind::OwnershipTransfer,
                1,
                vec![
                    PhaseSpec::work(PhaseKind::Prepare),
                    PhaseSpec::sleep(100),
                    PhaseSpec::wait_signal(SignalKind::OwnerConfirmed),
                    PhaseSpec::work(PhaseKind::Execute),
                ],
                1,
            ),
        );
        let claim = claim_ok(&mut svc);
        assert_eq!(
            svc.complete_phase(&claim).unwrap(),
            CompleteOutcome::Checkpointed {
                status: JobStatus::Sleeping,
                next_phase_ordinal: Some(1),
            }
        );
        now.set(NOW + 99);
        assert!(
            svc.claim(WorkerCapabilities::exactly(1).unwrap())
                .unwrap()
                .is_none()
        );
        now.set(NOW + 100);
        assert!(
            svc.claim(WorkerCapabilities::exactly(1).unwrap())
                .unwrap()
                .is_none()
        );
        let view = svc
            .job_view(&account("acct-1"), job.job_id())
            .unwrap()
            .unwrap();
        assert_eq!(view.status(), JobStatus::WaitingSignal);
        assert_eq!(
            svc.deliver_signal(
                &account("acct-1"),
                job.job_id(),
                SignalKind::AdminApproved,
                &key(900),
            )
            .unwrap_err(),
            QueueError::WrongSignalKind
        );
        // Signal sai loại không tiêu thụ khoá sự kiện.
        assert_eq!(
            svc.deliver_signal(
                &account("acct-1"),
                job.job_id(),
                SignalKind::OwnerConfirmed,
                &key(900),
            )
            .unwrap(),
            SignalOutcome::Advanced {
                status: JobStatus::Ready,
                next_phase_ordinal: Some(3),
            }
        );
        let claim = claim_ok(&mut svc);
        assert_eq!(claim.phase_ordinal(), 3);
    }

    #[test]
    fn deadline_is_hard_for_leased_sleeping_waiting_and_late_ack() {
        let (mut svc, now, _reads) = service();
        let mut leased_req = work_request("acct-1", 1);
        leased_req.deadline_after_seconds = Some(50);
        let leased = enqueue_ok(&mut svc, leased_req);
        let mut sleep_req = request(
            "acct-2",
            JobKind::AccountDeletion,
            1,
            vec![PhaseSpec::sleep(1000)],
            2,
        );
        sleep_req.deadline_after_seconds = Some(50);
        let sleeping = enqueue_ok(&mut svc, sleep_req);
        let mut wait_req = request(
            "acct-3",
            JobKind::AccountDeletion,
            1,
            vec![PhaseSpec::wait_signal(SignalKind::OwnerConfirmed)],
            3,
        );
        wait_req.deadline_after_seconds = Some(50);
        let waiting = enqueue_ok(&mut svc, wait_req);

        now.set(NOW + 40);
        let claim = claim_ok(&mut svc);
        // Lease bị kẹp bởi deadline cứng.
        assert_eq!(claim.lease_expires_at(), NOW + 50);
        assert_eq!(claim.deadline_at(), Some(NOW + 50));

        now.set(NOW + 50);
        assert_eq!(
            svc.complete_phase(&claim).unwrap_err(),
            QueueError::StaleLease
        );
        for (acct, job) in [
            ("acct-1", leased),
            ("acct-2", sleeping),
            ("acct-3", waiting),
        ] {
            let view = svc.job_view(&account(acct), job.job_id()).unwrap().unwrap();
            assert_eq!(view.status(), JobStatus::Expired, "{acct}");
        }
        assert_eq!(
            svc.deliver_signal(
                &account("acct-3"),
                waiting.job_id(),
                SignalKind::OwnerConfirmed,
                &key(901),
            )
            .unwrap_err(),
            QueueError::NotWaitingSignal
        );
        assert!(
            svc.claim(WorkerCapabilities::exactly(1).unwrap())
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn attempt_counts_distinguish_delivery_failed_and_total() {
        let (mut svc, now, _reads) = service();
        let job = enqueue_ok(&mut svc, work_request("acct-1", 1));
        let claim = claim_ok(&mut svc);
        svc.fail_phase(&claim, FailureCode::TransientNetwork, None)
            .unwrap();
        now.set(NOW + 5);
        let claim = claim_ok(&mut svc);
        svc.release(&claim).unwrap();
        now.set(NOW + 10);
        let claim = claim_ok(&mut svc);
        svc.complete_phase(&claim).unwrap();
        let view = svc
            .job_view(&account("acct-1"), job.job_id())
            .unwrap()
            .unwrap();
        assert_eq!(view.delivery_count(), 3);
        assert_eq!(view.failed_attempts(), 1);
        assert_eq!(view.total_attempts(), 2);
        assert_eq!(view.status(), JobStatus::Completed);
    }

    #[test]
    fn snapshot_restore_preserves_checkpoint_sleep_signal_and_drops_claim() {
        let (mut svc, now, _reads) = service();
        let job_a = enqueue_ok(
            &mut svc,
            request(
                "acct-1",
                JobKind::AccountDeletion,
                1,
                vec![
                    PhaseSpec::work(PhaseKind::Prepare),
                    PhaseSpec::work(PhaseKind::Execute),
                ],
                1,
            ),
        );
        let first = claim_ok(&mut svc);
        svc.complete_phase(&first).unwrap();
        let leased = claim_ok(&mut svc);
        let job_b = enqueue_ok(
            &mut svc,
            request(
                "acct-2",
                JobKind::AccountDeletion,
                1,
                vec![PhaseSpec::sleep(1000), PhaseSpec::work(PhaseKind::Cleanup)],
                2,
            ),
        );
        let job_c = enqueue_ok(
            &mut svc,
            request(
                "acct-3",
                JobKind::OwnershipTransfer,
                1,
                vec![
                    PhaseSpec::wait_signal(SignalKind::OwnerConfirmed),
                    PhaseSpec::work(PhaseKind::Execute),
                ],
                3,
            ),
        );

        let mut restored = restore(&mut svc, &now);
        // Biên nhận trước restart stale; phase đã checkpoint không replay.
        assert_eq!(
            restored.complete_phase(&leased).unwrap_err(),
            QueueError::StaleLease
        );
        assert_eq!(
            restored
                .job_view(&account("acct-2"), job_b.job_id())
                .unwrap()
                .unwrap()
                .status(),
            JobStatus::Sleeping
        );
        assert_eq!(
            restored
                .job_view(&account("acct-3"), job_c.job_id())
                .unwrap()
                .unwrap()
                .status(),
            JobStatus::WaitingSignal
        );
        let replay = claim_ok(&mut restored);
        assert_eq!(replay.job_id(), job_a.job_id());
        assert_eq!(replay.phase_ordinal(), 1);
        assert_eq!(replay.execution_key(), leased.execution_key());
        assert!(replay.fencing_token() > leased.fencing_token());
        // Idempotency giữ qua restart.
        let outcome = restored
            .enqueue(request(
                "acct-1",
                JobKind::AccountDeletion,
                1,
                vec![
                    PhaseSpec::work(PhaseKind::Prepare),
                    PhaseSpec::work(PhaseKind::Execute),
                ],
                1,
            ))
            .unwrap();
        assert!(matches!(outcome, EnqueueOutcome::Existing(_)));
    }

    #[test]
    fn rate_limit_duplicate_bypasses_conflict_hidden_and_window_resets() {
        let config = QueueConfig {
            rate_per_account: 2,
            rate_global: 10,
            ..Default::default()
        };
        let (mut svc, now, _reads) = service_with(config);
        enqueue_ok(&mut svc, work_request("acct-1", 1));
        enqueue_ok(&mut svc, work_request("acct-1", 2));
        // Trùng đúng không tốn rate, vẫn trả Existing khi rate đã đầy.
        assert!(matches!(
            svc.enqueue(work_request("acct-1", 1)).unwrap(),
            EnqueueOutcome::Existing(_)
        ));
        // Conflict bị rate che: không lộ là conflict.
        let mut conflict = work_request("acct-1", 1);
        conflict.phases = vec![PhaseSpec::work(PhaseKind::Cleanup)];
        assert_eq!(
            svc.enqueue(conflict).unwrap_err(),
            EnqueueError::RateLimited
        );
        assert_eq!(
            svc.enqueue(work_request("acct-1", 3)).unwrap_err(),
            EnqueueError::RateLimited
        );
        now.set(NOW + 61);
        enqueue_ok(&mut svc, work_request("acct-1", 3));

        let config = QueueConfig {
            rate_per_account: 10,
            rate_global: 1,
            ..Default::default()
        };
        let (mut svc, _now, _reads) = service_with(config);
        enqueue_ok(&mut svc, work_request("acct-1", 1));
        assert_eq!(
            svc.enqueue(work_request("acct-2", 2)).unwrap_err(),
            EnqueueError::RateLimited
        );
    }

    #[test]
    fn store_caps_count_deadletter_and_duplicate_bypasses_full() {
        let config = QueueConfig {
            max_total_jobs: 2,
            max_jobs_per_account: 2,
            max_inflight_global: 2,
            max_inflight_per_account: 2,
            max_inflight_per_kind: 2,
            ..Default::default()
        };
        let (mut svc, _now, _reads) = service_with(config);
        enqueue_ok(&mut svc, work_request("acct-1", 1));
        enqueue_ok(&mut svc, work_request("acct-2", 2));
        assert!(matches!(
            svc.enqueue(work_request("acct-1", 1)).unwrap(),
            EnqueueOutcome::Existing(_)
        ));
        assert_eq!(
            svc.enqueue(work_request("acct-3", 3)).unwrap_err(),
            EnqueueError::StoreFull
        );

        let config = QueueConfig {
            max_jobs_per_account: 1,
            ..Default::default()
        };
        let (mut svc, _now, _reads) = service_with(config);
        enqueue_ok(&mut svc, work_request("acct-1", 1));
        assert_eq!(
            svc.enqueue(work_request("acct-1", 2)).unwrap_err(),
            EnqueueError::AccountStoreFull
        );
        enqueue_ok(&mut svc, work_request("acct-2", 2));
    }

    #[test]
    fn purge_terminal_after_retention_in_batches_deadletter_kept() {
        let config = QueueConfig {
            retention_seconds: 100,
            ..Default::default()
        };
        let (mut svc, now, _reads) = service_with(config);
        let completed = enqueue_ok(&mut svc, work_request("acct-1", 1));
        let claim = claim_ok(&mut svc);
        svc.complete_phase(&claim).unwrap();
        let cancelled = enqueue_ok(&mut svc, work_request("acct-1", 2));
        svc.cancel(&account("acct-1"), cancelled.job_id()).unwrap();
        let dead = enqueue_ok(&mut svc, work_request("acct-1", 3));
        let claim = claim_ok(&mut svc);
        svc.fail_phase(&claim, FailureCode::PermanentDownstream, None)
            .unwrap();
        enqueue_ok(&mut svc, work_request("acct-1", 4));
        let claim = claim_ok(&mut svc);
        svc.complete_phase(&claim).unwrap();
        assert_eq!(svc.job_count(), 4);

        now.set(NOW + 99);
        assert_eq!(svc.purge_terminal(10).unwrap(), 0);
        now.set(NOW + 100);
        assert_eq!(svc.purge_terminal(2).unwrap(), 2);
        assert_eq!(svc.purge_terminal(10).unwrap(), 1);
        assert_eq!(svc.job_count(), 1);
        assert_eq!(
            svc.job_view(&account("acct-1"), completed.job_id())
                .unwrap(),
            None
        );
        assert_eq!(
            svc.job_view(&account("acct-1"), dead.job_id())
                .unwrap()
                .unwrap()
                .status(),
            JobStatus::DeadLettered
        );
        // Sau purge tombstone, cùng khoá enqueue được job mới; dead-letter
        // thì vẫn Existing.
        assert!(matches!(
            svc.enqueue(work_request("acct-1", 1)).unwrap(),
            EnqueueOutcome::Created(_)
        ));
        assert!(matches!(
            svc.enqueue(work_request("acct-1", 3)).unwrap(),
            EnqueueOutcome::Existing(_)
        ));
    }

    #[test]
    fn clock_negative_fails_and_time_arithmetic_is_checked() {
        let (mut svc, now, _reads) = service();
        now.set(-1);
        assert_eq!(
            svc.enqueue(work_request("acct-1", 1)).unwrap_err(),
            EnqueueError::ClockOutOfRange
        );
        assert_eq!(
            svc.claim(WorkerCapabilities::exactly(1).unwrap())
                .unwrap_err(),
            QueueError::ClockOutOfRange
        );

        let (mut svc, now, _reads) = service();
        now.set(i64::MAX - 10);
        let mut req = work_request("acct-1", 1);
        req.delay_seconds = 3600;
        assert_eq!(svc.enqueue(req).unwrap_err(), EnqueueError::ClockOutOfRange);
        enqueue_ok(&mut svc, work_request("acct-1", 2));
        assert_eq!(
            svc.claim(WorkerCapabilities::exactly(1).unwrap())
                .unwrap_err(),
            QueueError::ClockOutOfRange
        );
    }

    #[test]
    fn claim_reads_clock_exactly_once() {
        let (mut svc, _now, reads) = service();
        enqueue_ok(&mut svc, work_request("acct-1", 1));
        reads.set(0);
        claim_ok(&mut svc);
        assert_eq!(reads.get(), 1);
    }

    #[test]
    fn execution_key_is_canonical_and_unambiguous() {
        let base_fingerprint = fingerprint(1, payload(), vec![PhaseSpec::work(PhaseKind::Execute)]);
        let derive = |account_name: &str,
                      kind: JobKind,
                      key_number: u32,
                      ordinal: u16,
                      phase_kind: PhaseKind,
                      fp: &Fingerprint| {
            ExecutionKey::derive(
                &account(account_name),
                kind,
                &key(key_number),
                ordinal,
                phase_kind,
                fp,
            )
        };
        let base = derive(
            "acct-1",
            JobKind::AccountDeletion,
            1,
            0,
            PhaseKind::Execute,
            &base_fingerprint,
        );
        // Cùng fingerprint (kể cả khác deadline tương đối, vốn không nằm
        // trong khoá) cho cùng execution_key để downstream dedupe.
        let mut same_fingerprint = base_fingerprint.clone();
        same_fingerprint.deadline_after_seconds = Some(3600);
        assert_eq!(
            base,
            derive(
                "acct-1",
                JobKind::AccountDeletion,
                1,
                0,
                PhaseKind::Execute,
                &same_fingerprint,
            )
        );
        let payload_variants = [
            // Khác subject, epoch, object hiện diện, token hiện diện,
            // policy version.
            payload_with("subject-2", 1),
            payload_with("subject-1", 2),
            JobPayload::new(OpaqueRef::new("subject-1").unwrap(), None, None, 1, 1).unwrap(),
            JobPayload::new(
                OpaqueRef::new("subject-1").unwrap(),
                Some(OpaqueRef::new("object-1").unwrap()),
                Some(OpaqueRef::new("token-1").unwrap()),
                1,
                1,
            )
            .unwrap(),
            JobPayload::new(
                OpaqueRef::new("subject-1").unwrap(),
                Some(OpaqueRef::new("object-1").unwrap()),
                None,
                1,
                2,
            )
            .unwrap(),
        ];
        let mut others = vec![
            derive(
                "acct-2",
                JobKind::AccountDeletion,
                1,
                0,
                PhaseKind::Execute,
                &base_fingerprint,
            ),
            derive(
                "acct-1",
                JobKind::MediaPurge,
                1,
                0,
                PhaseKind::Execute,
                &base_fingerprint,
            ),
            derive(
                "acct-1",
                JobKind::AccountDeletion,
                2,
                0,
                PhaseKind::Execute,
                &base_fingerprint,
            ),
            derive(
                "acct-1",
                JobKind::AccountDeletion,
                1,
                1,
                PhaseKind::Execute,
                &base_fingerprint,
            ),
            derive(
                "acct-1",
                JobKind::AccountDeletion,
                1,
                0,
                PhaseKind::Cleanup,
                &base_fingerprint,
            ),
            // Khác version và khác plan (loại phase, sleep, signal, độ dài).
            derive(
                "acct-1",
                JobKind::AccountDeletion,
                1,
                0,
                PhaseKind::Execute,
                &fingerprint(2, payload(), vec![PhaseSpec::work(PhaseKind::Execute)]),
            ),
            derive(
                "acct-1",
                JobKind::AccountDeletion,
                1,
                0,
                PhaseKind::Execute,
                &fingerprint(1, payload(), vec![PhaseSpec::work(PhaseKind::Cleanup)]),
            ),
            derive(
                "acct-1",
                JobKind::AccountDeletion,
                1,
                0,
                PhaseKind::Execute,
                &fingerprint(
                    1,
                    payload(),
                    vec![PhaseSpec::sleep(10), PhaseSpec::work(PhaseKind::Execute)],
                ),
            ),
            derive(
                "acct-1",
                JobKind::AccountDeletion,
                1,
                0,
                PhaseKind::Execute,
                &fingerprint(
                    1,
                    payload(),
                    vec![
                        PhaseSpec::wait_signal(SignalKind::OwnerConfirmed),
                        PhaseSpec::work(PhaseKind::Execute),
                    ],
                ),
            ),
        ];
        for variant in payload_variants {
            others.push(derive(
                "acct-1",
                JobKind::AccountDeletion,
                1,
                0,
                PhaseKind::Execute,
                &fingerprint(1, variant, vec![PhaseSpec::work(PhaseKind::Execute)]),
            ));
        }
        for other in others {
            assert_ne!(base, other);
        }
        // Length-prefix chống nhập nhằng ranh giới trường.
        let a = ExecutionKey::derive(
            &account("ab"),
            JobKind::AccountDeletion,
            &IdempotencyKey::new("cdefghijklmnopqr").unwrap(),
            0,
            PhaseKind::Execute,
            &base_fingerprint,
        );
        let b = ExecutionKey::derive(
            &account("a"),
            JobKind::AccountDeletion,
            &IdempotencyKey::new("bcdefghijklmnopq").unwrap(),
            0,
            PhaseKind::Execute,
            &base_fingerprint,
        );
        assert_ne!(a, b);
        assert!(!format!("{base:?}").contains("idem-key"));
    }

    #[test]
    fn execution_key_incarnation_after_purge_differs_unless_fingerprint_same() {
        let config = QueueConfig {
            retention_seconds: 0,
            ..Default::default()
        };
        let (mut svc, _now, _reads) = service_with(config);
        let incarnation = |svc: &mut Svc, payload: JobPayload, version: u32| {
            let mut req = work_request("acct-1", 1);
            req.payload = payload;
            req.version = version;
            enqueue_ok(svc, req);
            let claim = svc
                .claim(WorkerCapabilities::new(1, 2).unwrap())
                .unwrap()
                .unwrap();
            let execution_key = claim.execution_key().clone();
            svc.complete_phase(&claim).unwrap();
            assert_eq!(svc.purge_terminal(1).unwrap(), 1);
            execution_key
        };
        let first = incarnation(&mut svc, payload_with("subject-1", 1), 1);
        // Cùng khoá idempotency sau purge nhưng epoch khác: incarnation mới
        // không bị downstream dedupe nhầm thành hiệu ứng cũ.
        let epoch_changed = incarnation(&mut svc, payload_with("subject-1", 2), 1);
        assert_ne!(first, epoch_changed);
        // Khác payload (subject) và khác version cũng khác khoá.
        let payload_changed = incarnation(&mut svc, payload_with("subject-2", 2), 1);
        assert_ne!(epoch_changed, payload_changed);
        let version_changed = incarnation(&mut svc, payload_with("subject-1", 1), 2);
        assert_ne!(first, version_changed);
        // Cùng fingerprint sau purge thì cùng khoá: downstream dedupe đúng
        // hiệu ứng đã làm, không nhân đôi.
        assert_eq!(
            first,
            incarnation(&mut svc, payload_with("subject-1", 1), 1)
        );
        // Hai instance độc lập cùng fingerprint cũng cùng khoá.
        let (mut other, _now, _reads) = service();
        enqueue_ok(&mut other, work_request("acct-1", 1));
        assert_eq!(claim_ok(&mut other).execution_key(), &first);
    }

    #[test]
    fn jitter_panic_in_fail_and_release_limit_leaves_job_leased_and_restorable() {
        // fail_phase: jitter panic không mutate dở dang.
        let (mut svc, now, _reads) = service();
        let job = enqueue_ok(&mut svc, work_request("acct-1", 1));
        let claim = claim_ok(&mut svc);
        svc.jitter.panic = true;
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            svc.fail_phase(&claim, FailureCode::TransientNetwork, None)
        }));
        assert!(panicked.is_err());
        svc.jitter.panic = false;
        let view = svc
            .job_view(&account("acct-1"), job.job_id())
            .unwrap()
            .unwrap();
        assert_eq!(view.status(), JobStatus::Leased);
        assert_eq!(view.failed_attempts(), 0);
        assert_eq!(view.total_attempts(), 0);
        assert!(view.lease_expires_at().is_some());
        // Snapshot sau panic restore được; claim lại cùng phase/khoá.
        let mut restored = restore(&mut svc, &now);
        let replay = claim_ok(&mut restored);
        assert_eq!(replay.execution_key(), claim.execution_key());
        assert!(replay.fencing_token() > claim.fencing_token());
        // Gọi lại fail sau panic ghi đúng một lần thất bại.
        assert!(matches!(
            restored
                .fail_phase(&replay, FailureCode::TransientNetwork, None)
                .unwrap(),
            FailOutcome::RetryScheduled { .. }
        ));

        // release vượt trần: panic không reset bộ đếm release, không kẹt.
        // max_attempts = 2 để lần thất bại do release vượt trần còn retry
        // (đường dead-letter không gọi jitter).
        let config = QueueConfig {
            max_attempts: 2,
            ..Default::default()
        };
        let (mut svc, now, _reads) = service_with(config);
        let job = enqueue_ok(&mut svc, work_request("acct-1", 1));
        for offset in [0, 5] {
            now.set(NOW + offset);
            let claim = claim_ok(&mut svc);
            svc.release(&claim).unwrap();
        }
        now.set(NOW + 10);
        let claim = claim_ok(&mut svc);
        svc.jitter.panic = true;
        let panicked =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| svc.release(&claim)));
        assert!(panicked.is_err());
        svc.jitter.panic = false;
        let view = svc
            .job_view(&account("acct-1"), job.job_id())
            .unwrap()
            .unwrap();
        assert_eq!(view.status(), JobStatus::Leased);
        assert_eq!(view.failed_attempts(), 0);
        let mut restored = restore(&mut svc, &now);
        let replay = claim_ok(&mut restored);
        assert_eq!(replay.execution_key(), claim.execution_key());
        // Release lại vẫn chạm trần và tính thất bại, chứng tỏ bộ đếm
        // release không bị panic xoá.
        assert_eq!(
            restored.release(&replay).unwrap(),
            ReleaseOutcome::ReleaseLimitCountedAsFailure {
                available_at: Some(NOW + 15),
                dead_lettered: false,
            }
        );
    }

    #[test]
    fn jitter_panic_in_reap_lease_expiry_leaves_job_restorable() {
        let (mut svc, now, _reads) = service();
        let job = enqueue_ok(&mut svc, work_request("acct-1", 1));
        let claim = claim_ok(&mut svc);
        now.set(NOW + 30);
        svc.jitter.panic = true;
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            svc.job_view(&account("acct-1"), job.job_id())
        }));
        assert!(panicked.is_err());
        svc.jitter.panic = false;
        // Job vẫn leased nguyên vẹn nên snapshot/restore được; reap sau đó
        // tính thất bại lease đúng một lần.
        let mut restored = restore(&mut svc, &now);
        let view = restored
            .job_view(&account("acct-1"), job.job_id())
            .unwrap()
            .unwrap();
        assert_eq!(view.status(), JobStatus::Ready);
        assert_eq!(view.failed_attempts(), 1);
        assert_eq!(view.available_at(), NOW + 35);
        now.set(NOW + 35);
        let replay = claim_ok(&mut restored);
        assert_eq!(replay.execution_key(), claim.execution_key());
    }

    #[test]
    fn sleep_finished_before_deadline_completes_at_wake_even_when_reaped_late() {
        let config = QueueConfig {
            retention_seconds: 100,
            ..Default::default()
        };
        let (mut svc, now, _reads) = service_with(config);
        let mut req = request(
            "acct-1",
            JobKind::AccountDeletion,
            1,
            vec![PhaseSpec::sleep(10)],
            1,
        );
        req.deadline_after_seconds = Some(50);
        let job = enqueue_ok(&mut svc, req);
        // Reap muộn sau deadline: sleep đã xong tại NOW+10 < deadline nên
        // Completed, terminal_at = wake, retention tính từ wake.
        now.set(NOW + 60);
        let view = svc
            .job_view(&account("acct-1"), job.job_id())
            .unwrap()
            .unwrap();
        assert_eq!(view.status(), JobStatus::Completed);
        now.set(NOW + 109);
        assert_eq!(svc.purge_terminal(1).unwrap(), 0);
        now.set(NOW + 110);
        assert_eq!(svc.purge_terminal(1).unwrap(), 1);

        // Chuỗi sleep xong trước deadline rồi vào Work/Wait: phần đã qua
        // được giữ, deadline cắt phase đang dở.
        for (phases, expected_ordinal) in [
            (
                vec![
                    PhaseSpec::sleep(10),
                    PhaseSpec::sleep(10),
                    PhaseSpec::work(PhaseKind::Execute),
                ],
                2,
            ),
            (
                vec![
                    PhaseSpec::sleep(10),
                    PhaseSpec::wait_signal(SignalKind::OwnerConfirmed),
                ],
                1,
            ),
            (vec![PhaseSpec::sleep(60)], 0),
            // Sleep xong đúng tại deadline thì deadline thắng.
            (vec![PhaseSpec::sleep(50)], 0),
        ] {
            let (mut svc, now, _reads) = service();
            let mut req = request("acct-1", JobKind::AccountDeletion, 1, phases, 1);
            req.deadline_after_seconds = Some(50);
            let job = enqueue_ok(&mut svc, req);
            now.set(NOW + 60);
            let view = svc
                .job_view(&account("acct-1"), job.job_id())
                .unwrap()
                .unwrap();
            assert_eq!(view.status(), JobStatus::Expired);
            assert_eq!(view.current_phase_ordinal(), Some(expected_ordinal));
        }

        // Lease hết hạn trước deadline tính thất bại tại mốc hết lease,
        // rồi deadline mới Expired; hết lượt tại mốc đó thì DeadLettered
        // trước deadline, không bị Expired ghi đè.
        let (mut svc, now, _reads) = service();
        let mut req = work_request("acct-1", 1);
        req.deadline_after_seconds = Some(50);
        let job = enqueue_ok(&mut svc, req);
        claim_ok(&mut svc);
        now.set(NOW + 60);
        let view = svc
            .job_view(&account("acct-1"), job.job_id())
            .unwrap()
            .unwrap();
        assert_eq!(view.status(), JobStatus::Expired);
        assert_eq!(view.failed_attempts(), 1);
        assert_eq!(view.total_attempts(), 1);

        let config = QueueConfig {
            max_attempts: 1,
            ..Default::default()
        };
        let (mut svc, now, _reads) = service_with(config);
        let mut req = work_request("acct-1", 1);
        req.deadline_after_seconds = Some(50);
        let job = enqueue_ok(&mut svc, req);
        claim_ok(&mut svc);
        now.set(NOW + 60);
        let view = svc
            .job_view(&account("acct-1"), job.job_id())
            .unwrap()
            .unwrap();
        assert_eq!(view.status(), JobStatus::DeadLettered);
    }

    #[test]
    fn duplicate_fingerprint_delay_is_not_validated_before_existing() {
        let (mut svc, _now, _reads) = service();
        let mut req = work_request("acct-1", 1);
        req.deadline_after_seconds = Some(50);
        let first = enqueue_ok(&mut svc, req);
        for delay in [50, 51, MAX_DELAY_OR_SLEEP_SECONDS + 1, -1] {
            let mut retry = work_request("acct-1", 1);
            retry.deadline_after_seconds = Some(50);
            retry.delay_seconds = delay;
            let outcome = svc.enqueue(retry).unwrap();
            assert!(
                matches!(outcome, EnqueueOutcome::Existing(_)),
                "delay {delay}"
            );
            assert_eq!(outcome.receipt().job_id(), first.job_id());
        }
        // Job mới với delay >= deadline vẫn bị từ chối như cũ.
        let mut req = work_request("acct-1", 2);
        req.deadline_after_seconds = Some(50);
        req.delay_seconds = 50;
        assert_eq!(svc.enqueue(req).unwrap_err(), EnqueueError::InvalidDeadline);
    }

    #[test]
    fn enqueue_reaps_and_purges_before_store_cap_and_cleans_rate_map() {
        let config = QueueConfig {
            max_total_jobs: 1,
            max_jobs_per_account: 1,
            max_inflight_global: 1,
            max_inflight_per_account: 1,
            max_inflight_per_kind: 1,
            retention_seconds: 0,
            ..Default::default()
        };
        let (mut svc, now, _reads) = service_with(config);
        // Sleep xong trước deadline, reap muộn lúc enqueue job mới:
        // tombstone completed quá retention bị purge trước trần store.
        let mut req = request(
            "acct-1",
            JobKind::AccountDeletion,
            1,
            vec![PhaseSpec::sleep(10)],
            1,
        );
        req.deadline_after_seconds = Some(50);
        enqueue_ok(&mut svc, req);
        now.set(NOW + 60);
        let outcome = svc.enqueue(work_request("acct-1", 2)).unwrap();
        assert!(matches!(outcome, EnqueueOutcome::Created(_)));
        assert_eq!(svc.job_count(), 1);
        // Tombstone completed thường cũng không chặn enqueue mới.
        let claim = claim_ok(&mut svc);
        svc.complete_phase(&claim).unwrap();
        let outcome = svc.enqueue(work_request("acct-1", 3)).unwrap();
        assert!(matches!(outcome, EnqueueOutcome::Created(_)));
        assert_eq!(svc.job_count(), 1);

        // Map rate theo tài khoản dọn mục hết cửa sổ ở enqueue.
        let (mut svc, now, _reads) = service();
        enqueue_ok(&mut svc, work_request("acct-1", 1));
        assert!(svc.rate_by_account.contains_key(&account("acct-1")));
        now.set(NOW + 61);
        enqueue_ok(&mut svc, work_request("acct-2", 2));
        assert!(!svc.rate_by_account.contains_key(&account("acct-1")));
        assert!(svc.rate_by_account.contains_key(&account("acct-2")));
    }

    #[test]
    fn snapshot_validate_rejects_infeasible_invariants() {
        let (mut svc, now, _reads) = service();
        let mut req = work_request("acct-1", 1);
        req.deadline_after_seconds = Some(3600);
        enqueue_ok(&mut svc, req);
        claim_ok(&mut svc);
        let snapshot = svc.snapshot().unwrap();
        let restore_err = |snapshot: QueueSnapshot| {
            QueueService::restore(
                snapshot,
                FakeRandom::default(),
                FakeClock {
                    now: now.clone(),
                    reads: Rc::new(Cell::new(0)),
                },
                FakeJitter::default(),
            )
            .err()
            .unwrap()
        };
        let mutations: Vec<fn(&mut QueueSnapshot)> = vec![
            // deadline != created_at + deadline_after.
            |s| s.jobs[0].deadline_at = Some(NOW + 3601),
            // phase_failed = max_attempts mà chưa dead-letter.
            |s| {
                s.jobs[0].phase_failed_attempts = 5;
                s.jobs[0].failed_attempts = 5;
                s.jobs[0].total_attempts = 5;
                s.jobs[0].delivery_count = 6;
                s.jobs[0].fencing_token = 6;
                s.jobs[0].last_failure = Some((0, 1, FailureCode::TransientNetwork));
            },
            // fencing chạm MAX.
            |s| s.jobs[0].fencing_token = u64::MAX,
            // seq 0.
            |s| s.jobs[0].created_seq = 0,
            // available trước lúc tạo.
            |s| s.jobs[0].available_at = NOW - 1,
            // terminal ở trạng thái chưa cuối.
            |s| s.jobs[0].terminal_at = Some(NOW),
            // waiting_since ở trạng thái leased.
            |s| s.jobs[0].waiting_since = Some(NOW),
            // signal key thừa so với phase chờ đã qua.
            |s| s.jobs[0].consumed_signal_keys.push(key(900)),
            // total != failed + checkpoint.
            |s| s.jobs[0].total_attempts = 1,
            // last_failure sai ordinal hiện tại.
            |s| {
                s.jobs[0].last_failure = Some((1, 1, FailureCode::TransientNetwork));
            },
        ];
        for mutate in mutations {
            let mut bad = snapshot.clone();
            mutate(&mut bad);
            assert_eq!(restore_err(bad), RestoreError::CorruptedSnapshot);
        }

        // Waiting: waiting_since trước lúc tạo / thiếu / signal key thừa.
        let (mut svc, now, _reads) = service();
        enqueue_ok(
            &mut svc,
            request(
                "acct-1",
                JobKind::AccountDeletion,
                1,
                vec![PhaseSpec::wait_signal(SignalKind::OwnerConfirmed)],
                1,
            ),
        );
        let snapshot = svc.snapshot().unwrap();
        for mutate in [
            (|s: &mut QueueSnapshot| s.jobs[0].waiting_since = Some(NOW - 1))
                as fn(&mut QueueSnapshot),
            |s: &mut QueueSnapshot| s.jobs[0].waiting_since = None,
            |s: &mut QueueSnapshot| s.jobs[0].consumed_signal_keys.push(key(901)),
        ] {
            let mut bad = snapshot.clone();
            mutate(&mut bad);
            assert_eq!(restore_err(bad), RestoreError::CorruptedSnapshot);
        }
        let _ = now;

        // Completed tại wake trước deadline: terminal dời tới deadline là
        // không khả thi; Expired lệch khỏi deadline cũng vậy.
        let (mut svc, now, _reads) = service();
        let mut req = request(
            "acct-1",
            JobKind::AccountDeletion,
            1,
            vec![PhaseSpec::sleep(10)],
            1,
        );
        req.deadline_after_seconds = Some(50);
        enqueue_ok(&mut svc, req);
        now.set(NOW + 60);
        let mut bad = svc.snapshot().unwrap();
        assert_eq!(bad.jobs[0].status, JobStatus::Completed);
        assert_eq!(bad.jobs[0].terminal_at, Some(NOW + 10));
        bad.jobs[0].terminal_at = Some(NOW + 50);
        assert_eq!(restore_err(bad), RestoreError::CorruptedSnapshot);

        let (mut svc, now, _reads) = service();
        let mut req = work_request("acct-1", 1);
        req.deadline_after_seconds = Some(50);
        enqueue_ok(&mut svc, req);
        now.set(NOW + 60);
        let mut bad = svc.snapshot().unwrap();
        assert_eq!(bad.jobs[0].status, JobStatus::Expired);
        assert_eq!(bad.jobs[0].terminal_at, Some(NOW + 50));
        bad.jobs[0].terminal_at = Some(NOW + 49);
        assert_eq!(restore_err(bad), RestoreError::CorruptedSnapshot);
    }

    #[test]
    fn claim_skips_fencing_exhausted_job_without_blocking_others() {
        let (mut svc, _now, _reads) = service();
        let first = enqueue_ok(&mut svc, work_request("acct-1", 1));
        let second = enqueue_ok(&mut svc, work_request("acct-2", 2));
        svc.jobs.get_mut(&first.job_id()).unwrap().fencing_token = FENCING_EXHAUSTED;
        svc.jobs.get_mut(&second.job_id()).unwrap().fencing_token = u64::MAX;
        assert!(
            svc.claim(WorkerCapabilities::exactly(1).unwrap())
                .unwrap()
                .is_none()
        );
        svc.jobs.get_mut(&second.job_id()).unwrap().fencing_token = 0;
        let claim = claim_ok(&mut svc);
        assert_eq!(claim.job_id(), second.job_id());
    }

    #[test]
    fn fail_already_recorded_is_last_failure_only_and_signal_key_is_per_job() {
        let (mut svc, now, _reads) = service();
        enqueue_ok(&mut svc, work_request("acct-1", 1));
        let first = claim_ok(&mut svc);
        svc.fail_phase(&first, FailureCode::TransientNetwork, None)
            .unwrap();
        assert_eq!(
            svc.fail_phase(&first, FailureCode::TransientNetwork, None)
                .unwrap(),
            FailOutcome::AlreadyRecorded
        );
        now.set(NOW + 5);
        let second = claim_ok(&mut svc);
        svc.fail_phase(&second, FailureCode::DownstreamUnavailable, None)
            .unwrap();
        // Lần thất bại cũ đã bị thay thế: không còn AlreadyRecorded.
        assert_eq!(
            svc.fail_phase(&first, FailureCode::TransientNetwork, None)
                .unwrap_err(),
            QueueError::StaleLease
        );
        // Cùng biên nhận lần cuối nhưng khác mã cũng stale.
        assert_eq!(
            svc.fail_phase(&second, FailureCode::TransientNetwork, None)
                .unwrap_err(),
            QueueError::StaleLease
        );
        assert_eq!(
            svc.fail_phase(&second, FailureCode::DownstreamUnavailable, None)
                .unwrap(),
            FailOutcome::AlreadyRecorded
        );

        // Khoá sự kiện signal theo job: cùng khoá cho hai job đều tiến.
        let (mut svc, _now, _reads) = service();
        let job_a = enqueue_ok(
            &mut svc,
            request(
                "acct-1",
                JobKind::AccountDeletion,
                1,
                vec![PhaseSpec::wait_signal(SignalKind::OwnerConfirmed)],
                1,
            ),
        );
        let job_b = enqueue_ok(
            &mut svc,
            request(
                "acct-2",
                JobKind::AccountDeletion,
                1,
                vec![PhaseSpec::wait_signal(SignalKind::OwnerConfirmed)],
                2,
            ),
        );
        for (acct, job) in [("acct-1", job_a), ("acct-2", job_b)] {
            assert!(matches!(
                svc.deliver_signal(
                    &account(acct),
                    job.job_id(),
                    SignalKind::OwnerConfirmed,
                    &key(902),
                )
                .unwrap(),
                SignalOutcome::Advanced { .. }
            ));
        }
        assert_eq!(
            svc.deliver_signal(
                &account("acct-1"),
                job_a.job_id(),
                SignalKind::OwnerConfirmed,
                &key(902),
            )
            .unwrap(),
            SignalOutcome::AlreadyRecorded
        );
    }

    #[test]
    fn crash_window_before_effect_replays_same_phase_and_key() {
        let (mut svc, now, _reads) = service();
        enqueue_ok(&mut svc, work_request("acct-1", 1));
        let claim = claim_ok(&mut svc);
        let mut ledger = DedupLedger::default();
        // Crash (SIGKILL) trước hiệu ứng: restart bỏ claim.
        let mut restored = restore(&mut svc, &now);
        drop(svc);
        assert_eq!(
            restored.complete_phase(&claim).unwrap_err(),
            QueueError::StaleLease
        );
        let replay = claim_ok(&mut restored);
        assert_eq!(replay.execution_key(), claim.execution_key());
        assert!(ledger.apply(&replay));
        restored.complete_phase(&replay).unwrap();
        assert_eq!(ledger.effect_count(), 1);
    }

    #[test]
    fn crash_window_after_effect_before_ack_dedupes_by_execution_key() {
        let (mut svc, now, _reads) = service();
        enqueue_ok(&mut svc, work_request("acct-1", 1));
        let claim = claim_ok(&mut svc);
        let mut ledger = DedupLedger::default();
        assert!(ledger.apply(&claim));
        // Crash sau hiệu ứng, trước complete_phase: replay cùng khoá,
        // downstream dedupe nên hiệu ứng không nhân đôi.
        let mut restored = restore(&mut svc, &now);
        drop(svc);
        let replay = claim_ok(&mut restored);
        assert_eq!(replay.execution_key(), claim.execution_key());
        assert!(!ledger.apply(&replay));
        restored.complete_phase(&replay).unwrap();
        assert_eq!(ledger.effect_count(), 1);
    }

    #[test]
    fn crash_window_after_checkpoint_does_not_replay_completed_phase() {
        let (mut svc, now, _reads) = service();
        enqueue_ok(
            &mut svc,
            request(
                "acct-1",
                JobKind::AccountDeletion,
                1,
                vec![
                    PhaseSpec::work(PhaseKind::Prepare),
                    PhaseSpec::work(PhaseKind::Execute),
                ],
                1,
            ),
        );
        let mut ledger = DedupLedger::default();
        let first = claim_ok(&mut svc);
        assert!(ledger.apply(&first));
        svc.complete_phase(&first).unwrap();
        // Crash sau checkpoint: restore chỉ giao phase kế tiếp.
        let mut restored = restore(&mut svc, &now);
        drop(svc);
        let next = claim_ok(&mut restored);
        assert_eq!(next.phase_ordinal(), 1);
        assert_ne!(next.execution_key(), first.execution_key());
        assert!(ledger.apply(&next));
        restored.complete_phase(&next).unwrap();
        assert_eq!(ledger.effect_count(), 2);
        assert!(
            restored
                .claim(WorkerCapabilities::exactly(1).unwrap())
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn security_poc_zombie_fencing_cannot_ack_nack_heartbeat_or_release() {
        let (mut svc, now, _reads) = service();
        enqueue_ok(&mut svc, work_request("acct-1", 1));
        let zombie = claim_ok(&mut svc);
        now.set(NOW + 35);
        let current = claim_ok(&mut svc);
        assert!(current.fencing_token() > zombie.fencing_token());
        assert_eq!(svc.heartbeat(&zombie).unwrap_err(), QueueError::StaleLease);
        assert_eq!(
            svc.complete_phase(&zombie).unwrap_err(),
            QueueError::StaleLease
        );
        assert_eq!(
            svc.fail_phase(&zombie, FailureCode::TransientNetwork, None)
                .unwrap_err(),
            QueueError::StaleLease
        );
        assert_eq!(svc.release(&zombie).unwrap_err(), QueueError::StaleLease);
        svc.complete_phase(&current).unwrap();
        // Zombie gọi lại sau khi worker hiện hành checkpoint vẫn stale,
        // không được AlreadyRecorded.
        assert_eq!(
            svc.complete_phase(&zombie).unwrap_err(),
            QueueError::StaleLease
        );
    }

    #[test]
    fn security_poc_cross_account_oracle_is_indistinguishable() {
        let (mut svc, _now, _reads) = service();
        let job = enqueue_ok(&mut svc, work_request("acct-1", 1));
        let missing = JobId::try_from_bytes([0x99; 16]).unwrap();
        assert_eq!(
            svc.job_view(&account("acct-2"), job.job_id()).unwrap(),
            svc.job_view(&account("acct-2"), missing).unwrap()
        );
        assert_eq!(
            svc.cancel(&account("acct-2"), job.job_id()).unwrap_err(),
            svc.cancel(&account("acct-2"), missing).unwrap_err()
        );
        assert_eq!(
            svc.deliver_signal(
                &account("acct-2"),
                job.job_id(),
                SignalKind::OwnerConfirmed,
                &key(902),
            )
            .unwrap_err(),
            QueueError::NotFound
        );
        // Job của acct-1 không bị ảnh hưởng bởi các lần dò của acct-2.
        let claim = claim_ok(&mut svc);
        assert_eq!(claim.job_id(), job.job_id());
        svc.complete_phase(&claim).unwrap();
    }

    #[test]
    fn security_poc_sentinel_values_rejected_and_never_in_debug() {
        assert!(AccountId::new("SENTINEL-ACCOUNT").is_err());
        assert!(OpaqueRef::new("sentinel-subject-1").is_err());
        assert!(IdempotencyKey::new("sentinel-key-0123456789").is_err());
        assert!(IdempotencyKey::new("short").is_err());
        assert!(IdempotencyKey::new("Has-Uppercase-0123456789").is_err());
        assert!(JobId::try_from_bytes([0; 16]).is_err());

        let (mut svc, _now, _reads) = service();
        let mut req = work_request("acct-secret-xyz", 1);
        req.payload = JobPayload::new(
            OpaqueRef::new("subject-secret-xyz").unwrap(),
            Some(OpaqueRef::new("object-secret-xyz").unwrap()),
            Some(OpaqueRef::new("tokenref-secret-xyz").unwrap()),
            1,
            1,
        )
        .unwrap();
        req.idempotency_key = IdempotencyKey::new("idem-secret-xyz-0123456789").unwrap();
        let request_debug = format!("{req:?}");
        let receipt = enqueue_ok(&mut svc, req);
        let claim = claim_ok(&mut svc);
        svc.complete_phase(&claim).unwrap();
        let snapshot = svc.snapshot().unwrap();
        let events = svc.drain_events();
        assert_eq!(
            events.iter().map(|e| e.kind()).collect::<Vec<_>>(),
            vec![
                QueueEventKind::Enqueued,
                QueueEventKind::Claimed,
                QueueEventKind::JobCompleted,
            ]
        );
        for text in [
            request_debug,
            format!("{receipt:?}"),
            format!("{claim:?}"),
            format!("{:?}", claim.payload()),
            format!("{:?}", claim.execution_key()),
            format!("{snapshot:?}"),
            format!("{events:?}"),
            format!("{:?}", EnqueueError::IdempotencyConflict),
            format!("{}", EnqueueError::IdempotencyConflict),
        ] {
            assert!(!text.contains("secret-xyz"), "{text}");
            assert!(!text.contains("idem-secret"), "{text}");
        }
    }

    #[test]
    fn security_poc_cancel_fences_inflight_claim_and_later_signal() {
        let (mut svc, _now, _reads) = service();
        let job = enqueue_ok(
            &mut svc,
            request(
                "acct-1",
                JobKind::OwnershipTransfer,
                1,
                vec![
                    PhaseSpec::work(PhaseKind::Prepare),
                    PhaseSpec::wait_signal(SignalKind::OwnerConfirmed),
                ],
                1,
            ),
        );
        let claim = claim_ok(&mut svc);
        assert_eq!(
            svc.cancel(&account("acct-1"), job.job_id()).unwrap(),
            CancelOutcome::Cancelled
        );
        assert_eq!(
            svc.cancel(&account("acct-1"), job.job_id()).unwrap(),
            CancelOutcome::AlreadyRecorded
        );
        assert_eq!(
            svc.complete_phase(&claim).unwrap_err(),
            QueueError::StaleLease
        );
        assert_eq!(svc.heartbeat(&claim).unwrap_err(), QueueError::StaleLease);
        assert_eq!(
            svc.deliver_signal(
                &account("acct-1"),
                job.job_id(),
                SignalKind::OwnerConfirmed,
                &key(903),
            )
            .unwrap_err(),
            QueueError::NotWaitingSignal
        );
        assert!(
            svc.claim(WorkerCapabilities::exactly(1).unwrap())
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn security_poc_clock_rollback_does_not_extend_lease_rate_or_deadline() {
        let config = QueueConfig {
            rate_per_account: 1,
            ..Default::default()
        };
        let (mut svc, now, _reads) = service_with(config);
        let mut req = work_request("acct-1", 1);
        req.deadline_after_seconds = Some(100);
        let job = enqueue_ok(&mut svc, req);
        let claim = claim_ok(&mut svc);
        assert_eq!(claim.lease_expires_at(), NOW + 30);

        // Đồng hồ lùi xa: thời gian hiệu dụng giữ high-water, heartbeat
        // không kéo lease về mốc sớm hơn, rate không mở lại.
        now.set(NOW - 3600);
        let heartbeat = svc.heartbeat(&claim).unwrap();
        assert_eq!(heartbeat.lease_expires_at, NOW + 30);
        assert_eq!(
            svc.enqueue(work_request("acct-1", 2)).unwrap_err(),
            EnqueueError::RateLimited
        );
        // Tiến tới deadline rồi lùi lại: deadline đã quan sát vẫn cắt job.
        now.set(NOW + 100);
        assert_eq!(
            svc.job_view(&account("acct-1"), job.job_id())
                .unwrap()
                .unwrap()
                .status(),
            JobStatus::Expired
        );
        now.set(NOW);
        assert_eq!(
            svc.job_view(&account("acct-1"), job.job_id())
                .unwrap()
                .unwrap()
                .status(),
            JobStatus::Expired
        );
        assert_eq!(
            svc.complete_phase(&claim).unwrap_err(),
            QueueError::StaleLease
        );
    }

    #[test]
    fn security_poc_corrupted_snapshot_fails_closed() {
        let (mut svc, now, _reads) = service();
        let mut req = work_request("acct-1", 1);
        req.deadline_after_seconds = Some(3600);
        enqueue_ok(&mut svc, req);
        claim_ok(&mut svc);
        let snapshot = svc.snapshot().unwrap();

        let restore_err = |snapshot: QueueSnapshot| {
            QueueService::restore(
                snapshot,
                FakeRandom::default(),
                FakeClock {
                    now: now.clone(),
                    reads: Rc::new(Cell::new(0)),
                },
                FakeJitter::default(),
            )
            .err()
            .unwrap()
        };

        let mut bad = snapshot.clone();
        bad.format_version = 99;
        assert_eq!(restore_err(bad), RestoreError::UnsupportedSnapshotVersion);

        let mut bad = snapshot.clone();
        bad.jobs[0].current_phase = 99;
        assert_eq!(restore_err(bad), RestoreError::CorruptedSnapshot);

        let mut bad = snapshot.clone();
        bad.idempotency.clear();
        assert_eq!(restore_err(bad), RestoreError::CorruptedSnapshot);

        let mut bad = snapshot.clone();
        bad.next_created_seq = 1;
        assert_eq!(restore_err(bad), RestoreError::CorruptedSnapshot);

        let mut bad = snapshot.clone();
        bad.jobs[0].lease_expires_at = Some(NOW + 7200);
        assert_eq!(restore_err(bad), RestoreError::CorruptedSnapshot);

        let mut bad = snapshot.clone();
        bad.jobs[0].status = JobStatus::Sleeping;
        assert_eq!(restore_err(bad), RestoreError::CorruptedSnapshot);

        let mut bad = snapshot.clone();
        bad.jobs[0].payload.subject_epoch = 999;
        assert_eq!(restore_err(bad), RestoreError::CorruptedSnapshot);

        let mut bad = snapshot.clone();
        bad.rate_global.count = 9999;
        assert_eq!(restore_err(bad), RestoreError::CorruptedSnapshot);

        let mut bad = snapshot.clone();
        let duplicate = bad.jobs[0].clone();
        bad.jobs.push(duplicate);
        assert_eq!(restore_err(bad), RestoreError::CorruptedSnapshot);

        let mut bad = snapshot.clone();
        bad.high_water_unix_seconds = -1;
        assert_eq!(restore_err(bad), RestoreError::CorruptedSnapshot);

        // Snapshot nguyên vẹn vẫn restore được.
        let mut restored = QueueService::restore(
            snapshot,
            FakeRandom::default(),
            FakeClock {
                now: now.clone(),
                reads: Rc::new(Cell::new(0)),
            },
            FakeJitter::default(),
        )
        .unwrap();
        assert_eq!(restored.job_count(), 1);
        claim_ok(&mut restored);
    }

    #[test]
    fn security_poc_unsupported_version_worker_cannot_claim_new_job() {
        let (mut svc, now, _reads) = service();
        enqueue_ok(
            &mut svc,
            request(
                "acct-1",
                JobKind::AccountDeletion,
                2,
                vec![PhaseSpec::work(PhaseKind::Execute)],
                1,
            ),
        );
        assert!(
            svc.claim(WorkerCapabilities::exactly(1).unwrap())
                .unwrap()
                .is_none()
        );
        // Qua restart worker cũ vẫn không claim được job version mới.
        let mut restored = restore(&mut svc, &now);
        assert!(
            restored
                .claim(WorkerCapabilities::new(1, 1).unwrap())
                .unwrap()
                .is_none()
        );
        let claim = restored
            .claim(WorkerCapabilities::new(1, 2).unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(claim.version(), 2);
        assert!(WorkerCapabilities::new(0, 1).is_err());
        assert!(WorkerCapabilities::new(3, 2).is_err());
    }

    #[test]
    fn security_poc_duplicate_signal_advances_exactly_once() {
        let (mut svc, _now, _reads) = service();
        let job = enqueue_ok(
            &mut svc,
            request(
                "acct-1",
                JobKind::OwnershipTransfer,
                1,
                vec![
                    PhaseSpec::wait_signal(SignalKind::OwnerConfirmed),
                    PhaseSpec::wait_signal(SignalKind::OwnerConfirmed),
                    PhaseSpec::work(PhaseKind::Execute),
                ],
                1,
            ),
        );
        assert_eq!(
            svc.deliver_signal(
                &account("acct-1"),
                job.job_id(),
                SignalKind::OwnerConfirmed,
                &key(904),
            )
            .unwrap(),
            SignalOutcome::Advanced {
                status: JobStatus::WaitingSignal,
                next_phase_ordinal: Some(1),
            }
        );
        // Giao lại cùng sự kiện không đánh thức phase chờ thứ hai.
        assert_eq!(
            svc.deliver_signal(
                &account("acct-1"),
                job.job_id(),
                SignalKind::OwnerConfirmed,
                &key(904),
            )
            .unwrap(),
            SignalOutcome::AlreadyRecorded
        );
        let view = svc
            .job_view(&account("acct-1"), job.job_id())
            .unwrap()
            .unwrap();
        assert_eq!(view.current_phase_ordinal(), Some(1));
        // Sự kiện mới thì tiến tiếp.
        assert!(matches!(
            svc.deliver_signal(
                &account("acct-1"),
                job.job_id(),
                SignalKind::OwnerConfirmed,
                &key(905),
            )
            .unwrap(),
            SignalOutcome::Advanced { .. }
        ));
    }

    #[test]
    fn security_poc_deadletter_flood_fills_store_never_purges_or_resurrects() {
        let config = QueueConfig {
            max_total_jobs: 3,
            max_jobs_per_account: 3,
            max_inflight_global: 3,
            max_inflight_per_account: 3,
            max_inflight_per_kind: 3,
            retention_seconds: 0,
            ..Default::default()
        };
        let (mut svc, now, _reads) = service_with(config);
        for number in 1..=3 {
            enqueue_ok(&mut svc, work_request("acct-1", number));
            let claim = claim_ok(&mut svc);
            svc.fail_phase(&claim, FailureCode::PermanentDownstream, None)
                .unwrap();
        }
        now.set(NOW + 365 * 24 * 60 * 60);
        assert_eq!(svc.purge_terminal(10).unwrap(), 0);
        assert_eq!(svc.job_count(), 3);
        assert_eq!(
            svc.enqueue(work_request("acct-1", 4)).unwrap_err(),
            EnqueueError::StoreFull
        );
        let outcome = svc.enqueue(work_request("acct-1", 1)).unwrap();
        assert!(matches!(outcome, EnqueueOutcome::Existing(_)));
        assert_eq!(outcome.receipt().status(), JobStatus::DeadLettered);
        assert!(
            svc.claim(WorkerCapabilities::exactly(1).unwrap())
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn restore_preserves_rate_limit_and_high_water() {
        let config = QueueConfig {
            rate_per_account: 1,
            ..Default::default()
        };
        let (mut svc, now, _reads) = service_with(config);
        enqueue_ok(&mut svc, work_request("acct-1", 1));
        let mut restored = restore(&mut svc, &now);
        // Đồng hồ lùi sau restart không mở lại cửa sổ rate đã dùng.
        now.set(NOW - 3600);
        assert_eq!(
            restored.enqueue(work_request("acct-1", 2)).unwrap_err(),
            EnqueueError::RateLimited
        );
        now.set(NOW + 61);
        enqueue_ok(&mut restored, work_request("acct-1", 2));
    }

    /// PoC giới hạn, giữ nguyên khẳng định chặn production: downstream
    /// không idempotent theo `execution_key` sẽ nhân đôi hiệu ứng khi
    /// replay sau crash trước ack. Queue chỉ hứa at-least-once.
    #[test]
    fn security_poc_non_idempotent_downstream_duplicates_effect_on_replay() {
        let (mut svc, now, _reads) = service();
        enqueue_ok(&mut svc, work_request("acct-1", 1));
        let claim = claim_ok(&mut svc);
        let mut effect_count = 0usize;
        effect_count += 1; // hiệu ứng không dedupe theo execution_key
        let mut restored = restore(&mut svc, &now);
        drop(svc);
        let replay = claim_ok(&mut restored);
        assert_eq!(replay.execution_key(), claim.execution_key());
        effect_count += 1;
        restored.complete_phase(&replay).unwrap();
        assert_eq!(effect_count, 2, "non-idempotent downstream duplicates");
    }

    /// PoC giới hạn, giữ nguyên khẳng định chặn production: hai instance
    /// không chia sẻ store cùng claim một job và cùng execution_key.
    /// Production cần một CSDL nguyên tử duy nhất.
    #[test]
    fn security_poc_two_instances_without_shared_store_claim_same_job() {
        let (mut svc_a, _now_a, _reads_a) = service();
        let (mut svc_b, _now_b, _reads_b) = service();
        enqueue_ok(&mut svc_a, work_request("acct-1", 1));
        enqueue_ok(&mut svc_b, work_request("acct-1", 1));
        let claim_a = claim_ok(&mut svc_a);
        let claim_b = claim_ok(&mut svc_b);
        assert_eq!(claim_a.execution_key(), claim_b.execution_key());
        svc_a.complete_phase(&claim_a).unwrap();
        svc_b.complete_phase(&claim_b).unwrap();
    }

    /// PoC giới hạn, chặn production: restore bỏ lease đang bay mà không
    /// tính lần thất bại/backoff, nên vòng crash-restart (phase độc làm
    /// worker chết, service restart trước khi lease hết hạn) replay cùng
    /// phase vượt xa `max_attempts` mà không bao giờ dead-letter. Production
    /// phải giữ lease trong CSDL nguyên tử qua restart và tính lần giao bị
    /// bỏ rơi vào attempt (hoặc trần delivery riêng).
    #[test]
    fn security_poc_restore_replay_bypasses_max_attempts_and_backoff() {
        let (mut svc, now, _reads) = service();
        let job = enqueue_ok(&mut svc, work_request("acct-1", 1));
        assert_eq!(svc.config().max_attempts, 5);
        for expected_delivery in 1..=12 {
            let claim = claim_ok(&mut svc);
            assert_eq!(claim.delivery_count(), expected_delivery);
            let view = svc
                .job_view(&account("acct-1"), job.job_id())
                .unwrap()
                .unwrap();
            assert_eq!(view.failed_attempts(), 0);
            assert_eq!(view.status(), JobStatus::Leased);
            // Restart trước khi lease hết hạn: không chờ backoff, không
            // tính attempt, claim lại ngay cùng phase/execution_key.
            svc = restore(&mut svc, &now);
        }
        let claim = claim_ok(&mut svc);
        assert_eq!(claim.delivery_count(), 13);
        svc.complete_phase(&claim).unwrap();
    }

    /// PoC giới hạn, chặn production: `execution_key` là canonical
    /// plaintext, không phải thẻ băm — byte downstream phải lưu để dedupe
    /// chứa nguyên văn account, subject/object/token ref và idempotency
    /// key, dù `Debug` đã che. Kho dedupe/log downstream lộ là lộ các tham
    /// chiếu này và khoá idempotency. Production phải suy ra khoá độ dài cố
    /// định bằng HMAC/thẻ có khoá đã duyệt (ADR-0006), không giao canonical
    /// plaintext cho downstream.
    #[test]
    fn security_poc_execution_key_bytes_contain_plaintext_refs_and_key() {
        let (mut svc, _now, _reads) = service();
        let mut req = work_request("acct-canary-xyz", 1);
        req.payload = JobPayload::new(
            OpaqueRef::new("subject-canary-xyz").unwrap(),
            Some(OpaqueRef::new("object-canary-xyz").unwrap()),
            Some(OpaqueRef::new("tokenref-canary-xyz").unwrap()),
            1,
            1,
        )
        .unwrap();
        req.idempotency_key = IdempotencyKey::new("idem-canary-xyz-0123456789").unwrap();
        enqueue_ok(&mut svc, req);
        let claim = claim_ok(&mut svc);
        let exposed = claim.execution_key().expose_for_downstream_dedupe();
        for canary in [
            "acct-canary-xyz",
            "subject-canary-xyz",
            "object-canary-xyz",
            "tokenref-canary-xyz",
            "idem-canary-xyz-0123456789",
        ] {
            assert!(
                exposed
                    .windows(canary.len())
                    .any(|window| window == canary.as_bytes()),
                "execution_key leaks {canary} in plaintext"
            );
            assert!(!format!("{:?}", claim.execution_key()).contains(canary));
        }
    }

    /// PoC giới hạn, chặn production: biên nhận claim không được bind với
    /// version/phase_kind/execution_key khi validate lease, chỉ với
    /// `(job_id, account, kind, ordinal, fencing)`. Nếu `JobId` bị tái dùng
    /// sau purge (entropy lặp/yếu, adapter CSDL tái dùng ID), zombie receipt
    /// của incarnation đã bị cancel ack được incarnation mới khác
    /// payload/epoch/version/phase mà không cần thực thi hiệu ứng của nó.
    /// Production phải bảo đảm JobId không bao giờ tái dùng và/hoặc bind
    /// receipt với fingerprint/execution_key của incarnation.
    #[test]
    fn security_poc_zombie_receipt_acks_new_incarnation_on_job_id_reuse() {
        let config = QueueConfig {
            retention_seconds: 0,
            ..Default::default()
        };
        let now = Rc::new(Cell::new(NOW));
        let clock = FakeClock {
            now: now.clone(),
            reads: Rc::new(Cell::new(0)),
        };
        // Entropy giả lặp cùng một JobId cho cả hai incarnation.
        let random = FakeRandom {
            script: vec![1u8; 32].into(),
            ..Default::default()
        };
        let mut svc = QueueService::new(config, random, clock, FakeJitter::default()).unwrap();

        let job_a = enqueue_ok(&mut svc, work_request("acct-1", 1));
        let zombie = claim_ok(&mut svc);
        assert_eq!(
            svc.cancel(&account("acct-1"), job_a.job_id()).unwrap(),
            CancelOutcome::Cancelled
        );
        assert_eq!(svc.purge_terminal(10).unwrap(), 1);

        let mut req_b = request(
            "acct-1",
            JobKind::AccountDeletion,
            2,
            vec![PhaseSpec::work(PhaseKind::Prepare)],
            2,
        );
        req_b.payload = payload_with("subject-2", 999);
        let job_b = enqueue_ok(&mut svc, req_b);
        assert_eq!(job_b.job_id(), job_a.job_id(), "forced JobId reuse");
        let current = svc
            .claim(WorkerCapabilities::exactly(2).unwrap())
            .unwrap()
            .unwrap();
        assert_ne!(current.execution_key(), zombie.execution_key());
        assert_ne!(current.version(), zombie.version());
        assert_ne!(current.phase_kind(), zombie.phase_kind());
        assert_eq!(current.fencing_token(), zombie.fencing_token());

        // Zombie của incarnation đã cancel checkpoint incarnation mới.
        assert_eq!(
            svc.complete_phase(&zombie).unwrap(),
            CompleteOutcome::Checkpointed {
                status: JobStatus::Completed,
                next_phase_ordinal: None,
            }
        );
        assert_eq!(
            svc.complete_phase(&current).unwrap(),
            CompleteOutcome::AlreadyRecorded
        );
    }
}
