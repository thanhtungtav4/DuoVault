//! Logic trạng thái kênh WebSocket của spike S11c: **invalidation hint** thuần.
//!
//! Module này không mở socket, không dùng Reverb/framework, không JSON và
//! không mang nội dung két. Server chỉ gửi khung đóng gồm loại sự kiện,
//! sequence, epoch/policy/lease hiệu lực và lý do đóng; client nhận hint rồi
//! tự đọc lại trạng thái qua API đã xác thực. Một connection gắn đúng một
//! device session do [`ChannelAuthority`] phía server suy ra. Client không
//! khai account/session/device/connection/channel/event/payload: frame client
//! chỉ là subscribe một [`SpaceRef`] đã kiểm định dạng, unsubscribe bằng ID
//! subscription server cấp, hoặc ping.
//!
//! Adapter vận chuyển giữ [`ConnectionHandle`] theo socket phía server và
//! **không bao giờ** nhận `connection_id` hay tên kênh từ client. Mọi lỗi nội
//! bộ phân biệt để test/vận hành, nhưng adapter phải gộp thành đúng một mã
//! ngoài dây `channel_unavailable` (xem [`ChannelError::adapter_code`]).
//! Dữ liệu trong test là dữ liệu giả; giới hạn và cổng production ở
//! `spikes/s11/README.md`.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};

use thiserror::Error;

use crate::device::{DeviceId, DeviceSessionId};
use crate::otp::{AccountId, Clock, EntropyUnavailable, RandomSource};
use crate::passkey::CredentialId;

/// Version khung ra duy nhất của lát S11c.
pub const OUTBOUND_FRAME_VERSION: u8 = 1;
/// Trần cứng byte của [`encode_frame`].
pub const MAX_ENCODED_FRAME_BYTES: usize = 256;
/// Trần cứng tổng connection.
pub const MAX_TOTAL_CONNECTIONS_HARD_CAP: usize = 4096;
/// Trần cứng connection cho một account.
pub const MAX_CONNECTIONS_PER_ACCOUNT_HARD_CAP: usize = 32;
/// Trần cứng connection cho một device.
pub const MAX_CONNECTIONS_PER_DEVICE_HARD_CAP: usize = 8;
/// Trần cứng connection cho một device session.
pub const MAX_CONNECTIONS_PER_SESSION_HARD_CAP: usize = 2;
/// Trần cứng subscription cho một connection.
pub const MAX_SUBSCRIPTIONS_PER_CONNECTION_HARD_CAP: usize = 16;
/// Trần cứng khung chờ cho một connection.
pub const MAX_QUEUE_FRAMES_PER_CONNECTION_HARD_CAP: usize = 64;
/// Sàn khung chờ cho một connection: hàng đợi phải chứa được
/// `ResyncRequired` + terminal space khi terminal cũ bị bỏ vì backpressure,
/// nên queue 1 bị cấu hình từ chối thay vì nuốt terminal không resync.
pub const MIN_QUEUE_FRAMES_PER_CONNECTION: usize = 2;
/// Trần cứng khung một lần `poll`.
pub const MAX_POLL_BATCH_HARD_CAP: usize = 32;
/// Trần cứng bản ghi audit trong bộ nhớ.
pub const MAX_AUDIT_RECORDS_HARD_CAP: usize = 1024;
/// Trần cứng tombstone/fence/dedupe trong bộ nhớ.
pub const MAX_TOMBSTONES_HARD_CAP: usize = 10_000;
/// TTL connection tối đa, giây.
pub const MAX_CONNECTION_TTL_SECONDS: i64 = 900;
/// Chu kỳ revalidate tối đa, giây.
pub const MAX_REVALIDATE_INTERVAL_SECONDS: i64 = 60;
/// Idle timeout tối đa, giây.
pub const MAX_IDLE_TIMEOUT_SECONDS: i64 = 120;
/// Grace đóng connection tối đa, giây.
pub const MAX_CLOSING_GRACE_SECONDS: i64 = 30;
/// Connect rate tối đa cho một account trong một cửa sổ.
pub const MAX_CONNECT_RATE_HARD_CAP: u32 = 600;
/// Subscribe rate tối đa cho một connection trong một cửa sổ.
pub const MAX_SUBSCRIBE_RATE_HARD_CAP: u32 = 60;
/// Cửa sổ rate tối đa, giây.
pub const MAX_RATE_WINDOW_SECONDS: i64 = 60;
/// Khoảng cách ping tối thiểu bắt buộc, giây.
pub const MIN_PING_INTERVAL_SECONDS: i64 = 1;

const ID_BYTES: usize = 16;
const MAX_ID_DRAWS: usize = 64;
const MAX_SLUG_BYTES: usize = 64;
const MIN_CREDENTIAL_REF_BYTES: usize = 16;
const FRAME_MAGIC: &[u8; 4] = b"DVWS";

fn is_slug(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_SLUG_BYTES
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
}

fn is_reserved_slug(value: &str) -> bool {
    ["sentinel", "placeholder", "dummy", "example"]
        .iter()
        .any(|needle| value.contains(needle))
}

/// Tham chiếu space dạng slug đóng `[a-z0-9_-]{1,64}`. Đây không phải tên
/// kênh: adapter không nhận tên kênh từ client, server tự suy ra kênh từ
/// binding + `SpaceRef` sau khi authority cấp grant. Tiền tố kênh kiểu
/// `private-`/`presence-`/`channel-`, email, dấu `/`, `:` hay chữ hoa đều bị
/// từ chối thay vì chuẩn hoá. `Debug` che giá trị.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct SpaceRef(String);

impl SpaceRef {
    /// Tạo tham chiếu space.
    ///
    /// # Errors
    ///
    /// Trả [`InvalidSpaceRef`] khi sai slug, là placeholder hoặc trông như
    /// tên kênh do client tự đặt.
    pub fn new(value: impl Into<String>) -> Result<Self, InvalidSpaceRef> {
        let value = value.into();
        let channel_like = ["private-", "presence-", "channel-", "private_", "presence_"]
            .iter()
            .any(|prefix| value.starts_with(prefix));
        if !is_slug(&value) || is_reserved_slug(&value) || channel_like {
            return Err(InvalidSpaceRef);
        }
        Ok(Self(value))
    }

    /// Chuỗi slug để phía server tra store của mình. Không ghi vào log.
    #[must_use]
    pub fn expose_for_server_lookup(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SpaceRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SpaceRef(<redacted>)")
    }
}

/// [`SpaceRef`] không hợp lệ.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("invalid space reference")]
pub struct InvalidSpaceRef;

/// Tham chiếu credential phía server cho handshake đã xác thực, slug
/// `[a-z0-9_-]{16,64}`. Đây không phải token và không chứa account/session/
/// device do client khai; adapter tạo tham chiếu này sau khi kiểm tra cookie/
/// token/chữ ký ở lớp vận chuyển, authority ánh xạ nó về binding. `Debug`
/// che giá trị.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct CredentialRef(String);

impl CredentialRef {
    /// Tạo tham chiếu credential phía server.
    ///
    /// # Errors
    ///
    /// Trả [`InvalidCredentialRef`] khi sai độ dài/charset hoặc placeholder.
    pub fn new(value: impl Into<String>) -> Result<Self, InvalidCredentialRef> {
        let value = value.into();
        if !(MIN_CREDENTIAL_REF_BYTES..=MAX_SLUG_BYTES).contains(&value.len())
            || !is_slug(&value)
            || is_reserved_slug(&value)
        {
            return Err(InvalidCredentialRef);
        }
        Ok(Self(value))
    }

    /// Chuỗi tham chiếu để authority phía server tra store. Không ghi log.
    #[must_use]
    pub fn expose_for_authority_lookup(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for CredentialRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CredentialRef(<redacted>)")
    }
}

/// [`CredentialRef`] không hợp lệ.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("invalid credential reference")]
pub struct InvalidCredentialRef;

macro_rules! redacted_id_type {
    ($name:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Copy, PartialEq, Eq, Hash)]
        pub struct $name([u8; ID_BYTES]);

        impl $name {
            /// Bọc 16 byte ID nhận lại từ lớp vận chuyển phía server.
            ///
            /// # Errors
            ///
            /// Trả [`InvalidId`] khi ID toàn 0; ID toàn 0 không bao giờ được
            /// service cấp.
            pub fn try_from_bytes(bytes: [u8; ID_BYTES]) -> Result<Self, InvalidId> {
                if bytes == [0; ID_BYTES] {
                    return Err(InvalidId);
                }
                Ok(Self(bytes))
            }

            /// Byte ID thô cho lớp vận chuyển phía server lưu trữ có chủ đích.
            /// Adapter không nhận `connection_id` từ client; subscription ID
            /// là ID duy nhất client trình lại để unsubscribe.
            #[must_use]
            pub const fn as_bytes(&self) -> &[u8; ID_BYTES] {
                &self.0
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}(<redacted>)", stringify!($name))
            }
        }
    };
}

redacted_id_type!(
    ConnectionId,
    "ID connection 128 bit ngẫu nhiên phía server. `Debug` che giá trị."
);
redacted_id_type!(
    SubscriptionId,
    "ID subscription 128 bit ngẫu nhiên server cấp. `Debug` che giá trị."
);

/// ID toàn 0 không hợp lệ.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("invalid id")]
pub struct InvalidId;

/// Ảnh chụp binding do authority phía server suy ra: đúng một account +
/// device + device session + credential cho một connection. Trường riêng tư,
/// constructor `pub(crate)` nên code ngoài crate (kể cả client/adapter không
/// tin cậy) không giả mạo được:
///
/// ```compile_fail
/// use duovault_spike_s11::websocket::BindingSnapshot;
/// let forged = BindingSnapshot {
///     account_id: todo!(),
///     device_id: todo!(),
///     session_id: todo!(),
///     credential_id: todo!(),
/// };
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct BindingSnapshot {
    account_id: AccountId,
    device_id: DeviceId,
    session_id: DeviceSessionId,
    credential_id: CredentialId,
    account_epoch: u64,
    device_epoch: u64,
    session_epoch: u64,
    credential_epoch: u64,
    policy_version: u32,
    session_expires_at: i64,
}

impl BindingSnapshot {
    #[allow(clippy::too_many_arguments, dead_code)]
    pub(crate) fn new(
        account_id: AccountId,
        device_id: DeviceId,
        session_id: DeviceSessionId,
        credential_id: CredentialId,
        account_epoch: u64,
        device_epoch: u64,
        session_epoch: u64,
        credential_epoch: u64,
        policy_version: u32,
        session_expires_at: i64,
    ) -> Result<Self, AuthorityError> {
        if policy_version == 0 || session_expires_at <= 0 {
            return Err(AuthorityError::Unavailable);
        }
        Ok(Self {
            account_id,
            device_id,
            session_id,
            credential_id,
            account_epoch,
            device_epoch,
            session_epoch,
            credential_epoch,
            policy_version,
            session_expires_at,
        })
    }

    /// Account phía server suy ra.
    #[must_use]
    pub const fn account_id(&self) -> &AccountId {
        &self.account_id
    }

    /// Device phía server suy ra.
    #[must_use]
    pub const fn device_id(&self) -> DeviceId {
        self.device_id
    }

    /// Device session phía server suy ra.
    #[must_use]
    pub const fn session_id(&self) -> DeviceSessionId {
        self.session_id
    }

    /// Credential phía server suy ra.
    #[must_use]
    pub const fn credential_id(&self) -> &CredentialId {
        &self.credential_id
    }

    /// Epoch account tại ảnh chụp.
    #[must_use]
    pub const fn account_epoch(&self) -> u64 {
        self.account_epoch
    }

    /// Epoch device tại ảnh chụp.
    #[must_use]
    pub const fn device_epoch(&self) -> u64 {
        self.device_epoch
    }

    /// Epoch session tại ảnh chụp.
    #[must_use]
    pub const fn session_epoch(&self) -> u64 {
        self.session_epoch
    }

    /// Epoch credential tại ảnh chụp.
    #[must_use]
    pub const fn credential_epoch(&self) -> u64 {
        self.credential_epoch
    }

    /// Policy version tại ảnh chụp.
    #[must_use]
    pub const fn policy_version(&self) -> u32 {
        self.policy_version
    }

    /// Hạn cứng của device session, giây Unix; đúng mốc là đã hết.
    #[must_use]
    pub const fn session_expires_at(&self) -> i64 {
        self.session_expires_at
    }

    fn same_identity(&self, other: &Self) -> bool {
        self.account_id == other.account_id
            && self.device_id == other.device_id
            && self.session_id == other.session_id
            && self.credential_id == other.credential_id
    }

    fn epochs_not_regressed_from(&self, old: &Self) -> bool {
        self.account_epoch >= old.account_epoch
            && self.device_epoch >= old.device_epoch
            && self.session_epoch >= old.session_epoch
            && self.credential_epoch >= old.credential_epoch
            && self.policy_version >= old.policy_version
    }
}

impl fmt::Debug for BindingSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BindingSnapshot")
            .field("account_id", &"<redacted>")
            .field("device_id", &"<redacted>")
            .field("session_id", &"<redacted>")
            .field("credential_id", &"<redacted>")
            .field("account_epoch", &self.account_epoch)
            .field("device_epoch", &self.device_epoch)
            .field("session_epoch", &self.session_epoch)
            .field("credential_epoch", &self.credential_epoch)
            .field("policy_version", &self.policy_version)
            .field("session_expires_at", &self.session_expires_at)
            .finish()
    }
}

/// Ảnh chụp grant space do authority cấp cho đúng binding hiện tại. Trường
/// riêng tư, constructor `pub(crate)`:
///
/// ```compile_fail
/// use duovault_spike_s11::websocket::SpaceGrantSnapshot;
/// let forged = SpaceGrantSnapshot {
///     space: todo!(),
///     account_id: todo!(),
///     policy_version: 999,
/// };
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct SpaceGrantSnapshot {
    space: SpaceRef,
    account_id: AccountId,
    device_id: DeviceId,
    session_id: DeviceSessionId,
    credential_id: CredentialId,
    space_epoch: u64,
    lease_epoch: u64,
    policy_version: u32,
    grant_expires_at: i64,
    lease_expires_at: Option<i64>,
}

impl SpaceGrantSnapshot {
    #[allow(clippy::too_many_arguments, dead_code)]
    pub(crate) fn new(
        space: SpaceRef,
        account_id: AccountId,
        device_id: DeviceId,
        session_id: DeviceSessionId,
        credential_id: CredentialId,
        space_epoch: u64,
        lease_epoch: u64,
        policy_version: u32,
        grant_expires_at: i64,
        lease_expires_at: Option<i64>,
    ) -> Result<Self, AuthorityError> {
        if policy_version == 0
            || grant_expires_at <= 0
            || lease_expires_at.is_some_and(|expires| expires <= 0)
        {
            return Err(AuthorityError::Unavailable);
        }
        Ok(Self {
            space,
            account_id,
            device_id,
            session_id,
            credential_id,
            space_epoch,
            lease_epoch,
            policy_version,
            grant_expires_at,
            lease_expires_at,
        })
    }

    /// Space được cấp grant.
    #[must_use]
    pub const fn space(&self) -> &SpaceRef {
        &self.space
    }

    /// Account của grant.
    #[must_use]
    pub const fn account_id(&self) -> &AccountId {
        &self.account_id
    }

    /// Device của grant.
    #[must_use]
    pub const fn device_id(&self) -> DeviceId {
        self.device_id
    }

    /// Device session của grant.
    #[must_use]
    pub const fn session_id(&self) -> DeviceSessionId {
        self.session_id
    }

    /// Credential của grant.
    #[must_use]
    pub const fn credential_id(&self) -> &CredentialId {
        &self.credential_id
    }

    /// Epoch space tại grant.
    #[must_use]
    pub const fn space_epoch(&self) -> u64 {
        self.space_epoch
    }

    /// Epoch lease tại grant.
    #[must_use]
    pub const fn lease_epoch(&self) -> u64 {
        self.lease_epoch
    }

    /// Policy version tại grant.
    #[must_use]
    pub const fn policy_version(&self) -> u32 {
        self.policy_version
    }

    /// Hạn grant, giây Unix; đúng mốc là đã hết.
    #[must_use]
    pub const fn grant_expires_at(&self) -> i64 {
        self.grant_expires_at
    }

    /// Hạn lease nếu space có lease; đúng mốc là đã hết.
    #[must_use]
    pub const fn lease_expires_at(&self) -> Option<i64> {
        self.lease_expires_at
    }

    fn matches_binding(&self, binding: &BindingSnapshot) -> bool {
        self.account_id == binding.account_id
            && self.device_id == binding.device_id
            && self.session_id == binding.session_id
            && self.credential_id == binding.credential_id
    }

    fn not_regressed_from(&self, old: &Self) -> bool {
        self.space == old.space
            && self.space_epoch >= old.space_epoch
            && self.lease_epoch >= old.lease_epoch
            && self.policy_version >= old.policy_version
    }
}

impl fmt::Debug for SpaceGrantSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SpaceGrantSnapshot")
            .field("space", &"<redacted>")
            .field("account_id", &"<redacted>")
            .field("device_id", &"<redacted>")
            .field("session_id", &"<redacted>")
            .field("credential_id", &"<redacted>")
            .field("space_epoch", &self.space_epoch)
            .field("lease_epoch", &self.lease_epoch)
            .field("policy_version", &self.policy_version)
            .field("grant_expires_at", &self.grant_expires_at)
            .field("lease_expires_at", &self.lease_expires_at)
            .finish()
    }
}

/// Lỗi authority phía server. Adapter gộp cả hai thành `channel_unavailable`
/// ngoài dây; service vẫn fail-closed khi authority không khả dụng.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum AuthorityError {
    /// Authority từ chối binding/grant.
    #[error("authority denied")]
    Denied,
    /// Authority không khả dụng; không được coi là cho phép.
    #[error("authority unavailable")]
    Unavailable,
}

/// Authority tin cậy phía server. Implementation production nằm trong biên
/// tin cậy của server (snapshot constructor `pub(crate)`), đọc store phiên/
/// thiết bị/space nguyên tử và không tin account/session/device/space do
/// client tự khai ngoài [`SpaceRef`] đã kiểm định dạng. Service gọi đúng một
/// lần cho mỗi thao tác hợp lệ tương ứng; input malformed không gọi
/// authority. Ngoại lệ thứ tự: subscribe khi revalidate đã quá hạn gọi
/// `revalidate` (+ `revalidate_space` cho từng subscription hiện tại)
/// trước `authorize_space`; ping too-soon bị rate-limit trước revalidate
/// nên không gọi authority nào.
pub trait ChannelAuthority {
    /// Ánh xạ tham chiếu handshake phía server về binding duy nhất.
    ///
    /// # Errors
    ///
    /// Trả [`AuthorityError::Denied`] hoặc [`AuthorityError::Unavailable`];
    /// cả hai đều không tạo connection.
    fn authenticate(
        &mut self,
        credential: &CredentialRef,
    ) -> Result<BindingSnapshot, AuthorityError>;

    /// Cấp grant cho đúng binding + space.
    ///
    /// # Errors
    ///
    /// Trả [`AuthorityError::Denied`] hoặc [`AuthorityError::Unavailable`];
    /// subscribe trùng bị từ chối sẽ đóng subscription hiện tại.
    fn authorize_space(
        &mut self,
        binding: &BindingSnapshot,
        space: &SpaceRef,
    ) -> Result<SpaceGrantSnapshot, AuthorityError>;

    /// Revalidate binding hiện tại; snapshot phải cùng identity và epoch/
    /// policy không lùi.
    ///
    /// # Errors
    ///
    /// Trả [`AuthorityError::Denied`] hoặc [`AuthorityError::Unavailable`];
    /// cả hai đều đóng connection fail-closed.
    fn revalidate(&mut self, binding: &BindingSnapshot) -> Result<BindingSnapshot, AuthorityError>;

    /// Revalidate grant của một subscription hiện tại.
    ///
    /// # Errors
    ///
    /// Trả [`AuthorityError::Denied`] hoặc [`AuthorityError::Unavailable`];
    /// cả hai đều đóng subscription fail-closed.
    fn revalidate_space(
        &mut self,
        binding: &BindingSnapshot,
        space: &SpaceRef,
    ) -> Result<SpaceGrantSnapshot, AuthorityError>;
}

/// Frame client đóng. Không có account/session/device/connection/channel/
/// event/payload:
///
/// ```compile_fail
/// use duovault_spike_s11::websocket::{ClientFrame, SpaceRef};
/// let frame = ClientFrame::Subscribe {
///     space: SpaceRef::new("space-fake-1").unwrap(),
///     connection_id: [1; 16],
///     channel_name: "private-space-fake-1".to_string(),
/// };
/// ```
///
/// ```compile_fail
/// use duovault_spike_s11::websocket::ClientFrame;
/// let frame = ClientFrame::Publish {
///     event: "space-revoked".to_string(),
///     payload: "plaintext".to_string(),
/// };
/// ```
#[derive(Clone, PartialEq, Eq)]
pub enum ClientFrame {
    /// Xin subscribe một space; authority vẫn phải cấp grant cho binding.
    Subscribe {
        /// Space phía client xin, đã kiểm slug.
        space: SpaceRef,
    },
    /// Huỷ subscription server đã cấp cho chính connection này.
    Unsubscribe {
        /// ID subscription server cấp.
        subscription_id: SubscriptionId,
    },
    /// Ping giữ idle; không kéo dài session/lease/grant/connection expiry.
    Ping,
}

impl ClientFrame {
    /// Frame subscribe.
    #[must_use]
    pub const fn subscribe(space: SpaceRef) -> Self {
        Self::Subscribe { space }
    }

    /// Frame unsubscribe.
    #[must_use]
    pub const fn unsubscribe(subscription_id: SubscriptionId) -> Self {
        Self::Unsubscribe { subscription_id }
    }

    /// Frame ping.
    #[must_use]
    pub const fn ping() -> Self {
        Self::Ping
    }
}

impl fmt::Debug for ClientFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Subscribe { .. } => f.write_str("ClientFrame::Subscribe(<redacted>)"),
            Self::Unsubscribe { .. } => f.write_str("ClientFrame::Unsubscribe(<redacted>)"),
            Self::Ping => f.write_str("ClientFrame::Ping"),
        }
    }
}

/// Loại sự kiện ra đóng. Terminal connection đóng socket; terminal space chỉ
/// đóng subscription; nonterminal chỉ là hint đọc lại trạng thái.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EventKind {
    /// Session bị thu hồi/hết hạn/không revalidate được.
    SessionRevoked,
    /// Device bị thu hồi.
    DeviceRevoked,
    /// Account bị thu hồi.
    AccountRevoked,
    /// Credential bị thu hồi.
    CredentialRevoked,
    /// Session bị session mới thay thế.
    SessionSuperseded,
    /// Server shutdown.
    ServerShutdown,
    /// Quyền space bị thu hồi.
    SpaceAccessRevoked,
    /// Space hết hạn.
    SpaceExpired,
    /// Space bị khoá.
    SpaceLocked,
    /// Space bị xoá.
    SpaceDeleted,
    /// Lease của space hết hạn.
    LeaseExpired,
    /// Policy đổi; client đọc lại.
    PolicyChanged,
    /// Epoch đổi; client đọc lại.
    EpochChanged,
    /// Lease sắp hết; client đọc lại/gia hạn qua API.
    LeaseExpiring,
    /// Lease đã gia hạn ở server; không hồi sinh subscription đã đóng
    /// hay đã hết lease/grant tại mốc publish.
    LeaseRenewed,
    /// Trạng thái cùng online đổi; không mang danh tính/count.
    CoOnlineChanged,
    /// Client phải resync toàn bộ trạng thái liên quan qua API.
    ResyncRequired,
}

impl EventKind {
    const fn code(self) -> u8 {
        match self {
            Self::SessionRevoked => 1,
            Self::DeviceRevoked => 2,
            Self::AccountRevoked => 3,
            Self::CredentialRevoked => 4,
            Self::SessionSuperseded => 5,
            Self::ServerShutdown => 6,
            Self::SpaceAccessRevoked => 7,
            Self::SpaceExpired => 8,
            Self::SpaceLocked => 9,
            Self::SpaceDeleted => 10,
            Self::LeaseExpired => 11,
            Self::PolicyChanged => 12,
            Self::EpochChanged => 13,
            Self::LeaseExpiring => 14,
            Self::LeaseRenewed => 15,
            Self::CoOnlineChanged => 16,
            Self::ResyncRequired => 17,
        }
    }

    /// Terminal đóng toàn bộ connection.
    #[must_use]
    pub const fn is_connection_terminal(self) -> bool {
        matches!(
            self,
            Self::SessionRevoked
                | Self::DeviceRevoked
                | Self::AccountRevoked
                | Self::CredentialRevoked
                | Self::SessionSuperseded
                | Self::ServerShutdown
        )
    }

    /// Terminal chỉ đóng subscription space.
    #[must_use]
    pub const fn is_space_terminal(self) -> bool {
        matches!(
            self,
            Self::SpaceAccessRevoked
                | Self::SpaceExpired
                | Self::SpaceLocked
                | Self::SpaceDeleted
                | Self::LeaseExpired
        )
    }

    /// Hint nonterminal, có thể coalesce khi backpressure.
    #[must_use]
    pub const fn is_nonterminal(self) -> bool {
        !self.is_connection_terminal() && !self.is_space_terminal()
    }
}

/// Lý do đóng/hint đóng, không có message tự do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReasonCode {
    /// Sync ban đầu sau connect.
    InitialSync,
    /// Reconnect có gap, không replay.
    ReconnectGap,
    /// Hàng đợi đầy nên phải resync.
    Backpressure,
    /// Server yêu cầu resync.
    Requested,
    /// Policy đã cập nhật.
    PolicyUpdated,
    /// Epoch đã cập nhật.
    EpochUpdated,
    /// Lease sắp hết.
    LeaseExpiring,
    /// Lease đã gia hạn.
    LeaseRenewed,
    /// Có người cùng online.
    CoOnline,
    /// Không còn người cùng online.
    Alone,
    /// Bị thu hồi.
    Revoked,
    /// Hết hạn.
    Expired,
    /// Bị khoá.
    Locked,
    /// Bị xoá.
    Deleted,
    /// Lease hết hạn.
    LeaseExpired,
    /// Bị thay thế.
    Superseded,
    /// Server shutdown.
    Shutdown,
    /// Revalidate bị từ chối/không khớp.
    RevalidationDenied,
    /// Authority không khả dụng.
    AuthorityUnavailable,
    /// Idle quá lâu.
    IdleTimeout,
    /// Sequence cạn.
    SequenceExhausted,
    /// Grant hết hạn.
    GrantExpired,
}

impl ReasonCode {
    const fn code(self) -> u8 {
        match self {
            Self::InitialSync => 1,
            Self::ReconnectGap => 2,
            Self::Backpressure => 3,
            Self::Requested => 4,
            Self::PolicyUpdated => 5,
            Self::EpochUpdated => 6,
            Self::LeaseExpiring => 7,
            Self::LeaseRenewed => 8,
            Self::CoOnline => 9,
            Self::Alone => 10,
            Self::Revoked => 11,
            Self::Expired => 12,
            Self::Locked => 13,
            Self::Deleted => 14,
            Self::LeaseExpired => 15,
            Self::Superseded => 16,
            Self::Shutdown => 17,
            Self::RevalidationDenied => 18,
            Self::AuthorityUnavailable => 19,
            Self::IdleTimeout => 20,
            Self::SequenceExhausted => 21,
            Self::GrantExpired => 22,
        }
    }
}

/// Trạng thái cùng online đóng; không mang account/device/count.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CoOnlineState {
    /// Chỉ một phía online.
    Alone,
    /// Có phía khác cùng online.
    CoOnline,
}

/// Khung ra đóng, trường riêng tư. Không có `String` tự do/`Vec`/`Map`/JSON/
/// plaintext; `space` là [`SpaceRef`] slug đã kiểm và `Debug` che:
///
/// ```compile_fail
/// use duovault_spike_s11::websocket::OutboundFrame;
/// let frame = OutboundFrame {
///     version: 1,
///     sequence: 1,
///     payload: "plaintext".to_string(),
/// };
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct OutboundFrame {
    version: u8,
    sequence: u64,
    kind: EventKind,
    space: Option<SpaceRef>,
    effective_epoch: Option<u64>,
    policy_version: Option<u32>,
    lease_expires_at: Option<i64>,
    effective_at: i64,
    reason: ReasonCode,
}

impl OutboundFrame {
    /// Version khung.
    #[must_use]
    pub const fn version(&self) -> u8 {
        self.version
    }

    /// Sequence theo connection, bắt đầu từ 1.
    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    /// Loại sự kiện.
    #[must_use]
    pub const fn kind(&self) -> EventKind {
        self.kind
    }

    /// Space liên quan nếu có.
    #[must_use]
    pub const fn space(&self) -> Option<&SpaceRef> {
        self.space.as_ref()
    }

    /// Epoch hiệu lực nếu có.
    #[must_use]
    pub const fn effective_epoch(&self) -> Option<u64> {
        self.effective_epoch
    }

    /// Policy hiệu lực nếu có.
    #[must_use]
    pub const fn policy_version(&self) -> Option<u32> {
        self.policy_version
    }

    /// Hạn lease hiệu lực nếu có.
    #[must_use]
    pub const fn lease_expires_at(&self) -> Option<i64> {
        self.lease_expires_at
    }

    /// Thời điểm server ghi nhận sự kiện, giây Unix.
    #[must_use]
    pub const fn effective_at(&self) -> i64 {
        self.effective_at
    }

    /// Lý do đóng.
    #[must_use]
    pub const fn reason(&self) -> ReasonCode {
        self.reason
    }

    /// Mã hoá canonical; xem [`encode_frame`].
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        encode_frame(self)
    }
}

impl fmt::Debug for OutboundFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OutboundFrame")
            .field("version", &self.version)
            .field("sequence", &self.sequence)
            .field("kind", &self.kind)
            .field("space", &self.space.as_ref().map(|_| "<redacted>"))
            .field("effective_epoch", &self.effective_epoch)
            .field("policy_version", &self.policy_version)
            .field("lease_expires_at", &self.lease_expires_at)
            .field("effective_at", &self.effective_at)
            .field("reason", &self.reason)
            .finish()
    }
}

/// Mã hoá khung canonical big-endian, tối đa [`MAX_ENCODED_FRAME_BYTES`]:
/// magic `DVWS`, version, sequence `u64`, kind, reason, flags hiện diện,
/// effective epoch `u64`, policy `u32`, lease `i64`, effective-at `i64`,
/// độ dài space `u8`, rồi slug space. Trường vắng mã hoá 0 và flag tắt.
#[must_use]
pub fn encode_frame(frame: &OutboundFrame) -> Vec<u8> {
    let space = frame
        .space
        .as_ref()
        .map_or("", SpaceRef::expose_for_server_lookup);
    let mut out = Vec::with_capacity(46 + space.len());
    out.extend_from_slice(FRAME_MAGIC);
    out.push(frame.version);
    out.extend_from_slice(&frame.sequence.to_be_bytes());
    out.push(frame.kind.code());
    out.push(frame.reason.code());
    let mut flags = 0u8;
    if frame.space.is_some() {
        flags |= 1;
    }
    if frame.effective_epoch.is_some() {
        flags |= 2;
    }
    if frame.policy_version.is_some() {
        flags |= 4;
    }
    if frame.lease_expires_at.is_some() {
        flags |= 8;
    }
    out.push(flags);
    out.extend_from_slice(&frame.effective_epoch.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&frame.policy_version.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&frame.lease_expires_at.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&frame.effective_at.to_be_bytes());
    out.push(u8::try_from(space.len()).unwrap_or(u8::MAX));
    out.extend_from_slice(space.as_bytes());
    debug_assert!(out.len() <= MAX_ENCODED_FRAME_BYTES);
    out
}

/// Cấu hình kênh. Mặc định là trần spike S11c; mọi trường bị kiểm hard cap
/// khi dựng service. Chạm trần connection/subscription thì từ chối mới,
/// không evict connection/subscription đang sống; riêng trần
/// tombstone/fence/dedupe có ưu tiên ghi phía server (xem
/// `max_tombstones`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WebSocketConfig {
    /// Tổng connection tối đa, 1..=4096.
    pub max_total_connections: usize,
    /// Connection tối đa mỗi account, 1..=32.
    pub max_connections_per_account: usize,
    /// Connection tối đa mỗi device, 1..=8.
    pub max_connections_per_device: usize,
    /// Connection tối đa mỗi device session, 1..=2.
    pub max_connections_per_session: usize,
    /// Subscription tối đa mỗi connection, 1..=16.
    pub max_subscriptions_per_connection: usize,
    /// Khung chờ tối đa mỗi connection, 2..=64 (queue < 2 bị từ chối:
    /// không đủ chỗ cho `ResyncRequired` + terminal space).
    pub max_queue_frames_per_connection: usize,
    /// Khung tối đa mỗi lần poll, 1..=32.
    pub max_poll_batch: usize,
    /// Audit record tối đa, 1..=1024.
    pub max_audit_records: usize,
    /// Tombstone/fence/dedupe tối đa, 1..=10000. Ưu tiên ghi khi đầy:
    /// fence > dedupe > tombstone; fence/dedupe phía server evict dedupe
    /// cũ nhất rồi tombstone cũ nhất để lấy chỗ, không bao giờ evict fence
    /// còn hạn. Connect/disconnect phía client không evict.
    pub max_tombstones: usize,
    /// TTL connection, 1..=900 giây.
    pub connection_ttl_seconds: i64,
    /// Chu kỳ revalidate, 1..=60 giây.
    pub revalidate_interval_seconds: i64,
    /// Idle timeout, 1..=120 giây.
    pub idle_timeout_seconds: i64,
    /// Grace sau Closing trước reap, 1..=30 giây.
    pub closing_grace_seconds: i64,
    /// Connect tối đa mỗi account trong cửa sổ, 1..=600.
    pub connect_rate_limit: u32,
    /// Cửa sổ connect rate, 1..=60 giây.
    pub connect_rate_window_seconds: i64,
    /// Subscribe tối đa mỗi connection trong cửa sổ, 1..=60.
    pub subscribe_rate_limit: u32,
    /// Cửa sổ subscribe rate, 1..=60 giây.
    pub subscribe_rate_window_seconds: i64,
    /// Khoảng cách ping tối thiểu, đúng 1 giây ở lát này.
    pub min_ping_interval_seconds: i64,
}

impl Default for WebSocketConfig {
    fn default() -> Self {
        Self {
            max_total_connections: MAX_TOTAL_CONNECTIONS_HARD_CAP,
            max_connections_per_account: MAX_CONNECTIONS_PER_ACCOUNT_HARD_CAP,
            max_connections_per_device: MAX_CONNECTIONS_PER_DEVICE_HARD_CAP,
            max_connections_per_session: MAX_CONNECTIONS_PER_SESSION_HARD_CAP,
            max_subscriptions_per_connection: MAX_SUBSCRIPTIONS_PER_CONNECTION_HARD_CAP,
            max_queue_frames_per_connection: MAX_QUEUE_FRAMES_PER_CONNECTION_HARD_CAP,
            max_poll_batch: MAX_POLL_BATCH_HARD_CAP,
            max_audit_records: MAX_AUDIT_RECORDS_HARD_CAP,
            max_tombstones: MAX_TOMBSTONES_HARD_CAP,
            connection_ttl_seconds: MAX_CONNECTION_TTL_SECONDS,
            revalidate_interval_seconds: MAX_REVALIDATE_INTERVAL_SECONDS,
            idle_timeout_seconds: MAX_IDLE_TIMEOUT_SECONDS,
            closing_grace_seconds: MAX_CLOSING_GRACE_SECONDS,
            connect_rate_limit: MAX_CONNECT_RATE_HARD_CAP,
            connect_rate_window_seconds: MAX_RATE_WINDOW_SECONDS,
            subscribe_rate_limit: MAX_SUBSCRIBE_RATE_HARD_CAP,
            subscribe_rate_window_seconds: MAX_RATE_WINDOW_SECONDS,
            min_ping_interval_seconds: MIN_PING_INTERVAL_SECONDS,
        }
    }
}

impl WebSocketConfig {
    /// Kiểm hard cap mọi trường.
    ///
    /// # Errors
    ///
    /// Trả [`ConfigError`] theo nhóm trường sai; không echo giá trị.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.max_total_connections == 0
            || self.max_total_connections > MAX_TOTAL_CONNECTIONS_HARD_CAP
            || self.max_connections_per_account == 0
            || self.max_connections_per_account > MAX_CONNECTIONS_PER_ACCOUNT_HARD_CAP
            || self.max_connections_per_device == 0
            || self.max_connections_per_device > MAX_CONNECTIONS_PER_DEVICE_HARD_CAP
            || self.max_connections_per_session == 0
            || self.max_connections_per_session > MAX_CONNECTIONS_PER_SESSION_HARD_CAP
        {
            return Err(ConfigError::InvalidConnectionCaps);
        }
        if self.max_subscriptions_per_connection == 0
            || self.max_subscriptions_per_connection > MAX_SUBSCRIPTIONS_PER_CONNECTION_HARD_CAP
            || self.max_queue_frames_per_connection < MIN_QUEUE_FRAMES_PER_CONNECTION
            || self.max_queue_frames_per_connection > MAX_QUEUE_FRAMES_PER_CONNECTION_HARD_CAP
            || self.max_poll_batch == 0
            || self.max_poll_batch > MAX_POLL_BATCH_HARD_CAP
        {
            return Err(ConfigError::InvalidSubscriptionOrQueueCaps);
        }
        if self.max_audit_records == 0
            || self.max_audit_records > MAX_AUDIT_RECORDS_HARD_CAP
            || self.max_tombstones == 0
            || self.max_tombstones > MAX_TOMBSTONES_HARD_CAP
        {
            return Err(ConfigError::InvalidAuditOrTombstoneCaps);
        }
        if !(1..=MAX_CONNECTION_TTL_SECONDS).contains(&self.connection_ttl_seconds)
            || !(1..=MAX_REVALIDATE_INTERVAL_SECONDS).contains(&self.revalidate_interval_seconds)
            || !(1..=MAX_IDLE_TIMEOUT_SECONDS).contains(&self.idle_timeout_seconds)
            || !(1..=MAX_CLOSING_GRACE_SECONDS).contains(&self.closing_grace_seconds)
        {
            return Err(ConfigError::InvalidTiming);
        }
        if self.connect_rate_limit == 0
            || self.connect_rate_limit > MAX_CONNECT_RATE_HARD_CAP
            || self.subscribe_rate_limit == 0
            || self.subscribe_rate_limit > MAX_SUBSCRIBE_RATE_HARD_CAP
            || !(1..=MAX_RATE_WINDOW_SECONDS).contains(&self.connect_rate_window_seconds)
            || !(1..=MAX_RATE_WINDOW_SECONDS).contains(&self.subscribe_rate_window_seconds)
            || self.min_ping_interval_seconds != MIN_PING_INTERVAL_SECONDS
        {
            return Err(ConfigError::InvalidRateLimit);
        }
        Ok(())
    }
}

/// Cấu hình kênh không hợp lệ.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ConfigError {
    /// Trần connection sai.
    #[error("invalid connection caps")]
    InvalidConnectionCaps,
    /// Trần subscription/queue/batch sai.
    #[error("invalid subscription or queue caps")]
    InvalidSubscriptionOrQueueCaps,
    /// Trần audit/tombstone sai.
    #[error("invalid audit or tombstone caps")]
    InvalidAuditOrTombstoneCaps,
    /// TTL/revalidate/idle/grace sai.
    #[error("invalid timing configuration")]
    InvalidTiming,
    /// Rate/ping sai.
    #[error("invalid rate limit configuration")]
    InvalidRateLimit,
}

/// Lỗi nội bộ phân biệt cho test/vận hành. Adapter **phải** gộp mọi biến thể
/// thành `channel_unavailable` ngoài dây, không lộ account/session/space có
/// tồn tại hay không.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ChannelError {
    /// Input malformed; không gọi authority.
    #[error("malformed channel input")]
    Malformed,
    /// Connection/subscription không thuộc binding này hoặc không tồn tại.
    #[error("channel unavailable")]
    ChannelUnavailable,
    /// Authority từ chối.
    #[error("authority denied")]
    AuthorityDenied,
    /// Authority không khả dụng, fail-closed.
    #[error("authority unavailable")]
    AuthorityUnavailable,
    /// Snapshot/grant không khớp binding/space/epoch/policy/hạn.
    #[error("authority snapshot mismatch")]
    SnapshotMismatch,
    /// Session đã hết hạn tại đúng mốc hoặc trước đó.
    #[error("session expired")]
    SessionExpired,
    /// Epoch/policy cũ hơn fence đã ghi.
    #[error("stale epoch or policy")]
    StaleFence,
    /// Cursor reconnect khác/hết hạn/restart/đã dùng.
    #[error("invalid reconnect cursor")]
    CursorInvalid,
    /// Chạm trần; từ chối mới, không evict connection/subscription sống.
    #[error("channel capacity exceeded")]
    CapacityExceeded,
    /// Chạm rate limit.
    #[error("channel rate limited")]
    RateLimited,
    /// Connection đang Closing/Revalidating, không nhận frame client mới.
    #[error("connection closing")]
    ConnectionClosing,
    /// Entropy không khả dụng hoặc ID trùng/toàn 0 quá trần rút.
    #[error("entropy unavailable")]
    EntropyUnavailable,
    /// Đồng hồ âm.
    #[error("invalid clock")]
    ClockInvalid,
    /// Cộng thời gian tràn.
    #[error("clock overflow")]
    ClockOverflow,
    /// Server đang shutdown.
    #[error("server shutting down")]
    ShuttingDown,
}

impl ChannelError {
    /// Mã duy nhất adapter được gửi ra ngoài dây cho mọi lỗi.
    #[must_use]
    pub const fn adapter_code(self) -> &'static str {
        "channel_unavailable"
    }
}

impl From<EntropyUnavailable> for ChannelError {
    fn from(_: EntropyUnavailable) -> Self {
        Self::EntropyUnavailable
    }
}

impl From<AuthorityError> for ChannelError {
    fn from(error: AuthorityError) -> Self {
        match error {
            AuthorityError::Denied => Self::AuthorityDenied,
            AuthorityError::Unavailable => Self::AuthorityUnavailable,
        }
    }
}

/// Biên nhận connection phía server. Adapter giữ handle theo socket; client
/// không trình handle/connection ID. Trường riêng tư nên không giả mạo:
///
/// ```compile_fail
/// use duovault_spike_s11::websocket::ConnectionHandle;
/// let forged = ConnectionHandle { connection_id: todo!() };
/// ```
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct ConnectionHandle {
    connection_id: ConnectionId,
}

impl fmt::Debug for ConnectionHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ConnectionHandle(<redacted>)")
    }
}

/// Cursor reconnect mờ do server cấp. Chỉ chứng minh gap để khung đầu là
/// `ResyncRequired`; không replay event cũ. Trường riêng tư, dùng một lần,
/// gắn account/device/credential + instance service + sequence đã giao
/// (session có thể là session mới sau thu hồi offline):
///
/// ```compile_fail
/// use duovault_spike_s11::websocket::ResumeCursor;
/// let forged = ResumeCursor {
///     account_id: todo!(),
///     last_sequence: 999,
/// };
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct ResumeCursor {
    instance_id: [u8; ID_BYTES],
    connection_id: ConnectionId,
    account_id: AccountId,
    device_id: DeviceId,
    session_id: DeviceSessionId,
    credential_id: CredentialId,
    account_epoch: u64,
    policy_version: u32,
    last_sequence: u64,
    expires_at: i64,
}

impl ResumeCursor {
    /// Sequence cuối client đã nhận trên connection cũ.
    #[must_use]
    pub const fn last_sequence(&self) -> u64 {
        self.last_sequence
    }

    /// Epoch account tại cursor.
    #[must_use]
    pub const fn account_epoch(&self) -> u64 {
        self.account_epoch
    }

    /// Policy tại cursor.
    #[must_use]
    pub const fn policy_version(&self) -> u32 {
        self.policy_version
    }

    /// Hạn cursor, giây Unix; đúng mốc là đã hết.
    #[must_use]
    pub const fn expires_at(&self) -> i64 {
        self.expires_at
    }
}

impl fmt::Debug for ResumeCursor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResumeCursor")
            .field("instance_id", &"<redacted>")
            .field("connection_id", &"<redacted>")
            .field("account_id", &"<redacted>")
            .field("device_id", &"<redacted>")
            .field("session_id", &"<redacted>")
            .field("credential_id", &"<redacted>")
            .field("account_epoch", &self.account_epoch)
            .field("policy_version", &self.policy_version)
            .field("last_sequence", &self.last_sequence)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Biên nhận connect: handle phía server, hạn connection và cursor ban đầu.
#[derive(Clone)]
pub struct ConnectionReceipt {
    handle: ConnectionHandle,
    expires_at: i64,
    cursor: ResumeCursor,
}

impl ConnectionReceipt {
    /// Handle adapter giữ theo socket.
    #[must_use]
    pub const fn handle(&self) -> &ConnectionHandle {
        &self.handle
    }

    /// Hạn connection = min(session expiry, connect time + TTL).
    #[must_use]
    pub const fn expires_at(&self) -> i64 {
        self.expires_at
    }

    /// Cursor hiện tại; cập nhật qua `poll`/`disconnect`.
    #[must_use]
    pub const fn cursor(&self) -> &ResumeCursor {
        &self.cursor
    }
}

impl fmt::Debug for ConnectionReceipt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectionReceipt")
            .field("handle", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .field("cursor", &self.cursor)
            .finish()
    }
}

/// Biên nhận subscription server cấp. Trường riêng tư:
///
/// ```compile_fail
/// use duovault_spike_s11::websocket::SubscriptionReceipt;
/// let forged = SubscriptionReceipt {
///     subscription_id: todo!(),
///     space: todo!(),
/// };
/// ```
#[derive(Clone)]
pub struct SubscriptionReceipt {
    subscription_id: SubscriptionId,
    space: SpaceRef,
    grant_expires_at: i64,
    lease_expires_at: Option<i64>,
}

impl SubscriptionReceipt {
    /// ID client trình lại khi unsubscribe.
    #[must_use]
    pub const fn subscription_id(&self) -> SubscriptionId {
        self.subscription_id
    }

    /// Space đã subscribe.
    #[must_use]
    pub const fn space(&self) -> &SpaceRef {
        &self.space
    }

    /// Hạn grant.
    #[must_use]
    pub const fn grant_expires_at(&self) -> i64 {
        self.grant_expires_at
    }

    /// Hạn lease nếu có.
    #[must_use]
    pub const fn lease_expires_at(&self) -> Option<i64> {
        self.lease_expires_at
    }
}

impl fmt::Debug for SubscriptionReceipt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SubscriptionReceipt")
            .field("subscription_id", &"<redacted>")
            .field("space", &"<redacted>")
            .field("grant_expires_at", &self.grant_expires_at)
            .field("lease_expires_at", &self.lease_expires_at)
            .finish()
    }
}

/// Kết quả ping. Hạn connection không đổi bởi ping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PingOutcome {
    server_time: i64,
    connection_expires_at: i64,
    revalidated: bool,
}

impl PingOutcome {
    /// Thời gian server hiệu dụng.
    #[must_use]
    pub const fn server_time(&self) -> i64 {
        self.server_time
    }

    /// Hạn connection sau ping; ping không kéo dài hạn này.
    #[must_use]
    pub const fn connection_expires_at(&self) -> i64 {
        self.connection_expires_at
    }

    /// Ping này có chạy revalidate đến hạn hay không.
    #[must_use]
    pub const fn revalidated(&self) -> bool {
        self.revalidated
    }
}

/// Kết quả một frame client hợp lệ.
#[derive(Clone)]
pub enum ClientFrameOutcome {
    /// Subscribe mới hoặc subscribe trùng đã reauthorize/cập nhật.
    Subscribed(SubscriptionReceipt),
    /// Unsubscribe đúng subscription của chính connection.
    Unsubscribed,
    /// Ping được nhận.
    Pong(PingOutcome),
}

impl fmt::Debug for ClientFrameOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Subscribed(receipt) => f.debug_tuple("Subscribed").field(receipt).finish(),
            Self::Unsubscribed => f.write_str("Unsubscribed"),
            Self::Pong(outcome) => f.debug_tuple("Pong").field(outcome).finish(),
        }
    }
}

/// Chỉ thị đóng socket cho adapter. Adapter bỏ qua chỉ thị này thì socket
/// thật vẫn mở ở lớp vận chuyển, nhưng service vẫn `Closing`, không giao
/// event khác và reap sau grace; production adapter bắt buộc thực thi.
#[derive(Clone)]
pub struct CloseDirective {
    handle: ConnectionHandle,
    kind: EventKind,
    reason: ReasonCode,
    reap_at: i64,
}

impl CloseDirective {
    /// Handle socket phía server cần đóng.
    #[must_use]
    pub const fn handle(&self) -> &ConnectionHandle {
        &self.handle
    }

    /// Loại terminal.
    #[must_use]
    pub const fn kind(&self) -> EventKind {
        self.kind
    }

    /// Lý do đóng.
    #[must_use]
    pub const fn reason(&self) -> ReasonCode {
        self.reason
    }

    /// Mốc service reap connection dù adapter có đóng socket hay không.
    #[must_use]
    pub const fn reap_at(&self) -> i64 {
        self.reap_at
    }
}

impl fmt::Debug for CloseDirective {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CloseDirective")
            .field("handle", &"<redacted>")
            .field("kind", &self.kind)
            .field("reason", &self.reason)
            .field("reap_at", &self.reap_at)
            .finish()
    }
}

/// Kết quả `poll` destructive: khung đã lấy khỏi hàng đợi, theo sequence.
#[derive(Clone)]
pub struct PollOutcome {
    frames: Vec<OutboundFrame>,
    close_directive: Option<CloseDirective>,
    cursor: ResumeCursor,
    has_more: bool,
}

impl PollOutcome {
    /// Khung đã giao trong batch này.
    #[must_use]
    pub fn frames(&self) -> &[OutboundFrame] {
        &self.frames
    }

    /// Chỉ thị đóng nếu connection đang Closing.
    #[must_use]
    pub const fn close_directive(&self) -> Option<&CloseDirective> {
        self.close_directive.as_ref()
    }

    /// Cursor cập nhật tới sequence cuối đã giao.
    #[must_use]
    pub const fn cursor(&self) -> &ResumeCursor {
        &self.cursor
    }

    /// Còn khung chờ sau batch trần hay không.
    #[must_use]
    pub const fn has_more(&self) -> bool {
        self.has_more
    }
}

impl fmt::Debug for PollOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PollOutcome")
            .field("frame_count", &self.frames.len())
            .field("close_directive", &self.close_directive)
            .field("cursor", &self.cursor)
            .field("has_more", &self.has_more)
            .finish()
    }
}

/// Kết quả disconnect chủ động của adapter.
#[derive(Clone)]
pub struct DisconnectOutcome {
    cursor: ResumeCursor,
}

impl DisconnectOutcome {
    /// Cursor reconnect một lần.
    #[must_use]
    pub const fn cursor(&self) -> &ResumeCursor {
        &self.cursor
    }
}

impl fmt::Debug for DisconnectOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DisconnectOutcome")
            .field("cursor", &self.cursor)
            .finish()
    }
}

/// Sự kiện nonterminal phía server cho `publish`. Thu hồi không đi qua
/// `publish`; phải dùng API revoke/expire/lock/delete/lease riêng để fence
/// được ghi trước thông báo:
///
/// ```compile_fail
/// use duovault_spike_s11::websocket::ServerEvent;
/// let event = ServerEvent::SessionRevoked { session_id: todo!() };
/// ```
#[derive(Clone, PartialEq, Eq)]
pub enum ServerEvent {
    /// Policy account đổi.
    PolicyChanged {
        /// Account đích.
        account_id: AccountId,
        /// Policy hiệu lực mới.
        policy_version: u32,
    },
    /// Epoch account đổi.
    EpochChanged {
        /// Account đích.
        account_id: AccountId,
        /// Epoch hiệu lực mới.
        effective_epoch: u64,
    },
    /// Lease space sắp hết.
    LeaseExpiring {
        /// Space đích.
        space: SpaceRef,
        /// Epoch lease.
        lease_epoch: u64,
        /// Hạn lease.
        lease_expires_at: i64,
    },
    /// Lease space đã gia hạn; không hồi sinh subscription đã đóng và
    /// không gia hạn subscription đã hết lease/grant tại mốc publish
    /// (đích đó đóng terminal hết hạn trước, phải subscribe lại).
    LeaseRenewed {
        /// Space đích.
        space: SpaceRef,
        /// Epoch lease mới.
        lease_epoch: u64,
        /// Hạn lease mới.
        lease_expires_at: i64,
    },
    /// Cùng online đổi trong space.
    CoOnlineChanged {
        /// Space đích.
        space: SpaceRef,
        /// Epoch sự kiện co-online, đơn điệu theo space: epoch nhỏ hơn
        /// hoặc bằng epoch co-online đã ghi cho space bị `StaleRejected`.
        event_epoch: u64,
        /// Trạng thái đóng.
        state: CoOnlineState,
    },
    /// Yêu cầu mọi connection của account resync.
    ResyncRequired {
        /// Account đích.
        account_id: AccountId,
        /// Epoch account hiệu lực.
        effective_epoch: u64,
        /// Policy hiệu lực.
        policy_version: u32,
    },
}

impl fmt::Debug for ServerEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PolicyChanged { policy_version, .. } => f
                .debug_struct("PolicyChanged")
                .field("account_id", &"<redacted>")
                .field("policy_version", policy_version)
                .finish(),
            Self::EpochChanged {
                effective_epoch, ..
            } => f
                .debug_struct("EpochChanged")
                .field("account_id", &"<redacted>")
                .field("effective_epoch", effective_epoch)
                .finish(),
            Self::LeaseExpiring {
                lease_epoch,
                lease_expires_at,
                ..
            } => f
                .debug_struct("LeaseExpiring")
                .field("space", &"<redacted>")
                .field("lease_epoch", lease_epoch)
                .field("lease_expires_at", lease_expires_at)
                .finish(),
            Self::LeaseRenewed {
                lease_epoch,
                lease_expires_at,
                ..
            } => f
                .debug_struct("LeaseRenewed")
                .field("space", &"<redacted>")
                .field("lease_epoch", lease_epoch)
                .field("lease_expires_at", lease_expires_at)
                .finish(),
            Self::CoOnlineChanged {
                event_epoch, state, ..
            } => f
                .debug_struct("CoOnlineChanged")
                .field("space", &"<redacted>")
                .field("event_epoch", event_epoch)
                .field("state", state)
                .finish(),
            Self::ResyncRequired {
                effective_epoch,
                policy_version,
                ..
            } => f
                .debug_struct("ResyncRequired")
                .field("account_id", &"<redacted>")
                .field("effective_epoch", effective_epoch)
                .field("policy_version", policy_version)
                .finish(),
        }
    }
}

/// Trạng thái ghi nhận thu hồi/shutdown.
///
/// Hợp đồng epoch/policy: giá trị truyền vào API thu hồi là giá trị **sau
/// xoay** (post-rotation). Binding/grant có epoch/policy **bằng** fence được
/// coi là tươi và được nhận; chỉ nhỏ hơn fence mới stale/bị đóng. Caller
/// thu hồi identity cũ phải tăng epoch (và policy nếu áp dụng) trước khi
/// gọi; gọi bằng epoch hiện tại của binding cũ sẽ không đóng binding bằng
/// fence đó.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevocationStatus {
    /// Fence mới/tiến triển đã ghi trước thông báo. Chỉ trả khi fence thật
    /// sự đã ghi (hoặc cập nhật tại chỗ) trong store.
    Recorded,
    /// Cùng fence đã ghi; không sequence/terminal thứ hai.
    AlreadyRecorded,
    /// Không thành phần epoch/policy nào tiến triển so với fence hiện tại
    /// (cả hai đều nhỏ hơn hoặc bằng, và không phải cùng fence/kind).
    StaleRejected,
    /// Fence **không** ghi được: trần tombstone đầy toàn fence còn hạn khác
    /// (fence không bao giờ bị evict để lấy chỗ cho fence khác). Đích đang
    /// sống vẫn bị đóng trong lần gọi này, nhưng thu hồi offline chưa được
    /// ghi: caller phải retry sau cleanup hết hạn hoặc ghi fence ở store
    /// bền khác, không được coi là đã thu hồi offline.
    FenceNotRecorded,
}

/// Kết quả API thu hồi phía server.
#[derive(Clone)]
pub struct RevocationOutcome {
    status: RevocationStatus,
    affected_connections: usize,
    affected_subscriptions: usize,
    close_directives: Vec<CloseDirective>,
}

impl RevocationOutcome {
    /// Trạng thái dedupe/fence.
    #[must_use]
    pub const fn status(&self) -> RevocationStatus {
        self.status
    }

    /// Số connection chuyển Closing.
    #[must_use]
    pub const fn affected_connections(&self) -> usize {
        self.affected_connections
    }

    /// Số subscription bị đóng.
    #[must_use]
    pub const fn affected_subscriptions(&self) -> usize {
        self.affected_subscriptions
    }

    /// Chỉ thị đóng socket cho adapter.
    #[must_use]
    pub fn close_directives(&self) -> &[CloseDirective] {
        &self.close_directives
    }
}

impl fmt::Debug for RevocationOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RevocationOutcome")
            .field("status", &self.status)
            .field("affected_connections", &self.affected_connections)
            .field("affected_subscriptions", &self.affected_subscriptions)
            .field("close_directive_count", &self.close_directives.len())
            .finish()
    }
}

/// Trạng thái publish nonterminal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublishStatus {
    /// Ít nhất một khung mới vào hàng đợi.
    Published,
    /// Mọi đích đều coalesce vào khung cùng loại/space đang chờ.
    Coalesced,
    /// Ít nhất một đích đầy hàng đợi; gap sẽ thành `ResyncRequired` seq mới.
    GapRecorded,
    /// Sự kiện trùng đã ghi; không sequence mới.
    AlreadyRecorded,
    /// Epoch/policy/lease cũ hơn fence/trạng thái hiện tại.
    StaleRejected,
    /// Không có connection/subscription đích đang active.
    NoTargets,
    /// Fence của sự kiện không ghi được vì trần đầy toàn fence còn hạn;
    /// sự kiện không được publish và binding không bị cập nhật. Caller
    /// retry sau cleanup.
    FenceNotRecorded,
    /// Dedupe của sự kiện không ghi được vì trần đầy toàn fence còn hạn;
    /// sự kiện không được publish và không mutate trạng thái, để lần gọi
    /// lại không thành bản sao im lặng. Caller retry sau cleanup.
    DedupeNotRecorded,
}

/// Kết quả publish phía server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublishOutcome {
    status: PublishStatus,
    affected_connections: usize,
    affected_subscriptions: usize,
}

impl PublishOutcome {
    /// Trạng thái publish.
    #[must_use]
    pub const fn status(&self) -> PublishStatus {
        self.status
    }

    /// Số connection nhận/coalesce/gap.
    #[must_use]
    pub const fn affected_connections(&self) -> usize {
        self.affected_connections
    }

    /// Số subscription đích.
    #[must_use]
    pub const fn affected_subscriptions(&self) -> usize {
        self.affected_subscriptions
    }
}

/// Kết quả tick bảo trì.
#[derive(Clone)]
pub struct TickOutcome {
    revalidated_connections: usize,
    closed_connections: usize,
    closed_subscriptions: usize,
    reaped_connections: usize,
    cleaned_records: usize,
    close_directives: Vec<CloseDirective>,
}

impl TickOutcome {
    /// Số connection đã revalidate thành công.
    #[must_use]
    pub const fn revalidated_connections(&self) -> usize {
        self.revalidated_connections
    }

    /// Số connection chuyển Closing trong tick.
    #[must_use]
    pub const fn closed_connections(&self) -> usize {
        self.closed_connections
    }

    /// Số subscription bị đóng trong tick.
    #[must_use]
    pub const fn closed_subscriptions(&self) -> usize {
        self.closed_subscriptions
    }

    /// Số connection Closing quá grace đã reap.
    #[must_use]
    pub const fn reaped_connections(&self) -> usize {
        self.reaped_connections
    }

    /// Số tombstone/fence/dedupe/rate/audit đã dọn.
    #[must_use]
    pub const fn cleaned_records(&self) -> usize {
        self.cleaned_records
    }

    /// Chỉ thị đóng socket phát sinh trong tick.
    #[must_use]
    pub fn close_directives(&self) -> &[CloseDirective] {
        &self.close_directives
    }
}

impl fmt::Debug for TickOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TickOutcome")
            .field("revalidated_connections", &self.revalidated_connections)
            .field("closed_connections", &self.closed_connections)
            .field("closed_subscriptions", &self.closed_subscriptions)
            .field("reaped_connections", &self.reaped_connections)
            .field("cleaned_records", &self.cleaned_records)
            .field("close_directive_count", &self.close_directives.len())
            .finish()
    }
}

/// Bản ghi audit trong bộ nhớ: chỉ kind/sequence/time/count, không ID/space.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditRecord {
    kind: EventKind,
    sequence: u64,
    at: i64,
    count: u32,
}

impl AuditRecord {
    /// Loại sự kiện.
    #[must_use]
    pub const fn kind(&self) -> EventKind {
        self.kind
    }

    /// Sequence khung liên quan.
    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    /// Thời điểm ghi audit.
    #[must_use]
    pub const fn at(&self) -> i64 {
        self.at
    }

    /// Số lần khung được ghi/coalesce tại bản ghi này.
    #[must_use]
    pub const fn count(&self) -> u32 {
        self.count
    }
}

#[derive(Clone, Copy)]
struct RateWindow {
    started_at: i64,
    count: u32,
}

impl RateWindow {
    const fn new(now: i64) -> Self {
        Self {
            started_at: now,
            count: 0,
        }
    }

    fn allow(&mut self, now: i64, limit: u32, window_seconds: i64) -> bool {
        let window_end = self.started_at.checked_add(window_seconds);
        if window_end.is_none_or(|end| now >= end) {
            self.started_at = now;
            self.count = 0;
        }
        if self.count >= limit {
            return false;
        }
        self.count = self.count.saturating_add(1);
        true
    }

    fn expired(&self, now: i64, window_seconds: i64) -> bool {
        self.started_at
            .checked_add(window_seconds)
            .is_none_or(|end| now >= end)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ConnectionState {
    Active,
    Revalidating,
    Closing {
        reap_at: i64,
        kind: EventKind,
        reason: ReasonCode,
    },
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SubscriptionState {
    Active,
    Revalidating,
}

struct SubscriptionRecord {
    id: SubscriptionId,
    grant: SpaceGrantSnapshot,
    state: SubscriptionState,
}

impl fmt::Debug for SubscriptionRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SubscriptionRecord")
            .field("id", &"<redacted>")
            .field("grant", &self.grant)
            .field(
                "state",
                &match self.state {
                    SubscriptionState::Active => "Active",
                    SubscriptionState::Revalidating => "Revalidating",
                },
            )
            .finish()
    }
}

struct ConnectionRecord {
    id: ConnectionId,
    creation_index: u64,
    binding: BindingSnapshot,
    expires_at: i64,
    last_seen_at: i64,
    last_ping_at: Option<i64>,
    last_revalidated_at: i64,
    state: ConnectionState,
    next_sequence: u64,
    last_delivered_sequence: u64,
    queue: VecDeque<OutboundFrame>,
    gap_pending: bool,
    subscriptions: HashMap<SubscriptionId, SubscriptionRecord>,
    subscription_by_space: HashMap<SpaceRef, SubscriptionId>,
    subscribe_rate: RateWindow,
}

impl fmt::Debug for ConnectionRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectionRecord")
            .field("id", &"<redacted>")
            .field("creation_index", &self.creation_index)
            .field("binding", &self.binding)
            .field("expires_at", &self.expires_at)
            .field("last_seen_at", &self.last_seen_at)
            .field("last_revalidated_at", &self.last_revalidated_at)
            .field(
                "state",
                &match self.state {
                    ConnectionState::Active => "Active",
                    ConnectionState::Revalidating => "Revalidating",
                    ConnectionState::Closing { .. } => "Closing",
                },
            )
            .field("next_sequence", &self.next_sequence)
            .field("last_delivered_sequence", &self.last_delivered_sequence)
            .field("queue_len", &self.queue.len())
            .field("gap_pending", &self.gap_pending)
            .field("subscription_count", &self.subscriptions.len())
            .finish()
    }
}

enum FenceKey {
    Account(AccountId),
    Device(DeviceId),
    Session(DeviceSessionId),
    Credential(CredentialId),
    Space(SpaceRef),
    Lease(SpaceRef),
}

#[derive(Clone, Copy)]
struct FenceOutcome {
    status: RevocationStatus,
    /// Epoch hợp nhất componentwise-max (hoặc epoch yêu cầu khi chưa có
    /// fence cũ và không ghi được).
    effective_epoch: u64,
    /// Policy hợp nhất componentwise-max.
    policy_version: u32,
}

#[derive(Clone, Copy)]
struct FenceRecord {
    effective_epoch: u64,
    policy_version: u32,
    kind: EventKind,
    expires_at: i64,
}

struct Tombstone {
    account_id: AccountId,
    device_id: DeviceId,
    credential_id: CredentialId,
    account_epoch: u64,
    policy_version: u32,
    last_delivered_sequence: u64,
    expires_at: i64,
    cursor_consumed: bool,
}

impl fmt::Debug for Tombstone {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tombstone")
            .field("account_id", &"<redacted>")
            .field("device_id", &"<redacted>")
            .field("credential_id", &"<redacted>")
            .field("account_epoch", &self.account_epoch)
            .field("policy_version", &self.policy_version)
            .field("last_delivered_sequence", &self.last_delivered_sequence)
            .field("expires_at", &self.expires_at)
            .field("cursor_consumed", &self.cursor_consumed)
            .finish()
    }
}

#[derive(Clone, Copy)]
struct DedupeRecord {
    expires_at: i64,
    inserted_seq: u64,
}

#[derive(Clone, PartialEq, Eq, Hash)]
enum EventFingerprint {
    Policy(AccountId, u32),
    Epoch(AccountId, u64),
    LeaseExpiring(SpaceRef, u64, i64),
    LeaseRenewed(SpaceRef, u64, i64),
    Resync(AccountId, u64, u32),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EnqueueResult {
    Queued(u64),
    Coalesced(u64),
    Gap,
    Closing,
    SequenceExhausted,
}

#[derive(Clone)]
struct FrameSpec {
    kind: EventKind,
    space: Option<SpaceRef>,
    effective_epoch: Option<u64>,
    policy_version: Option<u32>,
    lease_expires_at: Option<i64>,
    reason: ReasonCode,
}

fn assign_sequence(record: &mut ConnectionRecord, terminal: bool) -> Option<u64> {
    if record.next_sequence < u64::MAX {
        let sequence = record.next_sequence;
        record.next_sequence = sequence.saturating_add(1);
        Some(sequence)
    } else if terminal {
        // u64::MAX được giữ riêng cho terminal connection duy nhất.
        record.next_sequence = u64::MAX;
        Some(u64::MAX)
    } else {
        None
    }
}

fn audit_push(
    audit: &mut VecDeque<AuditRecord>,
    cap: usize,
    kind: EventKind,
    sequence: u64,
    now: i64,
) {
    audit.push_back(AuditRecord {
        kind,
        sequence,
        at: now,
        count: 1,
    });
    while audit.len() > cap {
        let _ = audit.pop_front();
    }
}

fn frame_from_spec(sequence: u64, spec: FrameSpec, now: i64) -> OutboundFrame {
    OutboundFrame {
        version: OUTBOUND_FRAME_VERSION,
        sequence,
        kind: spec.kind,
        space: spec.space,
        effective_epoch: spec.effective_epoch,
        policy_version: spec.policy_version,
        lease_expires_at: spec.lease_expires_at,
        effective_at: now,
        reason: spec.reason,
    }
}

fn enqueue_nonterminal(
    record: &mut ConnectionRecord,
    config: &WebSocketConfig,
    audit: &mut VecDeque<AuditRecord>,
    spec: FrameSpec,
    now: i64,
) -> EnqueueResult {
    if !matches!(record.state, ConnectionState::Active) {
        return EnqueueResult::Closing;
    }
    // Chỉ coalesce vào khung cùng kind/space mới nhất khi không có
    // terminal space chắn sau nó: coalesce xuyên terminal sẽ giao hint
    // của subscription mới trước terminal đóng subscription cũ, rồi
    // terminal ghi đè trạng thái mới. Hint theo space bị terminal cùng
    // space chắn; hint toàn cục `space = None` (ít nhất
    // `ResyncRequired` từ `request_resync`/gap backpressure, cùng
    // policy/epoch) bị mọi terminal space chắn, vì terminal nào cũng
    // có thể là khung space cuối cùng client thấy sau resync. Có
    // terminal chắn thì rơi xuống enqueue khung mới ở cuối hàng đợi,
    // sau terminal, với sequence mới (hàng đợi đầy thì gap + resync
    // như thường).
    let candidate = record
        .queue
        .iter()
        .rposition(|frame| frame.kind == spec.kind && frame.space == spec.space);
    if let Some(index) = candidate {
        let blocked_by_terminal = record.queue.iter().skip(index + 1).any(|frame| {
            frame.kind.is_space_terminal() && (spec.space.is_none() || frame.space == spec.space)
        });
        if !blocked_by_terminal {
            let existing = &mut record.queue[index];
            existing.effective_epoch = spec.effective_epoch;
            existing.policy_version = spec.policy_version;
            existing.lease_expires_at = spec.lease_expires_at;
            existing.effective_at = now;
            existing.reason = spec.reason;
            let sequence = existing.sequence;
            audit_push(audit, config.max_audit_records, spec.kind, sequence, now);
            return EnqueueResult::Coalesced(sequence);
        }
    }
    if record.queue.len() >= config.max_queue_frames_per_connection {
        record.gap_pending = true;
        return EnqueueResult::Gap;
    }
    let Some(sequence) = assign_sequence(record, false) else {
        return EnqueueResult::SequenceExhausted;
    };
    let kind = spec.kind;
    record.queue.push_back(frame_from_spec(sequence, spec, now));
    audit_push(audit, config.max_audit_records, kind, sequence, now);
    EnqueueResult::Queued(sequence)
}

fn enqueue_space_terminal(
    record: &mut ConnectionRecord,
    config: &WebSocketConfig,
    audit: &mut VecDeque<AuditRecord>,
    spec: FrameSpec,
    now: i64,
) -> EnqueueResult {
    if !matches!(record.state, ConnectionState::Active) {
        return EnqueueResult::Closing;
    }
    if record.next_sequence == u64::MAX {
        return EnqueueResult::SequenceExhausted;
    }
    if record.queue.len() >= config.max_queue_frames_per_connection {
        // Terminal space không bị backpressure nuốt: bỏ hint nonterminal,
        // chèn ResyncRequired seq mới trước terminal nếu còn chỗ.
        record.queue.retain(|frame| frame.kind.is_space_terminal());
        record.gap_pending = false;
        // Queue >= 2 (validate): terminal bị bỏ luôn kèm ResyncRequired
        // sequence mới trước terminal mới, không nuốt terminal im lặng.
        while record.queue.len() + 2 > config.max_queue_frames_per_connection {
            let _ = record.queue.pop_front();
        }
        {
            let resync = FrameSpec {
                kind: EventKind::ResyncRequired,
                space: None,
                effective_epoch: Some(record.binding.account_epoch),
                policy_version: Some(record.binding.policy_version),
                lease_expires_at: None,
                reason: ReasonCode::Backpressure,
            };
            let Some(sequence) = assign_sequence(record, false) else {
                return EnqueueResult::SequenceExhausted;
            };
            record
                .queue
                .push_back(frame_from_spec(sequence, resync, now));
            audit_push(
                audit,
                config.max_audit_records,
                EventKind::ResyncRequired,
                sequence,
                now,
            );
        }
    }
    let Some(sequence) = assign_sequence(record, false) else {
        return EnqueueResult::SequenceExhausted;
    };
    let kind = spec.kind;
    record.queue.push_back(frame_from_spec(sequence, spec, now));
    audit_push(audit, config.max_audit_records, kind, sequence, now);
    EnqueueResult::Queued(sequence)
}

/// Service logic kênh invalidation hint, một tiến trình qua `&mut self`.
/// Hai instance không chia sẻ store thì không thấy thu hồi của nhau; đó là
/// PoC giới hạn chặn production, không phải bảo đảm phân tán.
pub struct WebSocketChannelService<A, R, C> {
    config: WebSocketConfig,
    authority: A,
    random: R,
    clock: C,
    high_water: Option<i64>,
    instance_id: Option<[u8; ID_BYTES]>,
    next_creation_index: u64,
    connections: HashMap<ConnectionId, ConnectionRecord>,
    by_account: HashMap<AccountId, HashSet<ConnectionId>>,
    by_device: HashMap<DeviceId, HashSet<ConnectionId>>,
    by_session: HashMap<DeviceSessionId, HashSet<ConnectionId>>,
    by_credential: HashMap<CredentialId, HashSet<ConnectionId>>,
    by_space: HashMap<SpaceRef, HashSet<ConnectionId>>,
    account_fences: HashMap<AccountId, FenceRecord>,
    device_fences: HashMap<DeviceId, FenceRecord>,
    session_fences: HashMap<DeviceSessionId, FenceRecord>,
    credential_fences: HashMap<CredentialId, FenceRecord>,
    space_fences: HashMap<SpaceRef, FenceRecord>,
    lease_fences: HashMap<SpaceRef, FenceRecord>,
    /// Fence epoch co-online riêng theo space (không dùng chung
    /// `space_fences`: epoch presence không được chặn grant/resubscribe).
    co_online_fences: HashMap<SpaceRef, FenceRecord>,
    event_dedupe: HashMap<EventFingerprint, DedupeRecord>,
    next_dedupe_seq: u64,
    tombstones: HashMap<ConnectionId, Tombstone>,
    connect_rate: HashMap<AccountId, RateWindow>,
    audit: VecDeque<AuditRecord>,
    shutting_down: bool,
}

impl<A, R, C> fmt::Debug for WebSocketChannelService<A, R, C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebSocketChannelService")
            .field("connection_count", &self.connections.len())
            .field(
                "subscription_count",
                &self
                    .connections
                    .values()
                    .map(|record| record.subscriptions.len())
                    .sum::<usize>(),
            )
            .field(
                "tombstone_count",
                &(self.tombstones.len()
                    + self.account_fences.len()
                    + self.device_fences.len()
                    + self.session_fences.len()
                    + self.credential_fences.len()
                    + self.space_fences.len()
                    + self.lease_fences.len()
                    + self.co_online_fences.len()
                    + self.event_dedupe.len()),
            )
            .field("audit_count", &self.audit.len())
            .field("shutting_down", &self.shutting_down)
            .finish()
    }
}

impl<A, R, C> WebSocketChannelService<A, R, C>
where
    A: ChannelAuthority,
    R: RandomSource,
    C: Clock,
{
    /// Dựng service với authority/random/clock tiêm vào.
    ///
    /// # Errors
    ///
    /// Trả [`ConfigError`] khi cấu hình vượt hard cap.
    pub fn new(
        config: WebSocketConfig,
        authority: A,
        random: R,
        clock: C,
    ) -> Result<Self, ConfigError> {
        config.validate()?;
        Ok(Self {
            config,
            authority,
            random,
            clock,
            high_water: None,
            instance_id: None,
            next_creation_index: 1,
            connections: HashMap::new(),
            by_account: HashMap::new(),
            by_device: HashMap::new(),
            by_session: HashMap::new(),
            by_credential: HashMap::new(),
            by_space: HashMap::new(),
            account_fences: HashMap::new(),
            device_fences: HashMap::new(),
            session_fences: HashMap::new(),
            credential_fences: HashMap::new(),
            space_fences: HashMap::new(),
            lease_fences: HashMap::new(),
            co_online_fences: HashMap::new(),
            event_dedupe: HashMap::new(),
            next_dedupe_seq: 1,
            tombstones: HashMap::new(),
            connect_rate: HashMap::new(),
            audit: VecDeque::new(),
            shutting_down: false,
        })
    }

    /// Số connection đang giữ, gồm Closing chưa reap.
    #[must_use]
    pub fn connection_count(&self) -> usize {
        self.connections.len()
    }

    /// Số subscription đang active/revalidating.
    #[must_use]
    pub fn subscription_count(&self) -> usize {
        self.connections
            .values()
            .map(|record| record.subscriptions.len())
            .sum()
    }

    /// Audit ring hiện tại, chỉ kind/sequence/time/count.
    #[must_use]
    pub fn audit_records(&self) -> Vec<AuditRecord> {
        self.audit.iter().copied().collect()
    }

    fn now(&mut self) -> Result<i64, ChannelError> {
        let raw = self.clock.now_unix_seconds();
        if raw < 0 {
            return Err(ChannelError::ClockInvalid);
        }
        let effective = self.high_water.map_or(raw, |high| high.max(raw));
        self.high_water = Some(effective);
        Ok(effective)
    }

    fn tombstone_usage(&self) -> usize {
        self.tombstones.len()
            + self.account_fences.len()
            + self.device_fences.len()
            + self.session_fences.len()
            + self.credential_fences.len()
            + self.space_fences.len()
            + self.lease_fences.len()
            + self.co_online_fences.len()
            + self.event_dedupe.len()
    }

    fn draw_id(&mut self) -> Result<[u8; ID_BYTES], ChannelError> {
        for _ in 0..MAX_ID_DRAWS {
            let mut bytes = [0; ID_BYTES];
            self.random.fill_bytes(&mut bytes)?;
            if bytes == [0; ID_BYTES]
                || self.connections.contains_key(&ConnectionId(bytes))
                || self.tombstones.contains_key(&ConnectionId(bytes))
                || self.instance_id == Some(bytes)
                || self
                    .connections
                    .values()
                    .any(|record| record.subscriptions.contains_key(&SubscriptionId(bytes)))
            {
                continue;
            }
            return Ok(bytes);
        }
        Err(ChannelError::EntropyUnavailable)
    }

    fn ensure_instance_id(&mut self) -> Result<[u8; ID_BYTES], ChannelError> {
        if let Some(instance_id) = self.instance_id {
            return Ok(instance_id);
        }
        let instance_id = self.draw_id()?;
        self.instance_id = Some(instance_id);
        Ok(instance_id)
    }

    fn cursor_for(&self, record: &ConnectionRecord, now: i64) -> ResumeCursor {
        ResumeCursor {
            instance_id: self.instance_id.unwrap_or([0; ID_BYTES]),
            connection_id: record.id,
            account_id: record.binding.account_id.clone(),
            device_id: record.binding.device_id,
            session_id: record.binding.session_id,
            credential_id: record.binding.credential_id.clone(),
            account_epoch: record.binding.account_epoch,
            policy_version: record.binding.policy_version,
            last_sequence: record.last_delivered_sequence,
            expires_at: now
                .checked_add(self.config.connection_ttl_seconds)
                .unwrap_or(i64::MAX),
        }
    }

    fn binding_fence_error(&self, binding: &BindingSnapshot) -> Option<ChannelError> {
        let stale = self
            .account_fences
            .get(&binding.account_id)
            .is_some_and(|fence| {
                binding.account_epoch < fence.effective_epoch
                    || binding.policy_version < fence.policy_version
            })
            || self
                .device_fences
                .get(&binding.device_id)
                .is_some_and(|fence| binding.device_epoch < fence.effective_epoch)
            || self
                .session_fences
                .get(&binding.session_id)
                .is_some_and(|fence| binding.session_epoch < fence.effective_epoch)
            || self
                .credential_fences
                .get(&binding.credential_id)
                .is_some_and(|fence| binding.credential_epoch < fence.effective_epoch);
        stale.then_some(ChannelError::StaleFence)
    }

    fn grant_fence_error(
        &self,
        binding: &BindingSnapshot,
        grant: &SpaceGrantSnapshot,
    ) -> Option<ChannelError> {
        let stale = grant.policy_version < binding.policy_version
            || self.space_fences.get(&grant.space).is_some_and(|fence| {
                grant.space_epoch < fence.effective_epoch
                    || grant.policy_version < fence.policy_version
            })
            || self
                .lease_fences
                .get(&grant.space)
                .is_some_and(|fence| grant.lease_epoch < fence.effective_epoch);
        stale.then_some(ChannelError::StaleFence)
    }

    fn add_connection_indexes(&mut self, record: &ConnectionRecord) {
        self.by_account
            .entry(record.binding.account_id.clone())
            .or_default()
            .insert(record.id);
        self.by_device
            .entry(record.binding.device_id)
            .or_default()
            .insert(record.id);
        self.by_session
            .entry(record.binding.session_id)
            .or_default()
            .insert(record.id);
        self.by_credential
            .entry(record.binding.credential_id.clone())
            .or_default()
            .insert(record.id);
    }

    fn remove_from_index<K: Eq + std::hash::Hash>(
        index: &mut HashMap<K, HashSet<ConnectionId>>,
        key: &K,
        id: ConnectionId,
    ) {
        if let Some(ids) = index.get_mut(key) {
            ids.remove(&id);
            if ids.is_empty() {
                index.remove(key);
            }
        }
    }

    fn remove_connection_indexes(&mut self, record: &ConnectionRecord) {
        Self::remove_from_index(&mut self.by_account, &record.binding.account_id, record.id);
        Self::remove_from_index(&mut self.by_device, &record.binding.device_id, record.id);
        Self::remove_from_index(&mut self.by_session, &record.binding.session_id, record.id);
        Self::remove_from_index(
            &mut self.by_credential,
            &record.binding.credential_id,
            record.id,
        );
        let spaces: Vec<SpaceRef> = record.subscription_by_space.keys().cloned().collect();
        for space in spaces {
            Self::remove_from_index(&mut self.by_space, &space, record.id);
        }
    }

    fn close_connection(
        &mut self,
        id: ConnectionId,
        kind: EventKind,
        reason: ReasonCode,
        effective_epoch: Option<u64>,
        policy_version: Option<u32>,
        now: i64,
    ) -> Option<CloseDirective> {
        let spaces: Vec<SpaceRef> = {
            let record = self.connections.get(&id)?;
            if matches!(record.state, ConnectionState::Closing { .. }) {
                return None;
            }
            record.subscription_by_space.keys().cloned().collect()
        };
        for space in spaces {
            Self::remove_from_index(&mut self.by_space, &space, id);
        }
        let config = self.config;
        let record = self.connections.get_mut(&id)?;
        record.queue.clear();
        record.gap_pending = false;
        record.subscriptions.clear();
        record.subscription_by_space.clear();
        let sequence = assign_sequence(record, true).unwrap_or(u64::MAX);
        let reap_at = now
            .checked_add(config.closing_grace_seconds)
            .unwrap_or(i64::MAX);
        record.state = ConnectionState::Closing {
            reap_at,
            kind,
            reason,
        };
        record.queue.push_back(frame_from_spec(
            sequence,
            FrameSpec {
                kind,
                space: None,
                effective_epoch: effective_epoch.or(Some(record.binding.account_epoch)),
                policy_version: policy_version.or(Some(record.binding.policy_version)),
                lease_expires_at: None,
                reason,
            },
            now,
        ));
        audit_push(
            &mut self.audit,
            config.max_audit_records,
            kind,
            sequence,
            now,
        );
        Some(CloseDirective {
            handle: ConnectionHandle { connection_id: id },
            kind,
            reason,
            reap_at,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn close_subscription(
        &mut self,
        connection_id: ConnectionId,
        subscription_id: SubscriptionId,
        kind: EventKind,
        reason: ReasonCode,
        effective_epoch: Option<u64>,
        policy_version: Option<u32>,
        now: i64,
    ) -> bool {
        let Some(space) = self
            .connections
            .get(&connection_id)
            .and_then(|record| record.subscriptions.get(&subscription_id))
            .map(|subscription| subscription.grant.space.clone())
        else {
            return false;
        };
        let lease_expires_at = self
            .connections
            .get(&connection_id)
            .and_then(|record| record.subscriptions.get(&subscription_id))
            .and_then(|subscription| subscription.grant.lease_expires_at);
        {
            let Some(record) = self.connections.get_mut(&connection_id) else {
                return false;
            };
            record.subscriptions.remove(&subscription_id);
            record.subscription_by_space.remove(&space);
        }
        if !self
            .connections
            .get(&connection_id)
            .is_some_and(|record| record.subscription_by_space.contains_key(&space))
        {
            Self::remove_from_index(&mut self.by_space, &space, connection_id);
        }
        let config = self.config;
        let result = {
            let Some(record) = self.connections.get_mut(&connection_id) else {
                return false;
            };
            enqueue_space_terminal(
                record,
                &config,
                &mut self.audit,
                FrameSpec {
                    kind,
                    space: Some(space),
                    effective_epoch,
                    policy_version,
                    lease_expires_at,
                    reason,
                },
                now,
            )
        };
        if result == EnqueueResult::SequenceExhausted {
            let _ = self.close_connection(
                connection_id,
                EventKind::SessionRevoked,
                ReasonCode::SequenceExhausted,
                effective_epoch,
                policy_version,
                now,
            );
        }
        true
    }

    fn expire_subscriptions(&mut self, connection_id: ConnectionId, now: i64) -> usize {
        let expired: Vec<(SubscriptionId, EventKind, ReasonCode, u64, u32)> = self
            .connections
            .get(&connection_id)
            .map(|record| {
                record
                    .subscriptions
                    .values()
                    .filter_map(|subscription| {
                        let grant = &subscription.grant;
                        if grant.lease_expires_at.is_some_and(|expires| expires <= now) {
                            Some((
                                subscription.id,
                                EventKind::LeaseExpired,
                                ReasonCode::LeaseExpired,
                                grant.lease_epoch,
                                grant.policy_version,
                            ))
                        } else if grant.grant_expires_at <= now {
                            Some((
                                subscription.id,
                                EventKind::SpaceExpired,
                                ReasonCode::GrantExpired,
                                grant.space_epoch,
                                grant.policy_version,
                            ))
                        } else {
                            None
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();
        let mut closed = 0;
        for (subscription_id, kind, reason, epoch, policy) in expired {
            if self.close_subscription(
                connection_id,
                subscription_id,
                kind,
                reason,
                Some(epoch),
                Some(policy),
                now,
            ) {
                closed += 1;
            }
        }
        closed
    }

    /// Đóng terminal mọi subscription của đúng `space` đã hết lease/grant
    /// tại `now`, trước khi publish hint của space đó. Không phụ thuộc
    /// tick/poll dọn lazy: `LeaseRenewed` sau mốc hết hạn không sửa grant
    /// tại chỗ/hồi sinh subscription, hint space khác cũng không giao cho
    /// subscription đã hết hạn. Lease hết hạn thắng grant hết hạn (cùng
    /// thứ tự với `expire_subscriptions`).
    fn expire_space_subscriptions(&mut self, space: &SpaceRef, now: i64) -> usize {
        let mut targets: Vec<(
            u64,
            ConnectionId,
            SubscriptionId,
            EventKind,
            ReasonCode,
            u64,
            u32,
        )> = self
            .by_space
            .get(space)
            .map(|ids| {
                ids.iter()
                    .filter_map(|id| {
                        let record = self.connections.get(id)?;
                        let subscription_id = record.subscription_by_space.get(space).copied()?;
                        let subscription = record.subscriptions.get(&subscription_id)?;
                        let grant = &subscription.grant;
                        let expired =
                            if grant.lease_expires_at.is_some_and(|expires| expires <= now) {
                                Some((
                                    EventKind::LeaseExpired,
                                    ReasonCode::LeaseExpired,
                                    grant.lease_epoch,
                                ))
                            } else if grant.grant_expires_at <= now {
                                Some((
                                    EventKind::SpaceExpired,
                                    ReasonCode::GrantExpired,
                                    grant.space_epoch,
                                ))
                            } else {
                                None
                            }?;
                        Some((
                            record.creation_index,
                            *id,
                            subscription_id,
                            expired.0,
                            expired.1,
                            expired.2,
                            grant.policy_version,
                        ))
                    })
                    .collect()
            })
            .unwrap_or_default();
        targets.sort_by_key(|(creation_index, _, _, _, _, _, _)| *creation_index);
        let mut closed = 0;
        for (_, connection_id, subscription_id, kind, reason, epoch, policy) in targets {
            if self.close_subscription(
                connection_id,
                subscription_id,
                kind,
                reason,
                Some(epoch),
                Some(policy),
                now,
            ) {
                closed += 1;
            }
        }
        closed
    }

    fn connection_time_terminal(
        &self,
        record: &ConnectionRecord,
        now: i64,
    ) -> Option<(EventKind, ReasonCode)> {
        if !matches!(record.state, ConnectionState::Active) {
            return None;
        }
        if now >= record.expires_at || now >= record.binding.session_expires_at {
            Some((EventKind::SessionRevoked, ReasonCode::Expired))
        } else if now
            >= record
                .last_seen_at
                .checked_add(self.config.idle_timeout_seconds)
                .unwrap_or(i64::MAX)
        {
            Some((EventKind::SessionRevoked, ReasonCode::IdleTimeout))
        } else if record.next_sequence == u64::MAX && record.queue.is_empty() {
            Some((EventKind::SessionRevoked, ReasonCode::SequenceExhausted))
        } else {
            None
        }
    }
}

impl<A, R, C> WebSocketChannelService<A, R, C>
where
    A: ChannelAuthority,
    R: RandomSource,
    C: Clock,
{
    fn validate_grant(
        &self,
        binding: &BindingSnapshot,
        space: &SpaceRef,
        grant: &SpaceGrantSnapshot,
        now: i64,
    ) -> Result<(), ChannelError> {
        if grant.space != *space || !grant.matches_binding(binding) {
            return Err(ChannelError::SnapshotMismatch);
        }
        if grant.grant_expires_at <= now
            || grant.lease_expires_at.is_some_and(|expires| expires <= now)
        {
            return Err(ChannelError::SnapshotMismatch);
        }
        if let Some(error) = self.grant_fence_error(binding, grant) {
            return Err(error);
        }
        Ok(())
    }

    fn revalidate_due(&self, record: &ConnectionRecord, now: i64) -> bool {
        matches!(record.state, ConnectionState::Active)
            && now
                >= record
                    .last_revalidated_at
                    .checked_add(self.config.revalidate_interval_seconds)
                    .unwrap_or(i64::MAX)
    }

    /// Revalidate binding rồi từng space. Trả số subscription bị đóng.
    /// State được đặt `Revalidating` trước trait; panic bị bắt chỉ để chuyển
    /// Closing rồi resume, nên không khung chờ nào được giao sau panic.
    fn revalidate_connection(&mut self, id: ConnectionId, now: i64) -> Result<usize, ChannelError> {
        let old_binding = {
            let Some(record) = self.connections.get_mut(&id) else {
                return Err(ChannelError::ChannelUnavailable);
            };
            if !matches!(record.state, ConnectionState::Active) {
                return Err(ChannelError::ConnectionClosing);
            }
            record.state = ConnectionState::Revalidating;
            record.binding.clone()
        };
        let result = catch_unwind(AssertUnwindSafe(|| self.authority.revalidate(&old_binding)));
        let snapshot = match result {
            Ok(Ok(snapshot)) => snapshot,
            Ok(Err(error)) => {
                let reason = match error {
                    AuthorityError::Denied => ReasonCode::RevalidationDenied,
                    AuthorityError::Unavailable => ReasonCode::AuthorityUnavailable,
                };
                let _ = self.close_connection(
                    id,
                    EventKind::SessionRevoked,
                    reason,
                    Some(old_binding.account_epoch),
                    Some(old_binding.policy_version),
                    now,
                );
                return Err(ChannelError::from(error));
            }
            Err(payload) => {
                let _ = self.close_connection(
                    id,
                    EventKind::SessionRevoked,
                    ReasonCode::AuthorityUnavailable,
                    Some(old_binding.account_epoch),
                    Some(old_binding.policy_version),
                    now,
                );
                resume_unwind(payload);
            }
        };
        if !snapshot.same_identity(&old_binding)
            || !snapshot.epochs_not_regressed_from(&old_binding)
            || snapshot.session_expires_at <= now
            || self.binding_fence_error(&snapshot).is_some()
        {
            let _ = self.close_connection(
                id,
                EventKind::SessionRevoked,
                ReasonCode::RevalidationDenied,
                Some(old_binding.account_epoch),
                Some(old_binding.policy_version),
                now,
            );
            return Err(ChannelError::SnapshotMismatch);
        }
        let epoch_changed = snapshot.account_epoch > old_binding.account_epoch;
        let policy_changed = snapshot.policy_version > old_binding.policy_version;
        {
            let Some(record) = self.connections.get_mut(&id) else {
                return Err(ChannelError::ChannelUnavailable);
            };
            record.binding = snapshot.clone();
            record.expires_at = record.expires_at.min(snapshot.session_expires_at);
            record.last_revalidated_at = now;
            record.state = ConnectionState::Active;
        }

        let mut subscription_ids: Vec<SubscriptionId> = self
            .connections
            .get(&id)
            .map(|record| record.subscriptions.keys().copied().collect())
            .unwrap_or_default();
        subscription_ids.sort_by_key(|subscription_id| subscription_id.0);
        let mut closed_subscriptions = 0;
        for subscription_id in subscription_ids {
            let Some((space, old_grant)) = self
                .connections
                .get(&id)
                .and_then(|record| record.subscriptions.get(&subscription_id))
                .map(|subscription| (subscription.grant.space.clone(), subscription.grant.clone()))
            else {
                continue;
            };
            if let Some(record) = self.connections.get_mut(&id)
                && let Some(subscription) = record.subscriptions.get_mut(&subscription_id)
            {
                subscription.state = SubscriptionState::Revalidating;
            }
            let result = catch_unwind(AssertUnwindSafe(|| {
                self.authority.revalidate_space(&snapshot, &space)
            }));
            let grant = match result {
                Ok(Ok(grant)) => grant,
                Ok(Err(error)) => {
                    let reason = match error {
                        AuthorityError::Denied => ReasonCode::RevalidationDenied,
                        AuthorityError::Unavailable => ReasonCode::AuthorityUnavailable,
                    };
                    if self.close_subscription(
                        id,
                        subscription_id,
                        EventKind::SpaceAccessRevoked,
                        reason,
                        Some(old_grant.space_epoch),
                        Some(old_grant.policy_version),
                        now,
                    ) {
                        closed_subscriptions += 1;
                    }
                    continue;
                }
                Err(payload) => {
                    let _ = self.close_connection(
                        id,
                        EventKind::SessionRevoked,
                        ReasonCode::AuthorityUnavailable,
                        Some(snapshot.account_epoch),
                        Some(snapshot.policy_version),
                        now,
                    );
                    resume_unwind(payload);
                }
            };
            if !grant.not_regressed_from(&old_grant)
                || self.validate_grant(&snapshot, &space, &grant, now).is_err()
            {
                if self.close_subscription(
                    id,
                    subscription_id,
                    EventKind::SpaceAccessRevoked,
                    ReasonCode::RevalidationDenied,
                    Some(old_grant.space_epoch),
                    Some(old_grant.policy_version),
                    now,
                ) {
                    closed_subscriptions += 1;
                }
                continue;
            }
            if let Some(record) = self.connections.get_mut(&id)
                && let Some(subscription) = record.subscriptions.get_mut(&subscription_id)
            {
                subscription.grant = grant;
                subscription.state = SubscriptionState::Active;
            }
        }

        if epoch_changed || policy_changed {
            let config = self.config;
            let result = {
                let Some(record) = self.connections.get_mut(&id) else {
                    return Err(ChannelError::ChannelUnavailable);
                };
                enqueue_nonterminal(
                    record,
                    &config,
                    &mut self.audit,
                    FrameSpec {
                        kind: if policy_changed {
                            EventKind::PolicyChanged
                        } else {
                            EventKind::EpochChanged
                        },
                        space: None,
                        effective_epoch: Some(snapshot.account_epoch),
                        policy_version: Some(snapshot.policy_version),
                        lease_expires_at: None,
                        reason: if policy_changed {
                            ReasonCode::PolicyUpdated
                        } else {
                            ReasonCode::EpochUpdated
                        },
                    },
                    now,
                )
            };
            if result == EnqueueResult::SequenceExhausted {
                let _ = self.close_connection(
                    id,
                    EventKind::SessionRevoked,
                    ReasonCode::SequenceExhausted,
                    Some(snapshot.account_epoch),
                    Some(snapshot.policy_version),
                    now,
                );
                return Err(ChannelError::ChannelUnavailable);
            }
        }
        Ok(closed_subscriptions)
    }

    /// Connect bằng tham chiếu handshake phía server. Malformed không gọi
    /// authority; hợp lệ gọi `authenticate` đúng một lần trước rate/cap.
    /// Khung đầu luôn là `ResyncRequired` sequence 1; reconnect không replay.
    ///
    /// # Errors
    ///
    /// Trả [`ChannelError`] phân biệt nội bộ; adapter gộp thành
    /// `channel_unavailable`.
    pub fn connect(
        &mut self,
        credential_ref: &str,
        cursor: Option<ResumeCursor>,
    ) -> Result<ConnectionReceipt, ChannelError> {
        let now = self.now()?;
        let credential = CredentialRef::new(credential_ref).map_err(|_| ChannelError::Malformed)?;
        if self.shutting_down {
            return Err(ChannelError::ShuttingDown);
        }
        // Panic ở authenticate không tạo connection vì chưa mutate store.
        let binding = self.authority.authenticate(&credential)?;
        if binding.session_expires_at <= now {
            return Err(ChannelError::SessionExpired);
        }
        if let Some(error) = self.binding_fence_error(&binding) {
            return Err(error);
        }
        let instance_id = self.ensure_instance_id()?;
        if let Some(cursor) = &cursor {
            let tombstone = self.tombstones.get(&cursor.connection_id);
            let valid = cursor.instance_id == instance_id
                && cursor.expires_at > now
                && cursor.account_id == binding.account_id
                && cursor.device_id == binding.device_id
                && cursor.credential_id == binding.credential_id
                && cursor.account_epoch <= binding.account_epoch
                && cursor.policy_version <= binding.policy_version
                && cursor.last_sequence < u64::MAX
                && tombstone.is_some_and(|record| {
                    !record.cursor_consumed
                        && record.expires_at > now
                        && record.account_id == binding.account_id
                        && record.device_id == binding.device_id
                        && record.credential_id == binding.credential_id
                        && cursor.last_sequence <= record.last_delivered_sequence
                });
            if !valid {
                return Err(ChannelError::CursorInvalid);
            }
        }
        let rate_allowed = {
            if !self.connect_rate.contains_key(&binding.account_id)
                && self.connect_rate.len() >= MAX_TOTAL_CONNECTIONS_HARD_CAP
            {
                return Err(ChannelError::CapacityExceeded);
            }
            let window = self
                .connect_rate
                .entry(binding.account_id.clone())
                .or_insert_with(|| RateWindow::new(now));
            window.allow(
                now,
                self.config.connect_rate_limit,
                self.config.connect_rate_window_seconds,
            )
        };
        if !rate_allowed {
            return Err(ChannelError::RateLimited);
        }
        if self.connections.len() >= self.config.max_total_connections
            || self
                .by_account
                .get(&binding.account_id)
                .is_some_and(|ids| ids.len() >= self.config.max_connections_per_account)
            || self
                .by_device
                .get(&binding.device_id)
                .is_some_and(|ids| ids.len() >= self.config.max_connections_per_device)
            || self
                .by_session
                .get(&binding.session_id)
                .is_some_and(|ids| ids.len() >= self.config.max_connections_per_session)
            || self.tombstone_usage() >= self.config.max_tombstones
        {
            return Err(ChannelError::CapacityExceeded);
        }
        let ttl_expires_at = now
            .checked_add(self.config.connection_ttl_seconds)
            .ok_or(ChannelError::ClockOverflow)?;
        let expires_at = binding.session_expires_at.min(ttl_expires_at);
        if expires_at <= now {
            return Err(ChannelError::SessionExpired);
        }
        let creation_index = self.next_creation_index;
        self.next_creation_index = creation_index
            .checked_add(1)
            .ok_or(ChannelError::CapacityExceeded)?;
        let id = ConnectionId(self.draw_id()?);
        let mut record = ConnectionRecord {
            id,
            creation_index,
            binding: binding.clone(),
            expires_at,
            last_seen_at: now,
            last_ping_at: None,
            last_revalidated_at: now,
            state: ConnectionState::Active,
            next_sequence: 1,
            last_delivered_sequence: 0,
            queue: VecDeque::new(),
            gap_pending: false,
            subscriptions: HashMap::new(),
            subscription_by_space: HashMap::new(),
            subscribe_rate: RateWindow::new(now),
        };
        let config = self.config;
        let _ = enqueue_nonterminal(
            &mut record,
            &config,
            &mut self.audit,
            FrameSpec {
                kind: EventKind::ResyncRequired,
                space: None,
                effective_epoch: Some(binding.account_epoch),
                policy_version: Some(binding.policy_version),
                lease_expires_at: None,
                reason: if cursor.is_some() {
                    ReasonCode::ReconnectGap
                } else {
                    ReasonCode::InitialSync
                },
            },
            now,
        );
        let receipt_cursor = self.cursor_for(&record, now);
        self.add_connection_indexes(&record);
        self.connections.insert(id, record);
        if let Some(cursor) = cursor
            && let Some(tombstone) = self.tombstones.get_mut(&cursor.connection_id)
        {
            tombstone.cursor_consumed = true;
        }
        Ok(ConnectionReceipt {
            handle: ConnectionHandle { connection_id: id },
            expires_at,
            cursor: receipt_cursor,
        })
    }

    /// Xử lý một frame client đóng trên handle phía server. Adapter không
    /// nhận connection ID/tên kênh từ client để gọi hàm này.
    ///
    /// # Errors
    ///
    /// Trả [`ChannelError`] phân biệt nội bộ; adapter gộp thành
    /// `channel_unavailable`.
    pub fn handle_client_frame(
        &mut self,
        handle: &ConnectionHandle,
        frame: ClientFrame,
    ) -> Result<ClientFrameOutcome, ChannelError> {
        let now = self.now()?;
        let id = handle.connection_id;
        let Some(record) = self.connections.get(&id) else {
            return Err(ChannelError::ChannelUnavailable);
        };
        if !matches!(record.state, ConnectionState::Active) {
            return Err(ChannelError::ConnectionClosing);
        }
        if let Some((kind, reason)) = self.connection_time_terminal(record, now) {
            let epoch = record.binding.account_epoch;
            let policy = record.binding.policy_version;
            let _ = self.close_connection(id, kind, reason, Some(epoch), Some(policy), now);
            return Err(ChannelError::ChannelUnavailable);
        }
        match frame {
            ClientFrame::Subscribe { space } => self
                .subscribe(id, space, now)
                .map(ClientFrameOutcome::Subscribed),
            ClientFrame::Unsubscribe { subscription_id } => {
                let removed_space = {
                    let Some(record) = self.connections.get_mut(&id) else {
                        return Err(ChannelError::ChannelUnavailable);
                    };
                    let Some(subscription) = record.subscriptions.remove(&subscription_id) else {
                        return Err(ChannelError::ChannelUnavailable);
                    };
                    let space = subscription.grant.space;
                    record.subscription_by_space.remove(&space);
                    record.last_seen_at = now;
                    space
                };
                Self::remove_from_index(&mut self.by_space, &removed_space, id);
                Ok(ClientFrameOutcome::Unsubscribed)
            }
            ClientFrame::Ping => self.ping(id, now).map(ClientFrameOutcome::Pong),
        }
    }

    fn subscribe(
        &mut self,
        id: ConnectionId,
        space: SpaceRef,
        now: i64,
    ) -> Result<SubscriptionReceipt, ChannelError> {
        // Subscribe khi revalidate đã quá hạn: revalidate binding + từng
        // space hiện tại trước authorize, như ping/poll/tick. Revalidate bị
        // từ chối/không khả dụng đóng connection fail-closed và authorize
        // không được gọi trên binding cũ.
        let overdue = self
            .connections
            .get(&id)
            .is_some_and(|record| self.revalidate_due(record, now));
        if overdue {
            let _ = self.revalidate_connection(id, now)?;
            let _ = self.expire_subscriptions(id, now);
            if !self
                .connections
                .get(&id)
                .is_some_and(|record| matches!(record.state, ConnectionState::Active))
            {
                return Err(ChannelError::ConnectionClosing);
            }
        }
        let (binding, existing_id, old_grant) = {
            let Some(record) = self.connections.get(&id) else {
                return Err(ChannelError::ChannelUnavailable);
            };
            let existing_id = record.subscription_by_space.get(&space).copied();
            let old_grant = existing_id.and_then(|subscription_id| {
                record
                    .subscriptions
                    .get(&subscription_id)
                    .map(|subscription| subscription.grant.clone())
            });
            (record.binding.clone(), existing_id, old_grant)
        };
        if let Some(existing_id) = existing_id
            && let Some(record) = self.connections.get_mut(&id)
            && let Some(subscription) = record.subscriptions.get_mut(&existing_id)
        {
            subscription.state = SubscriptionState::Revalidating;
        }
        let result = catch_unwind(AssertUnwindSafe(|| {
            self.authority.authorize_space(&binding, &space)
        }));
        let grant = match result {
            Ok(Ok(grant)) => grant,
            Ok(Err(error)) => {
                if let (Some(existing_id), Some(old_grant)) = (existing_id, old_grant) {
                    let reason = match error {
                        AuthorityError::Denied => ReasonCode::RevalidationDenied,
                        AuthorityError::Unavailable => ReasonCode::AuthorityUnavailable,
                    };
                    let _ = self.close_subscription(
                        id,
                        existing_id,
                        EventKind::SpaceAccessRevoked,
                        reason,
                        Some(old_grant.space_epoch),
                        Some(old_grant.policy_version),
                        now,
                    );
                }
                return Err(ChannelError::from(error));
            }
            Err(payload) => {
                if let (Some(existing_id), Some(old_grant)) = (existing_id, old_grant) {
                    let _ = self.close_subscription(
                        id,
                        existing_id,
                        EventKind::SpaceAccessRevoked,
                        ReasonCode::AuthorityUnavailable,
                        Some(old_grant.space_epoch),
                        Some(old_grant.policy_version),
                        now,
                    );
                }
                resume_unwind(payload);
            }
        };
        let grant_error = self
            .validate_grant(&binding, &space, &grant, now)
            .err()
            .or_else(|| {
                old_grant
                    .as_ref()
                    .is_some_and(|old| !grant.not_regressed_from(old))
                    .then_some(ChannelError::SnapshotMismatch)
            });
        if let Some(error) = grant_error {
            if let (Some(existing_id), Some(old_grant)) = (existing_id, old_grant) {
                let _ = self.close_subscription(
                    id,
                    existing_id,
                    EventKind::SpaceAccessRevoked,
                    ReasonCode::RevalidationDenied,
                    Some(old_grant.space_epoch),
                    Some(old_grant.policy_version),
                    now,
                );
            }
            return Err(error);
        }
        let rate_allowed = {
            let Some(record) = self.connections.get_mut(&id) else {
                return Err(ChannelError::ChannelUnavailable);
            };
            record.subscribe_rate.allow(
                now,
                self.config.subscribe_rate_limit,
                self.config.subscribe_rate_window_seconds,
            )
        };
        if !rate_allowed {
            // Rate limit không áp grant tươi vừa authorize, nhưng cũng không
            // giữ grant cũ đã hết hạn sống tiếp: grant/lease cũ quá hạn thì
            // đóng subscription terminal như expire, grant cũ còn hạn mới
            // được khôi phục Active.
            if let (Some(existing_id), Some(old_grant)) = (existing_id, old_grant) {
                let expired = if old_grant
                    .lease_expires_at
                    .is_some_and(|expires| expires <= now)
                {
                    Some((
                        EventKind::LeaseExpired,
                        ReasonCode::LeaseExpired,
                        old_grant.lease_epoch,
                    ))
                } else if old_grant.grant_expires_at <= now {
                    Some((
                        EventKind::SpaceExpired,
                        ReasonCode::GrantExpired,
                        old_grant.space_epoch,
                    ))
                } else {
                    None
                };
                if let Some((kind, reason, epoch)) = expired {
                    let _ = self.close_subscription(
                        id,
                        existing_id,
                        kind,
                        reason,
                        Some(epoch),
                        Some(old_grant.policy_version),
                        now,
                    );
                } else if let Some(record) = self.connections.get_mut(&id)
                    && let Some(subscription) = record.subscriptions.get_mut(&existing_id)
                {
                    subscription.state = SubscriptionState::Active;
                }
            }
            return Err(ChannelError::RateLimited);
        }
        if let Some(existing_id) = existing_id {
            let receipt = SubscriptionReceipt {
                subscription_id: existing_id,
                space: space.clone(),
                grant_expires_at: grant.grant_expires_at,
                lease_expires_at: grant.lease_expires_at,
            };
            let Some(record) = self.connections.get_mut(&id) else {
                return Err(ChannelError::ChannelUnavailable);
            };
            let Some(subscription) = record.subscriptions.get_mut(&existing_id) else {
                return Err(ChannelError::ChannelUnavailable);
            };
            subscription.grant = grant;
            subscription.state = SubscriptionState::Active;
            record.last_seen_at = now;
            return Ok(receipt);
        }
        if self.connections.get(&id).is_some_and(|record| {
            record.subscriptions.len() >= self.config.max_subscriptions_per_connection
        }) {
            return Err(ChannelError::CapacityExceeded);
        }
        let subscription_id = SubscriptionId(self.draw_id()?);
        let receipt = SubscriptionReceipt {
            subscription_id,
            space: space.clone(),
            grant_expires_at: grant.grant_expires_at,
            lease_expires_at: grant.lease_expires_at,
        };
        {
            let Some(record) = self.connections.get_mut(&id) else {
                return Err(ChannelError::ChannelUnavailable);
            };
            record.subscriptions.insert(
                subscription_id,
                SubscriptionRecord {
                    id: subscription_id,
                    grant,
                    state: SubscriptionState::Active,
                },
            );
            record
                .subscription_by_space
                .insert(space.clone(), subscription_id);
            record.last_seen_at = now;
        }
        self.by_space.entry(space).or_default().insert(id);
        Ok(receipt)
    }

    fn ping(&mut self, id: ConnectionId, now: i64) -> Result<PingOutcome, ChannelError> {
        let (too_soon, due) = {
            let Some(record) = self.connections.get(&id) else {
                return Err(ChannelError::ChannelUnavailable);
            };
            (
                record.last_ping_at.is_some_and(|last| {
                    now < last
                        .checked_add(self.config.min_ping_interval_seconds)
                        .unwrap_or(i64::MAX)
                }),
                self.revalidate_due(record, now),
            )
        };
        // Ping too-soon bị rate-limit trước mọi revalidate: ping spam không
        // được kích hoạt authority revalidate lệch rate limit.
        if too_soon {
            return Err(ChannelError::RateLimited);
        }
        let mut revalidated = false;
        if due {
            let _ = self.revalidate_connection(id, now)?;
            revalidated = true;
            let _ = self.expire_subscriptions(id, now);
        }
        let Some(record) = self.connections.get_mut(&id) else {
            return Err(ChannelError::ChannelUnavailable);
        };
        if !matches!(record.state, ConnectionState::Active) {
            return Err(ChannelError::ConnectionClosing);
        }
        record.last_seen_at = now;
        record.last_ping_at = Some(now);
        Ok(PingOutcome {
            server_time: now,
            connection_expires_at: record.expires_at,
            revalidated,
        })
    }

    /// Lấy destructive một batch khung theo sequence. Nếu revalidate đến hạn,
    /// revalidate chạy trước khi giao khung; bị từ chối/không khả dụng thì
    /// chỉ terminal được giao.
    ///
    /// # Errors
    ///
    /// Trả [`ChannelError`] khi handle không còn tồn tại hoặc revalidate
    /// đóng connection trước khi terminal được poll ở lần gọi sau.
    pub fn poll(&mut self, handle: &ConnectionHandle) -> Result<PollOutcome, ChannelError> {
        let now = self.now()?;
        let id = handle.connection_id;
        let Some(record) = self.connections.get(&id) else {
            return Err(ChannelError::ChannelUnavailable);
        };
        if matches!(record.state, ConnectionState::Active) {
            if let Some((kind, reason)) = self.connection_time_terminal(record, now) {
                let epoch = record.binding.account_epoch;
                let policy = record.binding.policy_version;
                let _ = self.close_connection(id, kind, reason, Some(epoch), Some(policy), now);
            } else if self.revalidate_due(record, now) {
                // Nếu revalidate đóng connection, vẫn giao terminal ngay
                // trong poll này; lỗi authority đã phản ánh bằng terminal.
                let _ = self.revalidate_connection(id, now);
                if self
                    .connections
                    .get(&id)
                    .is_some_and(|record| matches!(record.state, ConnectionState::Active))
                {
                    let _ = self.expire_subscriptions(id, now);
                }
            } else {
                let _ = self.expire_subscriptions(id, now);
            }
        }
        let config = self.config;
        let Some(record) = self.connections.get_mut(&id) else {
            return Err(ChannelError::ChannelUnavailable);
        };
        if matches!(record.state, ConnectionState::Revalidating) {
            return Err(ChannelError::ConnectionClosing);
        }
        let mut frames = Vec::new();
        while frames.len() < config.max_poll_batch {
            let Some(frame) = record.queue.pop_front() else {
                break;
            };
            record.last_delivered_sequence = frame.sequence;
            frames.push(frame);
        }
        if record.gap_pending && matches!(record.state, ConnectionState::Active) {
            let spec = FrameSpec {
                kind: EventKind::ResyncRequired,
                space: None,
                effective_epoch: Some(record.binding.account_epoch),
                policy_version: Some(record.binding.policy_version),
                lease_expires_at: None,
                reason: ReasonCode::Backpressure,
            };
            if frames.len() < config.max_poll_batch && record.queue.is_empty() {
                if let Some(sequence) = assign_sequence(record, false) {
                    record.gap_pending = false;
                    record.last_delivered_sequence = sequence;
                    frames.push(frame_from_spec(sequence, spec, now));
                    audit_push(
                        &mut self.audit,
                        config.max_audit_records,
                        EventKind::ResyncRequired,
                        sequence,
                        now,
                    );
                }
            } else if record.queue.len() < config.max_queue_frames_per_connection {
                // Gap frame nhận sequence sau mọi khung đang chờ.
                record.gap_pending = false;
                let result = enqueue_nonterminal(record, &config, &mut self.audit, spec, now);
                if result == EnqueueResult::Gap {
                    record.gap_pending = true;
                }
            }
        }
        let close_directive = match record.state {
            ConnectionState::Closing {
                reap_at,
                kind,
                reason,
            } => Some(CloseDirective {
                handle: ConnectionHandle { connection_id: id },
                kind,
                reason,
                reap_at,
            }),
            _ => None,
        };
        let has_more = !record.queue.is_empty() || record.gap_pending;
        let cursor = ResumeCursor {
            instance_id: self.instance_id.unwrap_or([0; ID_BYTES]),
            connection_id: record.id,
            account_id: record.binding.account_id.clone(),
            device_id: record.binding.device_id,
            session_id: record.binding.session_id,
            credential_id: record.binding.credential_id.clone(),
            account_epoch: record.binding.account_epoch,
            policy_version: record.binding.policy_version,
            last_sequence: record.last_delivered_sequence,
            expires_at: now
                .checked_add(config.connection_ttl_seconds)
                .unwrap_or(i64::MAX),
        };
        Ok(PollOutcome {
            frames,
            close_directive,
            cursor,
            has_more,
        })
    }

    /// Adapter báo socket đã đóng. Connection bị gỡ ngay và tombstone giữ
    /// cursor/fence trong TTL; reconnect phải auth/subscribe lại.
    ///
    /// # Errors
    ///
    /// Trả [`ChannelError::ChannelUnavailable`] khi handle không tồn tại.
    pub fn disconnect(
        &mut self,
        handle: &ConnectionHandle,
    ) -> Result<DisconnectOutcome, ChannelError> {
        let now = self.now()?;
        let id = handle.connection_id;
        let Some(record) = self.connections.remove(&id) else {
            return Err(ChannelError::ChannelUnavailable);
        };
        self.remove_connection_indexes(&record);
        let cursor = self.cursor_for(&record, now);
        self.insert_tombstone(&record, now);
        Ok(DisconnectOutcome { cursor })
    }

    fn insert_tombstone(&mut self, record: &ConnectionRecord, now: i64) {
        // Tombstone là ưu tiên thấp nhất và disconnect phía client không
        // evict dedupe/fence: đầy thì bỏ tombstone, cursor reconnect thành
        // generic invalid (fail-closed), client connect tươi + resync.
        if !self.tombstones.contains_key(&record.id)
            && self.tombstone_usage() >= self.config.max_tombstones
        {
            return;
        }
        self.tombstones.insert(
            record.id,
            Tombstone {
                account_id: record.binding.account_id.clone(),
                device_id: record.binding.device_id,
                credential_id: record.binding.credential_id.clone(),
                account_epoch: record.binding.account_epoch,
                policy_version: record.binding.policy_version,
                last_delivered_sequence: record.last_delivered_sequence,
                expires_at: now
                    .checked_add(self.config.connection_ttl_seconds)
                    .unwrap_or(i64::MAX),
                cursor_consumed: false,
            },
        );
    }

    /// Tick bảo trì: cleanup trần, expiry/idle, revalidate đến hạn, đóng
    /// grant/lease hết hạn và reap Closing quá grace.
    ///
    /// # Errors
    ///
    /// Trả [`ChannelError`] khi đồng hồ âm. Authority panic khi revalidate
    /// chuyển connection đó sang Closing rồi panic tiếp tục lan ra.
    pub fn tick(&mut self) -> Result<TickOutcome, ChannelError> {
        let now = self.now()?;
        let mut cleaned = self.purge_expired_priority_records(now);
        let rate_before = self.connect_rate.len();
        let window = self.config.connect_rate_window_seconds;
        self.connect_rate
            .retain(|_, rate| !rate.expired(now, window));
        cleaned += rate_before.saturating_sub(self.connect_rate.len());
        while self.audit.len() > self.config.max_audit_records {
            let _ = self.audit.pop_front();
            cleaned += 1;
        }

        let mut ids: Vec<(u64, ConnectionId)> = self
            .connections
            .values()
            .map(|record| (record.creation_index, record.id))
            .collect();
        ids.sort_by_key(|(creation_index, _)| *creation_index);
        let mut outcome = TickOutcome {
            revalidated_connections: 0,
            closed_connections: 0,
            closed_subscriptions: 0,
            reaped_connections: 0,
            cleaned_records: cleaned,
            close_directives: Vec::new(),
        };
        for (_, id) in ids {
            let Some(record) = self.connections.get(&id) else {
                continue;
            };
            match record.state {
                ConnectionState::Closing { reap_at, .. } if now >= reap_at => {
                    if let Some(record) = self.connections.remove(&id) {
                        self.remove_connection_indexes(&record);
                        self.insert_tombstone(&record, now);
                        outcome.reaped_connections += 1;
                    }
                }
                ConnectionState::Closing { .. } => {}
                ConnectionState::Revalidating => {
                    // Chỉ tới được nếu panic ngoài đường đã bắt; fail-closed.
                    let epoch = record.binding.account_epoch;
                    let policy = record.binding.policy_version;
                    if let Some(directive) = self.close_connection(
                        id,
                        EventKind::SessionRevoked,
                        ReasonCode::AuthorityUnavailable,
                        Some(epoch),
                        Some(policy),
                        now,
                    ) {
                        outcome.closed_connections += 1;
                        outcome.close_directives.push(directive);
                    }
                }
                ConnectionState::Active => {
                    if let Some((kind, reason)) = self.connection_time_terminal(record, now) {
                        let epoch = record.binding.account_epoch;
                        let policy = record.binding.policy_version;
                        if let Some(directive) =
                            self.close_connection(id, kind, reason, Some(epoch), Some(policy), now)
                        {
                            outcome.closed_connections += 1;
                            outcome.close_directives.push(directive);
                        }
                        continue;
                    }
                    if self.revalidate_due(record, now) {
                        match self.revalidate_connection(id, now) {
                            Ok(closed_subscriptions) => {
                                outcome.revalidated_connections += 1;
                                outcome.closed_subscriptions += closed_subscriptions;
                            }
                            Err(_) => {
                                if let Some(record) = self.connections.get(&id)
                                    && let ConnectionState::Closing {
                                        reap_at,
                                        kind,
                                        reason,
                                    } = record.state
                                {
                                    outcome.closed_connections += 1;
                                    outcome.close_directives.push(CloseDirective {
                                        handle: ConnectionHandle { connection_id: id },
                                        kind,
                                        reason,
                                        reap_at,
                                    });
                                }
                                continue;
                            }
                        }
                    }
                    if self
                        .connections
                        .get(&id)
                        .is_some_and(|record| matches!(record.state, ConnectionState::Active))
                    {
                        outcome.closed_subscriptions += self.expire_subscriptions(id, now);
                    }
                }
            }
        }
        Ok(outcome)
    }
}

impl<A, R, C> WebSocketChannelService<A, R, C>
where
    A: ChannelAuthority,
    R: RandomSource,
    C: Clock,
{
    fn fence_expiry(&self, now: i64) -> i64 {
        now.checked_add(self.config.connection_ttl_seconds)
            .unwrap_or(i64::MAX)
    }

    /// Dọn fence/dedupe/tombstone đã hết hạn tại `now`; trả số đã dọn.
    fn purge_expired_priority_records(&mut self, now: i64) -> usize {
        let before = self.tombstone_usage();
        self.tombstones.retain(|_, record| record.expires_at > now);
        self.account_fences
            .retain(|_, fence| fence.expires_at > now);
        self.device_fences.retain(|_, fence| fence.expires_at > now);
        self.session_fences
            .retain(|_, fence| fence.expires_at > now);
        self.credential_fences
            .retain(|_, fence| fence.expires_at > now);
        self.space_fences.retain(|_, fence| fence.expires_at > now);
        self.lease_fences.retain(|_, fence| fence.expires_at > now);
        self.co_online_fences
            .retain(|_, fence| fence.expires_at > now);
        self.event_dedupe
            .retain(|_, record| record.expires_at > now);
        before.saturating_sub(self.tombstone_usage())
    }

    fn evict_oldest_dedupe(&mut self) -> bool {
        let Some(oldest) = self
            .event_dedupe
            .iter()
            .min_by_key(|(_, record)| record.inserted_seq)
            .map(|(fingerprint, _)| fingerprint.clone())
        else {
            return false;
        };
        self.event_dedupe.remove(&oldest);
        true
    }

    fn evict_oldest_tombstone(&mut self) -> bool {
        let Some(oldest) = self
            .tombstones
            .iter()
            .min_by_key(|(id, record)| (record.expires_at, id.0))
            .map(|(id, _)| *id)
        else {
            return false;
        };
        self.tombstones.remove(&oldest);
        true
    }

    /// Lấy chỗ cho `new_slots` bản ghi ưu tiên phía server (fence/dedupe):
    /// dọn hết hạn trước, rồi evict dedupe cũ nhất, rồi tombstone cũ nhất.
    /// Không bao giờ evict fence còn hạn; đầy toàn fence thì trả `false`
    /// và caller phải báo trạng thái không-ghi-được phân biệt, không báo
    /// `Recorded`/`Published` như đã ghi.
    fn make_room_for_priority(&mut self, new_slots: usize, now: i64) -> bool {
        if new_slots == 0 {
            return true;
        }
        let _ = self.purge_expired_priority_records(now);
        // Kiểm đủ chỗ trước khi evict: không evict một phần rồi mới fail
        // (mất dedupe/tombstone oan khi fence + dedupe cần hai slot).
        let needed_evictions =
            (self.tombstone_usage() + new_slots).saturating_sub(self.config.max_tombstones);
        if needed_evictions > self.event_dedupe.len() + self.tombstones.len() {
            return false;
        }
        for _ in 0..needed_evictions {
            let evicted = self.evict_oldest_dedupe() || self.evict_oldest_tombstone();
            debug_assert!(evicted);
        }
        true
    }

    /// Ghi fence theo componentwise-max của epoch và policy: một thành phần
    /// tiến triển còn thành phần kia lùi thì fence hợp nhất giữ max của cả
    /// hai, không thành phần nào bị hạ. Không thành phần nào tiến triển
    /// thì `StaleRejected` (hoặc `AlreadyRecorded` khi đúng cùng fence +
    /// kind). `extra_new_slots` giữ chỗ kèm cho dedupe của publish để
    /// fence + dedupe ghi nguyên tử theo trần: không đủ chỗ (đầy toàn
    /// fence) thì `FenceNotRecorded` và không ghi gì.
    fn record_fence(
        &mut self,
        key: FenceKey,
        effective_epoch: u64,
        policy_version: u32,
        kind: EventKind,
        now: i64,
        extra_new_slots: usize,
    ) -> FenceOutcome {
        let existing = match &key {
            FenceKey::Account(account_id) => self.account_fences.get(account_id).copied(),
            FenceKey::Device(device_id) => self.device_fences.get(device_id).copied(),
            FenceKey::Session(session_id) => self.session_fences.get(session_id).copied(),
            FenceKey::Credential(credential_id) => {
                self.credential_fences.get(credential_id).copied()
            }
            FenceKey::Space(space) => self.space_fences.get(space).copied(),
            FenceKey::Lease(space) => self.lease_fences.get(space).copied(),
        };
        let (merged_epoch, merged_policy) =
            existing.map_or((effective_epoch, policy_version), |fence| {
                (
                    effective_epoch.max(fence.effective_epoch),
                    policy_version.max(fence.policy_version),
                )
            });
        if let Some(fence) = existing
            && merged_epoch == fence.effective_epoch
            && merged_policy == fence.policy_version
        {
            // Không thành phần nào tiến triển. Chỉ đúng bằng cả epoch lẫn
            // policy mới là cùng fence; lùi một thành phần là stale, kể cả
            // khi kind trùng.
            if effective_epoch != fence.effective_epoch || policy_version != fence.policy_version {
                return FenceOutcome {
                    status: RevocationStatus::StaleRejected,
                    effective_epoch: merged_epoch,
                    policy_version: merged_policy,
                };
            }
            if kind == fence.kind {
                return FenceOutcome {
                    status: RevocationStatus::AlreadyRecorded,
                    effective_epoch: merged_epoch,
                    policy_version: merged_policy,
                };
            }
            // Cùng epoch/policy nhưng kind terminal khác: chỉ cập nhật kind
            // tại chỗ (không tốn slot fence), vẫn phải giữ chỗ dedupe kèm.
            if !self.make_room_for_priority(extra_new_slots, now) {
                return FenceOutcome {
                    status: RevocationStatus::FenceNotRecorded,
                    effective_epoch: merged_epoch,
                    policy_version: merged_policy,
                };
            }
        } else {
            let new_slots = usize::from(existing.is_none()) + extra_new_slots;
            if !self.make_room_for_priority(new_slots, now) {
                return FenceOutcome {
                    status: RevocationStatus::FenceNotRecorded,
                    effective_epoch: merged_epoch,
                    policy_version: merged_policy,
                };
            }
        }
        let expires_at = existing.map_or_else(
            || self.fence_expiry(now),
            |fence| fence.expires_at.max(self.fence_expiry(now)),
        );
        let record = FenceRecord {
            effective_epoch: merged_epoch,
            policy_version: merged_policy,
            kind,
            expires_at,
        };
        match key {
            FenceKey::Account(account_id) => {
                self.account_fences.insert(account_id, record);
            }
            FenceKey::Device(device_id) => {
                self.device_fences.insert(device_id, record);
            }
            FenceKey::Session(session_id) => {
                self.session_fences.insert(session_id, record);
            }
            FenceKey::Credential(credential_id) => {
                self.credential_fences.insert(credential_id, record);
            }
            FenceKey::Space(space) => {
                self.space_fences.insert(space, record);
            }
            FenceKey::Lease(space) => {
                self.lease_fences.insert(space, record);
            }
        }
        FenceOutcome {
            status: RevocationStatus::Recorded,
            effective_epoch: merged_epoch,
            policy_version: merged_policy,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn revoke_connection_targets(
        &mut self,
        mut ids: Vec<ConnectionId>,
        kind: EventKind,
        reason: ReasonCode,
        effective_epoch: u64,
        policy_version: Option<u32>,
        now: i64,
        status: RevocationStatus,
    ) -> RevocationOutcome {
        if matches!(
            status,
            RevocationStatus::AlreadyRecorded | RevocationStatus::StaleRejected
        ) {
            return RevocationOutcome {
                status,
                affected_connections: 0,
                affected_subscriptions: 0,
                close_directives: Vec::new(),
            };
        }
        // Recorded hoặc FenceNotRecorded: đích đang sống vẫn đóng; khác
        // biệt chỉ ở fence offline đã ghi hay chưa (status báo rõ).
        ids.sort_by_key(|id| {
            self.connections
                .get(id)
                .map_or(u64::MAX, |record| record.creation_index)
        });
        ids.dedup();
        // Danh sách đích và fence/trạng thái không-ghi đã chốt trước mọi
        // thông báo; close từng
        // connection chuyển Closing + chiếm hàng đợi bằng đúng một terminal.
        let affected_subscriptions = ids
            .iter()
            .filter_map(|id| self.connections.get(id))
            .filter(|record| !matches!(record.state, ConnectionState::Closing { .. }))
            .map(|record| record.subscriptions.len())
            .sum();
        let mut directives = Vec::new();
        for id in ids {
            if let Some(directive) =
                self.close_connection(id, kind, reason, Some(effective_epoch), policy_version, now)
            {
                directives.push(directive);
            }
        }
        RevocationOutcome {
            status,
            affected_connections: directives.len(),
            affected_subscriptions,
            close_directives: directives,
        }
    }

    /// Thu hồi đúng một device session. Lặp cùng epoch là
    /// `AlreadyRecorded`, không terminal/sequence thứ hai.
    ///
    /// # Errors
    ///
    /// Trả [`ChannelError`] khi đồng hồ âm.
    pub fn revoke_session(
        &mut self,
        session_id: DeviceSessionId,
        effective_epoch: u64,
    ) -> Result<RevocationOutcome, ChannelError> {
        let now = self.now()?;
        let outcome = self.record_fence(
            FenceKey::Session(session_id),
            effective_epoch,
            0,
            EventKind::SessionRevoked,
            now,
            0,
        );
        let ids = self
            .by_session
            .get(&session_id)
            .map(|ids| {
                ids.iter()
                    .copied()
                    .filter(|id| {
                        self.connections.get(id).is_some_and(|record| {
                            record.binding.session_epoch < outcome.effective_epoch
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        Ok(self.revoke_connection_targets(
            ids,
            EventKind::SessionRevoked,
            ReasonCode::Revoked,
            outcome.effective_epoch,
            None,
            now,
            outcome.status,
        ))
    }

    /// Đánh dấu session bị thay thế; đóng connection của đúng session đó.
    ///
    /// # Errors
    ///
    /// Trả [`ChannelError`] khi đồng hồ âm.
    pub fn supersede_session(
        &mut self,
        session_id: DeviceSessionId,
        effective_epoch: u64,
    ) -> Result<RevocationOutcome, ChannelError> {
        let now = self.now()?;
        let outcome = self.record_fence(
            FenceKey::Session(session_id),
            effective_epoch,
            0,
            EventKind::SessionSuperseded,
            now,
            0,
        );
        let ids = self
            .by_session
            .get(&session_id)
            .map(|ids| {
                ids.iter()
                    .copied()
                    .filter(|id| {
                        self.connections.get(id).is_some_and(|record| {
                            record.binding.session_epoch < outcome.effective_epoch
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        Ok(self.revoke_connection_targets(
            ids,
            EventKind::SessionSuperseded,
            ReasonCode::Superseded,
            outcome.effective_epoch,
            None,
            now,
            outcome.status,
        ))
    }

    /// Thu hồi đúng một device.
    ///
    /// # Errors
    ///
    /// Trả [`ChannelError`] khi đồng hồ âm.
    pub fn revoke_device(
        &mut self,
        device_id: DeviceId,
        effective_epoch: u64,
    ) -> Result<RevocationOutcome, ChannelError> {
        let now = self.now()?;
        let outcome = self.record_fence(
            FenceKey::Device(device_id),
            effective_epoch,
            0,
            EventKind::DeviceRevoked,
            now,
            0,
        );
        let ids = self
            .by_device
            .get(&device_id)
            .map(|ids| {
                ids.iter()
                    .copied()
                    .filter(|id| {
                        self.connections.get(id).is_some_and(|record| {
                            record.binding.device_epoch < outcome.effective_epoch
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        Ok(self.revoke_connection_targets(
            ids,
            EventKind::DeviceRevoked,
            ReasonCode::Revoked,
            outcome.effective_epoch,
            None,
            now,
            outcome.status,
        ))
    }

    /// Thu hồi đúng một account tại epoch/policy hiệu lực **sau xoay**:
    /// binding bằng fence được nhận là tươi, chỉ binding nhỏ hơn fence ở
    /// epoch hoặc policy mới bị đóng/từ chối (xem [`RevocationStatus`]).
    ///
    /// # Errors
    ///
    /// Trả [`ChannelError`] khi đồng hồ âm hoặc policy bằng 0.
    pub fn revoke_account(
        &mut self,
        account_id: &AccountId,
        effective_epoch: u64,
        policy_version: u32,
    ) -> Result<RevocationOutcome, ChannelError> {
        let now = self.now()?;
        if policy_version == 0 {
            return Err(ChannelError::Malformed);
        }
        let outcome = self.record_fence(
            FenceKey::Account(account_id.clone()),
            effective_epoch,
            policy_version,
            EventKind::AccountRevoked,
            now,
            0,
        );
        let ids = self
            .by_account
            .get(account_id)
            .map(|ids| {
                ids.iter()
                    .copied()
                    .filter(|id| {
                        self.connections.get(id).is_some_and(|record| {
                            record.binding.account_epoch < outcome.effective_epoch
                                || record.binding.policy_version < outcome.policy_version
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        Ok(self.revoke_connection_targets(
            ids,
            EventKind::AccountRevoked,
            ReasonCode::Revoked,
            outcome.effective_epoch,
            Some(outcome.policy_version),
            now,
            outcome.status,
        ))
    }

    /// Thu hồi đúng một credential.
    ///
    /// # Errors
    ///
    /// Trả [`ChannelError`] khi đồng hồ âm.
    pub fn revoke_credential(
        &mut self,
        credential_id: &CredentialId,
        effective_epoch: u64,
    ) -> Result<RevocationOutcome, ChannelError> {
        let now = self.now()?;
        let outcome = self.record_fence(
            FenceKey::Credential(credential_id.clone()),
            effective_epoch,
            0,
            EventKind::CredentialRevoked,
            now,
            0,
        );
        let ids = self
            .by_credential
            .get(credential_id)
            .map(|ids| {
                ids.iter()
                    .copied()
                    .filter(|id| {
                        self.connections.get(id).is_some_and(|record| {
                            record.binding.credential_epoch < outcome.effective_epoch
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        Ok(self.revoke_connection_targets(
            ids,
            EventKind::CredentialRevoked,
            ReasonCode::Revoked,
            outcome.effective_epoch,
            None,
            now,
            outcome.status,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn close_space_targets(
        &mut self,
        space: &SpaceRef,
        kind: EventKind,
        reason: ReasonCode,
        effective_epoch: u64,
        policy_version: Option<u32>,
        lease_only: bool,
        now: i64,
        status: RevocationStatus,
    ) -> RevocationOutcome {
        if matches!(
            status,
            RevocationStatus::AlreadyRecorded | RevocationStatus::StaleRejected
        ) {
            return RevocationOutcome {
                status,
                affected_connections: 0,
                affected_subscriptions: 0,
                close_directives: Vec::new(),
            };
        }
        let mut targets: Vec<(u64, ConnectionId, SubscriptionId)> = self
            .by_space
            .get(space)
            .map(|ids| {
                ids.iter()
                    .filter_map(|id| {
                        let record = self.connections.get(id)?;
                        if !matches!(record.state, ConnectionState::Active) {
                            return None;
                        }
                        let subscription_id = record.subscription_by_space.get(space).copied()?;
                        let subscription = record.subscriptions.get(&subscription_id)?;
                        let stale = if lease_only {
                            subscription.grant.lease_epoch < effective_epoch
                        } else {
                            subscription.grant.space_epoch < effective_epoch
                                || policy_version.is_some_and(|policy| {
                                    subscription.grant.policy_version < policy
                                })
                        };
                        stale.then_some((record.creation_index, *id, subscription_id))
                    })
                    .collect()
            })
            .unwrap_or_default();
        targets.sort_by_key(|(creation_index, _, _)| *creation_index);
        // Fence (hoặc FenceNotRecorded) và danh sách đích đã chốt trước
        // thông báo; đích sống vẫn đóng. Chỉ đóng
        // subscription; connection và space khác vẫn sống.
        let mut affected_subscriptions = 0;
        let mut affected_connections = HashSet::new();
        for (_, connection_id, subscription_id) in targets {
            if self.close_subscription(
                connection_id,
                subscription_id,
                kind,
                reason,
                Some(effective_epoch),
                policy_version,
                now,
            ) {
                affected_subscriptions += 1;
                affected_connections.insert(connection_id);
            }
        }
        RevocationOutcome {
            status,
            affected_connections: affected_connections.len(),
            affected_subscriptions,
            close_directives: Vec::new(),
        }
    }

    fn space_terminal(
        &mut self,
        space: &SpaceRef,
        effective_epoch: u64,
        policy_version: u32,
        kind: EventKind,
        reason: ReasonCode,
    ) -> Result<RevocationOutcome, ChannelError> {
        let now = self.now()?;
        if policy_version == 0 {
            return Err(ChannelError::Malformed);
        }
        let outcome = self.record_fence(
            FenceKey::Space(space.clone()),
            effective_epoch,
            policy_version,
            kind,
            now,
            0,
        );
        Ok(self.close_space_targets(
            space,
            kind,
            reason,
            outcome.effective_epoch,
            Some(outcome.policy_version),
            false,
            now,
            outcome.status,
        ))
    }

    /// Thu hồi quyền một space tại epoch/policy **sau xoay**; chỉ đóng
    /// subscription của space đó, grant bằng fence được nhận là tươi.
    ///
    /// # Errors
    ///
    /// Trả [`ChannelError`] khi đồng hồ âm hoặc policy bằng 0.
    pub fn revoke_space(
        &mut self,
        space: &SpaceRef,
        effective_epoch: u64,
        policy_version: u32,
    ) -> Result<RevocationOutcome, ChannelError> {
        self.space_terminal(
            space,
            effective_epoch,
            policy_version,
            EventKind::SpaceAccessRevoked,
            ReasonCode::Revoked,
        )
    }

    /// Space hết hạn; chỉ đóng subscription của space đó.
    ///
    /// # Errors
    ///
    /// Trả [`ChannelError`] khi đồng hồ âm hoặc policy bằng 0.
    pub fn expire_space(
        &mut self,
        space: &SpaceRef,
        effective_epoch: u64,
        policy_version: u32,
    ) -> Result<RevocationOutcome, ChannelError> {
        self.space_terminal(
            space,
            effective_epoch,
            policy_version,
            EventKind::SpaceExpired,
            ReasonCode::Expired,
        )
    }

    /// Space bị khoá; chỉ đóng subscription của space đó.
    ///
    /// # Errors
    ///
    /// Trả [`ChannelError`] khi đồng hồ âm hoặc policy bằng 0.
    pub fn lock_space(
        &mut self,
        space: &SpaceRef,
        effective_epoch: u64,
        policy_version: u32,
    ) -> Result<RevocationOutcome, ChannelError> {
        self.space_terminal(
            space,
            effective_epoch,
            policy_version,
            EventKind::SpaceLocked,
            ReasonCode::Locked,
        )
    }

    /// Space bị xoá; chỉ đóng subscription của space đó.
    ///
    /// # Errors
    ///
    /// Trả [`ChannelError`] khi đồng hồ âm hoặc policy bằng 0.
    pub fn delete_space(
        &mut self,
        space: &SpaceRef,
        effective_epoch: u64,
        policy_version: u32,
    ) -> Result<RevocationOutcome, ChannelError> {
        self.space_terminal(
            space,
            effective_epoch,
            policy_version,
            EventKind::SpaceDeleted,
            ReasonCode::Deleted,
        )
    }

    /// Lease space hết hạn tại epoch hiệu lực; chỉ đóng subscription lease cũ.
    ///
    /// # Errors
    ///
    /// Trả [`ChannelError`] khi đồng hồ âm.
    pub fn expire_lease(
        &mut self,
        space: &SpaceRef,
        effective_lease_epoch: u64,
    ) -> Result<RevocationOutcome, ChannelError> {
        let now = self.now()?;
        let outcome = self.record_fence(
            FenceKey::Lease(space.clone()),
            effective_lease_epoch,
            0,
            EventKind::LeaseExpired,
            now,
            0,
        );
        Ok(self.close_space_targets(
            space,
            EventKind::LeaseExpired,
            ReasonCode::LeaseExpired,
            outcome.effective_epoch,
            None,
            true,
            now,
            outcome.status,
        ))
    }

    /// Shutdown server: mọi connection active/revalidating chuyển Closing
    /// với đúng một terminal; connect mới bị từ chối.
    ///
    /// # Errors
    ///
    /// Trả [`ChannelError`] khi đồng hồ âm.
    pub fn shutdown(&mut self) -> Result<RevocationOutcome, ChannelError> {
        let now = self.now()?;
        if self.shutting_down {
            return Ok(RevocationOutcome {
                status: RevocationStatus::AlreadyRecorded,
                affected_connections: 0,
                affected_subscriptions: 0,
                close_directives: Vec::new(),
            });
        }
        self.shutting_down = true;
        let ids: Vec<ConnectionId> = self.connections.keys().copied().collect();
        Ok(self.revoke_connection_targets(
            ids,
            EventKind::ServerShutdown,
            ReasonCode::Shutdown,
            0,
            None,
            now,
            RevocationStatus::Recorded,
        ))
    }

    /// Server yêu cầu đúng một connection resync. Đây là API phía server qua
    /// handle, không phải frame client.
    ///
    /// # Errors
    ///
    /// Trả [`ChannelError`] khi handle không tồn tại/đang Closing/đồng hồ âm.
    pub fn request_resync(
        &mut self,
        handle: &ConnectionHandle,
    ) -> Result<PublishOutcome, ChannelError> {
        let now = self.now()?;
        let id = handle.connection_id;
        let config = self.config;
        let Some(record) = self.connections.get_mut(&id) else {
            return Err(ChannelError::ChannelUnavailable);
        };
        if !matches!(record.state, ConnectionState::Active) {
            return Err(ChannelError::ConnectionClosing);
        }
        let result = enqueue_nonterminal(
            record,
            &config,
            &mut self.audit,
            FrameSpec {
                kind: EventKind::ResyncRequired,
                space: None,
                effective_epoch: Some(record.binding.account_epoch),
                policy_version: Some(record.binding.policy_version),
                lease_expires_at: None,
                reason: ReasonCode::Requested,
            },
            now,
        );
        if result == EnqueueResult::SequenceExhausted {
            let epoch = self
                .connections
                .get(&id)
                .map_or(0, |record| record.binding.account_epoch);
            let _ = self.close_connection(
                id,
                EventKind::SessionRevoked,
                ReasonCode::SequenceExhausted,
                Some(epoch),
                None,
                now,
            );
            return Err(ChannelError::ChannelUnavailable);
        }
        Ok(PublishOutcome {
            status: match result {
                EnqueueResult::Queued(_) => PublishStatus::Published,
                EnqueueResult::Coalesced(_) => PublishStatus::Coalesced,
                EnqueueResult::Gap => PublishStatus::GapRecorded,
                EnqueueResult::Closing | EnqueueResult::SequenceExhausted => {
                    PublishStatus::NoTargets
                }
            },
            affected_connections: 1,
            affected_subscriptions: 0,
        })
    }

    fn publish_to_connections(
        &mut self,
        mut ids: Vec<ConnectionId>,
        spec: FrameSpec,
        now: i64,
    ) -> (PublishStatus, usize) {
        ids.sort_by_key(|id| {
            self.connections
                .get(id)
                .map_or(u64::MAX, |record| record.creation_index)
        });
        ids.dedup();
        let mut published = 0;
        let mut coalesced = 0;
        let mut gap = 0;
        let mut affected = 0;
        for id in ids {
            let config = self.config;
            let result = {
                let Some(record) = self.connections.get_mut(&id) else {
                    continue;
                };
                if !matches!(record.state, ConnectionState::Active) {
                    continue;
                }
                enqueue_nonterminal(record, &config, &mut self.audit, spec.clone(), now)
            };
            match result {
                EnqueueResult::Queued(_) => {
                    published += 1;
                    affected += 1;
                }
                EnqueueResult::Coalesced(_) => {
                    coalesced += 1;
                    affected += 1;
                }
                EnqueueResult::Gap => {
                    gap += 1;
                    affected += 1;
                }
                EnqueueResult::SequenceExhausted => {
                    let _ = self.close_connection(
                        id,
                        EventKind::SessionRevoked,
                        ReasonCode::SequenceExhausted,
                        spec.effective_epoch,
                        spec.policy_version,
                        now,
                    );
                    affected += 1;
                }
                EnqueueResult::Closing => {}
            }
        }
        let status = if affected == 0 {
            PublishStatus::NoTargets
        } else if gap > 0 {
            PublishStatus::GapRecorded
        } else if published > 0 {
            PublishStatus::Published
        } else if coalesced > 0 {
            PublishStatus::Coalesced
        } else {
            PublishStatus::NoTargets
        };
        (status, affected)
    }

    /// Ghi dedupe với ưu tiên trên tombstone: đầy thì evict dedupe cũ nhất
    /// rồi tombstone cũ nhất, không evict fence còn hạn. Trả `false` khi
    /// trần đầy toàn fence: caller phải báo `DedupeNotRecorded` và không
    /// publish/mutate, không bỏ dedupe im lặng rồi publish như đã ghi.
    fn record_event_dedupe(&mut self, fingerprint: EventFingerprint, now: i64) -> bool {
        if self.event_dedupe.contains_key(&fingerprint) {
            return true;
        }
        if !self.make_room_for_priority(1, now) {
            return false;
        }
        let inserted_seq = self.next_dedupe_seq;
        self.next_dedupe_seq = inserted_seq.saturating_add(1).max(1);
        self.event_dedupe.insert(
            fingerprint,
            DedupeRecord {
                expires_at: self.fence_expiry(now),
                inserted_seq,
            },
        );
        true
    }

    /// Ghi fence epoch co-online cho `space` (đã kiểm epoch tiến triển).
    /// Fence riêng, không dùng chung fence space/lease. Cập nhật tại chỗ
    /// không tốn slot; fence mới lấy chỗ theo ưu tiên fence > dedupe >
    /// tombstone và không evict fence còn hạn. Trả `false` khi trần đầy
    /// toàn fence: caller báo `FenceNotRecorded`, không publish.
    fn record_co_online_fence(&mut self, space: &SpaceRef, event_epoch: u64, now: i64) -> bool {
        if let Some(existing) = self.co_online_fences.get(space).copied() {
            self.co_online_fences.insert(
                space.clone(),
                FenceRecord {
                    effective_epoch: event_epoch,
                    policy_version: 0,
                    kind: EventKind::CoOnlineChanged,
                    expires_at: existing.expires_at.max(self.fence_expiry(now)),
                },
            );
            return true;
        }
        if !self.make_room_for_priority(1, now) {
            return false;
        }
        self.co_online_fences.insert(
            space.clone(),
            FenceRecord {
                effective_epoch: event_epoch,
                policy_version: 0,
                kind: EventKind::CoOnlineChanged,
                expires_at: self.fence_expiry(now),
            },
        );
        true
    }

    const fn dedupe_not_recorded_outcome() -> PublishOutcome {
        PublishOutcome {
            status: PublishStatus::DedupeNotRecorded,
            affected_connections: 0,
            affected_subscriptions: 0,
        }
    }

    /// Publish hint nonterminal đúng đích. Sự kiện space expire đích đã
    /// hết lease/grant trước (đóng terminal, không gia hạn/giao hint cho
    /// đích đó) nên lease renewed sau mốc hết hạn không hồi sinh
    /// subscription dù tick chưa chạy. Co-online có fence epoch riêng
    /// theo space: epoch nhỏ hơn hoặc bằng epoch đã ghi là
    /// `StaleRejected`. Sự kiện cũ/trùng khác bị fence/dedupe. Fence/dedupe
    /// không ghi được vì trần đầy toàn fence thì trả
    /// `FenceNotRecorded`/`DedupeNotRecorded` và không publish/mutate.
    ///
    /// # Errors
    ///
    /// Trả [`ChannelError`] khi đồng hồ âm hoặc policy bằng 0.
    pub fn publish(&mut self, event: ServerEvent) -> Result<PublishOutcome, ChannelError> {
        let now = self.now()?;
        if self.shutting_down {
            return Err(ChannelError::ShuttingDown);
        }
        match event {
            ServerEvent::PolicyChanged {
                account_id,
                policy_version,
            } => {
                if policy_version == 0 {
                    return Err(ChannelError::Malformed);
                }
                let fingerprint = EventFingerprint::Policy(account_id.clone(), policy_version);
                if self.event_dedupe.contains_key(&fingerprint) {
                    return Ok(PublishOutcome {
                        status: PublishStatus::AlreadyRecorded,
                        affected_connections: 0,
                        affected_subscriptions: 0,
                    });
                }
                let active_ids: Vec<ConnectionId> = self
                    .by_account
                    .get(&account_id)
                    .map(|ids| {
                        ids.iter()
                            .copied()
                            .filter(|id| {
                                self.connections.get(id).is_some_and(|record| {
                                    matches!(record.state, ConnectionState::Active)
                                })
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                if !active_ids.is_empty()
                    && active_ids.iter().all(|id| {
                        self.connections
                            .get(id)
                            .is_some_and(|record| record.binding.policy_version >= policy_version)
                    })
                {
                    return Ok(PublishOutcome {
                        status: PublishStatus::StaleRejected,
                        affected_connections: 0,
                        affected_subscriptions: 0,
                    });
                }
                let current_epoch = self
                    .account_fences
                    .get(&account_id)
                    .map_or(0, |fence| fence.effective_epoch)
                    .max(
                        active_ids
                            .iter()
                            .filter_map(|id| self.connections.get(id))
                            .map(|record| record.binding.account_epoch)
                            .max()
                            .unwrap_or(0),
                    );
                // Giữ chỗ fence + dedupe cùng lúc (extra 1 slot dedupe).
                let outcome = self.record_fence(
                    FenceKey::Account(account_id.clone()),
                    current_epoch,
                    policy_version,
                    EventKind::PolicyChanged,
                    now,
                    1,
                );
                if outcome.status != RevocationStatus::Recorded {
                    return Ok(PublishOutcome {
                        status: match outcome.status {
                            RevocationStatus::AlreadyRecorded => PublishStatus::AlreadyRecorded,
                            RevocationStatus::StaleRejected => PublishStatus::StaleRejected,
                            RevocationStatus::FenceNotRecorded => PublishStatus::FenceNotRecorded,
                            RevocationStatus::Recorded => PublishStatus::NoTargets,
                        },
                        affected_connections: 0,
                        affected_subscriptions: 0,
                    });
                }
                if !self.record_event_dedupe(fingerprint, now) {
                    return Ok(Self::dedupe_not_recorded_outcome());
                }
                let ids: Vec<ConnectionId> = active_ids
                    .into_iter()
                    .filter(|id| {
                        self.connections.get(id).is_some_and(|record| {
                            record.binding.policy_version < outcome.policy_version
                        })
                    })
                    .collect();
                for id in &ids {
                    if let Some(record) = self.connections.get_mut(id) {
                        record.binding.policy_version = outcome.policy_version;
                        record.binding.account_epoch =
                            record.binding.account_epoch.max(outcome.effective_epoch);
                    }
                }
                let (status, affected) = self.publish_to_connections(
                    ids,
                    FrameSpec {
                        kind: EventKind::PolicyChanged,
                        space: None,
                        effective_epoch: Some(outcome.effective_epoch),
                        policy_version: Some(outcome.policy_version),
                        lease_expires_at: None,
                        reason: ReasonCode::PolicyUpdated,
                    },
                    now,
                );
                Ok(PublishOutcome {
                    status,
                    affected_connections: affected,
                    affected_subscriptions: 0,
                })
            }
            ServerEvent::EpochChanged {
                account_id,
                effective_epoch,
            } => {
                let fingerprint = EventFingerprint::Epoch(account_id.clone(), effective_epoch);
                if self.event_dedupe.contains_key(&fingerprint) {
                    return Ok(PublishOutcome {
                        status: PublishStatus::AlreadyRecorded,
                        affected_connections: 0,
                        affected_subscriptions: 0,
                    });
                }
                let active_ids: Vec<ConnectionId> = self
                    .by_account
                    .get(&account_id)
                    .map(|ids| {
                        ids.iter()
                            .copied()
                            .filter(|id| {
                                self.connections.get(id).is_some_and(|record| {
                                    matches!(record.state, ConnectionState::Active)
                                })
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                if !active_ids.is_empty()
                    && active_ids.iter().all(|id| {
                        self.connections
                            .get(id)
                            .is_some_and(|record| record.binding.account_epoch >= effective_epoch)
                    })
                {
                    return Ok(PublishOutcome {
                        status: PublishStatus::StaleRejected,
                        affected_connections: 0,
                        affected_subscriptions: 0,
                    });
                }
                let current_policy = self
                    .account_fences
                    .get(&account_id)
                    .map_or(0, |fence| fence.policy_version)
                    .max(
                        active_ids
                            .iter()
                            .filter_map(|id| self.connections.get(id))
                            .map(|record| record.binding.policy_version)
                            .max()
                            .unwrap_or(0),
                    );
                let outcome = self.record_fence(
                    FenceKey::Account(account_id.clone()),
                    effective_epoch,
                    current_policy,
                    EventKind::EpochChanged,
                    now,
                    1,
                );
                if outcome.status != RevocationStatus::Recorded {
                    return Ok(PublishOutcome {
                        status: match outcome.status {
                            RevocationStatus::AlreadyRecorded => PublishStatus::AlreadyRecorded,
                            RevocationStatus::StaleRejected => PublishStatus::StaleRejected,
                            RevocationStatus::FenceNotRecorded => PublishStatus::FenceNotRecorded,
                            RevocationStatus::Recorded => PublishStatus::NoTargets,
                        },
                        affected_connections: 0,
                        affected_subscriptions: 0,
                    });
                }
                if !self.record_event_dedupe(fingerprint, now) {
                    return Ok(Self::dedupe_not_recorded_outcome());
                }
                let ids: Vec<ConnectionId> = active_ids
                    .into_iter()
                    .filter(|id| {
                        self.connections.get(id).is_some_and(|record| {
                            record.binding.account_epoch < outcome.effective_epoch
                        })
                    })
                    .collect();
                for id in &ids {
                    if let Some(record) = self.connections.get_mut(id) {
                        record.binding.account_epoch = outcome.effective_epoch;
                        record.binding.policy_version =
                            record.binding.policy_version.max(outcome.policy_version);
                    }
                }
                let (status, affected) = self.publish_to_connections(
                    ids,
                    FrameSpec {
                        kind: EventKind::EpochChanged,
                        space: None,
                        effective_epoch: Some(outcome.effective_epoch),
                        policy_version: (outcome.policy_version > 0)
                            .then_some(outcome.policy_version),
                        lease_expires_at: None,
                        reason: ReasonCode::EpochUpdated,
                    },
                    now,
                );
                Ok(PublishOutcome {
                    status,
                    affected_connections: affected,
                    affected_subscriptions: 0,
                })
            }
            ServerEvent::LeaseExpiring {
                space,
                lease_epoch,
                lease_expires_at,
            } => {
                let _ = self.expire_space_subscriptions(&space, now);
                let fingerprint =
                    EventFingerprint::LeaseExpiring(space.clone(), lease_epoch, lease_expires_at);
                if self.event_dedupe.contains_key(&fingerprint) {
                    return Ok(PublishOutcome {
                        status: PublishStatus::AlreadyRecorded,
                        affected_connections: 0,
                        affected_subscriptions: 0,
                    });
                }
                if lease_expires_at <= now
                    || self
                        .lease_fences
                        .get(&space)
                        .is_some_and(|fence| lease_epoch < fence.effective_epoch)
                {
                    return Ok(PublishOutcome {
                        status: PublishStatus::StaleRejected,
                        affected_connections: 0,
                        affected_subscriptions: 0,
                    });
                }
                if !self.record_event_dedupe(fingerprint, now) {
                    return Ok(Self::dedupe_not_recorded_outcome());
                }
                let ids: Vec<ConnectionId> = self
                    .by_space
                    .get(&space)
                    .map(|ids| {
                        ids.iter()
                            .copied()
                            .filter(|id| {
                                self.connections.get(id).is_some_and(|record| {
                                    record
                                        .subscription_by_space
                                        .get(&space)
                                        .and_then(|subscription_id| {
                                            record.subscriptions.get(subscription_id)
                                        })
                                        .is_some_and(|subscription| {
                                            subscription.grant.lease_epoch == lease_epoch
                                        })
                                })
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                let affected_subscriptions = ids.len();
                let (status, affected) = self.publish_to_connections(
                    ids,
                    FrameSpec {
                        kind: EventKind::LeaseExpiring,
                        space: Some(space),
                        effective_epoch: Some(lease_epoch),
                        policy_version: None,
                        lease_expires_at: Some(lease_expires_at),
                        reason: ReasonCode::LeaseExpiring,
                    },
                    now,
                );
                Ok(PublishOutcome {
                    status,
                    affected_connections: affected,
                    affected_subscriptions,
                })
            }
            ServerEvent::LeaseRenewed {
                space,
                lease_epoch,
                lease_expires_at,
            } => {
                // Đích đã hết lease/grant đóng terminal trước: renewed
                // không gia hạn/giao hint cho subscription đã hết hạn.
                let _ = self.expire_space_subscriptions(&space, now);
                let fingerprint =
                    EventFingerprint::LeaseRenewed(space.clone(), lease_epoch, lease_expires_at);
                if self.event_dedupe.contains_key(&fingerprint) {
                    return Ok(PublishOutcome {
                        status: PublishStatus::AlreadyRecorded,
                        affected_connections: 0,
                        affected_subscriptions: 0,
                    });
                }
                if lease_expires_at <= now
                    || self
                        .lease_fences
                        .get(&space)
                        .is_some_and(|fence| lease_epoch <= fence.effective_epoch)
                {
                    return Ok(PublishOutcome {
                        status: PublishStatus::StaleRejected,
                        affected_connections: 0,
                        affected_subscriptions: 0,
                    });
                }
                if !self.record_event_dedupe(fingerprint, now) {
                    return Ok(Self::dedupe_not_recorded_outcome());
                }
                let ids: Vec<ConnectionId> = self
                    .by_space
                    .get(&space)
                    .map(|ids| ids.iter().copied().collect())
                    .unwrap_or_default();
                let mut target_ids = Vec::new();
                for id in ids {
                    let Some(record) = self.connections.get_mut(&id) else {
                        continue;
                    };
                    if !matches!(record.state, ConnectionState::Active) {
                        continue;
                    }
                    let Some(subscription_id) = record.subscription_by_space.get(&space).copied()
                    else {
                        continue;
                    };
                    let Some(subscription) = record.subscriptions.get_mut(&subscription_id) else {
                        continue;
                    };
                    if subscription.grant.lease_epoch >= lease_epoch {
                        continue;
                    }
                    subscription.grant.lease_epoch = lease_epoch;
                    subscription.grant.lease_expires_at =
                        Some(lease_expires_at.min(subscription.grant.grant_expires_at));
                    target_ids.push(id);
                }
                let affected_subscriptions = target_ids.len();
                let (status, affected) = self.publish_to_connections(
                    target_ids,
                    FrameSpec {
                        kind: EventKind::LeaseRenewed,
                        space: Some(space),
                        effective_epoch: Some(lease_epoch),
                        policy_version: None,
                        lease_expires_at: Some(lease_expires_at),
                        reason: ReasonCode::LeaseRenewed,
                    },
                    now,
                );
                Ok(PublishOutcome {
                    status,
                    affected_connections: affected,
                    affected_subscriptions,
                })
            }
            ServerEvent::CoOnlineChanged {
                space,
                event_epoch,
                state,
            } => {
                let _ = self.expire_space_subscriptions(&space, now);
                // Fence epoch co-online riêng theo space: epoch cũ tới
                // muộn (kể cả bằng epoch đã ghi, khác state) không ghi đè
                // presence mới hơn đang chờ hay đã giao. Namespace epoch
                // presence riêng, không so với fence space/lease (epoch
                // thu hồi space lớn không chặn presence hợp lệ).
                if self
                    .co_online_fences
                    .get(&space)
                    .is_some_and(|fence| event_epoch <= fence.effective_epoch)
                {
                    return Ok(PublishOutcome {
                        status: PublishStatus::StaleRejected,
                        affected_connections: 0,
                        affected_subscriptions: 0,
                    });
                }
                if !self.record_co_online_fence(&space, event_epoch, now) {
                    return Ok(PublishOutcome {
                        status: PublishStatus::FenceNotRecorded,
                        affected_connections: 0,
                        affected_subscriptions: 0,
                    });
                }
                let ids: Vec<ConnectionId> = self
                    .by_space
                    .get(&space)
                    .map(|ids| ids.iter().copied().collect())
                    .unwrap_or_default();
                let affected_subscriptions = ids.len();
                let (status, affected) = self.publish_to_connections(
                    ids,
                    FrameSpec {
                        kind: EventKind::CoOnlineChanged,
                        space: Some(space),
                        effective_epoch: Some(event_epoch),
                        policy_version: None,
                        lease_expires_at: None,
                        reason: match state {
                            CoOnlineState::Alone => ReasonCode::Alone,
                            CoOnlineState::CoOnline => ReasonCode::CoOnline,
                        },
                    },
                    now,
                );
                Ok(PublishOutcome {
                    status,
                    affected_connections: affected,
                    affected_subscriptions,
                })
            }
            ServerEvent::ResyncRequired {
                account_id,
                effective_epoch,
                policy_version,
            } => {
                if policy_version == 0 {
                    return Err(ChannelError::Malformed);
                }
                let fingerprint =
                    EventFingerprint::Resync(account_id.clone(), effective_epoch, policy_version);
                if self.event_dedupe.contains_key(&fingerprint) {
                    return Ok(PublishOutcome {
                        status: PublishStatus::AlreadyRecorded,
                        affected_connections: 0,
                        affected_subscriptions: 0,
                    });
                }
                let outcome = self.record_fence(
                    FenceKey::Account(account_id.clone()),
                    effective_epoch,
                    policy_version,
                    EventKind::ResyncRequired,
                    now,
                    1,
                );
                if outcome.status != RevocationStatus::Recorded {
                    return Ok(PublishOutcome {
                        status: match outcome.status {
                            RevocationStatus::AlreadyRecorded => PublishStatus::AlreadyRecorded,
                            RevocationStatus::StaleRejected => PublishStatus::StaleRejected,
                            RevocationStatus::FenceNotRecorded => PublishStatus::FenceNotRecorded,
                            RevocationStatus::Recorded => PublishStatus::NoTargets,
                        },
                        affected_connections: 0,
                        affected_subscriptions: 0,
                    });
                }
                if !self.record_event_dedupe(fingerprint, now) {
                    return Ok(Self::dedupe_not_recorded_outcome());
                }
                let ids: Vec<ConnectionId> = self
                    .by_account
                    .get(&account_id)
                    .map(|ids| ids.iter().copied().collect())
                    .unwrap_or_default();
                for id in &ids {
                    if let Some(record) = self.connections.get_mut(id)
                        && matches!(record.state, ConnectionState::Active)
                    {
                        record.binding.account_epoch =
                            record.binding.account_epoch.max(outcome.effective_epoch);
                        record.binding.policy_version =
                            record.binding.policy_version.max(outcome.policy_version);
                    }
                }
                let (status, affected) = self.publish_to_connections(
                    ids,
                    FrameSpec {
                        kind: EventKind::ResyncRequired,
                        space: None,
                        effective_epoch: Some(outcome.effective_epoch),
                        policy_version: Some(outcome.policy_version),
                        lease_expires_at: None,
                        reason: ReasonCode::Requested,
                    },
                    now,
                );
                Ok(PublishOutcome {
                    status,
                    affected_connections: affected,
                    affected_subscriptions: 0,
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::collections::VecDeque;
    use std::rc::Rc;

    const NOW: i64 = 1000;
    const CREDENTIAL: &str = "credential-ref-fake-1";

    #[derive(Clone)]
    struct FakeClock {
        now: Rc<Cell<i64>>,
        calls: Rc<Cell<usize>>,
    }

    impl FakeClock {
        fn new(now: i64) -> Self {
            Self {
                now: Rc::new(Cell::new(now)),
                calls: Rc::new(Cell::new(0)),
            }
        }

        fn set(&self, now: i64) {
            self.now.set(now);
        }

        fn advance(&self, seconds: i64) {
            self.now.set(self.now.get() + seconds);
        }

        fn calls(&self) -> usize {
            self.calls.get()
        }
    }

    impl Clock for FakeClock {
        fn now_unix_seconds(&self) -> i64 {
            self.calls.set(self.calls.get() + 1);
            self.now.get()
        }
    }

    struct FakeRandom {
        next: u8,
        queued: VecDeque<[u8; ID_BYTES]>,
        always: Option<[u8; ID_BYTES]>,
        fail: bool,
    }

    impl FakeRandom {
        fn new() -> Self {
            Self {
                next: 1,
                queued: VecDeque::new(),
                always: None,
                fail: false,
            }
        }

        fn starting_at(next: u8) -> Self {
            Self {
                next,
                queued: VecDeque::new(),
                always: None,
                fail: false,
            }
        }
    }

    impl RandomSource for FakeRandom {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), EntropyUnavailable> {
            if self.fail {
                return Err(EntropyUnavailable);
            }
            let bytes = if let Some(bytes) = self.queued.pop_front() {
                bytes
            } else if let Some(bytes) = self.always {
                bytes
            } else {
                let value = self.next;
                self.next = self.next.wrapping_add(1).max(1);
                [value; ID_BYTES]
            };
            dest.copy_from_slice(&bytes[..dest.len()]);
            Ok(())
        }
    }

    fn account(value: &str) -> AccountId {
        AccountId::new(value).unwrap()
    }

    fn space(value: &str) -> SpaceRef {
        SpaceRef::new(value).unwrap()
    }

    fn binding() -> BindingSnapshot {
        BindingSnapshot::new(
            account("acct-fake-1"),
            DeviceId::from_bytes([0x22; ID_BYTES]),
            DeviceSessionId::from_bytes([0x33; ID_BYTES]),
            CredentialId::from_bytes(vec![0x44; 8]).unwrap(),
            7,
            3,
            5,
            2,
            3,
            5000,
        )
        .unwrap()
    }

    fn binding_with(
        account_id: &str,
        device: u8,
        session: u8,
        credential: u8,
        account_epoch: u64,
        policy_version: u32,
        session_expires_at: i64,
    ) -> BindingSnapshot {
        BindingSnapshot::new(
            account(account_id),
            DeviceId::from_bytes([device; ID_BYTES]),
            DeviceSessionId::from_bytes([session; ID_BYTES]),
            CredentialId::from_bytes(vec![credential; 8]).unwrap(),
            account_epoch,
            3,
            5,
            2,
            policy_version,
            session_expires_at,
        )
        .unwrap()
    }

    struct FakeAuthority {
        binding: BindingSnapshot,
        authenticate_calls: usize,
        authorize_calls: usize,
        revalidate_calls: usize,
        revalidate_space_calls: usize,
        authenticate_results: VecDeque<Result<BindingSnapshot, AuthorityError>>,
        authorize_results: VecDeque<Result<SpaceGrantSnapshot, AuthorityError>>,
        revalidate_results: VecDeque<Result<BindingSnapshot, AuthorityError>>,
        revalidate_space_results: VecDeque<Result<SpaceGrantSnapshot, AuthorityError>>,
        grant_space_epoch: u64,
        grant_lease_epoch: u64,
        grant_policy_version: u32,
        grant_expires_at: i64,
        grant_lease_expires_at: Option<i64>,
        grant_binding_override: Option<BindingSnapshot>,
        panic_authenticate: bool,
        panic_authorize: bool,
        panic_revalidate: bool,
        panic_revalidate_space: bool,
        constant_ok: bool,
    }

    impl FakeAuthority {
        fn new() -> Self {
            Self {
                binding: binding(),
                authenticate_calls: 0,
                authorize_calls: 0,
                revalidate_calls: 0,
                revalidate_space_calls: 0,
                authenticate_results: VecDeque::new(),
                authorize_results: VecDeque::new(),
                revalidate_results: VecDeque::new(),
                revalidate_space_results: VecDeque::new(),
                grant_space_epoch: 7,
                grant_lease_epoch: 2,
                grant_policy_version: 3,
                grant_expires_at: 4000,
                grant_lease_expires_at: Some(3000),
                grant_binding_override: None,
                panic_authenticate: false,
                panic_authorize: false,
                panic_revalidate: false,
                panic_revalidate_space: false,
                constant_ok: false,
            }
        }

        fn grant(&self, binding: &BindingSnapshot, space: &SpaceRef) -> SpaceGrantSnapshot {
            let source = self.grant_binding_override.as_ref().unwrap_or(binding);
            SpaceGrantSnapshot::new(
                space.clone(),
                source.account_id.clone(),
                source.device_id,
                source.session_id,
                source.credential_id.clone(),
                self.grant_space_epoch,
                self.grant_lease_epoch,
                self.grant_policy_version,
                self.grant_expires_at,
                self.grant_lease_expires_at,
            )
            .unwrap()
        }
    }

    impl ChannelAuthority for FakeAuthority {
        fn authenticate(
            &mut self,
            _credential: &CredentialRef,
        ) -> Result<BindingSnapshot, AuthorityError> {
            self.authenticate_calls += 1;
            assert!(!self.panic_authenticate, "fake authenticate panic");
            if let Some(result) = self.authenticate_results.pop_front() {
                return result;
            }
            Ok(self.binding.clone())
        }

        fn authorize_space(
            &mut self,
            binding: &BindingSnapshot,
            space: &SpaceRef,
        ) -> Result<SpaceGrantSnapshot, AuthorityError> {
            self.authorize_calls += 1;
            assert!(!self.panic_authorize, "fake authorize panic");
            if let Some(result) = self.authorize_results.pop_front() {
                return result;
            }
            if !self.constant_ok && space.expose_for_server_lookup() == "space-denied-1" {
                return Err(AuthorityError::Denied);
            }
            Ok(self.grant(binding, space))
        }

        fn revalidate(
            &mut self,
            binding: &BindingSnapshot,
        ) -> Result<BindingSnapshot, AuthorityError> {
            self.revalidate_calls += 1;
            assert!(!self.panic_revalidate, "fake revalidate panic");
            if let Some(result) = self.revalidate_results.pop_front() {
                return result;
            }
            Ok(binding.clone())
        }

        fn revalidate_space(
            &mut self,
            binding: &BindingSnapshot,
            space: &SpaceRef,
        ) -> Result<SpaceGrantSnapshot, AuthorityError> {
            self.revalidate_space_calls += 1;
            assert!(!self.panic_revalidate_space, "fake revalidate space panic");
            if let Some(result) = self.revalidate_space_results.pop_front() {
                return result;
            }
            Ok(self.grant(binding, space))
        }
    }

    type Service = WebSocketChannelService<FakeAuthority, FakeRandom, FakeClock>;

    fn service_with(
        config: WebSocketConfig,
        authority: FakeAuthority,
        random: FakeRandom,
    ) -> (Service, FakeClock) {
        let clock = FakeClock::new(NOW);
        let service =
            WebSocketChannelService::new(config, authority, random, clock.clone()).unwrap();
        (service, clock)
    }

    fn make_service() -> (Service, FakeClock) {
        service_with(
            WebSocketConfig::default(),
            FakeAuthority::new(),
            FakeRandom::new(),
        )
    }

    fn connect(service: &mut Service) -> ConnectionReceipt {
        service.connect(CREDENTIAL, None).unwrap()
    }

    fn drain(service: &mut Service, receipt: &ConnectionReceipt) -> PollOutcome {
        service.poll(receipt.handle()).unwrap()
    }

    fn subscribe(
        service: &mut Service,
        receipt: &ConnectionReceipt,
        space_ref: SpaceRef,
    ) -> SubscriptionReceipt {
        match service
            .handle_client_frame(receipt.handle(), ClientFrame::subscribe(space_ref))
            .unwrap()
        {
            ClientFrameOutcome::Subscribed(subscription) => subscription,
            other => panic!("expected subscribed, got {other:?}"),
        }
    }

    #[test]
    fn config_defaults_are_hard_caps_and_validation_rejects_above() {
        let config = WebSocketConfig::default();
        assert_eq!(config.max_total_connections, 4096);
        assert_eq!(config.max_connections_per_account, 32);
        assert_eq!(config.max_connections_per_device, 8);
        assert_eq!(config.max_connections_per_session, 2);
        assert_eq!(config.max_subscriptions_per_connection, 16);
        assert_eq!(config.max_queue_frames_per_connection, 64);
        assert_eq!(config.max_poll_batch, 32);
        assert_eq!(config.max_audit_records, 1024);
        assert_eq!(config.max_tombstones, 10_000);
        assert_eq!(config.connection_ttl_seconds, 900);
        assert_eq!(config.revalidate_interval_seconds, 60);
        assert_eq!(config.idle_timeout_seconds, 120);
        assert_eq!(config.closing_grace_seconds, 30);
        assert_eq!(config.connect_rate_limit, 600);
        assert_eq!(config.subscribe_rate_limit, 60);
        assert_eq!(config.min_ping_interval_seconds, 1);
        assert!(config.validate().is_ok());

        let mut invalid = config;
        invalid.max_total_connections = 4097;
        assert_eq!(
            invalid.validate().unwrap_err(),
            ConfigError::InvalidConnectionCaps
        );
        invalid = config;
        invalid.connection_ttl_seconds = 901;
        assert_eq!(invalid.validate().unwrap_err(), ConfigError::InvalidTiming);
        invalid = config;
        invalid.min_ping_interval_seconds = 0;
        assert_eq!(
            invalid.validate().unwrap_err(),
            ConfigError::InvalidRateLimit
        );
    }

    #[test]
    fn slug_types_reject_channel_email_and_debug_redacts() {
        assert!(SpaceRef::new("space-fake-1").is_ok());
        for invalid in [
            "",
            "Space-Fake-1",
            "private-space-fake-1",
            "presence-space-fake-1",
            "channel-space-fake-1",
            "space/fake",
            "space:fake",
            "user@example.invalid",
            "space fake",
            "space-sentinel-1",
        ] {
            assert_eq!(
                SpaceRef::new(invalid).unwrap_err(),
                InvalidSpaceRef,
                "{invalid}"
            );
        }
        assert!(CredentialRef::new(CREDENTIAL).is_ok());
        assert!(CredentialRef::new("short").is_err());
        assert!(CredentialRef::new("credential@example.invalid").is_err());
        assert_eq!(
            format!("{:?}", space("space-secret-1")),
            "SpaceRef(<redacted>)"
        );
        assert_eq!(
            format!("{:?}", ClientFrame::subscribe(space("space-secret-1"))),
            "ClientFrame::Subscribe(<redacted>)"
        );
        assert_eq!(
            SubscriptionId::try_from_bytes([0; ID_BYTES]).unwrap_err(),
            InvalidId
        );
    }

    #[test]
    fn connect_initial_resync_expiry_min_encode_golden_and_audit() {
        let (mut service, _clock) = make_service();
        let receipt = connect(&mut service);
        assert_eq!(receipt.expires_at(), NOW + 900);
        assert_eq!(service.authority.authenticate_calls, 1);
        let outcome = drain(&mut service, &receipt);
        assert_eq!(outcome.frames().len(), 1);
        let frame = &outcome.frames()[0];
        assert_eq!(frame.version(), 1);
        assert_eq!(frame.sequence(), 1);
        assert_eq!(frame.kind(), EventKind::ResyncRequired);
        assert_eq!(frame.reason(), ReasonCode::InitialSync);
        assert_eq!(frame.effective_epoch(), Some(7));
        assert_eq!(frame.policy_version(), Some(3));
        assert_eq!(frame.space(), None);
        let expected: Vec<u8> = vec![
            0x44, 0x56, 0x57, 0x53, // DVWS
            0x01, // version
            0, 0, 0, 0, 0, 0, 0, 1,     // sequence
            17,    // ResyncRequired
            1,     // InitialSync
            0b110, // epoch + policy present
            0, 0, 0, 0, 0, 0, 0, 7, // epoch
            0, 0, 0, 3, // policy
            0, 0, 0, 0, 0, 0, 0, 0, // lease absent
            0, 0, 0, 0, 0, 0, 0x03, 0xe8, // effective_at 1000
            0,    // space length
        ];
        assert_eq!(encode_frame(frame), expected);
        assert!(encode_frame(frame).len() <= MAX_ENCODED_FRAME_BYTES);
        assert_eq!(outcome.cursor().last_sequence(), 1);
        assert!(!outcome.has_more());
        let audit = service.audit_records();
        assert_eq!(audit.len(), 1);
        assert_eq!(audit[0].kind(), EventKind::ResyncRequired);
        assert_eq!(audit[0].sequence(), 1);
        assert_eq!(audit[0].at(), NOW);
        assert_eq!(audit[0].count(), 1);
        let longest_space = SpaceRef::new("a".repeat(64)).unwrap();
        let longest = OutboundFrame {
            version: OUTBOUND_FRAME_VERSION,
            sequence: u64::MAX - 1,
            kind: EventKind::CoOnlineChanged,
            space: Some(longest_space),
            effective_epoch: Some(u64::MAX),
            policy_version: Some(u32::MAX),
            lease_expires_at: Some(i64::MAX),
            effective_at: i64::MAX,
            reason: ReasonCode::CoOnline,
        };
        assert_eq!(encode_frame(&longest).len(), 109);
        assert!(encode_frame(&longest).len() <= MAX_ENCODED_FRAME_BYTES);
    }

    #[test]
    fn connect_session_expiry_exact_and_ttl_min() {
        let mut authority = FakeAuthority::new();
        authority.binding.session_expires_at = NOW;
        let (mut service, _clock) =
            service_with(WebSocketConfig::default(), authority, FakeRandom::new());
        assert_eq!(
            service.connect(CREDENTIAL, None).unwrap_err(),
            ChannelError::SessionExpired
        );
        assert_eq!(service.authority.authenticate_calls, 1);
        assert_eq!(service.connection_count(), 0);

        let mut authority = FakeAuthority::new();
        authority.binding.session_expires_at = NOW + 10;
        let (mut service, _clock) =
            service_with(WebSocketConfig::default(), authority, FakeRandom::new());
        assert_eq!(connect(&mut service).expires_at(), NOW + 10);
    }

    #[test]
    fn subscribe_unsubscribe_and_grant_validation() {
        let (mut service, _clock) = make_service();
        let receipt = connect(&mut service);
        let _ = drain(&mut service, &receipt);
        let subscription = subscribe(&mut service, &receipt, space("space-fake-1"));
        assert_eq!(service.authority.authorize_calls, 1);
        assert_eq!(subscription.grant_expires_at(), 4000);
        assert_eq!(subscription.lease_expires_at(), Some(3000));
        assert_eq!(service.subscription_count(), 1);

        let other_id = SubscriptionId::try_from_bytes([0x99; ID_BYTES]).unwrap();
        assert_eq!(
            service
                .handle_client_frame(receipt.handle(), ClientFrame::unsubscribe(other_id),)
                .unwrap_err(),
            ChannelError::ChannelUnavailable
        );
        assert_eq!(service.subscription_count(), 1);
        assert!(matches!(
            service
                .handle_client_frame(
                    receipt.handle(),
                    ClientFrame::unsubscribe(subscription.subscription_id()),
                )
                .unwrap(),
            ClientFrameOutcome::Unsubscribed
        ));
        assert_eq!(service.subscription_count(), 0);
        assert_eq!(
            service
                .handle_client_frame(
                    receipt.handle(),
                    ClientFrame::unsubscribe(subscription.subscription_id()),
                )
                .unwrap_err(),
            ChannelError::ChannelUnavailable
        );

        service.authority.grant_binding_override =
            Some(binding_with("acct-fake-2", 0x22, 0x33, 0x44, 7, 3, 5000));
        assert_eq!(
            service
                .handle_client_frame(
                    receipt.handle(),
                    ClientFrame::subscribe(space("space-fake-2")),
                )
                .unwrap_err(),
            ChannelError::SnapshotMismatch
        );
        service.authority.grant_binding_override = None;
        service.authority.grant_expires_at = NOW;
        assert_eq!(
            service
                .handle_client_frame(
                    receipt.handle(),
                    ClientFrame::subscribe(space("space-fake-2")),
                )
                .unwrap_err(),
            ChannelError::SnapshotMismatch
        );
        assert_eq!(service.subscription_count(), 0);
    }

    #[test]
    fn poll_batch_is_destructive_and_reports_has_more() {
        let config = WebSocketConfig {
            max_poll_batch: 2,
            ..WebSocketConfig::default()
        };
        let (mut service, _clock) = service_with(config, FakeAuthority::new(), FakeRandom::new());
        let receipt = connect(&mut service);
        let _ = subscribe(&mut service, &receipt, space("space-fake-1"));
        service
            .publish(ServerEvent::PolicyChanged {
                account_id: account("acct-fake-1"),
                policy_version: 4,
            })
            .unwrap();
        service.authority.grant_policy_version = 4;
        service
            .publish(ServerEvent::EpochChanged {
                account_id: account("acct-fake-1"),
                effective_epoch: 8,
            })
            .unwrap();
        service
            .publish(ServerEvent::CoOnlineChanged {
                space: space("space-fake-1"),
                event_epoch: 8,
                state: CoOnlineState::CoOnline,
            })
            .unwrap();
        let first = drain(&mut service, &receipt);
        assert_eq!(
            first
                .frames()
                .iter()
                .map(OutboundFrame::sequence)
                .collect::<Vec<_>>(),
            vec![1, 2]
        );
        assert!(first.has_more());
        let second = drain(&mut service, &receipt);
        assert_eq!(
            second
                .frames()
                .iter()
                .map(OutboundFrame::sequence)
                .collect::<Vec<_>>(),
            vec![3, 4]
        );
        assert!(!second.has_more());
        assert!(drain(&mut service, &receipt).frames().is_empty());
    }

    #[test]
    fn publish_targeted_dedupe_stale_and_coalesce() {
        let (mut service, _clock) = make_service();
        let first = connect(&mut service);
        service.authority.binding = binding_with("acct-fake-2", 0x23, 0x34, 0x45, 7, 3, 5000);
        let second = connect(&mut service);
        let _ = drain(&mut service, &first);
        let _ = drain(&mut service, &second);
        let _ = subscribe(&mut service, &first, space("space-fake-1"));

        let outcome = service
            .publish(ServerEvent::PolicyChanged {
                account_id: account("acct-fake-1"),
                policy_version: 4,
            })
            .unwrap();
        assert_eq!(outcome.status(), PublishStatus::Published);
        assert_eq!(outcome.affected_connections(), 1);
        assert_eq!(
            service
                .publish(ServerEvent::PolicyChanged {
                    account_id: account("acct-fake-1"),
                    policy_version: 4,
                })
                .unwrap()
                .status(),
            PublishStatus::AlreadyRecorded
        );
        assert_eq!(
            service
                .publish(ServerEvent::PolicyChanged {
                    account_id: account("acct-fake-1"),
                    policy_version: 3,
                })
                .unwrap()
                .status(),
            PublishStatus::StaleRejected
        );
        service
            .publish(ServerEvent::CoOnlineChanged {
                space: space("space-fake-1"),
                event_epoch: 8,
                state: CoOnlineState::CoOnline,
            })
            .unwrap();
        service
            .publish(ServerEvent::CoOnlineChanged {
                space: space("space-fake-1"),
                event_epoch: 9,
                state: CoOnlineState::Alone,
            })
            .unwrap();
        let frames = drain(&mut service, &first);
        assert_eq!(frames.frames().len(), 2);
        assert_eq!(frames.frames()[0].kind(), EventKind::PolicyChanged);
        assert_eq!(frames.frames()[1].kind(), EventKind::CoOnlineChanged);
        assert_eq!(frames.frames()[1].reason(), ReasonCode::Alone);
        assert_eq!(frames.frames()[1].effective_epoch(), Some(9));
        assert!(drain(&mut service, &second).frames().is_empty());
    }

    #[test]
    fn revoke_targets_are_selective() {
        let (mut service, _clock) = make_service();
        let first = connect(&mut service);
        service.authority.binding = binding_with("acct-fake-2", 0x23, 0x34, 0x45, 7, 3, 5000);
        let second = connect(&mut service);
        let _ = drain(&mut service, &first);
        let _ = drain(&mut service, &second);
        let _ = subscribe(&mut service, &first, space("space-fake-1"));
        let _ = subscribe(&mut service, &first, space("space-fake-2"));
        let _ = subscribe(&mut service, &second, space("space-fake-1"));

        let outcome = service.revoke_space(&space("space-fake-1"), 8, 3).unwrap();
        assert_eq!(outcome.affected_connections(), 2);
        assert_eq!(outcome.affected_subscriptions(), 2);
        assert_eq!(service.subscription_count(), 1);
        assert_eq!(
            drain(&mut service, &first).frames()[0].kind(),
            EventKind::SpaceAccessRevoked
        );
        assert_eq!(
            drain(&mut service, &second).frames()[0].kind(),
            EventKind::SpaceAccessRevoked
        );

        let outcome = service
            .revoke_session(DeviceSessionId::from_bytes([0x33; ID_BYTES]), 6)
            .unwrap();
        assert_eq!(outcome.affected_connections(), 1);
        let terminal = drain(&mut service, &first);
        assert_eq!(terminal.frames().len(), 1);
        assert_eq!(terminal.frames()[0].kind(), EventKind::SessionRevoked);
        assert!(terminal.close_directive().is_some());
        assert!(matches!(
            service
                .handle_client_frame(second.handle(), ClientFrame::ping())
                .unwrap(),
            ClientFrameOutcome::Pong(_)
        ));
    }

    #[test]
    fn shutdown_and_superseded_are_terminal_once() {
        let (mut service, clock) = make_service();
        let receipt = connect(&mut service);
        let _ = drain(&mut service, &receipt);
        let outcome = service
            .supersede_session(DeviceSessionId::from_bytes([0x33; ID_BYTES]), 6)
            .unwrap();
        assert_eq!(outcome.status(), RevocationStatus::Recorded);
        assert_eq!(
            service
                .supersede_session(DeviceSessionId::from_bytes([0x33; ID_BYTES]), 6)
                .unwrap()
                .status(),
            RevocationStatus::AlreadyRecorded
        );
        let terminal = drain(&mut service, &receipt);
        assert_eq!(terminal.frames()[0].kind(), EventKind::SessionSuperseded);
        clock.advance(31);
        assert_eq!(service.tick().unwrap().reaped_connections(), 1);

        let (mut service, _clock) = make_service();
        let receipt = connect(&mut service);
        let _ = drain(&mut service, &receipt);
        assert_eq!(service.shutdown().unwrap().affected_connections(), 1);
        assert_eq!(
            service.shutdown().unwrap().status(),
            RevocationStatus::AlreadyRecorded
        );
        assert_eq!(
            drain(&mut service, &receipt).frames()[0].kind(),
            EventKind::ServerShutdown
        );
        assert_eq!(
            service.connect(CREDENTIAL, None).unwrap_err(),
            ChannelError::ShuttingDown
        );
    }

    #[test]
    fn clock_is_read_once_per_operation_and_rollback_is_high_water() {
        let (mut service, clock) = make_service();
        let receipt = connect(&mut service);
        assert_eq!(clock.calls(), 1);
        let _ = subscribe(&mut service, &receipt, space("space-fake-1"));
        assert_eq!(clock.calls(), 2);
        let _ = drain(&mut service, &receipt);
        assert_eq!(clock.calls(), 3);
        clock.set(NOW - 500);
        service
            .publish(ServerEvent::PolicyChanged {
                account_id: account("acct-fake-1"),
                policy_version: 4,
            })
            .unwrap();
        assert_eq!(clock.calls(), 4);
        let frames = drain(&mut service, &receipt);
        assert_eq!(frames.frames()[0].effective_at(), NOW);
        clock.set(-1);
        assert_eq!(service.tick().unwrap_err(), ChannelError::ClockInvalid);
    }

    #[test]
    fn entropy_zero_duplicate_redraw_and_cap_fail_closed() {
        let mut random = FakeRandom::new();
        random.queued.extend([
            [0; ID_BYTES],
            [0xaa; ID_BYTES],
            [0; ID_BYTES],
            [0xab; ID_BYTES],
            [0xab; ID_BYTES],
            [0xac; ID_BYTES],
        ]);
        let (mut service, _clock) =
            service_with(WebSocketConfig::default(), FakeAuthority::new(), random);
        let receipt = connect(&mut service);
        let subscription = subscribe(&mut service, &receipt, space("space-fake-1"));
        assert_eq!(subscription.subscription_id().as_bytes(), &[0xac; ID_BYTES]);

        let mut random = FakeRandom::new();
        random.queued.push_back([0xaa; ID_BYTES]);
        random.always = Some([0xaa; ID_BYTES]);
        let (mut service, _clock) =
            service_with(WebSocketConfig::default(), FakeAuthority::new(), random);
        assert_eq!(
            service.connect(CREDENTIAL, None).unwrap_err(),
            ChannelError::EntropyUnavailable
        );
        assert_eq!(service.connection_count(), 0);
    }

    #[test]
    fn audit_ring_cap_and_debug_do_not_leak_ids_or_space() {
        let config = WebSocketConfig {
            max_audit_records: 3,
            ..WebSocketConfig::default()
        };
        let mut authority = FakeAuthority::new();
        authority.binding = binding_with("acct-secret-1", 0x22, 0x33, 0x44, 7, 3, 5000);
        let (mut service, _clock) = service_with(config, authority, FakeRandom::new());
        let receipt = service.connect("credential-secret-1", None).unwrap();
        let _ = subscribe(&mut service, &receipt, space("space-secret-1"));
        for policy in 4..=7 {
            service
                .publish(ServerEvent::PolicyChanged {
                    account_id: account("acct-secret-1"),
                    policy_version: policy,
                })
                .unwrap();
        }
        assert_eq!(service.audit_records().len(), 3);
        let debug = format!(
            "{service:?} {receipt:?} {:?} {:?}",
            drain(&mut service, &receipt),
            service.audit_records()
        );
        assert!(!debug.contains("secret"));
        assert!(!debug.contains("credential-secret-1"));
        assert!(!debug.contains("space-secret-1"));
        assert_eq!(
            ChannelError::AuthorityDenied.adapter_code(),
            "channel_unavailable"
        );
        assert_eq!(
            ChannelError::CapacityExceeded.adapter_code(),
            "channel_unavailable"
        );
    }

    #[test]
    fn sequence_exhaustion_closes_with_reserved_terminal_sequence() {
        let (mut service, _clock) = make_service();
        let receipt = connect(&mut service);
        let _ = drain(&mut service, &receipt);
        let id = receipt.handle().connection_id;
        service.connections.get_mut(&id).unwrap().next_sequence = u64::MAX;
        let outcome = drain(&mut service, &receipt);
        assert_eq!(outcome.frames().len(), 1);
        assert_eq!(outcome.frames()[0].sequence(), u64::MAX);
        assert_eq!(outcome.frames()[0].reason(), ReasonCode::SequenceExhausted);
        assert!(outcome.close_directive().is_some());
    }

    #[test]
    fn security_poc_client_cannot_forge_binding_channel_or_publish_event() {
        let (mut service, _clock) = make_service();
        let receipt = connect(&mut service);
        let _ = drain(&mut service, &receipt);
        // Tên kênh/email/alias bị chặn ở SpaceRef trước authority; frame đóng
        // không có chỗ cho account/session/device/connection/event/payload
        // (doctest compile_fail ở ClientFrame/BindingSnapshot/OutboundFrame).
        for invalid in [
            "private-space-fake-1",
            "presence-space-fake-1",
            "acct-fake-2",
            "user@example.invalid",
        ] {
            if invalid == "acct-fake-2" {
                // Slug hợp lệ về dạng nhưng authority không cấp grant cho
                // binding hiện tại nếu space đó bị deny; ở fake này dùng
                // space-denied để chứng minh binding quyết định, không phải
                // chuỗi client tự khai.
                continue;
            }
            assert!(SpaceRef::new(invalid).is_err(), "{invalid}");
        }
        assert_eq!(service.authority.authorize_calls, 0);
        assert_eq!(
            service
                .handle_client_frame(
                    receipt.handle(),
                    ClientFrame::subscribe(space("space-denied-1")),
                )
                .unwrap_err(),
            ChannelError::AuthorityDenied
        );
        assert_eq!(service.authority.authorize_calls, 1);
        assert_eq!(service.subscription_count(), 0);
        assert_eq!(
            service
                .handle_client_frame(
                    receipt.handle(),
                    ClientFrame::unsubscribe(
                        SubscriptionId::try_from_bytes([0x99; ID_BYTES]).unwrap(),
                    ),
                )
                .unwrap_err()
                .adapter_code(),
            "channel_unavailable"
        );
    }

    #[test]
    fn security_poc_malformed_zero_authority_valid_exactly_one() {
        let (mut service, _clock) = make_service();
        assert_eq!(
            service.connect("bad", None).unwrap_err(),
            ChannelError::Malformed
        );
        assert_eq!(
            service
                .connect("credential@example.invalid", None)
                .unwrap_err(),
            ChannelError::Malformed
        );
        assert_eq!(service.authority.authenticate_calls, 0);
        let receipt = connect(&mut service);
        assert_eq!(service.authority.authenticate_calls, 1);
        assert!(SpaceRef::new("private-space-fake-1").is_err());
        assert_eq!(service.authority.authorize_calls, 0);
        let _ = subscribe(&mut service, &receipt, space("space-fake-1"));
        assert_eq!(service.authority.authorize_calls, 1);
        let _ = drain(&mut service, &receipt);
        // Ping/poll/tick trước hạn revalidate không gọi authority thừa.
        assert!(matches!(
            service
                .handle_client_frame(receipt.handle(), ClientFrame::ping())
                .unwrap(),
            ClientFrameOutcome::Pong(_)
        ));
        assert_eq!(service.authority.revalidate_calls, 0);
        assert_eq!(service.authority.revalidate_space_calls, 0);
    }

    #[test]
    fn security_poc_duplicate_subscribe_reauthorize_denied_closes_and_unsubscribe_other_generic() {
        let (mut service, _clock) = make_service();
        let first = connect(&mut service);
        let second = connect(&mut service);
        let _ = drain(&mut service, &first);
        let _ = drain(&mut service, &second);
        let subscription = subscribe(&mut service, &first, space("space-fake-1"));
        // Unsubscribe ID của connection khác: generic, không đóng của nạn nhân.
        assert_eq!(
            service
                .handle_client_frame(
                    second.handle(),
                    ClientFrame::unsubscribe(subscription.subscription_id()),
                )
                .unwrap_err(),
            ChannelError::ChannelUnavailable
        );
        assert_eq!(service.subscription_count(), 1);
        // Subscribe trùng reauthorize đúng một lần và cập nhật grant.
        service.authority.grant_space_epoch = 8;
        service.authority.grant_lease_epoch = 3;
        let updated = subscribe(&mut service, &first, space("space-fake-1"));
        assert_eq!(updated.subscription_id(), subscription.subscription_id());
        assert_eq!(service.authority.authorize_calls, 2);
        // Reauthorize bị từ chối thì subscription hiện tại đóng terminal.
        service
            .authority
            .authorize_results
            .push_back(Err(AuthorityError::Denied));
        assert_eq!(
            service
                .handle_client_frame(
                    first.handle(),
                    ClientFrame::subscribe(space("space-fake-1")),
                )
                .unwrap_err(),
            ChannelError::AuthorityDenied
        );
        assert_eq!(service.authority.authorize_calls, 3);
        assert_eq!(service.subscription_count(), 0);
        let frames = drain(&mut service, &first);
        assert_eq!(frames.frames().len(), 1);
        assert_eq!(frames.frames()[0].kind(), EventKind::SpaceAccessRevoked);
        assert_eq!(frames.frames()[0].reason(), ReasonCode::RevalidationDenied);
    }

    #[test]
    fn security_poc_revoke_terminal_exactly_once_and_no_event_after_closing() {
        let (mut service, clock) = make_service();
        let receipt = connect(&mut service);
        let _ = subscribe(&mut service, &receipt, space("space-fake-1"));
        service
            .publish(ServerEvent::PolicyChanged {
                account_id: account("acct-fake-1"),
                policy_version: 4,
            })
            .unwrap();
        let outcome = service
            .revoke_account(&account("acct-fake-1"), 8, 4)
            .unwrap();
        assert_eq!(outcome.status(), RevocationStatus::Recorded);
        assert_eq!(outcome.affected_connections(), 1);
        assert_eq!(outcome.close_directives().len(), 1);
        // Terminal chiếm hàng đợi: hint chờ trước đó bị bỏ, đúng một khung.
        let terminal = drain(&mut service, &receipt);
        assert_eq!(terminal.frames().len(), 1);
        assert_eq!(terminal.frames()[0].kind(), EventKind::AccountRevoked);
        assert_eq!(terminal.frames()[0].sequence(), 3);
        assert!(terminal.close_directive().is_some());
        // Lặp revoke: AlreadyRecorded, không sequence/terminal hai.
        let repeat = service
            .revoke_account(&account("acct-fake-1"), 8, 4)
            .unwrap();
        assert_eq!(repeat.status(), RevocationStatus::AlreadyRecorded);
        assert_eq!(repeat.affected_connections(), 0);
        assert!(drain(&mut service, &receipt).frames().is_empty());
        // Sau Closing không event khác, client frame bị từ chối.
        assert_eq!(
            service
                .publish(ServerEvent::PolicyChanged {
                    account_id: account("acct-fake-1"),
                    policy_version: 5,
                })
                .unwrap()
                .status(),
            PublishStatus::NoTargets
        );
        assert_eq!(
            service
                .handle_client_frame(receipt.handle(), ClientFrame::ping())
                .unwrap_err(),
            ChannelError::ConnectionClosing
        );
        // Grace 30 giây rồi reap; sau reap handle không còn dùng được.
        clock.advance(29);
        assert_eq!(service.tick().unwrap().reaped_connections(), 0);
        clock.advance(1);
        assert_eq!(service.tick().unwrap().reaped_connections(), 1);
        assert_eq!(
            service.poll(receipt.handle()).unwrap_err(),
            ChannelError::ChannelUnavailable
        );
    }

    #[test]
    fn security_poc_stale_epoch_policy_lease_renewed_after_revoke_rejected_fresh_grant_resubscribes()
     {
        let (mut service, _clock) = make_service();
        let receipt = connect(&mut service);
        let _ = drain(&mut service, &receipt);
        let first = subscribe(&mut service, &receipt, space("space-fake-1"));
        service.revoke_space(&space("space-fake-1"), 8, 4).unwrap();
        assert_eq!(service.subscription_count(), 0);
        let _ = drain(&mut service, &receipt);
        // Grant cũ epoch/policy không hồi sinh.
        assert_eq!(
            service
                .handle_client_frame(
                    receipt.handle(),
                    ClientFrame::subscribe(space("space-fake-1")),
                )
                .unwrap_err(),
            ChannelError::StaleFence
        );
        // Lease renewed sau revoke không hồi sinh subscription đã đóng.
        assert_eq!(
            service
                .publish(ServerEvent::LeaseRenewed {
                    space: space("space-fake-1"),
                    lease_epoch: 3,
                    lease_expires_at: 3500,
                })
                .unwrap()
                .status(),
            PublishStatus::NoTargets
        );
        assert_eq!(service.subscription_count(), 0);
        // Grant tươi vượt fence epoch + policy mới subscribe lại, ID mới.
        service.authority.grant_space_epoch = 8;
        service.authority.grant_policy_version = 4;
        service.authority.grant_lease_epoch = 3;
        let fresh = subscribe(&mut service, &receipt, space("space-fake-1"));
        assert_ne!(fresh.subscription_id(), first.subscription_id());
        // Sự kiện cũ bị stale/dedupe.
        assert_eq!(
            service
                .publish(ServerEvent::PolicyChanged {
                    account_id: account("acct-fake-1"),
                    policy_version: 3,
                })
                .unwrap()
                .status(),
            PublishStatus::StaleRejected
        );
        service.expire_lease(&space("space-fake-1"), 4).unwrap();
        assert_eq!(service.subscription_count(), 0);
        assert_eq!(
            service
                .publish(ServerEvent::LeaseRenewed {
                    space: space("space-fake-1"),
                    lease_epoch: 4,
                    lease_expires_at: 3600,
                })
                .unwrap()
                .status(),
            PublishStatus::StaleRejected
        );
        assert_eq!(service.subscription_count(), 0);
    }

    #[test]
    fn security_poc_revalidate_denied_unavailable_panic_fail_closed_no_queued_event() {
        // Denied ở tick.
        let (mut service, clock) = make_service();
        let receipt = connect(&mut service);
        let _ = subscribe(&mut service, &receipt, space("space-fake-1"));
        let _ = drain(&mut service, &receipt);
        service
            .publish(ServerEvent::PolicyChanged {
                account_id: account("acct-fake-1"),
                policy_version: 4,
            })
            .unwrap();
        service
            .authority
            .revalidate_results
            .push_back(Err(AuthorityError::Denied));
        clock.advance(60);
        let tick = service.tick().unwrap();
        assert_eq!(tick.closed_connections(), 1);
        assert_eq!(service.authority.revalidate_calls, 1);
        let terminal = drain(&mut service, &receipt);
        assert_eq!(terminal.frames().len(), 1);
        assert_eq!(terminal.frames()[0].kind(), EventKind::SessionRevoked);
        assert_eq!(
            terminal.frames()[0].reason(),
            ReasonCode::RevalidationDenied
        );

        // Unavailable ở poll cũng fail-closed, chỉ terminal.
        let (mut service, clock) = make_service();
        let receipt = connect(&mut service);
        let _ = drain(&mut service, &receipt);
        service
            .authority
            .revalidate_results
            .push_back(Err(AuthorityError::Unavailable));
        clock.advance(60);
        let terminal = drain(&mut service, &receipt);
        assert_eq!(terminal.frames().len(), 1);
        assert_eq!(
            terminal.frames()[0].reason(),
            ReasonCode::AuthorityUnavailable
        );
        assert!(terminal.close_directive().is_some());

        // Snapshot epoch lùi bị đóng.
        let (mut service, clock) = make_service();
        let receipt = connect(&mut service);
        let _ = drain(&mut service, &receipt);
        let mut regressed = binding();
        regressed.account_epoch = 6;
        service
            .authority
            .revalidate_results
            .push_back(Ok(regressed));
        clock.advance(60);
        let terminal = drain(&mut service, &receipt);
        assert_eq!(terminal.frames()[0].kind(), EventKind::SessionRevoked);

        // Space revalidate denied chỉ đóng subscription.
        let (mut service, clock) = make_service();
        let receipt = connect(&mut service);
        let _ = subscribe(&mut service, &receipt, space("space-fake-1"));
        let _ = subscribe(&mut service, &receipt, space("space-fake-2"));
        let _ = drain(&mut service, &receipt);
        service
            .authority
            .revalidate_space_results
            .push_back(Err(AuthorityError::Denied));
        clock.advance(60);
        let frames = drain(&mut service, &receipt);
        assert_eq!(service.authority.revalidate_calls, 1);
        assert_eq!(service.authority.revalidate_space_calls, 2);
        assert_eq!(service.subscription_count(), 1);
        assert_eq!(frames.frames().len(), 1);
        assert_eq!(frames.frames()[0].kind(), EventKind::SpaceAccessRevoked);
        assert!(frames.close_directive().is_none());

        // Panic revalidate: Closing, không giao hint đang chờ.
        let (mut service, clock) = make_service();
        let receipt = connect(&mut service);
        let _ = drain(&mut service, &receipt);
        service
            .publish(ServerEvent::PolicyChanged {
                account_id: account("acct-fake-1"),
                policy_version: 4,
            })
            .unwrap();
        service.authority.panic_revalidate = true;
        clock.advance(60);
        let handle = receipt.handle().clone();
        let result = catch_unwind(AssertUnwindSafe(|| service.poll(&handle)));
        assert!(result.is_err());
        service.authority.panic_revalidate = false;
        let terminal = drain(&mut service, &receipt);
        assert_eq!(terminal.frames().len(), 1);
        assert_eq!(terminal.frames()[0].kind(), EventKind::SessionRevoked);
        assert_eq!(
            terminal.frames()[0].reason(),
            ReasonCode::AuthorityUnavailable
        );

        // Panic connect không tạo connection; panic authorize trùng đóng sub.
        let (mut service, _clock) = make_service();
        service.authority.panic_authenticate = true;
        let result = catch_unwind(AssertUnwindSafe(|| service.connect(CREDENTIAL, None)));
        assert!(result.is_err());
        assert_eq!(service.connection_count(), 0);
        service.authority.panic_authenticate = false;
        let receipt = connect(&mut service);
        let _ = subscribe(&mut service, &receipt, space("space-fake-1"));
        let _ = drain(&mut service, &receipt);
        service.authority.panic_authorize = true;
        let handle = receipt.handle().clone();
        let result = catch_unwind(AssertUnwindSafe(|| {
            service.handle_client_frame(&handle, ClientFrame::subscribe(space("space-fake-1")))
        }));
        assert!(result.is_err());
        assert_eq!(service.subscription_count(), 0);
    }

    #[test]
    fn security_poc_backpressure_gap_resync_and_terminal_occupies_queue() {
        let config = WebSocketConfig {
            max_queue_frames_per_connection: 3,
            max_poll_batch: 2,
            ..WebSocketConfig::default()
        };
        let (mut service, _clock) = service_with(config, FakeAuthority::new(), FakeRandom::new());
        let receipt = connect(&mut service);
        let _ = subscribe(&mut service, &receipt, space("space-fake-1"));
        let _ = drain(&mut service, &receipt);
        service
            .publish(ServerEvent::PolicyChanged {
                account_id: account("acct-fake-1"),
                policy_version: 4,
            })
            .unwrap();
        service
            .publish(ServerEvent::EpochChanged {
                account_id: account("acct-fake-1"),
                effective_epoch: 8,
            })
            .unwrap();
        service
            .publish(ServerEvent::CoOnlineChanged {
                space: space("space-fake-1"),
                event_epoch: 8,
                state: CoOnlineState::CoOnline,
            })
            .unwrap();
        let gap = service
            .publish(ServerEvent::LeaseExpiring {
                space: space("space-fake-1"),
                lease_epoch: 2,
                lease_expires_at: 3000,
            })
            .unwrap();
        assert_eq!(gap.status(), PublishStatus::GapRecorded);
        let first = drain(&mut service, &receipt);
        assert_eq!(
            first
                .frames()
                .iter()
                .map(OutboundFrame::sequence)
                .collect::<Vec<_>>(),
            vec![2, 3]
        );
        let second = drain(&mut service, &receipt);
        assert_eq!(
            second
                .frames()
                .iter()
                .map(|frame| (frame.sequence(), frame.kind()))
                .collect::<Vec<_>>(),
            vec![
                (4, EventKind::CoOnlineChanged),
                (5, EventKind::ResyncRequired)
            ]
        );
        assert_eq!(second.frames()[1].reason(), ReasonCode::Backpressure);

        // Terminal chiếm hàng đợi đầy.
        service
            .publish(ServerEvent::PolicyChanged {
                account_id: account("acct-fake-1"),
                policy_version: 5,
            })
            .unwrap();
        service
            .publish(ServerEvent::EpochChanged {
                account_id: account("acct-fake-1"),
                effective_epoch: 9,
            })
            .unwrap();
        service
            .publish(ServerEvent::CoOnlineChanged {
                space: space("space-fake-1"),
                event_epoch: 9,
                state: CoOnlineState::Alone,
            })
            .unwrap();
        service
            .revoke_session(DeviceSessionId::from_bytes([0x33; ID_BYTES]), 6)
            .unwrap();
        let terminal = drain(&mut service, &receipt);
        assert_eq!(terminal.frames().len(), 1);
        assert_eq!(terminal.frames()[0].kind(), EventKind::SessionRevoked);
        assert_eq!(terminal.frames()[0].sequence(), 9);
    }

    #[test]
    fn security_poc_reconnect_cursor_other_restart_offline_revoke_no_replay() {
        let (mut service, _clock) = make_service();
        let receipt = connect(&mut service);
        let _ = subscribe(&mut service, &receipt, space("space-fake-1"));
        service
            .publish(ServerEvent::PolicyChanged {
                account_id: account("acct-fake-1"),
                policy_version: 4,
            })
            .unwrap();
        let polled = drain(&mut service, &receipt);
        assert_eq!(polled.cursor().last_sequence(), 2);
        let cursor = service
            .disconnect(receipt.handle())
            .unwrap()
            .cursor()
            .clone();
        // Thu hồi khi offline: reconnect binding cũ bị fence dù authority Ok.
        service
            .revoke_account(&account("acct-fake-1"), 8, 4)
            .unwrap();
        assert_eq!(
            service
                .connect(CREDENTIAL, Some(cursor.clone()))
                .unwrap_err(),
            ChannelError::StaleFence
        );
        // Binding tươi epoch/policy: auth lại, khung đầu Resync, không replay,
        // subscription cũ không tự hồi sinh.
        service.authority.binding = binding_with("acct-fake-1", 0x22, 0x34, 0x44, 8, 4, 5000);
        service.authority.grant_policy_version = 4;
        let reconnected = service.connect(CREDENTIAL, Some(cursor.clone())).unwrap();
        assert_eq!(service.subscription_count(), 0);
        let first = drain(&mut service, &reconnected);
        assert_eq!(first.frames().len(), 1);
        assert_eq!(first.frames()[0].sequence(), 1);
        assert_eq!(first.frames()[0].kind(), EventKind::ResyncRequired);
        assert_eq!(first.frames()[0].reason(), ReasonCode::ReconnectGap);
        assert_eq!(first.frames()[0].effective_epoch(), Some(8));
        // Cursor dùng lại bị generic.
        assert_eq!(
            service
                .connect(CREDENTIAL, Some(cursor.clone()))
                .unwrap_err(),
            ChannelError::CursorInvalid
        );
        // Cursor của binding khác bị generic.
        let other_cursor = {
            service.authority.binding = binding_with("acct-fake-2", 0x23, 0x35, 0x45, 8, 4, 5000);
            let other = connect(&mut service);
            let _ = drain(&mut service, &other);
            service.disconnect(other.handle()).unwrap().cursor().clone()
        };
        service.authority.binding = binding_with("acct-fake-1", 0x22, 0x36, 0x44, 8, 4, 5000);
        assert_eq!(
            service.connect(CREDENTIAL, Some(other_cursor)).unwrap_err(),
            ChannelError::CursorInvalid
        );
        // Restart service: cursor instance cũ bị generic.
        let mut authority = FakeAuthority::new();
        authority.binding = binding_with("acct-fake-1", 0x22, 0x34, 0x44, 8, 4, 5000);
        let (mut restarted, _clock) = service_with(
            WebSocketConfig::default(),
            authority,
            FakeRandom::starting_at(100),
        );
        assert_eq!(
            restarted.connect(CREDENTIAL, Some(cursor)).unwrap_err(),
            ChannelError::CursorInvalid
        );
        assert_eq!(restarted.connection_count(), 0);
    }

    #[test]
    fn security_poc_caps_rate_ping_idle_expiry_no_evict_or_extend() {
        // Trần session/total: từ chối mới, connection cũ không bị evict.
        let config = WebSocketConfig {
            max_total_connections: 2,
            max_connections_per_session: 2,
            ..WebSocketConfig::default()
        };
        let (mut service, _clock) = service_with(config, FakeAuthority::new(), FakeRandom::new());
        let first = connect(&mut service);
        let _second = connect(&mut service);
        assert_eq!(
            service.connect(CREDENTIAL, None).unwrap_err(),
            ChannelError::CapacityExceeded
        );
        assert_eq!(service.authority.authenticate_calls, 3);
        assert!(matches!(
            service
                .handle_client_frame(first.handle(), ClientFrame::ping())
                .unwrap(),
            ClientFrameOutcome::Pong(_)
        ));

        // Trần subscription + subscribe rate.
        let config = WebSocketConfig {
            max_subscriptions_per_connection: 1,
            subscribe_rate_limit: 2,
            ..WebSocketConfig::default()
        };
        let (mut service, clock) = service_with(config, FakeAuthority::new(), FakeRandom::new());
        let receipt = connect(&mut service);
        let _ = subscribe(&mut service, &receipt, space("space-fake-1"));
        assert_eq!(
            service
                .handle_client_frame(
                    receipt.handle(),
                    ClientFrame::subscribe(space("space-fake-2")),
                )
                .unwrap_err(),
            ChannelError::CapacityExceeded
        );
        assert_eq!(service.subscription_count(), 1);
        assert_eq!(
            service
                .handle_client_frame(
                    receipt.handle(),
                    ClientFrame::subscribe(space("space-fake-1")),
                )
                .unwrap_err(),
            ChannelError::RateLimited
        );
        assert_eq!(service.subscription_count(), 1);
        clock.advance(61);
        let _ = subscribe(&mut service, &receipt, space("space-fake-1"));

        // Connect rate sau auth.
        let config = WebSocketConfig {
            connect_rate_limit: 2,
            ..WebSocketConfig::default()
        };
        let (mut service, clock) = service_with(config, FakeAuthority::new(), FakeRandom::new());
        for _ in 0..2 {
            let receipt = connect(&mut service);
            let _ = service.disconnect(receipt.handle()).unwrap();
        }
        assert_eq!(
            service.connect(CREDENTIAL, None).unwrap_err(),
            ChannelError::RateLimited
        );
        assert_eq!(service.authority.authenticate_calls, 3);
        clock.advance(61);
        let _ = connect(&mut service);

        // Ping cách 1 giây, không kéo session/lease/grant.
        let mut authority = FakeAuthority::new();
        authority.binding.session_expires_at = 1500;
        authority.grant_expires_at = 1200;
        authority.grant_lease_expires_at = Some(1150);
        let (mut service, clock) =
            service_with(WebSocketConfig::default(), authority, FakeRandom::new());
        let receipt = connect(&mut service);
        assert_eq!(receipt.expires_at(), 1500);
        let _ = subscribe(&mut service, &receipt, space("space-fake-1"));
        let _ = drain(&mut service, &receipt);
        let pong = match service
            .handle_client_frame(receipt.handle(), ClientFrame::ping())
            .unwrap()
        {
            ClientFrameOutcome::Pong(pong) => pong,
            other => panic!("expected pong, got {other:?}"),
        };
        assert_eq!(pong.connection_expires_at(), 1500);
        assert_eq!(
            service
                .handle_client_frame(receipt.handle(), ClientFrame::ping())
                .unwrap_err(),
            ChannelError::RateLimited
        );
        clock.set(1100);
        let _ = service
            .handle_client_frame(receipt.handle(), ClientFrame::ping())
            .unwrap();
        clock.set(1150);
        let tick = service.tick().unwrap();
        assert_eq!(tick.closed_subscriptions(), 1);
        assert_eq!(service.subscription_count(), 0);
        let frames = drain(&mut service, &receipt);
        assert_eq!(frames.frames()[0].kind(), EventKind::LeaseExpired);

        // Idle đúng mốc đóng; ping trước đó không kéo expiry.
        let (mut service, clock) = make_service();
        let receipt = connect(&mut service);
        let _ = drain(&mut service, &receipt);
        clock.set(NOW + 119);
        // Revalidate đến hạn chạy trong ping, idle được reset bởi ping này.
        let _ = service
            .handle_client_frame(receipt.handle(), ClientFrame::ping())
            .unwrap();
        clock.set(NOW + 119 + 120);
        let tick = service.tick().unwrap();
        assert_eq!(tick.closed_connections(), 1);
        let terminal = drain(&mut service, &receipt);
        assert_eq!(terminal.frames()[0].reason(), ReasonCode::IdleTimeout);
    }

    #[test]
    fn security_poc_constant_authority_ok_still_issues_binding_and_grant() {
        // GIỚI HẠN giữ nguyên: authority hằng Ok vẫn cấp binding/grant. Chỉ
        // authority production đã duyệt, đọc store nguyên tử, mới được tiêm.
        let mut authority = FakeAuthority::new();
        authority.constant_ok = true;
        let (mut service, _clock) =
            service_with(WebSocketConfig::default(), authority, FakeRandom::new());
        let receipt = service.connect("credential-anything-1", None).unwrap();
        let _ = subscribe(&mut service, &receipt, space("space-denied-1"));
        assert_eq!(service.connection_count(), 1);
        assert_eq!(service.subscription_count(), 1);
    }

    #[test]
    fn security_poc_two_instances_without_shared_store_do_not_see_revocation() {
        // GIỚI HẠN giữ nguyên: hai instance không chia sẻ store/fence thì
        // thu hồi ở instance này không đóng connection ở instance kia.
        let (mut first_service, _clock) = make_service();
        let (mut second_service, _clock) = service_with(
            WebSocketConfig::default(),
            FakeAuthority::new(),
            FakeRandom::starting_at(100),
        );
        let first = connect(&mut first_service);
        let second = connect(&mut second_service);
        let _ = drain(&mut first_service, &first);
        let _ = drain(&mut second_service, &second);
        first_service
            .revoke_account(&account("acct-fake-1"), 8, 4)
            .unwrap();
        assert_eq!(
            drain(&mut first_service, &first).frames()[0].kind(),
            EventKind::AccountRevoked
        );
        assert!(drain(&mut second_service, &second).frames().is_empty());
        let _ = subscribe(&mut second_service, &second, space("space-fake-1"));
        assert_eq!(second_service.subscription_count(), 1);
    }

    #[test]
    fn security_poc_adapter_ignoring_close_directive_keeps_socket_but_service_closing_and_reaps() {
        // GIỚI HẠN giữ nguyên: adapter bỏ CloseDirective thì socket thật vẫn
        // mở ở lớp vận chuyển; service chỉ bảo đảm Closing + reap sau grace.
        let (mut service, clock) = make_service();
        let receipt = connect(&mut service);
        let _ = drain(&mut service, &receipt);
        let outcome = service
            .revoke_session(DeviceSessionId::from_bytes([0x33; ID_BYTES]), 6)
            .unwrap();
        assert_eq!(outcome.close_directives().len(), 1);
        // Adapter cố tình không disconnect/đóng socket.
        assert_eq!(
            service
                .handle_client_frame(receipt.handle(), ClientFrame::ping())
                .unwrap_err(),
            ChannelError::ConnectionClosing
        );
        assert_eq!(
            service
                .publish(ServerEvent::PolicyChanged {
                    account_id: account("acct-fake-1"),
                    policy_version: 4,
                })
                .unwrap()
                .status(),
            PublishStatus::NoTargets
        );
        clock.advance(30);
        assert_eq!(service.tick().unwrap().reaped_connections(), 1);
        assert_eq!(service.connection_count(), 0);
    }

    #[test]
    fn revoke_device_credential_account_fanout_closing_all_targets() {
        let (mut service, _clock) = make_service();
        let first = connect(&mut service);
        service.authority.binding = binding_with("acct-fake-1", 0x23, 0x34, 0x45, 7, 3, 5000);
        let second = connect(&mut service);
        service.authority.binding = binding_with("acct-fake-2", 0x24, 0x35, 0x46, 7, 3, 5000);
        let third = connect(&mut service);
        let _ = drain(&mut service, &first);
        let _ = drain(&mut service, &second);
        let _ = drain(&mut service, &third);

        let outcome = service
            .revoke_device(DeviceId::from_bytes([0x22; ID_BYTES]), 4)
            .unwrap();
        assert_eq!(outcome.affected_connections(), 1);
        assert_eq!(
            drain(&mut service, &first).frames()[0].kind(),
            EventKind::DeviceRevoked
        );
        assert!(matches!(
            service
                .handle_client_frame(second.handle(), ClientFrame::ping())
                .unwrap(),
            ClientFrameOutcome::Pong(_)
        ));

        let outcome = service
            .revoke_credential(&CredentialId::from_bytes(vec![0x45; 8]).unwrap(), 3)
            .unwrap();
        assert_eq!(outcome.affected_connections(), 1);
        assert_eq!(
            drain(&mut service, &second).frames()[0].kind(),
            EventKind::CredentialRevoked
        );
        assert!(matches!(
            service
                .handle_client_frame(third.handle(), ClientFrame::ping())
                .unwrap(),
            ClientFrameOutcome::Pong(_)
        ));

        // Fanout account: mọi đích chuyển Closing trước thông báo.
        let (mut service, _clock) = make_service();
        let first = connect(&mut service);
        service.authority.binding = binding_with("acct-fake-1", 0x23, 0x34, 0x45, 7, 3, 5000);
        let second = connect(&mut service);
        service.authority.binding = binding_with("acct-fake-2", 0x24, 0x35, 0x46, 7, 3, 5000);
        let third = connect(&mut service);
        let outcome = service
            .revoke_account(&account("acct-fake-1"), 8, 4)
            .unwrap();
        assert_eq!(outcome.affected_connections(), 2);
        assert_eq!(outcome.close_directives().len(), 2);
        for receipt in [&first, &second] {
            let terminal = drain(&mut service, receipt);
            assert_eq!(terminal.frames().len(), 1);
            assert_eq!(terminal.frames()[0].kind(), EventKind::AccountRevoked);
            assert!(terminal.close_directive().is_some());
        }
        assert!(matches!(
            service
                .handle_client_frame(third.handle(), ClientFrame::ping())
                .unwrap(),
            ClientFrameOutcome::Pong(_)
        ));
    }

    #[test]
    fn security_poc_fence_cap_evicts_dedupe_tombstone_offline_revoke_survives_cleanup() {
        // Trần nhỏ lấp đầy dedupe + tombstone: fence thu hồi offline vẫn
        // ghi được bằng cách evict dedupe cũ nhất, không báo Recorded suông.
        let config = WebSocketConfig {
            max_tombstones: 3,
            ..WebSocketConfig::default()
        };
        let (mut service, clock) = service_with(config, FakeAuthority::new(), FakeRandom::new());
        let receipt = connect(&mut service);
        let _ = drain(&mut service, &receipt);
        let _ = service.disconnect(receipt.handle()).unwrap();
        // Lấp dedupe bằng LeaseExpiring (co-online nay ghi fence riêng,
        // không còn là dedupe filler).
        for space_ref in ["space-fake-1", "space-fake-2"] {
            service
                .publish(ServerEvent::LeaseExpiring {
                    space: space(space_ref),
                    lease_epoch: 2,
                    lease_expires_at: 3000,
                })
                .unwrap();
        }
        assert_eq!(service.tombstone_usage(), 3);
        assert_eq!(service.event_dedupe.len(), 2);
        assert_eq!(service.tombstones.len(), 1);

        clock.advance(100);
        let outcome = service
            .revoke_account(&account("acct-fake-1"), 8, 4)
            .unwrap();
        assert_eq!(outcome.status(), RevocationStatus::Recorded);
        assert_eq!(outcome.affected_connections(), 0);
        // Evict đúng một dedupe cũ nhất; tombstone còn giữ, fence đã ghi.
        assert_eq!(service.event_dedupe.len(), 1);
        assert_eq!(service.tombstones.len(), 1);
        assert_eq!(service.account_fences.len(), 1);
        assert_eq!(service.tombstone_usage(), 3);
        // Reconnect binding cũ bị fence từ chối dù authority trả Ok.
        assert_eq!(
            service.connect(CREDENTIAL, None).unwrap_err(),
            ChannelError::StaleFence
        );

        // Cleanup sau khi dedupe/tombstone hết hạn nhưng fence chưa hết:
        // fence sống sót, binding cũ vẫn bị từ chối, binding tươi bằng
        // fence (epoch/policy sau xoay) được nhận.
        clock.set(NOW + 901);
        let tick = service.tick().unwrap();
        assert!(tick.cleaned_records() >= 2);
        assert_eq!(service.tombstone_usage(), 1);
        assert_eq!(
            service.connect(CREDENTIAL, None).unwrap_err(),
            ChannelError::StaleFence
        );
        service.authority.binding = binding_with("acct-fake-1", 0x22, 0x34, 0x44, 8, 4, 5000);
        let fresh = connect(&mut service);
        assert_eq!(
            drain(&mut service, &fresh).frames()[0].kind(),
            EventKind::ResyncRequired
        );

        // Hết dedupe để evict thì fence evict tombstone; cursor của
        // tombstone đã evict thành generic invalid (fail-closed).
        let config = WebSocketConfig {
            max_tombstones: 2,
            ..WebSocketConfig::default()
        };
        let (mut service, _clock) = service_with(config, FakeAuthority::new(), FakeRandom::new());
        let receipt = connect(&mut service);
        let _ = drain(&mut service, &receipt);
        let cursor = service
            .disconnect(receipt.handle())
            .unwrap()
            .cursor()
            .clone();
        service
            .publish(ServerEvent::LeaseExpiring {
                space: space("space-fake-1"),
                lease_epoch: 2,
                lease_expires_at: 3000,
            })
            .unwrap();
        assert_eq!(service.tombstone_usage(), 2);
        assert_eq!(
            service
                .revoke_account(&account("acct-fake-2"), 8, 4)
                .unwrap()
                .status(),
            RevocationStatus::Recorded
        );
        assert_eq!(service.event_dedupe.len(), 0);
        assert_eq!(service.tombstones.len(), 1);
        assert_eq!(
            service
                .revoke_account(&account("acct-fake-3"), 8, 4)
                .unwrap()
                .status(),
            RevocationStatus::Recorded
        );
        assert_eq!(service.tombstones.len(), 0);
        assert_eq!(service.account_fences.len(), 2);
        assert_eq!(
            service.connect(CREDENTIAL, Some(cursor)).unwrap_err(),
            ChannelError::CursorInvalid
        );
    }

    #[test]
    fn security_poc_fence_and_dedupe_not_recorded_when_cap_full_of_fences() {
        // Trần đầy toàn fence còn hạn: không evict fence khác, báo
        // FenceNotRecorded phân biệt, đích sống vẫn đóng, retry sau
        // cleanup mới Recorded.
        let config = WebSocketConfig {
            max_tombstones: 2,
            ..WebSocketConfig::default()
        };
        let (mut service, clock) = service_with(config, FakeAuthority::new(), FakeRandom::new());
        let receipt = connect(&mut service);
        let _ = subscribe(&mut service, &receipt, space("space-fake-1"));
        let _ = drain(&mut service, &receipt);
        service
            .revoke_account(&account("acct-fake-2"), 8, 4)
            .unwrap();
        service
            .revoke_account(&account("acct-fake-3"), 8, 4)
            .unwrap();
        assert_eq!(service.tombstone_usage(), 2);

        let outcome = service
            .revoke_account(&account("acct-fake-1"), 8, 4)
            .unwrap();
        assert_eq!(outcome.status(), RevocationStatus::FenceNotRecorded);
        assert_eq!(outcome.affected_connections(), 1);
        assert_eq!(outcome.affected_subscriptions(), 1);
        assert_eq!(service.account_fences.len(), 2);
        let terminal = drain(&mut service, &receipt);
        assert_eq!(terminal.frames()[0].kind(), EventKind::AccountRevoked);
        // Lặp lại vẫn FenceNotRecorded, không giả AlreadyRecorded/Recorded.
        let repeat = service
            .revoke_account(&account("acct-fake-1"), 8, 4)
            .unwrap();
        assert_eq!(repeat.status(), RevocationStatus::FenceNotRecorded);
        assert_eq!(repeat.affected_connections(), 0);
        // Publish cần fence/dedupe cũng báo phân biệt, không publish suông.
        assert_eq!(
            service
                .publish(ServerEvent::PolicyChanged {
                    account_id: account("acct-fake-1"),
                    policy_version: 5,
                })
                .unwrap()
                .status(),
            PublishStatus::FenceNotRecorded
        );
        assert_eq!(
            service
                .publish(ServerEvent::CoOnlineChanged {
                    space: space("space-fake-1"),
                    event_epoch: 9,
                    state: CoOnlineState::CoOnline,
                })
                .unwrap()
                .status(),
            // Fence co-online không ghi được khi trần đầy toàn fence.
            PublishStatus::FenceNotRecorded
        );

        // Cập nhật fence đã có tại chỗ không tốn slot: trần đầy vẫn ghi.
        assert_eq!(
            service
                .revoke_account(&account("acct-fake-2"), 9, 3)
                .unwrap()
                .status(),
            RevocationStatus::Recorded
        );
        assert_eq!(service.tombstone_usage(), 2);

        clock.advance(901);
        let _ = service.tick().unwrap();
        assert_eq!(
            service
                .revoke_account(&account("acct-fake-1"), 8, 4)
                .unwrap()
                .status(),
            RevocationStatus::Recorded
        );
        assert_eq!(
            service.connect(CREDENTIAL, None).unwrap_err(),
            ChannelError::StaleFence
        );

        // Dedupe không ghi được thì không publish và không mutate grant.
        let config = WebSocketConfig {
            max_tombstones: 2,
            ..WebSocketConfig::default()
        };
        let (mut service, _clock) = service_with(config, FakeAuthority::new(), FakeRandom::new());
        let receipt = connect(&mut service);
        let _ = subscribe(&mut service, &receipt, space("space-fake-1"));
        let _ = drain(&mut service, &receipt);
        service
            .revoke_account(&account("acct-fake-2"), 8, 4)
            .unwrap();
        service
            .revoke_account(&account("acct-fake-3"), 8, 4)
            .unwrap();
        let outcome = service
            .publish(ServerEvent::LeaseRenewed {
                space: space("space-fake-1"),
                lease_epoch: 3,
                lease_expires_at: 3500,
            })
            .unwrap();
        assert_eq!(outcome.status(), PublishStatus::DedupeNotRecorded);
        assert_eq!(outcome.affected_connections(), 0);
        assert!(drain(&mut service, &receipt).frames().is_empty());
        assert_eq!(service.subscription_count(), 1);
        let grant_lease_epoch = service
            .connections
            .values()
            .flat_map(|record| record.subscriptions.values())
            .map(|subscription| subscription.grant.lease_epoch)
            .collect::<Vec<_>>();
        assert_eq!(grant_lease_epoch, vec![2]);
        // Lặp lại vẫn DedupeNotRecorded, không thành AlreadyRecorded giả.
        assert_eq!(
            service
                .publish(ServerEvent::LeaseRenewed {
                    space: space("space-fake-1"),
                    lease_epoch: 3,
                    lease_expires_at: 3500,
                })
                .unwrap()
                .status(),
            PublishStatus::DedupeNotRecorded
        );
    }

    #[test]
    fn dedupe_cap_evicts_oldest_and_fence_dedupe_reserve_is_atomic() {
        // Dedupe đầy: ghi dedupe mới evict dedupe cũ nhất, không bỏ im lặng.
        let config = WebSocketConfig {
            max_tombstones: 2,
            ..WebSocketConfig::default()
        };
        let (mut service, _clock) = service_with(config, FakeAuthority::new(), FakeRandom::new());
        let receipt = connect(&mut service);
        let _ = subscribe(&mut service, &receipt, space("space-fake-1"));
        let _ = drain(&mut service, &receipt);
        // Lấp dedupe bằng LeaseExpiring (co-online nay ghi fence riêng).
        for lease_expires_at in [3000, 3001] {
            service
                .publish(ServerEvent::LeaseExpiring {
                    space: space("space-fake-1"),
                    lease_epoch: 2,
                    lease_expires_at,
                })
                .unwrap();
        }
        assert_eq!(service.event_dedupe.len(), 2);
        let outcome = service
            .publish(ServerEvent::LeaseExpiring {
                space: space("space-fake-1"),
                lease_epoch: 2,
                lease_expires_at: 3002,
            })
            .unwrap();
        assert_eq!(outcome.status(), PublishStatus::Coalesced);
        assert_eq!(service.event_dedupe.len(), 2);
        // Dedupe mới (3002) và dedupe 3001 còn; dedupe cũ nhất 3000 đã
        // evict nên sự kiện đó publish lại được (coalesce khung đang chờ).
        assert_eq!(
            service
                .publish(ServerEvent::LeaseExpiring {
                    space: space("space-fake-1"),
                    lease_epoch: 2,
                    lease_expires_at: 3002,
                })
                .unwrap()
                .status(),
            PublishStatus::AlreadyRecorded
        );
        assert_eq!(
            service
                .publish(ServerEvent::LeaseExpiring {
                    space: space("space-fake-1"),
                    lease_epoch: 2,
                    lease_expires_at: 3001,
                })
                .unwrap()
                .status(),
            PublishStatus::AlreadyRecorded
        );
        assert_eq!(
            service
                .publish(ServerEvent::LeaseExpiring {
                    space: space("space-fake-1"),
                    lease_epoch: 2,
                    lease_expires_at: 3000,
                })
                .unwrap()
                .status(),
            PublishStatus::Coalesced
        );

        // Publish cần fence + dedupe hai slot mà chỉ evict được một:
        // FenceNotRecorded và dedupe cũ không bị evict một phần.
        let config = WebSocketConfig {
            max_tombstones: 2,
            ..WebSocketConfig::default()
        };
        let (mut service, _clock) = service_with(config, FakeAuthority::new(), FakeRandom::new());
        service
            .revoke_account(&account("acct-fake-2"), 8, 4)
            .unwrap();
        service
            .publish(ServerEvent::LeaseExpiring {
                space: space("space-fake-1"),
                lease_epoch: 2,
                lease_expires_at: 3000,
            })
            .unwrap();
        assert_eq!(service.tombstone_usage(), 2);
        assert_eq!(
            service
                .publish(ServerEvent::PolicyChanged {
                    account_id: account("acct-fake-1"),
                    policy_version: 4,
                })
                .unwrap()
                .status(),
            PublishStatus::FenceNotRecorded
        );
        assert_eq!(service.event_dedupe.len(), 1);
        assert_eq!(service.account_fences.len(), 1);
        assert_eq!(
            service
                .publish(ServerEvent::LeaseExpiring {
                    space: space("space-fake-1"),
                    lease_epoch: 2,
                    lease_expires_at: 3000,
                })
                .unwrap()
                .status(),
            PublishStatus::AlreadyRecorded
        );
    }

    #[test]
    fn fence_componentwise_max_both_directions_equal_is_fresh() {
        // Epoch tiến, policy lùi: fence hợp nhất giữ policy cao cũ.
        let (mut service, _clock) = make_service();
        assert_eq!(
            service
                .revoke_account(&account("acct-fake-1"), 8, 4)
                .unwrap()
                .status(),
            RevocationStatus::Recorded
        );
        assert_eq!(
            service
                .revoke_account(&account("acct-fake-1"), 9, 3)
                .unwrap()
                .status(),
            RevocationStatus::Recorded
        );
        // Fence đã hợp nhất thành (9, 4): gọi đúng (9, 4) là Already.
        assert_eq!(
            service
                .revoke_account(&account("acct-fake-1"), 9, 4)
                .unwrap()
                .status(),
            RevocationStatus::AlreadyRecorded
        );
        for (epoch, policy) in [(9, 3), (8, 4)] {
            service.authority.binding =
                binding_with("acct-fake-1", 0x22, 0x33, 0x44, epoch, policy, 5000);
            assert_eq!(
                service.connect(CREDENTIAL, None).unwrap_err(),
                ChannelError::StaleFence
            );
        }
        service.authority.binding = binding_with("acct-fake-1", 0x22, 0x33, 0x44, 9, 4, 5000);
        let _ = connect(&mut service);

        // Epoch lùi, policy tiến: vẫn Recorded và hợp nhất thành (8, 5),
        // không bị StaleRejected nuốt mất policy mới.
        let (mut service, _clock) = make_service();
        service
            .revoke_account(&account("acct-fake-1"), 8, 4)
            .unwrap();
        assert_eq!(
            service
                .revoke_account(&account("acct-fake-1"), 7, 5)
                .unwrap()
                .status(),
            RevocationStatus::Recorded
        );
        assert_eq!(
            service
                .revoke_account(&account("acct-fake-1"), 8, 5)
                .unwrap()
                .status(),
            RevocationStatus::AlreadyRecorded
        );
        for (epoch, policy) in [(8, 4), (7, 5)] {
            service.authority.binding =
                binding_with("acct-fake-1", 0x22, 0x33, 0x44, epoch, policy, 5000);
            assert_eq!(
                service.connect(CREDENTIAL, None).unwrap_err(),
                ChannelError::StaleFence
            );
        }
        service.authority.binding = binding_with("acct-fake-1", 0x22, 0x33, 0x44, 8, 5, 5000);
        let _ = connect(&mut service);

        // Không thành phần nào tiến triển thì stale, đúng fence thì already.
        let (mut service, _clock) = make_service();
        service
            .revoke_account(&account("acct-fake-1"), 8, 4)
            .unwrap();
        for (epoch, policy) in [(7, 4), (8, 3), (7, 3)] {
            assert_eq!(
                service
                    .revoke_account(&account("acct-fake-1"), epoch, policy)
                    .unwrap()
                    .status(),
                RevocationStatus::StaleRejected
            );
        }
        assert_eq!(
            service
                .revoke_account(&account("acct-fake-1"), 8, 4)
                .unwrap()
                .status(),
            RevocationStatus::AlreadyRecorded
        );

        // Space fence cũng componentwise-max; grant bằng fence được nhận.
        let (mut service, _clock) = make_service();
        let receipt = connect(&mut service);
        let _ = drain(&mut service, &receipt);
        service.revoke_space(&space("space-fake-1"), 8, 4).unwrap();
        assert_eq!(
            service
                .revoke_space(&space("space-fake-1"), 7, 5)
                .unwrap()
                .status(),
            RevocationStatus::Recorded
        );
        for (epoch, policy) in [(8, 4), (7, 5)] {
            service.authority.grant_space_epoch = epoch;
            service.authority.grant_policy_version = policy;
            assert_eq!(
                service
                    .handle_client_frame(
                        receipt.handle(),
                        ClientFrame::subscribe(space("space-fake-1")),
                    )
                    .unwrap_err(),
                ChannelError::StaleFence
            );
        }
        service.authority.grant_space_epoch = 8;
        service.authority.grant_policy_version = 5;
        let _ = subscribe(&mut service, &receipt, space("space-fake-1"));
    }

    #[test]
    fn subscribe_overdue_revalidates_before_authorize_and_ping_too_soon_skips_revalidate() {
        // Revalidate quá hạn bị từ chối: subscribe không gọi authorize trên
        // binding cũ, connection đóng fail-closed.
        let (mut service, clock) = make_service();
        let receipt = connect(&mut service);
        let _ = subscribe(&mut service, &receipt, space("space-fake-1"));
        let _ = drain(&mut service, &receipt);
        service
            .authority
            .revalidate_results
            .push_back(Err(AuthorityError::Denied));
        clock.advance(60);
        assert_eq!(
            service
                .handle_client_frame(
                    receipt.handle(),
                    ClientFrame::subscribe(space("space-fake-2")),
                )
                .unwrap_err(),
            ChannelError::AuthorityDenied
        );
        assert_eq!(service.authority.revalidate_calls, 1);
        assert_eq!(service.authority.authorize_calls, 1);
        let terminal = drain(&mut service, &receipt);
        assert_eq!(terminal.frames()[0].kind(), EventKind::SessionRevoked);

        // Revalidate quá hạn thành công chạy trước authorize và cập nhật
        // binding/grant hiện tại.
        let (mut service, clock) = make_service();
        let receipt = connect(&mut service);
        let _ = subscribe(&mut service, &receipt, space("space-fake-1"));
        let _ = drain(&mut service, &receipt);
        service.authority.grant_policy_version = 4;
        service
            .authority
            .revalidate_results
            .push_back(Ok(binding_with(
                "acct-fake-1",
                0x22,
                0x33,
                0x44,
                8,
                4,
                5000,
            )));
        clock.advance(60);
        let _ = subscribe(&mut service, &receipt, space("space-fake-2"));
        assert_eq!(service.authority.revalidate_calls, 1);
        assert_eq!(service.authority.revalidate_space_calls, 1);
        assert_eq!(service.authority.authorize_calls, 2);
        assert_eq!(service.subscription_count(), 2);
        let frames = drain(&mut service, &receipt);
        assert_eq!(frames.frames()[0].kind(), EventKind::PolicyChanged);

        // Ping too-soon bị rate-limit trước revalidate, không gọi authority.
        // Đồng hồ giây nguyên làm trạng thái due + too-soon không tới được
        // qua API công khai, nên đặt trực tiếp mốc revalidate để khoá thứ tự.
        let (mut service, clock) = make_service();
        let receipt = connect(&mut service);
        let _ = service
            .handle_client_frame(receipt.handle(), ClientFrame::ping())
            .unwrap();
        service
            .connections
            .get_mut(&receipt.handle().connection_id)
            .unwrap()
            .last_revalidated_at = NOW - 60;
        assert_eq!(
            service
                .handle_client_frame(receipt.handle(), ClientFrame::ping())
                .unwrap_err(),
            ChannelError::RateLimited
        );
        assert_eq!(service.authority.revalidate_calls, 0);
        clock.advance(1);
        let pong = match service
            .handle_client_frame(receipt.handle(), ClientFrame::ping())
            .unwrap()
        {
            ClientFrameOutcome::Pong(pong) => pong,
            other => panic!("expected pong, got {other:?}"),
        };
        assert!(pong.revalidated());
        assert_eq!(service.authority.revalidate_calls, 1);
    }

    #[test]
    fn duplicate_subscribe_rate_limited_closes_expired_grant() {
        // Grant cũ hết hạn + subscribe trùng chạm rate limit: grant tươi
        // không được áp lén, grant cũ hết hạn không được giữ sống.
        let config = WebSocketConfig {
            subscribe_rate_limit: 1,
            ..WebSocketConfig::default()
        };
        let mut authority = FakeAuthority::new();
        authority.grant_expires_at = NOW + 30;
        let (mut service, clock) = service_with(config, authority, FakeRandom::new());
        let receipt = connect(&mut service);
        let _ = subscribe(&mut service, &receipt, space("space-fake-1"));
        let _ = drain(&mut service, &receipt);
        clock.advance(31);
        service.authority.grant_expires_at = 4000;
        assert_eq!(
            service
                .handle_client_frame(
                    receipt.handle(),
                    ClientFrame::subscribe(space("space-fake-1")),
                )
                .unwrap_err(),
            ChannelError::RateLimited
        );
        assert_eq!(service.authority.authorize_calls, 2);
        assert_eq!(service.subscription_count(), 0);
        let frames = drain(&mut service, &receipt);
        assert_eq!(frames.frames().len(), 1);
        assert_eq!(frames.frames()[0].kind(), EventKind::SpaceExpired);
        assert_eq!(frames.frames()[0].reason(), ReasonCode::GrantExpired);
        // Qua cửa sổ rate + revalidate quá hạn: subscribe tươi lại được.
        clock.set(NOW + 61);
        let _ = subscribe(&mut service, &receipt, space("space-fake-1"));
        assert_eq!(service.subscription_count(), 1);

        // Lease cũ hết hạn cũng đóng terminal thay vì giữ grant.
        let config = WebSocketConfig {
            subscribe_rate_limit: 1,
            ..WebSocketConfig::default()
        };
        let mut authority = FakeAuthority::new();
        authority.grant_lease_expires_at = Some(NOW + 30);
        let (mut service, clock) = service_with(config, authority, FakeRandom::new());
        let receipt = connect(&mut service);
        let _ = subscribe(&mut service, &receipt, space("space-fake-1"));
        let _ = drain(&mut service, &receipt);
        clock.advance(31);
        service.authority.grant_lease_expires_at = Some(3000);
        assert_eq!(
            service
                .handle_client_frame(
                    receipt.handle(),
                    ClientFrame::subscribe(space("space-fake-1")),
                )
                .unwrap_err(),
            ChannelError::RateLimited
        );
        assert_eq!(service.subscription_count(), 0);
        let frames = drain(&mut service, &receipt);
        assert_eq!(frames.frames()[0].kind(), EventKind::LeaseExpired);
        assert_eq!(frames.frames()[0].reason(), ReasonCode::LeaseExpired);
    }

    #[test]
    fn security_poc_lease_renewed_after_lease_expiry_before_tick_resurrects_subscription() {
        // Đã sửa: publish space event expire đích trước, không phụ thuộc
        // tick/poll dọn lazy. Lease hết hạn (đúng mốc là đã hết) thì
        // `LeaseRenewed` đóng terminal `LeaseExpired`, không sửa grant
        // tại chỗ, không giao hint renewed, subscription_count về 0;
        // muốn sống tiếp phải subscribe lại bằng grant tươi qua authority.
        let mut authority = FakeAuthority::new();
        authority.grant_lease_expires_at = Some(NOW + 30);
        let (mut service, clock) =
            service_with(WebSocketConfig::default(), authority, FakeRandom::new());
        let receipt = connect(&mut service);
        let _ = subscribe(&mut service, &receipt, space("space-fake-1"));
        let _ = drain(&mut service, &receipt);

        clock.advance(30);
        let outcome = service
            .publish(ServerEvent::LeaseRenewed {
                space: space("space-fake-1"),
                lease_epoch: 3,
                lease_expires_at: 3500,
            })
            .unwrap();
        assert_eq!(outcome.status(), PublishStatus::NoTargets);
        assert_eq!(outcome.affected_connections(), 0);
        assert_eq!(outcome.affected_subscriptions(), 0);
        assert_eq!(service.subscription_count(), 0);

        let frames = drain(&mut service, &receipt);
        assert_eq!(frames.frames().len(), 1);
        assert_eq!(frames.frames()[0].kind(), EventKind::LeaseExpired);
        assert_eq!(frames.frames()[0].reason(), ReasonCode::LeaseExpired);
        assert_eq!(service.subscription_count(), 0);

        // Grant hết hạn trước lease cũng vậy: đóng `SpaceExpired`/
        // `GrantExpired`, renewed không kéo dài grant đã hết.
        let mut authority = FakeAuthority::new();
        authority.grant_expires_at = NOW + 30;
        authority.grant_lease_expires_at = Some(3000);
        let (mut service, clock) =
            service_with(WebSocketConfig::default(), authority, FakeRandom::new());
        let receipt = connect(&mut service);
        let _ = subscribe(&mut service, &receipt, space("space-fake-1"));
        let _ = drain(&mut service, &receipt);
        clock.advance(31);
        let outcome = service
            .publish(ServerEvent::LeaseRenewed {
                space: space("space-fake-1"),
                lease_epoch: 3,
                lease_expires_at: 3500,
            })
            .unwrap();
        assert_eq!(outcome.status(), PublishStatus::NoTargets);
        assert_eq!(service.subscription_count(), 0);
        let frames = drain(&mut service, &receipt);
        assert_eq!(frames.frames().len(), 1);
        assert_eq!(frames.frames()[0].kind(), EventKind::SpaceExpired);
        assert_eq!(frames.frames()[0].reason(), ReasonCode::GrantExpired);
    }

    #[test]
    fn security_poc_stale_co_online_epoch_overwrites_newer_presence() {
        // Đã sửa: fence epoch co-online riêng theo space. Epoch cũ hơn
        // hoặc bằng epoch đã ghi bị `StaleRejected`, không ghi đè khung
        // mới đang chờ (coalesce) và không giao được sau khi khung mới
        // hơn đã giao. Fence theo từng space và không chặn grant/
        // resubscribe (epoch presence khác namespace epoch space).
        let (mut service, _clock) = make_service();
        let receipt = connect(&mut service);
        let _ = subscribe(&mut service, &receipt, space("space-fake-1"));
        let _ = drain(&mut service, &receipt);

        service
            .publish(ServerEvent::CoOnlineChanged {
                space: space("space-fake-1"),
                event_epoch: 9,
                state: CoOnlineState::Alone,
            })
            .unwrap();
        for stale_epoch in [8, 9] {
            let stale = service
                .publish(ServerEvent::CoOnlineChanged {
                    space: space("space-fake-1"),
                    event_epoch: stale_epoch,
                    state: CoOnlineState::CoOnline,
                })
                .unwrap();
            assert_eq!(stale.status(), PublishStatus::StaleRejected);
            assert_eq!(stale.affected_connections(), 0);
        }
        let frames = drain(&mut service, &receipt);
        assert_eq!(frames.frames().len(), 1);
        assert_eq!(frames.frames()[0].effective_epoch(), Some(9));
        assert_eq!(frames.frames()[0].reason(), ReasonCode::Alone);

        service
            .publish(ServerEvent::CoOnlineChanged {
                space: space("space-fake-1"),
                event_epoch: 11,
                state: CoOnlineState::Alone,
            })
            .unwrap();
        let frames = drain(&mut service, &receipt);
        assert_eq!(frames.frames().len(), 1);
        assert_eq!(frames.frames()[0].effective_epoch(), Some(11));
        let stale_after_delivery = service
            .publish(ServerEvent::CoOnlineChanged {
                space: space("space-fake-1"),
                event_epoch: 10,
                state: CoOnlineState::CoOnline,
            })
            .unwrap();
        assert_eq!(stale_after_delivery.status(), PublishStatus::StaleRejected);
        assert!(drain(&mut service, &receipt).frames().is_empty());

        // Space khác có fence riêng: epoch thấp hơn vẫn publish được.
        let _ = subscribe(&mut service, &receipt, space("space-fake-2"));
        let other_space = service
            .publish(ServerEvent::CoOnlineChanged {
                space: space("space-fake-2"),
                event_epoch: 1,
                state: CoOnlineState::CoOnline,
            })
            .unwrap();
        assert_eq!(other_space.status(), PublishStatus::Published);
        let frames = drain(&mut service, &receipt);
        assert_eq!(frames.frames().len(), 1);
        assert_eq!(frames.frames()[0].effective_epoch(), Some(1));
        // Fence co-online không dùng chung fence space: grant tươi
        // (space_epoch 7 < epoch co-online 11) vẫn subscribe lại được.
        let _ = subscribe(&mut service, &receipt, space("space-fake-1"));
        assert_eq!(service.subscription_count(), 2);
    }

    #[test]
    fn security_poc_co_online_coalesces_across_space_terminal_after_resubscribe() {
        // Đã sửa: không coalesce xuyên terminal cùng space. Sự kiện mới
        // hơn sau khi subscription cũ bị terminal đóng và subscribe lại
        // enqueue khung mới SAU terminal với sequence mới, nên client áp
        // presence cũ, rồi terminal, rồi presence mới của subscription
        // đang active. Sự kiện tiếp theo coalesce vào khung sau terminal
        // đó, không nhân đôi khung. Dữ liệu giả.
        let (mut service, _clock) = make_service();
        let receipt = connect(&mut service);
        let _ = subscribe(&mut service, &receipt, space("space-fake-1"));
        let _ = drain(&mut service, &receipt);

        service
            .publish(ServerEvent::CoOnlineChanged {
                space: space("space-fake-1"),
                event_epoch: 9,
                state: CoOnlineState::Alone,
            })
            .unwrap();
        service.revoke_space(&space("space-fake-1"), 10, 4).unwrap();
        assert_eq!(service.subscription_count(), 0);
        service.authority.grant_space_epoch = 10;
        service.authority.grant_policy_version = 4;
        let _ = subscribe(&mut service, &receipt, space("space-fake-1"));
        assert_eq!(service.subscription_count(), 1);

        let outcome = service
            .publish(ServerEvent::CoOnlineChanged {
                space: space("space-fake-1"),
                event_epoch: 11,
                state: CoOnlineState::CoOnline,
            })
            .unwrap();
        assert_eq!(outcome.status(), PublishStatus::Published);
        assert_eq!(outcome.affected_connections(), 1);
        // Sự kiện nữa coalesce vào khung sau terminal, không thêm khung.
        let outcome = service
            .publish(ServerEvent::CoOnlineChanged {
                space: space("space-fake-1"),
                event_epoch: 12,
                state: CoOnlineState::CoOnline,
            })
            .unwrap();
        assert_eq!(outcome.status(), PublishStatus::Coalesced);

        let frames = drain(&mut service, &receipt);
        assert_eq!(frames.frames().len(), 3);
        assert_eq!(frames.frames()[0].kind(), EventKind::CoOnlineChanged);
        assert_eq!(frames.frames()[0].effective_epoch(), Some(9));
        assert_eq!(frames.frames()[0].reason(), ReasonCode::Alone);
        assert_eq!(frames.frames()[1].kind(), EventKind::SpaceAccessRevoked);
        assert_eq!(frames.frames()[2].kind(), EventKind::CoOnlineChanged);
        assert_eq!(frames.frames()[2].effective_epoch(), Some(12));
        assert_eq!(frames.frames()[2].reason(), ReasonCode::CoOnline);
        assert!(frames.frames()[0].sequence() < frames.frames()[1].sequence());
        assert!(frames.frames()[1].sequence() < frames.frames()[2].sequence());
        assert_eq!(service.subscription_count(), 1);
    }

    #[test]
    fn security_poc_co_online_blocked_by_unrelated_space_epoch_fence() {
        // Đã sửa: fence co-online riêng theo space, publish không so
        // `event_epoch` presence với epoch fence space/lease. Thu hồi
        // space ở epoch 100 rồi subscribe lại bằng grant tươi epoch 100
        // thì presence epoch 12 (namespace đơn điệu riêng) vẫn giao;
        // fence co-online riêng vẫn chặn epoch bằng/cũ hơn đã ghi.
        // Dữ liệu giả.
        let (mut service, _clock) = make_service();
        let receipt = connect(&mut service);
        let _ = subscribe(&mut service, &receipt, space("space-fake-1"));
        let _ = drain(&mut service, &receipt);

        service
            .revoke_space(&space("space-fake-1"), 100, 4)
            .unwrap();
        let _ = drain(&mut service, &receipt);
        service.authority.grant_space_epoch = 100;
        service.authority.grant_policy_version = 4;
        let _ = subscribe(&mut service, &receipt, space("space-fake-1"));
        assert_eq!(service.subscription_count(), 1);

        let outcome = service
            .publish(ServerEvent::CoOnlineChanged {
                space: space("space-fake-1"),
                event_epoch: 12,
                state: CoOnlineState::CoOnline,
            })
            .unwrap();
        assert_eq!(outcome.status(), PublishStatus::Published);
        assert_eq!(outcome.affected_connections(), 1);
        let frames = drain(&mut service, &receipt);
        assert_eq!(frames.frames().len(), 1);
        assert_eq!(frames.frames()[0].kind(), EventKind::CoOnlineChanged);
        assert_eq!(frames.frames()[0].effective_epoch(), Some(12));
        assert_eq!(frames.frames()[0].reason(), ReasonCode::CoOnline);
        assert_eq!(service.subscription_count(), 1);
        // Fence co-online riêng vẫn chặn epoch bằng epoch đã ghi.
        let outcome = service
            .publish(ServerEvent::CoOnlineChanged {
                space: space("space-fake-1"),
                event_epoch: 12,
                state: CoOnlineState::Alone,
            })
            .unwrap();
        assert_eq!(outcome.status(), PublishStatus::StaleRejected);
        assert_eq!(outcome.affected_connections(), 0);
        assert!(drain(&mut service, &receipt).frames().is_empty());
    }

    #[test]
    fn security_poc_lease_renewed_coalesces_across_lease_terminal_after_resubscribe() {
        // Đã sửa (cùng gốc coalesce xuyên terminal): LeaseRenewed mới
        // hơn sau khi lease cũ bị terminal đóng và subscribe lại enqueue
        // khung mới SAU terminal LeaseExpired với sequence mới, không
        // coalesce vào khung renewed đang chờ trước terminal. Renewed
        // tiếp theo coalesce vào khung sau terminal đó. Dữ liệu giả.
        let (mut service, _clock) = make_service();
        let receipt = connect(&mut service);
        let _ = subscribe(&mut service, &receipt, space("space-fake-1"));
        let _ = drain(&mut service, &receipt);

        service
            .publish(ServerEvent::LeaseRenewed {
                space: space("space-fake-1"),
                lease_epoch: 3,
                lease_expires_at: 3500,
            })
            .unwrap();
        service.expire_lease(&space("space-fake-1"), 4).unwrap();
        assert_eq!(service.subscription_count(), 0);
        service.authority.grant_lease_epoch = 4;
        let _ = subscribe(&mut service, &receipt, space("space-fake-1"));
        assert_eq!(service.subscription_count(), 1);

        let outcome = service
            .publish(ServerEvent::LeaseRenewed {
                space: space("space-fake-1"),
                lease_epoch: 5,
                lease_expires_at: 3600,
            })
            .unwrap();
        assert_eq!(outcome.status(), PublishStatus::Published);
        assert_eq!(outcome.affected_connections(), 1);
        // Renewed nữa coalesce vào khung sau terminal, không thêm khung.
        let outcome = service
            .publish(ServerEvent::LeaseRenewed {
                space: space("space-fake-1"),
                lease_epoch: 6,
                lease_expires_at: 3700,
            })
            .unwrap();
        assert_eq!(outcome.status(), PublishStatus::Coalesced);

        let frames = drain(&mut service, &receipt);
        assert_eq!(frames.frames().len(), 3);
        assert_eq!(frames.frames()[0].kind(), EventKind::LeaseRenewed);
        assert_eq!(frames.frames()[0].effective_epoch(), Some(3));
        assert_eq!(frames.frames()[0].lease_expires_at(), Some(3500));
        assert_eq!(frames.frames()[1].kind(), EventKind::LeaseExpired);
        assert_eq!(frames.frames()[2].kind(), EventKind::LeaseRenewed);
        assert_eq!(frames.frames()[2].effective_epoch(), Some(6));
        assert_eq!(frames.frames()[2].lease_expires_at(), Some(3700));
        assert!(frames.frames()[0].sequence() < frames.frames()[1].sequence());
        assert!(frames.frames()[1].sequence() < frames.frames()[2].sequence());
        assert_eq!(service.subscription_count(), 1);
    }

    #[test]
    fn security_poc_queue_cap_one_space_terminal_drops_prior_terminal_without_resync() {
        // Đã sửa: config từ chối queue < 2 nên hàng đợi luôn chứa được
        // `ResyncRequired` + terminal space; terminal bị bỏ vì
        // backpressure luôn kèm resync, không nuốt terminal im lặng.
        let config = WebSocketConfig {
            max_queue_frames_per_connection: 1,
            ..WebSocketConfig::default()
        };
        assert_eq!(
            config.validate().unwrap_err(),
            ConfigError::InvalidSubscriptionOrQueueCaps
        );
        assert_eq!(
            WebSocketChannelService::new(
                config,
                FakeAuthority::new(),
                FakeRandom::new(),
                FakeClock::new(NOW),
            )
            .unwrap_err(),
            ConfigError::InvalidSubscriptionOrQueueCaps
        );

        // Queue 2: hai terminal space đều giao, không terminal nào mất.
        let config = WebSocketConfig {
            max_queue_frames_per_connection: 2,
            ..WebSocketConfig::default()
        };
        let (mut service, _clock) = service_with(config, FakeAuthority::new(), FakeRandom::new());
        let receipt = connect(&mut service);
        let _ = subscribe(&mut service, &receipt, space("space-fake-1"));
        let _ = subscribe(&mut service, &receipt, space("space-fake-2"));
        let _ = drain(&mut service, &receipt);
        service.revoke_space(&space("space-fake-1"), 8, 4).unwrap();
        service.revoke_space(&space("space-fake-2"), 8, 4).unwrap();
        assert_eq!(service.subscription_count(), 0);
        let frames = drain(&mut service, &receipt);
        assert_eq!(frames.frames().len(), 2);
        assert_eq!(frames.frames()[0].kind(), EventKind::SpaceAccessRevoked);
        assert_eq!(
            frames.frames()[0]
                .space()
                .map(SpaceRef::expose_for_server_lookup),
            Some("space-fake-1")
        );
        assert_eq!(frames.frames()[1].kind(), EventKind::SpaceAccessRevoked);
        assert_eq!(
            frames.frames()[1]
                .space()
                .map(SpaceRef::expose_for_server_lookup),
            Some("space-fake-2")
        );

        // Queue 2 đã đầy hint + terminal đầu: terminal đầu bị bỏ thì
        // `ResyncRequired` (Backpressure) đi trước terminal thứ hai.
        let (mut service, _clock) = service_with(config, FakeAuthority::new(), FakeRandom::new());
        let receipt = connect(&mut service);
        let _ = subscribe(&mut service, &receipt, space("space-fake-1"));
        let _ = subscribe(&mut service, &receipt, space("space-fake-2"));
        let _ = drain(&mut service, &receipt);
        service
            .publish(ServerEvent::PolicyChanged {
                account_id: account("acct-fake-1"),
                policy_version: 4,
            })
            .unwrap();
        service.revoke_space(&space("space-fake-1"), 8, 4).unwrap();
        service.revoke_space(&space("space-fake-2"), 8, 4).unwrap();
        assert_eq!(service.subscription_count(), 0);
        let frames = drain(&mut service, &receipt);
        assert_eq!(frames.frames().len(), 2);
        assert_eq!(frames.frames()[0].kind(), EventKind::ResyncRequired);
        assert_eq!(frames.frames()[0].reason(), ReasonCode::Backpressure);
        assert_eq!(frames.frames()[1].kind(), EventKind::SpaceAccessRevoked);
        assert_eq!(
            frames.frames()[1]
                .space()
                .map(SpaceRef::expose_for_server_lookup),
            Some("space-fake-2")
        );
    }

    #[test]
    fn security_poc_resync_coalesces_across_space_terminal_after_resubscribe() {
        // Đã sửa (dữ liệu giả): `ResyncRequired` có `space = None` nên
        // mọi terminal space sau ứng viên đều là vật chắn trong
        // `enqueue_nonterminal`, không chỉ terminal cùng space.
        // (1) `request_resync` sau khi subscription cũ bị terminal đóng
        // và subscribe lại enqueue khung resync mới SAU terminal với
        // sequence mới, không coalesce vào khung resync đang chờ trước
        // terminal: client đọc lại trạng thái subscription mới đang
        // active sau khi đã áp terminal của subscription cũ. Yêu cầu
        // resync tiếp theo coalesce vào khung sau terminal đó.
        let (mut service, _clock) = make_service();
        let receipt = connect(&mut service);
        let _ = subscribe(&mut service, &receipt, space("space-fake-1"));
        service
            .publish(ServerEvent::CoOnlineChanged {
                space: space("space-fake-1"),
                event_epoch: 9,
                state: CoOnlineState::Alone,
            })
            .unwrap();
        service.revoke_space(&space("space-fake-1"), 10, 4).unwrap();
        service.authority.grant_space_epoch = 10;
        service.authority.grant_policy_version = 4;
        let _ = subscribe(&mut service, &receipt, space("space-fake-1"));
        assert_eq!(service.subscription_count(), 1);

        let outcome = service.request_resync(receipt.handle()).unwrap();
        assert_eq!(outcome.status(), PublishStatus::Published);
        assert_eq!(outcome.affected_connections(), 1);
        // Resync nữa coalesce vào khung sau terminal, không thêm khung.
        let outcome = service.request_resync(receipt.handle()).unwrap();
        assert_eq!(outcome.status(), PublishStatus::Coalesced);
        let frames = drain(&mut service, &receipt);
        assert_eq!(frames.frames().len(), 4);
        assert_eq!(frames.frames()[0].kind(), EventKind::ResyncRequired);
        assert_eq!(frames.frames()[0].reason(), ReasonCode::InitialSync);
        assert_eq!(frames.frames()[0].space(), None);
        assert_eq!(frames.frames()[1].kind(), EventKind::CoOnlineChanged);
        assert_eq!(frames.frames()[1].effective_epoch(), Some(9));
        assert_eq!(frames.frames()[2].kind(), EventKind::SpaceAccessRevoked);
        assert_eq!(frames.frames()[3].kind(), EventKind::ResyncRequired);
        assert_eq!(frames.frames()[3].reason(), ReasonCode::Requested);
        assert_eq!(frames.frames()[3].space(), None);
        assert!(frames.frames()[0].sequence() < frames.frames()[1].sequence());
        assert!(frames.frames()[1].sequence() < frames.frames()[2].sequence());
        assert!(frames.frames()[2].sequence() < frames.frames()[3].sequence());
        assert_eq!(service.subscription_count(), 1);

        // (2) Nặng hơn: hint co-online của subscription mới bị gap vì
        // hàng đợi đầy; khung `ResyncRequired` (Backpressure) cứu hint
        // bị mất đó phải enqueue mới SAU terminal khi poll từng khung
        // một, không coalesce vào resync chờ trước terminal — gap chỉ
        // được xoá khi resync sau terminal đã vào hàng đợi, nên client
        // vẫn được báo đọc lại presence epoch 11 sau terminal.
        let config = WebSocketConfig {
            max_queue_frames_per_connection: 4,
            max_poll_batch: 1,
            ..WebSocketConfig::default()
        };
        let (mut service, _clock) = service_with(config, FakeAuthority::new(), FakeRandom::new());
        let receipt = connect(&mut service);
        let _ = subscribe(&mut service, &receipt, space("space-fake-1"));
        let _ = drain(&mut service, &receipt);
        service
            .publish(ServerEvent::PolicyChanged {
                account_id: account("acct-fake-1"),
                policy_version: 4,
            })
            .unwrap();
        service.request_resync(receipt.handle()).unwrap();
        service
            .publish(ServerEvent::CoOnlineChanged {
                space: space("space-fake-1"),
                event_epoch: 9,
                state: CoOnlineState::Alone,
            })
            .unwrap();
        service.revoke_space(&space("space-fake-1"), 10, 4).unwrap();
        service.authority.grant_space_epoch = 10;
        service.authority.grant_policy_version = 4;
        let _ = subscribe(&mut service, &receipt, space("space-fake-1"));
        let outcome = service
            .publish(ServerEvent::CoOnlineChanged {
                space: space("space-fake-1"),
                event_epoch: 11,
                state: CoOnlineState::CoOnline,
            })
            .unwrap();
        assert_eq!(outcome.status(), PublishStatus::GapRecorded);

        let mut delivered = Vec::new();
        loop {
            let frames = drain(&mut service, &receipt);
            if frames.frames().is_empty() {
                break;
            }
            delivered.extend(frames.frames().iter().map(|frame| {
                (
                    frame.sequence(),
                    frame.kind(),
                    frame.reason(),
                    frame.effective_epoch(),
                )
            }));
        }
        assert_eq!(
            delivered,
            vec![
                (
                    2,
                    EventKind::PolicyChanged,
                    ReasonCode::PolicyUpdated,
                    Some(7)
                ),
                (3, EventKind::ResyncRequired, ReasonCode::Requested, Some(7)),
                (4, EventKind::CoOnlineChanged, ReasonCode::Alone, Some(9)),
                (
                    5,
                    EventKind::SpaceAccessRevoked,
                    ReasonCode::Revoked,
                    Some(10)
                ),
                (
                    6,
                    EventKind::ResyncRequired,
                    ReasonCode::Backpressure,
                    Some(7)
                ),
            ]
        );
        assert_eq!(service.subscription_count(), 1);
    }

    #[test]
    fn tick_cleans_tombstone_fence_dedupe_rate_and_audit_caps() {
        let config = WebSocketConfig {
            max_audit_records: 2,
            max_tombstones: 10,
            ..WebSocketConfig::default()
        };
        let (mut service, clock) = service_with(config, FakeAuthority::new(), FakeRandom::new());
        let receipt = connect(&mut service);
        let _ = drain(&mut service, &receipt);
        service
            .publish(ServerEvent::PolicyChanged {
                account_id: account("acct-fake-1"),
                policy_version: 4,
            })
            .unwrap();
        let _ = service.disconnect(receipt.handle()).unwrap();
        assert!(service.tombstone_usage() >= 3);
        assert_eq!(service.connect_rate.len(), 1);
        assert!(service.audit_records().len() <= 2);
        clock.advance(901);
        let tick = service.tick().unwrap();
        assert!(tick.cleaned_records() >= 4);
        assert_eq!(service.tombstone_usage(), 0);
        assert!(service.connect_rate.is_empty());
        assert!(service.audit_records().len() <= 2);
    }
}
