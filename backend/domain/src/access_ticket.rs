//! Vé truy cập một lần qua proxy/broker (CTO-BS2-01, mục 14):
//! aggregate [`AccountAccessTickets`] cấp tài khoản sở hữu vòng
//! đời vé đọc/ghi/ghi đè/xóa một khoảng byte ciphertext, trần
//! outstanding/tần suất cấp, tiêu thụ nguyên tử kèm
//! proof-of-possession (PoP), kiểm online/CAS cho thao tác phá
//! hủy, và đặt chỗ byte hậu-thu-hồi (H1) khi thu hồi thành
//! viên/thiết bị/khóa space/khóa tài khoản.
//!
//! Đây là domain thuần trên dữ liệu giả/giá trị tầng gọi truyền:
//! **không** định dạng/ký vé, không chọn thuật toán PoP/khóa
//! thiết bị (Ed25519/PASETO/P-256 vẫn là ứng viên ADR G1/G2),
//! không crypto sản phẩm, không DB/proxy/network/provider, không
//! giá/hạn mức gói O11/O12. [`TicketId`] không phải bearer
//! token/secret; domain chỉ nhận khẳng định mờ server đã xác
//! minh ([`VerifiedProofOfPossessionAssertion`],
//! [`VerifiedDestructiveExecutionAssertion`]) — mint khẳng định
//! khi chưa xác minh thật là phá vỡ hợp đồng tầng gọi, rủi ro
//! tồn dư như mọi khẳng định hiện hữu. Module này không tuyên bố
//! cổng (gate) nào đạt.
//!
//! # Hợp đồng tầng gọi (residual bắt buộc khi nối thật)
//!
//! - **Genesis lười, không nối bundle tạo tài khoản:** aggregate
//!   tạo lần đầu khi tài khoản cần vé/đánh dấu thu hồi, ràng buộc
//!   duy nhất một aggregate mỗi tài khoản ở CSDL; thiếu aggregate
//!   cho tài khoản cũ là fail-closed tới khi có di trú tường
//!   minh, không tự dựng rỗng che lịch sử thu hồi.
//! - **Cấp vé tuyến tính hóa (F1):** ảnh chụp vòng đời + phiên +
//!   `added_by_actor` suy từ CSDL/server theo actor/space trong
//!   cùng giao dịch cấp, kèm
//!   [`crate::lease::authorize_lease_request`] trên lease hiện
//!   hành và CAS `generation` của aggregate này + vòng đời; thu
//!   hồi commit trước điểm tuyến tính hóa thì cấp bị từ chối.
//!   Domain tự kiểm lại binding/ảnh chụp/trạng thái/quyền vòng
//!   đời/khóa bảo mật/dấu thu hồi/trần, nhưng không thay được
//!   giao dịch đó.
//! - **Đánh dấu thu hồi cùng giao dịch** với thu hồi thành
//!   viên/thiết bị, khóa space/tài khoản (fanout mọi tài khoản
//!   bị ảnh hưởng: chủ + thành viên cho khóa space, chính tài
//!   khoản cho thu hồi thiết bị/tài khoản); `committed_at` phải
//!   bằng `now` ghi dấu — dấu ghi muộn/backdate bị từ chối
//!   fail-closed thay vì âm thầm thiếu đặt chỗ H1 cho byte đã
//!   phục vụ giữa commit nguồn và ghi dấu (thử lại exact dấu đã
//!   ghi vẫn `AlreadyApplied`). `fence_at_revocation` là fence
//!   **sau** chuyển trạng thái nguồn: mở lại cấp vé đòi fanout
//!   bump trục tương ứng trước khi cấp (thành viên vào lại bump
//!   `membership_version`/`epoch`, mở khóa space bump
//!   `state_version`/`epoch` của đúng space đó; tiến
//!   `manifest_version`/`policy_version` một mình không mở).
//!   Khóa tài khoản không dùng fence space làm trục chặn (bộ đếm
//!   space không so được giữa các space, dùng nó sẽ brick mở
//!   khóa ở space chưa bump): dấu `Account` chặn cấp tới khi
//!   dấu [`RevocationScope::AccountUnlock`] ghi cùng giao dịch
//!   mở khóa tài khoản supersede nó theo sequence; unlock không
//!   hồi sinh vé đã cắt và không tự cấp quyền (ảnh chụp tài
//!   khoản `Active` vẫn bắt buộc khi cấp). Proxy abort stream
//!   theo [`AccessTicketEffect::AbortTransfer`] và deadline
//!   không vượt hạn vé, kho trạng thái vé/replay/đếm byte nhất
//!   quán mạnh hoặc vé gắn audience một instance/vùng (ADR G1,
//!   đo S10), lỗi kho fail-closed mọi thao tác vé kể cả đọc.
//! - **Phá hủy:** khẳng định destructive không chứng minh CAS
//!   manifest đã commit; tầng gọi thực thi kiểm online hoặc CAS
//!   manifest trong cùng giao dịch DB với tiêu thụ vé, CAS thất
//!   bại thì vé đã cháy (không hoàn, xin vé mới), không xóa/ghi
//!   đè. Hàng rào upload/item/manifest khi commit là residual
//!   liên aggregate: fence vé không thay fence commit của các
//!   aggregate đó.
//! - **Prefetch** chỉ cho đối tượng đang xem + đoạn kế tiếp
//!   (tầng gọi chốt đối tượng, domain chỉ chặn `Prefetch` ngoài
//!   `Read` và tính vào mọi trần); challenge PoP sinh mới bằng
//!   CSPRNG mỗi lần trình, domain giữ challenge đã tiêu thụ tới
//!   khi mục vé bị purge để chặn replay cùng thiết bị.
//! - **URL provider bị cấm** tới khi chứng minh/kiểm toán được
//!   vô hiệu tại thời điểm fetch khi space `Locked`/`Frozen`;
//!   chưa chứng minh được thì bắt buộc qua proxy.
//! - **Idempotency:** mọi mutation có
//!   [`TicketOperationId`] + fingerprint cấu trúc exact giữ trên
//!   mục vé/dấu thu hồi; domain không giữ sổ thao tác riêng nên
//!   CSDL phải ràng buộc duy nhất vĩnh viễn
//!   `(account_id, operation UUID)` và `ticket_id` chống A-B-A
//!   sau khi mục terminal bị purge. Thử lại exact nhận
//!   `AlreadyApplied` không hiệu ứng byte/đặt chỗ/tần suất; khác
//!   fingerprint hoặc vé đã tồn tại dưới thao tác khác là xung
//!   đột. Bị từ chối không tiêu hao định danh thao tác nhưng
//!   khẳng định đã trình bị cháy.
//! - Aggregate/bản ghi/khẳng định/hiệu ứng/kết cục không
//!   `Clone`/`Serialize`/cache qua request, `Debug` che toàn bộ,
//!   ra ngoài chỉ `public_code` generic duy nhất
//!   `access_ticket.not_available`; cấm đưa `Display`/`Debug`
//!   nội bộ/binding ra API hay log (không thành oracle tồn tại
//!   vé/tài khoản/thiết bị/space).
//!
//! ```compile_fail
//! use duovault_domain::access_ticket::AccessTicketPolicy;
//! let _policy = AccessTicketPolicy::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::access_ticket::AccountAccessTickets;
//! fn assert_serialize<T: serde::Serialize>() {}
//! assert_serialize::<AccountAccessTickets>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::access_ticket::VerifiedProofOfPossessionAssertion;
//! fn assert_serialize<T: serde::Serialize>() {}
//! assert_serialize::<VerifiedProofOfPossessionAssertion>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::access_ticket::MembershipVersion;
//! let _version = MembershipVersion::default();
//! ```
//!
//! # Tripwire visibility `rehydrate`/`from_storage` đã thu hẹp
//!
//! `AccountAccessTickets::rehydrate` (arity 3)
//! đã thu xuống `pub(crate)` (cặp record/aggregate
//! cùng mức khi có cặp): caller hợp lệ ngoài crate hiện
//! không có. Mỗi block `compile_fail` dưới đây gọi đúng
//! tên + arity đó từ crate ngoài bằng `todo!()`; nó chỉ đỏ
//! (doctest fail) khi đúng tên/arity/receiver đó tái xuất
//! hiện gọi được từ ngoài crate. Disclaimer trung thực:
//! doctest từ crate ngoài không phân biệt hàm vắng
//! mặt/private/`pub(crate)`/`cfg(test)` — mọi dạng đều
//! không gọi được từ ngoài nên xanh như nhau, không pin mức
//! visibility nội bộ; tripwire không chặn rename/tên khác,
//! arity khác, `From`/free function/trait method/impl,
//! receiver khác hay wrapper ở nơi khác, và không chứng
//! minh không còn đường forge nào khác. Mức thu hẹp dựa vào
//! visibility + review + grep inventory, không dựa riêng
//! doctest. Re-widen protocol: chỉ mở lại `pub` khi có
//! caller hợp lệ ngoài crate do adapter wiring thật, ghi rõ
//! caller/lý do trong residual doc, gỡ/điều chỉnh tripwire
//! tương ứng trong cùng thay đổi, giữ cặp record/aggregate
//! cùng mức và review lại; không mở vì tiện test/fixture.
//!
//! ```compile_fail
//! use duovault_domain::access_ticket::AccountAccessTickets;
//! let _ = AccountAccessTickets::rehydrate(todo!(), todo!(), todo!());
//! ```

use std::collections::HashSet;
use std::fmt;

use thiserror::Error;

use crate::cto_policy::{
    TICKET_MAX_ISSUED_PER_MINUTE_PER_ACCOUNT, TICKET_MAX_OUTSTANDING_PER_ACCOUNT,
    TICKET_MAX_OUTSTANDING_PER_DEVICE_SPACE, TICKET_MAX_RANGE_BYTES,
    TICKET_POST_REVOCATION_MAX_BYTES_PER_ACCOUNT,
    TICKET_POST_REVOCATION_MAX_BYTES_PER_DEVICE_SPACE, TICKET_TTL_SECS,
};
use crate::ids::{
    AccountClosureOperationId, AccountId, AccountLockOperationId, DeviceId, ItemId, LeaseId,
    SpaceId, TicketId, TicketOperationId,
};
use crate::invite::UnixSeconds;
use crate::lease::{AccountState, DeviceState, MembershipState, PolicyVersion};
use crate::lifecycle::{LifecycleSnapshot, SpaceLifecycle};
use crate::permission::Action;
use crate::quota::ByteCount;
use crate::space::Epoch;

const PUBLIC_CODE: &str = "access_ticket.not_available";
/// Cửa sổ tần suất cấp vé: 60 giây trượt nửa mở `(now - 60, now]`.
const ISSUE_RATE_WINDOW_SECS: i64 = 60;

/// Vé cấp tại `issued_at` có nằm trong cửa sổ tần suất tại
/// `now` không. Hiệu tính bằng `i128` để biên đồng hồ
/// `i64::MIN`/`i64::MAX` không làm cửa sổ co lại (saturating
/// trừ 60 tại `i64::MIN` từng loại vé cấp đúng tại sàn khỏi
/// cửa sổ, né trần tần suất).
fn issued_in_rate_window(issued_at: UnixSeconds, now: UnixSeconds) -> bool {
    issued_at <= now
        && i128::from(now.get()) - i128::from(issued_at.get()) < i128::from(ISSUE_RATE_WINDOW_SECS)
}

/// Sequence at which the entry stopped holding its historical slot, if
/// it was an explicit mutation. Observed expiry/deadline is governed by
/// expires_at rather than an invented sequence. Entry/state validation has
/// already established the matching finish/mark evidence.
fn historical_terminal_sequence(
    entry: &AccessTicketEntryRecord,
    marks: &[RevocationMarkRecord],
) -> Result<Option<u64>, AccessTicketError> {
    let invalid = AccessTicketError::InvalidRecord;
    match entry.state {
        TicketState::Issued | TicketState::InFlight { .. } | TicketState::Expired { .. } => {
            Ok(None)
        }
        TicketState::Completed { .. }
        | TicketState::Aborted {
            cause: TicketAbortCause::Client | TicketAbortCause::Proxy,
            ..
        } => entry.finish.map(|f| Some(f.sequence)).ok_or(invalid),
        TicketState::Aborted {
            cause: TicketAbortCause::Deadline,
            ..
        } => Ok(entry.finish.map(|f| f.sequence)),
        TicketState::Aborted {
            cause: TicketAbortCause::RevokedImmediate,
            finished_at,
        } => marks
            .iter()
            .filter(|mark| {
                mark.sequence > entry.sequence
                    && entry
                        .consume
                        .as_ref()
                        .is_some_and(|consume| consume.sequence < mark.sequence)
                    && mark.scope.matches(entry.binding)
                    && mark.recorded_at == finished_at
                    && !mark
                        .charges
                        .iter()
                        .any(|charge| charge.ticket_id == entry.binding.ticket_id)
            })
            .map(|mark| mark.sequence)
            .min()
            .map(Some)
            .ok_or(invalid),
        TicketState::Revoked { revoked_at } => marks
            .iter()
            .filter(|mark| {
                mark.sequence > entry.sequence
                    && mark.scope.is_immediate_cut()
                    && mark.scope.matches(entry.binding)
                    && mark.recorded_at == revoked_at
            })
            .map(|mark| mark.sequence)
            .min()
            .map(Some)
            .ok_or(invalid),
    }
}

/// The rehydrate preflight proves ascending unique sequence, monotonic
/// issue instants, and every expiry equal to issue + the same validated TTL.
/// Validate rate first: equal-second later sequences count toward the same
/// rate window, unlike outstanding. Once valid, TTL <= 90 and rate <= 60
/// imply at most 120 candidate rows in any historical outstanding scan.
fn validate_historical_issue_limits(
    record: &AccountAccessTicketsRecord,
    policy: AccessTicketPolicy,
) -> Result<(), AccessTicketError> {
    let invalid = AccessTicketError::InvalidRecord;
    let entries = &record.entries;
    let rate_cap = usize::try_from(policy.max_issued_per_minute).map_err(|_| invalid)?;
    let mut left = 0;
    let mut end = 0;
    while end < entries.len() {
        let at = entries[end].issued_at;
        while end < entries.len() && entries[end].issued_at == at {
            end += 1;
        }
        while left < end && !issued_in_rate_window(entries[left].issued_at, at) {
            left += 1;
        }
        if end - left > rate_cap {
            return Err(invalid);
        }
    }
    let terminal: Vec<Option<u64>> = entries
        .iter()
        .map(|entry| historical_terminal_sequence(entry, &record.marks))
        .collect::<Result<_, _>>()?;
    left = 0;
    for (index, entry) in entries.iter().enumerate() {
        let at = entry.issued_at;
        while left < index && entries[left].expires_at <= at {
            left += 1;
        }
        let mut account_count = 0_u32;
        let mut device_space_count = 0_u32;
        for (other, stopped) in entries[left..=index].iter().zip(&terminal[left..=index]) {
            if at < other.expires_at && stopped.is_none_or(|sequence| sequence > entry.sequence) {
                account_count = account_count.saturating_add(1);
                if other.binding.device_id == entry.binding.device_id
                    && other.binding.space_id == entry.binding.space_id
                {
                    device_space_count = device_space_count.saturating_add(1);
                }
            }
        }
        if account_count > policy.max_outstanding_per_account
            || device_space_count > policy.max_outstanding_per_device_space
        {
            return Err(invalid);
        }
    }
    Ok(())
}

#[cfg(test)]
fn historical_issue_limits_pair_oracle(
    record: &AccountAccessTicketsRecord,
    policy: AccessTicketPolicy,
) -> Result<(), AccessTicketError> {
    let invalid = AccessTicketError::InvalidRecord;
    for entry in &record.entries {
        let at = entry.issued_at;
        let mut account_count = 0_u32;
        let mut device_space_count = 0_u32;
        for other in &record.entries {
            if other.sequence > entry.sequence || other.issued_at > at {
                continue;
            }
            // Vé còn outstanding tại điểm cấp của `entry`
            // khi chưa tới hạn và chuyển terminal của nó
            // chưa xảy ra trước điểm cấp đó. Sequence phân
            // biệt cùng giây: hoàn tất/dấu cắt có sequence
            // sau cấp nghĩa là tại điểm cấp vé vẫn giữ
            // slot, dù mốc terminal cùng giây cấp. Terminal
            // do quan sát thời gian (`Expired`/abort
            // `Deadline` không finish record) hiệu lực tại
            // hạn vé nên chỉ cổng `at < expires_at` quyết.
            let outstanding = at < other.expires_at
                && match other.state {
                    TicketState::Issued
                    | TicketState::InFlight { .. }
                    | TicketState::Expired { .. } => true,
                    TicketState::Completed { .. }
                    | TicketState::Aborted {
                        cause: TicketAbortCause::Client | TicketAbortCause::Proxy,
                        ..
                    } => other
                        .finish
                        .is_some_and(|finish| finish.sequence > entry.sequence),
                    TicketState::Aborted {
                        cause: TicketAbortCause::Deadline,
                        ..
                    } => other
                        .finish
                        .is_none_or(|finish| finish.sequence > entry.sequence),
                    TicketState::Aborted {
                        cause: TicketAbortCause::RevokedImmediate,
                        finished_at,
                    } => record
                        .marks
                        .iter()
                        .filter(|mark| {
                            mark.sequence > other.sequence
                                && other
                                    .consume
                                    .as_ref()
                                    .is_some_and(|consume| consume.sequence < mark.sequence)
                                && mark.scope.matches(other.binding)
                                && mark.recorded_at == finished_at
                                && !mark
                                    .charges
                                    .iter()
                                    .any(|charge| charge.ticket_id == other.binding.ticket_id)
                        })
                        .map(|mark| mark.sequence)
                        .min()
                        .is_some_and(|sequence| sequence > entry.sequence),
                    TicketState::Revoked { revoked_at } => record
                        .marks
                        .iter()
                        .filter(|mark| {
                            mark.sequence > other.sequence
                                && mark.scope.is_immediate_cut()
                                && mark.scope.matches(other.binding)
                                && mark.recorded_at == revoked_at
                        })
                        .map(|mark| mark.sequence)
                        .min()
                        .is_some_and(|sequence| sequence > entry.sequence),
                };
            if outstanding {
                account_count = account_count.saturating_add(1);
                if other.binding.device_id == entry.binding.device_id
                    && other.binding.space_id == entry.binding.space_id
                {
                    device_space_count = device_space_count.saturating_add(1);
                }
            }
        }
        if account_count > policy.max_outstanding_per_account
            || device_space_count > policy.max_outstanding_per_device_space
        {
            return Err(invalid);
        }
        let in_window = record
            .entries
            .iter()
            .filter(|other| issued_in_rate_window(other.issued_at, at))
            .count();
        if in_window > usize::try_from(policy.max_issued_per_minute).unwrap_or(0) {
            return Err(invalid);
        }
    }
    Ok(())
}

/// Tổng bão hòa thay vì cộng tràn: bất biến trần H1 giữ từng
/// tổng nhỏ, nhưng tổng qua nhiều dấu/khoản ở cực trị không
/// được wrap thành số nhỏ (báo cáo/kiểm trần sẽ tưởng còn chỗ)
/// hay panic ở debug.
fn saturating_total(values: impl Iterator<Item = u64>) -> u64 {
    values.fold(0_u64, |total, value| total.saturating_add(value))
}

/// Cửa sổ khẳng định PoP/phá hủy: quan sát không trước lúc cấp
/// vé, không sau `now`, còn hiệu lực tại `now`, độ dài cửa sổ
/// dương và không vượt TTL vé.
fn assertion_window_valid(
    issued_at: UnixSeconds,
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
    now: UnixSeconds,
    ttl_secs: i64,
) -> bool {
    observed_at >= issued_at
        && observed_at <= now
        && now < valid_until
        && valid_until
            .get()
            .checked_sub(observed_at.get())
            .is_some_and(|window| window > 0 && window <= ttl_secs)
}

macro_rules! redacted_debug {
    ($($name:ty),+ $(,)?) => {$(
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), " { .. }"))
            }
        }
    )+};
}

macro_rules! version_types {
    ($($(#[$meta:meta])* $name:ident),+ $(,)?) => {$(
        $(#[$meta])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(u64);

        impl $name {
            /// Phiên bản đầu tiên hợp lệ.
            pub const INITIAL: Self = Self(1);

            /// Bọc giá trị đã lưu; `0` bị từ chối (`None`) vì là
            /// giá trị rỗng/chưa khởi tạo, không phải phiên bản
            /// thật. Không có `Default`.
            #[must_use]
            pub const fn from_raw(raw: u64) -> Option<Self> {
                if raw == 0 { None } else { Some(Self(raw)) }
            }

            #[must_use]
            pub const fn get(self) -> u64 {
                self.0
            }
        }
    )+};
}

version_types!(
    /// Phiên bản tư cách thành viên của space tại thời điểm cấp
    /// vé (tăng khi tham gia lại sau thu hồi/rời).
    MembershipVersion,
    /// Phiên bản manifest nội dung space tại thời điểm cấp vé.
    ManifestVersion,
    /// Phiên bản trạng thái space (khóa/mở khóa, đóng băng) tại
    /// thời điểm cấp vé.
    StateVersion,
    /// Phiên bản đối tượng ciphertext mà vé nhắm tới.
    ObjectVersion,
);

redacted_debug!(
    MembershipVersion,
    ManifestVersion,
    StateVersion,
    ObjectVersion
);

/// Hàng rào fence của space gắn vào vé/dấu thu hồi/khẳng định
/// phá hủy: lệch bất kỳ thành phần nào là từ chối fail-closed.
/// `manifest_version`/`policy_version` tiến một mình không mở
/// lại cấp vé sau dấu thu hồi (xem doc aggregate).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct SpaceFence {
    pub epoch: Epoch,
    pub policy_version: PolicyVersion,
    pub membership_version: MembershipVersion,
    pub manifest_version: ManifestVersion,
    pub state_version: StateVersion,
}

macro_rules! digest_types {
    ($($(#[$meta:meta])* $name:ident),+ $(,)?) => {$(
        $(#[$meta])*
        #[derive(Clone, Copy, PartialEq, Eq, Hash)]
        pub struct $name {
            version: u16,
            bytes: [u8; 32],
        }

        impl $name {
            /// Dựng digest mờ từ phiên bản + 32 byte tầng gọi đã
            /// tính bằng cơ chế G2; chỉ phiên bản 1 và byte khác
            /// 0 toàn bộ mới hợp lệ (`None` nếu không). Domain
            /// không tự băm/ký và không diễn giải nội dung.
            #[must_use]
            pub fn from_parts(version: u16, bytes: [u8; 32]) -> Option<Self> {
                (version == 1 && bytes.iter().any(|byte| *byte != 0))
                    .then_some(Self { version, bytes })
            }

            #[must_use]
            pub const fn version(self) -> u16 {
                self.version
            }

            #[must_use]
            pub const fn bytes(self) -> [u8; 32] {
                self.bytes
            }

            const fn is_valid(self) -> bool {
                if self.version != 1 {
                    return false;
                }
                let mut index = 0;
                while index < 32 {
                    if self.bytes[index] != 0 {
                        return true;
                    }
                    index += 1;
                }
                false
            }
        }
    )+};
}

digest_types!(
    /// Digest mờ của audience (proxy/broker + môi trường/vùng)
    /// mà vé chỉ dùng được tại đó.
    AudienceDigest,
    /// Digest mờ của ciphertext đối tượng đúng phiên bản vé
    /// nhắm tới.
    CiphertextDigest,
    /// Digest mờ của thân request (thân rỗng cho request không
    /// thân) trong payload PoP.
    BodyDigest,
    /// Digest mờ của challenge server cấp cho lần trình PoP;
    /// trùng challenge cùng thiết bị khi còn giữ là replay.
    ChallengeDigest,
);

redacted_debug!(
    SpaceFence,
    AudienceDigest,
    CiphertextDigest,
    BodyDigest,
    ChallengeDigest
);

/// Thao tác vé nhắm tới. Vé đọc không dùng được để ghi/xóa:
/// thao tác gắn exact trong binding + PoP + method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TicketOperation {
    Read,
    Write,
    Overwrite,
    Delete,
}

impl TicketOperation {
    /// Method HTTP duy nhất khớp thao tác này.
    #[must_use]
    pub const fn method(self) -> TicketMethod {
        match self {
            Self::Read => TicketMethod::Get,
            Self::Write | Self::Overwrite => TicketMethod::Put,
            Self::Delete => TicketMethod::Delete,
        }
    }

    const fn is_destructive(self) -> bool {
        matches!(self, Self::Overwrite | Self::Delete)
    }
}

/// Mục đích cấp vé; `Prefetch` chỉ cho `Read` và tính vào mọi
/// trần như vé thường.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TicketPurpose {
    Interactive,
    Prefetch,
}

/// Method trình tại proxy/broker, khớp đóng với
/// [`TicketOperation::method`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TicketMethod {
    Get,
    Put,
    Delete,
}

/// Loại bản ciphertext của tệp mà vé nhắm tới.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TicketObjectKind {
    Original,
    Optimized,
    Preview,
}

/// Trạng thái phiên xem phía server tại thời điểm xét; không
/// tra cứu được là `Unknown`, fail-closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TicketSessionState {
    Active,
    Expired,
    Revoked,
    Unknown,
}

/// Khoảng byte ciphertext của một vé: `len >= 1`, đầu cuối
/// checked, không đòi căn chỉnh khúc mã hóa ở domain (trần độ
/// dài + biên đối tượng kiểm lúc cấp/dựng lại).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ByteRange {
    start: u64,
    len: u64,
}

impl ByteRange {
    /// `None` khi `len == 0` hoặc `start + len` tràn `u64`.
    #[must_use]
    pub const fn new(start: u64, len: u64) -> Option<Self> {
        if len == 0 || start.checked_add(len).is_none() {
            None
        } else {
            Some(Self { start, len })
        }
    }

    #[must_use]
    pub const fn start(self) -> u64 {
        self.start
    }

    #[must_use]
    pub const fn len(self) -> u64 {
        self.len
    }

    #[must_use]
    pub const fn is_empty(self) -> bool {
        false
    }

    /// Đầu cuối loại trừ, đã checked lúc dựng.
    #[must_use]
    pub const fn end(self) -> u64 {
        self.start + self.len
    }
}

redacted_debug!(ByteRange);

/// Gắn kết bất biến của một vé, mọi trường bắt buộc do server
/// suy từ CSDL trong giao dịch cấp, không lấy từ request.
/// `range` là `Some` cho Read/Write/Overwrite và `None` chỉ cho
/// Delete; `object_ciphertext_size > 0` và khoảng nằm trong đối
/// tượng. Không `Default`/`Serialize`, `Debug` che.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct TicketBinding {
    pub ticket_id: TicketId,
    pub account_id: AccountId,
    pub device_id: DeviceId,
    pub lease_id: LeaseId,
    pub space_id: SpaceId,
    pub item_id: ItemId,
    pub object_kind: TicketObjectKind,
    pub object_version: ObjectVersion,
    pub ciphertext_digest: CiphertextDigest,
    pub object_ciphertext_size: ByteCount,
    pub operation: TicketOperation,
    pub purpose: TicketPurpose,
    pub method: TicketMethod,
    pub range: Option<ByteRange>,
    pub audience_digest: AudienceDigest,
    pub fence: SpaceFence,
}

redacted_debug!(TicketBinding);

impl TicketBinding {
    fn is_valid(self, policy: AccessTicketPolicy) -> bool {
        if self.method != self.operation.method()
            || (self.purpose == TicketPurpose::Prefetch && self.operation != TicketOperation::Read)
            || self.object_ciphertext_size.get() == 0
            || !self.ciphertext_digest.is_valid()
            || !self.audience_digest.is_valid()
            || self.fence.policy_version.get() == 0
        {
            return false;
        }
        match (self.operation, self.range) {
            (TicketOperation::Delete, None) => true,
            (TicketOperation::Delete, Some(_)) => false,
            (_, None) => false,
            (_, Some(range)) => {
                !range.is_empty()
                    && range.len() <= policy.max_range_bytes
                    && range.end() <= self.object_ciphertext_size.get()
            }
        }
    }

    /// Độ dài khoảng byte tính đặt chỗ H1; Delete là 0.
    const fn chargeable_bytes(self) -> u64 {
        match self.range {
            Some(range) => range.len(),
            None => 0,
        }
    }
}

/// Ảnh chụp cấp vé: ảnh chụp vòng đời đầy đủ + `added_by_actor`
/// do server suy từ bản ghi tệp theo actor (không từ request),
/// dùng cho quyền `DeleteItem` của Delete/Overwrite.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct TicketIssueSnapshot {
    pub lifecycle: LifecycleSnapshot,
    pub added_by_actor: bool,
}

/// Ảnh chụp phiên xem/lease tại thời điểm cấp, suy từ
/// CSDL/server trong cùng giao dịch cấp (kèm
/// `authorize_lease_request` ở tầng gọi, xem doc module).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct TicketSessionSnapshot {
    pub lease_id: LeaseId,
    pub account_id: AccountId,
    pub device_id: DeviceId,
    pub space_id: SpaceId,
    pub state: TicketSessionState,
}

redacted_debug!(TicketIssueSnapshot, TicketSessionSnapshot);

/// Chính sách vé do tầng gọi truyền tường minh, lưu cùng bản
/// ghi; constructor CTO ở
/// [`AccessTicketPolicy::cto`]. Không `Default`: `validate`
/// thực thi mọi trần CTO đã chốt ở genesis/mọi mutation/dựng
/// lại, phủ struct-literal và gán lại trường `pub`.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct AccessTicketPolicy {
    /// TTL vé (giây), dương và không vượt
    /// [`crate::cto_policy::TICKET_TTL_SECS`].
    pub ttl_secs: i64,
    /// Trần byte mỗi khoảng, dương và không vượt
    /// [`crate::cto_policy::TICKET_MAX_RANGE_BYTES`].
    pub max_range_bytes: u64,
    /// Trần vé outstanding mỗi thiết bị/space (gồm in-flight).
    pub max_outstanding_per_device_space: u32,
    /// Trần vé outstanding mỗi tài khoản (gồm in-flight).
    pub max_outstanding_per_account: u32,
    /// Trần vé cấp mỗi phút mỗi tài khoản.
    pub max_issued_per_minute: u32,
    /// Trần byte đặt chỗ hậu-thu-hồi mỗi khóa
    /// (thiết bị, space, membership_version, epoch) của một dấu.
    pub post_revocation_max_bytes_per_device_space: u64,
    /// Trần byte đặt chỗ hậu-thu-hồi tổng của một dấu thu hồi.
    pub post_revocation_max_bytes_per_account: u64,
}

redacted_debug!(AccessTicketPolicy);

impl AccessTicketPolicy {
    pub(crate) fn validate(self) -> Result<(), AccessTicketError> {
        let device_charge_cap =
            u64::from(self.max_outstanding_per_device_space).checked_mul(self.max_range_bytes);
        let account_charge_cap =
            u64::from(self.max_outstanding_per_account).checked_mul(self.max_range_bytes);
        let valid = self.ttl_secs > 0
            && self.ttl_secs <= TICKET_TTL_SECS
            && self.max_range_bytes > 0
            && self.max_range_bytes <= TICKET_MAX_RANGE_BYTES
            && self.max_outstanding_per_device_space > 0
            && self.max_outstanding_per_device_space <= TICKET_MAX_OUTSTANDING_PER_DEVICE_SPACE
            && self.max_outstanding_per_account > 0
            && self.max_outstanding_per_account <= TICKET_MAX_OUTSTANDING_PER_ACCOUNT
            && self.max_outstanding_per_device_space <= self.max_outstanding_per_account
            && self.max_issued_per_minute > 0
            && self.max_issued_per_minute <= TICKET_MAX_ISSUED_PER_MINUTE_PER_ACCOUNT
            && self.post_revocation_max_bytes_per_device_space > 0
            && self.post_revocation_max_bytes_per_device_space
                <= TICKET_POST_REVOCATION_MAX_BYTES_PER_DEVICE_SPACE
            && self.post_revocation_max_bytes_per_account > 0
            && self.post_revocation_max_bytes_per_account
                <= TICKET_POST_REVOCATION_MAX_BYTES_PER_ACCOUNT
            && device_charge_cap
                .is_some_and(|cap| self.post_revocation_max_bytes_per_device_space <= cap)
            && account_charge_cap
                .is_some_and(|cap| self.post_revocation_max_bytes_per_account <= cap);
        if valid {
            Ok(())
        } else {
            Err(AccessTicketError::InvalidPolicy)
        }
    }
}

/// Phần trình vé tại proxy/broker khi tiêu thụ: vé nào, method,
/// khoảng, digest thân và audience thực tế của request. Đối
/// chiếu exact với binding + khẳng định PoP.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct TicketPresentation {
    pub ticket_id: TicketId,
    pub method: TicketMethod,
    pub range: Option<ByteRange>,
    pub body_digest: BodyDigest,
    pub audience_digest: AudienceDigest,
}

redacted_debug!(TicketPresentation);

/// Fingerprint cấu trúc của khẳng định PoP đã tiêu thụ, lưu trên
/// mục vé cho thử lại exact/dựng lại. Trường `pub` chỉ cho ánh
/// xạ lưu trữ tầng gọi; không `Clone`/`Serialize`, `Debug` che.
#[derive(PartialEq, Eq)]
pub struct ProofOfPossessionFingerprint {
    pub ticket_id: TicketId,
    pub account_id: AccountId,
    pub device_id: DeviceId,
    pub space_id: SpaceId,
    pub item_id: ItemId,
    pub operation: TicketOperation,
    pub method: TicketMethod,
    pub range: Option<ByteRange>,
    pub body_digest: BodyDigest,
    pub audience_digest: AudienceDigest,
    pub membership_version: MembershipVersion,
    pub epoch: Epoch,
    pub policy_version: PolicyVersion,
    pub object_version: ObjectVersion,
    pub ciphertext_digest: CiphertextDigest,
    pub challenge_digest: ChallengeDigest,
    pub observed_at: UnixSeconds,
    pub valid_until: UnixSeconds,
}

/// Khẳng định mờ server đã xác minh proof-of-possession khóa
/// thiết bị trên payload canonical gắn exact mọi trục dưới đây
/// (cơ chế ký/challenge ADR G1/G2; domain không tự xác minh chữ
/// ký). Trường riêng tư, không `Clone`/`Copy`/`Serialize`,
/// `Debug` che, tiêu hao theo giá trị kể cả khi bị từ chối.
pub struct VerifiedProofOfPossessionAssertion {
    fields: ProofOfPossessionFingerprint,
}

impl VerifiedProofOfPossessionAssertion {
    /// Mint duy nhất sau khi server xác minh thật PoP cho đúng
    /// request này; `observed_at` là giờ server xác minh.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn from_server_verification(
        ticket_id: TicketId,
        account_id: AccountId,
        device_id: DeviceId,
        space_id: SpaceId,
        item_id: ItemId,
        operation: TicketOperation,
        method: TicketMethod,
        range: Option<ByteRange>,
        body_digest: BodyDigest,
        audience_digest: AudienceDigest,
        membership_version: MembershipVersion,
        epoch: Epoch,
        policy_version: PolicyVersion,
        object_version: ObjectVersion,
        ciphertext_digest: CiphertextDigest,
        challenge_digest: ChallengeDigest,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> Self {
        Self {
            fields: ProofOfPossessionFingerprint {
                ticket_id,
                account_id,
                device_id,
                space_id,
                item_id,
                operation,
                method,
                range,
                body_digest,
                audience_digest,
                membership_version,
                epoch,
                policy_version,
                object_version,
                ciphertext_digest,
                challenge_digest,
                observed_at,
                valid_until,
            },
        }
    }
}

redacted_debug!(
    ProofOfPossessionFingerprint,
    VerifiedProofOfPossessionAssertion
);

/// Cách kiểm phá hủy đã thực hiện tại thời điểm thực thi:
/// kiểm online trạng thái hiện tại, hoặc CAS manifest bắt buộc
/// với fence. Khẳng định không chứng minh CAS đã commit (xem
/// doc module).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DestructiveCheckKind {
    OnlineCheck,
    ManifestCas,
}

/// Fingerprint cấu trúc của khẳng định phá hủy đã tiêu thụ, lưu
/// trên mục vé. Không `Clone`/`Serialize`, `Debug` che.
#[derive(PartialEq, Eq)]
pub struct DestructiveExecutionFingerprint {
    pub ticket_id: TicketId,
    pub operation: TicketOperation,
    pub account_id: AccountId,
    pub device_id: DeviceId,
    pub space_id: SpaceId,
    pub item_id: ItemId,
    pub kind: DestructiveCheckKind,
    pub current_fence: SpaceFence,
    pub account_state: AccountState,
    pub membership_state: MembershipState,
    pub device_state: DeviceState,
    pub session_state: TicketSessionState,
    pub observed_at: UnixSeconds,
    pub valid_until: UnixSeconds,
}

/// Khẳng định mờ server đã kiểm online/CAS fence hiện tại cho
/// đúng thao tác phá hủy (Overwrite/Delete) này tại thời điểm
/// thực thi. Thiếu cho Overwrite/Delete hoặc trình cho
/// Read/Write đều bị từ chối. Trường riêng tư, không
/// `Clone`/`Copy`/`Serialize`, `Debug` che, tiêu hao theo giá
/// trị kể cả khi bị từ chối.
pub struct VerifiedDestructiveExecutionAssertion {
    fields: DestructiveExecutionFingerprint,
}

impl VerifiedDestructiveExecutionAssertion {
    /// Mint duy nhất sau khi server kiểm thật online/CAS trong
    /// cùng giao dịch tiêu thụ vé; CAS commit vẫn là nghĩa vụ
    /// tầng gọi, thất bại thì vé cháy.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn from_server_verification(
        ticket_id: TicketId,
        operation: TicketOperation,
        account_id: AccountId,
        device_id: DeviceId,
        space_id: SpaceId,
        item_id: ItemId,
        kind: DestructiveCheckKind,
        current_fence: SpaceFence,
        account_state: AccountState,
        membership_state: MembershipState,
        device_state: DeviceState,
        session_state: TicketSessionState,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> Self {
        Self {
            fields: DestructiveExecutionFingerprint {
                ticket_id,
                operation,
                account_id,
                device_id,
                space_id,
                item_id,
                kind,
                current_fence,
                account_state,
                membership_state,
                device_state,
                session_state,
                observed_at,
                valid_until,
            },
        }
    }
}

redacted_debug!(
    DestructiveExecutionFingerprint,
    VerifiedDestructiveExecutionAssertion
);

/// Nguyên nhân stream vé bị hủy giữa chừng.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TicketAbortCause {
    Client,
    Proxy,
    Deadline,
    RevokedImmediate,
}

/// Kết thúc truyền do tầng gọi báo khi hoàn tất vé in-flight
/// trước deadline; tại/sau deadline domain ghi
/// `Aborted { cause: Deadline }` bất kể kết thúc trình.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TicketFinishEnd {
    Completed,
    AbortedClient,
    AbortedProxy,
}

/// Trạng thái một vé; terminal (`Completed`/`Aborted`/
/// `Expired`/`Revoked`) bất biến. `InFlight` vẫn giữ slot
/// outstanding tới terminal/deadline.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum TicketState {
    Issued,
    InFlight {
        consumed_at: UnixSeconds,
    },
    Completed {
        finished_at: UnixSeconds,
    },
    Aborted {
        cause: TicketAbortCause,
        finished_at: UnixSeconds,
    },
    Expired {
        observed_at: UnixSeconds,
    },
    Revoked {
        revoked_at: UnixSeconds,
    },
}

impl TicketState {
    /// Mốc kết thúc truyền (`Completed`/`Aborted`); trạng thái
    /// khác không có mốc này.
    const fn finished_at(self) -> Option<UnixSeconds> {
        match self {
            Self::Completed { finished_at } | Self::Aborted { finished_at, .. } => {
                Some(finished_at)
            }
            _ => None,
        }
    }

    const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Completed { .. }
                | Self::Aborted { .. }
                | Self::Expired { .. }
                | Self::Revoked { .. }
        )
    }
}

redacted_debug!(TicketState);

/// Phạm vi một dấu thu hồi. `Member`/`Device` ân hạn vé đọc cũ
/// trong hạn dưới trần byte H1 (chỉ `Read` tiêu thụ sau dấu
/// được; `Write`/`Overwrite`/`Delete` sau dấu bị chặn, vé
/// in-flight từ trước dấu giữ đặt chỗ phần chưa phục vụ,
/// `Delete` là 0); `Account`/`SpaceLocked` cắt ngay (không ân
/// hạn, kể cả nghi lộ/khóa tài khoản). `AccountUnlock` không
/// phải thu hồi: nó supersede mọi dấu `Account` trước nó cho
/// cấp vé tương lai, không cắt/tính byte/hồi sinh vé nào.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum RevocationScope {
    Member {
        space_id: SpaceId,
    },
    Device {
        device_id: DeviceId,
    },
    Account,
    /// Mở khóa tài khoản đã commit ở nguồn; ghi cùng giao dịch
    /// mở khóa, `served` phải rỗng. Chỉ supersede dấu `Account`
    /// có sequence nhỏ hơn; khóa lại sau đó là dấu `Account`
    /// mới chặn tiếp.
    AccountUnlock,
    SpaceLocked {
        space_id: SpaceId,
        cause: SpaceLockCause,
    },
}

/// Nguyên nhân khóa space cắt vé ngay.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SpaceLockCause {
    SuspectedExposure,
    AccountLock,
    SecurityLock,
}

redacted_debug!(RevocationScope);

impl RevocationScope {
    const fn is_grace(self) -> bool {
        matches!(self, Self::Member { .. } | Self::Device { .. })
    }

    const fn is_immediate_cut(self) -> bool {
        matches!(self, Self::Account | Self::SpaceLocked { .. })
    }

    /// Vé có bị dấu này cắt/tính byte không. `AccountUnlock`
    /// không khớp vé nào theo nghĩa đó (chỉ supersede dấu
    /// `Account` khi xét cấp vé).
    fn matches(self, binding: TicketBinding) -> bool {
        match self {
            Self::Member { space_id } | Self::SpaceLocked { space_id, .. } => {
                binding.space_id == space_id
            }
            Self::Device { device_id } => binding.device_id == device_id,
            Self::Account => true,
            Self::AccountUnlock => false,
        }
    }
}

/// Tóm tắt một vé cho tầng gọi sau mutation/truy vấn: không
/// binding/digest/khóa, `Debug` che, không
/// `Clone`/`Copy`/`Default`/`Serialize`.
#[derive(PartialEq, Eq)]
pub struct TicketSummary {
    ticket_id: TicketId,
    operation: TicketOperation,
    purpose: TicketPurpose,
    state: TicketState,
    issued_at: UnixSeconds,
    expires_at: UnixSeconds,
}

impl TicketSummary {
    #[must_use]
    pub const fn ticket_id(&self) -> TicketId {
        self.ticket_id
    }
    #[must_use]
    pub const fn operation(&self) -> TicketOperation {
        self.operation
    }
    #[must_use]
    pub const fn purpose(&self) -> TicketPurpose {
        self.purpose
    }
    #[must_use]
    pub const fn state(&self) -> TicketState {
        self.state
    }
    #[must_use]
    pub const fn issued_at(&self) -> UnixSeconds {
        self.issued_at
    }
    #[must_use]
    pub const fn expires_at(&self) -> UnixSeconds {
        self.expires_at
    }
    /// Deadline truyền của vé in-flight, bằng hạn vé.
    #[must_use]
    pub const fn deadline(&self) -> UnixSeconds {
        self.expires_at
    }
}

/// Hiệu ứng đóng của một mutation thật, tiêu thụ đúng một lần
/// trong cùng giao dịch ghi bản ghi. Không
/// `Clone`/`Copy`/`Default`/`Serialize`, `Debug` che.
#[derive(PartialEq, Eq)]
pub enum AccessTicketEffect {
    TicketIssued {
        ticket_id: TicketId,
    },
    /// Chỉ phát ở lần tiêu thụ đầu thắng; không phục vụ byte
    /// nào trước khi giao dịch tiêu thụ commit.
    TransferAuthorized {
        ticket_id: TicketId,
    },
    AbortTransfer {
        ticket_id: TicketId,
    },
    TicketExpired {
        ticket_id: TicketId,
    },
    TicketRevoked {
        ticket_id: TicketId,
    },
    /// Byte đã đặt chỗ vào bộ đếm H1 của dấu thu hồi này, không
    /// hoàn phần không dùng.
    PostRevocationBytesReserved {
        mark_operation_id: TicketOperationId,
        ticket_id: TicketId,
        device_id: DeviceId,
        space_id: SpaceId,
        bytes: ByteCount,
    },
}

/// Kết cục một mutation. `AlreadyApplied`/`NoChange` không
/// mutate, không hiệu ứng, không tăng `generation`. Không
/// `Clone`/`Copy`/`Default`/`Serialize`, `Debug` che.
#[derive(PartialEq, Eq)]
pub enum AccessTicketOutcome {
    Applied {
        summary: Option<TicketSummary>,
        effects: Vec<AccessTicketEffect>,
    },
    AlreadyApplied {
        summary: Option<TicketSummary>,
    },
    NoChange,
}

redacted_debug!(TicketSummary, AccessTicketEffect, AccessTicketOutcome);

/// Lỗi vé nội bộ, phân biệt lý do cho phía server/test; ra
/// ngoài chỉ [`AccessTicketError::public_code`] generic duy
/// nhất, `Display`/`Debug` che, không lộ binding/tồn tại vé.
#[derive(Clone, Copy, PartialEq, Eq, Error)]
pub enum AccessTicketError {
    #[error("access ticket not available")]
    InvalidPolicy,
    #[error("access ticket not available")]
    ClockRollback,
    #[error("access ticket not available")]
    InvalidBinding,
    #[error("access ticket not available")]
    SnapshotMismatch,
    #[error("access ticket not available")]
    NotAuthorized,
    #[error("access ticket not available")]
    RevocationBlocked,
    #[error("access ticket not available")]
    OutstandingLimit,
    #[error("access ticket not available")]
    IssueRateLimit,
    #[error("access ticket not available")]
    TicketNotAvailable,
    #[error("access ticket not available")]
    OperationConflict,
    #[error("access ticket not available")]
    AlreadyConsumed,
    #[error("access ticket not available")]
    AssertionMismatch,
    #[error("access ticket not available")]
    ChallengeReplay,
    #[error("access ticket not available")]
    PostRevocationLimit,
    #[error("access ticket not available")]
    Overflow,
    #[error("access ticket not available")]
    InvalidRecord,
}

impl AccessTicketError {
    /// Mã lỗi công khai duy nhất được phép trả ra ngoài, giống
    /// nhau cho mọi biến thể.
    #[must_use]
    pub const fn public_code(self) -> &'static str {
        PUBLIC_CODE
    }
}

redacted_debug!(AccessTicketError);

/// Phạm vi truy vấn vé outstanding tại một mốc.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum TicketOutstandingScope {
    Account,
    DeviceSpace {
        device_id: DeviceId,
        space_id: SpaceId,
    },
}

redacted_debug!(TicketOutstandingScope);

/// Bản ghi tiêu thụ lưu trên mục vé (fingerprint exact).
/// `sequence` là thứ tự mutation dùng chung với mục vé/dấu:
/// phân biệt tiêu thụ trước/sau dấu trong cùng một giây khi
/// dựng lại (thời gian giây một mình không đủ).
pub struct TicketConsumeRecord {
    pub sequence: u64,
    pub operation_id: TicketOperationId,
    pub presentation: TicketPresentation,
    pub proof_of_possession: ProofOfPossessionFingerprint,
    pub destructive: Option<DestructiveExecutionFingerprint>,
    pub consumed_at: UnixSeconds,
}

/// Bản ghi hoàn tất lưu trên mục vé (fingerprint exact).
/// `sequence` như [`TicketConsumeRecord::sequence`]: phân biệt
/// hoàn tất trước/sau dấu trong cùng một giây khi dựng lại.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct TicketFinishRecord {
    pub sequence: u64,
    pub operation_id: TicketOperationId,
    pub end: TicketFinishEnd,
    pub finished_at: UnixSeconds,
}

/// Một mục vé trong bản ghi lưu trữ. Không
/// `Clone`/`Copy`/`Default`/`Serialize`, `Debug` che.
pub struct AccessTicketEntryRecord {
    pub sequence: u64,
    pub binding: TicketBinding,
    pub issued_at: UnixSeconds,
    pub expires_at: UnixSeconds,
    pub state: TicketState,
    pub issue_operation_id: TicketOperationId,
    pub consume: Option<TicketConsumeRecord>,
    pub finish: Option<TicketFinishRecord>,
}

/// Một khoản đặt chỗ H1 trên dấu thu hồi, khóa
/// (thiết bị, space, membership_version, epoch) của vé bị tính.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PostRevocationChargeRecord {
    pub ticket_id: TicketId,
    pub device_id: DeviceId,
    pub space_id: SpaceId,
    pub membership_version: MembershipVersion,
    pub epoch: Epoch,
    pub bytes: ByteCount,
}

impl PostRevocationChargeRecord {
    /// Khoản đặt chỗ cho đúng vé/khóa của `binding`.
    fn for_binding(binding: TicketBinding, bytes: u64) -> Self {
        Self {
            ticket_id: binding.ticket_id,
            device_id: binding.device_id,
            space_id: binding.space_id,
            membership_version: binding.fence.membership_version,
            epoch: binding.fence.epoch,
            bytes: ByteCount::new(bytes),
        }
    }

    fn matches_key(
        self,
        device_id: DeviceId,
        space_id: SpaceId,
        membership_version: MembershipVersion,
        epoch: Epoch,
    ) -> bool {
        self.device_id == device_id
            && self.space_id == space_id
            && self.membership_version == membership_version
            && self.epoch == epoch
    }

    /// Hiệu ứng đặt chỗ của khoản này; khoản 0 byte không phát
    /// hiệu ứng.
    fn reserved_effect(self, mark_operation_id: TicketOperationId) -> Option<AccessTicketEffect> {
        (self.bytes.get() > 0).then_some(AccessTicketEffect::PostRevocationBytesReserved {
            mark_operation_id,
            ticket_id: self.ticket_id,
            device_id: self.device_id,
            space_id: self.space_id,
            bytes: self.bytes,
        })
    }
}

/// Account-source identity and the immutable, pre-cut journal boundary.
/// The caller must load it from the committed source transaction; no
/// authority is derived from these fields alone. Epoch is an account-lock
/// axis, not a SpaceFence.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum AccountCutFence {
    Lock {
        source: AccountLockOperationId,
        generation: u64,
        epoch: u64,
        cutoff_sequence: u64,
    },
    Closure {
        source: AccountClosureOperationId,
        generation: u64,
        cutoff_sequence: u64,
    },
}

impl AccountCutFence {
    #[must_use]
    pub const fn scope(self) -> RevocationScope {
        match self {
            Self::Lock { epoch, .. } if epoch % 2 == 0 => RevocationScope::AccountUnlock,
            _ => RevocationScope::Account,
        }
    }

    #[must_use]
    pub const fn cutoff_sequence(self) -> u64 {
        match self {
            Self::Lock {
                cutoff_sequence, ..
            }
            | Self::Closure {
                cutoff_sequence, ..
            } => cutoff_sequence,
        }
    }

    #[must_use]
    pub fn operation_id(self) -> Option<TicketOperationId> {
        TicketOperationId::from_uuid(match self {
            Self::Lock { source, .. } => source.as_uuid(),
            Self::Closure { source, .. } => source.as_uuid(),
        })
    }

    fn valid_for(
        self,
        scope: RevocationScope,
        sequence: u64,
        operation: TicketOperationId,
    ) -> bool {
        let shape = match self {
            Self::Lock {
                generation, epoch, ..
            } => (2..=1_000_000_000).contains(&generation) && (1..=1_000_000_000).contains(&epoch),
            Self::Closure { generation, .. } => generation == 2,
        };
        shape
            && self.scope() == scope
            && self.cutoff_sequence().checked_add(1) == Some(sequence)
            && sequence <= 1_000_000_000
            && self.operation_id() == Some(operation)
    }
}

/// Versioned revocation mark fingerprint. Legacy account marks preserve
/// their old SpaceFence bytes but do not derive an account cutoff from them.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum RevocationFence {
    Space(SpaceFence),
    LegacyAccount(SpaceFence),
    Account(AccountCutFence),
}

impl RevocationFence {
    fn valid_for(
        self,
        scope: RevocationScope,
        sequence: u64,
        operation: TicketOperationId,
    ) -> bool {
        let account = matches!(
            scope,
            RevocationScope::Account | RevocationScope::AccountUnlock
        );
        match self {
            Self::Space(f) => !account && f.policy_version.get() != 0,
            Self::LegacyAccount(f) => account && f.policy_version.get() != 0,
            Self::Account(f) => f.valid_for(scope, sequence, operation),
        }
    }
}

redacted_debug!(AccountCutFence, RevocationFence);

/// Một dấu thu hồi trong bản ghi: giữ vĩnh viễn trong aggregate
/// (thiết bị bị thu hồi chặn cấp lại vĩnh viễn theo `DeviceId`;
/// đặt chỗ H1 không hoàn), `served` đã sắp xếp theo vé.
pub struct RevocationMarkRecord {
    pub sequence: u64,
    pub operation_id: TicketOperationId,
    pub scope: RevocationScope,
    pub fence: RevocationFence,
    pub committed_at: UnixSeconds,
    pub recorded_at: UnixSeconds,
    pub served: Vec<(TicketId, ByteCount)>,
    pub charges: Vec<PostRevocationChargeRecord>,
}

/// Bản ghi aggregate cho ánh xạ lưu trữ tầng gọi. Không
/// `Clone`/`Copy`/`Default`/`Serialize`, `Debug` che.
pub struct AccountAccessTicketsRecord {
    pub account_id: AccountId,
    pub policy: AccessTicketPolicy,
    pub generation: u64,
    pub created_at: UnixSeconds,
    pub last_event_at: UnixSeconds,
    pub next_sequence: u64,
    pub entries: Vec<AccessTicketEntryRecord>,
    pub marks: Vec<RevocationMarkRecord>,
}

/// Hàng rào kỳ vọng độc lập khi dựng lại: tài khoản + chính
/// sách suy từ hàng CSDL, không lấy từ chính bản ghi/request.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ExpectedAccessTicketsBinding {
    pub account_id: AccountId,
    pub policy: AccessTicketPolicy,
}

redacted_debug!(
    TicketConsumeRecord,
    TicketFinishRecord,
    AccessTicketEntryRecord,
    PostRevocationChargeRecord,
    RevocationMarkRecord,
    AccountAccessTicketsRecord,
    ExpectedAccessTicketsBinding
);

struct TicketEntry {
    sequence: u64,
    binding: TicketBinding,
    issued_at: UnixSeconds,
    expires_at: UnixSeconds,
    state: TicketState,
    issue_operation_id: TicketOperationId,
    consume: Option<TicketConsumeRecord>,
    finish: Option<TicketFinishRecord>,
}

impl TicketEntry {
    fn summary(&self) -> TicketSummary {
        TicketSummary {
            ticket_id: self.binding.ticket_id,
            operation: self.binding.operation,
            purpose: self.binding.purpose,
            state: self.state,
            issued_at: self.issued_at,
            expires_at: self.expires_at,
        }
    }

    fn outstanding_at(&self, now: UnixSeconds) -> bool {
        matches!(
            self.state,
            TicketState::Issued | TicketState::InFlight { .. }
        ) && now < self.expires_at
    }
}

struct RevocationMark {
    sequence: u64,
    operation_id: TicketOperationId,
    scope: RevocationScope,
    fence: RevocationFence,
    committed_at: UnixSeconds,
    recorded_at: UnixSeconds,
    served: Vec<(TicketId, ByteCount)>,
    charges: Vec<PostRevocationChargeRecord>,
}

impl RevocationMark {
    fn reserved_total(&self) -> u64 {
        saturating_total(self.charges.iter().map(|charge| charge.bytes.get()))
    }

    fn reserved_for_key(
        &self,
        device_id: DeviceId,
        space_id: SpaceId,
        membership_version: MembershipVersion,
        epoch: Epoch,
    ) -> u64 {
        saturating_total(
            self.charges
                .iter()
                .filter(|charge| charge.matches_key(device_id, space_id, membership_version, epoch))
                .map(|charge| charge.bytes.get()),
        )
    }

    /// Khoản đặt chỗ `charge` cho vé `binding` còn trong cả trần
    /// khóa lẫn trần tổng của dấu này không. Cộng checked: tràn
    /// là `Overflow`, không bão hòa thành vừa trần.
    fn charge_fits(
        &self,
        policy: AccessTicketPolicy,
        binding: TicketBinding,
        charge: u64,
    ) -> Result<bool, AccessTicketError> {
        let key_total = self
            .reserved_for_key(
                binding.device_id,
                binding.space_id,
                binding.fence.membership_version,
                binding.fence.epoch,
            )
            .checked_add(charge)
            .ok_or(AccessTicketError::Overflow)?;
        let mark_total = self
            .reserved_total()
            .checked_add(charge)
            .ok_or(AccessTicketError::Overflow)?;
        Ok(
            key_total <= policy.post_revocation_max_bytes_per_device_space
                && mark_total <= policy.post_revocation_max_bytes_per_account,
        )
    }

    fn has_charge_for(&self, ticket_id: TicketId) -> bool {
        self.charges
            .iter()
            .any(|charge| charge.ticket_id == ticket_id)
    }
}

/// Aggregate vé của đúng một tài khoản. `generation` tăng đúng
/// 1 mỗi mutation thật (`AlreadyApplied`/`NoChange`/lỗi không
/// tăng, không mutate dở); `last_event_at` không lùi;
/// `sequence` đơn điệu dùng chung cho mục vé + tiêu thụ + hoàn
/// tất + dấu thu hồi/mở khóa, dấu khớp vé có sequence nhỏ hơn
/// dấu. `observe_time`/`purge_terminal` không cấp sequence:
/// chuyển terminal do quan sát thời gian (`Expired`/abort
/// `Deadline`) trong cùng giây với dấu ân hạn là giới hạn dựng
/// lại còn lại (xem doc `rehydrate`). Không
/// `Clone`/`Serialize`, `Debug` che.
pub struct AccountAccessTickets {
    account_id: AccountId,
    policy: AccessTicketPolicy,
    generation: u64,
    created_at: UnixSeconds,
    last_event_at: UnixSeconds,
    next_sequence: u64,
    entries: Vec<TicketEntry>,
    marks: Vec<RevocationMark>,
}

redacted_debug!(AccountAccessTickets);

impl AccountAccessTickets {
    /// Genesis lười cho tài khoản chưa có aggregate (xem doc
    /// module: duy nhất mỗi tài khoản ở CSDL, không nối bundle
    /// tạo tài khoản). `generation` khởi đầu 1.
    ///
    /// # Errors
    ///
    /// [`AccessTicketError::InvalidPolicy`] khi chính sách vượt
    /// trần CTO/không dương/lệch quan hệ trần.
    pub fn create(
        account_id: AccountId,
        policy: AccessTicketPolicy,
        now: UnixSeconds,
    ) -> Result<Self, AccessTicketError> {
        policy.validate()?;
        Ok(Self {
            account_id,
            policy,
            generation: 1,
            created_at: now,
            last_event_at: now,
            next_sequence: 1,
            entries: Vec::new(),
            marks: Vec::new(),
        })
    }

    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.account_id
    }

    #[must_use]
    pub const fn policy(&self) -> AccessTicketPolicy {
        self.policy
    }

    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    #[must_use]
    pub const fn last_event_at(&self) -> UnixSeconds {
        self.last_event_at
    }

    /// Số mục vé còn giữ (terminal bị purge sau hạn + cửa sổ
    /// tần suất; dấu thu hồi giữ vĩnh viễn).
    #[must_use]
    pub fn tracked_ticket_count(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn revocation_mark_count(&self) -> usize {
        self.marks.len()
    }

    fn check_clock(&self, now: UnixSeconds) -> Result<(), AccessTicketError> {
        if now < self.last_event_at {
            Err(AccessTicketError::ClockRollback)
        } else {
            Ok(())
        }
    }

    fn next_generation(&self) -> Result<u64, AccessTicketError> {
        self.generation
            .checked_add(1)
            .ok_or(AccessTicketError::Overflow)
    }

    fn operation_in_use(&self, operation_id: TicketOperationId) -> bool {
        self.entries.iter().any(|entry| {
            entry.issue_operation_id == operation_id
                || entry
                    .consume
                    .as_ref()
                    .is_some_and(|consume| consume.operation_id == operation_id)
                || entry
                    .finish
                    .is_some_and(|finish| finish.operation_id == operation_id)
        }) || self
            .marks
            .iter()
            .any(|mark| mark.operation_id == operation_id)
    }

    /// Dấu thu hồi cũ có chặn cấp vé binding này không (vé cấp
    /// tại `before_sequence`: `next_sequence` khi cấp thật,
    /// sequence của mục vé khi dựng lại lịch sử): thiết bị bị
    /// thu hồi chặn vĩnh viễn theo `DeviceId`; thành viên mở
    /// lại khi `membership_version` hoặc `epoch` lớn hơn fence
    /// sau thu hồi; khóa space mở lại khi `epoch` hoặc
    /// `state_version` của đúng space đó lớn hơn fence sau
    /// khóa. Tiến `manifest_version`/`policy_version` một mình
    /// không mở. Khóa tài khoản không so fence space (bộ đếm
    /// theo space, so giữa space sẽ brick mở khóa): dấu
    /// `Account` chặn tới khi có dấu `AccountUnlock` với
    /// sequence nằm giữa dấu khóa và điểm cấp; bump
    /// epoch/state một mình không mở khóa tài khoản.
    fn mark_blocks_issue(
        marks: &[RevocationMark],
        mark: &RevocationMark,
        binding: TicketBinding,
        before_sequence: u64,
    ) -> bool {
        match mark.scope {
            RevocationScope::Device { device_id } => binding.device_id == device_id,
            RevocationScope::Member { space_id } => {
                if let RevocationFence::Space(fence) = mark.fence {
                    binding.space_id == space_id
                        && binding.fence.membership_version <= fence.membership_version
                        && binding.fence.epoch <= fence.epoch
                } else {
                    true // unreachable for valid storage; fail closed
                }
            }
            RevocationScope::Account => !marks.iter().any(|other| {
                other.scope == RevocationScope::AccountUnlock
                    && other.sequence > mark.sequence
                    && other.sequence < before_sequence
            }),
            RevocationScope::AccountUnlock => false,
            RevocationScope::SpaceLocked { space_id, .. } => {
                if let RevocationFence::Space(fence) = mark.fence {
                    binding.space_id == space_id
                        && binding.fence.epoch <= fence.epoch
                        && binding.fence.state_version <= fence.state_version
                } else {
                    true
                }
            }
        }
    }

    /// Số vé outstanding suy từ trạng thái tại `now` (Issued
    /// hoặc InFlight và chưa tới hạn; tiêu thụ không giải phóng
    /// slot, chạm deadline thì slot tự hết).
    #[must_use]
    pub fn outstanding_at(&self, now: UnixSeconds, scope: TicketOutstandingScope) -> u32 {
        let count = self
            .entries
            .iter()
            .filter(|entry| entry.outstanding_at(now))
            .filter(|entry| match scope {
                TicketOutstandingScope::Account => true,
                TicketOutstandingScope::DeviceSpace {
                    device_id,
                    space_id,
                } => entry.binding.device_id == device_id && entry.binding.space_id == space_id,
            })
            .count();
        u32::try_from(count).unwrap_or(u32::MAX)
    }

    /// Tổng byte đã đặt chỗ hậu-thu-hồi trên mọi dấu, không
    /// hoàn; giữ nguyên sau khi mục vé bị purge.
    #[must_use]
    pub fn post_revocation_reserved(&self) -> ByteCount {
        ByteCount::new(saturating_total(
            self.marks.iter().map(RevocationMark::reserved_total),
        ))
    }

    /// Byte đã đặt chỗ cho đúng khóa (thiết bị, space,
    /// membership_version, epoch) cộng trên mọi dấu.
    #[must_use]
    pub fn post_revocation_reserved_for_key(
        &self,
        device_id: DeviceId,
        space_id: SpaceId,
        membership_version: MembershipVersion,
        epoch: Epoch,
    ) -> ByteCount {
        ByteCount::new(saturating_total(self.marks.iter().map(|mark| {
            mark.reserved_for_key(device_id, space_id, membership_version, epoch)
        })))
    }

    #[must_use]
    pub fn ticket_summary(&self, ticket_id: TicketId) -> Option<TicketSummary> {
        self.entries
            .iter()
            .find(|entry| entry.binding.ticket_id == ticket_id)
            .map(TicketEntry::summary)
    }

    /// Cấp một vé mới. Thứ tự kiểm cố định: chính sách → đồng
    /// hồ → thử lại exact/xung đột → binding hợp lệ → khớp
    /// tài khoản/ảnh chụp/vòng đời/phiên + fence epoch/policy →
    /// trạng thái phiên/tài khoản/thành viên/thiết bị `Active`
    /// → quyền vòng đời (Read `View`, Write `AddItem`, Delete
    /// `DeleteItem`, Overwrite cả hai) → khóa bảo mật → dấu thu
    /// hồi chặn → trần outstanding → tần suất cấp. Từ chối
    /// không tính tần suất, thử lại exact không tính lại.
    ///
    /// # Errors
    ///
    /// Lỗi generic nội bộ; ra ngoài chỉ `public_code`.
    #[allow(clippy::too_many_arguments)]
    pub fn issue(
        &mut self,
        lifecycle: &SpaceLifecycle,
        snapshot: &TicketIssueSnapshot,
        session: &TicketSessionSnapshot,
        operation_id: TicketOperationId,
        binding: TicketBinding,
        now: UnixSeconds,
    ) -> Result<AccessTicketOutcome, AccessTicketError> {
        self.policy.validate()?;
        self.check_clock(now)?;
        if let Some(entry) = self
            .entries
            .iter()
            .find(|entry| entry.issue_operation_id == operation_id)
        {
            return if entry.binding == binding {
                Ok(AccessTicketOutcome::AlreadyApplied {
                    summary: Some(entry.summary()),
                })
            } else {
                Err(AccessTicketError::OperationConflict)
            };
        }
        if self.operation_in_use(operation_id)
            || self
                .entries
                .iter()
                .any(|entry| entry.binding.ticket_id == binding.ticket_id)
        {
            return Err(AccessTicketError::OperationConflict);
        }
        if !binding.is_valid(self.policy) {
            return Err(AccessTicketError::InvalidBinding);
        }
        let snap = &snapshot.lifecycle;
        if binding.account_id != self.account_id
            || snap.actor != self.account_id
            || binding.device_id != snap.device_id
            || binding.space_id != snap.space_id
            || snap.space_id != lifecycle.space_id()
            || snap.expected_owner != lifecycle.owner()
            || snap.expected_member != lifecycle.member()
            || snap.epoch != lifecycle.epoch()
            || snap.policy_version != lifecycle.policy_version()
            || binding.fence.epoch != lifecycle.epoch()
            || binding.fence.policy_version != lifecycle.policy_version()
            || session.lease_id != binding.lease_id
            || session.account_id != binding.account_id
            || session.device_id != binding.device_id
            || session.space_id != binding.space_id
        {
            return Err(AccessTicketError::SnapshotMismatch);
        }
        if session.state != TicketSessionState::Active
            || snap.account != AccountState::Active
            || !matches!(snap.membership, MembershipState::Active(_))
            || !matches!(snap.device, DeviceState::Active(_))
        {
            return Err(AccessTicketError::NotAuthorized);
        }
        let authorized = match binding.operation {
            TicketOperation::Read => lifecycle.authorize_action(snap, Action::View, now),
            TicketOperation::Write => lifecycle.authorize_action(snap, Action::AddItem, now),
            TicketOperation::Delete => lifecycle.authorize_action(
                snap,
                Action::DeleteItem {
                    added_by_actor: snapshot.added_by_actor,
                },
                now,
            ),
            TicketOperation::Overwrite => {
                lifecycle.authorize_action(snap, Action::AddItem, now)
                    && lifecycle.authorize_action(
                        snap,
                        Action::DeleteItem {
                            added_by_actor: snapshot.added_by_actor,
                        },
                        now,
                    )
            }
        };
        if !authorized {
            return Err(AccessTicketError::NotAuthorized);
        }
        if lifecycle.security_lock() {
            return Err(AccessTicketError::NotAuthorized);
        }
        if self
            .marks
            .iter()
            .any(|mark| Self::mark_blocks_issue(&self.marks, mark, binding, self.next_sequence))
        {
            return Err(AccessTicketError::RevocationBlocked);
        }
        if self.outstanding_at(
            now,
            TicketOutstandingScope::DeviceSpace {
                device_id: binding.device_id,
                space_id: binding.space_id,
            },
        ) >= self.policy.max_outstanding_per_device_space
            || self.outstanding_at(now, TicketOutstandingScope::Account)
                >= self.policy.max_outstanding_per_account
        {
            return Err(AccessTicketError::OutstandingLimit);
        }
        let issued_in_window = self
            .entries
            .iter()
            .filter(|entry| issued_in_rate_window(entry.issued_at, now))
            .count();
        if issued_in_window >= usize::try_from(self.policy.max_issued_per_minute).unwrap_or(0) {
            return Err(AccessTicketError::IssueRateLimit);
        }
        let expires_at = now
            .get()
            .checked_add(self.policy.ttl_secs)
            .map(UnixSeconds::new)
            .ok_or(AccessTicketError::Overflow)?;
        let sequence = self.next_sequence;
        let next_sequence = sequence.checked_add(1).ok_or(AccessTicketError::Overflow)?;
        let generation = self.next_generation()?;
        self.entries.push(TicketEntry {
            sequence,
            binding,
            issued_at: now,
            expires_at,
            state: TicketState::Issued,
            issue_operation_id: operation_id,
            consume: None,
            finish: None,
        });
        self.next_sequence = next_sequence;
        self.generation = generation;
        self.last_event_at = now;
        let summary = self
            .entries
            .last()
            .map(TicketEntry::summary)
            .ok_or(AccessTicketError::TicketNotAvailable)?;
        Ok(AccessTicketOutcome::Applied {
            summary: Some(summary),
            effects: vec![AccessTicketEffect::TicketIssued {
                ticket_id: binding.ticket_id,
            }],
        })
    }

    fn pop_matches(
        &self,
        entry: &TicketEntry,
        presentation: &TicketPresentation,
        pop: &ProofOfPossessionFingerprint,
        now: UnixSeconds,
    ) -> bool {
        let binding = entry.binding;
        presentation.ticket_id == binding.ticket_id
            && presentation.method == binding.method
            && presentation.range == binding.range
            && presentation.audience_digest == binding.audience_digest
            && presentation.body_digest.is_valid()
            && pop.ticket_id == binding.ticket_id
            && pop.account_id == binding.account_id
            && pop.device_id == binding.device_id
            && pop.space_id == binding.space_id
            && pop.item_id == binding.item_id
            && pop.operation == binding.operation
            && pop.method == presentation.method
            && pop.range == presentation.range
            && pop.body_digest == presentation.body_digest
            && pop.audience_digest == presentation.audience_digest
            && pop.membership_version == binding.fence.membership_version
            && pop.epoch == binding.fence.epoch
            && pop.policy_version == binding.fence.policy_version
            && pop.object_version == binding.object_version
            && pop.ciphertext_digest == binding.ciphertext_digest
            && pop.challenge_digest.is_valid()
            && pop.body_digest.is_valid()
            && pop.audience_digest.is_valid()
            && pop.ciphertext_digest.is_valid()
            && assertion_window_valid(
                entry.issued_at,
                pop.observed_at,
                pop.valid_until,
                now,
                self.policy.ttl_secs,
            )
    }

    fn destructive_matches(
        &self,
        entry: &TicketEntry,
        destructive: &DestructiveExecutionFingerprint,
        now: UnixSeconds,
    ) -> bool {
        let binding = entry.binding;
        destructive.ticket_id == binding.ticket_id
            && destructive.operation == binding.operation
            && destructive.account_id == binding.account_id
            && destructive.device_id == binding.device_id
            && destructive.space_id == binding.space_id
            && destructive.item_id == binding.item_id
            && destructive.current_fence == binding.fence
            && destructive.account_state == AccountState::Active
            && matches!(destructive.membership_state, MembershipState::Active(_))
            && matches!(destructive.device_state, DeviceState::Active(_))
            && destructive.session_state == TicketSessionState::Active
            && assertion_window_valid(
                entry.issued_at,
                destructive.observed_at,
                destructive.valid_until,
                now,
                self.policy.ttl_secs,
            )
    }

    /// Tiêu thụ vé đúng một lần: chính sách → đồng hồ → vé →
    /// thử lại exact/xung đột → `Issued` còn hạn → trình/PoP
    /// exact + cửa sổ + challenge chưa replay (cùng thiết bị,
    /// kể cả vé khác, khi còn giữ) → destructive nếu phá hủy
    /// (thiếu/sai từ chối; trình cho Read/Write từ chối) → dấu
    /// thu hồi khớp (chỉ Read ân hạn trong hạn kèm đặt chỗ H1;
    /// Write/Overwrite/Delete khớp dấu ân hạn đều từ chối
    /// `RevocationBlocked` — Delete in-flight từ trước dấu mới
    /// giữ đặt chỗ 0; dấu cắt ngay đã chuyển vé terminal từ lúc
    /// đánh dấu)
    /// → trần H1 → `InFlight` giữ slot + hiệu ứng
    /// `TransferAuthorized` chỉ lần đầu. Tiêu thụ đồng thời
    /// bằng thao tác khác bị từ chối không hiệu ứng byte.
    ///
    /// # Errors
    ///
    /// Lỗi generic nội bộ; ra ngoài chỉ `public_code`.
    pub fn consume(
        &mut self,
        operation_id: TicketOperationId,
        presentation: TicketPresentation,
        pop: VerifiedProofOfPossessionAssertion,
        destructive: Option<VerifiedDestructiveExecutionAssertion>,
        now: UnixSeconds,
    ) -> Result<AccessTicketOutcome, AccessTicketError> {
        self.policy.validate()?;
        self.check_clock(now)?;
        let pop = pop.fields;
        let destructive = destructive.map(|assertion| assertion.fields);
        let index = self
            .entries
            .iter()
            .position(|entry| entry.binding.ticket_id == presentation.ticket_id)
            .ok_or(AccessTicketError::TicketNotAvailable)?;
        if let Some(consume) = &self.entries[index].consume
            && consume.operation_id == operation_id
        {
            return if consume.presentation == presentation
                && consume.proof_of_possession == pop
                && consume.destructive == destructive
            {
                Ok(AccessTicketOutcome::AlreadyApplied {
                    summary: Some(self.entries[index].summary()),
                })
            } else {
                Err(AccessTicketError::OperationConflict)
            };
        }
        if self.operation_in_use(operation_id) {
            return Err(AccessTicketError::OperationConflict);
        }
        let entry = &self.entries[index];
        match entry.state {
            TicketState::Issued if now < entry.expires_at => {}
            TicketState::InFlight { .. }
            | TicketState::Completed { .. }
            | TicketState::Aborted { .. } => {
                return Err(AccessTicketError::AlreadyConsumed);
            }
            _ => return Err(AccessTicketError::TicketNotAvailable),
        }
        if !self.pop_matches(entry, &presentation, &pop, now) {
            return Err(AccessTicketError::AssertionMismatch);
        }
        if self.entries.iter().any(|other| {
            other.binding.device_id == entry.binding.device_id
                && other.consume.as_ref().is_some_and(|consume| {
                    consume.proof_of_possession.challenge_digest == pop.challenge_digest
                })
        }) {
            return Err(AccessTicketError::ChallengeReplay);
        }
        match (entry.binding.operation.is_destructive(), &destructive) {
            (true, Some(fields)) => {
                if !self.destructive_matches(entry, fields, now) {
                    return Err(AccessTicketError::AssertionMismatch);
                }
            }
            (true, None) | (false, Some(_)) => {
                return Err(AccessTicketError::AssertionMismatch);
            }
            (false, None) => {}
        }
        // Dấu ân hạn khớp vé cấp trước dấu; dấu cắt ngay khớp đã
        // chuyển vé terminal lúc đánh dấu nên không tới đây.
        let binding = entry.binding;
        let ticket_sequence = entry.sequence;
        let grace_marks: Vec<usize> = self
            .marks
            .iter()
            .enumerate()
            .filter(|(_, mark)| {
                mark.sequence > ticket_sequence
                    && mark.scope.is_grace()
                    && mark.scope.matches(binding)
                    && !mark.has_charge_for(binding.ticket_id)
            })
            .map(|(mark_index, _)| mark_index)
            .collect();
        if !grace_marks.is_empty() && binding.operation != TicketOperation::Read {
            return Err(AccessTicketError::RevocationBlocked);
        }
        let charge_bytes = if grace_marks.is_empty() {
            0
        } else {
            binding.chargeable_bytes()
        };
        for &mark_index in &grace_marks {
            if !self.marks[mark_index].charge_fits(self.policy, binding, charge_bytes)? {
                // Vượt trần H1: từ chối, vé giữ Issued.
                return Err(AccessTicketError::PostRevocationLimit);
            }
        }
        let generation = self.next_generation()?;
        let sequence = self.next_sequence;
        let next_sequence = sequence.checked_add(1).ok_or(AccessTicketError::Overflow)?;
        let mut effects = vec![AccessTicketEffect::TransferAuthorized {
            ticket_id: binding.ticket_id,
        }];
        for &mark_index in &grace_marks {
            let mark = &mut self.marks[mark_index];
            let charge = PostRevocationChargeRecord::for_binding(binding, charge_bytes);
            mark.charges.push(charge);
            effects.extend(charge.reserved_effect(mark.operation_id));
        }
        let entry = &mut self.entries[index];
        entry.state = TicketState::InFlight { consumed_at: now };
        entry.consume = Some(TicketConsumeRecord {
            sequence,
            operation_id,
            presentation,
            proof_of_possession: pop,
            destructive,
            consumed_at: now,
        });
        self.next_sequence = next_sequence;
        self.generation = generation;
        self.last_event_at = now;
        Ok(AccessTicketOutcome::Applied {
            summary: Some(self.entries[index].summary()),
            effects,
        })
    }

    /// Hoàn tất vé in-flight: trước deadline theo kết thúc
    /// trình, tại/sau deadline ghi `Aborted { Deadline }` +
    /// hiệu ứng abort bất kể kết thúc trình. Vé chưa tiêu thụ
    /// hoặc terminal dưới thao tác khác là lỗi; thử lại exact
    /// nhận kết cục đã ghi.
    ///
    /// # Errors
    ///
    /// Lỗi generic nội bộ; ra ngoài chỉ `public_code`.
    pub fn finish(
        &mut self,
        operation_id: TicketOperationId,
        ticket_id: TicketId,
        end: TicketFinishEnd,
        now: UnixSeconds,
    ) -> Result<AccessTicketOutcome, AccessTicketError> {
        self.policy.validate()?;
        self.check_clock(now)?;
        let index = self
            .entries
            .iter()
            .position(|entry| entry.binding.ticket_id == ticket_id)
            .ok_or(AccessTicketError::TicketNotAvailable)?;
        if let Some(finish) = self.entries[index].finish {
            return if finish.operation_id == operation_id && finish.end == end {
                Ok(AccessTicketOutcome::AlreadyApplied {
                    summary: Some(self.entries[index].summary()),
                })
            } else {
                Err(AccessTicketError::OperationConflict)
            };
        }
        if self.operation_in_use(operation_id) {
            return Err(AccessTicketError::OperationConflict);
        }
        if !matches!(self.entries[index].state, TicketState::InFlight { .. }) {
            return Err(AccessTicketError::TicketNotAvailable);
        }
        let generation = self.next_generation()?;
        let sequence = self.next_sequence;
        let next_sequence = sequence.checked_add(1).ok_or(AccessTicketError::Overflow)?;
        let mut effects = Vec::new();
        let entry = &mut self.entries[index];
        entry.state = if now >= entry.expires_at {
            effects.push(AccessTicketEffect::AbortTransfer { ticket_id });
            TicketState::Aborted {
                cause: TicketAbortCause::Deadline,
                finished_at: now,
            }
        } else {
            match end {
                TicketFinishEnd::Completed => TicketState::Completed { finished_at: now },
                TicketFinishEnd::AbortedClient => TicketState::Aborted {
                    cause: TicketAbortCause::Client,
                    finished_at: now,
                },
                TicketFinishEnd::AbortedProxy => TicketState::Aborted {
                    cause: TicketAbortCause::Proxy,
                    finished_at: now,
                },
            }
        };
        entry.finish = Some(TicketFinishRecord {
            sequence,
            operation_id,
            end,
            finished_at: now,
        });
        self.next_sequence = next_sequence;
        self.generation = generation;
        self.last_event_at = now;
        Ok(AccessTicketOutcome::Applied {
            summary: Some(self.entries[index].summary()),
            effects,
        })
    }

    /// Đánh dấu thu hồi/mở khóa tài khoản cùng giao dịch với
    /// chuyển trạng thái ở aggregate nguồn (fanout ở tầng gọi:
    /// khóa space tới chủ + thành viên kèm bump
    /// `state_version`/`epoch` khi mở khóa, thành viên vào lại
    /// bump `membership_version`/`epoch`, mở khóa tài khoản ghi
    /// dấu `AccountUnlock` vào chính aggregate này).
    /// `fence_at_revocation` là fence **sau** chuyển trạng thái
    /// nguồn; với `Account`/`AccountUnlock` fence chỉ lưu cho
    /// fingerprint/bản ghi, trục chặn là sequence supersede
    /// (xem doc module), không so bộ đếm space giữa các space.
    /// Vé cấp trước dấu (sequence nhỏ hơn) khớp phạm vi: dấu
    /// cắt ngay chuyển `Issued -> Revoked`, `InFlight ->
    /// Aborted { RevokedImmediate }` + abort; dấu ân hạn giữ
    /// vé, in-flight tính đặt chỗ H1 phần khoảng chưa phục vụ
    /// (`range - served`, thiếu `served` là 0 đã phục vụ,
    /// Delete in-flight là 0), vé `Issued` ân hạn chỉ `Read`
    /// tiêu thụ sau được và tính toàn khoảng khi đó.
    /// `AccountUnlock` không cắt/tính byte/hồi sinh vé nào,
    /// `served` phải rỗng. `served` cho vé không
    /// in-flight/không khớp/trùng/vượt khoảng là lỗi không
    /// mutate. Khoản đặt chỗ vượt trần H1 thì vé in-flight đó
    /// bị abort `RevokedImmediate` fail-closed thay vì tính
    /// (không khoản đặt chỗ nào cho vé đó trên dấu này).
    /// `committed_at` phải bằng `now`: dấu ghi muộn/backdate
    /// (commit nguồn trước giờ ghi dấu) bị từ chối fail-closed
    /// vì byte phục vụ trong khoảng trễ không đặt chỗ được
    /// nữa; thử lại exact dấu đã ghi vẫn `AlreadyApplied` ở
    /// giờ sau. `now` không lùi.
    ///
    /// # Errors
    ///
    /// Lỗi generic nội bộ; ra ngoài chỉ `public_code`.
    pub fn mark_revocation(
        &mut self,
        operation_id: TicketOperationId,
        scope: RevocationScope,
        fence_at_revocation: SpaceFence,
        committed_at: UnixSeconds,
        served: &[(TicketId, ByteCount)],
        now: UnixSeconds,
    ) -> Result<AccessTicketOutcome, AccessTicketError> {
        // Keep the pre-existing simulation and historical fingerprint API.
        // The PG adapter must never persist a new legacy account mark.
        let fence = if matches!(
            scope,
            RevocationScope::Account | RevocationScope::AccountUnlock
        ) {
            RevocationFence::LegacyAccount(fence_at_revocation)
        } else {
            RevocationFence::Space(fence_at_revocation)
        };
        self.mark_with_fence(operation_id, scope, fence, committed_at, served, now)
    }

    /// Record an immediate account cut at the exact pre-cut journal head.
    /// A late reconciliation may observe expiry but must not backdate a
    /// mark or reinterpret this cutoff for newer entries.
    ///
    /// # Errors
    /// The source, cutoff, clock or retry does not match the exact mark.
    pub fn mark_account_cut(
        &mut self,
        fence: AccountCutFence,
        committed_at: UnixSeconds,
        now: UnixSeconds,
    ) -> Result<AccessTicketOutcome, AccessTicketError> {
        let operation_id = fence
            .operation_id()
            .ok_or(AccessTicketError::InvalidBinding)?;
        self.mark_with_fence(
            operation_id,
            fence.scope(),
            RevocationFence::Account(fence),
            committed_at,
            &[],
            now,
        )
    }

    fn mark_with_fence(
        &mut self,
        operation_id: TicketOperationId,
        scope: RevocationScope,
        fence_at_revocation: RevocationFence,
        committed_at: UnixSeconds,
        served: &[(TicketId, ByteCount)],
        now: UnixSeconds,
    ) -> Result<AccessTicketOutcome, AccessTicketError> {
        self.policy.validate()?;
        self.check_clock(now)?;
        let mut served_sorted: Vec<(TicketId, ByteCount)> = served.to_vec();
        served_sorted.sort_by_key(|(ticket_id, _)| *ticket_id);
        if let Some(mark) = self
            .marks
            .iter()
            .find(|mark| mark.operation_id == operation_id)
        {
            return if mark.scope == scope
                && mark.fence == fence_at_revocation
                && mark.committed_at == committed_at
                && mark.served == served_sorted
            {
                Ok(AccessTicketOutcome::AlreadyApplied { summary: None })
            } else {
                Err(AccessTicketError::OperationConflict)
            };
        }
        if self.operation_in_use(operation_id) {
            return Err(AccessTicketError::OperationConflict);
        }
        if !fence_at_revocation.valid_for(scope, self.next_sequence, operation_id)
            || committed_at != now
        {
            return Err(AccessTicketError::InvalidBinding);
        }
        let mut seen = HashSet::new();
        for (ticket_id, bytes) in &served_sorted {
            if !seen.insert(*ticket_id) {
                return Err(AccessTicketError::InvalidBinding);
            }
            let entry = self
                .entries
                .iter()
                .find(|entry| entry.binding.ticket_id == *ticket_id)
                .ok_or(AccessTicketError::InvalidBinding)?;
            if !matches!(entry.state, TicketState::InFlight { .. })
                || !scope.matches(entry.binding)
                || bytes.get() > entry.binding.chargeable_bytes()
            {
                return Err(AccessTicketError::InvalidBinding);
            }
        }
        let sequence = self.next_sequence;
        let next_sequence = sequence.checked_add(1).ok_or(AccessTicketError::Overflow)?;
        let generation = self.next_generation()?;
        let mut mark = RevocationMark {
            sequence,
            operation_id,
            scope,
            fence: fence_at_revocation,
            committed_at,
            recorded_at: now,
            served: served_sorted.clone(),
            charges: Vec::new(),
        };
        let mut effects = Vec::new();
        for entry in &mut self.entries {
            if entry.sequence >= sequence || !scope.matches(entry.binding) {
                continue;
            }
            let binding = entry.binding;
            if scope.is_grace() {
                if matches!(entry.state, TicketState::InFlight { .. }) {
                    let served_bytes = served_sorted
                        .iter()
                        .find(|(ticket_id, _)| *ticket_id == binding.ticket_id)
                        .map_or(0, |(_, bytes)| bytes.get());
                    let charge = binding.chargeable_bytes() - served_bytes;
                    if !mark.charge_fits(self.policy, binding, charge)? {
                        entry.state = TicketState::Aborted {
                            cause: TicketAbortCause::RevokedImmediate,
                            finished_at: now,
                        };
                        effects.push(AccessTicketEffect::AbortTransfer {
                            ticket_id: binding.ticket_id,
                        });
                    } else {
                        let charge = PostRevocationChargeRecord::for_binding(binding, charge);
                        mark.charges.push(charge);
                        effects.extend(charge.reserved_effect(operation_id));
                    }
                }
            } else if scope.is_immediate_cut() {
                match entry.state {
                    TicketState::Issued => {
                        entry.state = TicketState::Revoked { revoked_at: now };
                        effects.push(AccessTicketEffect::TicketRevoked {
                            ticket_id: binding.ticket_id,
                        });
                    }
                    TicketState::InFlight { .. } => {
                        entry.state = TicketState::Aborted {
                            cause: TicketAbortCause::RevokedImmediate,
                            finished_at: now,
                        };
                        effects.push(AccessTicketEffect::AbortTransfer {
                            ticket_id: binding.ticket_id,
                        });
                    }
                    _ => {}
                }
            }
        }
        self.marks.push(mark);
        self.next_sequence = next_sequence;
        self.generation = generation;
        self.last_event_at = now;
        Ok(AccessTicketOutcome::Applied {
            summary: None,
            effects,
        })
    }

    /// Quan sát thời gian: vé `Issued` tới hạn thành `Expired`,
    /// vé in-flight chạm deadline thành `Aborted { Deadline }`
    /// kèm abort (stream chậm không kéo dài qua hạn vé). Không
    /// vé nào chuyển là `NoChange` không mutate.
    ///
    /// # Errors
    ///
    /// Lỗi generic nội bộ; ra ngoài chỉ `public_code`.
    pub fn observe_time(
        &mut self,
        now: UnixSeconds,
    ) -> Result<AccessTicketOutcome, AccessTicketError> {
        self.policy.validate()?;
        self.check_clock(now)?;
        let any = self.entries.iter().any(|entry| {
            matches!(
                entry.state,
                TicketState::Issued | TicketState::InFlight { .. }
            ) && now >= entry.expires_at
        });
        if !any {
            return Ok(AccessTicketOutcome::NoChange);
        }
        let generation = self.next_generation()?;
        let mut effects = Vec::new();
        for entry in &mut self.entries {
            if now < entry.expires_at {
                continue;
            }
            match entry.state {
                TicketState::Issued => {
                    entry.state = TicketState::Expired { observed_at: now };
                    effects.push(AccessTicketEffect::TicketExpired {
                        ticket_id: entry.binding.ticket_id,
                    });
                }
                TicketState::InFlight { .. } => {
                    entry.state = TicketState::Aborted {
                        cause: TicketAbortCause::Deadline,
                        finished_at: now,
                    };
                    effects.push(AccessTicketEffect::AbortTransfer {
                        ticket_id: entry.binding.ticket_id,
                    });
                }
                _ => {}
            }
        }
        self.generation = generation;
        self.last_event_at = now;
        Ok(AccessTicketOutcome::Applied {
            summary: None,
            effects,
        })
    }

    /// Purge mục vé terminal đã qua hạn vé và cửa sổ tần suất
    /// cấp (giữ challenge replay + lịch sử tần suất tới lúc đó;
    /// đặt chỗ H1 trên dấu và dấu thu hồi giữ vĩnh viễn). Không
    /// mục nào đủ điều kiện là `NoChange`. Sau purge, chống
    /// A-B-A thuộc ràng buộc duy nhất vĩnh viễn ở CSDL.
    ///
    /// # Errors
    ///
    /// Lỗi generic nội bộ; ra ngoài chỉ `public_code`.
    pub fn purge_terminal(
        &mut self,
        now: UnixSeconds,
    ) -> Result<AccessTicketOutcome, AccessTicketError> {
        self.policy.validate()?;
        self.check_clock(now)?;
        // Không mục đủ điều kiện là `NoChange` kể cả khi
        // `generation` đã cực trị: chỉ mutation thật mới cần
        // generation kế tiếp (tràn thì lỗi, không mutate).
        let purgeable = |entry: &TicketEntry| {
            let rate_retained_until = entry
                .issued_at
                .get()
                .checked_add(ISSUE_RATE_WINDOW_SECS)
                .map(UnixSeconds::new);
            entry.state.is_terminal()
                && now >= entry.expires_at
                && rate_retained_until.is_some_and(|until| now >= until)
        };
        if !self.entries.iter().any(purgeable) {
            return Ok(AccessTicketOutcome::NoChange);
        }
        let generation = self.next_generation()?;
        self.entries.retain(|entry| !purgeable(entry));
        self.generation = generation;
        self.last_event_at = now;
        Ok(AccessTicketOutcome::Applied {
            summary: None,
            effects: Vec::new(),
        })
    }

    /// Bản ghi lưu trữ; ghi cùng giao dịch/CAS `generation` với
    /// hiệu ứng của mutation tương ứng.
    #[must_use]
    pub fn to_record(&self) -> AccountAccessTicketsRecord {
        AccountAccessTicketsRecord {
            account_id: self.account_id,
            policy: self.policy,
            generation: self.generation,
            created_at: self.created_at,
            last_event_at: self.last_event_at,
            next_sequence: self.next_sequence,
            entries: self
                .entries
                .iter()
                .map(|entry| AccessTicketEntryRecord {
                    sequence: entry.sequence,
                    binding: entry.binding,
                    issued_at: entry.issued_at,
                    expires_at: entry.expires_at,
                    state: entry.state,
                    issue_operation_id: entry.issue_operation_id,
                    consume: entry.consume.as_ref().map(|consume| TicketConsumeRecord {
                        sequence: consume.sequence,
                        operation_id: consume.operation_id,
                        presentation: consume.presentation,
                        proof_of_possession: ProofOfPossessionFingerprint {
                            ticket_id: consume.proof_of_possession.ticket_id,
                            account_id: consume.proof_of_possession.account_id,
                            device_id: consume.proof_of_possession.device_id,
                            space_id: consume.proof_of_possession.space_id,
                            item_id: consume.proof_of_possession.item_id,
                            operation: consume.proof_of_possession.operation,
                            method: consume.proof_of_possession.method,
                            range: consume.proof_of_possession.range,
                            body_digest: consume.proof_of_possession.body_digest,
                            audience_digest: consume.proof_of_possession.audience_digest,
                            membership_version: consume.proof_of_possession.membership_version,
                            epoch: consume.proof_of_possession.epoch,
                            policy_version: consume.proof_of_possession.policy_version,
                            object_version: consume.proof_of_possession.object_version,
                            ciphertext_digest: consume.proof_of_possession.ciphertext_digest,
                            challenge_digest: consume.proof_of_possession.challenge_digest,
                            observed_at: consume.proof_of_possession.observed_at,
                            valid_until: consume.proof_of_possession.valid_until,
                        },
                        destructive: consume.destructive.as_ref().map(|fields| {
                            DestructiveExecutionFingerprint {
                                ticket_id: fields.ticket_id,
                                operation: fields.operation,
                                account_id: fields.account_id,
                                device_id: fields.device_id,
                                space_id: fields.space_id,
                                item_id: fields.item_id,
                                kind: fields.kind,
                                current_fence: fields.current_fence,
                                account_state: fields.account_state,
                                membership_state: fields.membership_state,
                                device_state: fields.device_state,
                                session_state: fields.session_state,
                                observed_at: fields.observed_at,
                                valid_until: fields.valid_until,
                            }
                        }),
                        consumed_at: consume.consumed_at,
                    }),
                    finish: entry.finish,
                })
                .collect(),
            marks: self
                .marks
                .iter()
                .map(|mark| RevocationMarkRecord {
                    sequence: mark.sequence,
                    operation_id: mark.operation_id,
                    scope: mark.scope,
                    fence: mark.fence,
                    committed_at: mark.committed_at,
                    recorded_at: mark.recorded_at,
                    served: mark.served.clone(),
                    charges: mark.charges.clone(),
                })
                .collect(),
        }
    }
}

impl AccountAccessTickets {
    /// Dựng lại từ bản ghi đối chiếu hàng rào kỳ vọng độc lập
    /// (tài khoản + chính sách từ hàng CSDL) và giờ server.
    /// Từ chối fail-closed generic mọi bản ghi hỏng: chính sách
    /// lệch/vượt trần CTO, `generation` dưới sàn lịch sử,
    /// sequence (mục vé/tiêu thụ/hoàn tất/dấu) trùng/lùi/vượt
    /// `next_sequence` hoặc lệch thứ tự thời gian, hạn vé lệch
    /// `issued + ttl`, trạng thái/mốc thời gian bất khả,
    /// binding/range/digest sai, trùng vé/thao tác/challenge
    /// cùng thiết bị, outstanding lịch sử vượt trần, cửa sổ
    /// cấp 60 giây vượt trần, đặt chỗ H1 vượt trần/lệch
    /// dấu/khóa, fingerprint lệch binding, vé cấp sau dấu mà
    /// dấu vẫn chặn (kể cả cấp giữa khóa tài khoản và dấu
    /// `AccountUnlock` supersede nó), dấu
    /// `committed_at != recorded_at` (ghi muộn/backdate), dấu
    /// `AccountUnlock` mang `served` (kể cả vé lạ/đã purge),
    /// `last_event_at` trước bất kỳ mốc nào hoặc sau `now`.
    /// Mốc thời gian của mọi mutation có sequence (cấp/tiêu
    /// thụ/hoàn tất/dấu, gồm `recorded_at` của dấu) không giảm
    /// theo sequence. Abort `RevokedImmediate` dưới dấu ân hạn
    /// chỉ hợp lệ khi khoản đặt chỗ kỳ vọng thật sự có thể vượt
    /// trần H1 tại điểm xử lý vé đó: nếu tổng tiền tố (prefix)
    /// của dấu cộng kỳ vọng vẫn trong cả trần tài khoản lẫn
    /// trần khóa thì dấu thật đã đặt chỗ thay vì abort (kể cả
    /// kỳ vọng 0 của Delete/served đầy), nên bản ghi bị từ
    /// chối; abort đã xảy ra dưới dấu khớp trước đó trong cùng
    /// giây không bị tính lại cho dấu ân hạn sau. Prefix loại
    /// khoản đặt chỗ chứng minh được là phát sinh sau điểm xử
    /// lý (vé có sequence lớn hơn, hoặc tiêu thụ sau dấu);
    /// khoản của vé đã purge không rõ thứ tự/thời điểm nên vẫn
    /// tính vào cận trên của prefix — giới hạn còn lại: abort
    /// bất khả có thể lọt khi khoản đã purge làm cận trên vượt
    /// trần dù prefix thật vẫn trong trần. Sequence tiêu
    /// thụ/hoàn tất phân biệt thứ tự trước/sau dấu trong cùng
    /// một giây cho đặt chỗ H1 và chặn Write/Overwrite/Delete
    /// sau dấu ân hạn. Dấu cắt ngay khớp vé cấp trước dấu:
    /// tiêu thụ/hoàn tất có sequence sau dấu, vé còn sống, hay
    /// mốc terminal sau giờ ghi dấu đều bị từ chối (terminal
    /// đúng giây ghi dấu do hoàn tất/quan sát trước dấu vẫn
    /// hợp lệ). Outstanding lịch sử tại từng điểm cấp suy theo
    /// sequence chuyển terminal (hoàn tất/dấu cắt) nên cấp
    /// trong cùng giây trước hoàn tất vẫn tính slot của vé
    /// chưa terminal tại điểm cấp đó. Giới hạn còn lại khác:
    /// chuyển terminal do `observe_time` (`Expired`/abort
    /// `Deadline`) không có sequence, nên abort `Deadline`
    /// cùng giây với dấu ân hạn chấp nhận cả có/không khoản
    /// đặt chỗ đúng số (không phân biệt được quan sát trước
    /// hay sau dấu). Đây là giới hạn kiểm chứng bản ghi, không
    /// phải tuyên bố thứ tự đó đã được chứng minh.
    ///
    /// # Errors
    ///
    /// [`AccessTicketError::InvalidRecord`] cho mọi lệch (trừ
    /// chính sách kỳ vọng sai là `InvalidPolicy`); ra ngoài chỉ
    /// `public_code`.
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) fn rehydrate(
        record: AccountAccessTicketsRecord,
        expected: ExpectedAccessTicketsBinding,
        now: UnixSeconds,
    ) -> Result<Self, AccessTicketError> {
        expected.policy.validate()?;
        record.policy.validate()?;
        let invalid = AccessTicketError::InvalidRecord;
        if record.account_id != expected.account_id
            || record.policy != expected.policy
            || record.generation == 0
            || record.next_sequence == 0
            || record.created_at > record.last_event_at
            || record.last_event_at > now
        {
            return Err(invalid);
        }
        let policy = record.policy;
        // Sequence dùng chung mục vé + dấu: tăng chặt trong từng
        // danh sách, duy nhất toàn cục, dưới next_sequence.
        let mut sequences = HashSet::new();
        let mut last_entry_sequence = 0_u64;
        for entry in &record.entries {
            if entry.sequence == 0
                || entry.sequence <= last_entry_sequence
                || entry.sequence >= record.next_sequence
                || !sequences.insert(entry.sequence)
            {
                return Err(invalid);
            }
            last_entry_sequence = entry.sequence;
            // Sequence tiêu thụ/hoàn tất cùng không gian thứ tự
            // mutation: sau cấp, tiêu thụ trước hoàn tất, duy
            // nhất toàn cục, dưới `next_sequence`.
            if let Some(consume) = &entry.consume
                && (consume.sequence <= entry.sequence
                    || consume.sequence >= record.next_sequence
                    || !sequences.insert(consume.sequence))
            {
                return Err(invalid);
            }
            if let Some(finish) = entry.finish
                && (finish.sequence <= entry.sequence
                    || entry
                        .consume
                        .as_ref()
                        .is_some_and(|consume| finish.sequence <= consume.sequence)
                    || finish.sequence >= record.next_sequence
                    || !sequences.insert(finish.sequence))
            {
                return Err(invalid);
            }
        }
        let mut last_mark_sequence = 0_u64;
        for mark in &record.marks {
            if mark.sequence == 0
                || mark.sequence <= last_mark_sequence
                || mark.sequence >= record.next_sequence
                || !sequences.insert(mark.sequence)
                || !mark
                    .fence
                    .valid_for(mark.scope, mark.sequence, mark.operation_id)
                || mark.committed_at != mark.recorded_at
                || mark.recorded_at < record.created_at
                || mark.recorded_at > record.last_event_at
            {
                return Err(invalid);
            }
            last_mark_sequence = mark.sequence;
        }
        // Đồng hồ aggregate không lùi và sequence cấp theo thứ
        // tự mutation thật, nên mốc thời gian của mọi mutation
        // có sequence (cấp/tiêu thụ/hoàn tất/dấu) không giảm
        // theo sequence — gồm `recorded_at` của dấu: dấu
        // `AccountUnlock` ghi lùi trước dấu khóa (hay bất kỳ
        // mutation nào ghi lùi) là bất khả dù không vé nào nằm
        // giữa hai dấu để đối chiếu.
        let mut sequenced_events: Vec<(u64, UnixSeconds)> = Vec::new();
        for entry in &record.entries {
            sequenced_events.push((entry.sequence, entry.issued_at));
            if let Some(consume) = &entry.consume {
                sequenced_events.push((consume.sequence, consume.consumed_at));
            }
            if let Some(finish) = entry.finish {
                sequenced_events.push((finish.sequence, finish.finished_at));
            }
        }
        for mark in &record.marks {
            sequenced_events.push((mark.sequence, mark.recorded_at));
        }
        sequenced_events.sort_by_key(|(sequence, _)| *sequence);
        if sequenced_events
            .windows(2)
            .any(|pair| pair[1].1 < pair[0].1)
        {
            return Err(invalid);
        }
        // Sàn generation: genesis + mỗi cấp/tiêu thụ/hoàn tất/dấu
        // ít nhất một mutation thật.
        let mut floor = 1_u64;
        for entry in &record.entries {
            floor = floor
                .checked_add(
                    1 + u64::from(entry.consume.is_some()) + u64::from(entry.finish.is_some()),
                )
                .ok_or(invalid)?;
        }
        floor = floor
            .checked_add(u64::try_from(record.marks.len()).map_err(|_| invalid)?)
            .ok_or(invalid)?;
        if record.generation < floor {
            return Err(invalid);
        }
        // Duy nhất vé/thao tác/challenge cùng thiết bị.
        let mut ticket_ids = HashSet::new();
        let mut operation_ids = HashSet::new();
        let mut challenges = HashSet::new();
        for entry in &record.entries {
            if !ticket_ids.insert(entry.binding.ticket_id)
                || !operation_ids.insert(entry.issue_operation_id)
            {
                return Err(invalid);
            }
            if let Some(consume) = &entry.consume
                && (!operation_ids.insert(consume.operation_id)
                    || !challenges.insert((
                        entry.binding.device_id,
                        consume.proof_of_possession.challenge_digest,
                    )))
            {
                return Err(invalid);
            }
            if let Some(finish) = entry.finish
                && !operation_ids.insert(finish.operation_id)
            {
                return Err(invalid);
            }
        }
        for mark in &record.marks {
            if !operation_ids.insert(mark.operation_id) {
                return Err(invalid);
            }
        }
        // Từng mục vé: binding/hạn/trạng thái/fingerprint.
        let probe = Self {
            account_id: record.account_id,
            policy,
            generation: record.generation,
            created_at: record.created_at,
            last_event_at: record.last_event_at,
            next_sequence: record.next_sequence,
            entries: Vec::new(),
            marks: Vec::new(),
        };
        // Dấu dạng aggregate (không `served`/`charges`) cho
        // `mark_blocks_issue`, dựng một lần ngoài vòng mục vé.
        let mark_probes: Vec<RevocationMark> = record
            .marks
            .iter()
            .map(|mark| RevocationMark {
                sequence: mark.sequence,
                operation_id: mark.operation_id,
                scope: mark.scope,
                fence: mark.fence,
                committed_at: mark.committed_at,
                recorded_at: mark.recorded_at,
                served: Vec::new(),
                charges: Vec::new(),
            })
            .collect();
        for entry in &record.entries {
            let binding = entry.binding;
            if binding.account_id != record.account_id
                || !binding.is_valid(policy)
                || entry.issued_at < record.created_at
                || entry.issued_at > record.last_event_at
                || entry
                    .issued_at
                    .get()
                    .checked_add(policy.ttl_secs)
                    .map(UnixSeconds::new)
                    != Some(entry.expires_at)
            {
                return Err(invalid);
            }
            let temp = TicketEntry {
                sequence: entry.sequence,
                binding,
                issued_at: entry.issued_at,
                expires_at: entry.expires_at,
                state: entry.state,
                issue_operation_id: entry.issue_operation_id,
                consume: None,
                finish: None,
            };
            if let Some(consume) = &entry.consume {
                if consume.consumed_at < entry.issued_at
                    || consume.consumed_at >= entry.expires_at
                    || consume.consumed_at > record.last_event_at
                    || !probe.pop_matches(
                        &temp,
                        &consume.presentation,
                        &consume.proof_of_possession,
                        consume.consumed_at,
                    )
                {
                    return Err(invalid);
                }
                match (binding.operation.is_destructive(), &consume.destructive) {
                    (true, Some(fields)) => {
                        if !probe.destructive_matches(&temp, fields, consume.consumed_at) {
                            return Err(invalid);
                        }
                    }
                    (true, None) | (false, Some(_)) => return Err(invalid),
                    (false, None) => {}
                }
            }
            let consumed_at = entry.consume.as_ref().map(|consume| consume.consumed_at);
            let state_ok = match entry.state {
                TicketState::Issued => entry.consume.is_none() && entry.finish.is_none(),
                TicketState::InFlight { consumed_at: at } => {
                    consumed_at == Some(at) && entry.finish.is_none()
                }
                TicketState::Completed { finished_at } => {
                    consumed_at.is_some_and(|at| at <= finished_at)
                        && finished_at < entry.expires_at
                        && finished_at <= record.last_event_at
                        && entry.finish.is_some_and(|finish| {
                            finish.end == TicketFinishEnd::Completed
                                && finish.finished_at == finished_at
                        })
                }
                TicketState::Aborted {
                    cause: TicketAbortCause::Client,
                    finished_at,
                } => {
                    consumed_at.is_some_and(|at| at <= finished_at)
                        && finished_at < entry.expires_at
                        && finished_at <= record.last_event_at
                        && entry.finish.is_some_and(|finish| {
                            finish.end == TicketFinishEnd::AbortedClient
                                && finish.finished_at == finished_at
                        })
                }
                TicketState::Aborted {
                    cause: TicketAbortCause::Proxy,
                    finished_at,
                } => {
                    consumed_at.is_some_and(|at| at <= finished_at)
                        && finished_at < entry.expires_at
                        && finished_at <= record.last_event_at
                        && entry.finish.is_some_and(|finish| {
                            finish.end == TicketFinishEnd::AbortedProxy
                                && finish.finished_at == finished_at
                        })
                }
                TicketState::Aborted {
                    cause: TicketAbortCause::Deadline,
                    finished_at,
                } => {
                    consumed_at.is_some_and(|at| at <= finished_at)
                        && finished_at >= entry.expires_at
                        && finished_at <= record.last_event_at
                        && entry
                            .finish
                            .is_none_or(|finish| finish.finished_at == finished_at)
                }
                TicketState::Aborted {
                    cause: TicketAbortCause::RevokedImmediate,
                    finished_at,
                } => {
                    // Hai nguồn hợp lệ: dấu cắt ngay abort vé
                    // in-flight, hoặc dấu ân hạn abort vé
                    // in-flight vì đặt chỗ vượt trần H1 (vượt
                    // trần thật tại prefix của dấu được kiểm ở
                    // vòng dấu bên dưới). Cả hai: tiêu thụ trước
                    // dấu (sequence), dấu khớp, ghi dấu đúng mốc
                    // abort, và dấu biện minh không mang khoản
                    // đặt chỗ cho vé này (vượt trần thì không
                    // tính; dấu cắt ngay không tính byte). Abort
                    // ân hạn mà dấu mang charge cho vé là bản ghi
                    // hỏng.
                    consumed_at.is_some_and(|at| at <= finished_at)
                        && finished_at <= record.last_event_at
                        && entry.finish.is_none()
                        && record.marks.iter().any(|mark| {
                            mark.sequence > entry.sequence
                                && entry
                                    .consume
                                    .as_ref()
                                    .is_some_and(|consume| consume.sequence < mark.sequence)
                                && mark.scope.matches(binding)
                                && mark.recorded_at == finished_at
                                && !mark
                                    .charges
                                    .iter()
                                    .any(|charge| charge.ticket_id == binding.ticket_id)
                        })
                }
                TicketState::Expired { observed_at } => {
                    entry.consume.is_none()
                        && entry.finish.is_none()
                        && observed_at >= entry.expires_at
                        && observed_at <= record.last_event_at
                }
                TicketState::Revoked { revoked_at } => {
                    entry.consume.is_none()
                        && entry.finish.is_none()
                        && revoked_at >= entry.issued_at
                        && revoked_at <= record.last_event_at
                        && record.marks.iter().any(|mark| {
                            mark.sequence > entry.sequence
                                && mark.scope.is_immediate_cut()
                                && mark.scope.matches(binding)
                                && mark.recorded_at == revoked_at
                        })
                }
            };
            if !state_ok {
                return Err(invalid);
            }
            // Vé cấp sau dấu không được bị dấu đó chặn tại
            // sequence cấp của nó (khóa tài khoản chỉ mở bởi
            // `AccountUnlock` nằm giữa khóa và cấp); vé còn sống
            // khớp dấu cắt ngay cấp trước là bất khả.
            for mark in &mark_probes {
                if mark.sequence < entry.sequence {
                    if Self::mark_blocks_issue(&mark_probes, mark, binding, entry.sequence) {
                        return Err(invalid);
                    }
                } else if mark.scope.is_immediate_cut() && mark.scope.matches(binding) {
                    // Dấu cắt ngay khớp vé cấp trước dấu chuyển
                    // vé terminal ngay tại dấu (`Issued ->
                    // Revoked`, `InFlight -> Aborted
                    // RevokedImmediate`): tiêu thụ/hoàn tất có
                    // sequence sau dấu, vé còn sống, hay mốc
                    // terminal sau giờ ghi dấu đều bất khả —
                    // gồm hoàn tất/Expired/Deadline sau dấu và
                    // Revoked/abort tại dấu cắt ngay muộn hơn bỏ
                    // qua dấu đầu. Terminal đúng giây ghi dấu do
                    // hoàn tất/ quan sát trước dấu vẫn hợp lệ
                    // (sequence hoàn tất nhỏ hơn dấu, quan sát
                    // không sequence nên cùng giây không phân
                    // biệt được và được chấp nhận).
                    let terminal_at = match entry.state {
                        TicketState::Completed { finished_at }
                        | TicketState::Aborted { finished_at, .. } => Some(finished_at),
                        TicketState::Expired { observed_at } => Some(observed_at),
                        TicketState::Revoked { revoked_at } => Some(revoked_at),
                        TicketState::Issued | TicketState::InFlight { .. } => None,
                    };
                    if matches!(
                        entry.state,
                        TicketState::Issued | TicketState::InFlight { .. }
                    ) || entry
                        .consume
                        .as_ref()
                        .is_some_and(|consume| consume.sequence > mark.sequence)
                        || entry
                            .finish
                            .is_some_and(|finish| finish.sequence > mark.sequence)
                        || terminal_at.is_some_and(|at| at > mark.recorded_at)
                    {
                        return Err(invalid);
                    }
                }
            }
        }
        validate_historical_issue_limits(&record, policy)?;
        // Dấu thu hồi: served sắp xếp/duy nhất, đặt chỗ H1 khớp
        // dấu/khóa/trần, vé đã tiêu thụ khớp dấu ân hạn phải có
        // khoản đặt chỗ, vé chưa tiêu thụ không có khoản nào.
        for mark in &record.marks {
            // `AccountUnlock` không cắt/tính byte vé nào nên
            // `served` phải rỗng — kiểm trước vòng `served` để
            // vé lạ/đã purge (không đối chiếu được mục vé) cũng
            // không lọt qua nhánh vé không còn trong bản ghi.
            if mark.scope == RevocationScope::AccountUnlock && !mark.served.is_empty() {
                return Err(invalid);
            }
            let mut served_seen = HashSet::new();
            let mut previous: Option<TicketId> = None;
            for (ticket_id, bytes) in &mark.served {
                if !served_seen.insert(*ticket_id)
                    || previous.is_some_and(|prev| prev >= *ticket_id)
                {
                    return Err(invalid);
                }
                previous = Some(*ticket_id);
                if let Some(entry) = record
                    .entries
                    .iter()
                    .find(|entry| entry.binding.ticket_id == *ticket_id)
                {
                    // `served` chỉ cho vé in-flight tại dấu:
                    // tiêu thụ trước dấu (sequence, kể cả cùng
                    // giây), chưa hoàn tất trước dấu; terminal
                    // không finish record (abort tại/sau dấu)
                    // phải có mốc kết thúc không trước dấu.
                    // `AccountUnlock` không khớp vé nào nên
                    // `served` trên nó luôn hỏng.
                    let finished_at = entry.state.finished_at();
                    if entry.sequence >= mark.sequence
                        || !mark.scope.matches(entry.binding)
                        || entry
                            .consume
                            .as_ref()
                            .is_none_or(|consume| consume.sequence >= mark.sequence)
                        || entry
                            .finish
                            .is_some_and(|finish| finish.sequence < mark.sequence)
                        || (entry.finish.is_none()
                            && finished_at.is_some_and(|at| at < mark.recorded_at))
                        || bytes.get() > entry.binding.chargeable_bytes()
                    {
                        return Err(invalid);
                    }
                } else if bytes.get() > policy.max_range_bytes {
                    return Err(invalid);
                }
            }
            let mut charge_tickets = HashSet::new();
            let mut mark_total = 0_u64;
            for charge in &mark.charges {
                if !mark.scope.is_grace()
                    || !charge_tickets.insert(charge.ticket_id)
                    || charge.bytes.get() > policy.max_range_bytes
                {
                    return Err(invalid);
                }
                mark_total = mark_total.checked_add(charge.bytes.get()).ok_or(invalid)?;
                if let Some(entry) = record
                    .entries
                    .iter()
                    .find(|entry| entry.binding.ticket_id == charge.ticket_id)
                    && (entry.sequence >= mark.sequence
                        || !mark.scope.matches(entry.binding)
                        || entry.consume.is_none()
                        || charge.device_id != entry.binding.device_id
                        || charge.space_id != entry.binding.space_id
                        || charge.membership_version != entry.binding.fence.membership_version
                        || charge.epoch != entry.binding.fence.epoch
                        || charge.bytes.get() > entry.binding.chargeable_bytes())
                {
                    return Err(invalid);
                }
            }
            if mark_total > policy.post_revocation_max_bytes_per_account {
                return Err(invalid);
            }
            let mut keys: Vec<(DeviceId, SpaceId, MembershipVersion, Epoch)> = Vec::new();
            for charge in &mark.charges {
                let key = (
                    charge.device_id,
                    charge.space_id,
                    charge.membership_version,
                    charge.epoch,
                );
                if !keys.contains(&key) {
                    keys.push(key);
                }
            }
            for (device_id, space_id, membership_version, epoch) in keys {
                let key_total = saturating_total(
                    mark.charges
                        .iter()
                        .filter(|charge| {
                            charge.matches_key(device_id, space_id, membership_version, epoch)
                        })
                        .map(|charge| charge.bytes.get()),
                );
                if key_total > policy.post_revocation_max_bytes_per_device_space {
                    return Err(invalid);
                }
            }
            for entry in &record.entries {
                // Thứ tự sequence là thứ tự mutation: mốc thời
                // gian cấp/tiêu thụ/hoàn tất không ngược thứ tự
                // đó so với dấu (cùng giây vẫn phân biệt được
                // bằng sequence).
                if (entry.sequence < mark.sequence && entry.issued_at > mark.recorded_at)
                    || (entry.sequence > mark.sequence && entry.issued_at < mark.recorded_at)
                {
                    return Err(invalid);
                }
                if let Some(consume) = &entry.consume
                    && ((consume.sequence < mark.sequence
                        && consume.consumed_at > mark.recorded_at)
                        || (consume.sequence > mark.sequence
                            && consume.consumed_at < mark.recorded_at))
                {
                    return Err(invalid);
                }
                if let Some(finish) = entry.finish
                    && ((finish.sequence < mark.sequence && finish.finished_at > mark.recorded_at)
                        || (finish.sequence > mark.sequence
                            && finish.finished_at < mark.recorded_at))
                {
                    return Err(invalid);
                }
                if entry.sequence >= mark.sequence || !mark.scope.matches(entry.binding) {
                    continue;
                }
                let charge = mark
                    .charges
                    .iter()
                    .find(|charge| charge.ticket_id == entry.binding.ticket_id);
                if !mark.scope.is_grace() {
                    // Dấu cắt ngay không tính byte H1 (charge
                    // trên dấu không ân hạn đã bị từ chối ở trên).
                    continue;
                }
                let Some(consume) = &entry.consume else {
                    if charge.is_some() {
                        return Err(invalid);
                    }
                    continue;
                };
                let served_bytes = mark
                    .served
                    .iter()
                    .find(|(ticket_id, _)| *ticket_id == entry.binding.ticket_id)
                    .map(|(_, bytes)| bytes.get());
                if consume.sequence > mark.sequence {
                    // Tiêu thụ sau dấu ân hạn (kể cả cùng giây):
                    // chỉ `Read`, đặt chỗ toàn khoảng bắt buộc.
                    // Write/Overwrite/Delete sau dấu là bất khả
                    // vì tiêu thụ thật đã bị `RevocationBlocked`.
                    if entry.binding.operation != TicketOperation::Read
                        || charge.is_none_or(|charge| {
                            charge.bytes.get() != entry.binding.chargeable_bytes()
                        })
                    {
                        return Err(invalid);
                    }
                    continue;
                }
                // Tiêu thụ trước dấu: vé in-flight tại dấu phải
                // có đặt chỗ khoảng trừ `served` (thiếu `served`
                // là 0 đã phục vụ; Delete in-flight là 0), vé
                // hoàn tất trước dấu không bị tính.
                let expected_charge = entry.binding.chargeable_bytes() - served_bytes.unwrap_or(0);
                if entry
                    .finish
                    .is_some_and(|finish| finish.sequence < mark.sequence)
                {
                    if charge.is_some() {
                        return Err(invalid);
                    }
                    continue;
                }
                let finished_at = entry.state.finished_at();
                if charge.is_none()
                    && matches!(
                        entry.state,
                        TicketState::Aborted {
                            cause: TicketAbortCause::RevokedImmediate,
                            finished_at,
                        } if finished_at == mark.recorded_at
                    )
                {
                    // Abort dưới dấu ân hạn này chỉ thật khi đặt
                    // chỗ kỳ vọng có thể vượt trần H1 tại điểm
                    // xử lý vé: dấu thật xử lý vé theo thứ tự
                    // mục vé, khoản đã ghi cho vé sequence lớn
                    // hơn hoặc vé tiêu thụ sau dấu (đặt chỗ lúc
                    // tiêu thụ) đều phát sinh sau điểm đó nên
                    // loại khỏi prefix; khoản vé đã purge không
                    // rõ thứ tự/thời điểm vẫn tính vào cận trên
                    // (giới hạn ở doc `rehydrate`). Prefix cộng
                    // kỳ vọng còn trong cả hai trần — gồm kỳ
                    // vọng 0 của Delete/served đầy — thì dấu thật
                    // đã đặt chỗ thay vì abort: bản ghi hỏng.
                    // Vé đã abort dưới dấu khớp trước đó trong
                    // cùng giây (cắt ngay, hoặc ân hạn vượt trần
                    // đã kiểm ở vòng dấu đó) thì dấu này thấy vé
                    // terminal, không đặt chỗ là đúng.
                    let aborted_before_this_mark = record.marks.iter().any(|other| {
                        other.sequence < mark.sequence
                            && other.sequence > entry.sequence
                            && consume.sequence < other.sequence
                            && other.scope.matches(entry.binding)
                            && other.recorded_at == mark.recorded_at
                            && !other
                                .charges
                                .iter()
                                .any(|charge| charge.ticket_id == entry.binding.ticket_id)
                    });
                    if !aborted_before_this_mark {
                        let mut prefix_total = 0_u64;
                        let mut prefix_key_total = 0_u64;
                        for other_charge in &mark.charges {
                            let provably_after = record
                                .entries
                                .iter()
                                .find(|other| other.binding.ticket_id == other_charge.ticket_id)
                                .is_some_and(|other| {
                                    other.sequence > entry.sequence
                                        || other.consume.as_ref().is_some_and(|other_consume| {
                                            other_consume.sequence > mark.sequence
                                        })
                                });
                            if provably_after {
                                continue;
                            }
                            prefix_total = prefix_total
                                .checked_add(other_charge.bytes.get())
                                .ok_or(invalid)?;
                            if other_charge.matches_key(
                                entry.binding.device_id,
                                entry.binding.space_id,
                                entry.binding.fence.membership_version,
                                entry.binding.fence.epoch,
                            ) {
                                prefix_key_total = prefix_key_total
                                    .checked_add(other_charge.bytes.get())
                                    .ok_or(invalid)?;
                            }
                        }
                        let fits_account =
                            prefix_total
                                .checked_add(expected_charge)
                                .is_some_and(|total| {
                                    total <= policy.post_revocation_max_bytes_per_account
                                });
                        let fits_key =
                            prefix_key_total
                                .checked_add(expected_charge)
                                .is_some_and(|total| {
                                    total <= policy.post_revocation_max_bytes_per_device_space
                                });
                        if fits_account && fits_key {
                            return Err(invalid);
                        }
                    }
                    continue;
                }
                let inflight_at_mark = entry.finish.is_some()
                    || matches!(entry.state, TicketState::InFlight { .. })
                    || served_bytes.is_some()
                    || finished_at.is_some_and(|at| at > mark.recorded_at);
                if inflight_at_mark {
                    if charge.is_none_or(|charge| charge.bytes.get() != expected_charge) {
                        return Err(invalid);
                    }
                } else if finished_at.is_some_and(|at| at < mark.recorded_at) {
                    // Terminal trước dấu (abort không finish
                    // record): không khoản đặt chỗ nào.
                    if charge.is_some() {
                        return Err(invalid);
                    }
                } else if charge.is_some_and(|charge| charge.bytes.get() != expected_charge) {
                    // Terminal đúng giây ghi dấu không finish
                    // record: abort vượt trần H1 dưới dấu ân hạn
                    // hoặc cắt ngay (không charge trên dấu này)
                    // và abort `Deadline` quan sát cùng giây
                    // (có/không charge) không phân biệt được
                    // bằng sequence — giới hạn ghi ở doc
                    // `rehydrate`; charge nếu có phải đúng số.
                    // Riêng abort ân hạn có charge bị biện minh
                    // trạng thái ở trên từ chối khi không dấu
                    // nào khác biện minh được.
                    return Err(invalid);
                }
            }
        }
        Ok(Self {
            account_id: record.account_id,
            policy,
            generation: record.generation,
            created_at: record.created_at,
            last_event_at: record.last_event_at,
            next_sequence: record.next_sequence,
            entries: record
                .entries
                .into_iter()
                .map(|entry| TicketEntry {
                    sequence: entry.sequence,
                    binding: entry.binding,
                    issued_at: entry.issued_at,
                    expires_at: entry.expires_at,
                    state: entry.state,
                    issue_operation_id: entry.issue_operation_id,
                    consume: entry.consume,
                    finish: entry.finish,
                })
                .collect(),
            marks: record
                .marks
                .into_iter()
                .map(|mark| RevocationMark {
                    sequence: mark.sequence,
                    operation_id: mark.operation_id,
                    scope: mark.scope,
                    fence: mark.fence,
                    committed_at: mark.committed_at,
                    recorded_at: mark.recorded_at,
                    served: mark.served,
                    charges: mark.charges,
                })
                .collect(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lifecycle::DeleteMode;
    use crate::permission::{DeviceContext, MemberPermissions};
    use crate::sensitive_action::AccountRestriction;
    use crate::space::Role;

    fn at(secs: i64) -> UnixSeconds {
        UnixSeconds::new(secs)
    }

    fn aud(byte: u8) -> AudienceDigest {
        AudienceDigest::from_parts(1, [byte; 32]).expect("digest")
    }
    fn ciph(byte: u8) -> CiphertextDigest {
        CiphertextDigest::from_parts(1, [byte; 32]).expect("digest")
    }
    fn body(byte: u8) -> BodyDigest {
        BodyDigest::from_parts(1, [byte; 32]).expect("digest")
    }
    fn chal(byte: u8) -> ChallengeDigest {
        ChallengeDigest::from_parts(1, [byte; 32]).expect("digest")
    }

    fn fence() -> SpaceFence {
        SpaceFence {
            epoch: Epoch::INITIAL,
            policy_version: PolicyVersion::new(1),
            membership_version: MembershipVersion::INITIAL,
            manifest_version: ManifestVersion::INITIAL,
            state_version: StateVersion::INITIAL,
        }
    }

    struct Fx {
        account: AccountId,
        owner: AccountId,
        device: DeviceId,
        space: SpaceId,
        lease: LeaseId,
        item: ItemId,
    }

    impl Fx {
        fn new() -> Self {
            Self {
                account: AccountId::new(),
                owner: AccountId::new(),
                device: DeviceId::new(),
                space: SpaceId::new(),
                lease: LeaseId::new(),
                item: ItemId::new(),
            }
        }

        fn agg(&self) -> AccountAccessTickets {
            AccountAccessTickets::create(self.account, AccessTicketPolicy::cto(), at(0))
                .expect("create")
        }

        fn agg_with(&self, policy: AccessTicketPolicy) -> AccountAccessTickets {
            AccountAccessTickets::create(self.account, policy, at(0)).expect("create")
        }

        fn binding(&self, operation: TicketOperation) -> TicketBinding {
            TicketBinding {
                ticket_id: TicketId::new(),
                account_id: self.account,
                device_id: self.device,
                lease_id: self.lease,
                space_id: self.space,
                item_id: self.item,
                object_kind: TicketObjectKind::Original,
                object_version: ObjectVersion::INITIAL,
                ciphertext_digest: ciph(7),
                object_ciphertext_size: ByteCount::new(1000),
                operation,
                purpose: TicketPurpose::Interactive,
                method: operation.method(),
                range: if operation == TicketOperation::Delete {
                    None
                } else {
                    ByteRange::new(0, 100)
                },
                audience_digest: aud(9),
                fence: fence(),
            }
        }

        fn lifecycle_for(&self, binding: TicketBinding) -> SpaceLifecycle {
            SpaceLifecycle::new(
                binding.space_id,
                self.owner,
                Some(self.account),
                DeleteMode::Immediate,
                binding.fence.epoch,
                binding.fence.policy_version,
                at(0),
            )
            .expect("lifecycle")
        }

        fn snapshot_for(&self, binding: TicketBinding) -> TicketIssueSnapshot {
            TicketIssueSnapshot {
                lifecycle: LifecycleSnapshot {
                    space_id: binding.space_id,
                    actor: self.account,
                    device_id: binding.device_id,
                    account: AccountState::Active,
                    membership: MembershipState::Active(Role::Member),
                    member_permissions: MemberPermissions {
                        can_view: true,
                        can_add: true,
                        can_delete_own_items: true,
                        can_delete_space: false,
                    },
                    device: DeviceState::Active(DeviceContext::Primary),
                    expected_owner: self.owner,
                    expected_member: Some(self.account),
                    epoch: binding.fence.epoch,
                    policy_version: binding.fence.policy_version,
                    restriction: AccountRestriction::None,
                },
                added_by_actor: true,
            }
        }

        fn session_for(&self, binding: TicketBinding) -> TicketSessionSnapshot {
            TicketSessionSnapshot {
                lease_id: binding.lease_id,
                account_id: self.account,
                device_id: binding.device_id,
                space_id: binding.space_id,
                state: TicketSessionState::Active,
            }
        }

        fn issue(
            &self,
            agg: &mut AccountAccessTickets,
            binding: TicketBinding,
            now: i64,
        ) -> Result<AccessTicketOutcome, AccessTicketError> {
            self.issue_op(agg, TicketOperationId::new(), binding, now)
        }

        fn issue_op(
            &self,
            agg: &mut AccountAccessTickets,
            operation_id: TicketOperationId,
            binding: TicketBinding,
            now: i64,
        ) -> Result<AccessTicketOutcome, AccessTicketError> {
            let lifecycle = self.lifecycle_for(binding);
            let snapshot = self.snapshot_for(binding);
            let session = self.session_for(binding);
            agg.issue(
                &lifecycle,
                &snapshot,
                &session,
                operation_id,
                binding,
                at(now),
            )
        }

        #[track_caller]
        fn issue_ok(
            &self,
            agg: &mut AccountAccessTickets,
            binding: TicketBinding,
            now: i64,
        ) -> TicketSummary {
            match self.issue(agg, binding, now).expect("issue") {
                AccessTicketOutcome::Applied {
                    summary: Some(summary),
                    effects,
                } => {
                    assert_eq!(
                        effects,
                        vec![AccessTicketEffect::TicketIssued {
                            ticket_id: binding.ticket_id
                        }]
                    );
                    summary
                }
                _ => panic!("phải Applied"),
            }
        }
    }

    fn presentation(binding: TicketBinding) -> TicketPresentation {
        TicketPresentation {
            ticket_id: binding.ticket_id,
            method: binding.method,
            range: binding.range,
            body_digest: body(3),
            audience_digest: binding.audience_digest,
        }
    }

    fn pop(binding: TicketBinding, challenge: u8, now: i64) -> VerifiedProofOfPossessionAssertion {
        VerifiedProofOfPossessionAssertion::from_server_verification(
            binding.ticket_id,
            binding.account_id,
            binding.device_id,
            binding.space_id,
            binding.item_id,
            binding.operation,
            binding.method,
            binding.range,
            body(3),
            binding.audience_digest,
            binding.fence.membership_version,
            binding.fence.epoch,
            binding.fence.policy_version,
            binding.object_version,
            binding.ciphertext_digest,
            chal(challenge),
            at(now),
            at(now + 10),
        )
    }

    fn destructive(binding: TicketBinding, now: i64) -> VerifiedDestructiveExecutionAssertion {
        VerifiedDestructiveExecutionAssertion::from_server_verification(
            binding.ticket_id,
            binding.operation,
            binding.account_id,
            binding.device_id,
            binding.space_id,
            binding.item_id,
            DestructiveCheckKind::OnlineCheck,
            binding.fence,
            AccountState::Active,
            MembershipState::Active(Role::Member),
            DeviceState::Active(DeviceContext::Primary),
            TicketSessionState::Active,
            at(now),
            at(now + 10),
        )
    }

    fn consume(
        agg: &mut AccountAccessTickets,
        binding: TicketBinding,
        challenge: u8,
        now: i64,
    ) -> Result<AccessTicketOutcome, AccessTicketError> {
        agg.consume(
            TicketOperationId::new(),
            presentation(binding),
            pop(binding, challenge, now),
            binding
                .operation
                .is_destructive()
                .then(|| destructive(binding, now)),
            at(now),
        )
    }

    #[track_caller]
    fn consume_ok(
        agg: &mut AccountAccessTickets,
        binding: TicketBinding,
        challenge: u8,
        now: i64,
    ) -> Vec<AccessTicketEffect> {
        match consume(agg, binding, challenge, now).expect("consume") {
            AccessTicketOutcome::Applied { effects, .. } => effects,
            _ => panic!("phải Applied"),
        }
    }

    fn state_of(agg: &AccountAccessTickets, binding: TicketBinding) -> TicketState {
        agg.ticket_summary(binding.ticket_id)
            .expect("summary")
            .state()
    }

    #[test]
    fn policy_cto_literal_and_validate_boundaries() {
        let policy = AccessTicketPolicy::cto();
        assert_eq!(policy.ttl_secs, 90);
        assert_eq!(policy.max_range_bytes, 67_108_864);
        assert_eq!(policy.max_outstanding_per_device_space, 4);
        assert_eq!(policy.max_outstanding_per_account, 20);
        assert_eq!(policy.max_issued_per_minute, 60);
        assert_eq!(
            policy.post_revocation_max_bytes_per_device_space,
            268_435_456
        );
        assert_eq!(policy.post_revocation_max_bytes_per_account, 1_342_177_280);
        let fx = Fx::new();
        // Biên trong: mọi trường nhỏ nhất hợp lệ theo quan hệ trần.
        let small = AccessTicketPolicy {
            ttl_secs: 1,
            max_range_bytes: 100,
            max_outstanding_per_device_space: 1,
            max_outstanding_per_account: 1,
            max_issued_per_minute: 1,
            post_revocation_max_bytes_per_device_space: 100,
            post_revocation_max_bytes_per_account: 100,
        };
        assert!(AccountAccessTickets::create(fx.account, small, at(0)).is_ok());
        let mut bad = Vec::new();
        for mutate in [
            |p: &mut AccessTicketPolicy| p.ttl_secs = 0,
            |p: &mut AccessTicketPolicy| p.ttl_secs = 91,
            |p: &mut AccessTicketPolicy| p.ttl_secs = -1,
            |p: &mut AccessTicketPolicy| p.max_range_bytes = 0,
            |p: &mut AccessTicketPolicy| p.max_range_bytes = 67_108_865,
            |p: &mut AccessTicketPolicy| p.max_outstanding_per_device_space = 0,
            |p: &mut AccessTicketPolicy| p.max_outstanding_per_device_space = 5,
            |p: &mut AccessTicketPolicy| p.max_outstanding_per_account = 0,
            |p: &mut AccessTicketPolicy| p.max_outstanding_per_account = 21,
            |p: &mut AccessTicketPolicy| p.max_issued_per_minute = 0,
            |p: &mut AccessTicketPolicy| p.max_issued_per_minute = 61,
            |p: &mut AccessTicketPolicy| p.post_revocation_max_bytes_per_device_space = 0,
            |p: &mut AccessTicketPolicy| p.post_revocation_max_bytes_per_device_space = 268_435_457,
            |p: &mut AccessTicketPolicy| p.post_revocation_max_bytes_per_account = 0,
            |p: &mut AccessTicketPolicy| p.post_revocation_max_bytes_per_account = 1_342_177_281,
            // Quan hệ: per-device > per-account.
            |p: &mut AccessTicketPolicy| p.max_outstanding_per_account = 3,
            // Quan hệ: post-device > per-device * max-range.
            |p: &mut AccessTicketPolicy| {
                p.max_range_bytes = 100;
                p.post_revocation_max_bytes_per_device_space = 401;
                p.post_revocation_max_bytes_per_account = 400;
            },
            // Quan hệ: post-account > per-account * max-range.
            |p: &mut AccessTicketPolicy| {
                p.max_range_bytes = 100;
                p.post_revocation_max_bytes_per_device_space = 400;
                p.post_revocation_max_bytes_per_account = 2001;
            },
        ] {
            let mut policy = AccessTicketPolicy::cto();
            mutate(&mut policy);
            bad.push(policy);
        }
        for policy in bad {
            assert_eq!(
                AccountAccessTickets::create(fx.account, policy, at(0)).map(|_| ()),
                Err(AccessTicketError::InvalidPolicy)
            );
        }
        // Đúng biên quan hệ được chấp nhận.
        let mut exact = AccessTicketPolicy::cto();
        exact.max_range_bytes = 100;
        exact.post_revocation_max_bytes_per_device_space = 400;
        exact.post_revocation_max_bytes_per_account = 2000;
        assert!(AccountAccessTickets::create(fx.account, exact, at(0)).is_ok());
    }

    #[test]
    fn versions_digests_range_constructors() {
        assert_eq!(MembershipVersion::from_raw(0), None);
        assert_eq!(ManifestVersion::from_raw(0), None);
        assert_eq!(StateVersion::from_raw(0), None);
        assert_eq!(ObjectVersion::from_raw(0), None);
        assert_eq!(MembershipVersion::INITIAL.get(), 1);
        assert_eq!(
            ObjectVersion::from_raw(u64::MAX).map(ObjectVersion::get),
            Some(u64::MAX)
        );
        assert!(AudienceDigest::from_parts(0, [1; 32]).is_none());
        assert!(AudienceDigest::from_parts(2, [1; 32]).is_none());
        assert!(AudienceDigest::from_parts(1, [0; 32]).is_none());
        let mut bytes = [0_u8; 32];
        bytes[31] = 1;
        assert!(ChallengeDigest::from_parts(1, bytes).is_some());
        assert_eq!(ByteRange::new(0, 0), None);
        assert_eq!(ByteRange::new(u64::MAX, 1), None);
        let range = ByteRange::new(5, 7).expect("range");
        assert_eq!((range.start(), range.len(), range.end()), (5, 7, 12));
        assert!(!range.is_empty());
    }

    #[test]
    fn issue_consume_finish_happy_path_effects_generation() {
        let fx = Fx::new();
        let mut agg = fx.agg();
        assert_eq!(agg.generation(), 1);
        let binding = fx.binding(TicketOperation::Read);
        let summary = fx.issue_ok(&mut agg, binding, 10);
        assert_eq!(summary.state(), TicketState::Issued);
        assert_eq!(summary.issued_at(), at(10));
        assert_eq!(summary.expires_at(), at(100));
        assert_eq!(summary.deadline(), at(100));
        assert_eq!(agg.generation(), 2);
        assert_eq!(
            agg.outstanding_at(at(10), TicketOutstandingScope::Account),
            1
        );
        let effects = consume_ok(&mut agg, binding, 1, 20);
        assert_eq!(
            effects,
            vec![AccessTicketEffect::TransferAuthorized {
                ticket_id: binding.ticket_id
            }]
        );
        assert_eq!(
            state_of(&agg, binding),
            TicketState::InFlight {
                consumed_at: at(20)
            }
        );
        // InFlight giữ slot outstanding.
        assert_eq!(
            agg.outstanding_at(at(99), TicketOutstandingScope::Account),
            1
        );
        assert_eq!(
            agg.outstanding_at(at(100), TicketOutstandingScope::Account),
            0
        );
        let outcome = agg
            .finish(
                TicketOperationId::new(),
                binding.ticket_id,
                TicketFinishEnd::Completed,
                at(30),
            )
            .expect("finish");
        assert!(matches!(outcome, AccessTicketOutcome::Applied { .. }));
        assert_eq!(
            state_of(&agg, binding),
            TicketState::Completed {
                finished_at: at(30)
            }
        );
        assert_eq!(agg.generation(), 4);
        assert_eq!(agg.last_event_at(), at(30));
    }

    #[test]
    fn ttl_boundaries_consume_observe_finish_deadline() {
        let fx = Fx::new();
        // Tiêu thụ tại expires - 1 được, tại expires bị từ chối.
        let mut agg = fx.agg();
        let binding = fx.binding(TicketOperation::Read);
        fx.issue_ok(&mut agg, binding, 10);
        assert_eq!(
            consume(&mut agg, binding, 1, 100).map(|_| ()),
            Err(AccessTicketError::TicketNotAvailable)
        );
        assert_eq!(state_of(&agg, binding), TicketState::Issued);
        consume_ok(&mut agg, binding, 1, 99);
        // Finish tại deadline: Aborted Deadline bất kể end.
        agg.finish(
            TicketOperationId::new(),
            binding.ticket_id,
            TicketFinishEnd::Completed,
            at(100),
        )
        .expect("finish deadline");
        assert_eq!(
            state_of(&agg, binding),
            TicketState::Aborted {
                cause: TicketAbortCause::Deadline,
                finished_at: at(100)
            }
        );
        // Finish trước deadline theo end trình; sau deadline cũng Deadline.
        let mut agg = fx.agg();
        let first = fx.binding(TicketOperation::Read);
        let second = fx.binding(TicketOperation::Read);
        fx.issue_ok(&mut agg, first, 10);
        fx.issue_ok(&mut agg, second, 10);
        consume_ok(&mut agg, first, 2, 20);
        consume_ok(&mut agg, second, 3, 20);
        agg.finish(
            TicketOperationId::new(),
            first.ticket_id,
            TicketFinishEnd::AbortedClient,
            at(99),
        )
        .expect("finish");
        assert_eq!(
            state_of(&agg, first),
            TicketState::Aborted {
                cause: TicketAbortCause::Client,
                finished_at: at(99)
            }
        );
        let outcome = agg
            .finish(
                TicketOperationId::new(),
                second.ticket_id,
                TicketFinishEnd::AbortedProxy,
                at(150),
            )
            .expect("finish late");
        match outcome {
            AccessTicketOutcome::Applied { effects, .. } => assert_eq!(
                effects,
                vec![AccessTicketEffect::AbortTransfer {
                    ticket_id: second.ticket_id
                }]
            ),
            _ => panic!("phải Applied"),
        }
        // Observe: Issued tới hạn Expired, InFlight chạm deadline abort.
        let mut agg = fx.agg();
        let issued = fx.binding(TicketOperation::Read);
        let inflight = fx.binding(TicketOperation::Read);
        fx.issue_ok(&mut agg, issued, 10);
        fx.issue_ok(&mut agg, inflight, 10);
        consume_ok(&mut agg, inflight, 4, 20);
        assert_eq!(
            agg.observe_time(at(99)).expect("observe"),
            AccessTicketOutcome::NoChange
        );
        let generation = agg.generation();
        match agg.observe_time(at(100)).expect("observe") {
            AccessTicketOutcome::Applied { effects, .. } => {
                assert_eq!(
                    effects,
                    vec![
                        AccessTicketEffect::TicketExpired {
                            ticket_id: issued.ticket_id
                        },
                        AccessTicketEffect::AbortTransfer {
                            ticket_id: inflight.ticket_id
                        },
                    ]
                );
            }
            _ => panic!("phải Applied"),
        }
        assert_eq!(agg.generation(), generation + 1);
        assert_eq!(
            state_of(&agg, issued),
            TicketState::Expired {
                observed_at: at(100)
            }
        );
        assert_eq!(
            agg.observe_time(at(101)).expect("observe"),
            AccessTicketOutcome::NoChange
        );
    }

    #[test]
    fn range_and_binding_shape_boundaries() {
        let fx = Fx::new();
        let mut agg = fx.agg();
        // Đúng trần 64 MiB, end == size.
        let mut binding = fx.binding(TicketOperation::Read);
        binding.object_ciphertext_size = ByteCount::new(67_108_864);
        binding.range = ByteRange::new(0, 67_108_864);
        fx.issue_ok(&mut agg, binding, 10);
        // Trần + 1.
        let mut binding = fx.binding(TicketOperation::Read);
        binding.object_ciphertext_size = ByteCount::new(67_108_865);
        binding.range = ByteRange::new(0, 67_108_865);
        assert_eq!(
            fx.issue(&mut agg, binding, 10).map(|_| ()),
            Err(AccessTicketError::InvalidBinding)
        );
        // End vượt size 1 byte; không căn chỉnh vẫn được.
        let mut binding = fx.binding(TicketOperation::Read);
        binding.object_ciphertext_size = ByteCount::new(100);
        binding.range = ByteRange::new(1, 100);
        assert_eq!(
            fx.issue(&mut agg, binding, 10).map(|_| ()),
            Err(AccessTicketError::InvalidBinding)
        );
        binding.range = ByteRange::new(1, 99);
        fx.issue_ok(&mut agg, binding, 10);
        // Hình dạng sai từng trục.
        for mutate in [
            |b: &mut TicketBinding| b.range = None,
            |b: &mut TicketBinding| b.object_ciphertext_size = ByteCount::ZERO,
            |b: &mut TicketBinding| b.method = TicketMethod::Get,
            |b: &mut TicketBinding| b.purpose = TicketPurpose::Prefetch,
            |b: &mut TicketBinding| b.fence.policy_version = PolicyVersion::new(0),
        ] {
            let mut binding = fx.binding(TicketOperation::Write);
            mutate(&mut binding);
            assert_eq!(
                fx.issue(&mut agg, binding, 10).map(|_| ()),
                Err(AccessTicketError::InvalidBinding)
            );
        }
        let mut binding = fx.binding(TicketOperation::Delete);
        binding.range = ByteRange::new(0, 1);
        assert_eq!(
            fx.issue(&mut agg, binding, 10).map(|_| ()),
            Err(AccessTicketError::InvalidBinding)
        );
        // Prefetch Read được.
        let mut binding = fx.binding(TicketOperation::Read);
        binding.purpose = TicketPurpose::Prefetch;
        fx.issue_ok(&mut agg, binding, 10);
    }

    #[test]
    fn g4_four_slow_reads_account_remaining_bytes_once_until_deadline() {
        let fx = Fx::new();
        let mut ledger = fx.agg();
        let size = 67_108_864;
        let scope = TicketOutstandingScope::DeviceSpace {
            device_id: fx.device,
            space_id: fx.space,
        };
        let reads = [1, 2, 3, 4].map(|_| {
            let mut binding = fx.binding(TicketOperation::Read);
            binding.object_ciphertext_size = ByteCount::new(size);
            binding.range = ByteRange::new(0, size);
            fx.issue_ok(&mut ledger, binding, 10);
            binding
        });
        for (read, challenge) in reads.into_iter().zip(1..=4) {
            consume_ok(&mut ledger, read, challenge, 11);
        }
        let generation = ledger.generation();
        let extra = fx.binding(TicketOperation::Read);
        assert_eq!(
            fx.issue(&mut ledger, extra, 12).map(|_| ()),
            Err(AccessTicketError::OutstandingLimit)
        );
        assert_eq!(ledger.generation(), generation);
        assert_eq!(ledger.ticket_summary(extra.ticket_id), None);
        // Three counters reported. No counter for the fourth stream.
        let served = [
            (reads[0].ticket_id, ByteCount::new(1)),
            (reads[1].ticket_id, ByteCount::new(2)),
            (reads[2].ticket_id, ByteCount::new(3)),
        ];
        let mark = TicketOperationId::new();
        let mut revoke = || {
            ledger.mark_revocation(
                mark,
                RevocationScope::Member { space_id: fx.space },
                fence(),
                at(12),
                &served,
                at(12),
            )
        };
        assert!(matches!(revoke(), Ok(AccessTicketOutcome::Applied { .. })));
        assert!(matches!(
            revoke(),
            Ok(AccessTicketOutcome::AlreadyApplied { .. })
        ));
        assert_eq!(ledger.generation(), generation + 1);
        assert_eq!(
            ledger.post_revocation_reserved(),
            ByteCount::new(268_435_456 - 6)
        );
        for (second, expected) in [(99, 4), (100, 0), (101, 0)] {
            assert_eq!(ledger.outstanding_at(at(second), scope), expected);
        }
        for read in reads {
            let op = TicketOperationId::new();
            let generation = ledger.generation();
            let mut finish =
                || ledger.finish(op, read.ticket_id, TicketFinishEnd::Completed, at(100));
            assert!(matches!(finish(), Ok(AccessTicketOutcome::Applied { .. })));
            assert!(matches!(
                finish(),
                Ok(AccessTicketOutcome::AlreadyApplied { .. })
            ));
            assert_eq!(ledger.generation(), generation + 1);
            assert_eq!(
                state_of(&ledger, read),
                TicketState::Aborted {
                    cause: TicketAbortCause::Deadline,
                    finished_at: at(100)
                }
            );
        }
    }

    #[test]
    fn outstanding_device_space_4_5_inflight_holds_slot() {
        let fx = Fx::new();
        let mut agg = fx.agg();
        let mut bindings = Vec::new();
        for _ in 0..4 {
            let binding = fx.binding(TicketOperation::Read);
            fx.issue_ok(&mut agg, binding, 10);
            bindings.push(binding);
        }
        let fifth = fx.binding(TicketOperation::Read);
        assert_eq!(
            fx.issue(&mut agg, fifth, 10).map(|_| ()),
            Err(AccessTicketError::OutstandingLimit)
        );
        // Space khác cùng thiết bị vẫn cấp được (trần theo cặp).
        let mut other_space = fx.binding(TicketOperation::Read);
        other_space.space_id = SpaceId::new();
        fx.issue_ok(&mut agg, other_space, 10);
        // Tiêu thụ không giải phóng slot.
        consume_ok(&mut agg, bindings[0], 1, 11);
        assert_eq!(
            fx.issue(&mut agg, fifth, 11).map(|_| ()),
            Err(AccessTicketError::OutstandingLimit)
        );
        // Hoàn tất giải phóng đúng một slot.
        agg.finish(
            TicketOperationId::new(),
            bindings[0].ticket_id,
            TicketFinishEnd::Completed,
            at(12),
        )
        .expect("finish");
        fx.issue_ok(&mut agg, fifth, 12);
        assert_eq!(
            agg.outstanding_at(
                at(12),
                TicketOutstandingScope::DeviceSpace {
                    device_id: fx.device,
                    space_id: fx.space
                }
            ),
            4
        );
    }

    #[test]
    fn outstanding_account_20_21_inflight_holds_slot() {
        let fx = Fx::new();
        let mut agg = fx.agg();
        let mut bindings = Vec::new();
        for _ in 0..5 {
            let device = DeviceId::new();
            for _ in 0..4 {
                let mut binding = fx.binding(TicketOperation::Read);
                binding.device_id = device;
                fx.issue_ok(&mut agg, binding, 10);
                bindings.push(binding);
            }
        }
        assert_eq!(
            agg.outstanding_at(at(10), TicketOutstandingScope::Account),
            20
        );
        let mut extra = fx.binding(TicketOperation::Read);
        extra.device_id = DeviceId::new();
        assert_eq!(
            fx.issue(&mut agg, extra, 10).map(|_| ()),
            Err(AccessTicketError::OutstandingLimit)
        );
        consume_ok(&mut agg, bindings[0], 1, 11);
        assert_eq!(
            fx.issue(&mut agg, extra, 11).map(|_| ()),
            Err(AccessTicketError::OutstandingLimit)
        );
        agg.finish(
            TicketOperationId::new(),
            bindings[0].ticket_id,
            TicketFinishEnd::Completed,
            at(12),
        )
        .expect("finish");
        fx.issue_ok(&mut agg, extra, 12);
    }

    #[test]
    fn issue_rate_60_61_window_edge_and_rejections_not_counted() {
        let fx = Fx::new();
        let mut agg = fx.agg();
        // Từ chối không tính tần suất.
        for _ in 0..70 {
            let mut binding = fx.binding(TicketOperation::Write);
            binding.purpose = TicketPurpose::Prefetch;
            assert!(fx.issue(&mut agg, binding, 100).is_err());
        }
        let mut first_operation = None;
        let mut first_binding = None;
        for index in 0..60_u8 {
            let binding = fx.binding(TicketOperation::Read);
            let operation_id = TicketOperationId::new();
            if index == 0 {
                first_operation = Some(operation_id);
                first_binding = Some(binding);
            }
            fx.issue_op(&mut agg, operation_id, binding, 100)
                .expect("issue");
            consume_ok(&mut agg, binding, index + 1, 100);
            agg.finish(
                TicketOperationId::new(),
                binding.ticket_id,
                TicketFinishEnd::Completed,
                at(100),
            )
            .expect("finish");
        }
        // Vé thứ 61 trong cửa sổ bị chặn; thử lại exact không tính lại.
        let extra = fx.binding(TicketOperation::Read);
        assert_eq!(
            fx.issue(&mut agg, extra, 100).map(|_| ()),
            Err(AccessTicketError::IssueRateLimit)
        );
        let retry = fx
            .issue_op(
                &mut agg,
                first_operation.expect("op"),
                first_binding.expect("binding"),
                100,
            )
            .expect("retry");
        assert!(matches!(retry, AccessTicketOutcome::AlreadyApplied { .. }));
        // Mép cửa sổ: tại 159 vẫn tính mốc 100, tại 160 mốc 100
        // là đúng now - 60 nên bị loại khỏi cửa sổ nửa mở.
        assert_eq!(
            fx.issue(&mut agg, extra, 159).map(|_| ()),
            Err(AccessTicketError::IssueRateLimit)
        );
        fx.issue_ok(&mut agg, extra, 160);
    }

    #[test]
    fn pop_negative_every_field_and_presentation() {
        let fx = Fx::new();
        let mut agg = fx.agg();
        let binding = fx.binding(TicketOperation::Read);
        fx.issue_ok(&mut agg, binding, 10);
        let generation = agg.generation();
        let mutations: Vec<fn(&mut ProofOfPossessionFingerprint)> = vec![
            |f| f.ticket_id = TicketId::new(),
            |f| f.account_id = AccountId::new(),
            |f| f.device_id = DeviceId::new(),
            |f| f.space_id = SpaceId::new(),
            |f| f.item_id = ItemId::new(),
            |f| f.operation = TicketOperation::Write,
            |f| f.method = TicketMethod::Put,
            |f| f.range = ByteRange::new(0, 99),
            |f| f.range = None,
            |f| f.body_digest = body(4),
            |f| f.audience_digest = aud(8),
            |f| f.membership_version = MembershipVersion::from_raw(2).expect("v"),
            |f| f.epoch = Epoch::from_raw(2).expect("epoch"),
            |f| f.policy_version = PolicyVersion::new(2),
            |f| f.object_version = ObjectVersion::from_raw(2).expect("v"),
            |f| f.ciphertext_digest = ciph(6),
            |f| f.observed_at = at(21),
            |f| f.observed_at = at(9),
            |f| f.valid_until = at(20),
            |f| f.valid_until = at(20 + 91),
        ];
        for mutate in mutations {
            let mut assertion = pop(binding, 1, 20);
            mutate(&mut assertion.fields);
            // Cửa sổ dài 91 cần observed lùi để now vẫn trong cửa sổ.
            assert_eq!(
                agg.consume(
                    TicketOperationId::new(),
                    presentation(binding),
                    assertion,
                    None,
                    at(20),
                )
                .map(|_| ()),
                Err(AccessTicketError::AssertionMismatch)
            );
            assert_eq!(state_of(&agg, binding), TicketState::Issued);
            assert_eq!(agg.generation(), generation);
        }
        // Cửa sổ đúng 90 được, 91 bị từ chối kể cả observed lùi.
        let mut assertion = pop(binding, 1, 20);
        assertion.fields.observed_at = at(20);
        assertion.fields.valid_until = at(20 + 91);
        assert_eq!(
            agg.consume(
                TicketOperationId::new(),
                presentation(binding),
                assertion,
                None,
                at(20),
            )
            .map(|_| ()),
            Err(AccessTicketError::AssertionMismatch)
        );
        // Trình lệch từng trục so với binding/PoP.
        for mutate in [
            |p: &mut TicketPresentation| p.method = TicketMethod::Put,
            |p: &mut TicketPresentation| p.method = TicketMethod::Delete,
            |p: &mut TicketPresentation| p.range = ByteRange::new(1, 99),
            |p: &mut TicketPresentation| p.range = None,
            |p: &mut TicketPresentation| p.body_digest = body(4),
            |p: &mut TicketPresentation| p.audience_digest = aud(8),
        ] {
            let mut presented = presentation(binding);
            mutate(&mut presented);
            assert_eq!(
                agg.consume(
                    TicketOperationId::new(),
                    presented,
                    pop(binding, 1, 20),
                    None,
                    at(20),
                )
                .map(|_| ()),
                Err(AccessTicketError::AssertionMismatch)
            );
        }
        // Vé không tồn tại generic.
        let mut presented = presentation(binding);
        presented.ticket_id = TicketId::new();
        assert_eq!(
            agg.consume(
                TicketOperationId::new(),
                presented,
                pop(binding, 1, 20),
                None,
                at(20),
            )
            .map(|_| ()),
            Err(AccessTicketError::TicketNotAvailable)
        );
        // Cửa sổ đúng trần TTL 90 được chấp nhận.
        let mut assertion = pop(binding, 1, 20);
        assertion.fields.valid_until = at(20 + 90);
        agg.consume(
            TicketOperationId::new(),
            presentation(binding),
            assertion,
            None,
            at(20),
        )
        .expect("consume window 90");
    }

    #[test]
    fn challenge_replay_same_device_other_ticket_and_other_device_ok() {
        let fx = Fx::new();
        let mut agg = fx.agg();
        let first = fx.binding(TicketOperation::Read);
        let second = fx.binding(TicketOperation::Read);
        let mut other_device = fx.binding(TicketOperation::Read);
        other_device.device_id = DeviceId::new();
        fx.issue_ok(&mut agg, first, 10);
        fx.issue_ok(&mut agg, second, 10);
        fx.issue_ok(&mut agg, other_device, 10);
        consume_ok(&mut agg, first, 5, 20);
        assert_eq!(
            consume(&mut agg, second, 5, 20).map(|_| ()),
            Err(AccessTicketError::ChallengeReplay)
        );
        assert_eq!(state_of(&agg, second), TicketState::Issued);
        consume_ok(&mut agg, other_device, 5, 20);
        consume_ok(&mut agg, second, 6, 20);
    }

    #[test]
    fn read_ticket_cannot_write_or_delete_and_vice_versa() {
        let fx = Fx::new();
        let mut agg = fx.agg();
        let read = fx.binding(TicketOperation::Read);
        let write = fx.binding(TicketOperation::Write);
        fx.issue_ok(&mut agg, read, 10);
        fx.issue_ok(&mut agg, write, 10);
        for method in [TicketMethod::Put, TicketMethod::Delete] {
            let mut presented = presentation(read);
            presented.method = method;
            let mut assertion = pop(read, 1, 20);
            assertion.fields.method = method;
            assert_eq!(
                agg.consume(TicketOperationId::new(), presented, assertion, None, at(20))
                    .map(|_| ()),
                Err(AccessTicketError::AssertionMismatch)
            );
        }
        let mut presented = presentation(write);
        presented.method = TicketMethod::Get;
        let mut assertion = pop(write, 2, 20);
        assertion.fields.method = TicketMethod::Get;
        assert_eq!(
            agg.consume(TicketOperationId::new(), presented, assertion, None, at(20))
                .map(|_| ()),
            Err(AccessTicketError::AssertionMismatch)
        );
    }

    #[test]
    fn destructive_required_forbidden_and_negative_fields() {
        let fx = Fx::new();
        let mut agg = fx.agg();
        let read = fx.binding(TicketOperation::Read);
        let write = fx.binding(TicketOperation::Write);
        let overwrite = fx.binding(TicketOperation::Overwrite);
        let delete = fx.binding(TicketOperation::Delete);
        for binding in [read, write, overwrite, delete] {
            fx.issue_ok(&mut agg, binding, 10);
        }
        // Thiếu cho phá hủy, trình cho không phá hủy.
        assert_eq!(
            agg.consume(
                TicketOperationId::new(),
                presentation(overwrite),
                pop(overwrite, 1, 20),
                None,
                at(20),
            )
            .map(|_| ()),
            Err(AccessTicketError::AssertionMismatch)
        );
        assert_eq!(
            agg.consume(
                TicketOperationId::new(),
                presentation(delete),
                pop(delete, 2, 20),
                None,
                at(20),
            )
            .map(|_| ()),
            Err(AccessTicketError::AssertionMismatch)
        );
        assert_eq!(
            agg.consume(
                TicketOperationId::new(),
                presentation(read),
                pop(read, 3, 20),
                Some(destructive(read, 20)),
                at(20),
            )
            .map(|_| ()),
            Err(AccessTicketError::AssertionMismatch)
        );
        assert_eq!(
            agg.consume(
                TicketOperationId::new(),
                presentation(write),
                pop(write, 4, 20),
                Some(destructive(write, 20)),
                at(20),
            )
            .map(|_| ()),
            Err(AccessTicketError::AssertionMismatch)
        );
        // Lệch từng trường/trạng thái/fence từng phần/cửa sổ.
        let mutations: Vec<fn(&mut DestructiveExecutionFingerprint)> = vec![
            |f| f.ticket_id = TicketId::new(),
            |f| f.operation = TicketOperation::Delete,
            |f| f.account_id = AccountId::new(),
            |f| f.device_id = DeviceId::new(),
            |f| f.space_id = SpaceId::new(),
            |f| f.item_id = ItemId::new(),
            |f| f.current_fence.epoch = Epoch::from_raw(2).expect("epoch"),
            |f| f.current_fence.policy_version = PolicyVersion::new(2),
            |f| f.current_fence.membership_version = MembershipVersion::from_raw(2).expect("v"),
            |f| f.current_fence.manifest_version = ManifestVersion::from_raw(2).expect("v"),
            |f| f.current_fence.state_version = StateVersion::from_raw(2).expect("v"),
            |f| f.account_state = AccountState::Inactive,
            |f| f.account_state = AccountState::Unknown,
            |f| f.membership_state = MembershipState::NotMember,
            |f| f.membership_state = MembershipState::Unknown,
            |f| f.device_state = DeviceState::Revoked,
            |f| f.device_state = DeviceState::Unknown,
            |f| f.session_state = TicketSessionState::Expired,
            |f| f.session_state = TicketSessionState::Revoked,
            |f| f.session_state = TicketSessionState::Unknown,
            |f| f.observed_at = at(21),
            |f| f.valid_until = at(20),
            |f| f.valid_until = at(20 + 91),
        ];
        for mutate in mutations {
            let mut assertion = destructive(overwrite, 20);
            mutate(&mut assertion.fields);
            assert_eq!(
                agg.consume(
                    TicketOperationId::new(),
                    presentation(overwrite),
                    pop(overwrite, 1, 20),
                    Some(assertion),
                    at(20),
                )
                .map(|_| ()),
                Err(AccessTicketError::AssertionMismatch)
            );
            assert_eq!(state_of(&agg, overwrite), TicketState::Issued);
        }
        // Cả hai kind kiểm đều được; cửa sổ đúng 90 được.
        let mut assertion = destructive(overwrite, 20);
        assertion.fields.kind = DestructiveCheckKind::ManifestCas;
        agg.consume(
            TicketOperationId::new(),
            presentation(overwrite),
            pop(overwrite, 1, 20),
            Some(assertion),
            at(20),
        )
        .expect("overwrite consume");
        consume_ok(&mut agg, delete, 2, 20);
        consume_ok(&mut agg, read, 3, 20);
        consume_ok(&mut agg, write, 4, 20);
    }

    #[test]
    fn mark_grace_member_read_charged_write_overwrite_delete_refused() {
        let fx = Fx::new();
        let mut agg = fx.agg();
        let read = fx.binding(TicketOperation::Read);
        let write = fx.binding(TicketOperation::Write);
        let delete = fx.binding(TicketOperation::Delete);
        let overwrite = fx.binding(TicketOperation::Overwrite);
        for binding in [read, write, delete, overwrite] {
            fx.issue_ok(&mut agg, binding, 10);
        }
        let mark_op = TicketOperationId::new();
        let outcome = agg
            .mark_revocation(
                mark_op,
                RevocationScope::Member { space_id: fx.space },
                fence(),
                at(15),
                &[],
                at(15),
            )
            .expect("mark");
        assert!(matches!(
            outcome,
            AccessTicketOutcome::Applied { effects, .. } if effects.is_empty()
        ));
        // Ân hạn: vé Issued giữ nguyên.
        assert_eq!(state_of(&agg, read), TicketState::Issued);
        // Write khớp dấu bị từ chối, giữ Issued.
        assert_eq!(
            consume(&mut agg, write, 2, 20).map(|_| ()),
            Err(AccessTicketError::RevocationBlocked)
        );
        assert_eq!(state_of(&agg, write), TicketState::Issued);
        // Read trong hạn dùng được, đặt chỗ toàn khoảng.
        let effects = consume_ok(&mut agg, read, 1, 20);
        assert_eq!(
            effects,
            vec![
                AccessTicketEffect::TransferAuthorized {
                    ticket_id: read.ticket_id
                },
                AccessTicketEffect::PostRevocationBytesReserved {
                    mark_operation_id: mark_op,
                    ticket_id: read.ticket_id,
                    device_id: fx.device,
                    space_id: fx.space,
                    bytes: ByteCount::new(100),
                },
            ]
        );
        assert_eq!(agg.post_revocation_reserved(), ByteCount::new(100));
        assert_eq!(
            agg.post_revocation_reserved_for_key(
                fx.device,
                fx.space,
                MembershipVersion::INITIAL,
                Epoch::INITIAL
            ),
            ByteCount::new(100)
        );
        // Delete/Overwrite tiêu thụ sau dấu ân hạn bị chặn như
        // Write, giữ Issued, không đặt chỗ thêm.
        for (binding, challenge) in [(delete, 3_u8), (overwrite, 4_u8)] {
            assert_eq!(
                consume(&mut agg, binding, challenge, 20).map(|_| ()),
                Err(AccessTicketError::RevocationBlocked)
            );
            assert_eq!(state_of(&agg, binding), TicketState::Issued);
        }
        assert_eq!(agg.post_revocation_reserved(), ByteCount::new(100));
        // Cấp mới cùng fence bị dấu chặn.
        let extra = fx.binding(TicketOperation::Read);
        assert_eq!(
            fx.issue(&mut agg, extra, 20).map(|_| ()),
            Err(AccessTicketError::RevocationBlocked)
        );
        // Delete in-flight từ trước dấu ân hạn giữ nguyên: đặt
        // chỗ 0, hoàn tất được, dựng lại được.
        let mut agg = fx.agg();
        let delete = fx.binding(TicketOperation::Delete);
        fx.issue_ok(&mut agg, delete, 10);
        consume_ok(&mut agg, delete, 1, 11);
        agg.mark_revocation(
            TicketOperationId::new(),
            RevocationScope::Member { space_id: fx.space },
            fence(),
            at(12),
            &[(delete.ticket_id, ByteCount::ZERO)],
            at(12),
        )
        .expect("mark");
        assert_eq!(agg.post_revocation_reserved(), ByteCount::ZERO);
        assert!(matches!(
            state_of(&agg, delete),
            TicketState::InFlight { .. }
        ));
        agg.finish(
            TicketOperationId::new(),
            delete.ticket_id,
            TicketFinishEnd::Completed,
            at(13),
        )
        .expect("finish");
        let agg = AccountAccessTickets::rehydrate(agg.to_record(), expected(&fx), at(14))
            .expect("rehydrate delete inflight before grace mark");
        assert_eq!(agg.post_revocation_reserved(), ByteCount::ZERO);
    }

    #[test]
    fn mark_grace_inflight_served_partial_zero_full_missing_and_invalid() {
        let fx = Fx::new();
        // Served một phần: tính phần chưa phục vụ.
        let mut agg = fx.agg();
        let binding = fx.binding(TicketOperation::Read);
        fx.issue_ok(&mut agg, binding, 10);
        consume_ok(&mut agg, binding, 1, 11);
        agg.mark_revocation(
            TicketOperationId::new(),
            RevocationScope::Device {
                device_id: fx.device,
            },
            fence(),
            at(12),
            &[(binding.ticket_id, ByteCount::new(30))],
            at(12),
        )
        .expect("mark");
        assert_eq!(agg.post_revocation_reserved(), ByteCount::new(70));
        assert!(matches!(
            state_of(&agg, binding),
            TicketState::InFlight { .. }
        ));
        agg.finish(
            TicketOperationId::new(),
            binding.ticket_id,
            TicketFinishEnd::Completed,
            at(13),
        )
        .expect("finish");
        // Served 0 / thiếu served: tính toàn khoảng. Served đầy: 0.
        for served in [
            vec![(0_u64, true)],
            vec![(100_u64, true)],
            vec![(0_u64, false)],
        ] {
            let mut agg = fx.agg();
            let binding = fx.binding(TicketOperation::Read);
            fx.issue_ok(&mut agg, binding, 10);
            consume_ok(&mut agg, binding, 1, 11);
            let (bytes, present) = served[0];
            let served_arg: Vec<(TicketId, ByteCount)> = if present {
                vec![(binding.ticket_id, ByteCount::new(bytes))]
            } else {
                Vec::new()
            };
            agg.mark_revocation(
                TicketOperationId::new(),
                RevocationScope::Member { space_id: fx.space },
                fence(),
                at(12),
                &served_arg,
                at(12),
            )
            .expect("mark");
            assert_eq!(agg.post_revocation_reserved(), ByteCount::new(100 - bytes));
        }
        // Served sai: vượt khoảng/trùng/không in-flight/không khớp/
        // vé lạ đều lỗi không mutate.
        let mut agg = fx.agg();
        let inflight = fx.binding(TicketOperation::Read);
        let issued = fx.binding(TicketOperation::Read);
        let mut other_device = fx.binding(TicketOperation::Read);
        other_device.device_id = DeviceId::new();
        fx.issue_ok(&mut agg, inflight, 10);
        fx.issue_ok(&mut agg, issued, 10);
        fx.issue_ok(&mut agg, other_device, 10);
        consume_ok(&mut agg, inflight, 1, 11);
        consume_ok(&mut agg, other_device, 2, 11);
        let generation = agg.generation();
        for served in [
            vec![(inflight.ticket_id, ByteCount::new(101))],
            vec![
                (inflight.ticket_id, ByteCount::new(1)),
                (inflight.ticket_id, ByteCount::new(2)),
            ],
            vec![(issued.ticket_id, ByteCount::new(1))],
            vec![(other_device.ticket_id, ByteCount::new(1))],
            vec![(TicketId::new(), ByteCount::new(1))],
        ] {
            assert_eq!(
                agg.mark_revocation(
                    TicketOperationId::new(),
                    RevocationScope::Device {
                        device_id: fx.device
                    },
                    fence(),
                    at(12),
                    &served,
                    at(12),
                )
                .map(|_| ()),
                Err(AccessTicketError::InvalidBinding)
            );
            assert_eq!(agg.generation(), generation);
            assert_eq!(agg.revocation_mark_count(), 0);
            assert_eq!(agg.post_revocation_reserved(), ByteCount::ZERO);
        }
    }

    #[test]
    fn mark_immediate_account_and_space_locked_cut_issued_inflight() {
        let fx = Fx::new();
        for scope in [
            RevocationScope::Account,
            RevocationScope::SpaceLocked {
                space_id: fx.space,
                cause: SpaceLockCause::SuspectedExposure,
            },
            RevocationScope::SpaceLocked {
                space_id: fx.space,
                cause: SpaceLockCause::AccountLock,
            },
            RevocationScope::SpaceLocked {
                space_id: fx.space,
                cause: SpaceLockCause::SecurityLock,
            },
        ] {
            let mut agg = fx.agg();
            let issued = fx.binding(TicketOperation::Read);
            let inflight = fx.binding(TicketOperation::Read);
            let mut other_space = fx.binding(TicketOperation::Read);
            other_space.space_id = SpaceId::new();
            fx.issue_ok(&mut agg, issued, 10);
            fx.issue_ok(&mut agg, inflight, 10);
            fx.issue_ok(&mut agg, other_space, 10);
            consume_ok(&mut agg, inflight, 1, 11);
            let outcome = agg
                .mark_revocation(
                    TicketOperationId::new(),
                    scope,
                    fence(),
                    at(12),
                    &[],
                    at(12),
                )
                .expect("mark");
            match outcome {
                AccessTicketOutcome::Applied { effects, .. } => {
                    assert!(effects.contains(&AccessTicketEffect::TicketRevoked {
                        ticket_id: issued.ticket_id
                    }));
                    assert!(effects.contains(&AccessTicketEffect::AbortTransfer {
                        ticket_id: inflight.ticket_id
                    }));
                }
                _ => panic!("phải Applied"),
            }
            assert_eq!(
                state_of(&agg, issued),
                TicketState::Revoked { revoked_at: at(12) }
            );
            assert_eq!(
                state_of(&agg, inflight),
                TicketState::Aborted {
                    cause: TicketAbortCause::RevokedImmediate,
                    finished_at: at(12)
                }
            );
            assert_eq!(agg.post_revocation_reserved(), ByteCount::ZERO);
            // Không ân hạn: tiêu thụ/hoàn tất sau đều lỗi.
            assert!(consume(&mut agg, issued, 2, 13).is_err());
            assert!(
                agg.finish(
                    TicketOperationId::new(),
                    inflight.ticket_id,
                    TicketFinishEnd::Completed,
                    at(13),
                )
                .is_err()
            );
            // Khóa space không đụng space khác; khóa tài khoản đụng mọi space.
            if matches!(scope, RevocationScope::SpaceLocked { .. }) {
                assert_eq!(state_of(&agg, other_space), TicketState::Issued);
            } else {
                assert_eq!(
                    state_of(&agg, other_space),
                    TicketState::Revoked { revoked_at: at(12) }
                );
            }
        }
    }

    #[test]
    fn typed_account_cut_binds_exact_source_cutoff_and_roundtrips() {
        let fx = Fx::new();
        let mut agg = fx.agg();
        let binding = fx.binding(TicketOperation::Read);
        fx.issue_ok(&mut agg, binding, 11);
        let source = AccountLockOperationId::new();
        let cut = AccountCutFence::Lock {
            source,
            generation: 2,
            epoch: 1,
            cutoff_sequence: 1,
        };
        let stale = AccountCutFence::Lock {
            source,
            generation: 2,
            epoch: 1,
            cutoff_sequence: 0,
        };
        assert_eq!(
            agg.mark_account_cut(stale, at(12), at(12)).map(|_| ()),
            Err(AccessTicketError::InvalidBinding)
        );
        assert_eq!(state_of(&agg, binding), TicketState::Issued);
        assert!(matches!(
            agg.mark_account_cut(cut, at(12), at(12)).expect("mark"),
            AccessTicketOutcome::Applied { .. }
        ));
        assert_eq!(
            state_of(&agg, binding),
            TicketState::Revoked { revoked_at: at(12) }
        );
        let generation = agg.generation();
        assert!(matches!(
            agg.mark_account_cut(cut, at(12), at(13)).expect("retry"),
            AccessTicketOutcome::AlreadyApplied { .. }
        ));
        assert_eq!(agg.generation(), generation);
        let mut record = agg.to_record();
        assert_eq!(record.marks[0].fence, RevocationFence::Account(cut));
        assert_eq!(record.marks[0].sequence, 2);
        assert_eq!(
            record.marks[0].operation_id,
            cut.operation_id().expect("source")
        );
        record.marks[0].fence = RevocationFence::Account(stale);
        assert_eq!(
            AccountAccessTickets::rehydrate(record, expected(&fx), at(13)).map(|_| ()),
            Err(AccessTicketError::InvalidRecord)
        );
        let mut restored = AccountAccessTickets::rehydrate(agg.to_record(), expected(&fx), at(13))
            .expect("typed mark round trips");
        assert!(matches!(
            restored
                .mark_account_cut(cut, at(12), at(14))
                .expect("retry"),
            AccessTicketOutcome::AlreadyApplied { .. }
        ));
    }

    #[test]
    fn historic_account_fingerprint_is_not_a_typed_cut() {
        let fx = Fx::new();
        let mut agg = fx.agg();
        let old = fence();
        agg.mark_revocation(
            TicketOperationId::new(),
            RevocationScope::Account,
            old,
            at(1),
            &[],
            at(1),
        )
        .expect("historic shape");
        assert_eq!(
            agg.to_record().marks[0].fence,
            RevocationFence::LegacyAccount(old)
        );
        assert!(AccountAccessTickets::rehydrate(agg.to_record(), expected(&fx), at(1)).is_ok());
    }

    #[test]
    fn issue_after_mark_each_axis() {
        let fx = Fx::new();
        let v2 = MembershipVersion::from_raw(2).expect("v");
        // Member: manifest/policy tiến một mình không mở;
        // membership hoặc epoch lớn hơn mở.
        for (mutate, allowed) in [
            (
                (|b: &mut TicketBinding| {
                    b.fence.manifest_version = ManifestVersion::from_raw(2).expect("v")
                }) as fn(&mut TicketBinding),
                false,
            ),
            (
                |b: &mut TicketBinding| b.fence.policy_version = PolicyVersion::new(2),
                false,
            ),
            (
                |b: &mut TicketBinding| {
                    b.fence.membership_version = MembershipVersion::from_raw(2).expect("v")
                },
                true,
            ),
            (
                |b: &mut TicketBinding| b.fence.epoch = Epoch::from_raw(2).expect("e"),
                true,
            ),
        ] {
            let mut agg = fx.agg();
            agg.mark_revocation(
                TicketOperationId::new(),
                RevocationScope::Member { space_id: fx.space },
                fence(),
                at(5),
                &[],
                at(5),
            )
            .expect("mark");
            let mut binding = fx.binding(TicketOperation::Read);
            mutate(&mut binding);
            let result = fx.issue(&mut agg, binding, 10);
            assert_eq!(result.is_ok(), allowed, "member axis");
        }
        // SpaceLocked: epoch hoặc state của đúng space lớn hơn
        // mở; manifest/membership/policy một mình không mở.
        // (Account không theo trục fence space: xem test
        // account_unlock_supersedes_account_lock_without_space_fence.)
        for scope in [RevocationScope::SpaceLocked {
            space_id: fx.space,
            cause: SpaceLockCause::SecurityLock,
        }] {
            for (mutate, allowed) in [
                (
                    (|b: &mut TicketBinding| {
                        b.fence.manifest_version = ManifestVersion::from_raw(2).expect("v")
                    }) as fn(&mut TicketBinding),
                    false,
                ),
                (
                    |b: &mut TicketBinding| {
                        b.fence.membership_version = MembershipVersion::from_raw(2).expect("v")
                    },
                    false,
                ),
                (
                    |b: &mut TicketBinding| b.fence.policy_version = PolicyVersion::new(2),
                    false,
                ),
                (
                    |b: &mut TicketBinding| {
                        b.fence.state_version = StateVersion::from_raw(2).expect("v")
                    },
                    true,
                ),
                (
                    |b: &mut TicketBinding| b.fence.epoch = Epoch::from_raw(2).expect("e"),
                    true,
                ),
            ] {
                let mut agg = fx.agg();
                agg.mark_revocation(TicketOperationId::new(), scope, fence(), at(5), &[], at(5))
                    .expect("mark");
                let mut binding = fx.binding(TicketOperation::Read);
                mutate(&mut binding);
                assert_eq!(fx.issue(&mut agg, binding, 10).is_ok(), allowed);
            }
        }
        // Device: cùng DeviceId chặn vĩnh viễn dù mọi trục tiến;
        // thiết bị khác được.
        let mut agg = fx.agg();
        agg.mark_revocation(
            TicketOperationId::new(),
            RevocationScope::Device {
                device_id: fx.device,
            },
            fence(),
            at(5),
            &[],
            at(5),
        )
        .expect("mark");
        let mut binding = fx.binding(TicketOperation::Read);
        binding.fence.membership_version = v2;
        binding.fence.epoch = Epoch::from_raw(2).expect("e");
        binding.fence.state_version = StateVersion::from_raw(2).expect("v");
        assert_eq!(
            fx.issue(&mut agg, binding, 10).map(|_| ()),
            Err(AccessTicketError::RevocationBlocked)
        );
        binding.device_id = DeviceId::new();
        fx.issue_ok(&mut agg, binding, 10);
    }

    #[test]
    fn account_unlock_supersedes_account_lock_without_space_fence() {
        let fx = Fx::new();
        // Unlock mang served là lỗi không mutate.
        let mut agg = fx.agg();
        let inflight = fx.binding(TicketOperation::Read);
        fx.issue_ok(&mut agg, inflight, 10);
        consume_ok(&mut agg, inflight, 1, 11);
        let generation = agg.generation();
        assert_eq!(
            agg.mark_revocation(
                TicketOperationId::new(),
                RevocationScope::AccountUnlock,
                fence(),
                at(12),
                &[(inflight.ticket_id, ByteCount::new(1))],
                at(12),
            )
            .map(|_| ()),
            Err(AccessTicketError::InvalidBinding)
        );
        assert_eq!(agg.generation(), generation);
        assert_eq!(agg.revocation_mark_count(), 0);
        assert!(matches!(
            state_of(&agg, inflight),
            TicketState::InFlight { .. }
        ));

        // Khóa tài khoản cắt ngay; bump epoch/state của space
        // một mình không mở (fence space không phải trục tài
        // khoản), dấu AccountUnlock mới supersede khóa.
        let mut agg = fx.agg();
        let issued = fx.binding(TicketOperation::Read);
        let inflight = fx.binding(TicketOperation::Read);
        fx.issue_ok(&mut agg, issued, 10);
        fx.issue_ok(&mut agg, inflight, 10);
        consume_ok(&mut agg, inflight, 1, 11);
        agg.mark_revocation(
            TicketOperationId::new(),
            RevocationScope::Account,
            fence(),
            at(12),
            &[],
            at(12),
        )
        .expect("account lock");
        assert_eq!(
            state_of(&agg, issued),
            TicketState::Revoked { revoked_at: at(12) }
        );
        let mut bumped = fx.binding(TicketOperation::Read);
        bumped.fence.epoch = Epoch::from_raw(2).expect("e");
        bumped.fence.state_version = StateVersion::from_raw(2).expect("v");
        assert_eq!(
            fx.issue(&mut agg, bumped, 13).map(|_| ()),
            Err(AccessTicketError::RevocationBlocked)
        );
        let unlock_op = TicketOperationId::new();
        let outcome = agg
            .mark_revocation(
                unlock_op,
                RevocationScope::AccountUnlock,
                fence(),
                at(14),
                &[],
                at(14),
            )
            .expect("account unlock");
        assert!(matches!(
            outcome,
            AccessTicketOutcome::Applied { effects, .. } if effects.is_empty()
        ));
        // Thử lại exact unlock không mutate; khác fingerprint xung đột.
        let generation = agg.generation();
        assert!(matches!(
            agg.mark_revocation(
                unlock_op,
                RevocationScope::AccountUnlock,
                fence(),
                at(14),
                &[],
                at(15),
            )
            .expect("unlock retry"),
            AccessTicketOutcome::AlreadyApplied { summary: None }
        ));
        let mut other_fence = fence();
        other_fence.state_version = StateVersion::from_raw(2).expect("v");
        assert_eq!(
            agg.mark_revocation(
                unlock_op,
                RevocationScope::AccountUnlock,
                other_fence,
                at(14),
                &[],
                at(15),
            )
            .map(|_| ()),
            Err(AccessTicketError::OperationConflict)
        );
        assert_eq!(agg.generation(), generation);
        // Cấp lại cùng fence space được; vé đã cắt không hồi sinh.
        let reopened = fx.binding(TicketOperation::Read);
        fx.issue_ok(&mut agg, reopened, 15);
        assert_eq!(
            state_of(&agg, issued),
            TicketState::Revoked { revoked_at: at(12) }
        );
        assert!(consume(&mut agg, issued, 9, 15).is_err());
        // Khóa lại sau unlock chặn tiếp; unlock thứ hai mở tiếp.
        agg.mark_revocation(
            TicketOperationId::new(),
            RevocationScope::Account,
            fence(),
            at(16),
            &[],
            at(16),
        )
        .expect("account relock");
        assert_eq!(
            state_of(&agg, reopened),
            TicketState::Revoked { revoked_at: at(16) }
        );
        assert_eq!(
            fx.issue(&mut agg, fx.binding(TicketOperation::Read), 17)
                .map(|_| ()),
            Err(AccessTicketError::RevocationBlocked)
        );
        agg.mark_revocation(
            TicketOperationId::new(),
            RevocationScope::AccountUnlock,
            fence(),
            at(18),
            &[],
            at(18),
        )
        .expect("account unlock again");
        let after = fx.binding(TicketOperation::Read);
        fx.issue_ok(&mut agg, after, 19);
        // Dựng lại lịch sử khóa/mở/khóa/mở và cấp tiếp được.
        let mut agg = AccountAccessTickets::rehydrate(agg.to_record(), expected(&fx), at(20))
            .expect("rehydrate account lock/unlock history");
        fx.issue_ok(&mut agg, fx.binding(TicketOperation::Read), 21);
        // Corrupt: charge/served trên dấu unlock đều hỏng.
        for corrupt in [
            (|r: &mut AccountAccessTicketsRecord| {
                r.marks[1].charges.push(PostRevocationChargeRecord {
                    ticket_id: TicketId::new(),
                    device_id: DeviceId::new(),
                    space_id: SpaceId::new(),
                    membership_version: MembershipVersion::INITIAL,
                    epoch: Epoch::INITIAL,
                    bytes: ByteCount::new(1),
                });
            }) as fn(&mut AccountAccessTicketsRecord),
            |r: &mut AccountAccessTicketsRecord| {
                let ticket_id = r.entries[0].binding.ticket_id;
                r.marks[1].served = vec![(ticket_id, ByteCount::new(1))];
            },
            // Vé lạ/đã purge trên dấu unlock cũng hỏng: served
            // phải rỗng, không lọt nhánh vé vắng mặt.
            |r: &mut AccountAccessTicketsRecord| {
                r.marks[1].served = vec![(TicketId::new(), ByteCount::new(1))];
            },
        ] {
            let mut record = agg.to_record();
            corrupt(&mut record);
            assert_eq!(
                AccountAccessTickets::rehydrate(record, expected(&fx), at(21)).map(|_| ()),
                Err(AccessTicketError::InvalidRecord)
            );
        }
        // Corrupt: vé cấp giữa khóa tài khoản và unlock
        // supersede nó (đảo sequence cấp/unlock, cùng giây ghi
        // dấu unlock) bị từ chối dù unlock tồn tại trong bản ghi.
        let mut agg = fx.agg();
        agg.mark_revocation(
            TicketOperationId::new(),
            RevocationScope::Account,
            fence(),
            at(5),
            &[],
            at(5),
        )
        .expect("lock");
        agg.mark_revocation(
            TicketOperationId::new(),
            RevocationScope::AccountUnlock,
            fence(),
            at(6),
            &[],
            at(6),
        )
        .expect("unlock");
        fx.issue_ok(&mut agg, fx.binding(TicketOperation::Read), 7);
        let mut record = agg.to_record();
        record.entries[0].sequence = 2;
        record.entries[0].issued_at = at(6);
        record.entries[0].expires_at = at(96);
        record.marks[1].sequence = 3;
        assert_eq!(
            AccountAccessTickets::rehydrate(record, expected(&fx), at(7)).map(|_| ()),
            Err(AccessTicketError::InvalidRecord)
        );
    }

    #[test]
    fn rehydrate_rejects_backdated_sequenced_mutations() {
        let fx = Fx::new();
        // Unlock ghi lùi trước dấu khóa, không vé nào nằm giữa
        // để đối chiếu: recorded_at giảm theo sequence dấu là
        // bất khả.
        let mut agg = fx.agg();
        agg.mark_revocation(
            TicketOperationId::new(),
            RevocationScope::Account,
            fence(),
            at(10),
            &[],
            at(10),
        )
        .expect("lock");
        agg.mark_revocation(
            TicketOperationId::new(),
            RevocationScope::AccountUnlock,
            fence(),
            at(12),
            &[],
            at(12),
        )
        .expect("unlock");
        AccountAccessTickets::rehydrate(agg.to_record(), expected(&fx), at(12))
            .expect("rehydrate lock unlock");
        let mut record = agg.to_record();
        record.marks[1].committed_at = at(9);
        record.marks[1].recorded_at = at(9);
        assert_eq!(
            AccountAccessTickets::rehydrate(record, expected(&fx), at(12)).map(|_| ()),
            Err(AccessTicketError::InvalidRecord)
        );
        // Mọi mutation có sequence, không chỉ dấu: cấp vé thứ
        // hai ghi lùi trước vé đầu cũng bất khả.
        let mut agg = fx.agg();
        fx.issue_ok(&mut agg, fx.binding(TicketOperation::Read), 10);
        fx.issue_ok(&mut agg, fx.binding(TicketOperation::Read), 11);
        let mut record = agg.to_record();
        record.entries[1].issued_at = at(9);
        record.entries[1].expires_at = at(99);
        assert_eq!(
            AccountAccessTickets::rehydrate(record, expected(&fx), at(11)).map(|_| ()),
            Err(AccessTicketError::InvalidRecord)
        );
    }

    #[test]
    fn rehydrate_same_second_sequence_orders_consume_finish_vs_mark() {
        let fx = Fx::new();
        // Write/Delete tiêu thụ trước dấu ân hạn trong cùng
        // giây hợp lệ; đảo sequence tiêu thụ/dấu thành tiêu
        // thụ sau dấu (cùng mốc giây) là bất khả — Delete
        // charge 0 cũng không lọt.
        for operation in [TicketOperation::Write, TicketOperation::Delete] {
            let mut agg = fx.agg();
            let binding = fx.binding(operation);
            fx.issue_ok(&mut agg, binding, 10);
            consume_ok(&mut agg, binding, 1, 11);
            agg.mark_revocation(
                TicketOperationId::new(),
                RevocationScope::Member { space_id: fx.space },
                fence(),
                at(11),
                &[],
                at(11),
            )
            .expect("mark same second");
            agg.finish(
                TicketOperationId::new(),
                binding.ticket_id,
                TicketFinishEnd::Completed,
                at(12),
            )
            .expect("finish");
            AccountAccessTickets::rehydrate(agg.to_record(), expected(&fx), at(12))
                .expect("rehydrate consume before mark same second");
            let mut record = agg.to_record();
            let consume_sequence = record.entries[0]
                .consume
                .as_ref()
                .expect("consume")
                .sequence;
            let mark_sequence = record.marks[0].sequence;
            if let Some(consume) = &mut record.entries[0].consume {
                consume.sequence = mark_sequence;
            }
            record.marks[0].sequence = consume_sequence;
            assert_eq!(
                AccountAccessTickets::rehydrate(record, expected(&fx), at(12)).map(|_| ()),
                Err(AccessTicketError::InvalidRecord),
                "{operation:?} consumed after grace mark same second"
            );
        }
        // Read in-flight tại dấu trừ served; đảo sequence thành
        // tiêu thụ sau dấu thì charge phải toàn khoảng.
        let mut agg = fx.agg();
        let binding = fx.binding(TicketOperation::Read);
        fx.issue_ok(&mut agg, binding, 10);
        consume_ok(&mut agg, binding, 1, 11);
        agg.mark_revocation(
            TicketOperationId::new(),
            RevocationScope::Member { space_id: fx.space },
            fence(),
            at(11),
            &[(binding.ticket_id, ByteCount::new(30))],
            at(11),
        )
        .expect("mark");
        agg.finish(
            TicketOperationId::new(),
            binding.ticket_id,
            TicketFinishEnd::Completed,
            at(12),
        )
        .expect("finish");
        assert_eq!(agg.post_revocation_reserved(), ByteCount::new(70));
        AccountAccessTickets::rehydrate(agg.to_record(), expected(&fx), at(12))
            .expect("rehydrate read inflight at mark same second");
        let mut record = agg.to_record();
        let consume_sequence = record.entries[0]
            .consume
            .as_ref()
            .expect("consume")
            .sequence;
        let mark_sequence = record.marks[0].sequence;
        if let Some(consume) = &mut record.entries[0].consume {
            consume.sequence = mark_sequence;
        }
        record.marks[0].sequence = consume_sequence;
        assert_eq!(
            AccountAccessTickets::rehydrate(record, expected(&fx), at(12)).map(|_| ()),
            Err(AccessTicketError::InvalidRecord)
        );
        // Hoàn tất trước dấu cùng giây không bị tính; đảo
        // sequence hoàn tất/dấu thành in-flight tại dấu mà
        // thiếu charge là hỏng. Sequence tiêu thụ/hoàn tất
        // trùng/lùi cũng hỏng.
        let mut agg = fx.agg();
        let binding = fx.binding(TicketOperation::Read);
        fx.issue_ok(&mut agg, binding, 10);
        consume_ok(&mut agg, binding, 1, 10);
        agg.finish(
            TicketOperationId::new(),
            binding.ticket_id,
            TicketFinishEnd::Completed,
            at(11),
        )
        .expect("finish");
        agg.mark_revocation(
            TicketOperationId::new(),
            RevocationScope::Member { space_id: fx.space },
            fence(),
            at(11),
            &[],
            at(11),
        )
        .expect("mark after finish same second");
        assert_eq!(agg.post_revocation_reserved(), ByteCount::ZERO);
        AccountAccessTickets::rehydrate(agg.to_record(), expected(&fx), at(11))
            .expect("rehydrate finish before mark same second");
        let mut record = agg.to_record();
        let finish_sequence = record.entries[0].finish.expect("finish").sequence;
        let mark_sequence = record.marks[0].sequence;
        if let Some(finish) = &mut record.entries[0].finish {
            finish.sequence = mark_sequence;
        }
        record.marks[0].sequence = finish_sequence;
        assert_eq!(
            AccountAccessTickets::rehydrate(record, expected(&fx), at(11)).map(|_| ()),
            Err(AccessTicketError::InvalidRecord)
        );
        for corrupt in [
            (|r: &mut AccountAccessTicketsRecord| {
                let entry_sequence = r.entries[0].sequence;
                if let Some(consume) = &mut r.entries[0].consume {
                    consume.sequence = entry_sequence;
                }
            }) as fn(&mut AccountAccessTicketsRecord),
            |r: &mut AccountAccessTicketsRecord| {
                let consume_sequence = r.entries[0].consume.as_ref().expect("consume").sequence;
                if let Some(finish) = &mut r.entries[0].finish {
                    finish.sequence = consume_sequence;
                }
            },
            |r: &mut AccountAccessTicketsRecord| {
                let next_sequence = r.next_sequence;
                if let Some(consume) = &mut r.entries[0].consume {
                    consume.sequence = next_sequence;
                }
            },
        ] {
            let mut record = agg.to_record();
            corrupt(&mut record);
            assert_eq!(
                AccountAccessTickets::rehydrate(record, expected(&fx), at(11)).map(|_| ()),
                Err(AccessTicketError::InvalidRecord)
            );
        }
    }

    fn small_policy(post_device: u64, post_account: u64) -> AccessTicketPolicy {
        AccessTicketPolicy {
            ttl_secs: 90,
            max_range_bytes: 100,
            max_outstanding_per_device_space: 4,
            max_outstanding_per_account: 20,
            max_issued_per_minute: 60,
            post_revocation_max_bytes_per_device_space: post_device,
            post_revocation_max_bytes_per_account: post_account,
        }
    }

    #[test]
    fn h1_consume_exact_cap_and_exceed_keeps_issued() {
        let fx = Fx::new();
        // Trần khóa 200: hai vé 100 đúng trần, vé ba vượt.
        let mut agg = fx.agg_with(small_policy(200, 2000));
        let mut bindings = Vec::new();
        for _ in 0..3 {
            let binding = fx.binding(TicketOperation::Read);
            fx.issue_ok(&mut agg, binding, 10);
            bindings.push(binding);
        }
        agg.mark_revocation(
            TicketOperationId::new(),
            RevocationScope::Member { space_id: fx.space },
            fence(),
            at(11),
            &[],
            at(11),
        )
        .expect("mark");
        consume_ok(&mut agg, bindings[0], 1, 12);
        consume_ok(&mut agg, bindings[1], 2, 12);
        assert_eq!(agg.post_revocation_reserved(), ByteCount::new(200));
        assert_eq!(
            consume(&mut agg, bindings[2], 3, 12).map(|_| ()),
            Err(AccessTicketError::PostRevocationLimit)
        );
        assert_eq!(state_of(&agg, bindings[2]), TicketState::Issued);
        assert_eq!(agg.post_revocation_reserved(), ByteCount::new(200));
        // Trần tổng dấu 200 qua nhiều khóa thiết bị.
        let mut agg = fx.agg_with(small_policy(400, 200));
        let mut bindings = Vec::new();
        for _ in 0..3 {
            let mut binding = fx.binding(TicketOperation::Read);
            binding.device_id = DeviceId::new();
            fx.issue_ok(&mut agg, binding, 10);
            bindings.push(binding);
        }
        agg.mark_revocation(
            TicketOperationId::new(),
            RevocationScope::Member { space_id: fx.space },
            fence(),
            at(11),
            &[],
            at(11),
        )
        .expect("mark");
        consume_ok(&mut agg, bindings[0], 1, 12);
        consume_ok(&mut agg, bindings[1], 2, 12);
        assert_eq!(
            consume(&mut agg, bindings[2], 3, 12).map(|_| ()),
            Err(AccessTicketError::PostRevocationLimit)
        );
        assert_eq!(state_of(&agg, bindings[2]), TicketState::Issued);
    }

    #[test]
    fn h1_mark_inflight_exceed_aborts_fail_closed() {
        let fx = Fx::new();
        let mut agg = fx.agg_with(small_policy(150, 2000));
        let first = fx.binding(TicketOperation::Read);
        let second = fx.binding(TicketOperation::Read);
        fx.issue_ok(&mut agg, first, 10);
        fx.issue_ok(&mut agg, second, 10);
        consume_ok(&mut agg, first, 1, 11);
        consume_ok(&mut agg, second, 2, 11);
        let outcome = agg
            .mark_revocation(
                TicketOperationId::new(),
                RevocationScope::Device {
                    device_id: fx.device,
                },
                fence(),
                at(12),
                &[],
                at(12),
            )
            .expect("mark");
        match outcome {
            AccessTicketOutcome::Applied { effects, .. } => {
                assert!(effects.iter().any(|effect| matches!(
                    effect,
                    AccessTicketEffect::PostRevocationBytesReserved { .. }
                )));
                assert!(effects.contains(&AccessTicketEffect::AbortTransfer {
                    ticket_id: second.ticket_id
                }));
            }
            _ => panic!("phải Applied"),
        }
        assert!(matches!(
            state_of(&agg, first),
            TicketState::InFlight { .. }
        ));
        assert_eq!(
            state_of(&agg, second),
            TicketState::Aborted {
                cause: TicketAbortCause::RevokedImmediate,
                finished_at: at(12)
            }
        );
        assert_eq!(agg.post_revocation_reserved(), ByteCount::new(100));
        // Abort vượt trần H1 dưới dấu ân hạn dựng lại được
        // (không brick): prefix 100 + kỳ vọng 100 vượt trần khóa
        // 150 thật tại điểm xử lý vé thứ hai; vé còn in-flight
        // hoàn tất tiếp được.
        let mut agg = AccountAccessTickets::rehydrate(
            agg.to_record(),
            ExpectedAccessTicketsBinding {
                account_id: fx.account,
                policy: small_policy(150, 2000),
            },
            at(12),
        )
        .expect("rehydrate grace H1 exceed abort");
        assert_eq!(
            state_of(&agg, second),
            TicketState::Aborted {
                cause: TicketAbortCause::RevokedImmediate,
                finished_at: at(12)
            }
        );
        agg.finish(
            TicketOperationId::new(),
            first.ticket_id,
            TicketFinishEnd::Completed,
            at(13),
        )
        .expect("finish after rehydrate");
        // Abort vượt trần có served cũng dựng lại được.
        let mut served_agg = fx.agg_with(small_policy(5, 2000));
        let binding = fx.binding(TicketOperation::Read);
        fx.issue_ok(&mut served_agg, binding, 10);
        consume_ok(&mut served_agg, binding, 1, 11);
        served_agg
            .mark_revocation(
                TicketOperationId::new(),
                RevocationScope::Member { space_id: fx.space },
                fence(),
                at(12),
                &[(binding.ticket_id, ByteCount::new(90))],
                at(12),
            )
            .expect("mark served exceed");
        assert_eq!(
            state_of(&served_agg, binding),
            TicketState::Aborted {
                cause: TicketAbortCause::RevokedImmediate,
                finished_at: at(12)
            }
        );
        AccountAccessTickets::rehydrate(
            served_agg.to_record(),
            ExpectedAccessTicketsBinding {
                account_id: fx.account,
                policy: small_policy(5, 2000),
            },
            at(12),
        )
        .expect("rehydrate served H1 exceed abort");
        // Corrupt: dấu ân hạn mang charge cho vé đã abort vượt
        // trần là bất khả. Nới trần trong bản ghi/kỳ vọng để
        // tổng charge không vượt trần — chỉ biện minh trạng
        // thái mới từ chối được bản ghi này.
        let mut record = agg.to_record();
        record.policy = small_policy(400, 2000);
        record.marks[0].charges.push(PostRevocationChargeRecord {
            ticket_id: second.ticket_id,
            device_id: fx.device,
            space_id: fx.space,
            membership_version: MembershipVersion::INITIAL,
            epoch: Epoch::INITIAL,
            bytes: ByteCount::new(100),
        });
        assert_eq!(
            AccountAccessTickets::rehydrate(
                record,
                ExpectedAccessTicketsBinding {
                    account_id: fx.account,
                    policy: small_policy(400, 2000),
                },
                at(13),
            )
            .map(|_| ()),
            Err(AccessTicketError::InvalidRecord)
        );
    }

    #[test]
    fn rehydrate_rejects_grace_abort_without_h1_exceed() {
        let fx = Fx::new();
        // Counterexample: kỳ vọng 100 còn trong cả hai trần thì
        // dấu ân hạn thật đặt chỗ, không abort — xóa charge +
        // ghi abort RevokedImmediate tại giờ dấu là bất khả.
        let mut agg = fx.agg_with(small_policy(400, 2000));
        let binding = fx.binding(TicketOperation::Read);
        fx.issue_ok(&mut agg, binding, 10);
        consume_ok(&mut agg, binding, 1, 11);
        agg.mark_revocation(
            TicketOperationId::new(),
            RevocationScope::Member { space_id: fx.space },
            fence(),
            at(12),
            &[],
            at(12),
        )
        .expect("mark");
        let mut record = agg.to_record();
        record.marks[0].charges.clear();
        record.entries[0].state = TicketState::Aborted {
            cause: TicketAbortCause::RevokedImmediate,
            finished_at: at(12),
        };
        assert_eq!(
            AccountAccessTickets::rehydrate(
                record,
                ExpectedAccessTicketsBinding {
                    account_id: fx.account,
                    policy: small_policy(400, 2000),
                },
                at(12),
            )
            .map(|_| ()),
            Err(AccessTicketError::InvalidRecord)
        );
        // Prefix/order: trần khóa 150, hai vé 100 — dấu thật đặt
        // chỗ vé đầu, abort vé sau. Đảo charge/trạng thái (vé
        // đầu abort, vé sau mang charge) vẫn có tổng dấu 100 +
        // kỳ vọng 100 vượt trần, nhưng prefix trước vé đầu là 0
        // (charge vé sau phát sinh sau điểm xử lý) nên bất khả.
        let mut agg = fx.agg_with(small_policy(150, 2000));
        let first = fx.binding(TicketOperation::Read);
        let second = fx.binding(TicketOperation::Read);
        fx.issue_ok(&mut agg, first, 10);
        fx.issue_ok(&mut agg, second, 10);
        consume_ok(&mut agg, first, 1, 11);
        consume_ok(&mut agg, second, 2, 11);
        agg.mark_revocation(
            TicketOperationId::new(),
            RevocationScope::Device {
                device_id: fx.device,
            },
            fence(),
            at(12),
            &[],
            at(12),
        )
        .expect("mark");
        let mut record = agg.to_record();
        record.marks[0].charges[0].ticket_id = second.ticket_id;
        record.entries[0].state = TicketState::Aborted {
            cause: TicketAbortCause::RevokedImmediate,
            finished_at: at(12),
        };
        record.entries[1].state = TicketState::InFlight {
            consumed_at: at(11),
        };
        assert_eq!(
            AccountAccessTickets::rehydrate(
                record,
                ExpectedAccessTicketsBinding {
                    account_id: fx.account,
                    policy: small_policy(150, 2000),
                },
                at(12),
            )
            .map(|_| ()),
            Err(AccessTicketError::InvalidRecord)
        );
        // Kỳ vọng 0 không abort được: Delete in-flight và Read
        // served đầy đều được đặt chỗ 0 dưới dấu ân hạn; xóa
        // charge 0 + ghi abort là bất khả.
        for (operation, served_bytes) in [
            (TicketOperation::Delete, 0_u64),
            (TicketOperation::Read, 100),
        ] {
            let mut agg = fx.agg();
            let binding = fx.binding(operation);
            fx.issue_ok(&mut agg, binding, 10);
            consume_ok(&mut agg, binding, 1, 11);
            agg.mark_revocation(
                TicketOperationId::new(),
                RevocationScope::Member { space_id: fx.space },
                fence(),
                at(12),
                &[(binding.ticket_id, ByteCount::new(served_bytes))],
                at(12),
            )
            .expect("mark expected zero");
            assert!(matches!(
                state_of(&agg, binding),
                TicketState::InFlight { .. }
            ));
            let mut record = agg.to_record();
            record.marks[0].charges.clear();
            record.entries[0].state = TicketState::Aborted {
                cause: TicketAbortCause::RevokedImmediate,
                finished_at: at(12),
            };
            assert_eq!(
                AccountAccessTickets::rehydrate(record, expected(&fx), at(12)).map(|_| ()),
                Err(AccessTicketError::InvalidRecord)
            );
        }
        // Vượt trần tài khoản một mình (khóa còn chỗ) là abort
        // thật, dựng lại được.
        let mut agg = fx.agg_with(small_policy(400, 50));
        let binding = fx.binding(TicketOperation::Read);
        fx.issue_ok(&mut agg, binding, 10);
        consume_ok(&mut agg, binding, 1, 11);
        agg.mark_revocation(
            TicketOperationId::new(),
            RevocationScope::Member { space_id: fx.space },
            fence(),
            at(12),
            &[],
            at(12),
        )
        .expect("mark account cap exceed");
        assert_eq!(
            state_of(&agg, binding),
            TicketState::Aborted {
                cause: TicketAbortCause::RevokedImmediate,
                finished_at: at(12)
            }
        );
        AccountAccessTickets::rehydrate(
            agg.to_record(),
            ExpectedAccessTicketsBinding {
                account_id: fx.account,
                policy: small_policy(400, 50),
            },
            at(12),
        )
        .expect("rehydrate account cap exceed abort");
        // Abort đã xảy ra dưới dấu khớp trước trong cùng giây
        // (cắt ngay, rồi dấu ân hạn) không bị tính lại: dấu ân
        // hạn thấy vé terminal, không charge là đúng dù kỳ vọng
        // còn trong trần của nó.
        let mut agg = fx.agg();
        let binding = fx.binding(TicketOperation::Read);
        fx.issue_ok(&mut agg, binding, 10);
        consume_ok(&mut agg, binding, 1, 11);
        agg.mark_revocation(
            TicketOperationId::new(),
            RevocationScope::Account,
            fence(),
            at(12),
            &[],
            at(12),
        )
        .expect("account lock");
        agg.mark_revocation(
            TicketOperationId::new(),
            RevocationScope::Member { space_id: fx.space },
            fence(),
            at(12),
            &[],
            at(12),
        )
        .expect("grace mark after immediate abort same second");
        AccountAccessTickets::rehydrate(agg.to_record(), expected(&fx), at(12))
            .expect("rehydrate immediate abort then grace mark same second");
        // Ân hạn vượt trần abort rồi dấu ân hạn thứ hai cùng
        // giây cũng vậy.
        let mut agg = fx.agg_with(small_policy(5, 2000));
        let binding = fx.binding(TicketOperation::Read);
        fx.issue_ok(&mut agg, binding, 10);
        consume_ok(&mut agg, binding, 1, 11);
        agg.mark_revocation(
            TicketOperationId::new(),
            RevocationScope::Member { space_id: fx.space },
            fence(),
            at(12),
            &[(binding.ticket_id, ByteCount::new(90))],
            at(12),
        )
        .expect("grace exceed abort");
        agg.mark_revocation(
            TicketOperationId::new(),
            RevocationScope::Device {
                device_id: fx.device,
            },
            fence(),
            at(12),
            &[],
            at(12),
        )
        .expect("second grace mark same second");
        AccountAccessTickets::rehydrate(
            agg.to_record(),
            ExpectedAccessTicketsBinding {
                account_id: fx.account,
                policy: small_policy(5, 2000),
            },
            at(12),
        )
        .expect("rehydrate grace exceed abort then grace mark same second");
    }

    #[test]
    fn idempotency_exact_retry_conflict_cross_kind_and_retention() {
        let fx = Fx::new();
        let mut agg = fx.agg();
        let binding = fx.binding(TicketOperation::Read);
        let issue_op = TicketOperationId::new();
        fx.issue_op(&mut agg, issue_op, binding, 10).expect("issue");
        let generation = agg.generation();
        // Thử lại exact cấp: AlreadyApplied, không mutate.
        let retry = fx.issue_op(&mut agg, issue_op, binding, 11).expect("retry");
        assert!(matches!(retry, AccessTicketOutcome::AlreadyApplied { .. }));
        assert_eq!(agg.generation(), generation);
        // Cùng thao tác khác binding / cùng vé khác thao tác: xung đột.
        let other = fx.binding(TicketOperation::Read);
        assert_eq!(
            fx.issue_op(&mut agg, issue_op, other, 11).map(|_| ()),
            Err(AccessTicketError::OperationConflict)
        );
        assert_eq!(
            fx.issue(&mut agg, binding, 11).map(|_| ()),
            Err(AccessTicketError::OperationConflict)
        );
        // Dấu ân hạn để kiểm đặt chỗ không tính đôi khi thử lại tiêu thụ.
        let mark_op = TicketOperationId::new();
        agg.mark_revocation(
            mark_op,
            RevocationScope::Member { space_id: fx.space },
            fence(),
            at(12),
            &[],
            at(12),
        )
        .expect("mark");
        let consume_op = TicketOperationId::new();
        agg.consume(
            consume_op,
            presentation(binding),
            pop(binding, 1, 13),
            None,
            at(13),
        )
        .expect("consume");
        assert_eq!(agg.post_revocation_reserved(), ByteCount::new(100));
        let generation = agg.generation();
        let retry = agg
            .consume(
                consume_op,
                presentation(binding),
                pop(binding, 1, 13),
                None,
                at(14),
            )
            .expect("consume retry");
        assert!(matches!(retry, AccessTicketOutcome::AlreadyApplied { .. }));
        assert_eq!(agg.generation(), generation);
        assert_eq!(agg.post_revocation_reserved(), ByteCount::new(100));
        // Cùng thao tác tiêu thụ khác fingerprint: xung đột.
        assert_eq!(
            agg.consume(
                consume_op,
                presentation(binding),
                pop(binding, 2, 13),
                None,
                at(14),
            )
            .map(|_| ()),
            Err(AccessTicketError::OperationConflict)
        );
        // Tiêu thụ đồng thời thao tác khác: đã tiêu thụ, không hiệu ứng byte.
        assert_eq!(
            consume(&mut agg, binding, 3, 14).map(|_| ()),
            Err(AccessTicketError::AlreadyConsumed)
        );
        assert_eq!(agg.post_revocation_reserved(), ByteCount::new(100));
        // Thao tác cấp dùng lại cho tiêu thụ/hoàn tất/dấu: xung đột chéo loại.
        let second = fx.binding(TicketOperation::Read);
        let mut second = second;
        second.fence.membership_version = MembershipVersion::from_raw(2).expect("v");
        fx.issue_ok(&mut agg, second, 14);
        assert_eq!(
            agg.consume(
                issue_op,
                presentation(second),
                pop(second, 4, 14),
                None,
                at(14),
            )
            .map(|_| ()),
            Err(AccessTicketError::OperationConflict)
        );
        // Hoàn tất exact/xung đột.
        let finish_op = TicketOperationId::new();
        agg.finish(
            finish_op,
            binding.ticket_id,
            TicketFinishEnd::Completed,
            at(15),
        )
        .expect("finish");
        let retry = agg
            .finish(
                finish_op,
                binding.ticket_id,
                TicketFinishEnd::Completed,
                at(16),
            )
            .expect("finish retry");
        assert!(matches!(retry, AccessTicketOutcome::AlreadyApplied { .. }));
        assert_eq!(
            agg.finish(
                finish_op,
                binding.ticket_id,
                TicketFinishEnd::AbortedClient,
                at(16),
            )
            .map(|_| ()),
            Err(AccessTicketError::OperationConflict)
        );
        assert!(
            agg.finish(
                TicketOperationId::new(),
                binding.ticket_id,
                TicketFinishEnd::Completed,
                at(16),
            )
            .is_err()
        );
        // Dấu exact (served đảo thứ tự vẫn cùng fingerprint đã sắp xếp).
        let retry = agg
            .mark_revocation(
                mark_op,
                RevocationScope::Member { space_id: fx.space },
                fence(),
                at(12),
                &[],
                at(16),
            )
            .expect("mark retry");
        assert!(matches!(
            retry,
            AccessTicketOutcome::AlreadyApplied { summary: None }
        ));
        assert_eq!(
            agg.mark_revocation(
                mark_op,
                RevocationScope::Account,
                fence(),
                at(12),
                &[],
                at(16),
            )
            .map(|_| ()),
            Err(AccessTicketError::OperationConflict)
        );
        // A-B-A còn giữ: vé terminal chưa purge vẫn chặn cấp lại cùng vé.
        assert_eq!(
            fx.issue(&mut agg, binding, 16).map(|_| ()),
            Err(AccessTicketError::OperationConflict)
        );
    }

    #[test]
    fn purge_terminal_retention_challenge_rate_and_reserved_kept() {
        let fx = Fx::new();
        // TTL ngắn: purge phải giữ tới issued + 60 cho tần suất/challenge.
        let mut policy = small_policy(400, 2000);
        policy.ttl_secs = 10;
        let mut agg = fx.agg_with(policy);
        let binding = fx.binding(TicketOperation::Read);
        fx.issue_ok(&mut agg, binding, 100);
        agg.mark_revocation(
            TicketOperationId::new(),
            RevocationScope::Member { space_id: fx.space },
            fence(),
            at(101),
            &[],
            at(101),
        )
        .expect("mark");
        consume_ok(&mut agg, binding, 7, 102);
        agg.finish(
            TicketOperationId::new(),
            binding.ticket_id,
            TicketFinishEnd::Completed,
            at(103),
        )
        .expect("finish");
        assert_eq!(
            agg.purge_terminal(at(110)).expect("purge"),
            AccessTicketOutcome::NoChange
        );
        assert_eq!(agg.tracked_ticket_count(), 1);
        // Challenge còn giữ trước purge: vé mới thiết bị khác? Cùng
        // thiết bị bị dấu chặn cấp; dùng membership mới.
        let mut second = fx.binding(TicketOperation::Read);
        second.fence.membership_version = MembershipVersion::from_raw(2).expect("v");
        fx.issue_ok(&mut agg, second, 110);
        assert_eq!(
            consume(&mut agg, second, 7, 111).map(|_| ()),
            Err(AccessTicketError::ChallengeReplay)
        );
        agg.observe_time(at(120)).expect("observe");
        assert_eq!(
            agg.purge_terminal(at(159)).expect("purge"),
            AccessTicketOutcome::NoChange
        );
        let generation = agg.generation();
        assert!(matches!(
            agg.purge_terminal(at(160)).expect("purge"),
            AccessTicketOutcome::Applied { .. }
        ));
        assert_eq!(agg.generation(), generation + 1);
        assert_eq!(agg.post_revocation_reserved(), ByteCount::new(100));
        assert_eq!(agg.revocation_mark_count(), 1);
        assert!(agg.ticket_summary(binding.ticket_id).is_none());
    }

    #[test]
    fn clock_rollback_and_mark_committed_rules() {
        let fx = Fx::new();
        let mut agg = fx.agg();
        let binding = fx.binding(TicketOperation::Read);
        fx.issue_ok(&mut agg, binding, 100);
        let generation = agg.generation();
        assert_eq!(
            consume(&mut agg, binding, 1, 99).map(|_| ()),
            Err(AccessTicketError::ClockRollback)
        );
        assert_eq!(
            fx.issue(&mut agg, fx.binding(TicketOperation::Read), 99)
                .map(|_| ()),
            Err(AccessTicketError::ClockRollback)
        );
        assert_eq!(
            agg.observe_time(at(99)).map(|_| ()),
            Err(AccessTicketError::ClockRollback)
        );
        assert_eq!(agg.generation(), generation);
        assert_eq!(state_of(&agg, binding), TicketState::Issued);
        // committed_at lệch now đều bị từ chối fail-closed:
        // tương lai, và dấu ghi muộn/backdate (commit nguồn
        // trước giờ ghi dấu) không mutate.
        for committed_at in [101, 50, 99] {
            assert_eq!(
                agg.mark_revocation(
                    TicketOperationId::new(),
                    RevocationScope::Account,
                    fence(),
                    at(committed_at),
                    &[],
                    at(100),
                )
                .map(|_| ()),
                Err(AccessTicketError::InvalidBinding)
            );
            assert_eq!(agg.generation(), generation);
            assert_eq!(agg.revocation_mark_count(), 0);
        }
        // committed_at == now ghi được; thử lại exact ở giờ sau
        // vẫn AlreadyApplied dù committed_at != now của lần thử.
        let mark_op = TicketOperationId::new();
        agg.mark_revocation(
            mark_op,
            RevocationScope::Member { space_id: fx.space },
            fence(),
            at(100),
            &[],
            at(100),
        )
        .expect("mark committed at now");
        let retry = agg
            .mark_revocation(
                mark_op,
                RevocationScope::Member { space_id: fx.space },
                fence(),
                at(100),
                &[],
                at(120),
            )
            .expect("mark exact retry later");
        assert!(matches!(
            retry,
            AccessTicketOutcome::AlreadyApplied { summary: None }
        ));
        // Bản ghi dấu committed_at != recorded_at bị dựng lại
        // từ chối (ghi muộn/backdate trong lịch sử).
        let mut record = agg.to_record();
        record.marks[0].committed_at = at(99);
        assert_eq!(
            AccountAccessTickets::rehydrate(record, expected(&fx), at(120)).map(|_| ()),
            Err(AccessTicketError::InvalidRecord)
        );
    }

    #[test]
    fn overflow_expiry_generation_sequence() {
        let fx = Fx::new();
        // Hạn vé tràn i64.
        let mut agg =
            AccountAccessTickets::create(fx.account, AccessTicketPolicy::cto(), at(i64::MAX - 10))
                .expect("create");
        let binding = fx.binding(TicketOperation::Read);
        let lifecycle = SpaceLifecycle::new(
            fx.space,
            fx.owner,
            Some(fx.account),
            DeleteMode::Immediate,
            Epoch::INITIAL,
            PolicyVersion::new(1),
            at(i64::MAX - 10),
        )
        .expect("lifecycle");
        assert_eq!(
            agg.issue(
                &lifecycle,
                &fx.snapshot_for(binding),
                &fx.session_for(binding),
                TicketOperationId::new(),
                binding,
                at(i64::MAX - 10),
            )
            .map(|_| ()),
            Err(AccessTicketError::Overflow)
        );
        assert_eq!(agg.tracked_ticket_count(), 0);
        // Generation/sequence cực trị qua bản ghi dựng lại.
        let mut agg = fx.agg();
        let binding = fx.binding(TicketOperation::Read);
        fx.issue_ok(&mut agg, binding, 10);
        consume_ok(&mut agg, binding, 1, 10);
        agg.finish(
            TicketOperationId::new(),
            binding.ticket_id,
            TicketFinishEnd::Completed,
            at(10),
        )
        .expect("finish");
        let mut record = agg.to_record();
        record.generation = u64::MAX;
        let mut agg = AccountAccessTickets::rehydrate(
            record,
            ExpectedAccessTicketsBinding {
                account_id: fx.account,
                policy: AccessTicketPolicy::cto(),
            },
            at(10),
        )
        .expect("rehydrate");
        assert_eq!(
            fx.issue(&mut agg, fx.binding(TicketOperation::Read), 11)
                .map(|_| ()),
            Err(AccessTicketError::Overflow)
        );
        // Purge không mục đủ điều kiện là NoChange kể cả
        // generation cực trị; có mục đủ điều kiện mới Overflow
        // và không mutate.
        assert_eq!(
            agg.purge_terminal(at(11)).expect("purge no eligible"),
            AccessTicketOutcome::NoChange
        );
        assert_eq!(agg.generation(), u64::MAX);
        assert_eq!(
            agg.purge_terminal(at(1000)).map(|_| ()),
            Err(AccessTicketError::Overflow)
        );
        assert_eq!(agg.tracked_ticket_count(), 1);
        assert_eq!(agg.generation(), u64::MAX);
        let mut record = agg.to_record();
        record.generation = 10;
        record.next_sequence = u64::MAX;
        let mut agg = AccountAccessTickets::rehydrate(
            record,
            ExpectedAccessTicketsBinding {
                account_id: fx.account,
                policy: AccessTicketPolicy::cto(),
            },
            at(10),
        )
        .expect("rehydrate");
        assert_eq!(
            fx.issue(&mut agg, fx.binding(TicketOperation::Read), 11)
                .map(|_| ()),
            Err(AccessTicketError::Overflow)
        );
        // Sequence cực trị: tiêu thụ/hoàn tất cần sequence kế
        // tiếp nên Overflow không mutate.
        let mut agg = fx.agg();
        let binding = fx.binding(TicketOperation::Read);
        fx.issue_ok(&mut agg, binding, 10);
        let mut record = agg.to_record();
        record.next_sequence = u64::MAX;
        let mut agg =
            AccountAccessTickets::rehydrate(record, expected(&fx), at(10)).expect("rehydrate");
        assert_eq!(
            consume(&mut agg, binding, 1, 11).map(|_| ()),
            Err(AccessTicketError::Overflow)
        );
        assert_eq!(state_of(&agg, binding), TicketState::Issued);
        let mut agg = fx.agg();
        let binding = fx.binding(TicketOperation::Read);
        fx.issue_ok(&mut agg, binding, 10);
        consume_ok(&mut agg, binding, 1, 11);
        let mut record = agg.to_record();
        record.next_sequence = u64::MAX;
        let mut agg =
            AccountAccessTickets::rehydrate(record, expected(&fx), at(11)).expect("rehydrate");
        assert_eq!(
            agg.finish(
                TicketOperationId::new(),
                binding.ticket_id,
                TicketFinishEnd::Completed,
                at(12),
            )
            .map(|_| ()),
            Err(AccessTicketError::Overflow)
        );
        assert!(matches!(
            state_of(&agg, binding),
            TicketState::InFlight { .. }
        ));
    }

    #[test]
    fn issue_snapshot_session_states_authorization_security_lock() {
        let fx = Fx::new();
        let mut agg = fx.agg();
        let binding = fx.binding(TicketOperation::Read);
        let lifecycle = fx.lifecycle_for(binding);
        // Trạng thái phiên/tài khoản/thành viên/thiết bị không Active.
        for state in [
            TicketSessionState::Expired,
            TicketSessionState::Revoked,
            TicketSessionState::Unknown,
        ] {
            let mut session = fx.session_for(binding);
            session.state = state;
            assert_eq!(
                agg.issue(
                    &lifecycle,
                    &fx.snapshot_for(binding),
                    &session,
                    TicketOperationId::new(),
                    binding,
                    at(10),
                )
                .map(|_| ()),
                Err(AccessTicketError::NotAuthorized)
            );
        }
        for mutate in [
            (|s: &mut TicketIssueSnapshot| s.lifecycle.account = AccountState::Inactive)
                as fn(&mut TicketIssueSnapshot),
            |s: &mut TicketIssueSnapshot| s.lifecycle.account = AccountState::Unknown,
            |s: &mut TicketIssueSnapshot| s.lifecycle.membership = MembershipState::NotMember,
            |s: &mut TicketIssueSnapshot| s.lifecycle.membership = MembershipState::Unknown,
            |s: &mut TicketIssueSnapshot| s.lifecycle.device = DeviceState::Revoked,
            |s: &mut TicketIssueSnapshot| s.lifecycle.device = DeviceState::Unknown,
            |s: &mut TicketIssueSnapshot| s.lifecycle.member_permissions.can_view = false,
        ] {
            let mut snapshot = fx.snapshot_for(binding);
            mutate(&mut snapshot);
            assert_eq!(
                agg.issue(
                    &lifecycle,
                    &snapshot,
                    &fx.session_for(binding),
                    TicketOperationId::new(),
                    binding,
                    at(10),
                )
                .map(|_| ()),
                Err(AccessTicketError::NotAuthorized)
            );
        }
        // Lệch gắn kết ảnh chụp/phiên/fence.
        for mutate in [
            (|s: &mut TicketIssueSnapshot| s.lifecycle.actor = AccountId::new())
                as fn(&mut TicketIssueSnapshot),
            |s: &mut TicketIssueSnapshot| s.lifecycle.device_id = DeviceId::new(),
            |s: &mut TicketIssueSnapshot| s.lifecycle.space_id = SpaceId::new(),
            |s: &mut TicketIssueSnapshot| s.lifecycle.epoch = Epoch::from_raw(2).expect("e"),
            |s: &mut TicketIssueSnapshot| s.lifecycle.policy_version = PolicyVersion::new(2),
        ] {
            let mut snapshot = fx.snapshot_for(binding);
            mutate(&mut snapshot);
            assert_eq!(
                agg.issue(
                    &lifecycle,
                    &snapshot,
                    &fx.session_for(binding),
                    TicketOperationId::new(),
                    binding,
                    at(10),
                )
                .map(|_| ()),
                Err(AccessTicketError::SnapshotMismatch)
            );
        }
        let mut session = fx.session_for(binding);
        session.lease_id = LeaseId::new();
        assert_eq!(
            agg.issue(
                &lifecycle,
                &fx.snapshot_for(binding),
                &session,
                TicketOperationId::new(),
                binding,
                at(10),
            )
            .map(|_| ()),
            Err(AccessTicketError::SnapshotMismatch)
        );
        // Quyền theo thao tác: Write cần can_add; Delete cần
        // added_by_actor + can_delete_own; Overwrite cần cả hai.
        let write = fx.binding(TicketOperation::Write);
        let mut snapshot = fx.snapshot_for(write);
        snapshot.lifecycle.member_permissions.can_add = false;
        assert!(
            agg.issue(
                &fx.lifecycle_for(write),
                &snapshot,
                &fx.session_for(write),
                TicketOperationId::new(),
                write,
                at(10),
            )
            .is_err()
        );
        let delete = fx.binding(TicketOperation::Delete);
        let mut snapshot = fx.snapshot_for(delete);
        snapshot.added_by_actor = false;
        assert!(
            agg.issue(
                &fx.lifecycle_for(delete),
                &snapshot,
                &fx.session_for(delete),
                TicketOperationId::new(),
                delete,
                at(10),
            )
            .is_err()
        );
        let overwrite = fx.binding(TicketOperation::Overwrite);
        let mut snapshot = fx.snapshot_for(overwrite);
        snapshot.lifecycle.member_permissions.can_delete_own_items = false;
        assert!(
            agg.issue(
                &fx.lifecycle_for(overwrite),
                &snapshot,
                &fx.session_for(overwrite),
                TicketOperationId::new(),
                overwrite,
                at(10),
            )
            .is_err()
        );
        fx.issue_ok(&mut agg, overwrite, 10);
        // Khóa bảo mật: chủ xem được theo ma trận nhưng vé bị chặn tường minh.
        let mut owner_lifecycle = SpaceLifecycle::new(
            fx.space,
            fx.account,
            Some(fx.owner),
            DeleteMode::Immediate,
            Epoch::INITIAL,
            PolicyVersion::new(1),
            at(0),
        )
        .expect("lifecycle");
        owner_lifecycle
            .set_security_lock(crate::ids::LifecycleOperationId::new(), at(5))
            .expect("lock");
        let mut owner_binding = fx.binding(TicketOperation::Read);
        owner_binding.fence.epoch = owner_lifecycle.epoch();
        owner_binding.fence.policy_version = owner_lifecycle.policy_version();
        let owner_snapshot = TicketIssueSnapshot {
            lifecycle: LifecycleSnapshot {
                space_id: fx.space,
                actor: fx.account,
                device_id: fx.device,
                account: AccountState::Active,
                membership: MembershipState::Active(Role::Owner),
                member_permissions: MemberPermissions::default(),
                device: DeviceState::Active(DeviceContext::Primary),
                expected_owner: fx.account,
                expected_member: Some(fx.owner),
                epoch: owner_lifecycle.epoch(),
                policy_version: owner_lifecycle.policy_version(),
                restriction: AccountRestriction::None,
            },
            added_by_actor: true,
        };
        assert_eq!(
            agg.issue(
                &owner_lifecycle,
                &owner_snapshot,
                &fx.session_for(owner_binding),
                TicketOperationId::new(),
                owner_binding,
                at(10),
            )
            .map(|_| ()),
            Err(AccessTicketError::NotAuthorized)
        );
    }

    #[test]
    fn debug_redacted_and_public_code_unique() {
        let fx = Fx::new();
        let mut agg = fx.agg();
        let binding = fx.binding(TicketOperation::Read);
        fx.issue_ok(&mut agg, binding, 10);
        let account_text = fx.account.to_string();
        let ticket_text = binding.ticket_id.to_string();
        for text in [
            format!("{agg:?}"),
            format!("{binding:?}"),
            format!("{:?}", agg.policy()),
            format!("{:?}", agg.to_record()),
            format!(
                "{:?}",
                agg.ticket_summary(binding.ticket_id).expect("summary")
            ),
            format!("{:?}", pop(binding, 1, 10)),
            format!("{:?}", destructive(binding, 10)),
            format!("{:?}", binding.audience_digest),
            format!("{:?}", binding.fence),
        ] {
            assert!(!text.contains(&account_text), "leak account: {text}");
            assert!(!text.contains(&ticket_text), "leak ticket: {text}");
        }
        for error in [
            AccessTicketError::InvalidPolicy,
            AccessTicketError::ClockRollback,
            AccessTicketError::InvalidBinding,
            AccessTicketError::SnapshotMismatch,
            AccessTicketError::NotAuthorized,
            AccessTicketError::RevocationBlocked,
            AccessTicketError::OutstandingLimit,
            AccessTicketError::IssueRateLimit,
            AccessTicketError::TicketNotAvailable,
            AccessTicketError::OperationConflict,
            AccessTicketError::AlreadyConsumed,
            AccessTicketError::AssertionMismatch,
            AccessTicketError::ChallengeReplay,
            AccessTicketError::PostRevocationLimit,
            AccessTicketError::Overflow,
            AccessTicketError::InvalidRecord,
        ] {
            assert_eq!(error.public_code(), "access_ticket.not_available");
            assert_eq!(format!("{error:?}"), "AccessTicketError { .. }");
            assert_eq!(error.to_string(), "access ticket not available");
        }
    }

    fn expected(fx: &Fx) -> ExpectedAccessTicketsBinding {
        ExpectedAccessTicketsBinding {
            account_id: fx.account,
            policy: AccessTicketPolicy::cto(),
        }
    }

    /// Aggregate có đủ lịch sử: vé hoàn tất trước dấu (không đặt
    /// chỗ), vé đọc ân hạn đã đặt chỗ, dấu thành viên.
    fn rich_agg(fx: &Fx) -> (AccountAccessTickets, TicketBinding, TicketBinding) {
        let mut agg = fx.agg();
        let done = fx.binding(TicketOperation::Read);
        let grace = fx.binding(TicketOperation::Read);
        fx.issue_ok(&mut agg, done, 10);
        fx.issue_ok(&mut agg, grace, 10);
        consume_ok(&mut agg, done, 1, 11);
        agg.finish(
            TicketOperationId::new(),
            done.ticket_id,
            TicketFinishEnd::Completed,
            at(12),
        )
        .expect("finish");
        agg.mark_revocation(
            TicketOperationId::new(),
            RevocationScope::Member { space_id: fx.space },
            fence(),
            at(13),
            &[],
            at(13),
        )
        .expect("mark");
        consume_ok(&mut agg, grace, 2, 14);
        (agg, done, grace)
    }

    #[test]
    fn rehydrate_roundtrip_and_continue() {
        let fx = Fx::new();
        let (agg, _done, grace) = rich_agg(&fx);
        let generation = agg.generation();
        let mut agg = AccountAccessTickets::rehydrate(agg.to_record(), expected(&fx), at(20))
            .expect("rehydrate");
        assert_eq!(agg.generation(), generation);
        assert_eq!(agg.post_revocation_reserved(), ByteCount::new(100));
        assert!(matches!(
            state_of(&agg, grace),
            TicketState::InFlight { .. }
        ));
        agg.finish(
            TicketOperationId::new(),
            grace.ticket_id,
            TicketFinishEnd::Completed,
            at(21),
        )
        .expect("finish after rehydrate");
        // Cấp sau dấu với membership mới vẫn được sau dựng lại.
        let mut binding = fx.binding(TicketOperation::Read);
        binding.fence.membership_version = MembershipVersion::from_raw(2).expect("v");
        fx.issue_ok(&mut agg, binding, 22);
    }

    #[test]
    fn rehydrate_rejects_corrupt_record_groups() {
        let fx = Fx::new();
        let (agg, _done, _grace) = rich_agg(&fx);
        let corruptions: Vec<fn(&mut AccountAccessTicketsRecord)> = vec![
            |r| r.account_id = AccountId::new(),
            |r| r.policy.ttl_secs = 89,
            |r| r.generation = 0,
            |r| r.generation = 2,
            |r| r.next_sequence = 0,
            |r| r.next_sequence = 2,
            |r| r.created_at = at(30),
            |r| r.last_event_at = at(5),
            |r| r.entries[0].sequence = r.entries[1].sequence,
            |r| r.entries[0].sequence = 0,
            |r| r.entries[0].expires_at = at(101),
            |r| r.entries[0].issued_at = at(9),
            |r| r.entries[0].binding.account_id = AccountId::new(),
            |r| r.entries[0].binding.range = ByteRange::new(0, 1001),
            |r| r.entries[1].binding.ticket_id = r.entries[0].binding.ticket_id,
            |r| r.entries[1].issue_operation_id = r.entries[0].issue_operation_id,
            |r| {
                let operation_id = r.entries[0].issue_operation_id;
                if let Some(consume) = &mut r.entries[1].consume {
                    consume.operation_id = operation_id;
                }
            },
            |r| {
                // Challenge trùng cùng thiết bị.
                let challenge = r.entries[0]
                    .consume
                    .as_ref()
                    .expect("consume")
                    .proof_of_possession
                    .challenge_digest;
                if let Some(consume) = &mut r.entries[1].consume {
                    consume.proof_of_possession.challenge_digest = challenge;
                }
            },
            |r| {
                // Fingerprint PoP lệch binding.
                if let Some(consume) = &mut r.entries[0].consume {
                    consume.proof_of_possession.account_id = AccountId::new();
                }
            },
            |r| {
                // Trạng thái/mốc bất khả: Completed thiếu finish.
                r.entries[0].finish = None;
            },
            |r| {
                // Issued mang consume.
                r.entries[1].state = TicketState::Issued;
            },
            |r| {
                // Đặt chỗ H1 sai số.
                r.marks[0].charges[0].bytes = ByteCount::new(99);
            },
            |r| {
                // Đặt chỗ H1 lệch khóa.
                r.marks[0].charges[0].device_id = DeviceId::new();
            },
            |r| {
                // Thiếu đặt chỗ cho vé ân hạn đã tiêu thụ.
                r.marks[0].charges.clear();
            },
            |r| {
                // Dấu cắt ngay nhưng vé còn in-flight khớp dấu.
                r.marks[0].scope = RevocationScope::Account;
            },
            |r| {
                // Served không sắp xếp/trùng.
                let ticket = r.entries[0].binding.ticket_id;
                r.marks[0].served = vec![(ticket, ByteCount::new(1)), (ticket, ByteCount::new(2))];
            },
            |r| {
                // Vé cấp sau dấu mà dấu vẫn chặn (đảo sequence).
                r.entries[1].sequence = 99;
                r.next_sequence = 100;
            },
            |r| {
                // last_event trước mốc tiêu thụ.
                r.last_event_at = at(13);
            },
        ];
        for corrupt in corruptions {
            let mut record = agg.to_record();
            corrupt(&mut record);
            assert_eq!(
                AccountAccessTickets::rehydrate(record, expected(&fx), at(20)).map(|_| ()),
                Err(AccessTicketError::InvalidRecord)
            );
        }
        // Hàng rào kỳ vọng lệch + now trước last_event.
        let mut wrong = expected(&fx);
        wrong.account_id = AccountId::new();
        assert!(AccountAccessTickets::rehydrate(agg.to_record(), wrong, at(20)).is_err());
        assert!(AccountAccessTickets::rehydrate(agg.to_record(), expected(&fx), at(13)).is_err());
        let mut wrong_policy = expected(&fx);
        wrong_policy.policy.ttl_secs = 91;
        assert_eq!(
            AccountAccessTickets::rehydrate(agg.to_record(), wrong_policy, at(20)).map(|_| ()),
            Err(AccessTicketError::InvalidPolicy)
        );
    }

    #[test]
    fn rehydrate_rejects_historical_outstanding_rate_and_h1_caps() {
        let fx = Fx::new();
        // Outstanding lịch sử: 5 vé cùng thiết bị/space tại một mốc.
        let mut agg = fx.agg();
        for _ in 0..5 {
            let mut binding = fx.binding(TicketOperation::Read);
            binding.space_id = SpaceId::new();
            fx.issue_ok(&mut agg, binding, 10);
        }
        let mut record = agg.to_record();
        for entry in &mut record.entries {
            entry.binding.space_id = fx.space;
        }
        assert_eq!(
            AccountAccessTickets::rehydrate(record, expected(&fx), at(10)).map(|_| ()),
            Err(AccessTicketError::InvalidRecord)
        );
        // Cửa sổ tần suất lịch sử vượt trần chính sách nhỏ.
        let mut policy = small_policy(400, 2000);
        policy.max_issued_per_minute = 1;
        let mut agg = fx.agg_with(policy);
        let first = fx.binding(TicketOperation::Read);
        let second = fx.binding(TicketOperation::Read);
        fx.issue_ok(&mut agg, first, 10);
        fx.issue_ok(&mut agg, second, 71);
        let mut record = agg.to_record();
        record.entries[1].issued_at = at(10);
        record.entries[1].expires_at = at(100);
        assert_eq!(
            AccountAccessTickets::rehydrate(
                record,
                ExpectedAccessTicketsBinding {
                    account_id: fx.account,
                    policy,
                },
                at(71),
            )
            .map(|_| ()),
            Err(AccessTicketError::InvalidRecord)
        );
        // Đặt chỗ H1 vượt trần khóa/tổng dấu.
        let (agg, _done, _grace) = rich_agg(&fx);
        let mut record = agg.to_record();
        record.policy = small_policy(50, 2000);
        assert_eq!(
            AccountAccessTickets::rehydrate(
                record,
                ExpectedAccessTicketsBinding {
                    account_id: fx.account,
                    policy: small_policy(50, 2000),
                },
                at(20),
            )
            .map(|_| ()),
            Err(AccessTicketError::InvalidRecord)
        );
    }

    #[test]
    fn hunter_rehydrate_immediate_cut_temporal_forge() {
        let fx = Fx::new();
        let mark_account = |agg: &mut AccountAccessTickets, now: i64| {
            agg.mark_revocation(
                TicketOperationId::new(),
                RevocationScope::Account,
                fence(),
                at(now),
                &[],
                at(now),
            )
            .expect("mark account");
        };
        let mut forged: Vec<AccountAccessTicketsRecord> = Vec::new();
        // A: tiêu thụ + hoàn tất sau dấu khóa tài khoản (vé đã
        // bị Revoked tại dấu, unlock cũng không hồi sinh).
        {
            let mut agg = fx.agg();
            let binding = fx.binding(TicketOperation::Read);
            fx.issue_ok(&mut agg, binding, 10);
            mark_account(&mut agg, 11);
            let mut record = agg.to_record();
            record.entries[0].state = TicketState::Completed {
                finished_at: at(12),
            };
            record.entries[0].consume = Some(TicketConsumeRecord {
                sequence: 3,
                operation_id: TicketOperationId::new(),
                presentation: presentation(binding),
                proof_of_possession: pop(binding, 1, 11).fields,
                destructive: None,
                consumed_at: at(11),
            });
            record.entries[0].finish = Some(TicketFinishRecord {
                sequence: 4,
                operation_id: TicketOperationId::new(),
                end: TicketFinishEnd::Completed,
                finished_at: at(12),
            });
            record.next_sequence = 5;
            record.generation = 5;
            record.last_event_at = at(12);
            forged.push(record);
        }
        // B: in-flight bị cắt ngay tại dấu nhưng bản ghi hoàn
        // tất sau dấu.
        {
            let mut agg = fx.agg();
            let binding = fx.binding(TicketOperation::Read);
            fx.issue_ok(&mut agg, binding, 10);
            consume_ok(&mut agg, binding, 1, 11);
            mark_account(&mut agg, 12);
            let mut record = agg.to_record();
            record.entries[0].state = TicketState::Completed {
                finished_at: at(13),
            };
            record.entries[0].finish = Some(TicketFinishRecord {
                sequence: 4,
                operation_id: TicketOperationId::new(),
                end: TicketFinishEnd::Completed,
                finished_at: at(13),
            });
            record.next_sequence = 5;
            record.generation = 5;
            record.last_event_at = at(13);
            forged.push(record);
        }
        // C: vé Issued bị cắt ngay nhưng bản ghi Expired sau dấu.
        {
            let mut agg = fx.agg();
            let binding = fx.binding(TicketOperation::Read);
            fx.issue_ok(&mut agg, binding, 10);
            mark_account(&mut agg, 11);
            let mut record = agg.to_record();
            record.entries[0].state = TicketState::Expired {
                observed_at: at(100),
            };
            record.last_event_at = at(100);
            forged.push(record);
        }
        // D: Revoked tại dấu khóa thứ hai, bỏ qua dấu khóa đầu.
        {
            let mut agg = fx.agg();
            let binding = fx.binding(TicketOperation::Read);
            fx.issue_ok(&mut agg, binding, 10);
            mark_account(&mut agg, 11);
            mark_account(&mut agg, 12);
            let mut record = agg.to_record();
            record.entries[0].state = TicketState::Revoked { revoked_at: at(12) };
            forged.push(record);
        }
        // E: abort RevokedImmediate tại dấu thứ hai, stream
        // sống qua dấu cắt ngay đầu.
        {
            let mut agg = fx.agg();
            let binding = fx.binding(TicketOperation::Read);
            fx.issue_ok(&mut agg, binding, 10);
            consume_ok(&mut agg, binding, 1, 11);
            mark_account(&mut agg, 12);
            mark_account(&mut agg, 13);
            let mut record = agg.to_record();
            record.entries[0].state = TicketState::Aborted {
                cause: TicketAbortCause::RevokedImmediate,
                finished_at: at(13),
            };
            forged.push(record);
        }
        // F: abort Deadline sau dấu cắt ngay (stream chậm qua
        // khóa tài khoản tới hạn vé).
        {
            let mut agg = fx.agg();
            let binding = fx.binding(TicketOperation::Read);
            fx.issue_ok(&mut agg, binding, 10);
            consume_ok(&mut agg, binding, 1, 11);
            mark_account(&mut agg, 12);
            let mut record = agg.to_record();
            record.entries[0].state = TicketState::Aborted {
                cause: TicketAbortCause::Deadline,
                finished_at: at(100),
            };
            record.last_event_at = at(100);
            forged.push(record);
        }
        // G: hoàn tất cùng giây ghi dấu nhưng sequence hoàn tất
        // sau dấu cắt ngay.
        {
            let mut agg = fx.agg();
            let binding = fx.binding(TicketOperation::Read);
            fx.issue_ok(&mut agg, binding, 10);
            consume_ok(&mut agg, binding, 1, 10);
            mark_account(&mut agg, 11);
            let mut record = agg.to_record();
            record.entries[0].state = TicketState::Completed {
                finished_at: at(11),
            };
            record.entries[0].finish = Some(TicketFinishRecord {
                sequence: 4,
                operation_id: TicketOperationId::new(),
                end: TicketFinishEnd::Completed,
                finished_at: at(11),
            });
            record.next_sequence = 5;
            record.generation = 5;
            forged.push(record);
        }
        let accepted: Vec<bool> = forged
            .into_iter()
            .map(|record| AccountAccessTickets::rehydrate(record, expected(&fx), at(100)).is_ok())
            .collect();
        assert_eq!(
            accepted,
            vec![false; 7],
            "mọi bản ghi giả mạo phải bị từ chối"
        );
        // Kiểm chứng hợp lệ không bị chặn oan: terminal đúng
        // giây ghi dấu do quan sát/hoàn tất trước dấu, và
        // Revoked tại dấu đầu khi còn dấu khóa sau.
        {
            let mut agg = fx.agg();
            let binding = fx.binding(TicketOperation::Read);
            fx.issue_ok(&mut agg, binding, 10);
            agg.observe_time(at(100)).expect("observe");
            mark_account(&mut agg, 100);
            AccountAccessTickets::rehydrate(agg.to_record(), expected(&fx), at(100))
                .expect("expired same second before mark");
        }
        {
            let mut agg = fx.agg();
            let binding = fx.binding(TicketOperation::Read);
            fx.issue_ok(&mut agg, binding, 10);
            consume_ok(&mut agg, binding, 1, 10);
            agg.finish(
                TicketOperationId::new(),
                binding.ticket_id,
                TicketFinishEnd::Completed,
                at(11),
            )
            .expect("finish");
            mark_account(&mut agg, 11);
            AccountAccessTickets::rehydrate(agg.to_record(), expected(&fx), at(11))
                .expect("completed same second before mark");
        }
        {
            let mut agg = fx.agg();
            let binding = fx.binding(TicketOperation::Read);
            fx.issue_ok(&mut agg, binding, 10);
            mark_account(&mut agg, 11);
            mark_account(&mut agg, 12);
            AccountAccessTickets::rehydrate(agg.to_record(), expected(&fx), at(12))
                .expect("revoked at first mark");
        }
    }

    #[test]
    fn historical_issue_sliding_window_matches_pair_oracle_on_large_and_cut_histories() {
        let fx = Fx::new();
        let policy = AccessTicketPolicy::cto();
        let mut agg = fx.agg();
        // 384 real domain issues, retained terminal history. Exact TTL border
        // means each previous batch stops holding its four slots at next issue.
        for batch in 0..96 {
            let now = 10 + i64::from(batch) * 90;
            if batch > 0 {
                agg.observe_time(at(now)).expect("observe boundary");
            }
            for _ in 0..4 {
                fx.issue_ok(&mut agg, fx.binding(TicketOperation::Read), now);
            }
        }
        let rec = agg.to_record();
        assert_eq!(rec.entries.len(), 384);
        assert_eq!(
            validate_historical_issue_limits(&rec, policy),
            historical_issue_limits_pair_oracle(&rec, policy)
        );
        assert!(validate_historical_issue_limits(&rec, policy).is_ok());
        let mut forged = agg.to_record();
        // Five same-second entries remain in order, same expiry. Rate is
        // valid but the fifth exceeds device-space outstanding.
        forged.entries[4].issued_at = forged.entries[3].issued_at;
        forged.entries[4].expires_at = forged.entries[3].expires_at;
        assert_eq!(
            validate_historical_issue_limits(&forged, policy),
            historical_issue_limits_pair_oracle(&forged, policy)
        );
        assert_eq!(
            validate_historical_issue_limits(&forged, policy),
            Err(AccessTicketError::InvalidRecord)
        );
        let mut forged = agg.to_record();
        // Full same-second group must include later issue sequences (61st).
        for entry in forged.entries.iter_mut().take(61) {
            entry.issued_at = at(10);
            entry.expires_at = at(100);
        }
        assert_eq!(
            validate_historical_issue_limits(&forged, policy),
            historical_issue_limits_pair_oracle(&forged, policy)
        );
        assert_eq!(
            validate_historical_issue_limits(&forged, policy),
            Err(AccessTicketError::InvalidRecord)
        );
        let (cuts, _, _) = rich_agg(&fx);
        let rec = cuts.to_record();
        assert_eq!(
            validate_historical_issue_limits(&rec, policy),
            historical_issue_limits_pair_oracle(&rec, policy)
        );
        // Actual same-second finishes free their slots before later issues.
        let mut done = fx.agg();
        for challenge in 1..=60 {
            let b = fx.binding(TicketOperation::Read);
            fx.issue_ok(&mut done, b, 10);
            consume_ok(&mut done, b, challenge, 10);
            done.finish(
                TicketOperationId::new(),
                b.ticket_id,
                TicketFinishEnd::Completed,
                at(10),
            )
            .unwrap();
        }
        fx.issue_ok(&mut done, fx.binding(TicketOperation::Read), 70); // half-open 60 boundary
        let rec = done.to_record();
        assert_eq!(
            validate_historical_issue_limits(&rec, policy),
            historical_issue_limits_pair_oracle(&rec, policy)
        );
        assert!(validate_historical_issue_limits(&rec, policy).is_ok());
        let mut early = done.to_record();
        early.entries[60].issued_at = at(69);
        early.entries[60].expires_at = at(159);
        assert_eq!(
            validate_historical_issue_limits(&early, policy),
            historical_issue_limits_pair_oracle(&early, policy)
        );
        assert_eq!(
            validate_historical_issue_limits(&early, policy),
            Err(AccessTicketError::InvalidRecord)
        );
    }

    #[test]
    fn hunter_rehydrate_outstanding_same_second_sequence_forge() {
        let fx = Fx::new();
        let mut agg = fx.agg();
        let mut bindings = Vec::new();
        for _ in 0..4 {
            let binding = fx.binding(TicketOperation::Read);
            fx.issue_ok(&mut agg, binding, 10);
            bindings.push(binding);
        }
        for (index, binding) in bindings.iter().enumerate() {
            consume_ok(
                &mut agg,
                *binding,
                u8::try_from(index + 1).expect("challenge"),
                10,
            );
        }
        for binding in &bindings {
            agg.finish(
                TicketOperationId::new(),
                binding.ticket_id,
                TicketFinishEnd::Completed,
                at(10),
            )
            .expect("finish");
        }
        let fifth = fx.binding(TicketOperation::Read);
        fx.issue_ok(&mut agg, fifth, 10);
        // Hợp lệ: hoàn tất (sequence 9..=12) trước cấp vé thứ
        // năm (sequence 13) trong cùng giây.
        AccountAccessTickets::rehydrate(agg.to_record(), expected(&fx), at(10))
            .expect("legit same-second finish then issue");
        // Giả mạo: đảo sequence thành cấp vé thứ năm trước mọi
        // hoàn tất trong cùng giây — tại điểm cấp 4 vé đầu vẫn
        // outstanding, vượt trần 4/thiết bị-space.
        let mut record = agg.to_record();
        record.entries[4].sequence = 9;
        for (index, entry) in record.entries.iter_mut().take(4).enumerate() {
            if let Some(finish) = &mut entry.finish {
                finish.sequence = 10 + u64::try_from(index).expect("index");
            }
        }
        assert_eq!(
            validate_historical_issue_limits(&record, AccessTicketPolicy::cto()),
            historical_issue_limits_pair_oracle(&record, AccessTicketPolicy::cto())
        );
        assert_eq!(
            AccountAccessTickets::rehydrate(record, expected(&fx), at(10)).map(|_| ()),
            Err(AccessTicketError::InvalidRecord)
        );
    }

    #[test]
    fn hunter_issue_rate_window_at_clock_floor() {
        let fx = Fx::new();
        let mut policy = small_policy(400, 2000);
        policy.max_issued_per_minute = 1;
        let mut agg =
            AccountAccessTickets::create(fx.account, policy, at(i64::MIN)).expect("create");
        let issue_at_floor = |agg: &mut AccountAccessTickets, binding: TicketBinding| {
            let lifecycle = SpaceLifecycle::new(
                binding.space_id,
                fx.owner,
                Some(fx.account),
                DeleteMode::Immediate,
                binding.fence.epoch,
                binding.fence.policy_version,
                at(i64::MIN),
            )
            .expect("lifecycle");
            agg.issue(
                &lifecycle,
                &fx.snapshot_for(binding),
                &fx.session_for(binding),
                TicketOperationId::new(),
                binding,
                at(i64::MIN),
            )
        };
        issue_at_floor(&mut agg, fx.binding(TicketOperation::Read)).expect("first issue");
        assert_eq!(
            issue_at_floor(&mut agg, fx.binding(TicketOperation::Read)).map(|_| ()),
            Err(AccessTicketError::IssueRateLimit)
        );
    }

    #[test]
    fn qa_extreme_clock_ttl1_policy_and_version_exhaustion() {
        let fx = Fx::new();
        // Chính sách cực trị mọi trường đều vượt trần CTO.
        for mutate in [
            (|p: &mut AccessTicketPolicy| p.ttl_secs = i64::MAX) as fn(&mut AccessTicketPolicy),
            |p: &mut AccessTicketPolicy| p.ttl_secs = i64::MIN,
            |p: &mut AccessTicketPolicy| p.max_range_bytes = u64::MAX,
            |p: &mut AccessTicketPolicy| p.max_outstanding_per_device_space = u32::MAX,
            |p: &mut AccessTicketPolicy| p.max_outstanding_per_account = u32::MAX,
            |p: &mut AccessTicketPolicy| p.max_issued_per_minute = u32::MAX,
            |p: &mut AccessTicketPolicy| {
                p.post_revocation_max_bytes_per_device_space = u64::MAX;
            },
            |p: &mut AccessTicketPolicy| p.post_revocation_max_bytes_per_account = u64::MAX,
        ] {
            let mut policy = AccessTicketPolicy::cto();
            mutate(&mut policy);
            assert_eq!(
                AccountAccessTickets::create(fx.account, policy, at(0)).map(|_| ()),
                Err(AccessTicketError::InvalidPolicy)
            );
        }
        // TTL 1 giây: tiêu thụ/hoàn tất chỉ trong cùng giây cấp;
        // purge vẫn chờ cửa sổ tần suất 60 giây (issued + 60).
        let mut policy = small_policy(400, 2000);
        policy.ttl_secs = 1;
        let mut agg = fx.agg_with(policy);
        let first = fx.binding(TicketOperation::Read);
        let second = fx.binding(TicketOperation::Read);
        let summary = fx.issue_ok(&mut agg, first, 10);
        assert_eq!(summary.expires_at(), at(11));
        fx.issue_ok(&mut agg, second, 10);
        let mut assertion = pop(first, 1, 10);
        assertion.fields.valid_until = at(11);
        agg.consume(
            TicketOperationId::new(),
            presentation(first),
            assertion,
            None,
            at(10),
        )
        .expect("consume ttl1 window 1");
        agg.finish(
            TicketOperationId::new(),
            first.ticket_id,
            TicketFinishEnd::Completed,
            at(10),
        )
        .expect("finish ttl1");
        assert_eq!(
            consume(&mut agg, second, 2, 11).map(|_| ()),
            Err(AccessTicketError::TicketNotAvailable)
        );
        agg.observe_time(at(11)).expect("observe ttl1");
        assert_eq!(
            state_of(&agg, second),
            TicketState::Expired {
                observed_at: at(11)
            }
        );
        assert_eq!(
            agg.purge_terminal(at(69)).expect("purge"),
            AccessTicketOutcome::NoChange
        );
        assert!(matches!(
            agg.purge_terminal(at(70)).expect("purge"),
            AccessTicketOutcome::Applied { .. }
        ));
        assert_eq!(agg.tracked_ticket_count(), 0);
        // Khoảng 1 byte / đối tượng 1 byte và khoảng chạm đỉnh u64.
        let mut agg = fx.agg();
        let mut tiny = fx.binding(TicketOperation::Read);
        tiny.object_ciphertext_size = ByteCount::new(1);
        tiny.range = ByteRange::new(0, 1);
        fx.issue_ok(&mut agg, tiny, 10);
        consume_ok(&mut agg, tiny, 1, 10);
        let mut huge = fx.binding(TicketOperation::Read);
        huge.object_ciphertext_size = ByteCount::new(u64::MAX);
        huge.range = ByteRange::new(u64::MAX - 100, 100);
        fx.issue_ok(&mut agg, huge, 10);
        consume_ok(&mut agg, huge, 2, 10);
        // Đồng hồ sàn: cấp/tiêu thụ/hoàn tất/dấu/dựng lại tại MIN.
        let mut agg =
            AccountAccessTickets::create(fx.account, AccessTicketPolicy::cto(), at(i64::MIN))
                .expect("create floor");
        let binding = fx.binding(TicketOperation::Read);
        let lifecycle = SpaceLifecycle::new(
            fx.space,
            fx.owner,
            Some(fx.account),
            DeleteMode::Immediate,
            Epoch::INITIAL,
            PolicyVersion::new(1),
            at(i64::MIN),
        )
        .expect("lifecycle floor");
        agg.issue(
            &lifecycle,
            &fx.snapshot_for(binding),
            &fx.session_for(binding),
            TicketOperationId::new(),
            binding,
            at(i64::MIN),
        )
        .expect("issue floor");
        let mut assertion = pop(binding, 1, 0);
        assertion.fields.observed_at = at(i64::MIN);
        assertion.fields.valid_until = at(i64::MIN + 90);
        agg.consume(
            TicketOperationId::new(),
            presentation(binding),
            assertion,
            None,
            at(i64::MIN),
        )
        .expect("consume floor window 90");
        agg.finish(
            TicketOperationId::new(),
            binding.ticket_id,
            TicketFinishEnd::Completed,
            at(i64::MIN),
        )
        .expect("finish floor");
        agg.mark_revocation(
            TicketOperationId::new(),
            RevocationScope::Member { space_id: fx.space },
            fence(),
            at(i64::MIN),
            &[],
            at(i64::MIN),
        )
        .expect("mark floor");
        AccountAccessTickets::rehydrate(agg.to_record(), expected(&fx), at(i64::MIN))
            .expect("rehydrate floor");
        // Đồng hồ trần: cấp tại MAX-90 hết hạn đúng MAX, tiêu thụ
        // MAX-1 với cửa sổ PoP đúng 90, finish tại MAX là Deadline,
        // purge tại MAX được (cửa sổ tần suất đã qua từ MAX-30).
        let mut agg =
            AccountAccessTickets::create(fx.account, AccessTicketPolicy::cto(), at(i64::MAX - 90))
                .expect("create ceil");
        let binding = fx.binding(TicketOperation::Read);
        let lifecycle = SpaceLifecycle::new(
            fx.space,
            fx.owner,
            Some(fx.account),
            DeleteMode::Immediate,
            Epoch::INITIAL,
            PolicyVersion::new(1),
            at(i64::MAX - 90),
        )
        .expect("lifecycle ceil");
        agg.issue(
            &lifecycle,
            &fx.snapshot_for(binding),
            &fx.session_for(binding),
            TicketOperationId::new(),
            binding,
            at(i64::MAX - 90),
        )
        .expect("issue ceil");
        let mut assertion = pop(binding, 1, 0);
        assertion.fields.observed_at = at(i64::MAX - 90);
        assertion.fields.valid_until = at(i64::MAX);
        agg.consume(
            TicketOperationId::new(),
            presentation(binding),
            assertion,
            None,
            at(i64::MAX - 1),
        )
        .expect("consume ceil");
        agg.finish(
            TicketOperationId::new(),
            binding.ticket_id,
            TicketFinishEnd::Completed,
            at(i64::MAX),
        )
        .expect("finish ceil");
        assert_eq!(
            state_of(&agg, binding),
            TicketState::Aborted {
                cause: TicketAbortCause::Deadline,
                finished_at: at(i64::MAX)
            }
        );
        let agg = AccountAccessTickets::rehydrate(agg.to_record(), expected(&fx), at(i64::MAX))
            .expect("rehydrate ceil");
        let mut agg = agg;
        assert!(matches!(
            agg.purge_terminal(at(i64::MAX)).expect("purge ceil"),
            AccessTicketOutcome::Applied { .. }
        ));
        // Phiên bản cực đại: cấp được khi chưa dấu; dấu mang cả hai
        // trục mở lại ở cực đại thì không trục nào lớn hơn được nữa.
        let mut agg = fx.agg();
        let mut binding = fx.binding(TicketOperation::Read);
        binding.fence.membership_version = MembershipVersion::from_raw(u64::MAX).expect("v");
        binding.fence.manifest_version = ManifestVersion::from_raw(u64::MAX).expect("v");
        binding.fence.state_version = StateVersion::from_raw(u64::MAX).expect("v");
        binding.fence.epoch = Epoch::from_raw(u32::MAX).expect("e");
        binding.object_version = ObjectVersion::from_raw(u64::MAX).expect("v");
        fx.issue_ok(&mut agg, binding, 10);
        let mut max_fence = fence();
        max_fence.membership_version = MembershipVersion::from_raw(u64::MAX).expect("v");
        max_fence.state_version = StateVersion::from_raw(u64::MAX).expect("v");
        max_fence.epoch = Epoch::from_raw(u32::MAX).expect("e");
        for scope in [
            RevocationScope::Member { space_id: fx.space },
            RevocationScope::SpaceLocked {
                space_id: fx.space,
                cause: SpaceLockCause::SecurityLock,
            },
        ] {
            let mut agg = fx.agg();
            agg.mark_revocation(
                TicketOperationId::new(),
                scope,
                max_fence,
                at(5),
                &[],
                at(5),
            )
            .expect("mark max fence");
            assert_eq!(
                fx.issue(&mut agg, binding, 10).map(|_| ()),
                Err(AccessTicketError::RevocationBlocked)
            );
        }
    }

    #[test]
    fn qa_snapshot_session_binding_and_assertion_matrix() {
        let fx = Fx::new();
        let mut agg = fx.agg();
        let binding = fx.binding(TicketOperation::Read);
        let lifecycle = fx.lifecycle_for(binding);
        // Lệch từng trường phiên.
        for mutate in [
            (|s: &mut TicketSessionSnapshot| s.account_id = AccountId::new())
                as fn(&mut TicketSessionSnapshot),
            |s: &mut TicketSessionSnapshot| s.device_id = DeviceId::new(),
            |s: &mut TicketSessionSnapshot| s.space_id = SpaceId::new(),
        ] {
            let mut session = fx.session_for(binding);
            mutate(&mut session);
            assert_eq!(
                agg.issue(
                    &lifecycle,
                    &fx.snapshot_for(binding),
                    &session,
                    TicketOperationId::new(),
                    binding,
                    at(10),
                )
                .map(|_| ()),
                Err(AccessTicketError::SnapshotMismatch)
            );
        }
        // Lệch chủ/thành viên kỳ vọng và binding so với ảnh chụp.
        for mutate in [
            (|s: &mut TicketIssueSnapshot| s.lifecycle.expected_owner = AccountId::new())
                as fn(&mut TicketIssueSnapshot),
            |s: &mut TicketIssueSnapshot| s.lifecycle.expected_member = None,
            |s: &mut TicketIssueSnapshot| s.lifecycle.expected_member = Some(AccountId::new()),
        ] {
            let mut snapshot = fx.snapshot_for(binding);
            mutate(&mut snapshot);
            assert_eq!(
                agg.issue(
                    &lifecycle,
                    &snapshot,
                    &fx.session_for(binding),
                    TicketOperationId::new(),
                    binding,
                    at(10),
                )
                .map(|_| ()),
                Err(AccessTicketError::SnapshotMismatch)
            );
        }
        let mut other_account = binding;
        other_account.ticket_id = TicketId::new();
        other_account.account_id = AccountId::new();
        assert_eq!(
            fx.issue(&mut agg, other_account, 10).map(|_| ()),
            Err(AccessTicketError::SnapshotMismatch)
        );
        // Fence binding lệch epoch/policy của vòng đời/ảnh chụp.
        for mutate in [
            (|b: &mut TicketBinding| b.fence.epoch = Epoch::from_raw(2).expect("e"))
                as fn(&mut TicketBinding),
            |b: &mut TicketBinding| b.fence.policy_version = PolicyVersion::new(2),
        ] {
            let mut mismatched = fx.binding(TicketOperation::Read);
            mutate(&mut mismatched);
            assert_eq!(
                agg.issue(
                    &lifecycle,
                    &fx.snapshot_for(binding),
                    &fx.session_for(mismatched),
                    TicketOperationId::new(),
                    mismatched,
                    at(10),
                )
                .map(|_| ()),
                Err(AccessTicketError::SnapshotMismatch)
            );
        }
        // Digest hỏng (chỉ dựng được trong module) bị từ chối.
        for mutate in [
            (|b: &mut TicketBinding| b.ciphertext_digest.version = 2) as fn(&mut TicketBinding),
            |b: &mut TicketBinding| b.ciphertext_digest.bytes = [0; 32],
            |b: &mut TicketBinding| b.audience_digest.version = 0,
            |b: &mut TicketBinding| b.audience_digest.bytes = [0; 32],
        ] {
            let mut invalid = fx.binding(TicketOperation::Read);
            mutate(&mut invalid);
            assert_eq!(
                fx.issue(&mut agg, invalid, 10).map(|_| ()),
                Err(AccessTicketError::InvalidBinding)
            );
        }
        // Quyền còn thiếu theo thao tác; Prefetch ngoài Read hỏng.
        let delete = fx.binding(TicketOperation::Delete);
        let mut snapshot = fx.snapshot_for(delete);
        snapshot.lifecycle.member_permissions.can_delete_own_items = false;
        assert_eq!(
            agg.issue(
                &fx.lifecycle_for(delete),
                &snapshot,
                &fx.session_for(delete),
                TicketOperationId::new(),
                delete,
                at(10),
            )
            .map(|_| ()),
            Err(AccessTicketError::NotAuthorized)
        );
        let overwrite = fx.binding(TicketOperation::Overwrite);
        let mut snapshot = fx.snapshot_for(overwrite);
        snapshot.lifecycle.member_permissions.can_add = false;
        assert_eq!(
            agg.issue(
                &fx.lifecycle_for(overwrite),
                &snapshot,
                &fx.session_for(overwrite),
                TicketOperationId::new(),
                overwrite,
                at(10),
            )
            .map(|_| ()),
            Err(AccessTicketError::NotAuthorized)
        );
        for operation in [
            TicketOperation::Write,
            TicketOperation::Overwrite,
            TicketOperation::Delete,
        ] {
            let mut prefetch = fx.binding(operation);
            prefetch.purpose = TicketPurpose::Prefetch;
            assert_eq!(
                fx.issue(&mut agg, prefetch, 10).map(|_| ()),
                Err(AccessTicketError::InvalidBinding)
            );
        }
        // Mọi loại đối tượng cấp/tiêu thụ được; method khớp đóng.
        assert_eq!(TicketOperation::Read.method(), TicketMethod::Get);
        assert_eq!(TicketOperation::Write.method(), TicketMethod::Put);
        assert_eq!(TicketOperation::Overwrite.method(), TicketMethod::Put);
        assert_eq!(TicketOperation::Delete.method(), TicketMethod::Delete);
        let mut kind_bindings = Vec::new();
        for kind in [
            TicketObjectKind::Original,
            TicketObjectKind::Optimized,
            TicketObjectKind::Preview,
        ] {
            let mut binding = fx.binding(TicketOperation::Read);
            binding.object_kind = kind;
            binding.purpose = TicketPurpose::Prefetch;
            fx.issue_ok(&mut agg, binding, 10);
            kind_bindings.push(binding);
        }
        for (index, binding) in kind_bindings.into_iter().enumerate() {
            consume_ok(
                &mut agg,
                binding,
                u8::try_from(index + 1).expect("challenge"),
                11,
            );
        }
        // Dấu fence policy 0 hỏng, không mutate.
        let generation = agg.generation();
        let mut bad_fence = fence();
        bad_fence.policy_version = PolicyVersion::new(0);
        assert_eq!(
            agg.mark_revocation(
                TicketOperationId::new(),
                RevocationScope::Account,
                bad_fence,
                at(12),
                &[],
                at(12),
            )
            .map(|_| ()),
            Err(AccessTicketError::InvalidBinding)
        );
        assert_eq!(agg.generation(), generation);
        assert_eq!(agg.revocation_mark_count(), 0);
        // PoP/body/challenge digest hỏng; destructive observed
        // trước cấp và cửa sổ đúng 90.
        let mut agg = fx.agg();
        let binding = fx.binding(TicketOperation::Overwrite);
        fx.issue_ok(&mut agg, binding, 10);
        for mutate in [
            (|a: &mut VerifiedProofOfPossessionAssertion| {
                a.fields.challenge_digest.version = 2;
            }) as fn(&mut VerifiedProofOfPossessionAssertion),
            |a: &mut VerifiedProofOfPossessionAssertion| {
                a.fields.challenge_digest.bytes = [0; 32];
            },
            |a: &mut VerifiedProofOfPossessionAssertion| {
                a.fields.body_digest.version = 0;
            },
        ] {
            let mut assertion = pop(binding, 1, 20);
            mutate(&mut assertion);
            let mut presented = presentation(binding);
            presented.body_digest = assertion.fields.body_digest;
            assert_eq!(
                agg.consume(
                    TicketOperationId::new(),
                    presented,
                    assertion,
                    Some(destructive(binding, 20)),
                    at(20),
                )
                .map(|_| ()),
                Err(AccessTicketError::AssertionMismatch)
            );
            assert_eq!(state_of(&agg, binding), TicketState::Issued);
        }
        let mut early = destructive(binding, 20);
        early.fields.observed_at = at(9);
        assert_eq!(
            agg.consume(
                TicketOperationId::new(),
                presentation(binding),
                pop(binding, 1, 20),
                Some(early),
                at(20),
            )
            .map(|_| ()),
            Err(AccessTicketError::AssertionMismatch)
        );
        let mut wide = destructive(binding, 20);
        wide.fields.valid_until = at(20 + 90);
        agg.consume(
            TicketOperationId::new(),
            presentation(binding),
            pop(binding, 1, 20),
            Some(wide),
            at(20),
        )
        .expect("destructive window 90");
    }

    #[test]
    fn qa_state_matrix_consume_finish_and_mark() {
        let fx = Fx::new();
        // Tiêu thụ lần hai theo trạng thái: lỗi exact, không mutate.
        // (kind, lỗi kỳ vọng, giờ thử)
        for (kind, expected_error, now) in [
            (1_u8, AccessTicketError::AlreadyConsumed, 20_i64),
            (2, AccessTicketError::AlreadyConsumed, 20),
            (3, AccessTicketError::AlreadyConsumed, 20),
            (4, AccessTicketError::AlreadyConsumed, 100),
            (5, AccessTicketError::TicketNotAvailable, 100),
            (6, AccessTicketError::TicketNotAvailable, 20),
            (7, AccessTicketError::AlreadyConsumed, 20),
            (8, AccessTicketError::TicketNotAvailable, 100),
        ] {
            let mut agg = fx.agg();
            let binding = fx.binding(TicketOperation::Read);
            fx.issue_ok(&mut agg, binding, 10);
            match kind {
                1 => {
                    consume_ok(&mut agg, binding, 1, 11);
                }
                2 | 3 => {
                    consume_ok(&mut agg, binding, 1, 11);
                    agg.finish(
                        TicketOperationId::new(),
                        binding.ticket_id,
                        if kind == 2 {
                            TicketFinishEnd::Completed
                        } else {
                            TicketFinishEnd::AbortedProxy
                        },
                        at(12),
                    )
                    .expect("finish");
                }
                4 => {
                    consume_ok(&mut agg, binding, 1, 11);
                    agg.finish(
                        TicketOperationId::new(),
                        binding.ticket_id,
                        TicketFinishEnd::Completed,
                        at(100),
                    )
                    .expect("finish deadline");
                }
                5 => {
                    agg.observe_time(at(100)).expect("observe");
                }
                6 => {
                    agg.mark_revocation(
                        TicketOperationId::new(),
                        RevocationScope::Account,
                        fence(),
                        at(12),
                        &[],
                        at(12),
                    )
                    .expect("mark");
                }
                7 => {
                    consume_ok(&mut agg, binding, 1, 11);
                    agg.mark_revocation(
                        TicketOperationId::new(),
                        RevocationScope::Account,
                        fence(),
                        at(12),
                        &[],
                        at(12),
                    )
                    .expect("mark");
                }
                _ => {}
            }
            let generation = agg.generation();
            assert_eq!(
                consume(&mut agg, binding, 9, now).map(|_| ()),
                Err(expected_error),
                "consume kind {kind}"
            );
            assert_eq!(agg.generation(), generation);
        }
        // Hoàn tất theo trạng thái dưới thao tác khác.
        for (kind, expected_error, now) in [
            (0_u8, AccessTicketError::TicketNotAvailable, 20_i64),
            (2, AccessTicketError::OperationConflict, 20),
            (4, AccessTicketError::OperationConflict, 100),
            (5, AccessTicketError::TicketNotAvailable, 100),
            (6, AccessTicketError::TicketNotAvailable, 20),
            (7, AccessTicketError::TicketNotAvailable, 20),
            (9, AccessTicketError::TicketNotAvailable, 100),
        ] {
            let mut agg = fx.agg();
            let binding = fx.binding(TicketOperation::Read);
            fx.issue_ok(&mut agg, binding, 10);
            match kind {
                2 => {
                    consume_ok(&mut agg, binding, 1, 11);
                    agg.finish(
                        TicketOperationId::new(),
                        binding.ticket_id,
                        TicketFinishEnd::Completed,
                        at(12),
                    )
                    .expect("finish");
                }
                4 => {
                    consume_ok(&mut agg, binding, 1, 11);
                    agg.finish(
                        TicketOperationId::new(),
                        binding.ticket_id,
                        TicketFinishEnd::AbortedClient,
                        at(100),
                    )
                    .expect("finish deadline");
                }
                5 => {
                    agg.observe_time(at(100)).expect("observe");
                }
                6 => {
                    agg.mark_revocation(
                        TicketOperationId::new(),
                        RevocationScope::Account,
                        fence(),
                        at(12),
                        &[],
                        at(12),
                    )
                    .expect("mark");
                }
                7 => {
                    consume_ok(&mut agg, binding, 1, 11);
                    agg.mark_revocation(
                        TicketOperationId::new(),
                        RevocationScope::Account,
                        fence(),
                        at(12),
                        &[],
                        at(12),
                    )
                    .expect("mark");
                }
                9 => {
                    consume_ok(&mut agg, binding, 1, 11);
                    agg.observe_time(at(100)).expect("observe deadline");
                }
                _ => {}
            }
            let generation = agg.generation();
            assert_eq!(
                agg.finish(
                    TicketOperationId::new(),
                    binding.ticket_id,
                    TicketFinishEnd::Completed,
                    at(now),
                )
                .map(|_| ()),
                Err(expected_error),
                "finish kind {kind}"
            );
            assert_eq!(agg.generation(), generation);
        }
        assert_eq!(
            fx.agg()
                .finish(
                    TicketOperationId::new(),
                    TicketId::new(),
                    TicketFinishEnd::Completed,
                    at(0),
                )
                .map(|_| ()),
            Err(AccessTicketError::TicketNotAvailable)
        );
        // Write/Overwrite in-flight trước dấu ân hạn: giữ đặt chỗ
        // phần chưa phục vụ và hoàn tất được; Delete served > 0 hỏng.
        for operation in [TicketOperation::Write, TicketOperation::Overwrite] {
            let mut agg = fx.agg();
            let binding = fx.binding(operation);
            fx.issue_ok(&mut agg, binding, 10);
            consume_ok(&mut agg, binding, 1, 11);
            agg.mark_revocation(
                TicketOperationId::new(),
                RevocationScope::Device {
                    device_id: fx.device,
                },
                fence(),
                at(12),
                &[(binding.ticket_id, ByteCount::new(30))],
                at(12),
            )
            .expect("grace mark inflight write");
            assert_eq!(agg.post_revocation_reserved(), ByteCount::new(70));
            assert!(matches!(
                state_of(&agg, binding),
                TicketState::InFlight { .. }
            ));
            agg.finish(
                TicketOperationId::new(),
                binding.ticket_id,
                TicketFinishEnd::Completed,
                at(13),
            )
            .expect("finish after grace");
            AccountAccessTickets::rehydrate(agg.to_record(), expected(&fx), at(13))
                .expect("rehydrate grace inflight write");
        }
        let mut agg = fx.agg();
        let delete = fx.binding(TicketOperation::Delete);
        fx.issue_ok(&mut agg, delete, 10);
        consume_ok(&mut agg, delete, 1, 11);
        assert_eq!(
            agg.mark_revocation(
                TicketOperationId::new(),
                RevocationScope::Member { space_id: fx.space },
                fence(),
                at(12),
                &[(delete.ticket_id, ByteCount::new(1))],
                at(12),
            )
            .map(|_| ()),
            Err(AccessTicketError::InvalidBinding)
        );
        // Vé terminal dưới mọi dấu: không hiệu ứng/đặt chỗ/đổi trạng thái.
        for scope in [
            RevocationScope::Member { space_id: fx.space },
            RevocationScope::Device {
                device_id: fx.device,
            },
            RevocationScope::Account,
            RevocationScope::SpaceLocked {
                space_id: fx.space,
                cause: SpaceLockCause::AccountLock,
            },
            RevocationScope::AccountUnlock,
        ] {
            let mut agg = fx.agg();
            let binding = fx.binding(TicketOperation::Read);
            fx.issue_ok(&mut agg, binding, 10);
            consume_ok(&mut agg, binding, 1, 11);
            agg.finish(
                TicketOperationId::new(),
                binding.ticket_id,
                TicketFinishEnd::Completed,
                at(12),
            )
            .expect("finish");
            let outcome = agg
                .mark_revocation(
                    TicketOperationId::new(),
                    scope,
                    fence(),
                    at(13),
                    &[],
                    at(13),
                )
                .expect("mark terminal");
            assert!(matches!(
                outcome,
                AccessTicketOutcome::Applied { effects, .. } if effects.is_empty()
            ));
            assert_eq!(
                state_of(&agg, binding),
                TicketState::Completed {
                    finished_at: at(12)
                }
            );
            assert_eq!(agg.post_revocation_reserved(), ByteCount::ZERO);
        }
        // Phạm vi không khớp (space/thiết bị khác) không đụng vé.
        for scope in [
            RevocationScope::Member {
                space_id: SpaceId::new(),
            },
            RevocationScope::Device {
                device_id: DeviceId::new(),
            },
            RevocationScope::SpaceLocked {
                space_id: SpaceId::new(),
                cause: SpaceLockCause::SuspectedExposure,
            },
        ] {
            let mut agg = fx.agg();
            let binding = fx.binding(TicketOperation::Read);
            fx.issue_ok(&mut agg, binding, 10);
            agg.mark_revocation(
                TicketOperationId::new(),
                scope,
                fence(),
                at(11),
                &[],
                at(11),
            )
            .expect("mark other scope");
            assert_eq!(state_of(&agg, binding), TicketState::Issued);
            consume_ok(&mut agg, binding, 1, 12);
            assert_eq!(agg.post_revocation_reserved(), ByteCount::ZERO);
        }
        // Dấu cắt ngay mang served của vé in-flight: ghi nhận byte
        // đã phục vụ, không đặt chỗ H1, dựng lại/thử lại được.
        let mut agg = fx.agg();
        let binding = fx.binding(TicketOperation::Read);
        fx.issue_ok(&mut agg, binding, 10);
        consume_ok(&mut agg, binding, 1, 11);
        let mark_op = TicketOperationId::new();
        agg.mark_revocation(
            mark_op,
            RevocationScope::Account,
            fence(),
            at(12),
            &[(binding.ticket_id, ByteCount::new(30))],
            at(12),
        )
        .expect("immediate mark served");
        assert_eq!(agg.post_revocation_reserved(), ByteCount::ZERO);
        assert!(matches!(
            agg.mark_revocation(
                mark_op,
                RevocationScope::Account,
                fence(),
                at(12),
                &[(binding.ticket_id, ByteCount::new(30))],
                at(13),
            )
            .expect("immediate mark retry"),
            AccessTicketOutcome::AlreadyApplied { summary: None }
        ));
        AccountAccessTickets::rehydrate(agg.to_record(), expected(&fx), at(13))
            .expect("rehydrate immediate served");
    }

    #[test]
    fn qa_h1_multi_mark_atomic_key_separation_and_later_smaller_fits() {
        let fx = Fx::new();
        // Hai dấu ân hạn cùng khớp: tiêu thụ Read đặt chỗ cả hai dấu.
        let mut agg = fx.agg();
        let binding = fx.binding(TicketOperation::Read);
        fx.issue_ok(&mut agg, binding, 10);
        let member_op = TicketOperationId::new();
        let device_op = TicketOperationId::new();
        agg.mark_revocation(
            member_op,
            RevocationScope::Member { space_id: fx.space },
            fence(),
            at(11),
            &[],
            at(11),
        )
        .expect("member mark");
        agg.mark_revocation(
            device_op,
            RevocationScope::Device {
                device_id: fx.device,
            },
            fence(),
            at(12),
            &[],
            at(12),
        )
        .expect("device mark");
        let consume_op = TicketOperationId::new();
        let outcome = agg
            .consume(
                consume_op,
                presentation(binding),
                pop(binding, 1, 13),
                None,
                at(13),
            )
            .expect("consume two grace marks");
        match outcome {
            AccessTicketOutcome::Applied { effects, .. } => {
                assert_eq!(effects.len(), 3);
                assert!(
                    effects.contains(&AccessTicketEffect::PostRevocationBytesReserved {
                        mark_operation_id: member_op,
                        ticket_id: binding.ticket_id,
                        device_id: fx.device,
                        space_id: fx.space,
                        bytes: ByteCount::new(100),
                    })
                );
                assert!(
                    effects.contains(&AccessTicketEffect::PostRevocationBytesReserved {
                        mark_operation_id: device_op,
                        ticket_id: binding.ticket_id,
                        device_id: fx.device,
                        space_id: fx.space,
                        bytes: ByteCount::new(100),
                    })
                );
            }
            _ => panic!("phải Applied"),
        }
        assert_eq!(agg.post_revocation_reserved(), ByteCount::new(200));
        assert_eq!(
            agg.post_revocation_reserved_for_key(
                fx.device,
                fx.space,
                MembershipVersion::INITIAL,
                Epoch::INITIAL
            ),
            ByteCount::new(200)
        );
        // Thử lại exact không đặt chỗ đôi; dựng lại giữ nguyên.
        assert!(matches!(
            agg.consume(
                consume_op,
                presentation(binding),
                pop(binding, 1, 13),
                None,
                at(14),
            )
            .expect("consume retry"),
            AccessTicketOutcome::AlreadyApplied { .. }
        ));
        assert_eq!(agg.post_revocation_reserved(), ByteCount::new(200));
        let agg = AccountAccessTickets::rehydrate(agg.to_record(), expected(&fx), at(14))
            .expect("rehydrate two grace charges");
        assert_eq!(agg.post_revocation_reserved(), ByteCount::new(200));
        // Nguyên tử: một dấu vượt trần, dấu kia còn chỗ — từ chối
        // và không dấu nào nhận khoản mới (cả hai thứ tự dấu).
        for (first_scope, second_scope) in [
            (
                RevocationScope::Member { space_id: fx.space },
                RevocationScope::Device {
                    device_id: fx.device,
                },
            ),
            (
                RevocationScope::Device {
                    device_id: fx.device,
                },
                RevocationScope::Member { space_id: fx.space },
            ),
        ] {
            let mut agg = fx.agg_with(small_policy(150, 2000));
            let first = fx.binding(TicketOperation::Read);
            let second = fx.binding(TicketOperation::Read);
            fx.issue_ok(&mut agg, first, 10);
            fx.issue_ok(&mut agg, second, 10);
            agg.mark_revocation(
                TicketOperationId::new(),
                first_scope,
                fence(),
                at(11),
                &[],
                at(11),
            )
            .expect("first mark");
            consume_ok(&mut agg, first, 1, 12);
            assert_eq!(agg.post_revocation_reserved(), ByteCount::new(100));
            agg.mark_revocation(
                TicketOperationId::new(),
                second_scope,
                fence(),
                at(13),
                &[(first.ticket_id, ByteCount::new(100))],
                at(13),
            )
            .expect("second mark served full");
            assert_eq!(agg.post_revocation_reserved(), ByteCount::new(100));
            let generation = agg.generation();
            assert_eq!(
                consume(&mut agg, second, 2, 14).map(|_| ()),
                Err(AccessTicketError::PostRevocationLimit)
            );
            assert_eq!(state_of(&agg, second), TicketState::Issued);
            assert_eq!(agg.post_revocation_reserved(), ByteCount::new(100));
            assert_eq!(agg.generation(), generation);
        }
        // Khóa H1 tách theo membership_version và epoch; trần tổng
        // dấu vẫn chặn khóa thứ ba.
        for axis in 0..2_u8 {
            let mut agg = fx.agg_with(small_policy(100, 200));
            let mut bindings = Vec::new();
            for index in 0..3_u8 {
                let mut binding = fx.binding(TicketOperation::Read);
                if index == 1 {
                    if axis == 0 {
                        binding.fence.membership_version =
                            MembershipVersion::from_raw(2).expect("v");
                    } else {
                        binding.fence.epoch = Epoch::from_raw(2).expect("e");
                    }
                }
                fx.issue_ok(&mut agg, binding, 10);
                bindings.push(binding);
            }
            agg.mark_revocation(
                TicketOperationId::new(),
                RevocationScope::Member { space_id: fx.space },
                fence(),
                at(11),
                &[],
                at(11),
            )
            .expect("mark");
            consume_ok(&mut agg, bindings[0], 1, 12);
            consume_ok(&mut agg, bindings[1], 2, 12);
            assert_eq!(agg.post_revocation_reserved(), ByteCount::new(200));
            assert_eq!(
                consume(&mut agg, bindings[2], 3, 12).map(|_| ()),
                Err(AccessTicketError::PostRevocationLimit)
            );
            let (membership, epoch) = if axis == 0 {
                (MembershipVersion::from_raw(2).expect("v"), Epoch::INITIAL)
            } else {
                (MembershipVersion::INITIAL, Epoch::from_raw(2).expect("e"))
            };
            assert_eq!(
                agg.post_revocation_reserved_for_key(fx.device, fx.space, membership, epoch),
                ByteCount::new(100)
            );
            assert_eq!(
                agg.post_revocation_reserved_for_key(
                    DeviceId::new(),
                    fx.space,
                    MembershipVersion::INITIAL,
                    Epoch::INITIAL
                ),
                ByteCount::ZERO
            );
        }
        // Dấu ân hạn xử lý theo thứ tự mục vé: vé giữa vượt trần bị
        // abort, vé sau nhỏ hơn vẫn đặt chỗ vừa phần trần còn lại.
        let mut agg = fx.agg_with(small_policy(150, 2000));
        let first = fx.binding(TicketOperation::Read);
        let second = fx.binding(TicketOperation::Read);
        let mut third = fx.binding(TicketOperation::Read);
        third.range = ByteRange::new(0, 50);
        for binding in [first, second, third] {
            fx.issue_ok(&mut agg, binding, 10);
        }
        for (index, binding) in [first, second, third].into_iter().enumerate() {
            consume_ok(
                &mut agg,
                binding,
                u8::try_from(index + 1).expect("challenge"),
                11,
            );
        }
        agg.mark_revocation(
            TicketOperationId::new(),
            RevocationScope::Member { space_id: fx.space },
            fence(),
            at(12),
            &[
                (first.ticket_id, ByteCount::new(100)),
                (second.ticket_id, ByteCount::new(100)),
                (third.ticket_id, ByteCount::new(50)),
            ],
            at(12),
        )
        .expect("first grace served full");
        assert_eq!(agg.post_revocation_reserved(), ByteCount::ZERO);
        agg.mark_revocation(
            TicketOperationId::new(),
            RevocationScope::Device {
                device_id: fx.device,
            },
            fence(),
            at(13),
            &[],
            at(13),
        )
        .expect("second grace exceed middle");
        assert!(matches!(
            state_of(&agg, first),
            TicketState::InFlight { .. }
        ));
        assert_eq!(
            state_of(&agg, second),
            TicketState::Aborted {
                cause: TicketAbortCause::RevokedImmediate,
                finished_at: at(13)
            }
        );
        assert!(matches!(
            state_of(&agg, third),
            TicketState::InFlight { .. }
        ));
        assert_eq!(agg.post_revocation_reserved(), ByteCount::new(150));
        AccountAccessTickets::rehydrate(
            agg.to_record(),
            ExpectedAccessTicketsBinding {
                account_id: fx.account,
                policy: small_policy(150, 2000),
            },
            at(13),
        )
        .expect("rehydrate later smaller fits after abort");
    }

    #[test]
    fn qa_idempotency_cross_kind_retries_after_state_change_and_purge() {
        let fx = Fx::new();
        // Dấu served đảo thứ tự vẫn exact; đổi byte/fence/committed
        // là xung đột; thử lại sau khi vé hoàn tất không đặt chỗ đôi.
        let mut agg = fx.agg();
        let first = fx.binding(TicketOperation::Read);
        let second = fx.binding(TicketOperation::Read);
        fx.issue_ok(&mut agg, first, 10);
        fx.issue_ok(&mut agg, second, 10);
        consume_ok(&mut agg, first, 1, 11);
        consume_ok(&mut agg, second, 2, 11);
        let mark_op = TicketOperationId::new();
        agg.mark_revocation(
            mark_op,
            RevocationScope::Member { space_id: fx.space },
            fence(),
            at(12),
            &[
                (first.ticket_id, ByteCount::new(10)),
                (second.ticket_id, ByteCount::new(20)),
            ],
            at(12),
        )
        .expect("mark served pair");
        assert_eq!(agg.post_revocation_reserved(), ByteCount::new(170));
        agg.finish(
            TicketOperationId::new(),
            first.ticket_id,
            TicketFinishEnd::Completed,
            at(13),
        )
        .expect("finish");
        let generation = agg.generation();
        assert!(matches!(
            agg.mark_revocation(
                mark_op,
                RevocationScope::Member { space_id: fx.space },
                fence(),
                at(12),
                &[
                    (second.ticket_id, ByteCount::new(20)),
                    (first.ticket_id, ByteCount::new(10)),
                ],
                at(14),
            )
            .expect("mark retry permuted served"),
            AccessTicketOutcome::AlreadyApplied { summary: None }
        ));
        for (mark_fence, committed, served) in [
            (
                fence(),
                12_i64,
                vec![
                    (first.ticket_id, ByteCount::new(11)),
                    (second.ticket_id, ByteCount::new(20)),
                ],
            ),
            (
                {
                    let mut changed = fence();
                    changed.state_version = StateVersion::from_raw(2).expect("v");
                    changed
                },
                12,
                vec![
                    (first.ticket_id, ByteCount::new(10)),
                    (second.ticket_id, ByteCount::new(20)),
                ],
            ),
            (
                fence(),
                13,
                vec![
                    (first.ticket_id, ByteCount::new(10)),
                    (second.ticket_id, ByteCount::new(20)),
                ],
            ),
        ] {
            assert_eq!(
                agg.mark_revocation(
                    mark_op,
                    RevocationScope::Member { space_id: fx.space },
                    mark_fence,
                    at(committed),
                    &served,
                    at(14),
                )
                .map(|_| ()),
                Err(AccessTicketError::OperationConflict)
            );
        }
        assert_eq!(agg.generation(), generation);
        assert_eq!(agg.post_revocation_reserved(), ByteCount::new(170));
        // Thử lại exact sau đổi trạng thái + đồng hồ lùi bị chặn.
        let mut agg = fx.agg();
        let binding = fx.binding(TicketOperation::Read);
        let issue_op = TicketOperationId::new();
        fx.issue_op(&mut agg, issue_op, binding, 10).expect("issue");
        let consume_op = TicketOperationId::new();
        agg.consume(
            consume_op,
            presentation(binding),
            pop(binding, 1, 11),
            None,
            at(11),
        )
        .expect("consume");
        let finish_op = TicketOperationId::new();
        agg.finish(
            finish_op,
            binding.ticket_id,
            TicketFinishEnd::Completed,
            at(12),
        )
        .expect("finish");
        let mark_op = TicketOperationId::new();
        agg.mark_revocation(
            mark_op,
            RevocationScope::Account,
            fence(),
            at(13),
            &[],
            at(13),
        )
        .expect("mark");
        let generation = agg.generation();
        assert!(matches!(
            fx.issue_op(&mut agg, issue_op, binding, 14)
                .expect("issue retry late"),
            AccessTicketOutcome::AlreadyApplied { .. }
        ));
        assert!(matches!(
            agg.consume(
                consume_op,
                presentation(binding),
                pop(binding, 1, 11),
                None,
                at(14),
            )
            .expect("consume retry late"),
            AccessTicketOutcome::AlreadyApplied { .. }
        ));
        assert!(matches!(
            agg.finish(
                finish_op,
                binding.ticket_id,
                TicketFinishEnd::Completed,
                at(14)
            )
            .expect("finish retry late"),
            AccessTicketOutcome::AlreadyApplied { .. }
        ));
        assert!(matches!(
            agg.mark_revocation(
                mark_op,
                RevocationScope::Account,
                fence(),
                at(13),
                &[],
                at(14)
            )
            .expect("mark retry late"),
            AccessTicketOutcome::AlreadyApplied { summary: None }
        ));
        assert_eq!(agg.generation(), generation);
        // Đồng hồ lùi chặn cả thử lại exact (kiểm đồng hồ trước retry).
        assert_eq!(
            fx.issue_op(&mut agg, issue_op, binding, 12).map(|_| ()),
            Err(AccessTicketError::ClockRollback)
        );
        assert_eq!(
            agg.consume(
                consume_op,
                presentation(binding),
                pop(binding, 1, 11),
                None,
                at(12),
            )
            .map(|_| ()),
            Err(AccessTicketError::ClockRollback)
        );
        assert_eq!(
            agg.finish(
                finish_op,
                binding.ticket_id,
                TicketFinishEnd::Completed,
                at(12)
            )
            .map(|_| ()),
            Err(AccessTicketError::ClockRollback)
        );
        assert_eq!(
            agg.mark_revocation(
                mark_op,
                RevocationScope::Account,
                fence(),
                at(13),
                &[],
                at(12)
            )
            .map(|_| ()),
            Err(AccessTicketError::ClockRollback)
        );
        // Dùng lại thao tác chéo loại/vé khác đều xung đột; vé lạ
        // vẫn generic không khả dụng.
        let other = fx.binding(TicketOperation::Read);
        let mut agg = fx.agg();
        let binding = fx.binding(TicketOperation::Read);
        let issue_op = TicketOperationId::new();
        fx.issue_op(&mut agg, issue_op, binding, 10).expect("issue");
        let consume_op = TicketOperationId::new();
        agg.consume(
            consume_op,
            presentation(binding),
            pop(binding, 1, 11),
            None,
            at(11),
        )
        .expect("consume");
        let finish_op = TicketOperationId::new();
        agg.finish(
            finish_op,
            binding.ticket_id,
            TicketFinishEnd::Completed,
            at(12),
        )
        .expect("finish");
        let mark_op = TicketOperationId::new();
        agg.mark_revocation(
            mark_op,
            RevocationScope::Member { space_id: fx.space },
            fence(),
            at(13),
            &[],
            at(13),
        )
        .expect("mark");
        let mut reopened = other;
        reopened.fence.membership_version = MembershipVersion::from_raw(2).expect("v");
        fx.issue_ok(&mut agg, reopened, 14);
        for reused in [issue_op, consume_op, finish_op, mark_op] {
            assert_eq!(
                agg.consume(
                    reused,
                    presentation(reopened),
                    pop(reopened, 2, 15),
                    None,
                    at(15),
                )
                .map(|_| ()),
                Err(AccessTicketError::OperationConflict)
            );
            assert_eq!(
                agg.finish(
                    reused,
                    reopened.ticket_id,
                    TicketFinishEnd::Completed,
                    at(15)
                )
                .map(|_| ()),
                Err(AccessTicketError::OperationConflict)
            );
            assert_eq!(
                agg.mark_revocation(
                    reused,
                    RevocationScope::Account,
                    fence(),
                    at(15),
                    &[],
                    at(15),
                )
                .map(|_| ()),
                Err(AccessTicketError::OperationConflict)
            );
            assert_eq!(
                fx.issue_op(&mut agg, reused, fx.binding(TicketOperation::Read), 15)
                    .map(|_| ()),
                Err(AccessTicketError::OperationConflict)
            );
        }
        let mut unknown = presentation(reopened);
        unknown.ticket_id = TicketId::new();
        assert_eq!(
            agg.consume(consume_op, unknown, pop(reopened, 2, 15), None, at(15))
                .map(|_| ()),
            Err(AccessTicketError::TicketNotAvailable)
        );
        assert_eq!(
            agg.finish(
                finish_op,
                TicketId::new(),
                TicketFinishEnd::Completed,
                at(15)
            )
            .map(|_| ()),
            Err(AccessTicketError::TicketNotAvailable)
        );
        // Purge: Issued/InFlight quá hạn chưa terminal không purge;
        // Revoked terminal sớm chờ đúng hạn vé; sau purge dấu +
        // đặt chỗ còn, challenge dùng lại được, retry vé không còn.
        let mut agg = fx.agg();
        let issued = fx.binding(TicketOperation::Read);
        fx.issue_ok(&mut agg, issued, 10);
        assert_eq!(
            agg.purge_terminal(at(1000)).expect("purge issued"),
            AccessTicketOutcome::NoChange
        );
        agg.observe_time(at(1000)).expect("observe");
        assert!(matches!(
            agg.purge_terminal(at(1000)).expect("purge expired"),
            AccessTicketOutcome::Applied { .. }
        ));
        let mut agg = fx.agg();
        let binding = fx.binding(TicketOperation::Read);
        let issue_op = TicketOperationId::new();
        fx.issue_op(&mut agg, issue_op, binding, 10).expect("issue");
        let mark_op = TicketOperationId::new();
        agg.mark_revocation(
            mark_op,
            RevocationScope::Member { space_id: fx.space },
            fence(),
            at(11),
            &[],
            at(11),
        )
        .expect("mark");
        let consume_op = TicketOperationId::new();
        agg.consume(
            consume_op,
            presentation(binding),
            pop(binding, 7, 12),
            None,
            at(12),
        )
        .expect("consume grace");
        let finish_op = TicketOperationId::new();
        agg.finish(
            finish_op,
            binding.ticket_id,
            TicketFinishEnd::Completed,
            at(13),
        )
        .expect("finish");
        assert_eq!(
            agg.purge_terminal(at(99)).expect("purge before expiry"),
            AccessTicketOutcome::NoChange
        );
        assert!(matches!(
            agg.purge_terminal(at(100)).expect("purge at expiry"),
            AccessTicketOutcome::Applied { .. }
        ));
        assert_eq!(agg.post_revocation_reserved(), ByteCount::new(100));
        assert_eq!(agg.revocation_mark_count(), 1);
        assert!(matches!(
            agg.mark_revocation(
                mark_op,
                RevocationScope::Member { space_id: fx.space },
                fence(),
                at(11),
                &[],
                at(101),
            )
            .expect("mark retry after purge"),
            AccessTicketOutcome::AlreadyApplied { summary: None }
        ));
        assert_eq!(
            agg.consume(
                consume_op,
                presentation(binding),
                pop(binding, 7, 12),
                None,
                at(101),
            )
            .map(|_| ()),
            Err(AccessTicketError::TicketNotAvailable)
        );
        assert_eq!(
            agg.finish(
                finish_op,
                binding.ticket_id,
                TicketFinishEnd::Completed,
                at(101)
            )
            .map(|_| ()),
            Err(AccessTicketError::TicketNotAvailable)
        );
        let mut fresh = fx.binding(TicketOperation::Read);
        fresh.fence.membership_version = MembershipVersion::from_raw(2).expect("v");
        fx.issue_ok(&mut agg, fresh, 101);
        consume_ok(&mut agg, fresh, 7, 102);
    }

    #[test]
    fn qa_combined_marks_unlock_matrix_and_reopen_charges() {
        let fx = Fx::new();
        // Unlock trước khóa không supersede khóa sau; unlock không
        // mở dấu Member/Device/SpaceLocked.
        let mut agg = fx.agg();
        agg.mark_revocation(
            TicketOperationId::new(),
            RevocationScope::AccountUnlock,
            fence(),
            at(5),
            &[],
            at(5),
        )
        .expect("unlock before lock");
        agg.mark_revocation(
            TicketOperationId::new(),
            RevocationScope::Account,
            fence(),
            at(6),
            &[],
            at(6),
        )
        .expect("lock after unlock");
        assert_eq!(
            fx.issue(&mut agg, fx.binding(TicketOperation::Read), 7)
                .map(|_| ()),
            Err(AccessTicketError::RevocationBlocked)
        );
        for scope in [
            RevocationScope::Member { space_id: fx.space },
            RevocationScope::Device {
                device_id: fx.device,
            },
            RevocationScope::SpaceLocked {
                space_id: fx.space,
                cause: SpaceLockCause::SecurityLock,
            },
        ] {
            let mut agg = fx.agg();
            agg.mark_revocation(TicketOperationId::new(), scope, fence(), at(5), &[], at(5))
                .expect("mark");
            agg.mark_revocation(
                TicketOperationId::new(),
                RevocationScope::AccountUnlock,
                fence(),
                at(6),
                &[],
                at(6),
            )
            .expect("unlock");
            assert_eq!(
                fx.issue(&mut agg, fx.binding(TicketOperation::Read), 7)
                    .map(|_| ()),
                Err(AccessTicketError::RevocationBlocked)
            );
        }
        // Khóa tài khoản + dấu khác: unlock chỉ gỡ trục tài khoản.
        let mut agg = fx.agg();
        agg.mark_revocation(
            TicketOperationId::new(),
            RevocationScope::Member { space_id: fx.space },
            fence(),
            at(5),
            &[],
            at(5),
        )
        .expect("member mark");
        agg.mark_revocation(
            TicketOperationId::new(),
            RevocationScope::Account,
            fence(),
            at(6),
            &[],
            at(6),
        )
        .expect("account lock");
        let mut reopened = fx.binding(TicketOperation::Read);
        reopened.fence.membership_version = MembershipVersion::from_raw(2).expect("v");
        assert_eq!(
            fx.issue(&mut agg, reopened, 7).map(|_| ()),
            Err(AccessTicketError::RevocationBlocked)
        );
        agg.mark_revocation(
            TicketOperationId::new(),
            RevocationScope::AccountUnlock,
            fence(),
            at(8),
            &[],
            at(8),
        )
        .expect("unlock");
        assert_eq!(
            fx.issue(&mut agg, fx.binding(TicketOperation::Read), 9)
                .map(|_| ()),
            Err(AccessTicketError::RevocationBlocked)
        );
        fx.issue_ok(&mut agg, reopened, 9);
        let mut agg = fx.agg();
        agg.mark_revocation(
            TicketOperationId::new(),
            RevocationScope::Device {
                device_id: fx.device,
            },
            fence(),
            at(5),
            &[],
            at(5),
        )
        .expect("device mark");
        agg.mark_revocation(
            TicketOperationId::new(),
            RevocationScope::Account,
            fence(),
            at(6),
            &[],
            at(6),
        )
        .expect("account lock");
        agg.mark_revocation(
            TicketOperationId::new(),
            RevocationScope::AccountUnlock,
            fence(),
            at(7),
            &[],
            at(7),
        )
        .expect("unlock");
        assert_eq!(
            fx.issue(&mut agg, fx.binding(TicketOperation::Read), 8)
                .map(|_| ()),
            Err(AccessTicketError::RevocationBlocked)
        );
        let mut other_device = fx.binding(TicketOperation::Read);
        other_device.device_id = DeviceId::new();
        fx.issue_ok(&mut agg, other_device, 8);
        let mut agg = fx.agg();
        agg.mark_revocation(
            TicketOperationId::new(),
            RevocationScope::SpaceLocked {
                space_id: fx.space,
                cause: SpaceLockCause::AccountLock,
            },
            fence(),
            at(5),
            &[],
            at(5),
        )
        .expect("space lock");
        agg.mark_revocation(
            TicketOperationId::new(),
            RevocationScope::Account,
            fence(),
            at(6),
            &[],
            at(6),
        )
        .expect("account lock");
        agg.mark_revocation(
            TicketOperationId::new(),
            RevocationScope::AccountUnlock,
            fence(),
            at(7),
            &[],
            at(7),
        )
        .expect("unlock");
        assert_eq!(
            fx.issue(&mut agg, fx.binding(TicketOperation::Read), 8)
                .map(|_| ()),
            Err(AccessTicketError::RevocationBlocked)
        );
        let mut other_space = fx.binding(TicketOperation::Read);
        other_space.space_id = SpaceId::new();
        fx.issue_ok(&mut agg, other_space, 8);
        let mut state_bumped = fx.binding(TicketOperation::Read);
        state_bumped.fence.state_version = StateVersion::from_raw(2).expect("v");
        fx.issue_ok(&mut agg, state_bumped, 8);
        // Vé cũ trước hai dấu ân hạn bị tính cả hai; vé cấp giữa
        // hai dấu (membership mới) chỉ bị tính dấu thứ hai.
        let mut agg = fx.agg();
        let old = fx.binding(TicketOperation::Read);
        fx.issue_ok(&mut agg, old, 10);
        agg.mark_revocation(
            TicketOperationId::new(),
            RevocationScope::Member { space_id: fx.space },
            fence(),
            at(11),
            &[],
            at(11),
        )
        .expect("first member mark");
        let mut fresh = fx.binding(TicketOperation::Read);
        fresh.fence.membership_version = MembershipVersion::from_raw(2).expect("v");
        fx.issue_ok(&mut agg, fresh, 12);
        let mut second_fence = fence();
        second_fence.membership_version = MembershipVersion::from_raw(2).expect("v");
        agg.mark_revocation(
            TicketOperationId::new(),
            RevocationScope::Member { space_id: fx.space },
            second_fence,
            at(13),
            &[],
            at(13),
        )
        .expect("second member mark");
        let effects = consume_ok(&mut agg, old, 1, 14);
        assert_eq!(effects.len(), 3);
        assert_eq!(agg.post_revocation_reserved(), ByteCount::new(200));
        let effects = consume_ok(&mut agg, fresh, 2, 15);
        assert_eq!(effects.len(), 2);
        assert_eq!(agg.post_revocation_reserved(), ByteCount::new(300));
        AccountAccessTickets::rehydrate(agg.to_record(), expected(&fx), at(15))
            .expect("rehydrate reopen charges");
        // Ân hạn rồi cắt ngay: đặt chỗ giữ, stream abort; cắt ngay
        // rồi ân hạn muộn hơn: không đặt chỗ thêm.
        let mut agg = fx.agg();
        let binding = fx.binding(TicketOperation::Read);
        fx.issue_ok(&mut agg, binding, 10);
        agg.mark_revocation(
            TicketOperationId::new(),
            RevocationScope::Member { space_id: fx.space },
            fence(),
            at(11),
            &[],
            at(11),
        )
        .expect("grace mark");
        consume_ok(&mut agg, binding, 1, 12);
        agg.mark_revocation(
            TicketOperationId::new(),
            RevocationScope::Account,
            fence(),
            at(13),
            &[],
            at(13),
        )
        .expect("account lock after grace consume");
        assert_eq!(
            state_of(&agg, binding),
            TicketState::Aborted {
                cause: TicketAbortCause::RevokedImmediate,
                finished_at: at(13)
            }
        );
        assert_eq!(agg.post_revocation_reserved(), ByteCount::new(100));
        AccountAccessTickets::rehydrate(agg.to_record(), expected(&fx), at(13))
            .expect("rehydrate grace then immediate");
        let mut agg = fx.agg();
        let binding = fx.binding(TicketOperation::Read);
        fx.issue_ok(&mut agg, binding, 10);
        consume_ok(&mut agg, binding, 1, 11);
        agg.mark_revocation(
            TicketOperationId::new(),
            RevocationScope::Account,
            fence(),
            at(12),
            &[],
            at(12),
        )
        .expect("account lock");
        let outcome = agg
            .mark_revocation(
                TicketOperationId::new(),
                RevocationScope::Member { space_id: fx.space },
                fence(),
                at(13),
                &[],
                at(13),
            )
            .expect("grace mark after immediate");
        assert!(matches!(
            outcome,
            AccessTicketOutcome::Applied { effects, .. } if effects.is_empty()
        ));
        assert_eq!(agg.post_revocation_reserved(), ByteCount::ZERO);
        AccountAccessTickets::rehydrate(agg.to_record(), expected(&fx), at(13))
            .expect("rehydrate immediate then grace later");
        // Unlock lặp: mỗi dấu Applied tăng generation, không hiệu ứng.
        let mut agg = fx.agg();
        for now in [5_i64, 6] {
            let generation = agg.generation();
            let outcome = agg
                .mark_revocation(
                    TicketOperationId::new(),
                    RevocationScope::AccountUnlock,
                    fence(),
                    at(now),
                    &[],
                    at(now),
                )
                .expect("unlock repeat");
            assert!(matches!(
                outcome,
                AccessTicketOutcome::Applied { effects, .. } if effects.is_empty()
            ));
            assert_eq!(agg.generation(), generation + 1);
        }
        assert_eq!(agg.revocation_mark_count(), 2);
    }

    #[test]
    fn qa_outstanding_scopes_and_rate_sliding_window() {
        let fx = Fx::new();
        // Truy vấn outstanding theo cặp thiết bị/space và biên hạn.
        let mut agg = fx.agg();
        let first = fx.binding(TicketOperation::Read);
        let mut other_space = fx.binding(TicketOperation::Read);
        other_space.space_id = SpaceId::new();
        let mut other_device = fx.binding(TicketOperation::Read);
        other_device.device_id = DeviceId::new();
        for binding in [first, other_space, other_device] {
            fx.issue_ok(&mut agg, binding, 10);
        }
        consume_ok(&mut agg, first, 1, 11);
        assert_eq!(
            agg.outstanding_at(at(99), TicketOutstandingScope::Account),
            3
        );
        assert_eq!(
            agg.outstanding_at(at(100), TicketOutstandingScope::Account),
            0
        );
        assert_eq!(
            agg.outstanding_at(
                at(99),
                TicketOutstandingScope::DeviceSpace {
                    device_id: fx.device,
                    space_id: fx.space
                }
            ),
            1
        );
        assert_eq!(
            agg.outstanding_at(
                at(99),
                TicketOutstandingScope::DeviceSpace {
                    device_id: fx.device,
                    space_id: other_space.space_id
                }
            ),
            1
        );
        assert_eq!(
            agg.outstanding_at(
                at(99),
                TicketOutstandingScope::DeviceSpace {
                    device_id: DeviceId::new(),
                    space_id: fx.space
                }
            ),
            0
        );
        agg.finish(
            TicketOperationId::new(),
            first.ticket_id,
            TicketFinishEnd::Completed,
            at(12),
        )
        .expect("finish");
        assert_eq!(
            agg.outstanding_at(at(12), TicketOutstandingScope::Account),
            2
        );
        // Trần outstanding 1 toàn tài khoản chặn cả space khác;
        // trần cặp 1 vẫn cho space khác.
        let mut policy = small_policy(100, 100);
        policy.max_outstanding_per_device_space = 1;
        policy.max_outstanding_per_account = 1;
        let mut agg = fx.agg_with(policy);
        let binding = fx.binding(TicketOperation::Read);
        fx.issue_ok(&mut agg, binding, 10);
        let mut extra = fx.binding(TicketOperation::Read);
        extra.space_id = SpaceId::new();
        extra.device_id = DeviceId::new();
        assert_eq!(
            fx.issue(&mut agg, extra, 10).map(|_| ()),
            Err(AccessTicketError::OutstandingLimit)
        );
        consume_ok(&mut agg, binding, 1, 11);
        agg.finish(
            TicketOperationId::new(),
            binding.ticket_id,
            TicketFinishEnd::Completed,
            at(11),
        )
        .expect("finish");
        fx.issue_ok(&mut agg, extra, 11);
        // Tần suất trượt trần 1: mốc cấp rời cửa sổ đúng +60.
        let mut policy = small_policy(400, 2000);
        policy.max_issued_per_minute = 1;
        let mut agg = fx.agg_with(policy);
        for (issued_at, blocked_at, next_at) in [(10_i64, 69_i64, 70_i64), (70, 129, 130)] {
            let binding = fx.binding(TicketOperation::Read);
            fx.issue_ok(&mut agg, binding, issued_at);
            consume_ok(
                &mut agg,
                binding,
                u8::try_from(issued_at / 10).expect("challenge"),
                issued_at,
            );
            agg.finish(
                TicketOperationId::new(),
                binding.ticket_id,
                TicketFinishEnd::Completed,
                at(issued_at),
            )
            .expect("finish");
            assert_eq!(
                fx.issue(&mut agg, fx.binding(TicketOperation::Read), blocked_at)
                    .map(|_| ()),
                Err(AccessTicketError::IssueRateLimit)
            );
            if next_at == 70 {
                continue;
            }
            fx.issue_ok(&mut agg, fx.binding(TicketOperation::Read), next_at);
        }
        // Vé đã hết hạn/ân hạn vẫn tính tần suất trong cửa sổ;
        // từ chối outstanding không tính tần suất.
        let mut policy = small_policy(400, 2000);
        policy.max_issued_per_minute = 2;
        let mut agg = fx.agg_with(policy);
        fx.issue_ok(&mut agg, fx.binding(TicketOperation::Read), 10);
        fx.issue_ok(&mut agg, fx.binding(TicketOperation::Read), 10);
        agg.mark_revocation(
            TicketOperationId::new(),
            RevocationScope::Member { space_id: fx.space },
            fence(),
            at(11),
            &[],
            at(11),
        )
        .expect("mark");
        let mut reopened = fx.binding(TicketOperation::Read);
        reopened.fence.membership_version = MembershipVersion::from_raw(2).expect("v");
        assert_eq!(
            fx.issue(&mut agg, reopened, 12).map(|_| ()),
            Err(AccessTicketError::IssueRateLimit)
        );
        agg.observe_time(at(100)).expect("observe");
        fx.issue_ok(&mut agg, reopened, 100);
        let mut policy = small_policy(100, 100);
        policy.max_outstanding_per_device_space = 1;
        policy.max_outstanding_per_account = 1;
        policy.max_issued_per_minute = 3;
        let mut agg = fx.agg_with(policy);
        let first = fx.binding(TicketOperation::Read);
        fx.issue_ok(&mut agg, first, 10);
        assert_eq!(
            fx.issue(&mut agg, fx.binding(TicketOperation::Read), 10)
                .map(|_| ()),
            Err(AccessTicketError::OutstandingLimit)
        );
        consume_ok(&mut agg, first, 1, 11);
        agg.finish(
            TicketOperationId::new(),
            first.ticket_id,
            TicketFinishEnd::Completed,
            at(11),
        )
        .expect("finish");
        let second = fx.binding(TicketOperation::Read);
        fx.issue_ok(&mut agg, second, 11);
        consume_ok(&mut agg, second, 2, 12);
        agg.finish(
            TicketOperationId::new(),
            second.ticket_id,
            TicketFinishEnd::Completed,
            at(12),
        )
        .expect("finish");
        // Chỉ 2 lần cấp thật trong cửa sổ: lần ba được, lần bốn chặn.
        let third = fx.binding(TicketOperation::Read);
        fx.issue_ok(&mut agg, third, 12);
        consume_ok(&mut agg, third, 3, 12);
        agg.finish(
            TicketOperationId::new(),
            third.ticket_id,
            TicketFinishEnd::Completed,
            at(12),
        )
        .expect("finish");
        assert_eq!(
            fx.issue(&mut agg, fx.binding(TicketOperation::Read), 12)
                .map(|_| ()),
            Err(AccessTicketError::IssueRateLimit)
        );
    }

    #[test]
    fn qa_rehydrate_corrupt_matrix_and_valid_boundaries() {
        let fx = Fx::new();
        let (agg, _done, _grace) = rich_agg(&fx);
        // Sàn generation đúng bằng lịch sử; khoảng sequence trống
        // hợp lệ; now đúng last_event hợp lệ, trước một giây hỏng.
        let mut record = agg.to_record();
        record.next_sequence = 100;
        AccountAccessTickets::rehydrate(record, expected(&fx), at(14))
            .expect("rehydrate sequence gap");
        assert_eq!(
            AccountAccessTickets::rehydrate(agg.to_record(), expected(&fx), at(13)).map(|_| ()),
            Err(AccessTicketError::InvalidRecord)
        );
        let corruptions: Vec<fn(&mut AccountAccessTicketsRecord)> = vec![
            |r| r.generation = 6,
            |r| r.next_sequence = 6,
            |r| r.created_at = at(11),
            |r| r.entries.swap(0, 1),
            |r| {
                if let Some(consume) = &mut r.entries[1].consume {
                    consume.sequence = 5;
                }
            },
            |r| {
                if let Some(finish) = &mut r.entries[0].finish {
                    finish.sequence = 3;
                }
            },
            |r| {
                let mut f = fence();
                f.policy_version = PolicyVersion::new(0);
                r.marks[0].fence = RevocationFence::Space(f);
            },
            |r| {
                let charge = r.marks[0].charges[0];
                r.marks[0].charges.push(charge);
            },
            |r| r.marks[0].charges[0].space_id = SpaceId::new(),
            |r| {
                r.marks[0].charges[0].membership_version =
                    MembershipVersion::from_raw(2).expect("v");
            },
            |r| r.marks[0].charges[0].epoch = Epoch::from_raw(2).expect("e"),
            |r| r.marks[0].charges[0].bytes = ByteCount::new(101),
            |r| r.marks[0].scope = RevocationScope::Account,
            |r| {
                if let Some(consume) = &mut r.entries[0].consume {
                    consume.proof_of_possession.observed_at = at(9);
                }
            },
            |r| {
                if let Some(consume) = &mut r.entries[0].consume {
                    consume.proof_of_possession.valid_until = consume.consumed_at;
                }
            },
            |r| {
                if let Some(consume) = &mut r.entries[0].consume {
                    consume.proof_of_possession.valid_until = at(11 + 91);
                }
            },
            |r| {
                r.entries[0].state = TicketState::InFlight {
                    consumed_at: at(12),
                };
            },
            |r| {
                if let Some(finish) = &mut r.entries[0].finish {
                    finish.end = TicketFinishEnd::AbortedClient;
                }
            },
        ];
        for corrupt in corruptions {
            let mut record = agg.to_record();
            corrupt(&mut record);
            assert_eq!(
                AccountAccessTickets::rehydrate(record, expected(&fx), at(20)).map(|_| ()),
                Err(AccessTicketError::InvalidRecord)
            );
        }
        // Dấu không theo thứ tự sequence; served giảm dần.
        let mut agg = fx.agg();
        let first = fx.binding(TicketOperation::Read);
        let second = fx.binding(TicketOperation::Read);
        fx.issue_ok(&mut agg, first, 10);
        fx.issue_ok(&mut agg, second, 10);
        consume_ok(&mut agg, first, 1, 11);
        consume_ok(&mut agg, second, 2, 11);
        agg.mark_revocation(
            TicketOperationId::new(),
            RevocationScope::Member { space_id: fx.space },
            fence(),
            at(12),
            &[
                (first.ticket_id, ByteCount::new(10)),
                (second.ticket_id, ByteCount::new(20)),
            ],
            at(12),
        )
        .expect("mark");
        agg.mark_revocation(
            TicketOperationId::new(),
            RevocationScope::Device {
                device_id: fx.device,
            },
            fence(),
            at(13),
            &[
                (first.ticket_id, ByteCount::new(10)),
                (second.ticket_id, ByteCount::new(20)),
            ],
            at(13),
        )
        .expect("second mark");
        AccountAccessTickets::rehydrate(agg.to_record(), expected(&fx), at(13))
            .expect("rehydrate two marks");
        let mut record = agg.to_record();
        record.marks.swap(0, 1);
        assert_eq!(
            AccountAccessTickets::rehydrate(record, expected(&fx), at(13)).map(|_| ()),
            Err(AccessTicketError::InvalidRecord)
        );
        let mut record = agg.to_record();
        record.marks[0].served.reverse();
        assert_eq!(
            AccountAccessTickets::rehydrate(record, expected(&fx), at(13)).map(|_| ()),
            Err(AccessTicketError::InvalidRecord)
        );
        // Thiếu charge trên một trong hai dấu ân hạn là hỏng.
        let mut record = agg.to_record();
        record.marks[1].charges.clear();
        assert_eq!(
            AccountAccessTickets::rehydrate(record, expected(&fx), at(13)).map(|_| ()),
            Err(AccessTicketError::InvalidRecord)
        );
        // Biên trạng thái ±1: hợp lệ tại biên, hỏng qua biên.
        let mut agg = fx.agg();
        let binding = fx.binding(TicketOperation::Read);
        fx.issue_ok(&mut agg, binding, 10);
        consume_ok(&mut agg, binding, 1, 99);
        AccountAccessTickets::rehydrate(agg.to_record(), expected(&fx), at(99))
            .expect("rehydrate consume expires-1");
        let mut record = agg.to_record();
        if let Some(consume) = &mut record.entries[0].consume {
            consume.consumed_at = at(100);
        }
        record.entries[0].state = TicketState::InFlight {
            consumed_at: at(100),
        };
        record.last_event_at = at(100);
        assert_eq!(
            AccountAccessTickets::rehydrate(record, expected(&fx), at(100)).map(|_| ()),
            Err(AccessTicketError::InvalidRecord)
        );
        let mut agg = fx.agg();
        let binding = fx.binding(TicketOperation::Read);
        fx.issue_ok(&mut agg, binding, 10);
        consume_ok(&mut agg, binding, 1, 11);
        agg.finish(
            TicketOperationId::new(),
            binding.ticket_id,
            TicketFinishEnd::Completed,
            at(99),
        )
        .expect("finish expires-1");
        AccountAccessTickets::rehydrate(agg.to_record(), expected(&fx), at(99))
            .expect("rehydrate completed expires-1");
        let mut record = agg.to_record();
        record.entries[0].state = TicketState::Completed {
            finished_at: at(100),
        };
        if let Some(finish) = &mut record.entries[0].finish {
            finish.finished_at = at(100);
        }
        record.last_event_at = at(100);
        assert_eq!(
            AccountAccessTickets::rehydrate(record, expected(&fx), at(100)).map(|_| ()),
            Err(AccessTicketError::InvalidRecord)
        );
        let mut agg = fx.agg();
        let binding = fx.binding(TicketOperation::Read);
        fx.issue_ok(&mut agg, binding, 10);
        consume_ok(&mut agg, binding, 1, 11);
        agg.finish(
            TicketOperationId::new(),
            binding.ticket_id,
            TicketFinishEnd::Completed,
            at(100),
        )
        .expect("finish deadline");
        AccountAccessTickets::rehydrate(agg.to_record(), expected(&fx), at(100))
            .expect("rehydrate deadline at expiry");
        let mut record = agg.to_record();
        record.entries[0].state = TicketState::Aborted {
            cause: TicketAbortCause::Deadline,
            finished_at: at(99),
        };
        if let Some(finish) = &mut record.entries[0].finish {
            finish.finished_at = at(99);
        }
        assert_eq!(
            AccountAccessTickets::rehydrate(record, expected(&fx), at(100)).map(|_| ()),
            Err(AccessTicketError::InvalidRecord)
        );
        let mut agg = fx.agg();
        let binding = fx.binding(TicketOperation::Read);
        fx.issue_ok(&mut agg, binding, 10);
        agg.observe_time(at(100)).expect("observe");
        AccountAccessTickets::rehydrate(agg.to_record(), expected(&fx), at(100))
            .expect("rehydrate expired at expiry");
        let mut record = agg.to_record();
        record.entries[0].state = TicketState::Expired {
            observed_at: at(99),
        };
        record.last_event_at = at(99);
        assert_eq!(
            AccountAccessTickets::rehydrate(record, expected(&fx), at(99)).map(|_| ()),
            Err(AccessTicketError::InvalidRecord)
        );
        // Destructive fingerprint trong bản ghi: thiếu/thừa/lệch fence.
        let mut agg = fx.agg();
        let overwrite = fx.binding(TicketOperation::Overwrite);
        fx.issue_ok(&mut agg, overwrite, 10);
        consume_ok(&mut agg, overwrite, 1, 11);
        let mut record = agg.to_record();
        if let Some(consume) = &mut record.entries[0].consume {
            consume.destructive = None;
        }
        assert_eq!(
            AccountAccessTickets::rehydrate(record, expected(&fx), at(11)).map(|_| ()),
            Err(AccessTicketError::InvalidRecord)
        );
        let mut record = agg.to_record();
        if let Some(consume) = &mut record.entries[0].consume
            && let Some(fields) = &mut consume.destructive
        {
            fields.current_fence.manifest_version = ManifestVersion::from_raw(2).expect("v");
        }
        assert_eq!(
            AccountAccessTickets::rehydrate(record, expected(&fx), at(11)).map(|_| ()),
            Err(AccessTicketError::InvalidRecord)
        );
        let mut agg = fx.agg();
        let read = fx.binding(TicketOperation::Read);
        fx.issue_ok(&mut agg, read, 10);
        consume_ok(&mut agg, read, 1, 11);
        let mut record = agg.to_record();
        if let Some(consume) = &mut record.entries[0].consume {
            consume.destructive = Some(destructive(read, 11).fields);
        }
        assert_eq!(
            AccountAccessTickets::rehydrate(record, expected(&fx), at(11)).map(|_| ()),
            Err(AccessTicketError::InvalidRecord)
        );
        // Tần suất lịch sử biên ±1 khi dựng lại.
        let mut policy = small_policy(400, 2000);
        policy.max_issued_per_minute = 1;
        let mut agg = fx.agg_with(policy);
        fx.issue_ok(&mut agg, fx.binding(TicketOperation::Read), 10);
        fx.issue_ok(&mut agg, fx.binding(TicketOperation::Read), 70);
        AccountAccessTickets::rehydrate(
            agg.to_record(),
            ExpectedAccessTicketsBinding {
                account_id: fx.account,
                policy,
            },
            at(70),
        )
        .expect("rehydrate rate window edge");
        let mut record = agg.to_record();
        record.entries[1].issued_at = at(69);
        record.entries[1].expires_at = at(159);
        assert_eq!(
            AccountAccessTickets::rehydrate(
                record,
                ExpectedAccessTicketsBinding {
                    account_id: fx.account,
                    policy,
                },
                at(70),
            )
            .map(|_| ()),
            Err(AccessTicketError::InvalidRecord)
        );
    }

    #[test]
    fn qa_overflow_mark_observe_retries_and_reserved_saturation() {
        let fx = Fx::new();
        // Generation cực đại: mutation thật tràn không mutate,
        // NoChange và thử lại exact vẫn được.
        let mut agg = fx.agg();
        let binding = fx.binding(TicketOperation::Read);
        let issue_op = TicketOperationId::new();
        fx.issue_op(&mut agg, issue_op, binding, 10).expect("issue");
        let mut record = agg.to_record();
        record.generation = u64::MAX;
        let mut agg = AccountAccessTickets::rehydrate(record, expected(&fx), at(10))
            .expect("rehydrate generation max");
        assert_eq!(
            agg.observe_time(at(50)).expect("observe nochange"),
            AccessTicketOutcome::NoChange
        );
        assert!(matches!(
            fx.issue_op(&mut agg, issue_op, binding, 50)
                .expect("issue retry generation max"),
            AccessTicketOutcome::AlreadyApplied { .. }
        ));
        assert_eq!(
            agg.mark_revocation(
                TicketOperationId::new(),
                RevocationScope::Account,
                fence(),
                at(50),
                &[],
                at(50),
            )
            .map(|_| ()),
            Err(AccessTicketError::Overflow)
        );
        assert_eq!(state_of(&agg, binding), TicketState::Issued);
        assert_eq!(agg.revocation_mark_count(), 0);
        assert_eq!(
            agg.observe_time(at(100)).map(|_| ()),
            Err(AccessTicketError::Overflow)
        );
        assert_eq!(state_of(&agg, binding), TicketState::Issued);
        assert_eq!(agg.generation(), u64::MAX);
        // Sequence cực đại: dấu tràn không cắt vé; observe/purge
        // không cần sequence nên vẫn chạy.
        let mut agg = fx.agg();
        let binding = fx.binding(TicketOperation::Read);
        fx.issue_ok(&mut agg, binding, 10);
        let mut record = agg.to_record();
        record.next_sequence = u64::MAX;
        let mut agg = AccountAccessTickets::rehydrate(record, expected(&fx), at(10))
            .expect("rehydrate sequence max");
        assert_eq!(
            agg.mark_revocation(
                TicketOperationId::new(),
                RevocationScope::Account,
                fence(),
                at(11),
                &[],
                at(11),
            )
            .map(|_| ()),
            Err(AccessTicketError::Overflow)
        );
        assert_eq!(state_of(&agg, binding), TicketState::Issued);
        assert_eq!(agg.revocation_mark_count(), 0);
        agg.observe_time(at(100)).expect("observe sequence max");
        assert!(matches!(
            agg.purge_terminal(at(100)).expect("purge sequence max"),
            AccessTicketOutcome::Applied { .. }
        ));
        // Generation MAX-1: một mutation thật tới MAX, mutation
        // thật kế tiếp tràn.
        let agg = fx.agg();
        let mut record = agg.to_record();
        record.generation = u64::MAX - 1;
        let mut agg = AccountAccessTickets::rehydrate(record, expected(&fx), at(0))
            .expect("rehydrate generation max-1");
        agg.mark_revocation(
            TicketOperationId::new(),
            RevocationScope::AccountUnlock,
            fence(),
            at(1),
            &[],
            at(1),
        )
        .expect("mark to generation max");
        assert_eq!(agg.generation(), u64::MAX);
        assert_eq!(
            agg.mark_revocation(
                TicketOperationId::new(),
                RevocationScope::AccountUnlock,
                fence(),
                at(2),
                &[],
                at(2),
            )
            .map(|_| ()),
            Err(AccessTicketError::Overflow)
        );
        assert_eq!(agg.revocation_mark_count(), 1);
        // Tổng đặt chỗ bão hòa ở cực trị thay vì wrap/panic.
        let mut agg = fx.agg();
        for (sequence, bytes) in [(1_u64, u64::MAX - 10), (2, 100)] {
            agg.marks.push(RevocationMark {
                sequence,
                operation_id: TicketOperationId::new(),
                scope: RevocationScope::Member { space_id: fx.space },
                fence: RevocationFence::Space(fence()),
                committed_at: at(0),
                recorded_at: at(0),
                served: Vec::new(),
                charges: vec![PostRevocationChargeRecord {
                    ticket_id: TicketId::new(),
                    device_id: fx.device,
                    space_id: fx.space,
                    membership_version: MembershipVersion::INITIAL,
                    epoch: Epoch::INITIAL,
                    bytes: ByteCount::new(bytes),
                }],
            });
        }
        assert_eq!(agg.post_revocation_reserved(), ByteCount::new(u64::MAX));
        assert_eq!(
            agg.post_revocation_reserved_for_key(
                fx.device,
                fx.space,
                MembershipVersion::INITIAL,
                Epoch::INITIAL
            ),
            ByteCount::new(u64::MAX)
        );
    }
}
