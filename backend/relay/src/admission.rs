//! Nhận phiên relay và ngân sách byte trên dây
//! (CTO-TRANSFER-01 mục 8, residual mục 16 #17).
//!
//! Domain [`duovault_domain::vault_transfer`] sở hữu
//! pha/TTL/cleanup của lần chuyển két; module này chỉ quyết
//! **nhận phiên** theo trần phiên và **ngân sách byte trên
//! dây** (gồm retry — khác `sent/received_bytes` tiến trình
//! của domain): relay realtime tối đa 3 phiên/86.400
//! giây/tài khoản, lưu tạm tối đa 3 phiên/30 ngày/tài khoản
//! và 1 phiên lưu tạm active/tài khoản, trần gói bằng khai
//! báo +5% +16 MiB, ngân sách phiên relay realtime bằng trần
//! gói +10% cho retry phần đã xác minh (lưu tạm không có
//! +10%). Số lấy từ [`duovault_domain::cto_policy`]. Không giữ
//! ciphertext, không ghép cặp, không xóa vật lý, không
//! route/provider/crypto. Dữ liệu trong test là dữ liệu giả.
//!
//! # Hợp đồng tầng gọi và residual ghi rõ
//!
//! - Khai báo dung lượng két ciphertext là đầu vào tầng gọi;
//!   xác minh/chống khai khống chưa chốt (CTO mục 16 residual
//!   a) — code này **không** tuyên bố chống khai khống.
//! - Làm tròn xuống ở +5%/+10% là lựa chọn Tech Lead vì CTO
//!   không ghi cách làm tròn; đây là cách tính, không phải hạn
//!   mức mới, chờ CTO ratify.
//! - Hai kênh đếm tách riêng (relay realtime 3/24h không ăn
//!   trần lưu tạm 3/30d và ngược lại, đọc theo AC-34); chờ CTO
//!   ratify.
//! - Phiên đã nhận tính vào trần bất kể kết cục (hủy/thất bại
//!   vẫn tính, chống vòng lặp hủy-tạo lại); admission bị từ
//!   chối không tính. Sổ này là sổ theo tài khoản phía tầng
//!   gọi phải bền hóa/đồng bộ nhất quán — module thuần không
//!   tự nguyên tử qua nhiều instance.
//! - [`Admission`] chỉ phát đúng một lần ở lần nhận đầu
//!   ([`AdmissionOutcome::Admitted`]) và tiêu hao khi dựng
//!   [`SessionByteMeter`]. Thử lại exact trả
//!   [`AdmissionOutcome::AlreadyAdmitted`] **không mang
//!   payload khả năng nào** (không giấy nhận, không kiểu dựng
//!   được meter): mint lại giấy nhận là cấp meter mới reset
//!   ngân sách byte và lách slot lưu tạm. Mất
//!   `Admission`/meter là phiên không đo được nữa — muốn
//!   truyền lại phải dùng `transfer_id` mới và tính trần
//!   (fail-closed). Khôi phục/gắn lại meter đã bền hóa (giữ
//!   nguyên `used`) khi reconnect/restart thuộc tầng
//!   endpoint/persistence sau, không giải quyết bằng mint
//!   lại ở lõi thuần này.
//! - Đồng hồ là `now` giờ server tầng gọi truyền; rollback bị
//!   từ chối fail-closed.
//!
//! Admission/meter/sổ không `Clone`/`Serialize`, `Debug` che
//! toàn bộ giá trị/định danh, lỗi ra ngoài chỉ
//! [`RelayAdmissionError::public_code`] generic duy nhất
//! `vault.transfer_not_available`.
//!
//! ```compile_fail
//! use duovault_relay::admission::Admission;
//! fn assert_clone<T: Clone>() {}
//! assert_clone::<Admission>();
//! ```
//!
//! ```compile_fail
//! use duovault_relay::admission::Admission;
//! fn assert_serialize<T: serde::Serialize>() {}
//! assert_serialize::<Admission>();
//! ```
//!
//! ```compile_fail
//! use duovault_relay::admission::SessionByteMeter;
//! fn assert_clone<T: Clone>() {}
//! assert_clone::<SessionByteMeter>();
//! ```
//!
//! ```compile_fail
//! use duovault_relay::admission::SessionByteMeter;
//! fn assert_serialize<T: serde::Serialize>() {}
//! assert_serialize::<SessionByteMeter>();
//! ```
//!
//! ```compile_fail
//! use duovault_relay::admission::RelayAdmissionLedger;
//! fn assert_clone<T: Clone>() {}
//! assert_clone::<RelayAdmissionLedger>();
//! ```
//!
//! ```compile_fail
//! use duovault_relay::admission::RelayAdmissionLedger;
//! fn assert_serialize<T: serde::Serialize>() {}
//! assert_serialize::<RelayAdmissionLedger>();
//! ```

use std::fmt;

use duovault_domain::cto_policy::{
    RELAY_PACKAGE_CAP_FIXED_BYTES, RELAY_PACKAGE_CAP_PERCENT,
    RELAY_REALTIME_MAX_SESSIONS_PER_WINDOW, RELAY_REALTIME_RETRY_PERCENT,
    RELAY_REALTIME_WINDOW_SECS, RELAY_STORE_FORWARD_MAX_ACTIVE_SESSIONS,
    RELAY_STORE_FORWARD_MAX_SESSIONS_PER_WINDOW, RELAY_STORE_FORWARD_WINDOW_SECS,
};
use duovault_domain::ids::{AccountId, VaultTransferId};
use duovault_domain::invite::UnixSeconds;
use duovault_domain::vault_transfer::VaultTransferChannel;

const PUBLIC_CODE: &str = "vault.transfer_not_available";

macro_rules! redacted_debug {
    ($($name:ty),+ $(,)?) => {$(
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), " { .. }"))
            }
        }
    )+};
}

/// Getter `Copy` cùng tên trường: một định nghĩa duy nhất thay
/// vì chép từng getter giống hệt ở các kiểu liên quan (getter
/// có doc riêng vẫn viết tường minh).
macro_rules! copy_getters {
    ($name:ident; $($field:ident: $ty:ty),+ $(,)?) => {
        impl $name {
            $(
                #[must_use]
                pub const fn $field(&self) -> $ty {
                    self.$field
                }
            )+
        }
    };
}

/// Lỗi admission nội bộ, phân biệt lý do cho phía server/test;
/// ra ngoài chỉ [`RelayAdmissionError::public_code`] generic
/// duy nhất, `Display`/`Debug` che, không lộ định danh.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum RelayAdmissionError {
    /// Đồng hồ server đi lùi so với mốc đã quan sát.
    ClockRollback,
    /// Khai báo dung lượng bằng 0 hoặc trần gói/ngân sách tràn
    /// `u64` (fail-closed, không wrap/saturate).
    InvalidDeclaredBytes,
    /// Kênh cục bộ không qua relay.
    UnsupportedChannel,
    /// Đã chạm trần phiên của kênh trong cửa sổ trượt.
    SessionLimitReached,
    /// Slot lưu tạm active đang bị phiên khác giữ.
    StoreForwardSlotOccupied,
    /// Cùng `transfer_id` đã nhận với thông số khác.
    TransferConflict,
    /// Giải phóng slot lưu tạm không phải của phiên đang giữ
    /// (sai id hoặc đã giải phóng); không giải phóng hộ.
    StoreForwardSlotNotHeld,
    /// Chunk byte bằng 0.
    InvalidChunk,
    /// Chunk làm vượt ngân sách byte của phiên; toàn bộ chunk
    /// bị từ chối, trạng thái không đổi.
    ByteBudgetExceeded,
}

impl RelayAdmissionError {
    /// Mã lỗi công khai duy nhất được phép trả ra ngoài, giống
    /// nhau cho mọi biến thể.
    #[must_use]
    pub const fn public_code(self) -> &'static str {
        PUBLIC_CODE
    }
}

impl fmt::Display for RelayAdmissionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("vault transfer not available")
    }
}

impl std::error::Error for RelayAdmissionError {}

redacted_debug!(RelayAdmissionError);

/// Trần gói relay từ dung lượng két ciphertext khai báo:
/// `declared + floor(declared * 5 / 100) + 16 MiB`, mọi cộng
/// đều checked. `declared == 0` hoặc tràn `u64` trả `None`
/// (không nhận gói không khai báo). Làm tròn xuống chờ CTO
/// ratify (xem doc module).
#[must_use]
pub fn package_cap_bytes(declared_vault_ciphertext_bytes: u64) -> Option<u64> {
    if declared_vault_ciphertext_bytes == 0 {
        return None;
    }
    declared_vault_ciphertext_bytes
        .checked_add(percent_uplift(
            declared_vault_ciphertext_bytes,
            RELAY_PACKAGE_CAP_PERCENT,
        )?)?
        .checked_add(RELAY_PACKAGE_CAP_FIXED_BYTES)
}

/// `floor(base * percent / 100)` tính không tràn: `base =
/// 100q + r` nên phần trăm là `q * percent + floor(r * percent
/// / 100)`, mọi bước đều checked.
fn percent_uplift(base: u64, percent: u32) -> Option<u64> {
    let percent = u64::from(percent);
    (base / 100)
        .checked_mul(percent)?
        .checked_add(base % 100 * percent / 100)
}

/// Ngân sách byte trên dây của một phiên theo kênh: relay
/// realtime bằng trần gói + `floor(cap * 10 / 100)` cho retry
/// phần đã xác minh, lưu tạm bằng đúng trần gói (không
/// +10%), kênh cục bộ không qua relay nên `None`. Khai báo 0
/// hoặc tràn `u64` trả `None`.
#[must_use]
pub fn session_byte_budget(
    channel: VaultTransferChannel,
    declared_vault_ciphertext_bytes: u64,
) -> Option<u64> {
    let cap = package_cap_bytes(declared_vault_ciphertext_bytes)?;
    match channel {
        VaultTransferChannel::Local => None,
        VaultTransferChannel::StoreAndForward => Some(cap),
        // Tính theo hằng phần trăm retry để không lệch nếu
        // CTO đổi số.
        VaultTransferChannel::RealtimeRelay => {
            cap.checked_add(percent_uplift(cap, RELAY_REALTIME_RETRY_PERCENT)?)
        }
    }
}

/// Giấy nhận một phiên relay: trần gói + ngân sách byte trên
/// dây của đúng phiên đó. Chỉ phát đúng một lần ở lần nhận
/// đầu ([`AdmissionOutcome::Admitted`]); thử lại exact không
/// mint lại giấy nhận này. Không `Clone`/`Serialize`,
/// `Debug` che; tiêu hao khi dựng [`SessionByteMeter`].
pub struct Admission {
    transfer_id: VaultTransferId,
    channel: VaultTransferChannel,
    package_cap_bytes: u64,
    session_byte_budget: u64,
}

redacted_debug!(Admission);

copy_getters!(Admission;
    transfer_id: VaultTransferId,
    channel: VaultTransferChannel,
    package_cap_bytes: u64,
    session_byte_budget: u64
);

/// Kết cục một lần xin nhận phiên.
pub enum AdmissionOutcome {
    /// Phiên mới được nhận và đã tính vào trần.
    Admitted(Admission),
    /// Thử lại exact cùng `transfer_id + channel + declared`
    /// của phiên đã nhận; không đếm lại vào trần, không chiếm
    /// lại slot lưu tạm và **không mang payload khả năng
    /// nào** — không dựng được [`SessionByteMeter`] mới từ
    /// biến thể này. Giấy nhận chỉ phát đúng một lần ở
    /// [`AdmissionOutcome::Admitted`].
    AlreadyAdmitted,
}

redacted_debug!(AdmissionOutcome);

#[derive(Clone, Copy, PartialEq, Eq)]
struct AdmissionRecord {
    transfer_id: VaultTransferId,
    channel: VaultTransferChannel,
    declared_bytes: u64,
    admitted_at: UnixSeconds,
}

/// Sổ admission relay của một tài khoản: bản ghi phiên đã
/// nhận `(transfer_id, channel, declared, admitted_at)` cộng
/// slot lưu tạm active. Không `Clone`/`Serialize`/`Default`,
/// `Debug` che.
pub struct RelayAdmissionLedger {
    account_id: AccountId,
    records: Vec<AdmissionRecord>,
    active_store_forward: Option<VaultTransferId>,
    last_observed: Option<UnixSeconds>,
}

redacted_debug!(RelayAdmissionLedger);

copy_getters!(RelayAdmissionLedger;
    account_id: AccountId
);

impl RelayAdmissionLedger {
    /// Sổ rỗng cho một tài khoản (genesis phía tầng gọi khi
    /// tài khoản lần đầu dùng relay).
    #[must_use]
    pub fn new(account_id: AccountId) -> Self {
        Self {
            account_id,
            records: Vec::new(),
            active_store_forward: None,
            last_observed: None,
        }
    }

    fn observe_clock(&mut self, now: UnixSeconds) -> Result<(), RelayAdmissionError> {
        if let Some(last) = self.last_observed
            && now < last
        {
            return Err(RelayAdmissionError::ClockRollback);
        }
        self.last_observed = Some(now);
        Ok(())
    }

    fn admission_for(
        transfer_id: VaultTransferId,
        channel: VaultTransferChannel,
        declared_bytes: u64,
    ) -> Result<Admission, RelayAdmissionError> {
        let package_cap_bytes =
            package_cap_bytes(declared_bytes).ok_or(RelayAdmissionError::InvalidDeclaredBytes)?;
        let session_byte_budget = session_byte_budget(channel, declared_bytes)
            .ok_or(RelayAdmissionError::InvalidDeclaredBytes)?;
        Ok(Admission {
            transfer_id,
            channel,
            package_cap_bytes,
            session_byte_budget,
        })
    }

    /// Xin nhận một phiên relay tại `now` (giờ server).
    ///
    /// Cửa sổ trượt nửa mở `(now - window, now]`: bản ghi tại
    /// đúng `now - window` không tính, tại `now` tính. Hai
    /// kênh đếm tách riêng; phiên đã nhận tính vào trần bất kể
    /// kết cục, admission bị từ chối không tính. Thử lại exact
    /// cùng `transfer_id + channel + declared` trả
    /// [`AdmissionOutcome::AlreadyAdmitted`] không payload,
    /// không đếm lại, không chiếm lại slot lưu tạm và không
    /// cấp thêm khả năng nào: [`Admission`] chỉ phát đúng một
    /// lần ở lần nhận đầu, mất giấy nhận/meter là phiên chết
    /// và truyền lại phải dùng `transfer_id` mới tính trần
    /// (khôi phục meter đã bền hóa thuộc tầng persistence,
    /// xem doc module). Cùng `transfer_id` khác thông số là
    /// xung đột. Lưu tạm còn bị chặn khi slot active đang bị
    /// phiên khác giữ, kể cả khi trần cửa sổ chưa chạm.
    ///
    /// # Errors
    ///
    /// [`RelayAdmissionError`] theo lý do nội bộ; ra ngoài chỉ
    /// `public_code` generic.
    pub fn admit(
        &mut self,
        now: UnixSeconds,
        transfer_id: VaultTransferId,
        channel: VaultTransferChannel,
        declared_vault_ciphertext_bytes: u64,
    ) -> Result<AdmissionOutcome, RelayAdmissionError> {
        self.observe_clock(now)?;
        if let Some(record) = self
            .records
            .iter()
            .find(|record| record.transfer_id == transfer_id)
        {
            if record.channel == channel && record.declared_bytes == declared_vault_ciphertext_bytes
            {
                return Ok(AdmissionOutcome::AlreadyAdmitted);
            }
            return Err(RelayAdmissionError::TransferConflict);
        }
        let (window_secs, max_sessions) = match channel {
            VaultTransferChannel::Local => {
                return Err(RelayAdmissionError::UnsupportedChannel);
            }
            VaultTransferChannel::RealtimeRelay => (
                RELAY_REALTIME_WINDOW_SECS,
                RELAY_REALTIME_MAX_SESSIONS_PER_WINDOW,
            ),
            VaultTransferChannel::StoreAndForward => (
                RELAY_STORE_FORWARD_WINDOW_SECS,
                RELAY_STORE_FORWARD_MAX_SESSIONS_PER_WINDOW,
            ),
        };
        let admission = Self::admission_for(transfer_id, channel, declared_vault_ciphertext_bytes)?;
        // Biên dưới cửa sổ nửa mở; `now - window` tràn dưới
        // i64 nghĩa là mọi bản ghi đều trong cửa sổ.
        let window_floor = now.get().checked_sub(window_secs);
        let in_window = self
            .records
            .iter()
            .filter(|record| record.channel == channel)
            .filter(|record| {
                window_floor.is_none_or(|floor| record.admitted_at.get() > floor)
                    && record.admitted_at <= now
            })
            .count();
        if in_window >= usize::try_from(max_sessions).unwrap_or(usize::MAX) {
            return Err(RelayAdmissionError::SessionLimitReached);
        }
        if channel == VaultTransferChannel::StoreAndForward {
            // Trần active CTO là 1; slot đơn biểu diễn đúng
            // trần đó (hằng kiểm ở cto_policy).
            debug_assert_eq!(RELAY_STORE_FORWARD_MAX_ACTIVE_SESSIONS, 1);
            if self.active_store_forward.is_some() {
                return Err(RelayAdmissionError::StoreForwardSlotOccupied);
            }
        }
        self.records.push(AdmissionRecord {
            transfer_id,
            channel,
            declared_bytes: declared_vault_ciphertext_bytes,
            admitted_at: now,
        });
        if channel == VaultTransferChannel::StoreAndForward {
            self.active_store_forward = Some(transfer_id);
        }
        Ok(AdmissionOutcome::Admitted(admission))
    }

    /// Giải phóng slot lưu tạm active; chỉ đúng phiên đang giữ
    /// slot mới giải phóng được.
    ///
    /// # Errors
    ///
    /// [`RelayAdmissionError::StoreForwardSlotNotHeld`] khi sai
    /// id hoặc slot đã giải phóng; không giải phóng hộ.
    pub fn release_store_forward(
        &mut self,
        transfer_id: VaultTransferId,
    ) -> Result<(), RelayAdmissionError> {
        if self.active_store_forward == Some(transfer_id) {
            self.active_store_forward = None;
            Ok(())
        } else {
            Err(RelayAdmissionError::StoreForwardSlotNotHeld)
        }
    }

    /// Quan sát thời gian và purge bản ghi đã ra khỏi mọi cửa
    /// sổ (`admitted_at <= now - 30 ngày`) để sổ có bound.
    /// Không purge bản ghi trong cửa sổ, không purge slot lưu
    /// tạm active và bản ghi của phiên đang giữ slot (để thử
    /// lại exact/xung đột của phiên đó vẫn nhận diện được).
    ///
    /// # Errors
    ///
    /// [`RelayAdmissionError::ClockRollback`] khi `now` lùi so
    /// với mốc đã quan sát.
    pub fn observe_time(&mut self, now: UnixSeconds) -> Result<(), RelayAdmissionError> {
        self.observe_clock(now)?;
        if let Some(floor) = now.get().checked_sub(RELAY_STORE_FORWARD_WINDOW_SECS) {
            let active = self.active_store_forward;
            self.records.retain(|record| {
                record.admitted_at.get() > floor || Some(record.transfer_id) == active
            });
        }
        Ok(())
    }
}

/// Đồng hồ byte trên dây của một phiên đã nhận: `used` đơn
/// điệu, không hoàn byte. Không `Clone`/`Serialize`, `Debug`
/// che.
pub struct SessionByteMeter {
    transfer_id: VaultTransferId,
    channel: VaultTransferChannel,
    budget_bytes: u64,
    used_bytes: u64,
}

redacted_debug!(SessionByteMeter);

copy_getters!(SessionByteMeter;
    transfer_id: VaultTransferId,
    channel: VaultTransferChannel,
    budget_bytes: u64,
    used_bytes: u64
);

impl SessionByteMeter {
    /// Dựng meter từ giấy nhận phiên; giấy nhận bị tiêu hao.
    #[must_use]
    pub fn new(admission: Admission) -> Self {
        Self {
            transfer_id: admission.transfer_id,
            channel: admission.channel,
            budget_bytes: admission.session_byte_budget,
            used_bytes: 0,
        }
    }

    /// Hạch toán `len` byte trên dây (gồm retry). Đúng bằng
    /// ngân sách được chấp nhận; vượt ngân sách thì toàn bộ
    /// chunk bị từ chối, trạng thái không đổi — tầng gọi dừng
    /// phiên và báo lý do chống lạm dụng theo CTO. Không hoàn
    /// byte.
    ///
    /// # Errors
    ///
    /// [`RelayAdmissionError::InvalidChunk`] khi `len == 0`;
    /// [`RelayAdmissionError::ByteBudgetExceeded`] khi
    /// `used + len` vượt ngân sách hoặc tràn `u64`.
    pub fn account(&mut self, len: u64) -> Result<(), RelayAdmissionError> {
        if len == 0 {
            return Err(RelayAdmissionError::InvalidChunk);
        }
        let used_bytes = self
            .used_bytes
            .checked_add(len)
            .filter(|used| *used <= self.budget_bytes)
            .ok_or(RelayAdmissionError::ByteBudgetExceeded)?;
        self.used_bytes = used_bytes;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: u64 = 1024 * 1024;

    fn ledger() -> RelayAdmissionLedger {
        RelayAdmissionLedger::new(AccountId::new())
    }

    fn admit_ok(
        ledger: &mut RelayAdmissionLedger,
        now: i64,
        channel: VaultTransferChannel,
        declared: u64,
    ) -> VaultTransferId {
        let transfer_id = VaultTransferId::new();
        match ledger.admit(UnixSeconds::new(now), transfer_id, channel, declared) {
            Ok(AdmissionOutcome::Admitted(admission)) => {
                assert_eq!(admission.transfer_id(), transfer_id);
                transfer_id
            }
            Ok(AdmissionOutcome::AlreadyAdmitted) => panic!("expected fresh admission"),
            Err(error) => panic!("expected admission, got {error:?}"),
        }
    }

    #[test]
    fn package_cap_small_large_zero_and_overflow() {
        assert_eq!(package_cap_bytes(0), None);
        // Khai báo nhỏ: floor(100 * 5 / 100) = 5.
        assert_eq!(package_cap_bytes(100), Some(100 + 5 + 16 * MIB));
        // Làm tròn xuống: floor(101 * 5 / 100) = 5, không phải 6.
        assert_eq!(package_cap_bytes(101), Some(101 + 5 + 16 * MIB));
        assert_eq!(package_cap_bytes(19), Some(19 + 16 * MIB));
        // Khai báo lớn: 1 GiB + 5% (53_687_091) + 16 MiB.
        assert_eq!(
            package_cap_bytes(1024 * MIB),
            Some(1024 * MIB + 53_687_091 + 16 * MIB)
        );
        // Tràn u64 ở mọi bước cộng đều None, không wrap.
        assert_eq!(package_cap_bytes(u64::MAX), None);
        assert_eq!(package_cap_bytes(u64::MAX - 16 * MIB), None);
    }

    #[test]
    fn session_budget_retry_uplift_only_realtime_relay() {
        let declared = 100 * MIB;
        let cap = package_cap_bytes(declared).expect("cap");
        assert_eq!(
            session_byte_budget(VaultTransferChannel::StoreAndForward, declared),
            Some(cap)
        );
        assert_eq!(
            session_byte_budget(VaultTransferChannel::RealtimeRelay, declared),
            Some(cap + cap / 10)
        );
        assert_eq!(
            session_byte_budget(VaultTransferChannel::Local, declared),
            None
        );
        assert_eq!(
            session_byte_budget(VaultTransferChannel::RealtimeRelay, 0),
            None
        );
        assert_eq!(
            session_byte_budget(VaultTransferChannel::RealtimeRelay, u64::MAX),
            None
        );
    }

    #[test]
    fn realtime_window_half_open_and_fourth_session_blocked() {
        let mut ledger = ledger();
        let declared = MIB;
        // Ba phiên tại t=0; phiên thứ tư cùng cửa sổ bị chặn.
        for _ in 0..3 {
            admit_ok(
                &mut ledger,
                0,
                VaultTransferChannel::RealtimeRelay,
                declared,
            );
        }
        assert_eq!(
            ledger
                .admit(
                    UnixSeconds::new(1),
                    VaultTransferId::new(),
                    VaultTransferChannel::RealtimeRelay,
                    declared,
                )
                .map(|_| ()),
            Err(RelayAdmissionError::SessionLimitReached)
        );
        // Admission bị từ chối không tính: tại đúng biên
        // now - 86_400 = 0, ba bản ghi t=0 ra khỏi cửa sổ nửa
        // mở nên nhận được phiên mới.
        admit_ok(
            &mut ledger,
            RELAY_REALTIME_WINDOW_SECS,
            VaultTransferChannel::RealtimeRelay,
            declared,
        );
        // Nhưng bản ghi tại đúng `now` thì tính: thêm hai phiên
        // nữa là chạm trần, phiên tiếp theo bị chặn.
        admit_ok(
            &mut ledger,
            RELAY_REALTIME_WINDOW_SECS,
            VaultTransferChannel::RealtimeRelay,
            declared,
        );
        admit_ok(
            &mut ledger,
            RELAY_REALTIME_WINDOW_SECS,
            VaultTransferChannel::RealtimeRelay,
            declared,
        );
        assert_eq!(
            ledger
                .admit(
                    UnixSeconds::new(RELAY_REALTIME_WINDOW_SECS),
                    VaultTransferId::new(),
                    VaultTransferChannel::RealtimeRelay,
                    declared,
                )
                .map(|_| ()),
            Err(RelayAdmissionError::SessionLimitReached)
        );
    }

    #[test]
    fn channels_count_separately_and_cancelled_sessions_still_count() {
        let mut ledger = ledger();
        let declared = MIB;
        // Ba phiên relay realtime chạm trần kênh đó nhưng
        // không ăn trần lưu tạm.
        for _ in 0..3 {
            admit_ok(
                &mut ledger,
                0,
                VaultTransferChannel::RealtimeRelay,
                declared,
            );
        }
        let stored = admit_ok(
            &mut ledger,
            0,
            VaultTransferChannel::StoreAndForward,
            declared,
        );
        ledger
            .release_store_forward(stored)
            .expect("release held slot");
        // Phiên lưu tạm đã kết thúc (hủy/xong) vẫn tính trần
        // 3/30d: hai phiên nữa chạm trần, phiên thứ tư bị
        // chặn dù slot active đang trống.
        for _ in 0..2 {
            let id = admit_ok(
                &mut ledger,
                1,
                VaultTransferChannel::StoreAndForward,
                declared,
            );
            ledger.release_store_forward(id).expect("release held slot");
        }
        assert_eq!(
            ledger
                .admit(
                    UnixSeconds::new(2),
                    VaultTransferId::new(),
                    VaultTransferChannel::StoreAndForward,
                    declared,
                )
                .map(|_| ()),
            Err(RelayAdmissionError::SessionLimitReached)
        );
        // Biên 30 ngày nửa mở: tại đúng t=30d, bản ghi t=0 ra
        // khỏi cửa sổ nhưng hai bản ghi t=1 còn trong, nên chỉ
        // nhận thêm được một phiên.
        admit_ok(
            &mut ledger,
            RELAY_STORE_FORWARD_WINDOW_SECS,
            VaultTransferChannel::StoreAndForward,
            declared,
        );
    }

    #[test]
    fn exact_retry_not_recounted_and_conflicting_id_rejected() {
        let mut ledger = ledger();
        let transfer_id = VaultTransferId::new();
        let declared = 2 * MIB;
        match ledger.admit(
            UnixSeconds::new(10),
            transfer_id,
            VaultTransferChannel::RealtimeRelay,
            declared,
        ) {
            Ok(AdmissionOutcome::Admitted(admission)) => {
                assert_eq!(
                    admission.package_cap_bytes(),
                    package_cap_bytes(declared).expect("cap")
                );
                assert_eq!(
                    admission.session_byte_budget(),
                    session_byte_budget(VaultTransferChannel::RealtimeRelay, declared)
                        .expect("budget")
                );
            }
            _ => panic!("expected fresh admission"),
        }
        // Thử lại exact: AlreadyAdmitted, không đếm lại — hai
        // phiên mới nữa vẫn nhận được (tổng 3), phiên thứ tư
        // mới bị chặn.
        match ledger.admit(
            UnixSeconds::new(11),
            transfer_id,
            VaultTransferChannel::RealtimeRelay,
            declared,
        ) {
            Ok(AdmissionOutcome::AlreadyAdmitted) => {}
            _ => panic!("expected AlreadyAdmitted"),
        }
        admit_ok(
            &mut ledger,
            12,
            VaultTransferChannel::RealtimeRelay,
            declared,
        );
        admit_ok(
            &mut ledger,
            13,
            VaultTransferChannel::RealtimeRelay,
            declared,
        );
        assert_eq!(
            ledger
                .admit(
                    UnixSeconds::new(14),
                    VaultTransferId::new(),
                    VaultTransferChannel::RealtimeRelay,
                    declared,
                )
                .map(|_| ()),
            Err(RelayAdmissionError::SessionLimitReached)
        );
        // Cùng id khác khai báo hoặc khác kênh là xung đột.
        assert_eq!(
            ledger
                .admit(
                    UnixSeconds::new(15),
                    transfer_id,
                    VaultTransferChannel::RealtimeRelay,
                    declared + 1,
                )
                .map(|_| ()),
            Err(RelayAdmissionError::TransferConflict)
        );
        assert_eq!(
            ledger
                .admit(
                    UnixSeconds::new(16),
                    transfer_id,
                    VaultTransferChannel::StoreAndForward,
                    declared,
                )
                .map(|_| ()),
            Err(RelayAdmissionError::TransferConflict)
        );
    }

    #[test]
    fn exact_retry_never_remints_admission_or_resets_meter() {
        let mut ledger = ledger();
        let declared = MIB;
        let transfer_id = VaultTransferId::new();
        let admission = match ledger.admit(
            UnixSeconds::new(0),
            transfer_id,
            VaultTransferChannel::RealtimeRelay,
            declared,
        ) {
            Ok(AdmissionOutcome::Admitted(admission)) => admission,
            _ => panic!("expected fresh admission"),
        };
        let budget = admission.session_byte_budget();
        let mut meter = SessionByteMeter::new(admission);
        meter.account(1_000).expect("within budget");
        // Thử lại exact nhiều lần: luôn AlreadyAdmitted không
        // payload, meter đầu tiên giữ nguyên used/ngân sách —
        // không có giấy nhận mới để dựng meter reset ngân sách.
        for now in 1..=3 {
            match ledger.admit(
                UnixSeconds::new(now),
                transfer_id,
                VaultTransferChannel::RealtimeRelay,
                declared,
            ) {
                Ok(AdmissionOutcome::AlreadyAdmitted) => {}
                _ => panic!("expected AlreadyAdmitted without payload"),
            }
            assert_eq!(meter.used_bytes(), 1_000);
            assert_eq!(meter.budget_bytes(), budget);
        }
        // Cửa sổ không đếm lại các lần thử: hai phiên phân
        // biệt nữa chạm trần 3, phiên phân biệt thứ tư bị chặn.
        admit_ok(
            &mut ledger,
            4,
            VaultTransferChannel::RealtimeRelay,
            declared,
        );
        admit_ok(
            &mut ledger,
            5,
            VaultTransferChannel::RealtimeRelay,
            declared,
        );
        assert_eq!(
            ledger
                .admit(
                    UnixSeconds::new(6),
                    VaultTransferId::new(),
                    VaultTransferChannel::RealtimeRelay,
                    declared,
                )
                .map(|_| ()),
            Err(RelayAdmissionError::SessionLimitReached)
        );
        assert_eq!(meter.used_bytes(), 1_000);
    }

    #[test]
    fn exact_retry_store_forward_does_not_reclaim_slot() {
        let mut ledger = ledger();
        let declared = MIB;
        // A nhận, giữ slot; thử lại exact khi chính A đang giữ
        // slot không cấp thêm khả năng, slot không đổi: phiên
        // lưu tạm khác vẫn bị chặn, release A vẫn được.
        let first = admit_ok(
            &mut ledger,
            0,
            VaultTransferChannel::StoreAndForward,
            declared,
        );
        match ledger.admit(
            UnixSeconds::new(1),
            first,
            VaultTransferChannel::StoreAndForward,
            declared,
        ) {
            Ok(AdmissionOutcome::AlreadyAdmitted) => {}
            _ => panic!("expected AlreadyAdmitted while holding slot"),
        }
        assert_eq!(
            ledger
                .admit(
                    UnixSeconds::new(2),
                    VaultTransferId::new(),
                    VaultTransferChannel::StoreAndForward,
                    declared,
                )
                .map(|_| ()),
            Err(RelayAdmissionError::StoreForwardSlotOccupied)
        );
        ledger.release_store_forward(first).expect("release A");
        // B nhận và chiếm slot; thử lại exact A vẫn
        // AlreadyAdmitted không payload, slot vẫn của B:
        // release A lỗi, release B được, không giấy nhận mới.
        let second = admit_ok(
            &mut ledger,
            3,
            VaultTransferChannel::StoreAndForward,
            declared,
        );
        match ledger.admit(
            UnixSeconds::new(4),
            first,
            VaultTransferChannel::StoreAndForward,
            declared,
        ) {
            Ok(AdmissionOutcome::AlreadyAdmitted) => {}
            _ => panic!("expected AlreadyAdmitted after release"),
        }
        assert_eq!(
            ledger.release_store_forward(first),
            Err(RelayAdmissionError::StoreForwardSlotNotHeld)
        );
        ledger.release_store_forward(second).expect("release B");
    }

    #[test]
    fn store_forward_single_active_slot_and_release_rules() {
        let mut ledger = ledger();
        let declared = MIB;
        let first = admit_ok(
            &mut ledger,
            0,
            VaultTransferChannel::StoreAndForward,
            declared,
        );
        // Slot active thứ hai bị chặn dù trần cửa sổ chưa chạm.
        assert_eq!(
            ledger
                .admit(
                    UnixSeconds::new(1),
                    VaultTransferId::new(),
                    VaultTransferChannel::StoreAndForward,
                    declared,
                )
                .map(|_| ()),
            Err(RelayAdmissionError::StoreForwardSlotOccupied)
        );
        // Giải phóng sai id không giải phóng hộ.
        assert_eq!(
            ledger.release_store_forward(VaultTransferId::new()),
            Err(RelayAdmissionError::StoreForwardSlotNotHeld)
        );
        ledger.release_store_forward(first).expect("release holder");
        // Giải phóng lại cùng id là lỗi.
        assert_eq!(
            ledger.release_store_forward(first),
            Err(RelayAdmissionError::StoreForwardSlotNotHeld)
        );
        // Slot trống thì nhận được phiên lưu tạm tiếp theo.
        admit_ok(
            &mut ledger,
            2,
            VaultTransferChannel::StoreAndForward,
            declared,
        );
    }

    #[test]
    fn local_channel_zero_declared_and_clock_rollback_rejected() {
        let mut ledger = ledger();
        assert_eq!(
            ledger
                .admit(
                    UnixSeconds::new(10),
                    VaultTransferId::new(),
                    VaultTransferChannel::Local,
                    MIB,
                )
                .map(|_| ()),
            Err(RelayAdmissionError::UnsupportedChannel)
        );
        assert_eq!(
            ledger
                .admit(
                    UnixSeconds::new(10),
                    VaultTransferId::new(),
                    VaultTransferChannel::RealtimeRelay,
                    0,
                )
                .map(|_| ()),
            Err(RelayAdmissionError::InvalidDeclaredBytes)
        );
        assert_eq!(
            ledger
                .admit(
                    UnixSeconds::new(9),
                    VaultTransferId::new(),
                    VaultTransferChannel::RealtimeRelay,
                    MIB,
                )
                .map(|_| ()),
            Err(RelayAdmissionError::ClockRollback)
        );
        assert_eq!(
            ledger.observe_time(UnixSeconds::new(9)),
            Err(RelayAdmissionError::ClockRollback)
        );
    }

    #[test]
    fn purge_keeps_in_window_records_and_active_slot() {
        let mut ledger = ledger();
        let declared = MIB;
        let stored = admit_ok(
            &mut ledger,
            0,
            VaultTransferChannel::StoreAndForward,
            declared,
        );
        // Quan sát trước biên 30 ngày: không purge trong cửa
        // sổ, thử lại exact vẫn AlreadyAdmitted và slot vẫn
        // bị giữ.
        ledger
            .observe_time(UnixSeconds::new(RELAY_STORE_FORWARD_WINDOW_SECS - 1))
            .expect("observe");
        match ledger.admit(
            UnixSeconds::new(RELAY_STORE_FORWARD_WINDOW_SECS - 1),
            stored,
            VaultTransferChannel::StoreAndForward,
            declared,
        ) {
            Ok(AdmissionOutcome::AlreadyAdmitted) => {}
            _ => panic!("expected AlreadyAdmitted before purge boundary"),
        }
        // Qua biên purge nhưng slot còn active: bản ghi của
        // phiên giữ slot không bị purge, slot không tự trống.
        ledger
            .observe_time(UnixSeconds::new(RELAY_STORE_FORWARD_WINDOW_SECS + 10))
            .expect("observe past boundary");
        assert_eq!(
            ledger
                .admit(
                    UnixSeconds::new(RELAY_STORE_FORWARD_WINDOW_SECS + 10),
                    VaultTransferId::new(),
                    VaultTransferChannel::StoreAndForward,
                    declared,
                )
                .map(|_| ()),
            Err(RelayAdmissionError::StoreForwardSlotOccupied)
        );
        ledger
            .release_store_forward(stored)
            .expect("release holder");
        // Sau khi giải phóng + purge, id cũ không còn xung đột
        // và cửa sổ đã trống nên nhận lại được như phiên mới.
        ledger
            .observe_time(UnixSeconds::new(RELAY_STORE_FORWARD_WINDOW_SECS + 11))
            .expect("observe after release");
        match ledger.admit(
            UnixSeconds::new(RELAY_STORE_FORWARD_WINDOW_SECS + 11),
            stored,
            VaultTransferChannel::StoreAndForward,
            declared + 1,
        ) {
            Ok(AdmissionOutcome::Admitted(_)) => {}
            _ => panic!("expected fresh admission after purge"),
        }
    }

    #[test]
    fn byte_meter_exact_budget_and_one_byte_over() {
        let mut ledger = ledger();
        let declared = MIB;
        let transfer_id = VaultTransferId::new();
        let admission = match ledger.admit(
            UnixSeconds::new(0),
            transfer_id,
            VaultTransferChannel::StoreAndForward,
            declared,
        ) {
            Ok(AdmissionOutcome::Admitted(admission)) => admission,
            _ => panic!("expected admission"),
        };
        let budget = admission.session_byte_budget();
        assert_eq!(budget, package_cap_bytes(declared).expect("cap"));
        let mut meter = SessionByteMeter::new(admission);
        assert_eq!(meter.transfer_id(), transfer_id);
        assert_eq!(meter.account(0), Err(RelayAdmissionError::InvalidChunk));
        meter.account(budget - 1).expect("within budget");
        // Vượt 1 byte: toàn bộ chunk bị từ chối, used không đổi.
        assert_eq!(
            meter.account(2),
            Err(RelayAdmissionError::ByteBudgetExceeded)
        );
        assert_eq!(meter.used_bytes(), budget - 1);
        // Đúng bằng ngân sách được chấp nhận.
        meter.account(1).expect("exactly budget");
        assert_eq!(meter.used_bytes(), budget);
        assert_eq!(
            meter.account(1),
            Err(RelayAdmissionError::ByteBudgetExceeded)
        );
        assert_eq!(
            meter.account(u64::MAX),
            Err(RelayAdmissionError::ByteBudgetExceeded)
        );
    }

    #[test]
    fn debug_redacted_and_public_code_generic() {
        let mut ledger = ledger();
        let transfer_id = VaultTransferId::new();
        let admission = match ledger.admit(
            UnixSeconds::new(0),
            transfer_id,
            VaultTransferChannel::RealtimeRelay,
            MIB,
        ) {
            Ok(AdmissionOutcome::Admitted(admission)) => admission,
            _ => panic!("expected admission"),
        };
        let id_text = transfer_id.to_string();
        assert!(!format!("{admission:?}").contains(&id_text));
        assert!(!format!("{ledger:?}").contains(&id_text));
        let meter = SessionByteMeter::new(admission);
        assert!(!format!("{meter:?}").contains(&id_text));
        for error in [
            RelayAdmissionError::ClockRollback,
            RelayAdmissionError::InvalidDeclaredBytes,
            RelayAdmissionError::UnsupportedChannel,
            RelayAdmissionError::SessionLimitReached,
            RelayAdmissionError::StoreForwardSlotOccupied,
            RelayAdmissionError::TransferConflict,
            RelayAdmissionError::StoreForwardSlotNotHeld,
            RelayAdmissionError::InvalidChunk,
            RelayAdmissionError::ByteBudgetExceeded,
        ] {
            assert_eq!(error.public_code(), "vault.transfer_not_available");
            assert_eq!(error.to_string(), "vault transfer not available");
        }
    }

    // --- Security PoC (Security Bug Hunter): khóa invariant
    // trước dữ liệu giả đối kháng; không sửa production.

    #[test]
    fn security_poc_cap_and_budget_match_u128_reference_at_boundaries() {
        // Đối chiếu công thức trần/ngân sách với tham chiếu
        // u128 độc lập tại mọi biên đáng ngờ, gồm vùng tràn:
        // kết quả phải là None đúng khi giá trị thật vượt
        // u64::MAX, không wrap/saturate/làm tròn lên.
        let declared_values = [
            1_u64,
            19,
            20,
            99,
            100,
            101,
            199,
            MIB,
            100 * MIB,
            u64::MAX / 2,
            16_000_000_000_000_000_000,
            u64::MAX - 16 * MIB,
            u64::MAX - 1,
            u64::MAX,
        ];
        for declared in declared_values {
            let cap_ref = u128::from(declared)
                + u128::from(declared) * 5 / 100
                + u128::from(RELAY_PACKAGE_CAP_FIXED_BYTES);
            let cap_expected = u64::try_from(cap_ref).ok();
            assert_eq!(
                package_cap_bytes(declared),
                cap_expected,
                "declared={declared}"
            );
            assert_eq!(
                session_byte_budget(VaultTransferChannel::StoreAndForward, declared),
                cap_expected,
                "declared={declared}"
            );
            let budget_ref = cap_ref + cap_ref * 10 / 100;
            let budget_expected = match cap_expected {
                Some(_) => u64::try_from(budget_ref).ok(),
                None => None,
            };
            assert_eq!(
                session_byte_budget(VaultTransferChannel::RealtimeRelay, declared),
                budget_expected,
                "declared={declared}"
            );
            assert_eq!(
                session_byte_budget(VaultTransferChannel::Local, declared),
                None
            );
        }
    }

    #[test]
    fn security_poc_realtime_budget_overflow_rejected_fail_closed() {
        // Khai báo mà trần gói vừa u64 nhưng trần +10% retry
        // tràn: relay realtime bị từ chối (không cấp ngân sách
        // wrap nhỏ), lưu tạm nhận đúng trần gói, và lần từ
        // chối không tính vào cửa sổ realtime.
        let declared = 16_000_000_000_000_000_000_u64;
        let cap = package_cap_bytes(declared).expect("cap fits u64");
        assert_eq!(
            session_byte_budget(VaultTransferChannel::RealtimeRelay, declared),
            None
        );
        let mut ledger = ledger();
        assert_eq!(
            ledger
                .admit(
                    UnixSeconds::new(0),
                    VaultTransferId::new(),
                    VaultTransferChannel::RealtimeRelay,
                    declared,
                )
                .map(|_| ()),
            Err(RelayAdmissionError::InvalidDeclaredBytes)
        );
        let admission = match ledger.admit(
            UnixSeconds::new(1),
            VaultTransferId::new(),
            VaultTransferChannel::StoreAndForward,
            declared,
        ) {
            Ok(AdmissionOutcome::Admitted(admission)) => admission,
            _ => panic!("expected store-forward admission at cap"),
        };
        assert_eq!(admission.session_byte_budget(), cap);
        let mut meter = SessionByteMeter::new(admission);
        meter.account(cap).expect("exactly cap");
        assert_eq!(
            meter.account(1),
            Err(RelayAdmissionError::ByteBudgetExceeded)
        );
        // Ba phiên realtime thường vẫn nhận đủ: lần tràn ngân
        // sách phía trên không ăn trần cửa sổ.
        for now in 2..5 {
            admit_ok(&mut ledger, now, VaultTransferChannel::RealtimeRelay, MIB);
        }
    }

    #[test]
    fn security_poc_exact_retry_after_window_expiry_still_no_remint_until_purge() {
        // Cửa sổ 24h đã trống không có nghĩa mint lại giấy
        // nhận: bản ghi còn trong sổ (tới purge 30 ngày) thì
        // thử lại exact vẫn AlreadyAdmitted và meter cũ vẫn
        // cạn ngân sách. Sau purge, id cũ nhận lại như phiên
        // mới nhưng tính trần cửa sổ như mọi phiên.
        let mut ledger = ledger();
        let transfer_id = VaultTransferId::new();
        let admission = match ledger.admit(
            UnixSeconds::new(0),
            transfer_id,
            VaultTransferChannel::RealtimeRelay,
            MIB,
        ) {
            Ok(AdmissionOutcome::Admitted(admission)) => admission,
            _ => panic!("expected admission"),
        };
        let budget = admission.session_byte_budget();
        let mut meter = SessionByteMeter::new(admission);
        meter.account(budget).expect("exhaust budget");
        match ledger.admit(
            UnixSeconds::new(RELAY_REALTIME_WINDOW_SECS + 1),
            transfer_id,
            VaultTransferChannel::RealtimeRelay,
            MIB,
        ) {
            Ok(AdmissionOutcome::AlreadyAdmitted) => {}
            _ => panic!("expected AlreadyAdmitted after window expiry"),
        }
        assert_eq!(meter.used_bytes(), budget);
        assert_eq!(
            meter.account(1),
            Err(RelayAdmissionError::ByteBudgetExceeded)
        );
        ledger
            .observe_time(UnixSeconds::new(RELAY_STORE_FORWARD_WINDOW_SECS))
            .expect("purge at 30-day boundary");
        match ledger.admit(
            UnixSeconds::new(RELAY_STORE_FORWARD_WINDOW_SECS),
            transfer_id,
            VaultTransferChannel::RealtimeRelay,
            MIB,
        ) {
            Ok(AdmissionOutcome::Admitted(_)) => {}
            _ => panic!("expected fresh admission after purge"),
        }
        admit_ok(
            &mut ledger,
            RELAY_STORE_FORWARD_WINDOW_SECS,
            VaultTransferChannel::RealtimeRelay,
            MIB,
        );
        admit_ok(
            &mut ledger,
            RELAY_STORE_FORWARD_WINDOW_SECS,
            VaultTransferChannel::RealtimeRelay,
            MIB,
        );
        assert_eq!(
            ledger
                .admit(
                    UnixSeconds::new(RELAY_STORE_FORWARD_WINDOW_SECS),
                    VaultTransferId::new(),
                    VaultTransferChannel::RealtimeRelay,
                    MIB,
                )
                .map(|_| ()),
            Err(RelayAdmissionError::SessionLimitReached)
        );
    }

    #[test]
    fn security_poc_rejected_admissions_never_count_or_occupy_slot_but_record_clock() {
        // Mọi nhánh từ chối (slot bận, xung đột id, khai báo
        // 0, kênh Local) đều không ghi bản ghi/không chiếm
        // slot, nhưng mốc đồng hồ vẫn ghi nhận nên không lách
        // rollback qua lần xin bị từ chối.
        let mut ledger = ledger();
        let holder = admit_ok(&mut ledger, 10, VaultTransferChannel::StoreAndForward, MIB);
        let rejected = VaultTransferId::new();
        assert_eq!(
            ledger
                .admit(
                    UnixSeconds::new(11),
                    rejected,
                    VaultTransferChannel::StoreAndForward,
                    MIB,
                )
                .map(|_| ()),
            Err(RelayAdmissionError::StoreForwardSlotOccupied)
        );
        assert_eq!(
            ledger
                .admit(
                    UnixSeconds::new(12),
                    holder,
                    VaultTransferChannel::StoreAndForward,
                    MIB + 1,
                )
                .map(|_| ()),
            Err(RelayAdmissionError::TransferConflict)
        );
        assert_eq!(
            ledger
                .admit(
                    UnixSeconds::new(13),
                    VaultTransferId::new(),
                    VaultTransferChannel::RealtimeRelay,
                    0,
                )
                .map(|_| ()),
            Err(RelayAdmissionError::InvalidDeclaredBytes)
        );
        assert_eq!(
            ledger
                .admit(
                    UnixSeconds::new(14),
                    VaultTransferId::new(),
                    VaultTransferChannel::Local,
                    MIB,
                )
                .map(|_| ()),
            Err(RelayAdmissionError::UnsupportedChannel)
        );
        ledger
            .release_store_forward(holder)
            .expect("release holder");
        // Id từng bị từ chối vì slot nhận được như phiên mới
        // (không phải AlreadyAdmitted/xung đột).
        match ledger.admit(
            UnixSeconds::new(15),
            rejected,
            VaultTransferChannel::StoreAndForward,
            MIB,
        ) {
            Ok(AdmissionOutcome::Admitted(_)) => {}
            _ => panic!("expected previously rejected id admitted fresh"),
        }
        ledger
            .release_store_forward(rejected)
            .expect("release second");
        let third = admit_ok(&mut ledger, 16, VaultTransferChannel::StoreAndForward, MIB);
        ledger.release_store_forward(third).expect("release third");
        // Đúng 3 phiên đã nhận tính trần; các lần từ chối
        // phía trên không tính thêm.
        assert_eq!(
            ledger
                .admit(
                    UnixSeconds::new(17),
                    VaultTransferId::new(),
                    VaultTransferChannel::StoreAndForward,
                    MIB,
                )
                .map(|_| ()),
            Err(RelayAdmissionError::SessionLimitReached)
        );
        // Mốc của lần từ chối t=17 đã ghi nhận: lùi đồng hồ bị
        // chặn và observe rollback không phá sổ.
        assert_eq!(
            ledger
                .admit(
                    UnixSeconds::new(16),
                    VaultTransferId::new(),
                    VaultTransferChannel::RealtimeRelay,
                    MIB,
                )
                .map(|_| ()),
            Err(RelayAdmissionError::ClockRollback)
        );
        assert_eq!(
            ledger.observe_time(UnixSeconds::new(16)),
            Err(RelayAdmissionError::ClockRollback)
        );
        match ledger.admit(
            UnixSeconds::new(17),
            holder,
            VaultTransferChannel::StoreAndForward,
            MIB,
        ) {
            Ok(AdmissionOutcome::AlreadyAdmitted) => {}
            _ => panic!("expected ledger intact after rollback attempts"),
        }
    }

    #[test]
    fn security_poc_meter_overflow_and_exceed_attempts_do_not_poison_or_refund() {
        let mut ledger = ledger();
        let admission = match ledger.admit(
            UnixSeconds::new(0),
            VaultTransferId::new(),
            VaultTransferChannel::RealtimeRelay,
            MIB,
        ) {
            Ok(AdmissionOutcome::Admitted(admission)) => admission,
            _ => panic!("expected admission"),
        };
        let budget = admission.session_byte_budget();
        let mut meter = SessionByteMeter::new(admission);
        assert_eq!(
            meter.account(u64::MAX),
            Err(RelayAdmissionError::ByteBudgetExceeded)
        );
        assert_eq!(meter.used_bytes(), 0);
        meter.account(budget - 1).expect("within budget");
        assert_eq!(
            meter.account(2),
            Err(RelayAdmissionError::ByteBudgetExceeded)
        );
        assert_eq!(meter.account(0), Err(RelayAdmissionError::InvalidChunk));
        assert_eq!(meter.used_bytes(), budget - 1);
        // Chunk vượt bị từ chối toàn bộ không đầu độc meter:
        // phần còn lại exact vẫn hạch toán được, rồi cạn hẳn.
        meter
            .account(1)
            .expect("exact remainder after exceed attempt");
        assert_eq!(meter.used_bytes(), budget);
        assert_eq!(
            meter.account(1),
            Err(RelayAdmissionError::ByteBudgetExceeded)
        );
    }

    #[test]
    fn security_poc_extreme_clock_boundaries() {
        // now = i64::MIN: biên dưới cửa sổ tràn dưới nghĩa là
        // mọi bản ghi đều trong cửa sổ (fail-closed), purge
        // không xóa gì, trần vẫn chặn phiên thứ tư.
        let mut ledger = ledger();
        let first = VaultTransferId::new();
        match ledger.admit(
            UnixSeconds::new(i64::MIN),
            first,
            VaultTransferChannel::RealtimeRelay,
            MIB,
        ) {
            Ok(AdmissionOutcome::Admitted(_)) => {}
            _ => panic!("expected admission at i64::MIN"),
        }
        admit_ok(
            &mut ledger,
            i64::MIN,
            VaultTransferChannel::RealtimeRelay,
            MIB,
        );
        admit_ok(
            &mut ledger,
            i64::MIN,
            VaultTransferChannel::RealtimeRelay,
            MIB,
        );
        assert_eq!(
            ledger
                .admit(
                    UnixSeconds::new(i64::MIN),
                    VaultTransferId::new(),
                    VaultTransferChannel::RealtimeRelay,
                    MIB,
                )
                .map(|_| ()),
            Err(RelayAdmissionError::SessionLimitReached)
        );
        ledger
            .observe_time(UnixSeconds::new(i64::MIN))
            .expect("observe MIN");
        match ledger.admit(
            UnixSeconds::new(i64::MIN),
            first,
            VaultTransferChannel::RealtimeRelay,
            MIB,
        ) {
            Ok(AdmissionOutcome::AlreadyAdmitted) => {}
            _ => panic!("expected no purge at i64::MIN"),
        }
        // now = i64::MAX: nhận được, rollback về MAX-1 bị chặn.
        let mut ledger = RelayAdmissionLedger::new(AccountId::new());
        admit_ok(
            &mut ledger,
            i64::MAX,
            VaultTransferChannel::RealtimeRelay,
            MIB,
        );
        assert_eq!(
            ledger
                .admit(
                    UnixSeconds::new(i64::MAX - 1),
                    VaultTransferId::new(),
                    VaultTransferChannel::RealtimeRelay,
                    MIB,
                )
                .map(|_| ()),
            Err(RelayAdmissionError::ClockRollback)
        );
    }

    #[test]
    fn security_poc_debug_oracle_redacted_all_variants() {
        // Debug của kết cục nhận/thử lại giống hệt nhau và mọi
        // lỗi cùng Debug/Display/public_code: không oracle
        // phân biệt lý do qua log.
        let mut ledger = ledger();
        let transfer_id = VaultTransferId::new();
        let admitted = ledger
            .admit(
                UnixSeconds::new(0),
                transfer_id,
                VaultTransferChannel::RealtimeRelay,
                MIB,
            )
            .expect("admission");
        let already = ledger
            .admit(
                UnixSeconds::new(1),
                transfer_id,
                VaultTransferChannel::RealtimeRelay,
                MIB,
            )
            .expect("exact retry");
        assert_eq!(format!("{admitted:?}"), "AdmissionOutcome { .. }");
        assert_eq!(format!("{already:?}"), format!("{admitted:?}"));
        assert!(!format!("{admitted:?}").contains(&transfer_id.to_string()));
        for error in [
            RelayAdmissionError::ClockRollback,
            RelayAdmissionError::InvalidDeclaredBytes,
            RelayAdmissionError::UnsupportedChannel,
            RelayAdmissionError::SessionLimitReached,
            RelayAdmissionError::StoreForwardSlotOccupied,
            RelayAdmissionError::TransferConflict,
            RelayAdmissionError::StoreForwardSlotNotHeld,
            RelayAdmissionError::InvalidChunk,
            RelayAdmissionError::ByteBudgetExceeded,
        ] {
            assert_eq!(format!("{error:?}"), "RelayAdmissionError { .. }");
            assert_eq!(error.to_string(), "vault transfer not available");
            assert_eq!(error.public_code(), "vault.transfer_not_available");
        }
    }

    // --- QA độc lập: cửa sổ trượt so le, rollback thử lại,
    // sổ theo tài khoản, biên purge trừ một giây.

    #[test]
    fn qa_realtime_sliding_window_staggered_expiry() {
        let mut ledger = ledger();
        // Ba phiên so le trong cửa sổ 24h; phiên thứ tư bị
        // chặn ngay trước khi bản ghi đầu hết hạn.
        admit_ok(&mut ledger, 0, VaultTransferChannel::RealtimeRelay, MIB);
        admit_ok(
            &mut ledger,
            43_200,
            VaultTransferChannel::RealtimeRelay,
            MIB,
        );
        admit_ok(
            &mut ledger,
            86_399,
            VaultTransferChannel::RealtimeRelay,
            MIB,
        );
        assert_eq!(
            ledger
                .admit(
                    UnixSeconds::new(86_399),
                    VaultTransferId::new(),
                    VaultTransferChannel::RealtimeRelay,
                    MIB,
                )
                .map(|_| ()),
            Err(RelayAdmissionError::SessionLimitReached)
        );
        // Tại 86_400 bản ghi t=0 rời cửa sổ nửa mở: nhận thêm
        // đúng một phiên, phiên tiếp theo lại bị chặn.
        admit_ok(
            &mut ledger,
            86_400,
            VaultTransferChannel::RealtimeRelay,
            MIB,
        );
        assert_eq!(
            ledger
                .admit(
                    UnixSeconds::new(86_400),
                    VaultTransferId::new(),
                    VaultTransferChannel::RealtimeRelay,
                    MIB,
                )
                .map(|_| ()),
            Err(RelayAdmissionError::SessionLimitReached)
        );
        // Cửa sổ trượt thật, không phải bucket cố định: tại
        // 43_200 + 86_400 bản ghi so le thứ hai rời cửa sổ.
        admit_ok(
            &mut ledger,
            129_600,
            VaultTransferChannel::RealtimeRelay,
            MIB,
        );
    }

    #[test]
    fn qa_store_forward_sliding_window_staggered_and_realtime_id_cannot_release() {
        let mut ledger = ledger();
        let day = 86_400_i64;
        // Id phiên realtime không giải phóng được slot lưu tạm.
        let realtime = admit_ok(&mut ledger, 0, VaultTransferChannel::RealtimeRelay, MIB);
        let first = admit_ok(&mut ledger, 0, VaultTransferChannel::StoreAndForward, MIB);
        assert_eq!(
            ledger.release_store_forward(realtime),
            Err(RelayAdmissionError::StoreForwardSlotNotHeld)
        );
        ledger.release_store_forward(first).expect("release holder");
        // Hai phiên lưu tạm so le nữa chạm trần 3/30d dù slot
        // đã giải phóng sau mỗi phiên.
        for now in [10 * day, 20 * day] {
            let id = admit_ok(&mut ledger, now, VaultTransferChannel::StoreAndForward, MIB);
            ledger.release_store_forward(id).expect("release holder");
        }
        assert_eq!(
            ledger
                .admit(
                    UnixSeconds::new(20 * day),
                    VaultTransferId::new(),
                    VaultTransferChannel::StoreAndForward,
                    MIB,
                )
                .map(|_| ()),
            Err(RelayAdmissionError::SessionLimitReached)
        );
        // Đúng biên 30 ngày: bản ghi t=0 rời cửa sổ, nhận thêm
        // đúng một phiên rồi lại chạm trần.
        let id = admit_ok(
            &mut ledger,
            30 * day,
            VaultTransferChannel::StoreAndForward,
            MIB,
        );
        ledger.release_store_forward(id).expect("release holder");
        assert_eq!(
            ledger
                .admit(
                    UnixSeconds::new(30 * day),
                    VaultTransferId::new(),
                    VaultTransferChannel::StoreAndForward,
                    MIB,
                )
                .map(|_| ()),
            Err(RelayAdmissionError::SessionLimitReached)
        );
    }

    #[test]
    fn qa_exact_retry_with_rollback_rejected_without_poisoning_ledger() {
        let mut ledger = ledger();
        let transfer_id = VaultTransferId::new();
        match ledger.admit(
            UnixSeconds::new(100),
            transfer_id,
            VaultTransferChannel::RealtimeRelay,
            MIB,
        ) {
            Ok(AdmissionOutcome::Admitted(_)) => {}
            _ => panic!("expected fresh admission"),
        }
        // Thử lại exact với đồng hồ lùi: rollback thắng cả
        // đường AlreadyAdmitted, và không đầu độc sổ.
        assert_eq!(
            ledger
                .admit(
                    UnixSeconds::new(99),
                    transfer_id,
                    VaultTransferChannel::RealtimeRelay,
                    MIB,
                )
                .map(|_| ()),
            Err(RelayAdmissionError::ClockRollback)
        );
        match ledger.admit(
            UnixSeconds::new(100),
            transfer_id,
            VaultTransferChannel::RealtimeRelay,
            MIB,
        ) {
            Ok(AdmissionOutcome::AlreadyAdmitted) => {}
            _ => panic!("expected AlreadyAdmitted at last observed instant"),
        }
    }

    #[test]
    fn qa_purge_one_second_before_boundary_keeps_record() {
        let mut ledger = ledger();
        let transfer_id = VaultTransferId::new();
        match ledger.admit(
            UnixSeconds::new(0),
            transfer_id,
            VaultTransferChannel::RealtimeRelay,
            MIB,
        ) {
            Ok(AdmissionOutcome::Admitted(_)) => {}
            _ => panic!("expected fresh admission"),
        }
        // Một giây trước biên purge 30 ngày bản ghi còn nguyên:
        // thử lại exact vẫn AlreadyAdmitted, khác khai báo vẫn
        // xung đột.
        ledger
            .observe_time(UnixSeconds::new(RELAY_STORE_FORWARD_WINDOW_SECS - 1))
            .expect("observe before purge boundary");
        match ledger.admit(
            UnixSeconds::new(RELAY_STORE_FORWARD_WINDOW_SECS - 1),
            transfer_id,
            VaultTransferChannel::RealtimeRelay,
            MIB,
        ) {
            Ok(AdmissionOutcome::AlreadyAdmitted) => {}
            _ => panic!("expected record kept before purge boundary"),
        }
        assert_eq!(
            ledger
                .admit(
                    UnixSeconds::new(RELAY_STORE_FORWARD_WINDOW_SECS - 1),
                    transfer_id,
                    VaultTransferChannel::RealtimeRelay,
                    MIB + 1,
                )
                .map(|_| ()),
            Err(RelayAdmissionError::TransferConflict)
        );
    }

    #[test]
    fn qa_ledgers_are_per_account_and_meter_accessors_bind() {
        let account_a = AccountId::new();
        let account_b = AccountId::new();
        let mut ledger_a = RelayAdmissionLedger::new(account_a);
        let mut ledger_b = RelayAdmissionLedger::new(account_b);
        assert_eq!(ledger_a.account_id(), account_a);
        assert_eq!(ledger_b.account_id(), account_b);
        // Tài khoản A chạm trần realtime không ảnh hưởng sổ B.
        for _ in 0..3 {
            admit_ok(&mut ledger_a, 0, VaultTransferChannel::RealtimeRelay, MIB);
        }
        assert_eq!(
            ledger_a
                .admit(
                    UnixSeconds::new(0),
                    VaultTransferId::new(),
                    VaultTransferChannel::RealtimeRelay,
                    MIB,
                )
                .map(|_| ()),
            Err(RelayAdmissionError::SessionLimitReached)
        );
        let transfer_id = VaultTransferId::new();
        let admission = match ledger_b.admit(
            UnixSeconds::new(0),
            transfer_id,
            VaultTransferChannel::RealtimeRelay,
            MIB,
        ) {
            Ok(AdmissionOutcome::Admitted(admission)) => admission,
            _ => panic!("expected admission on independent ledger"),
        };
        assert_eq!(admission.channel(), VaultTransferChannel::RealtimeRelay);
        let budget = admission.session_byte_budget();
        let meter = SessionByteMeter::new(admission);
        assert_eq!(meter.transfer_id(), transfer_id);
        assert_eq!(meter.channel(), VaultTransferChannel::RealtimeRelay);
        assert_eq!(meter.budget_bytes(), budget);
        assert_eq!(meter.used_bytes(), 0);
    }
}
