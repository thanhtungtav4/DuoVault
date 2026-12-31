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
//! - Khai báo dung lượng két ciphertext là đầu vào tầng gọi,
//!   bị trần khai báo relay
//!   [`duovault_domain::cto_policy::RELAY_DECLARED_VAULT_MAX_BYTES`]
//!   5 GiB (hằng độc lập không alias hạn mức free, không phải
//!   hạn mức gói/quota; chỉ kênh relay, `Local` không qua
//!   admission này và không trần khai báo ở domain).
//!   `manifest_digest` mờ 32 byte khác 0 ràng nhất quán
//!   admission/sổ/meter với domain; digest chỉ chứng minh cùng
//!   một manifest được trình nhất quán, **không** chứng minh
//!   khai báo đúng dung lượng két thật — xác minh/chống khai
//!   khống + thuật toán manifest chờ G2 (CTO mục 16 residual a,
//!   residual #17 chưa đóng) — code này **không** tuyên bố
//!   chống khai khống.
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
//! - Từ chối khai báo vượt trần 5 GiB/digest 0
//!   (`InvalidDeclaredBytes`, không biến thể lỗi mới) xảy ra
//!   **trước** đếm phiên/slot/ghi sổ: lần từ chối không tính
//!   trần phiên, không chiếm slot lưu tạm, không ghi bản ghi
//!   (mốc đồng hồ vẫn ghi nhận như mọi lần xin, chống lách
//!   rollback). Thử lại exact gồm digest nhận diện trước mọi
//!   kiểm trần/slot nên không bị trần mới chặn ngược và không
//!   hiệu ứng; cùng id khác digest là xung đột.
//! - Hàng rào kỳ vọng độc lập [`ExpectedRelaySessionBinding`]
//!   (`transfer_id`/kênh/khai báo/`manifest_digest`) suy từ
//!   aggregate/hàng chuyển thẩm quyền cùng giao dịch, không
//!   chép từ request hay bản ghi đang xét: admission đối chiếu
//!   thông số trình bày với hàng rào **trước** nhận diện thử
//!   lại exact/đếm phiên/slot/ghi sổ (lệch là `TransferConflict`
//!   có sẵn — tráo kênh lưu tạm thành realtime kèm khai báo tối
//!   đa không lách được slot/ngân sách, thông số đã sửa không
//!   thành thử lại exact giả); meter dựng lại đối chiếu bản ghi
//!   với hàng rào của đúng phiên (lệch `InvalidRecord`); sổ
//!   dựng lại đối chiếu [`ExpectedRelayAdmissionLedgerBinding`]
//!   (tài khoản + tập phiên kỳ vọng đúng tập còn giữ chưa purge,
//!   suy từ hàng chuyển thẩm quyền của mọi phiên đã nhận chưa
//!   purge) — thiếu/thừa/trùng/lệch bất kỳ trục nào là
//!   `InvalidRecord`, nên sửa khai báo/digest nhất quán trong
//!   bản ghi sổ không tự dựng lại được để giả thử lại exact.
//!   Mọi lệch ra ngoài cùng `public_code` generic, không biến
//!   thể lỗi mới.
//! - [`Admission`] chỉ phát đúng một lần ở lần nhận đầu
//!   ([`AdmissionOutcome::Admitted`]) và tiêu hao khi dựng
//!   [`SessionByteMeter`]. Thử lại exact trả
//!   [`AdmissionOutcome::AlreadyAdmitted`] **không mang
//!   payload khả năng nào** (không giấy nhận, không kiểu dựng
//!   được meter): mint lại giấy nhận là cấp meter mới reset
//!   ngân sách byte và lách slot lưu tạm. Mất
//!   `Admission`/meter là phiên không đo được nữa — muốn
//!   truyền lại phải dùng `transfer_id` mới và tính trần
//!   (fail-closed). Khôi phục meter đã bền hóa khi
//!   reconnect/restart đi qua `SessionByteMeter::rehydrate`
//!   từ [`SessionByteMeterRecord`] đối chiếu hàng rào kỳ vọng
//!   của phiên: giữ nguyên `used`, ngân
//!   sách tính lại từ kênh + khai báo, không mint lại
//!   `Admission`. Sổ bền hóa qua
//!   [`RelayAdmissionLedger::to_record`]/`RelayAdmissionLedger::rehydrate`
//!   (bản ghi, slot holder, `last_observed`, đối chiếu tập kỳ
//!   vọng); bản ghi bất khả
//!   thi fail-closed `InvalidRecord`.
//! - Đồng hồ là `now` giờ server tầng gọi truyền; rollback bị
//!   từ chối fail-closed.
//! - Slot lưu tạm active giải phóng **cùng giao dịch** với
//!   chuyển pha terminal/`Completed` của lần chuyển giữ slot
//!   (complete/cancel/expire/invalidate/fail ở domain), không
//!   sớm hơn (confirm nhận đủ vẫn còn active, chưa giải
//!   phóng) và không chờ xác nhận cleanup: cùng một giao dịch
//!   CAS/audit/outbox của thao tác kết thúc, để admission lưu
//!   tạm kế tiếp không đua với lần chuyển chưa kết thúc.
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
//!
//! ```compile_fail
//! use duovault_relay::admission::ExpectedRelaySessionBinding;
//! fn assert_clone<T: Clone>() {}
//! assert_clone::<ExpectedRelaySessionBinding>();
//! ```
//!
//! ```compile_fail
//! use duovault_relay::admission::ExpectedRelayAdmissionLedgerBinding;
//! fn assert_clone<T: Clone>() {}
//! assert_clone::<ExpectedRelayAdmissionLedgerBinding>();
//! ```
//!
//! # Tripwire visibility `rehydrate` đã thu hẹp
//!
//! `RelayAdmissionLedger::rehydrate` (arity 3) và
//! `SessionByteMeter::rehydrate` (arity 2) đã thu xuống
//! `pub(crate)`: caller hợp lệ ngoài crate hiện không có
//! (adapter đọc chỉ gọi nội bộ qua `persistence`, không trả capability).
//! Binary `main.rs` là crate riêng nên cũng không gọi được
//! `pub(crate)` — wiring ở binary phải qua re-widen
//! protocol dưới đây, không claim `main` gọi được. Mỗi
//! block `compile_fail` dưới đây gọi đúng tên + arity đó
//! từ crate ngoài bằng `todo!()`; nó chỉ đỏ (doctest fail)
//! khi đúng tên/arity/receiver đó tái xuất hiện gọi được
//! từ ngoài crate. Disclaimer trung thực: doctest từ crate
//! ngoài không phân biệt hàm vắng mặt/private/`pub(crate)`/
//! `cfg(test)` — mọi dạng đều không gọi được từ ngoài nên
//! xanh như nhau, không pin mức visibility nội bộ; tripwire
//! không chặn rename/tên khác, arity khác, `From`/free
//! function/trait method/impl, receiver khác hay wrapper ở
//! nơi khác, và không chứng minh không còn đường forge nào
//! khác. Mức thu hẹp dựa vào visibility + review + grep
//! inventory, không dựa riêng doctest. Re-widen protocol:
//! chỉ mở lại `pub` khi adapter wiring thật có caller hợp
//! lệ ngoài crate, ghi rõ caller/lý do, gỡ/điều chỉnh
//! tripwire tương ứng trong cùng thay đổi và review lại;
//! không mở vì tiện test/fixture.
//!
//! Residual còn lại, không claim đóng mọi đường forge:
//! field các bản ghi (`RelayAdmissionRecord`,
//! `RelayAdmissionLedgerRecord`, `SessionByteMeterRecord`)
//! vẫn `pub`, field `ExpectedRelaySessionBinding`/
//! `ExpectedRelayAdmissionLedgerBinding` vẫn `pub`, và
//! `RelayAdmissionLedger::new`/`admit`/`to_record`/
//! `release_store_forward`/`observe_time`,
//! `SessionByteMeter::new`/`to_record`/`account` cùng free
//! function `session_byte_budget` vẫn `pub` — code ngoài
//! crate vẫn tự dựng binding/record và admit phiên mới
//! được. Nặng hơn: caller tự ý bỏ sổ cũ, dựng sổ rỗng mới
//! bằng `new` rồi admit lại cùng `transfer_id` sẽ mint
//! `Admission` mới, meter `used = 0` — reset ngân sách
//! byte lẫn trần phiên/slot lưu tạm đã tính ở sổ cũ. Đây
//! là kỷ luật tầng gọi đã ghi ở hợp đồng trên (sổ phải bền
//! hóa/đồng bộ nhất quán, `new` chỉ là genesis lần đầu),
//! module thuần không tự chặn được; residual này không
//! claim ngược lại. Phần này chỉ đóng đường gọi trực tiếp
//! rehydrate-từ-record từ ngoài crate.
//!
//! ```compile_fail
//! use duovault_relay::admission::RelayAdmissionLedger;
//! let _ = RelayAdmissionLedger::rehydrate(todo!(), todo!(), todo!());
//! ```
//!
//! ```compile_fail
//! use duovault_relay::admission::SessionByteMeter;
//! let _ = SessionByteMeter::rehydrate(todo!(), todo!());
//! ```

use std::fmt;

use duovault_domain::cto_policy::{
    RELAY_REALTIME_MAX_SESSIONS_PER_WINDOW, RELAY_REALTIME_WINDOW_SECS,
    RELAY_STORE_FORWARD_MAX_ACTIVE_SESSIONS, RELAY_STORE_FORWARD_MAX_SESSIONS_PER_WINDOW,
    RELAY_STORE_FORWARD_WINDOW_SECS,
};
use duovault_domain::ids::{AccountId, VaultTransferId};
use duovault_domain::invite::UnixSeconds;
use duovault_domain::vault_transfer::{
    VaultTransferChannel, relay_package_cap_bytes, relay_wire_budget_from_cap,
};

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
    /// Khai báo dung lượng bằng 0, vượt trần khai báo relay
    /// 5 GiB, digest manifest bằng 0, hoặc trần gói/ngân sách
    /// tràn `u64` (fail-closed, không wrap/saturate).
    InvalidDeclaredBytes,
    /// Kênh cục bộ không qua relay.
    UnsupportedChannel,
    /// Đã chạm trần phiên của kênh trong cửa sổ trượt.
    SessionLimitReached,
    /// Slot lưu tạm active đang bị phiên khác giữ.
    StoreForwardSlotOccupied,
    /// Cùng `transfer_id` đã nhận với thông số khác, hoặc thông
    /// số trình bày lệch hàng rào kỳ vọng suy từ aggregate
    /// (transfer/kênh/khai báo/digest) — kiểm trước thử lại
    /// exact/đếm phiên/slot, không cấp ngân sách/slot theo
    /// thông số đã tráo.
    TransferConflict,
    /// Giải phóng slot lưu tạm không phải của phiên đang giữ
    /// (sai id hoặc đã giải phóng); không giải phóng hộ.
    StoreForwardSlotNotHeld,
    /// Chunk byte bằng 0.
    InvalidChunk,
    /// Chunk làm vượt ngân sách byte của phiên; toàn bộ chunk
    /// bị từ chối, trạng thái không đổi.
    ByteBudgetExceeded,
    /// Bản ghi dựng lại bất khả thi (sổ admission hoặc meter):
    /// lệch hàng rào kỳ vọng độc lập (meter: transfer/kênh/
    /// khai báo/digest; sổ: tài khoản/tập phiên kỳ vọng
    /// thiếu-thừa-trùng-lệch), kênh cục bộ, khai báo 0/vượt
    /// trần 5 GiB/tràn trần, digest
    /// manifest 0, mốc không đơn điệu/
    /// sau `now`, cửa sổ vượt trần phiên, slot lưu tạm không
    /// khớp bản ghi, hoặc `used` vượt ngân sách tính lại.
    /// Fail-closed, không sửa hộ bản ghi.
    InvalidRecord,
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

// Trần gói relay là công thức một nguồn ở domain
// (`vault_transfer::relay_package_cap_bytes`): module này gọi
// lại, không chép công thức +5% +16 MiB.

/// Ngân sách byte trên dây của một phiên theo kênh: relay
/// realtime bằng trần gói + `floor(cap * 10 / 100)` cho retry
/// phần đã xác minh; lưu tạm thêm max(16 MiB, floor(10%)), kênh cục bộ không qua relay nên `None`. Khai báo 0,
/// vượt trần khai báo relay 5 GiB hoặc tràn `u64` trả `None`
/// (qua [`relay_package_cap_bytes`] một nguồn ở domain).
#[must_use]
pub fn session_byte_budget(
    channel: VaultTransferChannel,
    declared_vault_ciphertext_bytes: u64,
) -> Option<u64> {
    session_budget_from_cap(
        channel,
        relay_package_cap_bytes(declared_vault_ciphertext_bytes)?,
    )
}

/// Công thức CTO-RELAY-02 chỉ ở domain; admission không chép lại.
fn session_budget_from_cap(channel: VaultTransferChannel, cap: u64) -> Option<u64> {
    relay_wire_budget_from_cap(channel, cap)
}

/// Giấy nhận một phiên relay: trần gói + ngân sách byte trên
/// dây của đúng phiên đó. Chỉ phát đúng một lần ở lần nhận
/// đầu ([`AdmissionOutcome::Admitted`]); thử lại exact không
/// mint lại giấy nhận này. Không `Clone`/`Serialize`,
/// `Debug` che; tiêu hao khi dựng [`SessionByteMeter`].
pub struct Admission {
    transfer_id: VaultTransferId,
    channel: VaultTransferChannel,
    declared_vault_ciphertext_bytes: u64,
    manifest_digest: [u8; 32],
    package_cap_bytes: u64,
    session_byte_budget: u64,
}

redacted_debug!(Admission);

copy_getters!(Admission;
    transfer_id: VaultTransferId,
    channel: VaultTransferChannel,
    declared_vault_ciphertext_bytes: u64,
    manifest_digest: [u8; 32],
    package_cap_bytes: u64,
    session_byte_budget: u64
);

/// Kết cục một lần xin nhận phiên.
pub enum AdmissionOutcome {
    /// Phiên mới được nhận và đã tính vào trần.
    Admitted(Admission),
    /// Thử lại exact cùng
    /// `transfer_id + channel + declared + manifest_digest`
    /// của phiên đã nhận; không đếm lại vào trần, không chiếm
    /// lại slot lưu tạm và **không mang payload khả năng
    /// nào** — không dựng được [`SessionByteMeter`] mới từ
    /// biến thể này. Giấy nhận chỉ phát đúng một lần ở
    /// [`AdmissionOutcome::Admitted`].
    AlreadyAdmitted,
}

redacted_debug!(AdmissionOutcome);

/// Hàng rào kỳ vọng độc lập của một phiên relay, suy từ
/// aggregate/hàng chuyển thẩm quyền cùng giao dịch (không chép
/// từ request hay bản ghi đang xét): `transfer_id`, kênh bất
/// biến, khai báo dung lượng két ciphertext và `manifest_digest`
/// của đúng lần chuyển. Admission đối chiếu thông số trình bày
/// với hàng rào này trước thử lại exact/đếm phiên/slot; meter
/// dựng lại đối chiếu bản ghi với hàng rào này. Lệch bất kỳ
/// trục nào bị từ chối bằng lỗi generic có sẵn
/// (`TransferConflict` ở admission, `InvalidRecord` ở dựng
/// lại), không biến thể lỗi mới. Không `Clone`/`Serialize`,
/// `Debug` che toàn bộ giá trị/định danh.
#[derive(PartialEq, Eq)]
pub struct ExpectedRelaySessionBinding {
    pub transfer_id: VaultTransferId,
    pub channel: VaultTransferChannel,
    pub declared_vault_ciphertext_bytes: u64,
    pub manifest_digest: [u8; 32],
}

redacted_debug!(ExpectedRelaySessionBinding);

impl ExpectedRelaySessionBinding {
    /// Trục duy nhất đối chiếu một bộ thông số trình bày/bản ghi
    /// với hàng rào: đủ bốn trục exact, không trục nào suy từ
    /// chính bộ thông số đang xét.
    fn matches(
        &self,
        transfer_id: VaultTransferId,
        channel: VaultTransferChannel,
        declared_vault_ciphertext_bytes: u64,
        manifest_digest: [u8; 32],
    ) -> bool {
        self.transfer_id == transfer_id
            && self.channel == channel
            && self.declared_vault_ciphertext_bytes == declared_vault_ciphertext_bytes
            && self.manifest_digest == manifest_digest
    }

    /// Đối chiếu một dòng bản ghi sổ với hàng rào, qua đúng
    /// trục [`Self::matches`] ở trên.
    fn matches_record(&self, entry: &RelayAdmissionRecord) -> bool {
        self.matches(
            entry.transfer_id,
            entry.channel,
            entry.declared_vault_ciphertext_bytes,
            entry.manifest_digest,
        )
    }
}

/// Hàng rào kỳ vọng độc lập khi dựng lại sổ admission một tài
/// khoản: tài khoản + tập phiên kỳ vọng **đúng tập còn giữ chưa
/// purge**, mỗi phiên một [`ExpectedRelaySessionBinding`] suy từ
/// hàng chuyển thẩm quyền của mọi phiên đã nhận chưa purge cùng
/// giao dịch (không chép từ bản ghi sổ/request; phiên đã purge
/// không nằm trong tập). Thiếu/thừa/trùng phiên hoặc lệch
/// transfer/kênh/khai báo/digest bất kỳ phiên nào là
/// `InvalidRecord` fail-closed: sửa khai báo/digest nhất quán
/// trong bản ghi sổ không tự dựng lại được. Không
/// `Clone`/`Serialize`, `Debug` che.
#[derive(PartialEq, Eq)]
pub struct ExpectedRelayAdmissionLedgerBinding {
    pub account_id: AccountId,
    pub sessions: Vec<ExpectedRelaySessionBinding>,
}

redacted_debug!(ExpectedRelayAdmissionLedgerBinding);

/// Một dòng bản ghi admission đã bền hóa: phiên đã nhận
/// `(transfer_id, channel, declared, manifest_digest,
/// admitted_at)`. Trường
/// phẳng công khai để tầng lưu trữ ghi/đọc CSDL; tính khả thi
/// kiểm ở `RelayAdmissionLedger::rehydrate`, không ở đây.
/// Không `Clone`/`Serialize`, `Debug` che.
pub struct RelayAdmissionRecord {
    pub transfer_id: VaultTransferId,
    pub channel: VaultTransferChannel,
    pub declared_vault_ciphertext_bytes: u64,
    pub manifest_digest: [u8; 32],
    pub admitted_at: UnixSeconds,
}

redacted_debug!(RelayAdmissionRecord);

/// Bản ghi bền hóa của sổ admission một tài khoản: mọi dòng
/// phiên đã nhận còn giữ, phiên đang giữ slot lưu tạm active
/// (nếu có) và mốc đồng hồ đã quan sát cuối. Chỉ đến từ CSDL,
/// không nhận từ request. Không `Clone`/`Serialize`, `Debug`
/// che.
pub struct RelayAdmissionLedgerRecord {
    pub account_id: AccountId,
    pub records: Vec<RelayAdmissionRecord>,
    pub active_store_forward: Option<VaultTransferId>,
    pub last_observed: Option<UnixSeconds>,
}

redacted_debug!(RelayAdmissionLedgerRecord);

/// Bản ghi bền hóa của meter byte một phiên: ngân sách
/// **không** lưu trong bản ghi mà tính lại từ kênh + khai báo
/// khi dựng lại (`SessionByteMeter::rehydrate`), nên sửa
/// ngân sách trong CSDL không cấp thêm byte. `used_bytes` là
/// byte trên dây đã hạch toán, giữ nguyên khi khôi phục.
/// Không `Clone`/`Serialize`, `Debug` che.
pub struct SessionByteMeterRecord {
    pub transfer_id: VaultTransferId,
    pub channel: VaultTransferChannel,
    pub declared_vault_ciphertext_bytes: u64,
    pub manifest_digest: [u8; 32],
    pub used_bytes: u64,
}

redacted_debug!(SessionByteMeterRecord);

#[derive(Clone, Copy, PartialEq, Eq)]
struct AdmissionRecord {
    transfer_id: VaultTransferId,
    channel: VaultTransferChannel,
    declared_bytes: u64,
    manifest_digest: [u8; 32],
    admitted_at: UnixSeconds,
}

/// Sổ admission relay của một tài khoản: bản ghi phiên đã
/// nhận `(transfer_id, channel, declared, manifest_digest,
/// admitted_at)` cộng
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

/// Cửa sổ trượt + trần phiên của kênh relay; kênh cục bộ
/// không qua relay nên `None` (caller ánh xạ lỗi theo ngữ
/// cảnh: dựng lại `InvalidRecord`, admission
/// `UnsupportedChannel`).
const fn channel_window(channel: VaultTransferChannel) -> Option<(i64, u32)> {
    match channel {
        VaultTransferChannel::Local => None,
        VaultTransferChannel::RealtimeRelay => Some((
            RELAY_REALTIME_WINDOW_SECS,
            RELAY_REALTIME_MAX_SESSIONS_PER_WINDOW,
        )),
        VaultTransferChannel::StoreAndForward => Some((
            RELAY_STORE_FORWARD_WINDOW_SECS,
            RELAY_STORE_FORWARD_MAX_SESSIONS_PER_WINDOW,
        )),
    }
}

/// Đếm phiên cùng kênh trong cửa sổ trượt nửa mở
/// `(anchor - window_secs, anchor]`: bản ghi tại đúng biên
/// dưới không tính, tại `anchor` tính; `anchor - window_secs`
/// tràn dưới `i64` nghĩa là mọi bản ghi đều trong cửa sổ.
/// Trục đếm duy nhất cho admission và kiểm cửa sổ khi dựng
/// lại (ngưỡng so sánh giữ ở caller).
fn count_in_window(
    records: impl Iterator<Item = (VaultTransferChannel, UnixSeconds)>,
    channel: VaultTransferChannel,
    window_secs: i64,
    anchor: UnixSeconds,
) -> usize {
    let window_floor = anchor.get().checked_sub(window_secs);
    records
        .filter(|(record_channel, _)| *record_channel == channel)
        .filter(|(_, admitted_at)| {
            window_floor.is_none_or(|floor| admitted_at.get() > floor) && *admitted_at <= anchor
        })
        .count()
}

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

    /// Bản ghi để tầng lưu trữ bền hóa sổ trong cùng giao dịch
    /// với quyết định admission/giải phóng slot. Không dùng để
    /// sao chép/cache sổ qua request.
    #[must_use]
    pub fn to_record(&self) -> RelayAdmissionLedgerRecord {
        RelayAdmissionLedgerRecord {
            account_id: self.account_id,
            records: self
                .records
                .iter()
                .map(|record| RelayAdmissionRecord {
                    transfer_id: record.transfer_id,
                    channel: record.channel,
                    declared_vault_ciphertext_bytes: record.declared_bytes,
                    manifest_digest: record.manifest_digest,
                    admitted_at: record.admitted_at,
                })
                .collect(),
            active_store_forward: self.active_store_forward,
            last_observed: self.last_observed,
        }
    }

    /// Dựng lại sổ từ bản ghi CSDL tại `now` (giờ server), đối
    /// chiếu hàng rào kỳ vọng độc lập `expected` (tài khoản +
    /// tập phiên đúng tập còn giữ chưa purge, suy từ hàng
    /// chuyển thẩm quyền — không chép từ bản ghi sổ): thiếu/
    /// thừa/trùng phiên hoặc lệch transfer/kênh/khai báo/
    /// digest bất kỳ phiên nào là `InvalidRecord`, nên sửa khai
    /// báo/digest nhất quán trong bản ghi không dựng lại được
    /// để giả thử lại exact. Kiểm bản ghi bất khả thi fail-closed
    /// [`RelayAdmissionError::InvalidRecord`]: kênh cục bộ,
    /// khai báo 0/vượt trần 5 GiB hoặc trần gói/ngân sách tràn,
    /// digest manifest 0, `admitted_at`
    /// không đơn điệu theo thứ tự bản ghi hoặc sau `now`,
    /// trùng `transfer_id`, bất kỳ cửa sổ trượt nào vượt trần
    /// phiên của kênh, slot lưu tạm không nằm trong bản ghi,
    /// không phải phiên lưu tạm hoặc không phải phiên lưu tạm
    /// mới nhất, `last_observed` sau
    /// `now`/trước mốc nhận cuối/thiếu khi đã có bản ghi.
    /// Dựng lại không mint [`Admission`] nào và không đếm lại
    /// phiên: thử lại exact sau dựng lại vẫn
    /// [`AdmissionOutcome::AlreadyAdmitted`] không payload.
    ///
    /// # Errors
    ///
    /// [`RelayAdmissionError::InvalidRecord`] khi bất biến bản
    /// ghi vỡ; ra ngoài chỉ `public_code` generic.
    pub(crate) fn rehydrate(
        record: RelayAdmissionLedgerRecord,
        expected: &ExpectedRelayAdmissionLedgerBinding,
        now: UnixSeconds,
    ) -> Result<Self, RelayAdmissionError> {
        let invalid = RelayAdmissionError::InvalidRecord;
        // Hàng rào tập kỳ vọng exact hai chiều: mọi bản ghi phải
        // khớp một phiên kỳ vọng và mọi phiên kỳ vọng phải có
        // bản ghi khớp, cùng số lượng — thiếu/thừa/trùng/lệch
        // trục đều fail-closed trước mọi kiểm khả thi.
        let record_matches_expected = |entry: &RelayAdmissionRecord| {
            expected
                .sessions
                .iter()
                .any(|session| session.matches_record(entry))
        };
        let expected_matches_record = |session: &ExpectedRelaySessionBinding| {
            record
                .records
                .iter()
                .any(|entry| session.matches_record(entry))
        };
        if record.account_id != expected.account_id
            || record.records.len() != expected.sessions.len()
            || !record.records.iter().all(record_matches_expected)
            || !expected.sessions.iter().all(expected_matches_record)
        {
            return Err(invalid);
        }
        if record.last_observed.is_some_and(|last| last > now) {
            return Err(invalid);
        }
        let mut previous: Option<UnixSeconds> = None;
        for (index, entry) in record.records.iter().enumerate() {
            if entry.channel == VaultTransferChannel::Local
                || entry.declared_vault_ciphertext_bytes == 0
                || entry.manifest_digest == [0; 32]
                || session_byte_budget(entry.channel, entry.declared_vault_ciphertext_bytes)
                    .is_none()
                || entry.admitted_at > now
                || previous.is_some_and(|previous| entry.admitted_at < previous)
                || record.records[..index]
                    .iter()
                    .any(|earlier| earlier.transfer_id == entry.transfer_id)
            {
                return Err(invalid);
            }
            previous = Some(entry.admitted_at);
        }
        // `last_observed` là mốc đồng hồ cuối sổ đã thấy: có
        // bản ghi thì bắt buộc có và không trước mốc nhận cuối.
        match (record.records.last(), record.last_observed) {
            (Some(last), Some(observed)) if observed >= last.admitted_at => {}
            (Some(_), _) => return Err(invalid),
            (None, _) => {}
        }
        // Trần cửa sổ trượt nửa mở `(t - window, t]` tại mốc
        // nhận của từng bản ghi, đếm tách riêng theo kênh như
        // lúc admission (không đổi cách đếm/tách kênh chờ
        // ratify): bản ghi thật không cửa sổ nào vượt trần.
        for entry in &record.records {
            let (window_secs, max_sessions) = channel_window(entry.channel).ok_or(invalid)?;
            let in_window = count_in_window(
                record
                    .records
                    .iter()
                    .map(|other| (other.channel, other.admitted_at)),
                entry.channel,
                window_secs,
                entry.admitted_at,
            );
            if in_window > usize::try_from(max_sessions).unwrap_or(usize::MAX) {
                return Err(invalid);
            }
        }
        // Slot lưu tạm chỉ do đúng một phiên lưu tạm đã nhận
        // giữ; holder ngoài bản ghi/kênh khác là bất khả thi.
        // Holder còn phải là phiên lưu tạm mới nhất: slot bận
        // chặn phiên lưu tạm mới và thử lại exact sau giải phóng
        // không chiếm lại slot, nên holder cũ hơn một phiên lưu
        // tạm khác là lịch sử không thể xảy ra.
        if let Some(holder) = record.active_store_forward
            && record
                .records
                .iter()
                .rev()
                .find(|entry| entry.channel == VaultTransferChannel::StoreAndForward)
                .is_none_or(|latest| latest.transfer_id != holder)
        {
            return Err(invalid);
        }
        Ok(Self {
            account_id: record.account_id,
            records: record
                .records
                .into_iter()
                .map(|entry| AdmissionRecord {
                    transfer_id: entry.transfer_id,
                    channel: entry.channel,
                    declared_bytes: entry.declared_vault_ciphertext_bytes,
                    manifest_digest: entry.manifest_digest,
                    admitted_at: entry.admitted_at,
                })
                .collect(),
            active_store_forward: record.active_store_forward,
            last_observed: record.last_observed,
        })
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
        manifest_digest: [u8; 32],
    ) -> Result<Admission, RelayAdmissionError> {
        // Digest 0 và khai báo 0/vượt trần 5 GiB/tràn đều
        // `InvalidDeclaredBytes` có sẵn; kiểm tại đây, trước
        // đếm phiên/slot/ghi sổ ở `admit`.
        if manifest_digest == [0; 32] {
            return Err(RelayAdmissionError::InvalidDeclaredBytes);
        }
        let package_cap_bytes = relay_package_cap_bytes(declared_bytes)
            .ok_or(RelayAdmissionError::InvalidDeclaredBytes)?;
        let session_byte_budget = session_budget_from_cap(channel, package_cap_bytes)
            .ok_or(RelayAdmissionError::InvalidDeclaredBytes)?;
        Ok(Admission {
            transfer_id,
            channel,
            declared_vault_ciphertext_bytes: declared_bytes,
            manifest_digest,
            package_cap_bytes,
            session_byte_budget,
        })
    }

    /// Xin nhận một phiên relay tại `now` (giờ server), đối
    /// chiếu thông số trình bày với hàng rào kỳ vọng độc lập
    /// `expected` suy từ aggregate/hàng chuyển thẩm quyền cùng
    /// giao dịch (không chép từ request): lệch transfer/kênh/
    /// khai báo/digest là `TransferConflict` trước nhận diện
    /// thử lại exact/đếm phiên/slot/ghi sổ — tráo kênh lưu tạm
    /// thành realtime kèm khai báo tối đa không lách slot/ngân
    /// sách, thông số đã sửa không thành thử lại exact giả
    /// (mốc đồng hồ vẫn ghi nhận như mọi lần xin bị từ chối).
    ///
    /// Cửa sổ trượt nửa mở `(now - window, now]`: bản ghi tại
    /// đúng `now - window` không tính, tại `now` tính. Hai
    /// kênh đếm tách riêng; phiên đã nhận tính vào trần bất kể
    /// kết cục, admission bị từ chối không tính. Khai báo vượt
    /// trần relay 5 GiB hoặc digest manifest 0 bị từ chối
    /// `InvalidDeclaredBytes` trước đếm phiên/slot/ghi sổ.
    /// Thử lại exact cùng
    /// `transfer_id + channel + declared + manifest_digest` trả
    /// [`AdmissionOutcome::AlreadyAdmitted`] không payload,
    /// không đếm lại, không chiếm lại slot lưu tạm và không
    /// cấp thêm khả năng nào: [`Admission`] chỉ phát đúng một
    /// lần ở lần nhận đầu, mất giấy nhận/meter chưa bền hóa là
    /// phiên chết và truyền lại phải dùng `transfer_id` mới
    /// tính trần (meter đã bền hóa khôi phục qua
    /// `SessionByteMeter::rehydrate` giữ `used`, xem doc
    /// module). Cùng `transfer_id` khác thông số là
    /// xung đột. Lưu tạm còn bị chặn khi slot active đang bị
    /// phiên khác giữ, kể cả khi trần cửa sổ chưa chạm.
    ///
    /// # Errors
    ///
    /// [`RelayAdmissionError`] theo lý do nội bộ; ra ngoài chỉ
    /// `public_code` generic.
    #[allow(clippy::too_many_arguments)]
    pub fn admit(
        &mut self,
        now: UnixSeconds,
        transfer_id: VaultTransferId,
        channel: VaultTransferChannel,
        declared_vault_ciphertext_bytes: u64,
        manifest_digest: [u8; 32],
        expected: &ExpectedRelaySessionBinding,
    ) -> Result<AdmissionOutcome, RelayAdmissionError> {
        self.observe_clock(now)?;
        // Hàng rào kỳ vọng trước mọi nhận diện/đếm: thông số
        // trình bày phải exact aggregate thẩm quyền, nếu không
        // từ chối generic có sẵn, không đếm phiên/không chiếm
        // slot/không ghi sổ/không thử lại exact giả.
        if !expected.matches(
            transfer_id,
            channel,
            declared_vault_ciphertext_bytes,
            manifest_digest,
        ) {
            return Err(RelayAdmissionError::TransferConflict);
        }
        // Nhận diện thử lại/xung đột (gồm digest) trước mọi
        // kiểm trần khai báo/digest/phiên/slot: exact không
        // hiệu ứng và không bị trần mới chặn ngược, khác digest
        // (kể cả digest 0) là xung đột.
        if let Some(record) = self
            .records
            .iter()
            .find(|record| record.transfer_id == transfer_id)
        {
            if record.channel == channel
                && record.declared_bytes == declared_vault_ciphertext_bytes
                && record.manifest_digest == manifest_digest
            {
                return Ok(AdmissionOutcome::AlreadyAdmitted);
            }
            return Err(RelayAdmissionError::TransferConflict);
        }
        let (window_secs, max_sessions) =
            channel_window(channel).ok_or(RelayAdmissionError::UnsupportedChannel)?;
        // Từ chối khai báo/digest trước đếm phiên, slot và ghi
        // sổ phía dưới.
        let admission = Self::admission_for(
            transfer_id,
            channel,
            declared_vault_ciphertext_bytes,
            manifest_digest,
        )?;
        let in_window = count_in_window(
            self.records
                .iter()
                .map(|record| (record.channel, record.admitted_at)),
            channel,
            window_secs,
            now,
        );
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
            manifest_digest,
            admitted_at: now,
        });
        if channel == VaultTransferChannel::StoreAndForward {
            self.active_store_forward = Some(transfer_id);
        }
        Ok(AdmissionOutcome::Admitted(admission))
    }

    /// Giải phóng slot lưu tạm active; chỉ đúng phiên đang giữ
    /// slot mới giải phóng được. Tầng gọi giải phóng **cùng
    /// giao dịch** với chuyển pha terminal/`Completed` của lần
    /// chuyển giữ slot (không tại confirm nhận đủ, không chờ
    /// cleanup) và bền hóa sổ cùng giao dịch đó.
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
    declared_vault_ciphertext_bytes: u64,
    manifest_digest: [u8; 32],
    budget_bytes: u64,
    used_bytes: u64,
}

redacted_debug!(SessionByteMeter);

copy_getters!(SessionByteMeter;
    transfer_id: VaultTransferId,
    channel: VaultTransferChannel,
    declared_vault_ciphertext_bytes: u64,
    manifest_digest: [u8; 32],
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
            declared_vault_ciphertext_bytes: admission.declared_vault_ciphertext_bytes,
            manifest_digest: admission.manifest_digest,
            budget_bytes: admission.session_byte_budget,
            used_bytes: 0,
        }
    }

    /// Bản ghi để tầng lưu trữ bền hóa meter (kèm `used`) trong
    /// cùng giao dịch hạch toán byte. Không dùng để sao chép/
    /// cache meter qua request.
    #[must_use]
    pub fn to_record(&self) -> SessionByteMeterRecord {
        SessionByteMeterRecord {
            transfer_id: self.transfer_id,
            channel: self.channel,
            declared_vault_ciphertext_bytes: self.declared_vault_ciphertext_bytes,
            manifest_digest: self.manifest_digest,
            used_bytes: self.used_bytes,
        }
    }

    /// Khôi phục meter từ bản ghi CSDL sau reconnect/restart,
    /// đối chiếu hàng rào kỳ vọng độc lập `expected` của đúng
    /// phiên suy từ aggregate/hàng chuyển thẩm quyền (không
    /// chép từ bản ghi meter): lệch transfer/kênh/khai báo/
    /// digest là `InvalidRecord`, nên sửa khai báo/digest trong
    /// bản ghi meter không cấp ngân sách của khai báo đã sửa.
    /// **Giữ nguyên `used_bytes`** và không mint [`Admission`]
    /// mới (mint lại là reset ngân sách). Ngân sách tính lại
    /// từ kênh + khai báo qua [`session_byte_budget`]; bản ghi
    /// bất khả thi fail-closed
    /// [`RelayAdmissionError::InvalidRecord`]: kênh cục bộ,
    /// khai báo 0/vượt trần 5 GiB hoặc trần/ngân sách tràn,
    /// digest manifest 0, `used` vượt ngân sách tính lại.
    ///
    /// # Errors
    ///
    /// [`RelayAdmissionError::InvalidRecord`] khi bất biến bản
    /// ghi vỡ; ra ngoài chỉ `public_code` generic.
    pub(crate) fn rehydrate(
        record: SessionByteMeterRecord,
        expected: &ExpectedRelaySessionBinding,
    ) -> Result<Self, RelayAdmissionError> {
        if !expected.matches(
            record.transfer_id,
            record.channel,
            record.declared_vault_ciphertext_bytes,
            record.manifest_digest,
        ) {
            return Err(RelayAdmissionError::InvalidRecord);
        }
        if record.manifest_digest == [0; 32] {
            return Err(RelayAdmissionError::InvalidRecord);
        }
        let budget_bytes =
            session_byte_budget(record.channel, record.declared_vault_ciphertext_bytes)
                .ok_or(RelayAdmissionError::InvalidRecord)?;
        if record.used_bytes > budget_bytes {
            return Err(RelayAdmissionError::InvalidRecord);
        }
        Ok(Self {
            transfer_id: record.transfer_id,
            channel: record.channel,
            declared_vault_ciphertext_bytes: record.declared_vault_ciphertext_bytes,
            manifest_digest: record.manifest_digest,
            budget_bytes,
            used_bytes: record.used_bytes,
        })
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
    const MANIFEST_DIGEST: [u8; 32] = [9; 32];

    fn ledger() -> RelayAdmissionLedger {
        RelayAdmissionLedger::new(AccountId::new())
    }

    /// Hàng rào kỳ vọng của một phiên như tầng gọi hợp lệ suy
    /// từ aggregate thẩm quyền (test dựng trực tiếp từ giá trị
    /// thẩm quyền của fixture).
    fn expected_binding(
        transfer_id: VaultTransferId,
        channel: VaultTransferChannel,
        declared: u64,
        manifest_digest: [u8; 32],
    ) -> ExpectedRelaySessionBinding {
        ExpectedRelaySessionBinding {
            transfer_id,
            channel,
            declared_vault_ciphertext_bytes: declared,
            manifest_digest,
        }
    }

    /// Admission hợp lệ phía test biên cũ: thông số trình bày
    /// trùng hàng rào kỳ vọng. PoC lệch hàng rào gọi
    /// `RelayAdmissionLedger::admit` trực tiếp với thông số đã
    /// tráo, không qua helper này.
    #[allow(clippy::too_many_arguments)]
    fn admit_matching_expected(
        ledger: &mut RelayAdmissionLedger,
        now: UnixSeconds,
        transfer_id: VaultTransferId,
        channel: VaultTransferChannel,
        declared: u64,
        manifest_digest: [u8; 32],
    ) -> Result<AdmissionOutcome, RelayAdmissionError> {
        let expected = expected_binding(transfer_id, channel, declared, manifest_digest);
        ledger.admit(
            now,
            transfer_id,
            channel,
            declared,
            manifest_digest,
            &expected,
        )
    }

    /// Dựng lại sổ phía test biên cũ: tập kỳ vọng lấy từ chính
    /// fixture bản ghi để cô lập kiểm khả thi còn lại. PoC sửa
    /// bản ghi dựng tập kỳ vọng từ giá trị thẩm quyền trước sửa
    /// và gọi `RelayAdmissionLedger::rehydrate` trực tiếp —
    /// tầng gọi thật không bao giờ chép hàng rào từ bản ghi
    /// đang xét.
    fn rehydrate_ledger_matching(
        record: RelayAdmissionLedgerRecord,
        now: UnixSeconds,
    ) -> Result<RelayAdmissionLedger, RelayAdmissionError> {
        let expected = ExpectedRelayAdmissionLedgerBinding {
            account_id: record.account_id,
            sessions: record
                .records
                .iter()
                .map(|entry| {
                    expected_binding(
                        entry.transfer_id,
                        entry.channel,
                        entry.declared_vault_ciphertext_bytes,
                        entry.manifest_digest,
                    )
                })
                .collect(),
        };
        RelayAdmissionLedger::rehydrate(record, &expected, now)
    }

    /// Dựng lại meter phía test biên cũ, cùng lý do cô lập như
    /// [`rehydrate_ledger_matching`]; PoC sửa bản ghi gọi
    /// `SessionByteMeter::rehydrate` trực tiếp với hàng rào gốc.
    fn rehydrate_meter_matching(
        record: SessionByteMeterRecord,
    ) -> Result<SessionByteMeter, RelayAdmissionError> {
        let expected = expected_binding(
            record.transfer_id,
            record.channel,
            record.declared_vault_ciphertext_bytes,
            record.manifest_digest,
        );
        SessionByteMeter::rehydrate(record, &expected)
    }

    fn admit_ok(
        ledger: &mut RelayAdmissionLedger,
        now: i64,
        channel: VaultTransferChannel,
        declared: u64,
    ) -> VaultTransferId {
        let transfer_id = VaultTransferId::new();
        match admit_matching_expected(
            ledger,
            UnixSeconds::new(now),
            transfer_id,
            channel,
            declared,
            MANIFEST_DIGEST,
        ) {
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
        assert_eq!(relay_package_cap_bytes(0), None);
        // Khai báo nhỏ: floor(100 * 5 / 100) = 5.
        assert_eq!(relay_package_cap_bytes(100), Some(100 + 5 + 16 * MIB));
        // Làm tròn xuống: floor(101 * 5 / 100) = 5, không phải 6.
        assert_eq!(relay_package_cap_bytes(101), Some(101 + 5 + 16 * MIB));
        assert_eq!(relay_package_cap_bytes(19), Some(19 + 16 * MIB));
        // Khai báo lớn: 1 GiB + 5% (53_687_091) + 16 MiB.
        assert_eq!(
            relay_package_cap_bytes(1024 * MIB),
            Some(1024 * MIB + 53_687_091 + 16 * MIB)
        );
        // Biên trần khai báo relay 5 GiB: đúng trần ra trần gói
        // tối đa 5_653_921_792, trần - 1 theo công thức, trần + 1
        // là None (không phải hạn mức gói/quota).
        let max = duovault_domain::cto_policy::RELAY_DECLARED_VAULT_MAX_BYTES;
        assert_eq!(max, 5_368_709_120);
        assert_eq!(relay_package_cap_bytes(max), Some(5_653_921_792));
        assert_eq!(
            relay_package_cap_bytes(max - 1),
            Some(max - 1 + (max - 1) * 5 / 100 + 16 * MIB)
        );
        assert_eq!(relay_package_cap_bytes(max + 1), None);
        // Tràn u64 ở mọi bước cộng đều None, không wrap.
        assert_eq!(relay_package_cap_bytes(u64::MAX), None);
        assert_eq!(relay_package_cap_bytes(u64::MAX - 16 * MIB), None);
    }

    #[test]
    fn session_budget_retry_uplift_separate_store_forward_floor() {
        let declared = 100 * MIB;
        let cap = relay_package_cap_bytes(declared).expect("cap");
        assert_eq!(
            session_byte_budget(VaultTransferChannel::StoreAndForward, declared),
            Some(cap + 16 * MIB)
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
            admit_matching_expected(
                &mut ledger,
                UnixSeconds::new(1),
                VaultTransferId::new(),
                VaultTransferChannel::RealtimeRelay,
                declared,
                MANIFEST_DIGEST,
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
            admit_matching_expected(
                &mut ledger,
                UnixSeconds::new(RELAY_REALTIME_WINDOW_SECS),
                VaultTransferId::new(),
                VaultTransferChannel::RealtimeRelay,
                declared,
                MANIFEST_DIGEST,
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
            admit_matching_expected(
                &mut ledger,
                UnixSeconds::new(2),
                VaultTransferId::new(),
                VaultTransferChannel::StoreAndForward,
                declared,
                MANIFEST_DIGEST,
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
        match admit_matching_expected(
            &mut ledger,
            UnixSeconds::new(10),
            transfer_id,
            VaultTransferChannel::RealtimeRelay,
            declared,
            MANIFEST_DIGEST,
        ) {
            Ok(AdmissionOutcome::Admitted(admission)) => {
                assert_eq!(
                    admission.package_cap_bytes(),
                    relay_package_cap_bytes(declared).expect("cap")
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
        match admit_matching_expected(
            &mut ledger,
            UnixSeconds::new(11),
            transfer_id,
            VaultTransferChannel::RealtimeRelay,
            declared,
            MANIFEST_DIGEST,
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
            admit_matching_expected(
                &mut ledger,
                UnixSeconds::new(14),
                VaultTransferId::new(),
                VaultTransferChannel::RealtimeRelay,
                declared,
                MANIFEST_DIGEST,
            )
            .map(|_| ()),
            Err(RelayAdmissionError::SessionLimitReached)
        );
        // Cùng id khác khai báo hoặc khác kênh là xung đột.
        assert_eq!(
            admit_matching_expected(
                &mut ledger,
                UnixSeconds::new(15),
                transfer_id,
                VaultTransferChannel::RealtimeRelay,
                declared + 1,
                MANIFEST_DIGEST,
            )
            .map(|_| ()),
            Err(RelayAdmissionError::TransferConflict)
        );
        assert_eq!(
            admit_matching_expected(
                &mut ledger,
                UnixSeconds::new(16),
                transfer_id,
                VaultTransferChannel::StoreAndForward,
                declared,
                MANIFEST_DIGEST,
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
        let admission = match admit_matching_expected(
            &mut ledger,
            UnixSeconds::new(0),
            transfer_id,
            VaultTransferChannel::RealtimeRelay,
            declared,
            MANIFEST_DIGEST,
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
            match admit_matching_expected(
                &mut ledger,
                UnixSeconds::new(now),
                transfer_id,
                VaultTransferChannel::RealtimeRelay,
                declared,
                MANIFEST_DIGEST,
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
            admit_matching_expected(
                &mut ledger,
                UnixSeconds::new(6),
                VaultTransferId::new(),
                VaultTransferChannel::RealtimeRelay,
                declared,
                MANIFEST_DIGEST,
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
        match admit_matching_expected(
            &mut ledger,
            UnixSeconds::new(1),
            first,
            VaultTransferChannel::StoreAndForward,
            declared,
            MANIFEST_DIGEST,
        ) {
            Ok(AdmissionOutcome::AlreadyAdmitted) => {}
            _ => panic!("expected AlreadyAdmitted while holding slot"),
        }
        assert_eq!(
            admit_matching_expected(
                &mut ledger,
                UnixSeconds::new(2),
                VaultTransferId::new(),
                VaultTransferChannel::StoreAndForward,
                declared,
                MANIFEST_DIGEST,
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
        match admit_matching_expected(
            &mut ledger,
            UnixSeconds::new(4),
            first,
            VaultTransferChannel::StoreAndForward,
            declared,
            MANIFEST_DIGEST,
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
            admit_matching_expected(
                &mut ledger,
                UnixSeconds::new(1),
                VaultTransferId::new(),
                VaultTransferChannel::StoreAndForward,
                declared,
                MANIFEST_DIGEST,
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
            admit_matching_expected(
                &mut ledger,
                UnixSeconds::new(10),
                VaultTransferId::new(),
                VaultTransferChannel::Local,
                MIB,
                MANIFEST_DIGEST,
            )
            .map(|_| ()),
            Err(RelayAdmissionError::UnsupportedChannel)
        );
        assert_eq!(
            admit_matching_expected(
                &mut ledger,
                UnixSeconds::new(10),
                VaultTransferId::new(),
                VaultTransferChannel::RealtimeRelay,
                0,
                MANIFEST_DIGEST,
            )
            .map(|_| ()),
            Err(RelayAdmissionError::InvalidDeclaredBytes)
        );
        assert_eq!(
            admit_matching_expected(
                &mut ledger,
                UnixSeconds::new(9),
                VaultTransferId::new(),
                VaultTransferChannel::RealtimeRelay,
                MIB,
                MANIFEST_DIGEST,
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
        match admit_matching_expected(
            &mut ledger,
            UnixSeconds::new(RELAY_STORE_FORWARD_WINDOW_SECS - 1),
            stored,
            VaultTransferChannel::StoreAndForward,
            declared,
            MANIFEST_DIGEST,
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
            admit_matching_expected(
                &mut ledger,
                UnixSeconds::new(RELAY_STORE_FORWARD_WINDOW_SECS + 10),
                VaultTransferId::new(),
                VaultTransferChannel::StoreAndForward,
                declared,
                MANIFEST_DIGEST,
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
        match admit_matching_expected(
            &mut ledger,
            UnixSeconds::new(RELAY_STORE_FORWARD_WINDOW_SECS + 11),
            stored,
            VaultTransferChannel::StoreAndForward,
            declared + 1,
            MANIFEST_DIGEST,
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
        let admission = match admit_matching_expected(
            &mut ledger,
            UnixSeconds::new(0),
            transfer_id,
            VaultTransferChannel::StoreAndForward,
            declared,
            MANIFEST_DIGEST,
        ) {
            Ok(AdmissionOutcome::Admitted(admission)) => admission,
            _ => panic!("expected admission"),
        };
        let budget = admission.session_byte_budget();
        assert_eq!(
            budget,
            relay_package_cap_bytes(declared).expect("cap") + 16 * MIB
        );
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
        let admission = match admit_matching_expected(
            &mut ledger,
            UnixSeconds::new(0),
            transfer_id,
            VaultTransferChannel::RealtimeRelay,
            MIB,
            MANIFEST_DIGEST,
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
            RelayAdmissionError::InvalidRecord,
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
        // u128 độc lập tại mọi biên đáng ngờ, gồm trần khai báo
        // relay 5 GiB và vùng tràn: kết quả phải là None đúng
        // khi khai báo vượt trần 5 GiB hoặc giá trị thật vượt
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
            duovault_domain::cto_policy::RELAY_DECLARED_VAULT_MAX_BYTES - 1,
            duovault_domain::cto_policy::RELAY_DECLARED_VAULT_MAX_BYTES,
            duovault_domain::cto_policy::RELAY_DECLARED_VAULT_MAX_BYTES + 1,
            u64::MAX / 2,
            16_000_000_000_000_000_000,
            u64::MAX - 16 * MIB,
            u64::MAX - 1,
            u64::MAX,
        ];
        for declared in declared_values {
            let cap_ref = u128::from(declared)
                + u128::from(declared) * 5 / 100
                + u128::from(duovault_domain::cto_policy::RELAY_PACKAGE_CAP_FIXED_BYTES);
            let cap_expected =
                if declared > duovault_domain::cto_policy::RELAY_DECLARED_VAULT_MAX_BYTES {
                    None
                } else {
                    u64::try_from(cap_ref).ok()
                };
            assert_eq!(
                relay_package_cap_bytes(declared),
                cap_expected,
                "declared={declared}"
            );
            assert_eq!(
                session_byte_budget(VaultTransferChannel::StoreAndForward, declared),
                cap_expected.and_then(|_| u64::try_from(
                    cap_ref + (cap_ref / 10).max(u128::from(16 * MIB))
                )
                .ok()),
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
    fn g4_relay_rejection_preserves_existing_admission_at_same_tick() {
        let max = 5_368_709_120;
        for channel in [
            VaultTransferChannel::RealtimeRelay,
            VaultTransferChannel::StoreAndForward,
        ] {
            let mut ledger = ledger();
            let now = UnixSeconds::new(17);
            let first = VaultTransferId::new();
            assert!(matches!(
                admit_matching_expected(
                    &mut ledger,
                    now,
                    first,
                    VaultTransferChannel::RealtimeRelay,
                    max,
                    MANIFEST_DIGEST
                ),
                Ok(AdmissionOutcome::Admitted(_))
            ));
            let before = ledger.to_record();
            let id = VaultTransferId::new();
            for (size, digest) in [
                (0, MANIFEST_DIGEST),
                (max + 1, MANIFEST_DIGEST),
                (u64::MAX, MANIFEST_DIGEST),
                (max, [0; 32]),
            ] {
                if size != max {
                    assert_eq!(relay_package_cap_bytes(size), None);
                }
                assert_eq!(
                    admit_matching_expected(&mut ledger, now, id, channel, size, digest)
                        .map(|_| ()),
                    Err(RelayAdmissionError::InvalidDeclaredBytes)
                );
                let after = ledger.to_record();
                assert_eq!(after.account_id, before.account_id);
                assert_eq!(after.last_observed, before.last_observed);
                assert_eq!(after.active_store_forward, before.active_store_forward);
                assert_eq!(after.records.len(), 1);
                let a = &after.records[0];
                let b = &before.records[0];
                assert_eq!(a.transfer_id, b.transfer_id);
                assert_eq!(a.channel, b.channel);
                assert_eq!(a.admitted_at, b.admitted_at);
                assert_eq!(
                    a.declared_vault_ciphertext_bytes,
                    b.declared_vault_ciphertext_bytes
                );
                assert!(a.manifest_digest == b.manifest_digest);
            }
            assert!(matches!(
                admit_matching_expected(&mut ledger, now, id, channel, max, MANIFEST_DIGEST),
                Ok(AdmissionOutcome::Admitted(_))
            ));
        }
    }

    #[test]
    fn security_poc_declared_over_relay_max_and_zero_digest_rejected_fail_closed() {
        // Khai báo vượt trần relay 5 GiB (kể cả giá trị mà trần
        // gói cũ vừa u64 nhưng +10% retry tràn) và digest 0 đều
        // bị từ chối cả hai kênh relay trước đếm phiên/slot/ghi
        // sổ: không cấp ngân sách wrap, không ăn trần cửa sổ,
        // không chiếm slot lưu tạm.
        let max = duovault_domain::cto_policy::RELAY_DECLARED_VAULT_MAX_BYTES;
        for declared in [max + 1, 16_000_000_000_000_000_000_u64, u64::MAX] {
            assert_eq!(relay_package_cap_bytes(declared), None);
            assert_eq!(
                session_byte_budget(VaultTransferChannel::RealtimeRelay, declared),
                None
            );
            assert_eq!(
                session_byte_budget(VaultTransferChannel::StoreAndForward, declared),
                None
            );
        }
        let mut ledger = ledger();
        for (now, channel, declared, digest) in [
            (
                0,
                VaultTransferChannel::RealtimeRelay,
                max + 1,
                MANIFEST_DIGEST,
            ),
            (
                1,
                VaultTransferChannel::StoreAndForward,
                max + 1,
                MANIFEST_DIGEST,
            ),
            (2, VaultTransferChannel::RealtimeRelay, MIB, [0; 32]),
            (3, VaultTransferChannel::StoreAndForward, MIB, [0; 32]),
        ] {
            assert_eq!(
                admit_matching_expected(
                    &mut ledger,
                    UnixSeconds::new(now),
                    VaultTransferId::new(),
                    channel,
                    declared,
                    digest
                )
                .map(|_| ()),
                Err(RelayAdmissionError::InvalidDeclaredBytes),
                "{channel:?} declared={declared}"
            );
        }
        // Đúng trần khai báo nhận được, trần gói tối đa exact;
        // slot lưu tạm còn trống sau các lần từ chối.
        let admission = match admit_matching_expected(
            &mut ledger,
            UnixSeconds::new(4),
            VaultTransferId::new(),
            VaultTransferChannel::StoreAndForward,
            max,
            MANIFEST_DIGEST,
        ) {
            Ok(AdmissionOutcome::Admitted(admission)) => admission,
            _ => panic!("expected store-forward admission at declared max"),
        };
        assert_eq!(admission.package_cap_bytes(), 5_653_921_792);
        assert_eq!(admission.session_byte_budget(), 6_219_313_971);
        assert_eq!(admission.manifest_digest(), MANIFEST_DIGEST);
        let stored_id = admission.transfer_id();
        let mut meter = SessionByteMeter::new(admission);
        assert_eq!(meter.manifest_digest(), MANIFEST_DIGEST);
        meter.account(6_219_313_971).expect("exactly budget");
        assert_eq!(
            meter.account(1),
            Err(RelayAdmissionError::ByteBudgetExceeded)
        );
        ledger
            .release_store_forward(stored_id)
            .expect("release slot");
        // Ba phiên realtime thường vẫn nhận đủ: các lần từ chối
        // phía trên không ăn trần cửa sổ.
        for now in 5..8 {
            admit_ok(&mut ledger, now, VaultTransferChannel::RealtimeRelay, MIB);
        }
    }

    #[test]
    fn manifest_digest_exact_retry_conflict_and_rehydrate_fail_closed() {
        let max = duovault_domain::cto_policy::RELAY_DECLARED_VAULT_MAX_BYTES;
        let mut ledger = ledger();
        let transfer_id = VaultTransferId::new();
        match admit_matching_expected(
            &mut ledger,
            UnixSeconds::new(0),
            transfer_id,
            VaultTransferChannel::RealtimeRelay,
            max,
            MANIFEST_DIGEST,
        ) {
            Ok(AdmissionOutcome::Admitted(admission)) => {
                assert_eq!(admission.manifest_digest(), MANIFEST_DIGEST);
            }
            _ => panic!("expected admission at declared max"),
        }
        // Lấp đầy trần phiên realtime; thử lại exact (gồm
        // digest, đúng trần khai báo) vẫn AlreadyAdmitted không
        // hiệu ứng, không bị trần phiên/trần khai báo chặn ngược.
        admit_ok(&mut ledger, 1, VaultTransferChannel::RealtimeRelay, MIB);
        admit_ok(&mut ledger, 2, VaultTransferChannel::RealtimeRelay, MIB);
        assert!(matches!(
            admit_matching_expected(
                &mut ledger,
                UnixSeconds::new(3),
                transfer_id,
                VaultTransferChannel::RealtimeRelay,
                max,
                MANIFEST_DIGEST,
            ),
            Ok(AdmissionOutcome::AlreadyAdmitted)
        ));
        // Cùng id khác digest hoặc digest 0 là xung đột, kể cả
        // khi trần phiên đã đầy.
        for digest in [[8; 32], [0; 32]] {
            assert_eq!(
                admit_matching_expected(
                    &mut ledger,
                    UnixSeconds::new(4),
                    transfer_id,
                    VaultTransferChannel::RealtimeRelay,
                    max,
                    digest,
                )
                .map(|_| ()),
                Err(RelayAdmissionError::TransferConflict)
            );
        }
        // Sổ bền hóa mang digest; dựng lại giữ exact-retry.
        let record = ledger.to_record();
        assert_eq!(record.records[0].manifest_digest, MANIFEST_DIGEST);
        let mut restored = rehydrate_ledger_matching(record, UnixSeconds::new(5)).unwrap();
        assert!(matches!(
            admit_matching_expected(
                &mut restored,
                UnixSeconds::new(5),
                transfer_id,
                VaultTransferChannel::RealtimeRelay,
                max,
                MANIFEST_DIGEST,
            ),
            Ok(AdmissionOutcome::AlreadyAdmitted)
        ));
        // Rehydrate fail-closed: digest 0 / khai báo vượt trần
        // ở sổ và meter đều InvalidRecord.
        let mut entry = admission_entry(
            VaultTransferId::new(),
            VaultTransferChannel::RealtimeRelay,
            MIB,
            0,
        );
        entry.manifest_digest = [0; 32];
        assert_eq!(
            rehydrate_ledger_matching(
                ledger_record(vec![entry], None, Some(0)),
                UnixSeconds::new(0),
            )
            .map(|_| ()),
            Err(RelayAdmissionError::InvalidRecord)
        );
        assert_eq!(
            rehydrate_ledger_matching(
                ledger_record(
                    vec![admission_entry(
                        VaultTransferId::new(),
                        VaultTransferChannel::RealtimeRelay,
                        max + 1,
                        0,
                    )],
                    None,
                    Some(0),
                ),
                UnixSeconds::new(0),
            )
            .map(|_| ()),
            Err(RelayAdmissionError::InvalidRecord)
        );
        for (declared, digest) in [(MIB, [0; 32]), (max + 1, MANIFEST_DIGEST)] {
            assert_eq!(
                rehydrate_meter_matching(SessionByteMeterRecord {
                    transfer_id: VaultTransferId::new(),
                    channel: VaultTransferChannel::RealtimeRelay,
                    declared_vault_ciphertext_bytes: declared,
                    manifest_digest: digest,
                    used_bytes: 0,
                })
                .map(|_| ()),
                Err(RelayAdmissionError::InvalidRecord)
            );
        }
        // Meter đúng trần khai báo dựng lại được, digest giữ.
        let meter = rehydrate_meter_matching(SessionByteMeterRecord {
            transfer_id: VaultTransferId::new(),
            channel: VaultTransferChannel::StoreAndForward,
            declared_vault_ciphertext_bytes: max,
            manifest_digest: MANIFEST_DIGEST,
            used_bytes: 5_653_921_792,
        })
        .unwrap();
        assert_eq!(meter.budget_bytes(), 6_219_313_971);
        assert_eq!(meter.manifest_digest(), MANIFEST_DIGEST);
        assert_eq!(meter.to_record().manifest_digest, MANIFEST_DIGEST);
    }

    #[test]
    fn security_poc_admit_swapped_vs_expected_rejected_before_slot_count_and_retry() {
        // PoC: aggregate thẩm quyền là lưu tạm, khai báo 100.
        // Trình bày tráo kênh/khai báo/digest/transfer cùng
        // `transfer_id` (kể cả realtime + khai báo tối đa 5 GiB
        // để lách slot lưu tạm và hưởng ngân sách tối đa) đều
        // lệch hàng rào kỳ vọng nên `TransferConflict` trước
        // đếm phiên/slot/ghi sổ/thử lại exact.
        let max = duovault_domain::cto_policy::RELAY_DECLARED_VAULT_MAX_BYTES;
        let stored = VaultTransferChannel::StoreAndForward;
        let realtime = VaultTransferChannel::RealtimeRelay;
        let mut ledger = ledger();
        let transfer_id = VaultTransferId::new();
        let expected = expected_binding(transfer_id, stored, 100, MANIFEST_DIGEST);
        assert_eq!(
            format!("{expected:?}"),
            "ExpectedRelaySessionBinding { .. }"
        );
        assert!(!format!("{expected:?}").contains(&transfer_id.to_string()));
        for (now, presented_id, channel, declared, digest) in [
            (0, transfer_id, realtime, max, MANIFEST_DIGEST),
            (1, transfer_id, stored, max, MANIFEST_DIGEST),
            (2, transfer_id, stored, 100, [8; 32]),
            (3, transfer_id, realtime, 100, MANIFEST_DIGEST),
            (4, VaultTransferId::new(), stored, 100, MANIFEST_DIGEST),
        ] {
            assert_eq!(
                ledger
                    .admit(
                        UnixSeconds::new(now),
                        presented_id,
                        channel,
                        declared,
                        digest,
                        &expected,
                    )
                    .map(|_| ()),
                Err(RelayAdmissionError::TransferConflict),
                "{channel:?} declared={declared}"
            );
        }
        // Lần trình bày khớp hàng rào mới được nhận, đúng trần
        // gói/ngân sách của khai báo 100 và chiếm slot lưu tạm.
        let admission = match ledger.admit(
            UnixSeconds::new(5),
            transfer_id,
            stored,
            100,
            MANIFEST_DIGEST,
            &expected,
        ) {
            Ok(AdmissionOutcome::Admitted(admission)) => admission,
            _ => panic!("expected admission matching expected binding"),
        };
        assert_eq!(
            admission.package_cap_bytes(),
            relay_package_cap_bytes(100).expect("cap")
        );
        assert_eq!(
            admission.session_byte_budget(),
            relay_package_cap_bytes(100).expect("cap") + 16 * MIB
        );
        assert_eq!(
            admit_matching_expected(
                &mut ledger,
                UnixSeconds::new(6),
                VaultTransferId::new(),
                stored,
                MIB,
                MANIFEST_DIGEST,
            )
            .map(|_| ()),
            Err(RelayAdmissionError::StoreForwardSlotOccupied)
        );
        // Thử lại exact khớp hàng rào không hiệu ứng; thử lại
        // theo thông số đã tráo không thành AlreadyAdmitted.
        assert!(matches!(
            ledger.admit(
                UnixSeconds::new(7),
                transfer_id,
                stored,
                100,
                MANIFEST_DIGEST,
                &expected,
            ),
            Ok(AdmissionOutcome::AlreadyAdmitted)
        ));
        assert_eq!(
            ledger
                .admit(
                    UnixSeconds::new(8),
                    transfer_id,
                    realtime,
                    max,
                    MANIFEST_DIGEST,
                    &expected,
                )
                .map(|_| ()),
            Err(RelayAdmissionError::TransferConflict)
        );
        // Các lần tráo bị từ chối không đếm trần kênh nào: lưu
        // tạm nhận thêm đúng 2 phiên nữa mới chạm trần 3/30d,
        // realtime nhận đủ 3 phiên mới chạm trần 3/24h.
        ledger.release_store_forward(transfer_id).unwrap();
        for now in [9, 11] {
            let id = admit_ok(&mut ledger, now, stored, MIB);
            ledger.release_store_forward(id).unwrap();
        }
        assert_eq!(
            admit_matching_expected(
                &mut ledger,
                UnixSeconds::new(13),
                VaultTransferId::new(),
                stored,
                MIB,
                MANIFEST_DIGEST,
            )
            .map(|_| ()),
            Err(RelayAdmissionError::SessionLimitReached)
        );
        for now in 14..17 {
            admit_ok(&mut ledger, now, realtime, MIB);
        }
        assert_eq!(
            admit_matching_expected(
                &mut ledger,
                UnixSeconds::new(17),
                VaultTransferId::new(),
                realtime,
                MIB,
                MANIFEST_DIGEST,
            )
            .map(|_| ()),
            Err(RelayAdmissionError::SessionLimitReached)
        );
    }

    #[test]
    fn security_poc_meter_rehydrate_swapped_vs_expected_rejected() {
        // PoC: meter thật lưu tạm khai báo 100 đã cạn ngân sách.
        // Sửa bản ghi meter thành khai báo tối đa/digest khác/
        // kênh realtime (tự khả thi, `used` dưới ngân sách mới)
        // vẫn lệch hàng rào kỳ vọng của phiên nên
        // `InvalidRecord`, không cấp ngân sách đã sửa.
        let max = duovault_domain::cto_policy::RELAY_DECLARED_VAULT_MAX_BYTES;
        let stored = VaultTransferChannel::StoreAndForward;
        let realtime = VaultTransferChannel::RealtimeRelay;
        let mut ledger = ledger();
        let transfer_id = VaultTransferId::new();
        let expected = expected_binding(transfer_id, stored, 100, MANIFEST_DIGEST);
        let admission = match ledger.admit(
            UnixSeconds::new(0),
            transfer_id,
            stored,
            100,
            MANIFEST_DIGEST,
            &expected,
        ) {
            Ok(AdmissionOutcome::Admitted(admission)) => admission,
            _ => panic!("expected admission"),
        };
        let budget = admission.session_byte_budget();
        let mut meter = SessionByteMeter::new(admission);
        meter.account(budget).unwrap();
        let base = meter.to_record();
        let record_with = |id, channel, declared, digest| SessionByteMeterRecord {
            transfer_id: id,
            channel,
            declared_vault_ciphertext_bytes: declared,
            manifest_digest: digest,
            used_bytes: base.used_bytes,
        };
        for (id, channel, declared, digest) in [
            (transfer_id, stored, max, MANIFEST_DIGEST),
            (transfer_id, stored, 100, [8; 32]),
            (transfer_id, stored, max, [8; 32]),
            (transfer_id, realtime, 100, MANIFEST_DIGEST),
            (VaultTransferId::new(), stored, 100, MANIFEST_DIGEST),
        ] {
            assert_eq!(
                SessionByteMeter::rehydrate(record_with(id, channel, declared, digest), &expected,)
                    .map(|_| ()),
                Err(RelayAdmissionError::InvalidRecord),
                "{channel:?} declared={declared}"
            );
        }
        // Bản ghi gốc + hàng rào khớp dựng lại được, giữ `used`
        // đã cạn và ngân sách khai báo 100.
        let mut restored = SessionByteMeter::rehydrate(
            record_with(transfer_id, stored, 100, MANIFEST_DIGEST),
            &expected,
        )
        .unwrap();
        assert_eq!(restored.used_bytes(), budget);
        assert_eq!(restored.budget_bytes(), budget);
        assert_eq!(
            restored.account(1),
            Err(RelayAdmissionError::ByteBudgetExceeded)
        );
        // Biên hợp lệ: khai báo đúng trần 5 GiB dựng lại được
        // khi hàng rào khớp hàng thật.
        let expected_max = expected_binding(transfer_id, stored, max, MANIFEST_DIGEST);
        let restored_max = SessionByteMeter::rehydrate(
            SessionByteMeterRecord {
                transfer_id,
                channel: stored,
                declared_vault_ciphertext_bytes: max,
                manifest_digest: MANIFEST_DIGEST,
                used_bytes: 5_653_921_792,
            },
            &expected_max,
        )
        .unwrap();
        assert_eq!(restored_max.budget_bytes(), 6_219_313_971);
    }

    #[test]
    fn security_poc_ledger_rehydrate_consistent_edit_rejected_no_fake_exact_retry() {
        // PoC: sổ thật có phiên lưu tạm khai báo 100 + phiên
        // realtime. Sửa khai báo/digest nhất quán trong bản ghi
        // sổ (hoặc kênh/tài khoản/tập phiên) lệch tập kỳ vọng
        // suy từ hàng thẩm quyền nên `InvalidRecord`; thông số
        // đã sửa cũng không giả được thử lại exact trên sổ gốc.
        let max = duovault_domain::cto_policy::RELAY_DECLARED_VAULT_MAX_BYTES;
        let stored = VaultTransferChannel::StoreAndForward;
        let realtime = VaultTransferChannel::RealtimeRelay;
        let account = AccountId::new();
        let mut ledger = RelayAdmissionLedger::new(account);
        let stored_id = VaultTransferId::new();
        let realtime_id = VaultTransferId::new();
        let expected_stored = expected_binding(stored_id, stored, 100, MANIFEST_DIGEST);
        let expected_realtime = expected_binding(realtime_id, realtime, MIB, MANIFEST_DIGEST);
        assert!(matches!(
            ledger.admit(
                UnixSeconds::new(0),
                stored_id,
                stored,
                100,
                MANIFEST_DIGEST,
                &expected_stored,
            ),
            Ok(AdmissionOutcome::Admitted(_))
        ));
        assert!(matches!(
            ledger.admit(
                UnixSeconds::new(1),
                realtime_id,
                realtime,
                MIB,
                MANIFEST_DIGEST,
                &expected_realtime,
            ),
            Ok(AdmissionOutcome::Admitted(_))
        ));
        let expected_ledger = ExpectedRelayAdmissionLedgerBinding {
            account_id: account,
            sessions: vec![
                expected_binding(stored_id, stored, 100, MANIFEST_DIGEST),
                expected_binding(realtime_id, realtime, MIB, MANIFEST_DIGEST),
            ],
        };
        assert_eq!(
            format!("{expected_ledger:?}"),
            "ExpectedRelayAdmissionLedgerBinding { .. }"
        );
        // Sổ gốc + tập kỳ vọng khớp dựng lại được, thử lại exact
        // hợp lệ giữ nguyên, thông số đã sửa bị xung đột.
        let mut restored = RelayAdmissionLedger::rehydrate(
            ledger.to_record(),
            &expected_ledger,
            UnixSeconds::new(2),
        )
        .unwrap();
        assert!(matches!(
            restored.admit(
                UnixSeconds::new(2),
                stored_id,
                stored,
                100,
                MANIFEST_DIGEST,
                &expected_stored,
            ),
            Ok(AdmissionOutcome::AlreadyAdmitted)
        ));
        assert_eq!(
            restored
                .admit(
                    UnixSeconds::new(3),
                    stored_id,
                    stored,
                    max,
                    [8; 32],
                    &expected_stored,
                )
                .map(|_| ()),
            Err(RelayAdmissionError::TransferConflict)
        );
        // Sửa bản ghi nhất quán từng trục/cả hai trục đều lệch
        // tập kỳ vọng gốc.
        for tamper in 0..5 {
            let mut record = ledger.to_record();
            match tamper {
                0 => {
                    record.records[0].declared_vault_ciphertext_bytes = max;
                    record.records[0].manifest_digest = [8; 32];
                }
                1 => record.records[0].declared_vault_ciphertext_bytes = max,
                2 => record.records[0].manifest_digest = [8; 32],
                3 => record.records[0].channel = realtime,
                _ => record.account_id = AccountId::new(),
            }
            assert_eq!(
                RelayAdmissionLedger::rehydrate(record, &expected_ledger, UnixSeconds::new(2),)
                    .map(|_| ()),
                Err(RelayAdmissionError::InvalidRecord),
                "tamper={tamper}"
            );
        }
        // Tập kỳ vọng thiếu/thừa/trùng phiên đều fail-closed dù
        // bản ghi sổ nguyên vẹn.
        for sessions in [
            vec![expected_binding(stored_id, stored, 100, MANIFEST_DIGEST)],
            vec![
                expected_binding(stored_id, stored, 100, MANIFEST_DIGEST),
                expected_binding(realtime_id, realtime, MIB, MANIFEST_DIGEST),
                expected_binding(VaultTransferId::new(), realtime, MIB, MANIFEST_DIGEST),
            ],
            vec![
                expected_binding(stored_id, stored, 100, MANIFEST_DIGEST),
                expected_binding(stored_id, stored, 100, MANIFEST_DIGEST),
            ],
        ] {
            let expected = ExpectedRelayAdmissionLedgerBinding {
                account_id: account,
                sessions,
            };
            assert_eq!(
                RelayAdmissionLedger::rehydrate(
                    ledger.to_record(),
                    &expected,
                    UnixSeconds::new(2),
                )
                .map(|_| ()),
                Err(RelayAdmissionError::InvalidRecord)
            );
        }
        // Trên sổ gốc, thông số đã sửa không thành thử lại exact
        // giả; thử lại exact hợp lệ vẫn không hiệu ứng.
        assert_eq!(
            ledger
                .admit(
                    UnixSeconds::new(4),
                    stored_id,
                    stored,
                    max,
                    [8; 32],
                    &expected_stored,
                )
                .map(|_| ()),
            Err(RelayAdmissionError::TransferConflict)
        );
        assert!(matches!(
            ledger.admit(
                UnixSeconds::new(5),
                stored_id,
                stored,
                100,
                MANIFEST_DIGEST,
                &expected_stored,
            ),
            Ok(AdmissionOutcome::AlreadyAdmitted)
        ));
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
        let admission = match admit_matching_expected(
            &mut ledger,
            UnixSeconds::new(0),
            transfer_id,
            VaultTransferChannel::RealtimeRelay,
            MIB,
            MANIFEST_DIGEST,
        ) {
            Ok(AdmissionOutcome::Admitted(admission)) => admission,
            _ => panic!("expected admission"),
        };
        let budget = admission.session_byte_budget();
        let mut meter = SessionByteMeter::new(admission);
        meter.account(budget).expect("exhaust budget");
        match admit_matching_expected(
            &mut ledger,
            UnixSeconds::new(RELAY_REALTIME_WINDOW_SECS + 1),
            transfer_id,
            VaultTransferChannel::RealtimeRelay,
            MIB,
            MANIFEST_DIGEST,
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
        match admit_matching_expected(
            &mut ledger,
            UnixSeconds::new(RELAY_STORE_FORWARD_WINDOW_SECS),
            transfer_id,
            VaultTransferChannel::RealtimeRelay,
            MIB,
            MANIFEST_DIGEST,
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
            admit_matching_expected(
                &mut ledger,
                UnixSeconds::new(RELAY_STORE_FORWARD_WINDOW_SECS),
                VaultTransferId::new(),
                VaultTransferChannel::RealtimeRelay,
                MIB,
                MANIFEST_DIGEST,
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
            admit_matching_expected(
                &mut ledger,
                UnixSeconds::new(11),
                rejected,
                VaultTransferChannel::StoreAndForward,
                MIB,
                MANIFEST_DIGEST,
            )
            .map(|_| ()),
            Err(RelayAdmissionError::StoreForwardSlotOccupied)
        );
        assert_eq!(
            admit_matching_expected(
                &mut ledger,
                UnixSeconds::new(12),
                holder,
                VaultTransferChannel::StoreAndForward,
                MIB + 1,
                MANIFEST_DIGEST,
            )
            .map(|_| ()),
            Err(RelayAdmissionError::TransferConflict)
        );
        assert_eq!(
            admit_matching_expected(
                &mut ledger,
                UnixSeconds::new(13),
                VaultTransferId::new(),
                VaultTransferChannel::RealtimeRelay,
                0,
                MANIFEST_DIGEST,
            )
            .map(|_| ()),
            Err(RelayAdmissionError::InvalidDeclaredBytes)
        );
        assert_eq!(
            admit_matching_expected(
                &mut ledger,
                UnixSeconds::new(14),
                VaultTransferId::new(),
                VaultTransferChannel::Local,
                MIB,
                MANIFEST_DIGEST,
            )
            .map(|_| ()),
            Err(RelayAdmissionError::UnsupportedChannel)
        );
        ledger
            .release_store_forward(holder)
            .expect("release holder");
        // Id từng bị từ chối vì slot nhận được như phiên mới
        // (không phải AlreadyAdmitted/xung đột).
        match admit_matching_expected(
            &mut ledger,
            UnixSeconds::new(15),
            rejected,
            VaultTransferChannel::StoreAndForward,
            MIB,
            MANIFEST_DIGEST,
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
            admit_matching_expected(
                &mut ledger,
                UnixSeconds::new(17),
                VaultTransferId::new(),
                VaultTransferChannel::StoreAndForward,
                MIB,
                MANIFEST_DIGEST,
            )
            .map(|_| ()),
            Err(RelayAdmissionError::SessionLimitReached)
        );
        // Mốc của lần từ chối t=17 đã ghi nhận: lùi đồng hồ bị
        // chặn và observe rollback không phá sổ.
        assert_eq!(
            admit_matching_expected(
                &mut ledger,
                UnixSeconds::new(16),
                VaultTransferId::new(),
                VaultTransferChannel::RealtimeRelay,
                MIB,
                MANIFEST_DIGEST,
            )
            .map(|_| ()),
            Err(RelayAdmissionError::ClockRollback)
        );
        assert_eq!(
            ledger.observe_time(UnixSeconds::new(16)),
            Err(RelayAdmissionError::ClockRollback)
        );
        match admit_matching_expected(
            &mut ledger,
            UnixSeconds::new(17),
            holder,
            VaultTransferChannel::StoreAndForward,
            MIB,
            MANIFEST_DIGEST,
        ) {
            Ok(AdmissionOutcome::AlreadyAdmitted) => {}
            _ => panic!("expected ledger intact after rollback attempts"),
        }
    }

    #[test]
    fn security_poc_meter_overflow_and_exceed_attempts_do_not_poison_or_refund() {
        let mut ledger = ledger();
        let admission = match admit_matching_expected(
            &mut ledger,
            UnixSeconds::new(0),
            VaultTransferId::new(),
            VaultTransferChannel::RealtimeRelay,
            MIB,
            MANIFEST_DIGEST,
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
        match admit_matching_expected(
            &mut ledger,
            UnixSeconds::new(i64::MIN),
            first,
            VaultTransferChannel::RealtimeRelay,
            MIB,
            MANIFEST_DIGEST,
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
            admit_matching_expected(
                &mut ledger,
                UnixSeconds::new(i64::MIN),
                VaultTransferId::new(),
                VaultTransferChannel::RealtimeRelay,
                MIB,
                MANIFEST_DIGEST,
            )
            .map(|_| ()),
            Err(RelayAdmissionError::SessionLimitReached)
        );
        ledger
            .observe_time(UnixSeconds::new(i64::MIN))
            .expect("observe MIN");
        match admit_matching_expected(
            &mut ledger,
            UnixSeconds::new(i64::MIN),
            first,
            VaultTransferChannel::RealtimeRelay,
            MIB,
            MANIFEST_DIGEST,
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
            admit_matching_expected(
                &mut ledger,
                UnixSeconds::new(i64::MAX - 1),
                VaultTransferId::new(),
                VaultTransferChannel::RealtimeRelay,
                MIB,
                MANIFEST_DIGEST,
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
        let admitted = admit_matching_expected(
            &mut ledger,
            UnixSeconds::new(0),
            transfer_id,
            VaultTransferChannel::RealtimeRelay,
            MIB,
            MANIFEST_DIGEST,
        )
        .expect("admission");
        let already = admit_matching_expected(
            &mut ledger,
            UnixSeconds::new(1),
            transfer_id,
            VaultTransferChannel::RealtimeRelay,
            MIB,
            MANIFEST_DIGEST,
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
            RelayAdmissionError::InvalidRecord,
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
            admit_matching_expected(
                &mut ledger,
                UnixSeconds::new(86_399),
                VaultTransferId::new(),
                VaultTransferChannel::RealtimeRelay,
                MIB,
                MANIFEST_DIGEST,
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
            admit_matching_expected(
                &mut ledger,
                UnixSeconds::new(86_400),
                VaultTransferId::new(),
                VaultTransferChannel::RealtimeRelay,
                MIB,
                MANIFEST_DIGEST,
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
            admit_matching_expected(
                &mut ledger,
                UnixSeconds::new(20 * day),
                VaultTransferId::new(),
                VaultTransferChannel::StoreAndForward,
                MIB,
                MANIFEST_DIGEST,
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
            admit_matching_expected(
                &mut ledger,
                UnixSeconds::new(30 * day),
                VaultTransferId::new(),
                VaultTransferChannel::StoreAndForward,
                MIB,
                MANIFEST_DIGEST,
            )
            .map(|_| ()),
            Err(RelayAdmissionError::SessionLimitReached)
        );
    }

    #[test]
    fn qa_exact_retry_with_rollback_rejected_without_poisoning_ledger() {
        let mut ledger = ledger();
        let transfer_id = VaultTransferId::new();
        match admit_matching_expected(
            &mut ledger,
            UnixSeconds::new(100),
            transfer_id,
            VaultTransferChannel::RealtimeRelay,
            MIB,
            MANIFEST_DIGEST,
        ) {
            Ok(AdmissionOutcome::Admitted(_)) => {}
            _ => panic!("expected fresh admission"),
        }
        // Thử lại exact với đồng hồ lùi: rollback thắng cả
        // đường AlreadyAdmitted, và không đầu độc sổ.
        assert_eq!(
            admit_matching_expected(
                &mut ledger,
                UnixSeconds::new(99),
                transfer_id,
                VaultTransferChannel::RealtimeRelay,
                MIB,
                MANIFEST_DIGEST,
            )
            .map(|_| ()),
            Err(RelayAdmissionError::ClockRollback)
        );
        match admit_matching_expected(
            &mut ledger,
            UnixSeconds::new(100),
            transfer_id,
            VaultTransferChannel::RealtimeRelay,
            MIB,
            MANIFEST_DIGEST,
        ) {
            Ok(AdmissionOutcome::AlreadyAdmitted) => {}
            _ => panic!("expected AlreadyAdmitted at last observed instant"),
        }
    }

    #[test]
    fn qa_purge_one_second_before_boundary_keeps_record() {
        let mut ledger = ledger();
        let transfer_id = VaultTransferId::new();
        match admit_matching_expected(
            &mut ledger,
            UnixSeconds::new(0),
            transfer_id,
            VaultTransferChannel::RealtimeRelay,
            MIB,
            MANIFEST_DIGEST,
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
        match admit_matching_expected(
            &mut ledger,
            UnixSeconds::new(RELAY_STORE_FORWARD_WINDOW_SECS - 1),
            transfer_id,
            VaultTransferChannel::RealtimeRelay,
            MIB,
            MANIFEST_DIGEST,
        ) {
            Ok(AdmissionOutcome::AlreadyAdmitted) => {}
            _ => panic!("expected record kept before purge boundary"),
        }
        assert_eq!(
            admit_matching_expected(
                &mut ledger,
                UnixSeconds::new(RELAY_STORE_FORWARD_WINDOW_SECS - 1),
                transfer_id,
                VaultTransferChannel::RealtimeRelay,
                MIB + 1,
                MANIFEST_DIGEST,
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
            admit_matching_expected(
                &mut ledger_a,
                UnixSeconds::new(0),
                VaultTransferId::new(),
                VaultTransferChannel::RealtimeRelay,
                MIB,
                MANIFEST_DIGEST,
            )
            .map(|_| ()),
            Err(RelayAdmissionError::SessionLimitReached)
        );
        let transfer_id = VaultTransferId::new();
        let admission = match admit_matching_expected(
            &mut ledger_b,
            UnixSeconds::new(0),
            transfer_id,
            VaultTransferChannel::RealtimeRelay,
            MIB,
            MANIFEST_DIGEST,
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

    fn admission_entry(
        transfer_id: VaultTransferId,
        channel: VaultTransferChannel,
        declared: u64,
        admitted_at: i64,
    ) -> RelayAdmissionRecord {
        RelayAdmissionRecord {
            transfer_id,
            channel,
            declared_vault_ciphertext_bytes: declared,
            manifest_digest: MANIFEST_DIGEST,
            admitted_at: UnixSeconds::new(admitted_at),
        }
    }

    fn ledger_record(
        records: Vec<RelayAdmissionRecord>,
        active_store_forward: Option<VaultTransferId>,
        last_observed: Option<i64>,
    ) -> RelayAdmissionLedgerRecord {
        RelayAdmissionLedgerRecord {
            account_id: AccountId::new(),
            records,
            active_store_forward,
            last_observed: last_observed.map(UnixSeconds::new),
        }
    }

    #[test]
    fn ledger_record_rehydrate_roundtrip_keeps_records_slot_and_clock() {
        let mut ledger = ledger();
        let realtime = admit_ok(&mut ledger, 100, VaultTransferChannel::RealtimeRelay, MIB);
        admit_ok(&mut ledger, 110, VaultTransferChannel::RealtimeRelay, MIB);
        let stored = admit_ok(&mut ledger, 120, VaultTransferChannel::StoreAndForward, MIB);
        let record = ledger.to_record();
        assert_eq!(record.records.len(), 3);
        assert_eq!(record.active_store_forward, Some(stored));
        assert_eq!(record.last_observed, Some(UnixSeconds::new(120)));

        let mut restored = rehydrate_ledger_matching(record, UnixSeconds::new(130)).unwrap();
        // Thử lại exact sau dựng lại: AlreadyAdmitted, không
        // mint Admission/meter mới, không đếm lại.
        assert!(matches!(
            admit_matching_expected(
                &mut restored,
                UnixSeconds::new(130),
                realtime,
                VaultTransferChannel::RealtimeRelay,
                MIB,
                MANIFEST_DIGEST,
            ),
            Ok(AdmissionOutcome::AlreadyAdmitted)
        ));
        // Slot lưu tạm còn bị giữ sau dựng lại.
        assert_eq!(
            admit_matching_expected(
                &mut restored,
                UnixSeconds::new(131),
                VaultTransferId::new(),
                VaultTransferChannel::StoreAndForward,
                MIB,
                MANIFEST_DIGEST,
            )
            .map(|_| ()),
            Err(RelayAdmissionError::StoreForwardSlotOccupied)
        );
        // Đồng hồ không lùi dưới last_observed đã khôi phục.
        assert_eq!(
            admit_matching_expected(
                &mut restored,
                UnixSeconds::new(119),
                VaultTransferId::new(),
                VaultTransferChannel::RealtimeRelay,
                MIB,
                MANIFEST_DIGEST,
            )
            .map(|_| ()),
            Err(RelayAdmissionError::ClockRollback)
        );
        // Giải phóng đúng holder rồi nhận phiên lưu tạm mới.
        restored.release_store_forward(stored).unwrap();
        admit_ok(
            &mut restored,
            140,
            VaultTransferChannel::StoreAndForward,
            MIB,
        );

        // Sổ rỗng và holder lưu tạm cũ ngoài cửa sổ (purge giữ
        // holder) đều dựng lại được.
        assert!(
            rehydrate_ledger_matching(ledger_record(vec![], None, None), UnixSeconds::new(0))
                .is_ok()
        );
        let holder = VaultTransferId::new();
        let old = RELAY_STORE_FORWARD_WINDOW_SECS + 100;
        assert!(
            rehydrate_ledger_matching(
                ledger_record(
                    vec![admission_entry(
                        holder,
                        VaultTransferChannel::StoreAndForward,
                        MIB,
                        0,
                    )],
                    Some(holder),
                    Some(old),
                ),
                UnixSeconds::new(old),
            )
            .is_ok()
        );
        // Đúng trần cửa sổ và bản ghi tại đúng biên cửa sổ nửa
        // mở đều hợp lệ.
        let records = (0..3)
            .map(|_| {
                admission_entry(
                    VaultTransferId::new(),
                    VaultTransferChannel::RealtimeRelay,
                    MIB,
                    0,
                )
            })
            .chain([admission_entry(
                VaultTransferId::new(),
                VaultTransferChannel::RealtimeRelay,
                MIB,
                RELAY_REALTIME_WINDOW_SECS,
            )])
            .collect();
        assert!(
            rehydrate_ledger_matching(
                ledger_record(records, None, Some(RELAY_REALTIME_WINDOW_SECS)),
                UnixSeconds::new(RELAY_REALTIME_WINDOW_SECS),
            )
            .is_ok()
        );
    }

    #[test]
    fn ledger_rehydrate_rejects_each_infeasible_record() {
        let realtime = VaultTransferChannel::RealtimeRelay;
        let stored = VaultTransferChannel::StoreAndForward;
        let id = VaultTransferId::new();
        let cases: Vec<(&str, RelayAdmissionLedgerRecord, i64)> = vec![
            (
                "local-channel",
                ledger_record(
                    vec![admission_entry(id, VaultTransferChannel::Local, MIB, 0)],
                    None,
                    Some(0),
                ),
                10,
            ),
            (
                "declared-zero",
                ledger_record(vec![admission_entry(id, realtime, 0, 0)], None, Some(0)),
                10,
            ),
            (
                "declared-overflow",
                ledger_record(
                    vec![admission_entry(id, realtime, u64::MAX, 0)],
                    None,
                    Some(0),
                ),
                10,
            ),
            (
                "admitted-after-now",
                ledger_record(vec![admission_entry(id, realtime, MIB, 11)], None, Some(11)),
                10,
            ),
            (
                "admitted-not-monotonic",
                ledger_record(
                    vec![
                        admission_entry(VaultTransferId::new(), realtime, MIB, 10),
                        admission_entry(VaultTransferId::new(), realtime, MIB, 9),
                    ],
                    None,
                    Some(10),
                ),
                20,
            ),
            (
                "duplicate-transfer",
                ledger_record(
                    vec![
                        admission_entry(id, realtime, MIB, 0),
                        admission_entry(id, realtime, MIB, 1),
                    ],
                    None,
                    Some(1),
                ),
                10,
            ),
            (
                "realtime-window-over-cap",
                ledger_record(
                    (0..4)
                        .map(|_| admission_entry(VaultTransferId::new(), realtime, MIB, 0))
                        .collect(),
                    None,
                    Some(0),
                ),
                10,
            ),
            (
                "store-forward-window-over-cap",
                ledger_record(
                    (0..4)
                        .map(|day| {
                            admission_entry(VaultTransferId::new(), stored, MIB, day * 24 * 60 * 60)
                        })
                        .collect(),
                    None,
                    Some(3 * 24 * 60 * 60),
                ),
                4 * 24 * 60 * 60,
            ),
            (
                "slot-holder-not-in-records",
                ledger_record(
                    vec![admission_entry(id, stored, MIB, 0)],
                    Some(VaultTransferId::new()),
                    Some(0),
                ),
                10,
            ),
            (
                "slot-holder-not-store-forward",
                ledger_record(
                    vec![admission_entry(id, realtime, MIB, 0)],
                    Some(id),
                    Some(0),
                ),
                10,
            ),
            (
                "last-observed-after-now",
                ledger_record(vec![admission_entry(id, realtime, MIB, 0)], None, Some(11)),
                10,
            ),
            (
                "last-observed-before-last-admission",
                ledger_record(vec![admission_entry(id, realtime, MIB, 10)], None, Some(9)),
                20,
            ),
            (
                "last-observed-missing-with-records",
                ledger_record(vec![admission_entry(id, realtime, MIB, 0)], None, None),
                10,
            ),
        ];
        for (label, record, now) in cases {
            assert_eq!(
                rehydrate_ledger_matching(record, UnixSeconds::new(now)).map(|_| ()),
                Err(RelayAdmissionError::InvalidRecord),
                "{label}"
            );
        }
        assert_eq!(
            RelayAdmissionError::InvalidRecord.public_code(),
            "vault.transfer_not_available"
        );
    }

    #[test]
    fn meter_rehydrate_keeps_used_and_recomputes_budget() {
        let mut ledger = ledger();
        let transfer_id = VaultTransferId::new();
        let admission = match admit_matching_expected(
            &mut ledger,
            UnixSeconds::new(0),
            transfer_id,
            VaultTransferChannel::StoreAndForward,
            MIB,
            MANIFEST_DIGEST,
        ) {
            Ok(AdmissionOutcome::Admitted(admission)) => admission,
            _ => panic!("expected admission"),
        };
        assert_eq!(admission.declared_vault_ciphertext_bytes(), MIB);
        let budget = admission.session_byte_budget();
        let mut meter = SessionByteMeter::new(admission);
        meter.account(1_000).unwrap();
        let record = meter.to_record();
        assert_eq!(record.transfer_id, transfer_id);
        assert_eq!(record.used_bytes, 1_000);

        // Khôi phục giữ used, ngân sách tính lại đúng trần gói
        // lưu tạm; hạch toán tiếp tới đúng ngân sách rồi chặn.
        let mut restored = rehydrate_meter_matching(record).unwrap();
        assert_eq!(restored.used_bytes(), 1_000);
        assert_eq!(restored.budget_bytes(), budget);
        assert_eq!(restored.declared_vault_ciphertext_bytes(), MIB);
        restored.account(budget - 1_000).unwrap();
        assert_eq!(restored.used_bytes(), budget);
        assert_eq!(
            restored.account(1),
            Err(RelayAdmissionError::ByteBudgetExceeded)
        );

        // used đúng ngân sách tính lại hợp lệ cả hai kênh relay
        // (realtime gồm +10% retry).
        for channel in [
            VaultTransferChannel::RealtimeRelay,
            VaultTransferChannel::StoreAndForward,
        ] {
            let budget = session_byte_budget(channel, MIB).unwrap();
            let restored = rehydrate_meter_matching(SessionByteMeterRecord {
                transfer_id: VaultTransferId::new(),
                channel,
                declared_vault_ciphertext_bytes: MIB,
                manifest_digest: MANIFEST_DIGEST,
                used_bytes: budget,
            })
            .unwrap();
            assert_eq!(restored.budget_bytes(), budget);
            assert_eq!(restored.used_bytes(), budget);
        }

        // Bất khả thi: used vượt ngân sách tính lại, kênh cục
        // bộ, khai báo 0/tràn.
        let budget = session_byte_budget(VaultTransferChannel::StoreAndForward, MIB).unwrap();
        for (label, record) in [
            (
                "used-over-budget",
                SessionByteMeterRecord {
                    transfer_id: VaultTransferId::new(),
                    channel: VaultTransferChannel::StoreAndForward,
                    declared_vault_ciphertext_bytes: MIB,
                    manifest_digest: MANIFEST_DIGEST,
                    used_bytes: budget + 1,
                },
            ),
            (
                "local-channel",
                SessionByteMeterRecord {
                    transfer_id: VaultTransferId::new(),
                    channel: VaultTransferChannel::Local,
                    declared_vault_ciphertext_bytes: MIB,
                    manifest_digest: MANIFEST_DIGEST,
                    used_bytes: 0,
                },
            ),
            (
                "declared-zero",
                SessionByteMeterRecord {
                    transfer_id: VaultTransferId::new(),
                    channel: VaultTransferChannel::RealtimeRelay,
                    declared_vault_ciphertext_bytes: 0,
                    manifest_digest: MANIFEST_DIGEST,
                    used_bytes: 0,
                },
            ),
            (
                "declared-overflow",
                SessionByteMeterRecord {
                    transfer_id: VaultTransferId::new(),
                    channel: VaultTransferChannel::RealtimeRelay,
                    declared_vault_ciphertext_bytes: u64::MAX,
                    manifest_digest: MANIFEST_DIGEST,
                    used_bytes: 0,
                },
            ),
        ] {
            assert_eq!(
                rehydrate_meter_matching(record).map(|_| ()),
                Err(RelayAdmissionError::InvalidRecord),
                "{label}"
            );
        }
    }

    #[test]
    fn qa_declared_max_minus_one_single_byte_digest_purge_expected_set_and_rejected_id_reuse() {
        let max = duovault_domain::cto_policy::RELAY_DECLARED_VAULT_MAX_BYTES;
        let stored = VaultTransferChannel::StoreAndForward;
        let realtime = VaultTransferChannel::RealtimeRelay;
        // Admission tại khai báo max - 1 / max: trần gói và
        // ngân sách hardcode (floor 5% rồi floor 10% realtime:
        // cap(max-1) = 5_653_921_790, ngân sách realtime
        // max - 1 = 6_219_313_969, max = 6_219_313_971).
        for (channel, declared, cap, budget) in [
            (stored, max - 1, 5_653_921_790, 6_219_313_969),
            (realtime, max - 1, 5_653_921_790, 6_219_313_969),
            (realtime, max, 5_653_921_792, 6_219_313_971),
        ] {
            let mut ledger = ledger();
            match admit_matching_expected(
                &mut ledger,
                UnixSeconds::new(0),
                VaultTransferId::new(),
                channel,
                declared,
                MANIFEST_DIGEST,
            ) {
                Ok(AdmissionOutcome::Admitted(admission)) => {
                    assert_eq!(admission.declared_vault_ciphertext_bytes(), declared);
                    assert_eq!(admission.package_cap_bytes(), cap, "{channel:?}");
                    assert_eq!(admission.session_byte_budget(), budget, "{channel:?}");
                }
                _ => panic!("expected admission at declared {declared}"),
            }
        }
        // Digest đúng một byte khác 0 (byte đầu/byte cuối) nhận
        // được, thử lại exact gồm đúng digest đó, digest 0 cùng
        // id là xung đột; sổ/meter dựng lại giữ digest.
        let mut first_byte = [0; 32];
        first_byte[0] = 1;
        let mut last_byte = [0; 32];
        last_byte[31] = 1;
        for digest in [first_byte, last_byte] {
            let mut ledger = ledger();
            let transfer_id = VaultTransferId::new();
            let admission = match admit_matching_expected(
                &mut ledger,
                UnixSeconds::new(0),
                transfer_id,
                realtime,
                MIB,
                digest,
            ) {
                Ok(AdmissionOutcome::Admitted(admission)) => admission,
                _ => panic!("expected admission with single-byte digest"),
            };
            assert_eq!(admission.manifest_digest(), digest);
            assert!(matches!(
                admit_matching_expected(
                    &mut ledger,
                    UnixSeconds::new(1),
                    transfer_id,
                    realtime,
                    MIB,
                    digest,
                ),
                Ok(AdmissionOutcome::AlreadyAdmitted)
            ));
            assert_eq!(
                admit_matching_expected(
                    &mut ledger,
                    UnixSeconds::new(2),
                    transfer_id,
                    realtime,
                    MIB,
                    [0; 32],
                )
                .map(|_| ()),
                Err(RelayAdmissionError::TransferConflict)
            );
            let mut restored =
                rehydrate_ledger_matching(ledger.to_record(), UnixSeconds::new(3)).unwrap();
            assert!(matches!(
                admit_matching_expected(
                    &mut restored,
                    UnixSeconds::new(3),
                    transfer_id,
                    realtime,
                    MIB,
                    digest,
                ),
                Ok(AdmissionOutcome::AlreadyAdmitted)
            ));
            let meter = SessionByteMeter::new(admission);
            let restored_meter = rehydrate_meter_matching(meter.to_record()).unwrap();
            assert_eq!(restored_meter.manifest_digest(), digest);
        }
        // Id bị từ chối vì khai báo vượt trần / digest 0 không
        // ghi sổ: dùng lại chính id đó với thông số hợp lệ nhận
        // như phiên mới (không AlreadyAdmitted/xung đột), và
        // các lần từ chối không ăn trần kênh nào.
        let mut ledger = ledger();
        let over_max_id = VaultTransferId::new();
        let zero_digest_id = VaultTransferId::new();
        assert_eq!(
            admit_matching_expected(
                &mut ledger,
                UnixSeconds::new(0),
                over_max_id,
                stored,
                max + 1,
                MANIFEST_DIGEST,
            )
            .map(|_| ()),
            Err(RelayAdmissionError::InvalidDeclaredBytes)
        );
        assert_eq!(
            admit_matching_expected(
                &mut ledger,
                UnixSeconds::new(1),
                zero_digest_id,
                realtime,
                MIB,
                [0; 32],
            )
            .map(|_| ()),
            Err(RelayAdmissionError::InvalidDeclaredBytes)
        );
        assert!(matches!(
            admit_matching_expected(
                &mut ledger,
                UnixSeconds::new(2),
                over_max_id,
                stored,
                MIB,
                MANIFEST_DIGEST,
            ),
            Ok(AdmissionOutcome::Admitted(_))
        ));
        ledger.release_store_forward(over_max_id).unwrap();
        for now in [3, 4] {
            let id = admit_ok(&mut ledger, now, stored, MIB);
            ledger.release_store_forward(id).unwrap();
        }
        assert_eq!(
            admit_matching_expected(
                &mut ledger,
                UnixSeconds::new(5),
                VaultTransferId::new(),
                stored,
                MIB,
                MANIFEST_DIGEST,
            )
            .map(|_| ()),
            Err(RelayAdmissionError::SessionLimitReached)
        );
        assert!(matches!(
            admit_matching_expected(
                &mut ledger,
                UnixSeconds::new(6),
                zero_digest_id,
                realtime,
                MIB,
                MANIFEST_DIGEST,
            ),
            Ok(AdmissionOutcome::Admitted(_))
        ));
        admit_ok(&mut ledger, 7, realtime, MIB);
        admit_ok(&mut ledger, 8, realtime, MIB);
        assert_eq!(
            admit_matching_expected(
                &mut ledger,
                UnixSeconds::new(9),
                VaultTransferId::new(),
                realtime,
                MIB,
                MANIFEST_DIGEST,
            )
            .map(|_| ()),
            Err(RelayAdmissionError::SessionLimitReached)
        );
        // Hàng rào tập sổ qua purge: phiên realtime cũ bị purge,
        // holder lưu tạm (digest một byte) còn giữ. Tập kỳ vọng
        // thẩm quyền chỉ gồm holder chưa purge thì dựng lại
        // được (thứ tự tập không quan trọng), tập còn chứa
        // phiên đã purge / thiếu holder / chỉ phiên đã purge
        // đều `InvalidRecord`; holder trỏ phiên đã purge cũng
        // bất khả thi.
        let account = AccountId::new();
        let mut ledger = RelayAdmissionLedger::new(account);
        let purged_id = VaultTransferId::new();
        let holder_id = VaultTransferId::new();
        let expected_purged = expected_binding(purged_id, realtime, MIB, MANIFEST_DIGEST);
        let expected_holder = expected_binding(holder_id, stored, 100, last_byte);
        assert!(matches!(
            ledger.admit(
                UnixSeconds::new(0),
                purged_id,
                realtime,
                MIB,
                MANIFEST_DIGEST,
                &expected_purged,
            ),
            Ok(AdmissionOutcome::Admitted(_))
        ));
        assert!(matches!(
            ledger.admit(
                UnixSeconds::new(1),
                holder_id,
                stored,
                100,
                last_byte,
                &expected_holder,
            ),
            Ok(AdmissionOutcome::Admitted(_))
        ));
        // Trước purge, tập kỳ vọng xáo thứ tự vẫn khớp tập sổ.
        let shuffled = ExpectedRelayAdmissionLedgerBinding {
            account_id: account,
            sessions: vec![
                expected_binding(holder_id, stored, 100, last_byte),
                expected_binding(purged_id, realtime, MIB, MANIFEST_DIGEST),
            ],
        };
        assert!(
            RelayAdmissionLedger::rehydrate(ledger.to_record(), &shuffled, UnixSeconds::new(1))
                .is_ok()
        );
        let purge_at = RELAY_STORE_FORWARD_WINDOW_SECS + 1;
        ledger.observe_time(UnixSeconds::new(purge_at)).unwrap();
        let record = ledger.to_record();
        assert_eq!(record.records.len(), 1);
        assert_eq!(record.records[0].transfer_id, holder_id);
        assert_eq!(record.active_store_forward, Some(holder_id));
        for sessions in [
            vec![
                expected_binding(holder_id, stored, 100, last_byte),
                expected_binding(purged_id, realtime, MIB, MANIFEST_DIGEST),
            ],
            vec![],
            vec![expected_binding(purged_id, realtime, MIB, MANIFEST_DIGEST)],
        ] {
            let expected = ExpectedRelayAdmissionLedgerBinding {
                account_id: account,
                sessions,
            };
            assert_eq!(
                RelayAdmissionLedger::rehydrate(
                    ledger.to_record(),
                    &expected,
                    UnixSeconds::new(purge_at),
                )
                .map(|_| ()),
                Err(RelayAdmissionError::InvalidRecord)
            );
        }
        let holder_only = ExpectedRelayAdmissionLedgerBinding {
            account_id: account,
            sessions: vec![expected_binding(holder_id, stored, 100, last_byte)],
        };
        let mut tampered_holder = ledger.to_record();
        tampered_holder.active_store_forward = Some(purged_id);
        assert_eq!(
            RelayAdmissionLedger::rehydrate(
                tampered_holder,
                &holder_only,
                UnixSeconds::new(purge_at),
            )
            .map(|_| ()),
            Err(RelayAdmissionError::InvalidRecord)
        );
        let mut restored = RelayAdmissionLedger::rehydrate(
            ledger.to_record(),
            &holder_only,
            UnixSeconds::new(purge_at),
        )
        .unwrap();
        // Holder còn slot + thử lại exact sau purge/dựng lại;
        // phiên đã purge nhận lại như phiên mới tính trần.
        assert!(matches!(
            restored.admit(
                UnixSeconds::new(purge_at),
                holder_id,
                stored,
                100,
                last_byte,
                &expected_holder,
            ),
            Ok(AdmissionOutcome::AlreadyAdmitted)
        ));
        assert_eq!(
            admit_matching_expected(
                &mut restored,
                UnixSeconds::new(purge_at),
                VaultTransferId::new(),
                stored,
                MIB,
                MANIFEST_DIGEST,
            )
            .map(|_| ()),
            Err(RelayAdmissionError::StoreForwardSlotOccupied)
        );
        assert!(matches!(
            restored.admit(
                UnixSeconds::new(purge_at),
                purged_id,
                realtime,
                MIB,
                MANIFEST_DIGEST,
                &expected_purged,
            ),
            Ok(AdmissionOutcome::Admitted(_))
        ));
        restored.release_store_forward(holder_id).unwrap();
    }

    #[test]
    fn qa_rehydrate_window_minus_one_slot_retry_and_meter_boundary() {
        // Dựng lại trần cửa sổ ±1 cả hai kênh: bản ghi thứ tư tại
        // window-1 còn trong cửa sổ nửa mở của ba bản ghi đầu nên
        // vượt trần, tại đúng window thì ba bản ghi tại biên dưới
        // rơi ra và bản ghi hợp lệ.
        for (channel, window, seeds) in [
            (
                VaultTransferChannel::RealtimeRelay,
                RELAY_REALTIME_WINDOW_SECS,
                [0, 0, 0],
            ),
            (
                VaultTransferChannel::StoreAndForward,
                RELAY_STORE_FORWARD_WINDOW_SECS,
                [0, 24 * 60 * 60, 2 * 24 * 60 * 60],
            ),
        ] {
            let mut records: Vec<_> = seeds
                .into_iter()
                .map(|at| admission_entry(VaultTransferId::new(), channel, MIB, at))
                .collect();
            records.push(admission_entry(
                VaultTransferId::new(),
                channel,
                MIB,
                window - 1,
            ));
            assert_eq!(
                rehydrate_ledger_matching(
                    ledger_record(records, None, Some(window - 1)),
                    UnixSeconds::new(window - 1),
                )
                .map(|_| ()),
                Err(RelayAdmissionError::InvalidRecord),
                "{channel:?} window-1"
            );
            let mut records: Vec<_> = seeds
                .into_iter()
                .map(|at| admission_entry(VaultTransferId::new(), channel, MIB, at))
                .collect();
            records.push(admission_entry(
                VaultTransferId::new(),
                channel,
                MIB,
                window,
            ));
            assert!(
                rehydrate_ledger_matching(
                    ledger_record(records, None, Some(window)),
                    UnixSeconds::new(window),
                )
                .is_ok(),
                "{channel:?} window"
            );
        }

        // Holder slot phải là phiên lưu tạm mới nhất: slot bận
        // chặn phiên lưu tạm mới và thử lại exact không chiếm
        // lại slot, nên holder cũ hơn một phiên lưu tạm khác là
        // lịch sử bất khả thi; phiên realtime sau holder thì
        // vẫn hợp lệ.
        let holder = VaultTransferId::new();
        assert_eq!(
            rehydrate_ledger_matching(
                ledger_record(
                    vec![
                        admission_entry(holder, VaultTransferChannel::StoreAndForward, MIB, 0,),
                        admission_entry(
                            VaultTransferId::new(),
                            VaultTransferChannel::StoreAndForward,
                            MIB,
                            1,
                        ),
                    ],
                    Some(holder),
                    Some(1),
                ),
                UnixSeconds::new(2),
            )
            .map(|_| ()),
            Err(RelayAdmissionError::InvalidRecord)
        );
        assert!(
            rehydrate_ledger_matching(
                ledger_record(
                    vec![
                        admission_entry(holder, VaultTransferChannel::StoreAndForward, MIB, 0,),
                        admission_entry(
                            VaultTransferId::new(),
                            VaultTransferChannel::RealtimeRelay,
                            MIB,
                            1,
                        ),
                    ],
                    Some(holder),
                    Some(1),
                ),
                UnixSeconds::new(2),
            )
            .is_ok()
        );

        // Slot lưu tạm + idempotency qua release và rehydrate:
        // thử lại exact sau khi giải phóng không chiếm lại slot,
        // phiên mới chiếm slot, thử lại exact của phiên cũ không
        // cướp slot, và sau dựng lại + giải phóng holder thì
        // đúng một phiên lưu tạm mới nữa được nhận (trần 3/30d).
        let stored = VaultTransferChannel::StoreAndForward;
        let mut ledger = ledger();
        let first = admit_ok(&mut ledger, 0, stored, MIB);
        ledger.release_store_forward(first).unwrap();
        assert!(matches!(
            admit_matching_expected(
                &mut ledger,
                UnixSeconds::new(1),
                first,
                stored,
                MIB,
                MANIFEST_DIGEST
            ),
            Ok(AdmissionOutcome::AlreadyAdmitted)
        ));
        let second = admit_ok(&mut ledger, 1, stored, MIB);
        assert!(matches!(
            admit_matching_expected(
                &mut ledger,
                UnixSeconds::new(2),
                first,
                stored,
                MIB,
                MANIFEST_DIGEST
            ),
            Ok(AdmissionOutcome::AlreadyAdmitted)
        ));
        assert_eq!(
            admit_matching_expected(
                &mut ledger,
                UnixSeconds::new(2),
                VaultTransferId::new(),
                stored,
                MIB,
                MANIFEST_DIGEST,
            )
            .map(|_| ()),
            Err(RelayAdmissionError::StoreForwardSlotOccupied)
        );
        let mut restored =
            rehydrate_ledger_matching(ledger.to_record(), UnixSeconds::new(2)).unwrap();
        restored.release_store_forward(second).unwrap();
        assert!(matches!(
            admit_matching_expected(
                &mut restored,
                UnixSeconds::new(3),
                second,
                stored,
                MIB,
                MANIFEST_DIGEST
            ),
            Ok(AdmissionOutcome::AlreadyAdmitted)
        ));
        let third = admit_ok(&mut restored, 3, stored, MIB);
        assert!(matches!(
            admit_matching_expected(
                &mut restored,
                UnixSeconds::new(4),
                first,
                stored,
                MIB,
                MANIFEST_DIGEST
            ),
            Ok(AdmissionOutcome::AlreadyAdmitted)
        ));
        assert_eq!(
            restored.release_store_forward(first),
            Err(RelayAdmissionError::StoreForwardSlotNotHeld)
        );
        restored.release_store_forward(third).unwrap();

        // Meter dựng lại tại budget-1 cả hai kênh: hạch toán
        // đúng 1 byte cuối được, chunk 0 là InvalidChunk và 1
        // byte nữa vượt ngân sách, used không đổi sau từ chối.
        for channel in [
            VaultTransferChannel::RealtimeRelay,
            VaultTransferChannel::StoreAndForward,
        ] {
            let budget = session_byte_budget(channel, MIB).unwrap();
            let mut meter = rehydrate_meter_matching(SessionByteMeterRecord {
                transfer_id: VaultTransferId::new(),
                channel,
                declared_vault_ciphertext_bytes: MIB,
                manifest_digest: MANIFEST_DIGEST,
                used_bytes: budget - 1,
            })
            .unwrap();
            meter.account(1).unwrap();
            assert_eq!(meter.used_bytes(), budget);
            assert_eq!(meter.account(0), Err(RelayAdmissionError::InvalidChunk));
            assert_eq!(
                meter.account(1),
                Err(RelayAdmissionError::ByteBudgetExceeded)
            );
            assert_eq!(meter.used_bytes(), budget);
        }
    }
}
