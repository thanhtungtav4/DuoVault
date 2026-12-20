//! Canh một phiên truyền ciphertext theo vé domain đã tiêu
//! thụ (CTO-BS2-01, B3/H1/H5).
//!
//! Domain ([`duovault_domain::access_ticket`]) quyết cấp/tiêu
//! thụ/đặt chỗ byte hậu-thu-hồi; module này chỉ canh **một**
//! phiên truyền sau khi domain đã tiêu thụ vé: không đếm
//! outstanding, không đếm đặt chỗ hậu-thu-hồi (domain H1 sở
//! hữu), không xác minh proof-of-possession/chữ ký vé (định
//! dạng/ký vé chờ ADR G1/G2), không route/provider/crypto.
//! Dữ liệu trong test là dữ liệu giả.
//!
//! # Hợp đồng tầng gọi
//!
//! - Chỉ mint [`VerifiedTransferAuthorization`] sau khi domain
//!   `consume` trả `Applied` kèm hiệu ứng `TransferAuthorized`;
//!   mint khi chưa tiêu thụ là phá vỡ hợp đồng (rủi ro tồn dư
//!   như mọi khẳng định mờ hiện hữu trong domain).
//! - Byte được cấp phép qua [`TransferSession::serve_chunk`]
//!   tính là đã phục vụ ngay, không hoàn phần socket gửi
//!   thiếu (khớp H1 không hoàn); tầng gọi cấm gửi quá
//!   [`ServePermit::len`].
//! - Không byte nào cấp tại/sau deadline của vé (B3: không
//!   trickle qua hạn vé); guard tự chọn kích thước chunk là
//!   không có — tầng gọi quyết, guard chỉ chặn trần range.
//! - Cắt ngay chỉ cho khóa tài khoản/khóa space (H5); ân hạn
//!   thành viên/thiết bị thuộc domain, module này cố ý không
//!   có API cho nó, và phiên đã terminal không hồi sinh được
//!   (mở khóa không cứu stream đã cắt).
//! - Sau terminal, tầng gọi lấy
//!   [`TransferSession::take_finish_directive`] đúng một lần và
//!   báo domain `finish` bằng directive đó; slot outstanding
//!   chỉ domain giải phóng khi nhận báo cáo này.
//! - Đồng hồ là `now` giờ server tầng gọi truyền; rollback bị
//!   từ chối fail-closed.
//!
//! Khẳng định/permit/phiên không `Clone`/`Serialize`, `Debug`
//! che toàn bộ giá trị/định danh, lỗi ra ngoài chỉ
//! [`TransferGuardError::public_code`] generic duy nhất
//! `access_ticket.not_available`.
//!
//! ```compile_fail
//! use duovault_proxy::transfer_guard::VerifiedTransferAuthorization;
//! fn assert_clone<T: Clone>() {}
//! assert_clone::<VerifiedTransferAuthorization>();
//! ```
//!
//! ```compile_fail
//! use duovault_proxy::transfer_guard::VerifiedTransferAuthorization;
//! fn assert_serialize<T: serde::Serialize>() {}
//! assert_serialize::<VerifiedTransferAuthorization>();
//! ```
//!
//! ```compile_fail
//! use duovault_proxy::transfer_guard::ServePermit;
//! fn assert_clone<T: Clone>() {}
//! assert_clone::<ServePermit>();
//! ```
//!
//! ```compile_fail
//! use duovault_proxy::transfer_guard::ServePermit;
//! fn assert_serialize<T: serde::Serialize>() {}
//! assert_serialize::<ServePermit>();
//! ```
//!
//! ```compile_fail
//! use duovault_proxy::transfer_guard::TransferSession;
//! fn assert_clone<T: Clone>() {}
//! assert_clone::<TransferSession>();
//! ```
//!
//! ```compile_fail
//! use duovault_proxy::transfer_guard::TransferSession;
//! fn assert_serialize<T: serde::Serialize>() {}
//! assert_serialize::<TransferSession>();
//! ```

use std::fmt;

use duovault_domain::access_ticket::{
    AccessTicketPolicy, ByteRange, TicketFinishEnd, TicketOperation,
};
use duovault_domain::ids::{AccountId, DeviceId, SpaceId, TicketId};
use duovault_domain::invite::UnixSeconds;

const PUBLIC_CODE: &str = "access_ticket.not_available";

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

/// Lỗi guard nội bộ, phân biệt lý do cho phía server/test; ra
/// ngoài chỉ [`TransferGuardError::public_code`] generic duy
/// nhất, `Display`/`Debug` che, không lộ định danh/tồn tại vé.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum TransferGuardError {
    /// Khẳng định truyền không khớp chính sách vé CTO (thao
    /// tác `Delete`, thiếu range, range/TTL vượt trần,
    /// deadline không sau mốc cấp).
    InvalidAuthorization,
    /// Đồng hồ server đi lùi so với mốc đã quan sát.
    ClockRollback,
    /// Chunk yêu cầu 0 byte.
    InvalidChunk,
    /// Đã tới/quá deadline vé; phiên đã chuyển terminal.
    DeadlineReached,
    /// Phiên đã terminal; không cấp byte/cắt/hủy thêm được.
    AlreadyTerminal,
    /// Cộng byte tràn `u64` (fail-closed, không wrap).
    Overflow,
}

impl TransferGuardError {
    /// Mã lỗi công khai duy nhất được phép trả ra ngoài, giống
    /// nhau cho mọi biến thể.
    #[must_use]
    pub const fn public_code(self) -> &'static str {
        PUBLIC_CODE
    }
}

impl fmt::Display for TransferGuardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("access ticket not available")
    }
}

impl std::error::Error for TransferGuardError {}

redacted_debug!(TransferGuardError);

/// Khẳng định mờ rằng domain đã tiêu thụ một vé và cho phép
/// đúng một phiên truyền khoảng byte của vé đó. Chỉ mint qua
/// [`VerifiedTransferAuthorization::from_domain_consume`] theo
/// hợp đồng tầng gọi ở doc module; không `Clone`/`Serialize`,
/// `Debug` che.
pub struct VerifiedTransferAuthorization {
    ticket_id: TicketId,
    account_id: AccountId,
    device_id: DeviceId,
    space_id: SpaceId,
    operation: TicketOperation,
    range: ByteRange,
    issued_at: UnixSeconds,
    deadline: UnixSeconds,
}

redacted_debug!(VerifiedTransferAuthorization);

impl VerifiedTransferAuthorization {
    /// Mint khẳng định từ kết quả tiêu thụ vé của domain.
    ///
    /// Validate fail-closed theo
    /// [`AccessTicketPolicy::cto`]: `deadline > issued_at`,
    /// `deadline - issued_at <= TICKET_TTL_SECS` (90 giây),
    /// thao tác thuộc {`Read`, `Write`, `Overwrite`} và
    /// `range` là `Some` với độ dài không vượt
    /// `TICKET_MAX_RANGE_BYTES` (64 MiB). `Delete` bị từ chối
    /// tại đây: phá hủy đi đường broker + kiểm online/CAS của
    /// domain, không có phiên byte qua proxy.
    ///
    /// # Errors
    ///
    /// [`TransferGuardError::InvalidAuthorization`] khi bất kỳ
    /// điều kiện nào trên không thỏa.
    #[allow(clippy::too_many_arguments)]
    pub fn from_domain_consume(
        ticket_id: TicketId,
        account_id: AccountId,
        device_id: DeviceId,
        space_id: SpaceId,
        operation: TicketOperation,
        range: Option<ByteRange>,
        issued_at: UnixSeconds,
        deadline: UnixSeconds,
    ) -> Result<Self, TransferGuardError> {
        let policy = AccessTicketPolicy::cto();
        let ttl = deadline
            .get()
            .checked_sub(issued_at.get())
            .ok_or(TransferGuardError::InvalidAuthorization)?;
        let range = range.ok_or(TransferGuardError::InvalidAuthorization)?;
        let valid = ttl > 0
            && ttl <= policy.ttl_secs
            && operation != TicketOperation::Delete
            && range.len() <= policy.max_range_bytes;
        if !valid {
            return Err(TransferGuardError::InvalidAuthorization);
        }
        Ok(Self {
            ticket_id,
            account_id,
            device_id,
            space_id,
            operation,
            range,
            issued_at,
            deadline,
        })
    }
}

copy_getters!(VerifiedTransferAuthorization;
    ticket_id: TicketId,
    account_id: AccountId,
    device_id: DeviceId,
    space_id: SpaceId,
    operation: TicketOperation,
    range: ByteRange,
    deadline: UnixSeconds
);

/// Giấy phép phục vụ đúng [`ServePermit::len`] byte tiếp theo
/// của range; tầng gọi cấm gửi quá số này. Không
/// `Clone`/`Serialize`, `Debug` che.
pub struct ServePermit {
    len: u64,
    completes_range: bool,
}

redacted_debug!(ServePermit);

impl ServePermit {
    /// Số byte được phép phục vụ trong chunk này.
    #[must_use]
    pub const fn len(&self) -> u64 {
        self.len
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        false
    }

    /// Chunk này hoàn tất toàn bộ range của vé hay không.
    #[must_use]
    pub const fn completes_range(&self) -> bool {
        self.completes_range
    }
}

/// Phạm vi cắt ngay đóng: chỉ khóa tài khoản và khóa space
/// không ân hạn (H5). Ân hạn thành viên/thiết bị không có
/// biến thể ở đây — vé đọc còn sống trong trần H1 do domain
/// sở hữu.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ImmediateCutScope {
    Account { account_id: AccountId },
    SpaceLocked { space_id: SpaceId },
}

redacted_debug!(ImmediateCutScope);

/// Kết cục áp một phạm vi cắt ngay lên phiên còn active.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ImmediateCutOutcome {
    /// Phạm vi khớp phiên; phiên đã terminal.
    Cut,
    /// Phạm vi không khớp; phiên không đổi trạng thái.
    NoChange,
}

redacted_debug!(ImmediateCutOutcome);

#[derive(Clone, Copy, PartialEq, Eq)]
enum SessionState {
    Active {
        served_bytes: u64,
    },
    Terminal {
        end: TicketFinishEnd,
        directive_taken: bool,
    },
}

/// Một phiên truyền theo vé đã tiêu thụ: `Active` →
/// `Terminal` đúng một lần. Tổng byte cấp phép không vượt độ
/// dài range (≤ 64 MiB), không byte nào cấp tại/sau deadline,
/// không `Clone`/`Serialize`, `Debug` che.
pub struct TransferSession {
    ticket_id: TicketId,
    account_id: AccountId,
    device_id: DeviceId,
    space_id: SpaceId,
    operation: TicketOperation,
    range: ByteRange,
    deadline: UnixSeconds,
    last_observed: UnixSeconds,
    state: SessionState,
}

redacted_debug!(TransferSession);

copy_getters!(TransferSession;
    ticket_id: TicketId,
    operation: TicketOperation,
    account_id: AccountId,
    device_id: DeviceId,
    space_id: SpaceId,
    range: ByteRange,
    deadline: UnixSeconds
);

impl TransferSession {
    /// Bắt đầu phiên từ khẳng định domain đã tiêu thụ vé;
    /// khẳng định bị tiêu hao, không dùng lại cho phiên thứ
    /// hai.
    #[must_use]
    pub fn new(authorization: VerifiedTransferAuthorization) -> Self {
        Self {
            ticket_id: authorization.ticket_id,
            account_id: authorization.account_id,
            device_id: authorization.device_id,
            space_id: authorization.space_id,
            operation: authorization.operation,
            range: authorization.range,
            deadline: authorization.deadline,
            last_observed: authorization.issued_at,
            state: SessionState::Active { served_bytes: 0 },
        }
    }

    #[must_use]
    pub const fn is_terminal(&self) -> bool {
        matches!(self.state, SessionState::Terminal { .. })
    }

    /// Cấp phép phục vụ chunk tiếp theo, kế toán nguyên tử:
    /// byte được cấp phép tính là đã phục vụ ngay (không hoàn
    /// phần socket gửi thiếu).
    ///
    /// Cấp `min(requested_len, range.len() - served)`; đạt đủ
    /// range thì phiên terminal `Completed`. Guard không tự
    /// chọn kích thước chunk.
    ///
    /// Thứ tự kiểm chốt cứng: đã terminal → rollback đồng hồ
    /// → ghi nhận quan sát đồng hồ (`last_observed = now`, kể
    /// cả khi chunk sau đó bị từ chối, để chunk lỗi không
    /// lách được rollback) → deadline (thắng cả chunk 0:
    /// chunk 0 không giữ phiên sống qua hạn vé) → chunk 0.
    ///
    /// # Errors
    ///
    /// - [`TransferGuardError::AlreadyTerminal`] khi phiên đã
    ///   terminal, kể cả chunk 0.
    /// - [`TransferGuardError::ClockRollback`] khi `now` lùi
    ///   so với mốc đã quan sát (kể cả mốc cấp vé và mốc của
    ///   chunk lỗi trước đó).
    /// - [`TransferGuardError::DeadlineReached`] khi
    ///   `now >= deadline`, kể cả `requested_len == 0`; phiên
    ///   chuyển terminal, không cấp byte nào.
    /// - [`TransferGuardError::InvalidChunk`] khi
    ///   `requested_len == 0` trước deadline; `served`/trạng
    ///   thái terminal không đổi (mốc đồng hồ đã ghi nhận).
    pub fn serve_chunk(
        &mut self,
        now: UnixSeconds,
        requested_len: u64,
    ) -> Result<ServePermit, TransferGuardError> {
        let SessionState::Active { served_bytes } = self.state else {
            return Err(TransferGuardError::AlreadyTerminal);
        };
        if now < self.last_observed {
            return Err(TransferGuardError::ClockRollback);
        }
        self.last_observed = now;
        if now >= self.deadline {
            self.terminate(TicketFinishEnd::AbortedProxy);
            return Err(TransferGuardError::DeadlineReached);
        }
        if requested_len == 0 {
            return Err(TransferGuardError::InvalidChunk);
        }
        let remaining = self
            .range
            .len()
            .checked_sub(served_bytes)
            .ok_or(TransferGuardError::Overflow)?;
        let len = requested_len.min(remaining);
        let served_bytes = served_bytes
            .checked_add(len)
            .ok_or(TransferGuardError::Overflow)?;
        let completes_range = served_bytes == self.range.len();
        if completes_range {
            self.terminate(TicketFinishEnd::Completed);
        } else {
            self.state = SessionState::Active { served_bytes };
        }
        Ok(ServePermit {
            len,
            completes_range,
        })
    }

    /// Áp phạm vi cắt ngay (khóa tài khoản/space, H5): khớp
    /// tài khoản/space của phiên thì terminal abort, không
    /// khớp thì [`ImmediateCutOutcome::NoChange`]. Không có
    /// đường hồi sinh phiên đã terminal.
    ///
    /// # Errors
    ///
    /// [`TransferGuardError::AlreadyTerminal`] khi phiên đã
    /// terminal, kể cả phạm vi không khớp.
    pub fn apply_immediate_cut(
        &mut self,
        scope: ImmediateCutScope,
    ) -> Result<ImmediateCutOutcome, TransferGuardError> {
        if self.is_terminal() {
            return Err(TransferGuardError::AlreadyTerminal);
        }
        let matches = match scope {
            ImmediateCutScope::Account { account_id } => account_id == self.account_id,
            ImmediateCutScope::SpaceLocked { space_id } => space_id == self.space_id,
        };
        if !matches {
            return Ok(ImmediateCutOutcome::NoChange);
        }
        self.terminate(TicketFinishEnd::AbortedProxy);
        Ok(ImmediateCutOutcome::Cut)
    }

    /// Hủy phiên do phía client; terminal đúng một lần.
    ///
    /// # Errors
    ///
    /// [`TransferGuardError::AlreadyTerminal`] khi phiên đã
    /// terminal.
    pub fn abort_client(&mut self) -> Result<(), TransferGuardError> {
        self.abort(TicketFinishEnd::AbortedClient)
    }

    /// Hủy phiên do phía proxy; terminal đúng một lần.
    ///
    /// # Errors
    ///
    /// [`TransferGuardError::AlreadyTerminal`] khi phiên đã
    /// terminal.
    pub fn abort_proxy(&mut self) -> Result<(), TransferGuardError> {
        self.abort(TicketFinishEnd::AbortedProxy)
    }

    fn abort(&mut self, end: TicketFinishEnd) -> Result<(), TransferGuardError> {
        if self.is_terminal() {
            return Err(TransferGuardError::AlreadyTerminal);
        }
        self.terminate(end);
        Ok(())
    }

    /// Chuyển terminal đúng một lần với directive chưa lấy;
    /// mọi đường kết thúc phiên đều qua đây.
    fn terminate(&mut self, end: TicketFinishEnd) {
        self.state = SessionState::Terminal {
            end,
            directive_taken: false,
        };
    }

    /// Lấy directive báo domain `finish`, đúng một lần sau
    /// terminal: hoàn tất → `Completed`, hủy client →
    /// `AbortedClient`, hủy proxy/deadline/cắt ngay →
    /// `AbortedProxy` (domain `finish` tự chuyển
    /// `now >= expires_at` thành abort deadline; guard không
    /// tranh quyết). Phiên còn active hoặc directive đã lấy
    /// thì `None`, và lần lấy hụt khi còn active không tiêu
    /// hao directive tương lai.
    pub fn take_finish_directive(&mut self) -> Option<TicketFinishEnd> {
        match &mut self.state {
            SessionState::Terminal {
                end,
                directive_taken,
            } if !*directive_taken => {
                *directive_taken = true;
                Some(*end)
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use duovault_domain::cto_policy::{TICKET_MAX_RANGE_BYTES, TICKET_TTL_SECS};

    fn authorization(
        operation: TicketOperation,
        range_len: u64,
        issued_at: i64,
        deadline: i64,
    ) -> Result<VerifiedTransferAuthorization, TransferGuardError> {
        VerifiedTransferAuthorization::from_domain_consume(
            TicketId::new(),
            AccountId::new(),
            DeviceId::new(),
            SpaceId::new(),
            operation,
            ByteRange::new(0, range_len),
            UnixSeconds::new(issued_at),
            UnixSeconds::new(deadline),
        )
    }

    fn session(range_len: u64) -> TransferSession {
        TransferSession::new(
            authorization(
                TicketOperation::Read,
                range_len,
                1_000,
                1_000 + TICKET_TTL_SECS,
            )
            .expect("valid authorization"),
        )
    }

    #[test]
    fn mint_rejects_delete_missing_range_oversized_range_and_long_ttl() {
        assert_eq!(
            authorization(TicketOperation::Delete, 10, 0, 90).map(|_| ()),
            Err(TransferGuardError::InvalidAuthorization)
        );
        assert_eq!(
            VerifiedTransferAuthorization::from_domain_consume(
                TicketId::new(),
                AccountId::new(),
                DeviceId::new(),
                SpaceId::new(),
                TicketOperation::Read,
                None,
                UnixSeconds::new(0),
                UnixSeconds::new(90),
            )
            .map(|_| ()),
            Err(TransferGuardError::InvalidAuthorization)
        );
        assert_eq!(
            authorization(TicketOperation::Read, TICKET_MAX_RANGE_BYTES + 1, 0, 90).map(|_| ()),
            Err(TransferGuardError::InvalidAuthorization)
        );
        assert_eq!(
            authorization(TicketOperation::Read, 10, 0, 91).map(|_| ()),
            Err(TransferGuardError::InvalidAuthorization)
        );
        assert_eq!(
            authorization(TicketOperation::Read, 10, 90, 90).map(|_| ()),
            Err(TransferGuardError::InvalidAuthorization)
        );
        assert_eq!(
            authorization(TicketOperation::Read, 10, 90, 89).map(|_| ()),
            Err(TransferGuardError::InvalidAuthorization)
        );
        // Đúng biên trần TTL/range và cả ba thao tác byte đều qua.
        for operation in [
            TicketOperation::Read,
            TicketOperation::Write,
            TicketOperation::Overwrite,
        ] {
            assert!(authorization(operation, TICKET_MAX_RANGE_BYTES, 0, TICKET_TTL_SECS).is_ok());
        }
    }

    #[test]
    fn serve_grants_partial_then_exact_remainder_and_completes_once() {
        let mut session = session(100);
        let permit = session
            .serve_chunk(UnixSeconds::new(1_001), 30)
            .expect("partial chunk");
        assert_eq!(permit.len(), 30);
        assert!(!permit.completes_range());
        assert!(!session.is_terminal());
        // Yêu cầu vượt phần còn lại chỉ cấp đúng phần còn lại.
        let permit = session
            .serve_chunk(UnixSeconds::new(1_002), 1_000)
            .expect("final chunk capped at remainder");
        assert_eq!(permit.len(), 70);
        assert!(permit.completes_range());
        assert!(session.is_terminal());
        assert_eq!(
            session.take_finish_directive(),
            Some(TicketFinishEnd::Completed)
        );
        assert_eq!(session.take_finish_directive(), None);
        assert_eq!(
            session.serve_chunk(UnixSeconds::new(1_003), 1).map(|_| ()),
            Err(TransferGuardError::AlreadyTerminal)
        );
    }

    #[test]
    fn zero_chunk_rejected_without_state_change() {
        let mut session = session(10);
        assert_eq!(
            session.serve_chunk(UnixSeconds::new(1_001), 0).map(|_| ()),
            Err(TransferGuardError::InvalidChunk)
        );
        assert!(!session.is_terminal());
        let permit = session
            .serve_chunk(UnixSeconds::new(1_001), 10)
            .expect("session still serves after zero chunk");
        assert_eq!(permit.len(), 10);
        assert!(permit.completes_range());
    }

    #[test]
    fn zero_chunk_at_deadline_aborts_terminal_with_directive_once() {
        // Chunk 0 tại đúng deadline: deadline thắng, phiên
        // terminal, directive AbortedProxy đúng một lần.
        let mut session = session(100);
        assert_eq!(
            session.serve_chunk(UnixSeconds::new(1_090), 0).map(|_| ()),
            Err(TransferGuardError::DeadlineReached)
        );
        assert!(session.is_terminal());
        assert_eq!(
            session.take_finish_directive(),
            Some(TicketFinishEnd::AbortedProxy)
        );
        assert_eq!(session.take_finish_directive(), None);
        // Chunk 0 sau terminal là AlreadyTerminal, không phải
        // InvalidChunk/DeadlineReached.
        assert_eq!(
            session.serve_chunk(UnixSeconds::new(1_091), 0).map(|_| ()),
            Err(TransferGuardError::AlreadyTerminal)
        );
    }

    #[test]
    fn zero_chunk_before_deadline_records_clock_observation() {
        // Chunk 0 trước deadline bị từ chối nhưng mốc đồng hồ
        // vẫn ghi nhận: chunk sau với `now` nhỏ hơn mốc chunk
        // 0 là rollback, không lách được qua chunk lỗi.
        let mut session = session(100);
        assert_eq!(
            session.serve_chunk(UnixSeconds::new(1_050), 0).map(|_| ()),
            Err(TransferGuardError::InvalidChunk)
        );
        assert!(!session.is_terminal());
        assert_eq!(
            session.serve_chunk(UnixSeconds::new(1_049), 10).map(|_| ()),
            Err(TransferGuardError::ClockRollback)
        );
        assert!(!session.is_terminal());
        // Tại đúng mốc đã ghi nhận vẫn phục vụ bình thường.
        let permit = session
            .serve_chunk(UnixSeconds::new(1_050), 10)
            .expect("same instant as zero chunk serves");
        assert_eq!(permit.len(), 10);
    }

    #[test]
    fn deadline_boundary_grants_no_byte_and_aborts_terminal() {
        let mut session = session(100);
        let permit = session
            .serve_chunk(UnixSeconds::new(1_089), 10)
            .expect("one second before deadline serves");
        assert_eq!(permit.len(), 10);
        // Đúng mốc deadline: không cấp byte, terminal abort.
        assert_eq!(
            session.serve_chunk(UnixSeconds::new(1_090), 10).map(|_| ()),
            Err(TransferGuardError::DeadlineReached)
        );
        assert!(session.is_terminal());
        assert_eq!(
            session.take_finish_directive(),
            Some(TicketFinishEnd::AbortedProxy)
        );
        assert_eq!(session.take_finish_directive(), None);
    }

    #[test]
    fn clock_rollback_rejected_fail_closed() {
        let mut session = session(100);
        // Lùi so với mốc cấp vé.
        assert_eq!(
            session.serve_chunk(UnixSeconds::new(999), 10).map(|_| ()),
            Err(TransferGuardError::ClockRollback)
        );
        session
            .serve_chunk(UnixSeconds::new(1_010), 10)
            .expect("forward chunk");
        assert_eq!(
            session.serve_chunk(UnixSeconds::new(1_009), 10).map(|_| ()),
            Err(TransferGuardError::ClockRollback)
        );
        assert!(!session.is_terminal());
    }

    #[test]
    fn immediate_cut_matches_account_and_space_only() {
        let account_id = AccountId::new();
        let space_id = SpaceId::new();
        let make = || {
            TransferSession::new(
                VerifiedTransferAuthorization::from_domain_consume(
                    TicketId::new(),
                    account_id,
                    DeviceId::new(),
                    space_id,
                    TicketOperation::Read,
                    ByteRange::new(0, 100),
                    UnixSeconds::new(1_000),
                    UnixSeconds::new(1_090),
                )
                .expect("valid authorization"),
            )
        };

        let mut by_account = make();
        assert_eq!(
            by_account.apply_immediate_cut(ImmediateCutScope::Account {
                account_id: AccountId::new(),
            }),
            Ok(ImmediateCutOutcome::NoChange)
        );
        assert!(!by_account.is_terminal());
        assert_eq!(
            by_account.apply_immediate_cut(ImmediateCutScope::Account { account_id }),
            Ok(ImmediateCutOutcome::Cut)
        );
        assert_eq!(
            by_account.take_finish_directive(),
            Some(TicketFinishEnd::AbortedProxy)
        );
        // Terminal rồi: cắt tiếp (kể cả không khớp) là lỗi.
        assert_eq!(
            by_account.apply_immediate_cut(ImmediateCutScope::SpaceLocked {
                space_id: SpaceId::new(),
            }),
            Err(TransferGuardError::AlreadyTerminal)
        );

        let mut by_space = make();
        assert_eq!(
            by_space.apply_immediate_cut(ImmediateCutScope::SpaceLocked {
                space_id: SpaceId::new(),
            }),
            Ok(ImmediateCutOutcome::NoChange)
        );
        assert_eq!(
            by_space.apply_immediate_cut(ImmediateCutScope::SpaceLocked { space_id }),
            Ok(ImmediateCutOutcome::Cut)
        );
        assert_eq!(
            by_space.take_finish_directive(),
            Some(TicketFinishEnd::AbortedProxy)
        );
    }

    #[test]
    fn abort_client_and_proxy_terminal_exactly_once_with_directive() {
        let mut client = session(100);
        assert_eq!(client.take_finish_directive(), None);
        client.abort_client().expect("first abort");
        assert_eq!(
            client.take_finish_directive(),
            Some(TicketFinishEnd::AbortedClient)
        );
        assert_eq!(client.take_finish_directive(), None);
        assert_eq!(
            client.abort_client(),
            Err(TransferGuardError::AlreadyTerminal)
        );
        assert_eq!(
            client.abort_proxy(),
            Err(TransferGuardError::AlreadyTerminal)
        );

        let mut proxy = session(100);
        proxy.abort_proxy().expect("first abort");
        assert_eq!(
            proxy.take_finish_directive(),
            Some(TicketFinishEnd::AbortedProxy)
        );
        assert_eq!(
            proxy.serve_chunk(UnixSeconds::new(1_001), 1).map(|_| ()),
            Err(TransferGuardError::AlreadyTerminal)
        );
    }

    #[test]
    fn debug_redacted_and_public_code_generic() {
        let auth = authorization(TicketOperation::Read, 10, 0, 90).expect("valid");
        let ticket = auth.ticket_id().to_string();
        assert!(!format!("{auth:?}").contains(&ticket));
        let mut session = TransferSession::new(auth);
        assert!(!format!("{session:?}").contains(&ticket));
        let permit = session.serve_chunk(UnixSeconds::new(1), 5).expect("chunk");
        assert_eq!(format!("{permit:?}"), "ServePermit { .. }");
        for error in [
            TransferGuardError::InvalidAuthorization,
            TransferGuardError::ClockRollback,
            TransferGuardError::InvalidChunk,
            TransferGuardError::DeadlineReached,
            TransferGuardError::AlreadyTerminal,
            TransferGuardError::Overflow,
        ] {
            assert_eq!(error.public_code(), "access_ticket.not_available");
            assert_eq!(error.to_string(), "access ticket not available");
        }
    }

    // --- Security PoC (Security Bug Hunter): khóa invariant
    // trước dữ liệu giả đối kháng; không sửa production.

    #[test]
    fn security_poc_extreme_times_and_huge_requests_never_exceed_range_or_deadline() {
        // TTL tràn i64 (MIN -> MAX) bị từ chối, không wrap
        // thành TTL nhỏ hợp lệ.
        assert_eq!(
            authorization(TicketOperation::Read, 10, i64::MIN, i64::MAX).map(|_| ()),
            Err(TransferGuardError::InvalidAuthorization)
        );
        // Range sát trần u64: start + len không tràn (ByteRange
        // bảo đảm), tổng cấp phép vẫn đúng len.
        let mut session = TransferSession::new(
            VerifiedTransferAuthorization::from_domain_consume(
                TicketId::new(),
                AccountId::new(),
                DeviceId::new(),
                SpaceId::new(),
                TicketOperation::Read,
                ByteRange::new(u64::MAX - 100, 100),
                UnixSeconds::new(i64::MAX - TICKET_TTL_SECS),
                UnixSeconds::new(i64::MAX),
            )
            .expect("valid authorization at i64::MAX deadline"),
        );
        let permit = session
            .serve_chunk(UnixSeconds::new(i64::MAX - 1), u64::MAX)
            .expect("one second before extreme deadline");
        assert_eq!(permit.len(), 100);
        assert!(permit.completes_range());
        assert_eq!(
            session
                .serve_chunk(UnixSeconds::new(i64::MAX), u64::MAX)
                .map(|_| ()),
            Err(TransferGuardError::AlreadyTerminal)
        );
        // Đầu kia của trục thời gian: trickle 1 byte/giây vẫn
        // bị cắt cứng tại deadline, không byte nào qua hạn.
        let mut session = TransferSession::new(
            authorization(TicketOperation::Write, 1_000, i64::MIN, i64::MIN + 90)
                .expect("valid authorization at i64::MIN"),
        );
        let mut total = 0_u64;
        for offset in 0..90_i64 {
            let permit = session
                .serve_chunk(UnixSeconds::new(i64::MIN + offset), 1)
                .expect("trickle before deadline");
            total += permit.len();
        }
        assert_eq!(total, 90);
        assert_eq!(
            session
                .serve_chunk(UnixSeconds::new(i64::MIN + 90), 1)
                .map(|_| ()),
            Err(TransferGuardError::DeadlineReached)
        );
        assert!(session.is_terminal());
    }

    #[test]
    fn security_poc_adversarial_chunk_sequence_total_bounded() {
        // Chuỗi chunk giả lập đối kháng tất định: chunk 0,
        // chunk khổng lồ, rollback, cắt không khớp xen kẽ.
        // Invariant: tổng cấp phép <= range, permit chỉ trước
        // deadline, sau terminal không permit nào nữa.
        let range_len = 10_000_u64;
        let mut session = session(range_len);
        let mut total = 0_u64;
        let mut now = 1_000_i64;
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        for step in 0..2_000_u64 {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            let requested = match state % 5 {
                0 => 0,
                1 => u64::MAX,
                2 => 1,
                _ => state % 700,
            };
            if step % 97 == 0 {
                now += 1;
            }
            let attempt_now = if step % 131 == 0 { now - 1 } else { now };
            if step % 251 == 0 {
                let _ = session.apply_immediate_cut(ImmediateCutScope::Account {
                    account_id: AccountId::new(),
                });
            }
            let was_terminal = session.is_terminal();
            match session.serve_chunk(UnixSeconds::new(attempt_now), requested) {
                Ok(permit) => {
                    assert!(!was_terminal, "permit after terminal");
                    assert!(attempt_now < 1_090, "permit at/after deadline");
                    assert_ne!(permit.len(), 0, "zero-length permit");
                    total += permit.len();
                    assert!(total <= range_len, "total exceeds range");
                    assert_eq!(permit.completes_range(), total == range_len);
                }
                Err(_) => {
                    if was_terminal {
                        assert!(session.is_terminal());
                    }
                }
            }
        }
        assert!(total <= range_len);
        // Directive đúng một lần bất kể chuỗi đối kháng kết
        // thúc bằng hoàn tất, deadline hay còn active rồi hủy.
        if !session.is_terminal() {
            session.abort_proxy().expect("abort still-active session");
        }
        assert!(session.take_finish_directive().is_some());
        assert_eq!(session.take_finish_directive(), None);
    }

    #[test]
    fn security_poc_terminal_interleavings_cannot_resurrect_or_double_directive() {
        // Hoàn tất rồi: mọi đường (cắt khớp, hủy, chunk 0,
        // rollback) đều AlreadyTerminal, directive giữ nguyên
        // Completed đúng một lần.
        let account_id = AccountId::new();
        let space_id = SpaceId::new();
        let make = || {
            TransferSession::new(
                VerifiedTransferAuthorization::from_domain_consume(
                    TicketId::new(),
                    account_id,
                    DeviceId::new(),
                    space_id,
                    TicketOperation::Overwrite,
                    ByteRange::new(0, 10),
                    UnixSeconds::new(1_000),
                    UnixSeconds::new(1_090),
                )
                .expect("valid authorization"),
            )
        };
        let mut session = make();
        assert_eq!(session.take_finish_directive(), None);
        session
            .serve_chunk(UnixSeconds::new(1_001), 10)
            .expect("complete range");
        assert_eq!(
            session.apply_immediate_cut(ImmediateCutScope::Account { account_id }),
            Err(TransferGuardError::AlreadyTerminal)
        );
        assert_eq!(
            session.abort_client(),
            Err(TransferGuardError::AlreadyTerminal)
        );
        assert_eq!(
            session.serve_chunk(UnixSeconds::new(999), 0).map(|_| ()),
            Err(TransferGuardError::AlreadyTerminal)
        );
        assert_eq!(
            session.take_finish_directive(),
            Some(TicketFinishEnd::Completed)
        );
        assert_eq!(session.take_finish_directive(), None);

        // Cắt khớp giữa chừng: hủy client sau đó không đổi
        // directive thành AbortedClient.
        let mut session = make();
        session
            .serve_chunk(UnixSeconds::new(1_001), 5)
            .expect("partial");
        assert_eq!(
            session.apply_immediate_cut(ImmediateCutScope::SpaceLocked { space_id }),
            Ok(ImmediateCutOutcome::Cut)
        );
        assert_eq!(
            session.abort_client(),
            Err(TransferGuardError::AlreadyTerminal)
        );
        assert_eq!(
            session.serve_chunk(UnixSeconds::new(1_002), 5).map(|_| ()),
            Err(TransferGuardError::AlreadyTerminal)
        );
        assert_eq!(
            session.take_finish_directive(),
            Some(TicketFinishEnd::AbortedProxy)
        );
        assert_eq!(session.take_finish_directive(), None);
    }

    #[test]
    fn security_poc_debug_and_error_oracle_redacted_all_variants() {
        // Mọi biến thể lỗi có Debug/Display/public_code giống
        // hệt nhau: log/Debug không thành oracle phân biệt lý
        // do, phạm vi cắt không lộ định danh.
        let account_id = AccountId::new();
        let space_id = SpaceId::new();
        for error in [
            TransferGuardError::InvalidAuthorization,
            TransferGuardError::ClockRollback,
            TransferGuardError::InvalidChunk,
            TransferGuardError::DeadlineReached,
            TransferGuardError::AlreadyTerminal,
            TransferGuardError::Overflow,
        ] {
            assert_eq!(format!("{error:?}"), "TransferGuardError { .. }");
            assert_eq!(error.to_string(), "access ticket not available");
            assert_eq!(error.public_code(), "access_ticket.not_available");
        }
        let scope_debug = format!("{:?}", ImmediateCutScope::Account { account_id });
        assert!(!scope_debug.contains(&account_id.to_string()));
        let scope_debug = format!("{:?}", ImmediateCutScope::SpaceLocked { space_id });
        assert!(!scope_debug.contains(&space_id.to_string()));
        assert_eq!(
            format!("{:?}", ImmediateCutOutcome::Cut),
            format!("{:?}", ImmediateCutOutcome::NoChange)
        );
    }

    // --- QA độc lập: biên/accessor chưa được phủ ở trên.

    #[test]
    fn qa_accessors_bind_exact_authorization_and_issued_instant_serves() {
        let ticket_id = TicketId::new();
        let account_id = AccountId::new();
        let device_id = DeviceId::new();
        let space_id = SpaceId::new();
        let range = ByteRange::new(500, 1).expect("one-byte range");
        // TTL tối thiểu 1 giây, mốc cấp âm: vẫn hợp lệ.
        let auth = VerifiedTransferAuthorization::from_domain_consume(
            ticket_id,
            account_id,
            device_id,
            space_id,
            TicketOperation::Overwrite,
            Some(range),
            UnixSeconds::new(-90),
            UnixSeconds::new(-89),
        )
        .expect("minimum ttl authorization");
        assert_eq!(auth.ticket_id(), ticket_id);
        assert_eq!(auth.account_id(), account_id);
        assert_eq!(auth.device_id(), device_id);
        assert_eq!(auth.space_id(), space_id);
        assert_eq!(auth.operation(), TicketOperation::Overwrite);
        assert_eq!(auth.range(), range);
        assert_eq!(auth.deadline(), UnixSeconds::new(-89));

        let mut session = TransferSession::new(auth);
        assert_eq!(session.ticket_id(), ticket_id);
        assert_eq!(session.account_id(), account_id);
        assert_eq!(session.device_id(), device_id);
        assert_eq!(session.space_id(), space_id);
        assert_eq!(session.operation(), TicketOperation::Overwrite);
        assert_eq!(session.range(), range);
        assert_eq!(session.deadline(), UnixSeconds::new(-89));
        // Đúng mốc cấp vé (chưa deadline) phục vụ được; range
        // 1 byte hoàn tất ngay, permit không bao giờ rỗng.
        let permit = session
            .serve_chunk(UnixSeconds::new(-90), u64::MAX)
            .expect("serve at issued instant");
        assert_eq!(permit.len(), 1);
        assert!(!permit.is_empty());
        assert!(permit.completes_range());
        assert_eq!(
            session.take_finish_directive(),
            Some(TicketFinishEnd::Completed)
        );
    }

    #[test]
    fn qa_rejected_chunks_and_nonmatching_cut_do_not_reset_served() {
        let mut session = session(100);
        let permit = session
            .serve_chunk(UnixSeconds::new(1_050), 40)
            .expect("partial chunk");
        assert_eq!(permit.len(), 40);
        // Rollback và chunk 0 đều bị từ chối nhưng không đầu
        // độc phiên, không hoàn/reset byte đã cấp phép.
        assert_eq!(
            session.serve_chunk(UnixSeconds::new(1_049), 10).map(|_| ()),
            Err(TransferGuardError::ClockRollback)
        );
        assert_eq!(
            session.serve_chunk(UnixSeconds::new(1_050), 0).map(|_| ()),
            Err(TransferGuardError::InvalidChunk)
        );
        assert_eq!(
            session.apply_immediate_cut(ImmediateCutScope::Account {
                account_id: AccountId::new(),
            }),
            Ok(ImmediateCutOutcome::NoChange)
        );
        assert!(!session.is_terminal());
        // Phần còn lại vẫn đúng 60 byte: các lần từ chối và
        // cắt không khớp không đổi kế toán.
        let permit = session
            .serve_chunk(UnixSeconds::new(1_050), 61)
            .expect("exact remainder after rejections");
        assert_eq!(permit.len(), 60);
        assert!(permit.completes_range());
        assert_eq!(
            session.take_finish_directive(),
            Some(TicketFinishEnd::Completed)
        );
        assert_eq!(session.take_finish_directive(), None);
    }

    #[test]
    fn qa_abort_then_matching_cut_and_deadline_chunk_stay_terminal() {
        let account_id = AccountId::new();
        let mut session = TransferSession::new(
            VerifiedTransferAuthorization::from_domain_consume(
                TicketId::new(),
                account_id,
                DeviceId::new(),
                SpaceId::new(),
                TicketOperation::Read,
                ByteRange::new(0, 100),
                UnixSeconds::new(1_000),
                UnixSeconds::new(1_090),
            )
            .expect("valid authorization"),
        );
        session
            .serve_chunk(UnixSeconds::new(1_001), 10)
            .expect("partial chunk");
        session.abort_client().expect("client abort");
        // Cắt khớp và chunk tại deadline sau abort không đổi
        // kết cục: AlreadyTerminal thắng DeadlineReached và
        // directive giữ AbortedClient đúng một lần.
        assert_eq!(
            session.apply_immediate_cut(ImmediateCutScope::Account { account_id }),
            Err(TransferGuardError::AlreadyTerminal)
        );
        assert_eq!(
            session.serve_chunk(UnixSeconds::new(1_090), 10).map(|_| ()),
            Err(TransferGuardError::AlreadyTerminal)
        );
        assert_eq!(
            session.take_finish_directive(),
            Some(TicketFinishEnd::AbortedClient)
        );
        assert_eq!(session.take_finish_directive(), None);
    }
}
