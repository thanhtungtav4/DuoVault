//! Lỗi của kho PostgreSQL, đã bỏ mọi nội dung do server/driver sinh ra.

use std::fmt;

use thiserror::Error;

/// Mã SQLSTATE năm ký tự: phần duy nhất của lỗi server được giữ lại. Mã lạ
/// (không đúng năm chữ số/chữ hoa ASCII) bị thay bằng `?????`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SqlState([u8; 5]);

impl SqlState {
    pub(crate) fn new(code: Option<&str>) -> Self {
        code.and_then(|code| <[u8; 5]>::try_from(code.as_bytes()).ok())
            .filter(|code| {
                code.iter()
                    .all(|byte| byte.is_ascii_digit() || byte.is_ascii_uppercase())
            })
            .map_or(Self(*b"?????"), Self)
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        // Luôn là ASCII do hàm dựng kiểm.
        std::str::from_utf8(&self.0).unwrap_or("?????")
    }
}

impl fmt::Debug for SqlState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl fmt::Display for SqlState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A closed diagnostic from a verified account journal probe, not a DB
/// SQLSTATE and never evidence of a completed cut.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountCutJournalRefusal {
    HistoryTooLarge,
    UnsupportedHistory,
    InvalidDomainRecord,
}

/// Lỗi nội bộ của một thao tác kho. Không mang định danh, giá trị hàng hay
/// tên ràng buộc; không ánh xạ thẳng ra API.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum StoreError {
    /// Không lấy được kết nối, mất kết nối hoặc hết giờ. Kết quả của một
    /// `commit` bị lỗi này là **không rõ**: thử lại bằng đúng `operation_id`
    /// để nhận kết cục đã ghi.
    #[error("database unavailable")]
    Unavailable,
    /// Server từ chối câu lệnh (guard, ràng buộc, quyền, timeout).
    #[error("database rejected the statement (sqlstate {0})")]
    Rejected(SqlState),
    /// Một thao tác trước đó trong giao dịch đã lỗi hoặc bị hủy giữa chừng;
    /// giao dịch đã rollback, không có gì được ghi.
    #[error("transaction already failed")]
    TransactionFailed,
    /// Aggregate đưa vào không đúng hình genesis; chưa chạm CSDL.
    #[error("not a genesis ledger")]
    InvalidGenesis,
    /// Tài khoản đã có genesis khác ý định đang trình.
    #[error("account already exists")]
    AlreadyExists,
    /// OTP-only session creation lacked a current valid proof.
    #[error("invalid OTP session proof")]
    InvalidOtpSessionProof,
    /// Hàng đã lưu không đúng hình mà schema bảo đảm.
    #[error("stored state is not valid")]
    InvalidStoredState,
    /// A classified refusal from the isolated account-ticket journal.
    /// Unknown guard, integrity, ACL or transport errors stay errors.
    #[error("account cut journal requires reconciliation")]
    AccountCutJournal(AccountCutJournalRefusal),
    /// Tx2 không còn đủ dung lượng audit; admission đã commit phải tồn tại.
    #[error("OTP audit unavailable")]
    OtpAuditUnavailable,
}

impl From<sqlx::Error> for StoreError {
    fn from(error: sqlx::Error) -> Self {
        match error {
            sqlx::Error::Database(error) => Self::Rejected(SqlState::new(error.code().as_deref())),
            sqlx::Error::ColumnDecode { .. }
            | sqlx::Error::Decode(_)
            | sqlx::Error::ColumnNotFound(_)
            | sqlx::Error::ColumnIndexOutOfBounds { .. }
            | sqlx::Error::RowNotFound => Self::InvalidStoredState,
            _ => Self::Unavailable,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sqlstate_keeps_only_well_formed_codes() {
        assert_eq!(SqlState::new(Some("55000")).as_str(), "55000");
        assert_eq!(SqlState::new(Some("42P01")).as_str(), "42P01");
        for bad in [None, Some(""), Some("5500"), Some("550000"), Some("a b\n1")] {
            assert_eq!(SqlState::new(bad).as_str(), "?????");
        }
    }

    #[test]
    fn driver_text_never_reaches_our_errors() {
        let error = StoreError::from(sqlx::Error::Configuration("postgres://u:pw@h/db".into()));
        assert_eq!(error, StoreError::Unavailable);
        assert!(!format!("{error} {error:?}").contains("pw"));
    }
}
