//! Genesis sổ khử trùng lặp thao tác của tài khoản trên các bảng
//! `app.accounts`, `app.account_operation_ledgers` và
//! `app.account_operation_ledger_entries` (migration 0001).
//!
//! Tương ứng `prepare_account_operation_ledger_genesis` +
//! `lookup_genesis_exact_retry` của `InMemoryDevStore` trong app. Chỉ genesis,
//! không phải ghi/tra sổ tổng quát: bảng mục không có cột cho `target` và
//! `sensitive_action`, nên mục khác genesis không dựng lại được thành
//! aggregate domain từ hàng đã lưu.

use duovault_domain::ids::AccountId;
use duovault_domain::operation_ledger::{
    AccountCreationOperationKind, AccountCreationRecordedOutcome, AccountOperationLedger,
    AccountOperationLedgerEntryRecord, OperationFamily, OperationKind, OperationRecordedOutcome,
    OperationTarget,
};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::error::StoreError;
use crate::pool::StoreTransaction;

/// Từ vựng đã lưu của mục genesis, đúng như fixture PG17
/// (`tools/db/test_pg17.py`) ghi.
const FAMILY: &str = "account_creation";
const KIND: &str = "create";
const OUTCOME: &str = "created";

/// Kết cục ghi genesis thành công.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LedgerGenesisOutcome {
    /// Đã ghi trong giao dịch này.
    Created,
    /// Đúng thao tác này đã được ghi trước đó; không ghi gì thêm.
    AlreadyCreated,
}

/// Mọi giá trị cần bind, đã kiểm hình trước khi chạm CSDL.
struct Genesis {
    account_id: AccountId,
    operation_id: Uuid,
    fingerprint: [u8; 32],
    max_tracked_entries: i64,
    recorded_at: i64,
}

impl Genesis {
    fn from_ledger(ledger: &AccountOperationLedger) -> Option<Self> {
        let record = ledger.to_record();
        let [entry] = record.entries.as_slice() else {
            return None;
        };
        if record.generation != 2 || !is_genesis_entry(record.account_id, entry) {
            return None;
        }
        Some(Self {
            account_id: record.account_id,
            operation_id: entry.operation_uuid,
            fingerprint: entry.fingerprint.as_bytes(),
            max_tracked_entries: i64::try_from(record.policy.max_tracked_entries).ok()?,
            recorded_at: entry.recorded_at.get(),
        })
    }
}

fn is_genesis_entry(account_id: AccountId, entry: &AccountOperationLedgerEntryRecord) -> bool {
    entry.sequence == 1
        && entry.family == OperationFamily::AccountCreation
        && entry.kind == OperationKind::AccountCreation(AccountCreationOperationKind::Create)
        && entry.target == OperationTarget::Account(account_id)
        && entry.sensitive_action.is_none()
        && entry.outcome
            == OperationRecordedOutcome::AccountCreation(AccountCreationRecordedOutcome::Created)
        && entry.resulting_generation.is_none()
}

impl StoreTransaction {
    /// Ghi hàng tài khoản, đầu sổ và mục genesis của `ledger`, hoặc nhận ra
    /// chính thao tác đó đã ghi (thử lại sau khi mất phản hồi).
    ///
    /// Đây chỉ là **một phần** của tạo tài khoản: sổ thiết bị, nhật ký, quota
    /// và khóa tài khoản cũng phải genesis trong cùng giao dịch, mà CSDL
    /// không tự bắt lỗi thiếu. Vì vậy hàm chạy trong giao dịch của caller
    /// thay vì tự commit; caller sản phẩm chỉ được commit khi đủ bundle.
    ///
    /// Mốc thời gian của `ledger` phải là giờ server hiện tại: guard của
    /// schema từ chối mốc lệch quá cửa sổ của nó (`55000`).
    ///
    /// # Errors
    ///
    /// [`StoreError::InvalidGenesis`] khi aggregate không đúng hình genesis,
    /// [`StoreError::AlreadyExists`] khi tài khoản đã genesis bằng thao tác
    /// khác, và lỗi CSDL. Sau mọi lỗi giao dịch không commit được nữa.
    pub async fn insert_account_ledger_genesis(
        &mut self,
        ledger: &AccountOperationLedger,
    ) -> Result<LedgerGenesisOutcome, StoreError> {
        self.run(async |conn| {
            let genesis = Genesis::from_ledger(ledger).ok_or(StoreError::InvalidGenesis)?;
            // Tra trước khi ghi: thử lại mang mốc thời gian cũ, mà guard
            // INSERT chạy trước ON CONFLICT và sẽ từ chối mốc đó.
            if let Some(outcome) = classify_existing(conn, &genesis).await? {
                return outcome;
            }
            if insert_account(conn, &genesis).await? {
                insert_ledger(conn, &genesis).await?;
                return Ok(LedgerGenesisOutcome::Created);
            }
            // Thua một giao dịch đồng thời đã commit trong lúc chờ khóa;
            // READ COMMITTED cho câu lệnh sau thấy hàng của nó.
            classify_existing(conn, &genesis)
                .await?
                .unwrap_or(Err(StoreError::InvalidStoredState))
        })
        .await
    }
}

/// `None` khi tài khoản chưa có mục genesis.
async fn classify_existing(
    conn: &mut PgConnection,
    genesis: &Genesis,
) -> Result<Option<Result<LedgerGenesisOutcome, StoreError>>, StoreError> {
    let exact: Option<bool> = sqlx::query_scalar(
        "SELECT operation_id = $2 AND fingerprint = $3
            AND family = $4 AND kind = $5 AND outcome = $6
            AND resulting_generation IS NULL
        FROM app.account_operation_ledger_entries
        WHERE account_id = $1 AND sequence = 1",
    )
    .bind(genesis.account_id.as_uuid())
    .bind(genesis.operation_id)
    .bind(genesis.fingerprint.as_slice())
    .bind(FAMILY)
    .bind(KIND)
    .bind(OUTCOME)
    .fetch_optional(conn)
    .await?;
    Ok(exact.map(|exact| {
        if exact {
            Ok(LedgerGenesisOutcome::AlreadyCreated)
        } else {
            Err(StoreError::AlreadyExists)
        }
    }))
}

/// `false` khi tài khoản đã tồn tại.
async fn insert_account(conn: &mut PgConnection, genesis: &Genesis) -> Result<bool, StoreError> {
    let inserted = sqlx::query(
        "INSERT INTO app.accounts (account_id, generation, created_at)
        VALUES ($1, 1, pg_catalog.to_timestamp($2::bigint::double precision))
        ON CONFLICT (account_id) DO NOTHING",
    )
    .bind(genesis.account_id.as_uuid())
    .bind(genesis.recorded_at)
    .execute(conn)
    .await?;
    Ok(inserted.rows_affected() == 1)
}

async fn insert_ledger(conn: &mut PgConnection, genesis: &Genesis) -> Result<(), StoreError> {
    sqlx::query(
        "INSERT INTO app.account_operation_ledgers (
            account_id, generation, entry_count, next_sequence,
            max_tracked_entries, created_at, updated_at)
        SELECT $1, 2, 1, 2, $2, at, at
        FROM pg_catalog.to_timestamp($3::bigint::double precision) AS at",
    )
    .bind(genesis.account_id.as_uuid())
    .bind(genesis.max_tracked_entries)
    .bind(genesis.recorded_at)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "INSERT INTO app.account_operation_ledger_entries (
            account_id, operation_id, sequence, fingerprint,
            family, kind, outcome, resulting_generation, recorded_at)
        VALUES ($1, $2, 1, $3, $4, $5, $6, NULL,
            pg_catalog.to_timestamp($7::bigint::double precision))",
    )
    .bind(genesis.account_id.as_uuid())
    .bind(genesis.operation_id)
    .bind(genesis.fingerprint.as_slice())
    .bind(FAMILY)
    .bind(KIND)
    .bind(OUTCOME)
    .bind(genesis.recorded_at)
    .execute(conn)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use duovault_domain::invite::UnixSeconds;
    use duovault_domain::operation_ledger::{
        AccountOperationLedgerPolicy, DeviceOperationKind, OperationIntentFingerprint,
        VerifiedOperationRecordAssertion,
    };
    use duovault_domain::{device_registry::DeviceRecordedOutcome, ids::DeviceId};

    use super::*;

    fn genesis_ledger(account_id: AccountId) -> AccountOperationLedger {
        AccountOperationLedger::create_genesis(
            account_id,
            AccountOperationLedgerPolicy {
                max_tracked_entries: 100,
            },
            Uuid::from_u128(7),
            OperationIntentFingerprint::from_bytes([9; 32]),
            UnixSeconds::new(1_000),
        )
        .unwrap()
        .0
    }

    #[test]
    fn maps_every_genesis_axis() {
        let account_id = AccountId::new();
        let genesis = Genesis::from_ledger(&genesis_ledger(account_id)).unwrap();
        assert_eq!(genesis.account_id, account_id);
        assert_eq!(genesis.operation_id, Uuid::from_u128(7));
        assert_eq!(genesis.fingerprint, [9; 32]);
        assert_eq!(genesis.max_tracked_entries, 100);
        assert_eq!(genesis.recorded_at, 1_000);
    }

    #[test]
    fn a_ledger_past_genesis_is_not_accepted() {
        let account_id = AccountId::new();
        let device_id = DeviceId::new();
        let mut ledger = genesis_ledger(account_id);
        ledger
            .record(
                VerifiedOperationRecordAssertion::from_server_verification(
                    account_id,
                    Uuid::from_u128(8),
                    OperationFamily::Device,
                    OperationKind::Device(DeviceOperationKind::Enroll),
                    OperationTarget::Device(device_id),
                    None,
                    OperationIntentFingerprint::from_bytes([1; 32]),
                    OperationRecordedOutcome::Device(DeviceRecordedOutcome::Enrolled),
                    Some(2),
                ),
                UnixSeconds::new(1_001),
            )
            .map_err(|_| "record")
            .unwrap();
        assert!(Genesis::from_ledger(&ledger).is_none());
    }
}
