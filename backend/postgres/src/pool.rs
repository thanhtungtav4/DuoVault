//! Pool kết nối có trần và giao dịch của kho.

use std::fmt;
use std::time::Duration;

use sqlx::postgres::PgPoolOptions;
use sqlx::{Connection, PgPool, Postgres, Transaction};
use thiserror::Error;
use tokio::time::timeout;

use crate::config::DatabaseConfig;
use crate::error::{SqlState, StoreError};
use crate::role::{self, RoleRefusal};
use crate::schema::{self, NotReady};

/// Trần vận hành của pool, không phải số chính sách spec §14.2; đo lại ở G3.
const MAX_CONNECTIONS: u32 = 8;
const ACQUIRE_TIMEOUT: Duration = Duration::from_secs(3);
const IDLE_TIMEOUT: Duration = Duration::from_secs(5 * 60);
const MAX_LIFETIME: Duration = Duration::from_secs(30 * 60);
/// Cả lượt kiểm lúc khởi động: kết nối, xác thực, kiểm role.
const STARTUP_TIMEOUT: Duration = Duration::from_secs(10);
/// Trần phía client cho một thao tác, trên `statement_timeout` của server để
/// chỉ cắt khi server hoặc mạng không trả lời.
pub(crate) const OPERATION_TIMEOUT: Duration = Duration::from_secs(8);
const READY_TIMEOUT: Duration = Duration::from_secs(2);
const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);

/// Lý do không khởi động được với CSDL. Không mang host, user hay thông điệp
/// của server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ConnectError {
    #[error("cannot reach the database")]
    Unreachable,
    #[error("the database refused the connection (sqlstate {0})")]
    Refused(SqlState),
    #[error("refusing to start: {0}")]
    Role(#[from] RoleRefusal),
}

impl From<sqlx::Error> for ConnectError {
    fn from(error: sqlx::Error) -> Self {
        match error {
            sqlx::Error::Database(error) => Self::Refused(SqlState::new(error.code().as_deref())),
            _ => Self::Unreachable,
        }
    }
}

/// Kho PostgreSQL của app; clone dùng chung một pool.
#[derive(Clone)]
pub struct PgStore {
    pool: PgPool,
    #[cfg(pg17_tests)]
    pub(crate) fixture_claim_cursors: std::sync::Arc<FixtureClaimCursors>,
}

/// Scheduling hints only, never provider authority. Clones share a bounded
/// rotating cursor per fixture queue. Restart resets discovery to its first
/// row; repeated polls move past an unavailable prefix without durable debt.
#[cfg(pg17_tests)]
#[derive(Default)]
pub(crate) struct FixtureClaimCursors {
    pub(crate) copy: tokio::sync::Mutex<Option<(uuid::Uuid, uuid::Uuid)>>,
    pub(crate) purge: tokio::sync::Mutex<Option<(uuid::Uuid, uuid::Uuid)>>,
    pub(crate) deletion: tokio::sync::Mutex<Option<(uuid::Uuid, uuid::Uuid)>>,
}
#[cfg(pg17_tests)]
pub(crate) const FIXTURE_CLAIM_SCAN_LIMIT: usize = 4;

impl fmt::Debug for PgStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PgStore(..)")
    }
}

impl PgStore {
    /// Mở một kết nối thử, kiểm role, rồi mới dựng pool. Mọi kết nối pool mở
    /// về sau cũng qua đúng cổng role đó, nên đổi quyền của role khi app đang
    /// chạy làm kết nối mới bị từ chối thay vì chạy với quyền lớn hơn.
    ///
    /// Mức migration không xét ở đây: process vẫn chạy để `/v1/ready` báo 503
    /// và tự hồi khi migration xong.
    ///
    /// # Errors
    ///
    /// [`ConnectError`]; app không được phục vụ khi có lỗi này.
    pub async fn connect(config: &DatabaseConfig) -> Result<Self, ConnectError> {
        let options = config.connect_options();
        timeout(STARTUP_TIMEOUT, async {
            let mut conn = sqlx::PgConnection::connect_with(options).await?;
            let refusal = role::refusal(&mut conn).await?;
            // Kết nối thử đã xong việc; lỗi lúc đóng không đổi kết luận.
            let _ = conn.close().await;
            refusal.map_or(Ok(()), |refusal| Err(ConnectError::Role(refusal)))
        })
        .await
        .map_err(|_| ConnectError::Unreachable)??;

        let pool = PgPoolOptions::new()
            .max_connections(MAX_CONNECTIONS)
            .acquire_timeout(ACQUIRE_TIMEOUT)
            .idle_timeout(IDLE_TIMEOUT)
            .max_lifetime(MAX_LIFETIME)
            .after_connect(|conn, _| {
                Box::pin(async move {
                    match role::refusal(conn).await? {
                        None => Ok(()),
                        // sqlx ghi lỗi này ra log: chỉ chứa lý do tĩnh.
                        Some(refusal) => Err(sqlx::Error::Protocol(refusal.to_string())),
                    }
                })
            })
            .connect_lazy_with(options.clone());
        Ok(Self {
            pool,
            #[cfg(pg17_tests)]
            fixture_claim_cursors: std::sync::Arc::default(),
        })
    }

    /// CSDL trả lời và schema đúng mức mong đợi.
    ///
    /// # Errors
    ///
    /// [`NotReady`]; ra ngoài mọi lý do chỉ là một 503 generic.
    pub async fn check_ready(&self) -> Result<(), NotReady> {
        timeout(READY_TIMEOUT, async {
            let mut conn = self
                .pool
                .acquire()
                .await
                .map_err(|_| NotReady::Unavailable)?;
            // Recheck least-role invariants on an already-open connection;
            // ACL/role changes must not leave a stale ready response.
            if role::refusal(&mut conn)
                .await
                .map_err(|_| NotReady::Unavailable)?
                .is_some()
            {
                return Err(NotReady::SchemaMismatch);
            }
            schema::check(&mut conn).await
        })
        .await
        .unwrap_or(Err(NotReady::Unavailable))
    }

    /// Dấu vân tay catalog hiện tại, để lấy giá trị mới khi nâng mức migration
    /// (so với [`crate::EXPECTED_SCHEMA_SHA256`]).
    ///
    /// # Errors
    ///
    /// [`StoreError`] khi không truy vấn được.
    pub async fn schema_fingerprint(&self) -> Result<String, StoreError> {
        bounded(async { Ok(schema::fingerprint(&mut *self.pool.acquire().await?).await?) }).await
    }

    /// Mở một giao dịch `READ COMMITTED`.
    ///
    /// # Errors
    ///
    /// [`StoreError::Unavailable`] khi không lấy được kết nối.
    pub async fn begin(&self) -> Result<StoreTransaction, StoreError> {
        let tx = bounded(async { Ok(self.pool.begin().await?) }).await?;
        Ok(StoreTransaction { tx, failed: false })
    }

    /// Đóng pool khi dịch vụ dừng; không chờ quá vài giây.
    pub async fn close(&self) {
        let _ = timeout(CLOSE_TIMEOUT, self.pool.close()).await;
    }
}

async fn bounded<T>(
    operation: impl Future<Output = Result<T, StoreError>>,
) -> Result<T, StoreError> {
    timeout(OPERATION_TIMEOUT, operation)
        .await
        .unwrap_or(Err(StoreError::Unavailable))
}

/// Một giao dịch của kho; drop mà không [`Self::commit`] là rollback.
///
/// PostgreSQL trả lời `COMMIT` của một giao dịch đã lỗi bằng `ROLLBACK` mà
/// không báo lỗi, nên kiểu này tự nhớ: sau một thao tác lỗi (hoặc future bị
/// hủy giữa chừng) thì `commit` luôn từ chối.
#[must_use = "dropping a transaction rolls it back"]
pub struct StoreTransaction {
    tx: Transaction<'static, Postgres>,
    failed: bool,
}

impl fmt::Debug for StoreTransaction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StoreTransaction(..)")
    }
}

impl StoreTransaction {
    /// Chạy một thao tác có trần thời gian trong giao dịch. Cờ lỗi dựng
    /// trước khi chờ và chỉ hạ khi thành công, nên hủy future cũng để lại cờ.
    pub(crate) async fn run<T>(
        &mut self,
        operation: impl AsyncFnOnce(&mut sqlx::PgConnection) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        if self.failed {
            return Err(StoreError::TransactionFailed);
        }
        self.failed = true;
        let value = bounded(operation(&mut self.tx)).await?;
        self.failed = false;
        Ok(value)
    }

    // Explicit rollback for an all-or-none admission denial; do not return
    // a cap result until the database has confirmed the rollback.
    pub(crate) async fn rollback(self) -> Result<(), StoreError> {
        bounded(async { Ok(self.tx.rollback().await?) }).await
    }

    /// Commit; các validator deferred của schema chạy ở đây.
    ///
    /// # Errors
    ///
    /// [`StoreError::TransactionFailed`] sau một thao tác lỗi,
    /// [`StoreError::Rejected`] khi validator từ chối,
    /// [`StoreError::Unavailable`] khi không rõ kết quả.
    pub async fn commit(self) -> Result<(), StoreError> {
        if self.failed {
            return Err(StoreError::TransactionFailed);
        }
        bounded(async { Ok(self.tx.commit().await?) }).await
    }
}
