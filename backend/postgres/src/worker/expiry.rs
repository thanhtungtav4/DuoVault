//! A closed safe-expiry sweep, not a generic notification state writer.
//! Final-attempt dead-letter remains blocked until an approved operations sink.
use tokio::time::timeout;
use uuid::Uuid;

use super::{WorkerPgStore, check_guard};
use crate::{StoreError, pool::OPERATION_TIMEOUT};

/// Only the committed expiry/attempt count, never delivery or recipient IDs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotificationExpiryOutcome {
    /// No *available* due row this transaction (another worker may hold one).
    NoDue,
    Expired {
        attempts_done: u32,
    },
}

// Match the safe Expired branches of NotificationDelivery::observe_time and
// migration 0037. Statement timestamp is taken from the DB, never the caller.
// The last-attempt branch must not dead-letter without durable ops handling.
// SKIP LOCKED + generation fence avoids competing workers mutating one row.
const EXPIRE_ONE_SQL: &str = include_str!("expiry.sql");

impl WorkerPgStore {
    /// Observe at most one aged notification under the exact worker role and
    /// catalog guard inside its transaction. Live claims and final expired
    /// claims are untouched; this method cannot claim, dispatch, retry, purge
    /// or dead-letter a delivery. Return only a committed result.
    ///
    /// A lost commit response is unavailable, not a success. A subsequent
    /// sweep will not repeat an already-terminal row; it is not an exact
    /// acknowledgement of the preceding sweep.
    ///
    /// # Errors
    /// Generic database refusal/unavailability; no delivery IDs or SQL text.
    pub async fn observe_expired_notification(
        &self,
    ) -> Result<NotificationExpiryOutcome, StoreError> {
        timeout(OPERATION_TIMEOUT, async {
            let mut tx = self.pool.begin().await?;
            check_guard(&mut tx)
                .await
                .map_err(|_| StoreError::Unavailable)?;
            let attempts: Option<i64> = sqlx::query_scalar(EXPIRE_ONE_SQL)
                .bind(Uuid::new_v4())
                .fetch_optional(&mut *tx)
                .await?;
            let outcome = match attempts {
                None => NotificationExpiryOutcome::NoDue,
                Some(attempts) => NotificationExpiryOutcome::Expired {
                    attempts_done: u32::try_from(attempts)
                        .map_err(|_| StoreError::InvalidStoredState)?,
                },
            };
            tx.commit().await?;
            Ok(outcome)
        })
        .await
        .unwrap_or(Err(StoreError::Unavailable))
    }

    /// Consume one committed security-email expiry alert into the durable
    /// operations receipt. The row is retained and cannot be reopened. No
    /// provider send, address resolution, delivery ID or email is returned.
    /// Concurrent workers skip a locked receipt; retry after commit is a
    /// no-op. A lost commit response is not reported as success.
    ///
    /// This records exactly one receipt; it is NOT delivery to an operator,
    /// and no production loop calls it. A future sink must not publish after
    /// this call, since a crash in between would lose the alert. It must
    /// publish first with a stable idempotency key and acknowledge after
    /// (at least once, deduplicated by the receiver).
    ///
    /// # Errors
    /// Generic refusal or unavailability; no notification identity.
    pub async fn consume_security_email_expiry_alert(&self) -> Result<bool, StoreError> {
        timeout(OPERATION_TIMEOUT, async {
            let mut tx = self.pool.begin().await?;
            check_guard(&mut tx)
                .await
                .map_err(|_| StoreError::Unavailable)?;
            let consumed: Option<bool> = sqlx::query_scalar(include_str!("expiry_alert.sql"))
                .fetch_optional(&mut *tx)
                .await?;
            tx.commit().await?;
            Ok(consumed.unwrap_or(false))
        })
        .await
        .unwrap_or(Err(StoreError::Unavailable))
    }

    /// Read a durable aggregate for future approved monitoring. This is
    /// not a sink, alert delivery, acknowledgement, or a dead-letter write.
    ///
    /// # Errors
    /// Generic database refusal/unavailability. No IDs or recipient data.
    pub async fn dead_letter_backlog_count(&self) -> Result<u64, StoreError> {
        timeout(OPERATION_TIMEOUT, async {
            let mut tx = self.pool.begin().await?;
            check_guard(&mut tx)
                .await
                .map_err(|_| StoreError::Unavailable)?;
            let count: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM app.notification_deliveries WHERE state_kind='dead_letter'",
            )
            .fetch_one(&mut *tx)
            .await?;
            let count = u64::try_from(count).map_err(|_| StoreError::InvalidStoredState)?;
            tx.commit().await?;
            Ok(count)
        })
        .await
        .unwrap_or(Err(StoreError::Unavailable))
    }
}
