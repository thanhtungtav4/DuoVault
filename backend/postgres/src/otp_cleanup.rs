//! Bounded app-only cleanup of immutable, expired sign-in request rows.
//! The defence aggregate remains authoritative: never delete its in-flight
//! request while a pending attempt still needs an outcome/expiry witness.
use uuid::Uuid;

use crate::{PgStore, StoreError};

// Separate deterministic lanes prevent decoys from crowding out bound requests.
// Shared advisory key with auth_rate_limits cleanup; max 100 rows per sweep.
const LANE_CAP: i64 = 50;

impl PgStore {
    /// Delete only expired request tags, in an independent transaction.
    /// The account defence, references, audit, rate hits and sessions are not
    /// changed. Missing/locked defence rows and matching in-flight attempts
    /// keep the bound request until it can safely be observed.
    ///
    /// # Errors
    /// PG/transaction or unsupported isolation; no partial cleanup commits.
    pub async fn cleanup_expired_otp_login_requests(&self) -> Result<u64, StoreError> {
        let mut tx = self.begin().await?;
        let removed = tx
            .run(async |conn| {
                let read_committed: bool = sqlx::query_scalar(
                    "SELECT pg_catalog.current_setting('transaction_isolation') = 'read committed'",
                )
                .fetch_one(&mut *conn)
                .await?;
                if !read_committed {
                    return Err(StoreError::InvalidStoredState);
                }
                let locked: bool =
                    sqlx::query_scalar("SELECT pg_catalog.pg_try_advisory_xact_lock(33, 1)")
                        .fetch_one(&mut *conn)
                        .await?;
                if !locked {
                    return Ok(0);
                }
                // Sample once after obtaining the shared cleanup lock.
                let cutoff: i64 = sqlx::query_scalar(
                    "SELECT extract(epoch FROM pg_catalog.date_trunc('second', pg_catalog.clock_timestamp()))::bigint",
                )
                .fetch_one(&mut *conn)
                .await?;
                let decoys = sqlx::query(
                    "WITH dead AS MATERIALIZED (
                        SELECT request_tag FROM app.otp_login_requests
                        WHERE account_id IS NULL AND expires_at <= pg_catalog.to_timestamp($1::bigint)
                        ORDER BY expires_at, request_tag LIMIT $2
                    ) DELETE FROM app.otp_login_requests r USING dead
                    WHERE r.request_tag = dead.request_tag AND r.account_id IS NULL
                      AND r.expires_at <= pg_catalog.to_timestamp($1::bigint)",
                )
                .bind(cutoff)
                .bind(LANE_CAP)
                .execute(&mut *conn)
                .await?
                .rows_affected();

                // The immutable request table has no UPDATE grant. Lock only
                // the existing defence heads (app has narrow UPDATE already).
                // Never wait on an in-progress Tx1 or Tx2. A plain snapshot
                // of "no in-flight" would race uncommitted admission.
                let accounts: Vec<Uuid> = sqlx::query_scalar(include_str!("otp_cleanup_lock.sql"))
                    .bind(cutoff)
                    .bind(LANE_CAP)
                    .fetch_all(&mut *conn)
                    .await?;
                if accounts.is_empty() {
                    return Ok(decoys);
                }
                // Fresh RC snapshot under the locked defence heads. A writer
                // acquiring the head after us samples the DB clock after locks,
                // so no new attempt can be admitted for an expired challenge.
                let bound = sqlx::query(include_str!("otp_cleanup_delete.sql"))
                    .bind(cutoff)
                    .bind(LANE_CAP)
                    .bind(&accounts)
                    .execute(conn)
                    .await?
                    .rows_affected();
                Ok(decoys + bound)
            })
            .await?;
        tx.commit().await?;
        Ok(removed)
    }
}
