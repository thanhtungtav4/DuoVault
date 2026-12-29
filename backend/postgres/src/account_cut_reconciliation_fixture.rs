//! Fixture-only typed expiry reconciliation of a committed account cut.
//!
//! A cut witness is not a successful signed-ticket journal mark. This module
//! cannot initiate a lock/closure/unlock or mark/modify any ticket. The
//! existing 0062 receipt guard remains the only expiry evidence authority.
use crate::{PgStore, StoreError};
use duovault_domain::{
    access_ticket::AccountCutFence,
    ids::{AccountClosureOperationId, AccountId, AccountLockOperationId},
};
use sqlx::PgConnection;
use uuid::Uuid;

const INVALID: StoreError = StoreError::InvalidStoredState;
const MAX_SEQUENCE: i64 = 1_000_000_000;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum FixtureAccountCutSource {
    Lock(AccountLockOperationId),
    Closure(AccountClosureOperationId),
}

impl FixtureAccountCutSource {
    pub(crate) fn key(self) -> (&'static str, Uuid) {
        match self {
            Self::Lock(operation) => ("lock", operation.as_uuid()),
            Self::Closure(operation) => ("closure", operation.as_uuid()),
        }
    }
}

// Decode the same typed account-source fence used by the signed-ticket
// journal; a legacy SpaceFence never supplies an account cutoff.
fn decode_fence(
    source: FixtureAccountCutSource,
    mark_kind: &str,
    generation: i64,
    lock_epoch: Option<i64>,
    cutoff: i64,
) -> Result<AccountCutFence, StoreError> {
    if !(2..=MAX_SEQUENCE).contains(&generation) || !(0..=MAX_SEQUENCE).contains(&cutoff) {
        return Err(INVALID);
    }
    let generation = u64::try_from(generation).map_err(|_| INVALID)?;
    let cutoff_sequence = u64::try_from(cutoff).map_err(|_| INVALID)?;
    match (source, mark_kind, lock_epoch) {
        (FixtureAccountCutSource::Lock(source), kind, Some(epoch))
            if (1..=MAX_SEQUENCE).contains(&epoch)
                && ((kind == "account" && epoch % 2 == 1)
                    || (kind == "account_unlock" && epoch % 2 == 0)) =>
        {
            Ok(AccountCutFence::Lock {
                source,
                generation,
                epoch: u64::try_from(epoch).map_err(|_| INVALID)?,
                cutoff_sequence,
            })
        }
        (FixtureAccountCutSource::Closure(source), "account", None) if generation == 2 => {
            Ok(AccountCutFence::Closure {
                source,
                generation,
                cutoff_sequence,
            })
        }
        _ => Err(INVALID),
    }
}

type CutRow = (String, i64, Option<i64>, i64, i64, bool);

pub(crate) async fn exact_cut(
    conn: &mut PgConnection,
    account: AccountId,
    source: FixtureAccountCutSource,
) -> Result<(AccountCutFence, i64, bool), StoreError> {
    let (kind, operation) = source.key();
    let row: Option<CutRow> = sqlx::query_as(
        "SELECT o.mark_kind,o.source_generation,o.lock_epoch,o.cutoff_sequence,
                extract(epoch FROM o.observed_at)::bigint,
                EXISTS(SELECT 1 FROM app.account_ticket_cut_expiry_receipts r
                    WHERE (r.account_id,r.source_kind,r.source_operation_id)=
                          (o.account_id,o.source_kind,o.source_operation_id))
         FROM app.account_ticket_cut_obligations o
         JOIN app.space_fixture_account_read_cuts c
           USING(account_id,source_kind,source_operation_id)
         WHERE o.account_id=$1 AND o.source_kind=$2 AND o.source_operation_id=$3
           AND (o.mark_kind,o.source_generation,o.lock_epoch) IS NOT DISTINCT FROM
               (c.mark_kind,c.source_generation,c.lock_epoch)",
    )
    .bind(account.as_uuid())
    .bind(kind)
    .bind(operation)
    .fetch_optional(conn)
    .await?;
    let (mark_kind, generation, epoch, cutoff, observed, receipt) = row.ok_or(INVALID)?;
    Ok((
        decode_fence(source, &mark_kind, generation, epoch, cutoff)?,
        observed,
        receipt,
    ))
}

/// Historical receipt observation, not a new successful mark or cutoff.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FixtureCutReceiptOutcome {
    Recorded,
    AlreadyRecorded,
}

impl PgStore {
    /// Observe an exact existing cut's expiry receipt. This fixture never
    /// invents a source, changes a ticket, or advances the original cutoff.
    /// Replays do not insert or run the receipt guard again.
    ///
    /// # Errors
    /// Unknown source, inconsistent witness, unelapsed/unterminated
    /// ticket evidence, or database errors. In particular, a generic
    /// guard refusal is not classified as settled debt.
    pub async fn fixture_reconcile_account_cut_expiry(
        &self,
        account: AccountId,
        source: FixtureAccountCutSource,
    ) -> Result<FixtureCutReceiptOutcome, StoreError> {
        let mut tx = self.begin().await?;
        let outcome = tx
            .run(async |conn| {
                // Canonical order, identical to the existing receipt guard.
                // Serializes exact concurrent receipt attempts, without holding
                // a caller-provided Space or trusting any caller-provided clock.
                let registry: Option<Uuid> = sqlx::query_scalar(
                    "SELECT account_id FROM app.account_device_registries
                 WHERE account_id=$1 FOR UPDATE",
                )
                .bind(account.as_uuid())
                .fetch_optional(&mut *conn)
                .await?;
                registry.ok_or(INVALID)?;
                for query in [
                    "SELECT account_id FROM app.account_locks WHERE account_id=$1 FOR SHARE",
                    "SELECT account_id FROM app.account_closures WHERE account_id=$1 FOR SHARE",
                ] {
                    let required: Option<Uuid> = sqlx::query_scalar(query)
                        .bind(account.as_uuid())
                        .fetch_optional(&mut *conn)
                        .await?;
                    required.ok_or(INVALID)?;
                }
                let _: Option<Uuid> = sqlx::query_scalar(
                    "SELECT account_id FROM app.account_access_tickets
                 WHERE account_id=$1 FOR UPDATE",
                )
                .bind(account.as_uuid())
                .fetch_optional(&mut *conn)
                .await?;
                let (fence, observed, existed) = exact_cut(conn, account, source).await?;
                if existed {
                    return Ok(FixtureCutReceiptOutcome::AlreadyRecorded);
                }
                let (kind, operation) = source.key();
                // 0062 recomputes the actual clock, requires the original
                // terminal/expiry/rate evidence, and creates the immutable
                // receipt. A refusal is a real error and leaves no mutation.
                sqlx::query(
                    "INSERT INTO app.account_ticket_cut_expiry_receipts
                    (account_id,source_kind,source_operation_id,observed_at)
                 VALUES($1,$2,$3,clock_timestamp())",
                )
                .bind(account.as_uuid())
                .bind(kind)
                .bind(operation)
                .execute(&mut *conn)
                .await?;
                let (after, after_observed, receipt) = exact_cut(conn, account, source).await?;
                if after != fence || after_observed != observed || !receipt {
                    return Err(INVALID);
                }
                Ok(FixtureCutReceiptOutcome::Recorded)
            })
            .await?;
        tx.commit().await?;
        Ok(outcome)
    }
}
