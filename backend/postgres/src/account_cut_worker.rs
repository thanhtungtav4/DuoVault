//! Bounded, restartable fixture account-cut drain. It never invokes account
//! unlock or closure, creates a late mark, or fabricates byte/burn evidence.
use crate::account_cut_reconciliation_fixture::exact_cut;
use crate::{FixtureAccountCutSource, PgStore, StoreError};
use duovault_domain::ids::{AccountClosureOperationId, AccountId, AccountLockOperationId};
use sqlx::PgConnection;
use uuid::Uuid;
const INVALID: StoreError = StoreError::InvalidStoredState;
const BATCH: i64 = 64;

// Closed transient set. A lost commit response is not a settled receipt;
// the next caller must re-read the exact immutable source and committed state.
fn transient_cause(error: StoreError) -> Option<&'static str> {
    match error {
        StoreError::Unavailable => Some("unavailable"),
        StoreError::Rejected(state) => match state.as_str() {
            "40P01" => Some("40P01"),
            "40001" => Some("40001"),
            "55P03" => Some("55P03"),
            "57014" => Some("57014"),
            "57P01" | "57P02" | "57P03" | "53300" => Some("unavailable"),
            code if code.starts_with("08") => Some("unavailable"),
            _ => None,
        },
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FixtureAccountCutDrain {
    /// Only one bounded write or signed-ticket batch was committed.
    Progress {
        signed: u32,
        write: u32,
    },
    /// No due mutation; use the next actual eligible deadline.
    Waiting {
        until_unix_seconds: i64,
    },
    Settled,
    AlreadySettled,
    Quarantined,
}

async fn locked_source(conn: &mut PgConnection, account: AccountId) -> Result<(), StoreError> {
    for query in [
        "SELECT account_id FROM app.account_device_registries WHERE account_id=$1 FOR UPDATE",
        "SELECT account_id FROM app.account_locks WHERE account_id=$1 FOR SHARE",
        "SELECT account_id FROM app.account_closures WHERE account_id=$1 FOR SHARE",
    ] {
        let required: Option<Uuid> = sqlx::query_scalar(query)
            .bind(account.as_uuid())
            .fetch_optional(&mut *conn)
            .await?;
        required.ok_or(INVALID)?;
    }
    Ok(())
}

async fn batch(
    conn: &mut PgConnection,
    account: AccountId,
    source: FixtureAccountCutSource,
) -> Result<FixtureAccountCutDrain, StoreError> {
    locked_source(conn, account).await?;
    let (fence, observed, settled) = exact_cut(conn, account, source).await?;
    if settled {
        return Ok(FixtureAccountCutDrain::AlreadySettled);
    }
    let (kind, op) = source.key();
    let a = account.as_uuid();
    let quarantine:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM app.account_ticket_cut_alerts WHERE account_id=$1 AND source_kind=$2 AND source_operation_id=$3 AND disposition='quarantine')")
       .bind(a).bind(kind).bind(op).fetch_one(&mut *conn).await?;
    if quarantine {
        return Ok(FixtureAccountCutDrain::Quarantined);
    }
    let cutoff = i64::try_from(fence.cutoff_sequence()).map_err(|_| INVALID)?;
    let now = crate::device_registry_fixture::db_now(conn).await?.get();
    // Write tickets lock Space/lifecycle/upload/object in sorted order.
    // This transaction must not have taken the signed ticket head first.
    let writes:Vec<(Uuid,Uuid,Uuid,Uuid)>=sqlx::query_as("SELECT t.ticket_id,t.space_id,o.upload_id,t.object_id FROM app.space_fixture_write_tickets t JOIN app.space_upload_object_registry o USING(object_id) WHERE t.account_id=$1 AND t.issued_at<=to_timestamp($2) AND t.deadline_at<=to_timestamp($3) AND t.state IN ('issued','in_flight') ORDER BY t.space_id,o.upload_id,t.object_id,t.ticket_id LIMIT $4")
       .bind(a).bind(observed).bind(now).bind(BATCH).fetch_all(&mut *conn).await?;
    if !writes.is_empty() {
        // Acquire dependent rows before the ticket UPDATE itself takes a
        // row lock; repeat the same order that its guard uses.
        let mut spaces: Vec<_> = writes.iter().map(|r| r.1).collect();
        let mut uploads: Vec<_> = writes.iter().map(|r| r.2).collect();
        let mut objects: Vec<_> = writes.iter().map(|r| r.3).collect();
        for ids in [&mut spaces, &mut uploads, &mut objects] {
            ids.sort_unstable();
            ids.dedup();
        }
        for (query, ids) in [
            (
                "SELECT space_id FROM app.spaces WHERE space_id=ANY($1) ORDER BY space_id FOR SHARE",
                &spaces,
            ),
            (
                "SELECT space_id FROM app.space_lifecycles WHERE space_id=ANY($1) ORDER BY space_id FOR SHARE",
                &spaces,
            ),
            (
                "SELECT upload_id FROM app.space_item_uploads WHERE upload_id=ANY($1) ORDER BY upload_id FOR SHARE",
                &uploads,
            ),
            (
                "SELECT object_id FROM app.space_upload_object_registry WHERE object_id=ANY($1) ORDER BY object_id FOR SHARE",
                &objects,
            ),
        ] {
            let actual: Vec<Uuid> = sqlx::query_scalar(query)
                .bind(ids)
                .fetch_all(&mut *conn)
                .await?;
            if actual != *ids {
                return Err(INVALID);
            }
        }
        for (ticket, _, _, _) in &writes {
            let n=sqlx::query("UPDATE app.space_fixture_write_tickets SET state='aborted',generation=generation+1 WHERE account_id=$1 AND ticket_id=$2 AND issued_at<=to_timestamp($3) AND deadline_at<=clock_timestamp() AND state IN ('issued','in_flight')")
              .bind(a).bind(ticket).bind(observed).execute(&mut *conn).await?.rows_affected();
            if n != 1 {
                return Err(INVALID);
            }
        }
        return Ok(FixtureAccountCutDrain::Progress {
            signed: 0,
            write: u32::try_from(writes.len()).map_err(|_| INVALID)?,
        });
    }
    let head: Option<i64> = sqlx::query_scalar(
        "SELECT generation FROM app.account_access_tickets WHERE account_id=$1 FOR UPDATE",
    )
    .bind(a)
    .fetch_optional(&mut *conn)
    .await?;
    let now = crate::device_registry_fixture::db_now(conn).await?.get();
    let signed_due:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM app.account_access_ticket_entries WHERE account_id=$1 AND sequence<=$2 AND expires_at<=to_timestamp($3) AND state_kind IN ('issued','in_flight'))").bind(a).bind(cutoff).bind(now).fetch_one(&mut *conn).await?;
    if signed_due {
        let generation = head.ok_or(INVALID)?.checked_add(1).ok_or(INVALID)?;
        // The guard determines exact DB time and up to BATCH due IDs. No
        // history rehydration, fake mark, or arbitrary selected IDs.
        let (at,ids):(i64,Vec<Uuid>)=sqlx::query_as("INSERT INTO app.account_ticket_cut_drain_batches(account_id,resulting_generation,source_kind,source_operation_id,observed_at,ticket_ids) VALUES($1,$2,$3,$4,clock_timestamp(),ARRAY[]::uuid[]) RETURNING extract(epoch FROM observed_at)::bigint,ticket_ids")
            .bind(a).bind(generation).bind(kind).bind(op).fetch_one(&mut *conn).await?;
        if ids.is_empty() || ids.len() > BATCH as usize {
            return Err(INVALID);
        }
        let n=sqlx::query("UPDATE app.account_access_tickets SET generation=$2,last_event_at=to_timestamp($3),last_mutation_kind='observe_cut_batch',last_mutation_operation_id=NULL,last_mutation_ticket_id=NULL,last_mutation_sequence=NULL WHERE account_id=$1 AND generation=$2-1")
            .bind(a).bind(generation).bind(at).execute(&mut *conn).await?.rows_affected();
        if n != 1 {
            return Err(INVALID);
        }
        let n=sqlx::query("UPDATE app.account_access_ticket_entries SET state_kind=CASE state_kind WHEN 'issued' THEN 'expired' ELSE 'aborted' END,abort_cause=CASE state_kind WHEN 'issued' THEN NULL ELSE 'deadline' END,state_at=to_timestamp($3) WHERE account_id=$1 AND ticket_id=ANY($2) AND sequence<=$4 AND expires_at<=to_timestamp($3) AND state_kind IN ('issued','in_flight')")
            .bind(a).bind(&ids).bind(at).bind(cutoff).execute(&mut *conn).await?.rows_affected();
        if n != ids.len() as u64 {
            return Err(INVALID);
        }
        return Ok(FixtureAccountCutDrain::Progress {
            signed: u32::try_from(ids.len()).map_err(|_| INVALID)?,
            write: 0,
        });
    }
    // Mirror the existing receipt gate under exactly the same account/head
    // locks. Real read permit/challenge windows must end naturally; never
    // fake egress or a burn. The actual INSERT guard rechecks everything.
    let waiting:Option<i64>=sqlx::query_scalar("SELECT min(extract(epoch FROM until_at)::bigint) FROM (
        SELECT greatest(expires_at,issued_at+interval '60 seconds') AS until_at FROM app.account_access_ticket_entries WHERE account_id=$1 AND sequence<=$2
        UNION ALL SELECT greatest(deadline_at,issued_at+interval '60 seconds') FROM app.space_fixture_write_tickets WHERE account_id=$1 AND issued_at<=to_timestamp($3)
        UNION ALL SELECT p.deadline_at FROM app.space_fixture_read_bindings b JOIN app.space_fixture_read_permits p USING(ticket_id) WHERE b.account_id=$1 AND b.sequence<=$2 AND p.state IN ('issued','served')
        UNION ALL SELECT c.expires_at FROM app.space_fixture_read_bindings b JOIN app.space_fixture_read_challenges c USING(ticket_id) WHERE b.account_id=$1 AND b.sequence<=$2 AND c.burned_at IS NULL
        UNION ALL SELECT app.space_fixture_owner_read_wait_until($1,to_timestamp($3),to_timestamp($4))
    ) deadlines WHERE until_at>to_timestamp($4)").bind(a).bind(cutoff).bind(observed).bind(now).fetch_one(&mut *conn).await?;
    if let Some(until) = waiting {
        return Ok(FixtureAccountCutDrain::Waiting {
            until_unix_seconds: until,
        });
    }
    // A write deadline may have elapsed between the independent write phase
    // and this fresh signed-head clock. Release head locks, then retry the
    // write path on the next worker call instead of invert the lock order.
    let due_write:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM app.space_fixture_write_tickets WHERE account_id=$1 AND issued_at<=to_timestamp($2) AND state IN ('issued','in_flight'))").bind(a).bind(observed).fetch_one(&mut *conn).await?;
    if due_write {
        return Ok(FixtureAccountCutDrain::Waiting {
            until_unix_seconds: now,
        });
    }
    sqlx::query("INSERT INTO app.account_ticket_cut_expiry_receipts(account_id,source_kind,source_operation_id,observed_at) VALUES($1,$2,$3,clock_timestamp())")
       .bind(a).bind(kind).bind(op).execute(&mut *conn).await?;
    let (after, after_observed, receipt) = exact_cut(conn, account, source).await?;
    if after != fence || after_observed != observed || !receipt {
        return Err(INVALID);
    }
    Ok(FixtureAccountCutDrain::Settled)
}

impl PgStore {
    /// Perform a single bounded unit of work, based only on committed exact
    /// source state. Unknown errors are not success; quarantine separately
    /// if the source is still pending, without retrying an invalid mutation.
    /// # Errors
    /// Any unknown database/domain/source error (never a fake receipt).
    pub async fn fixture_drain_account_cut(
        &self,
        account: AccountId,
        source: FixtureAccountCutSource,
    ) -> Result<FixtureAccountCutDrain, StoreError> {
        self.drain_account_cut(account, source, false).await
    }

    /// Synthetic PG17-only fault probe: exercise the real receipt guard with
    /// an impossible source. It cannot create evidence for the real source.
    /// # Errors
    /// The actual guard must reject the deliberately invalid receipt.
    pub async fn fixture_account_cut_receipt_guard_probe(
        &self,
        account: AccountId,
        source: FixtureAccountCutSource,
    ) -> Result<FixtureAccountCutDrain, StoreError> {
        self.drain_account_cut(account, source, true).await
    }

    async fn drain_account_cut(
        &self,
        account: AccountId,
        source: FixtureAccountCutSource,
        guard_probe: bool,
    ) -> Result<FixtureAccountCutDrain, StoreError> {
        let result = async {
            let mut tx = self.begin().await?;
            let outcome = tx
                .run(async |conn| {
                    if guard_probe {
                        locked_source(conn, account).await?;
                        let (kind, _) = source.key();
                        sqlx::query("INSERT INTO app.account_ticket_cut_expiry_receipts(account_id,source_kind,source_operation_id,observed_at) VALUES($1,$2,$3,clock_timestamp())")
                            .bind(account.as_uuid()).bind(kind).bind(Uuid::nil()).execute(conn).await?;
                        return Err(INVALID);
                    }
                    batch(conn, account, source).await
                })
                .await?;
            tx.commit().await?;
            Ok(outcome)
        }
        .await;
        match result {
            Ok(outcome) => Ok(outcome),
            Err(error) => {
                if let Some(cause) = transient_cause(error) {
                    // A second transaction records best-effort bounded
                    // diagnostics without taking the contested registry lock.
                    // Even an unknown commit outcome returns the original error.
                    if self.record_cut_retry(account, source, cause).await.is_err() {
                        tracing::warn!("fixture account cut transient diagnostic unavailable");
                    }
                    return Err(error);
                }
                // Distinct transaction: a failed batch changes nothing.
                // Failure to persist the quarantine is itself a real error;
                // never pretend the source was successfully quarantined.
                self.fixture_quarantine_account_cut(account, source).await?;
                Err(error)
            }
        }
    }

    async fn record_cut_retry(
        &self,
        account: AccountId,
        source: FixtureAccountCutSource,
        cause: &str,
    ) -> Result<(), StoreError> {
        let mut tx = self.begin().await?;
        let exhausted: Option<bool> = tx.run(async |conn| {
            let (kind, operation) = source.key();
            Ok(sqlx::query_scalar("INSERT INTO app.account_ticket_cut_retry_attempts(account_id,source_kind,source_operation_id,attempt,cause,observed_at,exhausted) VALUES($1,$2,$3,1,$4,clock_timestamp(),false) RETURNING exhausted")
              .bind(account.as_uuid()).bind(kind).bind(operation).bind(cause).fetch_optional(conn).await?)
        }).await?;
        if exhausted.is_none() {
            tx.run(async |conn| {
                let (kind, operation) = source.key();
                sqlx::query("INSERT INTO app.account_ticket_cut_retry_rest(account_id,source_kind,source_operation_id,last_failed_at) SELECT $1,$2,$3,clock_timestamp() WHERE EXISTS(SELECT 1 FROM app.account_ticket_cut_retry_attempts WHERE account_id=$1 AND source_kind=$2 AND source_operation_id=$3 AND attempt=3) ON CONFLICT(account_id,source_kind,source_operation_id) DO UPDATE SET last_failed_at=EXCLUDED.last_failed_at")
                    .bind(account.as_uuid()).bind(kind).bind(operation).execute(conn).await?;
                Ok(())
            }).await?;
        }
        tx.commit().await?;
        if exhausted == Some(true) {
            tracing::warn!("fixture account cut automatic retry budget exhausted");
        }
        Ok(())
    }

    /// Choose one *runnable* exact source, so waiting/quarantined earlier
    /// sources do not starve other accounts. Transient retries have a
    /// source-local durable budget of three recording attempts, short
    /// cooldown, and lower priority than less-attempted sources. The third
    /// warning imposes a fifteen-minute cooldown, restarted by each later
    /// recorded failure, not permanent abandonment.
    /// Explicit exact-source calls remain available; no quarantine is lifted.
    /// # Errors
    /// An invalid source identifier or a real DB/mutation failure.
    pub async fn fixture_drain_next_due_account_cut(
        &self,
    ) -> Result<Option<FixtureAccountCutDrain>, StoreError> {
        self.drain_next_due_account_cut(900).await
    }

    /// PG17-only shorter real-clock cooldown for the exhaustion regression.
    /// # Errors
    /// The same database/guard errors as fixture_drain_next_due_account_cut.
    pub async fn fixture_drain_next_due_account_cut_short_cooldown(
        &self,
    ) -> Result<Option<FixtureAccountCutDrain>, StoreError> {
        self.drain_next_due_account_cut(5).await
    }

    async fn drain_next_due_account_cut(
        &self,
        exhausted_cooldown_seconds: i32,
    ) -> Result<Option<FixtureAccountCutDrain>, StoreError> {
        let mut tx = self.begin().await?;
        let selected:Option<(Uuid,String,Uuid)>=tx.run(async |conn| {
            Ok(sqlx::query_as("SELECT o.account_id,o.source_kind,o.source_operation_id FROM app.account_ticket_cut_obligations o
                LEFT JOIN LATERAL (SELECT attempt,observed_at FROM app.account_ticket_cut_retry_attempts q
                    WHERE (q.account_id,q.source_kind,q.source_operation_id)=(o.account_id,o.source_kind,o.source_operation_id)
                    ORDER BY q.attempt DESC LIMIT 1) retry ON true
                LEFT JOIN app.account_ticket_cut_retry_rest rest ON (rest.account_id,rest.source_kind,rest.source_operation_id)=(o.account_id,o.source_kind,o.source_operation_id)
                WHERE (retry.observed_at IS NULL OR COALESCE(rest.last_failed_at,retry.observed_at)+(CASE WHEN retry.attempt=3 THEN $1 ELSE retry.attempt*2 END)*interval '1 second'<=date_trunc('second',clock_timestamp()))
                AND NOT EXISTS(SELECT 1 FROM app.account_ticket_cut_expiry_receipts r WHERE (r.account_id,r.source_kind,r.source_operation_id)=(o.account_id,o.source_kind,o.source_operation_id))
                AND NOT EXISTS(SELECT 1 FROM app.account_ticket_cut_alerts a WHERE (a.account_id,a.source_kind,a.source_operation_id)=(o.account_id,o.source_kind,o.source_operation_id) AND a.disposition='quarantine')
                AND (EXISTS(SELECT 1 FROM app.space_fixture_write_tickets t WHERE t.account_id=o.account_id AND t.issued_at<=o.observed_at AND t.state IN ('issued','in_flight') AND t.deadline_at<=date_trunc('second',clock_timestamp()))
                  OR EXISTS(SELECT 1 FROM app.account_access_ticket_entries t WHERE t.account_id=o.account_id AND t.sequence<=o.cutoff_sequence AND t.state_kind IN ('issued','in_flight') AND t.expires_at<=date_trunc('second',clock_timestamp()))
                  OR (NOT EXISTS(SELECT 1 FROM app.account_access_ticket_entries t WHERE t.account_id=o.account_id AND t.sequence<=o.cutoff_sequence AND (t.state_kind IN ('issued','in_flight') OR t.expires_at>date_trunc('second',clock_timestamp()) OR t.issued_at+interval '60 seconds'>date_trunc('second',clock_timestamp())))
                   AND NOT EXISTS(SELECT 1 FROM app.space_fixture_write_tickets t WHERE t.account_id=o.account_id AND t.issued_at<=o.observed_at AND (t.state IN ('issued','in_flight') OR t.deadline_at>date_trunc('second',clock_timestamp()) OR t.issued_at+interval '60 seconds'>date_trunc('second',clock_timestamp())))
                   AND NOT EXISTS(SELECT 1 FROM app.space_fixture_read_bindings b JOIN app.space_fixture_read_permits p USING(ticket_id) WHERE b.account_id=o.account_id AND b.sequence<=o.cutoff_sequence AND p.state IN ('issued','served') AND p.deadline_at>date_trunc('second',clock_timestamp()))
                   AND NOT EXISTS(SELECT 1 FROM app.space_fixture_read_bindings b JOIN app.space_fixture_read_challenges c USING(ticket_id) WHERE b.account_id=o.account_id AND b.sequence<=o.cutoff_sequence AND c.burned_at IS NULL AND c.expires_at>date_trunc('second',clock_timestamp()))
                   AND app.space_fixture_owner_read_wait_until(o.account_id,o.observed_at,date_trunc('second',clock_timestamp())) IS NULL))
                ORDER BY COALESCE(retry.attempt,0),COALESCE(rest.last_failed_at,retry.observed_at,o.observed_at),o.account_id,o.source_kind,o.source_operation_id LIMIT 1").bind(exhausted_cooldown_seconds).fetch_optional(conn).await?)
        }).await?;
        tx.commit().await?;
        let Some((account, kind, op)) = selected else {
            return Ok(None);
        };
        let account = AccountId::from_uuid(account).ok_or(INVALID)?;
        let source = match kind.as_str() {
            "lock" => {
                FixtureAccountCutSource::Lock(AccountLockOperationId::from_uuid(op).ok_or(INVALID)?)
            }
            "closure" => FixtureAccountCutSource::Closure(
                AccountClosureOperationId::from_uuid(op).ok_or(INVALID)?,
            ),
            _ => return Err(INVALID),
        };
        self.fixture_drain_account_cut(account, source)
            .await
            .map(Some)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_closed_transient_causes() {
        for c in ["40P01", "40001", "55P03", "57014"] {
            assert_eq!(
                transient_cause(StoreError::Rejected(crate::SqlState::new(Some(c)))),
                Some(c)
            );
        }
        assert_eq!(
            transient_cause(StoreError::Unavailable),
            Some("unavailable")
        );
        for c in [
            "57P01", "57P02", "57P03", "53300", "08000", "08003", "08006", "08P01",
        ] {
            assert_eq!(
                transient_cause(StoreError::Rejected(crate::SqlState::new(Some(c)))),
                Some("unavailable")
            );
        }
        for c in [
            "55000", "23503", "23505", "42501", "57P04", "53200", "?????",
        ] {
            assert_eq!(
                transient_cause(StoreError::Rejected(crate::SqlState::new(Some(c)))),
                None
            );
        }
        assert_eq!(transient_cause(StoreError::InvalidStoredState), None);
        assert_eq!(transient_cause(StoreError::TransactionFailed), None);
    }
}
