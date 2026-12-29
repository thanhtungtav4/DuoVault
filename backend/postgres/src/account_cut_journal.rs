//! Fixture-only classified account cut journal failures. A durable alert
//! is operational work, never an expiry receipt or authority to unlock.
use crate::account_cut_reconciliation_fixture::FixtureAccountCutSource;
use crate::{PgStore, StoreError, error::AccountCutJournalRefusal};
use duovault_domain::{access_ticket::AccountCutFence, ids::AccountId, invite::UnixSeconds};
use sqlx::PgConnection;
use uuid::Uuid;

const INVALID: StoreError = StoreError::InvalidStoredState;
const CHECK_MARK: &str = "SET CONSTRAINTS app.trg_account_access_tickets_valid,app.trg_account_access_ticket_entries_valid,app.trg_account_access_ticket_revocation_marks_valid,app.trg_account_access_ticket_mark_served_valid,app.trg_account_access_ticket_mark_charges_valid,app.trg_account_access_ticket_refs_valid IMMEDIATE";
const DEFER_MARK: &str = "SET CONSTRAINTS app.trg_account_access_tickets_valid,app.trg_account_access_ticket_entries_valid,app.trg_account_access_ticket_revocation_marks_valid,app.trg_account_access_ticket_mark_served_valid,app.trg_account_access_ticket_mark_charges_valid,app.trg_account_access_ticket_refs_valid DEFERRED";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FixtureCutAlertOutcome {
    Recorded,
    AlreadyRecorded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AccountCutJournalDisposition {
    Marked,
    Deferred,
    Quarantined,
}

fn diagnostic_refusal(error: StoreError) -> Option<(&'static str, &'static str)> {
    match error {
        StoreError::AccountCutJournal(AccountCutJournalRefusal::HistoryTooLarge) => {
            Some(("history_too_large", "drain"))
        }
        StoreError::AccountCutJournal(AccountCutJournalRefusal::UnsupportedHistory) => {
            Some(("unsupported_history", "drain"))
        }
        StoreError::AccountCutJournal(AccountCutJournalRefusal::InvalidDomainRecord) => {
            Some(("invalid_domain_record", "quarantine"))
        }
        // No SQLSTATE (including 55000) or generic invalid-state error
        // is a classified ticket failure. Roll back the native operation.
        _ => None,
    }
}

async fn record_alert(
    conn: &mut PgConnection,
    account: AccountId,
    source_kind: &str,
    source_op: Uuid,
    reason: &str,
    disposition: &str,
) -> Result<FixtureCutAlertOutcome, StoreError> {
    let old: Option<(String,String)> = sqlx::query_as("SELECT reason,disposition FROM app.account_ticket_cut_alerts WHERE (account_id,source_kind,source_operation_id,disposition)=($1,$2,$3,$4)")
        .bind(account.as_uuid()).bind(source_kind).bind(source_op).bind(disposition).fetch_optional(&mut *conn).await?;
    if let Some((old_reason, old_disposition)) = old {
        return if old_reason == reason && old_disposition == disposition {
            Ok(FixtureCutAlertOutcome::AlreadyRecorded)
        } else {
            Err(INVALID)
        };
    }
    sqlx::query("INSERT INTO app.account_ticket_cut_alerts(account_id,source_kind,source_operation_id,reason,disposition,observed_at) VALUES($1,$2,$3,$4,$5,clock_timestamp())")
        .bind(account.as_uuid()).bind(source_kind).bind(source_op).bind(reason).bind(disposition).execute(conn).await?;
    Ok(FixtureCutAlertOutcome::Recorded)
}

/// Caller owns registry/lock/closure locks, and has recorded the exact
/// source obligation in this outer transaction. Only ticket mutation is
/// isolated. The rest of the mandatory lock bundle must still commit or
/// rollback together.
pub(crate) async fn mark_account_cut_or_alert(
    conn: &mut PgConnection,
    account: AccountId,
    fence: AccountCutFence,
    now: UnixSeconds,
) -> Result<AccountCutJournalDisposition, StoreError> {
    sqlx::query("SAVEPOINT account_cut_mark")
        .execute(&mut *conn)
        .await?;
    let attempt = async {
        crate::space_fixture_read_ledger::mark_account_cut(conn, account, fence, now).await?;
        sqlx::query(CHECK_MARK).execute(&mut *conn).await?;
        sqlx::query(DEFER_MARK).execute(&mut *conn).await?;
        Ok::<(), StoreError>(())
    }
    .await;
    if attempt.is_err() {
        sqlx::query("ROLLBACK TO SAVEPOINT account_cut_mark")
            .execute(&mut *conn)
            .await?;
    }
    sqlx::query("RELEASE SAVEPOINT account_cut_mark")
        .execute(&mut *conn)
        .await?;
    let Err(error) = attempt else {
        return Ok(AccountCutJournalDisposition::Marked);
    };
    let Some((reason, disposition)) = diagnostic_refusal(error) else {
        return Err(error);
    };
    let (kind, operation) = match fence {
        AccountCutFence::Lock { source, .. } => ("lock", source.as_uuid()),
        AccountCutFence::Closure { source, .. } => ("closure", source.as_uuid()),
    };
    record_alert(conn, account, kind, operation, reason, disposition).await?;
    Ok(if disposition == "drain" {
        AccountCutJournalDisposition::Deferred
    } else {
        AccountCutJournalDisposition::Quarantined
    })
}

impl PgStore {
    /// Quarantine a committed obligation after an unclassified worker
    /// failure. This is a separate transaction, not an error-to-success
    /// conversion for a native lock. Never records a receipt.
    ///
    /// # Errors
    /// A missing source, an inconsistent prior alert, or database refusal.
    pub async fn fixture_quarantine_account_cut(
        &self,
        account: AccountId,
        source: FixtureAccountCutSource,
    ) -> Result<FixtureCutAlertOutcome, StoreError> {
        let mut tx = self.begin().await?;
        let outcome = tx.run(async |conn| {
            let (kind, operation) = source.key();
            for query in [
                "SELECT account_id FROM app.account_device_registries WHERE account_id=$1 FOR UPDATE",
                "SELECT account_id FROM app.account_locks WHERE account_id=$1 FOR SHARE",
                "SELECT account_id FROM app.account_closures WHERE account_id=$1 FOR SHARE",
            ] {
                let required: Option<Uuid> = sqlx::query_scalar(query).bind(account.as_uuid()).fetch_optional(&mut *conn).await?;
                required.ok_or(INVALID)?;
            }
            let pending: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM app.account_ticket_cut_obligations o WHERE (o.account_id,o.source_kind,o.source_operation_id)=($1,$2,$3) AND NOT EXISTS(SELECT 1 FROM app.account_ticket_cut_expiry_receipts r WHERE (r.account_id,r.source_kind,r.source_operation_id)=(o.account_id,o.source_kind,o.source_operation_id)))")
                .bind(account.as_uuid()).bind(kind).bind(operation).fetch_one(&mut *conn).await?;
            if !pending { return Err(INVALID) }
            record_alert(conn,account,kind,operation,"manual_review","quarantine").await
        }).await?;
        tx.commit().await?;
        Ok(outcome)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn generic_failures_never_classify_as_debt_or_success() {
        let rejected = |code| StoreError::Rejected(crate::SqlState::new(Some(code)));
        for error in [
            rejected("55000"),
            rejected("42501"),
            rejected("23503"),
            rejected("23505"),
            StoreError::Unavailable,
            StoreError::InvalidStoredState,
            StoreError::TransactionFailed,
        ] {
            assert_eq!(diagnostic_refusal(error), None);
        }
        assert_eq!(
            diagnostic_refusal(StoreError::AccountCutJournal(
                AccountCutJournalRefusal::HistoryTooLarge
            )),
            Some(("history_too_large", "drain"))
        );
        assert_eq!(
            diagnostic_refusal(StoreError::AccountCutJournal(
                AccountCutJournalRefusal::UnsupportedHistory
            )),
            Some(("unsupported_history", "drain"))
        );
        assert_eq!(
            diagnostic_refusal(StoreError::AccountCutJournal(
                AccountCutJournalRefusal::InvalidDomainRecord
            )),
            Some(("invalid_domain_record", "quarantine"))
        );
    }
}
