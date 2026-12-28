//! Actual account-ticket domain observation and terminal purge. The 0052
//! nested parent DELETE removes only the fixture sidecars of each exact
//! eligible ticket. Permanent operation/mark/charge rows are never removed.
use crate::{
    StoreError,
    space_fixture_read_ledger::{Mutation, head},
};
use duovault_domain::{
    access_ticket::{AccessTicketOutcome, AccountAccessTickets, TicketAbortCause, TicketState},
    invite::UnixSeconds,
};
use sqlx::PgConnection;
const INVALID: StoreError = StoreError::InvalidStoredState;
fn i(v: u64) -> Result<i64, StoreError> {
    i64::try_from(v).map_err(|_| INVALID)
}

/// The caller holds the account registry and ticket head locks. Persist the
/// prior mutation's exact child trace before advancing the next head (0018).
pub(crate) async fn observe_and_purge_fixture_read_tickets(
    conn: &mut PgConnection,
    ledger: &mut AccountAccessTickets,
    now: UnixSeconds,
) -> Result<(), StoreError> {
    let prior = ledger.to_record();
    let account = prior.account_id.as_uuid();
    let observed = ledger.observe_time(now).map_err(|_| INVALID)?;
    if matches!(observed, AccessTicketOutcome::Applied { .. }) {
        let current = ledger.to_record();
        if current.entries.len() != prior.entries.len() {
            return Err(INVALID);
        }
        head(
            conn,
            ledger,
            Mutation {
                kind: "observe_time",
                op: None,
                ticket: None,
                sequence: None,
            },
            prior.generation,
        )
        .await?;
        let mut changed = 0usize;
        for (old, new) in prior.entries.iter().zip(&current.entries) {
            if old.sequence != new.sequence || old.binding.ticket_id != new.binding.ticket_id {
                return Err(INVALID);
            }
            if old.state == new.state {
                continue;
            }
            let (state, cause, old_state) = match (old.state, new.state) {
                (TicketState::Issued, TicketState::Expired { observed_at })
                    if observed_at == now =>
                {
                    ("expired", None, "issued")
                }
                (
                    TicketState::InFlight { .. },
                    TicketState::Aborted {
                        cause: TicketAbortCause::Deadline,
                        finished_at,
                    },
                ) if finished_at == now && new.finish.is_none() => {
                    ("aborted", Some("deadline"), "in_flight")
                }
                _ => return Err(INVALID),
            };
            let n=sqlx::query("UPDATE app.account_access_ticket_entries SET state_kind=$4,abort_cause=$5,state_at=to_timestamp($6) WHERE account_id=$1 AND sequence=$2 AND ticket_id=$3 AND state_kind=$7")
                .bind(account).bind(i(old.sequence)?).bind(old.binding.ticket_id.as_uuid()).bind(state).bind(cause).bind(now.get()).bind(old_state).execute(&mut *conn).await?.rows_affected();
            if n != 1 {
                return Err(INVALID);
            }
            changed += 1;
        }
        if changed == 0 {
            return Err(INVALID);
        }
    } else if !matches!(observed, AccessTicketOutcome::NoChange) {
        return Err(INVALID);
    }

    let prior = ledger.to_record();
    let purged = ledger.purge_terminal(now).map_err(|_| INVALID)?;
    if matches!(purged, AccessTicketOutcome::NoChange) {
        return Ok(());
    }
    if !matches!(purged, AccessTicketOutcome::Applied { .. }) {
        return Err(INVALID);
    }
    let current = ledger.to_record();
    // Both records have ascending unique sequence. Diff exactly, not a second
    // independent SQL purge policy. Every remaining entry must be unchanged ID.
    let mut retained = current.entries.iter().peekable();
    let mut removed = Vec::new();
    for old in &prior.entries {
        if retained.peek().is_some_and(|e| e.sequence == old.sequence) {
            if retained.next().ok_or(INVALID)?.binding.ticket_id != old.binding.ticket_id {
                return Err(INVALID);
            }
        } else {
            removed.push((old.sequence, old.binding.ticket_id));
        }
    }
    if retained.next().is_some()
        || removed.is_empty()
        || prior.entries.len() != current.entries.len() + removed.len()
    {
        return Err(INVALID);
    }
    head(
        conn,
        ledger,
        Mutation {
            kind: "purge_terminal",
            op: None,
            ticket: None,
            sequence: None,
        },
        prior.generation,
    )
    .await?;
    for (sequence, ticket) in removed {
        let n=sqlx::query("DELETE FROM app.account_access_ticket_entries WHERE account_id=$1 AND sequence=$2 AND ticket_id=$3")
            .bind(account).bind(i(sequence)?).bind(ticket.as_uuid()).execute(&mut *conn).await?.rows_affected();
        if n != 1 {
            return Err(INVALID);
        }
    }
    Ok(())
}
