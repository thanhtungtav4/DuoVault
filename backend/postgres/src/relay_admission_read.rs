//! Trusted read adapter of 0023/0024, no minting or write access exposed.
//! Retain only the policy window and active holder, while separately reading
//! the historical admission of the requested transfer (no re-admission).
//! The record and expected rows join the same authoritative transfer data:
//! this checks relational consistency, not independent evidence of the
//! transfer binding. Current device proof/phase are separate obligations.
use duovault_domain::{
    cto_policy::RELAY_STORE_FORWARD_WINDOW_SECS,
    ids::{AccountId, VaultTransferId},
    invite::UnixSeconds,
    vault_transfer::VaultTransferChannel,
};
use duovault_relay::{
    admission::{
        ExpectedRelayAdmissionLedgerBinding, ExpectedRelaySessionBinding,
        RelayAdmissionLedgerRecord, RelayAdmissionRecord, SessionByteMeterRecord,
    },
    persistence::{
        PresentedRelaySession, RelayAdmissionRead, StoreForwardAdmissionPlan,
        plan_store_forward_admission, validate_admission_read,
    },
};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::{StoreError, StoreTransaction};

const INVALID: StoreError = StoreError::InvalidStoredState;

type BindingRow = (Uuid, String, i64, Vec<u8>);
type AdmissionRow = (Uuid, String, i64, Vec<u8>, i64);

fn binding(row: BindingRow) -> Result<ExpectedRelaySessionBinding, StoreError> {
    let channel = match row.1.as_str() {
        "store_and_forward" => VaultTransferChannel::StoreAndForward,
        "realtime_relay" => VaultTransferChannel::RealtimeRelay,
        _ => return Err(INVALID),
    };
    Ok(ExpectedRelaySessionBinding {
        transfer_id: VaultTransferId::from_uuid(row.0).ok_or(INVALID)?,
        channel,
        declared_vault_ciphertext_bytes: u64::try_from(row.2).map_err(|_| INVALID)?,
        manifest_digest: row.3.try_into().map_err(|_| INVALID)?,
    })
}

fn record(row: AdmissionRow) -> Result<RelayAdmissionRecord, StoreError> {
    let admitted_at = UnixSeconds::new(row.4);
    let expected = binding((row.0, row.1, row.2, row.3))?;
    Ok(RelayAdmissionRecord {
        transfer_id: expected.transfer_id,
        channel: expected.channel,
        declared_vault_ciphertext_bytes: expected.declared_vault_ciphertext_bytes,
        manifest_digest: expected.manifest_digest,
        admitted_at,
    })
}

impl StoreTransaction {
    /// Read and validate a store-forward admission under the transfer then
    /// ledger locks. No writes, no mint, no session authorization. Historical
    /// admission remains visible even after its policy window has expired.
    ///
    /// # Errors
    /// Missing/mismatched transfer, invalid stored records, unavailable DB.
    pub async fn read_relay_store_forward(
        &mut self,
        account: AccountId,
        transfer: VaultTransferId,
    ) -> Result<RelayAdmissionRead, StoreError> {
        self.run(async |conn| {
            let state = load(conn, account, transfer, false).await?;
            validate_admission_read(
                state.record,
                &state.expected,
                state.meter,
                &state.session,
                state.admitted,
                state.now,
            )
            .map_err(|_| INVALID)
        })
        .await
    }

    /// Preview the existing domain admission under actual DB locks and clock.
    /// A preview is non-authorizing and never writes, including New; a future
    /// real mutation must re-evaluate under exclusive locks with PoP, phase and
    /// capacity proof, then commit the whole bundle atomically. No route.
    /// # Errors
    /// Denial, invalid/missing state, or retryable DB race/unavailability.
    pub async fn preview_relay_store_forward(
        &mut self,
        account: AccountId,
        transfer: VaultTransferId,
        presented: &PresentedRelaySession,
    ) -> Result<StoreForwardAdmissionPlan, StoreError> {
        self.run(async |conn| {
            let state = load(conn, account, transfer, false).await?;
            plan_store_forward_admission(
                state.record,
                &state.expected,
                state.meter,
                &state.session,
                presented,
                state.now,
            )
            .map_err(|_| INVALID)
        })
        .await
    }
}

struct Snapshot {
    record: RelayAdmissionLedgerRecord,
    expected: ExpectedRelayAdmissionLedgerBinding,
    meter: Option<SessionByteMeterRecord>,
    session: ExpectedRelaySessionBinding,
    admitted: bool,
    now: UnixSeconds,
    #[cfg(all(unix, pg17_tests))]
    head_generation: Option<i64>,
}

async fn load(
    conn: &mut PgConnection,
    account: AccountId,
    transfer: VaultTransferId,
    exclusive_head: bool,
) -> Result<Snapshot, StoreError> {
    let read_committed: bool = sqlx::query_scalar(
        "SELECT pg_catalog.current_setting('transaction_isolation') = 'read committed'",
    )
    .fetch_one(&mut *conn)
    .await?;
    if !read_committed {
        return Err(INVALID);
    }
    let target: BindingRow = sqlx::query_as(
        "SELECT transfer_id,channel,declared_vault_ciphertext_bytes::bigint,manifest_digest
         FROM app.account_vault_transfers WHERE account_id=$1 AND transfer_id=$2 FOR SHARE",
    )
    .bind(account.as_uuid())
    .bind(transfer.as_uuid())
    .fetch_optional(&mut *conn)
    .await?
    .ok_or(INVALID)?;
    let session = binding(target)?;
    if session.channel != VaultTransferChannel::StoreAndForward {
        return Err(INVALID);
    }
    // Same order as 0024: transfer row first, then admission head.
    let head_sql = if exclusive_head {
        "SELECT extract(epoch FROM last_observed_at)::bigint,active_store_forward_transfer_id,generation FROM app.account_relay_admission_ledgers WHERE account_id=$1 FOR UPDATE"
    } else {
        "SELECT extract(epoch FROM last_observed_at)::bigint,active_store_forward_transfer_id,generation FROM app.account_relay_admission_ledgers WHERE account_id=$1 FOR SHARE"
    };
    let head: Option<(Option<i64>, Option<Uuid>, i64)> = sqlx::query_as(head_sql)
        .bind(account.as_uuid())
        .fetch_optional(&mut *conn)
        .await?;
    let now = UnixSeconds::new(
        sqlx::query_scalar(
            "SELECT extract(epoch FROM date_trunc('second',clock_timestamp()))::bigint",
        )
        .fetch_one(&mut *conn)
        .await?,
    );
    let (last_observed, holder, _) = head.unwrap_or((None, None, 0));
    let cutoff = now
        .get()
        .checked_sub(RELAY_STORE_FORWARD_WINDOW_SECS)
        .ok_or(INVALID)?;
    let current_holder = holder
        .map(|id| VaultTransferId::from_uuid(id).ok_or(INVALID))
        .transpose()?;
    // DB history is append-only; do not load unbounded lifetime rows. Keep
    // the longest policy window, an older active holder, and any exact
    // historical admission of the requested ID. The separate exact-pair
    // existence check is a relational consistency check, not PoP proof.
    let rows: Vec<AdmissionRow> = sqlx::query_as(
        "SELECT a.transfer_id,t.channel,t.declared_vault_ciphertext_bytes::bigint,t.manifest_digest,extract(epoch FROM a.admitted_at)::bigint
         FROM app.account_relay_admissions a JOIN app.account_vault_transfers t
         ON (t.account_id,t.transfer_id)=(a.account_id,a.transfer_id)
         WHERE a.account_id=$1 AND (a.admitted_at>to_timestamp($2::bigint) OR a.transfer_id=$3 OR a.transfer_id=$4)
         ORDER BY a.admitted_at,(a.transfer_id=$3) NULLS FIRST,a.transfer_id",
    )
    .bind(account.as_uuid())
    .bind(cutoff)
    .bind(holder)
    .bind(transfer.as_uuid())
    .fetch_all(&mut *conn)
    .await?;
    let expected_rows: Vec<BindingRow> = sqlx::query_as(
        "SELECT t.transfer_id,t.channel,t.declared_vault_ciphertext_bytes::bigint,t.manifest_digest
         FROM app.account_vault_transfers t WHERE t.account_id=$1 AND EXISTS
         (SELECT 1 FROM app.account_relay_admissions a WHERE (a.account_id,a.transfer_id)=(t.account_id,t.transfer_id)
          AND (a.admitted_at>to_timestamp($2::bigint) OR a.transfer_id=$3 OR a.transfer_id=$4))",
    )
    .bind(account.as_uuid())
    .bind(cutoff)
    .bind(holder)
    .bind(transfer.as_uuid())
    .fetch_all(&mut *conn)
    .await?;
    let (admitted, any_admission): (bool,bool) = sqlx::query_as(
        "SELECT EXISTS(SELECT 1 FROM app.account_relay_admissions WHERE account_id=$1 AND transfer_id=$2),
                EXISTS(SELECT 1 FROM app.account_relay_admissions WHERE account_id=$1)",
    )
    .bind(account.as_uuid())
    .bind(transfer.as_uuid())
    .fetch_one(&mut *conn)
    .await?;
    if head.is_none() && any_admission {
        // Missing head cannot be row-locked: another transfer may have
        // committed genesis between READ COMMITTED statements. Retry the
        // whole transaction rather than labeling a valid state corruption.
        return Err(StoreError::Unavailable);
    }
    let used: Option<i64> = sqlx::query_scalar(
        "SELECT used_bytes::bigint FROM app.account_relay_admission_meters WHERE account_id=$1 AND transfer_id=$2",
    )
    .bind(account.as_uuid())
    .bind(transfer.as_uuid())
    .fetch_optional(conn)
    .await?;
    let meter = used
        .map(|value| {
            Ok::<_, StoreError>(SessionByteMeterRecord {
                transfer_id: session.transfer_id,
                channel: session.channel,
                declared_vault_ciphertext_bytes: session.declared_vault_ciphertext_bytes,
                manifest_digest: session.manifest_digest,
                used_bytes: u64::try_from(value).map_err(|_| INVALID)?,
            })
        })
        .transpose()?;
    Ok(Snapshot {
        record: RelayAdmissionLedgerRecord {
            account_id: account,
            records: rows.into_iter().map(record).collect::<Result<_, _>>()?,
            active_store_forward: current_holder,
            last_observed: last_observed.map(UnixSeconds::new),
        },
        expected: ExpectedRelayAdmissionLedgerBinding {
            account_id: account,
            sessions: expected_rows
                .into_iter()
                .map(binding)
                .collect::<Result<_, _>>()?,
        },
        meter,
        session,
        admitted,
        now,
        #[cfg(all(unix, pg17_tests))]
        head_generation: head.map(|h| h.2),
    })
}

#[cfg(all(unix, pg17_tests))]
mod fixture_admission;
#[cfg(all(unix, pg17_tests))]
pub use fixture_admission::{FixtureAdmissionOutcome, FixtureObjectDeclaration};
