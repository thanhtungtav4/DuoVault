//! Read-side validation for a trusted persistence adapter.
//! Does not create an Admission, return a meter capability or mutate rows.
use std::fmt;

use duovault_domain::invite::UnixSeconds;

use crate::admission::{
    ExpectedRelayAdmissionLedgerBinding, ExpectedRelaySessionBinding, RelayAdmissionError,
    RelayAdmissionLedger, RelayAdmissionLedgerRecord, SessionByteMeter, SessionByteMeterRecord,
};

/// Only non-authorizing status. A caller must still check live PoP/phase
/// before serving any bytes. No device/account/transfer identifiers in Debug.
pub struct RelayAdmissionRead {
    pub admitted: bool,
    pub holds_slot: bool,
    pub used_bytes: Option<u64>,
    pub budget_bytes: Option<u64>,
}

impl fmt::Debug for RelayAdmissionRead {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RelayAdmissionRead(..)")
    }
}

/// Validate a DB snapshot with an independently loaded expected binding.
/// The caller is the trusted SQL adapter, not an HTTP request. This wrapper
/// deliberately leaves both rehydrate methods crate-private and never exposes
/// an Admission or a mutable SessionByteMeter. Historical admitted rows may be
/// outside the retained policy window, but their durable meter still matters.
///
/// # Errors
/// Invalid or contradictory persisted state, fail closed.
pub fn validate_admission_read(
    record: RelayAdmissionLedgerRecord,
    expected: &ExpectedRelayAdmissionLedgerBinding,
    meter: Option<SessionByteMeterRecord>,
    session: &ExpectedRelaySessionBinding,
    historically_admitted: bool,
    now: UnixSeconds,
) -> Result<RelayAdmissionRead, RelayAdmissionError> {
    let invalid = RelayAdmissionError::InvalidRecord;
    let retained = record
        .records
        .iter()
        .any(|row| row.transfer_id == session.transfer_id);
    let holds_slot = record.active_store_forward == Some(session.transfer_id);
    if historically_admitted != meter.is_some()
        || ((retained || holds_slot) && !historically_admitted)
    {
        return Err(invalid);
    }
    let _ledger = RelayAdmissionLedger::rehydrate(record, expected, now)?;
    let (used_bytes, budget_bytes) = match meter {
        Some(record) => {
            let meter = SessionByteMeter::rehydrate(record, session)?;
            (Some(meter.used_bytes()), Some(meter.budget_bytes()))
        }
        None => (None, None),
    };
    Ok(RelayAdmissionRead {
        admitted: historically_admitted,
        holds_slot,
        used_bytes,
        budget_bytes,
    })
}
