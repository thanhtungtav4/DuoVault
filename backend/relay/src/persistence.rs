//! Validation and pure write planning for a trusted persistence adapter.
//! Never returns an Admission/mutable meter or performs an SQL write.
use std::fmt;

use duovault_domain::{
    ids::VaultTransferId, invite::UnixSeconds, vault_transfer::VaultTransferChannel,
};

use crate::admission::{
    AdmissionOutcome, ExpectedRelayAdmissionLedgerBinding, ExpectedRelaySessionBinding,
    RelayAdmissionError, RelayAdmissionLedger, RelayAdmissionLedgerRecord, RelayAdmissionRecord,
    SessionByteMeter, SessionByteMeterRecord,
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

/// Presented axes are not authority. The expected binding must be loaded
/// independently from the transfer under the same authoritative locks.
pub struct PresentedRelaySession {
    pub transfer_id: VaultTransferId,
    pub channel: VaultTransferChannel,
    pub declared_bytes: u64,
    pub manifest_digest: [u8; 32],
}
impl fmt::Debug for PresentedRelaySession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PresentedRelaySession(..)")
    }
}

/// Pure data for the caller's SQL bundle. Only `New` may result in writes.
/// No session, authority, reserved capacity, or mutable meter capability.
/// The SQL/app adapter must commit admission, initial meter, global/physical
/// reservation and other required effects atomically, after current PoP and
/// phase checks. No HTTP caller receives this plan.
pub enum StoreForwardAdmissionPlan {
    AlreadyAdmitted(RelayAdmissionRead),
    New {
        admission: RelayAdmissionRecord,
        meter: SessionByteMeterRecord,
        budget_bytes: u64,
    },
}
impl fmt::Debug for StoreForwardAdmissionPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StoreForwardAdmissionPlan(..)")
    }
}

/// Invoke the existing domain admission policy with a committed DB snapshot.
/// Include the entire retained policy-window set and active holder, **and the
/// exact requested historic admission even outside that window**. A retained
/// target must have its corresponding durable meter; no historical mint.
///
/// Deliberate persistence difference: domain's in-memory `admit` advances its
/// observed clock even on denial/exact retry. Discard that transient change on
/// non-new outcomes. The SQL head watermark advances only with a committed
/// admission, preventing a denied-request write amplification path. No new
/// domain policy, phase deadline or egress counter is introduced here.
///
/// # Errors
/// Invalid/contradictory snapshot, rollback before committed watermark, or
/// existing domain admission denial (outward code must remain generic).
pub fn plan_store_forward_admission(
    record: RelayAdmissionLedgerRecord,
    expected: &ExpectedRelayAdmissionLedgerBinding,
    existing: Option<SessionByteMeterRecord>,
    session: &ExpectedRelaySessionBinding,
    presented: &PresentedRelaySession,
    now: UnixSeconds,
) -> Result<StoreForwardAdmissionPlan, RelayAdmissionError> {
    if session.channel != VaultTransferChannel::StoreAndForward {
        return Err(RelayAdmissionError::UnsupportedChannel);
    }
    let target = record
        .records
        .iter()
        .any(|entry| entry.transfer_id == session.transfer_id);
    if target != existing.is_some() {
        return Err(RelayAdmissionError::InvalidRecord);
    }
    let holds_slot = record.active_store_forward == Some(session.transfer_id);
    let existing = existing
        .map(|meter| SessionByteMeter::rehydrate(meter, session))
        .transpose()?;
    let mut ledger = RelayAdmissionLedger::rehydrate(record, expected, now)?;
    let outcome = ledger.admit(
        now,
        presented.transfer_id,
        presented.channel,
        presented.declared_bytes,
        presented.manifest_digest,
        session,
    )?;
    match (outcome, existing) {
        (AdmissionOutcome::AlreadyAdmitted, Some(meter)) => Ok(
            StoreForwardAdmissionPlan::AlreadyAdmitted(RelayAdmissionRead {
                admitted: true,
                holds_slot,
                used_bytes: Some(meter.used_bytes()),
                budget_bytes: Some(meter.budget_bytes()),
            }),
        ),
        (AdmissionOutcome::Admitted(admission), None) => {
            let persisted = ledger.to_record();
            if persisted.active_store_forward != Some(session.transfer_id)
                || persisted.last_observed != Some(now)
            {
                return Err(RelayAdmissionError::InvalidRecord);
            }
            let added = persisted
                .records
                .into_iter()
                .last()
                .ok_or(RelayAdmissionError::InvalidRecord)?;
            if added.transfer_id != session.transfer_id || added.admitted_at != now {
                return Err(RelayAdmissionError::InvalidRecord);
            }
            let meter = SessionByteMeter::new(admission);
            Ok(StoreForwardAdmissionPlan::New {
                admission: added,
                meter: meter.to_record(),
                budget_bytes: meter.budget_bytes(),
            })
        }
        _ => Err(RelayAdmissionError::InvalidRecord),
    }
}

/// Compute an ingress meter CAS target from committed state. This is upload
/// only: every actual payload attempt has a reservation, no refund. Caller
/// must lock the old meter, admit active authority/phase and capacity, and
/// commit this record with a durable attempt journal before reading body.
/// Already-committed ID/metadata is handled **before** calling this function.
/// # Errors
/// Invalid binding or existing domain chunk/budget denial.
pub fn plan_store_forward_ingress(
    record: SessionByteMeterRecord,
    expected: &ExpectedRelaySessionBinding,
    len: u64,
) -> Result<SessionByteMeterRecord, RelayAdmissionError> {
    if expected.channel != VaultTransferChannel::StoreAndForward {
        return Err(RelayAdmissionError::UnsupportedChannel);
    }
    let mut meter = SessionByteMeter::rehydrate(record, expected)?;
    meter.account(len)?;
    Ok(meter.to_record())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use duovault_domain::ids::AccountId;

    fn session(id: VaultTransferId) -> ExpectedRelaySessionBinding {
        ExpectedRelaySessionBinding {
            transfer_id: id,
            channel: VaultTransferChannel::StoreAndForward,
            declared_vault_ciphertext_bytes: 1000,
            manifest_digest: [7; 32],
        }
    }
    fn presented(expected: &ExpectedRelaySessionBinding) -> PresentedRelaySession {
        PresentedRelaySession {
            transfer_id: expected.transfer_id,
            channel: expected.channel,
            declared_bytes: expected.declared_vault_ciphertext_bytes,
            manifest_digest: expected.manifest_digest,
        }
    }
    fn snapshot(
        account: AccountId,
        id: VaultTransferId,
        held: bool,
    ) -> (
        RelayAdmissionLedgerRecord,
        ExpectedRelayAdmissionLedgerBinding,
        SessionByteMeterRecord,
    ) {
        let at = UnixSeconds::new(100);
        let expected = session(id);
        (
            RelayAdmissionLedgerRecord {
                account_id: account,
                records: vec![RelayAdmissionRecord {
                    transfer_id: id,
                    channel: expected.channel,
                    declared_vault_ciphertext_bytes: 1000,
                    manifest_digest: [7; 32],
                    admitted_at: at,
                }],
                active_store_forward: held.then_some(id),
                last_observed: Some(at),
            },
            ExpectedRelayAdmissionLedgerBinding {
                account_id: account,
                sessions: vec![session(id)],
            },
            SessionByteMeterRecord {
                transfer_id: id,
                channel: expected.channel,
                declared_vault_ciphertext_bytes: 1000,
                manifest_digest: [7; 32],
                used_bytes: 321,
            },
        )
    }
    #[test]
    fn new_plan_uses_existing_domain_cap_and_committed_clock() {
        let account = AccountId::new();
        let id = VaultTransferId::new();
        let expected = session(id);
        let result = plan_store_forward_admission(
            RelayAdmissionLedgerRecord {
                account_id: account,
                records: vec![],
                active_store_forward: None,
                last_observed: None,
            },
            &ExpectedRelayAdmissionLedgerBinding {
                account_id: account,
                sessions: vec![],
            },
            None,
            &expected,
            &presented(&expected),
            UnixSeconds::new(100),
        )
        .unwrap();
        match result {
            StoreForwardAdmissionPlan::New {
                admission,
                meter,
                budget_bytes,
            } => {
                assert_eq!(admission.transfer_id, id);
                assert_eq!(admission.admitted_at, UnixSeconds::new(100));
                assert_eq!(meter.used_bytes, 0);
                assert_eq!(budget_bytes, 1000 + 50 + 32 * 1024 * 1024);
            }
            StoreForwardAdmissionPlan::AlreadyAdmitted(_) => panic!("expected a new plan"),
        }
    }
    #[test]
    fn exact_historic_retry_has_no_write_plan_or_budget_reset_even_when_slot_released() {
        let account = AccountId::new();
        let id = VaultTransferId::new();
        let expected = session(id);
        for held in [false, true] {
            let (record, binding, meter) = snapshot(account, id, held);
            let plan = plan_store_forward_admission(
                record,
                &binding,
                Some(meter),
                &expected,
                &presented(&expected),
                UnixSeconds::new(100 + 31 * 86400),
            )
            .unwrap();
            match plan {
                StoreForwardAdmissionPlan::AlreadyAdmitted(read) => {
                    assert_eq!(read.holds_slot, held);
                    assert_eq!(read.used_bytes, Some(321));
                }
                StoreForwardAdmissionPlan::New { .. } => panic!("historic replay minted"),
            }
        }
    }
    #[test]
    fn mismatches_missing_meter_occupied_slot_and_rollback_produce_no_plan() {
        let account = AccountId::new();
        let id = VaultTransferId::new();
        let expected = session(id);
        let (record, binding, meter) = snapshot(account, id, true);
        assert_eq!(
            plan_store_forward_admission(
                record,
                &binding,
                Some(meter),
                &expected,
                &presented(&expected),
                UnixSeconds::new(99)
            )
            .unwrap_err(),
            RelayAdmissionError::InvalidRecord
        );
        let (record, binding, _) = snapshot(account, id, true);
        assert_eq!(
            plan_store_forward_admission(
                record,
                &binding,
                None,
                &expected,
                &presented(&expected),
                UnixSeconds::new(101)
            )
            .unwrap_err(),
            RelayAdmissionError::InvalidRecord
        );
        let (record, binding, meter) = snapshot(account, id, true);
        let mut request = presented(&expected);
        request.manifest_digest = [8; 32];
        assert_eq!(
            plan_store_forward_admission(
                record,
                &binding,
                Some(meter),
                &expected,
                &request,
                UnixSeconds::new(101)
            )
            .unwrap_err(),
            RelayAdmissionError::TransferConflict
        );
        let (record, binding, _) = snapshot(account, id, true);
        let other = session(VaultTransferId::new());
        assert_eq!(
            plan_store_forward_admission(
                record,
                &binding,
                None,
                &other,
                &presented(&other),
                UnixSeconds::new(101)
            )
            .unwrap_err(),
            RelayAdmissionError::StoreForwardSlotOccupied
        );
        // DB committed snapshot is deliberately unchanged by the denial; a
        // later request is compared to committed observation, not transient 101.
        let (record, binding, meter) = snapshot(account, id, true);
        assert!(matches!(
            plan_store_forward_admission(
                record,
                &binding,
                Some(meter),
                &expected,
                &presented(&expected),
                UnixSeconds::new(100)
            )
            .unwrap(),
            StoreForwardAdmissionPlan::AlreadyAdmitted(_)
        ));
    }
    #[test]
    fn ingress_rehydrates_and_charges_exactly_cap_or_rejects_plus_one() {
        let account = AccountId::new();
        let id = VaultTransferId::new();
        let expected = session(id);
        let cap = 1000 + 50 + 32 * 1024 * 1024;
        let (_, _, meter) = snapshot(account, id, true);
        let full = plan_store_forward_ingress(meter, &expected, cap - 321).unwrap();
        assert_eq!(full.used_bytes, cap);
        assert_eq!(
            plan_store_forward_ingress(full, &expected, 1).unwrap_err(),
            RelayAdmissionError::ByteBudgetExceeded
        );
        let (_, _, meter) = snapshot(account, id, true);
        assert_eq!(
            plan_store_forward_ingress(meter, &expected, 0).unwrap_err(),
            RelayAdmissionError::InvalidChunk
        );
        let (_, _, meter) = snapshot(account, id, true);
        let other = session(VaultTransferId::new());
        assert_eq!(
            plan_store_forward_ingress(meter, &other, 1).unwrap_err(),
            RelayAdmissionError::InvalidRecord
        );
    }
}
