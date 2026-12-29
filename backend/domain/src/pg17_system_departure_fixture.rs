//! PG17 system departure receipt, tied to the actual membership aggregate.

use crate::{
    invite::UnixSeconds,
    membership::{
        DepartureCause, LeaveChoice, MembershipOperationFingerprint, MembershipRecordedOutcome,
        SpaceMembership, SystemDepartureCause,
    },
    operation_ledger::OperationIntentFingerprint,
    space_operation_ledger::{
        MembershipSpaceOperationKind, MembershipSpaceRecordedOutcome, SpaceOperationFamily,
        SpaceOperationKind, SpaceOperationLedger, SpaceOperationLedgerError,
        SpaceOperationLedgerOutcome, SpaceOperationRecordedOutcome, SpaceOperationTarget,
        VerifiedSpaceOperationRecordAssertion,
    },
};

/// Record the domain system departure in the Space ledger (never an account
/// ledger). Caller owns the compound transaction with its causal lifecycle
/// mutation; the fingerprint binds the sibling operation.
/// # Errors
/// Invalid or unsupported domain result, duplicate operation, capacity.
pub fn record_fixture_system_departure(
    membership: &SpaceMembership,
    ledger: &mut SpaceOperationLedger,
    fingerprint: OperationIntentFingerprint,
    now: UnixSeconds,
) -> Result<(), SpaceOperationLedgerError> {
    let invalid = SpaceOperationLedgerError::InvalidRecord;
    let last = membership.last_operation().ok_or(invalid)?;
    let MembershipOperationFingerprint::SystemDeparture {
        member,
        cause,
        choice: LeaveChoice::KeepItems,
        ..
    } = last.fingerprint
    else {
        return Err(invalid);
    };
    if !matches!(
        cause,
        SystemDepartureCause::SpaceRecoveredAfterDeletion
            | SystemDepartureCause::SpaceDeleted
            | SystemDepartureCause::OwnershipTransferCommitted
    ) || last.outcome != MembershipRecordedOutcome::SystemDepartureRecorded
        || last.recorded_at != now
        || membership.current_member().is_some()
        || membership.to_record().last_departure().is_none_or(|d| {
            d.account != member || d.cause != DepartureCause::System(cause) || d.departed_at != now
        })
    {
        return Err(invalid);
    }
    let assertion = VerifiedSpaceOperationRecordAssertion::from_server_verification(
        membership.space_id(),
        last.id.as_uuid(),
        SpaceOperationFamily::MembershipSystemDeparture,
        SpaceOperationKind::MembershipSystemDeparture(
            MembershipSpaceOperationKind::SystemDeparture { cause },
        ),
        SpaceOperationTarget::MembershipDeparture { member },
        None,
        None,
        fingerprint,
        SpaceOperationRecordedOutcome::MembershipSystemDeparture(
            MembershipSpaceRecordedOutcome::SystemDepartureRecorded,
        ),
        membership.generation(),
    );
    if !matches!(
        ledger.record(assertion, now)?,
        SpaceOperationLedgerOutcome::Applied { .. }
    ) {
        return Err(invalid);
    }
    Ok(())
}
