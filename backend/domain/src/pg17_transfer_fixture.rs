//! Test-only recording of an actual domain ownership-transfer operation.
use crate::{
    ids::{AccountId, LifecycleOperationId},
    invite::UnixSeconds,
    lifecycle::{
        LifecycleEffect, LifecycleEventKind, LifecycleOperationKind, LifecyclePhase,
        OperationParameters, RecordedOutcome, SpaceLifecycle, TransitionOutcome,
    },
    operation_ledger::OperationIntentFingerprint,
    sensitive_action::SensitiveAction,
    space_audit_log::{
        SpaceAuditActor, SpaceAuditKind, SpaceAuditLog, SpaceAuditSource,
        VerifiedSpaceAuditAppendAssertion,
    },
    space_operation_ledger::{
        LifecycleSpaceOperationKind, LifecycleSpaceRecordedOutcome, SpaceOperationFamily,
        SpaceOperationKind, SpaceOperationLedger, SpaceOperationLedgerError,
        SpaceOperationLedgerOutcome, SpaceOperationRecordedOutcome, SpaceOperationTarget,
        VerifiedSpaceOperationRecordAssertion,
    },
};

/// Record only a transfer request/cancellation which has successfully
/// transitioned the actual aggregate. Copy/commit are not represented here.
/// # Errors
/// Invalid result, mismatched recipient, or exhausted/duplicate ledger.
#[allow(clippy::too_many_arguments)]
pub fn record_fixture_transfer_waiting(
    lifecycle: &SpaceLifecycle,
    ledger: &mut SpaceOperationLedger,
    audit: &mut SpaceAuditLog,
    operation: LifecycleOperationId,
    recipient: AccountId,
    fingerprint: OperationIntentFingerprint,
    transition: &TransitionOutcome,
    now: UnixSeconds,
) -> Result<(), SpaceOperationLedgerError> {
    let invalid = SpaceOperationLedgerError::InvalidRecord;
    let last = lifecycle.to_record().last_operation().ok_or(invalid)?;
    let TransitionOutcome::Applied { effects } = transition else {
        return Err(invalid);
    };
    if last.id != operation
        || last.outcome != RecordedOutcome::Applied
        || last.resulting_policy_version != lifecycle.policy_version()
        || lifecycle.last_event_at() != now
        || lifecycle.member() != Some(recipient)
        || last.actor != Some(lifecycle.owner())
    {
        return Err(invalid);
    }
    let space = lifecycle.space_id();
    let (kind, target, action, event) = match (last.kind, last.parameters, lifecycle.phase()) {
        (
            LifecycleOperationKind::RequestTransfer,
            OperationParameters::Transfer { transfer_id },
            LifecyclePhase::TransferWaiting { transfer },
        ) if transfer.id == transfer_id && transfer.to_member == recipient => (
            LifecycleSpaceOperationKind::RequestTransfer,
            SpaceOperationTarget::LifecycleTransfer {
                space_id: space,
                recipient,
            },
            Some(SensitiveAction::TransferOwnership { space, recipient }),
            LifecycleEventKind::TransferRequested,
        ),
        (
            LifecycleOperationKind::CancelTransfer,
            OperationParameters::None,
            LifecyclePhase::Open,
        ) => (
            LifecycleSpaceOperationKind::CancelTransfer,
            SpaceOperationTarget::Space(space),
            None,
            LifecycleEventKind::TransferCancelled,
        ),
        _ => return Err(invalid),
    };
    let base_effects = match effects.as_slice() {
        [
            LifecycleEffect::Audit(e),
            LifecycleEffect::Notify {
                target: crate::lifecycle::NotifyTarget::Member,
                kind: n,
            },
        ] if *e == event && *n == event => true,
        [
            LifecycleEffect::Audit(e),
            LifecycleEffect::Notify {
                target: crate::lifecycle::NotifyTarget::Member,
                kind: n,
            },
            LifecycleEffect::CancelCopyAndCleanupDestination { .. },
        ] if kind == LifecycleSpaceOperationKind::CancelTransfer && *e == event && *n == event => {
            true
        }
        _ => false,
    };
    if !base_effects {
        return Err(invalid);
    }
    let assertion = VerifiedSpaceOperationRecordAssertion::from_server_verification(
        space,
        operation.as_uuid(),
        SpaceOperationFamily::Lifecycle,
        SpaceOperationKind::Lifecycle(kind),
        target,
        last.actor,
        action,
        fingerprint,
        SpaceOperationRecordedOutcome::Lifecycle(LifecycleSpaceRecordedOutcome::Applied),
        lifecycle.generation(),
    );
    if !matches!(
        ledger.record(assertion, now)?,
        SpaceOperationLedgerOutcome::Applied { .. }
    ) {
        return Err(invalid);
    }
    audit
        .append(
            VerifiedSpaceAuditAppendAssertion::from_server_verification(
                space,
                SpaceAuditSource::Lifecycle(operation),
                SpaceAuditKind::Lifecycle(event),
                SpaceAuditActor::Account(lifecycle.owner()),
                None,
                None,
                now,
                None,
                None,
            ),
            now,
        )
        .map_err(|_| invalid)?;
    Ok(())
}

/// Records the recipient's actual native begin-copy transition, not a
/// fabricated receipt. The caller must persist the matching durable
/// destination plan in the same PG transaction before bytes can be sent.
/// # Errors
/// Invalid result or unavailable journal/audit.
pub fn record_fixture_transfer_copy_begin(
    lifecycle: &SpaceLifecycle,
    ledger: &mut SpaceOperationLedger,
    audit: &mut SpaceAuditLog,
    operation: LifecycleOperationId,
    fingerprint: OperationIntentFingerprint,
    transition: &TransitionOutcome,
    now: UnixSeconds,
) -> Result<(), SpaceOperationLedgerError> {
    let invalid = SpaceOperationLedgerError::InvalidRecord;
    let last = lifecycle.to_record().last_operation().ok_or(invalid)?;
    let LifecyclePhase::TransferCopying {
        transfer,
        origin: crate::lifecycle::TransferOrigin::Voluntary,
        ..
    } = lifecycle.phase()
    else {
        return Err(invalid);
    };
    let TransitionOutcome::Applied { effects } = transition else {
        return Err(invalid);
    };
    if last.id != operation
        || last.kind != LifecycleOperationKind::BeginTransferCopy
        || last.actor != Some(transfer.to_member)
        || last.outcome != RecordedOutcome::Applied
        || last.resulting_policy_version != lifecycle.policy_version()
        || lifecycle.last_event_at() != now
        || !matches!(
            last.parameters,
            OperationParameters::BeginCopy {
                readiness: crate::lifecycle::RecipientCloudReadiness::Ready { .. }
            }
        )
        || !effects.iter().any(|e| {
            matches!(
                e,
                LifecycleEffect::Audit(LifecycleEventKind::TransferCopyStarted)
            )
        })
        || effects.iter().any(|e| {
            !matches!(
                e,
                LifecycleEffect::Audit(LifecycleEventKind::TransferCopyStarted)
                    | LifecycleEffect::Notify {
                        target: crate::lifecycle::NotifyTarget::Owner
                            | crate::lifecycle::NotifyTarget::Member,
                        kind: LifecycleEventKind::TransferCopyStarted
                    }
            )
        })
    {
        return Err(invalid);
    }
    let space = lifecycle.space_id();
    let assertion = VerifiedSpaceOperationRecordAssertion::from_server_verification(
        space,
        operation.as_uuid(),
        SpaceOperationFamily::Lifecycle,
        SpaceOperationKind::Lifecycle(LifecycleSpaceOperationKind::BeginTransferCopy),
        SpaceOperationTarget::LifecycleTransfer {
            space_id: space,
            recipient: transfer.to_member,
        },
        last.actor,
        Some(SensitiveAction::TransferOwnership {
            space,
            recipient: transfer.to_member,
        }),
        fingerprint,
        SpaceOperationRecordedOutcome::Lifecycle(LifecycleSpaceRecordedOutcome::Applied),
        lifecycle.generation(),
    );
    if !matches!(
        ledger.record(assertion, now)?,
        SpaceOperationLedgerOutcome::Applied { .. }
    ) {
        return Err(invalid);
    }
    audit
        .append(
            VerifiedSpaceAuditAppendAssertion::from_server_verification(
                space,
                SpaceAuditSource::Lifecycle(operation),
                SpaceAuditKind::Lifecycle(LifecycleEventKind::TransferCopyStarted),
                SpaceAuditActor::Account(transfer.to_member),
                None,
                None,
                now,
                None,
                None,
            ),
            now,
        )
        .map_err(|_| invalid)?;
    Ok(())
}
