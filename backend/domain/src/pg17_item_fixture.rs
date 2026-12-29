//! Explicit PG17 fixture adapter for the existing item-deletion aggregate.
//! No production verifier is introduced.

use crate::{
    ids::ItemOperationId,
    invite::UnixSeconds,
    item_deletion::{
        ExpectedItemBinding, ItemAuditActor, ItemAuditEvent, ItemDeletion, ItemDeletionError,
        ItemDeletionRecord, ItemDeletionState, ItemLastOperation, ItemProviderOutcome,
    },
    operation_ledger::OperationIntentFingerprint,
    sensitive_action::SensitiveAction,
    space_audit_log::{
        SpaceAuditActor, SpaceAuditKind, SpaceAuditLog, SpaceAuditOutcome, SpaceAuditSource,
        VerifiedSpaceAuditAppendAssertion,
    },
    space_operation_ledger::{
        ItemSpaceOperationKind, ItemSpaceRecordedOutcome, SpaceOperationFamily, SpaceOperationKind,
        SpaceOperationLedger, SpaceOperationLedgerOutcome, SpaceOperationRecordedOutcome,
        SpaceOperationTarget, VerifiedSpaceOperationRecordAssertion,
    },
};

/// Stored fields distinct from the committed upload anchor.
pub struct FixtureItemStored {
    pub binding: ExpectedItemBinding,
    pub state: ItemDeletionState,
    pub failure: Option<ItemProviderOutcome>,
    pub generation: u64,
    pub last_event_at: UnixSeconds,
    pub last_operation: Option<ItemLastOperation>,
}

/// Rehydrate real domain item with a separately verified committed upload
/// anchor. Never substitute fields from the deletion record for the anchor.
/// # Errors
/// Invalid stored state or mismatched immutable upload.
pub fn rehydrate_fixture_item(
    expected: &ExpectedItemBinding,
    stored: FixtureItemStored,
    now: UnixSeconds,
) -> Result<ItemDeletion, ItemDeletionError> {
    let b = stored.binding;
    ItemDeletion::rehydrate(
        ItemDeletionRecord::from_storage(
            b.space_id,
            b.item_id,
            b.added_by,
            b.quota_bytes,
            stored.state,
            stored.failure,
            stored.generation,
            stored.last_event_at,
            stored.last_operation,
        ),
        expected,
        now,
    )
}

/// Append the exact audit effect and immutable operation receipt via the
/// domain ledgers; no client-supplied actor or audit payload.
/// # Errors
/// Audit/operation capacity, inconsistent effect, or duplicate operation.
#[allow(clippy::too_many_arguments)] // Actual aggregate, exact event+operation and journals.
pub fn record_fixture_item_effect(
    item: &ItemDeletion,
    audit: &mut SpaceAuditLog,
    ledger: &mut SpaceOperationLedger,
    event: ItemAuditEvent,
    operation: ItemOperationId,
    kind: ItemSpaceOperationKind,
    fingerprint: OperationIntentFingerprint,
    now: UnixSeconds,
) -> Result<(), ItemDeletionError> {
    use crate::item_deletion::{ItemAuditKind, ItemDeletionCause, ItemOperationKind};
    let invalid = ItemDeletionError::InvalidState;
    if event.space_id != item.space_id()
        || event.item_id != item.item_id()
        || event.added_by != item.added_by()
        || event.occurred_at != now
        || item.last_event_at() != now
    {
        return Err(invalid);
    }
    let actor = match (kind, event.kind, event.actor) {
        (
            ItemSpaceOperationKind::RequestDeletion { cause },
            ItemAuditKind::DeletionRequested,
            ItemAuditActor::Account(a),
        ) => {
            if cause != event.cause
                || item.last_operation().is_none_or(|op| {
                    op.id != operation
                        || op.actor != a
                        || op.kind != ItemOperationKind::RequestDeletion { cause }
                })
            {
                return Err(invalid);
            }
            Some(a)
        }
        (ItemSpaceOperationKind::Restore, ItemAuditKind::Restored, ItemAuditActor::Account(a)) => {
            if item.last_operation().is_none_or(|op| {
                op.id != operation || op.actor != a || op.kind != ItemOperationKind::Restore
            }) {
                return Err(invalid);
            }
            Some(a)
        }
        (
            ItemSpaceOperationKind::ObserveTime,
            ItemAuditKind::ProviderDeletionStarted,
            ItemAuditActor::System,
        )
        | (
            ItemSpaceOperationKind::ConfirmProviderDeletion,
            ItemAuditKind::ProviderDeletionProgress
            | ItemAuditKind::ProviderDeletionFailed
            | ItemAuditKind::DeletionCompleted,
            ItemAuditActor::System,
        ) => None,
        _ => return Err(invalid),
    };
    let sensitive = match kind {
        ItemSpaceOperationKind::RequestDeletion {
            cause: ItemDeletionCause::Ordinary,
        } => Some(SensitiveAction::DeleteItem {
            space: item.space_id(),
            item: item.item_id(),
        }),
        _ => None,
    };
    let assertion = VerifiedSpaceOperationRecordAssertion::from_server_verification(
        item.space_id(),
        operation.as_uuid(),
        SpaceOperationFamily::Item,
        SpaceOperationKind::Item(kind),
        SpaceOperationTarget::Item {
            item_id: item.item_id(),
        },
        actor,
        sensitive,
        fingerprint,
        SpaceOperationRecordedOutcome::Item(ItemSpaceRecordedOutcome::Applied),
        item.generation(),
    );
    if !matches!(
        ledger.record(assertion, now).map_err(|_| invalid)?,
        SpaceOperationLedgerOutcome::Applied { .. }
    ) {
        return Err(invalid);
    }
    let a = VerifiedSpaceAuditAppendAssertion::from_server_verification(
        event.space_id,
        SpaceAuditSource::Item(operation),
        SpaceAuditKind::Item(event.kind),
        actor.map_or(SpaceAuditActor::System, SpaceAuditActor::Account),
        Some(event.item_id),
        event.recovery_deadline,
        now,
        Some(event),
        None,
    );
    if !matches!(
        audit.append(a, now).map_err(|_| invalid)?,
        SpaceAuditOutcome::Applied { .. }
    ) {
        return Err(invalid);
    }
    Ok(())
}
