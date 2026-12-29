//! Fixture-only composite gateways: actual lifecycle and storage domain
//! outcomes are required before recording journal/audit facts.
use crate::{
    cloud_connection::AccountCloudConnection,
    ids::{AccountId, LifecycleOperationId, SpaceCloudMigrationOperationId, TransferId},
    invite::UnixSeconds,
    lease::AccountState,
    lifecycle::{
        LifecycleEffect, LifecycleEventKind, LifecycleOperationKind, OperationParameters,
        RecordedOutcome, SpaceLifecycle, TransitionOutcome,
    },
    operation_ledger::OperationIntentFingerprint,
    sensitive_action::{AccountRestriction, SensitiveAction},
    space_audit_log::{
        SpaceAuditActor, SpaceAuditKind, SpaceAuditLog, SpaceAuditSource,
        VerifiedSpaceAuditAppendAssertion,
    },
    space_cloud_migration::{
        ExpectedSpaceCloudStorageBinding, SpaceCloudDestination, SpaceCloudMigrationError,
        SpaceCloudMigrationFingerprintKind, SpaceCloudMigrationLastOperation,
        SpaceCloudMigrationOperationFingerprint, SpaceCloudMigrationOutcome,
        SpaceCloudMigrationPhase, SpaceCloudMigrationPolicy, SpaceCloudMigrationSnapshot,
        SpaceCloudStorage, SpaceCloudStorageRecord, VerifiedOwnershipTransferCommitAssertion,
    },
    space_operation_ledger::{
        LifecycleSpaceOperationKind, LifecycleSpaceRecordedOutcome,
        SpaceCloudMigrationOperationKind, SpaceCloudMigrationRecordedOutcome, SpaceOperationFamily,
        SpaceOperationKind, SpaceOperationLedger, SpaceOperationLedgerError,
        SpaceOperationLedgerOutcome, SpaceOperationRecordedOutcome, SpaceOperationTarget,
        VerifiedSpaceOperationRecordAssertion,
    },
};
/// First-transfer fixture only: read exact immutable genesis storage facts,
/// with independently verified old connected account and actual committed
/// lifecycle snapshot. No fabricated Active status or ignored overlimit.
#[allow(clippy::too_many_arguments)]
pub fn observe_fixture_storage_transfer(
    lifecycle: &SpaceLifecycle,
    old_owner: AccountId,
    old_connection: &AccountCloudConnection,
    new_connection: &AccountCloudConnection,
    genesis_operation: SpaceCloudMigrationOperationId,
    created: UnixSeconds,
    old_last: SpaceCloudMigrationLastOperation,
    operation: SpaceCloudMigrationOperationId,
    account_state: AccountState,
    restriction: AccountRestriction,
    now: UnixSeconds,
) -> Result<SpaceCloudStorage, SpaceCloudMigrationError> {
    let new_owner = lifecycle.owner();
    let old_destination = SpaceCloudDestination::of_connection(old_connection);
    let new_destination = SpaceCloudDestination::of_connection(new_connection);
    if old_owner != old_connection.owner()
        || new_owner != new_connection.owner()
        || old_owner == new_owner
        || old_last.id != genesis_operation
        || lifecycle.member().is_some()
        || lifecycle.pending_source_deletion().is_none()
    {
        return Err(SpaceCloudMigrationError::InvalidRecord);
    }
    let expected = ExpectedSpaceCloudStorageBinding {
        space_id: lifecycle.space_id(),
        owner: old_owner,
        destination: old_destination,
        generation: 1,
    };
    let policy = SpaceCloudMigrationPolicy {
        max_assertion_window_secs: crate::cto_policy::AUTH_ASSERTION_WINDOW_SECS,
    };
    let record = SpaceCloudStorageRecord::from_storage(
        lifecycle.space_id(),
        old_owner,
        old_destination,
        SpaceCloudMigrationPhase::Idle,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        created,
        1,
        created,
        Some(old_last),
    );
    let mut storage = SpaceCloudStorage::rehydrate(record, &expected, policy)?;
    let snapshot = SpaceCloudMigrationSnapshot::from_verified_transfer_lifecycle(
        lifecycle,
        account_state,
        restriction,
    )?;
    let proof = VerifiedOwnershipTransferCommitAssertion::from_server_verification(
        lifecycle.space_id(),
        old_owner,
        new_owner,
        new_destination,
        lifecycle.epoch(),
        lifecycle.policy_version(),
        operation,
        now,
        UnixSeconds::new(
            now.get()
                .checked_add(1)
                .ok_or(SpaceCloudMigrationError::InvalidRecord)?,
        ),
    );
    if !matches!(
        storage.observe_ownership_transfer_commit(
            operation,
            &snapshot,
            proof,
            new_connection,
            policy,
            now
        )?,
        SpaceCloudMigrationOutcome::Applied { .. }
    ) {
        return Err(SpaceCloudMigrationError::InvalidRecord);
    }
    Ok(storage)
}
/// Build exact persisted genesis fingerprint from separately read storage row
/// fields, never infer provider facts from current destination.
#[allow(clippy::too_many_arguments)]
pub fn fixture_storage_genesis_operation(
    operation: SpaceCloudMigrationOperationId,
    owner: AccountId,
    destination: SpaceCloudDestination,
    provider: crate::cloud_connection::CloudProvider,
    provider_account_ref: crate::ids::ProviderAccountRefId,
    oauth_scope_binding: crate::ids::OAuthScopeBindingId,
    serving: crate::cloud_connection::CloudServingState,
    created: UnixSeconds,
) -> SpaceCloudMigrationLastOperation {
    SpaceCloudMigrationLastOperation {
        id: operation,
        fingerprint: SpaceCloudMigrationOperationFingerprint {
            kind: SpaceCloudMigrationFingerprintKind::Genesis {
                owner,
                destination,
                provider,
                provider_account_ref,
                oauth_scope_binding,
                serving,
            },
            base_generation: 0,
            resulting_generation: 1,
            resulting_phase: SpaceCloudMigrationPhase::Idle,
            resulting_destination: destination,
            resulting_copied_objects: 0,
            resulting_copied_bytes: 0,
        },
        recorded_at: created,
    }
}
/// Record actual transfer commit + storage observation and actual audit effects.
/// # Errors
/// Invalid result or ledger/audit refusal; transaction must roll back.
#[allow(clippy::too_many_arguments)]
pub fn record_fixture_transfer_commit(
    lifecycle: &SpaceLifecycle,
    storage: &SpaceCloudStorage,
    ledger: &mut SpaceOperationLedger,
    audit: &mut SpaceAuditLog,
    old_owner: AccountId,
    transfer: TransferId,
    operation: LifecycleOperationId,
    storage_op: SpaceCloudMigrationOperationId,
    fp: OperationIntentFingerprint,
    storage_fp: OperationIntentFingerprint,
    transition: &TransitionOutcome,
    now: UnixSeconds,
) -> Result<(), SpaceOperationLedgerError> {
    let invalid = SpaceOperationLedgerError::InvalidRecord;
    let TransitionOutcome::Applied { effects } = transition else {
        return Err(invalid);
    };
    let last = lifecycle.to_record().last_operation().ok_or(invalid)?;
    let recipient = lifecycle.owner();
    if recipient == old_owner
        || lifecycle.member().is_some()
        || last.id != operation
        || last.kind != LifecycleOperationKind::CommitTransfer
        || last.actor != Some(recipient)
        || last.outcome != RecordedOutcome::Applied
        || !matches!(last.parameters,OperationParameters::Commit{transfer_id,..} if transfer_id==transfer)
        || lifecycle
            .pending_source_deletion()
            .is_none_or(|p| p.transfer_id != transfer || p.former_owner != old_owner)
        || lifecycle.last_event_at() != now
        || storage.owner() != recipient
        || storage.last_operation().id != storage_op
    {
        return Err(invalid);
    }
    let lr = VerifiedSpaceOperationRecordAssertion::from_server_verification(
        lifecycle.space_id(),
        operation.as_uuid(),
        SpaceOperationFamily::Lifecycle,
        SpaceOperationKind::Lifecycle(LifecycleSpaceOperationKind::CommitTransfer),
        SpaceOperationTarget::LifecycleTransfer {
            space_id: lifecycle.space_id(),
            recipient,
        },
        Some(recipient),
        Some(SensitiveAction::TransferOwnership {
            space: lifecycle.space_id(),
            recipient,
        }),
        fp,
        SpaceOperationRecordedOutcome::Lifecycle(LifecycleSpaceRecordedOutcome::Applied),
        lifecycle.generation(),
    );
    if !matches!(
        ledger.record(lr, now)?,
        SpaceOperationLedgerOutcome::Applied { .. }
    ) {
        return Err(invalid);
    }
    let sr = VerifiedSpaceOperationRecordAssertion::from_server_verification(
        lifecycle.space_id(),
        storage_op.as_uuid(),
        SpaceOperationFamily::SpaceCloudMigration,
        SpaceOperationKind::SpaceCloudMigration(
            SpaceCloudMigrationOperationKind::ObserveOwnershipTransfer,
        ),
        SpaceOperationTarget::MigrationOwnershipTransfer {
            old_owner,
            new_owner: recipient,
        },
        None,
        None,
        storage_fp,
        SpaceOperationRecordedOutcome::SpaceCloudMigration(
            SpaceCloudMigrationRecordedOutcome::Applied,
        ),
        storage.generation(),
    );
    if !matches!(
        ledger.record(sr, now)?,
        SpaceOperationLedgerOutcome::Applied { .. }
    ) {
        return Err(invalid);
    }
    for effect in effects {
        if let LifecycleEffect::Audit(kind) = effect {
            if !matches!(
                kind,
                LifecycleEventKind::TransferCommitted | LifecycleEventKind::OverLimitStarted
            ) {
                return Err(invalid);
            }
            audit
                .append(
                    VerifiedSpaceAuditAppendAssertion::from_server_verification(
                        lifecycle.space_id(),
                        SpaceAuditSource::Lifecycle(operation),
                        SpaceAuditKind::Lifecycle(*kind),
                        SpaceAuditActor::Account(recipient),
                        None,
                        None,
                        now,
                        None,
                        None,
                    ),
                    now,
                )
                .map_err(|_| invalid)?;
        }
    }
    Ok(())
}
/// Exact fixture source-cleanup record scope, kept distinct from ownership
/// publication and unrelated lifecycle operations.
pub struct FixtureSourceCleanupRecord<'a> {
    pub transfer: TransferId,
    pub operation: LifecycleOperationId,
    pub fp: OperationIntentFingerprint,
    pub transition: &'a TransitionOutcome,
    pub now: UnixSeconds,
}
/// Record actual successful source cleanup after independently verified purge.
/// # Errors
/// Invalid transition or journal/audit refusal.
pub fn record_fixture_source_cleanup(
    lifecycle: &SpaceLifecycle,
    ledger: &mut SpaceOperationLedger,
    audit: &mut SpaceAuditLog,
    receipt: FixtureSourceCleanupRecord<'_>,
) -> Result<(), SpaceOperationLedgerError> {
    let FixtureSourceCleanupRecord {
        transfer,
        operation,
        fp,
        transition,
        now,
    } = receipt;
    let invalid = SpaceOperationLedgerError::InvalidRecord;
    let TransitionOutcome::Applied { effects } = transition else {
        return Err(invalid);
    };
    if lifecycle.pending_source_deletion().is_some()
        || lifecycle.to_record().last_source_deletion_confirmed() != Some(transfer)
        || lifecycle.last_event_at() != now
    {
        return Err(invalid);
    }
    let r = VerifiedSpaceOperationRecordAssertion::from_server_verification(
        lifecycle.space_id(),
        operation.as_uuid(),
        SpaceOperationFamily::Lifecycle,
        SpaceOperationKind::Lifecycle(LifecycleSpaceOperationKind::ConfirmSourceDeletion),
        SpaceOperationTarget::Space(lifecycle.space_id()),
        None,
        None,
        fp,
        SpaceOperationRecordedOutcome::Lifecycle(LifecycleSpaceRecordedOutcome::Applied),
        lifecycle.generation(),
    );
    if !matches!(
        ledger.record(r, now)?,
        SpaceOperationLedgerOutcome::Applied { .. }
    ) {
        return Err(invalid);
    }
    for effect in effects {
        if let LifecycleEffect::Audit(kind) = effect {
            if *kind != LifecycleEventKind::SourceDeletionConfirmed {
                return Err(invalid);
            }
            audit
                .append(
                    VerifiedSpaceAuditAppendAssertion::from_server_verification(
                        lifecycle.space_id(),
                        SpaceAuditSource::Lifecycle(operation),
                        SpaceAuditKind::Lifecycle(*kind),
                        SpaceAuditActor::System,
                        None,
                        None,
                        now,
                        None,
                        None,
                    ),
                    now,
                )
                .map_err(|_| invalid)?;
        }
    }
    Ok(())
}
