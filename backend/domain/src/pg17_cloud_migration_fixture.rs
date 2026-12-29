//! Test-only native migration aggregate gateway. No normal-route assertion
//! constructors are widened. The caller must exclusively lock and recheck
//! the persisted storage, source/provider inventory, and quota axes.
use crate::{
    cloud_connection::AccountCloudConnection,
    ids::{QuotaOperationId, SpaceCloudMigrationId, SpaceCloudMigrationOperationId},
    invite::UnixSeconds,
    operation_ledger::OperationIntentFingerprint,
    quota::ByteCount,
    quota_ledger::{
        AccountQuotaLedger, QuotaLedgerOutcome, VerifiedQuotaMigrationHoldAssertion,
        VerifiedQuotaReleaseAssertion, VerifiedQuotaReleaseCause,
    },
    sensitive_action::{GrantSessionBinding, ReauthenticationMethod},
    space_audit_log::{
        SpaceAuditActor, SpaceAuditKind, SpaceAuditLog, SpaceAuditSource,
        VerifiedSpaceAuditAppendAssertion,
    },
    space_cloud_migration::{
        DestinationFreeSpace, ExpectedSpaceCloudStorageBinding, MigrationAborter,
        MigrationCleanupConclusion, MigrationCleanupKind, MigrationQuotaSnapshot,
        SpaceCloudDestination, SpaceCloudMigrationAuditKind, SpaceCloudMigrationBeginAuthority,
        SpaceCloudMigrationEffect, SpaceCloudMigrationError, SpaceCloudMigrationLastOperation,
        SpaceCloudMigrationMode, SpaceCloudMigrationNotificationKind, SpaceCloudMigrationOutcome,
        SpaceCloudMigrationPhase, SpaceCloudMigrationPolicy, SpaceCloudMigrationSnapshot,
        SpaceCloudStorage, SpaceCloudStorageRecord, VerifiedDestinationFreeSpaceAssertion,
        VerifiedMigrationCleanupAssertion, VerifiedMigrationReauthenticationAssertion,
        VerifiedSourceInventoryAssertion,
    },
    space_operation_ledger::{
        SpaceCloudMigrationOperationKind, SpaceCloudMigrationRecordedOutcome, SpaceOperationFamily,
        SpaceOperationKind, SpaceOperationLedger, SpaceOperationLedgerOutcome,
        SpaceOperationRecordedOutcome, SpaceOperationTarget, VerifiedSpaceOperationRecordAssertion,
    },
};

const INVALID: SpaceCloudMigrationError = SpaceCloudMigrationError::InvalidRecord;
const POLICY: SpaceCloudMigrationPolicy = SpaceCloudMigrationPolicy {
    max_assertion_window_secs: crate::cto_policy::AUTH_ASSERTION_WINDOW_SECS,
};

/// Exact storage reconstruction from SQL rows, never by repeating an old
/// mutation with current facts. This fixture supports pre-copy abort only.
pub struct FixtureMigrationStorageAxes {
    pub expected: ExpectedSpaceCloudStorageBinding,
    pub phase: SpaceCloudMigrationPhase,
    pub active: Option<FixtureMigrationActiveAxes>,
    pub last_migration_id: Option<SpaceCloudMigrationId>,
    pub created: UnixSeconds,
    pub last_event: UnixSeconds,
    pub last: SpaceCloudMigrationLastOperation,
}

/// Independently loaded active row axes. Only zero copied counters supported.
pub struct FixtureMigrationActiveAxes {
    pub id: SpaceCloudMigrationId,
    pub from: SpaceCloudDestination,
    pub to: SpaceCloudDestination,
    pub objects: u64,
    pub bytes: u64,
    pub fence_epoch: crate::space::Epoch,
    pub fence_policy: crate::lease::PolicyVersion,
}

pub fn rehydrate_fixture_storage(
    axes: FixtureMigrationStorageAxes,
) -> Result<SpaceCloudStorage, SpaceCloudMigrationError> {
    let a = axes.active.as_ref();
    let r = SpaceCloudStorageRecord::from_storage(
        axes.expected.space_id,
        axes.expected.owner,
        axes.expected.destination,
        axes.phase,
        a.map(|a| a.id),
        a.map(|a| a.from),
        a.map(|a| a.to),
        a.map(|a| a.objects),
        a.map(|a| a.bytes),
        a.map(|_| 0),
        a.map(|_| 0),
        a.map(|_| axes.expected.owner),
        a.map(|a| a.fence_epoch),
        a.map(|a| a.fence_policy),
        axes.last_migration_id,
        axes.created,
        axes.expected.generation,
        axes.last_event,
        Some(axes.last),
    );
    SpaceCloudStorage::rehydrate(r, &axes.expected, POLICY)
}

/// Evidence minted inside a separately verified disposable fixture adapter.
/// Never accepts HTTP/user supplied booleans. Actual provider facts are
/// independently checked and exact current database facts revalidated.
pub struct FixtureMigrationBeginEvidence {
    pub session: GrantSessionBinding,
    pub method: ReauthenticationMethod,
    pub reauth_observed: UnixSeconds,
    pub reauth_until: UnixSeconds,
    pub inventory_observed: UnixSeconds,
    pub inventory_until: UnixSeconds,
    pub capacity_observed: UnixSeconds,
    pub capacity_until: UnixSeconds,
    pub objects: u64,
    pub bytes: u64,
    pub available: u64,
}

#[allow(clippy::too_many_arguments)]
pub fn begin_migration(
    storage: &mut SpaceCloudStorage,
    quota: &mut AccountQuotaLedger,
    snapshot: &SpaceCloudMigrationSnapshot,
    source: &AccountCloudConnection,
    destination: &AccountCloudConnection,
    migration: SpaceCloudMigrationId,
    operation: SpaceCloudMigrationOperationId,
    quota_operation: QuotaOperationId,
    evidence: FixtureMigrationBeginEvidence,
    limit: ByteCount,
    now: UnixSeconds,
) -> Result<SpaceCloudMigrationOutcome, SpaceCloudMigrationError> {
    let from = SpaceCloudDestination::of_connection(source);
    let to = SpaceCloudDestination::of_connection(destination);
    let owner = storage.owner();
    let space = storage.space_id();
    let epoch = snapshot.epoch();
    let policy = snapshot.policy_version();
    let totals = quota.totals_at(now);
    let quota_snapshot = MigrationQuotaSnapshot::new(
        owner,
        space,
        to,
        u64::try_from(totals.used_bytes).map_err(|_| INVALID)?,
        u64::try_from(
            totals
                .reserved_bytes
                .checked_add(totals.migration_held_bytes)
                .ok_or(INVALID)?,
        )
        .map_err(|_| INVALID)?,
        limit.get(),
    );
    let authority = SpaceCloudMigrationBeginAuthority::Manual {
        assertion:
            VerifiedMigrationReauthenticationAssertion::from_server_verification_with_session(
                owner,
                snapshot.device_id().ok_or(INVALID)?,
                space,
                from,
                to,
                epoch,
                policy,
                operation,
                evidence.method,
                evidence.reauth_observed,
                evidence.reauth_until,
                evidence.session.duplicate_for_internal_check(),
            ),
        expected_session_binding: evidence.session,
    };
    let outcome = storage.begin(
        operation,
        migration,
        snapshot,
        authority,
        VerifiedSourceInventoryAssertion::from_server_verification(
            space,
            owner,
            from,
            epoch,
            policy,
            operation,
            evidence.objects,
            evidence.bytes,
            evidence.inventory_observed,
            evidence.inventory_until,
        ),
        VerifiedDestinationFreeSpaceAssertion::from_server_verification(
            space,
            owner,
            to,
            epoch,
            policy,
            operation,
            DestinationFreeSpace::Known {
                free_bytes: evidence.available,
            },
            evidence.capacity_observed,
            evidence.capacity_until,
        ),
        &quota_snapshot,
        source,
        destination,
        POLICY,
        now,
    )?;
    let SpaceCloudMigrationOutcome::Applied { effects } = &outcome else {
        return Err(INVALID);
    };
    if effects.as_slice()
        != [
            SpaceCloudMigrationEffect::RecordAudit {
                kind: SpaceCloudMigrationAuditKind::Begun {
                    mode: SpaceCloudMigrationMode::Manual,
                },
            },
            SpaceCloudMigrationEffect::FreezeSpaceWrites { space_id: space },
            SpaceCloudMigrationEffect::StartCopy {
                migration_id: migration,
                from,
                to,
            },
            SpaceCloudMigrationEffect::NotifySpaceMembers {
                kind: SpaceCloudMigrationNotificationKind::Begun,
            },
        ]
    {
        return Err(INVALID);
    }
    if !matches!(
        quota
            .hold_migration_copy(
                VerifiedQuotaMigrationHoldAssertion::from_server_verification(
                    owner,
                    migration,
                    space,
                    from.storage_connection_id(),
                    to.storage_connection_id(),
                    ByteCount::new(evidence.bytes),
                    limit,
                    now,
                ),
                quota_operation,
                now,
            )
            .map_err(|_| INVALID)?,
        QuotaLedgerOutcome::Applied { .. }
    ) {
        return Err(INVALID);
    }
    Ok(outcome)
}

pub fn abort_migration(
    storage: &mut SpaceCloudStorage,
    snapshot: &SpaceCloudMigrationSnapshot,
    migration: SpaceCloudMigrationId,
    operation: SpaceCloudMigrationOperationId,
    now: UnixSeconds,
) -> Result<SpaceCloudMigrationOutcome, SpaceCloudMigrationError> {
    let (_, to) = storage.migration_route().ok_or(INVALID)?;
    let outcome = storage.abort(
        operation,
        migration,
        snapshot,
        MigrationAborter::Owner,
        POLICY,
        now,
    )?;
    let SpaceCloudMigrationOutcome::Applied { effects } = &outcome else {
        return Err(INVALID);
    };
    if effects.as_slice()
        != [
            SpaceCloudMigrationEffect::RecordAudit {
                kind: SpaceCloudMigrationAuditKind::Aborted {
                    by: MigrationAborter::Owner,
                },
            },
            SpaceCloudMigrationEffect::CleanupDestinationCopy {
                migration_id: migration,
                destination: to,
            },
            SpaceCloudMigrationEffect::NotifySpaceMembers {
                kind: SpaceCloudMigrationNotificationKind::Aborted,
            },
        ]
    {
        return Err(INVALID);
    }
    Ok(outcome)
}

/// Invoke exclusively after every immutable reserved destination ID has an
/// actual provider-verified purge receipt. A local status/elapsed deadline
/// is insufficient. No source-copy path is exposed by this fixture.
#[allow(clippy::too_many_arguments)]
pub fn confirm_aborted_cleanup(
    storage: &mut SpaceCloudStorage,
    quota: &mut AccountQuotaLedger,
    snapshot: &SpaceCloudMigrationSnapshot,
    migration: SpaceCloudMigrationId,
    operation: SpaceCloudMigrationOperationId,
    quota_operation: QuotaOperationId,
    fence_epoch: crate::space::Epoch,
    fence_policy: crate::lease::PolicyVersion,
    observed: UnixSeconds,
    valid_until: UnixSeconds,
    now: UnixSeconds,
) -> Result<SpaceCloudMigrationOutcome, SpaceCloudMigrationError> {
    let (from, to) = storage.migration_route().ok_or(INVALID)?;
    let (_, bytes) = storage.migration_totals().ok_or(INVALID)?;
    if storage.phase() != SpaceCloudMigrationPhase::AbortedCleanupPending
        || storage.cleanup_obligation().is_none_or(|o| {
            o.migration_id() != migration
                || o.kind() != MigrationCleanupKind::PartialDestinationCopy
                || o.destination() != to
        })
    {
        return Err(INVALID);
    }
    let outcome = storage.confirm_cleanup(
        operation,
        snapshot,
        VerifiedMigrationCleanupAssertion::from_server_verification(
            migration,
            storage.space_id(),
            storage.owner(),
            from,
            to,
            fence_epoch,
            fence_policy,
            operation,
            to,
            MigrationCleanupKind::PartialDestinationCopy,
            MigrationCleanupConclusion::Confirmed,
            observed,
            valid_until,
        ),
        POLICY,
        now,
    )?;
    let SpaceCloudMigrationOutcome::Applied { effects } = &outcome else {
        return Err(INVALID);
    };
    if effects.as_slice()
        != [
            SpaceCloudMigrationEffect::RecordAudit {
                kind: SpaceCloudMigrationAuditKind::CleanupConfirmed {
                    kind: MigrationCleanupKind::PartialDestinationCopy,
                },
            },
            SpaceCloudMigrationEffect::UnfreezeSpaceWrites {
                space_id: storage.space_id(),
            },
        ]
        || storage.destination() != from
    {
        return Err(INVALID);
    }
    if !matches!(
        quota
            .release_migration_copy(
                VerifiedQuotaReleaseAssertion::from_server_verification(
                    storage.owner(),
                    VerifiedQuotaReleaseCause::MigrationTerminal {
                        migration_id: migration,
                        space_id: storage.space_id(),
                        bytes: ByteCount::new(bytes)
                    },
                    now
                ),
                quota_operation,
                now,
            )
            .map_err(|_| INVALID)?,
        QuotaLedgerOutcome::Applied { .. }
    ) {
        return Err(INVALID);
    }
    Ok(outcome)
}

/// Exact journal and audit of an actually applied aggregate operation.
pub fn record_migration(
    storage: &SpaceCloudStorage,
    ledger: &mut SpaceOperationLedger,
    audit: &mut SpaceAuditLog,
    migration: SpaceCloudMigrationId,
    fingerprint: OperationIntentFingerprint,
    outcome: &SpaceCloudMigrationOutcome,
    now: UnixSeconds,
) -> Result<(), SpaceCloudMigrationError> {
    use crate::space_cloud_migration::SpaceCloudMigrationFingerprintKind as K;
    let last = storage.last_operation();
    if last.recorded_at != now {
        return Err(INVALID);
    }
    let (kind, actor) = match &last.fingerprint.kind {
        K::Begin {
            migration_id,
            actor,
            ..
        } if *migration_id == migration => (SpaceCloudMigrationOperationKind::Begin, *actor),
        K::Abort {
            migration_id,
            actor,
            ..
        } if *migration_id == migration => (SpaceCloudMigrationOperationKind::Abort, *actor),
        K::ConfirmCleanup { migration_id, .. } if *migration_id == migration => {
            (SpaceCloudMigrationOperationKind::ConfirmCleanup, None)
        }
        _ => return Err(INVALID),
    };
    let SpaceCloudMigrationOutcome::Applied { effects } = outcome else {
        return Err(INVALID);
    };
    let [
        SpaceCloudMigrationEffect::RecordAudit { kind: audit_kind },
        ..,
    ] = effects.as_slice()
    else {
        return Err(INVALID);
    };
    if !matches!(
        ledger
            .record(
                VerifiedSpaceOperationRecordAssertion::from_server_verification(
                    storage.space_id(),
                    last.id.as_uuid(),
                    SpaceOperationFamily::SpaceCloudMigration,
                    SpaceOperationKind::SpaceCloudMigration(kind),
                    SpaceOperationTarget::Migration {
                        migration_id: migration
                    },
                    actor,
                    None,
                    fingerprint,
                    SpaceOperationRecordedOutcome::SpaceCloudMigration(
                        SpaceCloudMigrationRecordedOutcome::Applied
                    ),
                    storage.generation(),
                ),
                now
            )
            .map_err(|_| INVALID)?,
        SpaceOperationLedgerOutcome::Applied { .. }
    ) {
        return Err(INVALID);
    }
    audit
        .append(
            VerifiedSpaceAuditAppendAssertion::from_server_verification(
                storage.space_id(),
                SpaceAuditSource::Migration(last.id),
                SpaceAuditKind::Migration(*audit_kind),
                actor.map_or(SpaceAuditActor::System, SpaceAuditActor::Account),
                None,
                None,
                now,
                None,
                None,
            ),
            now,
        )
        .map_err(|_| INVALID)?;
    Ok(())
}
