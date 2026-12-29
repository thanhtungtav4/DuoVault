//! Narrow disposable-PG17 gateway. Existing private rehydrators and their
//! compile-fail tripwires are not widened in the normal build. The caller must
//! read the exact genesis row and its invariant axes under database locks;
//! these helpers are deliberately not request-facing constructors.
use crate::{
    account_closure::{
        AccountClosure, AccountClosureError, AccountClosureRecord, AccountClosureStateKind,
        DeletionTaskKind, ExpectedAccountClosureBinding,
    },
    cloud_connection::{
        AccountCloudConnection, AccountCloudConnectionRecord, CloudConnectionError,
        CloudConnectionLastOperation, CloudConnectionStateKind, ExpectedCloudConnectionBinding,
    },
    email_change::{
        AccountEmailChange, AccountEmailChangeRecord, EmailChangeError, EmailChangeState,
        ExpectedEmailChangeBinding,
    },
    invite::UnixSeconds,
};

/// The fixture adapter only reads a complete, unchanged active genesis.
/// # Errors
/// Invalid stored binding/clock/generation; no substitution for a changed row.
pub fn rehydrate_active_genesis(
    expected: &ExpectedAccountClosureBinding,
    created: UnixSeconds,
    last: UnixSeconds,
) -> Result<AccountClosure, AccountClosureError> {
    AccountClosure::rehydrate(
        AccountClosureRecord::from_storage(
            expected.account_id,
            AccountClosureStateKind::Active,
            None,
            None,
            None,
            None,
            DeletionTaskKind::NotRequired,
            None,
            None,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            created,
            expected.generation,
            last,
            None,
        ),
        expected,
    )
}

/// Migration 0012 lacks the complete later email history. The reader must
/// require unchanged generation 1 before this helper; no default history for
/// an account that has changed email.
/// # Errors
/// Non-genesis or invalid stored binding/clock.
pub fn rehydrate_idle_email_genesis(
    expected: &ExpectedEmailChangeBinding,
    created: UnixSeconds,
    last: UnixSeconds,
    now: UnixSeconds,
) -> Result<AccountEmailChange, EmailChangeError> {
    if expected.generation != 1 || created != last {
        return Err(EmailChangeError::InvalidRecord);
    }
    AccountEmailChange::rehydrate(
        AccountEmailChangeRecord::from_storage(
            expected.account_id,
            expected.current_email,
            expected.generation,
            created,
            last,
            EmailChangeState::Idle,
            None,
            Vec::new(),
            None,
        ),
        expected,
        now,
    )
}

/// Connected genesis only, with the actual stored last-operation fingerprint.
/// # Errors
/// Non-genesis or invalid stored binding/record.
pub fn rehydrate_connected_genesis(
    expected: &ExpectedCloudConnectionBinding,
    created: UnixSeconds,
    last: UnixSeconds,
    operation: CloudConnectionLastOperation,
) -> Result<AccountCloudConnection, CloudConnectionError> {
    if expected.generation != 1 || created != last {
        return Err(CloudConnectionError::InvalidRecord);
    }
    AccountCloudConnection::rehydrate(
        AccountCloudConnectionRecord::from_storage(
            expected.account_id,
            expected.cloud_connection_id,
            expected.storage_connection_id,
            expected.provider,
            expected.provider_account_ref,
            expected.oauth_scope_binding,
            CloudConnectionStateKind::Connected,
            None,
            None,
            created,
            expected.generation,
            last,
            Some(operation),
        ),
        expected,
    )
}

/// Reuse the domain normal-lane calculation; the adapter must hold the ledger head.
#[must_use]
pub fn ordinary_account_ledger_room(cap: u64, used: u64) -> bool {
    crate::cto_policy::ledger_cap_within_cto(
        cap,
        crate::cto_policy::ACCOUNT_OPERATION_LEDGER_MAX_ENTRIES,
    ) && used < crate::cto_policy::ledger_record_limit(cap, false)
}

/// The exact persisted row selected through the current active slot or the
/// immutable consumed invite/attempt tuple, not data accepted from a request.
pub struct FixtureInviteRow {
    pub id: crate::ids::InviteId,
    pub space_id: crate::ids::SpaceId,
    pub owner_id: crate::ids::AccountId,
    pub created_at: UnixSeconds,
    pub expires_at: UnixSeconds,
    pub state: crate::invite::InviteState,
    pub consumed_at: Option<UnixSeconds>,
}

/// Validate a single durable invite and its independently locked space/owner.
/// # Errors
/// Invalid stored invite/owner/space; never repairs an inconsistent record.
pub fn rehydrate_invite_slot(
    space: crate::ids::SpaceId,
    owner: crate::ids::AccountId,
    current: Option<FixtureInviteRow>,
) -> Result<crate::invite::SpaceInviteSlot, crate::invite::InviteError> {
    crate::invite::SpaceInviteSlot::from_record(
        space,
        owner,
        current.map(|r| crate::invite::InviteRecord {
            id: r.id,
            space_id: r.space_id,
            owner_id: r.owner_id,
            created_at: r.created_at,
            expires_at: r.expires_at,
            state: r.state,
            consumed_at: r.consumed_at,
        }),
    )
}

/// The fixture adapter supports only open lifecycle states with complete
/// membership history; unsupported provider/delete/transfer axes are refused.
/// # Errors
/// Invalid stored lifecycle/binding.
pub fn rehydrate_open_lifecycle(
    expected: &crate::lifecycle::ExpectedLifecycleBinding,
    delete_mode: crate::lifecycle::DeleteMode,
    security_lock: bool,
    generation: u64,
    last: UnixSeconds,
    operation: Option<crate::lifecycle::LastOperation>,
    now: UnixSeconds,
) -> Result<crate::lifecycle::SpaceLifecycle, crate::lifecycle::LifecycleError> {
    use crate::lifecycle::{LifecyclePhase, SpaceLifecycle, SpaceLifecycleRecord};
    SpaceLifecycle::rehydrate(
        SpaceLifecycleRecord::from_storage(
            expected.space_id,
            expected.owner,
            expected.member,
            delete_mode,
            LifecyclePhase::Open,
            security_lock,
            false,
            None,
            false,
            expected.epoch,
            expected.policy_version,
            generation,
            last,
            operation,
            None,
            None,
            Vec::new(),
            None,
        ),
        expected,
        now,
    )
}
/// Complete supported fixture lifecycle axes; unsupported transfer/token
/// obligations are rejected by the adapter rather than populated here.
pub struct FixtureLifecycleStored {
    pub delete_mode: crate::lifecycle::DeleteMode,
    pub phase: crate::lifecycle::LifecyclePhase,
    pub security_lock: bool,
    pub cloud_lock: bool,
    pub over_limit: Option<crate::lifecycle::OverLimit>,
    pub expired: bool,
    pub generation: u64,
    pub last: UnixSeconds,
    pub operation: Option<crate::lifecycle::LastOperation>,
    pub provider_failure: Option<crate::lifecycle::ProviderDeletionOutcome>,
    pub pending_source: Option<crate::lifecycle::PendingSourceDeletion>,
    pub last_confirmed_source: Option<crate::ids::TransferId>,
}

/// Rehydrate fixture lifecycle from actual persisted state and independent space anchor.
/// # Errors
/// Invalid stored lifecycle or independent binding.
pub fn rehydrate_fixture_lifecycle(
    expected: &crate::lifecycle::ExpectedLifecycleBinding,
    stored: FixtureLifecycleStored,
    now: UnixSeconds,
) -> Result<crate::lifecycle::SpaceLifecycle, crate::lifecycle::LifecycleError> {
    use crate::lifecycle::{SpaceLifecycle, SpaceLifecycleRecord};
    SpaceLifecycle::rehydrate(
        SpaceLifecycleRecord::from_storage(
            expected.space_id,
            expected.owner,
            expected.member,
            stored.delete_mode,
            stored.phase,
            stored.security_lock,
            stored.cloud_lock,
            stored.over_limit,
            stored.expired,
            expected.epoch,
            expected.policy_version,
            stored.generation,
            stored.last,
            stored.operation,
            stored.pending_source,
            stored.last_confirmed_source,
            Vec::new(),
            stored.provider_failure,
        ),
        expected,
        now,
    )
}

/// Exact persisted membership/operation row under the Space anchor fence.
/// # Errors
/// Invalid stored membership or cross-aggregate binding.
pub fn rehydrate_membership(
    expected: &crate::membership::ExpectedMembershipBinding,
    current: Option<crate::membership::CurrentMember>,
    departure: Option<crate::membership::LastDeparture>,
    generation: u64,
    last: UnixSeconds,
    operation: Option<crate::membership::MembershipLastOperation>,
) -> Result<crate::membership::SpaceMembership, crate::membership::MembershipError> {
    crate::membership::SpaceMembership::rehydrate(
        crate::membership::SpaceMembershipRecord::from_storage(
            expected.space_id,
            current,
            departure,
            generation,
            last,
            operation,
        ),
        expected,
    )
}
/// Exact persisted unpurged audit head; no caller-inferred axes.
pub struct FixtureAuditHead {
    pub last_sequence: u64,
    pub created: UnixSeconds,
    pub last: UnixSeconds,
    pub generation: u64,
    pub operation: crate::space_audit_log::SpaceAuditOperationFingerprint,
}

/// Unpurged audit history with exact persisted sequence and last append axes.
/// # Errors
/// Invalid record/fence. Later purge/delete is not inferred by this gateway.
pub fn rehydrate_open_audit(
    expected: crate::space_audit_log::ExpectedSpaceAuditLogBinding,
    entries: Vec<crate::space_audit_log::SpaceAuditEntry>,
    head: FixtureAuditHead,
    now: UnixSeconds,
) -> Result<crate::space_audit_log::SpaceAuditLog, crate::space_audit_log::SpaceAuditLogError> {
    use crate::space_audit_log::{SpaceAuditLog, SpaceAuditLogPhase, SpaceAuditLogRecord};
    SpaceAuditLog::rehydrate(
        SpaceAuditLogRecord::from_storage(
            expected.space_id,
            expected.policy,
            SpaceAuditLogPhase::Open,
            entries,
            1,
            head.last_sequence,
            0,
            head.created,
            Some(head.last),
            head.generation,
            Some(head.operation),
        ),
        expected,
        now,
    )
}
/// Validate complete typed operation entries reconstructed from independent
/// immutable database refs. Never fabricate missing target axes.
/// # Errors
/// Invalid entry, policy or fence.
pub fn rehydrate_space_ledger(
    record: crate::space_operation_ledger::SpaceOperationLedgerRecord,
    expected: crate::space_operation_ledger::ExpectedSpaceOperationLedgerBinding,
) -> Result<
    crate::space_operation_ledger::SpaceOperationLedger,
    crate::space_operation_ledger::SpaceOperationLedgerError,
> {
    crate::space_operation_ledger::SpaceOperationLedger::rehydrate(record, expected)
}

/// Record the actual lifecycle result, not a caller-declared outcome.
/// The fixture orchestrator must already have applied the domain transition
/// and must persist this ledger entry with that transition in one transaction.
/// # Errors
/// Invalid transition, reused operation or ledger limit.
pub fn record_membership_lifecycle(
    lifecycle: &crate::lifecycle::SpaceLifecycle,
    ledger: &mut crate::space_operation_ledger::SpaceOperationLedger,
    fingerprint: crate::operation_ledger::OperationIntentFingerprint,
    now: UnixSeconds,
) -> Result<(), crate::space_operation_ledger::SpaceOperationLedgerError> {
    use crate::lifecycle::{LifecycleOperationKind, OperationParameters, RecordedOutcome};
    use crate::space_operation_ledger::{
        LifecycleSpaceOperationKind, LifecycleSpaceRecordedOutcome, SpaceOperationFamily,
        SpaceOperationKind, SpaceOperationLedgerError, SpaceOperationLedgerOutcome,
        SpaceOperationRecordedOutcome, SpaceOperationTarget, VerifiedSpaceOperationRecordAssertion,
    };
    let last = lifecycle
        .to_record()
        .last_operation()
        .ok_or(SpaceOperationLedgerError::InvalidRecord)?;
    let OperationParameters::Member { member } = last.parameters else {
        return Err(SpaceOperationLedgerError::InvalidRecord);
    };
    let kind = match last.kind {
        LifecycleOperationKind::MemberJoined if lifecycle.member() == Some(member) => {
            LifecycleSpaceOperationKind::MemberJoined
        }
        LifecycleOperationKind::MemberDeparted if lifecycle.member().is_none() => {
            LifecycleSpaceOperationKind::MemberDeparted
        }
        _ => return Err(SpaceOperationLedgerError::InvalidRecord),
    };
    if last.actor.is_some()
        || last.outcome != RecordedOutcome::Applied
        || last.resulting_policy_version != lifecycle.policy_version()
        || lifecycle.last_event_at() != now
    {
        return Err(SpaceOperationLedgerError::InvalidRecord);
    }
    let assertion = VerifiedSpaceOperationRecordAssertion::from_server_verification(
        lifecycle.space_id(),
        last.id.as_uuid(),
        SpaceOperationFamily::Lifecycle,
        SpaceOperationKind::Lifecycle(kind),
        SpaceOperationTarget::LifecycleMember {
            space_id: lifecycle.space_id(),
            member,
        },
        None,
        None,
        fingerprint,
        SpaceOperationRecordedOutcome::Lifecycle(LifecycleSpaceRecordedOutcome::Applied),
        lifecycle.generation(),
    );
    if !matches!(
        ledger.record(assertion, now)?,
        SpaceOperationLedgerOutcome::Applied { .. }
    ) {
        return Err(SpaceOperationLedgerError::InvalidRecord);
    }
    Ok(())
}

/// Fixture-only composition for a validated member departure. Its audit
/// entry uses the system observation actor; the membership ledger preserves
/// the actual authenticated intent. The caller owns the SQL transaction and
/// must persist the matching lifecycle effects before commit.
/// # Errors
/// Invalid audit, lifecycle, clock or effect.
pub fn observe_fixture_member_departure(
    lifecycle: &mut crate::lifecycle::SpaceLifecycle,
    audit: &mut crate::space_audit_log::SpaceAuditLog,
    op: crate::ids::LifecycleOperationId,
    member: crate::ids::AccountId,
    now: UnixSeconds,
) -> Result<Option<crate::ids::TransferId>, crate::lifecycle::LifecycleError> {
    use crate::lifecycle::{
        LifecycleEffect, LifecycleError, LifecycleEventKind, NotifyTarget, TransitionOutcome,
    };
    use crate::space_audit_log::{
        SpaceAuditActor, SpaceAuditKind, SpaceAuditSource, VerifiedSpaceAuditAppendAssertion,
    };
    if lifecycle.space_id() != audit.space_id() {
        return Err(LifecycleError::SnapshotMismatch);
    }
    let planned = audit
        .plan_append(
            VerifiedSpaceAuditAppendAssertion::from_server_verification(
                lifecycle.space_id(),
                SpaceAuditSource::Lifecycle(op),
                SpaceAuditKind::Lifecycle(LifecycleEventKind::MemberDeparted),
                SpaceAuditActor::System,
                None,
                None,
                now,
                None,
                None,
            ),
            now,
        )
        .map_err(|_| LifecycleError::OperationConflict)?;
    if planned.sequence().is_none() {
        return Err(LifecycleError::OperationConflict);
    }
    let cancelling = match lifecycle.phase() {
        crate::lifecycle::LifecyclePhase::TransferCopying {
            transfer,
            origin: crate::lifecycle::TransferOrigin::Voluntary,
            ..
        } => Some(transfer.id),
        _ => None,
    };
    let out = lifecycle.observe_member_departure(op, member, now)?;
    let expected = [
        LifecycleEffect::Audit(LifecycleEventKind::MemberDeparted),
        LifecycleEffect::Notify {
            target: NotifyTarget::Owner,
            kind: LifecycleEventKind::MemberDeparted,
        },
        LifecycleEffect::RevokeLeases,
        LifecycleEffect::CancelInvites,
        LifecycleEffect::RotateEpoch(lifecycle.epoch()),
        LifecycleEffect::ClearDeviceCacheOnNextConnect,
    ];
    let mut required = expected.to_vec();
    if let Some(transfer_id) = cancelling {
        if lifecycle.phase() != crate::lifecycle::LifecyclePhase::Open {
            return Err(LifecycleError::OperationConflict);
        }
        required.push(LifecycleEffect::CancelCopyAndCleanupDestination { transfer_id });
    }
    if !matches!(out,TransitionOutcome::Applied{effects} if effects==required) {
        return Err(LifecycleError::OperationConflict);
    }
    audit.commit_append(planned);
    Ok(cancelling)
}

/// Explicit fixture device-revocation security lock, never a membership
/// departure or a claim that the epoch/DEK has already been rotated.
/// Already-locked spaces still record a distinct lifecycle operation; the
/// SQL adapter must advance the external policy fence in the same commit.
/// # Errors
/// Invalid clock, exhausted journal, or inconsistent lifecycle/audit.
pub fn observe_fixture_device_lock(
    lifecycle: &mut crate::lifecycle::SpaceLifecycle,
    audit: &mut crate::space_audit_log::SpaceAuditLog,
    ledger: &mut crate::space_operation_ledger::SpaceOperationLedger,
    op: crate::ids::LifecycleOperationId,
    fingerprint: crate::operation_ledger::OperationIntentFingerprint,
    now: UnixSeconds,
) -> Result<bool, crate::lifecycle::LifecycleError> {
    use crate::lifecycle::{LifecycleError, LifecycleEventKind, TransitionOutcome};
    use crate::space_audit_log::{
        SpaceAuditActor, SpaceAuditKind, SpaceAuditSource, VerifiedSpaceAuditAppendAssertion,
    };
    use crate::space_operation_ledger::{
        LifecycleSpaceOperationKind, LifecycleSpaceRecordedOutcome, SpaceOperationFamily,
        SpaceOperationKind, SpaceOperationLedgerOutcome, SpaceOperationRecordedOutcome,
        SpaceOperationTarget, VerifiedSpaceOperationRecordAssertion,
    };
    if lifecycle.space_id() != audit.space_id() {
        return Err(LifecycleError::SnapshotMismatch);
    }
    let changed = match lifecycle.set_security_lock(op, now)? {
        TransitionOutcome::Applied { .. } => {
            // The caller must enforce every lock effect; record the actual
            // domain audit event, not an asserted key rotation.
            let planned = audit
                .plan_append(
                    VerifiedSpaceAuditAppendAssertion::from_server_verification(
                        lifecycle.space_id(),
                        SpaceAuditSource::Lifecycle(op),
                        SpaceAuditKind::Lifecycle(LifecycleEventKind::SecurityLockSet),
                        SpaceAuditActor::System,
                        None,
                        None,
                        now,
                        None,
                        None,
                    ),
                    now,
                )
                .map_err(|_| LifecycleError::OperationConflict)?;
            if planned.sequence().is_none() {
                return Err(LifecycleError::OperationConflict);
            }
            audit.commit_append(planned);
            true
        }
        TransitionOutcome::NoChange => false,
        _ => return Err(LifecycleError::OperationConflict),
    };
    let assertion = VerifiedSpaceOperationRecordAssertion::from_server_verification(
        lifecycle.space_id(),
        op.as_uuid(),
        SpaceOperationFamily::Lifecycle,
        SpaceOperationKind::Lifecycle(LifecycleSpaceOperationKind::SetSecurityLock),
        SpaceOperationTarget::Space(lifecycle.space_id()),
        None,
        None,
        fingerprint,
        SpaceOperationRecordedOutcome::Lifecycle(if changed {
            LifecycleSpaceRecordedOutcome::Applied
        } else {
            LifecycleSpaceRecordedOutcome::NoChangeRecorded
        }),
        lifecycle.generation(),
    );
    if !matches!(
        ledger
            .record(assertion, now)
            .map_err(|_| LifecycleError::OperationConflict)?,
        SpaceOperationLedgerOutcome::Applied { .. }
    ) {
        return Err(LifecycleError::OperationConflict);
    }
    Ok(changed)
}

/// Exact server-derived provisional upload axes; client can choose a fresh
/// intent ID and item but never the storage destination or authority.
pub struct FixtureUploadIntent {
    pub upload_id: crate::ids::UploadId,
    pub item_id: crate::ids::ItemId,
    pub reserve_operation_id: crate::ids::UploadOperationId,
    pub destination: crate::ids::StorageConnectionId,
    pub bundle: crate::upload::UploadBundle,
}

/// Use the real upload domain reserve. This narrow fixture does not pretend
/// to know provider free capacity, so only the exact application quota
/// reservation effect is returned to the adapter to persist.
/// # Errors
/// Invalid actor/lifecycle, quota, clock, bundle or unexpected effect.
pub fn reserve_fixture_upload(
    lifecycle: &crate::lifecycle::SpaceLifecycle,
    snapshot: &crate::lifecycle::LifecycleSnapshot,
    input: FixtureUploadIntent,
    quota: &crate::upload::UploadQuotaSnapshot,
    now: UnixSeconds,
) -> Result<crate::upload::SpaceItemUpload, crate::upload::UploadError> {
    use crate::upload::{SpaceItemUpload, UploadEffect, UploadError, UploadOutcome, UploadPolicy};
    let (upload, outcome) = SpaceItemUpload::reserve(
        lifecycle,
        snapshot,
        input.reserve_operation_id,
        input.upload_id,
        input.item_id,
        input.destination,
        input.bundle,
        UploadPolicy::cto(),
        quota,
        now,
    )?;
    let expected = [UploadEffect::ReserveQuota {
        owner: upload.owner(),
        item_id: upload.item_id(),
        bytes: upload.quota_bytes(),
    }];
    if !matches!(outcome,UploadOutcome::Applied{effects} if effects.as_slice()==expected) {
        return Err(UploadError::SnapshotMismatch);
    }
    Ok(upload)
}

/// Rehydrate the actual upload row after the PG adapter has independently
/// matched every immutable field to its durable quota entry. A missing
/// history or mismatched binding must not be repaired.
/// # Errors
/// Invalid stored upload state, fingerprint, or expected binding.
pub fn rehydrate_fixture_upload(
    binding: &crate::upload::ExpectedUploadBinding,
    state: crate::upload::UploadState,
    generation: u64,
    last_event: UnixSeconds,
    last_operation: Option<crate::upload::UploadLastOperation>,
    now: UnixSeconds,
) -> Result<crate::upload::SpaceItemUpload, crate::upload::UploadError> {
    use crate::upload::{SpaceItemUpload, SpaceItemUploadRecord};
    SpaceItemUpload::rehydrate(
        SpaceItemUploadRecord::from_storage(
            binding.space_id,
            binding.upload_id,
            binding.item_id,
            binding.actor,
            binding.device_id,
            binding.owner_at_reserve,
            binding.destination,
            binding.epoch,
            binding.policy_version,
            binding.bundle,
            binding.total,
            binding.provider_reserved,
            binding.reserved_at,
            binding.deadline,
            state,
            generation,
            last_event,
            binding.reserve_operation_id,
            last_operation,
            binding.max_evidence_window_secs,
        ),
        binding,
        now,
    )
}

/// Record an actual fixture upload transition with its exact typed target.
/// Reserve uses the persisted reserve ID; commit/cancel/system abort use the
/// recorded last operation, while time observation/cleanup carry a fresh
/// server op ID and the actual resulting state/generation.
/// # Errors
/// Receipt not matching current domain state or ledger refusal.
pub fn record_fixture_upload_operation(
    upload: &crate::upload::SpaceItemUpload,
    ledger: &mut crate::space_operation_ledger::SpaceOperationLedger,
    kind: crate::space_operation_ledger::UploadSpaceOperationKind,
    operation: crate::ids::UploadOperationId,
    fingerprint: crate::operation_ledger::OperationIntentFingerprint,
    now: UnixSeconds,
) -> Result<(), crate::space_operation_ledger::SpaceOperationLedgerError> {
    use crate::space_operation_ledger::{
        SpaceOperationFamily, SpaceOperationKind, SpaceOperationLedgerError,
        SpaceOperationLedgerOutcome, SpaceOperationRecordedOutcome, SpaceOperationTarget,
        UploadSpaceOperationKind as Kind, UploadSpaceRecordedOutcome,
        VerifiedSpaceOperationRecordAssertion,
    };
    use crate::upload::{UploadOperationKind, UploadState};
    let invalid = SpaceOperationLedgerError::InvalidRecord;
    let actor = match kind {
        Kind::Reserve
            if upload.reserve_operation_id() == operation
                && upload.generation() == 0
                && matches!(upload.state(), UploadState::Reserved) =>
        {
            Some(upload.actor())
        }
        Kind::Commit | Kind::CancelByActor | Kind::AbortBySystem => {
            let last = upload.to_record().last_operation().ok_or(invalid)?;
            let expected = match kind {
                Kind::Commit => UploadOperationKind::Commit,
                Kind::CancelByActor => UploadOperationKind::CancelByActor,
                Kind::AbortBySystem => UploadOperationKind::AbortBySystem,
                _ => return Err(invalid),
            };
            if last.id != operation || last.kind != expected {
                return Err(invalid);
            }
            last.actor
        }
        Kind::ObserveTime
            if upload.generation() == 1
                && matches!(upload.state(), UploadState::CleanupPending { .. }) =>
        {
            None
        }
        Kind::ConfirmCleanup
            if upload.generation() == 2 && matches!(upload.state(), UploadState::Closed { .. }) =>
        {
            None
        }
        _ => return Err(invalid),
    };
    let assertion = VerifiedSpaceOperationRecordAssertion::from_server_verification(
        upload.space_id(),
        operation.as_uuid(),
        SpaceOperationFamily::Upload,
        SpaceOperationKind::Upload(kind),
        SpaceOperationTarget::Upload {
            upload_id: upload.upload_id(),
            item_id: upload.item_id(),
        },
        actor,
        None,
        fingerprint,
        SpaceOperationRecordedOutcome::Upload(UploadSpaceRecordedOutcome::Applied),
        upload.generation(),
    );
    if !matches!(
        ledger.record(assertion, now)?,
        SpaceOperationLedgerOutcome::Applied { .. }
    ) {
        return Err(invalid);
    }
    Ok(())
}

/// Compose the actual upload commit with its exact audit and receipt ledger.
/// The PG fixture persists the effects and item genesis in the same commit.
/// # Errors
/// Stale fence/authority/provider verification, capacity or bad effect.
pub struct FixtureUploadCommit<'a> {
    pub lifecycle: &'a crate::lifecycle::SpaceLifecycle,
    pub snapshot: &'a crate::lifecycle::LifecycleSnapshot,
    pub verification: &'a crate::upload::UploadVerificationEvidence,
    pub operation: crate::ids::UploadOperationId,
    pub fingerprint: crate::operation_ledger::OperationIntentFingerprint,
    pub now: UnixSeconds,
}

/// Apply one exact fixture upload publication with the related journals.
/// # Errors
/// Invalid current actor, provider verification, fence or effect shape.
pub fn commit_fixture_upload(
    upload: &mut crate::upload::SpaceItemUpload,
    input: FixtureUploadCommit<'_>,
    audit: &mut crate::space_audit_log::SpaceAuditLog,
    ledger: &mut crate::space_operation_ledger::SpaceOperationLedger,
) -> Result<crate::item_deletion::ItemDeletion, crate::upload::UploadError> {
    let FixtureUploadCommit {
        lifecycle,
        snapshot,
        verification,
        operation,
        fingerprint,
        now,
    } = input;
    use crate::space_audit_log::{
        SpaceAuditActor, SpaceAuditKind, SpaceAuditSource, VerifiedSpaceAuditAppendAssertion,
    };
    use crate::space_operation_ledger::UploadSpaceOperationKind;
    use crate::upload::{UploadAuditKind, UploadEffect, UploadError, UploadOutcome};
    let (outcome, item) = upload.commit(lifecycle, snapshot, operation, verification, now)?;
    let UploadOutcome::Applied { effects } = outcome else {
        return Err(UploadError::InvalidState);
    };
    let item = item.ok_or(UploadError::InvalidState)?;
    // The fixture uses no provider-capacity reservation. Exactly the
    // app-quota conversion, item publication and audit must be present.
    if effects.len() < 3
        || !matches!(effects[0],UploadEffect::ConvertQuotaReservationToUsed{owner,item_id,bytes} if owner==upload.owner()&&item_id==upload.item_id()&&bytes==upload.quota_bytes())
        || !matches!(effects[1],UploadEffect::PublishItem{item_id,added_by,quota_bytes,epoch} if item_id==upload.item_id()&&added_by==upload.actor()&&quota_bytes==upload.quota_bytes()&&epoch==upload.epoch())
        || !matches!(effects[2],UploadEffect::Audit(ev) if ev.kind==UploadAuditKind::ItemAdded&&ev.space_id==upload.space_id()&&ev.item_id==upload.item_id()&&ev.actor==upload.actor()&&ev.occurred_at==now)
        || effects.len() > 4
        || effects.get(3).is_some_and(|ev| {
            !matches!(
                ev,
                UploadEffect::Notify {
                    kind: UploadAuditKind::ItemAdded,
                    ..
                }
            )
        })
    {
        return Err(UploadError::SnapshotMismatch);
    }
    let UploadEffect::Audit(event) = effects[2] else {
        return Err(UploadError::InvalidState);
    };
    let planned = audit
        .plan_append(
            VerifiedSpaceAuditAppendAssertion::from_server_verification(
                upload.space_id(),
                SpaceAuditSource::Upload(operation),
                SpaceAuditKind::Upload(UploadAuditKind::ItemAdded),
                SpaceAuditActor::Account(upload.actor()),
                Some(upload.item_id()),
                None,
                now,
                None,
                Some(event),
            ),
            now,
        )
        .map_err(|_| UploadError::InvalidState)?;
    if planned.sequence().is_none() {
        return Err(UploadError::InvalidState);
    }
    audit.commit_append(planned);
    record_fixture_upload_operation(
        upload,
        ledger,
        UploadSpaceOperationKind::Commit,
        operation,
        fingerprint,
        now,
    )
    .map_err(|_| UploadError::InvalidState)?;
    Ok(item)
}

/// Persisted fixture lease facts, distinct from the current expected binding.
pub struct FixtureLeaseStored {
    pub id: crate::ids::LeaseId,
    pub times: (UnixSeconds, UnixSeconds, UnixSeconds),
    pub generation: u64,
    pub previous: Vec<crate::ids::LeaseId>,
    pub epoch: crate::space::Epoch,
    pub policy_version: crate::lease::PolicyVersion,
    pub access_mode: crate::lease::AccessMode,
    pub space_deadline: Option<UnixSeconds>,
}

/// Rehydrate fixture lease from stored row and separately read view session.
/// # Errors
/// Invalid or mismatched lease record, clock or policy.
pub fn rehydrate_fixture_lease(
    expected: crate::lease::ExpectedLeaseBinding,
    stored: FixtureLeaseStored,
    now: UnixSeconds,
) -> Result<crate::lease::Lease, crate::lease::LeaseRehydrateError> {
    use crate::lease::{Lease, LeasePolicy, LeaseRecord, LeaseState, PresenceEvidence};
    let record = LeaseRecord::from_storage(
        stored.id,
        expected.session_id,
        expected.space_id,
        expected.account_id,
        expected.device_id,
        stored.times.0,
        stored.times.1,
        stored.times.2,
        expected.absolute_deadline,
        stored.epoch,
        stored.policy_version,
        stored.access_mode,
        stored.space_deadline,
        PresenceEvidence::NotRequired,
        LeaseState::Active,
        stored.generation,
        stored.previous,
    );
    let policy =
        LeasePolicy::cto().map_err(|_| crate::lease::LeaseRehydrateError::InvalidRecord)?;
    Lease::rehydrate(record, &expected, policy, now)
}

/// Rehydrate real fixture ticket ledger (not an in-memory counter) from
/// independently expected account/policy and exact records.
/// # Errors
/// Invalid historical ledger, binding, clock or policy.
pub fn rehydrate_fixture_access_tickets(
    record: crate::access_ticket::AccountAccessTicketsRecord,
    expected: crate::access_ticket::ExpectedAccessTicketsBinding,
    now: UnixSeconds,
) -> Result<crate::access_ticket::AccountAccessTickets, crate::access_ticket::AccessTicketError> {
    crate::access_ticket::AccountAccessTickets::rehydrate(record, expected, now)
}

#[path = "pg17_item_fixture.rs"]
pub mod item;

/// Persist the actual successful fixture lifecycle operation plus its audit
/// effects; no assertion is minted for a denied/no-change transition.
/// # Errors
/// Invalid domain transition or audit/operation ledger refusal.
#[allow(clippy::too_many_arguments)]
pub fn record_fixture_lifecycle(
    lifecycle: &crate::lifecycle::SpaceLifecycle,
    ledger: &mut crate::space_operation_ledger::SpaceOperationLedger,
    audit: &mut crate::space_audit_log::SpaceAuditLog,
    operation: crate::ids::LifecycleOperationId,
    kind: crate::space_operation_ledger::LifecycleSpaceOperationKind,
    fingerprint: crate::operation_ledger::OperationIntentFingerprint,
    transition: &crate::lifecycle::TransitionOutcome,
    now: UnixSeconds,
) -> Result<(), crate::space_operation_ledger::SpaceOperationLedgerError> {
    use crate::lifecycle::{
        LifecycleEffect, LifecycleEventKind, LifecycleOperationKind, RecordedOutcome,
        TransitionOutcome,
    };
    use crate::space_audit_log::{
        SpaceAuditActor, SpaceAuditKind, SpaceAuditSource, VerifiedSpaceAuditAppendAssertion,
    };
    use crate::space_operation_ledger::{
        LifecycleSpaceOperationKind as Kind, LifecycleSpaceRecordedOutcome, SpaceOperationFamily,
        SpaceOperationKind, SpaceOperationLedgerError, SpaceOperationLedgerOutcome,
        SpaceOperationRecordedOutcome, SpaceOperationTarget, VerifiedSpaceOperationRecordAssertion,
    };
    let invalid = SpaceOperationLedgerError::InvalidRecord;
    let TransitionOutcome::Applied { effects } = transition else {
        return Err(invalid);
    };
    let actor = match kind {
        Kind::RequestDelete | Kind::Recover | Kind::ChangeDeleteMode | Kind::ExtendSpace => {
            let last = lifecycle.to_record().last_operation().ok_or(invalid)?;
            let expected = if kind == Kind::RequestDelete {
                LifecycleOperationKind::RequestDelete
            } else if kind == Kind::Recover {
                LifecycleOperationKind::Recover
            } else if kind == Kind::ChangeDeleteMode {
                LifecycleOperationKind::ChangeDeleteMode
            } else {
                LifecycleOperationKind::ExtendSpace
            };
            if last.id != operation
                || last.kind != expected
                || last.outcome != RecordedOutcome::Applied
                || last.resulting_policy_version != lifecycle.policy_version()
            {
                return Err(invalid);
            }
            Some(last.actor.ok_or(invalid)?)
        }
        Kind::ObserveSpaceExpiry => {
            let last = lifecycle.to_record().last_operation().ok_or(invalid)?;
            if last.id != operation
                || last.kind != LifecycleOperationKind::ObserveSpaceExpiry
                || last.actor.is_some()
                || last.outcome != RecordedOutcome::Applied
                || last.resulting_policy_version != lifecycle.policy_version()
            {
                return Err(invalid);
            }
            None
        }
        Kind::SetCloudLock | Kind::ClearCloudLock => {
            let last = lifecycle.to_record().last_operation().ok_or(invalid)?;
            let expected = if kind == Kind::SetCloudLock {
                LifecycleOperationKind::SetCloudLock
            } else {
                LifecycleOperationKind::ClearCloudLock
            };
            if last.id != operation
                || last.kind != expected
                || last.actor.is_some()
                || last.outcome != RecordedOutcome::Applied
                || last.resulting_policy_version != lifecycle.policy_version()
            {
                return Err(invalid);
            }
            None
        }
        Kind::ObserveTime | Kind::ConfirmProviderDeletion => None,
        _ => return Err(invalid),
    };
    if lifecycle.last_event_at() != now {
        return Err(invalid);
    }
    let assertion = VerifiedSpaceOperationRecordAssertion::from_server_verification(
        lifecycle.space_id(),
        operation.as_uuid(),
        SpaceOperationFamily::Lifecycle,
        SpaceOperationKind::Lifecycle(kind),
        SpaceOperationTarget::Space(lifecycle.space_id()),
        actor,
        match kind {
            Kind::RequestDelete => Some(crate::sensitive_action::SensitiveAction::DeleteSpace {
                space: lifecycle.space_id(),
            }),
            Kind::ChangeDeleteMode => Some(
                crate::sensitive_action::SensitiveAction::ChangeSpaceConfiguration {
                    space: lifecycle.space_id(),
                },
            ),
            _ => None,
        },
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
    for effect in effects {
        if let LifecycleEffect::Audit(event) = effect {
            let assertion = VerifiedSpaceAuditAppendAssertion::from_server_verification(
                lifecycle.space_id(),
                SpaceAuditSource::Lifecycle(operation),
                SpaceAuditKind::Lifecycle(*event),
                actor.map_or(SpaceAuditActor::System, SpaceAuditActor::Account),
                None,
                None,
                now,
                None,
                None,
            );
            if *event == LifecycleEventKind::SpaceDeleted {
                if !effects.contains(&LifecycleEffect::DeleteAuditLog) {
                    return Err(invalid);
                }
                audit
                    .close_with_final_entry(assertion, now)
                    .map_err(|_| invalid)?;
            } else {
                audit.append(assertion, now).map_err(|_| invalid)?;
            }
        }
    }
    Ok(())
}

#[path = "pg17_system_departure_fixture.rs"]
pub mod system_departure;

#[path = "pg17_transfer_fixture.rs"]
pub mod transfer;

#[path = "pg17_transfer_commit_fixture.rs"]
pub mod transfer_commit;

#[path = "pg17_cloud_migration_fixture.rs"]
pub mod cloud_migration;

/// The native fixture reads and validates the stored lock aggregate.
pub fn rehydrate_fixture_account_lock(
    record: crate::account_lock::AccountAccountLockRecord,
    expected_account_id: crate::ids::AccountId,
) -> Result<crate::account_lock::AccountAccountLock, crate::account_lock::AccountLockError> {
    crate::account_lock::AccountAccountLock::rehydrate(record, expected_account_id)
}

/// Terminalize a live pending enrollment only from the exact freshly
/// applied domain lock, to be persisted with its authenticated source.
pub fn fixture_cancel_pending_for_lock(
    registry: &mut crate::device_registry::AccountDeviceRegistry,
    lock: &crate::account_lock::AccountAccountLock,
    operation_id: crate::ids::AccountLockOperationId,
    now: UnixSeconds,
) -> Result<bool, crate::device_registry::DeviceRegistryError> {
    let proof = lock
        .pending_cut(operation_id, now)
        .ok_or(crate::device_registry::DeviceRegistryError::AssertionMismatch)?;
    registry.cancel_pending_for_account_lock(&proof, now)
}
