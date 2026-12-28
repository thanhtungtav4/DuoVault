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
) -> Result<(), crate::lifecycle::LifecycleError> {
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
    if !matches!(out,TransitionOutcome::Applied{effects} if effects.as_slice()==expected) {
        return Err(LifecycleError::OperationConflict);
    }
    audit.commit_append(planned);
    Ok(())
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
