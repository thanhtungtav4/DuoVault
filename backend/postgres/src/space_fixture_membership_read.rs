//! Read the fixture-supported membership history under the independently
//! locked Space anchor. Unsupported lifecycle and audit families fail closed.
use crate::StoreError;
use duovault_domain::{
    ids::{
        AccountId, DeviceId, InviteId, ItemId, ItemOperationId, JoinAttemptId,
        LifecycleOperationId, MembershipOperationId, SpaceConfigOperationId, SpaceId, TransferId,
        UploadOperationId, WatermarkAliasId,
    },
    invite::UnixSeconds,
    item_deletion::ItemAuditKind,
    lease::PolicyVersion,
    lifecycle::{
        DeleteCause, DeleteMode, DeleteRequester, ExpectedLifecycleBinding, ExpiryBehavior,
        LastOperation, LifecycleEventKind, LifecycleOperationKind, LifecyclePhase,
        OperationParameters, OverLimit, PendingSourceDeletion, ProviderDeletionOutcome,
        ProviderProgress, RecipientCloudReadiness, RecordedOutcome, SpaceLifecycle, Transfer,
        TransferOrigin,
    },
    membership::{
        CurrentMember, DepartureCause, ExpectedMembershipBinding, LastDeparture, LeaveChoice,
        MembershipLastOperation, MembershipOperationFingerprint, MembershipRecordedOutcome,
        SpaceMembership, SystemDepartureCause,
    },
    pg17_space_fixture::{
        FixtureAuditHead, FixtureLifecycleStored, rehydrate_fixture_lifecycle,
        rehydrate_membership, rehydrate_open_audit,
    },
    quota::ByteCount,
    sensitive_action::ReauthenticationMethod,
    space::Epoch,
    space_audit_log::{
        ExpectedSpaceAuditLogBinding, SpaceAuditActor, SpaceAuditEntry, SpaceAuditKind,
        SpaceAuditLog, SpaceAuditLogPolicy, SpaceAuditOperationFingerprint, SpaceAuditSource,
    },
    space_config::SpaceConfigAuditKind,
    upload::UploadAuditKind,
};
use sqlx::{PgConnection, Row};
use uuid::Uuid;
const INVALID: StoreError = StoreError::InvalidStoredState;
fn id<T>(v: Uuid, ctor: impl FnOnce(Uuid) -> Option<T>) -> Result<T, StoreError> {
    ctor(v).ok_or(INVALID)
}
fn u(v: i64) -> Result<u64, StoreError> {
    u64::try_from(v).map_err(|_| INVALID)
}
fn epoch(v: i64) -> Result<Epoch, StoreError> {
    Epoch::from_raw(u32::try_from(v).map_err(|_| INVALID)?).ok_or(INVALID)
}
fn policy(v: i64) -> Result<PolicyVersion, StoreError> {
    Ok(PolicyVersion::new(u(v)?))
}

pub(crate) struct MembershipStateRows {
    pub(crate) lifecycle: SpaceLifecycle,
    pub(crate) membership: SpaceMembership,
    pub(crate) audit: SpaceAuditLog,
}

pub(crate) async fn load(
    conn: &mut PgConnection,
    space: SpaceId,
    owner: AccountId,
    now: UnixSeconds,
) -> Result<MembershipStateRows, StoreError> {
    let s = space.as_uuid();
    let a = sqlx::query("SELECT owner_account_id,epoch,policy_version,membership_version FROM app.spaces WHERE space_id=$1 FOR UPDATE")
        .bind(s).fetch_optional(&mut *conn).await?.ok_or(INVALID)?;
    if a.try_get::<Uuid, _>("owner_account_id")? != owner.as_uuid() {
        return Err(INVALID);
    }
    let e = epoch(a.try_get("epoch")?)?;
    let p = policy(a.try_get("policy_version")?)?;
    let m = sqlx::query("SELECT *,extract(epoch FROM last_event_at)::bigint AS event,extract(epoch FROM current_joined_at)::bigint AS joined,extract(epoch FROM last_departure_at)::bigint AS departed FROM app.space_memberships WHERE space_id=$1 FOR UPDATE")
        .bind(s).fetch_optional(&mut *conn).await?.ok_or(INVALID)?;
    let current = if let Some(account) = m.try_get::<Option<Uuid>, _>("current_account_id")? {
        Some(CurrentMember {
            account: id(account, AccountId::from_uuid)?,
            joined_at: UnixSeconds::new(m.try_get("joined")?),
            alias: id(
                m.try_get("current_watermark_alias_id")?,
                WatermarkAliasId::from_uuid,
            )?,
            invite_id: id(m.try_get("current_invite_id")?, InviteId::from_uuid)?,
            join_attempt_id: id(
                m.try_get("current_join_attempt_id")?,
                JoinAttemptId::from_uuid,
            )?,
        })
    } else {
        None
    };
    let departure =
        if let Some(account) = m.try_get::<Option<Uuid>, _>("last_departure_account_id")? {
            Some(LastDeparture {
                account: id(account, AccountId::from_uuid)?,
                alias: id(
                    m.try_get("last_departure_watermark_alias_id")?,
                    WatermarkAliasId::from_uuid,
                )?,
                invite_id: id(m.try_get("last_departure_invite_id")?, InviteId::from_uuid)?,
                join_attempt_id: id(
                    m.try_get("last_departure_join_attempt_id")?,
                    JoinAttemptId::from_uuid,
                )?,
                departed_at: UnixSeconds::new(m.try_get("departed")?),
                cause: match m.try_get::<String, _>("last_departure_cause")?.as_str() {
                    "revoked" => DepartureCause::Revoked,
                    "left_keep_items" => DepartureCause::LeftKeepItems,
                    "left_withdraw_own_items" => DepartureCause::LeftWithdrawOwnItems,
                    "system_space_recovered_after_deletion" => {
                        DepartureCause::System(SystemDepartureCause::SpaceRecoveredAfterDeletion)
                    }
                    "system_space_deleted" => {
                        DepartureCause::System(SystemDepartureCause::SpaceDeleted)
                    }
                    "system_ownership_transfer_committed" => {
                        DepartureCause::System(SystemDepartureCause::OwnershipTransferCommitted)
                    }
                    _ => return Err(INVALID),
                },
            })
        } else {
            None
        };
    let event = UnixSeconds::new(m.try_get("event")?);
    let generation = u(m.try_get("generation")?)?;
    if generation != u(a.try_get("membership_version")?)? {
        return Err(INVALID);
    }
    let operation = if let Some(kind) = m.try_get::<Option<String>, _>("last_operation_kind")? {
        let owner = id(
            m.try_get("last_operation_owner_account_id")?,
            AccountId::from_uuid,
        )?;
        let member = id(
            m.try_get("last_operation_member_account_id")?,
            AccountId::from_uuid,
        )?;
        let device = id(m.try_get("last_operation_device_id")?, DeviceId::from_uuid)?;
        let invite_id = id(m.try_get("last_operation_invite_id")?, InviteId::from_uuid)?;
        let join_attempt_id = id(
            m.try_get("last_operation_join_attempt_id")?,
            JoinAttemptId::from_uuid,
        )?;
        let alias = id(
            m.try_get("last_operation_watermark_alias_id")?,
            WatermarkAliasId::from_uuid,
        )?;
        let base_epoch = epoch(m.try_get("last_operation_base_epoch")?)?;
        let base_policy_version = policy(m.try_get("last_operation_base_policy_version")?)?;
        let expected_epoch = epoch(m.try_get("last_operation_expected_epoch")?)?;
        let expected_policy_version = policy(m.try_get("last_operation_expected_policy_version")?)?;
        let (fingerprint, outcome) = match kind.as_str() {
            "join" => (
                MembershipOperationFingerprint::Join {
                    owner,
                    owner_device_id: device,
                    member,
                    invite_id,
                    join_attempt_id,
                    alias,
                    base_epoch,
                    base_policy_version,
                    expected_epoch,
                    expected_policy_version,
                },
                MembershipRecordedOutcome::Joined,
            ),
            "revoke" => (
                MembershipOperationFingerprint::Revoke {
                    owner,
                    owner_device_id: device,
                    member,
                    invite_id,
                    join_attempt_id,
                    alias,
                    base_epoch,
                    base_policy_version,
                    expected_epoch,
                    expected_policy_version,
                    method: match m
                        .try_get::<String, _>("last_operation_reauth_method")?
                        .as_str()
                    {
                        "vault_password" => ReauthenticationMethod::VaultPassword,
                        "biometric_current_set" => ReauthenticationMethod::BiometricCurrentSet,
                        _ => return Err(INVALID),
                    },
                },
                MembershipRecordedOutcome::Revoked,
            ),
            "leave" => (
                MembershipOperationFingerprint::Leave {
                    owner,
                    member,
                    member_device_id: device,
                    invite_id,
                    join_attempt_id,
                    alias,
                    base_epoch,
                    base_policy_version,
                    expected_epoch,
                    expected_policy_version,
                    choice: match m
                        .try_get::<String, _>("last_operation_leave_choice")?
                        .as_str()
                    {
                        "keep_items" => LeaveChoice::KeepItems,
                        "withdraw_own_items" => LeaveChoice::WithdrawOwnItems,
                        _ => return Err(INVALID),
                    },
                },
                MembershipRecordedOutcome::Left,
            ),
            "system_departure" => (
                MembershipOperationFingerprint::SystemDeparture {
                    owner,
                    member,
                    member_device_id: device,
                    invite_id,
                    join_attempt_id,
                    alias,
                    base_epoch,
                    base_policy_version,
                    expected_epoch,
                    expected_policy_version,
                    cause: match m
                        .try_get::<String, _>("last_operation_system_cause")?
                        .as_str()
                    {
                        "space_recovered_after_deletion" => {
                            SystemDepartureCause::SpaceRecoveredAfterDeletion
                        }
                        "space_deleted" => SystemDepartureCause::SpaceDeleted,
                        "ownership_transfer_committed" => {
                            SystemDepartureCause::OwnershipTransferCommitted
                        }
                        _ => return Err(INVALID),
                    },
                    choice: match m
                        .try_get::<String, _>("last_operation_leave_choice")?
                        .as_str()
                    {
                        "keep_items" => LeaveChoice::KeepItems,
                        _ => return Err(INVALID),
                    },
                },
                MembershipRecordedOutcome::SystemDepartureRecorded,
            ),
            _ => return Err(INVALID),
        };
        Some(MembershipLastOperation {
            id: id(
                m.try_get("last_operation_id")?,
                MembershipOperationId::from_uuid,
            )?,
            fingerprint,
            outcome,
            recorded_at: event,
        })
    } else {
        None
    };
    let member = current.map(|c| c.account);
    let membership = rehydrate_membership(
        &ExpectedMembershipBinding {
            space_id: space,
            owner,
            current_member: member,
            epoch: e,
            policy_version: p,
        },
        current,
        departure,
        generation,
        event,
        operation,
    )
    .map_err(|_| INVALID)?;
    let l=sqlx::query("SELECT *,extract(epoch FROM last_event_at)::bigint AS event,extract(epoch FROM recovery_requested_at)::bigint AS requested,extract(epoch FROM recovery_deadline)::bigint AS deadline,extract(epoch FROM deleted_at)::bigint AS deleted,extract(epoch FROM transfer_requested_at)::bigint AS transfer_requested,extract(epoch FROM last_param_expiry_deadline)::bigint AS expiry_param,extract(epoch FROM last_param_new_deadline)::bigint AS extension_param,extract(epoch FROM copy_started_at)::bigint AS copy_started,extract(epoch FROM over_limit_since)::bigint AS limit_since,extract(epoch FROM over_limit_resolve_by)::bigint AS limit_resolve,required_copy_total_bytes::bigint AS copy_total,last_param_readiness_available_bytes::bigint AS readiness_available,last_param_readiness_required_bytes::bigint AS readiness_required,last_param_commit_total_bytes::bigint AS commit_total,last_param_commit_used_after_bytes::bigint AS commit_used,last_param_commit_limit_bytes::bigint AS commit_limit,provider_progress_total_bytes::bigint AS progress_total,provider_progress_deleted_bytes::bigint AS progress_deleted FROM app.space_lifecycles WHERE space_id=$1 AND phase_kind IN('open','recovery_hold','delete_pending_provider','deleted','transfer_waiting','transfer_copying') AND retained_copy_transfer_id IS NULL AND retained_source_transfer_id IS NULL AND retained_provider_until IS NULL FOR UPDATE")
        .bind(s).fetch_optional(&mut *conn).await?.ok_or(INVALID)?;
    if l.try_get::<Uuid, _>("owner_account_id")? != owner.as_uuid()
        || l.try_get::<Option<Uuid>, _>("member_account_id")? != member.map(AccountId::as_uuid)
        || epoch(l.try_get("epoch")?)? != e
        || policy(l.try_get("policy_version")?)? != p
    {
        return Err(INVALID);
    }
    let last = if let Some(kind) = l.try_get::<Option<String>, _>("last_operation_kind")? {
        let outcome = match l.try_get::<String, _>("last_operation_outcome")?.as_str() {
            "applied" => RecordedOutcome::Applied,
            "no_change" if kind == "set_security_lock" => RecordedOutcome::NoChange,
            _ => return Err(INVALID),
        };
        let actor = l
            .try_get::<Option<Uuid>, _>("last_operation_actor_account_id")?
            .map(|v| id(v, AccountId::from_uuid))
            .transpose()?;
        let mut member_param = l
            .try_get::<Option<Uuid>, _>("last_param_member_account_id")?
            .map(|v| id(v, AccountId::from_uuid))
            .transpose()?;
        // Legacy 0017 recover matrix requires the explicit column NULL.
        // The current domain's removed-member parameter is reconstructed
        // only from the immutable, paired system-departure receipt.
        if kind == "recover" {
            if member_param.is_some() {
                return Err(INVALID);
            }
            let paired:Option<Uuid>=sqlx::query_scalar(
                "SELECT member_account_id FROM app.space_fixture_system_departure_refs WHERE space_id=$1 AND lifecycle_operation_id=$2 AND cause='space_recovered_after_deletion'"
            ).bind(s).bind(l.try_get::<Uuid,_>("last_operation_id")?).fetch_optional(&mut *conn).await?;
            member_param = paired.map(|v| id(v, AccountId::from_uuid)).transpose()?;
        }
        Some(LastOperation {
            id: id(
                l.try_get("last_operation_id")?,
                LifecycleOperationId::from_uuid,
            )?,
            kind: match kind.as_str() {
                "member_joined" => LifecycleOperationKind::MemberJoined,
                "member_departed" => LifecycleOperationKind::MemberDeparted,
                "set_security_lock" => LifecycleOperationKind::SetSecurityLock,
                "request_delete" => LifecycleOperationKind::RequestDelete,
                "recover" => LifecycleOperationKind::Recover,
                "request_transfer" => LifecycleOperationKind::RequestTransfer,
                "cancel_transfer" => LifecycleOperationKind::CancelTransfer,
                "begin_transfer_copy" => LifecycleOperationKind::BeginTransferCopy,
                "commit_transfer" => LifecycleOperationKind::CommitTransfer,
                "observe_space_expiry" => LifecycleOperationKind::ObserveSpaceExpiry,
                "set_cloud_lock" => LifecycleOperationKind::SetCloudLock,
                "clear_cloud_lock" => LifecycleOperationKind::ClearCloudLock,
                "change_delete_mode" => LifecycleOperationKind::ChangeDeleteMode,
                "extend_space" => LifecycleOperationKind::ExtendSpace,
                _ => return Err(INVALID),
            },
            actor,
            parameters: match kind.as_str() {
                "request_transfer" => OperationParameters::Transfer {
                    transfer_id: id(
                        l.try_get::<Uuid, _>("last_param_transfer_id")?,
                        TransferId::from_uuid,
                    )?,
                },
                "begin_transfer_copy" => OperationParameters::BeginCopy {
                    readiness: RecipientCloudReadiness::Ready {
                        available: ByteCount::new(u(l.try_get("readiness_available")?)?),
                        required: ByteCount::new(u(l.try_get("readiness_required")?)?),
                    },
                },
                "commit_transfer" => OperationParameters::Commit {
                    transfer_id: id(l.try_get("last_param_transfer_id")?, TransferId::from_uuid)?,
                    total: ByteCount::new(u(l.try_get("commit_total")?)?),
                    used_after: ByteCount::new(u(l.try_get("commit_used")?)?),
                    limit: ByteCount::new(u(l.try_get("commit_limit")?)?),
                    owned_spaces_before_transfer: u32::try_from(
                        l.try_get::<i64, _>("last_param_commit_owned_spaces_before")?,
                    )
                    .map_err(|_| INVALID)?,
                    max_owned_spaces: u32::try_from(
                        l.try_get::<i64, _>("last_param_commit_max_owned_spaces")?,
                    )
                    .map_err(|_| INVALID)?,
                },
                "change_delete_mode" => OperationParameters::DeleteMode {
                    mode: match l.try_get::<String, _>("last_param_delete_mode")?.as_str() {
                        "immediate" => DeleteMode::Immediate,
                        "recovery_24h" => DeleteMode::Recovery24h,
                        _ => return Err(INVALID),
                    },
                },
                "set_cloud_lock" | "clear_cloud_lock" => OperationParameters::CloudPolicy {
                    state: match l
                        .try_get::<String, _>("last_param_cloud_policy_state")?
                        .as_str()
                    {
                        "locked" => duovault_domain::lifecycle::CloudPolicyState::Locked,
                        "restored" => duovault_domain::lifecycle::CloudPolicyState::Restored,
                        _ => return Err(INVALID),
                    },
                },
                "extend_space" => OperationParameters::Extend {
                    new_deadline: UnixSeconds::new(l.try_get("extension_param")?),
                },
                "observe_space_expiry" => OperationParameters::Expiry {
                    deadline: UnixSeconds::new(l.try_get("expiry_param")?),
                    behavior: match l
                        .try_get::<String, _>("last_param_expiry_behavior")?
                        .as_str()
                    {
                        "cease_access" => ExpiryBehavior::CeaseAccess,
                        "delete_space" => ExpiryBehavior::DeleteSpace,
                        _ => return Err(INVALID),
                    },
                },
                _ => member_param.map_or(OperationParameters::None, |member| {
                    OperationParameters::Member { member }
                }),
            },
            outcome,
            resulting_policy_version: policy(
                l.try_get("last_operation_resulting_policy_version")?,
            )?,
        })
    } else {
        None
    };
    let cause = || -> Result<DeleteCause, StoreError> {
        match l.try_get::<String, _>("delete_cause")?.as_str() {
            "requested" => Ok(DeleteCause::Requested),
            "space_expiry" => Ok(DeleteCause::SpaceExpiry),
            "account_closure_delete" => Ok(DeleteCause::AccountClosureDelete),
            "transfer_timeout" => Ok(DeleteCause::TransferTimeout),
            _ => Err(INVALID),
        }
    };
    let requester = || -> Result<DeleteRequester, StoreError> {
        match l.try_get::<String, _>("delete_requester")?.as_str() {
            "owner" => Ok(DeleteRequester::Owner),
            "member" => Ok(DeleteRequester::Member),
            "system" => Ok(DeleteRequester::System),
            _ => Err(INVALID),
        }
    };
    let phase = match l.try_get::<String, _>("phase_kind")?.as_str() {
        "open" => LifecyclePhase::Open,
        "transfer_waiting" => LifecyclePhase::TransferWaiting {
            transfer: Transfer {
                id: id(l.try_get::<Uuid, _>("transfer_id")?, TransferId::from_uuid)?,
                from_owner: owner,
                to_member: id(
                    l.try_get::<Uuid, _>("transfer_to_member_account_id")?,
                    AccountId::from_uuid,
                )?,
                requested_at: UnixSeconds::new(l.try_get("transfer_requested")?),
            },
        },
        "transfer_copying" => {
            if l.try_get::<String, _>("transfer_origin")? != "voluntary" {
                return Err(INVALID);
            }
            LifecyclePhase::TransferCopying {
                transfer: Transfer {
                    id: id(l.try_get("transfer_id")?, TransferId::from_uuid)?,
                    from_owner: owner,
                    to_member: id(
                        l.try_get("transfer_to_member_account_id")?,
                        AccountId::from_uuid,
                    )?,
                    requested_at: UnixSeconds::new(l.try_get("transfer_requested")?),
                },
                origin: TransferOrigin::Voluntary,
                copy_started_at: UnixSeconds::new(l.try_get("copy_started")?),
                closure_deadline: None,
                required_copy_total: ByteCount::new(u(l.try_get("copy_total")?)?),
            }
        }
        "recovery_hold" => LifecyclePhase::RecoveryHold {
            cause: cause()?,
            requested_by: requester()?,
            requested_at: UnixSeconds::new(l.try_get("requested")?),
            deadline: UnixSeconds::new(l.try_get("deadline")?),
            member_present_at_request: l.try_get("recovery_member_present")?,
        },
        "delete_pending_provider" => LifecyclePhase::DeletePendingProvider {
            cause: cause()?,
            requested_by: requester()?,
            provider_progress: match (
                l.try_get::<Option<i64>, _>("progress_total")?,
                l.try_get::<Option<i64>, _>("progress_deleted")?,
            ) {
                (None, None) => None,
                (Some(total), Some(deleted)) => Some(ProviderProgress {
                    total: ByteCount::new(u(total)?),
                    deleted: ByteCount::new(u(deleted)?),
                }),
                _ => return Err(INVALID),
            },
            definitive_failure: l.try_get("provider_definitive_failure")?,
        },
        "deleted" => LifecyclePhase::Deleted {
            cause: cause()?,
            deleted_at: UnixSeconds::new(l.try_get("deleted")?),
        },
        _ => return Err(INVALID),
    };
    let provider_failure = match l
        .try_get::<Option<String>, _>("provider_failure_kind")?
        .as_deref()
    {
        None => None,
        Some("definitive_failure") => Some(ProviderDeletionOutcome::DefinitiveFailure),
        Some("temporary_failure") => Some(ProviderDeletionOutcome::TemporaryFailure),
        _ => return Err(INVALID),
    };
    let lifecycle = rehydrate_fixture_lifecycle(
        &ExpectedLifecycleBinding {
            space_id: space,
            owner,
            member,
            epoch: e,
            policy_version: p,
        },
        FixtureLifecycleStored {
            delete_mode: match l.try_get::<String, _>("delete_mode")?.as_str() {
                "immediate" => DeleteMode::Immediate,
                "recovery_24h" => DeleteMode::Recovery24h,
                _ => return Err(INVALID),
            },
            phase,
            security_lock: l.try_get("security_lock")?,
            cloud_lock: l.try_get("cloud_quota_policy_lock")?,
            over_limit: l
                .try_get::<Option<i64>, _>("limit_since")?
                .map(|since| -> Result<_, StoreError> {
                    Ok(OverLimit {
                        since: UnixSeconds::new(since),
                        resolve_by: UnixSeconds::new(l.try_get("limit_resolve")?),
                        overdue_noted: l.try_get("over_limit_overdue_noted")?,
                    })
                })
                .transpose()?,
            pending_source: l
                .try_get::<Option<Uuid>, _>("pending_source_transfer_id")?
                .map(|v| -> Result<_, StoreError> {
                    Ok(PendingSourceDeletion {
                        transfer_id: id(v, TransferId::from_uuid)?,
                        former_owner: id(
                            l.try_get("pending_source_former_owner_account_id")?,
                            AccountId::from_uuid,
                        )?,
                        failure_noted: l.try_get("pending_source_failure_noted")?,
                    })
                })
                .transpose()?,
            last_confirmed_source: l
                .try_get::<Option<Uuid>, _>("last_source_deletion_confirmed_transfer_id")?
                .map(|v| id(v, TransferId::from_uuid))
                .transpose()?,
            expired: l.try_get("expired_awaiting_extension")?,
            generation: u(l.try_get("generation")?)?,
            last: UnixSeconds::new(l.try_get("event")?),
            operation: last,
            provider_failure,
        },
        now,
    )
    .map_err(|_| INVALID)?;
    let audit = load_audit(conn, space, now).await?;
    Ok(MembershipStateRows {
        lifecycle,
        membership,
        audit,
    })
}

fn migration_audit_kind(
    kind: &str,
    mode: Option<&str>,
    aborter: Option<&str>,
    cleanup: Option<&str>,
) -> Result<duovault_domain::space_cloud_migration::SpaceCloudMigrationAuditKind, StoreError> {
    use duovault_domain::space_cloud_migration::{
        MigrationAborter, MigrationCleanupKind, SpaceCloudMigrationAuditKind as K,
        SpaceCloudMigrationMode,
    };
    match (kind, mode, aborter, cleanup) {
        ("migration_begun", Some("manual"), None, None) => Ok(K::Begun {
            mode: SpaceCloudMigrationMode::Manual,
        }),
        ("migration_aborted", None, Some("owner"), None) => Ok(K::Aborted {
            by: MigrationAborter::Owner,
        }),
        ("migration_cleanup_confirmed", None, None, Some("partial_destination_copy")) => {
            Ok(K::CleanupConfirmed {
                kind: MigrationCleanupKind::PartialDestinationCopy,
            })
        }
        _ => Err(INVALID),
    }
}
async fn load_audit(
    conn: &mut PgConnection,
    space: SpaceId,
    now: UnixSeconds,
) -> Result<SpaceAuditLog, StoreError> {
    let s = space.as_uuid();
    let h=sqlx::query("SELECT *,extract(epoch FROM created_at)::bigint AS created,extract(epoch FROM last_occurred_at)::bigint AS last_at,extract(epoch FROM last_operation_recorded_at)::bigint AS recorded,extract(epoch FROM last_operation_recovery_deadline)::bigint AS recovery FROM app.space_audit_logs WHERE space_id=$1 AND phase='open' AND purged_count=0 AND first_sequence=1 AND last_operation_kind='append' FOR UPDATE").bind(s).fetch_optional(&mut *conn).await?.ok_or(INVALID)?;
    let rows=sqlx::query("SELECT *,extract(epoch FROM occurred_at)::bigint AS occurred,extract(epoch FROM recovery_deadline)::bigint AS recovery FROM app.space_audit_log_entries WHERE space_id=$1 ORDER BY sequence").bind(s).fetch_all(&mut *conn).await?;
    let mut entries = Vec::with_capacity(rows.len());
    for r in rows {
        let op = r.try_get::<Uuid, _>("source_operation_id")?;
        let (source, kind) = match (
            r.try_get::<String, _>("source_kind")?.as_str(),
            r.try_get::<String, _>("kind")?.as_str(),
        ) {
            ("config", "space_created") => (
                SpaceAuditSource::Config(id(op, SpaceConfigOperationId::from_uuid)?),
                SpaceAuditKind::Config(SpaceConfigAuditKind::SpaceCreated),
            ),
            ("lifecycle", kind) => (
                SpaceAuditSource::Lifecycle(id(op, LifecycleOperationId::from_uuid)?),
                SpaceAuditKind::Lifecycle(lifecycle_kind(kind)?),
            ),
            ("item", kind) => (
                SpaceAuditSource::Item(id(op, ItemOperationId::from_uuid)?),
                SpaceAuditKind::Item(item_kind(kind)?),
            ),
            ("migration", kind) => {
                let mode = r.try_get::<Option<String>, _>("migration_mode")?;
                let aborter = r.try_get::<Option<String>, _>("aborter")?;
                let cleanup = r.try_get::<Option<String>, _>("cleanup_kind")?;
                if r.try_get::<Option<String>, _>("failure_cause")?.is_some()
                    || r.try_get::<Option<String>, _>("authorization_lost_side")?
                        .is_some()
                {
                    return Err(INVALID);
                }
                let k = migration_audit_kind(
                    kind,
                    mode.as_deref(),
                    aborter.as_deref(),
                    cleanup.as_deref(),
                )?;
                (
                    SpaceAuditSource::Migration(id(
                        op,
                        duovault_domain::ids::SpaceCloudMigrationOperationId::from_uuid,
                    )?),
                    SpaceAuditKind::Migration(k),
                )
            }
            ("upload", "item_added") => (
                SpaceAuditSource::Upload(id(op, UploadOperationId::from_uuid)?),
                SpaceAuditKind::Upload(UploadAuditKind::ItemAdded),
            ),
            _ => return Err(INVALID),
        };
        let actor = match r.try_get::<String, _>("actor_kind")?.as_str() {
            "account" => {
                SpaceAuditActor::Account(id(r.try_get("actor_account_id")?, AccountId::from_uuid)?)
            }
            "system" => SpaceAuditActor::System,
            _ => return Err(INVALID),
        };
        let item_id = r
            .try_get::<Option<Uuid>, _>("item_id")?
            .map(|v| id(v, ItemId::from_uuid))
            .transpose()?;
        if item_id.is_some()
            != matches!(
                source,
                SpaceAuditSource::Upload(_) | SpaceAuditSource::Item(_)
            )
        {
            return Err(INVALID);
        }
        entries.push(SpaceAuditEntry {
            sequence: u(r.try_get("sequence")?)?,
            source,
            kind,
            actor,
            item_id,
            recovery_deadline: r
                .try_get::<Option<i64>, _>("recovery")?
                .map(UnixSeconds::new),
            occurred_at: UnixSeconds::new(r.try_get("occurred")?),
        });
    }
    let last = entries.last().ok_or(INVALID)?;
    let sequence = u(h.try_get("last_sequence")?)?;
    let generation = u(h.try_get("generation")?)?;
    let recorded = UnixSeconds::new(h.try_get("recorded")?);
    let (source_kind, kind, op) = match (last.source, last.kind) {
        (
            SpaceAuditSource::Config(id),
            SpaceAuditKind::Config(SpaceConfigAuditKind::SpaceCreated),
        ) => ("config", "space_created", id.as_uuid()),
        (SpaceAuditSource::Lifecycle(id), SpaceAuditKind::Lifecycle(kind)) => {
            ("lifecycle", lifecycle_label(kind), id.as_uuid())
        }
        (SpaceAuditSource::Item(id), SpaceAuditKind::Item(kind)) => {
            ("item", item_label(kind), id.as_uuid())
        }
        (SpaceAuditSource::Migration(id), SpaceAuditKind::Migration(kind)) => {
            use duovault_domain::space_cloud_migration::SpaceCloudMigrationAuditKind as K;
            let name = match kind {
                K::Begun { .. } => "migration_begun",
                K::Aborted { .. } => "migration_aborted",
                K::CleanupConfirmed { .. } => "migration_cleanup_confirmed",
                _ => return Err(INVALID),
            };
            let mode = h.try_get::<Option<String>, _>("last_operation_migration_mode")?;
            let aborter = h.try_get::<Option<String>, _>("last_operation_aborter")?;
            let cleanup = h.try_get::<Option<String>, _>("last_operation_cleanup_kind")?;
            if migration_audit_kind(
                name,
                mode.as_deref(),
                aborter.as_deref(),
                cleanup.as_deref(),
            )? != kind
                || h.try_get::<Option<String>, _>("last_operation_failure_cause")?
                    .is_some()
                || h.try_get::<Option<String>, _>("last_operation_authorization_lost_side")?
                    .is_some()
            {
                return Err(INVALID);
            }
            ("migration", name, id.as_uuid())
        }
        (SpaceAuditSource::Upload(id), SpaceAuditKind::Upload(UploadAuditKind::ItemAdded)) => {
            ("upload", "item_added", id.as_uuid())
        }
        _ => return Err(INVALID),
    };
    let (actor_kind, actor_id) = match last.actor {
        SpaceAuditActor::Account(a) => ("account", Some(a.as_uuid())),
        SpaceAuditActor::System => ("system", None),
    };
    if h.try_get::<Uuid, _>("last_operation_id")? != op
        || h.try_get::<String, _>("last_operation_source_kind")? != source_kind
        || h.try_get::<String, _>("last_operation_entry_kind")? != kind
        || h.try_get::<String, _>("last_operation_actor_kind")? != actor_kind
        || h.try_get::<Option<Uuid>, _>("last_operation_actor_account_id")? != actor_id
        || h.try_get::<Option<Uuid>, _>("last_operation_item_id")?
            != last.item_id.map(ItemId::as_uuid)
        || u(h.try_get("last_operation_sequence")?)? != last.sequence
        || h.try_get::<Option<i64>, _>("recovery")?
            .map(UnixSeconds::new)
            != last.recovery_deadline
        || recorded != last.occurred_at
    {
        return Err(INVALID);
    }
    let fingerprint = SpaceAuditOperationFingerprint::Append {
        source: last.source,
        kind: last.kind,
        actor: last.actor,
        item_id: last.item_id,
        recovery_deadline: last.recovery_deadline,
        occurred_at: recorded,
        sequence: last.sequence,
        resulting_generation: generation,
    };
    rehydrate_open_audit(
        ExpectedSpaceAuditLogBinding {
            space_id: space,
            policy: SpaceAuditLogPolicy {
                max_tracked_entries: u(h.try_get("max_tracked_entries")?)?,
            },
        },
        entries,
        FixtureAuditHead {
            last_sequence: sequence,
            created: UnixSeconds::new(h.try_get("created")?),
            last: UnixSeconds::new(h.try_get("last_at")?),
            generation,
            operation: fingerprint,
        },
        now,
    )
    .map_err(|_| INVALID)
}

fn lifecycle_kind(s: &str) -> Result<LifecycleEventKind, StoreError> {
    use LifecycleEventKind::*;
    Ok(match s {
        "member_joined" => MemberJoined,
        "member_departed" => MemberDeparted,
        "security_lock_set" => SecurityLockSet,
        "delete_requested" => DeleteRequested,
        "space_recovered" => SpaceRecovered,
        "transfer_requested" => TransferRequested,
        "transfer_cancelled" => TransferCancelled,
        "transfer_copy_started" => TransferCopyStarted,
        "transfer_committed" => TransferCommitted,
        "over_limit_started" => OverLimitStarted,
        "source_deletion_confirmed" => SourceDeletionConfirmed,
        "source_deletion_failed" => SourceDeletionFailed,
        "space_expired_access_ceased" => SpaceExpiredAccessCeased,
        "cloud_lock_set" => CloudLockSet,
        "cloud_lock_cleared" => CloudLockCleared,
        "delete_mode_changed" => DeleteModeChanged,
        "space_extended" => SpaceExtended,
        "provider_deletion_started" => ProviderDeletionStarted,
        "provider_deletion_progress" => ProviderDeletionProgress,
        "provider_deletion_failed" => ProviderDeletionFailed,
        _ => return Err(INVALID),
    })
}
pub(crate) fn lifecycle_label(k: LifecycleEventKind) -> &'static str {
    use LifecycleEventKind::*;
    match k {
        MemberJoined => "member_joined",
        MemberDeparted => "member_departed",
        SecurityLockSet => "security_lock_set",
        DeleteRequested => "delete_requested",
        SpaceRecovered => "space_recovered",
        TransferRequested => "transfer_requested",
        TransferCancelled => "transfer_cancelled",
        TransferCopyStarted => "transfer_copy_started",
        TransferCommitted => "transfer_committed",
        OverLimitStarted => "over_limit_started",
        SourceDeletionConfirmed => "source_deletion_confirmed",
        SourceDeletionFailed => "source_deletion_failed",
        SpaceExpiredAccessCeased => "space_expired_access_ceased",
        CloudLockSet => "cloud_lock_set",
        CloudLockCleared => "cloud_lock_cleared",
        DeleteModeChanged => "delete_mode_changed",
        SpaceExtended => "space_extended",
        ProviderDeletionStarted => "provider_deletion_started",
        ProviderDeletionProgress => "provider_deletion_progress",
        ProviderDeletionFailed => "provider_deletion_failed",
        SpaceDeleted => "space_deleted",
        _ => "unsupported",
    }
}
fn item_kind(s: &str) -> Result<ItemAuditKind, StoreError> {
    use ItemAuditKind::*;
    Ok(match s {
        "item_deletion_requested" => DeletionRequested,
        "item_restored" => Restored,
        "item_provider_deletion_started" => ProviderDeletionStarted,
        "item_provider_deletion_progress" => ProviderDeletionProgress,
        "item_provider_deletion_failed" => ProviderDeletionFailed,
        "item_deletion_completed" => DeletionCompleted,
        _ => return Err(INVALID),
    })
}
fn item_label(k: ItemAuditKind) -> &'static str {
    use ItemAuditKind::*;
    match k {
        DeletionRequested => "item_deletion_requested",
        Restored => "item_restored",
        ProviderDeletionStarted => "item_provider_deletion_started",
        ProviderDeletionProgress => "item_provider_deletion_progress",
        ProviderDeletionFailed => "item_provider_deletion_failed",
        DeletionCompleted => "item_deletion_completed",
    }
}
