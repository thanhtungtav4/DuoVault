//! Read the fixture-supported membership history under the independently
//! locked Space anchor. Unsupported lifecycle and audit families fail closed.
use crate::StoreError;
use duovault_domain::{
    ids::{
        AccountId, DeviceId, InviteId, ItemId, JoinAttemptId, LifecycleOperationId,
        MembershipOperationId, SpaceConfigOperationId, SpaceId, UploadOperationId,
        WatermarkAliasId,
    },
    invite::UnixSeconds,
    lease::PolicyVersion,
    lifecycle::{
        DeleteMode, ExpectedLifecycleBinding, LastOperation, LifecycleEventKind,
        LifecycleOperationKind, OperationParameters, RecordedOutcome, SpaceLifecycle,
    },
    membership::{
        CurrentMember, DepartureCause, ExpectedMembershipBinding, LastDeparture, LeaveChoice,
        MembershipLastOperation, MembershipOperationFingerprint, MembershipRecordedOutcome,
        SpaceMembership,
    },
    pg17_space_fixture::{
        FixtureAuditHead, rehydrate_membership, rehydrate_open_audit, rehydrate_open_lifecycle,
    },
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
    let l=sqlx::query("SELECT *,extract(epoch FROM last_event_at)::bigint AS event FROM app.space_lifecycles WHERE space_id=$1 AND phase_kind='open' AND NOT cloud_quota_policy_lock AND over_limit_since IS NULL AND NOT expired_awaiting_extension AND pending_source_transfer_id IS NULL AND retained_copy_transfer_id IS NULL AND retained_source_transfer_id IS NULL AND retained_provider_until IS NULL AND last_source_deletion_confirmed_transfer_id IS NULL AND provider_failure_kind IS NULL FOR UPDATE")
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
        if l.try_get::<Option<Uuid>, _>("last_operation_actor_account_id")?
            .is_some()
        {
            return Err(INVALID);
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
                _ => return Err(INVALID),
            },
            actor: None,
            parameters: if kind == "set_security_lock" {
                if l.try_get::<Option<Uuid>, _>("last_param_member_account_id")?
                    .is_some()
                {
                    return Err(INVALID);
                }
                OperationParameters::None
            } else {
                OperationParameters::Member {
                    member: id(
                        l.try_get("last_param_member_account_id")?,
                        AccountId::from_uuid,
                    )?,
                }
            },
            outcome,
            resulting_policy_version: policy(
                l.try_get("last_operation_resulting_policy_version")?,
            )?,
        })
    } else {
        None
    };
    let lifecycle = rehydrate_open_lifecycle(
        &ExpectedLifecycleBinding {
            space_id: space,
            owner,
            member,
            epoch: e,
            policy_version: p,
        },
        match l.try_get::<String, _>("delete_mode")?.as_str() {
            "immediate" => DeleteMode::Immediate,
            "recovery_24h" => DeleteMode::Recovery24h,
            _ => return Err(INVALID),
        },
        l.try_get("security_lock")?,
        u(l.try_get("generation")?)?,
        UnixSeconds::new(l.try_get("event")?),
        last,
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

async fn load_audit(
    conn: &mut PgConnection,
    space: SpaceId,
    now: UnixSeconds,
) -> Result<SpaceAuditLog, StoreError> {
    let s = space.as_uuid();
    let h=sqlx::query("SELECT *,extract(epoch FROM created_at)::bigint AS created,extract(epoch FROM last_occurred_at)::bigint AS last_at,extract(epoch FROM last_operation_recorded_at)::bigint AS recorded FROM app.space_audit_logs WHERE space_id=$1 AND phase='open' AND purged_count=0 AND first_sequence=1 AND last_operation_kind='append' FOR UPDATE").bind(s).fetch_optional(&mut *conn).await?.ok_or(INVALID)?;
    let rows=sqlx::query("SELECT *,extract(epoch FROM occurred_at)::bigint AS occurred FROM app.space_audit_log_entries WHERE space_id=$1 ORDER BY sequence").bind(s).fetch_all(&mut *conn).await?;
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
            ("lifecycle", "member_joined") => (
                SpaceAuditSource::Lifecycle(id(op, LifecycleOperationId::from_uuid)?),
                SpaceAuditKind::Lifecycle(LifecycleEventKind::MemberJoined),
            ),
            ("lifecycle", "member_departed") => (
                SpaceAuditSource::Lifecycle(id(op, LifecycleOperationId::from_uuid)?),
                SpaceAuditKind::Lifecycle(LifecycleEventKind::MemberDeparted),
            ),
            ("lifecycle", "security_lock_set") => (
                SpaceAuditSource::Lifecycle(id(op, LifecycleOperationId::from_uuid)?),
                SpaceAuditKind::Lifecycle(LifecycleEventKind::SecurityLockSet),
            ),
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
        if item_id.is_some() != matches!(source, SpaceAuditSource::Upload(_)) {
            return Err(INVALID);
        }
        entries.push(SpaceAuditEntry {
            sequence: u(r.try_get("sequence")?)?,
            source,
            kind,
            actor,
            item_id,
            recovery_deadline: None,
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
        (
            SpaceAuditSource::Lifecycle(id),
            SpaceAuditKind::Lifecycle(LifecycleEventKind::MemberJoined),
        ) => ("lifecycle", "member_joined", id.as_uuid()),
        (
            SpaceAuditSource::Lifecycle(id),
            SpaceAuditKind::Lifecycle(LifecycleEventKind::MemberDeparted),
        ) => ("lifecycle", "member_departed", id.as_uuid()),
        (
            SpaceAuditSource::Lifecycle(id),
            SpaceAuditKind::Lifecycle(LifecycleEventKind::SecurityLockSet),
        ) => ("lifecycle", "security_lock_set", id.as_uuid()),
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
        || recorded != last.occurred_at
    {
        return Err(INVALID);
    }
    let fingerprint = SpaceAuditOperationFingerprint::Append {
        source: last.source,
        kind: last.kind,
        actor: last.actor,
        item_id: last.item_id,
        recovery_deadline: None,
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
