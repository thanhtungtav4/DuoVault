//! Read actual operation axes for the limited fixture history. Old generic
//! ledger rows without durable target axes cannot be guessed or repaired.
use crate::StoreError;
use duovault_domain::{
    cloud_connection::CloudConnectionRecordedOutcome,
    device_registry::DeviceRecordedOutcome,
    ids::{AccountId, CloudConnectionId, DeviceId, ItemId, SpaceId, StorageConnectionId, UploadId},
    invite::UnixSeconds,
    membership::MembershipRecordedOutcome,
    operation_ledger::{
        AccountCreationOperationKind, AccountCreationRecordedOutcome, AccountOperationLedger,
        AccountOperationLedgerEntryRecord, AccountOperationLedgerPolicy,
        AccountOperationLedgerRecord, CloudConnectionOperationKind, DeviceOperationKind,
        ExpectedAccountOperationLedgerBinding, MembershipOperationKind, OperationFamily,
        OperationIntentFingerprint, OperationKind, OperationRecordedOutcome, OperationTarget,
        SpaceCreationOperationKind, SpaceCreationRecordedOutcome,
    },
    pg17_space_fixture::rehydrate_space_ledger,
    sensitive_action::SensitiveAction,
    space_operation_ledger::{
        ExpectedSpaceOperationLedgerBinding, LifecycleSpaceOperationKind,
        LifecycleSpaceRecordedOutcome, SpaceCloudMigrationOperationKind,
        SpaceCloudMigrationRecordedOutcome, SpaceConfigurationOperationKind,
        SpaceConfigurationRecordedOutcome, SpaceOperationFamily, SpaceOperationKind,
        SpaceOperationLedger, SpaceOperationLedgerEntryRecord, SpaceOperationLedgerPolicy,
        SpaceOperationLedgerRecord, SpaceOperationRecordedOutcome, SpaceOperationTarget,
        UploadSpaceOperationKind, UploadSpaceRecordedOutcome,
    },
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
fn fp(v: Vec<u8>) -> Result<OperationIntentFingerprint, StoreError> {
    Ok(OperationIntentFingerprint::from_bytes(
        v.try_into().map_err(|_| INVALID)?,
    ))
}

/// The account head must already be locked in canonical order by caller.
/// Account genesis, a current cloud create and durable membership refs only;
/// later historical cloud/device/space operation targets require separate
/// authoritative storage, never substitute a plausible target.
pub(crate) async fn account_ledger(
    conn: &mut PgConnection,
    account: AccountId,
) -> Result<AccountOperationLedger, StoreError> {
    let a = account.as_uuid();
    let (generation,count,cap):(i64,i64,i64)=sqlx::query_as("SELECT generation,entry_count,max_tracked_entries FROM app.account_operation_ledgers WHERE account_id=$1 FOR UPDATE").bind(a).fetch_optional(&mut *conn).await?.ok_or(INVALID)?;
    let policy = AccountOperationLedgerPolicy {
        max_tracked_entries: u(cap)?,
    };
    let rows=sqlx::query("SELECT e.operation_id,e.sequence,e.fingerprint,e.family,e.kind,e.outcome,e.resulting_generation,extract(epoch FROM e.recorded_at)::bigint AS recorded,r.space_id,r.member_account_id,cr.space_id AS created_space_id,c.cloud_connection_id,d.subject_id AS device_id FROM app.account_operation_ledger_entries e LEFT JOIN app.space_membership_operation_refs r USING(account_id,operation_id) LEFT JOIN app.space_creation_operation_refs cr USING(account_id,operation_id) LEFT JOIN app.account_cloud_connections c ON c.owner_account_id=e.account_id AND c.last_operation_id=e.operation_id AND c.generation=1 AND c.last_operation_kind='create' LEFT JOIN app.account_audit_log_entries d ON d.account_id=e.account_id AND d.source_operation_id=e.operation_id AND d.source_kind='device' AND d.subject_kind='device' AND ((e.kind='enroll' AND d.kind='device_enrolled') OR (e.kind='revoke' AND d.kind='device_revoked')) WHERE e.account_id=$1 ORDER BY e.sequence").bind(a).fetch_all(&mut *conn).await?;
    if u(count)? != rows.len() as u64 {
        return Err(INVALID);
    }
    let mut entries = Vec::with_capacity(rows.len());
    for r in rows {
        let family: String = r.try_get("family")?;
        let kind: String = r.try_get("kind")?;
        let result: String = r.try_get("outcome")?;
        let (family, kind, target, sensitive_action, outcome) =
            match (family.as_str(), kind.as_str(), result.as_str()) {
                ("account_creation", "create", "created") => (
                    OperationFamily::AccountCreation,
                    OperationKind::AccountCreation(AccountCreationOperationKind::Create),
                    OperationTarget::Account(account),
                    None,
                    OperationRecordedOutcome::AccountCreation(
                        AccountCreationRecordedOutcome::Created,
                    ),
                ),
                ("cloud_connection", "create", "applied") => {
                    let c = id(
                        r.try_get::<Option<Uuid>, _>("cloud_connection_id")?
                            .ok_or(INVALID)?,
                        CloudConnectionId::from_uuid,
                    )?;
                    (
                        OperationFamily::CloudConnection,
                        OperationKind::CloudConnection(CloudConnectionOperationKind::Create),
                        OperationTarget::CloudConnection(c),
                        None,
                        OperationRecordedOutcome::CloudConnection(
                            CloudConnectionRecordedOutcome::Applied,
                        ),
                    )
                }
                ("space_creation", "create", "created") => {
                    let space = id(
                        r.try_get::<Option<Uuid>, _>("created_space_id")?
                            .ok_or(INVALID)?,
                        SpaceId::from_uuid,
                    )?;
                    (
                        OperationFamily::SpaceCreation,
                        OperationKind::SpaceCreation(SpaceCreationOperationKind::Create),
                        OperationTarget::Space(space),
                        None,
                        OperationRecordedOutcome::SpaceCreation(
                            SpaceCreationRecordedOutcome::Created,
                        ),
                    )
                }
                ("device", kind, result) => {
                    let device = id(
                        r.try_get::<Option<Uuid>, _>("device_id")?.ok_or(INVALID)?,
                        DeviceId::from_uuid,
                    )?;
                    let (kind, outcome, action) = match (kind, result) {
                        ("enroll", "enrolled") => (
                            DeviceOperationKind::Enroll,
                            DeviceRecordedOutcome::Enrolled,
                            None,
                        ),
                        ("revoke", "revoked") => (
                            DeviceOperationKind::Revoke,
                            DeviceRecordedOutcome::Revoked,
                            Some(SensitiveAction::RevokeDevice {
                                target_device: device,
                            }),
                        ),
                        _ => return Err(INVALID),
                    };
                    (
                        OperationFamily::Device,
                        OperationKind::Device(kind),
                        OperationTarget::Device(device),
                        action,
                        OperationRecordedOutcome::Device(outcome),
                    )
                }
                ("membership", kind, result) => {
                    let space = id(
                        r.try_get::<Option<Uuid>, _>("space_id")?.ok_or(INVALID)?,
                        SpaceId::from_uuid,
                    )?;
                    let member = id(
                        r.try_get::<Option<Uuid>, _>("member_account_id")?
                            .ok_or(INVALID)?,
                        AccountId::from_uuid,
                    )?;
                    let (op, out, sensitive) = match (kind, result) {
                        ("join", "joined") => (
                            MembershipOperationKind::Join,
                            MembershipRecordedOutcome::Joined,
                            None,
                        ),
                        ("leave", "left") => (
                            MembershipOperationKind::Leave,
                            MembershipRecordedOutcome::Left,
                            None,
                        ),
                        ("revoke", "revoked") => (
                            MembershipOperationKind::Revoke,
                            MembershipRecordedOutcome::Revoked,
                            Some(SensitiveAction::RevokeMember { space, member }),
                        ),
                        _ => return Err(INVALID),
                    };
                    (
                        OperationFamily::Membership,
                        OperationKind::Membership(op),
                        OperationTarget::Membership {
                            space_id: space,
                            member,
                        },
                        sensitive,
                        OperationRecordedOutcome::Membership(out),
                    )
                }
                _ => return Err(INVALID),
            };
        entries.push(AccountOperationLedgerEntryRecord {
            sequence: u(r.try_get("sequence")?)?,
            operation_uuid: r.try_get("operation_id")?,
            family,
            kind,
            target,
            sensitive_action,
            fingerprint: fp(r.try_get("fingerprint")?)?,
            outcome,
            resulting_generation: r
                .try_get::<Option<i64>, _>("resulting_generation")?
                .map(u)
                .transpose()?,
            recorded_at: UnixSeconds::new(r.try_get("recorded")?),
        });
    }
    let generation = u(generation)?;
    AccountOperationLedger::rehydrate(
        AccountOperationLedgerRecord {
            account_id: account,
            policy,
            generation,
            entries,
        },
        ExpectedAccountOperationLedgerBinding {
            account_id: account,
            policy,
            generation,
        },
    )
    .map_err(|_| INVALID)
}
/// Locked Space ledger; genesis and lifecycle membership history only.
pub(crate) async fn space_ledger(
    conn: &mut PgConnection,
    space: SpaceId,
    owner: AccountId,
) -> Result<SpaceOperationLedger, StoreError> {
    let s = space.as_uuid();
    let (generation,count,cap):(i64,i64,i64)=sqlx::query_as("SELECT generation,entry_count,max_tracked_entries FROM app.space_operation_ledgers WHERE space_id=$1 FOR UPDATE").bind(s).fetch_optional(&mut *conn).await?.ok_or(INVALID)?;
    let policy = SpaceOperationLedgerPolicy {
        max_tracked_entries: u(cap)?,
    };
    let rows=sqlx::query("SELECT e.operation_id,e.sequence,e.fingerprint,e.family,e.kind,e.outcome,e.resulting_generation,extract(epoch FROM e.recorded_at)::bigint AS recorded,r.member_account_id,st.destination_cloud_connection_id,st.destination_storage_connection_id,ur.upload_id,ur.item_id,ur.actor_account_id AS upload_actor FROM app.space_operation_ledger_entries e LEFT JOIN app.space_membership_operation_refs r ON r.space_id=e.space_id AND r.lifecycle_operation_id=e.operation_id LEFT JOIN app.space_cloud_storages st ON st.space_id=e.space_id AND st.generation=1 AND st.last_operation_id=e.operation_id LEFT JOIN app.space_upload_operation_refs ur ON ur.space_id=e.space_id AND ur.operation_id=e.operation_id WHERE e.space_id=$1 ORDER BY e.sequence").bind(s).fetch_all(&mut *conn).await?;
    if u(count)? != rows.len() as u64 {
        return Err(INVALID);
    }
    let mut entries = Vec::with_capacity(rows.len());
    for r in rows {
        let family: String = r.try_get("family")?;
        let kind: String = r.try_get("kind")?;
        let result: String = r.try_get("outcome")?;
        let (family, kind, target, actor, outcome) =
            match (family.as_str(), kind.as_str(), result.as_str()) {
                ("space_config", "genesis", "genesis") => (
                    SpaceOperationFamily::SpaceConfig,
                    SpaceOperationKind::SpaceConfig(SpaceConfigurationOperationKind::Genesis),
                    SpaceOperationTarget::Space(space),
                    Some(owner),
                    SpaceOperationRecordedOutcome::SpaceConfig(
                        SpaceConfigurationRecordedOutcome::Genesis,
                    ),
                ),
                ("space_cloud_migration", "genesis", "genesis") => {
                    let cloud = id(
                        r.try_get::<Option<Uuid>, _>("destination_cloud_connection_id")?
                            .ok_or(INVALID)?,
                        CloudConnectionId::from_uuid,
                    )?;
                    let storage = id(
                        r.try_get::<Option<Uuid>, _>("destination_storage_connection_id")?
                            .ok_or(INVALID)?,
                        StorageConnectionId::from_uuid,
                    )?;
                    (
                        SpaceOperationFamily::SpaceCloudMigration,
                        SpaceOperationKind::SpaceCloudMigration(
                            SpaceCloudMigrationOperationKind::Genesis,
                        ),
                        SpaceOperationTarget::MigrationGenesis {
                            cloud_connection_id: cloud,
                            storage_connection_id: storage,
                        },
                        Some(owner),
                        SpaceOperationRecordedOutcome::SpaceCloudMigration(
                            SpaceCloudMigrationRecordedOutcome::Genesis,
                        ),
                    )
                }
                ("upload", kind, "applied") => (
                    SpaceOperationFamily::Upload,
                    SpaceOperationKind::Upload(match kind {
                        "reserve" => UploadSpaceOperationKind::Reserve,
                        "commit" => UploadSpaceOperationKind::Commit,
                        "cancel_by_actor" => UploadSpaceOperationKind::CancelByActor,
                        "abort_by_system" => UploadSpaceOperationKind::AbortBySystem,
                        "observe_time" => UploadSpaceOperationKind::ObserveTime,
                        "confirm_cleanup" => UploadSpaceOperationKind::ConfirmCleanup,
                        _ => return Err(INVALID),
                    }),
                    SpaceOperationTarget::Upload {
                        upload_id: id(
                            r.try_get::<Option<Uuid>, _>("upload_id")?.ok_or(INVALID)?,
                            UploadId::from_uuid,
                        )?,
                        item_id: id(
                            r.try_get::<Option<Uuid>, _>("item_id")?.ok_or(INVALID)?,
                            ItemId::from_uuid,
                        )?,
                    },
                    r.try_get::<Option<Uuid>, _>("upload_actor")?
                        .map(|v| id(v, AccountId::from_uuid))
                        .transpose()?,
                    SpaceOperationRecordedOutcome::Upload(UploadSpaceRecordedOutcome::Applied),
                ),
                ("lifecycle", "set_security_lock", result) => (
                    SpaceOperationFamily::Lifecycle,
                    SpaceOperationKind::Lifecycle(LifecycleSpaceOperationKind::SetSecurityLock),
                    SpaceOperationTarget::Space(space),
                    None,
                    SpaceOperationRecordedOutcome::Lifecycle(match result {
                        "applied" => LifecycleSpaceRecordedOutcome::Applied,
                        "no_change" => LifecycleSpaceRecordedOutcome::NoChangeRecorded,
                        _ => return Err(INVALID),
                    }),
                ),
                ("lifecycle", kind, "applied") => {
                    let member = id(
                        r.try_get::<Option<Uuid>, _>("member_account_id")?
                            .ok_or(INVALID)?,
                        AccountId::from_uuid,
                    )?;
                    let kind = match kind {
                        "member_joined" => LifecycleSpaceOperationKind::MemberJoined,
                        "member_departed" => LifecycleSpaceOperationKind::MemberDeparted,
                        _ => return Err(INVALID),
                    };
                    (
                        SpaceOperationFamily::Lifecycle,
                        SpaceOperationKind::Lifecycle(kind),
                        SpaceOperationTarget::LifecycleMember {
                            space_id: space,
                            member,
                        },
                        None,
                        SpaceOperationRecordedOutcome::Lifecycle(
                            LifecycleSpaceRecordedOutcome::Applied,
                        ),
                    )
                }
                _ => return Err(INVALID),
            };
        entries.push(SpaceOperationLedgerEntryRecord {
            sequence: u(r.try_get("sequence")?)?,
            operation_uuid: r.try_get("operation_id")?,
            family,
            kind,
            target,
            actor,
            sensitive_action: None,
            fingerprint: fp(r.try_get("fingerprint")?)?,
            outcome,
            resulting_generation: u(r.try_get("resulting_generation")?)?,
            recorded_at: UnixSeconds::new(r.try_get("recorded")?),
        });
    }
    let generation = u(generation)?;
    rehydrate_space_ledger(
        SpaceOperationLedgerRecord {
            space_id: space,
            policy,
            generation,
            entries,
        },
        ExpectedSpaceOperationLedgerBinding {
            space_id: space,
            policy,
            generation,
        },
    )
    .map_err(|_| INVALID)
}
