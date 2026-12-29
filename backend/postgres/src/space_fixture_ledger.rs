//! Read actual operation axes for the limited fixture history. Old generic
//! ledger rows without durable target axes cannot be guessed or repaired.
use crate::StoreError;
use duovault_domain::{
    cloud_connection::CloudConnectionRecordedOutcome,
    device_registry::DeviceRecordedOutcome,
    ids::{AccountId, CloudConnectionId, DeviceId, ItemId, SpaceId, StorageConnectionId, UploadId},
    invite::UnixSeconds,
    item_deletion::ItemDeletionCause,
    membership::{MembershipRecordedOutcome, SystemDepartureCause},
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
        ExpectedSpaceOperationLedgerBinding, ItemSpaceOperationKind, ItemSpaceRecordedOutcome,
        LifecycleSpaceOperationKind, LifecycleSpaceRecordedOutcome, MembershipSpaceOperationKind,
        MembershipSpaceRecordedOutcome, SpaceCloudMigrationOperationKind,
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
    let rows=sqlx::query("SELECT e.operation_id,e.sequence,e.fingerprint,e.family,e.kind,e.outcome,e.resulting_generation,extract(epoch FROM e.recorded_at)::bigint AS recorded,r.space_id,r.member_account_id,cr.space_id AS created_space_id,c.cloud_connection_id,d.subject_id AS device_id,dm.space_id AS delete_mode_space FROM app.account_operation_ledger_entries e LEFT JOIN app.space_fixture_delete_mode_refs dm ON dm.account_id=e.account_id AND dm.operation_id=e.operation_id LEFT JOIN app.space_membership_operation_refs r ON r.account_id=e.account_id AND r.operation_id=e.operation_id LEFT JOIN app.space_creation_operation_refs cr ON cr.account_id=e.account_id AND cr.operation_id=e.operation_id LEFT JOIN app.account_cloud_connections c ON c.owner_account_id=e.account_id AND c.last_operation_id=e.operation_id AND c.generation=1 AND c.last_operation_kind='create' LEFT JOIN app.account_audit_log_entries d ON d.account_id=e.account_id AND d.source_operation_id=e.operation_id AND d.source_kind='device' AND d.subject_kind='device' AND ((e.kind='enroll' AND d.kind='device_enrolled') OR (e.kind='revoke' AND d.kind='device_revoked')) WHERE e.account_id=$1 ORDER BY e.sequence").bind(a).fetch_all(&mut *conn).await?;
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
                ("sensitive", "change_space_configuration", "applied") => {
                    let space = id(
                        r.try_get::<Option<Uuid>, _>("delete_mode_space")?
                            .ok_or(INVALID)?,
                        SpaceId::from_uuid,
                    )?;
                    use duovault_domain::operation_ledger::{
                        SensitiveOperationKind, SensitiveOperationTarget, SensitiveRecordedOutcome,
                    };
                    (
                        OperationFamily::Sensitive,
                        OperationKind::Sensitive(SensitiveOperationKind::ChangeSpaceConfiguration),
                        OperationTarget::Sensitive(SensitiveOperationTarget::Space(space)),
                        Some(SensitiveAction::ChangeSpaceConfiguration { space }),
                        OperationRecordedOutcome::Sensitive(SensitiveRecordedOutcome::Applied),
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
    let current: Option<Uuid> =
        sqlx::query_scalar("SELECT owner_account_id FROM app.spaces WHERE space_id=$1")
            .bind(s)
            .fetch_optional(&mut *conn)
            .await?;
    if current != Some(owner.as_uuid()) {
        return Err(INVALID);
    }
    let (generation,count,cap):(i64,i64,i64)=sqlx::query_as("SELECT generation,entry_count,max_tracked_entries FROM app.space_operation_ledgers WHERE space_id=$1 FOR UPDATE").bind(s).fetch_optional(&mut *conn).await?.ok_or(INVALID)?;
    let policy = SpaceOperationLedgerPolicy {
        max_tracked_entries: u(cap)?,
    };
    let rows=sqlx::query("SELECT e.operation_id,e.sequence,e.fingerprint,e.family,e.kind,e.outcome,e.resulting_generation,extract(epoch FROM e.recorded_at)::bigint AS recorded,r.member_account_id,st.destination_cloud_connection_id,st.destination_storage_connection_id,ur.upload_id,ur.item_id,ur.actor_account_id AS upload_actor, ir.item_id AS deleted_item_id, ir.actor_account_id AS item_actor, ir.kind AS item_kind,lr.actor_account_id AS lifecycle_actor,lr.kind AS lifecycle_kind,tr.kind AS transfer_kind,tr.recipient_account_id AS transfer_recipient,tr.actor_account_id AS transfer_actor,sr.member_account_id AS system_member,sr.cause AS system_cause,paired.member_account_id AS paired_member,paired.cause AS paired_cause,cr.account_id AS creator,run.from_owner AS run_from,run.to_owner AS run_to,published.source_cloud AS published_source_cloud,published.source_storage AS published_source_storage,published.from_owner AS published_from,cm.migration_id,cm.owner AS migration_owner,cmg.source_cloud AS migration_genesis_cloud,cmg.source_storage AS migration_genesis_storage FROM app.space_operation_ledger_entries e LEFT JOIN app.space_creation_operation_refs cr ON cr.space_id=e.space_id LEFT JOIN app.space_fixture_transfer_runs run ON run.space_id=e.space_id AND e.operation_id IN(run.begin_operation,run.commit_operation,run.storage_observation_operation,run.source_cleanup_operation) LEFT JOIN app.space_fixture_transfer_runs published ON published.space_id=e.space_id AND published.source_storage_genesis_operation=e.operation_id AND published.phase IN('published','complete') LEFT JOIN app.space_fixture_cloud_migration_runs cm ON cm.space_id=e.space_id AND e.operation_id IN(cm.begin_operation,cm.abort_operation,cm.cleanup_operation) LEFT JOIN app.space_fixture_cloud_migration_runs cmg ON cmg.space_id=e.space_id AND cmg.source_storage_genesis_operation=e.operation_id LEFT JOIN app.space_membership_operation_refs r ON r.space_id=e.space_id AND r.lifecycle_operation_id=e.operation_id LEFT JOIN app.space_cloud_storages st ON st.space_id=e.space_id AND st.generation=1 AND st.last_operation_id=e.operation_id LEFT JOIN app.space_upload_operation_refs ur ON ur.space_id=e.space_id AND ur.operation_id=e.operation_id LEFT JOIN app.space_fixture_lifecycle_refs lr ON lr.space_id=e.space_id AND lr.operation_id=e.operation_id LEFT JOIN app.space_item_operation_refs ir ON ir.space_id=e.space_id AND ir.operation_id=e.operation_id LEFT JOIN app.space_fixture_transfer_refs tr ON tr.space_id=e.space_id AND tr.operation_id=e.operation_id LEFT JOIN app.space_fixture_system_departure_refs sr ON sr.space_id=e.space_id AND sr.operation_id=e.operation_id LEFT JOIN app.space_fixture_system_departure_refs paired ON paired.space_id=e.space_id AND paired.lifecycle_operation_id=e.operation_id WHERE e.space_id=$1 ORDER BY e.sequence").bind(s).fetch_all(&mut *conn).await?;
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
                    Some(id(
                        r.try_get::<Option<Uuid>, _>("creator")?.ok_or(INVALID)?,
                        AccountId::from_uuid,
                    )?),
                    SpaceOperationRecordedOutcome::SpaceConfig(
                        SpaceConfigurationRecordedOutcome::Genesis,
                    ),
                ),
                ("space_cloud_migration", "genesis", "genesis") => {
                    let cloud = id(
                        r.try_get::<Option<Uuid>, _>("destination_cloud_connection_id")?
                            .or(r.try_get::<Option<Uuid>, _>("published_source_cloud")?)
                            .or(r.try_get::<Option<Uuid>, _>("migration_genesis_cloud")?)
                            .ok_or(INVALID)?,
                        CloudConnectionId::from_uuid,
                    )?;
                    let storage = id(
                        r.try_get::<Option<Uuid>, _>("destination_storage_connection_id")?
                            .or(r.try_get::<Option<Uuid>, _>("published_source_storage")?)
                            .or(r.try_get::<Option<Uuid>, _>("migration_genesis_storage")?)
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
                        Some(id(
                            r.try_get::<Option<Uuid>, _>("published_from")?
                                .or(r.try_get::<Option<Uuid>, _>("creator")?)
                                .ok_or(INVALID)?,
                            AccountId::from_uuid,
                        )?),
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
                ("item", kind, "applied") => {
                    let ref_kind = r
                        .try_get::<Option<String>, _>("item_kind")?
                        .ok_or(INVALID)?;
                    if ref_kind != kind {
                        return Err(INVALID);
                    }
                    let operation_kind = match kind {
                        "request_deletion_ordinary" => ItemSpaceOperationKind::RequestDeletion {
                            cause: ItemDeletionCause::Ordinary,
                        },
                        "request_deletion_withdraw_on_leave" => {
                            ItemSpaceOperationKind::RequestDeletion {
                                cause: ItemDeletionCause::WithdrawOnLeave,
                            }
                        }
                        "restore" => ItemSpaceOperationKind::Restore,
                        "observe_time" => ItemSpaceOperationKind::ObserveTime,
                        "confirm_provider_deletion" => {
                            ItemSpaceOperationKind::ConfirmProviderDeletion
                        }
                        _ => return Err(INVALID),
                    };
                    (
                        SpaceOperationFamily::Item,
                        SpaceOperationKind::Item(operation_kind),
                        SpaceOperationTarget::Item {
                            item_id: id(
                                r.try_get::<Option<Uuid>, _>("deleted_item_id")?
                                    .ok_or(INVALID)?,
                                ItemId::from_uuid,
                            )?,
                        },
                        r.try_get::<Option<Uuid>, _>("item_actor")?
                            .map(|v| id(v, AccountId::from_uuid))
                            .transpose()?,
                        SpaceOperationRecordedOutcome::Item(ItemSpaceRecordedOutcome::Applied),
                    )
                }
                ("membership_system_departure", kind, "system_departure_recorded") => {
                    let cause = match (
                        kind,
                        r.try_get::<Option<String>, _>("system_cause")?.as_deref(),
                    ) {
                        (
                            "system_departure_space_recovered_after_deletion",
                            Some("space_recovered_after_deletion"),
                        ) => SystemDepartureCause::SpaceRecoveredAfterDeletion,
                        ("system_departure_space_deleted", Some("space_deleted")) => {
                            SystemDepartureCause::SpaceDeleted
                        }
                        (
                            "system_departure_ownership_transfer_committed",
                            Some("ownership_transfer_committed"),
                        ) => SystemDepartureCause::OwnershipTransferCommitted,
                        _ => return Err(INVALID),
                    };
                    (
                        SpaceOperationFamily::MembershipSystemDeparture,
                        SpaceOperationKind::MembershipSystemDeparture(
                            MembershipSpaceOperationKind::SystemDeparture { cause },
                        ),
                        SpaceOperationTarget::MembershipDeparture {
                            member: id(
                                r.try_get::<Option<Uuid>, _>("system_member")?
                                    .ok_or(INVALID)?,
                                AccountId::from_uuid,
                            )?,
                        },
                        None,
                        SpaceOperationRecordedOutcome::MembershipSystemDeparture(
                            MembershipSpaceRecordedOutcome::SystemDepartureRecorded,
                        ),
                    )
                }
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
                (
                    "lifecycle",
                    kind @ ("request_delete"
                    | "recover"
                    | "observe_time"
                    | "observe_space_expiry"
                    | "set_cloud_lock"
                    | "clear_cloud_lock"
                    | "change_delete_mode"
                    | "extend_space"
                    | "confirm_provider_deletion"),
                    "applied",
                ) => {
                    if r.try_get::<Option<String>, _>("lifecycle_kind")?.as_deref() != Some(kind) {
                        return Err(INVALID);
                    }
                    (
                        SpaceOperationFamily::Lifecycle,
                        SpaceOperationKind::Lifecycle(match kind {
                            "request_delete" => LifecycleSpaceOperationKind::RequestDelete,
                            "recover" => LifecycleSpaceOperationKind::Recover,
                            "set_cloud_lock" => LifecycleSpaceOperationKind::SetCloudLock,
                            "clear_cloud_lock" => LifecycleSpaceOperationKind::ClearCloudLock,
                            "change_delete_mode" => LifecycleSpaceOperationKind::ChangeDeleteMode,
                            "extend_space" => LifecycleSpaceOperationKind::ExtendSpace,
                            "observe_time" => LifecycleSpaceOperationKind::ObserveTime,
                            "observe_space_expiry" => {
                                LifecycleSpaceOperationKind::ObserveSpaceExpiry
                            }
                            "confirm_provider_deletion" => {
                                LifecycleSpaceOperationKind::ConfirmProviderDeletion
                            }
                            _ => return Err(INVALID),
                        }),
                        SpaceOperationTarget::Space(space),
                        r.try_get::<Option<Uuid>, _>("lifecycle_actor")?
                            .map(|v| id(v, AccountId::from_uuid))
                            .transpose()?,
                        SpaceOperationRecordedOutcome::Lifecycle(
                            LifecycleSpaceRecordedOutcome::Applied,
                        ),
                    )
                }
                ("lifecycle", kind @ ("request_transfer" | "cancel_transfer"), "applied") => {
                    if r.try_get::<Option<String>, _>("transfer_kind")?.as_deref() != Some(kind) {
                        return Err(INVALID);
                    }
                    let recipient = id(
                        r.try_get::<Uuid, _>("transfer_recipient")?,
                        AccountId::from_uuid,
                    )?;
                    let actor = id(
                        r.try_get::<Uuid, _>("transfer_actor")?,
                        AccountId::from_uuid,
                    )?;
                    let (kind, target) = if kind == "request_transfer" {
                        (
                            LifecycleSpaceOperationKind::RequestTransfer,
                            SpaceOperationTarget::LifecycleTransfer {
                                space_id: space,
                                recipient,
                            },
                        )
                    } else {
                        (
                            LifecycleSpaceOperationKind::CancelTransfer,
                            SpaceOperationTarget::Space(space),
                        )
                    };
                    (
                        SpaceOperationFamily::Lifecycle,
                        SpaceOperationKind::Lifecycle(kind),
                        target,
                        Some(actor),
                        SpaceOperationRecordedOutcome::Lifecycle(
                            LifecycleSpaceRecordedOutcome::Applied,
                        ),
                    )
                }
                ("lifecycle", kind @ ("begin_transfer_copy" | "commit_transfer"), "applied") => {
                    let recipient = id(
                        r.try_get::<Option<Uuid>, _>("run_to")?.ok_or(INVALID)?,
                        AccountId::from_uuid,
                    )?;
                    (
                        SpaceOperationFamily::Lifecycle,
                        SpaceOperationKind::Lifecycle(if kind == "begin_transfer_copy" {
                            LifecycleSpaceOperationKind::BeginTransferCopy
                        } else {
                            LifecycleSpaceOperationKind::CommitTransfer
                        }),
                        SpaceOperationTarget::LifecycleTransfer {
                            space_id: space,
                            recipient,
                        },
                        Some(recipient),
                        SpaceOperationRecordedOutcome::Lifecycle(
                            LifecycleSpaceRecordedOutcome::Applied,
                        ),
                    )
                }
                ("lifecycle", "confirm_source_deletion", "applied") => {
                    let _ = id(
                        r.try_get::<Option<Uuid>, _>("run_to")?.ok_or(INVALID)?,
                        AccountId::from_uuid,
                    )?;
                    (
                        SpaceOperationFamily::Lifecycle,
                        SpaceOperationKind::Lifecycle(
                            LifecycleSpaceOperationKind::ConfirmSourceDeletion,
                        ),
                        SpaceOperationTarget::Space(space),
                        None,
                        SpaceOperationRecordedOutcome::Lifecycle(
                            LifecycleSpaceRecordedOutcome::Applied,
                        ),
                    )
                }
                (
                    "space_cloud_migration",
                    kind @ ("begin" | "abort" | "confirm_cleanup"),
                    "applied",
                ) => (
                    SpaceOperationFamily::SpaceCloudMigration,
                    SpaceOperationKind::SpaceCloudMigration(match kind {
                        "begin" => SpaceCloudMigrationOperationKind::Begin,
                        "abort" => SpaceCloudMigrationOperationKind::Abort,
                        _ => SpaceCloudMigrationOperationKind::ConfirmCleanup,
                    }),
                    SpaceOperationTarget::Migration {
                        migration_id: id(
                            r.try_get::<Option<Uuid>, _>("migration_id")?
                                .ok_or(INVALID)?,
                            duovault_domain::ids::SpaceCloudMigrationId::from_uuid,
                        )?,
                    },
                    if kind == "confirm_cleanup" {
                        None
                    } else {
                        Some(id(
                            r.try_get::<Option<Uuid>, _>("migration_owner")?
                                .ok_or(INVALID)?,
                            AccountId::from_uuid,
                        )?)
                    },
                    SpaceOperationRecordedOutcome::SpaceCloudMigration(
                        SpaceCloudMigrationRecordedOutcome::Applied,
                    ),
                ),
                ("space_cloud_migration", "observe_ownership_transfer", "applied") => (
                    SpaceOperationFamily::SpaceCloudMigration,
                    SpaceOperationKind::SpaceCloudMigration(
                        SpaceCloudMigrationOperationKind::ObserveOwnershipTransfer,
                    ),
                    SpaceOperationTarget::MigrationOwnershipTransfer {
                        old_owner: id(
                            r.try_get::<Option<Uuid>, _>("run_from")?.ok_or(INVALID)?,
                            AccountId::from_uuid,
                        )?,
                        new_owner: id(
                            r.try_get::<Option<Uuid>, _>("run_to")?.ok_or(INVALID)?,
                            AccountId::from_uuid,
                        )?,
                    },
                    None,
                    SpaceOperationRecordedOutcome::SpaceCloudMigration(
                        SpaceCloudMigrationRecordedOutcome::Applied,
                    ),
                ),
                ("lifecycle", kind, "applied") => {
                    let member = id(
                        match (
                            r.try_get::<Option<Uuid>, _>("member_account_id")?,
                            r.try_get::<Option<Uuid>, _>("paired_member")?,
                            r.try_get::<Option<String>, _>("paired_cause")?.as_deref(),
                            kind,
                        ) {
                            (Some(member), None, None, _) => member,
                            (None, Some(member), Some("space_deleted"), "member_departed") => {
                                member
                            }
                            _ => return Err(INVALID),
                        },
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
            sensitive_action: match (kind, target) {
                (
                    SpaceOperationKind::Lifecycle(
                        LifecycleSpaceOperationKind::RequestTransfer
                        | LifecycleSpaceOperationKind::BeginTransferCopy
                        | LifecycleSpaceOperationKind::CommitTransfer,
                    ),
                    SpaceOperationTarget::LifecycleTransfer { recipient, .. },
                ) => Some(SensitiveAction::TransferOwnership { space, recipient }),
                (
                    SpaceOperationKind::Lifecycle(LifecycleSpaceOperationKind::ChangeDeleteMode),
                    SpaceOperationTarget::Space(_),
                ) => Some(SensitiveAction::ChangeSpaceConfiguration { space }),
                (
                    SpaceOperationKind::Lifecycle(LifecycleSpaceOperationKind::RequestDelete),
                    SpaceOperationTarget::Space(_),
                ) => Some(SensitiveAction::DeleteSpace { space }),
                (
                    SpaceOperationKind::Item(ItemSpaceOperationKind::RequestDeletion {
                        cause: ItemDeletionCause::Ordinary,
                    }),
                    SpaceOperationTarget::Item { item_id },
                ) => Some(SensitiveAction::DeleteItem {
                    space,
                    item: item_id,
                }),
                _ => None,
            },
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
