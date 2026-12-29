//! Native storage head and migration quota persistence; only the test build.
use crate::StoreError;
use duovault_domain::{
    cloud_connection::{AccountCloudConnection, CloudProvider, CloudServingState},
    ids::{
        AccountId, DeviceId, OAuthScopeBindingId, ProviderAccountRefId, SpaceCloudMigrationId,
        SpaceCloudMigrationOperationId, SpaceId, StorageConnectionId,
    },
    invite::UnixSeconds,
    lease::PolicyVersion,
    pg17_space_fixture::{
        cloud_migration::{
            FixtureMigrationActiveAxes, FixtureMigrationStorageAxes, rehydrate_fixture_storage,
        },
        transfer_commit::fixture_storage_genesis_operation,
    },
    quota_ledger::{
        AccountQuotaLedger, AccountQuotaLedgerPolicy, ExpectedAccountQuotaLedgerBinding,
        QuotaOperationFingerprint,
    },
    sensitive_action::ReauthenticationMethod,
    space::Epoch,
    space_cloud_migration::{
        DestinationFreeSpace, ExpectedSpaceCloudStorageBinding, MigrationAborter,
        SpaceCloudDestination, SpaceCloudMigrationFingerprintKind as K,
        SpaceCloudMigrationLastOperation, SpaceCloudMigrationMode,
        SpaceCloudMigrationOperationFingerprint, SpaceCloudMigrationPhase as P, SpaceCloudStorage,
    },
};
use sqlx::{PgConnection, Row};
use uuid::Uuid;
const INVALID: StoreError = StoreError::InvalidStoredState;
fn i(v: u64) -> Result<i64, StoreError> {
    i64::try_from(v).map_err(|_| INVALID)
}
fn u(v: i64) -> Result<u64, StoreError> {
    u64::try_from(v).map_err(|_| INVALID)
}
fn id<T>(v: Uuid, ctor: impl FnOnce(Uuid) -> Option<T>) -> Result<T, StoreError> {
    ctor(v).ok_or(INVALID)
}
fn epoch(v: i64) -> Result<Epoch, StoreError> {
    Epoch::from_raw(u32::try_from(v).map_err(|_| INVALID)?).ok_or(INVALID)
}
fn provider(v: &str) -> Result<CloudProvider, StoreError> {
    match v {
        "google_drive" => Ok(CloudProvider::GoogleDrive),
        "one_drive" => Ok(CloudProvider::OneDrive),
        _ => Err(INVALID),
    }
}
fn label_provider(v: CloudProvider) -> Result<&'static str, StoreError> {
    match v {
        CloudProvider::GoogleDrive => Ok("google_drive"),
        CloudProvider::OneDrive => Ok("one_drive"),
        _ => Err(INVALID),
    }
}

pub(crate) async fn load_locked_quota(
    conn: &mut PgConnection,
    owner: AccountId,
    now: UnixSeconds,
) -> Result<(AccountQuotaLedger, ExpectedAccountQuotaLedgerBinding), StoreError> {
    let (generation,cap,retention):(i64,i64,i64)=sqlx::query_as("SELECT generation,max_tracked_entries,terminal_retention_seconds FROM app.account_quota_ledgers WHERE account_id=$1 FOR UPDATE")
        .bind(owner.as_uuid()).fetch_one(&mut *conn).await?;
    let expected = ExpectedAccountQuotaLedgerBinding {
        account_id: owner,
        generation: u(generation)?,
        policy: AccountQuotaLedgerPolicy {
            max_tracked_entries: usize::try_from(cap).map_err(|_| INVALID)?,
            terminal_retention_seconds: retention,
        },
    };
    Ok((
        crate::space_fixture_transfer_quota::load_quota(conn, expected, now).await?,
        expected,
    ))
}

pub(crate) async fn load_storage(
    conn: &mut PgConnection,
    space: SpaceId,
    owner: AccountId,
    source: &AccountCloudConnection,
    dest: &AccountCloudConnection,
) -> Result<SpaceCloudStorage, StoreError> {
    let s=sqlx::query("SELECT *,extract(epoch FROM created_at)::bigint AS created,extract(epoch FROM last_event_at)::bigint AS event,total_objects::bigint AS n,total_bytes::bigint AS b,copied_objects::bigint AS cn,copied_bytes::bigint AS cb,free_space_bytes::bigint AS free,quota_used_bytes::bigint AS used,quota_reserved_bytes::bigint AS reserved,quota_limit_bytes::bigint AS lim FROM app.space_cloud_storages WHERE space_id=$1 AND owner_account_id=$2 FOR UPDATE")
        .bind(space.as_uuid()).bind(owner.as_uuid()).fetch_optional(conn).await?.ok_or(INVALID)?;
    let from = SpaceCloudDestination::of_connection(source);
    let to = SpaceCloudDestination::of_connection(dest);
    if s.try_get::<Uuid, _>("destination_cloud_connection_id")?
        != from.cloud_connection_id().as_uuid()
        || s.try_get::<Uuid, _>("destination_storage_connection_id")?
            != from.storage_connection_id().as_uuid()
    {
        return Err(INVALID);
    }
    let generation = u(s.try_get("generation")?)?;
    let created = UnixSeconds::new(s.try_get("created")?);
    let event = UnixSeconds::new(s.try_get("event")?);
    let operation = id(
        s.try_get("last_operation_id")?,
        SpaceCloudMigrationOperationId::from_uuid,
    )?;
    let recorded_phase = s.try_get::<String, _>("phase")?;
    let phase = match recorded_phase.as_str() {
        "idle" => P::Idle,
        "copying" => P::Copying,
        "aborted_cleanup_pending" => P::AbortedCleanupPending,
        _ => return Err(INVALID),
    };
    let active = if phase == P::Idle {
        None
    } else {
        if (
            s.try_get::<Uuid, _>("from_cloud_connection_id")?,
            s.try_get::<Uuid, _>("from_storage_connection_id")?,
            s.try_get::<Uuid, _>("to_cloud_connection_id")?,
            s.try_get::<Uuid, _>("to_storage_connection_id")?,
        ) != (
            from.cloud_connection_id().as_uuid(),
            from.storage_connection_id().as_uuid(),
            to.cloud_connection_id().as_uuid(),
            to.storage_connection_id().as_uuid(),
        ) || s.try_get::<i64, _>("cn")? != 0
            || s.try_get::<i64, _>("cb")? != 0
        {
            return Err(INVALID);
        }
        Some(FixtureMigrationActiveAxes {
            id: id(s.try_get("migration_id")?, SpaceCloudMigrationId::from_uuid)?,
            from,
            to,
            objects: u(s.try_get("n")?)?,
            bytes: u(s.try_get("b")?)?,
            fence_epoch: epoch(s.try_get("fence_epoch")?)?,
            fence_policy: PolicyVersion::new(u(s.try_get("fence_policy_version")?)?),
        })
    };
    let last = if generation == 1
        && phase == P::Idle
        && s.try_get::<String, _>("last_operation_kind")? == "genesis"
    {
        if created != event || s.try_get::<String, _>("destination_serving")? != "usable" {
            return Err(INVALID);
        }
        fixture_storage_genesis_operation(
            operation,
            owner,
            from,
            provider(&s.try_get::<String, _>("destination_provider")?)?,
            id(
                s.try_get("destination_provider_account_ref_id")?,
                ProviderAccountRefId::from_uuid,
            )?,
            id(
                s.try_get("destination_oauth_scope_binding_id")?,
                OAuthScopeBindingId::from_uuid,
            )?,
            CloudServingState::Usable,
            created,
        )
    } else {
        let a = active.as_ref().ok_or(INVALID)?;
        let actor = id(s.try_get("actor_account_id")?, AccountId::from_uuid)?;
        let device = id(s.try_get("device_id")?, DeviceId::from_uuid)?;
        let op_epoch = epoch(s.try_get("operation_epoch")?)?;
        let op_policy = PolicyVersion::new(u(s.try_get("operation_policy_version")?)?);
        let kind = match (
            phase,
            s.try_get::<String, _>("last_operation_kind")?.as_str(),
        ) {
            (P::Copying, "begin")
                if s.try_get::<String, _>("method")? == "vault_password"
                    && s.try_get::<String, _>("mode")? == "manual"
                    && s.try_get::<String, _>("source_serving")? == "usable"
                    && s.try_get::<String, _>("destination_serving")? == "usable" =>
            {
                K::Begin {
                    migration_id: a.id,
                    mode: SpaceCloudMigrationMode::Manual,
                    owner,
                    actor: Some(actor),
                    device_id: Some(device),
                    method: Some(ReauthenticationMethod::VaultPassword),
                    from,
                    to,
                    source_owner: owner,
                    destination_owner: owner,
                    source_provider: provider(&s.try_get::<String, _>("source_provider")?)?,
                    destination_provider: provider(
                        &s.try_get::<String, _>("destination_provider")?,
                    )?,
                    source_provider_account_ref: id(
                        s.try_get("source_provider_account_ref_id")?,
                        ProviderAccountRefId::from_uuid,
                    )?,
                    destination_provider_account_ref: id(
                        s.try_get("destination_provider_account_ref_id")?,
                        ProviderAccountRefId::from_uuid,
                    )?,
                    source_oauth_scope_binding: id(
                        s.try_get("source_oauth_scope_binding_id")?,
                        OAuthScopeBindingId::from_uuid,
                    )?,
                    destination_oauth_scope_binding: id(
                        s.try_get("destination_oauth_scope_binding_id")?,
                        OAuthScopeBindingId::from_uuid,
                    )?,
                    source_serving: CloudServingState::Usable,
                    destination_serving: CloudServingState::Usable,
                    epoch: op_epoch,
                    policy_version: op_policy,
                    total_objects: a.objects,
                    total_bytes: a.bytes,
                    free_space: DestinationFreeSpace::Known {
                        free_bytes: u(s.try_get("free")?)?,
                    },
                    quota_used_bytes: u(s.try_get("used")?)?,
                    quota_reserved_bytes: u(s.try_get("reserved")?)?,
                    quota_limit_bytes: u(s.try_get("lim")?)?,
                }
            }
            (P::AbortedCleanupPending, "abort")
                if s.try_get::<String, _>("aborter")? == "owner" =>
            {
                K::Abort {
                    migration_id: a.id,
                    by: MigrationAborter::Owner,
                    owner,
                    actor: Some(actor),
                    device_id: Some(device),
                    from,
                    to,
                    epoch: op_epoch,
                    policy_version: op_policy,
                }
            }
            _ => return Err(INVALID),
        };
        SpaceCloudMigrationLastOperation {
            id: operation,
            fingerprint: SpaceCloudMigrationOperationFingerprint {
                kind,
                base_generation: u(s.try_get("base_generation")?)?,
                resulting_generation: u(s.try_get("resulting_generation")?)?,
                resulting_phase: phase,
                resulting_destination: from,
                resulting_copied_objects: 0,
                resulting_copied_bytes: 0,
            },
            recorded_at: event,
        }
    };
    let last_migration_id = s
        .try_get::<Option<Uuid>, _>("last_migration_id")?
        .map(|v| id(v, SpaceCloudMigrationId::from_uuid))
        .transpose()?;
    // Independent persisted row cross-checks, including typed result axes.
    if s.try_get::<String, _>("resulting_phase")? != recorded_phase
        || s.try_get::<Uuid, _>("resulting_destination_cloud_connection_id")?
            != from.cloud_connection_id().as_uuid()
        || s.try_get::<Uuid, _>("resulting_destination_storage_connection_id")?
            != from.storage_connection_id().as_uuid()
        || u(s.try_get::<i64, _>("resulting_generation")?)? != generation
        || s.try_get::<i64, _>("base_generation")?
            != i(generation.checked_sub(1).ok_or(INVALID)?)?
    {
        return Err(INVALID);
    }
    rehydrate_fixture_storage(FixtureMigrationStorageAxes {
        expected: ExpectedSpaceCloudStorageBinding {
            space_id: space,
            owner,
            destination: from,
            generation,
        },
        phase,
        active,
        last_migration_id,
        created,
        last_event: event,
        last,
    })
    .map_err(|_| INVALID)
}

pub(crate) async fn persist_storage(
    conn: &mut PgConnection,
    storage: &SpaceCloudStorage,
) -> Result<(), StoreError> {
    let s = storage.space_id().as_uuid();
    let last = storage.last_operation();
    let op = last.id.as_uuid();
    let t = last.recorded_at.get();
    let generation = i(storage.generation())?;
    let prior = i(last.fingerprint.base_generation)?;
    // Existing 0054 trigger mints a DB-owned full-xid one-use witness.
    let bumped=sqlx::query("UPDATE app.spaces SET generation=generation+1,updated_at=to_timestamp($2) WHERE space_id=$1 AND owner_account_id=$3")
        .bind(s).bind(t).bind(storage.owner().as_uuid()).execute(&mut *conn).await?;
    if bumped.rows_affected() != 1 {
        return Err(INVALID);
    }
    let result=match &last.fingerprint.kind {
        K::Begin {migration_id, mode:SpaceCloudMigrationMode::Manual, actor:Some(actor), device_id:Some(device),method:Some(ReauthenticationMethod::VaultPassword),from,to,source_provider,destination_provider,source_provider_account_ref,destination_provider_account_ref,source_oauth_scope_binding,destination_oauth_scope_binding,source_serving:CloudServingState::Usable,destination_serving:CloudServingState::Usable,epoch,policy_version,total_objects,total_bytes,free_space:DestinationFreeSpace::Known{free_bytes},quota_used_bytes,quota_reserved_bytes,quota_limit_bytes,..} =>
            sqlx::query("UPDATE app.space_cloud_storages SET phase='copying',migration_id=$6,last_migration_id=$6,from_cloud_connection_id=$7,from_storage_connection_id=$8,to_cloud_connection_id=$9,to_storage_connection_id=$10,total_objects=$11,total_bytes=$12,copied_objects=0,copied_bytes=0,fence_epoch=$13,fence_policy_version=$14,generation=$4,last_event_at=to_timestamp($3),last_operation_id=$2,last_operation_kind='begin',base_generation=$5,resulting_generation=$4,resulting_phase='copying',resulting_destination_cloud_connection_id=$7,resulting_destination_storage_connection_id=$8,resulting_copied_objects=0,resulting_copied_bytes=0,operation_epoch=$13,operation_policy_version=$14,actor_account_id=$15,device_id=$16,method='vault_password',mode='manual',old_owner_account_id=NULL,source_provider=$17,destination_provider=$18,source_provider_account_ref_id=$19,destination_provider_account_ref_id=$20,source_oauth_scope_binding_id=$21,destination_oauth_scope_binding_id=$22,source_serving='usable',destination_serving='usable',free_space_bytes=$23,quota_used_bytes=$24,quota_reserved_bytes=$25,quota_limit_bytes=$26,verify_conclusion=NULL,aborter=NULL,cleanup_kind=NULL,cleanup_conclusion=NULL,authorization_lost_side=NULL WHERE space_id=$1 AND generation=$5 AND phase='idle'")
                .bind(s).bind(op).bind(t).bind(generation).bind(prior).bind(migration_id.as_uuid()).bind(from.cloud_connection_id().as_uuid()).bind(from.storage_connection_id().as_uuid()).bind(to.cloud_connection_id().as_uuid()).bind(to.storage_connection_id().as_uuid()).bind(i(*total_objects)?).bind(i(*total_bytes)?).bind(i64::from(epoch.get())).bind(i(policy_version.get())?).bind(actor.as_uuid()).bind(device.as_uuid()).bind(label_provider(*source_provider)?).bind(label_provider(*destination_provider)?).bind(source_provider_account_ref.as_uuid()).bind(destination_provider_account_ref.as_uuid()).bind(source_oauth_scope_binding.as_uuid()).bind(destination_oauth_scope_binding.as_uuid()).bind(i(*free_bytes)?).bind(i(*quota_used_bytes)?).bind(i(*quota_reserved_bytes)?).bind(i(*quota_limit_bytes)?).execute(&mut *conn).await?,
        K::Abort {migration_id,by:MigrationAborter::Owner,actor:Some(actor),device_id:Some(device),epoch,policy_version,..} =>
            sqlx::query("UPDATE app.space_cloud_storages SET phase='aborted_cleanup_pending',generation=$4,last_event_at=to_timestamp($3),last_operation_id=$2,last_operation_kind='abort',base_generation=$5,resulting_generation=$4,resulting_phase='aborted_cleanup_pending',operation_epoch=$7,operation_policy_version=$8,actor_account_id=$9,device_id=$10,method=NULL,mode=NULL,old_owner_account_id=NULL,source_provider=NULL,destination_provider=NULL,source_provider_account_ref_id=NULL,destination_provider_account_ref_id=NULL,source_oauth_scope_binding_id=NULL,destination_oauth_scope_binding_id=NULL,source_serving=NULL,destination_serving=NULL,free_space_bytes=NULL,quota_used_bytes=NULL,quota_reserved_bytes=NULL,quota_limit_bytes=NULL,verify_conclusion=NULL,aborter='owner',cleanup_kind=NULL,cleanup_conclusion=NULL,authorization_lost_side=NULL WHERE space_id=$1 AND generation=$5 AND phase='copying' AND migration_id=$6")
                .bind(s).bind(op).bind(t).bind(generation).bind(prior).bind(migration_id.as_uuid()).bind(i64::from(epoch.get())).bind(i(policy_version.get())?).bind(actor.as_uuid()).bind(device.as_uuid()).execute(&mut *conn).await?,
        K::ConfirmCleanup {migration_id,epoch,policy_version,cleanup_kind:duovault_domain::space_cloud_migration::MigrationCleanupKind::PartialDestinationCopy,conclusion:duovault_domain::space_cloud_migration::MigrationCleanupConclusion::Confirmed,..} =>
            sqlx::query("UPDATE app.space_cloud_storages SET phase='idle',migration_id=NULL,total_objects=NULL,total_bytes=NULL,copied_objects=NULL,copied_bytes=NULL,fence_epoch=NULL,fence_policy_version=NULL,generation=$4,last_event_at=to_timestamp($3),last_operation_id=$2,last_operation_kind='confirm_cleanup',base_generation=$5,resulting_generation=$4,resulting_phase='idle',operation_epoch=$7,operation_policy_version=$8,actor_account_id=NULL,device_id=NULL,aborter=NULL,cleanup_kind='partial_destination_copy',cleanup_conclusion='confirmed' WHERE space_id=$1 AND generation=$5 AND phase='aborted_cleanup_pending' AND migration_id=$6")
                .bind(s).bind(op).bind(t).bind(generation).bind(prior).bind(migration_id.as_uuid()).bind(i64::from(epoch.get())).bind(i(policy_version.get())?).execute(&mut *conn).await?,
        _=>return Err(INVALID)
    };
    if result.rows_affected() != 1 {
        return Err(INVALID);
    }
    Ok(())
}

/// Persist actual quota fingerprint and exact state transition; no release
/// from abort or elapsed TTL. Existing native quota SQL validates each row.
pub(crate) async fn persist_quota(
    conn: &mut PgConnection,
    expected: ExpectedAccountQuotaLedgerBinding,
    quota: &AccountQuotaLedger,
    limit: u64,
) -> Result<(), StoreError> {
    let record = quota.to_record();
    let last = record.last_operation().ok_or(INVALID)?;
    let (kind, owner, space, migration, op, bytes, at, generation, from, to) = match last {
        QuotaOperationFingerprint::HoldMigration {
            operation_id,
            owner,
            migration_id,
            space_id,
            from,
            to,
            bytes,
            occurred_at,
            resulting_generation,
        } => (
            "hold_migration",
            *owner,
            *space_id,
            *migration_id,
            *operation_id,
            *bytes,
            *occurred_at,
            *resulting_generation,
            Some(*from),
            Some(*to),
        ),
        QuotaOperationFingerprint::ReleaseMigration {
            operation_id,
            owner,
            migration_id,
            space_id,
            bytes,
            occurred_at,
            resulting_generation,
        } => (
            "release_migration",
            *owner,
            *space_id,
            *migration_id,
            *operation_id,
            *bytes,
            *occurred_at,
            *resulting_generation,
            None,
            None,
        ),
        _ => return Err(INVALID),
    };
    if owner != expected.account_id
        || generation != expected.generation.checked_add(1).ok_or(INVALID)?
    {
        return Err(INVALID);
    }
    let hold = kind == "hold_migration";
    let n=sqlx::query("UPDATE app.account_quota_ledgers SET generation=$2,entries_created=entries_created+$3,hold_writes=hold_writes+$3,migration_release_writes=migration_release_writes+$4,last_occurred_at=to_timestamp($5),last_operation_at=to_timestamp($5),last_operation_kind=$6,last_operation_id=$7,last_operation_occurred_at=to_timestamp($5),last_operation_space_id=$8,last_operation_migration_id=$9,last_operation_owner_account_id=$1,last_operation_bytes=$10,last_operation_from_connection_id=$11,last_operation_to_connection_id=$12,last_operation_limit_bytes=$13,last_operation_item_id=NULL,last_operation_added_by_account_id=NULL,last_operation_release_cause=NULL,last_operation_entry_count=NULL,last_operation_purged_count=NULL,last_operation_entries_purged=NULL,last_operation_markers_purged=NULL,last_operation_from_owner_account_id=NULL,last_operation_to_owner_account_id=NULL,last_operation_transfer_id=NULL,last_operation_upload_id=NULL,last_operation_reserve_operation_id=NULL,last_operation_actor_account_id=NULL,last_operation_device_id=NULL,last_operation_owner_at_reserve_account_id=NULL,last_operation_destination_connection_id=NULL,last_operation_epoch=NULL,last_operation_policy_version=NULL,last_operation_bundle_original_bytes=NULL,last_operation_bundle_optimized_bytes=NULL,last_operation_bundle_preview_bytes=NULL,last_operation_provider_reserved=NULL,last_operation_deadline_at=NULL,last_operation_max_evidence_window_secs=NULL,last_operation_provider_available_bytes=NULL WHERE account_id=$1 AND generation=$14")
        .bind(owner.as_uuid()).bind(i(generation)?).bind(i64::from(hold)).bind(i64::from(!hold)).bind(at.get()).bind(kind).bind(op.as_uuid()).bind(space.as_uuid()).bind(migration.as_uuid()).bind(i(bytes.get())?).bind(from.map(StorageConnectionId::as_uuid)).bind(to.map(StorageConnectionId::as_uuid)).bind(if hold{Some(i(limit)?)}else{None}).bind(i(expected.generation)?).execute(&mut *conn).await?;
    if n.rows_affected() != 1 {
        return Err(INVALID);
    }
    let n = if hold {
        sqlx::query("INSERT INTO app.account_quota_ledger_entries(account_id,entry_kind,entry_id,space_id,state,bytes,held_at,from_connection_id,to_connection_id) VALUES($1,'migration_copy',$2,$3,'held',$4,to_timestamp($5),$6,$7)")
            .bind(owner.as_uuid()).bind(migration.as_uuid()).bind(space.as_uuid()).bind(i(bytes.get())?).bind(at.get()).bind(from.ok_or(INVALID)?.as_uuid()).bind(to.ok_or(INVALID)?.as_uuid()).execute(&mut *conn).await?
    } else {
        sqlx::query("UPDATE app.account_quota_ledger_entries SET state='released',released_at=to_timestamp($3),release_cause='migration_terminal' WHERE account_id=$1 AND entry_id=$2 AND state='held' AND bytes=$4")
            .bind(owner.as_uuid()).bind(migration.as_uuid()).bind(at.get()).bind(i(bytes.get())?).execute(&mut *conn).await?
    };
    if n.rows_affected() != 1 {
        return Err(INVALID);
    }
    Ok(())
}
