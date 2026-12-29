//! Persist exact actual lifecycle/storage/empty-invite results of a first
//! synthetic ownership transfer. Caller owns the compound canonical-lock
//! transaction, including membership/ledger/audit/quota and run publication.
use crate::StoreError;
use duovault_domain::{
    cloud_connection::{CloudProvider, CloudServingState},
    ids::AccountId,
    invite::{SpaceInviteSlot, UnixSeconds},
    lifecycle::{
        LifecycleOperationKind, LifecyclePhase, OperationParameters, RecordedOutcome,
        SpaceLifecycle,
    },
    space_cloud_migration::{
        SpaceCloudMigrationFingerprintKind, SpaceCloudMigrationPhase, SpaceCloudStorage,
    },
};
use sqlx::PgConnection;
const INVALID: StoreError = StoreError::InvalidStoredState;
fn n(value: u64) -> Result<i64, StoreError> {
    i64::try_from(value).map_err(|_| INVALID)
}
fn changed(count: u64) -> Result<(), StoreError> {
    if count == 1 { Ok(()) } else { Err(INVALID) }
}

/// First transfer only; no mutable historical object, invite or config event
/// rewriting. Exact current owner/phase/fences and native fingerprints are
/// required. The FK/aggregate validators remain deferred across this bundle.
pub(crate) async fn persist_transfer_publish_rows(
    conn: &mut PgConnection,
    old_owner: AccountId,
    lifecycle: &SpaceLifecycle,
    storage: &SpaceCloudStorage,
    membership_generation: u64,
    invite_slot: &SpaceInviteSlot,
    now: UnixSeconds,
) -> Result<(), StoreError> {
    let new_owner = lifecycle.owner();
    let space = lifecycle.space_id();
    let last = lifecycle.to_record().last_operation().ok_or(INVALID)?;
    let pending = lifecycle.pending_source_deletion().ok_or(INVALID)?;
    let OperationParameters::Commit {
        transfer_id,
        total,
        used_after,
        limit,
        owned_spaces_before_transfer,
        max_owned_spaces,
    } = last.parameters
    else {
        return Err(INVALID);
    };
    if old_owner == new_owner
        || lifecycle.member().is_some()
        || lifecycle.phase() != LifecyclePhase::Open
        || lifecycle.security_lock()
        || lifecycle.cloud_quota_policy_lock()
        || lifecycle.expired_awaiting_extension()
        || last.kind != LifecycleOperationKind::CommitTransfer
        || last.actor != Some(new_owner)
        || last.outcome != RecordedOutcome::Applied
        || last.resulting_policy_version != lifecycle.policy_version()
        || lifecycle.last_event_at() != now
        || pending.transfer_id != transfer_id
        || pending.former_owner != old_owner
        || pending.failure_noted
        || storage.space_id() != space
        || storage.owner() != new_owner
        || storage.phase() != SpaceCloudMigrationPhase::Idle
        || invite_slot.space_id() != space
        || invite_slot.owner_id() != new_owner
        || invite_slot.current().is_some()
    {
        return Err(INVALID);
    }
    let storage_last = storage.last_operation();
    let fp = &storage_last.fingerprint;
    let SpaceCloudMigrationFingerprintKind::ObserveOwnershipTransfer {
        old_owner: recorded_old,
        new_owner: recorded_new,
        new_destination,
        destination_owner,
        provider,
        provider_account_ref,
        oauth_scope_binding,
        serving,
        epoch,
        policy_version,
    } = &fp.kind
    else {
        return Err(INVALID);
    };
    if *recorded_old != old_owner
        || *recorded_new != new_owner
        || *destination_owner != new_owner
        || *new_destination != storage.destination()
        || fp.resulting_destination != storage.destination()
        || *epoch != lifecycle.epoch()
        || *policy_version != lifecycle.policy_version()
        || storage_last.recorded_at != now
        || fp.resulting_phase != SpaceCloudMigrationPhase::Idle
        || fp.resulting_generation != storage.generation()
        || fp.base_generation != 1
        || fp.resulting_generation != 2
        || fp.resulting_copied_objects != 0
        || fp.resulting_copied_bytes != 0
    {
        return Err(INVALID);
    }
    let provider = match provider {
        CloudProvider::GoogleDrive => "google_drive",
        CloudProvider::OneDrive => "one_drive",
        CloudProvider::Unknown => return Err(INVALID),
    };
    let serving = match serving {
        CloudServingState::Usable => "usable",
        CloudServingState::UsableDegraded => "usable_degraded",
        CloudServingState::LockedCloud => return Err(INVALID),
    };
    let s = space.as_uuid();
    let old = old_owner.as_uuid();
    let new = new_owner.as_uuid();
    let at = now.get();
    let e = i64::from(lifecycle.epoch().get());
    let p = n(lifecycle.policy_version().get())?;
    let mg = n(membership_generation)?;
    let lifecycle_generation = n(lifecycle.generation())?;
    let over = lifecycle.over_limit();
    // Owner row first: historical config owner change and storage observation
    // guards require the new owner already present, and membership FK checks
    // run deferred after the compound system departure writes its row.
    changed(sqlx::query("UPDATE app.spaces SET owner_account_id=$3,generation=generation+1,epoch=$4,policy_version=$5,membership_version=$6,updated_at=to_timestamp($7) WHERE space_id=$1 AND owner_account_id=$2 AND epoch=$4-1 AND policy_version=$5-1 AND membership_version=$6-1 AND EXISTS(SELECT 1 FROM app.space_fixture_transfer_runs r WHERE r.transfer_id=$8 AND r.space_id=app.spaces.space_id AND r.phase='copying' AND r.from_owner=$2 AND r.to_owner=$3 AND (r.source_epoch,r.copy_policy,r.membership_version,r.manifest_version,r.state_version)=(app.spaces.epoch,app.spaces.policy_version,app.spaces.membership_version,app.spaces.manifest_version,app.spaces.generation))")
        .bind(s).bind(old).bind(new).bind(e).bind(p).bind(mg).bind(at).bind(transfer_id.as_uuid()).execute(&mut *conn).await?.rows_affected())?;
    changed(sqlx::query("UPDATE app.space_lifecycles SET owner_account_id=$3,member_account_id=NULL,phase_kind='open',transfer_id=NULL,transfer_to_member_account_id=NULL,transfer_requested_at=NULL,transfer_origin=NULL,copy_started_at=NULL,closure_deadline=NULL,required_copy_total_bytes=NULL,security_lock=false,cloud_quota_policy_lock=false,expired_awaiting_extension=false,over_limit_since=CASE WHEN $10::bigint IS NULL THEN NULL ELSE to_timestamp($10) END,over_limit_resolve_by=CASE WHEN $11::bigint IS NULL THEN NULL ELSE to_timestamp($11) END,over_limit_overdue_noted=$12,epoch=$4,policy_version=$5,generation=$6,last_event_at=to_timestamp($7),pending_source_transfer_id=$8,pending_source_former_owner_account_id=$2,pending_source_failure_noted=false,last_operation_id=$9,last_operation_kind='commit_transfer',last_operation_actor_account_id=$3,last_operation_outcome='applied',last_operation_resulting_policy_version=$5,last_param_transfer_id=$8,last_param_member_account_id=NULL,last_param_delete_mode=NULL,last_param_new_deadline=NULL,last_param_expiry_deadline=NULL,last_param_expiry_behavior=NULL,last_param_cloud_policy_state=NULL,last_param_readiness_available_bytes=NULL,last_param_readiness_required_bytes=NULL,last_param_commit_total_bytes=$13,last_param_commit_used_after_bytes=$14,last_param_commit_limit_bytes=$15,last_param_commit_owned_spaces_before=$16,last_param_commit_max_owned_spaces=$17,last_param_within_owned_spaces=NULL,last_param_within_max_owned_spaces=NULL,last_param_within_used_bytes=NULL,last_param_within_limit_bytes=NULL WHERE space_id=$1 AND owner_account_id=$2 AND member_account_id=$3 AND phase_kind='transfer_copying' AND transfer_id=$8 AND epoch=$4-1 AND policy_version=$5-1 AND generation=$6-1 AND pending_source_transfer_id IS NULL AND NOT security_lock")
        .bind(s).bind(old).bind(new).bind(e).bind(p).bind(lifecycle_generation).bind(at).bind(transfer_id.as_uuid()).bind(last.id.as_uuid()).bind(over.map(|o|o.since.get())).bind(over.map(|o|o.resolve_by.get())).bind(over.map(|o|o.overdue_noted)).bind(n(total.get())?).bind(n(used_after.get())?).bind(n(limit.get())?).bind(i64::from(owned_spaces_before_transfer)).bind(i64::from(max_owned_spaces)).execute(&mut *conn).await?.rows_affected())?;
    // Pure ownership binding: do not rewrite old config's last operation or
    // event timestamp. Existing SQL validates unchanged configuration axes.
    changed(sqlx::query("UPDATE app.space_configurations SET owner_account_id=$3,generation=generation+1 WHERE space_id=$1 AND owner_account_id=$2")
        .bind(s).bind(old).bind(new).execute(&mut *conn).await?.rows_affected())?;
    changed(sqlx::query("UPDATE app.space_invite_slots SET owner_account_id=$3,generation=generation+1,updated_at=to_timestamp($4) WHERE space_id=$1 AND owner_account_id=$2 AND current_invite_id IS NULL")
        .bind(s).bind(old).bind(new).bind(at).execute(&mut *conn).await?.rows_affected())?;
    changed(sqlx::query("UPDATE app.space_cloud_storages SET owner_account_id=$3,destination_cloud_connection_id=$4,destination_storage_connection_id=$5,phase='idle',generation=$6,last_event_at=to_timestamp($7),last_operation_id=$8,last_operation_kind='observe_ownership_transfer',base_generation=$9,resulting_generation=$6,resulting_phase='idle',resulting_destination_cloud_connection_id=$4,resulting_destination_storage_connection_id=$5,resulting_copied_objects=0,resulting_copied_bytes=0,operation_epoch=$10,operation_policy_version=$11,old_owner_account_id=$2,destination_provider=$12,destination_provider_account_ref_id=$13,destination_oauth_scope_binding_id=$14,destination_serving=$15 WHERE space_id=$1 AND owner_account_id=$2 AND phase='idle' AND generation=$9 AND last_operation_kind='genesis' AND EXISTS(SELECT 1 FROM app.space_fixture_transfer_runs r WHERE r.transfer_id=$16 AND r.space_id=app.space_cloud_storages.space_id AND r.phase='copying' AND r.from_owner=$2 AND r.to_owner=$3 AND r.source_storage_genesis_operation=app.space_cloud_storages.last_operation_id AND r.source_cloud=app.space_cloud_storages.destination_cloud_connection_id AND r.source_storage=app.space_cloud_storages.destination_storage_connection_id AND r.destination_cloud=$4 AND r.destination_storage=$5)")
        .bind(s).bind(old).bind(new).bind(new_destination.cloud_connection_id().as_uuid()).bind(new_destination.storage_connection_id().as_uuid()).bind(n(fp.resulting_generation)?).bind(at).bind(storage_last.id.as_uuid()).bind(n(fp.base_generation)?).bind(i64::from(epoch.get())).bind(n(policy_version.get())?).bind(provider).bind(provider_account_ref.as_uuid()).bind(oauth_scope_binding.as_uuid()).bind(serving).bind(transfer_id.as_uuid()).execute(&mut *conn).await?.rows_affected())?;
    Ok(())
}
