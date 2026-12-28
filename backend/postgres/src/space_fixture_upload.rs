//! Disposable PG17 upload facade. Reservation uses real domain admission
//! and existing quota/upload journals. Every provider object has an
//! immutable registry row before a byte can be authorized.
use crate::{
    PgStore, StoreError,
    device_registry_fixture::{
        FixtureVerifiedDevice, account_snapshot, current_bound_session, db_now,
    },
    space_fixture_invite::{lock_quota, lock_registry_pair, lock_space, owner_eligible},
    space_fixture_ledger::space_ledger,
    space_fixture_membership_read::load,
};
use duovault_domain::{
    cto_policy::{FREE_STORAGE_BYTES, MEMBER_CONTRIBUTION_SUBCAP_BYTES},
    ids::{AccountId, ItemId, SpaceId, StorageConnectionId, UploadId, UploadOperationId},
    invite::UnixSeconds,
    lease::{DeviceState, MembershipState},
    lifecycle::LifecycleSnapshot,
    operation_ledger::OperationIntentFingerprint,
    permission::{DeviceContext, MemberPermissions},
    pg17_space_fixture::{
        FixtureUploadIntent, record_fixture_upload_operation, reserve_fixture_upload,
    },
    quota::ByteCount,
    sensitive_action::DeviceTrustState,
    space::Role,
    space_operation_ledger::UploadSpaceOperationKind,
    upload::{UploadBundle, UploadObjectKind, UploadQuotaSnapshot},
};
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, Row};
use uuid::Uuid;
const INVALID: StoreError = StoreError::InvalidStoredState;
#[derive(Clone, Copy)]
pub struct FixtureUploadObject {
    pub object_id: Uuid,
    pub kind: UploadObjectKind,
    pub bytes: u64,
    pub digest: [u8; 32],
}
#[derive(Clone)]
pub struct FixtureReserveUpload {
    pub space_id: SpaceId,
    pub upload_id: UploadId,
    pub item_id: ItemId,
    pub reserve_operation: UploadOperationId,
    pub objects: Vec<FixtureUploadObject>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FixtureReserveUploadOutcome {
    Reserved,
    AlreadyReserved,
}
fn kind(k: UploadObjectKind) -> &'static str {
    match k {
        UploadObjectKind::Original => "original",
        UploadObjectKind::Optimized => "optimized",
        UploadObjectKind::Preview => "preview",
    }
}
fn normalized(
    input: &FixtureReserveUpload,
    actor: FixtureVerifiedDevice,
) -> Result<(UploadBundle, OperationIntentFingerprint), StoreError> {
    if input.objects.is_empty() || input.objects.len() > 3 {
        return Err(INVALID);
    }
    let mut objects = input.objects.clone();
    objects.sort_by_key(|o| kind(o.kind));
    if objects.iter().any(|o| {
        o.object_id.is_nil() || o.bytes == 0 || o.bytes > FREE_STORAGE_BYTES || o.digest == [0; 32]
    }) || objects.windows(2).any(|w| w[0].kind == w[1].kind)
        || objects
            .iter()
            .enumerate()
            .any(|(i, o)| objects[..i].iter().any(|p| p.object_id == o.object_id))
    {
        return Err(INVALID);
    }
    let mut hash = Sha256::new();
    hash.update(b"dev-space-upload-reserve-v1\0");
    for id in [
        input.space_id.as_uuid(),
        input.upload_id.as_uuid(),
        input.item_id.as_uuid(),
        input.reserve_operation.as_uuid(),
        actor.expected.account_id.as_uuid(),
        actor.device_id.as_uuid(),
    ] {
        hash.update(id.as_bytes());
    }
    for o in &objects {
        hash.update(kind(o.kind).as_bytes());
        hash.update(o.object_id.as_bytes());
        hash.update(o.bytes.to_be_bytes());
        hash.update(o.digest);
    }
    let size = |k| {
        objects
            .iter()
            .find(|o| o.kind == k)
            .map(|o| ByteCount::new(o.bytes))
    };
    let bundle = UploadBundle {
        original: size(UploadObjectKind::Original),
        optimized: size(UploadObjectKind::Optimized),
        preview: size(UploadObjectKind::Preview),
    };
    if bundle.original.is_none() && bundle.optimized.is_none() {
        return Err(INVALID);
    }
    Ok((
        bundle,
        OperationIntentFingerprint::from_bytes(hash.finalize().into()),
    ))
}
fn signed(v: u64) -> Result<i64, StoreError> {
    i64::try_from(v).map_err(|_| INVALID)
}
fn bytes(v: Option<ByteCount>) -> Result<Option<i64>, StoreError> {
    v.map(|v| signed(v.get())).transpose()
}
async fn current_owner(conn: &mut PgConnection, space: SpaceId) -> Result<AccountId, StoreError> {
    let id: Uuid = sqlx::query_scalar("SELECT owner_account_id FROM app.spaces WHERE space_id=$1")
        .bind(space.as_uuid())
        .fetch_optional(conn)
        .await?
        .ok_or(INVALID)?;
    AccountId::from_uuid(id).ok_or(INVALID)
}
impl PgStore {
    /// Real reserve and durable provider registration in one transaction.
    /// No client-provided destination, quota limit, device proof or provider
    /// success is accepted. Actual provider bytes come only in the next phase.
    /// # Errors
    /// Unknown/mismatched binding, stale state, quota or database refusal.
    pub async fn reserve_fake_space_upload(
        &self,
        actor: FixtureVerifiedDevice,
        input: FixtureReserveUpload,
    ) -> Result<FixtureReserveUploadOutcome, StoreError> {
        let (bundle, fp) = normalized(&input, actor)?;
        let mut tx = self.begin().await?;
        let result=tx.run(async |conn|{
            let owner=current_owner(conn,input.space_id).await?;
            lock_registry_pair(conn,owner,actor.expected.account_id).await?;
            let at=db_now(conn).await?;
            let registry=crate::device_registry_read::load_locked(conn,&actor.expected,at).await?;
            let (authority,identity)=account_snapshot(conn,&actor.expected).await?;
            owner_eligible(conn,owner).await?;
            lock_quota(conn,owner).await?;
            let row=lock_space(conn,input.space_id).await?;
            if row.owner!=owner{return Err(INVALID)}
            let mut ledger=space_ledger(conn,input.space_id,owner).await?;
            let (_,now)=current_bound_session(conn,&registry,actor,identity).await?;
            let lifecycle_rows=load(conn,input.space_id,owner,now).await?;
            let p=sqlx::query("SELECT member_can_view,member_can_add,member_can_delete_own_items,member_can_delete_space FROM app.space_configurations WHERE space_id=$1")
                .bind(input.space_id.as_uuid()).fetch_one(&mut *conn).await?;
            let a=actor.expected.account_id;
            let membership=if a==owner {MembershipState::Active(Role::Owner)}else if lifecycle_rows.lifecycle.member()==Some(a){MembershipState::Active(Role::Member)}else{return Err(INVALID)};
            let device=match registry.trust_state(Some(actor.device_id)){DeviceTrustState::TrustedPrimary=>DeviceContext::Primary,DeviceTrustState::TrustedSecondary=>DeviceContext::Secondary,_=>return Err(INVALID)};
            let snapshot=LifecycleSnapshot{space_id:input.space_id,actor:a,device_id:actor.device_id,account:authority.account_state,membership,member_permissions:MemberPermissions{can_view:p.try_get("member_can_view")?,can_add:p.try_get("member_can_add")?,can_delete_own_items:p.try_get("member_can_delete_own_items")?,can_delete_space:p.try_get("member_can_delete_space")?},device:DeviceState::Active(device),expected_owner:owner,expected_member:lifecycle_rows.lifecycle.member(),epoch:lifecycle_rows.lifecycle.epoch(),policy_version:lifecycle_rows.lifecycle.policy_version(),restriction:authority.restriction};
            if !lifecycle_rows.lifecycle.authorize_action(&snapshot,duovault_domain::permission::Action::AddItem,now){return Err(INVALID)}
            let records=ledger.to_record();
            if let Some(record)=records.entries.iter().find(|r|r.operation_uuid==input.reserve_operation.as_uuid()){
                let reference:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM app.space_upload_operation_refs WHERE space_id=$1 AND operation_id=$2 AND upload_id=$3 AND item_id=$4 AND actor_account_id=$5 AND kind='reserve')")
                    .bind(input.space_id.as_uuid()).bind(input.reserve_operation.as_uuid()).bind(input.upload_id.as_uuid()).bind(input.item_id.as_uuid()).bind(a.as_uuid()).fetch_one(&mut *conn).await?;
                return if reference&&record.fingerprint==fp{Ok(FixtureReserveUploadOutcome::AlreadyReserved)}else{Err(INVALID)};
            }
            let dest:(Uuid,Uuid)=sqlx::query_as("SELECT st.destination_cloud_connection_id,st.destination_storage_connection_id FROM app.space_cloud_storages st JOIN app.account_cloud_connections c ON c.cloud_connection_id=st.destination_cloud_connection_id AND c.storage_connection_id=st.destination_storage_connection_id AND c.owner_account_id=st.owner_account_id WHERE st.space_id=$1 AND st.owner_account_id=$2 AND st.phase='idle' AND c.state_kind='connected'")
                .bind(input.space_id.as_uuid()).bind(owner.as_uuid()).fetch_optional(&mut *conn).await?.ok_or(INVALID)?;
            let target=StorageConnectionId::from_uuid(dest.1).ok_or(INVALID)?;
            // The dev fixture supports no migration holds. Do not ignore a
            // different quota entry family that would change admission.
            let (used,reserved,unsupported,member_bytes):(i64,i64,i64,i64)=sqlx::query_as("SELECT COALESCE(sum(bytes) FILTER(WHERE state='used'),0)::bigint,COALESCE(sum(bytes) FILTER(WHERE state='reserved'),0)::bigint,count(*) FILTER(WHERE entry_kind<>'item'),COALESCE(sum(bytes) FILTER(WHERE state IN ('used','reserved') AND actor_account_id=$2),0)::bigint FROM app.account_quota_ledger_entries WHERE account_id=$1")
                .bind(owner.as_uuid()).bind(a.as_uuid()).fetch_one(&mut *conn).await?;
            let total=bundle.total().ok_or(INVALID)?.get();
            if unsupported!=0||(a!=owner&&u64::try_from(member_bytes).map_err(|_|INVALID)?.checked_add(total).is_none_or(|v|v>MEMBER_CONTRIBUTION_SUBCAP_BYTES)){return Err(INVALID)}
            let quota=UploadQuotaSnapshot{owner,destination:target,destination_owner:owner,used:ByteCount::new(u64::try_from(used).map_err(|_|INVALID)?),reserved_other:ByteCount::new(u64::try_from(reserved).map_err(|_|INVALID)?),limit:ByteCount::new(FREE_STORAGE_BYTES),provider_available:None,provider_reserved_other:ByteCount::new(0),observed_at:now,valid_until:UnixSeconds::new(now.get().checked_add(1).ok_or(INVALID)?)};
            let upload=reserve_fixture_upload(&lifecycle_rows.lifecycle,&snapshot,FixtureUploadIntent{upload_id:input.upload_id,item_id:input.item_id,reserve_operation_id:input.reserve_operation,destination:target,bundle},&quota,now).map_err(|_|INVALID)?;
            record_fixture_upload_operation(&upload,&mut ledger,UploadSpaceOperationKind::Reserve,input.reserve_operation,fp,now).map_err(|_|INVALID)?;
            let s=input.space_id.as_uuid();let uid=input.upload_id.as_uuid();let item=input.item_id.as_uuid();let op=input.reserve_operation.as_uuid();
            let epoch=i64::from(upload.epoch().get());let policy=signed(upload.policy_version().get())?;
            let size=signed(upload.quota_bytes().get())?;let date=now.get();let deadline=upload.deadline().get();let window=upload.max_evidence_window_secs();
            let original=bytes(bundle.original)?;let optimized=bytes(bundle.optimized)?;let preview=bytes(bundle.preview)?;
            let quota_op=Uuid::new_v4();
            sqlx::query("UPDATE app.account_quota_ledgers SET generation=generation+1,entries_created=entries_created+1,reserve_writes=reserve_writes+1,last_occurred_at=to_timestamp($2),last_operation_at=to_timestamp($2),last_operation_kind='reserve',last_operation_id=$3,last_operation_occurred_at=to_timestamp($2),last_operation_space_id=$4,last_operation_item_id=$5,last_operation_migration_id=NULL,last_operation_owner_account_id=NULL,last_operation_added_by_account_id=NULL,last_operation_release_cause=NULL,last_operation_bytes=$6,last_operation_entry_count=NULL,last_operation_purged_count=NULL,last_operation_entries_purged=NULL,last_operation_markers_purged=NULL,last_operation_from_owner_account_id=NULL,last_operation_to_owner_account_id=NULL,last_operation_transfer_id=NULL,last_operation_from_connection_id=NULL,last_operation_to_connection_id=NULL,last_operation_upload_id=$7,last_operation_reserve_operation_id=$8,last_operation_actor_account_id=$9,last_operation_device_id=$10,last_operation_owner_at_reserve_account_id=$1,last_operation_destination_connection_id=$11,last_operation_epoch=$12,last_operation_policy_version=$13,last_operation_bundle_original_bytes=$14,last_operation_bundle_optimized_bytes=$15,last_operation_bundle_preview_bytes=$16,last_operation_provider_reserved=false,last_operation_deadline_at=to_timestamp($17),last_operation_max_evidence_window_secs=$18,last_operation_limit_bytes=$19,last_operation_provider_available_bytes=NULL WHERE account_id=$1")
                .bind(owner.as_uuid()).bind(date).bind(quota_op).bind(s).bind(item).bind(size).bind(uid).bind(op).bind(a.as_uuid()).bind(actor.device_id.as_uuid()).bind(dest.1).bind(epoch).bind(policy).bind(original).bind(optimized).bind(preview).bind(deadline).bind(window).bind(signed(FREE_STORAGE_BYTES)?).execute(&mut *conn).await?;
            sqlx::query("INSERT INTO app.account_quota_ledger_entries(account_id,entry_kind,entry_id,space_id,state,bytes,upload_id,reserve_operation_id,actor_account_id,device_id,owner_at_reserve_account_id,destination_connection_id,epoch,policy_version,bundle_original_bytes,bundle_optimized_bytes,bundle_preview_bytes,provider_reserved,reserved_at,deadline_at,max_evidence_window_secs) VALUES($1,'item',$2,$3,'reserved',$4,$5,$6,$7,$8,$1,$9,$10,$11,$12,$13,$14,false,to_timestamp($15),to_timestamp($16),$17)")
                .bind(owner.as_uuid()).bind(item).bind(s).bind(size).bind(uid).bind(op).bind(a.as_uuid()).bind(actor.device_id.as_uuid()).bind(dest.1).bind(epoch).bind(policy).bind(original).bind(optimized).bind(preview).bind(date).bind(deadline).bind(window).execute(&mut *conn).await?;
            sqlx::query("INSERT INTO app.space_item_uploads(upload_id,space_id,item_id,reserve_operation_id,actor_account_id,device_id,owner_at_reserve_account_id,destination_connection_id,epoch,policy_version,bundle_original_bytes,bundle_optimized_bytes,bundle_preview_bytes,quota_bytes,provider_reserved,reserved_at,deadline_at,max_evidence_window_secs,state,generation,last_event_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,false,to_timestamp($15),to_timestamp($16),$17,'reserved',0,to_timestamp($15))")
                .bind(uid).bind(s).bind(item).bind(op).bind(a.as_uuid()).bind(actor.device_id.as_uuid()).bind(owner.as_uuid()).bind(dest.1).bind(epoch).bind(policy).bind(original).bind(optimized).bind(preview).bind(size).bind(date).bind(deadline).bind(window).execute(&mut *conn).await?;
            let (membership_version,manifest_version,generation):(i64,i64,i64)=sqlx::query_as("SELECT membership_version,manifest_version,generation FROM app.spaces WHERE space_id=$1").bind(s).fetch_one(&mut *conn).await?;
            for object in &input.objects{
                sqlx::query("INSERT INTO app.space_upload_object_registry(object_id,upload_id,space_id,cloud_connection_id,storage_connection_id,kind,ciphertext_size,ciphertext_digest,epoch,policy_version,membership_version,manifest_version,state_version,reserved_at,retain_until,state,generation,updated_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,to_timestamp($14),to_timestamp($15),'pending',1,to_timestamp($14))")
                    .bind(object.object_id).bind(uid).bind(s).bind(dest.0).bind(dest.1).bind(kind(object.kind)).bind(signed(object.bytes)?).bind(object.digest.as_slice()).bind(epoch).bind(policy).bind(membership_version).bind(manifest_version).bind(generation).bind(date).bind(deadline).execute(&mut *conn).await?;
            }
            let rec=ledger.to_record();let last=rec.entries.last().ok_or(INVALID)?;
            sqlx::query("INSERT INTO app.space_operation_ledger_entries(space_id,operation_id,sequence,fingerprint,family,kind,outcome,resulting_generation,recorded_at) VALUES($1,$2,$3,$4,'upload','reserve','applied',0,to_timestamp($5))")
                .bind(s).bind(op).bind(signed(last.sequence)?).bind(last.fingerprint.as_bytes().as_slice()).bind(date).execute(&mut *conn).await?;
            sqlx::query("UPDATE app.space_operation_ledgers SET generation=generation+1,entry_count=entry_count+1,next_sequence=next_sequence+1,updated_at=to_timestamp($2) WHERE space_id=$1").bind(s).bind(date).execute(&mut *conn).await?;
            sqlx::query("INSERT INTO app.space_upload_operation_refs(space_id,operation_id,upload_id,item_id,actor_account_id,kind) VALUES($1,$2,$3,$4,$5,'reserve')").bind(s).bind(op).bind(uid).bind(item).bind(a.as_uuid()).execute(&mut *conn).await?;
            Ok(FixtureReserveUploadOutcome::Reserved)
        }).await?;
        tx.commit().await?;
        Ok(result)
    }
}
