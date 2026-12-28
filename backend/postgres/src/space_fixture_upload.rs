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

#[derive(Clone, Copy)]
pub struct FixtureCommitUpload {
    pub space_id: SpaceId,
    pub upload_id: UploadId,
    pub operation_id: UploadOperationId,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FixtureCommitUploadOutcome {
    Committed,
    AlreadyCommitted,
}
fn read_size(n: Option<i64>) -> Result<Option<ByteCount>, StoreError> {
    n.map(|v| u64::try_from(v).map(ByteCount::new).map_err(|_| INVALID))
        .transpose()
}
fn verified(bytes: Option<ByteCount>) -> Option<duovault_domain::upload::ObjectVerification> {
    bytes.map(|actual_bytes| duovault_domain::upload::ObjectVerification {
        actual_bytes,
        integrity: duovault_domain::upload::ObjectIntegrity::Verified,
    })
}
async fn load_upload(
    conn: &mut PgConnection,
    input: FixtureCommitUpload,
    owner: AccountId,
    now: UnixSeconds,
) -> Result<duovault_domain::upload::SpaceItemUpload, StoreError> {
    use duovault_domain::{
        ids::DeviceId,
        lease::PolicyVersion,
        pg17_space_fixture::rehydrate_fixture_upload,
        space::Epoch,
        upload::{
            ExpectedUploadBinding, UploadLastOperation, UploadOperationKind,
            UploadOperationParameters, UploadState,
        },
    };
    // Actual upload row is independently matched against quota-entry
    // immutable fields, not reconstructed from a client or the same row.
    let r=sqlx::query("SELECT q.*,q.bytes::bigint AS total,q.bundle_original_bytes::bigint AS original,q.bundle_optimized_bytes::bigint AS optimized,q.bundle_preview_bytes::bigint AS preview,extract(epoch FROM q.reserved_at)::bigint AS reserved,extract(epoch FROM q.deadline_at)::bigint AS deadline,u.state AS upload_state,u.generation AS upload_generation,extract(epoch FROM u.last_event_at)::bigint AS last_at,extract(epoch FROM u.committed_at)::bigint AS committed,u.last_operation_id,u.last_operation_kind,u.last_operation_actor_account_id FROM app.space_item_uploads u JOIN app.account_quota_ledger_entries q ON q.account_id=u.owner_at_reserve_account_id AND q.upload_id=u.upload_id AND q.entry_id=u.item_id AND q.space_id=u.space_id AND q.reserve_operation_id=u.reserve_operation_id AND q.actor_account_id=u.actor_account_id AND q.device_id=u.device_id AND q.owner_at_reserve_account_id=u.owner_at_reserve_account_id AND q.destination_connection_id=u.destination_connection_id AND q.epoch=u.epoch AND q.policy_version=u.policy_version AND q.bytes=u.quota_bytes AND q.bundle_original_bytes IS NOT DISTINCT FROM u.bundle_original_bytes AND q.bundle_optimized_bytes IS NOT DISTINCT FROM u.bundle_optimized_bytes AND q.bundle_preview_bytes IS NOT DISTINCT FROM u.bundle_preview_bytes AND q.provider_reserved=u.provider_reserved AND q.reserved_at=u.reserved_at AND q.deadline_at=u.deadline_at AND q.max_evidence_window_secs=u.max_evidence_window_secs WHERE u.upload_id=$1 AND u.space_id=$2 AND q.account_id=$3 AND q.entry_kind='item' FOR UPDATE OF u,q")
        .bind(input.upload_id.as_uuid()).bind(input.space_id.as_uuid()).bind(owner.as_uuid()).fetch_optional(conn).await?.ok_or(INVALID)?;
    let bundle = UploadBundle {
        original: read_size(r.try_get("original")?)?,
        optimized: read_size(r.try_get("optimized")?)?,
        preview: read_size(r.try_get("preview")?)?,
    };
    let expected = ExpectedUploadBinding {
        space_id: input.space_id,
        upload_id: input.upload_id,
        item_id: ItemId::from_uuid(r.try_get("entry_id")?).ok_or(INVALID)?,
        reserve_operation_id: UploadOperationId::from_uuid(r.try_get("reserve_operation_id")?)
            .ok_or(INVALID)?,
        actor: AccountId::from_uuid(r.try_get("actor_account_id")?).ok_or(INVALID)?,
        device_id: DeviceId::from_uuid(r.try_get("device_id")?).ok_or(INVALID)?,
        owner_at_reserve: owner,
        destination: StorageConnectionId::from_uuid(r.try_get("destination_connection_id")?)
            .ok_or(INVALID)?,
        epoch: Epoch::from_raw(u32::try_from(r.try_get::<i64, _>("epoch")?).map_err(|_| INVALID)?)
            .ok_or(INVALID)?,
        policy_version: PolicyVersion::new(
            u64::try_from(r.try_get::<i64, _>("policy_version")?).map_err(|_| INVALID)?,
        ),
        bundle,
        total: ByteCount::new(u64::try_from(r.try_get::<i64, _>("total")?).map_err(|_| INVALID)?),
        provider_reserved: r.try_get("provider_reserved")?,
        reserved_at: UnixSeconds::new(r.try_get("reserved")?),
        deadline: UnixSeconds::new(r.try_get("deadline")?),
        max_evidence_window_secs: r.try_get("max_evidence_window_secs")?,
    };
    let (state, last) = match r.try_get::<String, _>("upload_state")?.as_str() {
        "reserved"
            if r.try_get::<String, _>("state")? == "reserved"
                && r.try_get::<Option<Uuid>, _>("last_operation_id")?.is_none() =>
        {
            (UploadState::Reserved, None)
        }
        "committed"
            if r.try_get::<String, _>("state")? == "used"
                && r.try_get::<String, _>("last_operation_kind")? == "commit" =>
        {
            (
                UploadState::Committed {
                    committed_at: UnixSeconds::new(r.try_get("committed")?),
                },
                Some(UploadLastOperation {
                    id: UploadOperationId::from_uuid(r.try_get("last_operation_id")?)
                        .ok_or(INVALID)?,
                    kind: UploadOperationKind::Commit,
                    actor: Some(
                        AccountId::from_uuid(r.try_get("last_operation_actor_account_id")?)
                            .ok_or(INVALID)?,
                    ),
                    parameters: UploadOperationParameters::Commit {
                        original: verified(bundle.original),
                        optimized: verified(bundle.optimized),
                        preview: verified(bundle.preview),
                    },
                }),
            )
        }
        _ => return Err(INVALID),
    };
    rehydrate_fixture_upload(
        &expected,
        state,
        u64::try_from(r.try_get::<i64, _>("upload_generation")?).map_err(|_| INVALID)?,
        UnixSeconds::new(r.try_get("last_at")?),
        last,
        now,
    )
    .map_err(|_| INVALID)
}
impl PgStore {
    /// Real domain commit, audit, quota conversion and manifest fence CAS.
    /// No receipt is inferred from a client: registry state must have been
    /// advanced after independent provider receipt, and all objects match.
    /// # Errors
    /// Stale actor/session/fence, missing/expired provider verification,
    /// mismatched journal or failed database commit.
    pub async fn commit_fake_space_upload(
        &self,
        actor: FixtureVerifiedDevice,
        input: FixtureCommitUpload,
    ) -> Result<FixtureCommitUploadOutcome, StoreError> {
        use duovault_domain::{
            permission::Action,
            pg17_space_fixture::commit_fixture_upload,
            upload::{UploadState, UploadVerificationEvidence},
        };
        let mut tx = self.begin().await?;
        let result=tx.run(async|conn|{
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
            let mut rows=load(conn,input.space_id,owner,now).await?;
            let mut upload=load_upload(conn,input,owner,now).await?;
            let account=actor.expected.account_id;
            if upload.actor()!=account||upload.device_id()!=actor.device_id{return Err(INVALID)}
            let member=if owner==account {MembershipState::Active(Role::Owner)}else if rows.lifecycle.member()==Some(account){MembershipState::Active(Role::Member)}else{return Err(INVALID)};
            let device=match registry.trust_state(Some(actor.device_id)){DeviceTrustState::TrustedPrimary=>DeviceContext::Primary,DeviceTrustState::TrustedSecondary=>DeviceContext::Secondary,_=>return Err(INVALID)};
            let p=sqlx::query("SELECT member_can_view,member_can_add,member_can_delete_own_items,member_can_delete_space FROM app.space_configurations WHERE space_id=$1").bind(input.space_id.as_uuid()).fetch_one(&mut *conn).await?;
            let snapshot=LifecycleSnapshot{space_id:input.space_id,actor:account,device_id:actor.device_id,account:authority.account_state,membership:member,member_permissions:MemberPermissions{can_view:p.try_get("member_can_view")?,can_add:p.try_get("member_can_add")?,can_delete_own_items:p.try_get("member_can_delete_own_items")?,can_delete_space:p.try_get("member_can_delete_space")?},device:DeviceState::Active(device),expected_owner:owner,expected_member:rows.lifecycle.member(),epoch:rows.lifecycle.epoch(),policy_version:rows.lifecycle.policy_version(),restriction:authority.restriction};
            if !rows.lifecycle.authorize_action(&snapshot,Action::AddItem,now){return Err(INVALID)}
            let s=input.space_id.as_uuid();let uid=input.upload_id.as_uuid();let op=input.operation_id.as_uuid();let item_id=upload.item_id().as_uuid();
            let objects=sqlx::query("SELECT *,extract(epoch FROM uploaded_at)::bigint AS seen FROM app.space_upload_object_registry WHERE upload_id=$1 ORDER BY object_id FOR UPDATE").bind(uid).fetch_all(&mut *conn).await?;
            if objects.is_empty(){return Err(INVALID)}
            let mut hash=Sha256::new();hash.update(b"dev-space-upload-commit-v1\0");
            for id in [s,uid,op,item_id,account.as_uuid(),actor.device_id.as_uuid()] {hash.update(id.as_bytes());}
            for object in &objects {
                hash.update(object.try_get::<Uuid,_>("object_id")?.as_bytes());
                hash.update(object.try_get::<String,_>("kind")?.as_bytes());
                hash.update(object.try_get::<i64,_>("ciphertext_size")?.to_be_bytes());
                hash.update(object.try_get::<Vec<u8>,_>("ciphertext_digest")?);
            }
            let fp=OperationIntentFingerprint::from_bytes(hash.finalize().into());
            let receipt=ledger.to_record();
            if let Some(record)=receipt.entries.iter().find(|r|r.operation_uuid==op){
                let exact:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM app.space_upload_operation_refs WHERE space_id=$1 AND operation_id=$2 AND upload_id=$3 AND item_id=$4 AND actor_account_id=$5 AND kind='commit')").bind(s).bind(op).bind(uid).bind(item_id).bind(account.as_uuid()).fetch_one(&mut *conn).await?;
                return if exact && record.fingerprint==fp && matches!(upload.state(),UploadState::Committed{..}) && objects.iter().all(|o|o.try_get::<String,_>("state").is_ok_and(|v|v=="committed")) {
                    Ok(FixtureCommitUploadOutcome::AlreadyCommitted)
                }else{Err(INVALID)};
            }
            if !matches!(upload.state(),UploadState::Reserved){return Err(INVALID)}
            let live:(i64,i64,i64,i64,i64)=sqlx::query_as("SELECT epoch,policy_version,membership_version,manifest_version,generation FROM app.spaces WHERE space_id=$1").bind(s).fetch_one(&mut *conn).await?;
            let mut seen=now.get();
            let mut all=UploadBundle{original:None,optimized:None,preview:None};
            for object in &objects{
                if object.try_get::<String,_>("state")?!="uploaded" || (object.try_get::<i64,_>("epoch")?,object.try_get::<i64,_>("policy_version")?,object.try_get::<i64,_>("membership_version")?,object.try_get::<i64,_>("manifest_version")?,object.try_get::<i64,_>("state_version")?)!=live{return Err(INVALID)}
                seen=seen.min(object.try_get::<i64,_>("seen")?);
                let bytes=ByteCount::new(u64::try_from(object.try_get::<i64,_>("ciphertext_size")?).map_err(|_|INVALID)?);
                match object.try_get::<String,_>("kind")?.as_str(){
                    "original"=>all.original=Some(bytes),"optimized"=>all.optimized=Some(bytes),"preview"=>all.preview=Some(bytes),_=>return Err(INVALID)
                }
            }
            if all!=upload.bundle(){return Err(INVALID)}
            let verification=UploadVerificationEvidence{space_id:input.space_id,upload_id:input.upload_id,item_id:upload.item_id(),destination:upload.destination(),original:verified(all.original),optimized:verified(all.optimized),preview:verified(all.preview),observed_at:UnixSeconds::new(seen),valid_until:UnixSeconds::new(seen.checked_add(upload.max_evidence_window_secs()).ok_or(INVALID)?)};
            let item=commit_fixture_upload(&mut upload,&rows.lifecycle,&snapshot,&verification,input.operation_id,fp,&mut rows.audit,&mut ledger,now).map_err(|_|INVALID)?;
            let t=now.get();let quota_op=Uuid::new_v4();let size=signed(upload.quota_bytes().get())?;
            sqlx::query("UPDATE app.account_quota_ledgers SET generation=generation+1,convert_writes=convert_writes+1,last_occurred_at=to_timestamp($2),last_operation_at=to_timestamp($2),last_operation_kind='convert',last_operation_id=$3,last_operation_occurred_at=to_timestamp($2),last_operation_space_id=$4,last_operation_item_id=$5,last_operation_owner_account_id=$1,last_operation_bytes=$6,last_operation_upload_id=NULL,last_operation_reserve_operation_id=NULL,last_operation_actor_account_id=NULL,last_operation_device_id=NULL,last_operation_owner_at_reserve_account_id=NULL,last_operation_destination_connection_id=NULL,last_operation_epoch=NULL,last_operation_policy_version=NULL,last_operation_bundle_original_bytes=NULL,last_operation_bundle_optimized_bytes=NULL,last_operation_bundle_preview_bytes=NULL,last_operation_provider_reserved=NULL,last_operation_deadline_at=NULL,last_operation_max_evidence_window_secs=NULL,last_operation_limit_bytes=NULL,last_operation_provider_available_bytes=NULL WHERE account_id=$1")
                .bind(owner.as_uuid()).bind(t).bind(quota_op).bind(s).bind(item_id).bind(size).execute(&mut *conn).await?;
            let q=sqlx::query("UPDATE app.account_quota_ledger_entries SET state='used',converted_at=to_timestamp($3) WHERE account_id=$1 AND entry_id=$2 AND state='reserved'").bind(owner.as_uuid()).bind(item_id).bind(t).execute(&mut *conn).await?.rows_affected();if q!=1{return Err(INVALID)}
            let cas=sqlx::query("UPDATE app.spaces SET generation=generation+1,manifest_version=manifest_version+1,updated_at=to_timestamp($7) WHERE space_id=$1 AND epoch=$2 AND policy_version=$3 AND membership_version=$4 AND manifest_version=$5 AND generation=$6").bind(s).bind(live.0).bind(live.1).bind(live.2).bind(live.3).bind(live.4).bind(t).execute(&mut *conn).await?.rows_affected();if cas!=1{return Err(INVALID)}
            let u=sqlx::query("UPDATE app.space_item_uploads SET state='committed',generation=generation+1,committed_at=to_timestamp($2),last_event_at=to_timestamp($2),last_operation_id=$3,last_operation_kind='commit',last_operation_actor_account_id=$4 WHERE upload_id=$1 AND state='reserved'").bind(uid).bind(t).bind(op).bind(account.as_uuid()).execute(&mut *conn).await?.rows_affected();if u!=1{return Err(INVALID)}
            let count=sqlx::query("UPDATE app.space_upload_object_registry SET state='committed',generation=generation+1,committed_at=to_timestamp($2),updated_at=to_timestamp($2) WHERE upload_id=$1 AND state='uploaded'").bind(uid).bind(t).execute(&mut *conn).await?.rows_affected();if usize::try_from(count).map_err(|_|INVALID)?!=objects.len(){return Err(INVALID)}
            sqlx::query("INSERT INTO app.space_item_deletions(space_id,item_id,added_by_account_id,quota_bytes,state,generation,last_event_at) VALUES($1,$2,$3,$4,'present',$5,to_timestamp($6))").bind(s).bind(item.item_id().as_uuid()).bind(account.as_uuid()).bind(size).bind(signed(item.generation())?).bind(t).execute(&mut *conn).await?;
            let audit=rows.audit.to_record();let seq=signed(audit.entries().last().ok_or(INVALID)?.sequence)?;
            sqlx::query("UPDATE app.space_audit_logs SET generation=generation+1,last_sequence=$2,last_occurred_at=to_timestamp($3),last_operation_id=$4,last_operation_recorded_at=to_timestamp($3),last_operation_source_kind='upload',last_operation_entry_kind='item_added',last_operation_actor_kind='account',last_operation_actor_account_id=$5,last_operation_item_id=$6,last_operation_sequence=$2 WHERE space_id=$1").bind(s).bind(seq).bind(t).bind(op).bind(account.as_uuid()).bind(item_id).execute(&mut *conn).await?;
            sqlx::query("INSERT INTO app.space_audit_log_entries(space_id,sequence,source_kind,source_operation_id,kind,actor_kind,actor_account_id,item_id,occurred_at) VALUES($1,$2,'upload',$3,'item_added','account',$4,$5,to_timestamp($6))").bind(s).bind(seq).bind(op).bind(account.as_uuid()).bind(item_id).bind(t).execute(&mut *conn).await?;
            let rec=ledger.to_record();let last=rec.entries.last().ok_or(INVALID)?;
            sqlx::query("INSERT INTO app.space_operation_ledger_entries(space_id,operation_id,sequence,fingerprint,family,kind,outcome,resulting_generation,recorded_at) VALUES($1,$2,$3,$4,'upload','commit','applied',1,to_timestamp($5))").bind(s).bind(op).bind(signed(last.sequence)?).bind(last.fingerprint.as_bytes().as_slice()).bind(t).execute(&mut *conn).await?;
            sqlx::query("UPDATE app.space_operation_ledgers SET generation=generation+1,entry_count=entry_count+1,next_sequence=next_sequence+1,updated_at=to_timestamp($2) WHERE space_id=$1").bind(s).bind(t).execute(&mut *conn).await?;
            sqlx::query("INSERT INTO app.space_upload_operation_refs(space_id,operation_id,upload_id,item_id,actor_account_id,kind) VALUES($1,$2,$3,$4,$5,'commit')").bind(s).bind(op).bind(uid).bind(item_id).bind(account.as_uuid()).execute(&mut *conn).await?;
            Ok(FixtureCommitUploadOutcome::Committed)
        }).await?;
        tx.commit().await?;
        Ok(result)
    }
}
