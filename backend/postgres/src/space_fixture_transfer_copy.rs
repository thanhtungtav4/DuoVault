//! Candidate Work8 nonempty copy. All provider I/O belongs to a separately
//! scoped fixture broker; this adapter owns only locked durable facts.
use crate::{
    PgStore, StoreError,
    device_registry_fixture::{
        FixtureVerifiedDevice, account_snapshot, current_bound_session, db_now,
    },
    space_fixture_ledger::space_ledger,
    space_fixture_lifecycle::lock_lifecycle_participants,
    space_fixture_lifecycle_notice::enqueue_space_fixture_notice,
    space_fixture_membership_read::load,
    space_fixture_transfer::FixtureTransferOperation,
};
use duovault_domain::{
    ids::{AccountId, SpaceId, TransferId},
    invite::UnixSeconds,
    lease::{DeviceState, MembershipState},
    lifecycle::{
        LifecyclePhase, LifecycleSnapshot, RecipientCloudReadiness,
        RecipientCloudReadinessEvidence, SensitiveOperationKind, TransitionOutcome,
    },
    operation_ledger::OperationIntentFingerprint,
    permission::{DeviceContext, MemberPermissions},
    pg17_space_fixture::transfer::record_fixture_transfer_copy_begin,
    quota::ByteCount,
    sensitive_action::{
        DeviceTrustState, SensitiveAction, SensitiveActionContext, SensitiveActionPolicy,
        SensitiveGrantBinding, SessionAuthentication, VerifiedReauthentication,
        authorize_sensitive_action,
    },
    space::Role,
};
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, Row};
use uuid::Uuid;
const INVALID: StoreError = StoreError::InvalidStoredState;
const TTL: i64 = 120;

/// Independently observed fixture-provider capacity. Struct axes are
/// private; the fixture broker constructs this only from its typed
/// connection capacity response, never from an HTTP recipient field.
#[derive(Clone, Copy)]
pub struct FixtureTransferCapacityProof {
    actor: AccountId,
    session: Uuid,
    transfer: TransferId,
    space: SpaceId,
    destination_cloud: Uuid,
    destination_storage: Uuid,
    required: u64,
    available: u64,
    observed: UnixSeconds,
    valid_until: UnixSeconds,
}
impl FixtureTransferCapacityProof {
    /// Fixture server verification boundary, no normal executable proof.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn from_server_verification(
        actor: FixtureVerifiedDevice,
        input: FixtureTransferOperation,
        destination_cloud: Uuid,
        destination_storage: Uuid,
        required: u64,
        available: u64,
        observed: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> Self {
        Self {
            actor: actor.expected.account_id,
            session: actor.session_id,
            transfer: input.transfer,
            space: input.space,
            destination_cloud,
            destination_storage,
            required,
            available,
            observed,
            valid_until,
        }
    }
}
/// Fresh recipient reauthentication binds the begin-copy operation, capacity
/// observation, exact source/destination scope, and current session. A prior
/// owner request grant is not valid for this different action and actor.
#[must_use]
pub fn fixture_transfer_begin_binding(
    actor: FixtureVerifiedDevice,
    input: FixtureTransferOperation,
    capacity: FixtureTransferCapacityProof,
) -> SensitiveGrantBinding {
    let mut params = Sha256::new();
    params.update(b"dev-transfer-begin-copy-params-v1\0");
    for id in [
        actor.expected.account_id.as_uuid(),
        actor.device_id.as_uuid(),
        input.space.as_uuid(),
        input.transfer.as_uuid(),
        input.operation.as_uuid(),
        input.recipient.as_uuid(),
        capacity.destination_cloud,
        capacity.destination_storage,
    ] {
        params.update(id.as_bytes());
    }
    params.update(capacity.required.to_be_bytes());
    params.update(capacity.available.to_be_bytes());
    let mut fence = Sha256::new();
    fence.update(b"dev-transfer-begin-copy-fence-v1\0");
    fence.update(actor.expected.generation.to_be_bytes());
    fence.update(input.epoch.get().to_be_bytes());
    fence.update(input.policy_version.get().to_be_bytes());
    let mut audience = Sha256::new();
    audience.update(b"dev-transfer-begin-copy-audience-v1\0");
    audience.update(actor.session_id.as_bytes());
    SensitiveGrantBinding {
        param_digest: params.finalize().into(),
        fence_digest: fence.finalize().into(),
        audience_digest: audience.finalize().into(),
        digest_version: SensitiveGrantBinding::SUPPORTED_DIGEST_VERSION,
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FixtureTransferCopyStarted {
    pub object_count: u64,
    pub required_bytes: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FixtureTransferEndpoint {
    pub connection: Uuid,
    pub object: Uuid,
    pub owner: Uuid,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FixtureTransferCopyPlan {
    pub claim: Uuid,
    pub fence: u64,
    pub deadline: i64,
    pub transfer: Uuid,
    pub space: Uuid,
    pub source: FixtureTransferEndpoint,
    pub destination: FixtureTransferEndpoint,
    pub size: u64,
    pub digest: [u8; 32],
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FixtureTransferPurgeKind {
    CancelledDestination,
    RetiredSource,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FixtureTransferPurgePlan {
    pub claim: Uuid,
    pub fence: u64,
    pub deadline: i64,
    pub transfer: Uuid,
    pub space: Uuid,
    pub endpoint: FixtureTransferEndpoint,
    pub kind: FixtureTransferPurgeKind,
}
fn i(v: u64) -> Result<i64, StoreError> {
    i64::try_from(v).map_err(|_| INVALID)
}
fn u(v: i64) -> Result<u64, StoreError> {
    u64::try_from(v).map_err(|_| INVALID)
}

/// Server-derived fixture requirements; capacity itself is measured externally.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FixtureTransferRequirements {
    pub destination_cloud: Uuid,
    pub destination_storage: Uuid,
    pub required: u64,
}
impl PgStore {
    /// Resolve the exact connected current recipient and durable source total.
    /// # Errors
    /// Invalid actor/session, transfer fence, ambiguous connection or source quota.
    pub async fn observe_fake_transfer_requirements(
        &self,
        actor: FixtureVerifiedDevice,
        input: FixtureTransferOperation,
    ) -> Result<FixtureTransferRequirements, StoreError> {
        let mut tx = self.begin().await?;
        let result=tx.run(async|conn|{
            let related:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM app.space_memberships WHERE space_id=$1 AND current_account_id=$2)").bind(input.space.as_uuid()).bind(actor.expected.account_id.as_uuid()).fetch_one(&mut *conn).await?;
            if !related||actor.expected.account_id!=input.recipient{return Err(INVALID)}
            let row=lock_lifecycle_participants(conn,input.space).await?;
            crate::space_fixture_security::require_no_security_fence(conn,input.space).await?;
            if row.member!=Some(input.recipient){return Err(INVALID)}
            let at=db_now(conn).await?;
            let registry=crate::device_registry_read::load_locked(conn,&actor.expected,at).await?;
            let (authority,identity)=account_snapshot(conn,&actor.expected).await?;
            let (_,now)=current_bound_session(conn,&registry,actor,identity).await?;
            if registry.trust_state(Some(actor.device_id))!=DeviceTrustState::TrustedPrimary||authority.account_state!=duovault_domain::lease::AccountState::Active||authority.restriction!=duovault_domain::sensitive_action::AccountRestriction::None{return Err(INVALID)}
            crate::space_fixture_lifecycle::require_unexpired_space(conn,input.space,now).await?;
            let rows=load(conn,input.space,row.owner,now).await?;
            if rows.lifecycle.epoch()!=input.epoch||rows.lifecycle.policy_version()!=input.policy_version||rows.lifecycle.effective_status()!=Some(duovault_domain::status::SpaceStatus::Active)||!matches!(rows.lifecycle.phase(),LifecyclePhase::TransferWaiting{transfer} if transfer.id==input.transfer&&transfer.to_member==input.recipient){return Err(INVALID)}
            let target:Vec<(Uuid,Uuid)>=sqlx::query_as("SELECT cloud_connection_id,storage_connection_id FROM app.account_cloud_connections WHERE owner_account_id=$1 AND state_kind='connected' FOR SHARE").bind(input.recipient.as_uuid()).fetch_all(&mut *conn).await?;
            let [(destination_cloud,destination_storage)]=target.as_slice() else{return Err(INVALID)};
            let required:i64=sqlx::query_scalar("SELECT COALESCE(sum(bytes),0)::bigint FROM app.account_quota_ledger_entries WHERE account_id=$1 AND space_id=$2 AND entry_kind='item' AND state='used'").bind(row.owner.as_uuid()).bind(input.space.as_uuid()).fetch_one(&mut *conn).await?;
            let registry:i64=sqlx::query_scalar("SELECT COALESCE(sum(o.ciphertext_size),0)::bigint FROM app.space_upload_object_registry o JOIN app.space_item_uploads u USING(upload_id) JOIN app.space_item_deletions d ON d.space_id=u.space_id AND d.item_id=u.item_id WHERE o.space_id=$1 AND o.state='committed' AND u.state='committed' AND d.state='present'").bind(input.space.as_uuid()).fetch_one(&mut *conn).await?;
            if required<=0||registry!=required{return Err(INVALID)}
            Ok(FixtureTransferRequirements{destination_cloud:*destination_cloud,destination_storage:*destination_storage,required:u(required)?})
        }).await?;
        tx.commit().await?;
        Ok(result)
    }
}
impl PgStore {
    /// Recipient on their current trusted primary device starts a real
    /// native transfer-copy operation only with independently verified
    /// fixture provider capacity and a complete durable destination plan.
    /// No bytes or ownership mutation in this transaction.
    /// # Errors
    /// stale/mismatched owner/member/session/manifest/provider, capacity,
    /// active upload/deletion, domain or ledger refusal.
    pub async fn begin_fake_space_transfer_copy(
        &self,
        actor: FixtureVerifiedDevice,
        input: FixtureTransferOperation,
        reauth: VerifiedReauthentication,
        capacity: FixtureTransferCapacityProof,
    ) -> Result<FixtureTransferCopyStarted, StoreError> {
        self.begin_fake_space_transfer_copy_inner(actor, input, reauth, capacity, false)
            .await
    }
    /// Fixture-only controlled real DB time after first actual reservation.
    /// # Errors
    /// Same as begin.
    pub async fn begin_fake_space_transfer_copy_after_first_real_wait(
        &self,
        actor: FixtureVerifiedDevice,
        input: FixtureTransferOperation,
        reauth: VerifiedReauthentication,
        capacity: FixtureTransferCapacityProof,
    ) -> Result<FixtureTransferCopyStarted, StoreError> {
        self.begin_fake_space_transfer_copy_inner(actor, input, reauth, capacity, true)
            .await
    }
    async fn begin_fake_space_transfer_copy_inner(
        &self,
        actor: FixtureVerifiedDevice,
        input: FixtureTransferOperation,
        reauth: VerifiedReauthentication,
        capacity: FixtureTransferCapacityProof,
        wait_after_first: bool,
    ) -> Result<FixtureTransferCopyStarted, StoreError> {
        let mut tx = self.begin().await?;
        let result=tx.run(async|conn|{
            let related:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM app.space_memberships WHERE space_id=$1 AND current_account_id=$2)").bind(input.space.as_uuid()).bind(actor.expected.account_id.as_uuid()).fetch_one(&mut *conn).await?;
            if !related||actor.expected.account_id!=input.recipient{return Err(INVALID)}
            let row=lock_lifecycle_participants(conn,input.space).await?;
            crate::space_fixture_security::require_no_security_fence(conn,input.space).await?;
            if row.member!=Some(input.recipient)||row.owner==input.recipient{return Err(INVALID)}
            let at=db_now(conn).await?;
            let registry=crate::device_registry_read::load_locked(conn,&actor.expected,at).await?;
            let (authority,identity)=account_snapshot(conn,&actor.expected).await?;
            let (session,now)=current_bound_session(conn,&registry,actor,identity).await?;
            if registry.trust_state(Some(actor.device_id))!=DeviceTrustState::TrustedPrimary||
               capacity.actor!=actor.expected.account_id||capacity.session!=actor.session_id||capacity.space!=input.space||capacity.transfer!=input.transfer||
               capacity.observed>now||capacity.valid_until<=now||
               capacity.valid_until.get().checked_sub(capacity.observed.get()).is_none_or(|d|d>60)
            {return Err(INVALID)}
            crate::space_fixture_lifecycle::require_unexpired_space(conn,input.space,now).await?;
            let mut rows=load(conn,input.space,row.owner,now).await?;
            if rows.lifecycle.epoch()!=input.epoch||rows.lifecycle.policy_version()!=input.policy_version{return Err(INVALID)}
            let binding=fixture_transfer_begin_binding(actor,input,capacity);
            if reauth.binding()!=binding||reauth.operation_id().as_uuid()!=input.operation.as_uuid(){return Err(INVALID)}
            let grant=authorize_sensitive_action(SensitiveActionContext{account_id:actor.expected.account_id,account_state:authority.account_state,device_id:Some(actor.device_id),device_trust:registry.trust_state(Some(actor.device_id)),session_authentication:SessionAuthentication::TrustedDevice,restriction:authority.restriction},SensitiveAction::TransferOwnership{space:input.space,recipient:input.recipient},Some(reauth),SensitiveActionPolicy::cto(),now).map_err(|_|INVALID)?;
            if !grant.is_bound_to_session(session)||!grant.obligations().is_empty(){return Err(INVALID)}
            let evidence=grant.into_lifecycle_evidence(SensitiveOperationKind::BeginTransferCopy,input.space,now).map_err(|_|INVALID)?;
            // Exact replay only when actual durable copy run already matches:
            // no new target IDs, no new audit, no reset of copy start fence.
            let fp=OperationIntentFingerprint::from_bytes(binding.param_digest);
            let mut ledger=space_ledger(conn,input.space,row.owner).await?;
            if let Some(record)=ledger.to_record().entries.into_iter().find(|r|r.operation_uuid==input.operation.as_uuid()){
                if record.fingerprint!=fp{return Err(INVALID)}
                let run=sqlx::query("SELECT expected_count,expected_bytes FROM app.space_fixture_transfer_runs WHERE transfer_id=$1 AND space_id=$2 AND begin_operation=$3 AND to_owner=$4 AND phase='copying'").bind(input.transfer.as_uuid()).bind(input.space.as_uuid()).bind(input.operation.as_uuid()).bind(input.recipient.as_uuid()).fetch_optional(&mut *conn).await?.ok_or(INVALID)?;
                return Ok(FixtureTransferCopyStarted{object_count:u(run.try_get("expected_count")?)?,required_bytes:u(run.try_get("expected_bytes")?)?})
            }
            let LifecyclePhase::TransferWaiting{transfer}=rows.lifecycle.phase() else{return Err(INVALID)};
            if transfer.id!=input.transfer||transfer.to_member!=input.recipient{return Err(INVALID)}
            let s=input.space.as_uuid();
            // The source is frozen only after all existing upload/deletion
            // obligations settle; no incomplete source object is copied.
            let unsettled:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM app.space_item_uploads WHERE space_id=$1 AND state IN ('reserved','cleanup_pending')) OR EXISTS(SELECT 1 FROM app.space_item_deletions WHERE space_id=$1 AND state NOT IN ('present','deleted')) OR EXISTS(SELECT 1 FROM app.account_quota_ledger_entries WHERE account_id=$2 AND space_id=$1 AND state IN ('reserved','held'))").bind(s).bind(row.owner.as_uuid()).fetch_one(&mut *conn).await?;
            if unsettled{return Err(INVALID)}
            let source:(Uuid,Uuid,Uuid)=sqlx::query_as("SELECT st.destination_cloud_connection_id,st.destination_storage_connection_id,st.last_operation_id FROM app.space_cloud_storages st JOIN app.account_cloud_connections c ON c.cloud_connection_id=st.destination_cloud_connection_id AND c.storage_connection_id=st.destination_storage_connection_id WHERE st.space_id=$1 AND st.owner_account_id=$2 AND st.phase='idle' AND st.last_operation_kind='genesis' AND c.owner_account_id=$2 AND c.state_kind='connected' FOR SHARE OF st,c").bind(s).bind(row.owner.as_uuid()).fetch_optional(&mut *conn).await?.ok_or(INVALID)?;
            let target:(Uuid,Uuid)=sqlx::query_as("SELECT cloud_connection_id,storage_connection_id FROM app.account_cloud_connections WHERE owner_account_id=$1 AND state_kind='connected' AND cloud_connection_id=$2 AND storage_connection_id=$3 FOR SHARE").bind(input.recipient.as_uuid()).bind(capacity.destination_cloud).bind(capacity.destination_storage).fetch_optional(&mut *conn).await?.ok_or(INVALID)?;
            if source.0==target.0||source.1==target.1{return Err(INVALID)}
            let objects=sqlx::query("SELECT o.object_id,o.ciphertext_size,o.ciphertext_digest FROM app.space_upload_object_registry o JOIN app.space_item_uploads u USING(upload_id) JOIN app.space_item_deletions d ON d.space_id=u.space_id AND d.item_id=u.item_id WHERE o.space_id=$1 AND o.state='committed' AND u.state='committed' AND d.state='present' AND o.cloud_connection_id=$2 AND o.storage_connection_id=$3 ORDER BY o.object_id FOR SHARE OF o,u,d").bind(s).bind(source.0).bind(source.1).fetch_all(&mut *conn).await?;
            // Fail closed on historical committed uploads with no registry or
            // a mixed connection/version mapping. Check exact quota bytes
            // and the declared complete bundle count per current item.
            let (expected_count,expected_bytes):(i64,i64)=sqlx::query_as("SELECT COALESCE(sum(num_nonnulls(u.bundle_original_bytes,u.bundle_optimized_bytes,u.bundle_preview_bytes)),0)::bigint,COALESCE(sum(u.quota_bytes),0)::bigint FROM app.space_item_uploads u JOIN app.space_item_deletions d USING(space_id,item_id) WHERE u.space_id=$1 AND u.state='committed' AND d.state='present'").bind(s).fetch_one(&mut *conn).await?;
            let bytes=objects.iter().try_fold(0_u64, |sum,o|sum.checked_add(u(o.try_get::<i64,_>("ciphertext_size")?)?).ok_or(INVALID))?;
            if objects.is_empty()||u(expected_count)?!=objects.len()as u64||u(expected_bytes)?!=bytes||capacity.required!=bytes||capacity.available<bytes{return Err(INVALID)}
            let quota:i64=sqlx::query_scalar("SELECT COALESCE(sum(bytes),0)::bigint FROM app.account_quota_ledger_entries WHERE account_id=$1 AND space_id=$2 AND entry_kind='item' AND state='used'").bind(row.owner.as_uuid()).bind(s).fetch_one(&mut *conn).await?;
            if u(quota)?!=bytes{return Err(INVALID)}
            let p=sqlx::query("SELECT member_can_view,member_can_add,member_can_delete_own_items,member_can_delete_space FROM app.space_configurations WHERE space_id=$1").bind(s).fetch_one(&mut *conn).await?;
            let snap=LifecycleSnapshot{space_id:input.space,actor:actor.expected.account_id,device_id:actor.device_id,account:authority.account_state,membership:MembershipState::Active(Role::Member),member_permissions:MemberPermissions{can_view:p.try_get("member_can_view")?,can_add:p.try_get("member_can_add")?,can_delete_own_items:p.try_get("member_can_delete_own_items")?,can_delete_space:p.try_get("member_can_delete_space")?},device:DeviceState::Active(DeviceContext::Primary),expected_owner:row.owner,expected_member:row.member,epoch:input.epoch,policy_version:input.policy_version,restriction:authority.restriction};
            let readiness=RecipientCloudReadinessEvidence{space_id:input.space,recipient:input.recipient,state:RecipientCloudReadiness::Ready{available:ByteCount::new(capacity.available),required:ByteCount::new(bytes)},observed_at:capacity.observed,valid_until:capacity.valid_until};
            let transition=rows.lifecycle.begin_transfer_copy(&snap,input.operation,&evidence,&readiness,now).map_err(|_|INVALID)?;
            if !matches!(transition,TransitionOutcome::Applied{..}){return Err(INVALID)}
            record_fixture_transfer_copy_begin(&rows.lifecycle,&mut ledger,&mut rows.audit,input.operation,fp,&transition,now).map_err(|_|INVALID)?;
            let l=rows.lifecycle.to_record();
            let policy=i(l.policy_version().get())?;
            let generation=i(l.generation())?;
            let live:(i64,i64,i64)=sqlx::query_as("UPDATE app.spaces SET generation=generation+1,policy_version=$2,updated_at=to_timestamp($3) WHERE space_id=$1 AND policy_version=$4 RETURNING membership_version,manifest_version,generation").bind(s).bind(policy).bind(now.get()).bind(i(input.policy_version.get())?).fetch_one(&mut *conn).await?;
            sqlx::query("UPDATE app.space_lifecycles SET phase_kind='transfer_copying',transfer_origin='voluntary',copy_started_at=to_timestamp($2),required_copy_total_bytes=$3,policy_version=$4,generation=$5,last_event_at=to_timestamp($2),last_operation_id=$6,last_operation_kind='begin_transfer_copy',last_param_delete_mode=NULL,last_param_new_deadline=NULL,last_operation_actor_account_id=$7,last_operation_outcome='applied',last_operation_resulting_policy_version=$4,last_param_transfer_id=NULL,last_param_readiness_available_bytes=$8,last_param_readiness_required_bytes=$3 WHERE space_id=$1 AND phase_kind='transfer_waiting' AND transfer_id=$9")
                .bind(s).bind(now.get()).bind(i(bytes)?).bind(policy).bind(generation).bind(input.operation.as_uuid()).bind(input.recipient.as_uuid()).bind(i(capacity.available)?).bind(input.transfer.as_uuid()).execute(&mut *conn).await?;
            let e=ledger.to_record().entries.pop().ok_or(INVALID)?;
            sqlx::query("INSERT INTO app.space_operation_ledger_entries(space_id,operation_id,sequence,fingerprint,family,kind,outcome,resulting_generation,recorded_at) VALUES($1,$2,$3,$4,'lifecycle','begin_transfer_copy','applied',$5,to_timestamp($6))").bind(s).bind(input.operation.as_uuid()).bind(i(e.sequence)?).bind(e.fingerprint.as_bytes().as_slice()).bind(generation).bind(now.get()).execute(&mut *conn).await?;
            sqlx::query("UPDATE app.space_operation_ledgers SET generation=generation+1,entry_count=entry_count+1,next_sequence=next_sequence+1,updated_at=to_timestamp($2) WHERE space_id=$1").bind(s).bind(now.get()).execute(&mut *conn).await?;
            if wait_after_first {
                sqlx::query("SAVEPOINT fixture_run_stamp_negative").execute(&mut *conn).await?;
                let attempt=sqlx::query("INSERT INTO app.space_fixture_transfer_runs(transfer_id,space_id,from_owner,to_owner,recipient_device,recipient_session,source_cloud,source_storage,source_storage_genesis_operation,destination_cloud,destination_storage,source_epoch,copy_policy,membership_version,manifest_version,state_version,expected_count,expected_bytes,begin_operation,generation,phase,started_at,updated_at,genesis_txid) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,1,'copying',to_timestamp($20),to_timestamp($20),pg_current_xact_id())")
                .bind(input.transfer.as_uuid()).bind(s).bind(row.owner.as_uuid()).bind(input.recipient.as_uuid()).bind(actor.device_id.as_uuid()).bind(actor.session_id).bind(source.0).bind(source.1).bind(source.2).bind(target.0).bind(target.1).bind(i64::from(l.epoch().get())).bind(policy).bind(live.0).bind(live.1).bind(live.2).bind(expected_count).bind(i(bytes)?).bind(input.operation.as_uuid()).bind(now.get()).execute(&mut *conn).await;
                let denied=matches!(attempt,Err(sqlx::Error::Database(ref e)) if e.code().as_deref()==Some("55000"));
                sqlx::query("ROLLBACK TO SAVEPOINT fixture_run_stamp_negative").execute(&mut *conn).await?;
                sqlx::query("RELEASE SAVEPOINT fixture_run_stamp_negative").execute(&mut *conn).await?;
                if !denied{return Err(INVALID)}
            }
            sqlx::query("INSERT INTO app.space_fixture_transfer_runs(transfer_id,space_id,from_owner,to_owner,recipient_device,recipient_session,source_cloud,source_storage,source_storage_genesis_operation,destination_cloud,destination_storage,source_epoch,copy_policy,membership_version,manifest_version,state_version,expected_count,expected_bytes,begin_operation,generation,phase,started_at,updated_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,1,'copying',to_timestamp($20),to_timestamp($20))")
                .bind(input.transfer.as_uuid()).bind(s).bind(row.owner.as_uuid()).bind(input.recipient.as_uuid()).bind(actor.device_id.as_uuid()).bind(actor.session_id).bind(source.0).bind(source.1).bind(source.2).bind(target.0).bind(target.1).bind(i64::from(l.epoch().get())).bind(policy).bind(live.0).bind(live.1).bind(live.2).bind(expected_count).bind(i(bytes)?).bind(input.operation.as_uuid()).bind(now.get()).execute(&mut *conn).await?;
            // Only the explicit PG fixture clock control exercises malformed
            // reservation axes in nested savepoints. Every probe rolls back.
            if wait_after_first {
                let object=&objects[0];
                let source:Uuid=object.try_get("object_id")?;
                let size:i64=object.try_get("ciphertext_size")?;
                let digest:Vec<u8>=object.try_get("ciphertext_digest")?;
                for (transfer,stamp) in [(input.transfer.as_uuid(),now.get().checked_sub(1).ok_or(INVALID)?),(input.transfer.as_uuid(),now.get().checked_add(100).ok_or(INVALID)?),(Uuid::new_v4(),now.get())] {
                    sqlx::query("SAVEPOINT fixture_reservation_negative").execute(&mut *conn).await?;
                    let attempt=sqlx::query("INSERT INTO app.space_fixture_transfer_objects(transfer_id,source_object,destination_object,ciphertext_size,ciphertext_digest,generation,state,updated_at) VALUES($1,$2,$3,$4,$5,1,'reserved',to_timestamp($6))").bind(transfer).bind(source).bind(Uuid::new_v4()).bind(size).bind(&digest).bind(stamp).execute(&mut *conn).await;
                    let denied=matches!(attempt,Err(sqlx::Error::Database(ref e)) if e.code().as_deref()==Some("55000"));
                    sqlx::query("ROLLBACK TO SAVEPOINT fixture_reservation_negative").execute(&mut *conn).await?;
                    sqlx::query("RELEASE SAVEPOINT fixture_reservation_negative").execute(&mut *conn).await?;
                    if !denied{return Err(INVALID)}
                }
            }
            for (index,object) in objects.iter().enumerate(){
                sqlx::query("INSERT INTO app.space_fixture_transfer_objects(transfer_id,source_object,destination_object,ciphertext_size,ciphertext_digest,generation,state,updated_at) VALUES($1,$2,$3,$4,$5,1,'reserved',to_timestamp($6))").bind(input.transfer.as_uuid()).bind(object.try_get::<Uuid,_>("object_id")?).bind(Uuid::new_v4()).bind(object.try_get::<i64,_>("ciphertext_size")?).bind(object.try_get::<Vec<u8>,_>("ciphertext_digest")?).bind(now.get()).execute(&mut *conn).await?;
                if wait_after_first && index==0 {
                    while db_now(conn).await?.get()<now.get().checked_add(3).ok_or(INVALID)? {tokio::time::sleep(std::time::Duration::from_millis(20)).await;}
                }
            }
            let a=rows.audit.to_record();
            let seq=i(a.entries().last().ok_or(INVALID)?.sequence)?;
            sqlx::query("UPDATE app.space_audit_logs SET generation=generation+1,last_sequence=$2,last_occurred_at=to_timestamp($3),last_operation_id=$4,last_operation_recorded_at=to_timestamp($3),last_operation_source_kind='lifecycle',last_operation_entry_kind='transfer_copy_started',last_operation_item_id=NULL,last_operation_actor_kind='account',last_operation_actor_account_id=$5,last_operation_recovery_deadline=NULL,last_operation_sequence=$2,last_operation_migration_mode=NULL,last_operation_aborter=NULL,last_operation_cleanup_kind=NULL,last_operation_failure_cause=NULL,last_operation_authorization_lost_side=NULL WHERE space_id=$1").bind(s).bind(seq).bind(now.get()).bind(input.operation.as_uuid()).bind(input.recipient.as_uuid()).execute(&mut *conn).await?;
            sqlx::query("INSERT INTO app.space_audit_log_entries(space_id,sequence,source_kind,source_operation_id,kind,actor_kind,actor_account_id,occurred_at) VALUES($1,$2,'lifecycle',$3,'transfer_copy_started','account',$4,to_timestamp($5))").bind(s).bind(seq).bind(input.operation.as_uuid()).bind(input.recipient.as_uuid()).bind(now.get()).execute(&mut *conn).await?;
            enqueue_space_fixture_notice(conn,input.space,input.operation.as_uuid(),"lifecycle","owner","transfer_copy_started",row.owner,now).await?;
            enqueue_space_fixture_notice(conn,input.space,input.operation.as_uuid(),"lifecycle","member","transfer_copy_started",input.recipient,now).await?;
            Ok(FixtureTransferCopyStarted{object_count:u(expected_count)?,required_bytes:bytes})
        }).await?;
        tx.commit().await?;
        Ok(result)
    }
}

async fn scope_space(conn: &mut PgConnection, claim: Uuid) -> Result<SpaceId, StoreError> {
    let s:Uuid=sqlx::query_scalar("SELECT r.space_id FROM app.space_fixture_transfer_objects o JOIN app.space_fixture_transfer_runs r USING(transfer_id) WHERE o.claim_id=$1").bind(claim).fetch_optional(conn).await?.ok_or(INVALID)?;
    SpaceId::from_uuid(s).ok_or(INVALID)
}
async fn scope_transfer(conn: &mut PgConnection, claim: Uuid) -> Result<TransferId, StoreError> {
    let transfer: Uuid = sqlx::query_scalar(
        "SELECT transfer_id FROM app.space_fixture_transfer_objects WHERE claim_id=$1",
    )
    .bind(claim)
    .fetch_optional(conn)
    .await?
    .ok_or(INVALID)?;
    TransferId::from_uuid(transfer).ok_or(INVALID)
}

/// A published or cancelled run can outlive present membership. Purge and
/// its final notice must serialize with both historical participants, not
/// only the new owner. Discover the exact union, lock in canonical order,
/// and refuse a stale topology rather than taking an out-of-order lock.
async fn try_lock_purge_participants(
    conn: &mut PgConnection,
    transfer: TransferId,
    probe: Option<&mut crate::FixtureTopologyProbe>,
) -> Result<bool, StoreError> {
    async fn participants(
        conn: &mut PgConnection,
        transfer: TransferId,
    ) -> Result<Option<(Uuid, Uuid, Vec<Uuid>)>, StoreError> {
        Ok(sqlx::query_as("SELECT r.space_id,s.owner_account_id,ARRAY(SELECT DISTINCT x FROM unnest(ARRAY[r.from_owner,r.to_owner,s.owner_account_id,m.current_account_id,i.consumed_by_account_id]) AS x WHERE x IS NOT NULL ORDER BY x) FROM app.space_fixture_transfer_runs r JOIN app.spaces s USING(space_id) JOIN app.space_memberships m USING(space_id) LEFT JOIN app.space_invites i ON i.space_id=s.space_id AND i.state='consumed' AND i.join_outcome='pending' WHERE r.transfer_id=$1 AND r.phase IN ('cancelled','published')").bind(transfer.as_uuid()).fetch_optional(conn).await?)
    }
    let Some(initial) = participants(conn, transfer).await? else {
        return Ok(false);
    };
    if let Some(probe) = probe {
        probe
            .pause(crate::FixtureTopologyEvent::Discovered(1))
            .await?;
    }
    let locked:Vec<Uuid>=sqlx::query_scalar("SELECT account_id FROM app.account_device_registries WHERE account_id=ANY($1) ORDER BY account_id FOR UPDATE").bind(&initial.2).fetch_all(&mut *conn).await?;
    if initial.2 != locked || participants(conn, transfer).await? != Some(initial.clone()) {
        return Ok(false);
    }
    // Existing receipt dispatcher uses registry -> closure -> identity ->
    // Space. Hold the same contact heads before any Space row is locked.
    // Missing historical contact does not itself block provider purge.
    sqlx::query("SELECT account_id FROM app.account_closures WHERE account_id=ANY($1) ORDER BY account_id FOR SHARE").bind(&initial.2).execute(&mut *conn).await?;
    sqlx::query("SELECT account_id FROM app.account_email_changes WHERE account_id=ANY($1) ORDER BY account_id FOR SHARE").bind(&initial.2).execute(&mut *conn).await?;
    let owner = AccountId::from_uuid(initial.1).ok_or(INVALID)?;
    let space = SpaceId::from_uuid(initial.0).ok_or(INVALID)?;
    crate::space_fixture_invite::lock_quota(conn, owner).await?;
    let row = crate::space_fixture_invite::lock_space(conn, space).await?;
    if row.owner != owner {
        return Ok(false);
    }
    Ok(true)
}
async fn lock_purge_participants(
    conn: &mut PgConnection,
    transfer: TransferId,
) -> Result<(), StoreError> {
    if try_lock_purge_participants(conn, transfer, None).await? {
        Ok(())
    } else {
        Err(INVALID)
    }
}
// Shared exact authority predicate: preflight before an UPDATE that would
// reject revoked/expired recipient under the SQL guard, and independently
// re-evaluate after the real claim stamp. No authority from the queue cursor.
const COPY_AUTHORITY: &str = "FROM app.space_fixture_transfer_objects o JOIN app.space_fixture_transfer_runs r USING(transfer_id) JOIN app.spaces s ON s.space_id=r.space_id JOIN app.space_lifecycles l ON l.space_id=r.space_id JOIN app.account_cloud_connections src ON src.cloud_connection_id=r.source_cloud AND src.owner_account_id=r.from_owner AND src.storage_connection_id=r.source_storage AND src.state_kind='connected' JOIN app.account_cloud_connections dst ON dst.cloud_connection_id=r.destination_cloud AND dst.owner_account_id=r.to_owner AND dst.storage_connection_id=r.destination_storage AND dst.state_kind='connected' WHERE r.phase='copying' AND l.phase_kind='transfer_copying' AND l.transfer_id=r.transfer_id AND l.owner_account_id=r.from_owner AND l.member_account_id=r.to_owner AND NOT l.security_lock AND NOT l.cloud_quota_policy_lock AND NOT l.expired_awaiting_extension AND l.over_limit_since IS NULL AND (r.source_epoch,r.copy_policy,r.membership_version,r.manifest_version,r.state_version)=(s.epoch,s.policy_version,s.membership_version,s.manifest_version,s.generation) AND NOT EXISTS(SELECT 1 FROM app.space_fixture_security_fences f WHERE f.space_id=r.space_id) AND NOT EXISTS(SELECT 1 FROM app.account_locks a WHERE a.account_id IN(r.from_owner,r.to_owner) AND a.state_kind<>'unlocked') AND NOT EXISTS(SELECT 1 FROM app.account_closures a WHERE a.account_id IN(r.from_owner,r.to_owner) AND a.state_kind<>'active') AND NOT EXISTS(SELECT 1 FROM app.account_email_changes a WHERE a.account_id IN(r.from_owner,r.to_owner) AND a.state_kind<>'idle') AND EXISTS(SELECT 1 FROM app.account_auth_sessions a JOIN app.account_auth_session_device_bindings b USING(account_id,session_id) JOIN app.account_devices d ON d.account_id=a.account_id AND d.device_id=b.device_id JOIN app.account_device_registries dr ON dr.account_id=a.account_id WHERE a.account_id=r.to_owner AND a.session_id=r.recipient_session AND b.device_id=r.recipient_device AND dr.primary_device_id=r.recipient_device AND d.status='active' AND a.revoked_at IS NULL AND a.issued_at<=to_timestamp($1) AND a.expires_at>to_timestamp($1))";
async fn copy_candidate_available(
    conn: &mut PgConnection,
    transfer: Uuid,
    object: Uuid,
    space: SpaceId,
    now: UnixSeconds,
) -> Result<bool, StoreError> {
    let query = format!(
        "SELECT 1 {COPY_AUTHORITY} AND o.transfer_id=$2 AND o.source_object=$3 AND (o.state='reserved' OR (o.state='copy_claimed' AND o.lease_until<=to_timestamp($1))) FOR UPDATE OF o FOR SHARE OF src,dst"
    );
    if sqlx::query_scalar::<_, i32>(&query)
        .bind(now.get())
        .bind(transfer)
        .bind(object)
        .fetch_optional(&mut *conn)
        .await?
        .is_none()
    {
        return Ok(false);
    }
    Ok(
        crate::space_fixture_lifecycle::fixture_expiry_deadline(conn, space)
            .await?
            .is_none_or(|(deadline, _)| now < deadline),
    )
}
async fn try_copy_facts(
    conn: &mut PgConnection,
    worker: Uuid,
    claim: Uuid,
    fence: u64,
    now: UnixSeconds,
) -> Result<Option<FixtureTransferCopyPlan>, StoreError> {
    let query = format!(
        "SELECT o.transfer_id,o.source_object,o.destination_object,o.ciphertext_size,o.ciphertext_digest,extract(epoch FROM o.lease_until)::bigint AS deadline,r.space_id,r.from_owner,r.to_owner,r.source_cloud,r.destination_cloud {COPY_AUTHORITY} AND o.claim_id=$2 AND o.worker_id=$3 AND o.generation=$4 AND o.state='copy_claimed' AND o.lease_until>to_timestamp($1) FOR UPDATE OF o FOR SHARE OF src,dst"
    );
    let Some(r) = sqlx::query(&query)
        .bind(now.get())
        .bind(claim)
        .bind(worker)
        .bind(i(fence.checked_add(1).ok_or(INVALID)?)?)
        .fetch_optional(&mut *conn)
        .await?
    else {
        return Ok(None);
    };
    if crate::space_fixture_lifecycle::fixture_expiry_deadline(
        conn,
        SpaceId::from_uuid(r.try_get("space_id")?).ok_or(INVALID)?,
    )
    .await?
    .is_some_and(|(deadline, _)| now >= deadline)
    {
        return Ok(None);
    }
    Ok(Some(FixtureTransferCopyPlan {
        claim,
        fence,
        deadline: r.try_get("deadline")?,
        transfer: r.try_get("transfer_id")?,
        space: r.try_get("space_id")?,
        source: FixtureTransferEndpoint {
            connection: r.try_get("source_cloud")?,
            object: r.try_get("source_object")?,
            owner: r.try_get("from_owner")?,
        },
        destination: FixtureTransferEndpoint {
            connection: r.try_get("destination_cloud")?,
            object: r.try_get("destination_object")?,
            owner: r.try_get("to_owner")?,
        },
        size: u(r.try_get("ciphertext_size")?)?,
        digest: r
            .try_get::<Vec<u8>, _>("ciphertext_digest")?
            .try_into()
            .map_err(|_| INVALID)?,
    }))
}
async fn copy_facts(
    conn: &mut PgConnection,
    worker: Uuid,
    claim: Uuid,
    fence: u64,
    now: UnixSeconds,
) -> Result<FixtureTransferCopyPlan, StoreError> {
    try_copy_facts(conn, worker, claim, fence, now)
        .await?
        .ok_or(INVALID)
}
async fn try_purge_facts(
    conn: &mut PgConnection,
    worker: Uuid,
    claim: Uuid,
    fence: u64,
    now: UnixSeconds,
) -> Result<Option<FixtureTransferPurgePlan>, StoreError> {
    let Some(r)=sqlx::query("SELECT r.space_id,r.transfer_id,r.from_owner,r.to_owner,r.source_cloud,r.destination_cloud,o.source_object,o.destination_object,o.state,extract(epoch FROM o.lease_until)::bigint AS deadline FROM app.space_fixture_transfer_objects o JOIN app.space_fixture_transfer_runs r USING(transfer_id) WHERE o.claim_id=$1 AND o.worker_id=$2 AND o.generation=$3 AND o.lease_until>to_timestamp($4) AND ((r.phase='cancelled' AND o.state='destination_purge_claimed') OR (r.phase='published' AND o.state='source_purge_claimed')) FOR UPDATE OF o").bind(claim).bind(worker).bind(i(fence.checked_add(1).ok_or(INVALID)?)?).bind(now.get()).fetch_optional(conn).await? else{return Ok(None)};
    let (endpoint, kind) = match r.try_get::<String, _>("state")?.as_str() {
        "destination_purge_claimed" => (
            FixtureTransferEndpoint {
                connection: r.try_get("destination_cloud")?,
                object: r.try_get("destination_object")?,
                owner: r.try_get("to_owner")?,
            },
            FixtureTransferPurgeKind::CancelledDestination,
        ),
        "source_purge_claimed" => (
            FixtureTransferEndpoint {
                connection: r.try_get("source_cloud")?,
                object: r.try_get("source_object")?,
                owner: r.try_get("from_owner")?,
            },
            FixtureTransferPurgeKind::RetiredSource,
        ),
        _ => return Err(INVALID),
    };
    Ok(Some(FixtureTransferPurgePlan {
        claim,
        fence,
        deadline: r.try_get("deadline")?,
        transfer: r.try_get("transfer_id")?,
        space: r.try_get("space_id")?,
        endpoint,
        kind,
    }))
}
async fn purge_facts(
    conn: &mut PgConnection,
    worker: Uuid,
    claim: Uuid,
    fence: u64,
    now: UnixSeconds,
) -> Result<FixtureTransferPurgePlan, StoreError> {
    try_purge_facts(conn, worker, claim, fence, now)
        .await?
        .ok_or(INVALID)
}

impl PgStore {
    /// Claim one scoped destination copy with a one-use DB lease. Only
    /// registered plans are visible to the bound internal worker.
    /// # Errors
    /// stale scope, collision, role or DB failure.
    pub async fn claim_fake_transfer_copy(
        &self,
        worker: Uuid,
    ) -> Result<Option<FixtureTransferCopyPlan>, StoreError> {
        if worker.is_nil() {
            return Err(INVALID);
        }
        let mut cursor = self.fixture_claim_cursors.copy.lock().await;
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..crate::pool::FIXTURE_CLAIM_SCAN_LIMIT {
            let mut tx = self.begin().await?;
            let after = *cursor;
            let candidate=tx.run(async|conn|{
                let now=db_now(conn).await?;
                let c:Option<(Uuid,Uuid,Uuid)>=sqlx::query_as("SELECT r.space_id,r.transfer_id,o.source_object FROM app.space_fixture_transfer_runs r JOIN LATERAL (SELECT source_object FROM app.space_fixture_transfer_objects WHERE transfer_id=r.transfer_id AND (state='reserved' OR (state='copy_claimed' AND lease_until<=to_timestamp($1))) ORDER BY source_object LIMIT 1) o ON true WHERE r.phase='copying' ORDER BY CASE WHEN $2::uuid IS NULL OR (r.space_id,r.transfer_id)>($2,$3) THEN 0 ELSE 1 END,r.space_id,r.transfer_id LIMIT 1").bind(now.get()).bind(after.map(|x|x.0)).bind(after.map(|x|x.1)).fetch_optional(conn).await?;
                Ok(c)
            }).await?;
            let Some((sid, transfer, object)) = candidate else {
                tx.rollback().await?;
                *cursor = None;
                return Ok(None);
            };
            if !seen.insert((sid, transfer)) {
                tx.rollback().await?;
                return Ok(None);
            }
            *cursor = Some((sid, transfer));
            let plan=tx.run(async|conn|{
                let space=SpaceId::from_uuid(sid).ok_or(INVALID)?;
                if crate::space_fixture_lifecycle::try_lock_lifecycle_participants_for_queue(conn,space,None,1).await?.is_none(){return Ok(None)}
                let now=db_now(conn).await?;
                if !copy_candidate_available(conn,transfer,object,space,now).await?{return Ok(None)}
                let claim=Uuid::new_v4();
                let stamped:Option<(i64,i64,i64)>=sqlx::query_as("UPDATE app.space_fixture_transfer_objects SET state='copy_claimed',generation=generation+1,worker_id=$3,claim_id=$4,lease_until=to_timestamp($5),updated_at=to_timestamp($6) WHERE transfer_id=$1 AND source_object=$2 AND (state='reserved' OR (state='copy_claimed' AND lease_until<=to_timestamp($6))) RETURNING generation,extract(epoch FROM updated_at)::bigint,extract(epoch FROM lease_until)::bigint").bind(transfer).bind(object).bind(worker).bind(claim).bind(now.get().checked_add(TTL).ok_or(INVALID)?).bind(now.get()).fetch_optional(&mut *conn).await?;
                let Some((generation,recorded,deadline))=stamped else{return Ok(None)};
                if recorded<now.get()||deadline.checked_sub(recorded)!=Some(TTL){return Err(INVALID)}
                let plan=try_copy_facts(conn,worker,claim,u(generation.checked_sub(1).ok_or(INVALID)?)?,UnixSeconds::new(recorded)).await?;
                if plan.as_ref().is_some_and(|p|p.deadline!=deadline){return Err(INVALID)}
                Ok(plan)
            }).await;
            match plan {
                Ok(Some(plan)) => {
                    tx.commit().await?;
                    return Ok(Some(plan));
                }
                Ok(None) => {
                    tx.rollback().await?;
                    tracing::warn!("fixture copy candidate unavailable");
                }
                Err(err) => {
                    tx.rollback().await?;
                    return Err(err);
                }
            }
        }
        tracing::warn!("fixture copy candidate scan budget reached");
        Ok(None)
    }
    /// Revalidate exact copy scope immediately before each external I/O.
    /// # Errors
    /// stale claim, expired fence, unavailable scope.
    pub async fn resolve_fake_transfer_copy(
        &self,
        worker: Uuid,
        claim: Uuid,
        fence: u64,
    ) -> Result<FixtureTransferCopyPlan, StoreError> {
        let mut tx = self.begin().await?;
        let result = tx
            .run(async |conn| {
                let space = scope_space(conn, claim).await?;
                lock_lifecycle_participants(conn, space).await?;
                let now = db_now(conn).await?;
                copy_facts(conn, worker, claim, fence, now).await
            })
            .await?;
        tx.commit().await?;
        Ok(result)
    }
    /// Fixture verifier only, after independently verified destination HEAD.
    /// Exact size/digest and current claim CAS; does not publish ownership.
    /// # Errors
    /// wrong receipt, stale/expired claim, DB guard failure.
    pub async fn mark_fake_transfer_object_verified(
        &self,
        worker: Uuid,
        claim: Uuid,
        fence: u64,
        size: u64,
        digest: [u8; 32],
    ) -> Result<(), StoreError> {
        self.mark_fake_transfer_object_verified_inner(worker, claim, fence, size, digest, false)
            .await
    }
    /// Disposable PG fixture observation seam: wait a real DB second after
    /// the ordinary authority snapshot, before the exact same receipt CAS.
    /// # Errors
    /// Same as mark, or controlled clock boundary unavailable.
    pub async fn mark_fake_transfer_object_verified_after_real_second(
        &self,
        worker: Uuid,
        claim: Uuid,
        fence: u64,
        size: u64,
        digest: [u8; 32],
    ) -> Result<(), StoreError> {
        self.mark_fake_transfer_object_verified_inner(worker, claim, fence, size, digest, true)
            .await
    }
    async fn mark_fake_transfer_object_verified_inner(
        &self,
        worker: Uuid,
        claim: Uuid,
        fence: u64,
        size: u64,
        digest: [u8; 32],
        wait_second: bool,
    ) -> Result<(), StoreError> {
        let mut tx = self.begin().await?;
        tx.run(async|conn|{
            let space=scope_space(conn,claim).await?;lock_lifecycle_participants(conn,space).await?;let now=db_now(conn).await?;
            let f=copy_facts(conn,worker,claim,fence,now).await?;if f.size!=size||f.digest!=digest{return Err(INVALID)}
            if wait_second {
                let expected=now.get().checked_add(1).ok_or(INVALID)?;
                loop {let observed=db_now(conn).await?.get();if observed>=expected{if observed!=expected{return Err(INVALID)}break}tokio::time::sleep(std::time::Duration::from_millis(10)).await;}
            }
            let receipt:Option<(i64,i64)>=sqlx::query_as("UPDATE app.space_fixture_transfer_objects SET state='verified',generation=generation+1,worker_id=NULL,claim_id=NULL,lease_until=NULL,verified_at=to_timestamp($2),updated_at=to_timestamp($2) WHERE claim_id=$1 AND state='copy_claimed' RETURNING extract(epoch FROM updated_at)::bigint,extract(epoch FROM verified_at)::bigint").bind(claim).bind(now.get()).fetch_optional(conn).await?;
            let Some((recorded,verified))=receipt else{return Err(INVALID)};
            if recorded<now.get()||recorded!=verified{return Err(INVALID)}
            Ok(())
        }).await?;
        tx.commit().await
    }
    /// Claim only cancelled destination or published retired source object,
    /// never a copying source or currently published destination.
    /// # Errors
    /// stale or missing scope, DB failure.
    pub async fn claim_fake_transfer_purge(
        &self,
        worker: Uuid,
    ) -> Result<Option<FixtureTransferPurgePlan>, StoreError> {
        self.claim_fake_transfer_purge_inner(worker, None).await
    }
    /// Fixture observer for a real participant-topology race. No authority override.
    /// # Errors
    /// Same as claim.
    pub async fn claim_fake_transfer_purge_with_probe(
        &self,
        worker: Uuid,
        probe: &mut crate::FixtureTopologyProbe,
    ) -> Result<Option<FixtureTransferPurgePlan>, StoreError> {
        self.claim_fake_transfer_purge_inner(worker, Some(probe))
            .await
    }
    async fn claim_fake_transfer_purge_inner(
        &self,
        worker: Uuid,
        mut probe: Option<&mut crate::FixtureTopologyProbe>,
    ) -> Result<Option<FixtureTransferPurgePlan>, StoreError> {
        if worker.is_nil() {
            return Err(INVALID);
        }
        let mut cursor = self.fixture_claim_cursors.purge.lock().await;
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..crate::pool::FIXTURE_CLAIM_SCAN_LIMIT {
            let mut tx = self.begin().await?;
            let after = *cursor;
            let candidate=tx.run(async|conn|{
                let now=db_now(conn).await?;
                let c:Option<(Uuid,Uuid,Uuid,String)>=sqlx::query_as("SELECT r.space_id,r.transfer_id,o.source_object,r.phase FROM app.space_fixture_transfer_runs r JOIN LATERAL (SELECT source_object FROM app.space_fixture_transfer_objects WHERE transfer_id=r.transfer_id AND ((r.phase='cancelled' AND (state='destination_purge_pending' OR (state='destination_purge_claimed' AND lease_until<=to_timestamp($1)))) OR (r.phase='published' AND (state='published' OR (state='source_purge_claimed' AND lease_until<=to_timestamp($1))))) ORDER BY source_object LIMIT 1) o ON true WHERE r.phase IN ('cancelled','published') ORDER BY CASE WHEN $2::uuid IS NULL OR (r.space_id,r.transfer_id)>($2,$3) THEN 0 ELSE 1 END,r.space_id,r.transfer_id LIMIT 1").bind(now.get()).bind(after.map(|x|x.0)).bind(after.map(|x|x.1)).fetch_optional(conn).await?;
                Ok(c)
            }).await?;
            let Some((sid, tid, object, phase)) = candidate else {
                tx.rollback().await?;
                *cursor = None;
                return Ok(None);
            };
            if !seen.insert((sid, tid)) {
                tx.rollback().await?;
                return Ok(None);
            }
            *cursor = Some((sid, tid));
            let probe = probe.take();
            let plan=tx.run(async|conn|{
                let transfer=TransferId::from_uuid(tid).ok_or(INVALID)?;
                if !try_lock_purge_participants(conn,transfer,probe).await?{return Ok(None)}
                let actual:Option<String>=sqlx::query_scalar("SELECT phase FROM app.space_fixture_transfer_runs WHERE transfer_id=$1").bind(tid).fetch_optional(&mut *conn).await?;
                if actual.as_deref()!=Some(phase.as_str()){return Ok(None)}
                let kind=match phase.as_str(){"cancelled"=>"destination_purge_claimed","published"=>"source_purge_claimed",_=>return Err(INVALID)};
                let now=db_now(conn).await?;let claim=Uuid::new_v4();
                let stamped:Option<(i64,i64,i64)>=sqlx::query_as("UPDATE app.space_fixture_transfer_objects SET state=$7,generation=generation+1,worker_id=$3,claim_id=$4,lease_until=to_timestamp($5),updated_at=to_timestamp($6) WHERE transfer_id=$1 AND source_object=$2 AND ((state='destination_purge_pending' AND $7='destination_purge_claimed') OR (state='published' AND $7='source_purge_claimed') OR (state=$7 AND lease_until<=to_timestamp($6))) RETURNING generation,extract(epoch FROM updated_at)::bigint,extract(epoch FROM lease_until)::bigint")
                    .bind(tid).bind(object).bind(worker).bind(claim).bind(now.get().checked_add(TTL).ok_or(INVALID)?).bind(now.get()).bind(kind).fetch_optional(&mut *conn).await?;
                let Some((generation,recorded,deadline))=stamped else{return Ok(None)};
                if recorded<now.get()||deadline.checked_sub(recorded)!=Some(TTL){return Err(INVALID)}
                let plan=try_purge_facts(conn,worker,claim,u(generation.checked_sub(1).ok_or(INVALID)?)?,UnixSeconds::new(recorded)).await?;
                if plan.as_ref().is_some_and(|p|p.deadline!=deadline){return Err(INVALID)}
                Ok(plan)
            }).await;
            match plan {
                Ok(Some(plan)) => {
                    tx.commit().await?;
                    return Ok(Some(plan));
                }
                Ok(None) => {
                    tx.rollback().await?;
                    tracing::warn!("fixture purge candidate unavailable");
                }
                Err(err) => {
                    tx.rollback().await?;
                    return Err(err);
                }
            }
        }
        tracing::warn!("fixture purge candidate scan budget reached");
        Ok(None)
    }
    /// Worker revalidates exact purge claim before external DELETE.
    /// # Errors
    /// stale/mismatched claim, DB failure.
    pub async fn resolve_fake_transfer_purge(
        &self,
        worker: Uuid,
        claim: Uuid,
        fence: u64,
    ) -> Result<FixtureTransferPurgePlan, StoreError> {
        let mut tx = self.begin().await?;
        let result = tx
            .run(async |conn| {
                let transfer = scope_transfer(conn, claim).await?;
                lock_purge_participants(conn, transfer).await?;
                let now = db_now(conn).await?;
                purge_facts(conn, worker, claim, fence, now).await
            })
            .await?;
        tx.commit().await?;
        Ok(result)
    }
    /// Worker presents only the exact independently verified tombstone.
    /// Does not infer source completion from one object.
    /// # Errors
    /// stale claim, mismatch, DB refusal.
    pub async fn complete_fake_transfer_purge(
        &self,
        worker: Uuid,
        claim: Uuid,
        fence: u64,
        object: Uuid,
    ) -> Result<(), StoreError> {
        let mut tx = self.begin().await?;
        tx.run(async|conn|{
            let transfer=scope_transfer(conn,claim).await?;lock_purge_participants(conn,transfer).await?;let now=db_now(conn).await?;
            let f=purge_facts(conn,worker,claim,fence,now).await?;if f.endpoint.object!=object{return Err(INVALID)}
            let receipt:Option<(i64,i64)>=sqlx::query_as("UPDATE app.space_fixture_transfer_objects SET state=$3,generation=generation+1,worker_id=NULL,claim_id=NULL,lease_until=NULL,purged_at=to_timestamp($2),updated_at=to_timestamp($2) WHERE claim_id=$1 RETURNING extract(epoch FROM updated_at)::bigint,extract(epoch FROM purged_at)::bigint").bind(claim).bind(now.get()).bind(match f.kind{FixtureTransferPurgeKind::CancelledDestination=>"destination_purged",FixtureTransferPurgeKind::RetiredSource=>"source_purged"}).fetch_optional(&mut *conn).await?;
            let Some((recorded,purged))=receipt else{return Err(INVALID)};
            if recorded<now.get()||recorded!=purged{return Err(INVALID)}
            if f.kind==FixtureTransferPurgeKind::RetiredSource { crate::space_fixture_transfer_commit::finish_verified_transfer_source_in_tx(conn,TransferId::from_uuid(f.transfer).ok_or(INVALID)?,UnixSeconds::new(recorded)).await?; }
            Ok(())
        }).await?;
        tx.commit().await
    }
}
/// Same transaction as actual domain cancellation. Source registry untouched.
/// Called only when domain emitted CancelCopyAndCleanupDestination.
pub(crate) async fn cancel_copy_rows(
    conn: &mut PgConnection,
    transfer: TransferId,
    now: UnixSeconds,
) -> Result<(), StoreError> {
    let n=sqlx::query("UPDATE app.space_fixture_transfer_runs SET phase='cancelled',generation=generation+1,updated_at=to_timestamp($2) WHERE transfer_id=$1 AND phase='copying'").bind(transfer.as_uuid()).bind(now.get()).execute(&mut *conn).await?.rows_affected();
    if n != 1 {
        return Err(INVALID);
    }
    sqlx::query("UPDATE app.space_fixture_transfer_objects SET state='destination_purge_pending',generation=generation+1,worker_id=NULL,claim_id=NULL,lease_until=NULL,verified_at=NULL,updated_at=to_timestamp($2) WHERE transfer_id=$1 AND state IN ('reserved','copy_claimed','verified')").bind(transfer.as_uuid()).bind(now.get()).execute(conn).await?;
    Ok(())
}
