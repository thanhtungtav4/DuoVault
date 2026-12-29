//! Fixture-only atomic ownership publication and exact verified source completion.
use crate::{
    PgStore, StoreError,
    device_registry_fixture::{
        FixtureVerifiedDevice, account_snapshot, current_bound_session, db_now,
    },
    space_fixture_invite::load_invite,
    space_fixture_ledger::space_ledger,
    space_fixture_lifecycle::{lock_lifecycle_participants, require_unexpired_space},
    space_fixture_lifecycle_notice::enqueue_space_fixture_notice,
    space_fixture_membership_read::{lifecycle_label, load},
    space_fixture_system_departure::{persist_system_departure, prepare_system_departure},
    space_fixture_transfer::FixtureTransferOperation,
    space_fixture_transfer_quota::{
        persist_fixture_transfer_quota, prepare_fixture_transfer_quota,
    },
};
use duovault_domain::{
    cloud_connection::{
        AccountCloudConnection, CloudConnectionLastOperation, CloudConnectionOperationFingerprint,
        CloudConnectionRecordedOutcome, CloudConnectionState, CloudProvider, CloudServingState,
        ExpectedCloudConnectionBinding,
    },
    ids::{
        AccountId, CloudConnectionId, CloudConnectionOperationId, DeviceId, LifecycleOperationId,
        OAuthScopeBindingId, ProviderAccountRefId, SpaceCloudMigrationOperationId, SpaceId,
        StorageConnectionId, TransferId,
    },
    invite::UnixSeconds,
    lease::{DeviceState, MembershipState},
    lifecycle::{
        CopyVerification, LifecycleEffect, LifecyclePhase, LifecycleSnapshot, NotifyTarget,
        RecipientCapacityEvidence, RecipientOwnershipEvidence, SensitiveOperationKind,
        SourceDeletionEvidence, SourceDeletionOutcome, TransitionOutcome,
    },
    membership::SystemDepartureCause,
    operation_ledger::OperationIntentFingerprint,
    permission::{DeviceContext, MemberPermissions},
    pg17_space_fixture::{
        rehydrate_connected_genesis,
        transfer_commit::{
            FixtureSourceCleanupRecord, fixture_storage_genesis_operation,
            observe_fixture_storage_transfer, record_fixture_source_cleanup,
            record_fixture_transfer_commit,
        },
    },
    quota::ByteCount,
    sensitive_action::{
        DeviceTrustState, SensitiveAction, SensitiveActionContext, SensitiveActionPolicy,
        SensitiveGrantBinding, SessionAuthentication, VerifiedReauthentication,
        authorize_sensitive_action,
    },
    space::Role,
    space_audit_log::{SpaceAuditActor, SpaceAuditKind, SpaceAuditLog, SpaceAuditSource},
    space_cloud_migration::SpaceCloudDestination,
    space_operation_ledger::SpaceOperationLedger,
};
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, Row};
use uuid::Uuid;
const INVALID: StoreError = StoreError::InvalidStoredState;
fn id<T>(v: Uuid, ctor: impl FnOnce(Uuid) -> Option<T>) -> Result<T, StoreError> {
    ctor(v).ok_or(INVALID)
}
fn i(v: u64) -> Result<i64, StoreError> {
    i64::try_from(v).map_err(|_| INVALID)
}
fn u(v: i64) -> Result<u64, StoreError> {
    u64::try_from(v).map_err(|_| INVALID)
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FixtureTransferCommitOutcome {
    pub over_limit: bool,
    pub source_cleanup_pending: bool,
}
/// Exact distinct commit grant, bound to verified recipient session and copy fence.
#[must_use]
pub fn fixture_transfer_commit_binding(
    actor: FixtureVerifiedDevice,
    input: FixtureTransferOperation,
) -> SensitiveGrantBinding {
    let mut params = Sha256::new();
    params.update(b"dev-transfer-commit-params-v1\0");
    for v in [
        actor.expected.account_id.as_uuid(),
        actor.device_id.as_uuid(),
        input.space.as_uuid(),
        input.transfer.as_uuid(),
        input.operation.as_uuid(),
        input.recipient.as_uuid(),
    ] {
        params.update(v.as_bytes());
    }
    let mut fence = Sha256::new();
    fence.update(b"dev-transfer-commit-fence-v1\0");
    fence.update(actor.expected.generation.to_be_bytes());
    fence.update(input.epoch.get().to_be_bytes());
    fence.update(input.policy_version.get().to_be_bytes());
    let mut audience = Sha256::new();
    audience.update(b"dev-transfer-commit-audience-v1\0");
    audience.update(actor.session_id.as_bytes());
    SensitiveGrantBinding {
        param_digest: params.finalize().into(),
        fence_digest: fence.finalize().into(),
        audience_digest: audience.finalize().into(),
        digest_version: SensitiveGrantBinding::SUPPORTED_DIGEST_VERSION,
    }
}
pub(crate) async fn connected_cloud(
    conn: &mut PgConnection,
    owner: AccountId,
    cloud: Uuid,
    storage: Uuid,
    now: UnixSeconds,
) -> Result<AccountCloudConnection, StoreError> {
    let r=sqlx::query("SELECT provider,provider_account_ref_id,oauth_scope_binding_id,last_operation_id,last_operation_device_id,extract(epoch FROM created_at)::bigint AS created,extract(epoch FROM last_event_at)::bigint AS event,extract(epoch FROM last_operation_recorded_at)::bigint AS recorded FROM app.account_cloud_connections WHERE owner_account_id=$1 AND cloud_connection_id=$2 AND storage_connection_id=$3 AND generation=1 AND state_kind='connected' AND last_operation_kind='create' AND last_operation_outcome='applied' AND last_operation_base_generation=0 AND last_operation_resulting_generation=1 AND last_operation_resulting_state_kind='connected' AND num_nonnulls(state_since,authorization_lost_cause,last_operation_method,last_operation_health_conclusion,last_operation_resulting_state_since,last_operation_resulting_authorization_lost_cause)=0 FOR SHARE").bind(owner.as_uuid()).bind(cloud).bind(storage).fetch_optional(conn).await?.ok_or(INVALID)?;
    let expected = ExpectedCloudConnectionBinding {
        account_id: owner,
        cloud_connection_id: id(cloud, CloudConnectionId::from_uuid)?,
        storage_connection_id: id(storage, StorageConnectionId::from_uuid)?,
        provider: match r.try_get::<String, _>("provider")?.as_str() {
            "google_drive" => CloudProvider::GoogleDrive,
            "one_drive" => CloudProvider::OneDrive,
            _ => return Err(INVALID),
        },
        provider_account_ref: id(
            r.try_get("provider_account_ref_id")?,
            ProviderAccountRefId::from_uuid,
        )?,
        oauth_scope_binding: id(
            r.try_get("oauth_scope_binding_id")?,
            OAuthScopeBindingId::from_uuid,
        )?,
        generation: 1,
    };
    let recorded = UnixSeconds::new(r.try_get("recorded")?);
    if recorded > now {
        return Err(INVALID);
    }
    let op = CloudConnectionLastOperation {
        id: id(
            r.try_get("last_operation_id")?,
            CloudConnectionOperationId::from_uuid,
        )?,
        fingerprint: CloudConnectionOperationFingerprint::Create {
            owner,
            device_id: id(r.try_get("last_operation_device_id")?, DeviceId::from_uuid)?,
            cloud_connection_id: expected.cloud_connection_id,
            storage_connection_id: expected.storage_connection_id,
            provider: expected.provider,
            provider_account_ref: expected.provider_account_ref,
            oauth_scope_binding: expected.oauth_scope_binding,
            base_generation: 0,
            resulting_generation: 1,
            resulting_state: CloudConnectionState::Connected,
        },
        outcome: CloudConnectionRecordedOutcome::Applied,
        recorded_at: recorded,
    };
    rehydrate_connected_genesis(
        &expected,
        UnixSeconds::new(r.try_get("created")?),
        UnixSeconds::new(r.try_get("event")?),
        op,
    )
    .map_err(|_| INVALID)
}
fn system_fp(
    tag: &[u8],
    space: SpaceId,
    transfer: TransferId,
    op: Uuid,
) -> OperationIntentFingerprint {
    let mut h = Sha256::new();
    h.update(tag);
    h.update(space.as_uuid().as_bytes());
    h.update(transfer.as_uuid().as_bytes());
    h.update(op.as_bytes());
    OperationIntentFingerprint::from_bytes(h.finalize().into())
}
async fn persist_ledger_entry(
    conn: &mut PgConnection,
    space: SpaceId,
    ledger: &SpaceOperationLedger,
    operation: Uuid,
    family: &str,
    kind: &str,
    now: UnixSeconds,
) -> Result<(), StoreError> {
    let e = ledger
        .to_record()
        .entries
        .into_iter()
        .find(|e| e.operation_uuid == operation)
        .ok_or(INVALID)?;
    sqlx::query("INSERT INTO app.space_operation_ledger_entries(space_id,operation_id,sequence,fingerprint,family,kind,outcome,resulting_generation,recorded_at) VALUES($1,$2,$3,$4,$5,$6,'applied',$7,to_timestamp($8))").bind(space.as_uuid()).bind(operation).bind(i(e.sequence)?).bind(e.fingerprint.as_bytes().as_slice()).bind(family).bind(kind).bind(i(e.resulting_generation)?).bind(now.get()).execute(&mut *conn).await?;
    sqlx::query("UPDATE app.space_operation_ledgers SET generation=generation+1,entry_count=entry_count+1,next_sequence=next_sequence+1,updated_at=to_timestamp($2) WHERE space_id=$1").bind(space.as_uuid()).bind(now.get()).execute(conn).await?;
    Ok(())
}
async fn persist_audit(
    conn: &mut PgConnection,
    space: SpaceId,
    audit: &SpaceAuditLog,
    op: LifecycleOperationId,
    now: UnixSeconds,
) -> Result<(), StoreError> {
    let rec = audit.to_record();
    for e in rec
        .entries()
        .iter()
        .filter(|e| e.source == SpaceAuditSource::Lifecycle(op))
    {
        let SpaceAuditKind::Lifecycle(kind) = e.kind else {
            return Err(INVALID);
        };
        let (actor_kind, actor_id) = match e.actor {
            SpaceAuditActor::System => ("system", None),
            SpaceAuditActor::Account(a) => ("account", Some(a.as_uuid())),
        };
        let name = lifecycle_label(kind);
        let seq = i(e.sequence)?;
        sqlx::query("UPDATE app.space_audit_logs SET generation=generation+1,last_sequence=$2,last_occurred_at=to_timestamp($3),last_operation_id=$4,last_operation_recorded_at=to_timestamp($3),last_operation_source_kind='lifecycle',last_operation_entry_kind=$5,last_operation_item_id=NULL,last_operation_actor_kind=$6,last_operation_actor_account_id=$7,last_operation_recovery_deadline=NULL,last_operation_sequence=$2,last_operation_migration_mode=NULL,last_operation_aborter=NULL,last_operation_cleanup_kind=NULL,last_operation_failure_cause=NULL,last_operation_authorization_lost_side=NULL WHERE space_id=$1").bind(space.as_uuid()).bind(seq).bind(now.get()).bind(op.as_uuid()).bind(name).bind(actor_kind).bind(actor_id).execute(&mut *conn).await?;
        sqlx::query("INSERT INTO app.space_audit_log_entries(space_id,sequence,source_kind,source_operation_id,kind,actor_kind,actor_account_id,occurred_at) VALUES($1,$2,'lifecycle',$3,$4,$5,$6,to_timestamp($7))").bind(space.as_uuid()).bind(seq).bind(op.as_uuid()).bind(name).bind(actor_kind).bind(actor_id).bind(now.get()).execute(&mut *conn).await?;
    }
    Ok(())
}
async fn publish_notices(
    conn: &mut PgConnection,
    space: SpaceId,
    op: LifecycleOperationId,
    transition: &TransitionOutcome,
    new: AccountId,
    old: AccountId,
    now: UnixSeconds,
) -> Result<(), StoreError> {
    let TransitionOutcome::Applied { effects } = transition else {
        return Err(INVALID);
    };
    for effect in effects {
        if let LifecycleEffect::Notify { target, kind } = effect {
            let (role, recipient) = match target {
                NotifyTarget::Owner => ("owner", new),
                NotifyTarget::FormerOwner => ("former_owner", old),
                _ => return Err(INVALID),
            };
            // The exact former owner remains the domain target, but a
            // closed account no longer has a deliverable contact. The
            // historical registry is locked by commit/purge; don't retarget
            // or let absent eligibility undo verified source cleanup.
            if role == "former_owner"
                && *kind == duovault_domain::lifecycle::LifecycleEventKind::SourceDeletionConfirmed
            {
                let active:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM app.account_closures c JOIN app.account_email_changes e USING(account_id) WHERE c.account_id=$1 AND c.state_kind='active' AND e.current_identity_id IS NOT NULL)").bind(recipient.as_uuid()).fetch_one(&mut *conn).await?;
                if !active {
                    continue;
                }
            }
            enqueue_space_fixture_notice(
                conn,
                space,
                op.as_uuid(),
                "lifecycle",
                role,
                lifecycle_label(*kind),
                recipient,
                now,
            )
            .await?;
        }
    }
    Ok(())
}
impl PgStore {
    /// Publish only complete verified nonempty transfer. The app role holds
    /// all durable axes and has no provider I/O in this transaction.
    /// # Errors
    /// Missing exact proof, stale authority or incomplete copy, DB/domain refusal.
    pub async fn commit_fake_space_transfer(
        &self,
        actor: FixtureVerifiedDevice,
        input: FixtureTransferOperation,
        reauth: VerifiedReauthentication,
    ) -> Result<FixtureTransferCommitOutcome, StoreError> {
        let mut tx = self.begin().await?;
        let out=tx.run(async|conn|{
            let related:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM app.space_memberships WHERE space_id=$1 AND current_account_id=$2) OR EXISTS(SELECT 1 FROM app.spaces s JOIN app.space_fixture_transfer_runs r USING(space_id) WHERE s.space_id=$1 AND s.owner_account_id=$2 AND r.to_owner=$2 AND r.transfer_id=$3 AND r.commit_operation=$4 AND r.phase IN ('published','complete'))").bind(input.space.as_uuid()).bind(actor.expected.account_id.as_uuid()).bind(input.transfer.as_uuid()).bind(input.operation.as_uuid()).fetch_one(&mut *conn).await?;
            if !related||actor.expected.account_id!=input.recipient{return Err(INVALID)}
            let row=lock_lifecycle_participants(conn,input.space).await?;if row.member!=Some(input.recipient)&&row.owner!=input.recipient{return Err(INVALID)}
            crate::space_fixture_security::require_no_security_fence(conn,input.space).await?;
            let at=db_now(conn).await?;let registry=crate::device_registry_read::load_locked(conn,&actor.expected,at).await?;let (authority,identity)=account_snapshot(conn,&actor.expected).await?;let (session,now)=current_bound_session(conn,&registry,actor,identity).await?;
            if registry.trust_state(Some(actor.device_id))!=DeviceTrustState::TrustedPrimary{return Err(INVALID)}
            let binding=fixture_transfer_commit_binding(actor,input);if reauth.binding()!=binding||reauth.operation_id().as_uuid()!=input.operation.as_uuid(){return Err(INVALID)}
            let grant=authorize_sensitive_action(SensitiveActionContext{account_id:actor.expected.account_id,account_state:authority.account_state,device_id:Some(actor.device_id),device_trust:registry.trust_state(Some(actor.device_id)),session_authentication:SessionAuthentication::TrustedDevice,restriction:authority.restriction},SensitiveAction::TransferOwnership{space:input.space,recipient:input.recipient},Some(reauth),SensitiveActionPolicy::cto(),now).map_err(|_|INVALID)?;if !grant.is_bound_to_session(session)||!grant.obligations().is_empty(){return Err(INVALID)}
            let evidence=grant.into_lifecycle_evidence(SensitiveOperationKind::CommitTransfer,input.space,now).map_err(|_|INVALID)?;
            if row.owner==input.recipient {
                // Read-only durable exact retry. Original copy fence and
                // authenticated recipient session are required; never create
                // new journal entries or source-delete capability on replay.
                let receipt=sqlx::query("SELECT r.phase,EXISTS(SELECT 1 FROM app.space_audit_log_entries a WHERE a.space_id=r.space_id AND a.source_operation_id=r.commit_operation AND a.source_kind='lifecycle' AND a.kind='over_limit_started') AS over_limit,e.fingerprint FROM app.space_fixture_transfer_runs r JOIN app.space_operation_ledger_entries e ON e.space_id=r.space_id AND e.operation_id=r.commit_operation JOIN app.space_fixture_system_departure_refs d ON d.space_id=r.space_id AND d.lifecycle_operation_id=r.commit_operation AND d.cause='ownership_transfer_committed' AND d.member_account_id=r.to_owner WHERE r.transfer_id=$1 AND r.space_id=$2 AND r.to_owner=$3 AND r.commit_operation=$4 AND r.recipient_session=$5 AND r.recipient_device=$6 AND r.source_epoch=$7 AND r.copy_policy=$8 AND r.phase IN ('published','complete') AND e.family='lifecycle' AND e.kind='commit_transfer' AND e.outcome='applied' AND EXISTS(SELECT 1 FROM app.space_audit_log_entries a WHERE a.space_id=r.space_id AND a.source_operation_id=r.commit_operation AND a.source_kind='lifecycle' AND a.kind='transfer_committed' AND a.actor_account_id=r.to_owner)")
                    .bind(input.transfer.as_uuid()).bind(input.space.as_uuid()).bind(input.recipient.as_uuid()).bind(input.operation.as_uuid()).bind(actor.session_id).bind(actor.device_id.as_uuid()).bind(i64::from(input.epoch.get())).bind(i(input.policy_version.get())?).fetch_optional(&mut *conn).await?.ok_or(INVALID)?;
                let fp=crate::space_fixture_system_departure::existing_system_departure_fingerprint(conn,input.space,input.operation,OperationIntentFingerprint::from_bytes(binding.param_digest)).await?;
                if receipt.try_get::<Vec<u8>,_>("fingerprint")?!=fp.as_bytes(){return Err(INVALID)}
                return Ok(FixtureTransferCommitOutcome{over_limit:receipt.try_get("over_limit")?,source_cleanup_pending:receipt.try_get::<String,_>("phase")?=="published"});
            }
            require_unexpired_space(conn,input.space,now).await?;
            let mut rows=load(conn,input.space,row.owner,now).await?;if rows.lifecycle.epoch()!=input.epoch||rows.lifecycle.policy_version()!=input.policy_version{return Err(INVALID)}
            if !matches!(rows.lifecycle.phase(),LifecyclePhase::TransferCopying{transfer,..}if transfer.id==input.transfer&&transfer.to_member==input.recipient&&transfer.from_owner==row.owner){return Err(INVALID)}
            let s=input.space.as_uuid();let run=sqlx::query("SELECT r.* FROM app.space_fixture_transfer_runs r JOIN app.spaces s USING(space_id) WHERE r.transfer_id=$1 AND r.space_id=$2 AND r.from_owner=$3 AND r.to_owner=$4 AND r.phase='copying' AND r.recipient_session=$5 AND r.recipient_device=$6 AND (r.source_epoch,r.copy_policy,r.membership_version,r.manifest_version,r.state_version)=(s.epoch,s.policy_version,s.membership_version,s.manifest_version,s.generation) FOR UPDATE OF r").bind(input.transfer.as_uuid()).bind(s).bind(row.owner.as_uuid()).bind(input.recipient.as_uuid()).bind(actor.session_id).bind(actor.device_id.as_uuid()).fetch_optional(&mut *conn).await?.ok_or(INVALID)?;
            let count:i64=run.try_get("expected_count")?;let total:i64=run.try_get("expected_bytes")?;
            let (n,bytes):(i64,i64)=sqlx::query_as("SELECT count(*)::bigint,COALESCE(sum(ciphertext_size),0)::bigint FROM app.space_fixture_transfer_objects WHERE transfer_id=$1 AND state='verified' AND verified_at IS NOT NULL AND verified_at<=to_timestamp($2)").bind(input.transfer.as_uuid()).bind(now.get()).fetch_one(&mut *conn).await?;
            if count!=n||total!=bytes||n<=0{return Err(INVALID)}
            let old_cloud=connected_cloud(conn,row.owner,run.try_get("source_cloud")?,run.try_get("source_storage")?,now).await?;
            let target_cloud=connected_cloud(conn,input.recipient,run.try_get("destination_cloud")?,run.try_get("destination_storage")?,now).await?;
            let storage_row=sqlx::query("SELECT destination_provider,destination_provider_account_ref_id,destination_oauth_scope_binding_id,destination_serving,extract(epoch FROM created_at)::bigint AS created FROM app.space_cloud_storages WHERE space_id=$1 AND owner_account_id=$2 AND generation=1 AND phase='idle' AND last_operation_kind='genesis' AND last_operation_id=$3 AND destination_cloud_connection_id=$4 AND destination_storage_connection_id=$5 FOR UPDATE").bind(s).bind(row.owner.as_uuid()).bind(run.try_get::<Uuid,_>("source_storage_genesis_operation")?).bind(run.try_get::<Uuid,_>("source_cloud")?).bind(run.try_get::<Uuid,_>("source_storage")?).fetch_optional(&mut *conn).await?.ok_or(INVALID)?;
            let created=UnixSeconds::new(storage_row.try_get("created")?);let genesis=id(run.try_get("source_storage_genesis_operation")?,SpaceCloudMigrationOperationId::from_uuid)?;
            let old_last=fixture_storage_genesis_operation(genesis,row.owner,SpaceCloudDestination::of_connection(&old_cloud),match storage_row.try_get::<String,_>("destination_provider")?.as_str(){"google_drive"=>CloudProvider::GoogleDrive,"one_drive"=>CloudProvider::OneDrive,_=>return Err(INVALID)},id(storage_row.try_get("destination_provider_account_ref_id")?,ProviderAccountRefId::from_uuid)?,id(storage_row.try_get("destination_oauth_scope_binding_id")?,OAuthScopeBindingId::from_uuid)?,match storage_row.try_get::<String,_>("destination_serving")?.as_str(){"usable"=>CloudServingState::Usable,"usable_degraded"=>CloudServingState::UsableDegraded,_=>return Err(INVALID)},created);
            let quota=prepare_fixture_transfer_quota(conn,row.owner,input.recipient,input.space,input.transfer,now).await?;if quota.moved_bytes()!=u(total)?{return Err(INVALID)}
            let owned:i64=sqlx::query_scalar("SELECT count(*) FROM app.spaces s LEFT JOIN app.space_lifecycles l USING(space_id) WHERE (s.owner_account_id=$1 AND l.phase_kind IS DISTINCT FROM 'deleted') OR (s.space_id<>$2 AND l.transfer_to_member_account_id=$1 AND l.phase_kind IN ('transfer_waiting','transfer_copying','transfer_pending_closure'))").bind(input.recipient.as_uuid()).bind(s).fetch_one(&mut *conn).await?;
            let valid_until=UnixSeconds::new(now.get().checked_add(1).ok_or(INVALID)?);
            let verification=CopyVerification::Complete{space_id:input.space,transfer_id:input.transfer,total:ByteCount::new(u(total)?),verified:ByteCount::new(u(bytes)?),destination_still_connected:true,observed_at:now,valid_until};
            let capacity=RecipientCapacityEvidence{space_id:input.space,recipient:input.recipient,used_after:ByteCount::new(quota.committed_after_bytes()),limit:ByteCount::new(duovault_domain::cto_policy::FREE_STORAGE_BYTES),observed_at:now,valid_until};
            let ownership=RecipientOwnershipEvidence{space_id:input.space,recipient:input.recipient,owned_spaces_before_transfer:u32::try_from(owned).map_err(|_|INVALID)?,max_owned_spaces:duovault_domain::cto_policy::FREE_OWNED_SPACES,observed_at:now,valid_until};
            let p=sqlx::query("SELECT member_can_view,member_can_add,member_can_delete_own_items,member_can_delete_space FROM app.space_configurations WHERE space_id=$1").bind(s).fetch_one(&mut *conn).await?;
            let snapshot=LifecycleSnapshot{space_id:input.space,actor:actor.expected.account_id,device_id:actor.device_id,account:authority.account_state,membership:MembershipState::Active(Role::Member),member_permissions:MemberPermissions{can_view:p.try_get("member_can_view")?,can_add:p.try_get("member_can_add")?,can_delete_own_items:p.try_get("member_can_delete_own_items")?,can_delete_space:p.try_get("member_can_delete_space")?},device:DeviceState::Active(DeviceContext::Primary),expected_owner:row.owner,expected_member:row.member,epoch:input.epoch,policy_version:input.policy_version,restriction:authority.restriction};
            let live_invite:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM app.space_invites WHERE space_id=$1 AND (state='active' OR (state='consumed' AND join_outcome='pending')))").bind(s).fetch_one(&mut *conn).await?;if live_invite{return Err(INVALID)}
            let mut invite=load_invite(conn,input.space,row.owner,None).await?;
            let mut ledger=space_ledger(conn,input.space,row.owner).await?;
            let departure=prepare_system_departure(conn,&mut rows,&mut ledger,SystemDepartureCause::OwnershipTransferCommitted,input.operation,now).await?.ok_or(INVALID)?;
            let outcome=rows.lifecycle.commit_transfer_with_invite(&mut invite.slot,&snapshot,input.operation,&evidence,&verification,&capacity,&ownership,now).map_err(|_|INVALID)?;
            let (transition,terminal_invite,invite_audit)=outcome.into_parts();
            if terminal_invite.is_some()||invite_audit.is_some(){return Err(INVALID)}
            // Exactly one native domain RevokeLeases effect authorizes the
            // durable cut. Epoch/policy change alone does not consume it.
            let TransitionOutcome::Applied{effects}=&transition else{return Err(INVALID)};
            if effects.iter().filter(|e|matches!(e,LifecycleEffect::RevokeLeases)).count()!=1{return Err(INVALID)}
            let storage_op=SpaceCloudMigrationOperationId::new();let storage=observe_fixture_storage_transfer(&rows.lifecycle,row.owner,&old_cloud,&target_cloud,genesis,created,old_last,storage_op,authority.account_state,authority.restriction,now).map_err(|_|INVALID)?;
            let fp=departure.paired_lifecycle_fingerprint(OperationIntentFingerprint::from_bytes(binding.param_digest))?;let storage_fp=system_fp(b"dev-transfer-storage-observation-v1\0",input.space,input.transfer,storage_op.as_uuid());
            record_fixture_transfer_commit(&rows.lifecycle,&storage,&mut ledger,&mut rows.audit,row.owner,input.transfer,input.operation,storage_op,fp,storage_fp,&transition,now).map_err(|_|INVALID)?;
            crate::space_fixture_transfer_publish_rows::persist_transfer_publish_rows(conn,row.owner,&rows.lifecycle,&storage,rows.membership.generation(),&invite.slot,now).await?;
            persist_ledger_entry(conn,input.space,&ledger,input.operation.as_uuid(),"lifecycle","commit_transfer",now).await?;
            persist_ledger_entry(conn,input.space,&ledger,storage_op.as_uuid(),"space_cloud_migration","observe_ownership_transfer",now).await?;
            persist_system_departure(conn,&rows.membership,&departure,now).await?;
            sqlx::query("UPDATE app.leases SET state='revoked',generation=generation+1,end_reason_code='authorization_withdrawn',updated_at=to_timestamp($2) WHERE space_id=$1 AND state='active'")
                .bind(s).bind(now.get()).execute(&mut *conn).await?;
            persist_fixture_transfer_quota(conn,&quota).await?;
            persist_audit(conn,input.space,&rows.audit,input.operation,now).await?;
            let updated=sqlx::query("UPDATE app.space_fixture_transfer_runs SET phase='published',generation=generation+1,commit_operation=$2,storage_observation_operation=$3,quota_operation=$4,updated_at=to_timestamp($5) WHERE transfer_id=$1 AND phase='copying'").bind(input.transfer.as_uuid()).bind(input.operation.as_uuid()).bind(storage_op.as_uuid()).bind(quota.operation_id().as_uuid()).bind(now.get()).execute(&mut *conn).await?.rows_affected();if updated!=1{return Err(INVALID)}
            let updated=sqlx::query("UPDATE app.space_fixture_transfer_objects SET state='published',generation=generation+1,updated_at=to_timestamp($2) WHERE transfer_id=$1 AND state='verified'").bind(input.transfer.as_uuid()).bind(now.get()).execute(&mut *conn).await?.rows_affected();if updated!=u(count)?{return Err(INVALID)}
            publish_notices(conn,input.space,input.operation,&transition,input.recipient,row.owner,now).await?;
            Ok(FixtureTransferCommitOutcome{over_limit:rows.lifecycle.over_limit().is_some(),source_cleanup_pending:true})
        }).await?;
        tx.commit().await?;
        Ok(out)
    }
}
/// Called only after final verified tombstone CAS of the original source.
pub(crate) async fn finish_verified_transfer_source_in_tx(
    conn: &mut PgConnection,
    transfer: TransferId,
    now: UnixSeconds,
) -> Result<(), StoreError> {
    let run=sqlx::query("SELECT space_id,from_owner,to_owner,expected_count FROM app.space_fixture_transfer_runs WHERE transfer_id=$1 AND phase='published' FOR UPDATE").bind(transfer.as_uuid()).fetch_optional(&mut *conn).await?.ok_or(INVALID)?;
    let n:i64=sqlx::query_scalar("SELECT count(*) FROM app.space_fixture_transfer_objects WHERE transfer_id=$1 AND state='source_purged' AND purged_at IS NOT NULL").bind(transfer.as_uuid()).fetch_one(&mut *conn).await?;
    if n != run.try_get::<i64, _>("expected_count")? {
        return Ok(());
    }
    let space = id(run.try_get("space_id")?, SpaceId::from_uuid)?;
    let old = id(run.try_get("from_owner")?, AccountId::from_uuid)?;
    let new = id(run.try_get("to_owner")?, AccountId::from_uuid)?;
    let mut rows = load(conn, space, new, now).await?;
    if rows
        .lifecycle
        .pending_source_deletion()
        .is_none_or(|p| p.transfer_id != transfer || p.former_owner != old)
    {
        return Err(INVALID);
    }
    let mut ledger = space_ledger(conn, space, new).await?;
    let op = LifecycleOperationId::new();
    let evidence = SourceDeletionEvidence {
        space_id: space,
        transfer_id: transfer,
        outcome: SourceDeletionOutcome::Complete,
        observed_at: now,
        valid_until: UnixSeconds::new(now.get().checked_add(1).ok_or(INVALID)?),
    };
    let transition = rows
        .lifecycle
        .confirm_source_deletion(&evidence, now)
        .map_err(|_| INVALID)?;
    record_fixture_source_cleanup(
        &rows.lifecycle,
        &mut ledger,
        &mut rows.audit,
        FixtureSourceCleanupRecord {
            transfer,
            operation: op,
            fp: system_fp(
                b"dev-transfer-source-cleanup-v1\0",
                space,
                transfer,
                op.as_uuid(),
            ),
            transition: &transition,
            now,
        },
    )
    .map_err(|_| INVALID)?;
    let l = &rows.lifecycle;
    let changed=sqlx::query("UPDATE app.space_lifecycles SET generation=$2,last_event_at=to_timestamp($3),pending_source_transfer_id=NULL,pending_source_former_owner_account_id=NULL,pending_source_failure_noted=NULL,last_source_deletion_confirmed_transfer_id=$4 WHERE space_id=$1 AND pending_source_transfer_id=$4 AND owner_account_id=$5").bind(space.as_uuid()).bind(i(l.generation())?).bind(now.get()).bind(transfer.as_uuid()).bind(new.as_uuid()).execute(&mut *conn).await?.rows_affected();
    if changed != 1 {
        return Err(INVALID);
    }
    persist_ledger_entry(
        conn,
        space,
        &ledger,
        op.as_uuid(),
        "lifecycle",
        "confirm_source_deletion",
        now,
    )
    .await?;
    persist_audit(conn, space, &rows.audit, op, now).await?;
    let changed=sqlx::query("UPDATE app.space_fixture_transfer_runs SET phase='complete',generation=generation+1,source_cleanup_operation=$2,updated_at=to_timestamp($3) WHERE transfer_id=$1 AND phase='published'").bind(transfer.as_uuid()).bind(op.as_uuid()).bind(now.get()).execute(&mut *conn).await?.rows_affected();
    if changed != 1 {
        return Err(INVALID);
    }
    publish_notices(conn, space, op, &transition, new, old, now).await?;
    Ok(())
}
