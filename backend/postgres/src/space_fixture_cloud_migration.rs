//! Test-only manual cloud migration begin/abort and verified dest purge.
//! The app owns durable facts; no provider credentials enter the DB adapter.
use crate::{
    PgStore, StoreError,
    device_registry_fixture::{
        FixtureVerifiedDevice, account_snapshot, current_bound_session, db_now,
    },
    space_fixture_cloud_migration_storage::{
        load_locked_quota, load_storage, persist_quota, persist_storage,
    },
    space_fixture_ledger::space_ledger,
    space_fixture_lifecycle::lock_lifecycle_participants,
    space_fixture_membership_read::load,
    space_fixture_transfer_commit::connected_cloud,
};
use duovault_domain::{
    ids::{
        AccountId, QuotaOperationId, SpaceCloudMigrationId, SpaceCloudMigrationOperationId, SpaceId,
    },
    invite::UnixSeconds,
    lease::{AccountState, PolicyVersion},
    operation_ledger::OperationIntentFingerprint,
    pg17_space_fixture::cloud_migration::{
        FixtureMigrationBeginEvidence, abort_migration, begin_migration, confirm_aborted_cleanup,
        record_migration,
    },
    quota::ByteCount,
    sensitive_action::{
        AccountRestriction, DeviceTrustState, ReauthenticationMethod, SessionAuthentication,
    },
    space::Epoch,
    space_audit_log::SpaceAuditLog,
    space_cloud_migration::{
        SpaceCloudMigrationLifecyclePhase, SpaceCloudMigrationSnapshot, SpaceCloudStorage,
    },
    space_operation_ledger::SpaceOperationLedger,
};
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, Row};
use uuid::Uuid;
const INVALID: StoreError = StoreError::InvalidStoredState;
const LIMIT: u64 = duovault_domain::cto_policy::FREE_STORAGE_BYTES;
fn i(v: u64) -> Result<i64, StoreError> {
    i64::try_from(v).map_err(|_| INVALID)
}
fn u(v: i64) -> Result<u64, StoreError> {
    u64::try_from(v).map_err(|_| INVALID)
}
fn id<T>(v: Uuid, ctor: impl FnOnce(Uuid) -> Option<T>) -> Result<T, StoreError> {
    ctor(v).ok_or(INVALID)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct FixtureCloudMigrationInput {
    pub space: SpaceId,
    pub migration: SpaceCloudMigrationId,
    pub operation: SpaceCloudMigrationOperationId,
    pub source_cloud: Uuid,
    pub source_storage: Uuid,
    pub destination_cloud: Uuid,
    pub destination_storage: Uuid,
    pub epoch: Epoch,
    pub policy_version: PolicyVersion,
}
#[derive(Clone, PartialEq, Eq)]
pub struct FixtureCloudMigrationObject {
    pub object: Uuid,
    pub bytes: u64,
    pub digest: [u8; 32],
}
/// Issued exclusively inside a separately verified disposable test adapter.
/// The expected source inventory must have been read/hashed via the actual
/// scoped fake provider; capacity from actual destination response. All facts
/// rechecked against current DB heads under the mutation's locks.
pub struct FixtureCloudMigrationProof {
    actor: AccountId,
    session: Uuid,
    device: Uuid,
    input: FixtureCloudMigrationInput,
    inventory: Vec<FixtureCloudMigrationObject>,
    free: u64,
    observed: UnixSeconds,
    valid_until: UnixSeconds,
}
impl FixtureCloudMigrationProof {
    pub fn from_server_verification(
        actor: FixtureVerifiedDevice,
        input: FixtureCloudMigrationInput,
        inventory: Vec<FixtureCloudMigrationObject>,
        free: u64,
        observed: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> Self {
        Self {
            actor: actor.expected.account_id,
            session: actor.session_id,
            device: actor.device_id.as_uuid(),
            input,
            inventory,
            free,
            observed,
            valid_until,
        }
    }
}
async fn inventory(
    conn: &mut PgConnection,
    input: FixtureCloudMigrationInput,
    owner: AccountId,
) -> Result<Vec<FixtureCloudMigrationObject>, StoreError> {
    let s = input.space.as_uuid();
    if sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT 1 FROM app.space_item_deletions WHERE space_id=$1 AND state NOT IN('present','deleted')) OR EXISTS(SELECT 1 FROM app.space_item_uploads WHERE space_id=$1 AND state='cleanup_pending') OR EXISTS(SELECT 1 FROM app.account_quota_ledger_entries WHERE account_id=$2 AND space_id=$1 AND state='held')")
        .bind(s).bind(owner.as_uuid()).fetch_one(&mut *conn).await? {return Err(INVALID)}
    let rows=sqlx::query("SELECT o.object_id,o.ciphertext_size,o.ciphertext_digest FROM app.space_upload_object_registry o JOIN app.space_item_uploads u USING(upload_id) JOIN app.space_item_deletions d ON d.space_id=u.space_id AND d.item_id=u.item_id WHERE o.space_id=$1 AND o.state='committed' AND u.state='committed' AND d.state='present' AND o.cloud_connection_id=$2 AND o.storage_connection_id=$3 ORDER BY o.object_id FOR SHARE OF o,u,d")
        .bind(s).bind(input.source_cloud).bind(input.source_storage).fetch_all(&mut *conn).await?;
    let out = rows
        .iter()
        .map(|r| {
            Ok(FixtureCloudMigrationObject {
                object: r.try_get("object_id")?,
                bytes: u(r.try_get("ciphertext_size")?)?,
                digest: r
                    .try_get::<Vec<u8>, _>("ciphertext_digest")?
                    .try_into()
                    .map_err(|_| INVALID)?,
            })
        })
        .collect::<Result<Vec<_>, StoreError>>()?;
    let (n,b):(i64,i64)=sqlx::query_as("SELECT COALESCE(sum(num_nonnulls(u.bundle_original_bytes,u.bundle_optimized_bytes,u.bundle_preview_bytes)),0)::bigint,COALESCE(sum(u.quota_bytes),0)::bigint FROM app.space_item_uploads u JOIN app.space_item_deletions d USING(space_id,item_id) WHERE u.space_id=$1 AND u.state='committed' AND d.state='present'").bind(s).fetch_one(&mut *conn).await?;
    let quota:i64=sqlx::query_scalar("SELECT COALESCE(sum(bytes),0)::bigint FROM app.account_quota_ledger_entries WHERE account_id=$1 AND space_id=$2 AND entry_kind='item' AND state='used'").bind(owner.as_uuid()).bind(s).fetch_one(&mut *conn).await?;
    let actual = out
        .iter()
        .try_fold(0_u64, |sum, o| sum.checked_add(o.bytes).ok_or(INVALID))?;
    if out.is_empty()
        || out.len() > 1024
        || u(n)? != out.len() as u64
        || u(b)? != actual
        || quota != b
    {
        return Err(INVALID);
    }
    Ok(out)
}
fn fp(input: FixtureCloudMigrationInput, kind: &[u8]) -> OperationIntentFingerprint {
    let mut h = Sha256::new();
    h.update(b"dev-cloud-migration-fixture-v1");
    h.update(kind);
    for v in [
        input.space.as_uuid(),
        input.migration.as_uuid(),
        input.operation.as_uuid(),
        input.source_cloud,
        input.source_storage,
        input.destination_cloud,
        input.destination_storage,
    ] {
        h.update(v.as_bytes())
    }
    h.update(input.epoch.get().to_be_bytes());
    h.update(input.policy_version.get().to_be_bytes());
    OperationIntentFingerprint::from_bytes(h.finalize().into())
}
async fn persist_journal(
    conn: &mut PgConnection,
    storage: &SpaceCloudStorage,
    ledger: &SpaceOperationLedger,
    audit: &SpaceAuditLog,
    kind: &str,
) -> Result<(), StoreError> {
    let s = storage.space_id().as_uuid();
    let last = storage.last_operation();
    let op = last.id.as_uuid();
    let now = last.recorded_at;
    let rec = ledger.to_record();
    let e = rec.entries.last().ok_or(INVALID)?;
    if e.operation_uuid != op {
        return Err(INVALID);
    }
    sqlx::query("INSERT INTO app.space_operation_ledger_entries(space_id,operation_id,sequence,fingerprint,family,kind,outcome,resulting_generation,recorded_at) VALUES($1,$2,$3,$4,'space_cloud_migration',$5,'applied',$6,to_timestamp($7))")
        .bind(s).bind(op).bind(i(e.sequence)?).bind(e.fingerprint.as_bytes().as_slice()).bind(kind).bind(i(e.resulting_generation)?).bind(now.get()).execute(&mut *conn).await?;
    sqlx::query("UPDATE app.space_operation_ledgers SET generation=generation+1,entry_count=entry_count+1,next_sequence=next_sequence+1,updated_at=to_timestamp($2) WHERE space_id=$1").bind(s).bind(now.get()).execute(&mut *conn).await?;
    let r = audit.to_record();
    let e = r.entries().last().ok_or(INVALID)?;
    let seq = i(e.sequence)?;
    let (label, mode, aborter, cleanup, actor_kind, actor_id) = match kind {
        "begin" => (
            "migration_begun",
            Some("manual"),
            None,
            None,
            "account",
            Some(storage.owner().as_uuid()),
        ),
        "abort" => (
            "migration_aborted",
            None,
            Some("owner"),
            None,
            "account",
            Some(storage.owner().as_uuid()),
        ),
        "confirm_cleanup" => (
            "migration_cleanup_confirmed",
            None,
            None,
            Some("partial_destination_copy"),
            "system",
            None,
        ),
        _ => return Err(INVALID),
    };
    sqlx::query("UPDATE app.space_audit_logs SET generation=generation+1,last_sequence=$2,last_occurred_at=to_timestamp($3),last_operation_id=$4,last_operation_recorded_at=to_timestamp($3),last_operation_source_kind='migration',last_operation_entry_kind=$5,last_operation_item_id=NULL,last_operation_actor_kind=$6,last_operation_actor_account_id=$7,last_operation_recovery_deadline=NULL,last_operation_sequence=$2,last_operation_changed_fields_bits=NULL,last_operation_migration_mode=$8,last_operation_aborter=$9,last_operation_cleanup_kind=$10,last_operation_failure_cause=NULL,last_operation_authorization_lost_side=NULL WHERE space_id=$1")
        .bind(s).bind(seq).bind(now.get()).bind(op).bind(label).bind(actor_kind).bind(actor_id).bind(mode).bind(aborter).bind(cleanup).execute(&mut *conn).await?;
    sqlx::query("INSERT INTO app.space_audit_log_entries(space_id,sequence,source_kind,source_operation_id,kind,actor_kind,actor_account_id,occurred_at,migration_mode,aborter,cleanup_kind) VALUES($1,$2,'migration',$3,$4,$5,$6,to_timestamp($7),$8,$9,$10)")
        .bind(s).bind(seq).bind(op).bind(label).bind(actor_kind).bind(actor_id).bind(now.get()).bind(mode).bind(aborter).bind(cleanup).execute(&mut *conn).await?;
    Ok(())
}
// A native migration source uses the existing notification schema, never a
// fabricated lifecycle event. These pending deliveries are not dispatched
// through the fixture receipt adapter until exact migration audience is wired.
async fn enqueue_migration_notices(
    conn: &mut PgConnection,
    space: SpaceId,
    operation: SpaceCloudMigrationOperationId,
    subkind: &'static str,
    now: UnixSeconds,
) -> Result<(), StoreError> {
    let (owner,member):(Uuid,Option<Uuid>)=sqlx::query_as(
        "SELECT s.owner_account_id,m.current_account_id FROM app.spaces s JOIN app.space_memberships m USING(space_id) WHERE s.space_id=$1"
    ).bind(space.as_uuid()).fetch_one(&mut *conn).await?;
    let policy = duovault_domain::notification_delivery::NotificationDeliveryPolicy::cto();
    for account in std::iter::once(owner).chain(member) {
        let devices:Vec<Uuid>=sqlx::query_scalar("SELECT device_id FROM app.account_devices WHERE account_id=$1 AND status='active' ORDER BY device_id LIMIT $2")
            .bind(account).bind(i64::from(duovault_domain::cto_policy::MAX_TRUSTED_DEVICES)+1).fetch_all(&mut *conn).await?;
        if devices.len() > duovault_domain::cto_policy::MAX_TRUSTED_DEVICES as usize {
            return Err(INVALID);
        }
        let identity: Uuid = sqlx::query_scalar(
            "SELECT current_identity_id FROM app.account_email_changes WHERE account_id=$1",
        )
        .bind(account)
        .fetch_one(&mut *conn)
        .await?;
        for (recipient_kind, device, email) in devices
            .into_iter()
            .map(|d| ("push_device", Some(d), None))
            .chain(std::iter::once(("email_identity", None, Some(identity))))
        {
            sqlx::query("INSERT INTO app.notification_deliveries(delivery_id,source_kind,source_operation_id,subkind,recipient_kind,recipient_account_id,recipient_device_id,recipient_identity_id,context_kind,context_space_id,policy_max_attempts,policy_initial_backoff_seconds,policy_max_backoff_seconds,policy_jitter_percent,policy_claim_ttl_seconds,policy_max_delivery_age_seconds,policy_terminal_retention_seconds,occurred_at,created_at,state_kind,attempt_count,next_attempt_at,generation) VALUES($1,'space_cloud_migration',$2,$3,$4,$5,$6,$7,'space',$8,$9,$10,$11,$12,$13,$14,$15,to_timestamp($16),to_timestamp($16),'pending',0,to_timestamp($16),1)")
                .bind(Uuid::new_v4()).bind(operation.as_uuid()).bind(subkind).bind(recipient_kind).bind(account).bind(device).bind(email).bind(space.as_uuid())
                .bind(i64::from(policy.max_attempts)).bind(policy.initial_backoff_seconds).bind(policy.max_backoff_seconds).bind(i64::from(policy.jitter_percent)).bind(policy.claim_ttl_seconds).bind(policy.max_delivery_age_seconds).bind(policy.terminal_retention_seconds).bind(now.get()).execute(&mut *conn).await?;
        }
    }
    Ok(())
}
impl PgStore {
    /// Server-derived candidate object inventory only; no provider claim.
    pub async fn fake_cloud_migration_inventory(
        &self,
        actor: FixtureVerifiedDevice,
        input: FixtureCloudMigrationInput,
    ) -> Result<Vec<FixtureCloudMigrationObject>, StoreError> {
        let mut tx = self.begin().await?;
        let out = tx
            .run(async |conn| {
                let p = lock_lifecycle_participants(conn, input.space).await?;
                if p.owner != actor.expected.account_id {
                    return Err(INVALID);
                }
                let now = db_now(conn).await?;
                let registry =
                    crate::device_registry_read::load_locked(conn, &actor.expected, now).await?;
                let (authority, identity) = account_snapshot(conn, &actor.expected).await?;
                let _ = current_bound_session(conn, &registry, actor, identity).await?;
                if registry.trust_state(Some(actor.device_id)) != DeviceTrustState::TrustedPrimary
                    || authority.account_state != AccountState::Active
                    || authority.restriction != AccountRestriction::None
                {
                    return Err(INVALID);
                }
                let source =
                    connected_cloud(conn, p.owner, input.source_cloud, input.source_storage, now)
                        .await?;
                let target = connected_cloud(
                    conn,
                    p.owner,
                    input.destination_cloud,
                    input.destination_storage,
                    now,
                )
                .await?;
                let st = load_storage(conn, input.space, p.owner, &source, &target).await?;
                if st.generation() != 1 || st.write_freeze() {
                    return Err(INVALID);
                }
                inventory(conn, input, p.owner).await
            })
            .await?;
        tx.commit().await?;
        Ok(out)
    }
    /// Fixture verifier separately proves reauth, exact actual inventory and
    /// free capacity. Begin writes native storage+quota+durable copy obligation.
    pub async fn begin_fake_cloud_migration(
        &self,
        actor: FixtureVerifiedDevice,
        input: FixtureCloudMigrationInput,
        proof: FixtureCloudMigrationProof,
    ) -> Result<(), StoreError> {
        let mut tx = self.begin().await?;
        tx.run(async|conn|{
            let p=lock_lifecycle_participants(conn,input.space).await?;
            if p.owner!=actor.expected.account_id||proof.actor!=p.owner||proof.session!=actor.session_id||proof.device!=actor.device_id.as_uuid()||proof.input!=input{return Err(INVALID)}
            crate::space_fixture_security::require_no_security_fence(conn,input.space).await?;
            let now=db_now(conn).await?;
            let registry=crate::device_registry_read::load_locked(conn,&actor.expected,now).await?;
            let (authority,identity)=account_snapshot(conn,&actor.expected).await?;
            let (session,now)=current_bound_session(conn,&registry,actor,identity).await?;
            crate::space_fixture_lifecycle::require_unexpired_space(conn,input.space,now).await?;
            let mut rows=load(conn,input.space,p.owner,now).await?;
            if rows.lifecycle.epoch()!=input.epoch||rows.lifecycle.policy_version()!=input.policy_version{return Err(INVALID)}
            let source=connected_cloud(conn,p.owner,input.source_cloud,input.source_storage,now).await?;
            let target=connected_cloud(conn,p.owner,input.destination_cloud,input.destination_storage,now).await?;
            let mut storage=load_storage(conn,input.space,p.owner,&source,&target).await?;
            if storage.generation()!=1||storage.write_freeze(){return Err(INVALID)}
            let genesis=storage.last_operation().id;
            let objects=inventory(conn,input,p.owner).await?;
            if objects!=proof.inventory{return Err(INVALID)}
            let bytes=objects.iter().try_fold(0_u64,|sum,o|sum.checked_add(o.bytes).ok_or(INVALID))?;
            let mut ledger=space_ledger(conn,input.space,p.owner).await?;
            let (mut quota,expected)=load_locked_quota(conn,p.owner,now).await?;
            let snapshot=SpaceCloudMigrationSnapshot::new(input.space,p.owner,Some(p.owner),Some(actor.device_id),registry.trust_state(Some(actor.device_id)),SessionAuthentication::TrustedDevice,input.epoch,input.policy_version,SpaceCloudMigrationLifecyclePhase::from_lifecycle_phase(rows.lifecycle.phase()),rows.lifecycle.effective_status(),rows.lifecycle.over_limit().is_some(),rows.lifecycle.expired_awaiting_extension(),authority.account_state,authority.restriction);
            let quota_op=QuotaOperationId::new();
            let evidence=FixtureMigrationBeginEvidence{session,method:ReauthenticationMethod::VaultPassword,reauth_observed:proof.observed,reauth_until:proof.valid_until,inventory_observed:proof.observed,inventory_until:proof.valid_until,capacity_observed:proof.observed,capacity_until:proof.valid_until,objects:objects.len()as u64,bytes,available:proof.free};
            let outcome=begin_migration(&mut storage,&mut quota,&snapshot,&source,&target,input.migration,input.operation,quota_op,evidence,ByteCount::new(LIMIT),now).map_err(|_|INVALID)?;
            record_migration(&storage,&mut ledger,&mut rows.audit,input.migration,fp(input,b"begin"),&outcome,now).map_err(|_|INVALID)?;
            let s=input.space.as_uuid();
            sqlx::query("INSERT INTO app.space_fixture_cloud_migration_runs(migration_id,space_id,owner,member,actor_device,actor_session,source_cloud,source_storage,destination_cloud,destination_storage,source_storage_genesis_operation,epoch,policy_version,manifest_version,total_objects,total_bytes,availability_bytes,begin_operation,hold_quota_operation,begin_at,begin_txid,phase) SELECT $1,$2,$3,(SELECT current_account_id FROM app.space_memberships WHERE space_id=$2),$17,$18,$4,$5,$6,$7,$8,$9,$10,manifest_version,$11,$12,$13,$14,$15,to_timestamp($16),pg_current_xact_id(),'copying' FROM app.spaces WHERE space_id=$2")
                .bind(input.migration.as_uuid()).bind(s).bind(p.owner.as_uuid()).bind(input.source_cloud).bind(input.source_storage).bind(input.destination_cloud).bind(input.destination_storage).bind(genesis.as_uuid()).bind(i64::from(input.epoch.get())).bind(i(input.policy_version.get())?).bind(i(objects.len()as u64)?).bind(i(bytes)?).bind(i(proof.free)?).bind(input.operation.as_uuid()).bind(quota_op.as_uuid()).bind(now.get()).bind(actor.device_id.as_uuid()).bind(actor.session_id).execute(&mut *conn).await?;
            for o in objects{
                sqlx::query("INSERT INTO app.space_fixture_cloud_migration_objects(migration_id,source_object,destination_object,ciphertext_size,ciphertext_digest,state,fence) VALUES($1,$2,$3,$4,$5,'reserved',0)")
                    .bind(input.migration.as_uuid()).bind(o.object).bind(Uuid::new_v4()).bind(i(o.bytes)?).bind(o.digest.as_slice()).execute(&mut *conn).await?;
            }
            persist_storage(conn,&storage).await?;
            persist_quota(conn,expected,&quota,LIMIT).await?;
            persist_journal(conn,&storage,&ledger,&rows.audit,"begin").await?;
            enqueue_migration_notices(conn,input.space,input.operation,"begun",now).await?;
            Ok(())
        }).await?;
        tx.commit().await
    }
    /// Owner aborts only the actual in-flight migration. Source unchanged,
    /// quota Held, all durable destination reservations await verified purge.
    pub async fn abort_fake_cloud_migration(
        &self,
        actor: FixtureVerifiedDevice,
        input: FixtureCloudMigrationInput,
    ) -> Result<(), StoreError> {
        let mut tx = self.begin().await?;
        tx.run(async|conn|{
            let p=lock_lifecycle_participants(conn,input.space).await?;
            if p.owner!=actor.expected.account_id{return Err(INVALID)}
            let now=db_now(conn).await?;
            let registry=crate::device_registry_read::load_locked(conn,&actor.expected,now).await?;
            let (authority,identity)=account_snapshot(conn,&actor.expected).await?;
            let (_,now)=current_bound_session(conn,&registry,actor,identity).await?;
            let mut rows=load(conn,input.space,p.owner,now).await?;
            if rows.lifecycle.epoch()!=input.epoch||rows.lifecycle.policy_version()!=input.policy_version{return Err(INVALID)}
            let source=connected_cloud(conn,p.owner,input.source_cloud,input.source_storage,now).await?;
            let target=connected_cloud(conn,p.owner,input.destination_cloud,input.destination_storage,now).await?;
            let mut storage=load_storage(conn,input.space,p.owner,&source,&target).await?;
            let mut ledger=space_ledger(conn,input.space,p.owner).await?;
            let snapshot=SpaceCloudMigrationSnapshot::new(input.space,p.owner,Some(p.owner),Some(actor.device_id),registry.trust_state(Some(actor.device_id)),SessionAuthentication::TrustedDevice,input.epoch,input.policy_version,SpaceCloudMigrationLifecyclePhase::from_lifecycle_phase(rows.lifecycle.phase()),rows.lifecycle.effective_status(),rows.lifecycle.over_limit().is_some(),rows.lifecycle.expired_awaiting_extension(),authority.account_state,authority.restriction);
            let outcome=abort_migration(&mut storage,&snapshot,input.migration,input.operation,now).map_err(|_|INVALID)?;
            record_migration(&storage,&mut ledger,&mut rows.audit,input.migration,fp(input,b"abort"),&outcome,now).map_err(|_|INVALID)?;
            if sqlx::query("UPDATE app.space_fixture_cloud_migration_runs SET phase='aborted_cleanup_pending',abort_operation=$2,abort_at=to_timestamp($3),abort_txid=pg_current_xact_id() WHERE migration_id=$1 AND phase='copying'").bind(input.migration.as_uuid()).bind(input.operation.as_uuid()).bind(now.get()).execute(&mut *conn).await?.rows_affected()!=1{return Err(INVALID)}
            persist_storage(conn,&storage).await?;
            persist_journal(conn,&storage,&ledger,&rows.audit,"abort").await?;
            enqueue_migration_notices(conn,input.space,input.operation,"aborted",now).await?;
            Ok(())
        }).await?;
        tx.commit().await
    }
}

/// Exact reserved destination only. No source credential or route is exposed.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct FixtureCloudMigrationPurgeClaim {
    pub migration: SpaceCloudMigrationId,
    pub space: SpaceId,
    pub owner: AccountId,
    pub destination_cloud: Uuid,
    pub destination_storage: Uuid,
    pub object: Uuid,
    pub worker: Uuid,
    pub fence: u64,
    pub valid_until: UnixSeconds,
}
/// Produced only after independent provider DELETE and authenticated
/// verification of the exact destination tombstone.
pub struct FixtureCloudMigrationPurgeProof {
    claim: FixtureCloudMigrationPurgeClaim,
    observed: UnixSeconds,
}
impl FixtureCloudMigrationPurgeProof {
    pub fn from_server_verification(
        claim: FixtureCloudMigrationPurgeClaim,
        observed: UnixSeconds,
    ) -> Self {
        Self { claim, observed }
    }
}
impl PgStore {
    pub async fn claim_fake_cloud_migration_purge(
        &self,
        migration: SpaceCloudMigrationId,
        worker: Uuid,
    ) -> Result<Option<FixtureCloudMigrationPurgeClaim>, StoreError> {
        if worker.is_nil() {
            return Err(INVALID);
        }
        let mut tx = self.begin().await?;
        let result=tx.run(async|conn|{
            let space=id(sqlx::query_scalar("SELECT space_id FROM app.space_fixture_cloud_migration_runs WHERE migration_id=$1").bind(migration.as_uuid()).fetch_optional(&mut *conn).await?.ok_or(INVALID)?,SpaceId::from_uuid)?;
            let p=lock_lifecycle_participants(conn,space).await?;
            let now=db_now(conn).await?;
            let r=sqlx::query("SELECT owner,destination_cloud,destination_storage,phase FROM app.space_fixture_cloud_migration_runs WHERE migration_id=$1 AND space_id=$2 FOR UPDATE").bind(migration.as_uuid()).bind(space.as_uuid()).fetch_one(&mut *conn).await?;
            if r.try_get::<Uuid,_>("owner")?!=p.owner.as_uuid(){return Err(INVALID)}
            if r.try_get::<String,_>("phase")?!="aborted_cleanup_pending"{return Ok(None)}
            let Some(o)=sqlx::query("SELECT destination_object,fence FROM app.space_fixture_cloud_migration_objects WHERE migration_id=$1 AND (state='reserved' OR (state='purge_claimed' AND claim_until<=to_timestamp($2))) ORDER BY destination_object LIMIT 1 FOR UPDATE")
                .bind(migration.as_uuid()).bind(now.get()).fetch_optional(&mut *conn).await? else{return Ok(None)};
            let object=o.try_get::<Uuid,_>("destination_object")?;
            let fence=u(o.try_get::<i64,_>("fence")?)?.checked_add(1).ok_or(INVALID)?;
            let valid_until=UnixSeconds::new(now.get().checked_add(120).ok_or(INVALID)?);
            if sqlx::query("UPDATE app.space_fixture_cloud_migration_objects SET state='purge_claimed',fence=$2,claim_worker=$3,claim_until=to_timestamp($4) WHERE destination_object=$1")
                .bind(object).bind(i(fence)?).bind(worker).bind(valid_until.get()).execute(&mut *conn).await?.rows_affected()!=1{return Err(INVALID)}
            Ok(Some(FixtureCloudMigrationPurgeClaim{migration,space,owner:p.owner,destination_cloud:r.try_get("destination_cloud")?,destination_storage:r.try_get("destination_storage")?,object,worker,fence,valid_until}))
        }).await?;
        tx.commit().await?;
        Ok(result)
    }
    /// Exact worker/claim/fence plus independently verified destination
    /// tombstone. Last purge atomically confirms native cleanup + quota release.
    pub async fn complete_fake_cloud_migration_purge(
        &self,
        proof: FixtureCloudMigrationPurgeProof,
    ) -> Result<(), StoreError> {
        let c = proof.claim;
        let mut tx = self.begin().await?;
        tx.run(async|conn|{
            let p=lock_lifecycle_participants(conn,c.space).await?;
            if p.owner!=c.owner{return Err(INVALID)}
            let now=db_now(conn).await?;
            if proof.observed>now||now>=c.valid_until{return Err(INVALID)}
            let r=sqlx::query("SELECT *,extract(epoch FROM abort_at)::bigint AS aborted FROM app.space_fixture_cloud_migration_runs WHERE migration_id=$1 AND space_id=$2 AND phase='aborted_cleanup_pending' AND owner=$3 AND destination_cloud=$4 AND destination_storage=$5 FOR UPDATE")
                .bind(c.migration.as_uuid()).bind(c.space.as_uuid()).bind(c.owner.as_uuid()).bind(c.destination_cloud).bind(c.destination_storage).fetch_optional(&mut *conn).await?.ok_or(INVALID)?;
            if proof.observed.get()<r.try_get::<i64,_>("aborted")?{return Err(INVALID)}
            if sqlx::query("UPDATE app.space_fixture_cloud_migration_objects SET state='purged',claim_worker=NULL,claim_until=NULL,purge_confirmed_at=to_timestamp($6) WHERE migration_id=$1 AND destination_object=$2 AND state='purge_claimed' AND fence=$3 AND claim_worker=$4 AND claim_until=to_timestamp($5)")
                .bind(c.migration.as_uuid()).bind(c.object).bind(i(c.fence)?).bind(c.worker).bind(c.valid_until.get()).bind(proof.observed.get()).execute(&mut *conn).await?.rows_affected()!=1{return Err(INVALID)}
            if sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT 1 FROM app.space_fixture_cloud_migration_objects WHERE migration_id=$1 AND state<>'purged')").bind(c.migration.as_uuid()).fetch_one(&mut *conn).await? {return Ok(())}
            let source_cloud=r.try_get("source_cloud")?;let source_storage=r.try_get("source_storage")?;
            let source=connected_cloud(conn,c.owner,source_cloud,source_storage,now).await?;
            let target=connected_cloud(conn,c.owner,c.destination_cloud,c.destination_storage,now).await?;
            let mut rows=load(conn,c.space,c.owner,now).await?;
            let mut storage=load_storage(conn,c.space,c.owner,&source,&target).await?;
            let mut ledger=space_ledger(conn,c.space,c.owner).await?;
            let (mut quota,expected)=load_locked_quota(conn,c.owner,now).await?;
            let (generation,primary):(i64,Uuid)=sqlx::query_as("SELECT generation,primary_device_id FROM app.account_device_registries WHERE account_id=$1 FOR SHARE").bind(c.owner.as_uuid()).fetch_one(&mut *conn).await?;
            let device=duovault_domain::device_registry::ExpectedDeviceBinding{account_id:c.owner,generation:u(generation)?,primary_device_id:id(primary,duovault_domain::ids::DeviceId::from_uuid)?};
            let (authority,_)=account_snapshot(conn,&device).await?;
            let snapshot=SpaceCloudMigrationSnapshot::new(c.space,c.owner,None,None,DeviceTrustState::Untrusted,SessionAuthentication::Unknown,rows.lifecycle.epoch(),rows.lifecycle.policy_version(),SpaceCloudMigrationLifecyclePhase::from_lifecycle_phase(rows.lifecycle.phase()),rows.lifecycle.effective_status(),rows.lifecycle.over_limit().is_some(),rows.lifecycle.expired_awaiting_extension(),authority.account_state,authority.restriction);
            let fence_epoch=Epoch::from_raw(u32::try_from(r.try_get::<i64,_>("epoch")?).map_err(|_|INVALID)?).ok_or(INVALID)?;
            let fence_policy=PolicyVersion::new(u(r.try_get("policy_version")?)?);
            let op=SpaceCloudMigrationOperationId::new();let quota_op=QuotaOperationId::new();
            let outcome=confirm_aborted_cleanup(&mut storage,&mut quota,&snapshot,c.migration,op,quota_op,fence_epoch,fence_policy,proof.observed,c.valid_until,now).map_err(|_|INVALID)?;
            let input=FixtureCloudMigrationInput{space:c.space,migration:c.migration,operation:op,source_cloud,source_storage,destination_cloud:c.destination_cloud,destination_storage:c.destination_storage,epoch:fence_epoch,policy_version:fence_policy};
            record_migration(&storage,&mut ledger,&mut rows.audit,c.migration,fp(input,b"confirm_cleanup"),&outcome,now).map_err(|_|INVALID)?;
            if sqlx::query("UPDATE app.space_fixture_cloud_migration_runs SET phase='complete',cleanup_operation=$2,release_quota_operation=$3,cleanup_at=to_timestamp($4),cleanup_txid=pg_current_xact_id() WHERE migration_id=$1 AND phase='aborted_cleanup_pending'").bind(c.migration.as_uuid()).bind(op.as_uuid()).bind(quota_op.as_uuid()).bind(now.get()).execute(&mut *conn).await?.rows_affected()!=1{return Err(INVALID)}
            persist_storage(conn,&storage).await?;
            persist_quota(conn,expected,&quota,LIMIT).await?;
            persist_journal(conn,&storage,&ledger,&rows.audit,"confirm_cleanup").await?;
            Ok(())
        }).await?;
        tx.commit().await
    }
}
