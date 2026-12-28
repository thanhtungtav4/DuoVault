//! Durable one-object verified deletion jobs: app owns PG credentials.
//! Worker presents only a fixture-authenticated claim/fence; provider scope
//! always from committed registry, never client-specified.
use crate::{
    PgStore, StoreError,
    device_registry_fixture::db_now,
    space_fixture_item_deletion::{finish_pending_item, observe_due_item},
    space_fixture_lifecycle::{
        finish_pending_space, lock_lifecycle_participants, observe_due_space,
    },
};
use duovault_domain::{
    ids::{ItemId, SpaceId},
    invite::UnixSeconds,
};
use sqlx::{PgConnection, Row};
use uuid::Uuid;
const INVALID: StoreError = StoreError::InvalidStoredState;
const TTL: i64 = 120; // fixture claim lease only, not production policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FixtureDeletionClaim {
    pub claim: Uuid,
    pub fence: u64,
    pub deadline: i64,
    pub object: Uuid,
    pub space: Uuid,
    pub owner: Uuid,
    pub connection: Uuid,
    pub connection_owner: Uuid,
}
async fn facts(
    conn: &mut PgConnection,
    worker: Uuid,
    claim: Uuid,
    fence: u64,
    now: UnixSeconds,
) -> Result<FixtureDeletionClaim, StoreError> {
    let r=sqlx::query("SELECT COALESCE(dst.destination_object,j.object_id) AS object_id,j.space_id,j.item_id,j.generation,extract(epoch FROM j.lease_until)::bigint AS deadline,c.cloud_connection_id,c.owner_account_id AS connection_owner,s.owner_account_id FROM app.space_fixture_deletion_jobs j JOIN app.space_upload_object_registry o USING(object_id) JOIN app.spaces s ON s.space_id=j.space_id LEFT JOIN LATERAL (SELECT x.destination_object,r.destination_cloud,r.destination_storage,r.to_owner FROM app.space_fixture_transfer_objects x JOIN app.space_fixture_transfer_runs r USING(transfer_id) WHERE x.source_object=o.object_id AND r.space_id=j.space_id AND r.phase IN ('published','complete') AND x.state IN ('published','source_purge_claimed','source_purged')) dst ON true JOIN app.account_cloud_connections c ON c.cloud_connection_id=COALESCE(dst.destination_cloud,o.cloud_connection_id) AND c.storage_connection_id=COALESCE(dst.destination_storage,o.storage_connection_id) JOIN app.space_cloud_storages st ON st.space_id=j.space_id AND st.owner_account_id=s.owner_account_id AND st.destination_cloud_connection_id=c.cloud_connection_id AND st.destination_storage_connection_id=c.storage_connection_id JOIN app.space_lifecycles l ON l.space_id=j.space_id JOIN app.space_item_deletions i ON i.space_id=j.space_id AND i.item_id=j.item_id WHERE j.claim_id=$1 AND j.worker_id=$2 AND j.generation=$3 AND j.state='claimed' AND j.lease_until>to_timestamp($4) AND o.state='committed' AND o.space_id=j.space_id AND c.owner_account_id=s.owner_account_id AND (dst.destination_object IS NULL OR dst.to_owner=s.owner_account_id) AND (l.phase_kind='delete_pending_provider' OR i.state='delete_pending_provider') FOR UPDATE OF j")
        .bind(claim).bind(worker).bind(i64::try_from(fence).map_err(|_|INVALID)?).bind(now.get()).fetch_optional(conn).await?.ok_or(INVALID)?;
    Ok(FixtureDeletionClaim {
        claim,
        fence,
        deadline: r.try_get("deadline")?,
        object: r.try_get("object_id")?,
        space: r.try_get("space_id")?,
        owner: r.try_get("owner_account_id")?,
        connection: r.try_get("cloud_connection_id")?,
        connection_owner: r.try_get("connection_owner")?,
    })
}
impl PgStore {
    /// Record one overdue deletion episode as an independent operational
    /// audit receipt. No provider, notification, quota or lifecycle mutation.
    /// # Errors
    /// Invalid durable episode, lock drift, or database refusal.
    pub async fn escalate_due_fake_space_deletion(&self) -> Result<bool, StoreError> {
        let mut tx = self.begin().await?;
        let changed=tx.run(async|conn|{
            let now=crate::device_registry_fixture::db_now(conn).await?;
            let candidate:Option<Uuid>=sqlx::query_scalar("SELECT d.space_id FROM app.space_fixture_deletion_episodes d JOIN app.space_lifecycles l USING(space_id) JOIN app.space_operation_ledger_entries e ON e.space_id=d.space_id AND e.operation_id=d.episode_operation_id WHERE l.phase_kind IN ('recovery_hold','delete_pending_provider') AND d.cause=l.delete_cause AND d.episode_started_at+interval '2592000 seconds'<=to_timestamp($1) AND NOT EXISTS(SELECT 1 FROM app.space_fixture_deletion_escalations a WHERE a.space_id=d.space_id AND a.episode_operation_id=d.episode_operation_id) AND NOT EXISTS(SELECT 1 FROM app.space_operation_ledger_entries later WHERE later.space_id=d.space_id AND later.sequence>e.sequence AND later.family='lifecycle' AND later.kind='recover' AND later.outcome='applied') AND NOT EXISTS(SELECT 1 FROM app.space_fixture_deletion_episodes later JOIN app.space_operation_ledger_entries le ON le.space_id=later.space_id AND le.operation_id=later.episode_operation_id WHERE later.space_id=d.space_id AND le.sequence>e.sequence) ORDER BY d.episode_started_at,d.space_id LIMIT 1").bind(now.get()).fetch_optional(&mut *conn).await?;
            let Some(candidate)=candidate else{return Ok(false)};
            let space=duovault_domain::ids::SpaceId::from_uuid(candidate).ok_or(INVALID)?;
            crate::space_fixture_lifecycle::lock_lifecycle_participants(conn,space).await?;
            let now=crate::device_registry_fixture::db_now(conn).await?;
            let n=sqlx::query("INSERT INTO app.space_fixture_deletion_escalations(space_id,episode_operation_id,episode_started_at,observed_at,phase_kind,provider_total_bytes,provider_deleted_bytes) SELECT d.space_id,d.episode_operation_id,d.episode_started_at,to_timestamp($2),l.phase_kind,l.provider_progress_total_bytes,l.provider_progress_deleted_bytes FROM app.space_fixture_deletion_episodes d JOIN app.space_lifecycles l USING(space_id) JOIN app.space_operation_ledger_entries e ON e.space_id=d.space_id AND e.operation_id=d.episode_operation_id WHERE d.space_id=$1 AND l.phase_kind IN ('recovery_hold','delete_pending_provider') AND d.cause=l.delete_cause AND d.episode_started_at+interval '2592000 seconds'<=to_timestamp($2) AND NOT EXISTS(SELECT 1 FROM app.space_operation_ledger_entries later WHERE later.space_id=d.space_id AND later.sequence>e.sequence AND later.family='lifecycle' AND later.kind='recover' AND later.outcome='applied') AND NOT EXISTS(SELECT 1 FROM app.space_fixture_deletion_episodes later JOIN app.space_operation_ledger_entries le ON le.space_id=later.space_id AND le.operation_id=later.episode_operation_id WHERE later.space_id=d.space_id AND le.sequence>e.sequence) ON CONFLICT(space_id,episode_operation_id) DO NOTHING").bind(candidate).bind(now.get()).execute(&mut *conn).await?.rows_affected();
            if n>1{return Err(INVALID)} Ok(n==1)
        }).await?;
        tx.commit().await?;
        Ok(changed)
    }

    /// Claim one due item/Space committed object. No claim inferred from bytes.
    /// # Errors
    /// Invalid durable state, stale scope or database refusal.
    pub async fn claim_fake_deletion(
        &self,
        worker: Uuid,
    ) -> Result<Option<FixtureDeletionClaim>, StoreError> {
        if worker.is_nil() {
            return Err(INVALID);
        }
        self.observe_due_fake_space_expiry().await?;
        let mut tx = self.begin().await?;
        let result=tx.run(async|conn|{
            // Bounded discovery, no lock while finding candidate. App locks
            // registry+Space in canonical order, then rechecks actual phase.
            let now=db_now(conn).await?;
            let candidates=sqlx::query("SELECT s.space_id,i.item_id FROM app.space_lifecycles s LEFT JOIN app.space_item_deletions i ON i.space_id=s.space_id WHERE ((s.phase_kind='delete_pending_provider' OR (s.phase_kind='recovery_hold' AND s.recovery_deadline<=to_timestamp($1))) OR (s.phase_kind='open' AND (i.state='delete_pending_provider' OR (i.state='recovery_hold' AND i.recovery_deadline_at<=to_timestamp($1))))) AND (EXISTS(SELECT 1 FROM app.space_upload_object_registry o JOIN app.space_item_uploads u USING(upload_id) LEFT JOIN app.space_fixture_deletion_jobs j USING(object_id) WHERE o.space_id=s.space_id AND (s.phase_kind<>'open' OR u.item_id=i.item_id) AND o.state='committed' AND (j.object_id IS NULL OR j.state='pending' OR (j.state='claimed' AND j.lease_until<=to_timestamp($1)))) OR (s.phase_kind='recovery_hold') OR (s.phase_kind='delete_pending_provider' AND NOT EXISTS(SELECT 1 FROM app.space_upload_object_registry o LEFT JOIN app.space_fixture_deletion_jobs j USING(object_id) WHERE o.space_id=s.space_id AND (o.state NOT IN('committed','purged') OR (o.state='committed' AND j.state IS DISTINCT FROM 'verified'))))) ORDER BY s.space_id,i.item_id LIMIT 1").bind(now.get()).fetch_optional(&mut *conn).await?;
            let Some(candidate)=candidates else{return Ok(None)};
            let space=SpaceId::from_uuid(candidate.try_get("space_id")?).ok_or(INVALID)?;
            let item=candidate.try_get::<Option<Uuid>,_>("item_id")?.map(|v|ItemId::from_uuid(v).ok_or(INVALID)).transpose()?;
            let row=lock_lifecycle_participants(conn,space).await?;
            let now=db_now(conn).await?;
            let whole=observe_due_space(conn,space,&row,now).await?;
            if !whole{
                let Some(item)=item else{return Ok(None)};
                if !observe_due_item(conn,space,item,row.owner,now).await?{return Ok(None)}
            }
            let target=sqlx::query("SELECT o.object_id,u.item_id FROM app.space_upload_object_registry o JOIN app.space_item_uploads u USING(upload_id) LEFT JOIN app.space_fixture_deletion_jobs j USING(object_id) WHERE o.space_id=$1 AND o.state='committed' AND ($2 OR u.item_id=$3) AND (j.object_id IS NULL OR j.state='pending' OR (j.state='claimed' AND j.lease_until<=to_timestamp($4))) ORDER BY o.object_id LIMIT 1 FOR UPDATE OF o")
                .bind(space.as_uuid()).bind(whole).bind(item.map(ItemId::as_uuid)).bind(now.get()).fetch_optional(&mut *conn).await?;
            let Some(target)=target else{
                if whole{finish_pending_space(conn,space,&row,now).await?}else if let Some(item)=item{finish_pending_item(conn,space,item,row.owner,now).await?}
                return Ok(None)
            };
            let object:Uuid=target.try_get("object_id")?;let item:Uuid=target.try_get("item_id")?;
            sqlx::query("INSERT INTO app.space_fixture_deletion_jobs(object_id,space_id,item_id,state,generation,attempts,created_at,updated_at) VALUES($1,$2,$3,'pending',1,0,to_timestamp($4),to_timestamp($4)) ON CONFLICT(object_id) DO NOTHING").bind(object).bind(space.as_uuid()).bind(item).bind(now.get()).execute(&mut *conn).await?;
            let claim=Uuid::new_v4();
            let fence:Option<i64>=sqlx::query_scalar("UPDATE app.space_fixture_deletion_jobs SET state='claimed',generation=generation+1,claim_id=$2,worker_id=$3,lease_until=to_timestamp($4),attempts=attempts+1,updated_at=to_timestamp($5) WHERE object_id=$1 AND (state='pending' OR (state='claimed' AND lease_until<=to_timestamp($5))) RETURNING generation").bind(object).bind(claim).bind(worker).bind(now.get().checked_add(TTL).ok_or(INVALID)?).bind(now.get()).fetch_optional(&mut *conn).await?;
            let Some(fence)=fence else{return Ok(None)};
            Ok(Some(facts(conn,worker,claim,u64::try_from(fence).map_err(|_|INVALID)?,now).await?))
        }).await?;
        tx.commit().await?;
        Ok(result)
    }
    /// Revalidate exact claim immediately before provider DELETE.
    /// # Errors
    /// Stale claim, ineligible object or database refusal.
    pub async fn resolve_fake_deletion(
        &self,
        worker: Uuid,
        claim: Uuid,
        fence: u64,
    ) -> Result<FixtureDeletionClaim, StoreError> {
        let mut tx = self.begin().await?;
        let result = tx
            .run(async |conn| {
                let space = claim_space(conn, claim).await?;
                lock_lifecycle_participants(conn, space).await?;
                let now = db_now(conn).await?;
                facts(conn, worker, claim, fence, now).await
            })
            .await?;
        tx.commit().await?;
        Ok(result)
    }
    /// Called only by fixture internal worker identity AFTER provider has
    /// independently verified exact-object absence. No counts or scope accepted.
    /// # Errors
    /// Stale/wrong claim, missing proof binding or database refusal.
    pub async fn complete_fake_deletion(
        &self,
        worker: Uuid,
        claim: Uuid,
        fence: u64,
        object: Uuid,
    ) -> Result<(), StoreError> {
        let mut tx = self.begin().await?;
        tx.run(async|conn|{
            let space=claim_space(conn,claim).await?;let row=lock_lifecycle_participants(conn,space).await?;let now=db_now(conn).await?;
            let f=facts(conn,worker,claim,fence,now).await?;if object!=f.object{return Err(INVALID)}
            let item:Uuid=sqlx::query_scalar("UPDATE app.space_fixture_deletion_jobs SET state='verified',generation=generation+1,verified_at=to_timestamp($2),updated_at=to_timestamp($2) WHERE claim_id=$1 AND state='claimed' RETURNING item_id").bind(claim).bind(now.get()).fetch_one(&mut *conn).await?;
            let whole:bool=sqlx::query_scalar("SELECT phase_kind='delete_pending_provider' FROM app.space_lifecycles WHERE space_id=$1").bind(space.as_uuid()).fetch_one(&mut *conn).await?;
            if whole {finish_pending_space(conn,space,&row,now).await?}else{finish_pending_item(conn,space,ItemId::from_uuid(item).ok_or(INVALID)?,row.owner,now).await?}
            Ok(())
        }).await?;
        tx.commit().await
    }
}
async fn claim_space(conn: &mut PgConnection, claim: Uuid) -> Result<SpaceId, StoreError> {
    let space: Uuid = sqlx::query_scalar(
        "SELECT space_id FROM app.space_fixture_deletion_jobs WHERE claim_id=$1",
    )
    .bind(claim)
    .fetch_optional(conn)
    .await?
    .ok_or(INVALID)?;
    SpaceId::from_uuid(space).ok_or(INVALID)
}
