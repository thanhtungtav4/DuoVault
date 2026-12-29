//! Test-gated write ticket adapter. No bearer ticket is accepted as user
//! authentication: issuance requires separate current verified device;
//! consume/finish are app-internal broker calls with a server verifier.
use crate::{
    PgStore, StoreError,
    device_registry_fixture::{
        FixtureVerifiedDevice, account_snapshot, current_bound_session, db_now,
    },
    space_fixture_invite::{lock_registry_pair, lock_space, owner_eligible},
};
use duovault_domain::{
    ids::{AccountId, SpaceId},
    lease::AccountState,
    sensitive_action::AccountRestriction,
};
use sqlx::{PgConnection, Row};
use uuid::Uuid;
const INVALID: StoreError = StoreError::InvalidStoredState;
#[derive(Clone, Copy)]
pub struct FixtureWriteTicket {
    pub ticket_id: Uuid,
    pub object_id: Uuid,
    pub part_index: u32,
    pub byte_offset: u64,
    pub byte_count: u64,
    pub body_digest: [u8; 32],
}
/// Server-only facts to broker, no client URL or provider credentials.
#[derive(Clone, Copy)]
pub struct FixtureWritePermit {
    pub ticket_id: Uuid,
    pub object_id: Uuid,
    pub space_id: Uuid,
    pub owner: Uuid,
    pub connection_owner: Uuid,
    pub cloud_connection_id: Uuid,
    pub part_index: u32,
    pub byte_count: u64,
    pub body_digest: [u8; 32],
    pub deadline: i64,
}
#[derive(Clone, Copy)]
pub struct FixtureCompletePermit {
    pub object_id: Uuid,
    pub cloud_connection_id: Uuid,
    pub space_id: Uuid,
    pub owner: Uuid,
    pub connection_owner: Uuid,
    pub part_count: u32,
    pub ciphertext_size: u64,
    pub ciphertext_digest: [u8; 32],
}
struct BoundObject {
    upload: Uuid,
    owner: AccountId,
    actor: AccountId,
    space: SpaceId,
    device: Uuid,
    storage: Uuid,
    connection_owner: Uuid,
}
async fn object_scope(conn: &mut PgConnection, object: Uuid) -> Result<BoundObject, StoreError> {
    let row=sqlx::query("SELECT o.upload_id,o.space_id,o.cloud_connection_id,u.actor_account_id,u.device_id,u.owner_at_reserve_account_id,c.owner_account_id AS connection_owner FROM app.space_upload_object_registry o JOIN app.space_item_uploads u USING(upload_id) JOIN app.account_cloud_connections c ON c.cloud_connection_id=o.cloud_connection_id AND c.storage_connection_id=o.storage_connection_id WHERE o.object_id=$1")
        .bind(object).fetch_optional(conn).await?.ok_or(INVALID)?;
    Ok(BoundObject {
        upload: row.try_get("upload_id")?,
        owner: AccountId::from_uuid(row.try_get("owner_at_reserve_account_id")?).ok_or(INVALID)?,
        actor: AccountId::from_uuid(row.try_get("actor_account_id")?).ok_or(INVALID)?,
        space: SpaceId::from_uuid(row.try_get("space_id")?).ok_or(INVALID)?,
        device: row.try_get("device_id")?,
        storage: row.try_get("cloud_connection_id")?,
        connection_owner: row.try_get("connection_owner")?,
    })
}
async fn lock_scope(
    conn: &mut PgConnection,
    scope: &BoundObject,
    positive: bool,
) -> Result<(), StoreError> {
    lock_registry_pair(conn, scope.owner, scope.actor).await?;
    owner_eligible(conn, scope.owner).await?;
    if positive {
        let current: bool =
            sqlx::query_scalar("SELECT app.space_fixture_upload_account_current($1)")
                .bind(scope.upload)
                .fetch_one(&mut *conn)
                .await?;
        if !current {
            return Err(INVALID);
        }
    }
    let cloud_owner:Option<Uuid>=sqlx::query_scalar("SELECT owner_account_id FROM app.account_cloud_connections WHERE cloud_connection_id=$1 AND state_kind='connected' FOR SHARE").bind(scope.storage).fetch_optional(&mut *conn).await?;
    if cloud_owner != Some(scope.owner.as_uuid()) || scope.connection_owner != scope.owner.as_uuid()
    {
        return Err(INVALID);
    }
    let row = lock_space(conn, scope.space).await?;
    crate::space_fixture_security::require_no_security_fence(conn, scope.space).await?;
    let now = db_now(conn).await?;
    crate::space_fixture_lifecycle::require_unexpired_space(conn, scope.space, now).await?;
    if row.owner != scope.owner || !(scope.actor == scope.owner || row.member == Some(scope.actor))
    {
        return Err(INVALID);
    }
    Ok(())
}
async fn lock_ticket_session(
    conn: &mut PgConnection,
    account: AccountId,
    session: Uuid,
) -> Result<(), StoreError> {
    // Revalidate after the session row lock; a logout that committed first
    // must not be bypassed by a check-before-lock read.
    let row:Option<Uuid>=sqlx::query_scalar("SELECT session_id FROM app.account_auth_sessions WHERE account_id=$1 AND session_id=$2 FOR UPDATE")
        .bind(account.as_uuid()).bind(session).fetch_optional(conn).await?;
    if row != Some(session) {
        return Err(INVALID);
    }
    Ok(())
}
fn signed(v: u64) -> Result<i64, StoreError> {
    i64::try_from(v).map_err(|_| INVALID)
}
impl PgStore {
    /// Issue only to the same current trusted actor/device as the reservation.
    /// # Errors
    /// Invalid/raced actor, part, deadline, fence, quota or ticket ceiling.
    pub async fn issue_fake_write_ticket(
        &self,
        actor: FixtureVerifiedDevice,
        input: FixtureWriteTicket,
    ) -> Result<(), StoreError> {
        if input.ticket_id.is_nil()
            || input.object_id.is_nil()
            || input.byte_count == 0
            || input.byte_count > 64 * 1024 * 1024
            || input.body_digest == [0; 32]
        {
            return Err(INVALID);
        }
        let mut tx = self.begin().await?;
        tx.run(async|conn|{
            let scope=object_scope(conn,input.object_id).await?;
            if scope.actor!=actor.expected.account_id||scope.device!=actor.device_id.as_uuid(){return Err(INVALID)}
            lock_scope(conn,&scope,true).await?;
            let at=db_now(conn).await?;
            let registry=crate::device_registry_read::load_locked(conn,&actor.expected,at).await?;
            let (authority,identity)=account_snapshot(conn,&actor.expected).await?;
            if authority.account_state!=AccountState::Active||authority.restriction!=AccountRestriction::None{return Err(INVALID)}
            let (_,now)=current_bound_session(conn,&registry,actor,identity).await?;
            let retain:i64=sqlx::query_scalar("SELECT floor(extract(epoch FROM retain_until))::bigint FROM app.space_upload_object_registry WHERE object_id=$1 FOR UPDATE")
                .bind(input.object_id).fetch_one(&mut *conn).await?;
            // Materialize expired attempts under the same object/registry locks.
            sqlx::query("UPDATE app.space_fixture_write_tickets SET state='aborted',generation=generation+1 WHERE object_id=$1 AND part_index=$2 AND state IN ('issued','in_flight') AND deadline_at<=to_timestamp($3)").bind(input.object_id).bind(i32::try_from(input.part_index).map_err(|_|INVALID)?).bind(now.get()).execute(&mut *conn).await?;
            let deadline=now.get().checked_add(90).ok_or(INVALID)?.min(retain);
            if deadline<=now.get(){return Err(INVALID)}
            sqlx::query("INSERT INTO app.space_fixture_write_tickets(ticket_id,object_id,account_id,device_id,session_id,space_id,part_index,byte_offset,byte_count,body_digest,issued_at,deadline_at,state,generation,updated_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,to_timestamp($11),to_timestamp($12),'issued',1,to_timestamp($11))")
                .bind(input.ticket_id).bind(input.object_id).bind(scope.actor.as_uuid()).bind(scope.device).bind(actor.session_id).bind(scope.space.as_uuid()).bind(i32::try_from(input.part_index).map_err(|_|INVALID)?).bind(signed(input.byte_offset)?).bind(signed(input.byte_count)?).bind(input.body_digest.as_slice()).bind(now.get()).bind(deadline).execute(&mut *conn).await?;
            Ok(())
        }).await?;
        tx.commit().await
    }

    /// App's internal broker consume linearization. Body identity/length must
    /// be the independently verified fixture proof, never a client claim.
    /// Successful consume is single-use and commits before returning permit.
    /// # Errors
    /// Wrong proof, stale authority/fence, deadline, replay or DB refusal.
    pub async fn consume_fake_write_ticket(
        &self,
        ticket: Uuid,
        body_digest: [u8; 32],
        byte_count: u64,
    ) -> Result<FixtureWritePermit, StoreError> {
        let mut tx = self.begin().await?;
        let permit=tx.run(async|conn|{
            let (object,session):(Uuid,Uuid)=sqlx::query_as("SELECT object_id,session_id FROM app.space_fixture_write_tickets WHERE ticket_id=$1").bind(ticket).fetch_optional(&mut *conn).await?.ok_or(INVALID)?;
            let scope=object_scope(conn,object).await?;
            lock_scope(conn,&scope,true).await?;
            lock_ticket_session(conn,scope.actor,session).await?;
            let row=sqlx::query("SELECT part_index,byte_count,body_digest,floor(extract(epoch FROM deadline_at))::bigint AS deadline FROM app.space_fixture_write_tickets WHERE ticket_id=$1 AND object_id=$2 AND session_id=$3 AND state='issued' FOR UPDATE")
                .bind(ticket).bind(object).bind(session).fetch_optional(&mut *conn).await?.ok_or(INVALID)?;
            let stored:Vec<u8>=row.try_get("body_digest")?;
            if stored.as_slice()!=body_digest||row.try_get::<i64,_>("byte_count")?!=signed(byte_count)?{return Err(INVALID)}
            let now=db_now(conn).await?;
            let n=sqlx::query("UPDATE app.space_fixture_write_tickets SET state='in_flight',generation=generation+1,updated_at=to_timestamp($2) WHERE ticket_id=$1 AND state='issued' AND deadline_at>to_timestamp($2)")
                .bind(ticket).bind(now.get()).execute(&mut *conn).await?.rows_affected();
            if n!=1{return Err(INVALID)}
            Ok(FixtureWritePermit{ticket_id:ticket,object_id:object,space_id:scope.space.as_uuid(),owner:scope.owner.as_uuid(),connection_owner:scope.connection_owner,cloud_connection_id:scope.storage,part_index:u32::try_from(row.try_get::<i32,_>("part_index")?).map_err(|_|INVALID)?,byte_count,body_digest,deadline:row.try_get("deadline")?})
        }).await?;
        tx.commit().await?;
        Ok(permit)
    }

    /// Record the independently verified receipt from the fake provider.
    /// Late or stale finish cannot turn the in-flight row into success.
    /// An exact already-finished receipt is acknowledged without another write.
    /// # Errors
    /// Receipt mismatch, state/clock/authority race or DB refusal.
    pub async fn finish_fake_write_ticket(
        &self,
        ticket: Uuid,
        body_digest: [u8; 32],
        byte_count: u64,
    ) -> Result<(), StoreError> {
        let mut tx = self.begin().await?;
        tx.run(async|conn|{
            let (object,session):(Uuid,Uuid)=sqlx::query_as("SELECT object_id,session_id FROM app.space_fixture_write_tickets WHERE ticket_id=$1").bind(ticket).fetch_optional(&mut *conn).await?.ok_or(INVALID)?;
            let scope=object_scope(conn,object).await?;
            lock_scope(conn,&scope,true).await?;
            lock_ticket_session(conn,scope.actor,session).await?;
            let row=sqlx::query("SELECT state,body_digest,byte_count FROM app.space_fixture_write_tickets WHERE ticket_id=$1 FOR UPDATE").bind(ticket).fetch_one(&mut *conn).await?;
            let stored:Vec<u8>=row.try_get("body_digest")?;
            if stored.as_slice()!=body_digest||row.try_get::<i64,_>("byte_count")?!=signed(byte_count)?{return Err(INVALID)}
            match row.try_get::<&str,_>("state")? {
                "finished"=>return Ok(()),
                "in_flight"=>{},
                _=>return Err(INVALID),
            }
            let now=db_now(conn).await?;
            let n=sqlx::query("UPDATE app.space_fixture_write_tickets SET state='finished',generation=generation+1,updated_at=to_timestamp($2) WHERE ticket_id=$1 AND state='in_flight' AND deadline_at>to_timestamp($2) AND body_digest=$3 AND byte_count=$4")
                .bind(ticket).bind(now.get()).bind(body_digest.as_slice()).bind(signed(byte_count)?).execute(&mut *conn).await?.rows_affected();
            if n!=1{return Err(INVALID)}
            Ok(())
        }).await?;
        tx.commit().await
    }

    /// Derive the exact whole-object verification plan after all declared
    /// parts were finished; provider finalize is still outside this tx.
    /// # Errors
    /// Stale actor/session/fence, missing/partial parts or database error.
    pub async fn prepare_fake_object_complete(
        &self,
        actor: FixtureVerifiedDevice,
        object: Uuid,
    ) -> Result<FixtureCompletePermit, StoreError> {
        let mut tx = self.begin().await?;
        let permit=tx.run(async|conn|{
            let scope=object_scope(conn,object).await?;
            if scope.actor!=actor.expected.account_id||scope.device!=actor.device_id.as_uuid(){return Err(INVALID)}
            lock_scope(conn,&scope,true).await?;
            let at=db_now(conn).await?;
            let registry=crate::device_registry_read::load_locked(conn,&actor.expected,at).await?;
            let (authority,identity)=account_snapshot(conn,&actor.expected).await?;
            if authority.account_state!=AccountState::Active||authority.restriction!=AccountRestriction::None{return Err(INVALID)}
            let (_,now)=current_bound_session(conn,&registry,actor,identity).await?;
            let row=sqlx::query("SELECT o.ciphertext_size,o.ciphertext_digest FROM app.space_upload_object_registry o JOIN app.spaces s USING(space_id) JOIN app.space_lifecycles l USING(space_id) JOIN app.space_item_uploads u USING(upload_id) WHERE o.object_id=$1 AND o.state IN ('pending','uploaded') AND u.state='reserved' AND o.retain_until>to_timestamp($2) AND l.phase_kind='open' AND NOT l.security_lock AND NOT l.cloud_quota_policy_lock AND NOT l.expired_awaiting_extension AND l.over_limit_since IS NULL AND (o.epoch,o.policy_version,o.membership_version,o.state_version)=(s.epoch,s.policy_version,s.membership_version,s.upload_state_version) FOR UPDATE OF o")
                .bind(object).bind(now.get()).fetch_optional(&mut *conn).await?.ok_or(INVALID)?;
            let size:i64=row.try_get("ciphertext_size")?;
            let (total,finished,sum,start,stop,max_part):(i64,i64,Option<i64>,Option<i64>,Option<i64>,Option<i32>)=sqlx::query_as("SELECT count(*) FILTER(WHERE state<>'aborted'),count(*) FILTER(WHERE state='finished'),(sum(byte_count) FILTER(WHERE state='finished'))::bigint,min(byte_offset) FILTER(WHERE state='finished'),max(byte_offset+byte_count) FILTER(WHERE state='finished'),max(part_index) FILTER(WHERE state='finished') FROM app.space_fixture_write_tickets WHERE object_id=$1").bind(object).fetch_one(&mut *conn).await?;
            if total==0||total!=finished||sum!=Some(size)||start!=Some(0)||stop!=Some(size)||max_part.map(i64::from)!=Some(total-1){return Err(INVALID)}
            Ok(FixtureCompletePermit{object_id:object,cloud_connection_id:scope.storage,space_id:scope.space.as_uuid(),owner:scope.owner.as_uuid(),connection_owner:scope.connection_owner,part_count:u32::try_from(total).map_err(|_|INVALID)?,ciphertext_size:u64::try_from(size).map_err(|_|INVALID)?,ciphertext_digest:row.try_get::<Vec<u8>,_>("ciphertext_digest")?.try_into().map_err(|_|INVALID)?})
        }).await?;
        tx.commit().await?;
        Ok(permit)
    }

    /// Provider completion + HEAD exact ciphertext digest/size have been
    /// independently observed by the fixture broker. No local assertion
    /// from a client is accepted. Guard rechecks full live fence and parts.
    /// # Errors
    /// Stale authority/provider receipt mismatch or DB refusal.
    pub async fn mark_fake_object_uploaded(
        &self,
        actor: FixtureVerifiedDevice,
        object: Uuid,
        size: u64,
        digest: [u8; 32],
    ) -> Result<(), StoreError> {
        let mut tx = self.begin().await?;
        tx.run(async|conn|{
            let scope=object_scope(conn,object).await?;
            if scope.actor!=actor.expected.account_id||scope.device!=actor.device_id.as_uuid(){return Err(INVALID)}
            lock_scope(conn,&scope,true).await?;
            let at=db_now(conn).await?;
            let registry=crate::device_registry_read::load_locked(conn,&actor.expected,at).await?;
            let (authority,identity)=account_snapshot(conn,&actor.expected).await?;
            if authority.account_state!=AccountState::Active||authority.restriction!=AccountRestriction::None{return Err(INVALID)}
            let (_,now)=current_bound_session(conn,&registry,actor,identity).await?;
            let exact:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM app.space_upload_object_registry o JOIN app.spaces s USING(space_id) JOIN app.space_item_uploads u USING(upload_id) JOIN app.space_lifecycles l ON l.space_id=o.space_id WHERE o.object_id=$1 AND o.state='uploaded' AND u.state='reserved' AND o.ciphertext_size=$2 AND o.ciphertext_digest=$3 AND o.retain_until>to_timestamp($4) AND (o.epoch,o.policy_version,o.membership_version,o.state_version)=(s.epoch,s.policy_version,s.membership_version,s.upload_state_version) AND l.phase_kind='open' AND NOT l.security_lock AND NOT l.cloud_quota_policy_lock AND NOT l.expired_awaiting_extension AND l.over_limit_since IS NULL)").bind(object).bind(signed(size)?).bind(digest.as_slice()).bind(now.get()).fetch_one(&mut *conn).await?;
            if exact{return Ok(())}
            let n=sqlx::query("UPDATE app.space_upload_object_registry SET state='uploaded',generation=generation+1,uploaded_at=to_timestamp($2),updated_at=to_timestamp($2) WHERE object_id=$1 AND state='pending' AND ciphertext_size=$3 AND ciphertext_digest=$4")
                .bind(object).bind(now.get()).bind(signed(size)?).bind(digest.as_slice()).execute(&mut *conn).await?.rows_affected();
            if n!=1{return Err(INVALID)}
            Ok(())
        }).await?;
        tx.commit().await
    }
}

impl PgStore {
    /// Abort a failed internal broker attempt without consuming or refunding bytes.
    /// # Errors
    /// Mismatched receipt, finished ticket, stale scope or database refusal.
    pub async fn abort_fake_write_ticket(
        &self,
        ticket: Uuid,
        digest: [u8; 32],
        size: u64,
    ) -> Result<(), StoreError> {
        let mut tx = self.begin().await?;
        tx.run(async|conn|{
            let (object,session):(Uuid,Uuid)=sqlx::query_as("SELECT object_id,session_id FROM app.space_fixture_write_tickets WHERE ticket_id=$1").bind(ticket).fetch_optional(&mut *conn).await?.ok_or(INVALID)?;
            let scope=object_scope(conn,object).await?;lock_scope(conn,&scope,false).await?;lock_ticket_session(conn,scope.actor,session).await?;
            let n=sqlx::query("UPDATE app.space_fixture_write_tickets SET state='aborted',generation=generation+1 WHERE ticket_id=$1 AND state='in_flight' AND body_digest=$2 AND byte_count=$3").bind(ticket).bind(digest.as_slice()).bind(signed(size)?).execute(&mut *conn).await?.rows_affected();if n!=1{return Err(INVALID)}Ok(())
        }).await?;
        tx.commit().await
    }
}

impl PgStore {
    /// Fixture client refreshes the manifest head for the exact current upload
    /// after a CAS conflict. This does not refresh any security/byte evidence.
    /// # Errors
    /// Wrong reserved object/actor/session, stale upload fence or DB refusal.
    pub async fn fake_upload_manifest_version(
        &self,
        actor: FixtureVerifiedDevice,
        object: Uuid,
    ) -> Result<u64, StoreError> {
        let mut tx = self.begin().await?;
        let version=tx.run(async|conn|{
            let scope=object_scope(conn,object).await?;
            if scope.actor!=actor.expected.account_id||scope.device!=actor.device_id.as_uuid(){return Err(INVALID)}
            lock_scope(conn,&scope,true).await?;
            let at=db_now(conn).await?;let registry=crate::device_registry_read::load_locked(conn,&actor.expected,at).await?;
            let (authority,identity)=account_snapshot(conn,&actor.expected).await?;
            if authority.account_state!=AccountState::Active||authority.restriction!=AccountRestriction::None{return Err(INVALID)}let (_,now)=current_bound_session(conn,&registry,actor,identity).await?;
            let version:i64=sqlx::query_scalar("SELECT s.manifest_version FROM app.space_upload_object_registry o JOIN app.spaces s USING(space_id) JOIN app.space_item_uploads u USING(upload_id) JOIN app.space_lifecycles l ON l.space_id=o.space_id JOIN app.space_configurations c ON c.space_id=o.space_id WHERE o.object_id=$1 AND o.state IN ('pending','uploaded') AND u.state='reserved' AND o.retain_until>to_timestamp($2) AND (o.epoch,o.policy_version,o.membership_version,o.state_version)=(s.epoch,s.policy_version,s.membership_version,s.upload_state_version) AND l.phase_kind='open' AND NOT l.security_lock AND NOT l.cloud_quota_policy_lock AND NOT l.expired_awaiting_extension AND l.over_limit_since IS NULL AND (s.owner_account_id=u.actor_account_id OR c.member_can_add)").bind(object).bind(now.get()).fetch_optional(&mut *conn).await?.ok_or(INVALID)?;
            u64::try_from(version).map_err(|_|INVALID)
        }).await?;
        tx.commit().await?;
        Ok(version)
    }
}
