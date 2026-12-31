//! PG17-only read ticket and per-chunk authority adapter. Existing domain
//! 0018 ledger is the signed-ticket source of truth; challenge and permit
//! sidecars model only fake server verification, not real PoP or signing.
use crate::{
    PgStore, StoreError,
    device_registry_fixture::{
        FixtureVerifiedDevice, account_snapshot, current_bound_session, db_now,
    },
    space_fixture_invite::{lock_registry_pair, lock_space},
    space_fixture_read_lease::{actor_view, require_view_lease},
    space_fixture_read_ledger::{
        Mutation, consume_row, finish_row, head, i, issue_row, live_fence, load_ledger, u,
    },
};
use duovault_domain::{
    access_ticket::{
        AccessTicketOutcome, AudienceDigest, BodyDigest, ByteRange, ChallengeDigest,
        CiphertextDigest, ObjectVersion, TicketBinding, TicketFinishEnd, TicketIssueSnapshot,
        TicketMethod, TicketObjectKind, TicketOperation, TicketPresentation, TicketPurpose,
        TicketSessionSnapshot, TicketSessionState, TicketState, VerifiedProofOfPossessionAssertion,
    },
    ids::{AccountId, DeviceId, ItemId, LeaseId, SpaceId, TicketId, TicketOperationId},
    invite::UnixSeconds,
    quota::ByteCount,
};
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, Row};
use subtle::ConstantTimeEq;
use uuid::Uuid;
const INVALID: StoreError = StoreError::InvalidStoredState;
const MAX_CHUNK: u64 = 1_048_576;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FixtureReadTicket {
    pub ticket_id: TicketId,
    pub expires_at: i64,
    pub start: u64,
    pub len: u64,
}
#[derive(Clone, Copy)]
pub struct FixtureReadChallenge {
    pub challenge_id: Uuid,
    pub proof: [u8; 32],
    pub expires_at: i64,
}
#[derive(Clone, Copy)]
pub struct FixtureReadPresentation {
    pub ticket: TicketId,
    pub challenge: Uuid,
    pub proof: [u8; 32],
    pub start: u64,
    pub len: u64,
}
#[derive(Clone, Copy)]
pub struct FixtureReadConsume {
    pub ticket: TicketId,
    pub deadline: i64,
    pub total: u64,
}
#[derive(Clone, Copy)]
pub struct FixtureReadPermit {
    pub permit: Uuid,
    pub len: u64,
    pub deadline: i64,
}
#[derive(Clone, Copy)]
pub struct FixtureReadServe {
    pub permit: Uuid,
    pub object: Uuid,
    pub space: SpaceId,
    pub owner: AccountId,
    pub connection: Uuid,
    pub connection_owner: AccountId,
    pub start: u64,
    pub len: u64,
    pub deadline: i64,
}
fn audience() -> AudienceDigest {
    AudienceDigest::from_parts(1, Sha256::digest(b"dev-fixture-read-proxy-v1").into())
        .expect("fixed fixture digest")
}
fn no_body() -> BodyDigest {
    BodyDigest::from_parts(1, Sha256::digest([]).into()).expect("fixed fixture digest")
}
fn proof_digest(
    ticket: TicketId,
    challenge: Uuid,
    start: u64,
    len: u64,
    proof: [u8; 32],
) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"dev-fixture-read-proof-v1\0");
    hash.update(ticket.as_uuid().as_bytes());
    hash.update(challenge.as_bytes());
    hash.update(start.to_be_bytes());
    hash.update(len.to_be_bytes());
    hash.update(proof);
    hash.finalize().into()
}
fn challenge_digest(challenge: Uuid) -> ChallengeDigest {
    ChallengeDigest::from_parts(1, Sha256::digest(challenge.as_bytes()).into())
        .expect("fixture digest")
}
async fn active_key(conn: &mut PgConnection, now: UnixSeconds) -> Result<i64, StoreError> {
    if let Some(version) = sqlx::query_scalar(
        "SELECT active_version FROM app.space_fixture_read_key_epoch WHERE singleton FOR SHARE",
    )
    .fetch_optional(&mut *conn)
    .await?
    {
        return Ok(version);
    }
    sqlx::query("INSERT INTO app.space_fixture_read_key_epoch(singleton,active_version,updated_at) VALUES(true,1,to_timestamp($1)) ON CONFLICT(singleton) DO NOTHING").bind(now.get()).execute(&mut *conn).await?;
    Ok(sqlx::query_scalar(
        "SELECT active_version FROM app.space_fixture_read_key_epoch WHERE singleton FOR SHARE",
    )
    .fetch_one(conn)
    .await?)
}
struct ReadScope {
    ticket: TicketId,
    account_lock_epoch: i64,
    account_closure_generation: i64,
    lifecycle_read_cut_generation: i64,
    account: AccountId,
    device: DeviceId,
    owner: AccountId,
    space: SpaceId,
    view: Uuid,
    session: Uuid,
    object: Uuid,
    connection: Uuid,
    connection_owner: AccountId,
    key_version: i64,
    start: u64,
    len: u64,
    deadline: i64,
}
async fn scope(conn: &mut PgConnection, ticket: TicketId) -> Result<ReadScope, StoreError> {
    let r=sqlx::query("SELECT t.account_id,t.device_id,t.space_id,s.owner_account_id,v.view_session_id,v.auth_session_id,b.object_id,o.cloud_connection_id,c.owner_account_id AS connection_owner,b.key_version,b.account_lock_epoch,b.account_closure_generation,b.lifecycle_read_cut_generation,t.range_start::bigint AS start,t.range_len::bigint AS len,extract(epoch FROM t.expires_at)::bigint AS deadline FROM app.space_fixture_read_bindings b JOIN app.account_access_ticket_entries t ON t.account_id=b.account_id AND t.sequence=b.sequence JOIN app.space_fixture_view_sessions v ON v.view_session_id=b.view_session_id JOIN app.space_upload_object_registry o ON o.object_id=b.object_id JOIN app.spaces s ON s.space_id=t.space_id JOIN app.account_cloud_connections c ON c.cloud_connection_id=o.cloud_connection_id AND c.storage_connection_id=o.storage_connection_id WHERE b.ticket_id=$1 AND t.ticket_id=$1 AND o.space_id=t.space_id AND t.operation_kind='read' AND NOT EXISTS(SELECT 1 FROM app.space_fixture_transfer_objects x JOIN app.space_fixture_transfer_runs r USING(transfer_id) WHERE x.source_object=o.object_id AND r.phase IN ('published','complete'))").bind(ticket.as_uuid()).fetch_optional(conn).await?.ok_or(INVALID)?;
    Ok(ReadScope {
        ticket,
        account_lock_epoch: r.try_get("account_lock_epoch")?,
        account_closure_generation: r.try_get("account_closure_generation")?,
        lifecycle_read_cut_generation: r.try_get("lifecycle_read_cut_generation")?,
        account: AccountId::from_uuid(r.try_get("account_id")?).ok_or(INVALID)?,
        device: DeviceId::from_uuid(r.try_get("device_id")?).ok_or(INVALID)?,
        owner: AccountId::from_uuid(r.try_get("owner_account_id")?).ok_or(INVALID)?,
        space: SpaceId::from_uuid(r.try_get("space_id")?).ok_or(INVALID)?,
        view: r.try_get("view_session_id")?,
        session: r.try_get("auth_session_id")?,
        object: r.try_get("object_id")?,
        connection: r.try_get("cloud_connection_id")?,
        connection_owner: AccountId::from_uuid(r.try_get("connection_owner")?).ok_or(INVALID)?,
        key_version: r.try_get("key_version")?,
        start: u(r.try_get("start")?)?,
        len: u(r.try_get("len")?)?,
        deadline: r.try_get("deadline")?,
    })
}
async fn lock_scope(conn: &mut PgConnection, ticket: TicketId) -> Result<ReadScope, StoreError> {
    let pre = scope(conn, ticket).await?;
    lock_registry_pair(conn, pre.owner, pre.account).await?;
    // Serialize both account heads in the same order as 0061/0067 before
    // the cloud/Space/session/ticket rows, including terminal cleanup.
    for query in [
        "SELECT account_id FROM app.account_locks WHERE account_id IN($1,$2) ORDER BY account_id FOR SHARE",
        "SELECT account_id FROM app.account_closures WHERE account_id IN($1,$2) ORDER BY account_id FOR SHARE",
    ] {
        let rows: Vec<Uuid> = sqlx::query_scalar(query)
            .bind(pre.account.as_uuid())
            .bind(pre.owner.as_uuid())
            .fetch_all(&mut *conn)
            .await?;
        if rows.len() != if pre.account == pre.owner { 1 } else { 2 } {
            return Err(INVALID);
        }
    }
    let cloud:Option<Uuid>=sqlx::query_scalar("SELECT owner_account_id FROM app.account_cloud_connections WHERE cloud_connection_id=$1 FOR SHARE").bind(pre.connection).fetch_optional(&mut *conn).await?;
    if cloud != Some(pre.connection_owner.as_uuid()) {
        return Err(INVALID);
    }
    let row = lock_space(conn, pre.space).await?;
    if row.owner != pre.owner {
        return Err(INVALID);
    }
    let s = scope(conn, ticket).await?;
    if s.owner != pre.owner
        || s.account != pre.account
        || s.device != pre.device
        || s.space != pre.space
        || s.object != pre.object
        || s.view != pre.view
        || s.session != pre.session
        || s.connection != pre.connection
        || s.connection_owner != s.owner
        || s.account_lock_epoch != pre.account_lock_epoch
        || s.account_closure_generation != pre.account_closure_generation
        || s.lifecycle_read_cut_generation != pre.lifecycle_read_cut_generation
    {
        return Err(INVALID);
    }
    Ok(s)
}
async fn fresh_authority(
    conn: &mut PgConnection,
    s: &ReadScope,
    now: UnixSeconds,
) -> Result<(), StoreError> {
    // Member departure never auto-denies an old signed read: exact
    // revocation charges live in the domain ledger. Immediate cuts and
    // auth session/version are checked afresh before EVERY chunk/egress.
    if now.get() >= s.deadline {
        return Err(INVALID);
    }
    crate::space_fixture_security::require_no_security_fence(conn, s.space).await?;
    // The issuance view pins both account epochs, including the owner.
    // A fresh canonical pair snapshot also denies either pending cut.
    let owner_current: bool =
        sqlx::query_scalar("SELECT app.space_fixture_view_account_current($1)")
            .bind(s.view)
            .fetch_one(&mut *conn)
            .await?;
    if !owner_current {
        return Err(INVALID);
    }

    let current: bool =
        sqlx::query_scalar("SELECT app.space_fixture_read_account_current($1,$2,$3)")
            .bind(s.account.as_uuid())
            .bind(s.account_lock_epoch)
            .bind(s.account_closure_generation)
            .fetch_one(&mut *conn)
            .await?;
    if !current {
        return Err(INVALID);
    }
    crate::space_fixture_read_revocation_debt::require_no_read_revocation_debt(conn, s.ticket)
        .await?;
    let lifecycle_cut: i64 =
        sqlx::query_scalar("SELECT app.space_fixture_lifecycle_read_cut_generation($1,$2)")
            .bind(s.space.as_uuid())
            .bind(s.account.as_uuid())
            .fetch_one(&mut *conn)
            .await?;
    if lifecycle_cut != s.lifecycle_read_cut_generation {
        return Err(INVALID);
    }
    // Existing signed reads have their own bounded revocation window.
    // A new-lease owner-only effective mode is not that authority; only
    // the independent current expiry applies here.
    let supported:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM app.space_configurations WHERE space_id=$1 AND access_mode IN ('free','time_limited'))").bind(s.space.as_uuid()).fetch_one(&mut *conn).await?;
    if !supported {
        return Err(INVALID);
    }
    let expiry = crate::space_fixture_lifecycle::fixture_expiry_deadline(conn, s.space).await?;
    if expiry.is_some_and(|(d, _)| now >= d) {
        return Err(INVALID);
    }
    let item_current:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM app.space_fixture_read_bindings b JOIN app.space_upload_object_registry o USING(object_id) JOIN app.space_item_uploads u USING(upload_id) JOIN app.space_item_deletions i ON i.space_id=u.space_id AND i.item_id=u.item_id WHERE b.object_id=$1 AND b.ticket_id=$2 AND i.state='present' AND i.generation=b.item_generation AND b.recovery_generation=(SELECT COALESCE(max(e.resulting_generation),0) FROM app.space_operation_ledger_entries e WHERE e.space_id=i.space_id AND e.family='lifecycle' AND e.kind='recover' AND e.outcome='applied'))").bind(s.object).bind(s.ticket.as_uuid()).fetch_one(&mut *conn).await?;
    if !item_current {
        return Err(INVALID);
    }
    let key = active_key(conn, now).await?;
    if key != s.key_version {
        return Err(INVALID);
    }
    let session:Option<Uuid>=sqlx::query_scalar("SELECT session_id FROM app.account_auth_sessions WHERE account_id=$1 AND session_id=$2 FOR UPDATE").bind(s.account.as_uuid()).bind(s.session).fetch_optional(&mut *conn).await?;
    if session != Some(s.session) {
        return Err(INVALID);
    }
    let ok:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM app.space_lifecycles l JOIN app.account_cloud_connections c ON c.cloud_connection_id=$2 JOIN app.space_upload_object_registry o ON o.object_id=$3 WHERE l.space_id=$1 AND app.space_fixture_read_source_current(l.space_id,o.object_id) AND NOT l.security_lock AND NOT l.cloud_quota_policy_lock AND NOT l.expired_awaiting_extension AND l.over_limit_since IS NULL AND c.state_kind='connected' AND o.state='committed' AND o.space_id=l.space_id) AND EXISTS(SELECT 1 FROM app.account_auth_sessions a JOIN app.account_auth_session_device_bindings b USING(account_id,session_id) JOIN app.account_devices d ON d.account_id=a.account_id AND d.device_id=b.device_id JOIN app.account_locks l ON l.account_id=a.account_id JOIN app.account_closures c ON c.account_id=a.account_id JOIN app.account_email_changes e ON e.account_id=a.account_id WHERE a.account_id=$4 AND a.session_id=$5 AND b.device_id=$6 AND d.status='active' AND a.revoked_at IS NULL AND a.issued_at<=to_timestamp($7) AND a.expires_at>to_timestamp($7) AND l.state_kind='unlocked' AND c.state_kind='active' AND e.state_kind='idle' AND e.current_identity_id=a.email_identity_id)")
        .bind(s.space.as_uuid()).bind(s.connection).bind(s.object).bind(s.account.as_uuid()).bind(s.session).bind(s.device.as_uuid()).bind(now.get()).fetch_one(conn).await?;
    if !ok {
        return Err(INVALID);
    }
    Ok(())
}
impl PgStore {
    /// Real domain read issuance and actual signed ledger; provider and
    /// object identifiers are derived from committed registry.
    /// # Errors
    /// No current lease, unsupported authority/fence/range/limits or DB refusal.
    #[allow(clippy::too_many_arguments)] // Typed fixture actor, lease, object and exact range.
    pub async fn issue_fake_read_ticket(
        &self,
        actor: FixtureVerifiedDevice,
        space: SpaceId,
        lease_id: LeaseId,
        object: Uuid,
        start: u64,
        len: u64,
        prefetch: bool,
    ) -> Result<FixtureReadTicket, StoreError> {
        let range = ByteRange::new(start, len).ok_or(INVALID)?;
        let mut tx = self.begin().await?;
        let result=tx.run(async|conn|{
            let ctx=actor_view(conn,actor,space).await?;
            let lease=require_view_lease(conn,actor,&ctx,lease_id).await?;
            // 0018 fixed 90s ticket TTL; don't mint a ticket outliving the
            // active lease. Clients refresh before their 150s window.
            if ctx.now.get().checked_add(90).ok_or(INVALID)?>lease.expires_at().get(){return Err(INVALID)}
            let r=sqlx::query("SELECT o.*,u.item_id,u.actor_account_id,d.generation AS item_generation,(SELECT COALESCE(max(e.resulting_generation),0) FROM app.space_operation_ledger_entries e WHERE e.space_id=u.space_id AND e.family='lifecycle' AND e.kind='recover' AND e.outcome='applied') AS recovery_generation FROM app.space_upload_object_registry o JOIN app.space_item_uploads u USING(upload_id) JOIN app.space_item_deletions d ON d.space_id=u.space_id AND d.item_id=u.item_id WHERE o.object_id=$1 AND o.space_id=$2 AND o.state='committed' AND u.state='committed' AND d.state='present' AND app.space_fixture_read_source_current(u.space_id,o.object_id) AND NOT EXISTS(SELECT 1 FROM app.space_fixture_transfer_objects x JOIN app.space_fixture_transfer_runs tr USING(transfer_id) WHERE x.source_object=o.object_id AND tr.phase IN ('published','complete')) FOR SHARE OF o,u,d").bind(object).bind(space.as_uuid()).fetch_optional(&mut *conn).await?.ok_or(INVALID)?;
            // New tickets only for objects under the current epoch (old
            // ciphertext is not silently promoted). Manifest/state changed
            // after object commit is allowed; its immutable object version
            // remains 1 in this fixture.
            let fence=live_fence(conn,space).await?;
            if r.try_get::<i64,_>("epoch")?!=i64::from(fence.epoch.get()){return Err(INVALID)}
            let digest:Vec<u8>=r.try_get("ciphertext_digest")?;
            let b=TicketBinding{ticket_id:TicketId::new(),account_id:actor.expected.account_id,device_id:actor.device_id,lease_id,space_id:space,item_id:ItemId::from_uuid(r.try_get("item_id")?).ok_or(INVALID)?,object_kind:match r.try_get::<String,_>("kind")?.as_str(){"original"=>TicketObjectKind::Original,"optimized"=>TicketObjectKind::Optimized,"preview"=>TicketObjectKind::Preview,_=>return Err(INVALID)},object_version:ObjectVersion::INITIAL,ciphertext_digest:CiphertextDigest::from_parts(1,digest.try_into().map_err(|_|INVALID)?).ok_or(INVALID)?,object_ciphertext_size:ByteCount::new(u(r.try_get::<i64,_>("ciphertext_size")?)?),operation:TicketOperation::Read,purpose:if prefetch{TicketPurpose::Prefetch}else{TicketPurpose::Interactive},method:TicketMethod::Get,range:Some(range),audience_digest:audience(),fence};
            let key=active_key(conn,ctx.now).await?;
            let mut ledger=load_ledger(conn,b.account_id,ctx.now,true).await?.ok_or(INVALID)?;
            crate::space_fixture_read_purge::observe_and_purge_fixture_read_tickets(conn,&mut ledger,ctx.now).await?;
            let before=ledger.generation();let op=TicketOperationId::new();
            let issue=TicketIssueSnapshot{lifecycle:ctx.snapshot,added_by_actor:r.try_get::<Uuid,_>("actor_account_id")?==actor.expected.account_id.as_uuid()};
            let session=TicketSessionSnapshot{lease_id,account_id:b.account_id,device_id:b.device_id,space_id:space,state:TicketSessionState::Active};
            let out=ledger.issue(&ctx.lifecycle,&issue,&session,op,b,ctx.now).map_err(|_|INVALID)?;
            if !matches!(out,AccessTicketOutcome::Applied{..}){return Err(INVALID)}
            let rec=ledger.to_record();let e=rec.entries.last().ok_or(INVALID)?;
            head(conn,&ledger,Mutation{kind:"issue",op:Some(op),ticket:Some(b.ticket_id),sequence:Some(e.sequence)},before).await?;
            issue_row(conn,e).await?;
            let inserted=sqlx::query("INSERT INTO app.space_fixture_read_bindings(ticket_id,account_id,sequence,view_session_id,object_id,key_version,created_at,account_lock_epoch,account_closure_generation,item_generation,recovery_generation,lifecycle_read_cut_generation) SELECT $1,$2,$3,$4,$5,$6,to_timestamp($7),l.lock_epoch,c.generation,$8,$9,app.space_fixture_lifecycle_read_cut_generation($10,$2) FROM app.account_locks l JOIN app.account_closures c USING(account_id) WHERE l.account_id=$2 AND l.state_kind='unlocked' AND c.state_kind='active'")
                .bind(b.ticket_id.as_uuid()).bind(b.account_id.as_uuid()).bind(i(e.sequence)?).bind(lease.session_id().as_uuid()).bind(object).bind(key).bind(e.issued_at.get()).bind(r.try_get::<i64,_>("item_generation")?).bind(r.try_get::<i64,_>("recovery_generation")?).bind(space.as_uuid()).execute(conn).await?.rows_affected();
            if inserted!=1{return Err(INVALID)}
            Ok(FixtureReadTicket{ticket_id:b.ticket_id,expires_at:e.expires_at.get(),start,len})
        }).await?;
        tx.commit().await?;
        Ok(result)
    }

    /// Issue fresh fake challenge for the exact existing read ticket and its
    /// original verified view/auth session; a former member may still
    /// present a previously issued read within the ledger's grace bound.
    /// # Errors
    /// Wrong device/session, missing/terminal/expired ticket or DB refusal.
    pub async fn issue_fake_read_challenge(
        &self,
        actor: FixtureVerifiedDevice,
        ticket: TicketId,
    ) -> Result<FixtureReadChallenge, StoreError> {
        let mut tx = self.begin().await?;
        let result=tx.run(async|conn|{
            let s=lock_scope(conn,ticket).await?;
            if s.account!=actor.expected.account_id||s.device!=actor.device_id||s.session!=actor.session_id{return Err(INVALID)}
            let at=db_now(conn).await?;let registry=crate::device_registry_read::load_locked(conn,&actor.expected,at).await?;
            let (_,identity)=account_snapshot(conn,&actor.expected).await?;
            let (_,now)=current_bound_session(conn,&registry,actor,identity).await?;
            fresh_authority(conn,&s,now).await?;
            let ledger=load_ledger(conn,s.account,now,false).await?.ok_or(INVALID)?;
            let summary=ledger.ticket_summary(ticket).ok_or(INVALID)?;
            if summary.state()!=TicketState::Issued||now>=summary.expires_at(){return Err(INVALID)}
            let id=Uuid::new_v4();let mut proof=[0;32];proof[..16].copy_from_slice(Uuid::new_v4().as_bytes());proof[16..].copy_from_slice(Uuid::new_v4().as_bytes());
            let expected=proof_digest(ticket,id,s.start,s.len,proof);
            let expires=now.get().checked_add(30).ok_or(INVALID)?.min(s.deadline);
            sqlx::query("INSERT INTO app.space_fixture_read_challenges(challenge_id,ticket_id,expected_digest,issued_at,expires_at) VALUES($1,$2,$3,to_timestamp($4),to_timestamp($5))").bind(id).bind(ticket.as_uuid()).bind(expected.as_slice()).bind(now.get()).bind(expires).execute(conn).await?;
            Ok(FixtureReadChallenge{challenge_id:id,proof,expires_at:expires})
        }).await?;
        tx.commit().await?;
        Ok(result)
    }

    /// Burn challenge even for wrong/expired synthetic proof. This commits
    /// independently before the signed ticket consume CAS; no wrong proof
    /// can spend the ticket or authorize bytes.
    async fn burn_fake_read_challenge(
        &self,
        p: FixtureReadPresentation,
    ) -> Result<bool, StoreError> {
        let mut tx = self.begin().await?;
        let valid=tx.run(async|conn|{
            let account:Option<Uuid>=sqlx::query_scalar("SELECT b.account_id FROM app.space_fixture_read_challenges c JOIN app.space_fixture_read_bindings b USING(ticket_id) WHERE c.challenge_id=$1").bind(p.challenge).fetch_optional(&mut *conn).await?;
            let Some(account)=account else{return Ok(false)};
            let account=AccountId::from_uuid(account).ok_or(INVALID)?;
            lock_registry_pair(conn,account,account).await?;
            let r=sqlx::query("SELECT ticket_id,expected_digest,burned_at IS NOT NULL AS burned,extract(epoch FROM expires_at)::bigint AS expires FROM app.space_fixture_read_challenges WHERE challenge_id=$1 FOR UPDATE").bind(p.challenge).fetch_one(&mut *conn).await?;
            if r.try_get::<bool,_>("burned")?{return Ok(false)}
            let now=db_now(conn).await?;
            let res=sqlx::query("UPDATE app.space_fixture_read_challenges SET burned_at=to_timestamp($2) WHERE challenge_id=$1 AND burned_at IS NULL").bind(p.challenge).bind(now.get()).execute(&mut *conn).await?.rows_affected();
            if res!=1{return Ok(false)}
            let expected:Vec<u8>=r.try_get("expected_digest")?;
            Ok(r.try_get::<Uuid,_>("ticket_id")?==p.ticket.as_uuid()&&now.get()<r.try_get::<i64,_>("expires")?&&bool::from(expected.as_slice().ct_eq(&proof_digest(p.ticket,p.challenge,p.start,p.len,p.proof))))
        }).await?;
        tx.commit().await?;
        Ok(valid)
    }

    /// One actual signed ticket consume commit. Challenge burn is independent
    /// and never a substitute for current session/key/Locked authority.
    /// # Errors
    /// Wrong/expired/replayed proof, revoked authority or DB refusal.
    pub async fn consume_fake_read_ticket(
        &self,
        p: FixtureReadPresentation,
    ) -> Result<FixtureReadConsume, StoreError> {
        if !self.burn_fake_read_challenge(p).await? {
            return Err(INVALID);
        }
        let mut tx = self.begin().await?;
        let result=tx.run(async|conn|{
            let s=lock_scope(conn,p.ticket).await?;
            let now=db_now(conn).await?;
            fresh_authority(conn,&s,now).await?;
            if s.start!=p.start||s.len!=p.len{return Err(INVALID)}
            let mut ledger=load_ledger(conn,s.account,now,false).await?.ok_or(INVALID)?;
            let rec=ledger.to_record();let b=rec.entries.iter().find(|e|e.binding.ticket_id==p.ticket).ok_or(INVALID)?.binding;
            let before=ledger.generation();let op=TicketOperationId::new();
            let presentation=TicketPresentation{ticket_id:p.ticket,method:TicketMethod::Get,range:b.range,body_digest:no_body(),audience_digest:audience()};
            let proof=VerifiedProofOfPossessionAssertion::from_server_verification(b.ticket_id,b.account_id,b.device_id,b.space_id,b.item_id,b.operation,b.method,b.range,no_body(),audience(),b.fence.membership_version,b.fence.epoch,b.fence.policy_version,b.object_version,b.ciphertext_digest,challenge_digest(p.challenge),now,UnixSeconds::new(now.get().checked_add(1).ok_or(INVALID)?));
            let out=ledger.consume(op,presentation,proof,None,now).map_err(|_|INVALID)?;
            if !matches!(out,AccessTicketOutcome::Applied{..}){return Err(INVALID)}
            let rec=ledger.to_record();let e=rec.entries.iter().find(|e|e.binding.ticket_id==p.ticket).ok_or(INVALID)?;
            let c=e.consume.as_ref().ok_or(INVALID)?;
            head(conn,&ledger,Mutation{kind:"consume",op:Some(op),ticket:Some(p.ticket),sequence:Some(c.sequence)},before).await?;
            consume_row(conn,e,&ledger).await?;
            sqlx::query("INSERT INTO app.space_fixture_read_progress(ticket_id,generation,granted_bytes,egress_bytes,updated_at) VALUES($1,1,0,0,to_timestamp($2))").bind(p.ticket.as_uuid()).bind(now.get()).execute(conn).await?;
            Ok(FixtureReadConsume{ticket:p.ticket,deadline:s.deadline,total:s.len})
        }).await?;
        tx.commit().await?;
        Ok(result)
    }

    /// No byte before consume commit. Mint at most one 1MiB outstanding
    /// permit; a proxy crash never refunds its offset or the ticket slot.
    /// # Errors
    /// Invalid/deadline/Locked/session/key or exhausted range/DB refusal.
    pub async fn permit_fake_read_chunk(
        &self,
        ticket: TicketId,
        max_bytes: u64,
    ) -> Result<FixtureReadPermit, StoreError> {
        if max_bytes == 0 || max_bytes > MAX_CHUNK {
            return Err(INVALID);
        }
        let mut tx = self.begin().await?;
        let result=tx.run(async|conn|{
            let s=lock_scope(conn,ticket).await?;
            let now=db_now(conn).await?;fresh_authority(conn,&s,now).await?;
            let p=sqlx::query("SELECT p.granted_bytes,p.egress_bytes FROM app.space_fixture_read_progress p JOIN app.space_fixture_read_bindings b USING(ticket_id) JOIN app.account_access_ticket_entries t ON t.account_id=b.account_id AND t.sequence=b.sequence WHERE p.ticket_id=$1 AND t.state_kind='in_flight' FOR UPDATE OF p,t").bind(ticket.as_uuid()).fetch_optional(&mut *conn).await?.ok_or(INVALID)?;
            let granted=u(p.try_get("granted_bytes")?)?;let egress=u(p.try_get("egress_bytes")?)?;
            if granted!=egress||granted>=s.len{return Err(INVALID)}
            let len=max_bytes.min(s.len-granted);let id=Uuid::new_v4();
            sqlx::query("UPDATE app.space_fixture_read_progress SET generation=generation+1,granted_bytes=granted_bytes+$2,updated_at=to_timestamp($3) WHERE ticket_id=$1").bind(ticket.as_uuid()).bind(i(len)?).bind(now.get()).execute(&mut *conn).await?;
            sqlx::query("INSERT INTO app.space_fixture_read_permits(permit_id,ticket_id,start_byte,byte_count,generation,issued_at,deadline_at,state) VALUES($1,$2,$3,$4,1,to_timestamp($5),to_timestamp($6),'issued')").bind(id).bind(ticket.as_uuid()).bind(i(s.start.checked_add(granted).ok_or(INVALID)?)?).bind(i(len)?).bind(now.get()).bind(s.deadline).execute(conn).await?;
            Ok(FixtureReadPermit{permit:id,len,deadline:s.deadline})
        }).await?;
        tx.commit().await?;
        Ok(result)
    }

    /// Broker app-internal verifier consumes an opaque chunk permit before
    /// any provider range read. Target always from durable registry.
    /// # Errors
    /// Wrong/replayed permit or fresh authority/DB refusal.
    pub async fn serve_fake_read_permit(
        &self,
        permit: Uuid,
    ) -> Result<FixtureReadServe, StoreError> {
        let mut tx = self.begin().await?;
        let result=tx.run(async|conn|{
            let raw:Uuid=sqlx::query_scalar("SELECT ticket_id FROM app.space_fixture_read_permits WHERE permit_id=$1").bind(permit).fetch_optional(&mut *conn).await?.ok_or(INVALID)?;
            let ticket=TicketId::from_uuid(raw).ok_or(INVALID)?;
            let s=lock_scope(conn,ticket).await?;
            let now=db_now(conn).await?;fresh_authority(conn,&s,now).await?;
            let p=sqlx::query("SELECT start_byte,byte_count FROM app.space_fixture_read_permits WHERE permit_id=$1 AND state='issued' FOR UPDATE").bind(permit).fetch_optional(&mut *conn).await?.ok_or(INVALID)?;
            let start=u(p.try_get("start_byte")?)?;let len=u(p.try_get("byte_count")?)?;
            let n=sqlx::query("UPDATE app.space_fixture_read_permits SET state='served',generation=generation+1,served_at=to_timestamp($2) WHERE permit_id=$1 AND state='issued'").bind(permit).bind(now.get()).execute(conn).await?.rows_affected();
            if n!=1{return Err(INVALID)}
            Ok(FixtureReadServe{permit,object:s.object,space:s.space,owner:s.owner,connection:s.connection,connection_owner:s.connection_owner,start,len,deadline:s.deadline})
        }).await?;
        tx.commit().await?;
        Ok(result)
    }

    /// Fresh app check immediately before proxy yields exact provider bytes.
    /// Counts authorized egress (actual client delivery measured separately).
    /// # Errors
    /// Wrong length/replay, Locked/account/session/key/deadline or DB refusal.
    pub async fn egress_fake_read_permit(&self, permit: Uuid, len: u64) -> Result<(), StoreError> {
        let mut tx = self.begin().await?;
        tx.run(async|conn|{
            let raw:Uuid=sqlx::query_scalar("SELECT ticket_id FROM app.space_fixture_read_permits WHERE permit_id=$1").bind(permit).fetch_optional(&mut *conn).await?.ok_or(INVALID)?;
            let ticket=TicketId::from_uuid(raw).ok_or(INVALID)?;
            let s=lock_scope(conn,ticket).await?;
            let now=db_now(conn).await?;fresh_authority(conn,&s,now).await?;
            let p=sqlx::query("SELECT start_byte,byte_count FROM app.space_fixture_read_permits WHERE permit_id=$1 AND state='served' FOR UPDATE").bind(permit).fetch_optional(&mut *conn).await?.ok_or(INVALID)?;
            if u(p.try_get("byte_count")?)?!=len{return Err(INVALID)}
            let start=u(p.try_get("start_byte")?)?;
            let n=sqlx::query("UPDATE app.space_fixture_read_progress SET generation=generation+1,egress_bytes=egress_bytes+$2,updated_at=to_timestamp($3) WHERE ticket_id=$1 AND egress_bytes=$4").bind(ticket.as_uuid()).bind(i(len)?).bind(now.get()).bind(i(start.checked_sub(s.start).ok_or(INVALID)?)?).execute(&mut *conn).await?.rows_affected();
            if n!=1{return Err(INVALID)}
            let n=sqlx::query("UPDATE app.space_fixture_read_permits SET state='egressed',generation=generation+1,egress_at=to_timestamp($2) WHERE permit_id=$1 AND state='served'").bind(permit).bind(now.get()).execute(conn).await?.rows_affected();
            if n!=1{return Err(INVALID)}Ok(())
        }).await?;
        tx.commit().await
    }

    /// Complete/abort signed ticket using real domain finish. Terminal replay
    /// cannot revive or release twice. Finishing after deadline is aborted.
    /// # Errors
    /// Missing/mismatched ledger, false complete or DB refusal.
    pub async fn finish_fake_read_ticket(
        &self,
        ticket: TicketId,
        completed: bool,
    ) -> Result<(), StoreError> {
        let mut tx = self.begin().await?;
        tx.run(async|conn|{
            let s=lock_scope(conn,ticket).await?;
            let now=db_now(conn).await?;
            let mut ledger=load_ledger(conn,s.account,now,false).await?.ok_or(INVALID)?;
            let state=ledger.ticket_summary(ticket).ok_or(INVALID)?.state();
            if matches!(state,TicketState::Completed{..}|TicketState::Aborted{..}|TicketState::Expired{..}|TicketState::Revoked{..}){return Ok(())}
            if completed{
                let delivered:i64=sqlx::query_scalar("SELECT egress_bytes FROM app.space_fixture_read_progress WHERE ticket_id=$1 FOR UPDATE").bind(ticket.as_uuid()).fetch_one(&mut *conn).await?;
                if u(delivered)?!=s.len{return Err(INVALID)}
            }
            let before=ledger.generation();let op=TicketOperationId::new();
            let out=ledger.finish(op,ticket,if completed{TicketFinishEnd::Completed}else{TicketFinishEnd::AbortedProxy},now).map_err(|_|INVALID)?;
            if !matches!(out,AccessTicketOutcome::Applied{..}){return Err(INVALID)}
            let rec=ledger.to_record();let e=rec.entries.iter().find(|e|e.binding.ticket_id==ticket).ok_or(INVALID)?;
            let f=e.finish.ok_or(INVALID)?;
            head(conn,&ledger,Mutation{kind:"finish",op:Some(op),ticket:Some(ticket),sequence:Some(f.sequence)},before).await?;
            finish_row(conn,e).await
        }).await?;
        tx.commit().await
    }
    /// Fixture system cutover, no production key material or algorithm.
    /// # Errors
    /// Invalid stored epoch or DB refusal.
    pub async fn rotate_fake_read_key_epoch(&self) -> Result<i64, StoreError> {
        let mut tx = self.begin().await?;
        let result=tx.run(async|conn|{
            let now=db_now(conn).await?;
            sqlx::query("INSERT INTO app.space_fixture_read_key_epoch(singleton,active_version,updated_at) VALUES(true,1,to_timestamp($1)) ON CONFLICT(singleton) DO NOTHING").bind(now.get()).execute(&mut *conn).await?;
            let version:i64=sqlx::query_scalar("SELECT active_version FROM app.space_fixture_read_key_epoch WHERE singleton FOR UPDATE").fetch_one(&mut *conn).await?;
            let n:i64=sqlx::query_scalar("UPDATE app.space_fixture_read_key_epoch SET active_version=active_version+1,updated_at=to_timestamp($1) WHERE singleton AND active_version=$2 RETURNING active_version").bind(now.get()).bind(version).fetch_one(conn).await?;
            Ok(n)
        }).await?;
        tx.commit().await?;
        Ok(result)
    }
}

impl PgStore {
    /// Bounded fixture account time observation of existing signed tickets.
    /// Slots already stop counting at their deadline even if a killed proxy
    /// leaves an in-flight row. This terminalizes afterward without refunds.
    /// # Errors
    /// Invalid durable ledger or DB refusal.
    pub async fn observe_fake_read_ticket_time(
        &self,
        account: AccountId,
    ) -> Result<(), StoreError> {
        let mut tx = self.begin().await?;
        tx.run(async|conn|{
            lock_registry_pair(conn,account,account).await?;
            let now=db_now(conn).await?;
            let Some(mut ledger)=load_ledger(conn,account,now,false).await? else{return Ok(())};
            let before=ledger.generation();
            let out=ledger.observe_time(now).map_err(|_|INVALID)?;
            if matches!(out,AccessTicketOutcome::NoChange){return Ok(())}
            if !matches!(out,AccessTicketOutcome::Applied{..}){return Err(INVALID)}
            head(conn,&ledger,Mutation{kind:"observe_time",op:None,ticket:None,sequence:None},before).await?;
            for e in ledger.to_record().entries{
                let next=match e.state{
                    TicketState::Expired{observed_at} if observed_at==now=>Some(("expired",None,"issued")),
                    TicketState::Aborted{cause:duovault_domain::access_ticket::TicketAbortCause::Deadline,finished_at} if finished_at==now&&e.finish.is_none()=>Some(("aborted",Some("deadline"),"in_flight")),
                    _=>None,
                };
                if let Some((state,cause,old))=next{
                    sqlx::query("UPDATE app.account_access_ticket_entries SET state_kind=$3,abort_cause=$4,state_at=to_timestamp($5) WHERE account_id=$1 AND ticket_id=$2 AND state_kind=$6").bind(account.as_uuid()).bind(e.binding.ticket_id.as_uuid()).bind(state).bind(cause).bind(now.get()).bind(old).execute(&mut *conn).await?;
                }
            }
            Ok(())
        }).await?;
        tx.commit().await
    }
}
