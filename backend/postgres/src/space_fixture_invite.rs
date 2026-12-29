//! Real PG17 invite/slot transitions; fixture-only verifier and opaque tags.
use crate::{
    PgStore, StoreError,
    device_registry_fixture::{
        FixtureVerifiedDevice, account_snapshot, current_bound_session, db_now,
    },
};
use duovault_domain::{
    cto_policy::FREE_JOINED_SPACES,
    ids::{AccountId, InviteId, JoinAttemptId, SpaceId},
    invite::{
        CancelOutcome, ConsumeOutcome, InviteDeadlineMode, InviteState, JoinEligibility,
        JoinOutcome, JoinOutcomeRecorder, SpaceInviteSlot, SpaceJoinContext, UnixSeconds,
    },
    lease::AccountState,
    pg17_space_fixture::{FixtureInviteRow, rehydrate_invite_slot},
    sensitive_action::AccountRestriction,
    status::{LockReason, SpaceStatus},
};
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, Row};
use uuid::Uuid;
const INVALID: StoreError = StoreError::InvalidStoredState;
fn id<T>(v: Uuid, ctor: impl FnOnce(Uuid) -> Option<T>) -> Result<T, StoreError> {
    ctor(v).ok_or(INVALID)
}
fn tag(label: &[u8], value: Uuid) -> [u8; 32] {
    let mut d = Sha256::new();
    d.update(b"dev-space-invite-fixture-v1\0");
    d.update(label);
    d.update(value.as_bytes());
    d.finalize().into()
}
#[derive(Clone, Copy)]
pub struct FixtureInviteIssue {
    pub space: SpaceId,
    pub invite: InviteId,
    pub expected_generation: i64,
    pub digest: [u8; 32],
}
/// Independently verified fixture proof, including the exact invitation and
/// stable attempt. The app does not expose a real code resolver yet.
#[derive(Clone, Copy)]
pub struct FixtureInviteProof {
    pub space: SpaceId,
    pub owner: AccountId,
    pub invite: InviteId,
    pub attempt: JoinAttemptId,
    pub digest: [u8; 32],
    pub ip_tag: [u8; 32],
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FixtureIssuedInvite {
    pub invite_id: InviteId,
    pub expires_at: UnixSeconds,
    pub generation: i64,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FixtureInviteOutcome {
    Pending,
    Retry(JoinOutcome),
    JoinLimitReached,
    Cancelled,
    Rejected,
    Withdrawn,
    Expired,
}
#[derive(Clone, Copy)]
pub enum FixturePendingAction {
    OwnerReject,
    CandidateWithdraw,
    ObserveExpiry,
}

pub(crate) async fn lock_registry_pair(
    conn: &mut PgConnection,
    a: AccountId,
    b: AccountId,
) -> Result<(), StoreError> {
    let rows:Vec<Uuid>=sqlx::query_scalar("SELECT account_id FROM app.account_device_registries WHERE account_id IN ($1,$2) ORDER BY account_id FOR UPDATE").bind(a.as_uuid()).bind(b.as_uuid()).fetch_all(conn).await?;
    if rows.len() != if a == b { 1 } else { 2 } {
        return Err(INVALID);
    }
    Ok(())
}
pub(crate) async fn locked_actor(
    conn: &mut PgConnection,
    actor: FixtureVerifiedDevice,
    allow_defensive: bool,
) -> Result<UnixSeconds, StoreError> {
    let now = db_now(conn).await?;
    let registry = crate::device_registry_read::load_locked(conn, &actor.expected, now).await?;
    let (snapshot, identity) = account_snapshot(conn, &actor.expected).await?;
    if snapshot.account_state != AccountState::Active
        || (!allow_defensive && snapshot.restriction != AccountRestriction::None)
    {
        return Err(INVALID);
    }
    let (_, now) = current_bound_session(conn, &registry, actor, identity).await?;
    Ok(now)
}
async fn scope_check(pg: &PgStore, actor: FixtureVerifiedDevice) -> Result<(), StoreError> {
    let mut tx = pg.begin().await?;
    tx.run(async |conn| {
        locked_actor(conn, actor, false).await?;
        Ok(())
    })
    .await?;
    tx.commit().await?;
    Ok(())
}
pub(crate) struct SpaceRow {
    pub(crate) owner: AccountId,
    pub(crate) slot_generation: i64,
    pub(crate) active: Option<InviteId>,
    pub(crate) member: Option<AccountId>,
    pub(crate) invitable: bool,
    pub(crate) deadline: InviteDeadlineMode,
}
pub(crate) async fn lock_space(
    conn: &mut PgConnection,
    space: SpaceId,
) -> Result<SpaceRow, StoreError> {
    let s = space.as_uuid();
    let owner: Uuid =
        sqlx::query_scalar("SELECT owner_account_id FROM app.spaces WHERE space_id=$1 FOR UPDATE")
            .bind(s)
            .fetch_optional(&mut *conn)
            .await?
            .ok_or(INVALID)?;
    let owner = id(owner, AccountId::from_uuid)?;
    let row=sqlx::query("SELECT l.owner_account_id,l.member_account_id,l.phase_kind,l.security_lock,EXISTS(SELECT 1 FROM app.space_fixture_security_fences f WHERE f.space_id=l.space_id) AS fallback_locked,l.cloud_quota_policy_lock,l.over_limit_since IS NOT NULL AS over_limit,l.expired_awaiting_extension,c.expiry_duration_secs,c.expiry_start,extract(epoch FROM c.created_at)::bigint AS created,i.generation,i.current_invite_id,m.current_account_id,m.space_id FROM app.space_lifecycles l JOIN app.space_configurations c USING(space_id) JOIN app.space_invite_slots i USING(space_id) JOIN app.space_memberships m USING(space_id) WHERE l.space_id=$1 AND c.owner_account_id=$2 AND i.owner_account_id=$2 FOR UPDATE OF l,c,i,m").bind(s).bind(owner.as_uuid()).fetch_optional(&mut *conn).await?.ok_or(INVALID)?;
    let member: Option<Uuid> = row.try_get("current_account_id")?;
    if member != row.try_get::<Option<Uuid>, _>("member_account_id")?
        || owner.as_uuid() != row.try_get::<Uuid, _>("owner_account_id")?
    {
        return Err(INVALID);
    }
    let member = member.map(|u| id(u, AccountId::from_uuid)).transpose()?;
    let expiry=sqlx::query("SELECT known,extract(epoch FROM deadline)::bigint AS deadline,extension_operation_id FROM app.space_fixture_expiry_deadline($1)")
        .bind(s).fetch_optional(&mut *conn).await?.ok_or(INVALID)?;
    let expiry_known = expiry.try_get::<bool, _>("known")?;
    let effective = expiry
        .try_get::<Option<i64>, _>("deadline")?
        .map(UnixSeconds::new);
    let extension = expiry.try_get::<Option<Uuid>, _>("extension_operation_id")?;
    let invitable = expiry_known
        && member.is_none()
        && row.try_get::<String, _>("phase_kind")? == "open"
        && !row.try_get::<bool, _>("security_lock")?
        && !row.try_get::<bool, _>("fallback_locked")?
        && !row.try_get::<bool, _>("cloud_quota_policy_lock")?
        && !row.try_get::<bool, _>("over_limit")?
        && !row.try_get::<bool, _>("expired_awaiting_extension")?;
    let deadline = match (
        row.try_get::<Option<String>, _>("expiry_start")?,
        row.try_get::<Option<i64>, _>("expiry_duration_secs")?,
    ) {
        (None, None) => InviteDeadlineMode::FromJoin,
        (Some(start), Some(duration)) if start == "from_join" && duration > 0 => {
            // Before first join FromJoin deliberately has no absolute cap.
            // A verified extension is an absolute deadline, not a new
            // duration; unknown post-departure anchors deny new invites but
            // do not make defensive lifecycle lock acquisition fail.
            if expiry_known && extension.is_some() {
                InviteDeadlineMode::FromCreation {
                    space_deadline: effective.ok_or(INVALID)?,
                }
            } else {
                InviteDeadlineMode::FromJoin
            }
        }
        (Some(start), Some(duration)) if start == "from_creation" && duration > 0 => {
            InviteDeadlineMode::FromCreation {
                // In malformed/unsupported history keep invitable=false;
                // use the actual previous config cap only for defensive
                // cancellation paths that require a mode but grant no invite.
                space_deadline: if expiry_known {
                    effective.ok_or(INVALID)?
                } else {
                    UnixSeconds::new(
                        row.try_get::<i64, _>("created")?
                            .checked_add(duration)
                            .ok_or(INVALID)?,
                    )
                },
            }
        }
        _ => return Err(INVALID),
    };
    Ok(SpaceRow {
        owner,
        slot_generation: row.try_get("generation")?,
        active: row
            .try_get::<Option<Uuid>, _>("current_invite_id")?
            .map(|x| id(x, InviteId::from_uuid))
            .transpose()?,
        member,
        invitable,
        deadline,
    })
}
impl SpaceRow {
    fn context(&self) -> SpaceJoinContext {
        SpaceJoinContext {
            status: if self.invitable {
                SpaceStatus::DraftOrInvited
            } else if self.member.is_some() {
                SpaceStatus::Active
            } else {
                SpaceStatus::Locked(LockReason::SecurityEvent)
            },
            participant_count: if self.member.is_some() { 2 } else { 1 },
        }
    }
}
fn outcome(s: &str) -> Result<JoinOutcome, StoreError> {
    match s {
        "pending" => Ok(JoinOutcome::Pending),
        "accepted" => Ok(JoinOutcome::Accepted),
        "rejected" => Ok(JoinOutcome::Rejected),
        "verification_failed" => Ok(JoinOutcome::VerificationFailed),
        "withdrawn" => Ok(JoinOutcome::Withdrawn),
        "expired" => Ok(JoinOutcome::Expired),
        _ => Err(INVALID),
    }
}
pub(crate) struct LockedInvite {
    pub(crate) slot: SpaceInviteSlot,
    pub(crate) generation: i64,
    digest: Option<Vec<u8>>,
}
pub(crate) async fn load_invite(
    conn: &mut PgConnection,
    space: SpaceId,
    owner: AccountId,
    invite: Option<InviteId>,
) -> Result<LockedInvite, StoreError> {
    let Some(invite) = invite else {
        return Ok(LockedInvite {
            slot: rehydrate_invite_slot(space, owner, None).map_err(|_| INVALID)?,
            generation: 0,
            digest: None,
        });
    };
    let r=sqlx::query("SELECT generation,state,consumed_by_account_id,join_attempt_id,join_outcome,code_digest,extract(epoch FROM created_at)::bigint AS created,extract(epoch FROM expires_at)::bigint AS expires,extract(epoch FROM CASE WHEN consumed_at IS NOT NULL THEN consumed_at WHEN state='consumed' AND join_outcome='pending' THEN updated_at END)::bigint AS consumed FROM app.space_invites WHERE space_id=$1 AND owner_account_id=$2 AND invite_id=$3 FOR UPDATE").bind(space.as_uuid()).bind(owner.as_uuid()).bind(invite.as_uuid()).fetch_optional(conn).await?.ok_or(INVALID)?;
    let state = match r.try_get::<String, _>("state")?.as_str() {
        "active" => InviteState::Active,
        "cancelled" => InviteState::Cancelled,
        "superseded" => InviteState::Superseded,
        "expired" => InviteState::Expired,
        "consumed" => InviteState::Consumed {
            by: id(r.try_get("consumed_by_account_id")?, AccountId::from_uuid)?,
            attempt: id(r.try_get("join_attempt_id")?, JoinAttemptId::from_uuid)?,
            outcome: outcome(&r.try_get::<String, _>("join_outcome")?)?,
        },
        _ => return Err(INVALID),
    };
    let record = FixtureInviteRow {
        id: invite,
        space_id: space,
        owner_id: owner,
        created_at: UnixSeconds::new(r.try_get("created")?),
        expires_at: UnixSeconds::new(r.try_get("expires")?),
        state,
        consumed_at: r
            .try_get::<Option<i64>, _>("consumed")?
            .map(UnixSeconds::new),
    };
    Ok(LockedInvite {
        slot: rehydrate_invite_slot(space, owner, Some(record)).map_err(|_| INVALID)?,
        generation: r.try_get("generation")?,
        digest: r.try_get("code_digest")?,
    })
}
pub(crate) async fn pending(
    conn: &mut PgConnection,
    space: SpaceId,
) -> Result<Option<(InviteId, AccountId)>, StoreError> {
    let p:Option<(Uuid,Uuid)>=sqlx::query_as("SELECT invite_id,consumed_by_account_id FROM app.space_invites WHERE space_id=$1 AND state='consumed' AND join_outcome='pending'").bind(space.as_uuid()).fetch_optional(conn).await?;
    p.map(|(i, a)| Ok((id(i, InviteId::from_uuid)?, id(a, AccountId::from_uuid)?)))
        .transpose()
}
pub(crate) async fn update_slot(
    conn: &mut PgConnection,
    space: SpaceId,
    row: &SpaceRow,
    current: Option<InviteId>,
    now: UnixSeconds,
) -> Result<i64, StoreError> {
    let changed=sqlx::query("UPDATE app.space_invite_slots SET generation=generation+1,current_invite_id=$3,updated_at=to_timestamp($4) WHERE space_id=$1 AND generation=$2").bind(space.as_uuid()).bind(row.slot_generation).bind(current.map(|i|i.as_uuid())).bind(now.get()).execute(conn).await?.rows_affected();
    if changed != 1 {
        return Err(INVALID);
    }
    row.slot_generation.checked_add(1).ok_or(INVALID)
}
pub(crate) async fn terminal(
    conn: &mut PgConnection,
    invite: InviteId,
    generation: i64,
    reason: &'static str,
    now: UnixSeconds,
) -> Result<(), StoreError> {
    let n=sqlx::query("UPDATE app.space_invites SET generation=generation+1,join_outcome=$3,updated_at=to_timestamp($4) WHERE invite_id=$1 AND generation=$2 AND state='consumed' AND join_outcome='pending'").bind(invite.as_uuid()).bind(generation).bind(reason).bind(now.get()).execute(conn).await?.rows_affected();
    if n != 1 {
        return Err(INVALID);
    }
    Ok(())
}
pub(crate) async fn lock_quota(
    conn: &mut PgConnection,
    account: AccountId,
) -> Result<(), StoreError> {
    let phase: String = sqlx::query_scalar(
        "SELECT phase FROM app.account_quota_ledgers WHERE account_id=$1 FOR UPDATE",
    )
    .bind(account.as_uuid())
    .fetch_optional(conn)
    .await?
    .ok_or(INVALID)?;
    if phase != "open" {
        return Err(INVALID);
    }
    Ok(())
}
pub(crate) async fn owner_eligible(
    conn: &mut PgConnection,
    owner: AccountId,
) -> Result<(), StoreError> {
    let a = owner.as_uuid();
    for (q, want) in [
        (
            "SELECT state_kind FROM app.account_locks WHERE account_id=$1 FOR SHARE",
            "unlocked",
        ),
        (
            "SELECT state_kind FROM app.account_closures WHERE account_id=$1 FOR SHARE",
            "active",
        ),
        (
            "SELECT state_kind FROM app.account_email_changes WHERE account_id=$1 FOR SHARE",
            "idle",
        ),
    ] {
        let state: String = sqlx::query_scalar(q)
            .bind(a)
            .fetch_optional(&mut *conn)
            .await?
            .ok_or(INVALID)?;
        if state != want {
            return Err(INVALID);
        }
    }
    Ok(())
}
async fn quota_joined(
    conn: &mut PgConnection,
    account: AccountId,
    now: UnixSeconds,
) -> Result<JoinEligibility, StoreError> {
    let a = account.as_uuid();
    let count:i64=sqlx::query_scalar("SELECT count(*) FROM (SELECT m.space_id FROM app.space_memberships m LEFT JOIN app.space_lifecycles l USING(space_id) WHERE m.current_account_id=$1 AND l.phase_kind IS DISTINCT FROM 'deleted' UNION SELECT i.space_id FROM app.space_invites i LEFT JOIN app.space_lifecycles l USING(space_id) WHERE i.consumed_by_account_id=$1 AND i.state='consumed' AND i.join_outcome='pending' AND l.phase_kind IS DISTINCT FROM 'deleted' AND COALESCE(i.consumed_at,i.updated_at)+interval '259200 seconds'>to_timestamp($2)) slots").bind(a).bind(now.get()).fetch_one(conn).await?;
    Ok(if count >= i64::from(FREE_JOINED_SPACES) {
        JoinEligibility::JoinLimitReached
    } else {
        JoinEligibility::Eligible
    })
}
/// A scoped projection containing no secrets, former-member data or cloud references.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FixtureSpaceSummary {
    pub space: SpaceId,
    pub role: duovault_domain::space::Role,
    pub locked: bool,
}
impl PgStore {
    /// List only current owner/member relations. Pending invitations are not membership.
    /// # Errors
    /// Invalid or expired device/session authority, or database failure.
    pub async fn list_fake_spaces(
        &self,
        actor: FixtureVerifiedDevice,
    ) -> Result<Vec<FixtureSpaceSummary>, StoreError> {
        let mut tx = self.begin().await?;
        let rows = tx.run(async |conn| {
            locked_actor(conn, actor, false).await?;
            let account = actor.expected.account_id.as_uuid();
            let rows = sqlx::query("SELECT s.space_id,s.owner_account_id,(l.phase_kind NOT IN ('open','transfer_waiting') OR l.security_lock OR EXISTS(SELECT 1 FROM app.space_fixture_security_fences f WHERE f.space_id=l.space_id) OR l.cloud_quota_policy_lock OR l.over_limit_since IS NOT NULL OR l.expired_awaiting_extension) AS locked FROM app.spaces s JOIN app.space_lifecycles l USING(space_id) JOIN app.space_memberships m USING(space_id) WHERE l.phase_kind<>'deleted' AND (s.owner_account_id=$1 OR m.current_account_id=$1) AND l.owner_account_id=s.owner_account_id AND l.member_account_id IS NOT DISTINCT FROM m.current_account_id ORDER BY s.space_id").bind(account).fetch_all(&mut *conn).await?;
            // Session and account authority is revalidated after the query as well.
            locked_actor(conn, actor, false).await?;
            rows.into_iter().map(|r| Ok(FixtureSpaceSummary {
                space: id(r.try_get("space_id")?, SpaceId::from_uuid)?,
                role: if r.try_get::<Uuid,_>("owner_account_id")? == account { duovault_domain::space::Role::Owner } else { duovault_domain::space::Role::Member },
                locked: r.try_get("locked")?,
            })).collect::<Result<Vec<_>, StoreError>>()
        }).await?;
        tx.commit().await?;
        Ok(rows)
    }

    /// Real slot generation; separate fixture-only durable 60/h bucket.
    /// # Errors
    /// Invalid authority, rate limit or database error.
    pub async fn fake_invite_generation(
        &self,
        actor: FixtureVerifiedDevice,
        space: SpaceId,
    ) -> Result<i64, StoreError> {
        scope_check(self, actor).await?;
        if !self
            .admit_fixture_space_invite(
                tag(b"generation", actor.expected.account_id.as_uuid()),
                false,
            )
            .await?
        {
            return Err(INVALID);
        }
        let mut tx = self.begin().await?;
        let result = tx
            .run(async |conn| {
                locked_actor(conn, actor, false).await?;
                let row = lock_space(conn, space).await?;
                if row.owner != actor.expected.account_id {
                    return Err(INVALID);
                }
                Ok(row.slot_generation)
            })
            .await?;
        tx.commit().await?;
        Ok(result)
    }
    /// Issue or supersede an exact current invitation. Pending must first end;
    /// expiry is observed under both account locks if the cleaner has not run.
    /// # Errors
    /// Authority, stale fence, rate limit, live pending attempt or DB failure.
    pub async fn issue_fake_invite(
        &self,
        actor: FixtureVerifiedDevice,
        input: FixtureInviteIssue,
    ) -> Result<FixtureIssuedInvite, StoreError> {
        scope_check(self, actor).await?;
        if !self
            .admit_fixture_space_invite(tag(b"issue", actor.expected.account_id.as_uuid()), true)
            .await?
            || input.digest == [0; 32]
        {
            return Err(INVALID);
        }
        let owner = actor.expected.account_id;
        let mut tx = self.begin().await?;
        let result=tx.run(async|conn|{
            let before=pending(conn,input.space).await?;lock_registry_pair(conn,owner,before.map_or(owner,|(_,a)|a)).await?;locked_actor(conn,actor,false).await?;if let Some((_,candidate))=before{lock_quota(conn,candidate).await?;}let row=lock_space(conn,input.space).await?;if row.owner!=owner || row.slot_generation!=input.expected_generation || !row.invitable || pending(conn,input.space).await?!=before{return Err(INVALID)}
            if let Some((invite,_))=before {let mut old=load_invite(conn,input.space,owner,Some(invite)).await?;let now=locked_actor(conn,actor,false).await?;old.slot.expire_current_pending(now).map_err(|_|INVALID)?;terminal(conn,invite,old.generation,"expired",now).await?;}
            let mut active=load_invite(conn,input.space,owner,row.active).await?;let now=locked_actor(conn,actor,false).await?;let old_state=active.slot.current().map(|i|i.state_at(now));active.slot.issue_new(owner,input.invite,now,row.deadline,row.context(),now).map_err(|_|INVALID)?;
            if let Some(old)=row.active {let state=match old_state{Some(InviteState::Active)=>"superseded",Some(InviteState::Expired)=>"expired",_=>return Err(INVALID)};let n=sqlx::query("UPDATE app.space_invites SET generation=generation+1,state=$3,code_digest=NULL,updated_at=to_timestamp($4) WHERE invite_id=$1 AND generation=$2 AND state='active'").bind(old.as_uuid()).bind(active.generation).bind(state).bind(now.get()).execute(&mut *conn).await?.rows_affected();if n!=1{return Err(INVALID)}}
            let expiry=active.slot.current().ok_or(INVALID)?.expires_at();sqlx::query("INSERT INTO app.space_invites(invite_id,space_id,owner_account_id,generation,state,code_digest,created_at,expires_at,updated_at) VALUES($1,$2,$3,1,'active',$4,to_timestamp($5),to_timestamp($6),to_timestamp($5))").bind(input.invite.as_uuid()).bind(input.space.as_uuid()).bind(owner.as_uuid()).bind(input.digest.as_slice()).bind(now.get()).bind(expiry.get()).execute(&mut *conn).await?;
            let generation=update_slot(conn,input.space,&row,Some(input.invite),now).await?;Ok(FixtureIssuedInvite{invite_id:input.invite,expires_at:expiry,generation})
        }).await?;
        tx.commit().await?;
        Ok(result)
    }
    /// Candidate consumes after pre-lookup two-axis admission; reserved joined
    /// capacity does not grant membership. A fixture proof is not real crypto.
    /// # Errors
    /// Invalid authority/proof, stale fence or database failure.
    pub async fn consume_fake_invite(
        &self,
        actor: FixtureVerifiedDevice,
        proof: FixtureInviteProof,
    ) -> Result<FixtureInviteOutcome, StoreError> {
        scope_check(self, actor).await?;
        if !self
            .admit_fixture_space_invite_presentation(
                proof.ip_tag,
                tag(b"device", actor.device_id.as_uuid()),
            )
            .await?
        {
            return Err(INVALID);
        }
        let candidate = actor.expected.account_id;
        let mut tx = self.begin().await?;
        let result=tx.run(async|conn|{
            lock_registry_pair(conn,candidate,proof.owner).await?;locked_actor(conn,actor,false).await?;lock_quota(conn,candidate).await?;owner_eligible(conn,proof.owner).await?;let row=lock_space(conn,proof.space).await?;if row.owner!=proof.owner||candidate==proof.owner{return Err(INVALID)}
            let mut invite=load_invite(conn,proof.space,proof.owner,Some(proof.invite)).await?;
            let now=locked_actor(conn,actor,false).await?;let state=invite.slot.current().ok_or(INVALID)?.state_at(now);
            let eligibility=if state==InviteState::Active {if row.active!=Some(proof.invite)||proof.digest==[0;32]||invite.digest.as_deref()!=Some(proof.digest.as_slice())||pending(conn,proof.space).await?.is_some(){return Err(INVALID)}quota_joined(conn,candidate,now).await?}else{JoinEligibility::Eligible};
            let now=locked_actor(conn,actor,false).await?;
            let consumed=match invite.slot.consume_current(candidate,proof.attempt,eligibility,row.context(),now){Ok(x)=>x,Err(duovault_domain::invite::InviteError::JoinLimitReached)=>return Ok(FixtureInviteOutcome::JoinLimitReached),Err(_)=>return Err(INVALID)};
            match consumed {ConsumeOutcome::Retry{outcome}=>{if outcome==JoinOutcome::Expired && pending(conn,proof.space).await?.is_some_and(|(id,_)|id==proof.invite){invite.slot.expire_current_pending(now).map_err(|_|INVALID)?;terminal(conn,proof.invite,invite.generation,"expired",now).await?;}Ok(FixtureInviteOutcome::Retry(outcome))},ConsumeOutcome::Consumed=>{
                let n=sqlx::query("UPDATE app.space_invites SET generation=generation+1,state='consumed',code_digest=NULL,consumed_by_account_id=$3,join_attempt_id=$4,join_outcome='pending',updated_at=to_timestamp($5) WHERE invite_id=$1 AND generation=$2 AND state='active'").bind(proof.invite.as_uuid()).bind(invite.generation).bind(candidate.as_uuid()).bind(proof.attempt.as_uuid()).bind(now.get()).execute(&mut *conn).await?.rows_affected();if n!=1{return Err(INVALID)}update_slot(conn,proof.space,&row,None,now).await?;Ok(FixtureInviteOutcome::Pending)}}
        }).await?;
        tx.commit().await?;
        Ok(result)
    }
    /// Owner cancellation is unmetered; no resurrection of a consumed invite.
    /// # Errors
    /// Stale/mismatched owner or invite, domain refusal, DB failure.
    pub async fn cancel_fake_invite(
        &self,
        actor: FixtureVerifiedDevice,
        space: SpaceId,
        invite: InviteId,
    ) -> Result<FixtureInviteOutcome, StoreError> {
        let mut tx = self.begin().await?;
        let result=tx.run(async|conn|{locked_actor(conn,actor,true).await?;let row=lock_space(conn,space).await?;if row.owner!=actor.expected.account_id||row.active!=Some(invite){return Err(INVALID)}let mut current=load_invite(conn,space,row.owner,Some(invite)).await?;let now=locked_actor(conn,actor,true).await?;if current.slot.cancel_current(row.owner,now).map_err(|_|INVALID)?!=CancelOutcome::Cancelled{return Err(INVALID)}let n=sqlx::query("UPDATE app.space_invites SET generation=generation+1,state='cancelled',code_digest=NULL,updated_at=to_timestamp($3) WHERE invite_id=$1 AND generation=$2 AND state='active'").bind(invite.as_uuid()).bind(current.generation).bind(now.get()).execute(&mut *conn).await?.rows_affected();if n!=1{return Err(INVALID)}update_slot(conn,space,&row,None,now).await?;Ok(FixtureInviteOutcome::Cancelled)}).await?;
        tx.commit().await?;
        Ok(result)
    }
    /// Exact pending terminal transition. Candidate withdrawal is unmetered;
    /// expiry is committed at/after DB deadline and queried capacity excludes
    /// overdue pending rows even when this has not run.
    /// # Errors
    /// Wrong device/account/attempt, terminal race or DB failure.
    pub async fn end_fake_pending(
        &self,
        actor: FixtureVerifiedDevice,
        proof: FixtureInviteProof,
        candidate: AccountId,
        action: FixturePendingAction,
    ) -> Result<FixtureInviteOutcome, StoreError> {
        let actor_account = actor.expected.account_id;
        if !match action {
            FixturePendingAction::OwnerReject => actor_account == proof.owner,
            FixturePendingAction::CandidateWithdraw => actor_account == candidate,
            FixturePendingAction::ObserveExpiry => {
                actor_account == proof.owner || actor_account == candidate
            }
        } {
            return Err(INVALID);
        }
        let mut tx = self.begin().await?;
        let result=tx.run(async|conn|{
            // No lock on arbitrary caller-selected account. This is only
            // an early denial; canonical locked relationship checks still
            // run below and remain the final authority.
            let related:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM app.spaces s JOIN app.space_invites i USING(space_id) WHERE s.space_id=$1 AND s.owner_account_id=$2 AND i.owner_account_id=$2 AND i.invite_id=$3 AND i.consumed_by_account_id=$4 AND i.join_attempt_id=$5 AND i.state='consumed' AND i.join_outcome='pending')").bind(proof.space.as_uuid()).bind(proof.owner.as_uuid()).bind(proof.invite.as_uuid()).bind(candidate.as_uuid()).bind(proof.attempt.as_uuid()).fetch_one(&mut *conn).await?;
            if !related{return Err(INVALID)}
            lock_registry_pair(conn,proof.owner,candidate).await?;locked_actor(conn,actor,true).await?;lock_quota(conn,candidate).await?;let row=lock_space(conn,proof.space).await?;if row.owner!=proof.owner||pending(conn,proof.space).await?!=Some((proof.invite,candidate)){return Err(INVALID)}let mut current=load_invite(conn,proof.space,row.owner,Some(proof.invite)).await?;let now=locked_actor(conn,actor,true).await?;let state=current.slot.current().ok_or(INVALID)?.state_at(now);if !matches!(state,InviteState::Consumed{by,attempt,..} if by==candidate&&attempt==proof.attempt){return Err(INVALID)}let actor_account=actor.expected.account_id;let (reason,result)=match action{FixturePendingAction::OwnerReject if actor_account==row.owner && actor.device_id==actor.expected.primary_device_id && matches!(state,InviteState::Consumed{outcome:JoinOutcome::Pending,..})=>{current.slot.record_current_join_outcome(JoinOutcomeRecorder::Owner(row.owner),JoinOutcome::Rejected, now).map_err(|_|INVALID)?;("rejected",FixtureInviteOutcome::Rejected)},FixturePendingAction::CandidateWithdraw if actor_account==candidate=>{current.slot.withdraw_current_pending(candidate,proof.attempt,now).map_err(|_|INVALID)?;("withdrawn",FixtureInviteOutcome::Withdrawn)},FixturePendingAction::ObserveExpiry if actor_account==candidate||actor_account==row.owner=>{current.slot.expire_current_pending(now).map_err(|_|INVALID)?;("expired",FixtureInviteOutcome::Expired)},_=>return Err(INVALID)};terminal(conn,proof.invite,current.generation,reason,now).await?;Ok(result)}).await?;
        tx.commit().await?;
        Ok(result)
    }
}
