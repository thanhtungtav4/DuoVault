//! Actual domain lease over disposable PostgreSQL. All actor/session facts
//! are provided by the test-only server verifier and re-read under registry
//! and Space locks. Unsupported presence/expiry state fails closed.
use crate::{
    PgStore, StoreError,
    device_registry_fixture::{
        FixtureVerifiedDevice, account_snapshot, current_bound_session, db_now,
    },
    space_fixture_invite::{lock_registry_pair, lock_space, owner_eligible},
    space_fixture_membership_read::load,
};
use duovault_domain::{
    ids::{AccountId, LeaseId, SessionId, SpaceId},
    invite::UnixSeconds,
    lease::{
        AccessMode, AccountState, DeviceState, EntryAuthentication, EntryAuthenticationEvidence,
        ExpectedLeaseBinding, Lease, LeaseAuthorizationSnapshot, LeasePolicy, MembershipState,
        PolicyVersion, PresenceEvidence, authorize_lease_request,
    },
    lifecycle::{LifecycleSnapshot, SpaceLifecycle},
    permission::{DeviceContext, MemberPermissions},
    pg17_space_fixture::{FixtureLeaseStored, rehydrate_fixture_lease},
    sensitive_action::{AccountRestriction, DeviceTrustState},
    space::{Epoch, Role},
};
use sqlx::{PgConnection, Row};
use uuid::Uuid;
const INVALID: StoreError = StoreError::InvalidStoredState;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FixtureReadLease {
    pub lease_id: LeaseId,
    pub view_session_id: SessionId,
    pub expires_at: i64,
    pub renew_after: i64,
    pub absolute_deadline: i64,
}
pub(crate) struct ViewContext {
    pub(crate) lifecycle: SpaceLifecycle,
    pub(crate) snapshot: LifecycleSnapshot,
    pub(crate) lease_snapshot: LeaseAuthorizationSnapshot,
    pub(crate) now: UnixSeconds,
}
pub(crate) async fn actor_view(
    conn: &mut PgConnection,
    actor: FixtureVerifiedDevice,
    space: SpaceId,
) -> Result<ViewContext, StoreError> {
    let owner: Uuid =
        sqlx::query_scalar("SELECT owner_account_id FROM app.spaces WHERE space_id=$1")
            .bind(space.as_uuid())
            .fetch_optional(&mut *conn)
            .await?
            .ok_or(INVALID)?;
    let owner = AccountId::from_uuid(owner).ok_or(INVALID)?;
    lock_registry_pair(conn, owner, actor.expected.account_id).await?;
    let at = db_now(conn).await?;
    let registry = crate::device_registry_read::load_locked(conn, &actor.expected, at).await?;
    let (authority, identity) = account_snapshot(conn, &actor.expected).await?;
    // Account remains Active while defensively locked. The lease snapshot
    // only has AccountState; do not silently lose the independent lock axis.
    if authority.account_state != AccountState::Active
        || matches!(authority.restriction, AccountRestriction::Locked { .. })
    {
        return Err(INVALID);
    }
    owner_eligible(conn, owner).await?;
    let row = lock_space(conn, space).await?;
    crate::space_fixture_security::require_no_security_fence(conn, space).await?;
    if row.owner != owner {
        return Err(INVALID);
    }
    let (_, now) = current_bound_session(conn, &registry, actor, identity).await?;
    let rows = load(conn, space, owner, now).await?;
    let c=sqlx::query("SELECT member_can_view,member_can_add,member_can_delete_own_items,member_can_delete_space,access_mode,expiry_duration_secs FROM app.space_configurations WHERE space_id=$1").bind(space.as_uuid()).fetch_one(&mut *conn).await?;
    let (access_mode, space_deadline) = derive_access(conn, space).await?;
    let account = actor.expected.account_id;
    let member = if owner == account {
        MembershipState::Active(Role::Owner)
    } else if rows.lifecycle.member() == Some(account) {
        MembershipState::Active(Role::Member)
    } else {
        return Err(INVALID);
    };
    let kind = match registry.trust_state(Some(actor.device_id)) {
        DeviceTrustState::TrustedPrimary => DeviceContext::Primary,
        DeviceTrustState::TrustedSecondary => DeviceContext::Secondary,
        _ => return Err(INVALID),
    };
    let permissions = MemberPermissions {
        can_view: c.try_get("member_can_view")?,
        can_add: c.try_get("member_can_add")?,
        can_delete_own_items: c.try_get("member_can_delete_own_items")?,
        can_delete_space: c.try_get("member_can_delete_space")?,
    };
    let snapshot = LifecycleSnapshot {
        space_id: space,
        actor: account,
        device_id: actor.device_id,
        account: authority.account_state,
        membership: member,
        member_permissions: permissions,
        device: DeviceState::Active(kind),
        expected_owner: owner,
        expected_member: rows.lifecycle.member(),
        epoch: rows.lifecycle.epoch(),
        policy_version: rows.lifecycle.policy_version(),
        restriction: authority.restriction,
    };
    if !rows
        .lifecycle
        .authorize_action(&snapshot, duovault_domain::permission::Action::View, now)
    {
        return Err(INVALID);
    }
    let lease_snapshot = LeaseAuthorizationSnapshot {
        space_id: space,
        account_id: account,
        device_id: actor.device_id,
        account: authority.account_state,
        membership: member,
        member_permissions: permissions,
        device: DeviceState::Active(kind),
        status: rows.lifecycle.effective_status(),
        epoch: rows.lifecycle.epoch(),
        policy_version: rows.lifecycle.policy_version(),
        access_mode,
        space_deadline,
        presence: PresenceEvidence::NotRequired,
    };
    Ok(ViewContext {
        lifecycle: rows.lifecycle,
        snapshot,
        lease_snapshot,
        now,
    })
}
/// Only independent durable creation/first-join deadlines are accepted.
/// A prior departure makes a from-join anchor ambiguous in this fixture;
/// never silently restart its clock on rejoin.
pub(crate) async fn derive_access(
    conn: &mut PgConnection,
    space: SpaceId,
) -> Result<(AccessMode, Option<UnixSeconds>), StoreError> {
    let r = sqlx::query("SELECT c.access_mode,c.expiry_duration_secs,c.expiry_start,extract(epoch FROM c.created_at)::bigint AS created,extract(epoch FROM m.current_joined_at)::bigint AS joined,m.last_departure_account_id FROM app.space_configurations c JOIN app.space_memberships m USING(space_id) WHERE c.space_id=$1")
        .bind(space.as_uuid()).fetch_one(conn).await?;
    let mode = match r.try_get::<String, _>("access_mode")?.as_str() {
        "free" => AccessMode::Free,
        "time_limited" => AccessMode::TimeLimited,
        _ => return Err(INVALID),
    };
    let duration: Option<i64> = r.try_get("expiry_duration_secs")?;
    let start: Option<String> = r.try_get("expiry_start")?;
    let deadline = match (duration, start.as_deref()) {
        (None, None) => None,
        (Some(d), Some("from_creation")) => Some(UnixSeconds::new(
            r.try_get::<i64, _>("created")?
                .checked_add(d)
                .ok_or(INVALID)?,
        )),
        (Some(d), Some("from_join")) => {
            if r.try_get::<Option<Uuid>, _>("last_departure_account_id")?
                .is_some()
            {
                return Err(INVALID);
            }
            r.try_get::<Option<i64>, _>("joined")?
                .map(|j| j.checked_add(d).map(UnixSeconds::new).ok_or(INVALID))
                .transpose()?
        }
        _ => return Err(INVALID),
    };
    if mode == AccessMode::TimeLimited && deadline.is_none() {
        return Err(INVALID);
    }
    Ok((mode, deadline))
}
fn facts(l: &Lease) -> FixtureReadLease {
    FixtureReadLease {
        lease_id: l.id(),
        view_session_id: l.session_id(),
        expires_at: l.expires_at().get(),
        renew_after: l.renew_after().get(),
        absolute_deadline: l.absolute_deadline().get(),
    }
}
async fn persist_lease(
    conn: &mut PgConnection,
    l: &Lease,
    position: i64,
) -> Result<(), StoreError> {
    let rec = l.to_record();
    sqlx::query("INSERT INTO app.leases(lease_id,session_id,space_id,account_id,device_id,generation,state,issued_at,expires_at,renew_after,absolute_deadline,epoch,policy_version,access_mode,space_deadline,created_at,updated_at) VALUES($1,$2,$3,$4,$5,$6,'active',to_timestamp($7),to_timestamp($8),to_timestamp($9),to_timestamp($10),$11,$12,$13,to_timestamp($14),to_timestamp($7),to_timestamp($7))")
        .bind(rec.id().as_uuid()).bind(rec.session_id().as_uuid()).bind(rec.space_id().as_uuid()).bind(rec.account_id().as_uuid()).bind(rec.device_id().as_uuid()).bind(1_i64).bind(rec.issued_at().get()).bind(rec.expires_at().get()).bind(rec.renew_after().get()).bind(rec.absolute_deadline().get()).bind(i64::from(rec.epoch().get())).bind(i64::try_from(rec.policy_version().get()).map_err(|_|INVALID)?).bind(match rec.access_mode(){AccessMode::Free=>"free",AccessMode::TimeLimited=>"time_limited",_=>return Err(INVALID)}).bind(rec.space_deadline().map(UnixSeconds::get)).execute(&mut *conn).await?;
    sqlx::query("INSERT INTO app.lease_lineage(session_id,lease_id,lineage_position,created_at) VALUES($1,$2,$3,to_timestamp($4))")
        .bind(rec.session_id().as_uuid()).bind(rec.id().as_uuid()).bind(position).bind(rec.issued_at().get()).execute(conn).await?;
    Ok(())
}
pub(crate) async fn load_view_lease(
    conn: &mut PgConnection,
    actor: FixtureVerifiedDevice,
    ctx: &ViewContext,
    id: LeaseId,
) -> Result<Lease, StoreError> {
    let r=sqlx::query("SELECT l.*,extract(epoch FROM l.issued_at)::bigint AS issued,extract(epoch FROM l.expires_at)::bigint AS expires,extract(epoch FROM l.renew_after)::bigint AS renew,extract(epoch FROM l.space_deadline)::bigint AS stored_space_deadline,extract(epoch FROM v.absolute_deadline)::bigint AS view_deadline,v.auth_session_id,v.account_id AS view_account,v.device_id AS view_device,v.space_id AS view_space FROM app.leases l JOIN app.space_fixture_view_sessions v ON v.view_session_id=l.session_id WHERE l.lease_id=$1 AND l.state='active' AND l.access_mode IN('free','time_limited') FOR UPDATE OF l")
        .bind(id.as_uuid()).fetch_optional(&mut *conn).await?.ok_or(INVALID)?;
    let session = SessionId::from_uuid(r.try_get("session_id")?).ok_or(INVALID)?;
    if r.try_get::<Uuid, _>("auth_session_id")? != actor.session_id
        || r.try_get::<Uuid, _>("view_account")? != actor.expected.account_id.as_uuid()
        || r.try_get::<Uuid, _>("view_device")? != actor.device_id.as_uuid()
        || r.try_get::<Uuid, _>("view_space")? != ctx.lease_snapshot.space_id.as_uuid()
        || r.try_get::<Uuid, _>("account_id")? != actor.expected.account_id.as_uuid()
        || r.try_get::<Uuid, _>("device_id")? != actor.device_id.as_uuid()
        || r.try_get::<Uuid, _>("space_id")? != ctx.lease_snapshot.space_id.as_uuid()
    {
        return Err(INVALID);
    }
    let old_epoch =
        Epoch::from_raw(u32::try_from(r.try_get::<i64, _>("epoch")?).map_err(|_| INVALID)?)
            .ok_or(INVALID)?;
    let old_policy = PolicyVersion::new(
        u64::try_from(r.try_get::<i64, _>("policy_version")?).map_err(|_| INVALID)?,
    );
    let absolute = UnixSeconds::new(r.try_get("view_deadline")?);
    let stored_absolute: i64 = sqlx::query_scalar(
        "SELECT extract(epoch FROM absolute_deadline)::bigint FROM app.leases WHERE lease_id=$1",
    )
    .bind(id.as_uuid())
    .fetch_one(&mut *conn)
    .await?;
    if stored_absolute != absolute.get() {
        return Err(INVALID);
    }
    let ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT lease_id FROM app.lease_lineage WHERE session_id=$1 ORDER BY lineage_position",
    )
    .bind(session.as_uuid())
    .fetch_all(&mut *conn)
    .await?;
    if ids.last() != Some(&id.as_uuid()) || r.try_get::<i64, _>("generation")? != 1 {
        return Err(INVALID);
    }
    let prev = ids[..ids.len() - 1]
        .iter()
        .map(|id| LeaseId::from_uuid(*id).ok_or(INVALID))
        .collect::<Result<Vec<_>, _>>()?;
    rehydrate_fixture_lease(
        ExpectedLeaseBinding {
            session_id: session,
            space_id: ctx.lease_snapshot.space_id,
            account_id: actor.expected.account_id,
            device_id: actor.device_id,
            epoch: ctx.lease_snapshot.epoch,
            policy_version: ctx.lease_snapshot.policy_version,
            absolute_deadline: absolute,
        },
        FixtureLeaseStored {
            id,
            times: (
                UnixSeconds::new(r.try_get("issued")?),
                UnixSeconds::new(r.try_get("expires")?),
                UnixSeconds::new(r.try_get("renew")?),
            ),
            generation: u64::try_from(ids.len()).map_err(|_| INVALID)?,
            previous: prev,
            epoch: old_epoch,
            policy_version: old_policy,
            access_mode: match r.try_get::<String, _>("access_mode")?.as_str() {
                "free" => AccessMode::Free,
                "time_limited" => AccessMode::TimeLimited,
                _ => return Err(INVALID),
            },
            space_deadline: r
                .try_get::<Option<i64>, _>("stored_space_deadline")?
                .map(UnixSeconds::new),
        },
        ctx.now,
    )
    .map_err(|_| INVALID)
}
impl PgStore {
    /// Issue only with independently verified fixture actor and a new view
    /// session bound to their actual authenticated session.
    /// # Errors
    /// Denied/stale or unsupported Space, invalid session, DB guard refusal.
    pub async fn issue_fake_read_lease(
        &self,
        actor: FixtureVerifiedDevice,
        space: SpaceId,
    ) -> Result<FixtureReadLease, StoreError> {
        let mut tx = self.begin().await?;
        let result=tx.run(async|conn|{
            let ctx=actor_view(conn,actor,space).await?;
            let sid=SessionId::new();let id=LeaseId::new();let now=ctx.now;
            let evidence=EntryAuthenticationEvidence::new(actor.expected.account_id,actor.device_id,space,sid,now,UnixSeconds::new(now.get().checked_add(1).ok_or(INVALID)?));
            let lease=Lease::issue(id,sid,ctx.lease_snapshot,EntryAuthentication::Satisfied(evidence),LeasePolicy::cto().map_err(|_|INVALID)?,now).map_err(|_|INVALID)?;
            persist_lease(conn,&lease,1).await?;
            sqlx::query("INSERT INTO app.space_fixture_view_sessions(view_session_id,account_id,device_id,auth_session_id,space_id,created_at,absolute_deadline) VALUES($1,$2,$3,$4,$5,to_timestamp($6),to_timestamp($7))")
                .bind(sid.as_uuid()).bind(actor.expected.account_id.as_uuid()).bind(actor.device_id.as_uuid()).bind(actor.session_id).bind(space.as_uuid()).bind(now.get()).bind(lease.absolute_deadline().get()).execute(conn).await?;
            Ok(facts(&lease))
        }).await?;
        tx.commit().await?;
        Ok(result)
    }
    /// Refresh using the same view/auth session and actual domain renew.
    /// # Errors
    /// Expired/mismatched, early refresh, stale authority or DB failure.
    pub async fn renew_fake_read_lease(
        &self,
        actor: FixtureVerifiedDevice,
        space: SpaceId,
        id: LeaseId,
    ) -> Result<FixtureReadLease, StoreError> {
        let mut tx = self.begin().await?;
        let result=tx.run(async|conn|{
            let ctx=actor_view(conn,actor,space).await?;
            let mut old=load_view_lease(conn,actor,&ctx,id).await?;
            // Domain generation is lineage position; SQL generation is per-row CAS.
            let before=1_i64;
            let position:i64=sqlx::query_scalar("SELECT count(*)+1 FROM app.lease_lineage WHERE session_id=$1").bind(old.session_id().as_uuid()).fetch_one(&mut *conn).await?;
            let renewed=old.renew(LeaseId::new(),ctx.lease_snapshot,LeasePolicy::cto().map_err(|_|INVALID)?,ctx.now).map_err(|_|INVALID)?;
            let n=sqlx::query("UPDATE app.leases SET state='superseded',generation=generation+1,updated_at=to_timestamp($2) WHERE lease_id=$1 AND generation=$3 AND state='active'").bind(id.as_uuid()).bind(ctx.now.get()).bind(before).execute(&mut *conn).await?.rows_affected();
            if n!=1{return Err(INVALID)}
            persist_lease(conn,&renewed,position).await?;
            Ok(facts(&renewed))
        }).await?;
        tx.commit().await?;
        Ok(result)
    }
}
pub(crate) async fn require_view_lease(
    conn: &mut PgConnection,
    actor: FixtureVerifiedDevice,
    ctx: &ViewContext,
    id: LeaseId,
) -> Result<Lease, StoreError> {
    let mut lease = load_view_lease(conn, actor, ctx, id).await?;
    let sid = lease.session_id();
    authorize_lease_request(&mut lease, &ctx.lease_snapshot, sid, ctx.now).map_err(|_| INVALID)?;
    Ok(lease)
}
