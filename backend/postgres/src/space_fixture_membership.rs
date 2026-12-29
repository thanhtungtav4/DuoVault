//! Fixture-only membership confirmation, with durable account and Space
//! journals and immutable cross-ledger operation refs in the same commit.
use crate::{
    PgStore, StoreError,
    device_registry_fixture::{
        FixtureVerifiedDevice, account_snapshot, current_bound_session, db_now,
    },
    space_fixture_invite::{
        load_invite, lock_quota, lock_registry_pair, lock_space, owner_eligible, pending, terminal,
    },
    space_fixture_ledger::{account_ledger, space_ledger},
    space_fixture_membership_read::load,
};
use duovault_domain::{
    cto_policy::FREE_JOINED_SPACES,
    ids::{
        AccountId, InviteId, JoinAttemptId, LifecycleOperationId, MembershipOperationId, SpaceId,
        WatermarkAliasId,
    },
    invite::{JoinEligibility, UnixSeconds},
    lease::{AccountState, DeviceState, MembershipState, PolicyVersion},
    lifecycle::LifecycleSnapshot,
    membership::{
        MembershipOutcome, MembershipPolicy, VerifiedMemberKeyProvisionAssertion,
        prepare_membership_join,
    },
    operation_ledger::OperationIntentFingerprint,
    permission::{DeviceContext, MemberPermissions},
    pg17_space_fixture::record_membership_lifecycle,
    sensitive_action::{
        ReauthenticationMethod, SensitiveAction, SensitiveActionContext, SensitiveActionPolicy,
        SensitiveGrantBinding, SessionAuthentication, VerifiedReauthentication,
        authorize_sensitive_action,
    },
    space::{Epoch, Role},
};
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, Row};
const INVALID: StoreError = StoreError::InvalidStoredState;
#[derive(Clone, Copy)]
pub struct FixtureConfirmMember {
    pub space: SpaceId,
    pub candidate: AccountId,
    pub invite: InviteId,
    pub attempt: JoinAttemptId,
    pub alias: WatermarkAliasId,
    pub membership_operation: MembershipOperationId,
    pub lifecycle_operation: LifecycleOperationId,
    pub epoch: Epoch,
    pub policy_version: PolicyVersion,
}
/// Synthetic intent binding only; never use as a production proof verifier.
#[must_use]
pub fn fixture_confirm_member_binding(
    actor: FixtureVerifiedDevice,
    input: FixtureConfirmMember,
) -> SensitiveGrantBinding {
    let mut params = Sha256::new();
    params.update(b"dev-space-confirm-params-v1\0");
    for id in [
        actor.expected.account_id.as_uuid(),
        actor.device_id.as_uuid(),
        input.space.as_uuid(),
        input.candidate.as_uuid(),
        input.invite.as_uuid(),
        input.attempt.as_uuid(),
        input.alias.as_uuid(),
        input.membership_operation.as_uuid(),
        input.lifecycle_operation.as_uuid(),
    ] {
        params.update(id.as_bytes());
    }
    let mut fence = Sha256::new();
    fence.update(b"dev-space-confirm-fence-v1\0");
    fence.update(input.epoch.get().to_be_bytes());
    fence.update(input.policy_version.get().to_be_bytes());
    fence.update(actor.expected.generation.to_be_bytes());
    let mut audience = Sha256::new();
    audience.update(b"dev-space-confirm-audience-v1\0");
    audience.update(actor.session_id.as_bytes());
    SensitiveGrantBinding {
        param_digest: params.finalize().into(),
        fence_digest: fence.finalize().into(),
        audience_digest: audience.finalize().into(),
        digest_version: SensitiveGrantBinding::SUPPORTED_DIGEST_VERSION,
    }
}
async fn joined_count(
    conn: &mut PgConnection,
    candidate: AccountId,
    now: UnixSeconds,
) -> Result<i64, StoreError> {
    Ok(sqlx::query_scalar("SELECT count(*) FROM (SELECT m.space_id FROM app.space_memberships m LEFT JOIN app.space_lifecycles l USING(space_id) WHERE m.current_account_id=$1 AND l.phase_kind IS DISTINCT FROM 'deleted' UNION SELECT i.space_id FROM app.space_invites i LEFT JOIN app.space_lifecycles l USING(space_id) WHERE i.consumed_by_account_id=$1 AND i.state='consumed' AND i.join_outcome='pending' AND l.phase_kind IS DISTINCT FROM 'deleted' AND COALESCE(i.consumed_at,i.updated_at)+interval '259200 seconds'>to_timestamp($2)) slots").bind(candidate.as_uuid()).bind(now.get()).fetch_one(conn).await?)
}
impl PgStore {
    /// Confirm only a current pending invitation and a separately verified
    /// key-provision/reauth assertion. The DB fixture never performs real key
    /// provisioning; production builds have no constructor or entry point.
    /// # Errors
    /// Authority, bound session, quota, replay, stale proof or DB failure.
    pub async fn confirm_fake_space_member(
        &self,
        actor: FixtureVerifiedDevice,
        input: FixtureConfirmMember,
        provision: VerifiedMemberKeyProvisionAssertion,
        reauth: VerifiedReauthentication,
    ) -> Result<(), StoreError> {
        let owner = actor.expected.account_id;
        if owner == input.candidate || actor.device_id != actor.expected.primary_device_id {
            return Err(INVALID);
        }
        let binding = fixture_confirm_member_binding(actor, input);
        if reauth.binding() != binding
            || reauth.operation_id().as_uuid() != input.membership_operation.as_uuid()
            || provision.operation_id() != input.membership_operation
            || provision.invite_id() != input.invite
            || provision.join_attempt_id() != input.attempt
        {
            return Err(INVALID);
        }
        let mut tx = self.begin().await?;
        tx.run(async |conn| {
            // Non-locking relation check first. A current accepted exact
            // replay qualifies; unrelated/historical arbitrary accounts do
            // not. Read the actual relationship again under canonical locks.
            let related:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM app.spaces s JOIN app.space_invites i USING(space_id) JOIN app.space_memberships m USING(space_id) WHERE s.space_id=$1 AND s.owner_account_id=$2 AND i.owner_account_id=$2 AND i.invite_id=$3 AND i.consumed_by_account_id=$4 AND i.join_attempt_id=$5 AND i.state='consumed' AND (i.join_outcome='pending' OR (i.join_outcome='accepted' AND m.current_account_id=$4 AND m.current_invite_id=$3 AND m.current_join_attempt_id=$5)))").bind(input.space.as_uuid()).bind(owner.as_uuid()).bind(input.invite.as_uuid()).bind(input.candidate.as_uuid()).bind(input.attempt.as_uuid()).fetch_one(&mut *conn).await?;
            if !related{return Err(INVALID)}
            lock_registry_pair(conn,owner,input.candidate).await?;
            let before=db_now(conn).await?;
            let registry=crate::device_registry_read::load_locked(conn,&actor.expected,before).await?;
            let (snapshot,identity)=account_snapshot(conn,&actor.expected).await?;
            owner_eligible(conn,input.candidate).await?;
            lock_quota(conn,input.candidate).await?;
            let candidate_ledger=account_ledger(conn,input.candidate).await?;
            let row=lock_space(conn,input.space).await?;
            if row.owner!=owner || row.active.is_some(){return Err(INVALID);}
            let mut invite=load_invite(conn,input.space,owner,Some(input.invite)).await?;
            let mut space_ledger=space_ledger(conn,input.space,owner).await?;
            let (session,now)=current_bound_session(conn,&registry,actor,identity).await?;
            let grant=authorize_sensitive_action(SensitiveActionContext{account_id:owner,account_state:snapshot.account_state,device_id:Some(actor.device_id),device_trust:registry.trust_state(Some(actor.device_id)),session_authentication:SessionAuthentication::TrustedDevice,restriction:snapshot.restriction},SensitiveAction::ConfirmMember{space:input.space,member:input.candidate},Some(reauth),SensitiveActionPolicy::cto(),now).map_err(|_|INVALID)?;
            if !grant.is_bound_to_session(session) || !grant.obligations().is_empty(){return Err(INVALID);}
            let mut rows=load(conn,input.space,owner,now).await?;
            if rows.lifecycle.epoch()!=input.epoch || rows.lifecycle.policy_version()!=input.policy_version{return Err(INVALID);}
            let p=sqlx::query("SELECT member_can_view,member_can_add,member_can_delete_own_items,member_can_delete_space FROM app.space_configurations WHERE space_id=$1").bind(input.space.as_uuid()).fetch_one(&mut *conn).await?;
            let snap=LifecycleSnapshot{space_id:input.space,actor:owner,device_id:actor.device_id,account:snapshot.account_state,membership:MembershipState::Active(Role::Owner),member_permissions:MemberPermissions{can_view:p.try_get("member_can_view")?,can_add:p.try_get("member_can_add")?,can_delete_own_items:p.try_get("member_can_delete_own_items")?,can_delete_space:p.try_get("member_can_delete_space")?},device:DeviceState::Active(DeviceContext::Primary),expected_owner:owner,expected_member:rows.lifecycle.member(),epoch:input.epoch,policy_version:input.policy_version,restriction:snapshot.restriction};
            // Count includes the candidate's existing live pending reservation.
            let eligible=if joined_count(conn,input.candidate,now).await?<=i64::from(FREE_JOINED_SPACES){JoinEligibility::Eligible}else{JoinEligibility::JoinLimitReached};
            let fp=OperationIntentFingerprint::from_bytes(binding.param_digest);
            // Exact retry must re-present fresh authority at the current
            // fence; the stored opaque intent deliberately excludes that
            // changing fence. Both independently reconstructed ledgers and
            // the immutable same-transaction ref must match.
            let records=candidate_ledger.to_record();
            if let Some(record)=records.entries.iter().find(|r|r.operation_uuid==input.membership_operation.as_uuid()) {
                let sl=space_ledger.to_record();
                let lifecycle=sl.entries.iter().find(|r|r.operation_uuid==input.lifecycle_operation.as_uuid()).ok_or(INVALID)?;
                let reference:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM app.space_membership_operation_refs WHERE account_id=$1 AND operation_id=$2 AND space_id=$3 AND member_account_id=$1 AND lifecycle_operation_id=$4 AND kind='join')").bind(input.candidate.as_uuid()).bind(input.membership_operation.as_uuid()).bind(input.space.as_uuid()).bind(input.lifecycle_operation.as_uuid()).fetch_one(&mut *conn).await?;
                if !reference || record.fingerprint!=fp || lifecycle.fingerprint!=fp {return Err(INVALID);}
                let result=rows.membership.complete_join(input.membership_operation,&rows.lifecycle,&snap,input.candidate,AccountState::Active,eligible,invite.slot.current().ok_or(INVALID)?,input.alias,provision,MembershipPolicy::cto(),now).map_err(|_|INVALID)?;
                return if matches!(result,MembershipOutcome::AlreadyApplied){Ok(())}else{Err(INVALID)};
            }
            // Exact durable retry above stays an acknowledgement. New
            // membership confirmation cannot cross a from-creation Space
            // deadline, even when the consumed pending invite still has time.
            if matches!(row.deadline,duovault_domain::invite::InviteDeadlineMode::FromCreation{space_deadline} if space_deadline<=now){return Err(INVALID);}
            if !row.invitable || pending(conn,input.space).await?!=Some((input.invite,input.candidate)){return Err(INVALID);}

            let staged=prepare_membership_join(&mut rows.membership,&mut rows.lifecycle,&mut invite.slot,&mut rows.audit,&candidate_ledger,&snap,input.candidate,AccountState::Active,eligible,input.alias,input.lifecycle_operation,fp,provision,now).map_err(|_|INVALID)?;
            let acc=staged.commit();
            record_membership_lifecycle(&rows.lifecycle,&mut space_ledger,fp,now).map_err(|_|INVALID)?;
            let sl=space_ledger.to_record();
            let ae=acc.entries.last().ok_or(INVALID)?;let se=sl.entries.last().ok_or(INVALID)?;
            let m=rows.membership.current_member().ok_or(INVALID)?;let l=rows.lifecycle.to_record().last_operation().ok_or(INVALID)?;
            let s=input.space.as_uuid();let c=input.candidate.as_uuid();let t=now.get();let op=input.membership_operation.as_uuid();let lop=input.lifecycle_operation.as_uuid();
            let epoch=i64::from(rows.lifecycle.epoch().get());let policy=i64::try_from(rows.lifecycle.policy_version().get()).map_err(|_|INVALID)?;
            sqlx::query("UPDATE app.spaces SET generation=generation+1,epoch=$2,policy_version=$3,membership_version=membership_version+1,updated_at=to_timestamp($4) WHERE space_id=$1").bind(s).bind(epoch).bind(policy).bind(t).execute(&mut *conn).await?;
            terminal(conn,input.invite,invite.generation,"accepted",now).await?;
            sqlx::query("UPDATE app.space_memberships SET generation=generation+1,last_event_at=to_timestamp($2),current_account_id=$3,current_joined_at=to_timestamp($2),current_watermark_alias_id=$4,current_invite_id=$5,current_join_attempt_id=$6,last_operation_kind='join',last_operation_id=$7,last_operation_owner_account_id=$8,last_operation_member_account_id=$3,last_operation_device_id=$9,last_operation_invite_id=$5,last_operation_join_attempt_id=$6,last_operation_watermark_alias_id=$4,last_operation_reauth_method=NULL,last_operation_leave_choice=NULL,last_operation_system_cause=NULL,last_operation_base_epoch=$10,last_operation_base_policy_version=$11,last_operation_expected_epoch=$12,last_operation_expected_policy_version=$13 WHERE space_id=$1").bind(s).bind(t).bind(c).bind(m.alias.as_uuid()).bind(m.invite_id.as_uuid()).bind(m.join_attempt_id.as_uuid()).bind(op).bind(owner.as_uuid()).bind(actor.device_id.as_uuid()).bind(i64::from(input.epoch.get())).bind(i64::try_from(input.policy_version.get()).map_err(|_|INVALID)?).bind(epoch).bind(policy).execute(&mut *conn).await?;
            sqlx::query("UPDATE app.space_lifecycles SET member_account_id=$2,epoch=$3,policy_version=$4,generation=$5,last_event_at=to_timestamp($6),last_operation_id=$7,last_operation_kind='member_joined',last_param_delete_mode=NULL,last_param_new_deadline=NULL,last_operation_actor_account_id=NULL,last_operation_outcome='applied',last_operation_resulting_policy_version=$4,last_param_member_account_id=$2 WHERE space_id=$1").bind(s).bind(c).bind(epoch).bind(policy).bind(i64::try_from(rows.lifecycle.generation()).map_err(|_|INVALID)?).bind(t).bind(l.id.as_uuid()).execute(&mut *conn).await?;
            let audit=rows.audit.to_record();let last=audit.entries().last().ok_or(INVALID)?;let seq=i64::try_from(last.sequence).map_err(|_|INVALID)?;
            sqlx::query("UPDATE app.space_audit_logs SET generation=generation+1,last_sequence=$2,last_occurred_at=to_timestamp($3),last_operation_id=$4,last_operation_recorded_at=to_timestamp($3),last_operation_source_kind='lifecycle',last_operation_entry_kind='member_joined',last_operation_item_id=NULL,last_operation_recovery_deadline=NULL,last_operation_actor_kind='account',last_operation_actor_account_id=$5,last_operation_sequence=$2,last_operation_migration_mode=NULL,last_operation_aborter=NULL,last_operation_cleanup_kind=NULL,last_operation_failure_cause=NULL,last_operation_authorization_lost_side=NULL WHERE space_id=$1").bind(s).bind(seq).bind(t).bind(lop).bind(c).execute(&mut *conn).await?;
            sqlx::query("INSERT INTO app.space_audit_log_entries(space_id,sequence,source_kind,source_operation_id,kind,actor_kind,actor_account_id,occurred_at) VALUES($1,$2,'lifecycle',$3,'member_joined','account',$5,to_timestamp($4))").bind(s).bind(seq).bind(lop).bind(t).bind(c).execute(&mut *conn).await?;
            sqlx::query("INSERT INTO app.account_operation_ledger_entries(account_id,operation_id,sequence,fingerprint,family,kind,outcome,resulting_generation,recorded_at) VALUES($1,$2,$3,$4,'membership','join','joined',$5,to_timestamp($6))").bind(c).bind(op).bind(i64::try_from(ae.sequence).map_err(|_|INVALID)?).bind(ae.fingerprint.as_bytes().as_slice()).bind(ae.resulting_generation.map(i64::try_from).transpose().map_err(|_|INVALID)?).bind(t).execute(&mut *conn).await?;
            sqlx::query("UPDATE app.account_operation_ledgers SET generation=generation+1,entry_count=entry_count+1,next_sequence=next_sequence+1,updated_at=to_timestamp($2) WHERE account_id=$1").bind(c).bind(t).execute(&mut *conn).await?;
            sqlx::query("INSERT INTO app.space_operation_ledger_entries(space_id,operation_id,sequence,fingerprint,family,kind,outcome,resulting_generation,recorded_at) VALUES($1,$2,$3,$4,'lifecycle','member_joined','applied',$5,to_timestamp($6))").bind(s).bind(lop).bind(i64::try_from(se.sequence).map_err(|_|INVALID)?).bind(se.fingerprint.as_bytes().as_slice()).bind(i64::try_from(se.resulting_generation).map_err(|_|INVALID)?).bind(t).execute(&mut *conn).await?;
            sqlx::query("UPDATE app.space_operation_ledgers SET generation=generation+1,entry_count=entry_count+1,next_sequence=next_sequence+1,updated_at=to_timestamp($2) WHERE space_id=$1").bind(s).bind(t).execute(&mut *conn).await?;
            sqlx::query("INSERT INTO app.space_membership_operation_refs(account_id,operation_id,space_id,member_account_id,lifecycle_operation_id,kind) VALUES($1,$2,$3,$1,$4,'join')").bind(c).bind(op).bind(s).bind(lop).execute(&mut *conn).await?;
            Ok(())
        }).await?;
        tx.commit().await?;
        Ok(())
    }
}

/// Exact fixture member removal intent. Withdrawal of previously uploaded
/// items is a separate Work8 transaction, not silently mapped to keep.
#[derive(Clone, Copy)]
pub struct FixtureMemberDeparture {
    pub space: SpaceId,
    pub owner: AccountId,
    pub member: AccountId,
    pub membership_operation: MembershipOperationId,
    pub lifecycle_operation: LifecycleOperationId,
    pub epoch: Epoch,
    pub policy_version: PolicyVersion,
}
/// Domain-separated fake intent binding. A replay uses fresh fence and session
/// proof; its immutable param fingerprint remains the same.
#[must_use]
pub fn fixture_departure_binding(
    actor: FixtureVerifiedDevice,
    input: FixtureMemberDeparture,
    revoke: bool,
) -> SensitiveGrantBinding {
    let mut params = Sha256::new();
    params.update(b"dev-space-departure-params-v1\0");
    params.update([u8::from(revoke)]);
    for id in [
        actor.expected.account_id.as_uuid(),
        actor.device_id.as_uuid(),
        input.space.as_uuid(),
        input.owner.as_uuid(),
        input.member.as_uuid(),
        input.membership_operation.as_uuid(),
        input.lifecycle_operation.as_uuid(),
    ] {
        params.update(id.as_bytes());
    }
    let mut fence = Sha256::new();
    fence.update(b"dev-space-departure-fence-v1\0");
    fence.update(input.epoch.get().to_be_bytes());
    fence.update(input.policy_version.get().to_be_bytes());
    fence.update(actor.expected.generation.to_be_bytes());
    let mut audience = Sha256::new();
    audience.update(b"dev-space-departure-session-v1\0");
    audience.update(actor.session_id.as_bytes());
    SensitiveGrantBinding {
        param_digest: params.finalize().into(),
        fence_digest: fence.finalize().into(),
        audience_digest: audience.finalize().into(),
        digest_version: SensitiveGrantBinding::SUPPORTED_DIGEST_VERSION,
    }
}
/// Server-fixture proof for a member's exact withdraw choice. No real
/// proof parser is exposed and no ordinary DeleteItem grant is substituted.
pub struct FixtureMemberWithdrawProof {
    actor: AccountId,
    device: duovault_domain::ids::DeviceId,
    session: uuid::Uuid,
    binding: SensitiveGrantBinding,
    method: ReauthenticationMethod,
    observed: UnixSeconds,
    until: UnixSeconds,
}

impl FixtureMemberWithdrawProof {
    #[must_use]
    pub fn from_server_verification(
        actor: FixtureVerifiedDevice,
        input: FixtureMemberDeparture,
        method: ReauthenticationMethod,
        observed: UnixSeconds,
        until: UnixSeconds,
    ) -> Self {
        Self {
            actor: actor.expected.account_id,
            device: actor.device_id,
            session: actor.session_id,
            binding: fixture_withdraw_binding(actor, input),
            method,
            observed,
            until,
        }
    }
}
/// Synthetic intent separated from the keep-items departure.
#[must_use]
pub fn fixture_withdraw_binding(
    actor: FixtureVerifiedDevice,
    input: FixtureMemberDeparture,
) -> SensitiveGrantBinding {
    let mut b = fixture_departure_binding(actor, input, false);
    let mut h = Sha256::new();
    h.update(b"dev-space-withdraw-params-v1\0");
    h.update(b.param_digest);
    b.param_digest = h.finalize().into();
    b
}
impl PgStore {
    /// Keep-items departure or owner revocation. All aggregates, account and
    /// Space receipts, current leases and member slot are updated atomically.
    /// No actual client DEK generation is claimed by the fence bump.
    /// # Errors
    /// Invalid/timed-out proof, stale state, conflict or DB refusal.
    pub async fn depart_fake_space_member(
        &self,
        actor: FixtureVerifiedDevice,
        input: FixtureMemberDeparture,
        reauth: Option<VerifiedReauthentication>,
    ) -> Result<(), StoreError> {
        self.depart_fake_space_member_impl(actor, input, reauth, None)
            .await
    }

    /// Withdraw the current member's own visible items and depart atomically.
    /// # Errors
    /// Invalid trusted primary, proof/role mismatch, stale fence, audit or DB.
    pub async fn withdraw_fake_space_member(
        &self,
        actor: FixtureVerifiedDevice,
        input: FixtureMemberDeparture,
        proof: FixtureMemberWithdrawProof,
    ) -> Result<(), StoreError> {
        self.depart_fake_space_member_impl(actor, input, None, Some(proof))
            .await
    }

    async fn depart_fake_space_member_impl(
        &self,
        actor: FixtureVerifiedDevice,
        input: FixtureMemberDeparture,
        reauth: Option<VerifiedReauthentication>,
        withdraw_proof: Option<FixtureMemberWithdrawProof>,
    ) -> Result<(), StoreError> {
        use duovault_domain::{
            membership::{LeaveChoice, MembershipEffect, MembershipRecordedOutcome},
            operation_ledger::{
                AccountOperationLedgerOutcome, MembershipOperationKind, OperationFamily,
                OperationKind, OperationRecordedOutcome, OperationTarget,
                VerifiedOperationRecordAssertion,
            },
            pg17_space_fixture::observe_fixture_member_departure,
            sensitive_action::{DeviceTrustState, ReauthenticationMethod},
        };
        let revoke = reauth.is_some();
        let withdraw = withdraw_proof.is_some();
        if revoke && withdraw {
            return Err(INVALID);
        }
        let a = actor.expected.account_id;
        if input.owner == input.member || a != if revoke { input.owner } else { input.member } {
            return Err(INVALID);
        }
        let binding = if withdraw {
            fixture_withdraw_binding(actor, input)
        } else {
            fixture_departure_binding(actor, input, revoke)
        };
        if let Some(ref r) = reauth
            && (r.binding() != binding
                || r.operation_id().as_uuid() != input.membership_operation.as_uuid())
        {
            return Err(INVALID);
        }
        let mut tx = self.begin().await?;
        tx.run(async|conn|{
            // Current member, or the exact durable departure operation
            // retry only. This read must not acquire target registry locks.
            let related:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM app.spaces s JOIN app.space_memberships m USING(space_id) WHERE s.space_id=$1 AND s.owner_account_id=$2 AND (m.current_account_id=$3 OR (m.current_account_id IS NULL AND m.last_departure_account_id=$3 AND EXISTS(SELECT 1 FROM app.space_membership_operation_refs r WHERE r.account_id=$4 AND r.operation_id=$5 AND r.space_id=$1 AND r.member_account_id=$3 AND r.lifecycle_operation_id=$6 AND r.kind=$7))))").bind(input.space.as_uuid()).bind(input.owner.as_uuid()).bind(input.member.as_uuid()).bind(a.as_uuid()).bind(input.membership_operation.as_uuid()).bind(input.lifecycle_operation.as_uuid()).bind(if revoke{"revoke"}else{"leave"}).fetch_one(&mut *conn).await?;
            if !related{return Err(INVALID)}
            lock_registry_pair(conn,input.owner,input.member).await?;
            let at=db_now(conn).await?;
            let registry=crate::device_registry_read::load_locked(conn,&actor.expected,at).await?;
            let (snapshot,identity)=account_snapshot(conn,&actor.expected).await?;
            if withdraw {
                let mut ids=[input.owner,input.member];ids.sort_by_key(|a|a.as_uuid());
                for id in ids {lock_quota(conn,id).await?;}
            } else {lock_quota(conn,input.member).await?;}
            let mut account_ledger=account_ledger(conn,a).await?;
            let row=lock_space(conn,input.space).await?;
            if row.owner!=input.owner || row.active.is_some(){return Err(INVALID);}
            let mut sl=space_ledger(conn,input.space,input.owner).await?;
            let (session,now)=current_bound_session(conn,&registry,actor,identity).await?;
            let mut rows=load(conn,input.space,input.owner,now).await?;
            if rows.lifecycle.epoch()!=input.epoch || rows.lifecycle.policy_version()!=input.policy_version{return Err(INVALID);}
            let current=rows.membership.current_member();
            let device=match registry.trust_state(Some(actor.device_id)){DeviceTrustState::TrustedPrimary=>DeviceContext::Primary,DeviceTrustState::TrustedSecondary=>DeviceContext::Secondary,_=>return Err(INVALID)};
            let permissions=sqlx::query("SELECT member_can_view,member_can_add,member_can_delete_own_items,member_can_delete_space FROM app.space_configurations WHERE space_id=$1").bind(input.space.as_uuid()).fetch_one(&mut *conn).await?;
            let snap=LifecycleSnapshot{space_id:input.space,actor:a,device_id:actor.device_id,account:snapshot.account_state,membership:if revoke{MembershipState::Active(Role::Owner)}else if current.is_some_and(|c|c.account==a){MembershipState::Active(Role::Member)}else{MembershipState::NotMember},member_permissions:MemberPermissions{can_view:permissions.try_get("member_can_view")?,can_add:permissions.try_get("member_can_add")?,can_delete_own_items:permissions.try_get("member_can_delete_own_items")?,can_delete_space:permissions.try_get("member_can_delete_space")?},device:DeviceState::Active(device),expected_owner:input.owner,expected_member:rows.lifecycle.member(),epoch:input.epoch,policy_version:input.policy_version,restriction:snapshot.restriction};
            let action=SensitiveAction::RevokeMember{space:input.space,member:input.member};
            if let Some(ref p)=withdraw_proof
                && (device!=DeviceContext::Primary||p.actor!=a||p.device!=actor.device_id||p.session!=actor.session_id||p.binding!=binding||!matches!(p.method,ReauthenticationMethod::VaultPassword|ReauthenticationMethod::BiometricCurrentSet)||!(p.observed<=now&&now<p.until)||p.until.get().checked_sub(p.observed.get()).is_none_or(|d|d>duovault_domain::cto_policy::SENSITIVE_GRANT_WINDOW_SECS)){return Err(INVALID)}
            let (mout,method)=if let Some(r)=reauth{
                let grant=authorize_sensitive_action(SensitiveActionContext{account_id:a,account_state:snapshot.account_state,device_id:Some(actor.device_id),device_trust:registry.trust_state(Some(actor.device_id)),session_authentication:SessionAuthentication::TrustedDevice,restriction:snapshot.restriction},action,Some(r),SensitiveActionPolicy::cto(),now).map_err(|_|INVALID)?;
                if !grant.is_bound_to_session(session){return Err(INVALID);}
                let method=match grant.method(){ReauthenticationMethod::VaultPassword=>"vault_password",ReauthenticationMethod::BiometricCurrentSet=>"biometric_current_set",_=>return Err(INVALID)};
                (rows.membership.revoke_member(input.membership_operation,&rows.lifecycle,&snap,grant,MembershipPolicy::cto(),now).map_err(|_|INVALID)?,Some(method))
            }else{
                (rows.membership.leave(input.membership_operation,&rows.lifecycle,&snap,if withdraw{LeaveChoice::WithdrawOwnItems}else{LeaveChoice::KeepItems},MembershipPolicy::cto(),now).map_err(|_|INVALID)?,None)
            };
            let fp=OperationIntentFingerprint::from_bytes(binding.param_digest);
            let records=account_ledger.to_record();
            let (kind,outcome,cause,domain_kind,domain_outcome)=if revoke{("revoke","revoked","revoked",MembershipOperationKind::Revoke,MembershipRecordedOutcome::Revoked)}else{("leave","left",if withdraw{"left_withdraw_own_items"}else{"left_keep_items"},MembershipOperationKind::Leave,MembershipRecordedOutcome::Left)};
            if let Some(r)=records.entries.iter().find(|r|r.operation_uuid==input.membership_operation.as_uuid()){
                let history=sl.to_record();let l=history.entries.iter().find(|r|r.operation_uuid==input.lifecycle_operation.as_uuid()).ok_or(INVALID)?;
                let valid:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM app.space_membership_operation_refs WHERE account_id=$1 AND operation_id=$2 AND space_id=$3 AND member_account_id=$4 AND lifecycle_operation_id=$5 AND kind=$6)").bind(a.as_uuid()).bind(input.membership_operation.as_uuid()).bind(input.space.as_uuid()).bind(input.member.as_uuid()).bind(input.lifecycle_operation.as_uuid()).bind(kind).fetch_one(&mut *conn).await?;
                return if valid && r.fingerprint==fp && l.fingerprint==fp && matches!(mout,MembershipOutcome::AlreadyApplied){Ok(())}else{Err(INVALID)};
            }
            let m=current.filter(|c|c.account==input.member).ok_or(INVALID)?;
            let departure=rows.membership.to_record().last_departure().ok_or(INVALID)?;
            if departure.account!=m.account || departure.alias!=m.alias || departure.invite_id!=m.invite_id || departure.join_attempt_id!=m.join_attempt_id{return Err(INVALID);}
            let effects=match mout{MembershipOutcome::Revoked{effects} if revoke=>effects,MembershipOutcome::Left{effects} if !revoke=>effects,_=>return Err(INVALID)};
            let effects=if let Some(proof)=withdraw_proof {
                if effects.first()!=Some(&MembershipEffect::WithdrawOwnItems{member:input.member}){return Err(INVALID)}
                crate::space_fixture_item_deletion::withdraw_own_items_in_departure(conn,&mut rows,&mut sl,&snap,input.membership_operation,proof.observed,proof.until,now).await?;
                &effects[1..]
            }else{effects.as_slice()};
            let cancelled_copy=observe_fixture_member_departure(&mut rows.lifecycle,&mut rows.audit,input.lifecycle_operation,input.member,now).map_err(|_|INVALID)?;
            let expected=[MembershipEffect::ApplyLifecycleMemberDeparture{member:m.account,expected_epoch:rows.lifecycle.epoch(),expected_policy_version:rows.lifecycle.policy_version()},MembershipEffect::ReleaseJoinedSpaceSlot{member:m.account},MembershipEffect::RetireWatermarkAlias{member:m.account,alias:m.alias},MembershipEffect::InvalidateMemberKeyBinding{member:m.account,epoch:input.epoch}];
            if effects!=expected{return Err(INVALID);}
            let assertion=VerifiedOperationRecordAssertion::from_server_verification(a,input.membership_operation.as_uuid(),OperationFamily::Membership,OperationKind::Membership(domain_kind),OperationTarget::Membership{space_id:input.space,member:input.member},revoke.then_some(action),fp,OperationRecordedOutcome::Membership(domain_outcome),Some(rows.membership.generation()));
            if !matches!(account_ledger.record(assertion,now).map_err(|_|INVALID)?,AccountOperationLedgerOutcome::Applied{..}){return Err(INVALID);}
            record_membership_lifecycle(&rows.lifecycle,&mut sl,fp,now).map_err(|_|INVALID)?;
            let ar=account_ledger.to_record();let sr=sl.to_record();
            let ae=ar.entries.last().ok_or(INVALID)?;let se=sr.entries.last().ok_or(INVALID)?;
            let s=input.space.as_uuid();let c=input.member.as_uuid();let t=now.get();let op=input.membership_operation.as_uuid();let lop=input.lifecycle_operation.as_uuid();
            let epoch=i64::from(rows.lifecycle.epoch().get());let policy=i64::try_from(rows.lifecycle.policy_version().get()).map_err(|_|INVALID)?;
            sqlx::query("UPDATE app.spaces SET generation=generation+1,epoch=$2,policy_version=$3,membership_version=membership_version+1,updated_at=to_timestamp($4) WHERE space_id=$1").bind(s).bind(epoch).bind(policy).bind(t).execute(&mut *conn).await?;
            sqlx::query("UPDATE app.space_memberships SET generation=generation+1,last_event_at=to_timestamp($2),current_account_id=NULL,current_joined_at=NULL,current_watermark_alias_id=NULL,current_invite_id=NULL,current_join_attempt_id=NULL,last_departure_account_id=$3,last_departure_watermark_alias_id=$4,last_departure_invite_id=$5,last_departure_join_attempt_id=$6,last_departure_cause=$7,last_departure_at=to_timestamp($2),last_operation_kind=$8,last_operation_id=$9,last_operation_owner_account_id=$10,last_operation_member_account_id=$3,last_operation_device_id=$11,last_operation_invite_id=$5,last_operation_join_attempt_id=$6,last_operation_watermark_alias_id=$4,last_operation_reauth_method=$12,last_operation_leave_choice=$13,last_operation_system_cause=NULL,last_operation_base_epoch=$14,last_operation_base_policy_version=$15,last_operation_expected_epoch=$16,last_operation_expected_policy_version=$17 WHERE space_id=$1").bind(s).bind(t).bind(c).bind(m.alias.as_uuid()).bind(m.invite_id.as_uuid()).bind(m.join_attempt_id.as_uuid()).bind(cause).bind(kind).bind(op).bind(input.owner.as_uuid()).bind(actor.device_id.as_uuid()).bind(method).bind((!revoke).then_some(if withdraw{"withdraw_own_items"}else{"keep_items"})).bind(i64::from(input.epoch.get())).bind(i64::try_from(input.policy_version.get()).map_err(|_|INVALID)?).bind(epoch).bind(policy).execute(&mut *conn).await?;
            sqlx::query("UPDATE app.space_lifecycles SET member_account_id=NULL,recovery_member_present=CASE WHEN phase_kind='recovery_hold' THEN false ELSE recovery_member_present END,transfer_id=CASE WHEN (phase_kind='transfer_waiting' OR (phase_kind='transfer_copying' AND transfer_origin='voluntary' AND transfer_id=$8)) THEN NULL ELSE transfer_id END,transfer_to_member_account_id=CASE WHEN (phase_kind='transfer_waiting' OR (phase_kind='transfer_copying' AND transfer_origin='voluntary' AND transfer_id=$8)) THEN NULL ELSE transfer_to_member_account_id END,transfer_requested_at=CASE WHEN (phase_kind='transfer_waiting' OR (phase_kind='transfer_copying' AND transfer_origin='voluntary' AND transfer_id=$8)) THEN NULL ELSE transfer_requested_at END,copy_started_at=CASE WHEN phase_kind='transfer_copying' AND transfer_id=$8 THEN NULL ELSE copy_started_at END,required_copy_total_bytes=CASE WHEN phase_kind='transfer_copying' AND transfer_id=$8 THEN NULL ELSE required_copy_total_bytes END,transfer_origin=CASE WHEN (phase_kind='transfer_waiting' OR (phase_kind='transfer_copying' AND transfer_origin='voluntary' AND transfer_id=$8)) THEN NULL ELSE transfer_origin END,phase_kind=CASE WHEN (phase_kind='transfer_waiting' OR (phase_kind='transfer_copying' AND transfer_origin='voluntary' AND transfer_id=$8)) THEN 'open' ELSE phase_kind END,epoch=$2,policy_version=$3,generation=$4,last_event_at=to_timestamp($5),last_operation_id=$6,last_operation_kind='member_departed',last_operation_actor_account_id=NULL,last_operation_outcome='applied',last_operation_resulting_policy_version=$3,last_param_member_account_id=$7,last_param_transfer_id=NULL,last_param_expiry_deadline=NULL,last_param_expiry_behavior=NULL,last_param_readiness_available_bytes=NULL,last_param_readiness_required_bytes=NULL,last_param_commit_total_bytes=NULL,last_param_commit_used_after_bytes=NULL,last_param_commit_limit_bytes=NULL,last_param_commit_owned_spaces_before=NULL,last_param_commit_max_owned_spaces=NULL,last_param_cloud_policy_state=NULL,last_param_delete_mode=NULL,last_param_new_deadline=NULL,last_param_within_owned_spaces=NULL,last_param_within_max_owned_spaces=NULL,last_param_within_used_bytes=NULL,last_param_within_limit_bytes=NULL WHERE space_id=$1").bind(s).bind(epoch).bind(policy).bind(i64::try_from(rows.lifecycle.generation()).map_err(|_|INVALID)?).bind(t).bind(lop).bind(c).bind(cancelled_copy.map(duovault_domain::ids::TransferId::as_uuid)).execute(&mut *conn).await?;
            let audit=rows.audit.to_record();let seq=i64::try_from(audit.entries().last().ok_or(INVALID)?.sequence).map_err(|_|INVALID)?;
            sqlx::query("UPDATE app.space_audit_logs SET generation=generation+1,last_sequence=$2,last_occurred_at=to_timestamp($3),last_operation_id=$4,last_operation_recorded_at=to_timestamp($3),last_operation_source_kind='lifecycle',last_operation_entry_kind='member_departed',last_operation_item_id=NULL,last_operation_recovery_deadline=NULL,last_operation_actor_kind='system',last_operation_actor_account_id=NULL,last_operation_sequence=$2,last_operation_migration_mode=NULL,last_operation_aborter=NULL,last_operation_cleanup_kind=NULL,last_operation_failure_cause=NULL,last_operation_authorization_lost_side=NULL WHERE space_id=$1").bind(s).bind(seq).bind(t).bind(lop).execute(&mut *conn).await?;
            sqlx::query("INSERT INTO app.space_audit_log_entries(space_id,sequence,source_kind,source_operation_id,kind,actor_kind,occurred_at) VALUES($1,$2,'lifecycle',$3,'member_departed','system',to_timestamp($4))").bind(s).bind(seq).bind(lop).bind(t).execute(&mut *conn).await?;
            sqlx::query("INSERT INTO app.account_operation_ledger_entries(account_id,operation_id,sequence,fingerprint,family,kind,outcome,resulting_generation,recorded_at) VALUES($1,$2,$3,$4,'membership',$5,$6,$7,to_timestamp($8))").bind(a.as_uuid()).bind(op).bind(i64::try_from(ae.sequence).map_err(|_|INVALID)?).bind(ae.fingerprint.as_bytes().as_slice()).bind(kind).bind(outcome).bind(ae.resulting_generation.map(i64::try_from).transpose().map_err(|_|INVALID)?).bind(t).execute(&mut *conn).await?;
            sqlx::query("UPDATE app.account_operation_ledgers SET generation=generation+1,entry_count=entry_count+1,next_sequence=next_sequence+1,updated_at=to_timestamp($2) WHERE account_id=$1").bind(a.as_uuid()).bind(t).execute(&mut *conn).await?;
            sqlx::query("INSERT INTO app.space_operation_ledger_entries(space_id,operation_id,sequence,fingerprint,family,kind,outcome,resulting_generation,recorded_at) VALUES($1,$2,$3,$4,'lifecycle','member_departed','applied',$5,to_timestamp($6))").bind(s).bind(lop).bind(i64::try_from(se.sequence).map_err(|_|INVALID)?).bind(se.fingerprint.as_bytes().as_slice()).bind(i64::try_from(se.resulting_generation).map_err(|_|INVALID)?).bind(t).execute(&mut *conn).await?;
            sqlx::query("UPDATE app.space_operation_ledgers SET generation=generation+1,entry_count=entry_count+1,next_sequence=next_sequence+1,updated_at=to_timestamp($2) WHERE space_id=$1").bind(s).bind(t).execute(&mut *conn).await?;
            sqlx::query("INSERT INTO app.space_membership_operation_refs(account_id,operation_id,space_id,member_account_id,lifecycle_operation_id,kind) VALUES($1,$2,$3,$4,$5,$6)").bind(a.as_uuid()).bind(op).bind(s).bind(c).bind(lop).bind(kind).execute(&mut *conn).await?;
            if let Some(transfer_id)=cancelled_copy {crate::space_fixture_transfer_copy::cancel_copy_rows(conn,transfer_id,now).await?;}
            sqlx::query("UPDATE app.leases SET state='revoked',generation=generation+1,end_reason_code='membership_unavailable',updated_at=to_timestamp($2) WHERE space_id=$1 AND state='active'").bind(s).bind(t).execute(&mut *conn).await?;
            let fence=crate::space_fixture_read_ledger::live_fence(conn,input.space).await?;
            crate::space_fixture_read_revocation_debt::mark_revoked_or_debt(conn,input.member,duovault_domain::access_ticket::RevocationScope::Member{space_id:input.space},fence,crate::space_fixture_read_revocation_debt::RevocationSource::Membership{actor:a,operation:input.membership_operation,lifecycle:input.lifecycle_operation},now).await?;
            Ok(())
        }).await?;
        tx.commit().await?;
        Ok(())
    }
}
