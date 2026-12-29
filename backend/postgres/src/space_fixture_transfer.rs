//! Disposable ownership-transfer waiting/cancel adapter. No fake copy,
//! ownership change, source deletion, or provider credentials.
use crate::{
    PgStore, StoreError,
    device_registry_fixture::{
        FixtureVerifiedDevice, account_snapshot, current_bound_session, db_now,
    },
    space_fixture_ledger::space_ledger,
    space_fixture_lifecycle::lock_lifecycle_participants,
    space_fixture_lifecycle_notice::enqueue_space_fixture_notice,
    space_fixture_membership_read::{lifecycle_label, load},
};
use duovault_domain::{
    ids::{AccountId, LifecycleOperationId, SpaceId, TransferId},
    lease::{AccountState, DeviceState, MembershipState, PolicyVersion},
    lifecycle::{
        LifecycleOperationKind, LifecyclePhase, LifecycleSnapshot, SensitiveOperationKind,
        TransitionOutcome,
    },
    operation_ledger::OperationIntentFingerprint,
    permission::{DeviceContext, MemberPermissions},
    pg17_space_fixture::transfer::record_fixture_transfer_waiting,
    sensitive_action::{
        AccountRestriction, DeviceTrustState, SensitiveAction, SensitiveActionContext,
        SensitiveActionPolicy, SensitiveGrantBinding, SessionAuthentication,
        VerifiedReauthentication, authorize_sensitive_action,
    },
    space::{Epoch, Role},
};
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, Row};
const INVALID: StoreError = StoreError::InvalidStoredState;

#[derive(Clone, Copy)]
pub struct FixtureTransferOperation {
    pub space: SpaceId,
    pub operation: LifecycleOperationId,
    pub transfer: TransferId,
    pub recipient: AccountId,
    pub epoch: Epoch,
    pub policy_version: PolicyVersion,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FixtureTransferMutation {
    Waiting,
    Cancelled,
}

/// Connection presence is not provider free-space evidence. This fixture
/// intentionally has no Ready result until a real fake-provider capacity
/// assertion and copy registry exist.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FixtureTransferReadiness {
    NotConnected,
    ConnectedCapacityUnknown,
}

/// Bind the owner grant or journalled cancellation to this exact operation
/// and verified device session. Never derive a recipient grant from owner.
#[must_use]
pub fn fixture_transfer_binding(
    actor: FixtureVerifiedDevice,
    input: FixtureTransferOperation,
    cancel: bool,
) -> SensitiveGrantBinding {
    let mut params = Sha256::new();
    params.update(b"dev-space-transfer-waiting-params-v1\0");
    params.update([u8::from(cancel)]);
    for id in [
        actor.expected.account_id.as_uuid(),
        actor.device_id.as_uuid(),
        input.space.as_uuid(),
        input.operation.as_uuid(),
        input.transfer.as_uuid(),
        input.recipient.as_uuid(),
    ] {
        params.update(id.as_bytes());
    }
    let mut fence = Sha256::new();
    fence.update(b"dev-space-transfer-waiting-fence-v1\0");
    fence.update(input.epoch.get().to_be_bytes());
    fence.update(input.policy_version.get().to_be_bytes());
    fence.update(actor.expected.generation.to_be_bytes());
    let mut audience = Sha256::new();
    audience.update(b"dev-space-transfer-waiting-audience-v1\0");
    audience.update(actor.session_id.as_bytes());
    SensitiveGrantBinding {
        param_digest: params.finalize().into(),
        fence_digest: fence.finalize().into(),
        audience_digest: audience.finalize().into(),
        digest_version: SensitiveGrantBinding::SUPPORTED_DIGEST_VERSION,
    }
}

fn i(v: u64) -> Result<i64, StoreError> {
    i64::try_from(v).map_err(|_| INVALID)
}

async fn mutate(
    conn: &mut PgConnection,
    actor: FixtureVerifiedDevice,
    input: FixtureTransferOperation,
    reauth: Option<VerifiedReauthentication>,
) -> Result<FixtureTransferMutation, StoreError> {
    // Check an unlocked relational hint before locking other accounts;
    // then recheck under the canonical participant / quota / Space locks.
    let related:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM app.spaces s JOIN app.space_memberships m USING(space_id) WHERE s.space_id=$1 AND s.owner_account_id=$2 AND m.current_account_id=$3)")
        .bind(input.space.as_uuid()).bind(actor.expected.account_id.as_uuid()).bind(input.recipient.as_uuid()).fetch_one(&mut *conn).await?;
    if !related || input.recipient == actor.expected.account_id {
        return Err(INVALID);
    }
    let row = lock_lifecycle_participants(conn, input.space).await?;
    if reauth.is_some() {
        crate::space_fixture_security::require_no_security_fence(conn, input.space).await?;
    }
    if row.owner != actor.expected.account_id || row.member != Some(input.recipient) {
        return Err(INVALID);
    }
    let at = db_now(conn).await?;
    let registry = crate::device_registry_read::load_locked(conn, &actor.expected, at).await?;
    let (authority, identity) = account_snapshot(conn, &actor.expected).await?;
    let (session, now) = current_bound_session(conn, &registry, actor, identity).await?;
    if registry.trust_state(Some(actor.device_id)) != DeviceTrustState::TrustedPrimary {
        return Err(INVALID);
    }
    let mut rows = load(conn, input.space, row.owner, now).await?;
    if rows.lifecycle.epoch() != input.epoch
        || rows.lifecycle.policy_version() != input.policy_version
    {
        return Err(INVALID);
    }
    let p=sqlx::query("SELECT member_can_view,member_can_add,member_can_delete_own_items,member_can_delete_space FROM app.space_configurations WHERE space_id=$1")
        .bind(input.space.as_uuid()).fetch_one(&mut *conn).await?;
    let snap = LifecycleSnapshot {
        space_id: input.space,
        actor: actor.expected.account_id,
        device_id: actor.device_id,
        account: authority.account_state,
        membership: MembershipState::Active(Role::Owner),
        member_permissions: MemberPermissions {
            can_view: p.try_get("member_can_view")?,
            can_add: p.try_get("member_can_add")?,
            can_delete_own_items: p.try_get("member_can_delete_own_items")?,
            can_delete_space: p.try_get("member_can_delete_space")?,
        },
        device: DeviceState::Active(DeviceContext::Primary),
        expected_owner: row.owner,
        expected_member: row.member,
        epoch: input.epoch,
        policy_version: input.policy_version,
        restriction: authority.restriction,
    };
    let mut ledger = space_ledger(conn, input.space, row.owner).await?;
    let cancel = reauth.is_none();
    let copying = matches!(
        rows.lifecycle.phase(),
        LifecyclePhase::TransferCopying { .. }
    );
    let binding = fixture_transfer_binding(actor, input, cancel);
    let fp = OperationIntentFingerprint::from_bytes(binding.param_digest);
    let (label, expected, transition) = if let Some(reauth) = reauth {
        if reauth.binding() != binding
            || reauth.operation_id().as_uuid() != input.operation.as_uuid()
        {
            return Err(INVALID);
        }
        let action = SensitiveAction::TransferOwnership {
            space: input.space,
            recipient: input.recipient,
        };
        let grant = authorize_sensitive_action(
            SensitiveActionContext {
                account_id: actor.expected.account_id,
                account_state: authority.account_state,
                device_id: Some(actor.device_id),
                device_trust: registry.trust_state(Some(actor.device_id)),
                session_authentication: SessionAuthentication::TrustedDevice,
                restriction: authority.restriction,
            },
            action,
            Some(reauth),
            SensitiveActionPolicy::cto(),
            now,
        )
        .map_err(|_| INVALID)?;
        if !grant.is_bound_to_session(session) || !grant.obligations().is_empty() {
            return Err(INVALID);
        }
        let evidence = grant
            .into_lifecycle_evidence(SensitiveOperationKind::TransferOwnership, input.space, now)
            .map_err(|_| INVALID)?;
        let transition = rows
            .lifecycle
            .request_transfer(&snap, input.operation, input.transfer, &evidence, now)
            .map_err(|_| INVALID)?;
        (
            "request_transfer",
            FixtureTransferMutation::Waiting,
            transition,
        )
    } else {
        // Never allow this restricted adapter to cancel a copy it cannot
        // safely clean up. Cancel from waiting, or exact recorded retry.
        let prior = rows.lifecycle.to_record().last_operation();
        match rows.lifecycle.phase() {
            LifecyclePhase::TransferWaiting { transfer }
            | LifecyclePhase::TransferCopying {
                transfer,
                origin: duovault_domain::lifecycle::TransferOrigin::Voluntary,
                ..
            } if transfer.id == input.transfer && transfer.to_member == input.recipient => {}
            LifecyclePhase::Open
                if prior.is_some_and(|last| {
                    last.id == input.operation
                        && last.kind == LifecycleOperationKind::CancelTransfer
                }) => {}
            _ => return Err(INVALID),
        }
        let transition = rows
            .lifecycle
            .cancel_transfer(&snap, input.operation, now)
            .map_err(|_| INVALID)?;
        (
            "cancel_transfer",
            FixtureTransferMutation::Cancelled,
            transition,
        )
    };
    let s = input.space.as_uuid();
    if matches!(transition, TransitionOutcome::AlreadyApplied) {
        let e = ledger
            .to_record()
            .entries
            .into_iter()
            .find(|e| e.operation_uuid == input.operation.as_uuid())
            .ok_or(INVALID)?;
        let recorded:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM app.space_fixture_transfer_refs WHERE space_id=$1 AND operation_id=$2 AND transfer_id=$3 AND recipient_account_id=$4 AND actor_account_id=$5 AND kind=$6)")
            .bind(s).bind(input.operation.as_uuid()).bind(input.transfer.as_uuid()).bind(input.recipient.as_uuid()).bind(actor.expected.account_id.as_uuid()).bind(label).fetch_one(conn).await?;
        if e.fingerprint != fp || !recorded {
            return Err(INVALID);
        }
        return Ok(expected);
    }
    record_fixture_transfer_waiting(
        &rows.lifecycle,
        &mut ledger,
        &mut rows.audit,
        input.operation,
        input.recipient,
        fp,
        &transition,
        now,
    )
    .map_err(|_| INVALID)?;
    let l = rows.lifecycle.to_record();
    let generation = i(l.generation())?;
    // Waiting and its cancellation have no epoch / policy / membership
    // change. An unexpected domain change is a programming error.
    if l.epoch() != input.epoch
        || (!copying && l.policy_version() != input.policy_version)
        || l.owner() != row.owner
        || l.member() != row.member
    {
        return Err(INVALID);
    }
    let (phase, transfer, recipient, requested, last_param) = match l.phase() {
        LifecyclePhase::TransferWaiting { transfer } => (
            "transfer_waiting",
            Some(transfer.id.as_uuid()),
            Some(transfer.to_member.as_uuid()),
            Some(transfer.requested_at.get()),
            Some(transfer.id.as_uuid()),
        ),
        LifecyclePhase::Open => ("open", None, None, None, None),
        _ => return Err(INVALID),
    };
    let at = now.get();
    // Every actual request/cancel changes the write-authority lifecycle
    // even if the native policy version remains unchanged. 0051's guarded
    // nonmanifest head update advances upload_state_version permanently.
    // Exact replay returned above and never reaches this transition.
    {
        let n=sqlx::query("UPDATE app.spaces SET generation=generation+1,policy_version=$2,updated_at=to_timestamp($3) WHERE space_id=$1 AND policy_version=$4").bind(s).bind(i(l.policy_version().get())?).bind(at).bind(i(input.policy_version.get())?).execute(&mut *conn).await?.rows_affected();
        if n != 1 {
            return Err(INVALID);
        }
    }
    sqlx::query("UPDATE app.space_lifecycles SET phase_kind=$2,transfer_id=$3,transfer_to_member_account_id=$4,transfer_requested_at=to_timestamp($5),transfer_origin=NULL,copy_started_at=NULL,required_copy_total_bytes=NULL,last_param_readiness_available_bytes=NULL,last_param_readiness_required_bytes=NULL,policy_version=$11,generation=$6,last_event_at=to_timestamp($7),last_operation_id=$8,last_operation_kind=$9,last_operation_actor_account_id=$10,last_operation_outcome='applied',last_operation_resulting_policy_version=$11,last_param_transfer_id=$12,last_param_delete_mode=NULL,last_param_new_deadline=NULL,last_param_member_account_id=NULL,last_param_expiry_deadline=NULL,last_param_expiry_behavior=NULL,last_param_cloud_policy_state=NULL WHERE space_id=$1")
        .bind(s).bind(phase).bind(transfer).bind(recipient).bind(requested).bind(generation).bind(at).bind(input.operation.as_uuid()).bind(label).bind(actor.expected.account_id.as_uuid()).bind(i(l.policy_version().get())?).bind(last_param).execute(&mut *conn).await?;
    if copying {
        crate::space_fixture_transfer_copy::cancel_copy_rows(conn, input.transfer, now).await?;
    }
    let e = ledger.to_record().entries.pop().ok_or(INVALID)?;
    sqlx::query("INSERT INTO app.space_operation_ledger_entries(space_id,operation_id,sequence,fingerprint,family,kind,outcome,resulting_generation,recorded_at) VALUES($1,$2,$3,$4,'lifecycle',$5,'applied',$6,to_timestamp($7))")
        .bind(s).bind(input.operation.as_uuid()).bind(i(e.sequence)?).bind(e.fingerprint.as_bytes().as_slice()).bind(label).bind(generation).bind(at).execute(&mut *conn).await?;
    sqlx::query("UPDATE app.space_operation_ledgers SET generation=generation+1,entry_count=entry_count+1,next_sequence=next_sequence+1,updated_at=to_timestamp($2) WHERE space_id=$1").bind(s).bind(at).execute(&mut *conn).await?;
    sqlx::query("INSERT INTO app.space_fixture_transfer_refs(space_id,operation_id,transfer_id,recipient_account_id,actor_account_id,kind) VALUES($1,$2,$3,$4,$5,$6)")
        .bind(s).bind(input.operation.as_uuid()).bind(input.transfer.as_uuid()).bind(input.recipient.as_uuid()).bind(actor.expected.account_id.as_uuid()).bind(label).execute(&mut *conn).await?;
    let a = rows.audit.to_record();
    let entry = a.entries().last().ok_or(INVALID)?;
    let duovault_domain::space_audit_log::SpaceAuditKind::Lifecycle(event) = entry.kind else {
        return Err(INVALID);
    };
    let name = lifecycle_label(event);
    let seq = i(entry.sequence)?;
    sqlx::query("UPDATE app.space_audit_logs SET generation=generation+1,last_sequence=$2,last_occurred_at=to_timestamp($3),last_operation_id=$4,last_operation_recorded_at=to_timestamp($3),last_operation_source_kind='lifecycle',last_operation_entry_kind=$5,last_operation_item_id=NULL,last_operation_actor_kind='account',last_operation_actor_account_id=$6,last_operation_recovery_deadline=NULL,last_operation_sequence=$2,last_operation_migration_mode=NULL,last_operation_aborter=NULL,last_operation_cleanup_kind=NULL,last_operation_failure_cause=NULL,last_operation_authorization_lost_side=NULL WHERE space_id=$1")
        .bind(s).bind(seq).bind(at).bind(input.operation.as_uuid()).bind(name).bind(actor.expected.account_id.as_uuid()).execute(&mut *conn).await?;
    sqlx::query("INSERT INTO app.space_audit_log_entries(space_id,sequence,source_kind,source_operation_id,kind,actor_kind,actor_account_id,occurred_at) VALUES($1,$2,'lifecycle',$3,$4,'account',$5,to_timestamp($6))")
        .bind(s).bind(seq).bind(input.operation.as_uuid()).bind(name).bind(actor.expected.account_id.as_uuid()).bind(at).execute(&mut *conn).await?;
    enqueue_space_fixture_notice(
        conn,
        input.space,
        input.operation.as_uuid(),
        "lifecycle",
        "member",
        name,
        input.recipient,
        now,
    )
    .await?;
    Ok(expected)
}

impl PgStore {
    /// Check only the current recipient's connected-cloud fact while the
    /// requested transfer remains waiting. No write permission or copy
    /// authorization is minted, even for an empty Space.
    /// # Errors
    /// Stale or unauthorized device, session, recipient or transfer.
    pub async fn observe_fake_space_transfer_readiness(
        &self,
        actor: FixtureVerifiedDevice,
        input: FixtureTransferOperation,
    ) -> Result<FixtureTransferReadiness, StoreError> {
        let mut tx = self.begin().await?;
        let result=tx.run(async|conn|{
            let related:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM app.space_memberships WHERE space_id=$1 AND current_account_id=$2)")
                .bind(input.space.as_uuid()).bind(actor.expected.account_id.as_uuid()).fetch_one(&mut *conn).await?;
            if !related||actor.expected.account_id!=input.recipient{return Err(INVALID)}
            let row=lock_lifecycle_participants(conn,input.space).await?;
            crate::space_fixture_security::require_no_security_fence(conn,input.space).await?;
            if row.member!=Some(input.recipient){return Err(INVALID)}
            let at=db_now(conn).await?;
            let registry=crate::device_registry_read::load_locked(conn,&actor.expected,at).await?;
            let (authority,identity)=account_snapshot(conn,&actor.expected).await?;
            let (_,now)=current_bound_session(conn,&registry,actor,identity).await?;
            if registry.trust_state(Some(actor.device_id))!=DeviceTrustState::TrustedPrimary||
               authority.account_state!=AccountState::Active||
               authority.restriction!=AccountRestriction::None{return Err(INVALID)}
            let rows=load(conn,input.space,row.owner,now).await?;
            if rows.lifecycle.epoch()!=input.epoch||rows.lifecycle.policy_version()!=input.policy_version{return Err(INVALID)}
            if rows.lifecycle.effective_status()!=Some(duovault_domain::status::SpaceStatus::Active){return Err(INVALID)}
            match rows.lifecycle.phase(){
                LifecyclePhase::TransferWaiting{transfer} if transfer.id==input.transfer&&transfer.to_member==input.recipient=>{},
                _=>return Err(INVALID),
            }
            // Only account-owned connection presence is read from the DB;
            // availability requires an independent provider measurement.
            let connected:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM app.account_cloud_connections WHERE owner_account_id=$1 AND state_kind='connected')")
                .bind(input.recipient.as_uuid()).fetch_one(conn).await?;
            Ok(if connected{FixtureTransferReadiness::ConnectedCapacityUnknown}else{FixtureTransferReadiness::NotConnected})
        }).await?;
        tx.commit().await?;
        Ok(result)
    }

    /// Fixture owner requests voluntary ownership transfer to current member.
    /// No copy or ownership change follows this operation automatically.
    /// # Errors
    /// Stale/invalid proof, prerequisite, aggregate/DB/ledger refusal.
    pub async fn request_fake_space_transfer(
        &self,
        actor: FixtureVerifiedDevice,
        input: FixtureTransferOperation,
        reauth: VerifiedReauthentication,
    ) -> Result<FixtureTransferMutation, StoreError> {
        let mut tx = self.begin().await?;
        let result = tx
            .run(async |conn| mutate(conn, actor, input, Some(reauth)).await)
            .await?;
        tx.commit().await?;
        Ok(result)
    }
    /// Disposable PG fixture composition of two independently authorized
    /// native transitions in ONE transaction. No arbitrary operation or
    /// authority is added: recipient and transfer are identical and exact.
    /// # Errors
    /// Stale proof, wrong scope, replay, or any native/DB refusal.
    pub async fn request_cancel_fake_space_transfer_atomic(
        &self,
        actor: FixtureVerifiedDevice,
        request: FixtureTransferOperation,
        cancel: FixtureTransferOperation,
        reauth: VerifiedReauthentication,
    ) -> Result<(), StoreError> {
        if request.space != cancel.space
            || request.transfer != cancel.transfer
            || request.recipient != cancel.recipient
            || request.epoch != cancel.epoch
            || request.policy_version != cancel.policy_version
            || request.operation == cancel.operation
        {
            return Err(INVALID);
        }
        let mut tx = self.begin().await?;
        tx.run(async |conn| {
            if mutate(conn, actor, request, Some(reauth)).await? != FixtureTransferMutation::Waiting
            {
                return Err(INVALID);
            }
            if mutate(conn, actor, cancel, None).await? != FixtureTransferMutation::Cancelled {
                return Err(INVALID);
            }
            Ok(())
        })
        .await?;
        tx.commit().await
    }
    /// Fixture owner cancels a waiting voluntary transfer from primary
    /// device. Does not grant authority over any copy or provider object.
    /// # Errors
    /// Invalid/stale actor, phase, target, aggregate or DB refusal.
    pub async fn cancel_fake_space_transfer(
        &self,
        actor: FixtureVerifiedDevice,
        input: FixtureTransferOperation,
    ) -> Result<FixtureTransferMutation, StoreError> {
        let mut tx = self.begin().await?;
        let result = tx
            .run(async |conn| mutate(conn, actor, input, None).await)
            .await?;
        tx.commit().await?;
        Ok(result)
    }
}
