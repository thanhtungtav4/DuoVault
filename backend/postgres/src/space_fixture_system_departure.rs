//! Compound, internal-only system membership departure for actual Space
//! recover/delete/transfer commit. No account impersonation: affected member and device are
//! independent locked DB facts, not user-supplied authorization.
use crate::{
    StoreError, device_registry_fixture::account_snapshot,
    space_fixture_lifecycle_notice::enqueue_space_fixture_notice,
    space_fixture_membership_read::MembershipStateRows,
};
use duovault_domain::{
    device_registry::ExpectedDeviceBinding,
    ids::{AccountId, DeviceId, LifecycleOperationId, MembershipOperationId, SpaceId},
    invite::UnixSeconds,
    lease::{AccountState, DeviceState, MembershipState},
    lifecycle::LifecycleSnapshot,
    membership::{
        DepartureCause, LeaveChoice, MembershipEffect, MembershipOperationFingerprint,
        MembershipOutcome, MembershipPolicy, SpaceMembership, SystemDepartureCause,
    },
    operation_ledger::OperationIntentFingerprint,
    permission::{DeviceContext, MemberPermissions},
    pg17_space_fixture::{
        observe_fixture_member_departure, record_membership_lifecycle,
        system_departure::record_fixture_system_departure,
    },
    space::Role,
    space_operation_ledger::SpaceOperationLedger,
};
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, Row};
const INVALID: StoreError = StoreError::InvalidStoredState;

pub(crate) struct FixtureSystemDeparture {
    pub(crate) member: AccountId,
    operation: MembershipOperationId,
    lifecycle_op: LifecycleOperationId,
    cause: SystemDepartureCause,
}
fn cause_name(cause: SystemDepartureCause) -> Result<&'static str, StoreError> {
    match cause {
        SystemDepartureCause::SpaceRecoveredAfterDeletion => Ok("space_recovered_after_deletion"),
        SystemDepartureCause::SpaceDeleted => Ok("space_deleted"),
        SystemDepartureCause::OwnershipTransferCommitted => Ok("ownership_transfer_committed"),
        _ => Err(INVALID),
    }
}
fn kind_name(cause: SystemDepartureCause) -> Result<&'static str, StoreError> {
    match cause {
        SystemDepartureCause::SpaceRecoveredAfterDeletion => {
            Ok("system_departure_space_recovered_after_deletion")
        }
        SystemDepartureCause::SpaceDeleted => Ok("system_departure_space_deleted"),
        SystemDepartureCause::OwnershipTransferCommitted => {
            Ok("system_departure_ownership_transfer_committed")
        }
        _ => Err(INVALID),
    }
}
fn map_cause(s: &str) -> Result<SystemDepartureCause, StoreError> {
    match s {
        "space_recovered_after_deletion" => Ok(SystemDepartureCause::SpaceRecoveredAfterDeletion),
        "space_deleted" => Ok(SystemDepartureCause::SpaceDeleted),
        "ownership_transfer_committed" => Ok(SystemDepartureCause::OwnershipTransferCommitted),
        _ => Err(INVALID),
    }
}
fn i(n: u64) -> Result<i64, StoreError> {
    i64::try_from(n).map_err(|_| INVALID)
}
impl FixtureSystemDeparture {
    pub(crate) fn paired_lifecycle_fingerprint(
        &self,
        original: OperationIntentFingerprint,
    ) -> Result<OperationIntentFingerprint, StoreError> {
        let mut h = Sha256::new();
        h.update(b"dev-paired-lifecycle-departure-v1\0");
        h.update(original.as_bytes());
        h.update(self.operation.as_uuid().as_bytes());
        h.update(self.lifecycle_op.as_uuid().as_bytes());
        h.update(self.member.as_uuid().as_bytes());
        h.update(cause_name(self.cause)?.as_bytes());
        Ok(OperationIntentFingerprint::from_bytes(h.finalize().into()))
    }
}

/// A replay of the actual causal lifecycle operation reconstructs its
/// fingerprint from permanent sidecar, never pretends that a new affected
/// member is the old target.
pub(crate) async fn existing_system_departure_fingerprint(
    conn: &mut PgConnection,
    space: SpaceId,
    lifecycle_op: LifecycleOperationId,
    original: OperationIntentFingerprint,
) -> Result<OperationIntentFingerprint, StoreError> {
    let Some(r)=sqlx::query("SELECT operation_id,member_account_id,cause FROM app.space_fixture_system_departure_refs WHERE space_id=$1 AND lifecycle_operation_id=$2").bind(space.as_uuid()).bind(lifecycle_op.as_uuid()).fetch_optional(conn).await? else{return Ok(original)};
    let stage = FixtureSystemDeparture {
        member: AccountId::from_uuid(r.try_get("member_account_id")?).ok_or(INVALID)?,
        operation: MembershipOperationId::from_uuid(r.try_get("operation_id")?).ok_or(INVALID)?,
        lifecycle_op,
        cause: map_cause(r.try_get::<String, _>("cause")?.as_str())?,
    };
    stage.paired_lifecycle_fingerprint(original)
}

/// Stage a system departure from exact pretransition domain lifecycle.
/// Caller must already hold all participant registry heads and Space
/// lock. The system membership ledger receipt is written first, then the
/// actual cause lifecycle mutation, then persist_system_departure. A failure
/// on any later step rolls the entire transaction back.
pub(crate) async fn prepare_system_departure(
    conn: &mut PgConnection,
    rows: &mut MembershipStateRows,
    ledger: &mut SpaceOperationLedger,
    cause: SystemDepartureCause,
    lifecycle_op: LifecycleOperationId,
    now: UnixSeconds,
) -> Result<Option<FixtureSystemDeparture>, StoreError> {
    let Some(current) = rows.membership.current_member() else {
        if rows.lifecycle.member().is_some() {
            return Err(INVALID);
        }
        return Ok(None);
    };
    if rows.lifecycle.member() != Some(current.account) {
        return Err(INVALID);
    }
    let c = cause_name(cause)?;
    let (member, space) = (current.account, rows.lifecycle.space_id());
    let r=sqlx::query("SELECT r.generation,r.primary_device_id,d.status FROM app.account_device_registries r JOIN app.account_devices d ON d.account_id=r.account_id AND d.device_id=r.primary_device_id WHERE r.account_id=$1 FOR SHARE OF d").bind(member.as_uuid()).fetch_optional(&mut *conn).await?.ok_or(INVALID)?;
    let device = DeviceId::from_uuid(r.try_get("primary_device_id")?).ok_or(INVALID)?;
    let expected = ExpectedDeviceBinding {
        account_id: member,
        generation: u64::try_from(r.try_get::<i64, _>("generation")?).map_err(|_| INVALID)?,
        primary_device_id: device,
    };
    let (authority, _) = account_snapshot(conn, &expected).await?;
    if authority.account_state == AccountState::Unknown {
        return Err(INVALID);
    }
    let device_state = match r.try_get::<String, _>("status")?.as_str() {
        "active" => DeviceState::Active(DeviceContext::Primary),
        "revoked" => DeviceState::Revoked,
        _ => return Err(INVALID),
    };
    let p=sqlx::query("SELECT member_can_view,member_can_add,member_can_delete_own_items,member_can_delete_space FROM app.space_configurations WHERE space_id=$1").bind(space.as_uuid()).fetch_one(&mut *conn).await?;
    let snapshot = LifecycleSnapshot {
        space_id: space,
        actor: member,
        device_id: device,
        account: authority.account_state,
        membership: MembershipState::Active(Role::Member),
        member_permissions: MemberPermissions {
            can_view: p.try_get("member_can_view")?,
            can_add: p.try_get("member_can_add")?,
            can_delete_own_items: p.try_get("member_can_delete_own_items")?,
            can_delete_space: p.try_get("member_can_delete_space")?,
        },
        device: device_state,
        expected_owner: rows.lifecycle.owner(),
        expected_member: Some(member),
        epoch: rows.lifecycle.epoch(),
        policy_version: rows.lifecycle.policy_version(),
        restriction: authority.restriction,
    };
    let operation = MembershipOperationId::new();
    let result = rows
        .membership
        .observe_system_departure(
            operation,
            &rows.lifecycle,
            &snapshot,
            cause,
            LeaveChoice::KeepItems,
            MembershipPolicy::cto(),
            now,
        )
        .map_err(|_| INVALID)?;
    let expected_effects = [
        MembershipEffect::ReleaseJoinedSpaceSlot { member },
        MembershipEffect::RetireWatermarkAlias {
            member,
            alias: current.alias,
        },
        MembershipEffect::InvalidateMemberKeyBinding {
            member,
            epoch: snapshot.epoch,
        },
    ];
    if !matches!(result,MembershipOutcome::SystemDepartureRecorded{effects} if effects.as_slice()==expected_effects)
    {
        return Err(INVALID);
    }
    let mut h = Sha256::new();
    h.update(b"dev-system-departure-intent-v1\0");
    for id in [
        space.as_uuid(),
        member.as_uuid(),
        current.alias.as_uuid(),
        current.invite_id.as_uuid(),
        current.join_attempt_id.as_uuid(),
        operation.as_uuid(),
        lifecycle_op.as_uuid(),
    ] {
        h.update(id.as_bytes());
    }
    h.update(c.as_bytes());
    let fp = OperationIntentFingerprint::from_bytes(h.finalize().into());
    record_fixture_system_departure(&rows.membership, ledger, fp, now).map_err(|_| INVALID)?;
    let rec = ledger.to_record();
    let last = rec.entries.last().ok_or(INVALID)?;
    let s = space.as_uuid();
    let at = now.get();
    sqlx::query("INSERT INTO app.space_operation_ledger_entries(space_id,operation_id,sequence,fingerprint,family,kind,outcome,resulting_generation,recorded_at) VALUES($1,$2,$3,$4,'membership_system_departure',$5,'system_departure_recorded',$6,to_timestamp($7))")
        .bind(s).bind(operation.as_uuid()).bind(i(last.sequence)?).bind(last.fingerprint.as_bytes().as_slice()).bind(kind_name(cause)?).bind(i(rows.membership.generation())?).bind(at).execute(&mut *conn).await?;
    sqlx::query("UPDATE app.space_operation_ledgers SET generation=generation+1,entry_count=entry_count+1,next_sequence=next_sequence+1,updated_at=to_timestamp($2) WHERE space_id=$1")
        .bind(s).bind(at).execute(conn).await?;
    Ok(Some(FixtureSystemDeparture {
        member,
        operation,
        lifecycle_op,
        cause,
    }))
}

/// Persist the actual domain membership removal only after the actual
/// causal lifecycle mutation+receipt advanced the live epoch/policy and
/// membership version. Durable ref proves paired immutable operations.
pub(crate) async fn persist_system_departure(
    conn: &mut PgConnection,
    membership: &SpaceMembership,
    stage: &FixtureSystemDeparture,
    now: UnixSeconds,
) -> Result<(), StoreError> {
    let last = membership.last_operation().ok_or(INVALID)?;
    let MembershipOperationFingerprint::SystemDeparture {
        owner,
        member,
        member_device_id,
        cause,
        choice: LeaveChoice::KeepItems,
        invite_id,
        join_attempt_id,
        alias,
        base_epoch,
        base_policy_version,
        expected_epoch,
        expected_policy_version,
    } = last.fingerprint
    else {
        return Err(INVALID);
    };
    if stage.operation != last.id
        || stage.member != member
        || stage.cause != cause
        || last.recorded_at != now
        || membership.current_member().is_some()
        || membership
            .to_record()
            .last_departure()
            .is_none_or(|d| d.account != member || d.cause != DepartureCause::System(cause))
    {
        return Err(INVALID);
    }
    let expected_owner = if cause == SystemDepartureCause::OwnershipTransferCommitted {
        member
    } else {
        owner
    };
    let s = membership.space_id().as_uuid();
    let at = now.get();
    let valid:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM app.spaces s JOIN app.space_lifecycles l USING(space_id) WHERE s.space_id=$1 AND s.owner_account_id=$2 AND l.owner_account_id=$2 AND l.member_account_id IS NULL AND s.epoch=$3 AND l.epoch=$3 AND s.policy_version=$4 AND l.policy_version=$4 AND s.membership_version=$5)")
        .bind(s).bind(expected_owner.as_uuid()).bind(i64::from(expected_epoch.get())).bind(i(expected_policy_version.get())?).bind(i(membership.generation())?).fetch_one(&mut *conn).await?;
    if !valid {
        return Err(INVALID);
    }
    let n=sqlx::query("UPDATE app.space_memberships SET generation=$2,last_event_at=to_timestamp($3),current_account_id=NULL,current_joined_at=NULL,current_watermark_alias_id=NULL,current_invite_id=NULL,current_join_attempt_id=NULL,last_departure_account_id=$4,last_departure_watermark_alias_id=$5,last_departure_invite_id=$6,last_departure_join_attempt_id=$7,last_departure_cause=$8,last_departure_at=to_timestamp($3),last_operation_kind='system_departure',last_operation_id=$9,last_operation_owner_account_id=$10,last_operation_member_account_id=$4,last_operation_device_id=$11,last_operation_invite_id=$6,last_operation_join_attempt_id=$7,last_operation_watermark_alias_id=$5,last_operation_reauth_method=NULL,last_operation_leave_choice='keep_items',last_operation_system_cause=$12,last_operation_base_epoch=$13,last_operation_base_policy_version=$14,last_operation_expected_epoch=$15,last_operation_expected_policy_version=$16 WHERE space_id=$1 AND current_account_id=$4 AND generation=$2-1")
        .bind(s).bind(i(membership.generation())?).bind(at).bind(member.as_uuid()).bind(alias.as_uuid()).bind(invite_id.as_uuid()).bind(join_attempt_id.as_uuid()).bind(match cause{SystemDepartureCause::SpaceRecoveredAfterDeletion=>"system_space_recovered_after_deletion",SystemDepartureCause::SpaceDeleted=>"system_space_deleted",SystemDepartureCause::OwnershipTransferCommitted=>"system_ownership_transfer_committed",_=>return Err(INVALID)}).bind(stage.operation.as_uuid()).bind(owner.as_uuid()).bind(member_device_id.as_uuid()).bind(cause_name(cause)?).bind(i64::from(base_epoch.get())).bind(i(base_policy_version.get())?).bind(i64::from(expected_epoch.get())).bind(i(expected_policy_version.get())?).execute(&mut *conn).await?.rows_affected();
    if n != 1 {
        return Err(INVALID);
    }
    sqlx::query("INSERT INTO app.space_fixture_system_departure_refs(space_id,operation_id,member_account_id,cause,lifecycle_operation_id) VALUES($1,$2,$3,$4,$5)")
        .bind(s).bind(stage.operation.as_uuid()).bind(member.as_uuid()).bind(cause_name(cause)?).bind(stage.lifecycle_op.as_uuid()).execute(conn).await?;
    Ok(())
}

/// Terminal Space delete must observe member departure BEFORE actual
/// complete provider state transition. Caller holds canonical locks and
/// has independently verified provider completion eligibility.
pub(crate) async fn depart_member_before_space_delete(
    conn: &mut PgConnection,
    rows: &mut MembershipStateRows,
    ledger: &mut SpaceOperationLedger,
    now: UnixSeconds,
) -> Result<(), StoreError> {
    let op = LifecycleOperationId::new();
    let Some(stage) = prepare_system_departure(
        conn,
        rows,
        ledger,
        SystemDepartureCause::SpaceDeleted,
        op,
        now,
    )
    .await?
    else {
        return Ok(());
    };
    let member = stage.member;
    let space = rows.lifecycle.space_id();
    // This helper checks the exact domain effects, including audit, owner
    // notification, revoke leases, cancel invites and epoch rotation.
    if observe_fixture_member_departure(&mut rows.lifecycle, &mut rows.audit, op, member, now)
        .map_err(|_| INVALID)?
        .is_some()
    {
        return Err(INVALID);
    }
    let mut h = Sha256::new();
    h.update(b"dev-terminal-member-departure-v1\0");
    h.update(space.as_uuid().as_bytes());
    h.update(op.as_uuid().as_bytes());
    let fp = stage.paired_lifecycle_fingerprint(OperationIntentFingerprint::from_bytes(
        h.finalize().into(),
    ))?;
    record_membership_lifecycle(&rows.lifecycle, ledger, fp, now).map_err(|_| INVALID)?;
    let s = space.as_uuid();
    let at = now.get();
    let epoch = i64::from(rows.lifecycle.epoch().get());
    let policy = i(rows.lifecycle.policy_version().get())?;
    let changed=sqlx::query("UPDATE app.spaces SET generation=generation+1,epoch=$2,policy_version=$3,membership_version=membership_version+1,updated_at=to_timestamp($4) WHERE space_id=$1")
        .bind(s).bind(epoch).bind(policy).bind(at).execute(&mut *conn).await?.rows_affected();
    if changed != 1 {
        return Err(INVALID);
    }
    let lifecycle_sql = format!(
        "UPDATE app.space_lifecycles SET member_account_id=NULL,epoch=$2,policy_version=$3,generation=$4,last_event_at=to_timestamp($5),{} WHERE space_id=$1 AND member_account_id=$6 AND phase_kind='delete_pending_provider'",
        crate::space_fixture_lifecycle_last::assignments(7)
    );
    let changed = crate::space_fixture_lifecycle_last::bind(
        sqlx::query(&lifecycle_sql)
            .bind(s)
            .bind(epoch)
            .bind(policy)
            .bind(i(rows.lifecycle.generation())?)
            .bind(at)
            .bind(member.as_uuid()),
        rows.lifecycle.to_record().last_operation(),
    )?
    .execute(&mut *conn)
    .await?
    .rows_affected();
    if changed != 1 {
        return Err(INVALID);
    }
    let record = rows.audit.to_record();
    let last = record.entries().last().ok_or(INVALID)?;
    let seq = i(last.sequence)?;
    sqlx::query("UPDATE app.space_audit_logs SET generation=generation+1,last_sequence=$2,last_occurred_at=to_timestamp($3),last_operation_id=$4,last_operation_recorded_at=to_timestamp($3),last_operation_source_kind='lifecycle',last_operation_entry_kind='member_departed',last_operation_item_id=NULL,last_operation_actor_kind='system',last_operation_actor_account_id=NULL,last_operation_recovery_deadline=NULL,last_operation_sequence=$2,last_operation_migration_mode=NULL,last_operation_aborter=NULL,last_operation_cleanup_kind=NULL,last_operation_failure_cause=NULL,last_operation_authorization_lost_side=NULL WHERE space_id=$1")
        .bind(s).bind(seq).bind(at).bind(op.as_uuid()).execute(&mut *conn).await?;
    sqlx::query("INSERT INTO app.space_audit_log_entries(space_id,sequence,source_kind,source_operation_id,kind,actor_kind,occurred_at) VALUES($1,$2,'lifecycle',$3,'member_departed','system',to_timestamp($4))")
        .bind(s).bind(seq).bind(op.as_uuid()).bind(at).execute(&mut *conn).await?;
    let rec = ledger.to_record();
    let last = rec.entries.last().ok_or(INVALID)?;
    sqlx::query("INSERT INTO app.space_operation_ledger_entries(space_id,operation_id,sequence,fingerprint,family,kind,outcome,resulting_generation,recorded_at) VALUES($1,$2,$3,$4,'lifecycle','member_departed','applied',$5,to_timestamp($6))")
        .bind(s).bind(op.as_uuid()).bind(i(last.sequence)?).bind(last.fingerprint.as_bytes().as_slice()).bind(i(rows.lifecycle.generation())?).bind(at).execute(&mut *conn).await?;
    sqlx::query("UPDATE app.space_operation_ledgers SET generation=generation+1,entry_count=entry_count+1,next_sequence=next_sequence+1,updated_at=to_timestamp($2) WHERE space_id=$1")
        .bind(s).bind(at).execute(&mut *conn).await?;
    persist_system_departure(conn, &rows.membership, &stage, now).await?;
    // The prior delete transition removed invites. An unexpected remaining
    // candidate/active invitation is an invalid lifecycle bundle, not
    // permission to leave a live invite at terminal state.
    let live_invites:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM app.space_invites WHERE space_id=$1 AND (state='active' OR (state='consumed' AND join_outcome='pending')))")
        .bind(s).fetch_one(&mut *conn).await?;
    if live_invites {
        return Err(INVALID);
    }
    sqlx::query("UPDATE app.leases SET state='revoked',generation=generation+1,end_reason_code='membership_unavailable',updated_at=to_timestamp($2) WHERE space_id=$1 AND state='active'")
        .bind(s).bind(at).execute(&mut *conn).await?;
    enqueue_space_fixture_notice(
        conn,
        space,
        op.as_uuid(),
        "lifecycle",
        "owner",
        "member_departed",
        rows.lifecycle.owner(),
        now,
    )
    .await?;
    Ok(())
}
