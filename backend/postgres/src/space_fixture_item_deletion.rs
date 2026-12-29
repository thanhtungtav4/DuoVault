//! PG17-only item deletion authority. The upload registry remains an
//! immutable historical committed-object record; deletion jobs are durable
//! object-bound sidecars. No byte deletion or provider credentials here.
use crate::{
    PgStore, StoreError,
    device_registry_fixture::{
        FixtureVerifiedDevice, account_snapshot, current_bound_session, db_now,
    },
    space_fixture_invite::{lock_quota, lock_registry_pair, lock_space},
    space_fixture_ledger::space_ledger,
    space_fixture_lifecycle_notice::enqueue_space_fixture_notice,
    space_fixture_membership_read::{MembershipStateRows, load},
};
use duovault_domain::{
    cto_policy::SENSITIVE_GRANT_WINDOW_SECS,
    ids::{AccountId, ItemId, ItemOperationId, SpaceId},
    invite::UnixSeconds,
    item_deletion::{
        ExpectedItemBinding, ItemAuditActor, ItemAuditEvent, ItemAuditKind, ItemDeletion,
        ItemDeletionCause, ItemDeletionEffect, ItemDeletionOutcome, ItemDeletionState,
        ItemLastOperation, ItemNotifyTarget, ItemOperationKind, ItemProviderEvidence,
        ItemProviderOutcome, ItemSensitiveEvidence, ItemSensitiveKind,
    },
    lease::{DeviceState, MembershipState, PolicyVersion},
    lifecycle::{DeleteMode, LifecycleSnapshot, ProviderProgress},
    operation_ledger::OperationIntentFingerprint,
    permission::{Action, DeviceContext, MemberPermissions},
    pg17_space_fixture::item::{
        FixtureItemStored, record_fixture_item_effect, rehydrate_fixture_item,
    },
    quota::ByteCount,
    sensitive_action::{
        DeviceTrustState, ReauthenticationMethod, SensitiveAction, SensitiveActionContext,
        SensitiveActionPolicy, SensitiveGrantBinding, SessionAuthentication,
        VerifiedReauthentication, authorize_sensitive_action,
    },
    space::{Epoch, Role},
    space_operation_ledger::{
        ItemSpaceOperationKind, ItemSpaceRecordedOutcome, SpaceOperationFamily, SpaceOperationKind,
        SpaceOperationLedger, SpaceOperationRecordedOutcome, SpaceOperationTarget,
    },
};
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, Row};
use uuid::Uuid;

const INVALID: StoreError = StoreError::InvalidStoredState;

#[derive(Clone, Copy)]
pub struct FixtureItemOperation {
    pub space_id: SpaceId,
    pub item_id: ItemId,
    pub operation_id: ItemOperationId,
    pub item_generation: u64,
    pub epoch: Epoch,
    pub policy_version: PolicyVersion,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FixtureItemMutation {
    Applied,
    AlreadyApplied,
}

/// Fake-server restore evidence for a distinct, non-SensitiveAction domain
/// path. It is not a real PoP verifier and never parsed by a prod route.
pub struct FixtureItemRestoreProof {
    actor: AccountId,
    device: duovault_domain::ids::DeviceId,
    session: Uuid,
    binding: SensitiveGrantBinding,
    observed: UnixSeconds,
    until: UnixSeconds,
    method: ReauthenticationMethod,
}

impl FixtureItemRestoreProof {
    #[must_use]
    pub fn from_server_verification(
        actor: FixtureVerifiedDevice,
        input: FixtureItemOperation,
        method: ReauthenticationMethod,
        observed: UnixSeconds,
        until: UnixSeconds,
    ) -> Self {
        Self {
            actor: actor.expected.account_id,
            device: actor.device_id,
            session: actor.session_id,
            binding: fixture_item_binding(actor, input, true),
            observed,
            until,
            method,
        }
    }
}

/// Domain-separated synthetic parameter/fence/session binding. A replay's
/// operation fingerprint is stable, while the actual authority fence must
/// match the current space and verified session.
#[must_use]
pub fn fixture_item_binding(
    actor: FixtureVerifiedDevice,
    input: FixtureItemOperation,
    restore: bool,
) -> SensitiveGrantBinding {
    let mut p = Sha256::new();
    p.update(b"dev-item-delete-params-v1\0");
    p.update([u8::from(restore)]);
    for id in [
        actor.expected.account_id.as_uuid(),
        actor.device_id.as_uuid(),
        input.space_id.as_uuid(),
        input.item_id.as_uuid(),
        input.operation_id.as_uuid(),
    ] {
        p.update(id.as_bytes());
    }
    let mut f = Sha256::new();
    f.update(b"dev-item-delete-fence-v1\0");
    f.update(input.item_generation.to_be_bytes());
    f.update(input.epoch.get().to_be_bytes());
    f.update(input.policy_version.get().to_be_bytes());
    f.update(actor.expected.generation.to_be_bytes());
    let mut a = Sha256::new();
    a.update(b"dev-item-delete-session-v1\0");
    a.update(actor.session_id.as_bytes());
    SensitiveGrantBinding {
        param_digest: p.finalize().into(),
        fence_digest: f.finalize().into(),
        audience_digest: a.finalize().into(),
        digest_version: SensitiveGrantBinding::SUPPORTED_DIGEST_VERSION,
    }
}
fn account(v: Uuid) -> Result<AccountId, StoreError> {
    AccountId::from_uuid(v).ok_or(INVALID)
}
fn n(v: i64) -> Result<u64, StoreError> {
    u64::try_from(v).map_err(|_| INVALID)
}
fn i(v: u64) -> Result<i64, StoreError> {
    i64::try_from(v).map_err(|_| INVALID)
}
fn cause(v: &str) -> Result<ItemDeletionCause, StoreError> {
    match v {
        "ordinary" => Ok(ItemDeletionCause::Ordinary),
        "withdraw_on_leave" => Ok(ItemDeletionCause::WithdrawOnLeave),
        _ => Err(INVALID),
    }
}
const fn cause_name(v: ItemDeletionCause) -> &'static str {
    match v {
        ItemDeletionCause::Ordinary => "ordinary",
        ItemDeletionCause::WithdrawOnLeave => "withdraw_on_leave",
    }
}
fn mode(v: &str) -> Result<DeleteMode, StoreError> {
    match v {
        "immediate" => Ok(DeleteMode::Immediate),
        "recovery_24h" => Ok(DeleteMode::Recovery24h),
        _ => Err(INVALID),
    }
}
const fn mode_name(v: DeleteMode) -> &'static str {
    match v {
        DeleteMode::Immediate => "immediate",
        DeleteMode::Recovery24h => "recovery_24h",
    }
}
const fn kind_name(v: ItemSpaceOperationKind) -> &'static str {
    match v {
        ItemSpaceOperationKind::RequestDeletion {
            cause: ItemDeletionCause::Ordinary,
        } => "request_deletion_ordinary",
        ItemSpaceOperationKind::RequestDeletion {
            cause: ItemDeletionCause::WithdrawOnLeave,
        } => "request_deletion_withdraw_on_leave",
        ItemSpaceOperationKind::Restore => "restore",
        ItemSpaceOperationKind::ObserveTime => "observe_time",
        ItemSpaceOperationKind::ConfirmProviderDeletion => "confirm_provider_deletion",
    }
}
const fn audit_name(v: ItemAuditKind) -> &'static str {
    match v {
        ItemAuditKind::DeletionRequested => "item_deletion_requested",
        ItemAuditKind::Restored => "item_restored",
        ItemAuditKind::ProviderDeletionStarted => "item_provider_deletion_started",
        ItemAuditKind::ProviderDeletionProgress => "item_provider_deletion_progress",
        ItemAuditKind::ProviderDeletionFailed => "item_provider_deletion_failed",
        ItemAuditKind::DeletionCompleted => "item_deletion_completed",
    }
}
fn failure(v: Option<String>) -> Result<Option<ItemProviderOutcome>, StoreError> {
    v.map(|s| match s.as_str() {
        "temporary_failure" => Ok(ItemProviderOutcome::TemporaryFailure),
        "definitive_failure" => Ok(ItemProviderOutcome::DefinitiveFailure),
        _ => Err(INVALID),
    })
    .transpose()
}

async fn read_item(
    conn: &mut PgConnection,
    space: SpaceId,
    item: ItemId,
    now: UnixSeconds,
) -> Result<ItemDeletion, StoreError> {
    // Independently stored and immutable committed upload anchor.
    let upload=sqlx::query("SELECT actor_account_id,quota_bytes::bigint AS bytes FROM app.space_item_uploads WHERE space_id=$1 AND item_id=$2 AND state='committed' FOR SHARE").bind(space.as_uuid()).bind(item.as_uuid()).fetch_optional(&mut *conn).await?.ok_or(INVALID)?;
    let expected = ExpectedItemBinding {
        space_id: space,
        item_id: item,
        added_by: account(upload.try_get("actor_account_id")?)?,
        quota_bytes: ByteCount::new(n(upload.try_get("bytes")?)?),
    };
    let r=sqlx::query("SELECT *,quota_bytes::bigint AS bytes,provider_deleted_bytes::bigint AS progress,extract(epoch FROM last_event_at)::bigint AS event,extract(epoch FROM requested_at)::bigint AS request,extract(epoch FROM recovery_deadline_at)::bigint AS deadline,extract(epoch FROM deleted_at)::bigint AS gone FROM app.space_item_deletions WHERE space_id=$1 AND item_id=$2 FOR UPDATE").bind(space.as_uuid()).bind(item.as_uuid()).fetch_optional(&mut *conn).await?.ok_or(INVALID)?;
    let stored = ExpectedItemBinding {
        space_id: SpaceId::from_uuid(r.try_get("space_id")?).ok_or(INVALID)?,
        item_id: ItemId::from_uuid(r.try_get("item_id")?).ok_or(INVALID)?,
        added_by: account(r.try_get("added_by_account_id")?)?,
        quota_bytes: ByteCount::new(n(r.try_get("bytes")?)?),
    };
    let req = || -> Result<(AccountId, ItemDeletionCause, UnixSeconds), StoreError> {
        Ok((
            account(r.try_get("requested_by_account_id")?)?,
            cause(r.try_get::<String, _>("deletion_cause")?.as_str())?,
            UnixSeconds::new(r.try_get("request")?),
        ))
    };
    let state = match r.try_get::<String, _>("state")?.as_str() {
        "present" => ItemDeletionState::Present,
        "recovery_hold" => {
            let (requested_by, cause, requested_at) = req()?;
            ItemDeletionState::RecoveryHold {
                requested_by,
                cause,
                requested_at,
                deadline: UnixSeconds::new(r.try_get("deadline")?),
            }
        }
        "delete_pending_provider" => {
            let (requested_by, cause, requested_at) = req()?;
            ItemDeletionState::DeletePendingProvider {
                requested_by,
                cause,
                requested_at,
                mode: mode(r.try_get::<String, _>("delete_mode")?.as_str())?,
                recovery_deadline: r
                    .try_get::<Option<i64>, _>("deadline")?
                    .map(UnixSeconds::new),
                provider_progress: r
                    .try_get::<Option<i64>, _>("progress")?
                    .map(|x| {
                        Ok::<_, StoreError>(ProviderProgress {
                            total: stored.quota_bytes,
                            deleted: ByteCount::new(n(x)?),
                        })
                    })
                    .transpose()?,
            }
        }
        "deleted" => {
            let (requested_by, cause, requested_at) = req()?;
            ItemDeletionState::Deleted {
                requested_by,
                cause,
                requested_at,
                mode: mode(r.try_get::<String, _>("delete_mode")?.as_str())?,
                deleted_at: UnixSeconds::new(r.try_get("gone")?),
            }
        }
        _ => return Err(INVALID),
    };
    let last_operation = if let Some(op) = r.try_get::<Option<Uuid>, _>("last_operation_id")? {
        Some(ItemLastOperation {
            id: ItemOperationId::from_uuid(op).ok_or(INVALID)?,
            actor: account(r.try_get("last_operation_actor_account_id")?)?,
            kind: match r.try_get::<String, _>("last_operation_kind")?.as_str() {
                "request_deletion" => ItemOperationKind::RequestDeletion {
                    cause: cause(r.try_get::<String, _>("last_operation_cause")?.as_str())?,
                },
                "restore" => ItemOperationKind::Restore,
                _ => return Err(INVALID),
            },
        })
    } else {
        None
    };
    rehydrate_fixture_item(
        &expected,
        FixtureItemStored {
            binding: stored,
            state,
            failure: failure(r.try_get("provider_failure")?)?,
            generation: n(r.try_get("generation")?)?,
            last_event_at: UnixSeconds::new(r.try_get("event")?),
            last_operation,
        },
        now,
    )
    .map_err(|_| INVALID)
}

async fn write_item(
    conn: &mut PgConnection,
    item: &ItemDeletion,
    before: u64,
) -> Result<(), StoreError> {
    // All values are the actual domain record. The SQL guard independently
    // enforces exactly one allowed state/generation transition.
    let (state, requested, cause, mode, request, deadline, progress, gone) = match item.state() {
        ItemDeletionState::Present => ("present", None, None, None, None, None, None, None),
        ItemDeletionState::RecoveryHold {
            requested_by,
            cause,
            requested_at,
            deadline,
        } => (
            "recovery_hold",
            Some(requested_by.as_uuid()),
            Some(cause_name(cause)),
            None,
            Some(requested_at.get()),
            Some(deadline.get()),
            None,
            None,
        ),
        ItemDeletionState::DeletePendingProvider {
            requested_by,
            cause,
            mode,
            requested_at,
            recovery_deadline,
            provider_progress,
        } => (
            "delete_pending_provider",
            Some(requested_by.as_uuid()),
            Some(cause_name(cause)),
            Some(mode_name(mode)),
            Some(requested_at.get()),
            recovery_deadline.map(UnixSeconds::get),
            provider_progress.map(|p| i(p.deleted.get())).transpose()?,
            None,
        ),
        ItemDeletionState::Deleted {
            requested_by,
            cause,
            mode,
            requested_at,
            deleted_at,
        } => (
            "deleted",
            Some(requested_by.as_uuid()),
            Some(cause_name(cause)),
            Some(mode_name(mode)),
            Some(requested_at.get()),
            None,
            None,
            Some(deleted_at.get()),
        ),
    };
    let failure = match item.provider_failure() {
        None => None,
        Some(ItemProviderOutcome::TemporaryFailure) => Some("temporary_failure"),
        Some(ItemProviderOutcome::DefinitiveFailure) => Some("definitive_failure"),
        _ => return Err(INVALID),
    };
    let (op, op_kind, op_cause, op_actor) = match item.last_operation() {
        None => (None, None, None, None),
        Some(ItemLastOperation {
            id,
            kind: ItemOperationKind::RequestDeletion { cause },
            actor,
        }) => (
            Some(id.as_uuid()),
            Some("request_deletion"),
            Some(cause_name(cause)),
            Some(actor.as_uuid()),
        ),
        Some(ItemLastOperation {
            id,
            kind: ItemOperationKind::Restore,
            actor,
        }) => (
            Some(id.as_uuid()),
            Some("restore"),
            None,
            Some(actor.as_uuid()),
        ),
    };
    let count=sqlx::query("UPDATE app.space_item_deletions SET state=$3,generation=$4,last_event_at=to_timestamp($5),requested_by_account_id=$6,deletion_cause=$7,delete_mode=$8,requested_at=to_timestamp($9),recovery_deadline_at=to_timestamp($10),provider_deleted_bytes=$11,provider_failure=$12,deleted_at=to_timestamp($13),last_operation_id=$14,last_operation_kind=$15,last_operation_cause=$16,last_operation_actor_account_id=$17 WHERE space_id=$1 AND item_id=$2 AND generation=$18")
        .bind(item.space_id().as_uuid()).bind(item.item_id().as_uuid()).bind(state).bind(i(item.generation())?).bind(item.last_event_at().get()).bind(requested).bind(cause).bind(mode).bind(request).bind(deadline).bind(progress).bind(failure).bind(gone).bind(op).bind(op_kind).bind(op_cause).bind(op_actor).bind(i(before)?).execute(conn).await?.rows_affected();
    if count != 1 {
        return Err(INVALID);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)] // Actual outcome and exact transactional domain journals.
async fn append_effect_receipt(
    conn: &mut PgConnection,
    item: &ItemDeletion,
    rows: &mut MembershipStateRows,
    ledger: &mut SpaceOperationLedger,
    operation: ItemOperationId,
    kind: ItemSpaceOperationKind,
    fp: OperationIntentFingerprint,
    event: ItemAuditEvent,
    now: UnixSeconds,
) -> Result<(), StoreError> {
    record_fixture_item_effect(
        item,
        &mut rows.audit,
        ledger,
        event,
        operation,
        kind,
        fp,
        now,
    )
    .map_err(|_| INVALID)?;
    let rec = rows.audit.to_record();
    let last = rec.entries().last().ok_or(INVALID)?;
    let s = item.space_id().as_uuid();
    let uid = item.item_id().as_uuid();
    let op = operation.as_uuid();
    let t = now.get();
    let seq = i(last.sequence)?;
    let (actor_kind, actor_id) = match event.actor {
        ItemAuditActor::Account(a) => ("account", Some(a.as_uuid())),
        ItemAuditActor::System => ("system", None),
    };
    let deadline = event.recovery_deadline.map(UnixSeconds::get);
    sqlx::query("UPDATE app.space_audit_logs SET generation=generation+1,last_sequence=$2,last_occurred_at=to_timestamp($3),last_operation_id=$4,last_operation_recorded_at=to_timestamp($3),last_operation_source_kind='item',last_operation_entry_kind=$5,last_operation_actor_kind=$6,last_operation_actor_account_id=$7,last_operation_item_id=$8,last_operation_recovery_deadline=to_timestamp($9),last_operation_sequence=$2,last_operation_migration_mode=NULL,last_operation_aborter=NULL,last_operation_cleanup_kind=NULL,last_operation_failure_cause=NULL,last_operation_authorization_lost_side=NULL WHERE space_id=$1")
        .bind(s).bind(seq).bind(t).bind(op).bind(audit_name(event.kind)).bind(actor_kind).bind(actor_id).bind(uid).bind(deadline).execute(&mut *conn).await?;
    sqlx::query("INSERT INTO app.space_audit_log_entries(space_id,sequence,source_kind,source_operation_id,kind,actor_kind,actor_account_id,item_id,recovery_deadline,occurred_at) VALUES($1,$2,'item',$3,$4,$5,$6,$7,to_timestamp($8),to_timestamp($9))")
        .bind(s).bind(seq).bind(op).bind(audit_name(event.kind)).bind(actor_kind).bind(actor_id).bind(uid).bind(deadline).bind(t).execute(&mut *conn).await?;
    let rec = ledger.to_record();
    let last = rec.entries.last().ok_or(INVALID)?;
    sqlx::query("INSERT INTO app.space_operation_ledger_entries(space_id,operation_id,sequence,fingerprint,family,kind,outcome,resulting_generation,recorded_at) VALUES($1,$2,$3,$4,'item',$5,'applied',$6,to_timestamp($7))")
        .bind(s).bind(op).bind(i(last.sequence)?).bind(last.fingerprint.as_bytes().as_slice()).bind(kind_name(kind)).bind(i(item.generation())?).bind(t).execute(&mut *conn).await?;
    sqlx::query("UPDATE app.space_operation_ledgers SET generation=generation+1,entry_count=entry_count+1,next_sequence=next_sequence+1,updated_at=to_timestamp($2) WHERE space_id=$1")
        .bind(s).bind(t).execute(&mut *conn).await?;
    sqlx::query("INSERT INTO app.space_item_operation_refs(space_id,operation_id,item_id,actor_account_id,kind) VALUES($1,$2,$3,$4,$5)")
        .bind(s).bind(op).bind(uid).bind(actor_id).bind(kind_name(kind)).execute(conn).await?;
    Ok(())
}

fn is_replay(
    ledger: &SpaceOperationLedger,
    item: ItemId,
    op: ItemOperationId,
    kind: ItemSpaceOperationKind,
    actor: Option<AccountId>,
    fp: OperationIntentFingerprint,
) -> Result<bool, StoreError> {
    let rec = ledger.to_record();
    let Some(p) = rec
        .entries
        .iter()
        .find(|p| p.operation_uuid == op.as_uuid())
    else {
        return Ok(false);
    };
    if p.family != SpaceOperationFamily::Item
        || p.kind != SpaceOperationKind::Item(kind)
        || p.target != (SpaceOperationTarget::Item { item_id: item })
        || p.actor != actor
        || p.fingerprint != fp
        || p.outcome != SpaceOperationRecordedOutcome::Item(ItemSpaceRecordedOutcome::Applied)
    {
        return Err(INVALID);
    }
    Ok(true)
}

async fn advance_manifest(
    conn: &mut PgConnection,
    space: SpaceId,
    now: UnixSeconds,
) -> Result<(), StoreError> {
    let n=sqlx::query("UPDATE app.spaces SET generation=generation+1,manifest_version=manifest_version+1,updated_at=to_timestamp($2) WHERE space_id=$1").bind(space.as_uuid()).bind(now.get()).execute(conn).await?.rows_affected();
    if n != 1 {
        return Err(INVALID);
    }
    Ok(())
}

async fn release_item_quota(
    conn: &mut PgConnection,
    owner: AccountId,
    item: &ItemDeletion,
    now: UnixSeconds,
) -> Result<(), StoreError> {
    let size = i(item.quota_bytes().get())?;
    // Release exactly one bound used item only after a duly completed
    // domain effect. The historical quota entry remains a tombstone.
    let x=sqlx::query("UPDATE app.account_quota_ledgers SET generation=generation+1,release_writes=release_writes+1,last_occurred_at=to_timestamp($2),last_operation_at=to_timestamp($2),last_operation_kind='release_item',last_operation_id=$3,last_operation_occurred_at=to_timestamp($2),last_operation_space_id=$6,last_operation_item_id=$4,last_operation_owner_account_id=$1,last_operation_bytes=$5,last_operation_release_cause='item_deleted',last_operation_migration_id=NULL,last_operation_added_by_account_id=$7,last_operation_entry_count=NULL,last_operation_purged_count=NULL,last_operation_entries_purged=NULL,last_operation_markers_purged=NULL,last_operation_from_owner_account_id=NULL,last_operation_to_owner_account_id=NULL,last_operation_transfer_id=NULL,last_operation_from_connection_id=NULL,last_operation_to_connection_id=NULL,last_operation_upload_id=NULL,last_operation_reserve_operation_id=NULL,last_operation_actor_account_id=NULL,last_operation_device_id=NULL,last_operation_owner_at_reserve_account_id=NULL,last_operation_destination_connection_id=NULL,last_operation_epoch=NULL,last_operation_policy_version=NULL,last_operation_bundle_original_bytes=NULL,last_operation_bundle_optimized_bytes=NULL,last_operation_bundle_preview_bytes=NULL,last_operation_provider_reserved=NULL,last_operation_deadline_at=NULL,last_operation_max_evidence_window_secs=NULL,last_operation_limit_bytes=NULL,last_operation_provider_available_bytes=NULL WHERE account_id=$1")
        .bind(owner.as_uuid()).bind(now.get()).bind(Uuid::new_v4()).bind(item.item_id().as_uuid()).bind(size).bind(item.space_id().as_uuid()).bind(item.added_by().as_uuid()).execute(&mut *conn).await?.rows_affected();
    let y=sqlx::query("UPDATE app.account_quota_ledger_entries SET state='released',released_at=to_timestamp($3),release_cause='item_deleted' WHERE account_id=$1 AND entry_id=$2 AND space_id=$4 AND bytes=$5 AND state='used'").bind(owner.as_uuid()).bind(item.item_id().as_uuid()).bind(now.get()).bind(item.space_id().as_uuid()).bind(size).execute(conn).await?.rows_affected();
    if x != 1 || y != 1 {
        return Err(INVALID);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)] // Actual outcome and exact transactional domain journals.
async fn persist_effects(
    conn: &mut PgConnection,
    item: &ItemDeletion,
    rows: &mut MembershipStateRows,
    ledger: &mut SpaceOperationLedger,
    before: u64,
    operation: ItemOperationId,
    kind: ItemSpaceOperationKind,
    fp: OperationIntentFingerprint,
    outcome: ItemDeletionOutcome,
    now: UnixSeconds,
) -> Result<(), StoreError> {
    let ItemDeletionOutcome::Applied { effects } = outcome else {
        return Err(INVALID);
    };
    let mut audit = None;
    let mut notice = None;
    let mut cut = false;
    let mut clear = false;
    let mut start = false;
    let mut release = false;
    for effect in effects {
        match effect {
            ItemDeletionEffect::Audit(e) if audit.is_none() => audit = Some(e),
            ItemDeletionEffect::Notify { target, kind } if notice.is_none() => {
                notice = Some((target, kind))
            }
            ItemDeletionEffect::InvalidateItemAccess { item_id }
                if item_id == item.item_id() && !cut =>
            {
                cut = true
            }
            ItemDeletionEffect::ClearItemCacheOnNextConnect { item_id }
                if item_id == item.item_id() && !clear =>
            {
                clear = true
            }
            ItemDeletionEffect::BeginProviderDeletion { item_id }
                if item_id == item.item_id() && !start =>
            {
                start = true
            }
            ItemDeletionEffect::ReleaseItemQuota { item_id, bytes }
                if item_id == item.item_id() && bytes == item.quota_bytes() && !release =>
            {
                release = true
            }
            _ => return Err(INVALID),
        }
    }
    let event = audit.ok_or(INVALID)?;
    let deleted_request = matches!(kind, ItemSpaceOperationKind::RequestDeletion { .. });
    if cut != deleted_request
        || clear != deleted_request
        || release != (event.kind == ItemAuditKind::DeletionCompleted)
        || start
            != (event.kind == ItemAuditKind::ProviderDeletionStarted
                || (deleted_request && event.mode == DeleteMode::Immediate))
    {
        return Err(INVALID);
    }
    write_item(conn, item, before).await?;
    if cut || matches!(kind, ItemSpaceOperationKind::Restore) {
        advance_manifest(conn, item.space_id(), now).await?;
    }
    append_effect_receipt(conn, item, rows, ledger, operation, kind, fp, event, now).await?;
    // Local fixture has no client cache; the changed manifest/item
    // generation invalidates stale access. Actual cache clearing is residual.
    if let Some((target, notice_kind)) = notice {
        let (role, recipient) = match target {
            ItemNotifyTarget::Owner => ("owner", rows.lifecycle.owner()),
            ItemNotifyTarget::Member => ("member", rows.lifecycle.member().ok_or(INVALID)?),
        };
        let subkind = match notice_kind {
            ItemAuditKind::DeletionRequested => "deletion_requested",
            ItemAuditKind::Restored => "restored",
            ItemAuditKind::ProviderDeletionFailed => "provider_deletion_failed",
            _ => return Err(INVALID),
        };
        enqueue_space_fixture_notice(
            conn,
            item.space_id(),
            operation.as_uuid(),
            "item_deletion",
            role,
            subkind,
            recipient,
            now,
        )
        .await?;
    }
    if release {
        release_item_quota(conn, rows.lifecycle.owner(), item, now).await?;
    }
    Ok(())
}

enum UserProof {
    Delete(VerifiedReauthentication),
    Restore(FixtureItemRestoreProof),
}

async fn mutate(
    conn: &mut PgConnection,
    actor: FixtureVerifiedDevice,
    input: FixtureItemOperation,
    proof: UserProof,
) -> Result<FixtureItemMutation, StoreError> {
    let owner = account(
        sqlx::query_scalar("SELECT owner_account_id FROM app.spaces WHERE space_id=$1")
            .bind(input.space_id.as_uuid())
            .fetch_optional(&mut *conn)
            .await?
            .ok_or(INVALID)?,
    )?;
    let a = actor.expected.account_id;
    lock_registry_pair(conn, owner, a).await?;
    let at = db_now(conn).await?;
    let registry = crate::device_registry_read::load_locked(conn, &actor.expected, at).await?;
    let (authority, identity) = account_snapshot(conn, &actor.expected).await?;
    // The owner must remain an active unlocked account. Do not blanket
    // block the owner's pending email change: the actual sensitive-action
    // grant gates ordinary deletion, while restore/withdraw are distinct.
    let locked: String = sqlx::query_scalar(
        "SELECT state_kind FROM app.account_locks WHERE account_id=$1 FOR SHARE",
    )
    .bind(owner.as_uuid())
    .fetch_one(&mut *conn)
    .await?;
    let closure: String = sqlx::query_scalar(
        "SELECT state_kind FROM app.account_closures WHERE account_id=$1 FOR SHARE",
    )
    .bind(owner.as_uuid())
    .fetch_one(&mut *conn)
    .await?;
    if locked != "unlocked" || closure != "active" {
        return Err(INVALID);
    }

    lock_quota(conn, owner).await?;
    if lock_space(conn, input.space_id).await?.owner != owner {
        return Err(INVALID);
    }
    crate::space_fixture_security::require_no_security_fence(conn, input.space_id).await?;
    let (session, now) = current_bound_session(conn, &registry, actor, identity).await?;
    let mut rows = load(conn, input.space_id, owner, now).await?;
    let mut item = read_item(conn, input.space_id, input.item_id, now).await?;
    let mut ledger = space_ledger(conn, input.space_id, owner).await?;
    let role = if a == owner {
        Role::Owner
    } else if rows.lifecycle.member() == Some(a) {
        Role::Member
    } else {
        return Err(INVALID);
    };
    let trust = registry.trust_state(Some(actor.device_id));
    let device = match trust {
        DeviceTrustState::TrustedPrimary => DeviceContext::Primary,
        DeviceTrustState::TrustedSecondary => DeviceContext::Secondary,
        _ => return Err(INVALID),
    };
    let p=sqlx::query("SELECT member_can_view,member_can_add,member_can_delete_own_items,member_can_delete_space FROM app.space_configurations WHERE space_id=$1").bind(input.space_id.as_uuid()).fetch_one(&mut *conn).await?;
    let snap = LifecycleSnapshot {
        space_id: input.space_id,
        actor: a,
        device_id: actor.device_id,
        account: authority.account_state,
        membership: MembershipState::Active(role),
        member_permissions: MemberPermissions {
            can_view: p.try_get("member_can_view")?,
            can_add: p.try_get("member_can_add")?,
            can_delete_own_items: p.try_get("member_can_delete_own_items")?,
            can_delete_space: p.try_get("member_can_delete_space")?,
        },
        device: DeviceState::Active(device),
        expected_owner: owner,
        expected_member: rows.lifecycle.member(),
        epoch: input.epoch,
        policy_version: input.policy_version,
        restriction: authority.restriction,
    };
    if rows.lifecycle.epoch() != input.epoch
        || rows.lifecycle.policy_version() != input.policy_version
    {
        return Err(INVALID);
    }
    let restore = matches!(proof, UserProof::Restore(_));
    let binding = fixture_item_binding(actor, input, restore);
    let kind = if restore {
        ItemSpaceOperationKind::Restore
    } else {
        ItemSpaceOperationKind::RequestDeletion {
            cause: ItemDeletionCause::Ordinary,
        }
    };
    if !rows.lifecycle.authorize_action(
        &snap,
        if restore {
            Action::RecoverItem
        } else {
            Action::DeleteItem {
                added_by_actor: item.added_by() == a,
            }
        },
        now,
    ) {
        return Err(INVALID);
    }
    let evidence = match proof {
        UserProof::Delete(proof) => {
            if proof.binding() != binding
                || proof.operation_id().as_uuid() != input.operation_id.as_uuid()
            {
                return Err(INVALID);
            }
            let grant = authorize_sensitive_action(
                SensitiveActionContext {
                    account_id: a,
                    account_state: authority.account_state,
                    device_id: Some(actor.device_id),
                    device_trust: trust,
                    session_authentication: SessionAuthentication::TrustedDevice,
                    restriction: authority.restriction,
                },
                SensitiveAction::DeleteItem {
                    space: input.space_id,
                    item: input.item_id,
                },
                Some(proof),
                SensitiveActionPolicy::cto(),
                now,
            )
            .map_err(|_| INVALID)?;
            if !grant.is_bound_to_session(session) || !grant.obligations().is_empty() {
                return Err(INVALID);
            }
            grant
                .into_item_evidence(
                    ItemSensitiveKind::DeleteItem,
                    input.space_id,
                    input.item_id,
                    now,
                )
                .map_err(|_| INVALID)?
        }
        UserProof::Restore(proof) => {
            if a != owner
                || device != DeviceContext::Primary
                || proof.actor != a
                || proof.device != actor.device_id
                || proof.session != actor.session_id
                || proof.binding != binding
                || !matches!(
                    proof.method,
                    ReauthenticationMethod::VaultPassword
                        | ReauthenticationMethod::BiometricCurrentSet
                )
                || !(proof.observed <= now && now < proof.until)
                || proof
                    .until
                    .get()
                    .checked_sub(proof.observed.get())
                    .is_none_or(|d| d > SENSITIVE_GRANT_WINDOW_SECS)
            {
                return Err(INVALID);
            }
            ItemSensitiveEvidence {
                actor: a,
                device_id: actor.device_id,
                space_id: input.space_id,
                item_id: input.item_id,
                operation_id: input.operation_id,
                kind: ItemSensitiveKind::RestoreItem,
                observed_at: proof.observed,
                valid_until: proof.until,
            }
        }
    };
    let fp = OperationIntentFingerprint::from_bytes(binding.param_digest);
    if is_replay(
        &ledger,
        item.item_id(),
        input.operation_id,
        kind,
        Some(a),
        fp,
    )? {
        return Ok(FixtureItemMutation::AlreadyApplied);
    }
    let before = item.generation();
    if before != input.item_generation {
        return Err(INVALID);
    }
    // A restore cannot race a provider deletion job already created. No
    // bytes are claimed for a hold until its domain deadline transition.
    if restore && sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT 1 FROM app.space_fixture_deletion_jobs WHERE space_id=$1 AND item_id=$2)").bind(input.space_id.as_uuid()).bind(input.item_id.as_uuid()).fetch_one(&mut *conn).await?{return Err(INVALID)}
    let outcome = if restore {
        item.restore(&rows.lifecycle, &snap, input.operation_id, &evidence, now)
    } else {
        item.request_deletion(
            &rows.lifecycle,
            &snap,
            input.operation_id,
            &evidence,
            ItemDeletionCause::Ordinary,
            now,
        )
    }
    .map_err(|_| INVALID)?;
    persist_effects(
        conn,
        &item,
        &mut rows,
        &mut ledger,
        before,
        input.operation_id,
        kind,
        fp,
        outcome,
        now,
    )
    .await?;
    Ok(FixtureItemMutation::Applied)
}

impl PgStore {
    /// Request ordinary deletion using exact fresh trusted-device reauth.
    /// # Errors
    /// Invalid trusted session, actor permission, stale item/fence, CAS or DB.
    pub async fn request_fake_item_delete(
        &self,
        actor: FixtureVerifiedDevice,
        input: FixtureItemOperation,
        proof: VerifiedReauthentication,
    ) -> Result<FixtureItemMutation, StoreError> {
        let mut tx = self.begin().await?;
        let result = tx
            .run(async |conn| mutate(conn, actor, input, UserProof::Delete(proof)).await)
            .await?;
        tx.commit().await?;
        Ok(result)
    }
    /// Owner-primary restore of a held item with explicit verified fixture
    /// proof. No provider job may have started.
    /// # Errors
    /// Wrong/stale proof, non-owner/secondary, expired hold, CAS or DB.
    pub async fn restore_fake_item(
        &self,
        actor: FixtureVerifiedDevice,
        input: FixtureItemOperation,
        proof: FixtureItemRestoreProof,
    ) -> Result<FixtureItemMutation, StoreError> {
        let mut tx = self.begin().await?;
        let result = tx
            .run(async |conn| mutate(conn, actor, input, UserProof::Restore(proof)).await)
            .await?;
        tx.commit().await?;
        Ok(result)
    }
}

fn system_fp(
    space: SpaceId,
    item: ItemId,
    op: ItemOperationId,
    kind: ItemSpaceOperationKind,
) -> OperationIntentFingerprint {
    let mut p = Sha256::new();
    p.update(b"dev-item-system-operation-v1\0");
    p.update(kind_name(kind).as_bytes());
    for id in [space.as_uuid(), item.as_uuid(), op.as_uuid()] {
        p.update(id.as_bytes());
    }
    OperationIntentFingerprint::from_bytes(p.finalize().into())
}

/// Worker only, caller already holds canonical device registry, quota,
/// space and aggregate lock order. True only when domain item is pending.
pub(crate) async fn observe_due_item(
    conn: &mut PgConnection,
    space: SpaceId,
    id: ItemId,
    owner: AccountId,
    now: UnixSeconds,
) -> Result<bool, StoreError> {
    let mut item = read_item(conn, space, id, now).await?;
    match item.state() {
        ItemDeletionState::DeletePendingProvider { .. } => return Ok(true),
        ItemDeletionState::RecoveryHold { deadline, .. } if now >= deadline => {}
        _ => return Ok(false),
    }
    let mut rows = load(conn, space, owner, now).await?;
    let mut ledger = space_ledger(conn, space, owner).await?;
    let before = item.generation();
    let outcome = item.observe_time(now).map_err(|_| INVALID)?;
    let op = ItemOperationId::new();
    let kind = ItemSpaceOperationKind::ObserveTime;
    persist_effects(
        conn,
        &item,
        &mut rows,
        &mut ledger,
        before,
        op,
        kind,
        system_fp(space, id, op, kind),
        outcome,
        now,
    )
    .await?;
    Ok(true)
}

/// Worker only, caller holds canonical locks and has already verified the
/// exact object claim/lease in the same transaction. The object's immutable
/// registry size and durable job state provide evidence; no byte totals or
/// success booleans from a request are accepted.
pub(crate) async fn finish_pending_item(
    conn: &mut PgConnection,
    space: SpaceId,
    id: ItemId,
    owner: AccountId,
    now: UnixSeconds,
) -> Result<(), StoreError> {
    let mut item = read_item(conn, space, id, now).await?;
    match item.state() {
        ItemDeletionState::Deleted { .. } => return Ok(()),
        ItemDeletionState::DeletePendingProvider { .. } => {}
        _ => return Err(INVALID),
    }
    let mut rows = load(conn, space, owner, now).await?;
    let mut ledger = space_ledger(conn, space, owner).await?;
    let counts:(i64,i64,i64,i64)=sqlx::query_as("SELECT count(*),count(*) FILTER(WHERE j.state='verified'),COALESCE(sum(o.ciphertext_size),0)::bigint,COALESCE(sum(o.ciphertext_size) FILTER(WHERE j.state='verified'),0)::bigint FROM app.space_upload_object_registry o JOIN app.space_item_uploads u USING(upload_id) LEFT JOIN app.space_fixture_deletion_jobs j ON j.object_id=o.object_id AND j.space_id=u.space_id AND j.item_id=u.item_id WHERE u.space_id=$1 AND u.item_id=$2 AND u.state='committed' AND o.state='committed'")
        .bind(space.as_uuid()).bind(id.as_uuid()).fetch_one(&mut *conn).await?;
    if counts.0 < 1
        || counts.1 < 1
        || counts.1 > counts.0
        || n(counts.2)? != item.quota_bytes().get()
        || counts.3 > counts.2
    {
        return Err(INVALID);
    }
    let evidence = ItemProviderEvidence {
        space_id: space,
        item_id: id,
        total: item.quota_bytes(),
        deleted: ByteCount::new(n(counts.3)?),
        outcome: if counts.1 == counts.0 {
            ItemProviderOutcome::Complete
        } else {
            ItemProviderOutcome::Progress
        },
        observed_at: now,
        valid_until: UnixSeconds::new(now.get().checked_add(1).ok_or(INVALID)?),
    };
    let before = item.generation();
    let outcome = item
        .confirm_provider_deletion(&evidence, now)
        .map_err(|_| INVALID)?;
    if matches!(outcome, ItemDeletionOutcome::NoChange) {
        if item.generation() != before {
            write_item(conn, &item, before).await?;
        }
        return Ok(());
    }
    let op = ItemOperationId::new();
    let kind = ItemSpaceOperationKind::ConfirmProviderDeletion;
    persist_effects(
        conn,
        &item,
        &mut rows,
        &mut ledger,
        before,
        op,
        kind,
        system_fp(space, id, op, kind),
        outcome,
        now,
    )
    .await?;
    Ok(())
}

/// Fulfil the real membership WithdrawOwnItems effect BEFORE lifecycle
/// departure, under the same registry/Space transaction. No partial success:
/// a bounded count/ledger/audit failure rolls back every requested deletion
/// and the departure itself. Already hidden/deleted items are not revived or
/// reclassified. Ownership is derived from each committed item, not request.
#[allow(clippy::too_many_arguments)] // Existing transaction+aggregates and verified bound evidence.
pub(crate) async fn withdraw_own_items_in_departure(
    conn: &mut PgConnection,
    rows: &mut MembershipStateRows,
    ledger: &mut SpaceOperationLedger,
    snapshot: &LifecycleSnapshot,
    membership_operation: duovault_domain::ids::MembershipOperationId,
    observed: UnixSeconds,
    valid_until: UnixSeconds,
    now: UnixSeconds,
) -> Result<(), StoreError> {
    crate::space_fixture_security::require_no_security_fence(conn, snapshot.space_id).await?;
    if !rows
        .lifecycle
        .authorize_action(snapshot, Action::WithdrawOwnItemsOnLeave, now)
        || rows.lifecycle.member() != Some(snapshot.actor)
    {
        return Err(INVALID);
    }
    let cap: i64 = sqlx::query_scalar(
        "SELECT max_tracked_entries FROM app.account_quota_ledgers WHERE account_id=$1",
    )
    .bind(rows.lifecycle.owner().as_uuid())
    .fetch_one(&mut *conn)
    .await?;
    if cap <= 0 || cap > i(duovault_domain::cto_policy::SPACE_OPERATION_LEDGER_MAX_ENTRIES)? {
        return Err(INVALID);
    }
    let ids:Vec<Uuid>=sqlx::query_scalar("SELECT item_id FROM app.space_item_deletions WHERE space_id=$1 AND added_by_account_id=$2 AND state='present' ORDER BY item_id LIMIT $3")
        .bind(snapshot.space_id.as_uuid()).bind(snapshot.actor.as_uuid()).bind(cap.checked_add(1).ok_or(INVALID)?).fetch_all(&mut *conn).await?;
    if i64::try_from(ids.len()).map_err(|_| INVALID)? > cap {
        return Err(INVALID);
    }
    for id in ids {
        let id = ItemId::from_uuid(id).ok_or(INVALID)?;
        let mut item = read_item(conn, snapshot.space_id, id, now).await?;
        if item.added_by() != snapshot.actor || item.state() != ItemDeletionState::Present {
            return Err(INVALID);
        }
        let before = item.generation();
        let op = ItemOperationId::new();
        let evidence = ItemSensitiveEvidence {
            actor: snapshot.actor,
            device_id: snapshot.device_id,
            space_id: snapshot.space_id,
            item_id: id,
            operation_id: op,
            kind: ItemSensitiveKind::WithdrawOwnItemsOnLeave,
            observed_at: observed,
            valid_until,
        };
        let outcome = item
            .request_deletion(
                &rows.lifecycle,
                snapshot,
                op,
                &evidence,
                ItemDeletionCause::WithdrawOnLeave,
                now,
            )
            .map_err(|_| INVALID)?;
        let kind = ItemSpaceOperationKind::RequestDeletion {
            cause: ItemDeletionCause::WithdrawOnLeave,
        };
        let mut h = Sha256::new();
        h.update(b"dev-withdraw-item-operation-v1\0");
        for v in [
            membership_operation.as_uuid(),
            snapshot.actor.as_uuid(),
            snapshot.space_id.as_uuid(),
            id.as_uuid(),
        ] {
            h.update(v.as_bytes());
        }
        let fp = OperationIntentFingerprint::from_bytes(h.finalize().into());
        persist_effects(
            conn, &item, rows, ledger, before, op, kind, fp, outcome, now,
        )
        .await?;
    }
    Ok(())
}
