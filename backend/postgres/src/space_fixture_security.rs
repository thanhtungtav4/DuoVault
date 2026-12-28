//! Device revocation lock bundle for disposable PG17 only.
//! The caller already holds the revoked account's registry head. All fixture
//! membership/create mutations acquire that head before touching a Space.
use crate::{
    StoreError,
    space_fixture_invite::{load_invite, lock_space, update_slot},
    space_fixture_ledger::space_ledger,
    space_fixture_membership_read::load,
};
use duovault_domain::{
    ids::{AccountId, DeviceId, DeviceOperationId, LifecycleOperationId, SpaceId},
    invite::{CancelOutcome, UnixSeconds},
    operation_ledger::OperationIntentFingerprint,
    pg17_space_fixture::observe_fixture_device_lock,
};
use sha2::{Digest, Sha256};
use sqlx::PgConnection;
use uuid::Uuid;
const INVALID: StoreError = StoreError::InvalidStoredState;

/// Internal result is deliberately distinct from a generic stored-state
/// refusal. Only topology discovery drift may cause a transaction retry.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ParticipantLock {
    Stable,
    TopologyChanged,
}

/// Test-only PG fixture seam; emits no IDs, no policy override, and is never
/// available from the normal app executable. Pause after initial discovery
/// or stable lock acquisition to deterministically exercise both orders.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FixtureTopologyEvent {
    Discovered(u8),
    Locked(u8),
}
pub struct FixtureTopologyProbe {
    observed: tokio::sync::mpsc::Sender<FixtureTopologyEvent>,
    resume: tokio::sync::mpsc::Receiver<()>,
}
impl FixtureTopologyProbe {
    #[must_use]
    pub fn new(
        observed: tokio::sync::mpsc::Sender<FixtureTopologyEvent>,
        resume: tokio::sync::mpsc::Receiver<()>,
    ) -> Self {
        Self { observed, resume }
    }
    async fn pause(&mut self, event: FixtureTopologyEvent) -> Result<(), StoreError> {
        self.observed.send(event).await.map_err(|_| INVALID)?;
        self.resume.recv().await.ok_or(INVALID)?;
        Ok(())
    }
}
/// Discover and lock every current or already-pending affected registry in sorted
/// order BEFORE the actor-specific device operation. Recheck the participant
/// set after locks; concurrent membership changes with a new participant
/// force a retry rather than taking an out-of-order registry lock.
pub(crate) async fn lock_revocation_participants(
    conn: &mut PgConnection,
    account: AccountId,
    mut probe: Option<&mut FixtureTopologyProbe>,
    attempt: u8,
) -> Result<ParticipantLock, StoreError> {
    async fn participants(
        conn: &mut PgConnection,
        account: AccountId,
    ) -> Result<Vec<Uuid>, StoreError> {
        let mut ids:Vec<Uuid>=sqlx::query_scalar("WITH relevant AS (SELECT s.owner_account_id AS owner,m.current_account_id AS member,i.consumed_by_account_id AS pending FROM app.spaces s JOIN app.space_memberships m USING(space_id) JOIN app.space_lifecycles l USING(space_id) LEFT JOIN app.space_invites i ON i.space_id=s.space_id AND i.state='consumed' AND i.join_outcome='pending' WHERE l.phase_kind<>'deleted' AND (s.owner_account_id=$1 OR m.current_account_id=$1 OR i.consumed_by_account_id=$1)) SELECT DISTINCT a FROM (SELECT owner AS a FROM relevant UNION SELECT member AS a FROM relevant UNION SELECT pending AS a FROM relevant) q WHERE a IS NOT NULL ORDER BY a").bind(account.as_uuid()).fetch_all(conn).await?;

        ids.push(account.as_uuid());
        ids.sort();
        ids.dedup();
        Ok(ids)
    }
    let ids = participants(conn, account).await?;
    if let Some(p) = probe.as_deref_mut() {
        p.pause(FixtureTopologyEvent::Discovered(attempt)).await?;
    }
    let locked:Vec<Uuid>=sqlx::query_scalar("SELECT account_id FROM app.account_device_registries WHERE account_id=ANY($1) ORDER BY account_id FOR UPDATE").bind(&ids).fetch_all(&mut *conn).await?;
    if locked != ids {
        return Err(INVALID);
    }
    if participants(conn, account)
        .await?
        .iter()
        .any(|id| !locked.contains(id))
    {
        return Ok(ParticipantLock::TopologyChanged);
    }
    if let Some(p) = probe {
        p.pause(FixtureTopologyEvent::Locked(attempt)).await?;
    }
    Ok(ParticipantLock::Stable)
}

/// Advance the existing policy fence and state generation, preserve every
/// membership and epoch, mark affected Space locked, append a journal
/// sequence and revoke leases in the device revocation's transaction.
/// On a repeated security event the lock is already true; the lifecycle
/// journals NoChange and the DB's existing separate policy-fence sync still
/// advances authority. This never represents completed rotation.
pub(crate) async fn lock_spaces_for_device_revocation(
    conn: &mut PgConnection,
    account: AccountId,
    target: DeviceId,
    device_op: DeviceOperationId,
    now: UnixSeconds,
) -> Result<(), StoreError> {
    let ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT s.space_id FROM app.spaces s JOIN app.space_memberships m USING(space_id) JOIN app.space_lifecycles l USING(space_id) WHERE l.phase_kind <> 'deleted' AND (s.owner_account_id=$1 OR m.current_account_id=$1) ORDER BY s.space_id",
    ).bind(account.as_uuid()).fetch_all(&mut *conn).await?;
    for raw in ids {
        let space = SpaceId::from_uuid(raw).ok_or(INVALID)?;
        let row = lock_space(conn, space).await?;
        if row.owner != account && row.member != Some(account) {
            return Err(INVALID);
        }
        let mut ledger = space_ledger(conn, space, row.owner).await?;
        let mut rows = load(conn, space, row.owner, now).await?;
        let op = LifecycleOperationId::new();
        // Server-only synthetic fingerprint links the exact device event;
        // it does not select a production cryptographic algorithm.
        let mut digest = Sha256::new();
        digest.update(b"dev-device-space-lock-v1\0");
        for id in [
            account.as_uuid(),
            target.as_uuid(),
            device_op.as_uuid(),
            raw,
        ] {
            digest.update(id.as_bytes());
        }
        let fp = OperationIntentFingerprint::from_bytes(digest.finalize().into());
        let changed = observe_fixture_device_lock(
            &mut rows.lifecycle,
            &mut rows.audit,
            &mut ledger,
            op,
            fp,
            now,
        )
        .map_err(|_| INVALID)?;
        let policy = i64::try_from(rows.lifecycle.policy_version().get()).map_err(|_| INVALID)?;
        let state = i64::try_from(rows.lifecycle.generation()).map_err(|_| INVALID)?;
        let outcome = if changed { "applied" } else { "no_change" };
        if changed {
            sqlx::query("UPDATE app.spaces SET generation=generation+1,policy_version=$2,updated_at=to_timestamp($3) WHERE space_id=$1")
                .bind(raw).bind(policy).bind(now.get()).execute(&mut *conn).await?;
        }
        sqlx::query("UPDATE app.space_lifecycles SET security_lock=true,policy_version=$2,generation=$3,last_event_at=to_timestamp($4),last_operation_id=$5,last_operation_kind='set_security_lock',last_operation_actor_account_id=NULL,last_operation_outcome=$6,last_operation_resulting_policy_version=$2,last_param_member_account_id=NULL WHERE space_id=$1")
            .bind(raw).bind(policy).bind(state).bind(now.get()).bind(op.as_uuid()).bind(outcome).execute(&mut *conn).await?;
        let recorded = ledger.to_record();
        let entry = recorded.entries.last().ok_or(INVALID)?;
        sqlx::query("INSERT INTO app.space_operation_ledger_entries(space_id,operation_id,sequence,fingerprint,family,kind,outcome,resulting_generation,recorded_at) VALUES($1,$2,$3,$4,'lifecycle','set_security_lock',$5,$6,to_timestamp($7))")
            .bind(raw).bind(op.as_uuid()).bind(i64::try_from(entry.sequence).map_err(|_| INVALID)?).bind(entry.fingerprint.as_bytes().as_slice()).bind(outcome).bind(state).bind(now.get()).execute(&mut *conn).await?;
        sqlx::query("UPDATE app.space_operation_ledgers SET generation=generation+1,entry_count=entry_count+1,next_sequence=next_sequence+1,updated_at=to_timestamp($2) WHERE space_id=$1")
            .bind(raw).bind(now.get()).execute(&mut *conn).await?;
        if changed {
            let audit = rows.audit.to_record();
            let seq = i64::try_from(audit.entries().last().ok_or(INVALID)?.sequence)
                .map_err(|_| INVALID)?;
            sqlx::query("UPDATE app.space_audit_logs SET generation=generation+1,last_sequence=$2,last_occurred_at=to_timestamp($3),last_operation_id=$4,last_operation_recorded_at=to_timestamp($3),last_operation_source_kind='lifecycle',last_operation_entry_kind='security_lock_set',last_operation_item_id=NULL,last_operation_actor_kind='system',last_operation_actor_account_id=NULL,last_operation_sequence=$2 WHERE space_id=$1")
                .bind(raw).bind(seq).bind(now.get()).bind(op.as_uuid()).execute(&mut *conn).await?;
            sqlx::query("INSERT INTO app.space_audit_log_entries(space_id,sequence,source_kind,source_operation_id,kind,actor_kind,occurred_at) VALUES($1,$2,'lifecycle',$3,'security_lock_set','system',to_timestamp($4))")
                .bind(raw).bind(seq).bind(op.as_uuid()).bind(now.get()).execute(&mut *conn).await?;
        } else {
            // The schema's guarded, DB-only external-fence sync: no new
            // operation or rotation, exactly one policy and generation step.
            sqlx::query("UPDATE app.spaces SET generation=generation+1,policy_version=policy_version+1,updated_at=to_timestamp($2) WHERE space_id=$1")
                .bind(raw).bind(now.get()).execute(&mut *conn).await?;
            sqlx::query("UPDATE app.space_lifecycles SET policy_version=policy_version+1,generation=generation+1 WHERE space_id=$1")
                .bind(raw).execute(&mut *conn).await?;
        }
        // A live unused invitation is cancelled, or materialized expired.
        // Consumed pending attempts cannot confirm in Locked; they retain
        // their exact terminal-reason vocabulary and expire/withdraw normally.
        if let Some(active) = row.active {
            let mut invite = load_invite(conn, space, row.owner, Some(active)).await?;
            let terminal = match invite
                .slot
                .cancel_current(row.owner, now)
                .map_err(|_| INVALID)?
            {
                CancelOutcome::Cancelled => "cancelled",
                CancelOutcome::AlreadyExpired => "expired",
                _ => return Err(INVALID),
            };
            let n = sqlx::query("UPDATE app.space_invites SET generation=generation+1,state=$3,code_digest=NULL,updated_at=to_timestamp($4) WHERE invite_id=$1 AND generation=$2 AND state='active'")
                .bind(active.as_uuid()).bind(invite.generation).bind(terminal).bind(now.get()).execute(&mut *conn).await?.rows_affected();
            if n != 1 {
                return Err(INVALID);
            }
            update_slot(conn, space, &row, None, now).await?;
        }
        sqlx::query("UPDATE app.leases SET state='revoked',generation=generation+1,end_reason_code='authorization_withdrawn',updated_at=to_timestamp($2) WHERE space_id=$1 AND state='active'")
            .bind(raw).bind(now.get()).execute(&mut *conn).await?;
        let fence = crate::space_fixture_read_ledger::live_fence(conn, space).await?;
        let mut affected = vec![row.owner];
        if let Some(member) = row.member {
            affected.push(member)
        }
        affected.sort_by_key(|a| a.as_uuid());
        affected.dedup();
        for participant in affected {
            crate::space_fixture_read_revocation_debt::mark_revoked_or_debt(
                conn,
                participant,
                duovault_domain::access_ticket::RevocationScope::SpaceLocked {
                    space_id: space,
                    cause: duovault_domain::access_ticket::SpaceLockCause::SecurityLock,
                },
                fence,
                crate::space_fixture_read_revocation_debt::RevocationSource::Device {
                    account,
                    device: target,
                    operation: device_op,
                    lifecycle: op,
                },
                now,
            )
            .await?;
        }
    }
    // Defensive cleanup also covers a still-active lease not reachable
    // through current membership (already-departed records).
    sqlx::query("UPDATE app.leases SET state='revoked',generation=generation+1,end_reason_code='device_unavailable',updated_at=to_timestamp($3) WHERE account_id=$1 AND device_id=$2 AND state='active'")
        .bind(account.as_uuid()).bind(target.as_uuid()).bind(now.get()).execute(conn).await?;
    Ok(())
}
