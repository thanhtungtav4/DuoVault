//! Fixture-only durable cut when a signed-ticket journal cannot safely
//! record the actual revocation. Never grant grace or backdate a mark.
use crate::{
    StoreError,
    space_fixture_read_ledger::{i, mark_revoked},
};
use duovault_domain::{
    access_ticket::{RevocationScope, SpaceFence, SpaceLockCause},
    ids::{
        AccountId, DeviceId, DeviceOperationId, LifecycleOperationId, MembershipOperationId,
        TicketId,
    },
    invite::UnixSeconds,
};
use sqlx::PgConnection;
const INVALID: StoreError = StoreError::InvalidStoredState;
// A synchronous security transaction must not deserialize arbitrarily large
// historical journals. This bounds fixture work, not the domain's policy.
const MAX_SYNC_ROWS: i64 = 4096;
#[derive(Clone, Copy)]
pub(crate) enum RevocationSource {
    Device {
        account: AccountId,
        device: DeviceId,
        operation: DeviceOperationId,
        lifecycle: LifecycleOperationId,
    },
    Membership {
        actor: AccountId,
        operation: MembershipOperationId,
        lifecycle: LifecycleOperationId,
    },
}
// All named constraints belong to 0018's signed-ticket validator, not
// unrelated Space, registry, membership, quota, or relay integrity checks.
const CHECK_TICKET_CONSTRAINTS: &str = "SET CONSTRAINTS app.trg_account_access_tickets_valid,app.trg_account_access_ticket_entries_valid,app.trg_account_access_ticket_revocation_marks_valid,app.trg_account_access_ticket_mark_served_valid,app.trg_account_access_ticket_mark_charges_valid,app.trg_account_access_ticket_refs_valid IMMEDIATE";
const DEFER_TICKET_CONSTRAINTS: &str = "SET CONSTRAINTS app.trg_account_access_tickets_valid,app.trg_account_access_ticket_entries_valid,app.trg_account_access_ticket_revocation_marks_valid,app.trg_account_access_ticket_mark_served_valid,app.trg_account_access_ticket_mark_charges_valid,app.trg_account_access_ticket_refs_valid DEFERRED";
pub(crate) async fn bounded_history(
    conn: &mut PgConnection,
    account: AccountId,
) -> Result<bool, StoreError> {
    // Serialize the bounded probe with all legal ticket journal writers;
    // canonical participant/Space authority locks are already held.
    let _: Option<uuid::Uuid> = sqlx::query_scalar(
        "SELECT account_id FROM app.account_access_tickets WHERE account_id=$1 FOR UPDATE",
    )
    .bind(account.as_uuid())
    .fetch_optional(&mut *conn)
    .await?;
    let too_large:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM app.account_access_ticket_entries WHERE account_id=$1 OFFSET $2 LIMIT 1) OR EXISTS(SELECT 1 FROM app.account_access_ticket_revocation_marks WHERE account_id=$1 OFFSET $2 LIMIT 1) OR EXISTS(SELECT 1 FROM app.account_access_ticket_mark_charges WHERE account_id=$1 OFFSET $2 LIMIT 1) OR EXISTS(SELECT 1 FROM app.account_access_ticket_mark_served WHERE account_id=$1 OFFSET $2 LIMIT 1)").bind(account.as_uuid()).bind(MAX_SYNC_ROWS).fetch_one(conn).await?;
    Ok(!too_large)
}
/// Caller already owns the canonical participant/space locks and has
/// advanced actual authority. Only the access-ticket journal is isolated.
/// Unknown I/O, SQL/transaction error or receipt refusal remains a real error.
pub(crate) async fn mark_revoked_or_debt(
    conn: &mut PgConnection,
    affected: AccountId,
    scope: RevocationScope,
    fence: SpaceFence,
    source: RevocationSource,
    now: UnixSeconds,
) -> Result<(), StoreError> {
    let (space, kind, actor, operation, device, lifecycle) = match (scope, source) {
        (
            RevocationScope::SpaceLocked {
                space_id,
                cause: SpaceLockCause::SecurityLock,
            },
            RevocationSource::Device {
                account,
                device,
                operation,
                lifecycle,
            },
        ) => (
            space_id,
            "device",
            account,
            operation.as_uuid(),
            Some(device.as_uuid()),
            lifecycle,
        ),
        (
            RevocationScope::Member { space_id },
            RevocationSource::Membership {
                actor,
                operation,
                lifecycle,
            },
        ) => (
            space_id,
            "membership",
            actor,
            operation.as_uuid(),
            None,
            lifecycle,
        ),
        _ => return Err(INVALID),
    };
    let reason = if !bounded_history(conn, affected).await? {
        "history_too_large"
    } else {
        // Use explicit savepoint release on both paths. SQLx's nested
        // rollback leaves PostgreSQL's named savepoint active; writes
        // after ROLLBACK TO then receive a subtransaction xmin and would
        // fail the exact same-xact source guard. Never leave it open.
        sqlx::query("SAVEPOINT fixture_read_revocation_mark")
            .execute(&mut *conn)
            .await?;
        let result = async {
            mark_revoked(conn, affected, scope, fence, now).await?;
            sqlx::query(CHECK_TICKET_CONSTRAINTS)
                .execute(&mut *conn)
                .await?;
            sqlx::query(DEFER_TICKET_CONSTRAINTS)
                .execute(&mut *conn)
                .await?;
            Ok::<(), StoreError>(())
        }
        .await;
        if result.is_err() {
            sqlx::query("ROLLBACK TO SAVEPOINT fixture_read_revocation_mark")
                .execute(&mut *conn)
                .await?;
        }
        sqlx::query("RELEASE SAVEPOINT fixture_read_revocation_mark")
            .execute(&mut *conn)
            .await?;
        match result {
            Ok(()) => return Ok(()),
            Err(StoreError::InvalidStoredState) => "invalid_ticket_history_or_cas",
            // 55000 is app.guard_fail() in the isolated ticket mutation
            // and its explicitly named validator only. No other SQLSTATE
            // (including timeout, FK/ACL, I/O) is treated as reconciliation.
            Err(StoreError::Rejected(code)) if code.as_str() == "55000" => "ticket_guard_refused",
            Err(error) => return Err(error),
        }
    };
    sqlx::query("INSERT INTO app.space_fixture_read_revocation_debts(affected_account_id,space_id,source_kind,source_account_id,source_operation_id,source_device_id,lifecycle_operation_id,cut_epoch,cut_policy_version,cut_membership_version,cut_manifest_version,cut_state_version,recorded_at,reason) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,to_timestamp($13),$14)")
        .bind(affected.as_uuid()).bind(space.as_uuid()).bind(kind).bind(actor.as_uuid()).bind(operation).bind(device).bind(lifecycle.as_uuid()).bind(i64::from(fence.epoch.get())).bind(i(fence.policy_version.get())?).bind(i(fence.membership_version.get())?).bind(i(fence.manifest_version.get())?).bind(i(fence.state_version.get())?).bind(now.get()).bind(reason).execute(conn).await?;
    Ok(())
}
/// Independent permanent denial binds a real old signed ticket to a failed
/// native mark, before any consume/permit/serve/egress; never deny a new
/// exact fence just because older accounting remains unreconciled.
pub(crate) async fn require_no_read_revocation_debt(
    conn: &mut PgConnection,
    ticket: TicketId,
) -> Result<(), StoreError> {
    let denied:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM app.account_access_ticket_entries t JOIN app.space_fixture_read_bindings b ON b.account_id=t.account_id AND b.sequence=t.sequence AND b.ticket_id=t.ticket_id WHERE b.ticket_id=$1 AND app.space_fixture_read_debt_denies(t.account_id,t.space_id,t.fence_epoch,t.fence_policy_version,t.fence_membership_version,t.fence_state_version))").bind(ticket.as_uuid()).fetch_one(conn).await?;
    if denied { Err(INVALID) } else { Ok(()) }
}
