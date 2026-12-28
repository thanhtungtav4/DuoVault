//! Current authority of a proof-resolved fixture principal. This does not
//! verify the proof: the HTTP composition must do so independently, and
//! no client-provided device id is accepted as evidence. Snapshot is loaded
//! under the actual authoritative locks before any transfer/journal writes.
use crate::StoreError;
use duovault_domain::{
    ids::{AccountId, DeviceId, VaultTransferId},
    lease::AccountState,
    sensitive_action::{AccountRestriction, DeviceTrustState, RestrictionInitiator},
    vault_transfer::{
        OtherActiveVaultTransfer, StoreForwardIo, VaultTransferSnapshot, authorize_store_forward_io,
    },
};
use sqlx::PgConnection;
use uuid::Uuid;
const INVALID: StoreError = StoreError::InvalidStoredState;

pub(crate) async fn check_relay_actor(
    conn: &mut PgConnection,
    account: AccountId,
    transfer: VaultTransferId,
    actor: DeviceId,
    io: StoreForwardIo,
) -> Result<(), StoreError> {
    let (snapshot, source, destination) =
        load_relay_snapshot(conn, account, transfer, Some(actor), false).await?;
    authorize_store_forward_io(&snapshot, account, source, destination, io).map_err(|_| INVALID)
}

/// The transfer row is locked before any mutable journal. For lifecycle
/// changes take UPDATE on first access, never upgrade a shared lock.
pub(crate) async fn load_relay_snapshot(
    conn: &mut PgConnection,
    account: AccountId,
    transfer: VaultTransferId,
    actor: Option<DeviceId>,
    lifecycle: bool,
) -> Result<(VaultTransferSnapshot, DeviceId, DeviceId), StoreError> {
    let a = account.as_uuid();
    let t = transfer.as_uuid();
    // Device registry lock precedes account restriction/transfer locks. All
    // device mutations lock its head, so the active set cannot move during
    // the transaction. Missing/unknown compound state refuses authorization.
    let primary: Uuid = sqlx::query_scalar(
        "SELECT primary_device_id FROM app.account_device_registries WHERE account_id=$1 FOR SHARE",
    )
    .bind(a)
    .fetch_one(&mut *conn)
    .await?;
    if lifecycle {
        let _: i64 = sqlx::query_scalar(
            "SELECT generation FROM app.account_operation_ledgers WHERE account_id=$1 FOR UPDATE",
        )
        .bind(a)
        .fetch_one(&mut *conn)
        .await?;
        let _: i64 = sqlx::query_scalar(
            "SELECT generation FROM app.account_audit_logs WHERE account_id=$1 FOR UPDATE",
        )
        .bind(a)
        .fetch_one(&mut *conn)
        .await?;
    }
    let lock: String = sqlx::query_scalar(
        "SELECT state_kind FROM app.account_locks WHERE account_id=$1 FOR SHARE",
    )
    .bind(a)
    .fetch_one(&mut *conn)
    .await?;
    let closure: String = sqlx::query_scalar(
        "SELECT state_kind FROM app.account_closures WHERE account_id=$1 FOR SHARE",
    )
    .bind(a)
    .fetch_one(&mut *conn)
    .await?;
    let (email,initiator):(String,Option<Uuid>)=sqlx::query_as("SELECT state_kind,pending_initiated_by_device_id FROM app.account_email_changes WHERE account_id=$1 FOR SHARE").bind(a).fetch_one(&mut *conn).await?;
    let pending = match email.as_str() {
        "idle" => None,
        "pending_safety_wait" => Some(RestrictionInitiator::Known(
            initiator
                .map(|id| DeviceId::from_uuid(id).ok_or(INVALID))
                .transpose()?,
        )),
        _ => return Err(INVALID),
    };
    let restriction = match lock.as_str() {
        "unlocked" => pending.map_or(AccountRestriction::None, |initiator| {
            AccountRestriction::PendingEmailChangeWithoutOldEmail { initiator }
        }),
        "locked" | "unlock_pending" => AccountRestriction::Locked {
            pending_email_change_initiator: pending,
        },
        _ => return Err(INVALID),
    };
    let account_state = match closure.as_str() {
        "active" => AccountState::Active,
        "closed" => AccountState::Inactive,
        _ => AccountState::Unknown,
    };
    let (source,destination):(Uuid,Uuid)=sqlx::query_as(if lifecycle {"SELECT source_device_id,destination_device_id FROM app.account_vault_transfers WHERE account_id=$1 AND transfer_id=$2 AND channel='store_and_forward' FOR UPDATE"} else {"SELECT source_device_id,destination_device_id FROM app.account_vault_transfers WHERE account_id=$1 AND transfer_id=$2 AND channel='store_and_forward' FOR SHARE"}).bind(a).bind(t).fetch_one(&mut *conn).await?;
    let rows:Vec<(Uuid,String)>=sqlx::query_as("SELECT device_id,status FROM app.account_devices WHERE account_id=$1 AND device_id IN($2,$3) ORDER BY device_id FOR SHARE").bind(a).bind(source).bind(destination).fetch_all(&mut *conn).await?;
    if rows.len() != 2 {
        return Err(INVALID);
    }
    let trust = |id: Uuid| -> Result<DeviceTrustState, StoreError> {
        let status = rows.iter().find(|r| r.0 == id).ok_or(INVALID)?.1.as_str();
        match status {
            "active" => Ok(if id == primary {
                DeviceTrustState::TrustedPrimary
            } else {
                DeviceTrustState::TrustedSecondary
            }),
            "revoked" => Ok(DeviceTrustState::Revoked),
            _ => Err(INVALID),
        }
    };
    let expected_source = DeviceId::from_uuid(source).ok_or(INVALID)?;
    let expected_destination = DeviceId::from_uuid(destination).ok_or(INVALID)?;
    let snapshot = VaultTransferSnapshot::new(
        account,
        account_state,
        restriction,
        DeviceId::from_uuid(primary).ok_or(INVALID)?,
        trust(source)?,
        trust(destination)?,
        actor,
        actor
            .map(|d| trust(d.as_uuid()))
            .transpose()?
            .unwrap_or(DeviceTrustState::Untrusted),
        OtherActiveVaultTransfer::None,
    );
    Ok((snapshot, expected_source, expected_destination))
}
