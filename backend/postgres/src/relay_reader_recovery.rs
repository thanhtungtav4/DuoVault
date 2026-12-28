//! Test-only composition of the real local exclusive owner with the exact
//! durable reader recovery CAS. Not exposed to HTTP or normal builds.
use crate::{PgStore, StoreError};
use duovault_domain::ids::{AccountId, VaultTransferId};
use duovault_relay::disk_store::{DiskError, DiskPartStore};
use std::{fmt, path::Path};
use uuid::Uuid;

/// The private field keeps the exclusive OS owner alive across the DB COMMIT.
/// The trusted fixture supplies the service root; request data cannot select
/// it. A real network adapter must additionally drain the existing body task.
pub struct FixtureRecoveryOwner {
    _disk: DiskPartStore,
}
impl fmt::Debug for FixtureRecoveryOwner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FixtureRecoveryOwner(..)")
    }
}
impl FixtureRecoveryOwner {
    /// Acquire the actual exclusive root owner anew, not a caller boolean.
    /// # Errors
    /// Existing owner, unsafe namespace or unavailable disk.
    pub fn acquire(trusted_root: &Path) -> Result<Self, DiskError> {
        Ok(Self {
            _disk: DiskPartStore::open(trusted_root)?,
        })
    }

    /// Abort only the exact expired outstanding reader while still holding
    /// the owner. An absent, wrong-fence, unexpired or already closed row
    /// returns false; the reservation charge is never refunded.
    /// # Errors
    /// Invalid scope, DB unavailable or rejected transaction.
    pub async fn reclaim_expired(
        &mut self,
        store: &PgStore,
        account: AccountId,
        transfer: VaultTransferId,
        request: Uuid,
        old_fence: Uuid,
    ) -> Result<bool, StoreError> {
        if request.is_nil() || old_fence.is_nil() {
            return Err(StoreError::InvalidStoredState);
        }
        let mut tx = store.begin().await?;
        let changed=tx.run(async |conn| {
            let a=account.as_uuid();let t=transfer.as_uuid();
            // Same order as reader reservation and physical capacity release.
            sqlx::query("SELECT app.guard_relay_egress_scope($1,$2,false)").bind(a).bind(t).execute(&mut *conn).await?;
            let _:i64=sqlx::query_scalar("SELECT generation FROM app.relay_egress_meters WHERE account_id=$1 AND transfer_id=$2 FOR UPDATE").bind(a).bind(t).fetch_optional(&mut *conn).await?.ok_or(StoreError::InvalidStoredState)?;
            let affected=sqlx::query("UPDATE app.relay_egress_readers SET state='aborted',generation=2 WHERE account_id=$1 AND transfer_id=$2 AND request_id=$3 AND owner_fence=$4 AND generation=1 AND state='reserved' AND lease_until<=clock_timestamp()")
                .bind(a).bind(t).bind(request).bind(old_fence).execute(conn).await?.rows_affected();
            Ok(affected==1)
        }).await?;
        tx.commit().await?;
        Ok(changed)
    }
}
