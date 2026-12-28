//! Compiled only by the disposable real-PG17 test runner. NOT reachable in
//! normal builds and NOT a real PoP/session/deadline verifier. These methods
//! exercise the exact transactional journal with synthetic fixtures while
//! policy and the device verifier are pending.
use super::*;
use crate::PgStore;
use duovault_domain::{
    ids::DeviceId,
    vault_transfer::{StoreForwardIo, VaultTransferChannel},
};
use duovault_relay::{
    admission::{ExpectedRelaySessionBinding, SessionByteMeterRecord},
    disk_store::{DiskPartStore, OpaquePartStore, PartKey, PartMetadata},
    persistence::plan_store_forward_ingress,
};

pub struct FixtureReservation {
    account: AccountId,
    transfer: VaultTransferId,
    actor: DeviceId,
    part: PartDescriptor,
    attempt: Uuid,
    fence: Uuid,
}
impl std::fmt::Debug for FixtureReservation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FixtureReservation(..)")
    }
}
#[derive(Debug)]
pub enum FixtureReserveOutcome {
    AlreadyCommitted,
    NeedsRecovery,
    Reserved(FixtureReservation),
}

impl PgStore {
    /// Real transactional **fake fixture** reservation. Exact replay does not
    /// consume a byte. Retry is charged under CTO-RELAY-02. Returned only
    /// after DB COMMIT, no permission to accept live data.
    /// # Errors
    /// Any inconsistent fixture, meter denial or DB failure.
    pub async fn reserve_fake_initial_relay_part(
        &self,
        account: AccountId,
        transfer: VaultTransferId,
        actor: DeviceId,
        part: PartDescriptor,
        fence: Uuid,
    ) -> Result<FixtureReserveOutcome, StoreError> {
        if fence.is_nil() {
            return Err(INVALID);
        }
        let mut tx = self.begin().await?;
        let result=tx.run(async |conn|{
            let a=account.as_uuid();let t=transfer.as_uuid();
            crate::relay_authority::check_relay_actor(conn,account,transfer,actor,StoreForwardIo::Upload).await?;
            // The immutable exact committed part can report status (never
            // consume body or meter) during stored/receiving retention too.
            let phase:String=sqlx::query_scalar("SELECT phase FROM app.account_vault_transfers WHERE account_id=$1 AND transfer_id=$2").bind(a).bind(t).fetch_one(&mut *conn).await?;
            if matches!(phase.as_str(),"stored_on_relay"|"receiving") {
                sqlx::query("SELECT app.guard_relay_egress_scope($1,$2,true)").bind(a).bind(t).execute(&mut *conn).await?;
                let exact:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM app.relay_upload_parts p JOIN app.relay_upload_attempts a USING(account_id,transfer_id,part_id) WHERE p.account_id=$1 AND p.transfer_id=$2 AND p.part_id=$3 AND p.object_id=$4 AND p.offset_bytes=$5 AND p.part_bytes=$6 AND p.sha256=$7 AND p.state='committed' AND a.state='committed')").bind(a).bind(t).bind(part.id).bind(part.object).bind(i64::try_from(part.offset).map_err(|_|INVALID)?).bind(i64::try_from(part.bytes).map_err(|_|INVALID)?).bind(part.sha256.as_slice()).fetch_one(&mut *conn).await?;
                return if exact{Ok(FixtureReserveOutcome::AlreadyCommitted)}else{Err(INVALID)};
            }
            // Exclusivity is acquired directly, never upgraded from SHARE.
            lock_active_upload(conn,a,t,true).await?;
            let initial=match preview(conn,account,transfer,&part).await?{
                PartPlan::AlreadyCommitted=>return Ok(FixtureReserveOutcome::AlreadyCommitted),
                PartPlan::RecoverOutstanding=>return Ok(FixtureReserveOutcome::NeedsRecovery),
                PartPlan::ReserveRetry=>false,
                PartPlan::ReserveInitial=>true,
            };
            let row:(i64,Vec<u8>,i64,i64)=sqlx::query_as("SELECT t.declared_vault_ciphertext_bytes::bigint,t.manifest_digest,m.used_bytes::bigint,m.generation FROM app.account_vault_transfers t JOIN app.account_relay_admission_meters m USING(account_id,transfer_id) WHERE t.account_id=$1 AND t.transfer_id=$2")
                .bind(a).bind(t).fetch_one(&mut *conn).await?;
            let expected=ExpectedRelaySessionBinding{transfer_id:transfer,channel:VaultTransferChannel::StoreAndForward,declared_vault_ciphertext_bytes:counter(row.0)?,manifest_digest:row.1.try_into().map_err(|_|INVALID)?};
            let old=SessionByteMeterRecord{transfer_id:transfer,channel:expected.channel,declared_vault_ciphertext_bytes:expected.declared_vault_ciphertext_bytes,manifest_digest:expected.manifest_digest,used_bytes:counter(row.2)?};
            let planned=plan_store_forward_ingress(old,&expected,part.bytes).map_err(|_|INVALID)?;
            let attempt=Uuid::new_v4();
            let off=i64::try_from(part.offset).map_err(|_|INVALID)?;let len=i64::try_from(part.bytes).map_err(|_|INVALID)?;
            if initial { sqlx::query("INSERT INTO app.relay_upload_parts VALUES($1,$2,$3,$4,$5,$6,$7,'pending',1)")
                .bind(a).bind(t).bind(part.id).bind(part.object).bind(off).bind(len).bind(part.sha256.as_slice()).execute(&mut *conn).await?; }
            sqlx::query("INSERT INTO app.relay_upload_attempts VALUES($1,$2,$3,$4,$5,$6,$7,'reserved',1)")
                .bind(a).bind(t).bind(part.id).bind(attempt).bind(fence).bind(len).bind(if initial { "initial" } else { "retry" }).execute(&mut *conn).await?;
            let rows=sqlx::query("UPDATE app.account_relay_admission_meters SET used_bytes=$3,generation=generation+1 WHERE account_id=$1 AND transfer_id=$2 AND generation=$4 AND used_bytes=$5")
                .bind(a).bind(t).bind(i64::try_from(planned.used_bytes).map_err(|_|INVALID)?).bind(row.3).bind(row.2).execute(conn).await?.rows_affected();
            if rows!=1{return Err(INVALID);}
            Ok(FixtureReserveOutcome::Reserved(FixtureReservation{account,transfer,actor,part,attempt,fence}))
        }).await?;
        tx.commit().await?;
        Ok(result)
    }
    /// Reopen a durable outstanding fixture after losing the in-memory
    /// reservation. An actual disk-owner lock is required before settling;
    /// the returned token does not itself authorize bytes or a new writer.
    /// # Errors
    /// Missing exact pending attempt, conflicting state or unavailable DB.
    pub async fn reopen_fake_reserved_relay_part(
        &self,
        account: AccountId,
        transfer: VaultTransferId,
        actor: DeviceId,
        part: PartDescriptor,
    ) -> Result<FixtureReservation, StoreError> {
        let mut tx = self.begin().await?;
        let result=tx.run(async |conn|{
            crate::relay_authority::check_relay_actor(conn,account,transfer,actor,StoreForwardIo::Upload).await?;
            if preview(conn,account,transfer,&part).await?!=PartPlan::RecoverOutstanding{return Err(INVALID);}
            let (attempt,fence):(Uuid,Uuid)=sqlx::query_as("SELECT attempt_id,owner_fence FROM app.relay_upload_attempts WHERE account_id=$1 AND transfer_id=$2 AND part_id=$3 AND state='reserved'")
                .bind(account.as_uuid()).bind(transfer.as_uuid()).bind(part.id).fetch_one(conn).await?;
            if attempt.is_nil()||fence.is_nil(){return Err(INVALID);}
            Ok(FixtureReservation{account,transfer,actor,part,attempt,fence})
        }).await?;
        tx.commit().await?;
        Ok(result)
    }
    /// Test-only abort. Confirm the staging namespace is absent first; a
    /// published final cannot be discarded and remains outstanding. The
    /// original ingress spend is intentionally never refunded.
    /// # Errors
    /// Disk discard failure, fence mismatch, wrong phase or unavailable DB.
    pub async fn abort_fake_initial_relay_part(
        &self,
        reservation: FixtureReservation,
        disk: &mut DiskPartStore,
    ) -> Result<(), StoreError> {
        let FixtureReservation {
            account,
            transfer,
            actor: _,
            part,
            attempt,
            fence,
        } = reservation;
        disk.discard_partial(PartKey::from_ids(account, transfer, part.id).ok_or(INVALID)?)
            .map_err(|_| StoreError::Unavailable)?;
        let mut tx = self.begin().await?;
        tx.run(async |conn|{
            let a=account.as_uuid();let t=transfer.as_uuid();lock_active_upload(conn,a,t,true).await?;
            if preview(conn,account,transfer,&part).await?!=PartPlan::RecoverOutstanding{return Err(INVALID);}
            let n=sqlx::query("UPDATE app.relay_upload_attempts SET state='aborted',generation=2 WHERE account_id=$1 AND transfer_id=$2 AND part_id=$3 AND attempt_id=$4 AND owner_fence=$5 AND state='reserved'")
                .bind(a).bind(t).bind(part.id).bind(attempt).bind(fence).execute(conn).await?.rows_affected();
            if n!=1{return Err(INVALID);} Ok(())
        }).await?;
        tx.commit().await
    }

    /// Test-only completion: verify published bytes via the real disk owner,
    /// then commit exact attempt + part + prefix. No true device proof.
    /// # Errors
    /// File missing/invalid, mismatched fence or state, or unavailable DB.
    pub async fn commit_fake_initial_relay_part(
        &self,
        reservation: FixtureReservation,
        disk: &mut DiskPartStore,
    ) -> Result<(), StoreError> {
        let FixtureReservation {
            account,
            transfer,
            actor,
            part,
            attempt,
            fence,
        } = reservation;
        disk.recover(
            PartKey::from_ids(account, transfer, part.id).ok_or(INVALID)?,
            PartMetadata {
                len: part.bytes,
                sha256: part.sha256,
            },
        )
        .map_err(|_| StoreError::Unavailable)?;
        let mut tx = self.begin().await?;
        tx.run(async |conn|{
            crate::relay_authority::check_relay_actor(conn,account,transfer,actor,StoreForwardIo::Upload).await?;
            let a=account.as_uuid();let t=transfer.as_uuid();lock_active_upload(conn,a,t,true).await?;
            if preview(conn,account,transfer,&part).await?!=PartPlan::RecoverOutstanding{return Err(INVALID);}
            let n=sqlx::query("UPDATE app.relay_upload_attempts SET state='committed',generation=2 WHERE account_id=$1 AND transfer_id=$2 AND part_id=$3 AND attempt_id=$4 AND owner_fence=$5 AND state='reserved'")
                .bind(a).bind(t).bind(part.id).bind(attempt).bind(fence).execute(&mut *conn).await?.rows_affected();
            if n!=1{return Err(INVALID);}
            let n=sqlx::query("UPDATE app.relay_upload_parts SET state='committed',generation=2 WHERE account_id=$1 AND transfer_id=$2 AND part_id=$3 AND state='pending'")
                .bind(a).bind(t).bind(part.id).execute(&mut *conn).await?.rows_affected();
            if n!=1{return Err(INVALID);}
            let off=i64::try_from(part.offset).map_err(|_|INVALID)?;let end=i64::try_from(part.offset.checked_add(part.bytes).ok_or(INVALID)?).map_err(|_|INVALID)?;
            let n=sqlx::query("UPDATE app.relay_upload_progress SET committed_bytes=$5,generation=generation+1,last_part_id=$4 WHERE account_id=$1 AND transfer_id=$2 AND object_id=$3 AND committed_bytes=$6")
                .bind(a).bind(t).bind(part.object).bind(part.id).bind(end).bind(off).execute(conn).await?.rows_affected();
            if n!=1{return Err(INVALID);} Ok(())
        }).await?;
        tx.commit().await
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum FixtureCleanupOutcome {
    Released,
    AlreadyReleased,
}
impl PgStore {
    /// Disposable fixture only: terminal transfer with domain cleanup already
    /// confirmed or not_required. This does not mint a cleanup assertion for
    /// a pending domain transition. Real local disk erase must succeed before
    /// capacity release; any namespace/IO failure leaves all DB rows unchanged.
    /// No egress route or reader exists in this fixture; production must also
    /// fence and drain real readers and writers before deletion.
    /// # Errors
    /// Wrong phase/cleanup, outstanding writer, disk/DB failure.
    pub async fn release_fake_terminal_relay_capacity(
        &self,
        account: AccountId,
        transfer: VaultTransferId,
        disk: &mut DiskPartStore,
    ) -> Result<FixtureCleanupOutcome, StoreError> {
        let mut tx = self.begin().await?;
        let result=tx.run(async |conn|{
            let a=account.as_uuid();let t=transfer.as_uuid();
            let rc:bool=sqlx::query_scalar("SELECT pg_catalog.current_setting('transaction_isolation')='read committed'").fetch_one(&mut *conn).await?;
            if !rc{return Err(INVALID);}
            let (phase,cleanup):(String,String)=sqlx::query_as("SELECT phase,relay_cleanup FROM app.account_vault_transfers WHERE account_id=$1 AND transfer_id=$2 AND channel='store_and_forward' FOR SHARE")
                .bind(a).bind(t).fetch_optional(&mut *conn).await?.ok_or(INVALID)?;
            if !matches!(phase.as_str(),"completed"|"cancelled"|"expired"|"invalidated"|"failed")||!matches!(cleanup.as_str(),"confirmed"|"not_required"){return Err(INVALID);}
            let holder:Option<Uuid>=sqlx::query_scalar("SELECT active_store_forward_transfer_id FROM app.account_relay_admission_ledgers WHERE account_id=$1 FOR SHARE")
                .bind(a).fetch_optional(&mut *conn).await?.ok_or(INVALID)?;
            if holder==Some(t){return Err(INVALID);}
            let _:i64=sqlx::query_scalar("SELECT generation FROM app.account_relay_admission_meters WHERE account_id=$1 AND transfer_id=$2 FOR UPDATE")
                .bind(a).bind(t).fetch_optional(&mut *conn).await?.ok_or(INVALID)?;
            let (allocation,state,generation):(i64,String,i64)=sqlx::query_as("SELECT allocation_bytes,state,generation FROM app.relay_storage_reservations WHERE account_id=$1 AND transfer_id=$2 FOR UPDATE")
                .bind(a).bind(t).fetch_optional(&mut *conn).await?.ok_or(INVALID)?;
            let outstanding:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM app.relay_upload_attempts WHERE account_id=$1 AND transfer_id=$2 AND state='reserved')")
                .bind(a).bind(t).fetch_one(&mut *conn).await?;
            if outstanding||allocation<=0{return Err(INVALID);}
            if state=="released"&&generation==2{
                disk.erase_session(account,transfer).map_err(|_|StoreError::Unavailable)?;
                return Ok(FixtureCleanupOutcome::AlreadyReleased);
            }
            if state!="reserved"||generation!=1{return Err(INVALID);}
            let (reserved,budget_generation):(i64,i64)=sqlx::query_as("SELECT reserved_bytes,generation FROM app.relay_storage_budget WHERE singleton FOR UPDATE")
                .fetch_optional(&mut *conn).await?.ok_or(INVALID)?;
            if reserved<allocation{return Err(INVALID);}
            // Actual absence, no escaped FD; on any error, no release.
            disk.erase_session(account,transfer).map_err(|_|StoreError::Unavailable)?;
            let n=sqlx::query("UPDATE app.relay_storage_reservations SET state='released',generation=2 WHERE account_id=$1 AND transfer_id=$2 AND state='reserved' AND generation=1 AND allocation_bytes=$3")
                .bind(a).bind(t).bind(allocation).execute(&mut *conn).await?.rows_affected();if n!=1{return Err(INVALID);}
            let n=sqlx::query("UPDATE app.relay_storage_budget SET reserved_bytes=reserved_bytes-$1,generation=generation+1 WHERE singleton AND reserved_bytes=$2 AND generation=$3")
                .bind(allocation).bind(reserved).bind(budget_generation).execute(conn).await?.rows_affected();if n!=1{return Err(INVALID);}
            Ok(FixtureCleanupOutcome::Released)
        }).await?;
        tx.commit().await?;
        Ok(result)
    }
}
