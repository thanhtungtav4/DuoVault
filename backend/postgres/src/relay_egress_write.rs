//! Disposable real PG17 data-plane fixture. The owning composition must hold
//! the exclusive filesystem handle across reserve, read, and settle. A
//! destination identity here is not a proof of possession; the route must
//! obtain it from its trusted proof verifier, not the request body.
use crate::{PgStore, StoreError};
use duovault_domain::{
    cto_policy::RELAY_STORE_FORWARD_READER_LEASE_SECS,
    ids::DeviceId,
    invite::UnixSeconds,
    vault_transfer::{StoreForwardIo, store_forward_reader_lease},
};
use duovault_relay::{
    disk_store::{DiskPartStore, OpaquePartStore, PartKey, PartMetadata},
    egress_plan::{
        EgressPlan, EgressPolicyInputs, EgressSnapshot, ReaderBinding, ReaderRecord, ReaderRequest,
        ReaderState, plan_egress,
    },
};
use sqlx::PgConnection;
use std::fmt;
use uuid::Uuid;

const INVALID: StoreError = StoreError::InvalidStoredState;

pub struct FixtureReader {
    record: ReaderRecord,
    destination: DeviceId,
    part: Uuid,
    sha256: [u8; 32],
}

impl fmt::Debug for FixtureReader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FixtureReader(..)")
    }
}

#[derive(Debug)]
pub enum FixtureReaderOutcome {
    ExactStatus(ReaderState),
    Busy,
    NeedsFence,
    Reserved(FixtureReader),
}

fn counter(n: i64) -> Result<u64, StoreError> {
    u64::try_from(n).map_err(|_| INVALID)
}
fn signed(n: u64) -> Result<i64, StoreError> {
    i64::try_from(n).map_err(|_| INVALID)
}

type ReaderRow = (Uuid, Uuid, i64, i64, Uuid, i64, i64, String);
fn decode(row: ReaderRow, binding: ReaderBinding) -> Result<ReaderRecord, StoreError> {
    let (id, object, off, len, fence, created, lease, state) = row;
    let state = match state.as_str() {
        "reserved" => ReaderState::Reserved,
        "completed" => ReaderState::Completed,
        "aborted" => ReaderState::Aborted,
        _ => return Err(INVALID),
    };
    Ok(ReaderRecord {
        binding,
        request: ReaderRequest {
            id,
            object,
            offset: counter(off)?,
            len: counter(len)?,
        },
        fence,
        created_at: UnixSeconds::new(created),
        lease_until: UnixSeconds::new(lease),
        state,
    })
}

async fn lock_scope(
    conn: &mut PgConnection,
    binding: ReaderBinding,
    destination: DeviceId,
    live: bool,
) -> Result<UnixSeconds, StoreError> {
    if live {
        crate::relay_authority::check_relay_actor(
            conn,
            binding.account,
            binding.transfer,
            destination,
            StoreForwardIo::Download,
        )
        .await?;
    }
    let a = binding.account.as_uuid();
    let t = binding.transfer.as_uuid();
    let deadline: Option<i64> = sqlx::query_scalar(
        "SELECT floor(extract(epoch FROM app.guard_relay_egress_scope($1,$2,$3)))::bigint",
    )
    .bind(a)
    .bind(t)
    .bind(live)
    .fetch_one(&mut *conn)
    .await?;
    let actual:Uuid=sqlx::query_scalar("SELECT destination_device_id FROM app.account_vault_transfers WHERE account_id=$1 AND transfer_id=$2")
        .bind(a).bind(t).fetch_one(&mut *conn).await?;
    if actual != destination.as_uuid() {
        return Err(INVALID);
    }
    Ok(UnixSeconds::new(deadline.ok_or(INVALID)?))
}

async fn read_reader(
    conn: &mut PgConnection,
    binding: ReaderBinding,
    id: Option<Uuid>,
) -> Result<Option<ReaderRecord>, StoreError> {
    let row: Option<ReaderRow> = if let Some(id) = id {
        sqlx::query_as("SELECT request_id,object_id,offset_bytes,range_bytes,owner_fence,extract(epoch FROM created_at)::bigint,extract(epoch FROM lease_until)::bigint,state FROM app.relay_egress_readers WHERE account_id=$1 AND transfer_id=$2 AND request_id=$3").bind(binding.account.as_uuid()).bind(binding.transfer.as_uuid()).bind(id).fetch_optional(conn).await?
    } else {
        sqlx::query_as("SELECT request_id,object_id,offset_bytes,range_bytes,owner_fence,extract(epoch FROM created_at)::bigint,extract(epoch FROM lease_until)::bigint,state FROM app.relay_egress_readers WHERE account_id=$1 AND transfer_id=$2 AND state='reserved'").bind(binding.account.as_uuid()).bind(binding.transfer.as_uuid()).fetch_optional(conn).await?
    };
    row.map(|r| decode(r, binding)).transpose()
}

impl PgStore {
    /// A new exclusive disk owner (or a drained existing owner) may reclaim
    /// exactly the expired reserved reader. No refund; no body is read.
    /// # Errors
    /// Invalid current authority or DB fence.
    pub async fn reclaim_fake_expired_reader(
        &self,
        binding: ReaderBinding,
        destination: DeviceId,
        _owner: &mut DiskPartStore,
    ) -> Result<bool, StoreError> {
        let mut tx = self.begin().await?;
        let changed=tx.run(async |conn|{
            lock_scope(conn,binding,destination,true).await?;
            let a=binding.account.as_uuid();let t=binding.transfer.as_uuid();
            let _:i64=sqlx::query_scalar("SELECT generation FROM app.relay_egress_meters WHERE account_id=$1 AND transfer_id=$2 FOR UPDATE").bind(a).bind(t).fetch_one(&mut *conn).await?;
            let Some(reader)=read_reader(conn,binding,None).await? else{return Ok(false);};
            let n=sqlx::query("UPDATE app.relay_egress_readers SET state='aborted',generation=2 WHERE account_id=$1 AND transfer_id=$2 AND request_id=$3 AND owner_fence=$4 AND state='reserved' AND generation=1 AND lease_until<=clock_timestamp()").bind(a).bind(t).bind(reader.request.id).bind(reader.fence).execute(conn).await?.rows_affected();
            Ok(n==1)
        }).await?;
        tx.commit().await?;
        Ok(changed)
    }
}

impl PgStore {
    /// Reserve one exact committed chunk and charge its byte/count budget in
    /// the same transaction. An exact replay returns metadata status only.
    /// Fixture identity must be independently resolved by the caller.
    /// # Errors
    /// Invalid scope, exhausted policy, inconsistent journal, or DB failure.
    pub async fn reserve_fake_relay_reader(
        &self,
        binding: ReaderBinding,
        destination: DeviceId,
        request: ReaderRequest,
        fence: Uuid,
        _owner: &DiskPartStore,
    ) -> Result<FixtureReaderOutcome, StoreError> {
        let mut tx = self.begin().await?;
        let result=tx.run(async |conn|{
            let a=binding.account.as_uuid();let t=binding.transfer.as_uuid();
            let deadline=lock_scope(conn,binding,destination,true).await?;
            // One existing lock domain for meter and reader; no lock upgrade.
            let (used,generation):(i64,i64)=sqlx::query_as("SELECT used_bytes,generation FROM app.relay_egress_meters WHERE account_id=$1 AND transfer_id=$2 FOR UPDATE")
                .bind(a).bind(t).fetch_one(&mut *conn).await?;
            let (total,parts,chunk,obj_bytes,limit,requests,lease):(i64,i64,i64,i64,i64,i64,i64)=sqlx::query_as("SELECT p.total_bytes,p.part_count,p.chunk_bytes,o.expected_bytes,e.limit_bytes,e.max_requests,e.max_reader_lease_secs FROM app.relay_upload_packages p JOIN app.relay_upload_objects o USING(account_id,transfer_id) JOIN app.relay_egress_allowances e USING(account_id,transfer_id) WHERE p.account_id=$1 AND p.transfer_id=$2 AND o.object_id=$3")
                .bind(a).bind(t).bind(request.object).fetch_one(&mut *conn).await?;
            let exact=read_reader(conn,binding,Some(request.id)).await?;
            let outstanding=read_reader(conn,binding,None).await?;
            let now=UnixSeconds::new(sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint").fetch_one(&mut *conn).await?);
            let max_lease=store_forward_reader_lease(now,deadline).ok_or(INVALID)?;
            if lease<=0{return Err(INVALID);}
            let lease_until=UnixSeconds::new(now.get().checked_add(lease.min(RELAY_STORE_FORWARD_READER_LEASE_SECS)).ok_or(INVALID)?).min(max_lease);
            let snapshot=EgressSnapshot{binding,object:request.object,object_bytes:counter(obj_bytes)?,chunk_bytes:counter(chunk)?,package_bytes:counter(total)?,part_count:counter(parts)?,retention_deadline:deadline,used_bytes:counter(used)?,used_requests:counter(generation.checked_sub(1).ok_or(INVALID)?)?,exact,outstanding};
            let plan=plan_egress(snapshot,request,fence,Some(EgressPolicyInputs{limit_bytes:counter(limit)?,limit_requests:counter(requests)?,new_lease_until:lease_until}),now).map_err(|_|INVALID)?;
            match plan{
                EgressPlan::ExactStatus(s)=>Ok(FixtureReaderOutcome::ExactStatus(s)),
                EgressPlan::Busy=>Ok(FixtureReaderOutcome::Busy),
                EgressPlan::NeedsFence=>Ok(FixtureReaderOutcome::NeedsFence),
                EgressPlan::New{used_bytes,used_requests,record}=>{
                    let (part,sha):(Uuid,Vec<u8>)=sqlx::query_as("SELECT part_id,sha256 FROM app.relay_upload_parts WHERE account_id=$1 AND transfer_id=$2 AND object_id=$3 AND offset_bytes=$4 AND part_bytes=$5 AND state='committed'").bind(a).bind(t).bind(request.object).bind(signed(request.offset)?).bind(signed(request.len)?).fetch_one(&mut *conn).await?;
                    if part.is_nil(){return Err(INVALID);}
                    let (created,until):(i64,i64)=sqlx::query_as("INSERT INTO app.relay_egress_readers(account_id,transfer_id,request_id,object_id,owner_fence,offset_bytes,range_bytes,lease_until,state,generation) VALUES($1,$2,$3,$4,$5,$6,$7,to_timestamp($8),'reserved',1) RETURNING extract(epoch FROM created_at)::bigint,extract(epoch FROM lease_until)::bigint")
                        .bind(a).bind(t).bind(request.id).bind(request.object).bind(fence).bind(signed(request.offset)?).bind(signed(request.len)?).bind(record.lease_until.get()).fetch_one(&mut *conn).await?;
                    if until!=record.lease_until.get(){return Err(INVALID);}
                    let next=signed(used_requests.checked_add(1).ok_or(INVALID)?)?;
                    let changed=sqlx::query("UPDATE app.relay_egress_meters SET used_bytes=$3,generation=$4 WHERE account_id=$1 AND transfer_id=$2 AND used_bytes=$5 AND generation=$6").bind(a).bind(t).bind(signed(used_bytes)?).bind(next).bind(used).bind(generation).execute(conn).await?.rows_affected();
                    if changed!=1{return Err(INVALID);}
                    Ok(FixtureReaderOutcome::Reserved(FixtureReader{record:ReaderRecord{created_at:UnixSeconds::new(created),..record},destination,part,sha256:sha.try_into().map_err(|_|INVALID)?}))
                }
            }
        }).await?;
        tx.commit().await?;
        Ok(result)
    }

    /// Check exact live reader, target and DB lease before copying one bounded
    /// immutable chunk from the actual filesystem owner. No body streaming
    /// or receipt is implied; the caller must keep the owner and drain.
    /// # Errors
    /// Invalid/revoked/expired reader, changed fence, or disk/DB failure.
    pub async fn read_fake_relay_reader(
        &self,
        reader: &FixtureReader,
        disk: &mut DiskPartStore,
    ) -> Result<Vec<u8>, StoreError> {
        let r = reader.record;
        let mut tx = self.begin().await?;
        tx.run(async |conn| {
            lock_scope(conn, r.binding, reader.destination, true).await?;
            let exact = read_reader(conn, r.binding, Some(r.request.id)).await?;
            let live: bool = sqlx::query_scalar("SELECT clock_timestamp()<to_timestamp($1)")
                .bind(r.lease_until.get())
                .fetch_one(conn)
                .await?;
            if !live || exact != Some(r) {
                return Err(INVALID);
            }
            Ok(())
        })
        .await?;
        let mut output = vec![0; usize::try_from(r.request.len).map_err(|_| INVALID)?];
        disk.read_range(
            PartKey::from_ids(r.binding.account, r.binding.transfer, reader.part).ok_or(INVALID)?,
            PartMetadata {
                len: r.request.len,
                sha256: reader.sha256,
            },
            0,
            &mut output,
        )
        .map_err(|_| StoreError::Unavailable)?;
        tx.commit().await?;
        Ok(output)
    }

    /// Settle only this exact reserved reader. Hold the exclusive disk owner
    /// until all local IO/body readers are drained; abort never refunds.
    /// # Errors
    /// Mismatched/outdated reader, unavailable DB, or invalid live completion.
    pub async fn finish_fake_relay_reader(
        &self,
        reader: FixtureReader,
        _owner: &mut DiskPartStore,
        completed: bool,
    ) -> Result<(), StoreError> {
        let r = reader.record;
        let mut tx = self.begin().await?;
        tx.run(async |conn|{
            lock_scope(conn,r.binding,reader.destination,completed).await?;
            let a=r.binding.account.as_uuid();let t=r.binding.transfer.as_uuid();
            let _:i64=sqlx::query_scalar("SELECT generation FROM app.relay_egress_meters WHERE account_id=$1 AND transfer_id=$2 FOR UPDATE").bind(a).bind(t).fetch_one(&mut *conn).await?;
            let changed=sqlx::query("UPDATE app.relay_egress_readers SET state=$5,generation=2 WHERE account_id=$1 AND transfer_id=$2 AND request_id=$3 AND owner_fence=$4 AND state='reserved' AND generation=1").bind(a).bind(t).bind(r.request.id).bind(r.fence).bind(if completed{"completed"}else{"aborted"}).execute(conn).await?.rows_affected();
            if changed!=1{return Err(INVALID);}Ok(())
        }).await?;
        tx.commit().await
    }
}
