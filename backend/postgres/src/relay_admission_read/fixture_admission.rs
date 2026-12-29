//! Disposable fake-data test harness. NOT a device authorization endpoint.
//! Uses existing domain admission and actual PostgreSQL capacity/layout CAS.
//! No production build surface until current PoP/session/deadline is wired.
use super::*;
use crate::PgStore;
use duovault_domain::{
    ids::DeviceId,
    vault_transfer::{StoreForwardIo, store_forward_request_budget},
};
use duovault_relay::{
    disk_store::{DiskPartStore, can_reserve_capacity},
    package_layout::{LayoutLimits, ObjectDeclaration, ObjectKind, validate_layout},
};
use std::fmt;

pub struct FixtureObjectDeclaration {
    pub declaration: ObjectDeclaration,
    pub expected_sha256: [u8; 32],
}
impl fmt::Debug for FixtureObjectDeclaration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FixtureObjectDeclaration(..)")
    }
}
#[derive(Debug, PartialEq, Eq)]
pub enum FixtureAdmissionOutcome {
    Created,
    AlreadyDeclared,
}
fn positive(value: i64) -> Result<u64, StoreError> {
    let n = u64::try_from(value).map_err(|_| INVALID)?;
    if n == 0 { Err(INVALID) } else { Ok(n) }
}
fn nonnegative(value: i64) -> Result<u64, StoreError> {
    u64::try_from(value).map_err(|_| INVALID)
}
fn signed(value: u64) -> Result<i64, StoreError> {
    i64::try_from(value).map_err(|_| INVALID)
}
fn kind(k: ObjectKind) -> &'static str {
    match k {
        ObjectKind::KeyPackage => "key_package",
        ObjectKind::CiphertextFile => "ciphertext_file",
    }
}

type LayoutConfig = (i64, i64, i64, i64, i64, i64, i64, Option<i64>);
impl PgStore {
    /// Real all-or-none admission, budget and immutable layout in a disposable
    /// fixture. The exclusive disk owner supplies physical capacity; no live
    /// device proof, deadline or route. Exact retries compare stored metadata
    /// and never reserve a new byte or update the admission watermark.
    /// # Errors
    /// Existing domain denial, malformed layout, unavailable capacity, DB or
    /// different exact declaration. Denial rolls back the complete transaction.
    pub async fn admit_fake_relay_package(
        &self,
        account: AccountId,
        transfer: VaultTransferId,
        actor: DeviceId,
        presented: &PresentedRelaySession,
        objects: &[FixtureObjectDeclaration],
        disk: &DiskPartStore,
    ) -> Result<FixtureAdmissionOutcome, StoreError> {
        let mut tx = self.begin().await?;
        let result = tx
            .run(async |conn| admit(conn, account, transfer, actor, presented, objects, disk).await)
            .await?;
        tx.commit().await?;
        Ok(result)
    }
}

async fn admit(
    conn: &mut PgConnection,
    account: AccountId,
    transfer: VaultTransferId,
    actor: DeviceId,
    presented: &PresentedRelaySession,
    objects: &[FixtureObjectDeclaration],
    disk: &DiskPartStore,
) -> Result<FixtureAdmissionOutcome, StoreError> {
    crate::relay_authority::check_relay_actor(
        conn,
        account,
        transfer,
        actor,
        StoreForwardIo::Admit,
    )
    .await?;
    let state = load(conn, account, transfer, true).await?;
    let a = account.as_uuid();
    let t = transfer.as_uuid();
    let (phase,total):(String,i64)=sqlx::query_as("SELECT phase,total_bytes::bigint FROM app.account_vault_transfers WHERE account_id=$1 AND transfer_id=$2")
        .bind(a).bind(t).fetch_one(&mut *conn).await?;
    if !(phase == "paired" || phase == "transferring") {
        return Err(INVALID);
    }
    let planned = plan_store_forward_admission(
        state.record,
        &state.expected,
        state.meter,
        &state.session,
        presented,
        state.now,
    )
    .map_err(|_| INVALID)?;
    // Exact replay is evaluated against the persisted declaration, not current
    // operator limits; a policy change cannot rewrite immutable object intent.
    let (admission, meter) = match planned {
        StoreForwardAdmissionPlan::AlreadyAdmitted(read) => {
            if !read.holds_slot {
                return Err(INVALID);
            }
            let package:(i64,i64,i64,i64,String)=sqlx::query_as("SELECT p.total_bytes,p.object_count,p.part_count,p.chunk_bytes,r.state FROM app.relay_upload_packages p JOIN app.relay_storage_reservations r USING(account_id,transfer_id) WHERE p.account_id=$1 AND p.transfer_id=$2")
                .bind(a).bind(t).fetch_optional(&mut *conn).await?.ok_or(INVALID)?;
            if package.0 != total || package.4 != "reserved" {
                return Err(INVALID);
            }
            let shape = validate_objects(
                objects,
                LayoutLimits {
                    chunk_bytes: positive(package.3)?,
                    max_objects: positive(package.1)?,
                    max_parts: positive(package.2)?,
                },
                positive(total)?,
            )?;
            if shape.objects != positive(package.1)? || shape.parts != positive(package.2)? {
                return Err(INVALID);
            }
            let mut shown: Vec<_> = objects
                .iter()
                .map(|o| {
                    (
                        o.declaration.id,
                        kind(o.declaration.kind).to_owned(),
                        signed(o.declaration.bytes),
                        o.expected_sha256.to_vec(),
                    )
                })
                .collect();
            shown.sort_unstable_by_key(|r| r.0);
            let expected:Vec<(Uuid,String,i64,Vec<u8>)>=sqlx::query_as("SELECT object_id,kind,expected_bytes,expected_sha256 FROM app.relay_upload_objects WHERE account_id=$1 AND transfer_id=$2 ORDER BY object_id LIMIT $3")
                .bind(a).bind(t).bind(package.1.checked_add(1).ok_or(INVALID)?).fetch_all(&mut *conn).await?;
            if expected.len() != shown.len()
                || expected
                    .into_iter()
                    .zip(shown)
                    .any(|(e, s)| e.0 != s.0 || e.1 != s.1 || Ok(e.2) != s.2 || e.3 != s.3)
            {
                return Err(INVALID);
            }
            return Ok(FixtureAdmissionOutcome::AlreadyDeclared);
        }
        StoreForwardAdmissionPlan::New {
            admission, meter, ..
        } => (admission, meter),
    };
    // Trusted operator limits, no seed/default and no policy number here.
    let cfg:LayoutConfig=sqlx::query_as("SELECT chunk_bytes,max_objects,max_parts,max_attempts,object_metadata_bytes,part_metadata_bytes,attempt_metadata_bytes,egress_request_metadata_bytes FROM app.relay_upload_layout_limits WHERE singleton")
        .fetch_optional(&mut *conn).await?.ok_or(INVALID)?;
    let limits = LayoutLimits {
        chunk_bytes: positive(cfg.0)?,
        max_objects: positive(cfg.1)?,
        max_parts: positive(cfg.2)?,
    };
    let shape = validate_objects(objects, limits, positive(total)?)?;
    let attempt_limit = store_forward_request_budget(shape.parts).ok_or(INVALID)?;
    if attempt_limit > positive(cfg.3)? || meter.used_bytes != 0 {
        return Err(INVALID);
    }
    let object_overhead = shape.objects.checked_mul(positive(cfg.4)?).ok_or(INVALID)?;
    let part_overhead = shape.parts.checked_mul(positive(cfg.5)?).ok_or(INVALID)?;
    let attempt_overhead = attempt_limit.checked_mul(positive(cfg.6)?).ok_or(INVALID)?;
    let egress_metadata = attempt_limit
        .checked_mul(positive(cfg.7.ok_or(INVALID)?)?)
        .ok_or(INVALID)?;
    let allocation = shape
        .total_bytes
        .checked_add(limits.chunk_bytes)
        .and_then(|n| n.checked_add(object_overhead))
        .and_then(|n| n.checked_add(part_overhead))
        .and_then(|n| n.checked_add(attempt_overhead))
        .and_then(|n| n.checked_add(egress_metadata))
        .ok_or(INVALID)?;
    let inodes = shape.parts.checked_add(2).ok_or(INVALID)?;
    // Canonical transfer->head->meter->budget. A new head is only created
    // for the prospective New bundle. Any later capacity denial rolls the
    // entire transaction back (including head and watermark). Concurrent
    // absent-head genesis can conflict on INSERT; do not retry unsafely.
    let generation = if let Some(g) = state.head_generation {
        g
    } else {
        sqlx::query("INSERT INTO app.account_relay_admission_ledgers(account_id,last_observed_at,active_store_forward_transfer_id,generation) VALUES($1,NULL,NULL,1)").bind(a).execute(&mut *conn).await?;
        1
    };
    let admitted_at = admission.admitted_at.get();
    sqlx::query("INSERT INTO app.account_relay_admissions(account_id,transfer_id,admitted_at) VALUES($1,$2,to_timestamp($3))").bind(a).bind(t).bind(admitted_at).execute(&mut *conn).await?;
    sqlx::query("INSERT INTO app.account_relay_admission_meters(account_id,transfer_id,used_bytes,generation) VALUES($1,$2,0,1)").bind(a).bind(t).execute(&mut *conn).await?;
    let changed=sqlx::query("UPDATE app.account_relay_admission_ledgers SET last_observed_at=to_timestamp($3),active_store_forward_transfer_id=$2,generation=generation+1 WHERE account_id=$1 AND generation=$4 AND active_store_forward_transfer_id IS NULL")
        .bind(a).bind(t).bind(admitted_at).bind(generation).execute(&mut *conn).await?.rows_affected();
    if changed != 1 {
        return Err(INVALID);
    }
    let budget:(i64,i64,i64,i64)=sqlx::query_as("SELECT limit_bytes,pg_margin_bytes,reserved_bytes,generation FROM app.relay_storage_budget WHERE singleton FOR UPDATE")
        .fetch_optional(&mut *conn).await?.ok_or(INVALID)?;
    // Fail closed on any legacy reserved row without declared inode accounting.
    // The global row lock serializes reservation changes. Physical observation
    // is made under this lock by the exclusive service-owned disk handle.
    let (missing,actual_bytes,actual_inodes):(i64,i64,i64)=sqlx::query_as("SELECT count(*) FILTER(WHERE p.transfer_id IS NULL),COALESCE(sum(r.allocation_bytes),0)::bigint,COALESCE(sum(p.allocated_inodes),0)::bigint FROM app.relay_storage_reservations r LEFT JOIN app.relay_upload_packages p USING(account_id,transfer_id) WHERE r.state='reserved'")
        .fetch_one(&mut *conn).await?;
    if missing != 0 || actual_bytes != budget.2 {
        return Err(INVALID);
    }
    let observation = disk
        .observe_capacity()
        .map_err(|_| StoreError::Unavailable)?;
    if !can_reserve_capacity(
        observation,
        nonnegative(budget.2)?,
        allocation,
        positive(budget.0)?,
        positive(budget.1)?,
        nonnegative(actual_inodes)?,
        inodes,
    ) {
        return Err(INVALID);
    }
    sqlx::query("INSERT INTO app.relay_storage_reservations(account_id,transfer_id,allocation_bytes,state,generation) VALUES($1,$2,$3,'reserved',1)")
        .bind(a).bind(t).bind(signed(allocation)?).execute(&mut *conn).await?;
    let changed=sqlx::query("UPDATE app.relay_storage_budget SET reserved_bytes=reserved_bytes+$1,generation=generation+1 WHERE singleton AND generation=$2 AND reserved_bytes=$3")
        .bind(signed(allocation)?).bind(budget.3).bind(budget.2).execute(&mut *conn).await?.rows_affected();
    if changed != 1 {
        return Err(INVALID);
    }
    sqlx::query("INSERT INTO app.relay_upload_packages(account_id,transfer_id,total_bytes,object_count,part_count,chunk_bytes,attempt_limit,allocated_inodes,egress_metadata_reserved_bytes) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)")
        .bind(a)
        .bind(t)
        .bind(total)
        .bind(signed(shape.objects)?)
        .bind(signed(shape.parts)?)
        .bind(cfg.0)
        .bind(signed(attempt_limit)?)
        .bind(signed(inodes)?)
        .bind(signed(egress_metadata)?)
        .execute(&mut *conn)
        .await?;
    for (i, o) in objects.iter().enumerate() {
        sqlx::query("INSERT INTO app.relay_upload_objects VALUES($1,$2,$3,$4,$5,$6,$7)")
            .bind(a)
            .bind(t)
            .bind(o.declaration.id)
            .bind(kind(o.declaration.kind))
            .bind(signed(o.declaration.bytes)?)
            .bind(o.expected_sha256.as_slice())
            .bind(i64::try_from(i + 1).map_err(|_| INVALID)?)
            .execute(&mut *conn)
            .await?;
    }
    // App can insert once, only in this admission transaction. Domain inputs
    // and exact metadata are recalculated independently by PG17 guard 0045.
    let egress = duovault_domain::vault_transfer::store_forward_egress_budget(shape.total_bytes)
        .ok_or(INVALID)?;
    sqlx::query("INSERT INTO app.relay_egress_allowances(account_id,transfer_id,limit_bytes,max_reader_lease_secs,max_requests,request_metadata_bytes) VALUES($1,$2,$3,60,$4,$5)")
        .bind(a).bind(t).bind(signed(egress)?).bind(signed(attempt_limit)?).bind(cfg.7.ok_or(INVALID)?).execute(&mut *conn).await?;
    Ok(FixtureAdmissionOutcome::Created)
}
fn validate_objects(
    objects: &[FixtureObjectDeclaration],
    limits: LayoutLimits,
    total: u64,
) -> Result<duovault_relay::package_layout::PackageShape, StoreError> {
    if u64::try_from(objects.len()).map_err(|_| INVALID)? > limits.max_objects {
        return Err(INVALID);
    }
    let geometry: Vec<_> = objects
        .iter()
        .map(|o| ObjectDeclaration {
            id: o.declaration.id,
            kind: o.declaration.kind,
            bytes: o.declaration.bytes,
        })
        .collect();
    validate_layout(&geometry, limits, total).map_err(|_| INVALID)
}
