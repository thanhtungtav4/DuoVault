//! Non-authorizing preview of a durable upload journal. No body read, byte
//! reservation, proof mint, or public route. The real mutation must repeat
//! classification under exclusive locks with live PoP and disk ownership.
use crate::{StoreError, StoreTransaction};
use duovault_domain::ids::{AccountId, VaultTransferId};
use duovault_relay::{
    package_layout::{LayoutLimits, ObjectDeclaration, ObjectKind, validate_layout, validate_part},
    part_journal::{AttemptState, ExistingPart, PartDescriptor, PartPlan, classify_part},
};
use sqlx::PgConnection;
use std::{collections::HashMap, fmt};
use uuid::Uuid;

const INVALID: StoreError = StoreError::InvalidStoredState;

type ObjectRow = (String, i64, i64, i64, i64, i64);
type PartRow = (Uuid, Uuid, i64, i64, Vec<u8>, String, bool, bool, bool);

fn counter(n: i64) -> Result<u64, StoreError> {
    u64::try_from(n).map_err(|_| INVALID)
}

fn decode_existing(row: PartRow) -> Result<ExistingPart, StoreError> {
    let (id, object, offset, bytes, sha, state, any, reserved, committed) = row;
    if !any || id.is_nil() || object.is_nil() || (reserved && committed) {
        return Err(INVALID);
    }
    let (committed_part, last_attempt) = match (state.as_str(), reserved, committed) {
        ("committed", false, true) => (true, AttemptState::Committed),
        ("pending", true, false) => (false, AttemptState::Reserved),
        ("pending", false, false) => (false, AttemptState::Aborted),
        _ => return Err(INVALID),
    };
    Ok(ExistingPart {
        descriptor: PartDescriptor {
            id,
            object,
            offset: counter(offset)?,
            bytes: counter(bytes)?,
            sha256: sha.try_into().map_err(|_| INVALID)?,
        },
        last_attempt,
        committed: committed_part,
    })
}

impl StoreTransaction {
    /// Preview classifying an exact part, using immutable declaration and
    /// committed prefix under the transfer -> meter -> reservation locks.
    /// Not authority: never expose the result to an unverified HTTP caller.
    /// No write, no new reservation, and no bytes accepted or read.
    /// # Errors
    /// Missing or mismatched scope, contradictory state, unavailable DB, or
    /// another part outstanding. All outward errors must remain generic.
    pub async fn preview_relay_part(
        &mut self,
        account: AccountId,
        transfer: VaultTransferId,
        presented: &PartDescriptor,
    ) -> Result<PartPlan, StoreError> {
        self.run(async |conn| preview(conn, account, transfer, presented).await)
            .await
    }
}

async fn lock_active_upload(
    conn: &mut PgConnection,
    account: Uuid,
    transfer: Uuid,
    exclusive_meter: bool,
) -> Result<(), StoreError> {
    let read_committed: bool = sqlx::query_scalar(
        "SELECT pg_catalog.current_setting('transaction_isolation') = 'read committed'",
    )
    .fetch_one(&mut *conn)
    .await?;
    if !read_committed {
        return Err(INVALID);
    }
    let phase: String = sqlx::query_scalar(
        "SELECT phase FROM app.account_vault_transfers WHERE account_id=$1 AND transfer_id=$2
         AND channel='store_and_forward' FOR SHARE",
    )
    .bind(account)
    .bind(transfer)
    .fetch_optional(&mut *conn)
    .await?
    .ok_or(INVALID)?;
    if phase != "transferring" {
        return Err(INVALID);
    }
    let holder: Option<Uuid> = sqlx::query_scalar(
        "SELECT active_store_forward_transfer_id FROM app.account_relay_admission_ledgers WHERE account_id=$1 FOR SHARE",
    ).bind(account).fetch_optional(&mut *conn).await?.flatten();
    if holder != Some(transfer) {
        return Err(INVALID);
    }
    // All journal mutations require the same meter lock, with the exclusive
    // lock taken by the attempt guard. Never choose an authority from a
    // stale pending snapshot read before waiting for this lock.
    let meter_sql = if exclusive_meter {
        "SELECT generation FROM app.account_relay_admission_meters WHERE account_id=$1 AND transfer_id=$2 FOR UPDATE"
    } else {
        "SELECT generation FROM app.account_relay_admission_meters WHERE account_id=$1 AND transfer_id=$2 FOR SHARE"
    };
    let _: i64 = sqlx::query_scalar(meter_sql)
        .bind(account)
        .bind(transfer)
        .fetch_optional(&mut *conn)
        .await?
        .ok_or(INVALID)?;
    let reservation: String = sqlx::query_scalar(
        "SELECT state FROM app.relay_storage_reservations WHERE account_id=$1 AND transfer_id=$2 FOR SHARE",
    ).bind(account).bind(transfer).fetch_optional(&mut *conn).await?.ok_or(INVALID)?;
    if reservation != "reserved" {
        return Err(INVALID);
    }
    Ok(())
}

async fn preview(
    conn: &mut PgConnection,
    account: AccountId,
    transfer: VaultTransferId,
    presented: &PartDescriptor,
) -> Result<PartPlan, StoreError> {
    let account = account.as_uuid();
    let transfer = transfer.as_uuid();
    lock_active_upload(conn, account, transfer, false).await?;
    let object: ObjectRow = sqlx::query_as(
        "SELECT o.kind,o.expected_bytes,p.chunk_bytes,p.object_count,p.part_count,r.committed_bytes
         FROM app.relay_upload_objects o JOIN app.relay_upload_packages p USING(account_id,transfer_id)
         JOIN app.relay_upload_progress r USING(account_id,transfer_id,object_id)
         WHERE o.account_id=$1 AND o.transfer_id=$2 AND o.object_id=$3",
    ).bind(account).bind(transfer).bind(presented.object).fetch_optional(&mut *conn).await?.ok_or(INVALID)?;
    let (kind, len, chunk, objects, parts, prefix) = object;
    let object = ObjectDeclaration {
        id: presented.object,
        kind: match kind.as_str() {
            "key_package" => ObjectKind::KeyPackage,
            "ciphertext_file" => ObjectKind::CiphertextFile,
            _ => return Err(INVALID),
        },
        bytes: counter(len)?,
    };
    let limits = LayoutLimits {
        chunk_bytes: counter(chunk)?,
        max_objects: counter(objects)?,
        max_parts: counter(parts)?,
    };
    let offset = i64::try_from(presented.offset).map_err(|_| INVALID)?;
    // Match both immutable ID and logical offset. If these point at two
    // records, or another ID occupies the offset, this cannot be a new part.
    let rows: Vec<PartRow> = sqlx::query_as(
        "SELECT p.part_id,p.object_id,p.offset_bytes,p.part_bytes,p.sha256,p.state,
           EXISTS(SELECT 1 FROM app.relay_upload_attempts a WHERE (a.account_id,a.transfer_id,a.part_id)=(p.account_id,p.transfer_id,p.part_id)),
           EXISTS(SELECT 1 FROM app.relay_upload_attempts a WHERE (a.account_id,a.transfer_id,a.part_id)=(p.account_id,p.transfer_id,p.part_id) AND a.state='reserved'),
           EXISTS(SELECT 1 FROM app.relay_upload_attempts a WHERE (a.account_id,a.transfer_id,a.part_id)=(p.account_id,p.transfer_id,p.part_id) AND a.state='committed')
         FROM app.relay_upload_parts p WHERE p.account_id=$1 AND p.transfer_id=$2
           AND (p.part_id=$3 OR (p.object_id=$4 AND p.offset_bytes=$5)) LIMIT 2",
    ).bind(account).bind(transfer).bind(presented.id).bind(presented.object).bind(offset)
        .fetch_all(&mut *conn).await?;
    if rows.len() > 1 {
        return Err(INVALID);
    }
    let existing = rows.into_iter().next().map(decode_existing).transpose()?;
    let plan = classify_part(
        &object,
        limits,
        counter(prefix)?,
        presented,
        existing.as_ref(),
    )
    .map_err(|_| INVALID)?;
    if plan == PartPlan::ReserveInitial {
        let pending: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM app.relay_upload_parts WHERE account_id=$1 AND transfer_id=$2 AND state='pending')",
        ).bind(account).bind(transfer).fetch_one(conn).await?;
        if pending {
            return Err(INVALID);
        }
    }
    Ok(plan)
}

/// Opaque metadata for one completed object, not proof of durable files.
pub struct CompleteRelayObject {
    pub declaration: ObjectDeclaration,
    pub expected_sha256: [u8; 32],
    pub parts: Vec<PartDescriptor>,
}
impl fmt::Debug for CompleteRelayObject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CompleteRelayObject(..)")
    }
}
/// A full journal snapshot to verify against disk under the owner fence.
/// No receipt or `stored` transition can be inferred from this read alone.
pub struct CompleteRelayPackage {
    pub limits: LayoutLimits,
    pub objects: Vec<CompleteRelayObject>,
}
impl fmt::Debug for CompleteRelayPackage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CompleteRelayPackage(..)")
    }
}

impl StoreTransaction {
    /// Read all declared objects and committed part metadata only after the
    /// exact active package has reached its complete prefix. No file read,
    /// authority, stored transition or receipt. Composition must hold disk
    /// ownership, validate whole object hashes, and recheck authority/phase.
    /// # Errors
    /// Missing, inconsistent or incomplete state; unavailable DB.
    pub async fn read_complete_relay_package(
        &mut self,
        account: AccountId,
        transfer: VaultTransferId,
    ) -> Result<CompleteRelayPackage, StoreError> {
        self.run(async |conn| {
            completed_package(conn, account.as_uuid(), transfer.as_uuid(), false).await
        })
        .await
    }
}

type CompleteObjectRow = (Uuid, String, i64, Vec<u8>, i64);
pub(crate) async fn completed_package(
    conn: &mut PgConnection,
    account: Uuid,
    transfer: Uuid,
    after_stored: bool,
) -> Result<CompleteRelayPackage, StoreError> {
    if after_stored {
        // Exclusive transfer authority is already locked by the lifecycle
        // caller; package still requires the active reservation and meter.
        let state:bool=sqlx::query_scalar("SELECT t.phase IN ('stored_on_relay','receiving') AND r.state='reserved' AND l.active_store_forward_transfer_id=t.transfer_id FROM app.account_vault_transfers t JOIN app.relay_storage_reservations r USING(account_id,transfer_id) JOIN app.account_relay_admission_ledgers l USING(account_id) JOIN app.account_relay_admission_meters m USING(account_id,transfer_id) WHERE t.account_id=$1 AND t.transfer_id=$2 FOR SHARE OF t,r,l,m").bind(account).bind(transfer).fetch_one(&mut *conn).await?;
        if !state {
            return Err(INVALID);
        }
    } else {
        lock_active_upload(conn, account, transfer, false).await?;
    }
    let (total,authoritative,object_count,part_count,chunk):(i64,i64,i64,i64,i64)=sqlx::query_as(
        "SELECT p.total_bytes,t.total_bytes::bigint,p.object_count,p.part_count,p.chunk_bytes
         FROM app.relay_upload_packages p JOIN app.account_vault_transfers t USING(account_id,transfer_id)
         WHERE p.account_id=$1 AND p.transfer_id=$2",
    ).bind(account).bind(transfer).fetch_optional(&mut *conn).await?.ok_or(INVALID)?;
    if total != authoritative || object_count <= 0 || part_count < object_count || total <= 0 {
        return Err(INVALID);
    }
    let limits = LayoutLimits {
        chunk_bytes: counter(chunk)?,
        max_objects: counter(object_count)?,
        max_parts: counter(part_count)?,
    };
    let objects:Vec<CompleteObjectRow>=sqlx::query_as(
        "SELECT o.object_id,o.kind,o.expected_bytes,o.expected_sha256,r.committed_bytes
         FROM app.relay_upload_objects o JOIN app.relay_upload_progress r USING(account_id,transfer_id,object_id)
         WHERE o.account_id=$1 AND o.transfer_id=$2 ORDER BY o.object_id LIMIT $3",
    ).bind(account).bind(transfer).bind(object_count.checked_add(1).ok_or(INVALID)?).fetch_all(&mut *conn).await?;
    if u64::try_from(objects.len()).map_err(|_| INVALID)? != limits.max_objects {
        return Err(INVALID);
    }
    let mut declarations = Vec::new();
    let mut hashes = Vec::new();
    for (id, kind, length, sha, committed) in objects {
        if length != committed {
            return Err(INVALID);
        }
        hashes.push(<[u8; 32]>::try_from(sha).map_err(|_| INVALID)?);
        declarations.push(ObjectDeclaration {
            id,
            kind: match kind.as_str() {
                "key_package" => ObjectKind::KeyPackage,
                "ciphertext_file" => ObjectKind::CiphertextFile,
                _ => return Err(INVALID),
            },
            bytes: counter(length)?,
        });
    }
    let shape =
        validate_layout(&declarations, limits, counter(authoritative)?).map_err(|_| INVALID)?;
    if shape.parts != limits.max_parts || shape.objects != limits.max_objects {
        return Err(INVALID);
    }
    let rows:Vec<PartRow>=sqlx::query_as(
        "SELECT p.part_id,p.object_id,p.offset_bytes,p.part_bytes,p.sha256,p.state,
           EXISTS(SELECT 1 FROM app.relay_upload_attempts a WHERE (a.account_id,a.transfer_id,a.part_id)=(p.account_id,p.transfer_id,p.part_id)),
           EXISTS(SELECT 1 FROM app.relay_upload_attempts a WHERE (a.account_id,a.transfer_id,a.part_id)=(p.account_id,p.transfer_id,p.part_id) AND a.state='reserved'),
           EXISTS(SELECT 1 FROM app.relay_upload_attempts a WHERE (a.account_id,a.transfer_id,a.part_id)=(p.account_id,p.transfer_id,p.part_id) AND a.state='committed')
         FROM app.relay_upload_parts p WHERE p.account_id=$1 AND p.transfer_id=$2
         ORDER BY p.object_id,p.offset_bytes LIMIT $3",
    ).bind(account).bind(transfer).bind(part_count.checked_add(1).ok_or(INVALID)?).fetch_all(&mut *conn).await?;
    if u64::try_from(rows.len()).map_err(|_| INVALID)? != shape.parts {
        return Err(INVALID);
    }
    let mut grouped: HashMap<Uuid, Vec<PartDescriptor>> = HashMap::new();
    for row in rows {
        let part = decode_existing(row)?;
        if !part.committed || part.last_attempt != AttemptState::Committed {
            return Err(INVALID);
        }
        grouped
            .entry(part.descriptor.object)
            .or_default()
            .push(part.descriptor);
    }
    let mut complete = Vec::new();
    for (declaration, expected_sha256) in declarations.into_iter().zip(hashes) {
        let parts = grouped.remove(&declaration.id).ok_or(INVALID)?;
        let mut prefix = 0u64;
        for part in &parts {
            if part.offset != prefix
                || validate_part(&declaration, limits, part.offset, part.bytes).is_err()
            {
                return Err(INVALID);
            }
            prefix = prefix.checked_add(part.bytes).ok_or(INVALID)?;
        }
        if prefix != declaration.bytes {
            return Err(INVALID);
        }
        complete.push(CompleteRelayObject {
            declaration,
            expected_sha256,
            parts,
        });
    }
    if !grouped.is_empty() {
        return Err(INVALID);
    }
    Ok(CompleteRelayPackage {
        limits,
        objects: complete,
    })
}

// Disposable PG17 fixture only. No production method or HTTP route; the
// real composition must supply current session/PoP, deadline, disk fence
// and policy before this mutation is promoted out of the fake harness.
#[cfg(pg17_tests)]
mod fixture_write;
#[cfg(pg17_tests)]
pub use fixture_write::{FixtureCleanupOutcome, FixtureReservation, FixtureReserveOutcome};

#[cfg(test)]
mod tests {
    use super::*;
    fn row(state: &str, any: bool, reserved: bool, committed: bool) -> PartRow {
        (
            Uuid::from_u128(1),
            Uuid::from_u128(2),
            0,
            4,
            vec![1; 32],
            state.into(),
            any,
            reserved,
            committed,
        )
    }
    #[test]
    fn decode_only_consistent_attempt_history() {
        for (state, r, c, expected) in [
            ("pending", false, false, AttemptState::Aborted),
            ("pending", true, false, AttemptState::Reserved),
            ("committed", false, true, AttemptState::Committed),
        ] {
            assert_eq!(
                decode_existing(row(state, true, r, c))
                    .unwrap()
                    .last_attempt,
                expected
            );
        }
        for (state, any, r, c) in [
            ("pending", false, false, false),
            ("pending", true, true, true),
            ("pending", true, false, true),
            ("committed", true, false, false),
            ("committed", true, true, false),
        ] {
            assert!(decode_existing(row(state, any, r, c)).is_err());
        }
        let mut malformed = row("pending", true, false, false);
        malformed.4.pop();
        assert!(decode_existing(malformed).is_err());
    }
}
