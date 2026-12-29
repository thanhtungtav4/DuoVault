//! PG17 fixture only. Rehydrate actual complete quota snapshots and apply a
//! paired domain-approved transfer in the ownership-commit transaction.
use crate::StoreError;
use duovault_domain::{
    ids::{
        AccountId, DeviceId, ItemId, QuotaOperationId, SpaceCloudMigrationId, SpaceId,
        StorageConnectionId, TransferId, UploadId, UploadOperationId,
    },
    invite::UnixSeconds,
    lease::PolicyVersion,
    quota::ByteCount,
    quota_ledger::{
        AccountQuotaLedger, AccountQuotaLedgerPolicy, AccountQuotaLedgerRecord,
        ExpectedAccountQuotaLedgerBinding, QuotaItemEntryState, QuotaLedgerCounters,
        QuotaLedgerEffect, QuotaLedgerEntry, QuotaLedgerMarker, QuotaLedgerOutcome,
        QuotaLedgerPhase, QuotaMigrationEntryState, QuotaOperationFingerprint, QuotaReleaseCause,
        QuotaTransferDirection, QuotaTransferMarker, SpaceQuotaRelease, VerifiedQuotaReleaseCause,
        pg17_fixture_transfer::{
            FixtureQuotaStorage, prepare_fixture_transfer, rehydrate_fixture_ledger,
        },
    },
    space::Epoch,
    upload::{ExpectedUploadBinding, UploadBundle},
};
use sqlx::{PgConnection, Row, postgres::PgRow};
use uuid::Uuid;

const INVALID: StoreError = StoreError::InvalidStoredState;
fn signed(value: u64) -> Result<i64, StoreError> {
    i64::try_from(value).map_err(|_| INVALID)
}
fn unsigned(value: i64) -> Result<u64, StoreError> {
    u64::try_from(value).map_err(|_| INVALID)
}
fn count(r: &PgRow, n: &str) -> Result<u64, StoreError> {
    unsigned(r.try_get(n)?)
}
fn text(r: &PgRow, n: &str) -> Result<String, StoreError> {
    Ok(r.try_get(n)?)
}
fn uuid(r: &PgRow, n: &str) -> Result<Uuid, StoreError> {
    Ok(r.try_get(n)?)
}
macro_rules! id {
    ($ty:ident,$r:expr,$n:expr) => {
        $ty::from_uuid(uuid($r, $n)?).ok_or(INVALID)?
    };
}
// Numeric and epoch values are selected as decimal text; reject fractional
// seconds/bytes rather than round or silently truncate them on reconstruction.
fn integer(s: &str) -> Result<&str, StoreError> {
    if let Some((whole, fraction)) = s.split_once('.') {
        if fraction.is_empty() || !fraction.bytes().all(|b| b == b'0') {
            return Err(INVALID);
        }
        Ok(whole)
    } else {
        Ok(s)
    }
}
fn numeric(s: &str) -> Result<u128, StoreError> {
    integer(s)?.parse().map_err(|_| INVALID)
}
fn numeric_at(r: &PgRow, n: &str) -> Result<u128, StoreError> {
    numeric(&text(r, n)?)
}
fn bytes_at(r: &PgRow, n: &str) -> Result<ByteCount, StoreError> {
    Ok(ByteCount::new(
        u64::try_from(numeric_at(r, n)?).map_err(|_| INVALID)?,
    ))
}
fn opt_bytes(r: &PgRow, n: &str) -> Result<Option<ByteCount>, StoreError> {
    let v: Option<String> = r.try_get(n)?;
    v.map(|s| {
        Ok(ByteCount::new(
            u64::try_from(numeric(&s)?).map_err(|_| INVALID)?,
        ))
    })
    .transpose()
}
fn time(s: &str) -> Result<UnixSeconds, StoreError> {
    Ok(UnixSeconds::new(integer(s)?.parse().map_err(|_| INVALID)?))
}
fn at(r: &PgRow, n: &str) -> Result<UnixSeconds, StoreError> {
    time(&text(r, n)?)
}
fn opt_at(r: &PgRow, n: &str) -> Result<Option<UnixSeconds>, StoreError> {
    let v: Option<String> = r.try_get(n)?;
    v.map(|s| time(&s)).transpose()
}
fn epoch(r: &PgRow, n: &str) -> Result<Epoch, StoreError> {
    Epoch::from_raw(u32::try_from(count(r, n)?).map_err(|_| INVALID)?).ok_or(INVALID)
}
fn policy_version(r: &PgRow, n: &str) -> Result<PolicyVersion, StoreError> {
    Ok(PolicyVersion::new(count(r, n)?))
}
fn policy(r: &PgRow) -> Result<AccountQuotaLedgerPolicy, StoreError> {
    Ok(AccountQuotaLedgerPolicy {
        max_tracked_entries: usize::try_from(count(r, "max_tracked_entries")?)
            .map_err(|_| INVALID)?,
        terminal_retention_seconds: r.try_get("terminal_retention_seconds")?,
    })
}
fn cause(label: &str) -> Result<QuotaReleaseCause, StoreError> {
    match label {
        "upload_closed" => Ok(QuotaReleaseCause::UploadClosed),
        "item_deleted" => Ok(QuotaReleaseCause::ItemDeleted),
        "space_deleted" => Ok(QuotaReleaseCause::SpaceDeleted),
        "migration_terminal" => Ok(QuotaReleaseCause::MigrationTerminal),
        _ => Err(INVALID),
    }
}
fn binding(r: &PgRow, head: bool) -> Result<ExpectedUploadBinding, StoreError> {
    let name = |s: &str| {
        if head {
            format!("last_operation_{s}")
        } else {
            s.to_owned()
        }
    };
    Ok(ExpectedUploadBinding {
        space_id: id!(SpaceId, r, &name("space_id")),
        upload_id: id!(UploadId, r, &name("upload_id")),
        item_id: id!(
            ItemId,
            r,
            if head {
                "last_operation_item_id"
            } else {
                "entry_id"
            }
        ),
        reserve_operation_id: id!(UploadOperationId, r, &name("reserve_operation_id")),
        actor: id!(AccountId, r, &name("actor_account_id")),
        device_id: id!(DeviceId, r, &name("device_id")),
        owner_at_reserve: id!(AccountId, r, &name("owner_at_reserve_account_id")),
        destination: id!(StorageConnectionId, r, &name("destination_connection_id")),
        epoch: epoch(r, &name("epoch"))?,
        policy_version: policy_version(r, &name("policy_version"))?,
        bundle: UploadBundle {
            original: opt_bytes(r, &name("bundle_original_bytes"))?,
            optimized: opt_bytes(r, &name("bundle_optimized_bytes"))?,
            preview: opt_bytes(r, &name("bundle_preview_bytes"))?,
        },
        total: bytes_at(r, &name("bytes"))?,
        provider_reserved: r.try_get(name("provider_reserved").as_str())?,
        reserved_at: at(
            r,
            if head {
                "last_operation_occurred_at"
            } else {
                "reserved_at"
            },
        )?,
        deadline: at(r, &name("deadline_at"))?,
        max_evidence_window_secs: r.try_get(name("max_evidence_window_secs").as_str())?,
    })
}
fn entry(r: &PgRow) -> Result<QuotaLedgerEntry, StoreError> {
    let state = text(r, "state")?;
    match text(r, "entry_kind")?.as_str() {
        "item" => Ok(QuotaLedgerEntry::Item {
            binding: binding(r, false)?,
            state: match state.as_str() {
                "reserved" => QuotaItemEntryState::Reserved,
                "used" => QuotaItemEntryState::Used {
                    converted_at: at(r, "converted_at")?,
                },
                "released" => QuotaItemEntryState::Released {
                    cause: cause(&text(r, "release_cause")?)?,
                    converted_at: opt_at(r, "converted_at")?,
                    released_at: at(r, "released_at")?,
                },
                _ => return Err(INVALID),
            },
        }),
        "migration_copy" => Ok(QuotaLedgerEntry::MigrationCopy {
            migration_id: id!(SpaceCloudMigrationId, r, "entry_id"),
            space_id: id!(SpaceId, r, "space_id"),
            from: id!(StorageConnectionId, r, "from_connection_id"),
            to: id!(StorageConnectionId, r, "to_connection_id"),
            bytes: bytes_at(r, "bytes")?,
            held_at: at(r, "held_at")?,
            state: match state.as_str() {
                "held" => QuotaMigrationEntryState::Held,
                "released" => QuotaMigrationEntryState::Released {
                    cause: cause(&text(r, "release_cause")?)?,
                    released_at: at(r, "released_at")?,
                },
                _ => return Err(INVALID),
            },
        }),
        _ => Err(INVALID),
    }
}
fn marker(r: &PgRow) -> Result<QuotaLedgerMarker, StoreError> {
    let kind = text(r, "marker_kind")?;
    let space_id = id!(SpaceId, r, "space_id");
    let entry_count = count(r, "entry_count")?;
    let bytes = numeric_at(r, "bytes")?;
    let at = at(r, "at")?;
    match kind.as_str() {
        "space_release" => Ok(QuotaLedgerMarker::SpaceQuotaRelease(SpaceQuotaRelease {
            space_id,
            released_entry_count: entry_count,
            released_bytes: bytes,
            at,
        })),
        "transfer_in" | "transfer_out" => Ok(QuotaLedgerMarker::Transfer(QuotaTransferMarker {
            space_id,
            direction: if kind == "transfer_in" {
                QuotaTransferDirection::In
            } else {
                QuotaTransferDirection::Out
            },
            other_owner: id!(AccountId, r, "other_owner_account_id"),
            transfer_id: id!(TransferId, r, "transfer_id"),
            entry_count,
            bytes,
            at,
        })),
        _ => Err(INVALID),
    }
}
fn counters(r: &PgRow) -> Result<QuotaLedgerCounters, StoreError> {
    Ok(QuotaLedgerCounters {
        entries_created: count(r, "entries_created")?,
        entries_purged: count(r, "entries_purged")?,
        entries_transferred_in: count(r, "entries_transferred_in")?,
        entries_transferred_out: count(r, "entries_transferred_out")?,
        markers_purged: count(r, "markers_purged")?,
        reserve_writes: count(r, "reserve_writes")?,
        convert_writes: count(r, "convert_writes")?,
        release_writes: count(r, "release_writes")?,
        hold_writes: count(r, "hold_writes")?,
        migration_release_writes: count(r, "migration_release_writes")?,
        space_release_writes: count(r, "space_release_writes")?,
        transfer_writes: count(r, "transfer_writes")?,
        purge_writes: count(r, "purge_writes")?,
        close_writes: count(r, "close_writes")?,
        delete_writes: count(r, "delete_writes")?,
    })
}
fn fingerprint(
    r: &PgRow,
    resulting_generation: u64,
) -> Result<Option<QuotaOperationFingerprint>, StoreError> {
    let Some(kind) = r.try_get::<Option<String>, _>("last_operation_kind")? else {
        return Ok(None);
    };
    let operation_id = id!(QuotaOperationId, r, "last_operation_id");
    let occurred_at = at(r, "last_operation_occurred_at")?;
    let owner = || AccountId::from_uuid(uuid(r, "last_operation_owner_account_id")?).ok_or(INVALID);
    let space = || SpaceId::from_uuid(uuid(r, "last_operation_space_id")?).ok_or(INVALID);
    let item = || ItemId::from_uuid(uuid(r, "last_operation_item_id")?).ok_or(INVALID);
    let migration =
        || SpaceCloudMigrationId::from_uuid(uuid(r, "last_operation_migration_id")?).ok_or(INVALID);
    let bytes = || bytes_at(r, "last_operation_bytes");
    Ok(Some(match kind.as_str() {
        "reserve" => QuotaOperationFingerprint::Reserve {
            operation_id,
            binding: binding(r, true)?,
            resulting_generation,
        },
        "convert" => QuotaOperationFingerprint::Convert {
            operation_id,
            owner: owner()?,
            item_id: item()?,
            space_id: space()?,
            bytes: bytes()?,
            occurred_at,
            resulting_generation,
        },
        "release_item" => QuotaOperationFingerprint::ReleaseItem {
            operation_id,
            owner: owner()?,
            cause: match text(r, "last_operation_release_cause")?.as_str() {
                "upload_closed" => VerifiedQuotaReleaseCause::UploadClosed {
                    item_id: item()?,
                    bytes: bytes()?,
                },
                "item_deleted" => VerifiedQuotaReleaseCause::ItemDeleted {
                    item_id: item()?,
                    space_id: space()?,
                    added_by: id!(AccountId, r, "last_operation_added_by_account_id"),
                    bytes: bytes()?,
                },
                _ => return Err(INVALID),
            },
            occurred_at,
            resulting_generation,
        },
        "hold_migration" => QuotaOperationFingerprint::HoldMigration {
            operation_id,
            owner: owner()?,
            migration_id: migration()?,
            space_id: space()?,
            from: id!(StorageConnectionId, r, "last_operation_from_connection_id"),
            to: id!(StorageConnectionId, r, "last_operation_to_connection_id"),
            bytes: bytes()?,
            occurred_at,
            resulting_generation,
        },
        "release_migration" => QuotaOperationFingerprint::ReleaseMigration {
            operation_id,
            owner: owner()?,
            migration_id: migration()?,
            space_id: space()?,
            bytes: bytes()?,
            occurred_at,
            resulting_generation,
        },
        "release_space" => QuotaOperationFingerprint::ReleaseSpace {
            operation_id,
            owner: owner()?,
            space_id: space()?,
            occurred_at,
            released_entry_count: count(r, "last_operation_entry_count")?,
            released_bytes: numeric_at(r, "last_operation_bytes")?,
            resulting_generation,
        },
        "transfer" => QuotaOperationFingerprint::Transfer {
            operation_id,
            space_id: space()?,
            from_owner: id!(AccountId, r, "last_operation_from_owner_account_id"),
            to_owner: id!(AccountId, r, "last_operation_to_owner_account_id"),
            transfer_id: id!(TransferId, r, "last_operation_transfer_id"),
            occurred_at,
            entry_count: count(r, "last_operation_entry_count")?,
            bytes: numeric_at(r, "last_operation_bytes")?,
            resulting_generation,
        },
        "purge" => QuotaOperationFingerprint::Purge {
            operation_id,
            purge_now: occurred_at,
            count: count(r, "last_operation_purged_count")?,
            entries_purged: count(r, "last_operation_entries_purged")?,
            markers_purged: count(r, "last_operation_markers_purged")?,
            resulting_generation,
        },
        "close" => QuotaOperationFingerprint::Close {
            operation_id,
            account_id: owner()?,
            occurred_at,
            resulting_generation,
        },
        "delete" => QuotaOperationFingerprint::Delete {
            operation_id,
            occurred_at,
            resulting_generation,
        },
        _ => return Err(INVALID),
    }))
}

pub(crate) async fn load_quota(
    conn: &mut PgConnection,
    expected: ExpectedAccountQuotaLedgerBinding,
    now: UnixSeconds,
) -> Result<AccountQuotaLedger, StoreError> {
    let id = expected.account_id.as_uuid();
    // Explicit projection prevents SQLx from decoding a lossy cast or a
    // duplicate alias over the actual stored column.
    let head=sqlx::query("SELECT account_id,phase,max_tracked_entries,terminal_retention_seconds,generation,entries_created,entries_purged,entries_transferred_in,entries_transferred_out,markers_purged,reserve_writes,convert_writes,release_writes,hold_writes,migration_release_writes,space_release_writes,transfer_writes,purge_writes,close_writes,delete_writes,extract(epoch from created_at)::text AS created_at,extract(epoch from closed_at)::text AS closed_at,extract(epoch from last_occurred_at)::text AS last_occurred_at,extract(epoch from last_operation_at)::text AS last_operation_at,last_operation_kind,last_operation_id,extract(epoch from last_operation_occurred_at)::text AS last_operation_occurred_at,last_operation_space_id,last_operation_item_id,last_operation_migration_id,last_operation_owner_account_id,last_operation_added_by_account_id,last_operation_release_cause,last_operation_bytes::text AS last_operation_bytes,last_operation_entry_count,last_operation_purged_count,last_operation_entries_purged,last_operation_markers_purged,last_operation_from_owner_account_id,last_operation_to_owner_account_id,last_operation_transfer_id,last_operation_from_connection_id,last_operation_to_connection_id,last_operation_upload_id,last_operation_reserve_operation_id,last_operation_actor_account_id,last_operation_device_id,last_operation_owner_at_reserve_account_id,last_operation_destination_connection_id,last_operation_epoch,last_operation_policy_version,last_operation_bundle_original_bytes::text AS last_operation_bundle_original_bytes,last_operation_bundle_optimized_bytes::text AS last_operation_bundle_optimized_bytes,last_operation_bundle_preview_bytes::text AS last_operation_bundle_preview_bytes,last_operation_provider_reserved,extract(epoch from last_operation_deadline_at)::text AS last_operation_deadline_at,last_operation_max_evidence_window_secs,last_operation_limit_bytes::text AS last_operation_limit_bytes,last_operation_provider_available_bytes::text AS last_operation_provider_available_bytes FROM app.account_quota_ledgers WHERE account_id=$1").bind(id).fetch_one(&mut *conn).await?;
    let entries=sqlx::query("SELECT account_id,entry_kind,entry_id,space_id,state,release_cause,bytes::text AS bytes,extract(epoch from converted_at)::text AS converted_at,extract(epoch from released_at)::text AS released_at,upload_id,reserve_operation_id,actor_account_id,device_id,owner_at_reserve_account_id,destination_connection_id,epoch,policy_version,bundle_original_bytes::text AS bundle_original_bytes,bundle_optimized_bytes::text AS bundle_optimized_bytes,bundle_preview_bytes::text AS bundle_preview_bytes,provider_reserved,extract(epoch from reserved_at)::text AS reserved_at,extract(epoch from deadline_at)::text AS deadline_at,max_evidence_window_secs,from_connection_id,to_connection_id,extract(epoch from held_at)::text AS held_at FROM app.account_quota_ledger_entries WHERE account_id=$1 ORDER BY COALESCE(reserved_at,held_at),entry_id")
        .bind(id).fetch_all(&mut *conn).await?.iter().map(entry).collect::<Result<Vec<_>,_>>()?;
    let markers=sqlx::query("SELECT account_id,space_id,marker_kind,other_owner_account_id,transfer_id,entry_count,bytes::text AS bytes,extract(epoch from at)::text AS at FROM app.account_quota_ledger_markers WHERE account_id=$1 ORDER BY at,space_id,marker_kind")
        .bind(id).fetch_all(&mut *conn).await?.iter().map(marker).collect::<Result<Vec<_>,_>>()?;
    let generation = count(&head, "generation")?;
    let phase = match text(&head, "phase")?.as_str() {
        "open" => QuotaLedgerPhase::Open,
        "closed" => QuotaLedgerPhase::Closed,
        "deleted" => QuotaLedgerPhase::Deleted,
        _ => return Err(INVALID),
    };
    // The limit/provider availability axes are historical admission evidence,
    // intentionally not part of the domain fingerprint. Still reject malformed
    // numerics instead of treating absent/invalid values as zero.
    let _ = opt_bytes(&head, "last_operation_limit_bytes")?;
    let _ = opt_bytes(&head, "last_operation_provider_available_bytes")?;
    let rows = FixtureQuotaStorage {
        account_id: id!(AccountId, &head, "account_id"),
        policy: policy(&head)?,
        phase,
        entries,
        markers,
        counters: counters(&head)?,
        created_at: at(&head, "created_at")?,
        closed_at: opt_at(&head, "closed_at")?,
        last_occurred_at: opt_at(&head, "last_occurred_at")?,
        last_operation_at: at(&head, "last_operation_at")?,
        generation,
        last_operation: fingerprint(&head, generation)?,
    };
    rehydrate_fixture_ledger(rows, expected, now).map_err(|_| INVALID)
}

async fn lock_quota_pair(
    conn: &mut PgConnection,
    from: AccountId,
    to: AccountId,
) -> Result<
    (
        ExpectedAccountQuotaLedgerBinding,
        ExpectedAccountQuotaLedgerBinding,
    ),
    StoreError,
> {
    if from == to {
        return Err(INVALID);
    }
    let accounts = vec![from.as_uuid(), to.as_uuid()];
    let rows=sqlx::query("SELECT account_id,generation,max_tracked_entries,terminal_retention_seconds FROM app.account_quota_ledgers WHERE account_id=ANY($1) ORDER BY account_id FOR UPDATE").bind(accounts).fetch_all(&mut *conn).await?;
    if rows.len() != 2 {
        return Err(INVALID);
    }
    let make = |account: AccountId| -> Result<ExpectedAccountQuotaLedgerBinding, StoreError> {
        let row = rows
            .iter()
            .find(|r| {
                r.try_get::<Uuid, _>("account_id")
                    .is_ok_and(|id| id == account.as_uuid())
            })
            .ok_or(INVALID)?;
        Ok(ExpectedAccountQuotaLedgerBinding {
            account_id: account,
            generation: count(row, "generation")?,
            policy: policy(row)?,
        })
    };
    Ok((make(from)?, make(to)?))
}

pub(crate) struct PreparedFixtureQuotaTransfer {
    from_before: ExpectedAccountQuotaLedgerBinding,
    to_before: ExpectedAccountQuotaLedgerBinding,
    from_after: AccountQuotaLedgerRecord,
    to_after: AccountQuotaLedgerRecord,
    space: SpaceId,
    transfer: TransferId,
    operation: QuotaOperationId,
    now: UnixSeconds,
    moved: Vec<Uuid>,
    moved_bytes: u64,
    used_after_bytes: u64,
    committed_after_bytes: u64,
}
impl PreparedFixtureQuotaTransfer {
    pub(crate) const fn operation_id(&self) -> QuotaOperationId {
        self.operation
    }
    pub(crate) const fn used_after_bytes(&self) -> u64 {
        self.used_after_bytes
    }
    pub(crate) const fn committed_after_bytes(&self) -> u64 {
        self.committed_after_bytes
    }
    pub(crate) const fn moved_bytes(&self) -> u64 {
        self.moved_bytes
    }
    pub(crate) fn moved_count(&self) -> u64 {
        self.moved.len() as u64
    }
}

/// Must be called under the caller's sorted registry locks, before acquiring
/// Space authority. No writes or simulated provider effects occur here.
pub(crate) async fn prepare_fixture_transfer_quota(
    conn: &mut PgConnection,
    from: AccountId,
    to: AccountId,
    space: SpaceId,
    transfer: TransferId,
    now: UnixSeconds,
) -> Result<PreparedFixtureQuotaTransfer, StoreError> {
    let (from_before, to_before) = lock_quota_pair(conn, from, to).await?;
    let mut source = load_quota(conn, from_before, now).await?;
    let mut destination = load_quota(conn, to_before, now).await?;
    let moved = source
        .to_record()
        .entries()
        .iter()
        .filter_map(|e| match *e {
            QuotaLedgerEntry::Item {
                binding,
                state: QuotaItemEntryState::Used { .. },
            } if binding.space_id == space => Some(binding.item_id.as_uuid()),
            _ => None,
        })
        .collect::<Vec<_>>();
    let operation = QuotaOperationId::new();
    let (outcome_out, outcome_in) = prepare_fixture_transfer(
        &mut source,
        &mut destination,
        space,
        transfer,
        operation,
        now,
    )
    .map_err(|_| INVALID)?;
    let (entry_count, bytes) = match outcome_out {
        QuotaLedgerOutcome::Applied { effects } => match effects.as_slice() {
            [
                QuotaLedgerEffect::QuotaTransferredOut {
                    space_id,
                    entry_count,
                    bytes,
                },
            ] if *space_id == space => (*entry_count, *bytes),
            _ => return Err(INVALID),
        },
        _ => return Err(INVALID),
    };
    match outcome_in {
        QuotaLedgerOutcome::Applied { effects } if matches!(effects.as_slice(),[QuotaLedgerEffect::QuotaTransferredIn{space_id,entry_count: n,bytes: b}] if *space_id==space && *n==entry_count && *b==bytes) =>
            {}
        _ => return Err(INVALID),
    }
    if usize::try_from(entry_count).map_err(|_| INVALID)? != moved.len() {
        return Err(INVALID);
    }
    let totals = destination.totals_at(now);
    Ok(PreparedFixtureQuotaTransfer {
        from_before,
        to_before,
        from_after: source.to_record(),
        to_after: destination.to_record(),
        space,
        transfer,
        operation,
        now,
        moved,
        moved_bytes: u64::try_from(bytes).map_err(|_| INVALID)?,
        used_after_bytes: u64::try_from(totals.used_bytes).map_err(|_| INVALID)?,
        committed_after_bytes: u64::try_from(totals.committed_bytes()).map_err(|_| INVALID)?,
    })
}

async fn persist_head(
    conn: &mut PgConnection,
    p: &PreparedFixtureQuotaTransfer,
    before: ExpectedAccountQuotaLedgerBinding,
    after: &AccountQuotaLedgerRecord,
) -> Result<(), StoreError> {
    let counters = after.counters();
    let Some(QuotaOperationFingerprint::Transfer {
        operation_id,
        space_id,
        from_owner,
        to_owner,
        transfer_id,
        occurred_at,
        entry_count,
        bytes,
        resulting_generation,
    }) = after.last_operation()
    else {
        return Err(INVALID);
    };
    if *operation_id != p.operation
        || *space_id != p.space
        || *from_owner != p.from_before.account_id
        || *to_owner != p.to_before.account_id
        || *transfer_id != p.transfer
        || *occurred_at != p.now
        || *entry_count != p.moved_count()
        || *bytes != u128::from(p.moved_bytes)
        || *resulting_generation != after.generation()
        || after.account_id() != before.account_id
        || after.generation() != before.generation.checked_add(1).ok_or(INVALID)?
    {
        return Err(INVALID);
    }
    let changed=sqlx::query("UPDATE app.account_quota_ledgers SET generation=$2,entries_transferred_in=$3,entries_transferred_out=$4,transfer_writes=$5,last_occurred_at=to_timestamp($6),last_operation_at=to_timestamp($6),last_operation_kind='transfer',last_operation_id=$7,last_operation_occurred_at=to_timestamp($6),last_operation_space_id=$8,last_operation_item_id=NULL,last_operation_migration_id=NULL,last_operation_owner_account_id=NULL,last_operation_added_by_account_id=NULL,last_operation_release_cause=NULL,last_operation_bytes=$9::text::numeric,last_operation_entry_count=$10,last_operation_purged_count=NULL,last_operation_entries_purged=NULL,last_operation_markers_purged=NULL,last_operation_from_owner_account_id=$11,last_operation_to_owner_account_id=$12,last_operation_transfer_id=$13,last_operation_from_connection_id=NULL,last_operation_to_connection_id=NULL,last_operation_upload_id=NULL,last_operation_reserve_operation_id=NULL,last_operation_actor_account_id=NULL,last_operation_device_id=NULL,last_operation_owner_at_reserve_account_id=NULL,last_operation_destination_connection_id=NULL,last_operation_epoch=NULL,last_operation_policy_version=NULL,last_operation_bundle_original_bytes=NULL,last_operation_bundle_optimized_bytes=NULL,last_operation_bundle_preview_bytes=NULL,last_operation_provider_reserved=NULL,last_operation_deadline_at=NULL,last_operation_max_evidence_window_secs=NULL,last_operation_limit_bytes=NULL,last_operation_provider_available_bytes=NULL WHERE account_id=$1 AND generation=$14")
        .bind(before.account_id.as_uuid()).bind(signed(after.generation())?).bind(signed(counters.entries_transferred_in)?).bind(signed(counters.entries_transferred_out)?).bind(signed(counters.transfer_writes)?).bind(p.now.get()).bind(p.operation.as_uuid()).bind(p.space.as_uuid()).bind(p.moved_bytes.to_string()).bind(signed(p.moved_count())?).bind(p.from_before.account_id.as_uuid()).bind(p.to_before.account_id.as_uuid()).bind(p.transfer.as_uuid()).bind(signed(before.generation)?).execute(&mut *conn).await?.rows_affected();
    if changed != 1 {
        return Err(INVALID);
    }
    Ok(())
}

// SQL does not store the in-memory Vec insertion order. Compare all semantic
// axes and the complete row sets, sorted by their unique typed DB keys.
fn same_quota_record(
    actual: &AccountQuotaLedgerRecord,
    expected: &AccountQuotaLedgerRecord,
) -> bool {
    fn entry_key(entry: &QuotaLedgerEntry) -> Uuid {
        match *entry {
            QuotaLedgerEntry::Item { binding, .. } => binding.item_id.as_uuid(),
            QuotaLedgerEntry::MigrationCopy { migration_id, .. } => migration_id.as_uuid(),
        }
    }
    fn marker_key(marker: &QuotaLedgerMarker) -> (Uuid, u8) {
        match *marker {
            QuotaLedgerMarker::SpaceQuotaRelease(m) => (m.space_id.as_uuid(), 0),
            QuotaLedgerMarker::Transfer(m) => (
                m.space_id.as_uuid(),
                if m.direction == QuotaTransferDirection::In {
                    1
                } else {
                    2
                },
            ),
        }
    }
    if actual.account_id() != expected.account_id()
        || actual.policy() != expected.policy()
        || actual.phase() != expected.phase()
        || actual.generation() != expected.generation()
        || actual.counters() != expected.counters()
        || actual.created_at() != expected.created_at()
        || actual.closed_at() != expected.closed_at()
        || actual.last_occurred_at() != expected.last_occurred_at()
        || actual.last_operation_at() != expected.last_operation_at()
        || actual.last_operation() != expected.last_operation()
        || actual.entries().len() != expected.entries().len()
        || actual.markers().len() != expected.markers().len()
    {
        return false;
    }
    let mut actual_entries = actual.entries().to_vec();
    let mut expected_entries = expected.entries().to_vec();
    actual_entries.sort_unstable_by_key(entry_key);
    expected_entries.sort_unstable_by_key(entry_key);
    let mut actual_markers = actual.markers().to_vec();
    let mut expected_markers = expected.markers().to_vec();
    actual_markers.sort_unstable_by_key(marker_key);
    expected_markers.sort_unstable_by_key(marker_key);
    actual_entries == expected_entries && actual_markers == expected_markers
}

/// Invoke only after actual ownership lifecycle/Space transition, in the same
/// transaction as prepare. Guards require paired heads before moving Used
/// rows and inserting exact paired markers. Any mismatch rolls back all.
pub(crate) async fn persist_fixture_transfer_quota(
    conn: &mut PgConnection,
    p: &PreparedFixtureQuotaTransfer,
) -> Result<(), StoreError> {
    let owner: Uuid =
        sqlx::query_scalar("SELECT owner_account_id FROM app.spaces WHERE space_id=$1")
            .bind(p.space.as_uuid())
            .fetch_one(&mut *conn)
            .await?;
    if owner != p.to_before.account_id.as_uuid() {
        return Err(INVALID);
    }
    let (from, to) =
        lock_quota_pair(conn, p.from_before.account_id, p.to_before.account_id).await?;
    if from != p.from_before || to != p.to_before {
        return Err(INVALID);
    }
    // Stable lock ordering even though both heads are already held.
    if from.account_id.as_uuid() < to.account_id.as_uuid() {
        persist_head(conn, p, from, &p.from_after).await?;
        persist_head(conn, p, to, &p.to_after).await?;
    } else {
        persist_head(conn, p, to, &p.to_after).await?;
        persist_head(conn, p, from, &p.from_after).await?;
    }
    let moved=sqlx::query("UPDATE app.account_quota_ledger_entries SET account_id=$2 WHERE account_id=$1 AND space_id=$3 AND entry_kind='item' AND state='used' AND entry_id=ANY($4)").bind(from.account_id.as_uuid()).bind(to.account_id.as_uuid()).bind(p.space.as_uuid()).bind(&p.moved).execute(&mut *conn).await?.rows_affected();
    if moved != p.moved_count() {
        return Err(INVALID);
    }
    for (account, other, label) in [
        (from.account_id, to.account_id, "transfer_out"),
        (to.account_id, from.account_id, "transfer_in"),
    ] {
        sqlx::query("INSERT INTO app.account_quota_ledger_markers(account_id,space_id,marker_kind,other_owner_account_id,transfer_id,entry_count,bytes,at) VALUES($1,$2,$3,$4,$5,$6,$7::text::numeric,to_timestamp($8))").bind(account.as_uuid()).bind(p.space.as_uuid()).bind(label).bind(other.as_uuid()).bind(p.transfer.as_uuid()).bind(signed(p.moved_count())?).bind(p.moved_bytes.to_string()).bind(p.now.get()).execute(&mut *conn).await?;
    }
    let (new_from, new_to) = lock_quota_pair(conn, from.account_id, to.account_id).await?;
    let checked_from = load_quota(conn, new_from, p.now).await?;
    let checked_to = load_quota(conn, new_to, p.now).await?;
    if !same_quota_record(&checked_from.to_record(), &p.from_after)
        || !same_quota_record(&checked_to.to_record(), &p.to_after)
        || checked_to.totals_at(p.now).committed_bytes() != u128::from(p.committed_after_bytes())
        || checked_to.totals_at(p.now).used_bytes != u128::from(p.used_after_bytes())
    {
        return Err(INVALID);
    }
    Ok(())
}

/// Test-only, non-authorizing view of a prepared candidate. This returns no
/// ownership/grant artifact and the transaction is always rolled back.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FixtureQuotaTransferPreview {
    pub moved_count: u64,
    pub moved_bytes: u64,
    pub used_after_bytes: u64,
    pub committed_after_bytes: u64,
}

impl crate::PgStore {
    /// Preview only for the existing owning/member pair in a disposable PG17
    /// fixture; no network route, provider proof or ownership transition.
    /// # Errors
    /// Wrong relationship, invalid real stored ledger or domain refusal.
    pub async fn test_preview_fixture_transfer_quota(
        &self,
        from: AccountId,
        to: AccountId,
        space: SpaceId,
        transfer: TransferId,
    ) -> Result<FixtureQuotaTransferPreview, StoreError> {
        let mut tx = self.begin().await?;
        let result=tx.run(async |conn| {
            let related:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM app.spaces s JOIN app.space_memberships m USING(space_id) WHERE s.space_id=$1 AND s.owner_account_id=$2 AND m.current_account_id=$3)")
                .bind(space.as_uuid()).bind(from.as_uuid()).bind(to.as_uuid()).fetch_one(&mut *conn).await?;
            if !related || from==to{return Err(INVALID)}
            // Same registry ordering as lifecycle paths, then both quota
            // heads, finally Space row for relationship recheck.
            crate::space_fixture_security::lock_revocation_participants(conn,from,None,1).await?;
            let _=lock_quota_pair(conn,from,to).await?;
            let now=crate::device_registry_fixture::db_now(conn).await?;
            let prepared=prepare_fixture_transfer_quota(conn,from,to,space,transfer,now).await?;
            let row=crate::space_fixture_invite::lock_space(conn,space).await?;
            if row.owner!=from || row.member!=Some(to){return Err(INVALID)}
            Ok(FixtureQuotaTransferPreview{moved_count:prepared.moved_count(),moved_bytes:prepared.moved_bytes(),used_after_bytes:prepared.used_after_bytes(),committed_after_bytes:prepared.committed_after_bytes()})
        }).await;
        // Both success and denial explicitly rollback before returning.
        tx.rollback().await?;
        result
    }
}
