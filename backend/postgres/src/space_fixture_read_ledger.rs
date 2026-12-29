//! Map actual 0018 signed read ledger to domain, persist exact journal and
//! revocation charge rows. Non-read histories fail closed in this fixture.
use crate::{StoreError, error::AccountCutJournalRefusal};
use duovault_domain::{
    access_ticket::{
        AccessTicketEntryRecord, AccessTicketError, AccessTicketPolicy, AccountAccessTickets,
        AccountAccessTicketsRecord, AccountCutFence, AudienceDigest, BodyDigest, ByteRange,
        ChallengeDigest, CiphertextDigest, ExpectedAccessTicketsBinding, ManifestVersion,
        MembershipVersion, ObjectVersion, PostRevocationChargeRecord, ProofOfPossessionFingerprint,
        RevocationFence, RevocationMarkRecord, RevocationScope, SpaceFence, SpaceLockCause,
        StateVersion, TicketAbortCause, TicketBinding, TicketConsumeRecord, TicketFinishEnd,
        TicketFinishRecord, TicketMethod, TicketObjectKind, TicketOperation, TicketPresentation,
        TicketPurpose, TicketState,
    },
    ids::{
        AccountClosureOperationId, AccountId, AccountLockOperationId, DeviceId, ItemId, LeaseId,
        SpaceId, TicketId, TicketOperationId,
    },
    invite::UnixSeconds,
    lease::PolicyVersion,
    pg17_space_fixture::rehydrate_fixture_access_tickets,
    quota::ByteCount,
    space::Epoch,
};
use sqlx::{PgConnection, Row, postgres::PgRow};
use std::collections::BTreeMap;
use uuid::Uuid;
const INVALID: StoreError = StoreError::InvalidStoredState;
pub(crate) fn u(n: i64) -> Result<u64, StoreError> {
    u64::try_from(n).map_err(|_| INVALID)
}
pub(crate) fn i(n: u64) -> Result<i64, StoreError> {
    i64::try_from(n).map_err(|_| INVALID)
}
fn id<T>(v: Uuid, f: impl FnOnce(Uuid) -> Option<T>) -> Result<T, StoreError> {
    f(v).ok_or(INVALID)
}
fn bytes(v: Vec<u8>) -> Result<[u8; 32], StoreError> {
    v.try_into().map_err(|_| INVALID)
}
fn fence(r: &PgRow) -> Result<SpaceFence, StoreError> {
    Ok(SpaceFence {
        epoch: Epoch::from_raw(
            u32::try_from(r.try_get::<i64, _>("fence_epoch")?).map_err(|_| INVALID)?,
        )
        .ok_or(INVALID)?,
        policy_version: PolicyVersion::new(u(r.try_get("fence_policy_version")?)?),
        membership_version: MembershipVersion::from_raw(u(r.try_get("fence_membership_version")?)?)
            .ok_or(INVALID)?,
        manifest_version: ManifestVersion::from_raw(u(r.try_get("fence_manifest_version")?)?)
            .ok_or(INVALID)?,
        state_version: StateVersion::from_raw(u(r.try_get("fence_state_version")?)?)
            .ok_or(INVALID)?,
    })
}
pub(crate) async fn live_fence(
    conn: &mut PgConnection,
    space: SpaceId,
) -> Result<SpaceFence, StoreError> {
    let row=sqlx::query("SELECT epoch AS fence_epoch,policy_version AS fence_policy_version,membership_version AS fence_membership_version,manifest_version AS fence_manifest_version,generation AS fence_state_version FROM app.spaces WHERE space_id=$1 FOR SHARE").bind(space.as_uuid()).fetch_optional(conn).await?.ok_or(INVALID)?;
    fence(&row)
}
fn kind(s: &str) -> Result<TicketObjectKind, StoreError> {
    match s {
        "original" => Ok(TicketObjectKind::Original),
        "optimized" => Ok(TicketObjectKind::Optimized),
        "preview" => Ok(TicketObjectKind::Preview),
        _ => Err(INVALID),
    }
}
pub(crate) const fn kind_name(k: TicketObjectKind) -> &'static str {
    match k {
        TicketObjectKind::Original => "original",
        TicketObjectKind::Optimized => "optimized",
        TicketObjectKind::Preview => "preview",
    }
}
fn end(s: &str) -> Result<TicketFinishEnd, StoreError> {
    match s {
        "completed" => Ok(TicketFinishEnd::Completed),
        "aborted_client" => Ok(TicketFinishEnd::AbortedClient),
        "aborted_proxy" => Ok(TicketFinishEnd::AbortedProxy),
        _ => Err(INVALID),
    }
}
pub(crate) const fn end_name(end: TicketFinishEnd) -> &'static str {
    match end {
        TicketFinishEnd::Completed => "completed",
        TicketFinishEnd::AbortedClient => "aborted_client",
        TicketFinishEnd::AbortedProxy => "aborted_proxy",
    }
}
fn abort_cause(s: &str) -> Result<TicketAbortCause, StoreError> {
    match s {
        "client" => Ok(TicketAbortCause::Client),
        "proxy" => Ok(TicketAbortCause::Proxy),
        "deadline" => Ok(TicketAbortCause::Deadline),
        "revoked_immediate" => Ok(TicketAbortCause::RevokedImmediate),
        _ => Err(INVALID),
    }
}
pub(crate) const fn abort_name(c: TicketAbortCause) -> &'static str {
    match c {
        TicketAbortCause::Client => "client",
        TicketAbortCause::Proxy => "proxy",
        TicketAbortCause::Deadline => "deadline",
        TicketAbortCause::RevokedImmediate => "revoked_immediate",
    }
}
fn row_entry(r: PgRow) -> Result<AccessTicketEntryRecord, StoreError> {
    if r.try_get::<String, _>("operation_kind")? != "read" {
        return Err(INVALID);
    }
    let binding = TicketBinding {
        ticket_id: id(r.try_get("ticket_id")?, TicketId::from_uuid)?,
        account_id: id(r.try_get("account_id")?, AccountId::from_uuid)?,
        device_id: id(r.try_get("device_id")?, DeviceId::from_uuid)?,
        lease_id: id(r.try_get("lease_id")?, LeaseId::from_uuid)?,
        space_id: id(r.try_get("space_id")?, SpaceId::from_uuid)?,
        item_id: id(r.try_get("item_id")?, ItemId::from_uuid)?,
        object_kind: kind(&r.try_get::<String, _>("object_kind")?)?,
        object_version: ObjectVersion::from_raw(u(r.try_get("object_version")?)?).ok_or(INVALID)?,
        ciphertext_digest: CiphertextDigest::from_parts(1, bytes(r.try_get("ciphertext_digest")?)?)
            .ok_or(INVALID)?,
        object_ciphertext_size: ByteCount::new(u(r.try_get("size")?)?),
        operation: TicketOperation::Read,
        purpose: match r.try_get::<String, _>("purpose_kind")?.as_str() {
            "interactive" => TicketPurpose::Interactive,
            "prefetch" => TicketPurpose::Prefetch,
            _ => return Err(INVALID),
        },
        method: TicketMethod::Get,
        range: Some(ByteRange::new(u(r.try_get("start")?)?, u(r.try_get("len")?)?).ok_or(INVALID)?),
        audience_digest: AudienceDigest::from_parts(1, bytes(r.try_get("audience_digest")?)?)
            .ok_or(INVALID)?,
        fence: fence(&r)?,
    };
    let state = match r.try_get::<String, _>("state_kind")?.as_str() {
        "issued" => TicketState::Issued,
        "in_flight" => TicketState::InFlight {
            consumed_at: UnixSeconds::new(r.try_get("state_time")?),
        },
        "completed" => TicketState::Completed {
            finished_at: UnixSeconds::new(r.try_get("state_time")?),
        },
        "aborted" => TicketState::Aborted {
            cause: abort_cause(&r.try_get::<String, _>("abort_cause")?)?,
            finished_at: UnixSeconds::new(r.try_get("state_time")?),
        },
        "expired" => TicketState::Expired {
            observed_at: UnixSeconds::new(r.try_get("state_time")?),
        },
        "revoked" => TicketState::Revoked {
            revoked_at: UnixSeconds::new(r.try_get("state_time")?),
        },
        _ => return Err(INVALID),
    };
    let consume = if let Some(op) = r.try_get::<Option<Uuid>, _>("consume_operation_id")? {
        let body =
            BodyDigest::from_parts(1, bytes(r.try_get("consume_body_digest")?)?).ok_or(INVALID)?;
        let proof = ProofOfPossessionFingerprint {
            ticket_id: binding.ticket_id,
            account_id: binding.account_id,
            device_id: binding.device_id,
            space_id: binding.space_id,
            item_id: binding.item_id,
            operation: binding.operation,
            method: binding.method,
            range: binding.range,
            body_digest: body,
            audience_digest: binding.audience_digest,
            membership_version: binding.fence.membership_version,
            epoch: binding.fence.epoch,
            policy_version: binding.fence.policy_version,
            object_version: binding.object_version,
            ciphertext_digest: binding.ciphertext_digest,
            challenge_digest: ChallengeDigest::from_parts(
                1,
                bytes(r.try_get("consume_challenge_digest")?)?,
            )
            .ok_or(INVALID)?,
            observed_at: UnixSeconds::new(r.try_get("consume_observed")?),
            valid_until: UnixSeconds::new(r.try_get("consume_valid")?),
        };
        let presentation = TicketPresentation {
            ticket_id: binding.ticket_id,
            method: binding.method,
            range: binding.range,
            body_digest: body,
            audience_digest: binding.audience_digest,
        };
        Some(TicketConsumeRecord {
            sequence: u(r.try_get("consume_sequence")?)?,
            operation_id: id(op, TicketOperationId::from_uuid)?,
            presentation,
            proof_of_possession: proof,
            destructive: None,
            consumed_at: UnixSeconds::new(r.try_get("consumed")?),
        })
    } else {
        None
    };
    let finish = if let Some(op) = r.try_get::<Option<Uuid>, _>("finish_operation_id")? {
        Some(TicketFinishRecord {
            sequence: u(r.try_get("finish_sequence")?)?,
            operation_id: id(op, TicketOperationId::from_uuid)?,
            end: end(&r.try_get::<String, _>("finish_end_kind")?)?,
            finished_at: UnixSeconds::new(r.try_get("state_time")?),
        })
    } else {
        None
    };
    Ok(AccessTicketEntryRecord {
        sequence: u(r.try_get("sequence")?)?,
        binding,
        issued_at: UnixSeconds::new(r.try_get("issued")?),
        expires_at: UnixSeconds::new(r.try_get("expires")?),
        state,
        issue_operation_id: id(
            r.try_get("issue_operation_id")?,
            TicketOperationId::from_uuid,
        )?,
        consume,
        finish,
    })
}
async fn marks(
    conn: &mut PgConnection,
    account: AccountId,
) -> Result<Vec<RevocationMarkRecord>, StoreError> {
    let rows=sqlx::query("SELECT *,extract(epoch FROM recorded_at)::bigint AS recorded FROM app.account_access_ticket_revocation_marks WHERE account_id=$1 ORDER BY sequence").bind(account.as_uuid()).fetch_all(&mut *conn).await?;
    // Bound is checked under the ticket-head lock before this loader.
    // Fetch each child family once, not two queries per retained mark.
    let mut served_by_mark: BTreeMap<i64, Vec<(TicketId, ByteCount)>> = BTreeMap::new();
    for r in sqlx::query("SELECT mark_sequence,ticket_id,served_bytes::bigint AS served FROM app.account_access_ticket_mark_served WHERE account_id=$1 ORDER BY mark_sequence,ticket_id").bind(account.as_uuid()).fetch_all(&mut *conn).await? {
        served_by_mark.entry(r.try_get("mark_sequence")?).or_default().push((id(r.try_get("ticket_id")?,TicketId::from_uuid)?,ByteCount::new(u(r.try_get("served")?)?)));
    }
    let mut charges_by_mark: BTreeMap<i64, Vec<PostRevocationChargeRecord>> = BTreeMap::new();
    for r in sqlx::query("SELECT *,charge_bytes::bigint AS bytes FROM app.account_access_ticket_mark_charges WHERE account_id=$1 ORDER BY mark_sequence,ticket_id").bind(account.as_uuid()).fetch_all(&mut *conn).await? {
        charges_by_mark.entry(r.try_get("mark_sequence")?).or_default().push(PostRevocationChargeRecord{ticket_id:id(r.try_get("ticket_id")?,TicketId::from_uuid)?,device_id:id(r.try_get("device_id")?,DeviceId::from_uuid)?,space_id:id(r.try_get("space_id")?,SpaceId::from_uuid)?,membership_version:MembershipVersion::from_raw(u(r.try_get("membership_version")?)?).ok_or(INVALID)?,epoch:Epoch::from_raw(u32::try_from(r.try_get::<i64,_>("epoch")?).map_err(|_|INVALID)?).ok_or(INVALID)?,bytes:ByteCount::new(u(r.try_get("bytes")?)?)});
    }
    let mut result = Vec::with_capacity(rows.len());
    for r in rows {
        let seq: i64 = r.try_get("sequence")?;
        let scope = match r.try_get::<String, _>("scope_kind")?.as_str() {
            "member" => RevocationScope::Member {
                space_id: id(r.try_get("scope_space_id")?, SpaceId::from_uuid)?,
            },
            "device" => RevocationScope::Device {
                device_id: id(r.try_get("scope_device_id")?, DeviceId::from_uuid)?,
            },
            "account" => RevocationScope::Account,
            "account_unlock" => RevocationScope::AccountUnlock,
            "space_locked" => RevocationScope::SpaceLocked {
                space_id: id(r.try_get("scope_space_id")?, SpaceId::from_uuid)?,
                cause: match r.try_get::<String, _>("scope_lock_cause")?.as_str() {
                    "suspected_exposure" => SpaceLockCause::SuspectedExposure,
                    "account_lock" => SpaceLockCause::AccountLock,
                    "security_lock" => SpaceLockCause::SecurityLock,
                    _ => return Err(INVALID),
                },
            },
            _ => return Err(INVALID),
        };
        let served = served_by_mark.remove(&seq).unwrap_or_default();
        let charges = charges_by_mark.remove(&seq).unwrap_or_default();
        let at = UnixSeconds::new(r.try_get("recorded")?);
        let typed_kind: Option<String> = r.try_get("account_cut_source_kind")?;
        let mark_fence = match typed_kind.as_deref() {
            None => {
                if matches!(
                    scope,
                    RevocationScope::Account | RevocationScope::AccountUnlock
                ) {
                    RevocationFence::LegacyAccount(fence(&r)?)
                } else {
                    RevocationFence::Space(fence(&r)?)
                }
            }
            Some("lock") => RevocationFence::Account(AccountCutFence::Lock {
                source: id(
                    r.try_get("account_cut_source_operation_id")?,
                    AccountLockOperationId::from_uuid,
                )?,
                generation: u(r.try_get("account_cut_source_generation")?)?,
                epoch: u(r.try_get("account_cut_lock_epoch")?)?,
                cutoff_sequence: u(r.try_get("account_cut_sequence")?)?,
            }),
            Some("closure")
                if r.try_get::<Option<i64>, _>("account_cut_lock_epoch")?
                    .is_none() =>
            {
                RevocationFence::Account(AccountCutFence::Closure {
                    source: id(
                        r.try_get("account_cut_source_operation_id")?,
                        AccountClosureOperationId::from_uuid,
                    )?,
                    generation: u(r.try_get("account_cut_source_generation")?)?,
                    cutoff_sequence: u(r.try_get("account_cut_sequence")?)?,
                })
            }
            _ => return Err(INVALID),
        };
        result.push(RevocationMarkRecord {
            sequence: u(seq)?,
            operation_id: id(r.try_get("operation_id")?, TicketOperationId::from_uuid)?,
            scope,
            fence: mark_fence,
            committed_at: at,
            recorded_at: at,
            served,
            charges,
        });
    }
    if !served_by_mark.is_empty() || !charges_by_mark.is_empty() {
        return Err(INVALID);
    }
    Ok(result)
}
pub(crate) async fn load_ledger(
    conn: &mut PgConnection,
    account: AccountId,
    now: UnixSeconds,
    create: bool,
) -> Result<Option<AccountAccessTickets>, StoreError> {
    load_ledger_with_diagnostic(conn, account, now, create, false).await
}

async fn load_ledger_with_diagnostic(
    conn: &mut PgConnection,
    account: AccountId,
    now: UnixSeconds,
    create: bool,
    classify_account_cut: bool,
) -> Result<Option<AccountAccessTickets>, StoreError> {
    let row=sqlx::query("SELECT *,extract(epoch FROM created_at)::bigint AS created,extract(epoch FROM last_event_at)::bigint AS last_at FROM app.account_access_tickets WHERE account_id=$1 FOR UPDATE").bind(account.as_uuid()).fetch_optional(&mut *conn).await?;
    let policy = AccessTicketPolicy::cto();
    let Some(row) = row else {
        if !create {
            return Ok(None);
        }
        let ledger = AccountAccessTickets::create(account, policy, now).map_err(|_| INVALID)?;
        sqlx::query("INSERT INTO app.account_access_tickets(account_id,generation,next_sequence,created_at,last_event_at,policy_ttl_secs,policy_max_range_bytes,policy_max_outstanding_per_device_space,policy_max_outstanding_per_account,policy_max_issued_per_minute,policy_post_revocation_max_bytes_per_device_space,policy_post_revocation_max_bytes_per_account) VALUES($1,1,1,to_timestamp($2),to_timestamp($2),$3,$4,$5,$6,$7,$8,$9)").bind(account.as_uuid()).bind(now.get()).bind(policy.ttl_secs).bind(i(policy.max_range_bytes)?).bind(i64::from(policy.max_outstanding_per_device_space)).bind(i64::from(policy.max_outstanding_per_account)).bind(i64::from(policy.max_issued_per_minute)).bind(i(policy.post_revocation_max_bytes_per_device_space)?).bind(i(policy.post_revocation_max_bytes_per_account)?).execute(conn).await?;
        return Ok(Some(ledger));
    };
    let stored = AccessTicketPolicy {
        ttl_secs: row.try_get("policy_ttl_secs")?,
        max_range_bytes: u(row.try_get("policy_max_range_bytes")?)?,
        max_outstanding_per_device_space: u32::try_from(
            row.try_get::<i64, _>("policy_max_outstanding_per_device_space")?,
        )
        .map_err(|_| INVALID)?,
        max_outstanding_per_account: u32::try_from(
            row.try_get::<i64, _>("policy_max_outstanding_per_account")?,
        )
        .map_err(|_| INVALID)?,
        max_issued_per_minute: u32::try_from(
            row.try_get::<i64, _>("policy_max_issued_per_minute")?,
        )
        .map_err(|_| INVALID)?,
        post_revocation_max_bytes_per_device_space: u(
            row.try_get("policy_post_revocation_max_bytes_per_device_space")?
        )?,
        post_revocation_max_bytes_per_account: u(
            row.try_get("policy_post_revocation_max_bytes_per_account")?
        )?,
    };
    if !crate::space_fixture_read_revocation_debt::bounded_history(conn, account).await? {
        return Err(if classify_account_cut {
            StoreError::AccountCutJournal(AccountCutJournalRefusal::HistoryTooLarge)
        } else {
            INVALID
        });
    }
    if classify_account_cut {
        let unsupported: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM app.account_access_ticket_entries WHERE account_id=$1 AND operation_kind<>'read')")
            .bind(account.as_uuid()).fetch_one(&mut *conn).await?;
        if unsupported {
            return Err(StoreError::AccountCutJournal(
                AccountCutJournalRefusal::UnsupportedHistory,
            ));
        }
    }
    let entries=sqlx::query("SELECT *,object_ciphertext_size::bigint AS size,range_start::bigint AS start,range_len::bigint AS len,extract(epoch FROM issued_at)::bigint AS issued,extract(epoch FROM expires_at)::bigint AS expires,extract(epoch FROM state_at)::bigint AS state_time,extract(epoch FROM consume_observed_at)::bigint AS consume_observed,extract(epoch FROM consume_valid_until)::bigint AS consume_valid,extract(epoch FROM consumed_at)::bigint AS consumed FROM app.account_access_ticket_entries WHERE account_id=$1 ORDER BY sequence FOR UPDATE").bind(account.as_uuid()).fetch_all(&mut *conn).await?.into_iter().map(row_entry).collect::<Result<Vec<_>,_>>()?;
    let marks = marks(conn, account).await?;
    let record = AccountAccessTicketsRecord {
        account_id: account,
        policy: stored,
        generation: u(row.try_get("generation")?)?,
        created_at: UnixSeconds::new(row.try_get("created")?),
        last_event_at: UnixSeconds::new(row.try_get("last_at")?),
        next_sequence: u(row.try_get("next_sequence")?)?,
        entries,
        marks,
    };
    Ok(Some(
        rehydrate_fixture_access_tickets(
            record,
            ExpectedAccessTicketsBinding {
                account_id: account,
                policy,
            },
            now,
        )
        .map_err(|error| {
            if classify_account_cut && error == AccessTicketError::InvalidRecord {
                StoreError::AccountCutJournal(AccountCutJournalRefusal::InvalidDomainRecord)
            } else {
                INVALID
            }
        })?,
    ))
}
pub(crate) struct Mutation {
    pub(crate) kind: &'static str,
    pub(crate) op: Option<TicketOperationId>,
    pub(crate) ticket: Option<TicketId>,
    pub(crate) sequence: Option<u64>,
}
pub(crate) async fn head(
    conn: &mut PgConnection,
    ledger: &AccountAccessTickets,
    m: Mutation,
    before: u64,
) -> Result<(), StoreError> {
    let record = ledger.to_record();
    let n=sqlx::query("UPDATE app.account_access_tickets SET generation=$2,next_sequence=$3,last_event_at=to_timestamp($4),last_mutation_kind=$5,last_mutation_operation_id=$6,last_mutation_ticket_id=$7,last_mutation_sequence=$8 WHERE account_id=$1 AND generation=$9")
        .bind(record.account_id.as_uuid()).bind(i(record.generation)?).bind(i(record.next_sequence)?).bind(record.last_event_at.get()).bind(m.kind).bind(m.op.map(TicketOperationId::as_uuid)).bind(m.ticket.map(TicketId::as_uuid)).bind(m.sequence.map(i).transpose()?).bind(i(before)?).execute(conn).await?.rows_affected();
    if n != 1 {
        return Err(INVALID);
    }
    Ok(())
}
pub(crate) async fn op_ref(
    conn: &mut PgConnection,
    account: AccountId,
    op: TicketOperationId,
) -> Result<(), StoreError> {
    sqlx::query(
        "INSERT INTO app.account_access_ticket_refs(account_id,operation_id) VALUES($1,$2)",
    )
    .bind(account.as_uuid())
    .bind(op.as_uuid())
    .execute(conn)
    .await?;
    Ok(())
}
pub(crate) async fn ticket_ref(
    conn: &mut PgConnection,
    account: AccountId,
    ticket: TicketId,
) -> Result<(), StoreError> {
    sqlx::query("INSERT INTO app.account_access_ticket_refs(account_id,ticket_id) VALUES($1,$2)")
        .bind(account.as_uuid())
        .bind(ticket.as_uuid())
        .execute(conn)
        .await?;
    Ok(())
}
pub(crate) async fn issue_row(
    conn: &mut PgConnection,
    e: &AccessTicketEntryRecord,
) -> Result<(), StoreError> {
    let b = e.binding;
    let r = b.range.ok_or(INVALID)?;
    sqlx::query("INSERT INTO app.account_access_ticket_entries(account_id,sequence,ticket_id,device_id,lease_id,space_id,item_id,object_kind,object_version,ciphertext_digest,object_ciphertext_size,operation_kind,purpose_kind,range_start,range_len,audience_digest,fence_epoch,fence_policy_version,fence_membership_version,fence_manifest_version,fence_state_version,issued_at,expires_at,state_kind,issue_operation_id) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,'read',$12,$13,$14,$15,$16,$17,$18,$19,$20,to_timestamp($21),to_timestamp($22),'issued',$23)")
        .bind(b.account_id.as_uuid()).bind(i(e.sequence)?).bind(b.ticket_id.as_uuid()).bind(b.device_id.as_uuid()).bind(b.lease_id.as_uuid()).bind(b.space_id.as_uuid()).bind(b.item_id.as_uuid()).bind(kind_name(b.object_kind)).bind(i(b.object_version.get())?).bind(b.ciphertext_digest.bytes().as_slice()).bind(i(b.object_ciphertext_size.get())?).bind(if b.purpose==TicketPurpose::Prefetch{"prefetch"}else{"interactive"}).bind(i(r.start())?).bind(i(r.len())?).bind(b.audience_digest.bytes().as_slice()).bind(i64::from(b.fence.epoch.get())).bind(i(b.fence.policy_version.get())?).bind(i(b.fence.membership_version.get())?).bind(i(b.fence.manifest_version.get())?).bind(i(b.fence.state_version.get())?).bind(e.issued_at.get()).bind(e.expires_at.get()).bind(e.issue_operation_id.as_uuid()).execute(&mut *conn).await?;
    ticket_ref(conn, b.account_id, b.ticket_id).await?;
    op_ref(conn, b.account_id, e.issue_operation_id).await
}
pub(crate) async fn consume_row(
    conn: &mut PgConnection,
    e: &AccessTicketEntryRecord,
    ledger: &AccountAccessTickets,
) -> Result<(), StoreError> {
    let c = e.consume.as_ref().ok_or(INVALID)?;
    let proof = &c.proof_of_possession;
    let n=sqlx::query("UPDATE app.account_access_ticket_entries SET state_kind='in_flight',consume_sequence=$3,consume_operation_id=$4,consume_body_digest=$5,consume_challenge_digest=$6,consume_observed_at=to_timestamp($7),consume_valid_until=to_timestamp($8),consumed_at=to_timestamp($9),state_at=to_timestamp($9) WHERE account_id=$1 AND ticket_id=$2 AND state_kind='issued'").bind(e.binding.account_id.as_uuid()).bind(e.binding.ticket_id.as_uuid()).bind(i(c.sequence)?).bind(c.operation_id.as_uuid()).bind(proof.body_digest.bytes().as_slice()).bind(proof.challenge_digest.bytes().as_slice()).bind(proof.observed_at.get()).bind(proof.valid_until.get()).bind(c.consumed_at.get()).execute(&mut *conn).await?.rows_affected();
    if n != 1 {
        return Err(INVALID);
    }
    for m in ledger.to_record().marks {
        for charge in m
            .charges
            .iter()
            .filter(|v| v.ticket_id == e.binding.ticket_id)
        {
            let existing:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM app.account_access_ticket_mark_charges WHERE account_id=$1 AND mark_sequence=$2 AND ticket_id=$3)").bind(e.binding.account_id.as_uuid()).bind(i(m.sequence)?).bind(charge.ticket_id.as_uuid()).fetch_one(&mut *conn).await?;
            if !existing {
                charge_row(conn, e.binding.account_id, m.sequence, charge).await?;
            }
        }
    }
    op_ref(conn, e.binding.account_id, c.operation_id).await
}
async fn charge_row(
    conn: &mut PgConnection,
    account: AccountId,
    seq: u64,
    c: &PostRevocationChargeRecord,
) -> Result<(), StoreError> {
    sqlx::query("INSERT INTO app.account_access_ticket_mark_charges(account_id,mark_sequence,ticket_id,device_id,space_id,membership_version,epoch,charge_bytes) VALUES($1,$2,$3,$4,$5,$6,$7,$8)").bind(account.as_uuid()).bind(i(seq)?).bind(c.ticket_id.as_uuid()).bind(c.device_id.as_uuid()).bind(c.space_id.as_uuid()).bind(i(c.membership_version.get())?).bind(i64::from(c.epoch.get())).bind(i(c.bytes.get())?).execute(conn).await?;
    Ok(())
}
pub(crate) async fn finish_row(
    conn: &mut PgConnection,
    e: &AccessTicketEntryRecord,
) -> Result<(), StoreError> {
    let f = e.finish.ok_or(INVALID)?;
    let (state, cause) = match e.state {
        TicketState::Completed { .. } => ("completed", None),
        TicketState::Aborted { cause, .. } => ("aborted", Some(abort_name(cause))),
        _ => return Err(INVALID),
    };
    let n=sqlx::query("UPDATE app.account_access_ticket_entries SET state_kind=$3,abort_cause=$4,state_at=to_timestamp($5),finish_sequence=$6,finish_operation_id=$7,finish_end_kind=$8 WHERE account_id=$1 AND ticket_id=$2 AND state_kind='in_flight'")
        .bind(e.binding.account_id.as_uuid()).bind(e.binding.ticket_id.as_uuid()).bind(state).bind(cause).bind(f.finished_at.get()).bind(i(f.sequence)?).bind(f.operation_id.as_uuid()).bind(end_name(f.end)).execute(&mut *conn).await?.rows_affected();
    if n != 1 {
        return Err(INVALID);
    }
    op_ref(conn, e.binding.account_id, f.operation_id).await
}
pub(crate) async fn mark_revoked(
    conn: &mut PgConnection,
    account: AccountId,
    scope: RevocationScope,
    fence: SpaceFence,
    now: UnixSeconds,
) -> Result<(), StoreError> {
    if matches!(
        scope,
        RevocationScope::Account | RevocationScope::AccountUnlock
    ) {
        return Err(INVALID);
    }
    persist_mark(conn, account, scope, RevocationFence::Space(fence), now).await
}

/// Same-transaction native mark only. The database guard proves the source
/// and exact cutoff; this is not the late worker/expiry-receipt API.
pub(crate) async fn mark_account_cut(
    conn: &mut PgConnection,
    account: AccountId,
    fence: AccountCutFence,
    now: UnixSeconds,
) -> Result<(), StoreError> {
    persist_mark(
        conn,
        account,
        fence.scope(),
        RevocationFence::Account(fence),
        now,
    )
    .await
}

async fn persist_mark(
    conn: &mut PgConnection,
    account: AccountId,
    scope: RevocationScope,
    fence: RevocationFence,
    now: UnixSeconds,
) -> Result<(), StoreError> {
    let typed = matches!(fence, RevocationFence::Account(_));
    let Some(mut ledger) = load_ledger_with_diagnostic(conn, account, now, typed, typed).await?
    else {
        return Ok(());
    };
    let before = ledger.generation();
    let previous: std::collections::HashMap<_, _> = ledger
        .to_record()
        .entries
        .into_iter()
        .map(|e| (e.binding.ticket_id, e.state))
        .collect();
    let (op, outcome) = match fence {
        RevocationFence::Space(f) => {
            let op = TicketOperationId::new();
            (op, ledger.mark_revocation(op, scope, f, now, &[], now))
        }
        RevocationFence::Account(f) => {
            let op = f.operation_id().ok_or(INVALID)?;
            (op, ledger.mark_account_cut(f, now, now))
        }
        RevocationFence::LegacyAccount(_) => return Err(INVALID),
    };
    let outcome = outcome.map_err(|_| INVALID)?;
    match outcome {
        duovault_domain::access_ticket::AccessTicketOutcome::Applied { .. } => {}
        duovault_domain::access_ticket::AccessTicketOutcome::AlreadyApplied { .. } if typed => {
            return Ok(());
        }
        _ => return Err(INVALID),
    }
    let rec = ledger.to_record();
    let mark = rec.marks.last().ok_or(INVALID)?;
    head(
        conn,
        &ledger,
        Mutation {
            kind: "mark_revocation",
            op: Some(op),
            ticket: None,
            sequence: Some(mark.sequence),
        },
        before,
    )
    .await?;
    let (kind, space, device, cause) = match scope {
        RevocationScope::Member { space_id } => ("member", Some(space_id.as_uuid()), None, None),
        RevocationScope::Device { device_id } => ("device", None, Some(device_id.as_uuid()), None),
        RevocationScope::Account => ("account", None, None, None),
        RevocationScope::AccountUnlock => ("account_unlock", None, None, None),
        RevocationScope::SpaceLocked { space_id, cause } => (
            "space_locked",
            Some(space_id.as_uuid()),
            None,
            Some(match cause {
                SpaceLockCause::SecurityLock => "security_lock",
                SpaceLockCause::AccountLock => "account_lock",
                SpaceLockCause::SuspectedExposure => "suspected_exposure",
            }),
        ),
    };
    let (space_fence, source_kind, source_op, source_generation, lock_epoch, cutoff) = match fence {
        RevocationFence::Space(f) => (Some(f), None, None, None, None, None),
        RevocationFence::Account(AccountCutFence::Lock {
            source,
            generation,
            epoch,
            cutoff_sequence,
        }) => (
            None,
            Some("lock"),
            Some(source.as_uuid()),
            Some(i(generation)?),
            Some(i(epoch)?),
            Some(i(cutoff_sequence)?),
        ),
        RevocationFence::Account(AccountCutFence::Closure {
            source,
            generation,
            cutoff_sequence,
        }) => (
            None,
            Some("closure"),
            Some(source.as_uuid()),
            Some(i(generation)?),
            None,
            Some(i(cutoff_sequence)?),
        ),
        RevocationFence::LegacyAccount(_) => return Err(INVALID),
    };
    sqlx::query("INSERT INTO app.account_access_ticket_revocation_marks(account_id,sequence,operation_id,scope_kind,scope_space_id,scope_device_id,scope_lock_cause,fence_epoch,fence_policy_version,fence_membership_version,fence_manifest_version,fence_state_version,recorded_at,account_cut_source_kind,account_cut_source_operation_id,account_cut_source_generation,account_cut_lock_epoch,account_cut_sequence) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,to_timestamp($13),$14,$15,$16,$17,$18)")
        .bind(account.as_uuid()).bind(i(mark.sequence)?).bind(op.as_uuid()).bind(kind).bind(space).bind(device).bind(cause)
        .bind(space_fence.map(|f|i64::from(f.epoch.get())))
        .bind(space_fence.map(|f|i(f.policy_version.get())).transpose()?)
        .bind(space_fence.map(|f|i(f.membership_version.get())).transpose()?)
        .bind(space_fence.map(|f|i(f.manifest_version.get())).transpose()?)
        .bind(space_fence.map(|f|i(f.state_version.get())).transpose()?)
        .bind(now.get()).bind(source_kind).bind(source_op).bind(source_generation).bind(lock_epoch).bind(cutoff)
        .execute(&mut *conn).await?;
    for c in &mark.charges {
        charge_row(conn, account, mark.sequence, c).await?;
    }
    for e in &rec.entries {
        let old_state = previous.get(&e.binding.ticket_id).ok_or(INVALID)?;
        if *old_state == e.state {
            continue;
        }
        let next = match e.state {
            TicketState::Revoked { revoked_at } if revoked_at == now => {
                Some(("revoked", None, "issued"))
            }
            TicketState::Aborted {
                cause: TicketAbortCause::RevokedImmediate,
                finished_at,
            } if finished_at == now => Some(("aborted", Some("revoked_immediate"), "in_flight")),
            _ => None,
        };
        if let Some((state, cause, old)) = next {
            let changed=sqlx::query("UPDATE app.account_access_ticket_entries SET state_kind=$3,abort_cause=$4,state_at=to_timestamp($5) WHERE account_id=$1 AND ticket_id=$2 AND state_kind=$6").bind(account.as_uuid()).bind(e.binding.ticket_id.as_uuid()).bind(state).bind(cause).bind(now.get()).bind(old).execute(&mut *conn).await?.rows_affected();
            if changed != 1 {
                return Err(INVALID);
            }
        } else {
            return Err(INVALID);
        }
    }
    op_ref(conn, account, op).await
}
