//! Real PG/opaque disk transport beneath the private test-only verifier.
//! No fake proof or DB fixture path exists in the normal executable.
#![allow(clippy::unwrap_used)] // fixture assertions fail on any unexpected state
use super::*;
use axum::{
    body::{Body, Bytes},
    http::header,
};
use duovault_domain::vault_transfer::VaultTransferChannel;
use duovault_postgres::{
    FixtureAdmissionOutcome, FixtureObjectDeclaration, FixtureReader, FixtureReaderOutcome,
    FixtureReserveOutcome, PgStore,
};
use duovault_relay::{
    disk_store::{DiskPartStore, OpaquePartStore, PartKey, PartMetadata},
    egress_plan::{ReaderBinding, ReaderRequest},
    package_layout::{ObjectDeclaration, ObjectKind},
    part_journal::PartDescriptor,
    persistence::PresentedRelaySession,
};
use http_body_util::BodyExt;
use serde_json::Value;
use std::{convert::Infallible, time::Duration};
use tokio::sync::{Mutex, OwnedMutexGuard};
use uuid::Uuid;

const MAX_PART: usize = 1024 * 1024;
const MAX_LAYOUT: usize = 2 * 1024 * 1024;
const BODY_DEADLINE: Duration = Duration::from_secs(30);

struct PgFixturePort {
    store: PgStore,
    owner: Arc<Mutex<DiskPartStore>>,
}
impl RelayPort for PgFixturePort {
    fn execute(
        &self,
        operation: Operation,
        actor: VerifiedActor,
        request: Request,
    ) -> ReplyFuture<'_> {
        let store = self.store.clone();
        let owner = self.owner.clone();
        Box::pin(async move {
            // Client cancellation never drops a reserved writer or an open
            // local disk reader while another request could acquire the owner.
            // Detached work has bounded body timeout; on disconnect it aborts.
            tokio::spawn(async move {
                let Ok(mut disk) = owner.try_lock_owned() else {
                    return denied();
                };
                match operation {
                    Operation::Admit => admit(&store, &disk, actor, request)
                        .await
                        .unwrap_or_else(denied),
                    Operation::Upload => upload(&store, &mut disk, actor, request)
                        .await
                        .unwrap_or_else(denied),
                    Operation::Download => download(store, disk, actor, request)
                        .await
                        .unwrap_or_else(denied),
                    operation => lifecycle(&store, &mut disk, operation, actor, request)
                        .await
                        .unwrap_or_else(denied),
                }
            })
            .await
            .unwrap_or_else(|_| denied())
        })
    }
}

async fn lifecycle(
    store: &PgStore,
    disk: &mut DiskPartStore,
    operation: Operation,
    actor: VerifiedActor,
    request: Request,
) -> Option<Response> {
    let id = duovault_domain::ids::VaultTransferOperationId::from_uuid(id(unique(
        request.headers(),
        "x-relay-operation",
    )?)?)?;
    // Lifecycle has no option to provide a phase, progress, device, or assertion.
    if !bounded(request.into_body(), 0).await?.is_empty() {
        return None;
    }
    match operation {
        Operation::Begin => store
            .begin_fake_relay_transfer(actor.account, actor.transfer, actor.device, id)
            .await
            .ok()?,
        Operation::Stored => store
            .mark_fake_relay_stored(
                actor.account,
                actor.transfer,
                actor.device,
                id,
                actor.session,
                actor.assertion_session,
                disk,
            )
            .await
            .ok()?,
        Operation::Receipt => store
            .confirm_fake_relay_receipt(
                actor.account,
                actor.transfer,
                actor.device,
                id,
                actor.session,
                actor.assertion_session,
                disk,
            )
            .await
            .ok()?,
        Operation::Cancel => store
            .cancel_fake_relay_transfer(actor.account, actor.transfer, actor.device, id)
            .await
            .ok()?,
        Operation::Cleanup => store
            .cleanup_fake_relay_transfer(actor.account, actor.transfer, actor.device, id, disk)
            .await
            .ok()?,
        _ => return None,
    }
    Some(StatusCode::NO_CONTENT.into_response())
}

fn unique<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = h.get_all(name).iter();
    let value = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(value)
}
fn digest(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 || !s.bytes().all(|n| n.is_ascii_hexdigit()) {
        return None;
    }
    let mut bytes = [0u8; 32];
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(bytes)
}
fn id(s: &str) -> Option<Uuid> {
    let id = Uuid::parse_str(s).ok()?;
    (!id.is_nil()).then_some(id)
}
fn descriptor(h: &HeaderMap) -> Option<PartDescriptor> {
    Some(PartDescriptor {
        id: id(unique(h, "x-relay-part")?)?,
        object: id(unique(h, "x-relay-object")?)?,
        offset: unique(h, "x-relay-offset")?.parse().ok()?,
        bytes: unique(h, "x-relay-length")?.parse().ok()?,
        sha256: digest(unique(h, "x-relay-digest")?)?,
    })
}
async fn bounded(mut body: Body, max: usize) -> Option<Vec<u8>> {
    tokio::time::timeout(BODY_DEADLINE, async move {
        let mut bytes = Vec::new();
        while let Some(frame) = body.frame().await {
            let frame = frame.ok()?.into_data().ok()?;
            if frame.len() > max.checked_sub(bytes.len())? {
                return None;
            }
            bytes.extend_from_slice(&frame);
        }
        Some(bytes)
    })
    .await
    .ok()
    .flatten()
}
async fn admit(
    store: &PgStore,
    disk: &DiskPartStore,
    actor: VerifiedActor,
    request: Request,
) -> Option<Response> {
    let body = bounded(request.into_body(), MAX_LAYOUT).await?;
    let json: Value = serde_json::from_slice(&body).ok()?;
    let objects = json.get("objects")?.as_array()?;
    let mut parsed = Vec::new();
    for o in objects {
        let kind = match o.get("kind")?.as_str()? {
            "key_package" => ObjectKind::KeyPackage,
            "ciphertext_file" => ObjectKind::CiphertextFile,
            _ => return None,
        };
        parsed.push(FixtureObjectDeclaration {
            declaration: ObjectDeclaration {
                id: id(o.get("id")?.as_str()?)?,
                kind,
                bytes: o.get("length")?.as_u64()?,
            },
            expected_sha256: digest(o.get("sha256")?.as_str()?)?,
        });
    }
    let presented = PresentedRelaySession {
        transfer_id: actor.transfer,
        channel: VaultTransferChannel::StoreAndForward,
        declared_bytes: json.get("declared_bytes")?.as_u64()?,
        manifest_digest: digest(json.get("manifest_digest")?.as_str()?)?,
    };
    let outcome = store
        .admit_fake_relay_package(
            actor.account,
            actor.transfer,
            actor.device,
            &presented,
            &parsed,
            disk,
        )
        .await
        .ok()?;
    Some(
        match outcome {
            FixtureAdmissionOutcome::Created => StatusCode::CREATED,
            FixtureAdmissionOutcome::AlreadyDeclared => StatusCode::NO_CONTENT,
        }
        .into_response(),
    )
}
async fn upload(
    store: &PgStore,
    disk: &mut DiskPartStore,
    actor: VerifiedActor,
    request: Request,
) -> Option<Response> {
    let part = descriptor(request.headers())?;
    let bytes = usize::try_from(part.bytes).ok()?;
    if bytes == 0 || bytes > MAX_PART {
        return None;
    }
    let key = PartKey::from_ids(actor.account, actor.transfer, part.id)?;
    let meta = PartMetadata {
        len: part.bytes,
        sha256: part.sha256,
    };
    // Exact committed replay returns status before polling payload.
    let reserved = store
        .reserve_fake_initial_relay_part(
            actor.account,
            actor.transfer,
            actor.device,
            part,
            Uuid::new_v4(),
        )
        .await
        .ok()?;
    let reservation = match reserved {
        FixtureReserveOutcome::AlreadyCommitted => {
            store
                .reconcile_fake_upload_progress(actor.account, actor.transfer, actor.device)
                .await
                .ok()?;
            return Some(StatusCode::NO_CONTENT.into_response());
        }
        FixtureReserveOutcome::Reserved(r) => r,
        FixtureReserveOutcome::NeedsRecovery => {
            let old = store
                .reopen_fake_reserved_relay_part(actor.account, actor.transfer, actor.device, part)
                .await
                .ok()?;
            if disk.recover(key, meta).is_ok() {
                store.commit_fake_initial_relay_part(old, disk).await.ok()?;
                store
                    .reconcile_fake_upload_progress(actor.account, actor.transfer, actor.device)
                    .await
                    .ok()?;
                return Some(StatusCode::NO_CONTENT.into_response());
            }
            // Only stage without final publication can be safely aborted.
            store.abort_fake_initial_relay_part(old, disk).await.ok()?;
            let FixtureReserveOutcome::Reserved(r) = store
                .reserve_fake_initial_relay_part(
                    actor.account,
                    actor.transfer,
                    actor.device,
                    part,
                    Uuid::new_v4(),
                )
                .await
                .ok()?
            else {
                return None;
            };
            r
        }
    };
    duovault_postgres::fake_relay_crash_checkpoint("reserved");
    let Some(body) = bounded(request.into_body(), bytes)
        .await
        .filter(|b| b.len() == bytes)
    else {
        store
            .abort_fake_initial_relay_part(reservation, disk)
            .await
            .ok()?;
        return None;
    };
    if disk.publish(key, meta, &body).is_err() {
        store
            .abort_fake_initial_relay_part(reservation, disk)
            .await
            .ok()?;
        return None;
    }
    duovault_postgres::fake_relay_crash_checkpoint("published");
    store
        .commit_fake_initial_relay_part(reservation, disk)
        .await
        .ok()?;
    duovault_postgres::fake_relay_crash_checkpoint("committed");
    store
        .reconcile_fake_upload_progress(actor.account, actor.transfer, actor.device)
        .await
        .ok()?;
    Some(StatusCode::NO_CONTENT.into_response())
}

struct ReaderDrain {
    store: PgStore,
    disk: Option<OwnedMutexGuard<DiskPartStore>>,
    reader: Option<FixtureReader>,
}
impl ReaderDrain {
    async fn finish(&mut self, completed: bool) {
        if let (Some(mut disk), Some(reader)) = (self.disk.take(), self.reader.take()) {
            // No local file/body data remains after this point. Failed DB
            // settle leaves the durable reservation for expiry/fence recovery.
            let store = self.store.clone();
            // The body itself can be dropped while this future is awaiting
            // settlement; the detached task still owns the disk guard.
            let _ = tokio::spawn(async move {
                let _ = store
                    .finish_fake_relay_reader(reader, &mut disk, completed)
                    .await;
            })
            .await;
        }
    }
}
impl Drop for ReaderDrain {
    fn drop(&mut self) {
        if let (Some(mut disk), Some(reader)) = (self.disk.take(), self.reader.take()) {
            let store = self.store.clone();
            tokio::spawn(async move {
                let _ = store
                    .finish_fake_relay_reader(reader, &mut disk, false)
                    .await;
            });
        }
    }
}
async fn download(
    store: PgStore,
    mut disk: OwnedMutexGuard<DiskPartStore>,
    actor: VerifiedActor,
    request: Request,
) -> Option<Response> {
    let h = request.headers();
    let shown = ReaderRequest {
        id: id(unique(h, "x-relay-request")?)?,
        object: id(unique(h, "x-relay-object")?)?,
        offset: unique(h, "x-relay-offset")?.parse().ok()?,
        len: unique(h, "x-relay-length")?.parse().ok()?,
    };
    if shown.len == 0 || shown.len > MAX_PART as u64 {
        return None;
    } // bounded copy
    let binding = ReaderBinding {
        account: actor.account,
        transfer: actor.transfer,
    };
    store
        .begin_fake_relay_receipt(actor.account, actor.transfer, actor.device)
        .await
        .ok()?;
    let mut fixture = store
        .reserve_fake_relay_reader(binding, actor.device, shown, Uuid::new_v4(), &disk)
        .await
        .ok()?;
    if matches!(
        fixture,
        FixtureReaderOutcome::NeedsFence
            | FixtureReaderOutcome::ExactStatus(duovault_relay::egress_plan::ReaderState::Reserved)
    ) {
        if !store
            .reclaim_fake_expired_reader(binding, actor.device, &mut disk)
            .await
            .ok()?
        {
            return None;
        }
        fixture = store
            .reserve_fake_relay_reader(binding, actor.device, shown, Uuid::new_v4(), &disk)
            .await
            .ok()?;
    }
    let reader = match fixture {
        FixtureReaderOutcome::Reserved(r) => r,
        FixtureReaderOutcome::ExactStatus(duovault_relay::egress_plan::ReaderState::Completed) => {
            return Some(StatusCode::NO_CONTENT.into_response());
        }
        _ => return None,
    };
    duovault_postgres::fake_relay_crash_checkpoint("reader_reserved");
    let bytes = store.read_fake_relay_reader(&reader, &mut disk).await;
    let mut drain = ReaderDrain {
        store,
        disk: Some(disk),
        reader: Some(reader),
    };
    let Ok(bytes) = bytes else {
        drain.finish(false).await;
        return None;
    };
    duovault_postgres::fake_relay_crash_checkpoint("reader_copied");
    let stream = futures_util::stream::unfold(
        (Some(Bytes::from(bytes)), drain),
        |(bytes, mut drain)| async move {
            if let Some(bytes) = bytes {
                Some((Ok::<_, Infallible>(bytes), (None, drain)))
            } else {
                drain.finish(true).await;
                None
            }
        },
    );
    Some(
        (
            StatusCode::PARTIAL_CONTENT,
            [(header::CONTENT_TYPE, "application/octet-stream")],
            Body::from_stream(stream),
        )
            .into_response(),
    )
}

use sqlx::{Connection, PgConnection};
async fn paired_transfer(
    store: &PgStore,
    _at: i64,
) -> (AccountId, VaultTransferId, DeviceId, DeviceId) {
    paired_transfer_with_window(store, 60).await
}

async fn paired_transfer_with_window(
    store: &PgStore,
    promote_window: i64,
) -> (AccountId, VaultTransferId, DeviceId, DeviceId) {
    let account = crate::dev_login_issue::tests::seed(
        store,
        &crate::dev_login_issue::tests::keys(),
        &format!("relay-{}@example.test", Uuid::new_v4()),
    )
    .await;
    let mut conn = PgConnection::connect(&std::env::var("DUETVAULT_TEST_PG17_APP_URL").unwrap())
        .await
        .unwrap();
    let mut tx = conn.begin().await.unwrap();
    let at: i64 = sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    let created: i64 = sqlx::query_scalar(
        "SELECT extract(epoch FROM created_at)::bigint FROM app.accounts WHERE account_id=$1",
    )
    .bind(account.as_uuid())
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    let policy = duovault_domain::device_directive::DeviceDirectivePolicy::cto_with(3600);
    sqlx::query("INSERT INTO app.account_device_directive_ledgers(account_id,max_tracked_entries,terminal_retention_seconds,max_assertion_window_seconds,generation,created_at,last_event_at,last_sequence,purged_count) VALUES($1,$2,$3,$4,1,to_timestamp($5),to_timestamp($5),0,0)").bind(account.as_uuid()).bind(i64::try_from(policy.max_tracked_entries).unwrap()).bind(policy.terminal_retention_seconds).bind(policy.max_assertion_window_seconds).bind(created).execute(&mut *tx).await.unwrap();
    let source: Uuid = sqlx::query_scalar(
        "SELECT primary_device_id FROM app.account_device_registries WHERE account_id=$1",
    )
    .bind(account.as_uuid())
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    let destination = Uuid::new_v4();
    let pending = Uuid::new_v4();
    let operation = Uuid::new_v4();
    let transfer = VaultTransferId::new();
    let transfer_operation = Uuid::new_v4();
    sqlx::query("UPDATE app.account_device_registries SET generation=2,last_event_at=to_timestamp($2),pending_id=$3,pending_candidate_device_id=$4,pending_fingerprint_digest=$5,pending_platform_digest=$6,pending_digest_version=1,pending_status='pending',pending_created_at=to_timestamp($2),pending_expires_at=to_timestamp($2)+interval '900 seconds' WHERE account_id=$1")
        .bind(account.as_uuid()).bind(at).bind(pending).bind(destination).bind([2u8;32].as_slice()).bind([3u8;32].as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO app.account_pending_device_begin_refs(account_id,pending_id,begun_at,resulting_generation) VALUES($1,$2,to_timestamp($3),2)")
        .bind(account.as_uuid()).bind(pending).bind(at).execute(&mut *tx).await.unwrap();
    sqlx::query("UPDATE app.account_device_registries SET generation=3,last_event_at=to_timestamp($2),last_operation_id=$3,last_operation_kind='enroll',last_operation_recorded_at=to_timestamp($2),last_operation_resulting_primary_device_id=$4,last_operation_target_device_id=$5,last_operation_actor_device_id=$4,last_operation_enrollment_method='trusted_device_approval',last_operation_reauth_method='vault_password',last_operation_pending_id=$6,last_operation_pending_fingerprint_digest=$7,last_operation_pending_platform_digest=$8,last_operation_pending_digest_version=1,pending_status='consumed',pending_terminal_at=to_timestamp($2) WHERE account_id=$1")
        .bind(account.as_uuid()).bind(at).bind(operation).bind(source).bind(destination).bind(pending).bind([2u8;32].as_slice()).bind([3u8;32].as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO app.account_devices(account_id,device_id,status,enrolled_at) VALUES($1,$2,'active',to_timestamp($3))")
        .bind(account.as_uuid()).bind(destination).bind(at).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO app.account_operation_ledger_entries(account_id,operation_id,sequence,fingerprint,family,kind,outcome,resulting_generation,recorded_at) VALUES($1,$2,2,$3,'device','enroll','enrolled',3,to_timestamp($4))")
        .bind(account.as_uuid()).bind(operation).bind([1u8;32].as_slice()).bind(at).execute(&mut *tx).await.unwrap();
    sqlx::query("UPDATE app.account_operation_ledgers SET generation=3,entry_count=2,next_sequence=3,updated_at=to_timestamp($2) WHERE account_id=$1")
        .bind(account.as_uuid()).bind(at).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO app.account_vault_transfers(account_id,transfer_id,source_device_id,destination_device_id,channel,vault_snapshot_id,total_bytes,declared_vault_ciphertext_bytes,manifest_digest,relay_consent,cellular_allowed,method,pairing_ttl_secs,relay_session_ttl_secs,store_forward_retention_secs,received_verified_ttl_secs,promote_cancellation_window_secs,phase,relay_cleanup,sent_bytes,received_bytes,created_at,pairing_deadline,relay_deadline,generation,last_event_at,last_operation_id,last_operation_kind,last_operation_actor_device_id) VALUES($1,$2,$3,$4,'store_and_forward',$5,1000,1000,$6,true,false,'vault_password',900,3600,604800,3600,$9,'paired','not_required',0,0,to_timestamp($7),to_timestamp($7)+interval '900 seconds',NULL,1,to_timestamp($7),$8,'create',$3)")
        .bind(account.as_uuid()).bind(transfer.as_uuid()).bind(source).bind(destination).bind(Uuid::new_v4()).bind([1u8;32].as_slice()).bind(at).bind(transfer_operation).bind(promote_window).execute(&mut *tx).await.unwrap();
    // The 0023 deferred validator needs both immutable references, not only
    // the paired transfer row. Keep the fixture on the real app role.
    sqlx::query("INSERT INTO app.account_vault_transfer_operations(account_id,operation_id,transfer_id,kind,resulting_generation,recorded_at) VALUES($1,$2,$3,'create',1,to_timestamp($4))")
        .bind(account.as_uuid()).bind(transfer_operation).bind(transfer.as_uuid()).bind(at).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO app.account_operation_ledger_entries(account_id,operation_id,sequence,fingerprint,family,kind,outcome,resulting_generation,recorded_at) VALUES($1,$2,3,$3,'vault_transfer','create','applied',1,to_timestamp($4))")
        .bind(account.as_uuid()).bind(transfer_operation).bind([4u8;32].as_slice()).bind(at).execute(&mut *tx).await.unwrap();
    sqlx::query("UPDATE app.account_operation_ledgers SET generation=4,entry_count=3,next_sequence=4,updated_at=to_timestamp($2) WHERE account_id=$1")
        .bind(account.as_uuid()).bind(at).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    (
        account,
        transfer,
        DeviceId::from_uuid(source).unwrap(),
        DeviceId::from_uuid(destination).unwrap(),
    )
}

struct FakeProof {
    account: AccountId,
    transfer: VaultTransferId,
    source: DeviceId,
    destination: DeviceId,
    source_session: Uuid,
    destination_session: Uuid,
}
impl DeviceProofVerifier for FakeProof {
    fn verify(&self, h: &HeaderMap, operation: Operation) -> Option<VerifiedActor> {
        let (device, session) = match unique(h, "authorization")? {
            "Fixture source" => (self.source, self.source_session),
            "Fixture destination" if !matches!(operation, Operation::Receipt) => {
                (self.destination, self.destination_session)
            }
            // A fake integrity proof can only be injected by this compiled
            // test harness, after checking the synthetic destination bytes.
            "Fixture receipt verified" if matches!(operation, Operation::Receipt) => {
                (self.destination, self.destination_session)
            }
            _ => return None,
        };
        Some(VerifiedActor {
            account: self.account,
            transfer: self.transfer,
            device,
            session: GrantSessionBinding::from_server_session(session)?,
            assertion_session: GrantSessionBinding::from_server_session(session)?,
        })
    }
}

async fn revoke_fake_primary(
    conn: &mut PgConnection,
    account: AccountId,
    source: DeviceId,
    destination: DeviceId,
) {
    let mut tx = conn.begin().await.unwrap();
    let op = Uuid::new_v4();
    let now: i64 =
        sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    let seq: i64 = sqlx::query_scalar(
        "SELECT next_sequence FROM app.account_operation_ledgers WHERE account_id=$1 FOR UPDATE",
    )
    .bind(account.as_uuid())
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    sqlx::query("UPDATE app.account_device_registries SET generation=4,last_event_at=to_timestamp($2),last_operation_id=$3,last_operation_kind='revoke',last_operation_recorded_at=to_timestamp($2),last_operation_resulting_primary_device_id=$4,last_operation_target_device_id=$4,last_operation_from_device_id=NULL,last_operation_actor_device_id=$5,last_operation_enrollment_method=NULL,last_operation_reauth_method='recovery_key',last_operation_transfer_path=NULL,last_operation_was_primary=true,last_operation_vault_snapshot_id=NULL,last_operation_pending_id=NULL,last_operation_pending_fingerprint_digest=NULL,last_operation_pending_platform_digest=NULL,last_operation_pending_digest_version=NULL,last_operation_snapshot_sequence=NULL,last_operation_begin_operation_id=NULL,last_operation_complete_operation_id=NULL,last_operation_manifest_digest=NULL,last_operation_restore_completed_at=NULL,last_operation_latest_complete_sequence=NULL,last_operation_writing_present=NULL,last_operation_newer_complete_all_unusable=NULL WHERE account_id=$1").bind(account.as_uuid()).bind(now).bind(op).bind(source.as_uuid()).bind(destination.as_uuid()).execute(&mut *tx).await.unwrap();
    sqlx::query("UPDATE app.account_devices SET status='revoked',revoked_at=to_timestamp($3) WHERE account_id=$1 AND device_id=$2").bind(account.as_uuid()).bind(source.as_uuid()).bind(now).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO app.account_operation_ledger_entries(account_id,operation_id,sequence,fingerprint,family,kind,outcome,resulting_generation,recorded_at) VALUES($1,$2,$3,$4,'device','revoke','revoked',4,to_timestamp($5))").bind(account.as_uuid()).bind(op).bind(seq).bind([3u8;32].as_slice()).bind(now).execute(&mut *tx).await.unwrap();
    sqlx::query("UPDATE app.account_operation_ledgers SET generation=generation+1,entry_count=entry_count+1,next_sequence=next_sequence+1,updated_at=to_timestamp($2) WHERE account_id=$1").bind(account.as_uuid()).bind(now).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
}

#[tokio::test]
async fn loopback_relay_upload_exact_retry_and_proof_denial() {
    use std::{fs, path::PathBuf};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
    };
    struct Root(PathBuf);
    impl Drop for Root {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let root = Root(std::env::temp_dir().join(format!("relay-http-fixture-{}", Uuid::new_v4())));
    let disk = DiskPartStore::open(&root.0).unwrap();
    let store = crate::dev_login_issue::tests::store().await;
    let mut admin = crate::dev_login_issue::tests::admin().await;
    let at: i64 = sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
        .fetch_one(&mut admin)
        .await
        .unwrap();
    let (account, transfer, source, destination) = paired_transfer(&store, at).await;
    let a = account.as_uuid();
    let t = transfer.as_uuid();
    sqlx::query("SET ROLE duetvault_owner")
        .execute(&mut admin)
        .await
        .unwrap();
    sqlx::query("INSERT INTO app.relay_storage_budget VALUES(true,100000,100,0,1) ON CONFLICT(singleton) DO UPDATE SET limit_bytes=app.relay_storage_budget.reserved_bytes+100000,pg_margin_bytes=100,generation=app.relay_storage_budget.generation+1").execute(&mut admin).await.unwrap();
    sqlx::query("INSERT INTO app.relay_upload_layout_limits VALUES(true,1000,1,1,18,1,1,1,4) ON CONFLICT(singleton) DO UPDATE SET chunk_bytes=1000,max_objects=1,max_parts=1,max_attempts=18,object_metadata_bytes=1,part_metadata_bytes=1,attempt_metadata_bytes=1,egress_request_metadata_bytes=4").execute(&mut admin).await.unwrap();
    let owner = Arc::new(Mutex::new(disk));
    let routes = router(RelayHttp {
        verifier: Box::new(FakeProof {
            account,
            transfer,
            source,
            destination,
            source_session: Uuid::new_v4(),
            destination_session: Uuid::new_v4(),
        }),
        port: Box::new(PgFixturePort {
            store: store.clone(),
            owner: owner.clone(),
        }),
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, routes).await.unwrap();
    });
    async fn call(
        addr: std::net::SocketAddr,
        op: &str,
        proof: &str,
        extra: &str,
        body: &[u8],
    ) -> Vec<u8> {
        let mut client = TcpStream::connect(addr).await.unwrap();
        let head = format!(
            "POST /v1/dev/relay/{op} HTTP/1.1\r\nHost: localhost\r\nAuthorization: {proof}\r\nConnection: close\r\nContent-Length: {}\r\n{extra}\r\n",
            body.len()
        );
        client.write_all(head.as_bytes()).await.unwrap();
        client.write_all(body).await.unwrap();
        let mut result = Vec::new();
        tokio::time::timeout(Duration::from_secs(10), client.read_to_end(&mut result))
            .await
            .unwrap()
            .unwrap();
        result
    }
    let object = Uuid::new_v4();
    let part = Uuid::new_v4();
    let sha = "fc59cd0fabe99365f01451373e3c0f31af020aace9543284ef6314f8e0538874";
    let layout=serde_json::json!({"declared_bytes":1000,"manifest_digest":"01".repeat(32),"objects":[{"id":object.to_string(),"kind":"key_package","length":1000,"sha256":sha}]}).to_string();
    let denied_response = call(addr, "admit", "untrusted", "", layout.as_bytes()).await;
    assert!(!denied_response.starts_with(b"HTTP/1.1 2"));
    let result = call(addr, "admit", "Fixture source", "", layout.as_bytes()).await;
    assert!(
        result.starts_with(b"HTTP/1.1 201"),
        "admission returned generic refusal"
    );
    let mut conn = PgConnection::connect(&std::env::var("DUETVAULT_TEST_PG17_APP_URL").unwrap())
        .await
        .unwrap();
    let begin = format!("X-Relay-Operation: {}\r\n", Uuid::new_v4());
    assert!(
        call(addr, "begin", "Fixture source", &begin, b"")
            .await
            .starts_with(b"HTTP/1.1 204")
    );
    let extra = format!(
        "X-Relay-Part: {part}\r\nX-Relay-Object: {object}\r\nX-Relay-Offset: 0\r\nX-Relay-Length: 1000\r\nX-Relay-Digest: {sha}\r\n"
    );
    let bytes = [6u8; 1000];
    assert!(
        !call(addr, "part", "Fixture destination", &extra, &bytes)
            .await
            .starts_with(b"HTTP/1.1 2")
    );
    assert!(
        call(addr, "part", "Fixture source", &extra, &bytes)
            .await
            .starts_with(b"HTTP/1.1 204")
    );
    assert!(
        call(addr, "part", "Fixture source", &extra, b"not read")
            .await
            .starts_with(b"HTTP/1.1 204")
    );
    let (used,generation):(i64,i64)=sqlx::query_as("SELECT used_bytes::bigint,generation FROM app.account_relay_admission_meters WHERE account_id=$1 AND transfer_id=$2").bind(a).bind(t).fetch_one(&mut conn).await.unwrap();
    assert_eq!((used, generation), (1000, 2));
    let stored = format!("X-Relay-Operation: {}\r\n", Uuid::new_v4());
    assert!(
        call(addr, "stored", "Fixture source", &stored, b"")
            .await
            .starts_with(b"HTTP/1.1 204"),
        "stored refused"
    );
    assert!(
        call(addr, "stored", "Fixture source", &stored, b"")
            .await
            .starts_with(b"HTTP/1.1 204")
    );
    assert!(
        call(
            addr,
            "part",
            "Fixture source",
            &extra,
            b"not read after stored"
        )
        .await
        .starts_with(b"HTTP/1.1 204")
    );
    revoke_fake_primary(&mut conn, account, source, destination).await;
    let allowance:(i64,i64,i64,i64)=sqlx::query_as("SELECT limit_bytes,max_reader_lease_secs,max_requests,request_metadata_bytes FROM app.relay_egress_allowances WHERE account_id=$1 AND transfer_id=$2").bind(a).bind(t).fetch_one(&mut conn).await.unwrap();
    assert_eq!(allowance, (16779216, 60, 18, 4));
    let download = format!(
        "X-Relay-Request: {}\r\nX-Relay-Object: {object}\r\nX-Relay-Offset: 0\r\nX-Relay-Length: 1000\r\n",
        Uuid::new_v4()
    );
    assert!(
        !call(addr, "download", "Fixture source", &download, b"")
            .await
            .starts_with(b"HTTP/1.1 2")
    );
    let output = call(addr, "download", "Fixture destination", &download, b"").await;
    assert!(output.starts_with(b"HTTP/1.1 206"), "download refused");
    assert!(output.windows(bytes.len()).any(|window| window == bytes));
    let receipt = format!("X-Relay-Operation: {}\r\n", Uuid::new_v4());
    assert!(
        !call(addr, "receipt", "Fixture destination", &receipt, b"")
            .await
            .starts_with(b"HTTP/1.1 2")
    );
    assert!(
        call(addr, "receipt", "Fixture receipt verified", &receipt, b"")
            .await
            .starts_with(b"HTTP/1.1 204"),
        "receipt refused"
    );
    let before:(String,String)=sqlx::query_as("SELECT phase,relay_cleanup FROM app.account_vault_transfers WHERE account_id=$1 AND transfer_id=$2").bind(a).bind(t).fetch_one(&mut conn).await.unwrap();
    assert_eq!(
        before,
        ("received_verified".to_owned(), "pending".to_owned())
    );
    let cleanup = format!("X-Relay-Operation: {}\r\n", Uuid::new_v4());
    let namespace = root.0.join(format!("{}-{}", a.simple(), t.simple()));
    let unexpected = namespace.join("unexpected-fixture-entry");
    std::fs::write(&unexpected, b"synthetic obstacle").unwrap();
    assert!(
        !call(addr, "cleanup", "Fixture destination", &cleanup, b"")
            .await
            .starts_with(b"HTTP/1.1 2")
    );
    let pending:(String,String)=sqlx::query_as("SELECT t.relay_cleanup,r.state FROM app.account_vault_transfers t JOIN app.relay_storage_reservations r USING(account_id,transfer_id) WHERE t.account_id=$1 AND t.transfer_id=$2").bind(a).bind(t).fetch_one(&mut conn).await.unwrap();
    assert_eq!(pending, ("pending".to_owned(), "reserved".to_owned()));
    std::fs::remove_file(unexpected).unwrap();
    assert!(
        call(addr, "cleanup", "Fixture destination", &cleanup, b"")
            .await
            .starts_with(b"HTTP/1.1 204"),
        "cleanup refused"
    );
    let after:(String,String)=sqlx::query_as("SELECT t.relay_cleanup,r.state FROM app.account_vault_transfers t JOIN app.relay_storage_reservations r USING(account_id,transfer_id) WHERE t.account_id=$1 AND t.transfer_id=$2").bind(a).bind(t).fetch_one(&mut conn).await.unwrap();
    assert_eq!(after, ("confirmed".to_owned(), "released".to_owned()));
    let audit:i64=sqlx::query_scalar("SELECT count(*) FROM app.account_audit_log_entries WHERE account_id=$1 AND subject_id=$2 AND kind IN ('transfer_stored_on_relay','transfer_receipt_verified','transfer_relay_cleanup_confirmed')").bind(a).bind(t).fetch_one(&mut conn).await.unwrap();
    assert_eq!(audit, 3);
    let cancel = format!("X-Relay-Operation: {}\r\n", Uuid::new_v4());
    assert!(
        call(addr, "cancel", "Fixture destination", &cancel, b"")
            .await
            .starts_with(b"HTTP/1.1 204"),
        "received cancellation refused"
    );
    let (to,cause,state):(Uuid,String,String)=sqlx::query_as("SELECT device_id,cause_code,state FROM app.account_device_directive_entries WHERE account_id=$1 AND source='vault_transfer'").bind(a).fetch_one(&mut conn).await.unwrap();
    assert_eq!(
        (to, cause, state),
        (
            destination.as_uuid(),
            "received_vault_transfer_cancelled".to_owned(),
            "pending".to_owned()
        )
    );
    // Second genuine transfer, disconnect/revoke after part admission but
    // before payload completion. This uses actual TCP and actual PG guards.
    let at: i64 = sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
        .fetch_one(&mut conn)
        .await
        .unwrap();
    let (a2, t2, s2, d2) = paired_transfer(&store, at).await;
    let second = router(RelayHttp {
        verifier: Box::new(FakeProof {
            account: a2,
            transfer: t2,
            source: s2,
            destination: d2,
            source_session: Uuid::new_v4(),
            destination_session: Uuid::new_v4(),
        }),
        port: Box::new(PgFixturePort {
            store: store.clone(),
            owner: owner.clone(),
        }),
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server2 = tokio::spawn(async move {
        axum::serve(listener, second).await.unwrap();
    });
    let o2 = Uuid::new_v4();
    let p2 = Uuid::new_v4();
    let layout=serde_json::json!({"declared_bytes":1000,"manifest_digest":"01".repeat(32),"objects":[{"id":o2.to_string(),"kind":"key_package","length":1000,"sha256":sha}]}).to_string();
    assert!(
        call(address, "admit", "Fixture source", "", layout.as_bytes())
            .await
            .starts_with(b"HTTP/1.1 201")
    );
    let begin = format!("X-Relay-Operation: {}\r\n", Uuid::new_v4());
    assert!(
        call(address, "begin", "Fixture source", &begin, b"")
            .await
            .starts_with(b"HTTP/1.1 204")
    );
    let headers = format!(
        "POST /v1/dev/relay/part HTTP/1.1\r\nHost: localhost\r\nAuthorization: Fixture source\r\nConnection: close\r\nContent-Length: 1000\r\nX-Relay-Part: {p2}\r\nX-Relay-Object: {o2}\r\nX-Relay-Offset: 0\r\nX-Relay-Length: 1000\r\nX-Relay-Digest: {sha}\r\n\r\n"
    );
    // Actual TCP disconnect after partial body, no process crash. Wait
    // for the detached owner to abort before retrying the same metadata.
    let mut disconnected = TcpStream::connect(address).await.unwrap();
    disconnected.write_all(headers.as_bytes()).await.unwrap();
    disconnected.write_all(&bytes[..100]).await.unwrap();
    tokio::time::timeout(Duration::from_secs(5),async{loop{let n:i64=sqlx::query_scalar("SELECT count(*) FROM app.relay_upload_attempts WHERE account_id=$1 AND transfer_id=$2 AND state='reserved'").bind(a2.as_uuid()).bind(t2.as_uuid()).fetch_one(&mut conn).await.unwrap();if n==1{break;}tokio::time::sleep(Duration::from_millis(10)).await;}}).await.unwrap();
    drop(disconnected);
    tokio::time::timeout(Duration::from_secs(5),async{loop{let n:i64=sqlx::query_scalar("SELECT count(*) FROM app.relay_upload_attempts WHERE account_id=$1 AND transfer_id=$2 AND state='aborted'").bind(a2.as_uuid()).bind(t2.as_uuid()).fetch_one(&mut conn).await.unwrap();if n==1{break;}tokio::time::sleep(Duration::from_millis(10)).await;}}).await.unwrap();
    let mut client = TcpStream::connect(address).await.unwrap();
    client.write_all(headers.as_bytes()).await.unwrap();
    client.write_all(&bytes[..100]).await.unwrap();
    tokio::time::timeout(Duration::from_secs(5),async{loop{let reserved:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM app.relay_upload_attempts WHERE account_id=$1 AND transfer_id=$2 AND state='reserved')").bind(a2.as_uuid()).bind(t2.as_uuid()).fetch_one(&mut conn).await.unwrap();if reserved{break;}tokio::time::sleep(Duration::from_millis(10)).await;}}).await.unwrap();
    // Real app-role revocation bundle, matching schema 0031/0032.
    let mut tx = conn.begin().await.unwrap();
    let op = Uuid::new_v4();
    let now: i64 =
        sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    let seq: i64 = sqlx::query_scalar(
        "SELECT next_sequence FROM app.account_operation_ledgers WHERE account_id=$1 FOR UPDATE",
    )
    .bind(a2.as_uuid())
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    sqlx::query("UPDATE app.account_device_registries SET generation=4,last_event_at=to_timestamp($2),last_operation_id=$3,last_operation_kind='revoke',last_operation_recorded_at=to_timestamp($2),last_operation_resulting_primary_device_id=$4,last_operation_target_device_id=$5,last_operation_from_device_id=NULL,last_operation_actor_device_id=$4,last_operation_enrollment_method=NULL,last_operation_reauth_method='vault_password',last_operation_transfer_path=NULL,last_operation_was_primary=false,last_operation_vault_snapshot_id=NULL,last_operation_pending_id=NULL,last_operation_pending_fingerprint_digest=NULL,last_operation_pending_platform_digest=NULL,last_operation_pending_digest_version=NULL,last_operation_snapshot_sequence=NULL,last_operation_begin_operation_id=NULL,last_operation_complete_operation_id=NULL,last_operation_manifest_digest=NULL,last_operation_restore_completed_at=NULL,last_operation_latest_complete_sequence=NULL,last_operation_writing_present=NULL,last_operation_newer_complete_all_unusable=NULL WHERE account_id=$1").bind(a2.as_uuid()).bind(now).bind(op).bind(s2.as_uuid()).bind(d2.as_uuid()).execute(&mut *tx).await.unwrap();
    sqlx::query("UPDATE app.account_devices SET status='revoked',revoked_at=to_timestamp($3) WHERE account_id=$1 AND device_id=$2").bind(a2.as_uuid()).bind(d2.as_uuid()).bind(now).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO app.account_operation_ledger_entries(account_id,operation_id,sequence,fingerprint,family,kind,outcome,resulting_generation,recorded_at) VALUES($1,$2,$3,$4,'device','revoke','revoked',4,to_timestamp($5))").bind(a2.as_uuid()).bind(op).bind(seq).bind([3u8;32].as_slice()).bind(now).execute(&mut *tx).await.unwrap();
    sqlx::query("UPDATE app.account_operation_ledgers SET generation=generation+1,entry_count=entry_count+1,next_sequence=next_sequence+1,updated_at=to_timestamp($2) WHERE account_id=$1").bind(a2.as_uuid()).bind(now).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    client.write_all(&bytes[100..]).await.unwrap();
    let mut reply = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert!(!reply.starts_with(b"HTTP/1.1 2"));
    let journal:(i64,i64)=sqlx::query_as("SELECT (SELECT count(*) FROM app.relay_upload_parts WHERE account_id=$1 AND transfer_id=$2 AND state='committed'),(SELECT used_bytes::bigint FROM app.account_relay_admission_meters WHERE account_id=$1 AND transfer_id=$2)").bind(a2.as_uuid()).bind(t2.as_uuid()).fetch_one(&mut conn).await.unwrap();
    assert_eq!(journal, (0, 2000));
    let cleanup = format!("X-Relay-Operation: {}\r\n", Uuid::new_v4());
    assert!(
        call(address, "cleanup", "Fixture source", &cleanup, b"")
            .await
            .starts_with(b"HTTP/1.1 204"),
        "revocation cleanup refused"
    );
    let state:(String,String,i64)=sqlx::query_as("SELECT t.phase,r.state,(SELECT count(*) FROM app.relay_upload_attempts a WHERE a.account_id=t.account_id AND a.transfer_id=t.transfer_id AND a.state='reserved') FROM app.account_vault_transfers t JOIN app.relay_storage_reservations r USING(account_id,transfer_id) WHERE t.account_id=$1 AND t.transfer_id=$2").bind(a2.as_uuid()).bind(t2.as_uuid()).fetch_one(&mut conn).await.unwrap();
    assert_eq!(state, ("invalidated".to_owned(), "released".to_owned(), 0));
    server2.abort();
    let _ = server2.await;
    server.abort();
    let _ = server.await;
}

#[path = "crash_fixture.rs"]
mod crash_fixture;

#[path = "completed_fixture.rs"]
mod completed_fixture;
