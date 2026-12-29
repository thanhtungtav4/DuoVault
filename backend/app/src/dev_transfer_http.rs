//! Test-only transfer fixture. Public actor identities are injected by this
//! disposable test harness, never accepted as JSON. App internal routes
//! perform real PG operations; scoped provider credentials stay at broker.
#![allow(clippy::unwrap_used)]
use crate::{
    dev_login_issue::tests::{admin, store},
    dev_read_http::{
        api, assert_current_source_read_tcp, assert_transfer_read_fail_closed, bearer, encoded,
        fixture_bytes, http, listen, no_store, now, publish, setup_member, token,
    },
    dev_space_http::fixture::{create_input, seed_actor},
};
use axum::{
    Json, Router,
    body::to_bytes,
    extract::{Request, State},
    http::StatusCode,
    routing::post,
};
use duovault_domain::{
    ids::{CloudConnectionId, LifecycleOperationId, SensitiveOperationId, SpaceId, TransferId},
    invite::UnixSeconds,
    lease::PolicyVersion,
    sensitive_action::{
        GrantSessionBinding, ReauthenticationMethod, SensitiveAction, VerifiedReauthentication,
    },
    space::Epoch,
};
use duovault_postgres::{
    FixtureReadPresentation, FixtureTransferCapacityProof, FixtureTransferCopyPlan,
    FixtureTransferEndpoint, FixtureTransferOperation, FixtureTransferPurgeKind,
    FixtureTransferPurgePlan, FixtureVerifiedDevice, PgStore, fixture_transfer_begin_binding,
    fixture_transfer_binding, fixture_transfer_commit_binding,
};
use duovault_token_broker::{
    fake_provider::{transfer_capable_router, transfer_capable_router_with_capacity},
    fake_transfer_worker::{
        CapacityVerifierConfig, CopyCall, CopyEndpoint, CopyPlan, PurgeCall, PurgeKind, PurgePlan,
        capacity_verifier_routes, observe_transfer_capacity,
    },
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    io::{BufRead, BufReader},
    net::SocketAddr,
    process::{Child, Command, Stdio},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};
use uuid::Uuid;
const DENY: StatusCode = StatusCode::NOT_FOUND;
const MIB: usize = 1024 * 1024;
fn store_deny(e: duovault_postgres::StoreError) -> StatusCode {
    // Test-only diagnosis; StoreError is a sanitized closed classification.
    eprintln!("fixture transfer store refusal: {e:?}");
    DENY
}

struct App {
    pg: PgStore,
    owner: FixtureVerifiedDevice,
    member: FixtureVerifiedDevice,
    owner_token: String,
    member_token: String,
    copy_token: String,
    purge_token: String,
    capacity_token: String,
    capacity_broker: SocketAddr,
}
fn reply<T: serde::Serialize>(v: T) -> Result<Json<Value>, StatusCode> {
    Ok(Json(serde_json::to_value(v).map_err(|_| DENY)?))
}
fn endpoint(e: FixtureTransferEndpoint) -> CopyEndpoint {
    CopyEndpoint {
        connection: e.connection,
        object: e.object,
        owner: e.owner,
    }
}
fn copy_plan(p: FixtureTransferCopyPlan) -> CopyPlan {
    CopyPlan {
        claim: p.claim,
        fence: p.fence,
        deadline: p.deadline,
        transfer: p.transfer,
        space: p.space,
        source: endpoint(p.source),
        destination: endpoint(p.destination),
        size: p.size,
        digest: p.digest,
    }
}
fn purge_plan(p: FixtureTransferPurgePlan) -> PurgePlan {
    PurgePlan {
        claim: p.claim,
        fence: p.fence,
        deadline: p.deadline,
        transfer: p.transfer,
        space: p.space,
        endpoint: endpoint(p.endpoint),
        kind: match p.kind {
            FixtureTransferPurgeKind::CancelledDestination => PurgeKind::CancelledDestination,
            FixtureTransferPurgeKind::RetiredSource => PurgeKind::RetiredSource,
        },
    }
}
async fn internal_copy(State(a): State<Arc<App>>, req: Request) -> Result<Json<Value>, StatusCode> {
    if bearer(req.headers()) != Some(a.copy_token.as_str()) {
        return Err(DENY);
    }
    let body = to_bytes(req.into_body(), 4096).await.map_err(|_| DENY)?;
    match serde_json::from_slice::<CopyCall>(&body).map_err(|_| DENY)? {
        CopyCall::Claim { worker } => reply(
            a.pg.claim_fake_transfer_copy(worker)
                .await
                .map_err(store_deny)?
                .map(copy_plan),
        ),
        CopyCall::Resolve {
            worker,
            claim,
            fence,
        } => reply(copy_plan(
            a.pg.resolve_fake_transfer_copy(worker, claim, fence)
                .await
                .map_err(store_deny)?,
        )),
        CopyCall::Verified {
            worker,
            claim,
            fence,
            size,
            digest,
        } => {
            a.pg.mark_fake_transfer_object_verified(worker, claim, fence, size, digest)
                .await
                .map_err(store_deny)?;
            reply(())
        }
    }
}
async fn internal_purge(
    State(a): State<Arc<App>>,
    req: Request,
) -> Result<Json<Value>, StatusCode> {
    if bearer(req.headers()) != Some(a.purge_token.as_str()) {
        return Err(DENY);
    }
    let body = to_bytes(req.into_body(), 4096).await.map_err(|_| DENY)?;
    match serde_json::from_slice::<PurgeCall>(&body).map_err(|_| DENY)? {
        PurgeCall::Claim { worker } => reply(
            a.pg.claim_fake_transfer_purge(worker)
                .await
                .map_err(store_deny)?
                .map(purge_plan),
        ),
        PurgeCall::Resolve {
            worker,
            claim,
            fence,
        } => reply(purge_plan(
            a.pg.resolve_fake_transfer_purge(worker, claim, fence)
                .await
                .map_err(store_deny)?,
        )),
        PurgeCall::Complete {
            worker,
            claim,
            fence,
            object,
        } => {
            a.pg.complete_fake_transfer_purge(worker, claim, fence, object)
                .await
                .map_err(store_deny)?;
            reply(())
        }
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Operation {
    space: Uuid,
    operation: Uuid,
    transfer: Uuid,
    epoch: u32,
    policy_version: u64,
}
#[derive(Clone, Copy)]
enum Action {
    Request,
    Begin,
    Cancel,
    Commit,
}
async fn apply(a: Arc<App>, req: Request, action: Action) -> Result<Json<Value>, StatusCode> {
    let actor = match action {
        Action::Request | Action::Cancel
            if bearer(req.headers()) == Some(a.owner_token.as_str()) =>
        {
            a.owner
        }
        Action::Begin | Action::Commit
            if bearer(req.headers()) == Some(a.member_token.as_str()) =>
        {
            a.member
        }
        _ => return Err(DENY),
    };
    let body = to_bytes(req.into_body(), 4096).await.map_err(|_| DENY)?;
    let v: Operation = serde_json::from_slice(&body).map_err(|_| DENY)?;
    let input = FixtureTransferOperation {
        space: SpaceId::from_uuid(v.space).ok_or(DENY)?,
        operation: LifecycleOperationId::from_uuid(v.operation).ok_or(DENY)?,
        transfer: TransferId::from_uuid(v.transfer).ok_or(DENY)?,
        recipient: a.member.expected.account_id,
        epoch: Epoch::from_raw(v.epoch).ok_or(DENY)?,
        policy_version: PolicyVersion::new(v.policy_version),
    };
    let proof = |actor: FixtureVerifiedDevice, binding, at: UnixSeconds| {
        Ok::<_, StatusCode>(
            VerifiedReauthentication::from_server_verification_with_binding_and_session(
                actor.expected.account_id,
                Some(actor.device_id),
                SensitiveOperationId::from_uuid(v.operation).ok_or(DENY)?,
                SensitiveAction::TransferOwnership {
                    space: input.space,
                    recipient: input.recipient,
                },
                ReauthenticationMethod::VaultPassword,
                at,
                UnixSeconds::new(at.get() + 60),
                binding,
                GrantSessionBinding::from_server_session(actor.session_id).ok_or(DENY)?,
            ),
        )
    };
    match action {
        Action::Request => {
            a.pg.request_fake_space_transfer(
                actor,
                input,
                proof(actor, fixture_transfer_binding(actor, input, false), now())?,
            )
            .await
            .map_err(|_| DENY)?;
            reply(json!({"phase":"transfer_waiting"}))
        }
        Action::Cancel => {
            a.pg.cancel_fake_space_transfer(actor, input)
                .await
                .map_err(|_| DENY)?;
            reply(json!({"phase":"open"}))
        }
        Action::Commit => {
            let out =
                a.pg.commit_fake_space_transfer(
                    actor,
                    input,
                    proof(actor, fixture_transfer_commit_binding(actor, input), now())?,
                )
                .await
                .map_err(store_deny)?;
            reply(
                json!({"over_limit":out.over_limit,"source_cleanup_pending":out.source_cleanup_pending}),
            )
        }
        Action::Begin => {
            // App derives exact target/storage and source bytes from the
            // live, locked PG role/session/transfer before any provider I/O.
            // Recheck all axes again inside the durable begin transaction.
            let expected =
                a.pg.observe_fake_transfer_requirements(actor, input)
                    .await
                    .map_err(|_| DENY)?;
            let cap = observe_transfer_capacity(
                a.capacity_broker,
                &a.capacity_token,
                expected.destination_cloud,
            )
            .await
            .map_err(|_| DENY)?;
            let at = now();
            let cap = FixtureTransferCapacityProof::from_server_verification(
                actor,
                input,
                cap.connection,
                expected.destination_storage,
                expected.required,
                cap.available_bytes,
                at,
                UnixSeconds::new(at.get() + 60),
            );
            let out =
                a.pg.begin_fake_space_transfer_copy(
                    actor,
                    input,
                    proof(actor, fixture_transfer_begin_binding(actor, input, cap), at)?,
                    cap,
                )
                .await
                .map_err(|_| DENY)?;
            reply(
                json!({"phase":"transfer_copying","object_count":out.object_count,"required_bytes":out.required_bytes}),
            )
        }
    }
}
async fn request(State(a): State<Arc<App>>, req: Request) -> Result<Json<Value>, StatusCode> {
    apply(a, req, Action::Request).await
}
async fn begin(State(a): State<Arc<App>>, req: Request) -> Result<Json<Value>, StatusCode> {
    apply(a, req, Action::Begin).await
}
async fn commit(State(a): State<Arc<App>>, req: Request) -> Result<Json<Value>, StatusCode> {
    apply(a, req, Action::Commit).await
}
async fn cancel(State(a): State<Arc<App>>, req: Request) -> Result<Json<Value>, StatusCode> {
    apply(a, req, Action::Cancel).await
}
struct Harness {
    pg: PgStore,
    owner: FixtureVerifiedDevice,
    member: FixtureVerifiedDevice,
    space: SpaceId,
    source_cloud: CloudConnectionId,
    destination_cloud: CloudConnectionId,
    object: Uuid,
    bytes: Vec<u8>,
    app: SocketAddr,
    source: SocketAddr,
    destination: SocketAddr,
    owner_token: String,
    member_token: String,
    copy_token: String,
    purge_token: String,
    source_read: String,
    source_delete: String,
    destination_write: String,
    destination_read: String,
    destination_delete: String,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}
impl Drop for Harness {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort()
        }
    }
}
impl Harness {
    async fn new() -> Self {
        Self::with_capacity(None).await
    }
    async fn with_capacity(cap: Option<usize>) -> Self {
        let pg = store().await;
        let (owner, source_cloud) = seed_actor(&pg).await;
        let (member, destination_cloud) = seed_actor(&pg).await;
        pg.bind_fake_verified_device(owner).await.unwrap();
        pg.bind_fake_verified_device(member).await.unwrap();
        let create = create_input(source_cloud);
        let space = create.space_id;
        pg.create_fake_space(owner, create).await.unwrap();
        setup_member(&pg, owner, member, space).await;
        let source_write = token();
        let source_read = token();
        let source_delete = token();
        let destination_write = token();
        let destination_read = token();
        let destination_delete = token();
        let (source, s) =
            listen(transfer_capable_router(&source_write, &source_delete, &source_read).unwrap())
                .await;
        let destination_router = match cap {
            Some(cap) => transfer_capable_router_with_capacity(
                &destination_write,
                &destination_delete,
                &destination_read,
                cap,
            ),
            None => {
                transfer_capable_router(&destination_write, &destination_delete, &destination_read)
            }
        }
        .unwrap();
        let (destination, d) = listen(destination_router).await;
        let bytes = fixture_bytes(2 * MIB + 17);
        let object = publish(
            &pg,
            owner,
            space,
            source_cloud,
            source,
            &source_write,
            &bytes,
        )
        .await;

        let owner_token = token();
        let member_token = token();
        let copy_token = token();
        let purge_token = token();
        let capacity_token = token();
        let (capacity_broker, c) = listen(
            capacity_verifier_routes(CapacityVerifierConfig {
                provider: destination,
                provider_write: destination_write.clone(),
                app_token: capacity_token.clone(),
            })
            .unwrap(),
        )
        .await;
        let state = App {
            pg: pg.clone(),
            owner,
            member,
            owner_token: owner_token.clone(),
            member_token: member_token.clone(),
            copy_token: copy_token.clone(),
            purge_token: purge_token.clone(),
            capacity_token,
            capacity_broker,
        };
        let (app, a) = listen(
            Router::new()
                .route("/v1/dev/transfers/request", post(request))
                .route("/v1/dev/transfers/begin", post(begin))
                .route("/v1/dev/transfers/cancel", post(cancel))
                .route("/v1/dev/transfers/commit", post(commit))
                .route("/internal/dev/transfer-copy", post(internal_copy))
                .route("/internal/dev/transfer-purge", post(internal_purge))
                .layer(axum::middleware::map_response(no_store))
                .with_state(Arc::new(state)),
        )
        .await;
        Self {
            pg,
            owner,
            member,
            space,
            source_cloud,
            destination_cloud,
            object,
            bytes,
            app,
            source,
            destination,
            owner_token,
            member_token,
            copy_token,
            purge_token,
            source_read,
            source_delete,
            destination_write,
            destination_read,
            destination_delete,
            tasks: vec![s, d, c, a],
        }
    }
    async fn operation(&self, transfer: Uuid) -> Value {
        let (epoch, policy): (i64, i64) =
            sqlx::query_as("SELECT epoch,policy_version FROM app.spaces WHERE space_id=$1")
                .bind(self.space.as_uuid())
                .fetch_one(&mut admin().await)
                .await
                .unwrap();
        json!({"space":self.space.as_uuid(),"operation":Uuid::new_v4(),"transfer":transfer,"epoch":epoch,"policy_version":policy})
    }
    fn child(&self, mode: &str, delay: u64) -> Child {
        let bin = std::env::var_os("DOT_FIXTURE_TRANSFER_CHILD_BIN")
            .map(std::path::PathBuf::from)
            .or_else(|| {
                std::env::var_os("CARGO_TARGET_DIR")
                    .map(|p| std::path::PathBuf::from(p).join("debug/duovault-dev-transfer-worker"))
            })
            .expect("explicit transfer child");
        assert!(bin.is_absolute() && bin.is_file());
        let mut c = Command::new(bin);
        c.env_clear()
            .env("APP_ENV", "dev")
            .env("DOT_FIXTURE_TRANSFER_WORKER", "1")
            .env("DOT_FIXTURE_TRANSFER_MODE", mode)
            .env("DOT_FIXTURE_TRANSFER_APP_ADDR", self.app.to_string())
            .env("DOT_FIXTURE_TRANSFER_SOURCE_ADDR", self.source.to_string())
            .env(
                "DOT_FIXTURE_TRANSFER_DESTINATION_ADDR",
                self.destination.to_string(),
            )
            .env("DOT_FIXTURE_TRANSFER_WORKER_ID", Uuid::new_v4().to_string())
            .env(
                "DOT_FIXTURE_TRANSFER_AFTER_VERIFY_DELAY_MS",
                delay.to_string(),
            )
            .env("DOT_FIXTURE_TRANSFER_MAX_STEPS", "1")
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        if mode == "copy" {
            c.env("DOT_FIXTURE_TRANSFER_INTERNAL_TOKEN", &self.copy_token)
                .env("DOT_FIXTURE_TRANSFER_SOURCE_READ", &self.source_read)
                .env(
                    "DOT_FIXTURE_TRANSFER_DESTINATION_WRITE",
                    &self.destination_write,
                );
        } else {
            c.env("DOT_FIXTURE_TRANSFER_INTERNAL_TOKEN", &self.purge_token)
                .env("DOT_FIXTURE_TRANSFER_SOURCE_DELETE", &self.source_delete)
                .env(
                    "DOT_FIXTURE_TRANSFER_DESTINATION_DELETE",
                    &self.destination_delete,
                );
        }
        c.spawn().unwrap()
    }
    async fn state(&self, transfer: Uuid) -> (String, String, Uuid) {
        sqlx::query_as("SELECT r.phase,o.state,o.destination_object FROM app.space_fixture_transfer_runs r JOIN app.space_fixture_transfer_objects o USING(transfer_id) WHERE r.transfer_id=$1 AND o.source_object=$2").bind(transfer).bind(self.object).fetch_one(&mut admin().await).await.unwrap()
    }
    async fn assert_source(&self) {
        let got = read_bytes(
            self.source,
            self.source_cloud.as_uuid(),
            self.object,
            &self.source_read,
            self.bytes.len(),
        )
        .await;
        assert_eq!(got, self.bytes);
        let owner: Uuid =
            sqlx::query_scalar("SELECT owner_account_id FROM app.spaces WHERE space_id=$1")
                .bind(self.space.as_uuid())
                .fetch_one(&mut admin().await)
                .await
                .unwrap();
        assert_eq!(owner, self.owner.expected.account_id.as_uuid());
        let state:(String,Uuid)=sqlx::query_as("SELECT state,cloud_connection_id FROM app.space_upload_object_registry WHERE object_id=$1").bind(self.object).fetch_one(&mut admin().await).await.unwrap();
        assert_eq!(state, ("committed".into(), self.source_cloud.as_uuid()));
    }
}
async fn finish(child: Child) -> bool {
    tokio::time::timeout(
        Duration::from_secs(30),
        tokio::task::spawn_blocking(move || {
            let output = child.wait_with_output().unwrap();
            if !output.status.success() {
                eprintln!(
                    "fixture child ended before completion; markers: {}",
                    String::from_utf8_lossy(&output.stdout)
                );
            }
            output.status.success()
        }),
    )
    .await
    .unwrap()
    .unwrap()
}
async fn wait_marker(mut child: Child, expected: &'static str) -> Child {
    tokio::time::timeout(
        Duration::from_secs(15),
        tokio::task::spawn_blocking(move || {
            let mut r = BufReader::new(child.stdout.take().unwrap());
            loop {
                let mut line = String::new();
                if r.read_line(&mut line).unwrap() == 0 {
                    break;
                }
                if line.trim_end() == expected {
                    child.stdout = Some(r.into_inner());
                    return child;
                }
            }
            let _ = child.wait();
            panic!("missing transfer marker")
        }),
    )
    .await
    .unwrap()
    .unwrap()
}
async fn read_bytes(
    addr: SocketAddr,
    connection: Uuid,
    object: Uuid,
    read: &str,
    size: usize,
) -> Vec<u8> {
    let mut bytes = Vec::new();
    for start in (0..size).step_by(MIB) {
        let end = (start + MIB).min(size) - 1;
        let mut s = TcpStream::connect(addr).await.unwrap();
        let request = format!(
            "GET /internal/fake/v1/objects/{connection}/{object}/range HTTP/1.1\r\nHost: fixture\r\nAuthorization: Bearer {read}\r\nRange: bytes={start}-{end}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        s.write_all(request.as_bytes()).await.unwrap();
        let mut b = Vec::new();
        tokio::time::timeout(
            Duration::from_secs(8),
            s.take((MIB + 8192) as u64).read_to_end(&mut b),
        )
        .await
        .unwrap()
        .unwrap();
        let cut = b.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let headers = std::str::from_utf8(&b[..cut]).unwrap().to_ascii_lowercase();
        assert!(headers.starts_with("http/1.1 206"));
        assert!(headers.contains(&format!("content-range: bytes {start}-{end}/{size}")));
        assert!(headers.contains("cache-control: no-store"));
        assert_eq!(b.len() - cut - 4, end - start + 1);
        bytes.extend_from_slice(&b[cut + 4..]);
    }
    bytes
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fixture_transfer_tcp_nonempty_copy_and_cancel_both_verified_orders() {
    for cancel_first in [false, true] {
        let h = Harness::new().await;
        let transfer = Uuid::new_v4();
        let request = h.operation(transfer).await;
        assert_eq!(
            http(
                h.app,
                "POST",
                "/v1/dev/transfers/request",
                &h.member_token,
                &encoded(&request),
                4096
            )
            .await
            .0,
            Some(404)
        );
        assert_eq!(
            api(h.app, "/v1/dev/transfers/request", &h.owner_token, request).await["phase"],
            "transfer_waiting"
        );
        let begin = h.operation(transfer).await;
        assert_eq!(
            http(
                h.app,
                "POST",
                "/v1/dev/transfers/begin",
                &h.owner_token,
                &encoded(&begin),
                4096
            )
            .await
            .0,
            Some(404)
        );
        let begin_operation: Uuid = serde_json::from_value(begin["operation"].clone()).unwrap();
        let out = api(h.app, "/v1/dev/transfers/begin", &h.member_token, begin).await;
        assert_eq!(out["object_count"], 1);
        assert_eq!(out["required_bytes"], h.bytes.len() as u64);
        // Copy-started is a distinct immutable two-party run witness. This
        // is the app-local fake receipt only, not real notification dispatch.
        let notices:Vec<(Uuid,Uuid)>=sqlx::query_as("SELECT delivery_id,recipient_account_id FROM app.notification_deliveries WHERE source_operation_id=$1 AND source_kind='lifecycle' AND subkind='transfer_copy_started' ORDER BY delivery_id").bind(begin_operation).fetch_all(&mut admin().await).await.unwrap();
        assert_eq!(notices.len(), 4);
        for (delivery, recipient) in notices {
            assert!(
                recipient == h.owner.expected.account_id.as_uuid()
                    || recipient == h.member.expected.account_id.as_uuid()
            );
            assert!(h.pg.dispatch_space_fixture_notice(delivery).await.unwrap());
            assert!(!h.pg.dispatch_space_fixture_notice(delivery).await.unwrap());
            let state:(String,i64)=sqlx::query_as("SELECT state_kind,generation FROM app.notification_deliveries WHERE delivery_id=$1").bind(delivery).fetch_one(&mut admin().await).await.unwrap();
            assert_eq!(state, ("pending".into(), 1));
        }

        let (phase, state, destination) = h.state(transfer).await;
        assert_eq!((phase.as_str(), state.as_str()), ("copying", "reserved"));
        assert_ne!(destination, h.object);
        // Durable plan precedes bytes; provider unknown until worker claims.
        let (status, b) = http(
            h.destination,
            "GET",
            &format!(
                "/internal/fake/v1/objects/{}/{destination}/copy-status",
                h.destination_cloud.as_uuid()
            ),
            &h.destination_write,
            &[],
            4096,
        )
        .await;
        assert_eq!(status, Some(200));
        assert_eq!(
            serde_json::from_slice::<Value>(&b).unwrap()["state"],
            "unknown"
        );
        assert_eq!(
            http(
                h.app,
                "POST",
                "/internal/dev/transfer-copy",
                &h.purge_token,
                &encoded(&CopyCall::Claim {
                    worker: Uuid::new_v4()
                }),
                4096
            )
            .await
            .0,
            Some(404)
        );
        let copy = h.child("copy", if cancel_first { 5000 } else { 0 });
        if cancel_first {
            let child = wait_marker(copy, "fixture transfer copy verified").await;
            assert_eq!(h.state(transfer).await.1, "copy_claimed");
            assert_eq!(
                read_bytes(
                    h.destination,
                    h.destination_cloud.as_uuid(),
                    destination,
                    &h.destination_read,
                    h.bytes.len()
                )
                .await,
                h.bytes
            );
            let cancel = h.operation(transfer).await;
            assert_eq!(
                api(h.app, "/v1/dev/transfers/cancel", &h.owner_token, cancel).await["phase"],
                "open"
            );
            assert!(!finish(child).await, "stale Verified CAS must deny");
        } else {
            let ok = finish(copy).await;
            if !ok {
                let (phase, state, _) = h.state(transfer).await;
                eprintln!("fixture copy DB state {phase}/{state}");
            }
            assert!(ok);
            assert_eq!(h.state(transfer).await.1, "verified");
            assert_eq!(
                read_bytes(
                    h.destination,
                    h.destination_cloud.as_uuid(),
                    destination,
                    &h.destination_read,
                    h.bytes.len()
                )
                .await,
                h.bytes
            );
            let cancel = h.operation(transfer).await;
            assert_eq!(
                api(h.app, "/v1/dev/transfers/cancel", &h.owner_token, cancel).await["phase"],
                "open"
            );
        }
        assert_eq!(h.state(transfer).await.1, "destination_purge_pending");
        h.assert_source().await;
        assert!(finish(h.child("purge", 0)).await);
        assert_eq!(h.state(transfer).await.1, "destination_purged");
        let (s, b) = http(
            h.destination,
            "GET",
            &format!(
                "/internal/fake/v1/objects/{}/{destination}/verification",
                h.destination_cloud.as_uuid()
            ),
            &h.destination_delete,
            &[],
            4096,
        )
        .await;
        assert_eq!(s, Some(200));
        assert_eq!(
            serde_json::from_slice::<Value>(&b).unwrap()["state"],
            "absent"
        );
        assert_eq!(
            http(
                h.destination,
                "PUT",
                &format!(
                    "/internal/fake/v1/objects/{}/{destination}",
                    h.destination_cloud.as_uuid()
                ),
                &h.destination_write,
                b"late",
                4096
            )
            .await
            .0,
            Some(409)
        );
        h.assert_source().await;
        // Exact old source remains readable after cancellation, ownership
        // stays unchanged; no provider publish or real proof is inferred.
        assert!(h.pg.issue_fake_read_lease(h.owner, h.space).await.is_ok());
        assert_eq!(
            h.member.expected.account_id.as_uuid(),
            sqlx::query_scalar::<_, Uuid>(
                "SELECT current_account_id FROM app.space_memberships WHERE space_id=$1"
            )
            .bind(h.space.as_uuid())
            .fetch_one(&mut admin().await)
            .await
            .unwrap()
        );
    }
}

/// A stale recipient session is a real authority cut, not a malformed
/// registry row. A worker globally claims plans; a stalled first run must
/// not starve a distinct healthy Space or gain any destination bytes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fixture_transfer_tcp_queue_skips_logged_out_recipient() {
    let h1 = Harness::new().await;
    let h2 = Harness::new().await;
    let (blocked, healthy) = if h1.space.as_uuid() < h2.space.as_uuid() {
        (h1, h2)
    } else {
        (h2, h1)
    };
    let blocked_transfer = Uuid::new_v4();
    let healthy_transfer = Uuid::new_v4();
    for (h, transfer) in [(&blocked, blocked_transfer), (&healthy, healthy_transfer)] {
        assert_eq!(
            api(
                h.app,
                "/v1/dev/transfers/request",
                &h.owner_token,
                h.operation(transfer).await
            )
            .await["phase"],
            "transfer_waiting"
        );
        assert_eq!(
            api(
                h.app,
                "/v1/dev/transfers/begin",
                &h.member_token,
                h.operation(transfer).await
            )
            .await["object_count"],
            1
        );
    }
    let blocked_destination = blocked.state(blocked_transfer).await.2;
    let healthy_destination = healthy.state(healthy_transfer).await.2;
    let (tag, key): (Vec<u8>, i32) = sqlx::query_as("SELECT token_tag,tag_key_version FROM app.account_auth_sessions WHERE session_id=$1 AND account_id=$2 AND revoked_at IS NULL")
        .bind(blocked.member.session_id).bind(blocked.member.expected.account_id.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    blocked
        .pg
        .logout_otp_session(tag.try_into().unwrap(), key)
        .await
        .unwrap();
    assert_eq!(
        sqlx::query_scalar::<_, String>(
            "SELECT revoke_reason FROM app.account_auth_sessions WHERE session_id=$1"
        )
        .bind(blocked.member.session_id)
        .fetch_one(&mut admin().await)
        .await
        .unwrap(),
        "signed_out"
    );
    async fn assert_unknown(h: &Harness, destination: Uuid) {
        let (status, body) = http(
            h.destination,
            "GET",
            &format!(
                "/internal/fake/v1/objects/{}/{destination}/copy-status",
                h.destination_cloud.as_uuid()
            ),
            &h.destination_write,
            &[],
            4096,
        )
        .await;
        assert_eq!(status, Some(200));
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap()["state"],
            "unknown"
        );
    }
    assert_unknown(&blocked, blocked_destination).await;
    assert_unknown(&healthy, healthy_destination).await;
    // Capture the exact old-red outcome *after* verifying preserved state;
    // child success alone can also mean Idle, so verify healthy DB + bytes.
    let completed = finish(healthy.child("copy", 0)).await;
    let blocked_row: (String, i64, bool, bool, bool, bool) = sqlx::query_as("SELECT state,generation,claim_id IS NULL,worker_id IS NULL,lease_until IS NULL,verified_at IS NULL FROM app.space_fixture_transfer_objects WHERE transfer_id=$1 AND source_object=$2")
        .bind(blocked_transfer).bind(blocked.object).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(blocked_row, ("reserved".into(), 1, true, true, true, true));
    assert_unknown(&blocked, blocked_destination).await;
    blocked.assert_source().await;
    healthy.assert_source().await;
    assert!(
        completed,
        "stale first recipient must not block healthy transfer copy"
    );
    assert_eq!(healthy.state(healthy_transfer).await.1, "verified");
    assert_eq!(
        read_bytes(
            healthy.destination,
            healthy.destination_cloud.as_uuid(),
            healthy_destination,
            &healthy.destination_read,
            healthy.bytes.len()
        )
        .await,
        healthy.bytes
    );
    // Clean both runs using their still-current owners. Historical recipient
    // logout must not become a new requirement for destination-only purge.
    for (h, transfer) in [(&blocked, blocked_transfer), (&healthy, healthy_transfer)] {
        assert_eq!(
            api(
                h.app,
                "/v1/dev/transfers/cancel",
                &h.owner_token,
                h.operation(transfer).await
            )
            .await["phase"],
            "open"
        );
        assert!(finish(h.child("purge", 0)).await);
        assert_eq!(h.state(transfer).await.1, "destination_purged");
        h.assert_source().await;
    }
}

/// A cancelled copy's recipient may depart and a new candidate may arrive.
/// The provider purge retains both historical participants, but may not take
/// a newly discovered registry out of order. Exercise real topology drift
/// between discovery and locks and ensure another Space progresses.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fixture_transfer_tcp_purge_queue_skips_topology_drift() {
    use duovault_domain::ids::{InviteId, JoinAttemptId, MembershipOperationId};
    use duovault_postgres::{
        FixtureInviteIssue, FixtureInviteProof, FixtureMemberDeparture, FixtureTopologyEvent,
        FixtureTopologyProbe,
    };
    use sha2::{Digest, Sha256};
    let h1 = Harness::new().await;
    let h2 = Harness::new().await;
    let (blocked, healthy) = if h1.space.as_uuid() < h2.space.as_uuid() {
        (h1, h2)
    } else {
        (h2, h1)
    };
    let blocked_transfer = Uuid::new_v4();
    let healthy_transfer = Uuid::new_v4();
    // Each run is copied before introducing the other pending run, so the
    // real worker uses the correct provider's scoped credentials.
    for (h, transfer) in [(&blocked, blocked_transfer), (&healthy, healthy_transfer)] {
        assert_eq!(
            api(
                h.app,
                "/v1/dev/transfers/request",
                &h.owner_token,
                h.operation(transfer).await
            )
            .await["phase"],
            "transfer_waiting"
        );
        assert_eq!(
            api(
                h.app,
                "/v1/dev/transfers/begin",
                &h.member_token,
                h.operation(transfer).await
            )
            .await["object_count"],
            1
        );
        assert!(finish(h.child("copy", 0)).await);
        assert_eq!(h.state(transfer).await.1, "verified");
        assert_eq!(
            api(
                h.app,
                "/v1/dev/transfers/cancel",
                &h.owner_token,
                h.operation(transfer).await
            )
            .await["phase"],
            "open"
        );
    }
    let blocked_destination = blocked.state(blocked_transfer).await.2;
    let healthy_destination = healthy.state(healthy_transfer).await.2;
    let (epoch, policy): (i64, i64) =
        sqlx::query_as("SELECT epoch,policy_version FROM app.spaces WHERE space_id=$1")
            .bind(blocked.space.as_uuid())
            .fetch_one(&mut admin().await)
            .await
            .unwrap();
    blocked
        .pg
        .depart_fake_space_member(
            blocked.member,
            FixtureMemberDeparture {
                space: blocked.space,
                owner: blocked.owner.expected.account_id,
                member: blocked.member.expected.account_id,
                membership_operation: MembershipOperationId::new(),
                lifecycle_operation: LifecycleOperationId::new(),
                epoch: Epoch::from_raw(u32::try_from(epoch).unwrap()).unwrap(),
                policy_version: PolicyVersion::new(u64::try_from(policy).unwrap()),
            },
            None,
        )
        .await
        .unwrap();
    let (candidate, _) = seed_actor(&blocked.pg).await;
    blocked
        .pg
        .bind_fake_verified_device(candidate)
        .await
        .unwrap();
    let invite = FixtureInviteIssue {
        space: blocked.space,
        invite: InviteId::new(),
        expected_generation: blocked
            .pg
            .fake_invite_generation(blocked.owner, blocked.space)
            .await
            .unwrap(),
        digest: Sha256::digest(Uuid::new_v4().as_bytes()).into(),
    };
    blocked
        .pg
        .issue_fake_invite(blocked.owner, invite)
        .await
        .unwrap();
    let (events, mut seen) = tokio::sync::mpsc::channel(1);
    let (resume, go) = tokio::sync::mpsc::channel(1);
    let worker = Uuid::new_v4();
    let pg = healthy.pg.clone();
    let claim_task = tokio::spawn(async move {
        let mut probe = FixtureTopologyProbe::new(events, go);
        pg.claim_fake_transfer_purge_with_probe(worker, &mut probe)
            .await
    });
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(5), seen.recv())
            .await
            .unwrap(),
        Some(FixtureTopologyEvent::Discovered(1))
    );
    // Third account is now newly pending; historical old member remains in
    // immutable transfer obligations. Exact participant set changed.
    let presentation = FixtureInviteProof {
        space: blocked.space,
        owner: blocked.owner.expected.account_id,
        invite: invite.invite,
        attempt: JoinAttemptId::new(),
        digest: invite.digest,
        ip_tag: Sha256::digest(Uuid::new_v4().as_bytes()).into(),
    };
    blocked
        .pg
        .consume_fake_invite(candidate, presentation)
        .await
        .unwrap();
    resume.send(()).await.unwrap();
    // New implementation may report discovery/lock for the next candidate;
    // old implementation returns Err immediately on first stale topology.
    let mut claim_task = claim_task;
    let result=tokio::time::timeout(Duration::from_secs(10),async {loop{tokio::select!{r=&mut claim_task=>break r.unwrap(),event=seen.recv()=>{match event{Some(e)=>{assert_ne!(e,FixtureTopologyEvent::Locked(1));resume.send(()).await.unwrap();},None=>break claim_task.await.unwrap()}}}}}).await.unwrap();
    assert_eq!(
        blocked.state(blocked_transfer).await.1,
        "destination_purge_pending"
    );
    assert_eq!(
        read_bytes(
            blocked.destination,
            blocked.destination_cloud.as_uuid(),
            blocked_destination,
            &blocked.destination_read,
            blocked.bytes.len()
        )
        .await,
        blocked.bytes
    );
    let plan = result
        .expect("stale first topology must not starve healthy purge")
        .expect("healthy purge candidate");
    assert_eq!(plan.transfer, healthy_transfer);
    assert_eq!(plan.endpoint.object, healthy_destination);
    assert_eq!(plan.kind, FixtureTransferPurgeKind::CancelledDestination);
    let path = format!(
        "/internal/fake/v1/objects/{}/{healthy_destination}",
        healthy.destination_cloud.as_uuid()
    );
    assert_eq!(
        healthy
            .pg
            .resolve_fake_transfer_purge(worker, plan.claim, plan.fence)
            .await
            .unwrap()
            .endpoint
            .object,
        healthy_destination
    );
    assert_eq!(
        http(
            healthy.destination,
            "DELETE",
            &path,
            &healthy.destination_delete,
            &[],
            4096
        )
        .await
        .0,
        Some(204)
    );
    let (code, b) = http(
        healthy.destination,
        "GET",
        &format!("{path}/verification"),
        &healthy.destination_delete,
        &[],
        4096,
    )
    .await;
    assert_eq!(code, Some(200));
    assert_eq!(
        serde_json::from_slice::<Value>(&b).unwrap()["state"],
        "absent"
    );
    healthy
        .pg
        .complete_fake_transfer_purge(worker, plan.claim, plan.fence, healthy_destination)
        .await
        .unwrap();
    assert_eq!(
        healthy.state(healthy_transfer).await.1,
        "destination_purged"
    );
    assert!(finish(blocked.child("purge", 0)).await);
    assert_eq!(
        blocked.state(blocked_transfer).await.1,
        "destination_purged"
    );
    blocked.assert_source().await;
    healthy.assert_source().await;
}

#[tokio::test]
async fn fixture_transfer_tcp_insufficient_actual_capacity_never_plans_bytes() {
    let h = Harness::with_capacity(Some(MIB)).await;
    let transfer = Uuid::new_v4();
    let request = h.operation(transfer).await;
    assert_eq!(
        api(h.app, "/v1/dev/transfers/request", &h.owner_token, request).await["phase"],
        "transfer_waiting"
    );
    let begin = h.operation(transfer).await;
    assert_eq!(
        http(
            h.app,
            "POST",
            "/v1/dev/transfers/begin",
            &h.member_token,
            &encoded(&begin),
            4096
        )
        .await
        .0,
        Some(404)
    );
    let runs: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM app.space_fixture_transfer_runs WHERE transfer_id=$1",
    )
    .bind(transfer)
    .fetch_one(&mut admin().await)
    .await
    .unwrap();
    assert_eq!(runs, 0);
    let phase: String =
        sqlx::query_scalar("SELECT phase_kind FROM app.space_lifecycles WHERE space_id=$1")
            .bind(h.space.as_uuid())
            .fetch_one(&mut admin().await)
            .await
            .unwrap();
    assert_eq!(phase, "transfer_waiting");
    assert_eq!(
        api(
            h.app,
            "/internal/dev/transfer-copy",
            &h.copy_token,
            json!({"kind":"claim","worker":Uuid::new_v4()})
        )
        .await,
        Value::Null
    );
    h.assert_source().await;
}

// Direct app-role fixture queue shape negative controls; only synthetic IDs.
// The sidecar guard must deny even if the historical queue shape accepts.
#[allow(clippy::too_many_arguments)]
async fn forge_notice(
    template: Uuid,
    delivery: Uuid,
    source: Uuid,
    target: &str,
    subkind: &str,
    recipient: Uuid,
    identity: Uuid,
) -> bool {
    use sqlx::Connection;
    let mut conn = admin().await;
    let mut tx = conn.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    let result=sqlx::query("INSERT INTO app.notification_deliveries(delivery_id,source_kind,source_operation_id,notify_target,subkind,recipient_kind,recipient_account_id,recipient_identity_id,context_kind,context_space_id,policy_max_attempts,policy_initial_backoff_seconds,policy_max_backoff_seconds,policy_jitter_percent,policy_claim_ttl_seconds,policy_max_delivery_age_seconds,policy_terminal_retention_seconds,occurred_at,created_at,state_kind,attempt_count,next_attempt_at,generation)
        SELECT $1,d.source_kind,$2,$3,$4,'email_identity',$5,$6,d.context_kind,d.context_space_id,d.policy_max_attempts,d.policy_initial_backoff_seconds,d.policy_max_backoff_seconds,d.policy_jitter_percent,d.policy_claim_ttl_seconds,d.policy_max_delivery_age_seconds,d.policy_terminal_retention_seconds,d.occurred_at,d.created_at,'pending',0,d.next_attempt_at,1 FROM app.notification_deliveries d WHERE d.delivery_id=$7")
        .bind(delivery).bind(source).bind(target).bind(subkind).bind(recipient).bind(identity).bind(template).execute(&mut *tx).await;
    if result.is_err() {
        tx.rollback().await.unwrap();
        false
    } else {
        tx.commit().await.is_ok()
    }
}
async fn deny_receipt(pg: &PgStore, delivery: Uuid) {
    use sqlx::Connection;
    assert!(!pg.dispatch_space_fixture_notice(delivery).await.unwrap());
    let mut conn = admin().await;
    let mut tx = conn.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    assert!(sqlx::query("INSERT INTO app.space_fixture_notice_receipts(delivery_id,observed_at) VALUES($1,date_trunc('second',clock_timestamp()))").bind(delivery).execute(&mut *tx).await.is_err());
    tx.rollback().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fixture_transfer_tcp_atomic_commit_key_read_denied_then_verified_source_purge() {
    let h = Harness::new().await;
    let transfer = Uuid::new_v4();
    let request = h.operation(transfer).await;
    assert_eq!(
        api(h.app, "/v1/dev/transfers/request", &h.owner_token, request).await["phase"],
        "transfer_waiting"
    );
    let begin = h.operation(transfer).await;
    let begin_op: Uuid = serde_json::from_value(begin["operation"].clone()).unwrap();
    assert_eq!(
        api(h.app, "/v1/dev/transfers/begin", &h.member_token, begin).await["phase"],
        "transfer_copying"
    );
    let (_, state, destination) = h.state(transfer).await;
    assert_eq!(state, "reserved");
    let precommit = h.operation(transfer).await;
    assert_eq!(
        http(
            h.app,
            "POST",
            "/v1/dev/transfers/commit",
            &h.member_token,
            &encoded(&precommit),
            4096
        )
        .await
        .0,
        Some(404)
    );
    assert_eq!(
        api(
            h.app,
            "/internal/dev/transfer-purge",
            &h.purge_token,
            json!({"kind":"claim","worker":Uuid::new_v4()})
        )
        .await,
        Value::Null
    );
    let old_account = h.owner.expected.account_id.as_uuid();
    let new_account = h.member.expected.account_id.as_uuid();
    let old_email: Uuid = sqlx::query_scalar(
        "SELECT current_identity_id FROM app.account_email_changes WHERE account_id=$1",
    )
    .bind(old_account)
    .fetch_one(&mut admin().await)
    .await
    .unwrap();
    let new_email: Uuid = sqlx::query_scalar(
        "SELECT current_identity_id FROM app.account_email_changes WHERE account_id=$1",
    )
    .bind(new_account)
    .fetch_one(&mut admin().await)
    .await
    .unwrap();
    let template:Uuid=sqlx::query_scalar("SELECT delivery_id FROM app.notification_deliveries WHERE source_operation_id=$1 AND notify_target='owner' AND recipient_kind='email_identity'").bind(begin_op).fetch_one(&mut admin().await).await.unwrap();
    let forged_pre = Uuid::new_v4();
    assert!(
        forge_notice(
            template,
            forged_pre,
            begin_op,
            "former_owner",
            "transfer_committed",
            old_account,
            old_email
        )
        .await
    );
    deny_receipt(&h.pg, forged_pre).await;
    h.assert_source().await;
    assert!(finish(h.child("copy", 0)).await);
    assert_eq!(h.state(transfer).await.1, "verified");
    assert_current_source_read_tcp(
        &h.pg,
        h.owner,
        h.member,
        h.space,
        h.object,
        destination,
        h.source,
        &h.source_read,
        &h.bytes,
    )
    .await;
    assert_eq!(
        read_bytes(
            h.destination,
            h.destination_cloud.as_uuid(),
            destination,
            &h.destination_read,
            h.bytes.len()
        )
        .await,
        h.bytes
    );
    // Actual source permit issued & broker-claimed before publication;
    // no egress authorization until after the ownership transaction.
    let prior_lease = h.pg.issue_fake_read_lease(h.member, h.space).await.unwrap();
    let prior_ticket =
        h.pg.issue_fake_read_ticket(
            h.member,
            h.space,
            prior_lease.lease_id,
            h.object,
            0,
            100,
            false,
        )
        .await
        .unwrap();
    let prior_challenge =
        h.pg.issue_fake_read_challenge(h.member, prior_ticket.ticket_id)
            .await
            .unwrap();
    h.pg.consume_fake_read_ticket(FixtureReadPresentation {
        ticket: prior_ticket.ticket_id,
        challenge: prior_challenge.challenge_id,
        proof: prior_challenge.proof,
        start: 0,
        len: 100,
    })
    .await
    .unwrap();
    let prior_permit =
        h.pg.permit_fake_read_chunk(prior_ticket.ticket_id, 100)
            .await
            .unwrap();
    let served =
        h.pg.serve_fake_read_permit(prior_permit.permit)
            .await
            .unwrap();
    assert_eq!(served.object, h.object);
    let commit = h.operation(transfer).await;
    let commit_op: Uuid = serde_json::from_value(commit["operation"].clone()).unwrap();
    assert_eq!(
        http(
            h.app,
            "POST",
            "/v1/dev/transfers/commit",
            &h.owner_token,
            &encoded(&commit),
            4096
        )
        .await
        .0,
        Some(404)
    );
    let committed = api(h.app, "/v1/dev/transfers/commit", &h.member_token, commit).await;
    assert_eq!(committed["over_limit"], false);
    assert_eq!(committed["source_cleanup_pending"], true);
    assert_eq!(h.state(transfer).await.1, "published");
    assert!(
        h.pg.egress_fake_read_permit(prior_permit.permit, 100)
            .await
            .is_err()
    );
    assert!(
        h.pg.permit_fake_read_chunk(prior_ticket.ticket_id, 1)
            .await
            .is_err()
    );
    let prior_egress: i64 = sqlx::query_scalar(
        "SELECT egress_bytes FROM app.space_fixture_read_progress WHERE ticket_id=$1",
    )
    .bind(prior_ticket.ticket_id.as_uuid())
    .fetch_one(&mut admin().await)
    .await
    .unwrap();
    assert_eq!(prior_egress, 0);
    let (owner,member):(Uuid,Option<Uuid>)=sqlx::query_as("SELECT s.owner_account_id,m.current_account_id FROM app.spaces s JOIN app.space_memberships m USING(space_id) WHERE s.space_id=$1").bind(h.space.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!((owner, member), (new_account, None));
    // Old source still exists until verified post-publish cleanup. New
    // owner copied ciphertext remains old-epoch; no key proof is minted.
    assert_eq!(
        read_bytes(
            h.source,
            h.source_cloud.as_uuid(),
            h.object,
            &h.source_read,
            h.bytes.len()
        )
        .await,
        h.bytes
    );
    assert_eq!(
        read_bytes(
            h.destination,
            h.destination_cloud.as_uuid(),
            destination,
            &h.destination_read,
            h.bytes.len()
        )
        .await,
        h.bytes
    );
    assert_transfer_read_fail_closed(
        &h.pg,
        h.owner,
        h.member,
        h.space,
        h.object,
        destination,
        h.bytes.len(),
    )
    .await;
    // A previous current-role snapshot cannot be retargeted after publish.
    deny_receipt(&h.pg, forged_pre).await;
    assert!(!h.pg.dispatch_space_fixture_notice(template).await.unwrap());
    let notices:Vec<(Uuid,String,Uuid,String)>=sqlx::query_as("SELECT delivery_id,notify_target,recipient_account_id,recipient_kind FROM app.notification_deliveries WHERE source_operation_id=$1 AND source_kind='lifecycle' AND subkind='transfer_committed'").bind(commit_op).fetch_all(&mut admin().await).await.unwrap();
    assert_eq!(notices.len(), 4);
    let former_template = notices
        .iter()
        .find(|(_, target, _, kind)| target == "former_owner" && kind == "email_identity")
        .unwrap()
        .0;
    for (delivery, target, recipient, _) in notices {
        assert_eq!(
            recipient,
            if target == "former_owner" {
                old_account
            } else {
                assert_eq!(target, "owner");
                new_account
            }
        );
        assert!(h.pg.dispatch_space_fixture_notice(delivery).await.unwrap());
        assert!(!h.pg.dispatch_space_fixture_notice(delivery).await.unwrap());
    }
    let wrong_former = Uuid::new_v4();
    assert!(
        forge_notice(
            former_template,
            wrong_former,
            commit_op,
            "former_owner",
            "transfer_committed",
            new_account,
            new_email
        )
        .await
    );
    deny_receipt(&h.pg, wrong_former).await;
    let wrong_identity = Uuid::new_v4();
    assert!(
        forge_notice(
            former_template,
            wrong_identity,
            commit_op,
            "former_owner",
            "transfer_committed",
            old_account,
            new_email
        )
        .await
    );
    deny_receipt(&h.pg, wrong_identity).await;
    assert!(
        !forge_notice(
            former_template,
            Uuid::new_v4(),
            commit_op,
            "former_owner",
            "over_limit_started",
            old_account,
            old_email
        )
        .await
    );
    assert!(finish(h.child("purge", 0)).await);
    assert_eq!(h.state(transfer).await.1, "source_purged");
    let (phase,cleanup):(String,Uuid)=sqlx::query_as("SELECT phase,source_cleanup_operation FROM app.space_fixture_transfer_runs WHERE transfer_id=$1").bind(transfer).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(phase, "complete");
    let (status, body) = http(
        h.source,
        "GET",
        &format!(
            "/internal/fake/v1/objects/{}/{}/verification",
            h.source_cloud.as_uuid(),
            h.object
        ),
        &h.source_delete,
        &[],
        4096,
    )
    .await;
    assert_eq!(status, Some(200));
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["state"],
        "absent"
    );
    let cleanup_notices:Vec<(Uuid,String,Uuid)>=sqlx::query_as("SELECT delivery_id,notify_target,recipient_account_id FROM app.notification_deliveries WHERE source_operation_id=$1 AND subkind='source_deletion_confirmed'").bind(cleanup).fetch_all(&mut admin().await).await.unwrap();
    assert_eq!(cleanup_notices.len(), 4);
    for (delivery, target, recipient) in cleanup_notices {
        assert_eq!(
            recipient,
            if target == "former_owner" {
                old_account
            } else {
                assert_eq!(target, "owner");
                new_account
            }
        );
        assert!(h.pg.dispatch_space_fixture_notice(delivery).await.unwrap());
    }
    // Real PG mapping survives, destination actual bytes remain intact; app
    // authorization stays fail-closed until separate key migration.
    assert_eq!(
        read_bytes(
            h.destination,
            h.destination_cloud.as_uuid(),
            destination,
            &h.destination_read,
            h.bytes.len()
        )
        .await,
        h.bytes
    );
    assert_transfer_read_fail_closed(
        &h.pg,
        h.owner,
        h.member,
        h.space,
        h.object,
        destination,
        h.bytes.len(),
    )
    .await;
}

/// Real same-provider capacity evidence through a dedicated broker; app
/// selects current Space/cloud scope before requesting capacity, not caller.
async fn observe_cloud_policy(
    pg: &PgStore,
    space: SpaceId,
    broker: SocketAddr,
    broker_token: &str,
    expected: u64,
) {
    use duovault_postgres::FixtureCloudPolicyCapacityProof;
    let scope = pg.fake_cloud_policy_scope(space).await.unwrap();
    let got = observe_transfer_capacity(broker, broker_token, scope.cloud)
        .await
        .unwrap();
    assert_eq!(got.connection, scope.cloud);
    assert_eq!(got.available_bytes, expected);
    let observed = now();
    pg.apply_fake_cloud_policy_capacity(FixtureCloudPolicyCapacityProof::from_server_verification(
        scope,
        LifecycleOperationId::new(),
        got.available_bytes,
        observed,
        UnixSeconds::new(observed.get().checked_add(8).unwrap()),
    ))
    .await
    .unwrap();
}

/// Stage one real reserved upload and its write ticket. Complete the
/// fixture's provider verification optionally, but never publish the item.
#[allow(clippy::too_many_arguments)]
pub(super) async fn stage_cloud_test_upload(
    pg: &PgStore,
    actor: FixtureVerifiedDevice,
    space: SpaceId,
    cloud: CloudConnectionId,
    provider: SocketAddr,
    write: &str,
    data: &[u8],
    verify: bool,
) -> (
    duovault_domain::ids::UploadId,
    Uuid,
    duovault_postgres::FixtureWriteTicket,
) {
    use duovault_domain::{
        ids::{ItemId, UploadId, UploadOperationId},
        upload::UploadObjectKind,
    };
    use duovault_postgres::{FixtureReserveUpload, FixtureUploadObject, FixtureWriteTicket};
    use sha2::{Digest, Sha256};
    let upload_id = UploadId::new();
    let object = Uuid::new_v4();
    let size = u64::try_from(data.len()).unwrap();
    let hash: [u8; 32] = Sha256::digest(data).into();
    pg.reserve_fake_space_upload(
        actor,
        FixtureReserveUpload {
            space_id: space,
            upload_id,
            item_id: ItemId::new(),
            reserve_operation: UploadOperationId::new(),
            objects: vec![FixtureUploadObject {
                object_id: object,
                kind: UploadObjectKind::Original,
                bytes: size,
                digest: hash,
            }],
        },
    )
    .await
    .unwrap();
    let ticket = FixtureWriteTicket {
        ticket_id: Uuid::new_v4(),
        object_id: object,
        part_index: 0,
        byte_offset: 0,
        byte_count: size,
        body_digest: hash,
    };
    pg.issue_fake_write_ticket(actor, ticket).await.unwrap();
    pg.consume_fake_write_ticket(ticket.ticket_id, hash, size)
        .await
        .unwrap();
    if verify {
        let path = format!("/internal/fake/v1/objects/{}/{object}", cloud.as_uuid());
        let (status, receipt) = http(
            provider,
            "PUT",
            &format!("{path}/parts/0"),
            write,
            data,
            4096,
        )
        .await;
        let hex = format!("{:x}", Sha256::digest(data));
        assert_eq!(status, Some(201));
        let receipt: Value = serde_json::from_slice(&receipt).unwrap();
        assert_eq!(receipt["size"], size);
        assert_eq!(receipt["sha256"], hex);
        pg.finish_fake_write_ticket(ticket.ticket_id, hash, size)
            .await
            .unwrap();
        let permit = pg
            .prepare_fake_object_complete(actor, object)
            .await
            .unwrap();
        assert_eq!(permit.cloud_connection_id, cloud.as_uuid());
        assert_eq!(
            http(
                provider,
                "POST",
                &format!("{path}/complete"),
                write,
                &encoded(&json!({"parts":1,"size":size,"sha256":hex})),
                4096
            )
            .await
            .0,
            Some(200)
        );
        let (status, body) = http(provider, "GET", &path, write, &[], 4096).await;
        assert_eq!(status, Some(200));
        let meta: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(meta["size"], size);
        assert_eq!(meta["sha256"], hex);
        pg.mark_fake_object_uploaded(actor, object, size, hash)
            .await
            .unwrap();
    }
    (upload_id, object, ticket)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fixture_cloud_policy_tcp_lock_clear_old_read_and_upload_never_revive() {
    use duovault_domain::ids::UploadOperationId;
    use duovault_postgres::FixtureCommitUpload;
    let pg = store().await;
    let (owner, cloud) = seed_actor(&pg).await;
    let (member, _) = seed_actor(&pg).await;
    pg.bind_fake_verified_device(owner).await.unwrap();
    pg.bind_fake_verified_device(member).await.unwrap();
    let create = create_input(cloud);
    let space = create.space_id;
    pg.create_fake_space(owner, create).await.unwrap();
    setup_member(&pg, owner, member, space).await;
    let write = token();
    let read = token();
    let delete = token();
    let cap_token = token();
    let cap = 1024_usize;
    let (provider, _provider_task) =
        listen(transfer_capable_router_with_capacity(&write, &delete, &read, cap).unwrap()).await;
    let (broker, _broker_task) = listen(
        capacity_verifier_routes(CapacityVerifierConfig {
            provider,
            provider_write: write.clone(),
            app_token: cap_token.clone(),
        })
        .unwrap(),
    )
    .await;
    let existing = fixture_bytes(100);
    let object = publish(&pg, owner, space, cloud, provider, &write, &existing).await;
    let (old_upload, old_object, _) = stage_cloud_test_upload(
        &pg,
        owner,
        space,
        cloud,
        provider,
        &write,
        &fixture_bytes(50),
        true,
    )
    .await;
    let (_, _, inflight_write) = stage_cloud_test_upload(
        &pg,
        owner,
        space,
        cloud,
        provider,
        &write,
        &fixture_bytes(20),
        false,
    )
    .await;
    let lease = pg.issue_fake_read_lease(owner, space).await.unwrap();
    let old_read = pg
        .issue_fake_read_ticket(owner, space, lease.lease_id, object, 0, 100, false)
        .await
        .unwrap();
    let challenge = pg
        .issue_fake_read_challenge(owner, old_read.ticket_id)
        .await
        .unwrap();
    pg.consume_fake_read_ticket(FixtureReadPresentation {
        ticket: old_read.ticket_id,
        challenge: challenge.challenge_id,
        proof: challenge.proof,
        start: 0,
        len: 100,
    })
    .await
    .unwrap();
    let permit = pg
        .permit_fake_read_chunk(old_read.ticket_id, 100)
        .await
        .unwrap();
    let served = pg.serve_fake_read_permit(permit.permit).await.unwrap();
    assert_eq!(served.object, object);
    let issued = pg
        .issue_fake_read_ticket(owner, space, lease.lease_id, object, 0, 100, false)
        .await
        .unwrap();
    let challenge = pg
        .issue_fake_read_challenge(owner, issued.ticket_id)
        .await
        .unwrap();
    let old_presentation = FixtureReadPresentation {
        ticket: issued.ticket_id,
        challenge: challenge.challenge_id,
        proof: challenge.proof,
        start: 0,
        len: 100,
    };
    // External filler simulates unrelated user's drive data, not a Space
    // item or registry bypass. Exact IDs/tokens belong to this isolated fake.
    let filler = Uuid::new_v4();
    let filler_path = format!("/internal/fake/v1/objects/{}/{filler}", cloud.as_uuid());
    let remaining = cap - existing.len() - 50;
    assert_eq!(
        http(
            provider,
            "PUT",
            &filler_path,
            &write,
            &fixture_bytes(remaining),
            4096
        )
        .await
        .0,
        Some(201)
    );
    observe_cloud_policy(&pg, space, broker, &cap_token, 0).await;
    let locked: bool = sqlx::query_scalar(
        "SELECT cloud_quota_policy_lock FROM app.space_lifecycles WHERE space_id=$1",
    )
    .bind(space.as_uuid())
    .fetch_one(&mut admin().await)
    .await
    .unwrap();
    assert!(locked);
    let old_states = async || {
        let rows: (String,String) = sqlx::query_as("SELECT (SELECT state_kind FROM app.account_access_ticket_entries WHERE ticket_id=$1),(SELECT state_kind FROM app.account_access_ticket_entries WHERE ticket_id=$2)")
            .bind(old_read.ticket_id.as_uuid()).bind(issued.ticket_id.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
        assert_eq!(rows, ("in_flight".into(), "issued".into()));
    };
    old_states().await;
    assert!(
        pg.egress_fake_read_permit(permit.permit, 100)
            .await
            .is_err()
    );
    assert!(pg.issue_fake_read_lease(owner, space).await.is_err());
    assert!(
        pg.finish_fake_write_ticket(
            inflight_write.ticket_id,
            inflight_write.body_digest,
            inflight_write.byte_count
        )
        .await
        .is_err()
    );
    // Actual delete and independently fetched exact tombstone on same fake
    // instance; a bare DELETE status is never the restoration evidence.
    let path = format!("{filler_path}/verification");
    let (status, present) = http(provider, "GET", &path, &delete, &[], 4096).await;
    assert_eq!(status, Some(200));
    assert_eq!(
        serde_json::from_slice::<Value>(&present).unwrap()["state"],
        "present"
    );
    assert_eq!(
        http(provider, "DELETE", &filler_path, &delete, &[], 4096)
            .await
            .0,
        Some(204)
    );
    let (status, absent) = http(provider, "GET", &path, &delete, &[], 4096).await;
    assert_eq!(status, Some(200));
    let absent: Value = serde_json::from_slice(&absent).unwrap();
    assert_eq!(absent["state"], "absent");
    assert_eq!(absent["connection"], cloud.as_uuid().to_string());
    assert_eq!(absent["object"], filler.to_string());
    observe_cloud_policy(
        &pg,
        space,
        broker,
        &cap_token,
        u64::try_from(remaining).unwrap(),
    )
    .await;
    let locked: bool = sqlx::query_scalar(
        "SELECT cloud_quota_policy_lock FROM app.space_lifecycles WHERE space_id=$1",
    )
    .bind(space.as_uuid())
    .fetch_one(&mut admin().await)
    .await
    .unwrap();
    assert!(!locked);
    old_states().await;
    let cut:(i64,i64)=sqlx::query_as("SELECT b.lifecycle_read_cut_generation,app.space_fixture_lifecycle_read_cut_generation(t.space_id,t.account_id) FROM app.space_fixture_read_bindings b JOIN app.account_access_ticket_entries t USING(ticket_id) WHERE t.ticket_id=$1")
        .bind(old_read.ticket_id.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert!(cut.0 < cut.1);
    // Raw app-role egress mutation is individually denied, not rescued by
    // the Rust caller or eventual deferred accounting consistency check.
    use sqlx::Connection;
    let mut conn = admin().await;
    let mut tx = conn.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    assert!(sqlx::query("UPDATE app.space_fixture_read_progress SET generation=generation+1,egress_bytes=100,updated_at=date_trunc('second',clock_timestamp()) WHERE ticket_id=$1")
        .bind(old_read.ticket_id.as_uuid()).execute(&mut *tx).await.is_err());
    tx.rollback().await.unwrap();
    assert!(pg.consume_fake_read_ticket(old_presentation).await.is_err());
    assert!(
        pg.permit_fake_read_chunk(old_read.ticket_id, 1)
            .await
            .is_err()
    );
    assert!(
        pg.egress_fake_read_permit(permit.permit, 100)
            .await
            .is_err()
    );
    let egress: i64 = sqlx::query_scalar(
        "SELECT egress_bytes FROM app.space_fixture_read_progress WHERE ticket_id=$1",
    )
    .bind(old_read.ticket_id.as_uuid())
    .fetch_one(&mut admin().await)
    .await
    .unwrap();
    assert_eq!(egress, 0);
    assert!(
        pg.finish_fake_write_ticket(
            inflight_write.ticket_id,
            inflight_write.body_digest,
            inflight_write.byte_count
        )
        .await
        .is_err()
    );
    assert!(
        pg.fake_upload_manifest_version(owner, old_object)
            .await
            .is_err()
    );
    let manifest: i64 =
        sqlx::query_scalar("SELECT manifest_version FROM app.spaces WHERE space_id=$1")
            .bind(space.as_uuid())
            .fetch_one(&mut admin().await)
            .await
            .unwrap();
    assert!(
        pg.commit_fake_space_upload(
            owner,
            FixtureCommitUpload {
                space_id: space,
                upload_id: old_upload,
                operation_id: UploadOperationId::new()
            },
            u64::try_from(manifest).unwrap()
        )
        .await
        .is_err()
    );
    let fresh = fixture_bytes(30);
    let fresh_object = publish(&pg, owner, space, cloud, provider, &write, &fresh).await;
    assert_eq!(
        read_bytes(provider, cloud.as_uuid(), fresh_object, &read, fresh.len()).await,
        fresh
    );
    // New lawful session reads original source over the actual guarded TCP
    // proxy; old read generation cannot be used even after fresh manifest.
    assert_current_source_read_tcp(
        &pg, owner, member, space, object, filler, provider, &read, &existing,
    )
    .await;
}
