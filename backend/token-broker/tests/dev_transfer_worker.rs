#![cfg(feature = "dev-transfer")]
#![allow(clippy::unwrap_used)]
//! Real loopback provider bytes; app claim state is a synthetic mock here.
use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::post,
};
use duovault_token_broker::{fake_provider::transfer_capable_router, fake_transfer_worker::*};
use sha2::{Digest, Sha256};
use std::{
    io::{BufRead, BufReader},
    net::SocketAddr,
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use uuid::Uuid;
const CHUNK: usize = 1024 * 1024;
fn token(v: &str) -> String {
    v.repeat(32)
}
fn now() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap()
}
async fn listen(router: Router) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap();
    (
        a,
        tokio::spawn(async move { axum::serve(l, router).await.unwrap() }),
    )
}
async fn wire(
    addr: SocketAddr,
    method: &str,
    path: &str,
    token: &str,
    body: &[u8],
    range: Option<(usize, usize)>,
) -> (u16, Vec<u8>) {
    tokio::time::timeout(Duration::from_secs(8),async{
        let mut s=TcpStream::connect(addr).await.unwrap();
        let range=range.map_or_else(String::new,|(a,b)|format!("Range: bytes={a}-{b}\r\n"));
        let head=format!("{method} {path} HTTP/1.1\r\nHost: fixture\r\nAuthorization: Bearer {token}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n{range}Connection: close\r\n\r\n",body.len());
        s.write_all(head.as_bytes()).await.unwrap();s.write_all(body).await.unwrap();
        let mut w=Vec::new();s.take((CHUNK+8192) as u64).read_to_end(&mut w).await.unwrap();
        let cut=w.windows(4).position(|w|w==b"\r\n\r\n").unwrap();
        (std::str::from_utf8(&w[..cut]).unwrap().split_whitespace().nth(1).unwrap().parse().unwrap(),w[cut+4..].to_vec())
    }).await.unwrap()
}
fn path(e: CopyEndpoint) -> String {
    format!("/internal/fake/v1/objects/{}/{}", e.connection, e.object)
}
fn endpoint() -> CopyEndpoint {
    CopyEndpoint {
        connection: Uuid::new_v4(),
        object: Uuid::new_v4(),
        owner: Uuid::new_v4(),
    }
}
fn plan(bytes: &[u8]) -> CopyPlan {
    CopyPlan {
        claim: Uuid::new_v4(),
        fence: 0,
        deadline: 0,
        transfer: Uuid::new_v4(),
        space: Uuid::new_v4(),
        source: endpoint(),
        destination: endpoint(),
        size: bytes.len() as u64,
        digest: Sha256::digest(bytes).into(),
    }
}
fn authorized(h: &HeaderMap) -> bool {
    h.get("authorization").and_then(|v| v.to_str().ok()) == Some(&format!("Bearer {}", token("77")))
}
struct Data {
    copy: CopyPlan,
    copy_worker: Option<Uuid>,
    copied: bool,
    purge: Option<PurgePlan>,
    purge_worker: Option<Uuid>,
    purged: bool,
    swap: bool,
    ttl: i64,
}
type App = Arc<Mutex<Data>>;
async fn copy_call(
    State(a): State<App>,
    h: HeaderMap,
    Json(c): Json<CopyCall>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    if !authorized(&h) {
        return Err(StatusCode::NOT_FOUND);
    }
    let mut a = a.lock().unwrap();
    let result = match c {
        CopyCall::Claim { worker } => {
            if a.copied || a.copy_worker.is_some() && a.copy.deadline > now() {
                serde_json::Value::Null
            } else {
                a.copy.claim = Uuid::new_v4();
                a.copy.fence += 1;
                a.copy.deadline = now() + a.ttl;
                a.copy_worker = Some(worker);
                serde_json::to_value(a.copy).unwrap()
            }
        }
        CopyCall::Resolve {
            worker,
            claim,
            fence,
        } => {
            if a.copy_worker != Some(worker)
                || a.copy.claim != claim
                || a.copy.fence != fence
                || a.copy.deadline <= now()
            {
                return Err(StatusCode::NOT_FOUND);
            }
            let mut p = a.copy;
            if a.swap {
                p.destination.object = Uuid::new_v4()
            }
            serde_json::to_value(p).unwrap()
        }
        CopyCall::Verified {
            worker,
            claim,
            fence,
            size,
            digest,
        } => {
            if a.copy_worker != Some(worker)
                || a.copy.claim != claim
                || a.copy.fence != fence
                || a.copy.deadline <= now()
                || a.copy.size != size
                || a.copy.digest != digest
            {
                return Err(StatusCode::NOT_FOUND);
            }
            a.copied = true;
            serde_json::Value::Null
        }
    };
    Ok(Json(result))
}
async fn purge_call(
    State(a): State<App>,
    h: HeaderMap,
    Json(c): Json<PurgeCall>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    if !authorized(&h) {
        return Err(StatusCode::NOT_FOUND);
    }
    let mut a = a.lock().unwrap();
    let Some(mut p) = a.purge else {
        return Ok(Json(serde_json::Value::Null));
    };
    let result = match c {
        PurgeCall::Claim { worker } => {
            if a.purged || a.purge_worker.is_some() && p.deadline > now() {
                serde_json::Value::Null
            } else {
                p.claim = Uuid::new_v4();
                p.fence += 1;
                p.deadline = now() + a.ttl;
                a.purge = Some(p);
                a.purge_worker = Some(worker);
                serde_json::to_value(p).unwrap()
            }
        }
        PurgeCall::Resolve {
            worker,
            claim,
            fence,
        } => {
            if a.purge_worker != Some(worker)
                || p.claim != claim
                || p.fence != fence
                || p.deadline <= now()
            {
                return Err(StatusCode::NOT_FOUND);
            }
            serde_json::to_value(p).unwrap()
        }
        PurgeCall::Complete {
            worker,
            claim,
            fence,
            object,
        } => {
            if a.purge_worker != Some(worker)
                || p.claim != claim
                || p.fence != fence
                || p.deadline <= now()
                || p.endpoint.object != object
            {
                return Err(StatusCode::NOT_FOUND);
            }
            a.purged = true;
            serde_json::Value::Null
        }
    };
    Ok(Json(result))
}
fn mock(copy: CopyPlan, ttl: i64) -> App {
    Arc::new(Mutex::new(Data {
        copy,
        copy_worker: None,
        copied: false,
        purge: None,
        purge_worker: None,
        purged: false,
        swap: false,
        ttl,
    }))
}
async fn app(a: App) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    listen(
        Router::new()
            .route("/internal/dev/transfer-copy", post(copy_call))
            .route("/internal/dev/transfer-purge", post(purge_call))
            .with_state(a),
    )
    .await
}
async fn providers() -> (
    (SocketAddr, tokio::task::JoinHandle<()>),
    (SocketAddr, tokio::task::JoinHandle<()>),
) {
    (
        listen(transfer_capable_router(&token("11"), &token("22"), &token("33")).unwrap()).await,
        listen(transfer_capable_router(&token("44"), &token("55"), &token("66")).unwrap()).await,
    )
}
fn copy_worker(app: SocketAddr, s: SocketAddr, d: SocketAddr) -> LoopbackTransferCopyWorker {
    LoopbackTransferCopyWorker::new(TransferCopyConfig {
        app,
        source_provider: s,
        destination_provider: d,
        internal_token: token("77"),
        provider_read: token("33"),
        provider_write: token("44"),
        worker: Uuid::new_v4(),
        after_verified_delay: Duration::ZERO,
    })
    .unwrap()
}
fn purge_worker(app: SocketAddr, s: SocketAddr, d: SocketAddr) -> LoopbackTransferPurgeWorker {
    LoopbackTransferPurgeWorker::new(TransferPurgeConfig {
        app,
        source_provider: s,
        destination_provider: d,
        internal_token: token("77"),
        source_delete: token("22"),
        destination_delete: token("55"),
        worker: Uuid::new_v4(),
        after_verified_delay: Duration::ZERO,
    })
    .unwrap()
}
fn install_purge(a: &App, plan: CopyPlan, endpoint: CopyEndpoint, kind: PurgeKind) {
    let mut state = a.lock().unwrap();
    state.purged = false;
    state.purge_worker = None;
    state.purge = Some(PurgePlan {
        claim: Uuid::new_v4(),
        fence: 0,
        deadline: 0,
        transfer: plan.transfer,
        space: plan.space,
        endpoint,
        kind,
    });
}
async fn object_state(addr: SocketAddr, e: CopyEndpoint, token: &str) -> String {
    let (status, bytes) = wire(
        addr,
        "GET",
        &format!("{}/copy-status", path(e)),
        token,
        &[],
        None,
    )
    .await;
    assert_eq!(status, 200);
    serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()["state"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[tokio::test]
async fn actual_copy_multi_range_partial_resume_and_separate_purge() {
    let ((s, st), (d, dt)) = providers().await;
    let bytes: Vec<u8> = (0..CHUNK * 2 + 17).map(|i| (i % 251) as u8).collect();
    let mut p = plan(&bytes);
    p.fence = 1; // previously lost first claim; destination part0 exact
    assert_eq!(
        wire(s, "PUT", &path(p.source), &token("11"), &bytes, None)
            .await
            .0,
        201
    );
    assert_eq!(
        wire(
            d,
            "PUT",
            &format!("{}/parts/0", path(p.destination)),
            &token("44"),
            &bytes[..CHUNK],
            None
        )
        .await
        .0,
        201
    );
    let a = mock(p, 120);
    let (addr, at) = app(a.clone()).await;
    let worker = copy_worker(addr, s, d);
    let before = worker
        .observe_capacity(p.destination.connection)
        .await
        .unwrap();
    assert_eq!(
        wire(
            d,
            "GET",
            &format!("/internal/fake/v1/capacity/{}", p.destination.connection),
            &token("66"),
            &[],
            None
        )
        .await
        .0,
        404
    );
    assert_eq!(worker.copy_step().await.unwrap(), TransferStep::Completed);
    assert!(a.lock().unwrap().copied);
    let after = worker
        .observe_capacity(p.destination.connection)
        .await
        .unwrap();
    assert_eq!(
        before.available_bytes - after.available_bytes,
        (bytes.len() - CHUNK) as u64
    );
    let mut actual = vec![];
    for start in (0..bytes.len()).step_by(CHUNK) {
        let end = (start + CHUNK).min(bytes.len()) - 1;
        let (code, b) = wire(
            d,
            "GET",
            &format!("{}/range", path(p.destination)),
            &token("66"),
            &[],
            Some((start, end)),
        )
        .await;
        assert_eq!(code, 206);
        actual.extend(b);
    }
    assert_eq!(actual, bytes);
    assert_eq!(object_state(s, p.source, &token("11")).await, "complete");
    // Cancelled destination and retired source are distinct app claims.
    // Mock grants cancelled spare destination only; never delete healthy source.
    let mut spare = p.destination;
    spare.object = Uuid::new_v4();
    assert_eq!(
        wire(d, "PUT", &path(spare), &token("44"), b"orphan", None)
            .await
            .0,
        201
    );
    let purge = purge_worker(addr, s, d);
    install_purge(&a, p, spare, PurgeKind::CancelledDestination);
    assert_eq!(purge.purge_step().await.unwrap(), TransferStep::Completed);
    assert_eq!(object_state(d, spare, &token("44")).await, "purged");
    assert_eq!(
        wire(d, "PUT", &path(spare), &token("44"), b"late", None)
            .await
            .0,
        409
    );
    assert_eq!(object_state(s, p.source, &token("11")).await, "complete");
    assert_eq!(
        object_state(d, p.destination, &token("44")).await,
        "complete"
    );
    // Explicit mock post-publish grant, never inferred from provider success.
    install_purge(&a, p, p.source, PurgeKind::RetiredSource);
    assert_eq!(purge.purge_step().await.unwrap(), TransferStep::Completed);
    assert_eq!(object_state(s, p.source, &token("11")).await, "purged");
    assert_eq!(
        object_state(d, p.destination, &token("44")).await,
        "complete"
    );
    at.abort();
    st.abort();
    dt.abort();
}

#[tokio::test]
async fn bad_source_hash_stale_resolve_and_conflicting_destination_deny() {
    let ((s, st), (d, dt)) = providers().await;
    for mode in 0..4 {
        let bytes = b"synthetic ciphertext";
        let mut p = plan(bytes);
        if mode == 0 {
            p.digest = [7; 32]
        }
        if mode == 2 {
            p.fence = 1;
        }
        assert_eq!(
            wire(s, "PUT", &path(p.source), &token("11"), bytes, None)
                .await
                .0,
            201
        );
        if mode == 3 {
            // Exact matching bytes are still a collision on the first
            // claim; only a fenced reclaim may observe existing bytes.
            assert_eq!(
                wire(d, "PUT", &path(p.destination), &token("44"), bytes, None)
                    .await
                    .0,
                201
            );
        }
        if mode == 2 {
            assert_eq!(
                wire(
                    d,
                    "PUT",
                    &format!("{}/parts/0", path(p.destination)),
                    &token("44"),
                    b"wrong",
                    None
                )
                .await
                .0,
                201
            )
        }
        let a = mock(p, 120);
        a.lock().unwrap().swap = mode == 1;
        let (addr, at) = app(a.clone()).await;
        assert!(copy_worker(addr, s, d).copy_step().await.is_err());
        assert!(!a.lock().unwrap().copied);
        assert_eq!(object_state(s, p.source, &token("11")).await, "complete");
        if mode != 3 {
            assert_ne!(
                object_state(d, p.destination, &token("44")).await,
                "complete"
            );
        } else {
            assert_eq!(
                object_state(d, p.destination, &token("44")).await,
                "complete"
            );
        }
        at.abort();
    }
    st.abort();
    dt.abort();
}
fn spawn_child(a: SocketAddr, s: SocketAddr, d: SocketAddr, delay: u64, mode: &str) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_duovault-dev-transfer-worker"));
    c.env_clear()
        .env("APP_ENV", "dev")
        .env("DOT_FIXTURE_TRANSFER_WORKER", "1")
        .env("DOT_FIXTURE_TRANSFER_APP_ADDR", a.to_string())
        .env("DOT_FIXTURE_TRANSFER_SOURCE_ADDR", s.to_string())
        .env("DOT_FIXTURE_TRANSFER_DESTINATION_ADDR", d.to_string())
        .env("DOT_FIXTURE_TRANSFER_INTERNAL_TOKEN", token("77"))
        .env("DOT_FIXTURE_TRANSFER_WORKER_ID", Uuid::new_v4().to_string())
        .env("DOT_FIXTURE_TRANSFER_MODE", mode)
        .env(
            "DOT_FIXTURE_TRANSFER_AFTER_VERIFY_DELAY_MS",
            delay.to_string(),
        )
        .env("DOT_FIXTURE_TRANSFER_MAX_STEPS", "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    if mode == "copy" {
        c.env("DOT_FIXTURE_TRANSFER_SOURCE_READ", token("33"))
            .env("DOT_FIXTURE_TRANSFER_DESTINATION_WRITE", token("44"));
    } else {
        c.env("DOT_FIXTURE_TRANSFER_SOURCE_DELETE", token("22"))
            .env("DOT_FIXTURE_TRANSFER_DESTINATION_DELETE", token("55"));
    }
    c
}
async fn marker_kill(mut child: Child, marker: &'static str) {
    tokio::task::spawn_blocking(move || {
        let r = BufReader::new(child.stdout.take().unwrap());
        for l in r.lines() {
            if l.unwrap() == marker {
                child.kill().unwrap();
                child.wait().unwrap();
                return;
            }
        }
        let _ = child.wait();
        panic!("missing transfer marker")
    })
    .await
    .unwrap();
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn actual_child_kill_after_copy_verify_and_restart_same_destination() {
    let ((s, st), (d, dt)) = providers().await;
    let bytes = b"synthetic crash bytes";
    let p = plan(bytes);
    assert_eq!(
        wire(s, "PUT", &path(p.source), &token("11"), bytes, None)
            .await
            .0,
        201
    );
    let a = mock(p, 5);
    let (addr, at) = app(a.clone()).await;
    let child = spawn_child(addr, s, d, 4000, "copy").spawn().unwrap();
    tokio::time::timeout(
        Duration::from_secs(8),
        marker_kill(child, "fixture transfer copy verified"),
    )
    .await
    .unwrap();
    assert!(!a.lock().unwrap().copied);
    assert_eq!(
        object_state(d, p.destination, &token("44")).await,
        "complete"
    );
    let worker = copy_worker(addr, s, d);
    assert_eq!(worker.copy_step().await.unwrap(), TransferStep::Idle);
    let deadline = a.lock().unwrap().copy.deadline;
    while now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let child = spawn_child(addr, s, d, 0, "copy").spawn().unwrap();
    let output = tokio::task::spawn_blocking(move || child.wait_with_output().unwrap())
        .await
        .unwrap();
    assert!(output.status.success());
    assert!(a.lock().unwrap().copied);
    assert_eq!(a.lock().unwrap().copy.fence, 2);
    assert_eq!(object_state(s, p.source, &token("11")).await, "complete");
    at.abort();
    st.abort();
    dt.abort();
}
#[test]
fn child_denies_production_nonloopback_or_cross_material() {
    let a = "127.0.0.1:19231".parse().unwrap();
    let s = "127.0.0.1:19232".parse().unwrap();
    let d = "127.0.0.1:19233".parse().unwrap();
    for (name, value) in [
        ("APP_ENV", "prod"),
        ("APP_ENV", "staging"),
        ("DOT_FIXTURE_TRANSFER_WORKER", "0"),
        ("DOT_FIXTURE_TRANSFER_SOURCE_ADDR", "192.0.2.1:19232"),
        ("DATABASE_URL", "fake"),
        ("DOT_FIXTURE_TRANSFER_SOURCE_DELETE", "bad"),
    ] {
        let status = spawn_child(a, s, d, 0, "copy")
            .env(name, value)
            .output()
            .unwrap()
            .status;
        assert!(!status.success());
    }
    assert!(
        !spawn_child(a, s, d, 0, "purge")
            .env("DOT_FIXTURE_TRANSFER_SOURCE_READ", token("33"))
            .output()
            .unwrap()
            .status
            .success()
    );
}

#[tokio::test]
async fn actual_capacity_verifier_and_purge_wrong_material_fail_closed() {
    let source = transfer_capable_router(&token("11"), &token("22"), &token("33")).unwrap();
    let dest = duovault_token_broker::fake_provider::transfer_capable_router_with_capacity(
        &token("44"),
        &token("55"),
        &token("66"),
        8,
    )
    .unwrap();
    let (s, st) = listen(source).await;
    let (d, dt) = listen(dest).await;
    let (b, bt) = listen(
        capacity_verifier_routes(CapacityVerifierConfig {
            provider: d,
            provider_write: token("44"),
            app_token: token("99"),
        })
        .unwrap(),
    )
    .await;
    let p = plan(b"opaque");
    assert_eq!(
        observe_transfer_capacity(b, &token("99"), p.destination.connection)
            .await
            .unwrap()
            .available_bytes,
        8
    );
    assert!(
        observe_transfer_capacity(b, &token("66"), p.destination.connection)
            .await
            .is_err()
    );
    // Capacity is the same actual enforcement bound as writes, not a
    // freely supplied observation; oversize write cannot materialize.
    assert_eq!(
        wire(
            d,
            "PUT",
            &path(p.destination),
            &token("44"),
            b"too much!",
            None
        )
        .await
        .0,
        503
    );
    assert_eq!(
        object_state(d, p.destination, &token("44")).await,
        "unknown"
    );
    assert_eq!(
        wire(
            d,
            "PUT",
            &path(p.destination),
            &token("44"),
            b"opaque",
            None
        )
        .await
        .0,
        201
    );
    assert_eq!(
        observe_transfer_capacity(b, &token("99"), p.destination.connection)
            .await
            .unwrap()
            .available_bytes,
        2
    );
    assert_eq!(
        wire(s, "PUT", &path(p.source), &token("11"), b"opaque", None)
            .await
            .0,
        201
    );
    let a = mock(p, 120);
    let (addr, at) = app(a.clone()).await;
    install_purge(&a, p, p.destination, PurgeKind::CancelledDestination);
    let wrong = LoopbackTransferPurgeWorker::new(TransferPurgeConfig {
        app: addr,
        source_provider: s,
        destination_provider: d,
        internal_token: token("77"),
        source_delete: token("22"),
        destination_delete: token("88"),
        worker: Uuid::new_v4(),
        after_verified_delay: Duration::ZERO,
    })
    .unwrap();
    assert!(wrong.purge_step().await.is_err());
    assert!(!a.lock().unwrap().purged);
    assert_eq!(
        object_state(d, p.destination, &token("44")).await,
        "complete"
    );
    assert_eq!(object_state(s, p.source, &token("11")).await, "complete");
    bt.abort();
    at.abort();
    st.abort();
    dt.abort();
}
