#![cfg(feature = "dev-lifecycle-worker")]
#![allow(clippy::unwrap_used)]
//! Actual TCP provider/worker app-verifier mock and process interruption
//! controls. SQL claim CAS and lifecycle eligibility are independently tested
//! in the app's PG17 integration, not inferred from this in-memory mock.
use axum::{
    Json, Router,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
};
use duovault_token_broker::{
    fake_lifecycle_worker::{
        DefinitiveFailureReceipt, DeleteClaim, DeletionAttempt, FailureKind, LifecycleCall,
        LoopbackCleanupWorker, LoopbackWorkerConfig, StepOutcome,
    },
    fake_provider,
    fake_upload_broker::Scope,
};
use std::{
    io::{BufRead, BufReader},
    net::SocketAddr,
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex, mpsc},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};
use uuid::Uuid;

fn now() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap()
}
fn token(ch: &str) -> String {
    ch.repeat(32)
}
fn auth(headers: &HeaderMap, token: &str) -> bool {
    let mut values = headers.get_all("authorization").iter();
    values
        .next()
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        == Some(token)
        && values.next().is_none()
}
async fn listen(router: Router) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    (
        addr,
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() }),
    )
}
async fn http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    token: &str,
    body: &[u8],
) -> (u16, Vec<u8>) {
    tokio::time::timeout(Duration::from_secs(5),async{
        let mut socket=TcpStream::connect(addr).await.unwrap();
        let mut request=format!("{method} {path} HTTP/1.1\r\nHost: fixture\r\nAuthorization: Bearer {token}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len()).into_bytes();request.extend_from_slice(body);
        socket.write_all(&request).await.unwrap();let mut wire=Vec::new();socket.take(16384).read_to_end(&mut wire).await.unwrap();
        let cut=wire.windows(4).position(|w|w==b"\r\n\r\n").unwrap();let head=std::str::from_utf8(&wire[..cut]).unwrap();
        (head.split_whitespace().nth(1).unwrap().parse().unwrap(),wire[cut+4..].to_vec())
    }).await.unwrap()
}
async fn seed(provider: SocketAddr, connection: Uuid, object: Uuid, multipart: bool) {
    let mut path = format!("/internal/fake/v1/objects/{connection}/{object}");
    if multipart {
        path.push_str("/parts/0");
    }
    let (status, _) = http(provider, "PUT", &path, &token("11"), b"opaque bytes").await;
    assert_eq!(status, 201);
}
async fn verification(provider: SocketAddr, connection: Uuid, object: Uuid) -> String {
    let p = format!("/internal/fake/v1/objects/{connection}/{object}/verification");
    let (status, body) = http(provider, "GET", &p, &token("22"), &[]).await;
    assert_eq!(status, 200);
    serde_json::from_slice::<serde_json::Value>(&body).unwrap()["state"]
        .as_str()
        .unwrap()
        .to_owned()
}
fn scope() -> Scope {
    let owner = Uuid::new_v4();
    Scope {
        space: Uuid::new_v4(),
        owner,
        connection: Uuid::new_v4(),
        connection_owner: owner,
    }
}
#[derive(Clone, Copy)]
enum Mode {
    Normal,
    DenyResolve,
    SwapObject,
    SwapFence,
    SwapOwner,
    DenyComplete,
}
struct Job {
    object: Uuid,
    scope: Scope,
    orphan: bool,
    episode: Option<Uuid>,
    assigned: Option<(Uuid, DeleteClaim)>,
    fence: u64,
    done: bool,
}
impl Job {
    fn new(object: Uuid, scope: Scope, orphan: bool) -> Self {
        Self {
            object,
            scope,
            orphan,
            episode: None,
            assigned: None,
            fence: 0,
            done: false,
        }
    }
}
struct AppState {
    jobs: Vec<Job>,
    events: Vec<&'static str>,
}
struct App {
    token: String,
    ttl: i64,
    mode: Mode,
    state: Mutex<AppState>,
}
impl App {
    fn new(jobs: Vec<Job>, ttl: i64, mode: Mode) -> Arc<Self> {
        Arc::new(Self {
            token: token("33"),
            ttl,
            mode,
            state: Mutex::new(AppState {
                jobs,
                events: vec![],
            }),
        })
    }
    fn completed(&self) -> usize {
        self.state
            .lock()
            .unwrap()
            .jobs
            .iter()
            .filter(|j| j.done)
            .count()
    }
}
async fn app_call(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Json(call): Json<LifecycleCall>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    if !auth(&headers, &app.token) {
        return Err(StatusCode::NOT_FOUND);
    }
    let mut state = app.state.lock().unwrap();
    match call {
        LifecycleCall::Claim { worker } => {
            state.events.push("claim");
            if worker.is_nil() {
                return Err(StatusCode::NOT_FOUND);
            }
            let Some(job) = state
                .jobs
                .iter_mut()
                .find(|j| !j.done && j.assigned.is_none_or(|(_, c)| c.deadline <= now()))
            else {
                return Ok(Json(serde_json::Value::Null));
            };
            job.fence += 1;
            let claim = DeleteClaim {
                claim: Uuid::new_v4(),
                fence: job.fence,
                deadline: now() + app.ttl,
                object: job.object,
                scope: job.scope,
                orphan: job.orphan,
                episode: job.episode,
            };
            job.assigned = Some((worker, claim));
            Ok(Json(serde_json::to_value(claim).unwrap()))
        }
        LifecycleCall::ReportDefinitiveFailure { .. } => {
            state.events.push("failure");
            Err(StatusCode::NOT_FOUND)
        }
        LifecycleCall::Resolve {
            worker,
            claim,
            fence,
        } => {
            state.events.push("resolve");
            if matches!(app.mode, Mode::DenyResolve) {
                return Err(StatusCode::NOT_FOUND);
            }
            let (_, mut c) = state
                .jobs
                .iter()
                .filter(|j| !j.done)
                .filter_map(|j| j.assigned)
                .find(|(w, c)| {
                    *w == worker && c.claim == claim && c.fence == fence && c.deadline > now()
                })
                .ok_or(StatusCode::NOT_FOUND)?;
            match app.mode {
                Mode::SwapObject => c.object = Uuid::new_v4(),
                Mode::SwapFence => c.fence += 1,
                Mode::SwapOwner => {}
                _ => {}
            }
            Ok(Json(serde_json::to_value(c).unwrap()))
        }
        LifecycleCall::Complete {
            worker,
            claim,
            fence,
            object,
        } => {
            state.events.push("complete");
            if matches!(app.mode, Mode::DenyComplete) {
                return Err(StatusCode::NOT_FOUND);
            }
            let job = state
                .jobs
                .iter_mut()
                .find(|j| {
                    !j.done
                        && j.assigned.is_some_and(|(w, c)| {
                            w == worker
                                && c.claim == claim
                                && c.fence == fence
                                && c.object == object
                                && c.deadline > now()
                        })
                })
                .ok_or(StatusCode::NOT_FOUND)?;
            job.done = true;
            Ok(Json(serde_json::Value::Null))
        }
    }
}
async fn fixture_app(app: Arc<App>) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    listen(
        Router::new()
            .route("/internal/dev/lifecycle-worker", post(app_call))
            .with_state(app),
    )
    .await
}
fn worker(
    app: SocketAddr,
    provider: SocketAddr,
    id: Uuid,
    delete_token: String,
) -> LoopbackCleanupWorker {
    LoopbackCleanupWorker::new(LoopbackWorkerConfig {
        app,
        provider,
        internal_token: token("33"),
        provider_delete: delete_token,
        worker: id,
        after_verified_delay: Duration::ZERO,
    })
    .unwrap()
}

#[tokio::test]
async fn actual_provider_registered_and_orphan_verified_exact_no_side_effect_unrelated() {
    let (provider, provider_task) =
        listen(fake_provider::router(&token("11"), &token("22")).unwrap()).await;
    let scope = scope();
    let registered = Uuid::new_v4();
    let orphan = Uuid::new_v4();
    let unrelated = Uuid::new_v4();
    let missing = Uuid::new_v4();
    seed(provider, scope.connection, registered, false).await;
    seed(provider, scope.connection, orphan, true).await;
    seed(provider, scope.connection, unrelated, false).await;
    assert_eq!(
        verification(provider, scope.connection, missing).await,
        "unknown"
    );
    let path = format!(
        "/internal/fake/v1/objects/{}/{registered}/verification",
        scope.connection
    );
    let (denied, bytes) = http(provider, "GET", &path, &token("11"), &[]).await;
    assert_eq!(denied, 404);
    assert!(bytes.is_empty());
    let app = App::new(
        vec![
            Job::new(registered, scope, false),
            Job::new(orphan, scope, true),
        ],
        120,
        Mode::Normal,
    );
    let (app_addr, app_task) = fixture_app(app.clone()).await;
    let worker = worker(app_addr, provider, Uuid::new_v4(), token("22"));
    assert_eq!(worker.step().await.unwrap(), StepOutcome::Completed);
    assert_eq!(worker.step().await.unwrap(), StepOutcome::Completed);
    assert_eq!(worker.step().await.unwrap(), StepOutcome::Idle);
    assert_eq!(app.completed(), 2);
    assert_eq!(
        app.state.lock().unwrap().events,
        [
            "claim", "resolve", "complete", "claim", "resolve", "complete", "claim"
        ]
    );
    assert_eq!(
        verification(provider, scope.connection, registered).await,
        "absent"
    );
    assert_eq!(
        verification(provider, scope.connection, orphan).await,
        "absent"
    );
    assert_eq!(
        verification(provider, scope.connection, unrelated).await,
        "present"
    );
    assert_eq!(
        verification(provider, scope.connection, missing).await,
        "unknown"
    );
    // Permanent fake-provider tombstone even after partially uploaded object purge.
    let path = format!(
        "/internal/fake/v1/objects/{}/{orphan}/parts/1",
        scope.connection
    );
    assert_eq!(
        http(provider, "PUT", &path, &token("11"), b"new").await.0,
        409
    );
    app_task.abort();
    provider_task.abort();
}
#[tokio::test]
async fn resolve_denied_mutated_claim_bad_scope_and_wrong_token_never_complete() {
    let (provider, p) = listen(fake_provider::router(&token("11"), &token("22")).unwrap()).await;
    for mode in [
        Mode::DenyResolve,
        Mode::SwapObject,
        Mode::SwapFence,
        Mode::SwapOwner,
        Mode::Normal,
    ] {
        let mut scope = scope();
        let object = Uuid::new_v4();
        seed(provider, scope.connection, object, false).await;
        if matches!(mode, Mode::SwapOwner) {
            scope.connection_owner = Uuid::new_v4();
        }
        let app = App::new(vec![Job::new(object, scope, false)], 120, mode);
        let (addr, a) = fixture_app(app.clone()).await;
        let delete_token = if matches!(mode, Mode::Normal) {
            token("44")
        } else {
            token("22")
        };
        assert!(
            worker(addr, provider, Uuid::new_v4(), delete_token)
                .step()
                .await
                .is_err()
        );
        assert_eq!(app.completed(), 0);
        assert_eq!(app.state.lock().unwrap().events, ["claim", "resolve"]);
        assert_eq!(
            verification(provider, scope.connection, object).await,
            "present"
        );
        a.abort();
    }
    p.abort();
}

#[derive(Clone, Copy)]
enum Ambiguity {
    DeleteError,
    Missing404,
    Present,
    Unknown,
    WrongObject,
    Malformed,
    Unauthorized,
}
#[derive(Clone)]
struct AmbiguousProvider {
    mode: Ambiguity,
    seen: Arc<Mutex<Vec<&'static str>>>,
}
async fn ambiguous_delete(State(p): State<AmbiguousProvider>) -> StatusCode {
    p.seen.lock().unwrap().push("delete");
    if matches!(p.mode, Ambiguity::DeleteError) {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        StatusCode::NO_CONTENT
    }
}
async fn ambiguous_verify(
    State(p): State<AmbiguousProvider>,
    Path((connection, object)): Path<(Uuid, Uuid)>,
) -> Response {
    p.seen.lock().unwrap().push("verify");
    match p.mode{
        Ambiguity::DeleteError=>StatusCode::NOT_FOUND.into_response(),
        Ambiguity::Missing404=>StatusCode::NOT_FOUND.into_response(),
        Ambiguity::Unauthorized=>StatusCode::UNAUTHORIZED.into_response(),
        Ambiguity::Malformed=>Json(serde_json::json!({"state":"absent"})).into_response(),
        mode=>Json(serde_json::json!({"state":match mode{Ambiguity::Present=>"present",Ambiguity::Unknown=>"unknown",_=>"absent"},"connection":connection,"object":if matches!(mode,Ambiguity::WrongObject){Uuid::new_v4()}else{object}})).into_response(),
    }
}
#[tokio::test]
async fn ambiguous_provider_delete_or_absence_never_reports_complete() {
    for mode in [
        Ambiguity::DeleteError,
        Ambiguity::Missing404,
        Ambiguity::Present,
        Ambiguity::Unknown,
        Ambiguity::WrongObject,
        Ambiguity::Malformed,
        Ambiguity::Unauthorized,
    ] {
        let scope = scope();
        let object = Uuid::new_v4();
        let app = App::new(vec![Job::new(object, scope, false)], 120, Mode::Normal);
        let (addr, a) = fixture_app(app.clone()).await;
        let seen = Arc::new(Mutex::new(Vec::new()));
        let router = Router::new()
            .route(
                "/internal/fake/v1/objects/{connection}/{object}",
                delete(ambiguous_delete),
            )
            .route(
                "/internal/fake/v1/objects/{connection}/{object}/verification",
                get(ambiguous_verify),
            )
            .with_state(AmbiguousProvider {
                mode,
                seen: seen.clone(),
            });
        let (provider, p) = listen(router).await;
        assert!(
            worker(addr, provider, Uuid::new_v4(), token("22"))
                .step()
                .await
                .is_err()
        );
        assert_eq!(app.completed(), 0);
        assert_eq!(app.state.lock().unwrap().events, ["claim", "resolve"]);
        if matches!(mode, Ambiguity::DeleteError) {
            assert_eq!(*seen.lock().unwrap(), ["delete"]);
        } else {
            assert_eq!(*seen.lock().unwrap(), ["delete", "verify"]);
        }
        a.abort();
        p.abort();
    }
}
#[tokio::test]
async fn stale_complete_denied_even_if_provider_absence_verified() {
    let (provider, p) = listen(fake_provider::router(&token("11"), &token("22")).unwrap()).await;
    let scope = scope();
    let object = Uuid::new_v4();
    seed(provider, scope.connection, object, false).await;
    let app = App::new(
        vec![Job::new(object, scope, false)],
        120,
        Mode::DenyComplete,
    );
    let (addr, a) = fixture_app(app.clone()).await;
    assert!(
        worker(addr, provider, Uuid::new_v4(), token("22"))
            .step()
            .await
            .is_err()
    );
    assert_eq!(
        verification(provider, scope.connection, object).await,
        "absent"
    );
    assert_eq!(app.completed(), 0);
    assert_eq!(
        app.state.lock().unwrap().events,
        ["claim", "resolve", "complete"]
    );
    a.abort();
    p.abort();
}

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn command(app: SocketAddr, provider: SocketAddr, worker: Uuid, delay: u64) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_duovault-dev-lifecycle-worker"));
    c.env_clear()
        .env("APP_ENV", "dev")
        .env("DOT_FIXTURE_LIFECYCLE_WORKER", "1")
        .env("DOT_FIXTURE_LIFECYCLE_APP_ADDR", app.to_string())
        .env("DOT_FIXTURE_LIFECYCLE_PROVIDER_ADDR", provider.to_string())
        .env("DOT_FIXTURE_LIFECYCLE_INTERNAL_TOKEN", token("33"))
        .env("DOT_FIXTURE_LIFECYCLE_DELETE_TOKEN", token("22"))
        .env("DOT_FIXTURE_LIFECYCLE_WORKER_ID", worker.to_string())
        .env(
            "DOT_FIXTURE_LIFECYCLE_AFTER_VERIFY_DELAY_MS",
            delay.to_string(),
        )
        .env("DOT_FIXTURE_LIFECYCLE_MAX_STEPS", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    c
}
fn wait_child(child: &mut ChildGuard) -> bool {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            return status.success();
        }
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(10));
    }
}
#[test]
fn actual_child_refuses_production_staging_no_opt_in_non_loopback_and_db_or_provider_write_env() {
    let app = "127.0.0.1:12345".parse().unwrap();
    let provider = "127.0.0.1:12346".parse().unwrap();
    let id = Uuid::new_v4();
    for mode in ["production", "staging"] {
        let mut c = command(app, provider, id, 0);
        c.env("APP_ENV", mode);
        assert!(!wait_child(&mut ChildGuard(c.spawn().unwrap())));
    }
    for (name, value) in [
        ("DOT_FIXTURE_LIFECYCLE_WORKER", "0"),
        ("DOT_FIXTURE_LIFECYCLE_APP_ADDR", "http://example.test:1234"),
        ("DOT_FIXTURE_LIFECYCLE_PROVIDER_ADDR", "192.0.2.1:1234"),
        ("DATABASE_URL", "fixture-forbidden"),
        ("DUETVAULT_TEST_PG17_ADMIN_URL", "fixture-forbidden"),
        ("DEV_FAKE_PROVIDER_WRITE_TOKEN", "fixture-forbidden"),
    ] {
        let mut c = command(app, provider, id, 0);
        c.env(name, value);
        assert!(!wait_child(&mut ChildGuard(c.spawn().unwrap())));
    }
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_child_sigkill_after_verified_absence_then_restart_after_mock_expiry_exact_once() {
    let (provider, p) = listen(fake_provider::router(&token("11"), &token("22")).unwrap()).await;
    let scope = scope();
    let object = Uuid::new_v4();
    seed(provider, scope.connection, object, false).await;
    let app = App::new(vec![Job::new(object, scope, false)], 5, Mode::Normal);
    let (addr, a) = fixture_app(app.clone()).await;
    let mut child = ChildGuard(
        command(addr, provider, Uuid::new_v4(), 30_000)
            .spawn()
            .unwrap(),
    );
    let stdout = child.0.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    let reader = thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            let Ok(line) = line else {
                break;
            };
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    // Actual child stdout marker happens after authenticated DELETE/status
    // but before the deliberately delayed Complete transaction.
    let marker = tokio::task::spawn_blocking(move || {
        loop {
            let line = rx.recv_timeout(Duration::from_secs(3)).unwrap();
            if line == "fixture provider verified absence" {
                break line;
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(marker, "fixture provider verified absence");
    child.0.kill().unwrap();
    assert!(!child.0.wait().unwrap().success());
    reader.join().unwrap();
    assert_eq!(
        verification(provider, scope.connection, object).await,
        "absent"
    );
    assert_eq!(app.completed(), 0);
    let old = app.state.lock().unwrap().jobs[0].assigned.unwrap().1;
    assert_eq!(old.fence, 1);
    // Immediate restart cannot take the live claim (returns Idle).
    let mut before = ChildGuard(command(addr, provider, Uuid::new_v4(), 0).spawn().unwrap());
    assert!(wait_child(&mut before));
    assert_eq!(app.completed(), 0);
    assert_eq!(app.state.lock().unwrap().jobs[0].fence, 1);
    // Real time expiry in the mock, not a local worker refund. App PG17 test
    // separately demonstrates durable SQL expiry/fence rather than this in-memory row.
    while now() < old.deadline {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let mut next = ChildGuard(command(addr, provider, Uuid::new_v4(), 0).spawn().unwrap());
    assert!(wait_child(&mut next));
    assert_eq!(app.completed(), 1);
    assert_eq!(app.state.lock().unwrap().jobs[0].fence, 2);
    assert_eq!(
        verification(provider, scope.connection, object).await,
        "absent"
    );
    let state = app.state.lock().unwrap();
    assert_eq!(state.events.iter().filter(|e| **e == "complete").count(), 1);
    drop(state);
    a.abort();
    p.abort();
}

#[derive(Clone, Copy)]
enum FailureAmbiguity {
    Missing,
    Unavailable,
    Malformed,
    WrongAttempt,
    VerifyMissing,
    VerifyWrong,
}
#[derive(Clone)]
struct FailureMock {
    mode: FailureAmbiguity,
    receipt: Arc<Mutex<Option<DefinitiveFailureReceipt>>>,
}
async fn failure_attempt(
    State(p): State<FailureMock>,
    Json(mut attempt): Json<DeletionAttempt>,
) -> Response {
    match p.mode {
        FailureAmbiguity::Missing => StatusCode::NOT_FOUND.into_response(),
        FailureAmbiguity::Unavailable => StatusCode::SERVICE_UNAVAILABLE.into_response(),
        FailureAmbiguity::Malformed => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({"kind":"definitive_failure"})),
        )
            .into_response(),
        _ => {
            if matches!(p.mode, FailureAmbiguity::WrongAttempt) {
                attempt.claim = Uuid::new_v4()
            }
            let receipt = DefinitiveFailureReceipt {
                receipt_id: Uuid::new_v4(),
                kind: FailureKind::DefinitiveFailure,
                attempt,
            };
            *p.receipt.lock().unwrap() = Some(receipt);
            (StatusCode::UNPROCESSABLE_ENTITY, Json(receipt)).into_response()
        }
    }
}
async fn failure_verify(State(p): State<FailureMock>) -> Response {
    match p.mode {
        FailureAmbiguity::VerifyWrong => {
            let mut receipt = p.receipt.lock().unwrap().unwrap();
            receipt.attempt.object = Uuid::new_v4();
            Json(receipt).into_response()
        }
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}
#[tokio::test]
async fn generic_or_unverified_explicit_failure_never_reports_definitive_or_complete() {
    for mode in [
        FailureAmbiguity::Missing,
        FailureAmbiguity::Unavailable,
        FailureAmbiguity::Malformed,
        FailureAmbiguity::WrongAttempt,
        FailureAmbiguity::VerifyMissing,
        FailureAmbiguity::VerifyWrong,
    ] {
        let scope = scope();
        let mut job = Job::new(Uuid::new_v4(), scope, false);
        job.episode = Some(Uuid::new_v4());
        let app = App::new(vec![job], 120, Mode::Normal);
        let (addr, a) = fixture_app(app.clone()).await;
        let provider = Router::new()
            .route(
                "/internal/fake/v1/objects/{connection}/{object}/lifecycle-attempt",
                post(failure_attempt),
            )
            .route(
                "/internal/fake/v1/objects/{connection}/{object}/lifecycle-failure/{receipt}",
                get(failure_verify),
            )
            .with_state(FailureMock {
                mode,
                receipt: Arc::new(Mutex::new(None)),
            });
        let (p, pt) = listen(provider).await;
        assert!(
            worker(addr, p, Uuid::new_v4(), token("22"))
                .step()
                .await
                .is_err()
        );
        assert_eq!(app.state.lock().unwrap().events, ["claim", "resolve"]);
        assert_eq!(app.completed(), 0);
        a.abort();
        pt.abort();
    }
    // Real refused loopback connection is ambiguous too, never definitive.
    let scope = scope();
    let mut job = Job::new(Uuid::new_v4(), scope, false);
    job.episode = Some(Uuid::new_v4());
    let app = App::new(vec![job], 120, Mode::Normal);
    let (addr, a) = fixture_app(app.clone()).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let absent = listener.local_addr().unwrap();
    drop(listener);
    assert!(
        worker(addr, absent, Uuid::new_v4(), token("22"))
            .step()
            .await
            .is_err()
    );
    assert_eq!(app.state.lock().unwrap().events, ["claim", "resolve"]);
    a.abort();
}
