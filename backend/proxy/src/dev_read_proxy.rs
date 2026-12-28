//! Explicit dev-only fixture proxy. Real TCP to app and broker, neither DB
//! credentials nor provider URL/token. Client can submit only opaque fixture
//! ticket/challenge/proof plus exact range. No real PoP or crypto asserted.
//!
//! Demand-driven body: app consume must commit before any byte; at most
//! one <=1 MiB chunk is buffered. Each chunk obtains app permit, reads via
//! broker (broker claims this permit), and performs separate app Egress
//! CAS just before yielding bytes. App validates current Locked/account/
//! session/deadline at Egress; no cached grant. We cannot retract bytes
//! already authorized and buffered by OS/TLS/network, and do not claim
//! exact delivery/production stream cutoff. No body on denied consume;
//! partial failure terminates binary stream, never appends an error JSON.
use axum::{
    Router,
    body::{Body, Bytes, to_bytes},
    extract::{Path, Request, State},
    http::{HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
};
use futures_util::stream;
use serde::{Deserialize, Serialize};
use std::{
    io,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::Instant,
};
use uuid::Uuid;

const DENY: StatusCode = StatusCode::NOT_FOUND;
const MAX_CHUNK: u64 = 1024 * 1024;
const MAX_RANGE: u64 = 64 * 1024 * 1024;
const MAX_TTL: Duration = Duration::from_secs(90);
const MAX_INTERNAL: u64 = 8192;
const MAX_HEADERS: usize = 8192;
const TIMEOUT: Duration = Duration::from_secs(8);

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadRequest {
    pub challenge: Uuid,
    pub proof: [u8; 32],
    pub start: u64,
    pub len: u64,
}
#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum InternalCall {
    Consume {
        ticket: Uuid,
        challenge: Uuid,
        proof: [u8; 32],
        start: u64,
        len: u64,
    },
    Permit {
        ticket: Uuid,
        max_bytes: u64,
    },
    Egress {
        permit: Uuid,
        len: u64,
    },
    Finish {
        ticket: Uuid,
        completed: bool,
    },
}
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsumeFacts {
    pub ticket: Uuid,
    pub deadline: i64,
    pub total: u64,
}
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PermitFacts {
    pub permit: Uuid,
    pub len: u64,
    pub deadline: i64,
}

/// The optional delay is only for explicit loopback race/expiry tests.
/// No request field can set delay, endpoint, or chunk size.
pub struct LoopbackReadConfig {
    pub app: SocketAddr,
    pub broker: SocketAddr,
    pub internal_token: String,
    pub client_token: String,
    pub broker_token: String,
    pub chunk_delay: Duration,
}
struct Proxy {
    app: SocketAddr,
    broker: SocketAddr,
    internal_token: String,
    client_token: String,
    broker_token: String,
    chunk_delay: Duration,
}
fn valid(token: &str) -> bool {
    token.len() == 64
        && token
            .bytes()
            .all(|c| c.is_ascii_digit() || matches!(c, b'a'..=b'f'))
}
fn auth(headers: &HeaderMap, token: &str) -> bool {
    let mut values = headers.get_all("authorization").iter();
    values
        .next()
        .and_then(|v| v.as_bytes().strip_prefix(b"Bearer "))
        .is_some_and(|v| v.len() == token.len() && bool::from(v.ct_eq(token.as_bytes())))
        && values.next().is_none()
}
fn now_remaining(deadline: i64) -> Result<Duration, StatusCode> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| DENY)?;
    let expiry = Duration::from_secs(u64::try_from(deadline).map_err(|_| DENY)?);
    expiry.checked_sub(now).filter(|v| !v.is_zero()).ok_or(DENY)
}

struct WireReply {
    code: u16,
    content_type: Option<String>,
    range_start: Option<u64>,
    body: Vec<u8>,
}
/// Bounded, no redirect, no transfer or content encoding. Every call goes
/// to a configured loopback address, with fixed route literals; no caller
/// URI, HTTP header, audience or host is forwarded to either service.
async fn exchange(
    addr: SocketAddr,
    head: &str,
    body: &[u8],
    max: u64,
    budget: Duration,
) -> Result<WireReply, StatusCode> {
    if !addr.ip().is_loopback() || budget.is_zero() {
        return Err(DENY);
    }
    let cap = max
        .checked_add(u64::try_from(MAX_HEADERS).map_err(|_| DENY)?)
        .ok_or(DENY)?;
    tokio::time::timeout(TIMEOUT.min(budget), async {
        let mut socket = TcpStream::connect(addr).await.map_err(|_| DENY)?;
        socket.write_all(head.as_bytes()).await.map_err(|_| DENY)?;
        socket.write_all(body).await.map_err(|_| DENY)?;
        let mut wire = Vec::new();
        socket
            .take(cap + 1)
            .read_to_end(&mut wire)
            .await
            .map_err(|_| DENY)?;
        if u64::try_from(wire.len()).map_err(|_| DENY)? > cap {
            return Err(DENY);
        }
        let cut = wire.windows(4).position(|w| w == b"\r\n\r\n").ok_or(DENY)?;
        if cut > MAX_HEADERS {
            return Err(DENY);
        }
        let head = std::str::from_utf8(&wire[..cut]).map_err(|_| DENY)?;
        let mut lines = head.split("\r\n");
        let code = lines
            .next()
            .ok_or(DENY)?
            .strip_prefix("HTTP/1.1 ")
            .ok_or(DENY)?
            .split_once(' ')
            .ok_or(DENY)?
            .0
            .parse::<u16>()
            .map_err(|_| DENY)?;
        let mut size = None;
        let mut content_type = None;
        let mut range_start = None;
        for line in lines {
            let (name, value) = line.split_once(':').ok_or(DENY)?;
            if name.eq_ignore_ascii_case("transfer-encoding")
                || name.eq_ignore_ascii_case("content-encoding")
            {
                return Err(DENY);
            }
            if name.eq_ignore_ascii_case("content-length") {
                if size.is_some() {
                    return Err(DENY);
                }
                size = Some(value.trim().parse::<usize>().map_err(|_| DENY)?);
            } else if name.eq_ignore_ascii_case("content-type") {
                if content_type.is_some() {
                    return Err(DENY);
                }
                content_type = Some(value.trim().to_owned());
            } else if name.eq_ignore_ascii_case("x-fixture-range-start") {
                if range_start.is_some() {
                    return Err(DENY);
                }
                range_start = Some(value.trim().parse::<u64>().map_err(|_| DENY)?);
            }
        }
        let payload = wire.get(cut + 4..).ok_or(DENY)?;
        if size != Some(payload.len()) || u64::try_from(payload.len()).map_err(|_| DENY)? > max {
            return Err(DENY);
        }
        Ok(WireReply {
            code,
            content_type,
            range_start,
            body: payload.to_vec(),
        })
    })
    .await
    .map_err(|_| DENY)?
}
impl Proxy {
    async fn call<T: serde::de::DeserializeOwned>(
        &self,
        call: InternalCall,
        budget: Duration,
    ) -> Result<T, StatusCode> {
        let body = serde_json::to_vec(&call).map_err(|_| DENY)?;
        let head = format!(
            "POST /internal/dev/read HTTP/1.1\r\nHost: fixture-app\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.internal_token,
            body.len()
        );
        let reply = exchange(self.app, &head, &body, MAX_INTERNAL, budget).await?;
        if reply.code != 200 {
            return Err(DENY);
        }
        serde_json::from_slice(&reply.body).map_err(|_| DENY)
    }
    async fn fetch(
        &self,
        permit: Uuid,
        start: u64,
        len: u64,
        budget: Duration,
    ) -> Result<Bytes, StatusCode> {
        let head = format!(
            "POST /internal/dev/read/{permit} HTTP/1.1\r\nHost: fixture-broker\r\nAuthorization: Bearer {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            self.broker_token
        );
        let reply = exchange(self.broker, &head, &[], len, budget).await?;
        if reply.code != 200
            || reply.content_type.as_deref() != Some("application/octet-stream")
            || reply.range_start != Some(start)
            || u64::try_from(reply.body.len()).map_err(|_| DENY)? != len
        {
            return Err(DENY);
        }
        Ok(Bytes::from(reply.body))
    }
    async fn finish(&self, ticket: Uuid, completed: bool) {
        // Never retry or refund. If app is unavailable after proxy failure,
        // durable slot is released only by its deadline/expiry path.
        let _: Result<(), _> = self
            .call(InternalCall::Finish { ticket, completed }, TIMEOUT)
            .await;
    }
}

struct Transfer {
    proxy: Arc<Proxy>,
    ticket: Uuid,
    deadline: i64,
    monotonic: Instant,
    next: u64,
    remaining: u64,
    finished: bool,
}
impl Transfer {
    fn budget(&self) -> Result<Duration, StatusCode> {
        let budget = now_remaining(self.deadline)?
            .min(self.monotonic.saturating_duration_since(Instant::now()));
        if budget.is_zero() {
            Err(DENY)
        } else {
            Ok(budget)
        }
    }
    async fn chunk(&mut self) -> Result<Bytes, StatusCode> {
        let budget = self.budget()?;
        if !self.proxy.chunk_delay.is_zero() {
            tokio::time::timeout(budget, tokio::time::sleep(self.proxy.chunk_delay))
                .await
                .map_err(|_| DENY)?;
        }
        let max = self.remaining.min(MAX_CHUNK);
        if max == 0 {
            return Err(DENY);
        }
        let facts: PermitFacts = self
            .proxy
            .call(
                InternalCall::Permit {
                    ticket: self.ticket,
                    max_bytes: max,
                },
                self.budget()?,
            )
            .await?;
        if facts.permit.is_nil()
            || facts.len == 0
            || facts.len > max
            || facts.deadline != self.deadline
        {
            return Err(DENY);
        }
        let bytes = self
            .proxy
            .fetch(facts.permit, self.next, facts.len, self.budget()?)
            .await?;
        // Provider response may take time. Revalidate online immediately
        // before handing actual bytes to the socket, not simply at consume
        // or the earlier permit. App owns one-use CAS and durable accounting.
        self.proxy
            .call::<()>(
                InternalCall::Egress {
                    permit: facts.permit,
                    len: facts.len,
                },
                self.budget()?,
            )
            .await?;
        self.budget()?;
        self.next = self.next.checked_add(facts.len).ok_or(DENY)?;
        self.remaining = self.remaining.checked_sub(facts.len).ok_or(DENY)?;
        Ok(bytes)
    }
    fn schedule_finish(&mut self, completed: bool) {
        if self.finished {
            return;
        }
        self.finished = true;
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let proxy = self.proxy.clone();
            let ticket = self.ticket;
            // Detach one best-effort terminal report on body drop; killing
            // process before this leaves outstanding until durable expiry.
            handle.spawn(async move {
                proxy.finish(ticket, completed).await;
            });
        }
    }
}
impl Drop for Transfer {
    fn drop(&mut self) {
        // Hyper may stop polling once Content-Length bytes were yielded.
        // Mark completed if whole range was authorized/yielded, conservative
        // accounting even if last bytes were only buffered by the socket.
        self.schedule_finish(self.remaining == 0);
    }
}

async fn read(
    State(p): State<Arc<Proxy>>,
    Path(raw): Path<String>,
    request: Request,
) -> Result<Response, StatusCode> {
    if !auth(request.headers(), &p.client_token) {
        return Err(DENY);
    }
    let ticket = Uuid::parse_str(&raw)
        .ok()
        .filter(|v| !v.is_nil())
        .ok_or(DENY)?;
    let body = tokio::time::timeout(TIMEOUT, to_bytes(request.into_body(), 4096))
        .await
        .map_err(|_| DENY)?
        .map_err(|_| DENY)?;
    let want: ReadRequest = serde_json::from_slice(&body).map_err(|_| DENY)?;
    if want.challenge.is_nil()
        || want.len == 0
        || want.len > MAX_RANGE
        || want.start.checked_add(want.len).is_none()
    {
        return Err(DENY);
    }
    let got: ConsumeFacts = p
        .call(
            InternalCall::Consume {
                ticket,
                challenge: want.challenge,
                proof: want.proof,
                start: want.start,
                len: want.len,
            },
            TIMEOUT,
        )
        .await?;
    // Check server consume response before creating any byte stream. Never
    // turn malformed responses into local permissions.
    let budget = now_remaining(got.deadline);
    if got.ticket != ticket
        || got.total != want.len
        || budget.as_ref().map_or(true, |v| *v > MAX_TTL)
    {
        if got.ticket == ticket {
            p.finish(ticket, false).await;
        }
        return Err(DENY);
    }
    let monotonic = Instant::now().checked_add(budget?).ok_or(DENY)?;
    let transfer = Transfer {
        proxy: p,
        ticket,
        deadline: got.deadline,
        monotonic,
        next: want.start,
        remaining: got.total,
        finished: false,
    };
    let response_body = stream::unfold(transfer, |mut t| async move {
        if t.finished {
            return None;
        }
        if t.remaining == 0 {
            t.finished = true;
            t.proxy.finish(t.ticket, true).await;
            return None;
        }
        match t.chunk().await {
            Ok(bytes) => Some((Ok(bytes), t)),
            Err(_) => {
                t.schedule_finish(false);
                Some((Err(io::Error::other("read unavailable")), t))
            }
        }
    });
    let mut response = (StatusCode::OK, Body::from_stream(response_body)).into_response();
    response.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    response.headers_mut().insert(
        axum::http::header::CONTENT_LENGTH,
        HeaderValue::from_str(&got.total.to_string()).map_err(|_| DENY)?,
    );
    Ok(response)
}
async fn no_store(mut response: Response) -> Response {
    response.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    response
}

/// Construct only for explicit test harness listeners on loopback. The
/// normal executable never installs this fixture proof parser.
#[must_use]
pub fn loopback_read_routes(c: LoopbackReadConfig) -> Option<Router> {
    let tokens = [&c.internal_token, &c.client_token, &c.broker_token];
    if !c.app.ip().is_loopback()
        || !c.broker.ip().is_loopback()
        || c.app.port() == 0
        || c.broker.port() == 0
        || c.chunk_delay > Duration::from_secs(10)
        || tokens.iter().any(|v| !valid(v))
        || tokens
            .iter()
            .enumerate()
            .any(|(i, t)| tokens[..i].contains(t))
    {
        return None;
    }
    let state = Arc::new(Proxy {
        app: c.app,
        broker: c.broker,
        internal_token: c.internal_token,
        client_token: c.client_token,
        broker_token: c.broker_token,
        chunk_delay: c.chunk_delay,
    });
    Some(
        Router::new()
            .route("/v1/dev/read/{ticket}", post(read))
            .layer(axum::middleware::map_response(no_store))
            .with_state(state),
    )
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use axum::Json;
    use std::sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    };
    use tokio::sync::Notify;

    #[derive(Clone, Copy)]
    enum Mode {
        Normal,
        LockAfterFetch,
        WrongOffset,
        ShortChunk,
        Deadline,
        DeadlineAfterChunk,
    }
    struct Pending {
        permit: Uuid,
        start: u64,
        len: u64,
        fetched: bool,
    }
    #[derive(Default)]
    struct FixtureState {
        consumed: bool,
        served: u64,
        pending: Option<Pending>,
        events: Vec<&'static str>,
        finish: Option<bool>,
    }
    struct Fixture {
        app_token: String,
        broker_token: String,
        ticket: Uuid,
        want: ReadRequest,
        deadline: i64,
        mode: Mode,
        locked: AtomicBool,
        state: Mutex<FixtureState>,
        done: Notify,
    }
    impl Fixture {
        fn new(mode: Mode, len: u64) -> Arc<Self> {
            let ttl = match mode {
                Mode::Deadline => 1,
                Mode::DeadlineAfterChunk => 6,
                _ => 60,
            };
            let deadline = i64::try_from(
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_secs(),
            )
            .unwrap()
                + ttl;
            Arc::new(Self {
                app_token: "12".repeat(32),
                broker_token: "34".repeat(32),
                ticket: Uuid::new_v4(),
                want: ReadRequest {
                    challenge: Uuid::new_v4(),
                    proof: [0x42; 32],
                    start: 7,
                    len,
                },
                deadline,
                mode,
                locked: AtomicBool::new(false),
                state: Mutex::new(FixtureState::default()),
                done: Notify::new(),
            })
        }
        async fn wait_finish(&self) {
            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    let notified = self.done.notified();
                    if self.state.lock().unwrap().finish.is_some() {
                        break;
                    }
                    notified.await;
                }
            })
            .await
            .unwrap();
        }
    }
    fn pattern(start: u64, len: u64) -> Vec<u8> {
        (start..start + len)
            .map(|v| u8::try_from(v % 251).unwrap())
            .collect()
    }

    // Synthetic verifier mock used ONLY for transport unit tests. It checks
    // shape/order, not durable state, real PoP, membership or quota. Actual
    // PG17 fixture coverage belongs to the app integration runner.
    async fn app_read(
        State(app): State<Arc<Fixture>>,
        headers: HeaderMap,
        Json(call): Json<InternalCall>,
    ) -> Result<Json<serde_json::Value>, StatusCode> {
        if !auth(&headers, &app.app_token) {
            return Err(DENY);
        }
        let mut state = app.state.lock().unwrap();
        match call {
            InternalCall::Consume {
                ticket,
                challenge,
                proof,
                start,
                len,
            } => {
                if state.consumed
                    || ticket != app.ticket
                    || challenge != app.want.challenge
                    || proof != app.want.proof
                    || start != app.want.start
                    || len != app.want.len
                {
                    state.events.push("consume-denied");
                    return Err(DENY);
                }
                state.consumed = true;
                state.events.push("consume");
                Ok(Json(
                    serde_json::to_value(ConsumeFacts {
                        ticket,
                        deadline: app.deadline,
                        total: len,
                    })
                    .unwrap(),
                ))
            }
            InternalCall::Permit { ticket, max_bytes } => {
                if !state.consumed
                    || ticket != app.ticket
                    || state.finish.is_some()
                    || state.pending.is_some()
                    || app.locked.load(Ordering::SeqCst)
                    || max_bytes == 0
                    || max_bytes > MAX_CHUNK
                {
                    return Err(DENY);
                }
                now_remaining(app.deadline)?;
                let len = (app.want.len - state.served).min(max_bytes);
                if len == 0 {
                    return Err(DENY);
                }
                let permit = Uuid::new_v4();
                state.pending = Some(Pending {
                    permit,
                    start: app.want.start + state.served,
                    len,
                    fetched: false,
                });
                state.events.push("permit");
                Ok(Json(
                    serde_json::to_value(PermitFacts {
                        permit,
                        len,
                        deadline: app.deadline,
                    })
                    .unwrap(),
                ))
            }
            InternalCall::Egress { permit, len } => {
                if app.locked.load(Ordering::SeqCst) {
                    state.events.push("egress-denied");
                    return Err(DENY);
                }
                now_remaining(app.deadline)?;
                let Some(pending) = state.pending.take() else {
                    return Err(DENY);
                };
                if !pending.fetched || permit != pending.permit || len != pending.len {
                    return Err(DENY);
                }
                state.served += len;
                state.events.push("egress");
                Ok(Json(serde_json::Value::Null))
            }
            InternalCall::Finish { ticket, completed } => {
                if ticket != app.ticket || state.finish.is_some() {
                    return Err(DENY);
                }
                state.finish = Some(completed);
                state.events.push("finish");
                app.done.notify_waiters();
                Ok(Json(serde_json::Value::Null))
            }
        }
    }
    async fn broker_read(
        State(app): State<Arc<Fixture>>,
        Path(permit): Path<Uuid>,
        headers: HeaderMap,
    ) -> Result<Response, StatusCode> {
        if !auth(&headers, &app.broker_token) {
            return Err(DENY);
        }
        let mut state = app.state.lock().unwrap();
        let Some(p) = state.pending.as_mut() else {
            return Err(DENY);
        };
        if p.permit != permit || p.fetched {
            return Err(DENY);
        }
        p.fetched = true;
        let (start, len) = (p.start, p.len);
        state.events.push("broker");
        if matches!(app.mode, Mode::LockAfterFetch) {
            app.locked.store(true, Ordering::SeqCst);
        }
        let mut response = (
            StatusCode::OK,
            pattern(
                start,
                if matches!(app.mode, Mode::ShortChunk) {
                    len - 1
                } else {
                    len
                },
            ),
        )
            .into_response();
        response.headers_mut().insert(
            axum::http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
        let start = if matches!(app.mode, Mode::WrongOffset) {
            start + 1
        } else {
            start
        };
        response.headers_mut().insert(
            "x-fixture-range-start",
            HeaderValue::from_str(&start.to_string()).unwrap(),
        );
        Ok(response)
    }
    async fn listen(router: Router) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        (addr, task)
    }
    async fn fixture(
        mode: Mode,
        len: u64,
    ) -> (
        Arc<Fixture>,
        SocketAddr,
        String,
        Vec<tokio::task::JoinHandle<()>>,
    ) {
        let fixture = Fixture::new(mode, len);
        let (app, a) = listen(
            Router::new()
                .route("/internal/dev/read", post(app_read))
                .with_state(fixture.clone()),
        )
        .await;
        let (broker, b) = listen(
            Router::new()
                .route("/internal/dev/read/{permit}", post(broker_read))
                .with_state(fixture.clone()),
        )
        .await;
        let client_token = "56".repeat(32);
        let routes = loopback_read_routes(LoopbackReadConfig {
            app,
            broker,
            internal_token: fixture.app_token.clone(),
            client_token: client_token.clone(),
            broker_token: fixture.broker_token.clone(),
            chunk_delay: match mode {
                Mode::Deadline => Duration::from_secs(2),
                Mode::DeadlineAfterChunk => Duration::from_millis(3500),
                _ => Duration::ZERO,
            },
        })
        .unwrap();
        let (proxy, p) = listen(routes).await;
        (fixture, proxy, client_token, vec![a, b, p])
    }
    async fn read_http(
        addr: SocketAddr,
        token: &str,
        ticket: Uuid,
        want: ReadRequest,
    ) -> (Option<u16>, Vec<u8>) {
        tokio::time::timeout(Duration::from_secs(10),async{
            let mut socket=TcpStream::connect(addr).await.unwrap();
            let body=serde_json::to_vec(&want).unwrap();
            let mut request=format!("POST /v1/dev/read/{ticket} HTTP/1.1\r\nHost: fixture\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len()).into_bytes();
            request.extend_from_slice(&body);socket.write_all(&request).await.unwrap();
            let mut wire=Vec::new();
            let result=socket.take(MAX_RANGE+8193).read_to_end(&mut wire).await;
            // Hyper may reset before writing response headers if the first
            // body frame itself fails. Either way no ciphertext escaped.
            if let Err(e)=result { assert!(matches!(e.kind(),io::ErrorKind::ConnectionReset|io::ErrorKind::UnexpectedEof)); }
            if wire.is_empty(){return (None,Vec::new());}
            let cut=wire.windows(4).position(|w|w==b"\r\n\r\n").unwrap();
            let head=std::str::from_utf8(&wire[..cut]).unwrap();
            assert!(head.to_ascii_lowercase().contains("cache-control: no-store"));
            let status=head.split_whitespace().nth(1).unwrap().parse().unwrap();
            (Some(status),wire[cut+4..].to_vec())
        }).await.unwrap()
    }
    #[tokio::test]
    async fn real_tcp_proxy_demand_driven_exact_chunks_and_finish_once() {
        let (f, proxy, token, tasks) = fixture(Mode::Normal, 2 * MAX_CHUNK + 17).await;
        let wrong = read_http(proxy, &"78".repeat(32), f.ticket, f.want).await;
        assert_eq!(wrong, (Some(404), Vec::new()));
        assert!(f.state.lock().unwrap().events.is_empty());
        let mut bad = f.want;
        bad.proof = [1; 32];
        assert_eq!(
            read_http(proxy, &token, f.ticket, bad).await,
            (Some(404), Vec::new())
        );
        let reply = read_http(proxy, &token, f.ticket, f.want).await;
        assert_eq!(reply.0, Some(200));
        assert_eq!(reply.1, pattern(f.want.start, f.want.len));
        f.wait_finish().await;
        assert_eq!(
            read_http(proxy, &token, f.ticket, f.want).await,
            (Some(404), Vec::new())
        );
        let state = f.state.lock().unwrap();
        assert_eq!(state.served, f.want.len);
        assert_eq!(state.finish, Some(true));
        assert_eq!(
            state.events,
            [
                "consume-denied",
                "consume",
                "permit",
                "broker",
                "egress",
                "permit",
                "broker",
                "egress",
                "permit",
                "broker",
                "egress",
                "finish",
                "consume-denied"
            ]
        );
        drop(state);
        for task in tasks {
            task.abort();
        }
    }
    #[tokio::test]
    async fn provider_bytes_suppressed_if_lock_commits_before_egress() {
        let (f, proxy, token, tasks) = fixture(Mode::LockAfterFetch, 64).await;
        let (_, body) = read_http(proxy, &token, f.ticket, f.want).await;
        assert!(body.is_empty());
        f.wait_finish().await;
        let state = f.state.lock().unwrap();
        assert_eq!(state.served, 0);
        assert_eq!(state.finish, Some(false));
        assert_eq!(
            state.events,
            ["consume", "permit", "broker", "egress-denied", "finish"]
        );
        drop(state);
        for task in tasks {
            task.abort();
        }
    }
    #[tokio::test]
    async fn malformed_broker_range_or_length_never_reaches_egress() {
        for mode in [Mode::WrongOffset, Mode::ShortChunk] {
            let (f, proxy, token, tasks) = fixture(mode, 64).await;
            let (_, body) = read_http(proxy, &token, f.ticket, f.want).await;
            assert!(body.is_empty());
            f.wait_finish().await;
            let state = f.state.lock().unwrap();
            assert_eq!(state.served, 0);
            assert_eq!(state.finish, Some(false));
            assert_eq!(state.events, ["consume", "permit", "broker", "finish"]);
            drop(state);
            for task in tasks {
                task.abort();
            }
        }
    }
    #[tokio::test]
    async fn real_deadline_stops_before_next_permit_even_with_delay() {
        let (f, proxy, token, tasks) = fixture(Mode::Deadline, 64).await;
        let (_, body) = read_http(proxy, &token, f.ticket, f.want).await;
        assert!(body.is_empty());
        f.wait_finish().await;
        let state = f.state.lock().unwrap();
        assert_eq!(state.served, 0);
        assert_eq!(state.finish, Some(false));
        assert_eq!(state.events, ["consume", "finish"]);
        drop(state);
        for task in tasks {
            task.abort();
        }
    }
    #[tokio::test]
    async fn real_deadline_truncates_slow_stream_after_exactly_one_chunk() {
        let (f, proxy, token, tasks) = fixture(Mode::DeadlineAfterChunk, MAX_CHUNK + 64).await;
        let (_, body) = read_http(proxy, &token, f.ticket, f.want).await;
        assert_eq!(body, pattern(f.want.start, MAX_CHUNK));
        f.wait_finish().await;
        let state = f.state.lock().unwrap();
        assert_eq!(state.served, MAX_CHUNK);
        assert_eq!(state.finish, Some(false));
        assert_eq!(
            state.events,
            ["consume", "permit", "broker", "egress", "finish"]
        );
        drop(state);
        for task in tasks {
            task.abort();
        }
    }
}
