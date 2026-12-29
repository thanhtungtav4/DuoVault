//! Own the actual HTTP/1 TCP connection and its absolute transfer timer.
//! Body progress is authorization, not completion of the socket write.
use super::{MAX_TTL, Proxy, TIMEOUT, now_remaining};
use axum::{Router, body::Body};
use hyper::{server::conn::http1, service::service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
use std::{
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::watch,
    task::JoinSet,
    time::{Instant, sleep},
};
use tower::ServiceExt;
use uuid::Uuid;

const MAX_CONNECTIONS: usize = 64;
const MAX_HTTP_HEADERS: usize = 32;
const MAX_HTTP_HEADER_BUFFER: usize = 8192;
const SEND_BUFFER: usize = 16 * 1024;
const MAX_OS_SEND_BUFFER: usize = 64 * 1024;
// Bound detection of a forward wall-clock change even with stalled IO.
// Every write independently checks both clocks, so this is not a byte
// allowance or extension of the app-issued deadline.
const WALL_RECHECK: Duration = Duration::from_millis(100);

#[derive(Clone, Copy)]
pub(super) struct Deadline {
    pub(super) absolute: i64,
    monotonic: Instant,
}
impl Deadline {
    pub(super) fn from_app(absolute: i64) -> Option<Self> {
        let start = Instant::now();
        let remaining = now_remaining(absolute).ok()?;
        if remaining > MAX_TTL {
            return None;
        }
        Some(Self {
            absolute,
            monotonic: start.checked_add(remaining)?,
        })
    }
    pub(super) fn remaining(self) -> Option<Duration> {
        let absolute = now_remaining(self.absolute).ok()?;
        let monotonic = self.monotonic.saturating_duration_since(Instant::now());
        let remaining = absolute.min(monotonic);
        (!remaining.is_zero()).then_some(remaining)
    }
}
#[derive(Clone, Copy, Default)]
struct Facts {
    ticket: Option<Uuid>,
    deadline: Option<Deadline>,
    all_authorized: bool,
    expected: Option<u64>,
}
/// Exactly one accepted HTTP/1 request owns this state. The body only arms
/// or marks authorization; the connection owner alone reports Finish.
pub(super) struct ConnectionState {
    facts: watch::Sender<Facts>,
    prearm: Instant,
    graceful: AtomicBool,
    body_written: AtomicU64,
    wire_invalid: AtomicBool,
    probe: Probe,
}
impl ConnectionState {
    fn new(probe: Probe) -> Arc<Self> {
        let (facts, _) = watch::channel(Facts::default());
        Arc::new(Self {
            facts,
            prearm: Instant::now() + TIMEOUT,
            graceful: AtomicBool::new(false),
            body_written: AtomicU64::new(0),
            wire_invalid: AtomicBool::new(false),
            probe,
        })
    }
    /// Register only an exact consumed ticket; malformed matched consume
    /// registers an abort-only ticket (no transfer deadline).
    pub(super) fn consumed(
        &self,
        ticket: Uuid,
        deadline: Option<Deadline>,
        expected: Option<u64>,
    ) -> bool {
        // Do not turn a response arriving after the pre-arm hard cut into
        // a new lease. Still remember the exact committed ticket for abort.
        let can_arm = Instant::now() < self.prearm;
        let recorded = self.facts.send_if_modified(|f| {
            if f.ticket.is_some() {
                return false;
            }
            f.ticket = Some(ticket);
            if can_arm {
                f.deadline = deadline;
                f.expected = expected;
            }
            true
        });
        recorded && (deadline.is_none() || can_arm)
    }
    pub(super) fn all_authorized(&self) {
        self.facts.send_modify(|f| f.all_authorized = true);
    }
    fn remaining(&self) -> Option<Duration> {
        self.facts.borrow().deadline.map_or_else(
            || {
                let left = self.prearm.saturating_duration_since(Instant::now());
                (!left.is_zero()).then_some(left)
            },
            Deadline::remaining,
        )
    }
    fn check(&self) -> io::Result<()> {
        if self.wire_invalid.load(Ordering::Acquire) {
            return Err(io::Error::other("fixture socket response refused"));
        }
        self.remaining().map_or_else(
            || Err(io::Error::other("fixture socket deadline")),
            |_| Ok(()),
        )
    }
}
// Count only bytes accepted by the kernel for the final HTTP response body.
// Hyper can complete or drop a body early on peer close; an Ok connection
// result alone is not proof every authorized byte crossed AsyncWrite.
// No raw HTTP parsing of requests: the server has a single non-interim
// HTTP/1 response with exact Content-Length. We observe only the boundary
// of the *server-generated* headers, not any user content or identities.
#[derive(Default)]
struct WriteProgress {
    boundary: usize,
    header_bytes: usize,
    header_done: bool,
}
impl WriteProgress {
    fn record(&mut self, state: &ConnectionState, mut bytes: &[u8]) {
        const END: &[u8; 4] = b"\r\n\r\n";
        while !self.header_done && !bytes.is_empty() {
            let b = bytes[0];
            bytes = &bytes[1..];
            self.header_bytes += 1;
            if self.header_bytes > MAX_HTTP_HEADER_BUFFER {
                state.wire_invalid.store(true, Ordering::Release);
                return;
            }
            if b == END[self.boundary] {
                self.boundary += 1
            } else {
                self.boundary = usize::from(b == END[0]);
            }
            if self.boundary == END.len() {
                self.header_done = true
            }
        }
        if self.header_done && !bytes.is_empty() {
            let Some(expected) = state.facts.borrow().expected else {
                return;
            };
            let Ok(n) = u64::try_from(bytes.len()) else {
                state.wire_invalid.store(true, Ordering::Release);
                return;
            };
            let before = state.body_written.fetch_add(n, Ordering::Relaxed);
            if before.checked_add(n).is_none_or(|total| total > expected) {
                state.wire_invalid.store(true, Ordering::Release);
            }
        }
    }
}
struct DeadlineIo {
    stream: TcpStream,
    state: Arc<ConnectionState>,
    progress: WriteProgress,
}
impl Drop for DeadlineIo {
    fn drop(&mut self) {
        // If the connection did not terminate normally, discard unsent
        // server TCP buffer (abortive close). Bytes already received by
        // the peer are not retractable and are not receipt evidence.
        if !self.state.graceful.load(Ordering::Acquire) {
            let reset = self.stream.set_zero_linger();
            self.state.probe.record_reset(reset.is_ok());
            // Even if the OS refuses reset, drop still closes the socket;
            // no new application writes are attempted. Report generically.
            if reset.is_err() {
                eprintln!("fixture socket reset unavailable");
            }
        }
    }
}
impl AsyncRead for DeadlineIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Err(error) = self.state.check() {
            return Poll::Ready(Err(error));
        }
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}
impl AsyncWrite for DeadlineIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let Err(error) = self.state.check() {
            return Poll::Ready(Err(error));
        }
        let result = Pin::new(&mut self.stream).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &result {
            let state = self.state.clone();
            self.progress.record(&state, &buf[..*n]);
        }
        self.state.probe.observe(&result, &self.state);
        result
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        if let Err(error) = self.state.check() {
            return Poll::Ready(Err(error));
        }
        let result = Pin::new(&mut self.stream).poll_write_vectored(cx, buf);
        if let Poll::Ready(Ok(n)) = &result {
            let state = self.state.clone();
            let mut left = *n;
            for part in buf {
                let take = part.len().min(left);
                self.progress.record(&state, &part[..take]);
                left -= take;
                if left == 0 {
                    break;
                }
            }
        }
        self.state.probe.observe(&result, &self.state);
        result
    }
    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Err(error) = self.state.check() {
            return Poll::Ready(Err(error));
        }
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Err(error) = self.state.check() {
            return Poll::Ready(Err(error));
        }
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}
// Gate whole instrumentation items only. The non-test fixture contains no
// observer state or test API; calls are zero-sized, inlinable no-ops.
#[cfg(not(test))]
#[derive(Clone, Default)]
pub(super) struct Probe {}
#[cfg(not(test))]
impl Probe {
    fn record_reset(&self, _reset: bool) {}
    fn observe(&self, _result: &Poll<io::Result<usize>>, _state: &ConnectionState) {}
}
#[cfg(test)]
pub(super) type Probe = Arc<SocketProbe>;
#[cfg(test)]
#[derive(Default)]
pub(super) struct SocketProbe {
    pub(super) pending: AtomicBool,
    pub(super) pending_final: AtomicBool,
    pub(super) bytes: std::sync::atomic::AtomicU64,
    pub(super) aborted: std::sync::atomic::AtomicU64,
    pub(super) written_after_expiry: std::sync::atomic::AtomicU64,
}
#[cfg(test)]
impl SocketProbe {
    fn record_reset(&self, reset: bool) {
        if reset {
            self.aborted.fetch_add(1, Ordering::Relaxed);
        }
    }
    fn observe(&self, result: &Poll<io::Result<usize>>, state: &ConnectionState) {
        let all_authorized = state.facts.borrow().all_authorized;
        let expired = state.remaining().is_none();
        match result {
            Poll::Pending => {
                self.pending.store(true, Ordering::Release);
                if all_authorized {
                    self.pending_final.store(true, Ordering::Release);
                }
            }
            Poll::Ready(Ok(n)) => {
                if let Ok(bytes) = u64::try_from(*n) {
                    self.bytes.fetch_add(bytes, Ordering::Relaxed);
                    if expired {
                        self.written_after_expiry
                            .fetch_add(bytes, Ordering::Relaxed);
                    }
                }
            }
            Poll::Ready(Err(_)) => {}
        }
    }
}

async fn connection(stream: TcpStream, router: Router, proxy: Arc<Proxy>, probe: Probe) {
    let state = ConnectionState::new(probe);
    let mut changed = state.facts.subscribe();
    let service_state = state.clone();
    let service = service_fn(move |request: hyper::Request<hyper::body::Incoming>| {
        let mut request = request.map(Body::new);
        request.extensions_mut().insert(service_state.clone());
        router.clone().oneshot(request)
    });
    let io = TokioIo::new(DeadlineIo {
        stream,
        state: state.clone(),
        progress: WriteProgress::default(),
    });
    // One HTTP/1 request/socket. No keepalive/upgrade, bounded headers,
    // a separate pre-consume deadline, no caller-selected provider route.
    let mut builder = http1::Builder::new();
    builder
        .keep_alive(false)
        .max_headers(MAX_HTTP_HEADERS)
        .max_buf_size(MAX_HTTP_HEADER_BUFFER)
        .timer(TokioTimer::new())
        .header_read_timeout(TIMEOUT)
        .writev(true);
    let mut conn = Box::pin(builder.serve_connection(io, service));
    let normal = loop {
        let _ = *changed.borrow_and_update();
        let Some(left) = state.remaining() else {
            break false;
        };
        // This driver timer is independent of every Body poll and every
        // pending IO write. Recompute the wall deadline without extending
        // the monotonic one, even if the client's window stays closed.
        tokio::select! {
            biased;
            ()=sleep(left.min(WALL_RECHECK))=>{},
            result=changed.changed()=>{if result.is_err(){break false}},
            result=&mut conn=>break result.is_ok()&&state.remaining().is_some(),
        }
    };
    let facts = *state.facts.borrow();
    let written = state.body_written.load(Ordering::Relaxed);
    let completed = normal
        && facts.all_authorized
        && facts.deadline.is_some()
        && facts.expected == Some(written)
        && !state.wire_invalid.load(Ordering::Acquire);
    // A denied pre-consume/known malformed request may close normally;
    // a consumed, partially written success response is abortive, even
    // if Hyper classified a peer disconnect as normal.
    if normal && (facts.deadline.is_none() || completed) {
        state.graceful.store(true, Ordering::Release)
    }
    // Destroy the actual socket before any app terminal-report network IO.
    // On deadline or error this is a hard reset, not graceful linger.
    drop(conn);
    if let Some(ticket) = facts.ticket {
        proxy.finish(ticket, completed).await;
    }
}

pub(super) async fn serve(
    listener: TcpListener,
    router: Router,
    proxy: Arc<Proxy>,
    probe: Probe,
) -> io::Result<()> {
    if !listener.local_addr()?.ip().is_loopback() {
        return Err(io::Error::other("fixture listener refused"));
    }
    // JoinSet bounds active connections *including* terminal RPC. Dropping
    // the whole server aborts its tasks; process loss relies on DB expiry.
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _=tasks.join_next(),if !tasks.is_empty()=>{},
            accepted=listener.accept()=>{
                let (stream,remote)=accepted?;
                if !remote.ip().is_loopback()||tasks.len()>=MAX_CONNECTIONS {
                    let _=stream.set_zero_linger();
                    continue
                }
                // Use the real OS queue cap, not an artificial body delay.
                // Some kernels double the requested SO_SNDBUF; bound the
                // observed effective value conservatively or deny socket.
                let cap_ok={
                    let socket=socket2::SockRef::from(&stream);
                    socket.set_send_buffer_size(SEND_BUFFER).is_ok()
                        && socket.send_buffer_size().is_ok_and(|v|v<=MAX_OS_SEND_BUFFER)
                };
                if !cap_ok {
                    let _=stream.set_zero_linger();
                    continue;
                }
                let task=connection(stream,router.clone(),proxy.clone(),probe.clone());
                tasks.spawn(task);
            }
        }
    }
}
