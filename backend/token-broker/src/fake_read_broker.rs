//! Explicit dev-only fixture read broker. There is no DB dependency, DSN,
//! provider URL supplied by a caller, real provider credential or PoP.
//! Each read consumes an opaque permit through app's internal TCP API first.
//! Only server-derived Registered object scope is passed to the closed
//! broker allowlist; then the provider is asked for exactly one <=1 MiB
//! range with its separate synthetic read credential. No retry or cache.
use crate::{
    fake_upload_broker::Scope,
    operation_guard::{
        BrokerDecision, BrokerMode, BrokerOperation, BrokerPurpose, BrokerRequest, MaterialKind,
        ObjectRegistration, TokenMaterialLatch, authorize,
    },
};
use axum::{
    Router,
    body::{Body, to_bytes},
    extract::{Path, Request, State},
    http::{HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
};
use duovault_domain::{
    access_ticket::TicketOperation,
    cloud_connection::CloudServingState,
    ids::{AccountId, CloudConnectionId, SpaceId},
};
use serde::{Deserialize, Serialize};
use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};
use uuid::Uuid;

const DENY: StatusCode = StatusCode::NOT_FOUND;
const MAX_CHUNK: u64 = 1024 * 1024;
const MAX_HEADERS: usize = 8192;
const INTERNAL_MAX: u64 = 8192;
const TIMEOUT: Duration = Duration::from_secs(8);

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ServeCall {
    Serve { permit: Uuid },
}

/// The exact registered object and byte interval independently derived by
/// app after claiming the one-use permit. These are never client labels.
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServeFacts {
    pub permit: Uuid,
    pub object: Uuid,
    pub scope: Scope,
    pub start: u64,
    pub len: u64,
    pub deadline: i64,
}

/// Deliberately separate synthetic read credentials; no constructor accepts
/// a URL, provider write/delete token, or database credentials.
pub struct LoopbackReadConfig {
    pub app: SocketAddr,
    pub provider: SocketAddr,
    pub internal_token: String,
    pub proxy_token: String,
    pub provider_read: String,
}

struct Broker {
    app: SocketAddr,
    provider: SocketAddr,
    internal_token: String,
    proxy_token: String,
    provider_read: String,
    audit: Arc<AtomicU64>,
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

fn remaining(deadline: i64) -> Result<Duration, StatusCode> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| DENY)?;
    let expiry = Duration::from_secs(u64::try_from(deadline).map_err(|_| DENY)?);
    expiry
        .checked_sub(elapsed)
        .filter(|v| !v.is_zero())
        .ok_or(DENY)
}

pub(crate) struct WireReply {
    pub(crate) code: u16,
    pub(crate) content_range: Option<String>,
    pub(crate) content_type: Option<String>,
    pub(crate) body: Vec<u8>,
}

/// Both destinations are fixed loopback listeners. Bounded buffered reply
/// uses exact Content-Length (not chunked, compressed, redirect or EOF-only).
pub(crate) async fn exchange(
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
        let status_line = lines.next().ok_or(DENY)?;
        let code: u16 = status_line
            .strip_prefix("HTTP/1.1 ")
            .ok_or(DENY)?
            .split_once(' ')
            .ok_or(DENY)?
            .0
            .parse()
            .map_err(|_| DENY)?;
        let mut size = None;
        let mut content_range = None;
        let mut content_type = None;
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
            } else if name.eq_ignore_ascii_case("content-range") {
                if content_range.is_some() {
                    return Err(DENY);
                }
                content_range = Some(value.trim().to_owned());
            } else if name.eq_ignore_ascii_case("content-type") {
                if content_type.is_some() {
                    return Err(DENY);
                }
                content_type = Some(value.trim().to_owned());
            }
        }
        let payload = wire.get(cut + 4..).ok_or(DENY)?;
        if (size != Some(payload.len()) && !(code == 204 && payload.is_empty() && size.is_none()))
            || (code == 204 && !payload.is_empty())
            || u64::try_from(payload.len()).map_err(|_| DENY)? > max
        {
            return Err(DENY);
        }
        Ok(WireReply {
            code,
            content_range,
            content_type,
            body: payload.to_vec(),
        })
    })
    .await
    .map_err(|_| DENY)?
}

impl Broker {
    async fn claim(&self, permit: Uuid) -> Result<ServeFacts, StatusCode> {
        let bytes = serde_json::to_vec(&ServeCall::Serve { permit }).map_err(|_| DENY)?;
        let head = format!(
            "POST /internal/dev/read HTTP/1.1\r\nHost: fixture-app\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.internal_token,
            bytes.len()
        );
        let reply = exchange(self.app, &head, &bytes, INTERNAL_MAX, TIMEOUT).await?;
        if reply.code != 200 {
            return Err(DENY);
        }
        let f: ServeFacts = serde_json::from_slice(&reply.body).map_err(|_| DENY)?;
        if f.permit != permit
            || f.object.is_nil()
            || f.len == 0
            || f.len > MAX_CHUNK
            || f.start.checked_add(f.len).is_none()
        {
            return Err(DENY);
        }
        remaining(f.deadline)?;
        Ok(f)
    }
    fn authorize(&self, f: &ServeFacts) -> Result<(), StatusCode> {
        let space = SpaceId::from_uuid(f.scope.space).ok_or(DENY)?;
        let connection = CloudConnectionId::from_uuid(f.scope.connection).ok_or(DENY)?;
        let owner = AccountId::from_uuid(f.scope.owner).ok_or(DENY)?;
        let connection_owner = AccountId::from_uuid(f.scope.connection_owner).ok_or(DENY)?;
        let request = BrokerRequest {
            connection_id: connection,
            connection_owner,
            space_owner: owner,
            space_id: space,
            serving_state: CloudServingState::Usable,
            mode: BrokerMode::Normal,
            purpose: BrokerPurpose::Ticket(TicketOperation::Read),
            operation: BrokerOperation::ReadRange,
            object: ObjectRegistration::Registered {
                space_id: space,
                connection_id: connection,
            },
            destination: None,
        };
        let latch = TokenMaterialLatch::genesis_stored(connection, MaterialKind::ConnectionRefresh);
        let BrokerDecision::Permit(permit) = authorize(&request, &latch) else {
            return Err(DENY);
        };
        // Synthetic key-use effect consumed once before provider I/O.
        let _event = permit.into_audit_effect();
        self.audit.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    async fn provider_range(&self, f: ServeFacts) -> Result<Vec<u8>, StatusCode> {
        let end = f
            .start
            .checked_add(f.len)
            .and_then(|v| v.checked_sub(1))
            .ok_or(DENY)?;
        let head = format!(
            "GET /internal/fake/v1/objects/{}/{}/range HTTP/1.1\r\nHost: fake-provider\r\nAuthorization: Bearer {}\r\nRange: bytes={}-{end}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            f.scope.connection, f.object, self.provider_read, f.start
        );
        let reply = exchange(self.provider, &head, &[], f.len, remaining(f.deadline)?).await?;
        if reply.code != 206
            || reply.content_type.as_deref() != Some("application/octet-stream")
            || u64::try_from(reply.body.len()).map_err(|_| DENY)? != f.len
        {
            return Err(DENY);
        }
        let prefix = format!("bytes {}-{end}/", f.start);
        let total = reply
            .content_range
            .as_deref()
            .and_then(|r| r.strip_prefix(&prefix))
            .ok_or(DENY)?
            .parse::<u64>()
            .map_err(|_| DENY)?;
        if total <= end {
            return Err(DENY);
        }
        remaining(f.deadline)?;
        Ok(reply.body)
    }
}

async fn read(
    State(b): State<Arc<Broker>>,
    Path(raw): Path<String>,
    request: Request,
) -> Result<Response, StatusCode> {
    if !auth(request.headers(), &b.proxy_token) {
        return Err(DENY);
    }
    let permit = Uuid::parse_str(&raw)
        .ok()
        .filter(|v| !v.is_nil())
        .ok_or(DENY)?;
    let body = tokio::time::timeout(TIMEOUT, to_bytes(request.into_body(), 0))
        .await
        .map_err(|_| DENY)?
        .map_err(|_| DENY)?;
    if !body.is_empty() {
        return Err(DENY);
    }
    let f = b.claim(permit).await?;
    b.authorize(&f)?;
    let bytes = b.provider_range(f).await?;
    remaining(f.deadline)?;
    let mut response = (
        StatusCode::OK,
        [(
            axum::http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        )],
        Body::from(bytes),
    )
        .into_response();
    // Proxy validates contiguous offsets as well as length; internal header
    // is never forwarded to client. Exact start came from app's permit row.
    response.headers_mut().insert(
        "x-fixture-range-start",
        HeaderValue::from_str(&f.start.to_string()).map_err(|_| DENY)?,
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

/// Real TCP fixture builder only: all listeners loopback, three distinct
/// ephemeral 64-hex credentials, no normal executable route registration.
#[must_use]
pub fn loopback_read_routes(c: LoopbackReadConfig) -> Option<(Router, Arc<AtomicU64>)> {
    let tokens = [&c.internal_token, &c.proxy_token, &c.provider_read];
    if !c.app.ip().is_loopback()
        || !c.provider.ip().is_loopback()
        || c.app.port() == 0
        || c.provider.port() == 0
        || tokens.iter().any(|v| !valid(v))
        || tokens
            .iter()
            .enumerate()
            .any(|(i, t)| tokens[..i].contains(t))
    {
        return None;
    }
    let audit = Arc::new(AtomicU64::new(0));
    let state = Arc::new(Broker {
        app: c.app,
        provider: c.provider,
        internal_token: c.internal_token,
        proxy_token: c.proxy_token,
        provider_read: c.provider_read,
        audit: audit.clone(),
    });
    Some((
        Router::new()
            .route("/internal/dev/read/{permit}", post(read))
            .layer(axum::middleware::map_response(no_store))
            .with_state(state),
        audit,
    ))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::{fake_provider, fake_provider_client::Client};
    use axum::Json;
    use std::{collections::HashMap, sync::Mutex};

    async fn serve(routes: Router) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        (
            addr,
            tokio::spawn(async move { axum::serve(listener, routes).await.unwrap() }),
        )
    }
    async fn provider_request(
        addr: SocketAddr,
        token: &str,
        key: (Uuid, Uuid),
        method: &str,
        suffix: &str,
        range_headers: &str,
        body: &[u8],
    ) -> WireReply {
        let (connection, object) = key;
        let req = format!(
            "{method} /internal/fake/v1/objects/{connection}/{object}{suffix} HTTP/1.1\r\nHost: fixture\r\nAuthorization: Bearer {token}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n{range_headers}Connection: close\r\n\r\n",
            body.len()
        );
        exchange(addr, &req, body, MAX_CHUNK, TIMEOUT)
            .await
            .unwrap()
    }
    #[tokio::test]
    async fn provider_exact_read_range_separate_auth_no_multipart_or_purged_bytes() {
        let write = "11".repeat(32);
        let delete = "22".repeat(32);
        let read = "33".repeat(32);
        assert!(fake_provider::read_capable_router(&write, &delete, &write).is_none());
        assert!(fake_provider::read_capable_router(&write, &delete, &delete).is_none());
        let (addr, server) =
            serve(fake_provider::read_capable_router(&write, &delete, &read).unwrap()).await;
        let client = Client::loopback(addr, write.clone(), delete.clone()).unwrap();
        let connection = Uuid::new_v4();
        let object = Uuid::new_v4();
        let multipart = Uuid::new_v4();
        let data = b"0123456789-opaque-fixture";
        client.write(connection, object, data).await.unwrap();
        client
            .write_part(connection, multipart, 0, b"partial")
            .await
            .unwrap();
        let got = provider_request(
            addr,
            &read,
            (connection, object),
            "GET",
            "/range",
            "Range: bytes=3-9\r\n",
            &[],
        )
        .await;
        assert_eq!(got.code, 206);
        assert_eq!(got.body, &data[3..10]);
        assert_eq!(got.content_range.as_deref(), Some("bytes 3-9/25"));
        // Metadata/write/delete remain inaccessible using read-only token.
        for (method, suffix) in [("GET", ""), ("PUT", ""), ("DELETE", "")] {
            let denied =
                provider_request(addr, &read, (connection, object), method, suffix, "", &[]).await;
            assert_eq!(denied.code, 404);
            assert!(denied.body.is_empty());
        }
        // Write and delete credentials cannot fetch object ciphertext.
        for token in [&write, &delete] {
            let denied = provider_request(
                addr,
                token,
                (connection, object),
                "GET",
                "/range",
                "Range: bytes=0-1\r\n",
                &[],
            )
            .await;
            assert_eq!(denied.code, 404);
            assert!(denied.body.is_empty());
        }
        for range in [
            "",
            "Range: bytes=-1\r\n",
            "Range: bytes=0-\r\n",
            "Range: bytes=0-1,2-3\r\n",
            "Range: bytes=0-1\r\nRange: bytes=0-1\r\n",
            "Range: bytes=1-0\r\n",
            "Range: bytes=0-25\r\n",
            "Range: bytes=0-1048576\r\n",
            "Range: bytes=00-1\r\n",
            "Range: bytes=0-18446744073709551615\r\n",
        ] {
            let denied = provider_request(
                addr,
                &read,
                (connection, object),
                "GET",
                "/range",
                range,
                &[],
            )
            .await;
            assert_eq!(denied.code, 404);
            assert!(denied.body.is_empty());
        }
        let denied = provider_request(
            addr,
            &read,
            (connection, multipart),
            "GET",
            "/range",
            "Range: bytes=0-1\r\n",
            &[],
        )
        .await;
        assert_eq!(denied.code, 404);
        assert!(denied.body.is_empty());
        client.purge_verified(connection, object).await.unwrap();
        let denied = provider_request(
            addr,
            &read,
            (connection, object),
            "GET",
            "/range",
            "Range: bytes=0-1\r\n",
            &[],
        )
        .await;
        assert_eq!(denied.code, 404);
        assert!(denied.body.is_empty());
        server.abort();
    }

    struct App {
        token: String,
        rows: Mutex<HashMap<Uuid, ServeFacts>>,
        calls: AtomicU64,
    }
    async fn app_read(
        State(app): State<Arc<App>>,
        headers: HeaderMap,
        Json(call): Json<ServeCall>,
    ) -> Result<Json<ServeFacts>, StatusCode> {
        if !auth(&headers, &app.token) {
            return Err(DENY);
        }
        app.calls.fetch_add(1, Ordering::SeqCst);
        let ServeCall::Serve { permit } = call;
        Ok(Json(app.rows.lock().unwrap().remove(&permit).ok_or(DENY)?))
    }
    async fn broker_request(addr: SocketAddr, token: &str, permit: Uuid) -> WireReply {
        let req = format!(
            "POST /internal/dev/read/{permit} HTTP/1.1\r\nHost: fixture\r\nAuthorization: Bearer {token}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        exchange(addr, &req, &[], MAX_CHUNK, TIMEOUT).await.unwrap()
    }
    #[tokio::test]
    async fn broker_real_tcp_claim_once_allowlist_and_provider_actual_range() {
        let write = "11".repeat(32);
        let delete = "22".repeat(32);
        let read = "33".repeat(32);
        let internal = "44".repeat(32);
        let proxy = "55".repeat(32);
        let (provider, provider_task) =
            serve(fake_provider::read_capable_router(&write, &delete, &read).unwrap()).await;
        let client = Client::loopback(provider, write, delete).unwrap();
        let object = Uuid::new_v4();
        let connection = Uuid::new_v4();
        let owner = Uuid::new_v4();
        let space = Uuid::new_v4();
        client
            .write(connection, object, b"0123456789")
            .await
            .unwrap();
        let deadline = i64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        )
        .unwrap()
            + 60;
        let permit = Uuid::new_v4();
        let mismatch = Uuid::new_v4();
        let expired = Uuid::new_v4();
        let f = ServeFacts {
            permit,
            object,
            scope: Scope {
                space,
                owner,
                connection,
                connection_owner: owner,
            },
            start: 2,
            len: 4,
            deadline,
        };
        let mut bad_scope = f.scope;
        bad_scope.connection_owner = Uuid::new_v4();
        let app_state = Arc::new(App {
            token: internal.clone(),
            rows: Mutex::new(HashMap::from([
                (permit, f),
                (
                    mismatch,
                    ServeFacts {
                        permit: mismatch,
                        scope: bad_scope,
                        ..f
                    },
                ),
                (
                    expired,
                    ServeFacts {
                        permit: expired,
                        deadline: 0,
                        ..f
                    },
                ),
            ])),
            calls: AtomicU64::new(0),
        });
        let (app, app_task) = serve(
            Router::new()
                .route("/internal/dev/read", post(app_read))
                .with_state(app_state.clone()),
        )
        .await;
        assert!(
            loopback_read_routes(LoopbackReadConfig {
                app,
                provider,
                internal_token: internal.clone(),
                proxy_token: proxy.clone(),
                provider_read: proxy.clone()
            })
            .is_none()
        );
        let (routes, audit) = loopback_read_routes(LoopbackReadConfig {
            app,
            provider,
            internal_token: internal,
            proxy_token: proxy.clone(),
            provider_read: read,
        })
        .unwrap();
        let (broker, broker_task) = serve(routes).await;
        let wrong = broker_request(broker, &"66".repeat(32), permit).await;
        assert_eq!(wrong.code, 404);
        assert!(wrong.body.is_empty());
        assert_eq!(app_state.calls.load(Ordering::SeqCst), 0);
        let ok = broker_request(broker, &proxy, permit).await;
        assert_eq!(ok.code, 200);
        assert_eq!(ok.body, b"2345");
        for id in [permit, mismatch, expired, Uuid::new_v4()] {
            let denied = broker_request(broker, &proxy, id).await;
            assert_eq!(denied.code, 404);
            assert!(denied.body.is_empty());
        }
        assert_eq!(app_state.calls.load(Ordering::SeqCst), 5);
        assert_eq!(audit.load(Ordering::SeqCst), 1);
        broker_task.abort();
        app_task.abort();
        provider_task.abort();
    }
}
