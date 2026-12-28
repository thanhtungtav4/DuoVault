//! Loopback-only disposable broker: actual HTTP calls to the test app
//! verifier and fake provider. It has no database dependency or DSN.
//! This feature does not implement real PoP, OAuth, or key material.
use crate::{
    fake_provider_client::Client,
    operation_guard::{
        BrokerDecision, BrokerMode, BrokerOperation, BrokerPurpose, BrokerRequest, MaterialKind,
        ObjectRegistration, TokenMaterialLatch, authorize,
    },
};
use axum::{
    Router,
    body::to_bytes,
    extract::{Path, Request, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{post, put},
};
use duovault_domain::{
    access_ticket::TicketOperation,
    cloud_connection::CloudServingState,
    ids::{AccountId, CloudConnectionId, SpaceId},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};
use uuid::Uuid;
const DENY: StatusCode = StatusCode::NOT_FOUND;

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UploadRef {
    pub space_id: Uuid,
    pub upload_id: Uuid,
    pub operation_id: Uuid,
}
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub space: Uuid,
    pub owner: Uuid,
    pub connection: Uuid,
    pub connection_owner: Uuid,
}
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WriteFacts {
    pub ticket: Uuid,
    pub object: Uuid,
    pub scope: Scope,
    pub part: u32,
    pub size: u64,
    pub digest: [u8; 32],
    pub deadline: i64,
}
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompleteFacts {
    pub object: Uuid,
    pub scope: Scope,
    pub parts: u32,
    pub size: u64,
    pub digest: [u8; 32],
}
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PurgeFacts {
    pub object: Uuid,
    pub claim: Uuid,
    pub storage: Uuid,
    pub scope: Scope,
}
#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum InternalCall {
    Scan {
        space: Option<Uuid>,
    },
    Consume {
        ticket: Uuid,
        size: u64,
        digest: [u8; 32],
    },
    Finish {
        ticket: Uuid,
        size: u64,
        digest: [u8; 32],
    },
    Abort {
        ticket: Uuid,
        size: u64,
        digest: [u8; 32],
    },
    Prepare {
        object: Uuid,
    },
    Uploaded {
        object: Uuid,
        size: u64,
        digest: [u8; 32],
    },
    Claim {
        upload: UploadRef,
    },
    Backoff {
        upload: UploadRef,
    },
    Purged {
        upload: UploadRef,
        claim: PurgeFacts,
    },
    Close {
        upload: UploadRef,
    },
}

pub struct LoopbackConfig {
    pub app: SocketAddr,
    pub provider: SocketAddr,
    pub internal_token: String,
    pub client_token: String,
    pub cleanup_token: String,
    pub provider_write: String,
    pub provider_delete: String,
}
struct Broker {
    app: SocketAddr,
    internal_token: String,
    client_token: String,
    cleanup_token: String,
    provider: Client,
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
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .is_some_and(|v| bool::from(v.as_bytes().ct_eq(token.as_bytes())))
        && values.next().is_none()
}
impl Broker {
    async fn call<T: DeserializeOwned>(&self, call: InternalCall) -> Result<T, StatusCode> {
        let body = serde_json::to_vec(&call).map_err(|_| DENY)?;
        let head = format!(
            "POST /internal/dev/upload HTTP/1.1\r\nHost: fixture-app\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
            self.internal_token,
            body.len()
        );
        tokio::time::timeout(Duration::from_secs(8), async {
            let mut socket = TcpStream::connect(self.app).await.map_err(|_| DENY)?;
            socket.write_all(head.as_bytes()).await.map_err(|_| DENY)?;
            socket.write_all(&body).await.map_err(|_| DENY)?;
            let mut wire = Vec::new();
            socket
                .take(32769)
                .read_to_end(&mut wire)
                .await
                .map_err(|_| DENY)?;
            if wire.len() > 32768 {
                return Err(DENY);
            }
            let cut = wire.windows(4).position(|w| w == b"\r\n\r\n").ok_or(DENY)?;
            let headers = std::str::from_utf8(&wire[..cut]).map_err(|_| DENY)?;
            if !headers.starts_with("HTTP/1.1 200 ") {
                return Err(DENY);
            }
            let mut size = None;
            for line in headers.lines().skip(1) {
                let (name, value) = line.split_once(':').ok_or(DENY)?;
                if name.eq_ignore_ascii_case("transfer-encoding") {
                    return Err(DENY);
                }
                if name.eq_ignore_ascii_case("content-length") {
                    if size.is_some() {
                        return Err(DENY);
                    }
                    size = Some(value.trim().parse::<usize>().map_err(|_| DENY)?);
                }
            }
            let payload = wire.get(cut + 4..).ok_or(DENY)?;
            if size != Some(payload.len()) {
                return Err(DENY);
            }
            serde_json::from_slice(payload).map_err(|_| DENY)
        })
        .await
        .map_err(|_| DENY)?
    }
    fn authorize(&self, scope: Scope, purge: bool) -> Result<(), StatusCode> {
        let space = SpaceId::from_uuid(scope.space).ok_or(DENY)?;
        let connection = CloudConnectionId::from_uuid(scope.connection).ok_or(DENY)?;
        let owner = AccountId::from_uuid(scope.owner).ok_or(DENY)?;
        let connection_owner = AccountId::from_uuid(scope.connection_owner).ok_or(DENY)?;
        let request = BrokerRequest {
            connection_id: connection,
            connection_owner,
            space_owner: owner,
            space_id: space,
            serving_state: if purge {
                CloudServingState::LockedCloud
            } else {
                CloudServingState::Usable
            },
            mode: if purge {
                BrokerMode::DeleteOnly
            } else {
                BrokerMode::Normal
            },
            purpose: if purge {
                BrokerPurpose::BackgroundDeletion
            } else {
                BrokerPurpose::Ticket(TicketOperation::Write)
            },
            operation: if purge {
                BrokerOperation::DeleteObject
            } else {
                BrokerOperation::WriteObject
            },
            object: if purge {
                ObjectRegistration::OrphanPendingDelete {
                    space_id: space,
                    connection_id: connection,
                }
            } else {
                ObjectRegistration::ReservedNew {
                    space_id: space,
                    connection_id: connection,
                }
            },
            destination: None,
        };
        let latch = TokenMaterialLatch::genesis_stored(
            connection,
            if purge {
                MaterialKind::DeleteOnly
            } else {
                MaterialKind::ConnectionRefresh
            },
        );
        let BrokerDecision::Permit(permit) = authorize(&request, &latch) else {
            return Err(DENY);
        };
        // The fake-only sink records one key-use effect before provider I/O.
        // Durable OCI audit/key-use belongs to the production broker gate.
        let _event = permit.into_audit_effect();
        self.audit.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}
async fn part(
    State(b): State<Arc<Broker>>,
    Path(ticket): Path<Uuid>,
    request: Request,
) -> Result<StatusCode, StatusCode> {
    if !auth(request.headers(), &b.client_token) {
        return Err(DENY);
    }
    let bytes = to_bytes(request.into_body(), 64 * 1024 * 1024)
        .await
        .map_err(|_| DENY)?;
    if bytes.is_empty() {
        return Err(DENY);
    }
    let digest: [u8; 32] = Sha256::digest(&bytes).into();
    let size = u64::try_from(bytes.len()).map_err(|_| DENY)?;
    let f: WriteFacts = b
        .call(InternalCall::Consume {
            ticket,
            size,
            digest,
        })
        .await?;
    if f.ticket != ticket || f.digest != digest || f.size != size || f.object.is_nil() {
        return Err(DENY);
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| DENY)?
        .as_secs();
    if u64::try_from(f.deadline).map_err(|_| DENY)? <= now {
        return Err(DENY);
    }
    b.authorize(f.scope, false)?;
    let result = async {
        let receipt = b
            .provider
            .write_part(f.scope.connection, f.object, f.part, &bytes)
            .await
            .map_err(|_| DENY)?;
        if receipt.size != size || receipt.sha256 != format!("{:x}", Sha256::digest(&bytes)) {
            return Err(DENY);
        }
        // The app may have committed Finish even when its ACK is lost. Retry
        // only this exact request once; never repeat provider I/O or consume.
        let finish = || {
            b.call::<()>(InternalCall::Finish {
                ticket,
                size,
                digest,
            })
        };
        if finish().await.is_err() {
            finish().await?;
        }
        Ok::<(), StatusCode>(())
    }
    .await;
    if result.is_err() {
        // A lost response may have already finished the exact row; the app
        // only aborts live matching attempts, never finished evidence.
        let _: Result<(), _> = b
            .call(InternalCall::Abort {
                ticket,
                size,
                digest,
            })
            .await;
        return Err(DENY);
    }
    Ok(StatusCode::NO_CONTENT)
}
fn hex_digest(digest: [u8; 32]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(64);
    for v in digest {
        let _ = write!(out, "{v:02x}");
    }
    out
}
async fn complete(
    State(b): State<Arc<Broker>>,
    Path(object): Path<Uuid>,
    headers: HeaderMap,
) -> Result<StatusCode, StatusCode> {
    if !auth(&headers, &b.client_token) {
        return Err(DENY);
    }
    let f: CompleteFacts = b.call(InternalCall::Prepare { object }).await?;
    if f.object != object || f.parts == 0 || f.size == 0 {
        return Err(DENY);
    }
    b.authorize(f.scope, false)?;
    let digest = hex_digest(f.digest);
    let r = b
        .provider
        .complete(f.scope.connection, object, f.parts, f.size, &digest)
        .await
        .map_err(|_| DENY)?;
    if r.size != f.size || r.sha256 != digest {
        return Err(DENY);
    }
    let m = b
        .provider
        .metadata(f.scope.connection, object)
        .await
        .map_err(|_| DENY)?
        .ok_or(DENY)?;
    if m.state != "complete" || m.size != f.size || m.sha256.as_deref() != Some(&digest) {
        return Err(DENY);
    }
    let _: () = b
        .call(InternalCall::Uploaded {
            object,
            size: f.size,
            digest: f.digest,
        })
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
async fn purge(State(b): State<Arc<Broker>>, request: Request) -> Result<StatusCode, StatusCode> {
    if !auth(request.headers(), &b.cleanup_token) {
        return Err(DENY);
    }
    let bytes = to_bytes(request.into_body(), 4096)
        .await
        .map_err(|_| DENY)?;
    let upload: UploadRef = serde_json::from_slice(&bytes).map_err(|_| DENY)?;
    purge_one(&b, upload).await?;
    Ok(StatusCode::NO_CONTENT)
}
async fn purge_one(b: &Broker, upload: UploadRef) -> Result<(), StatusCode> {
    let claims: Vec<PurgeFacts> = b.call(InternalCall::Claim { upload }).await?;
    if claims.len() > 3 {
        return Err(DENY);
    }
    for claim in claims {
        if claim.scope.space != upload.space_id || claim.object.is_nil() || claim.claim.is_nil() {
            return Err(DENY);
        }
        b.authorize(claim.scope, true)?;
        b.provider
            .purge_verified(claim.scope.connection, claim.object)
            .await
            .map_err(|_| DENY)?;
        let _: () = b.call(InternalCall::Purged { upload, claim }).await?;
    }
    let _: () = b.call(InternalCall::Close { upload }).await?;
    Ok(())
}
async fn sweep(State(b): State<Arc<Broker>>, headers: HeaderMap) -> Result<Response, StatusCode> {
    sweep_round(&b, &headers, None).await
}
async fn scoped_sweep(
    State(b): State<Arc<Broker>>,
    Path(space): Path<Uuid>,
    headers: HeaderMap,
) -> Result<Response, StatusCode> {
    if space.is_nil() {
        return Err(DENY);
    }
    sweep_round(&b, &headers, Some(space)).await
}
async fn sweep_round(
    b: &Broker,
    headers: &HeaderMap,
    space: Option<Uuid>,
) -> Result<Response, StatusCode> {
    if !auth(headers, &b.cleanup_token) {
        return Err(DENY);
    }
    let candidates: Vec<UploadRef> = b.call(InternalCall::Scan { space }).await?;
    if candidates.len() > 16 {
        return Err(DENY);
    }
    // One bounded round; caller repeats until a whole empty round. A
    // failed verify remains durable for the next round, never reported
    // purged. No provider list without a registry candidate.
    if candidates.is_empty() {
        return Ok(StatusCode::NO_CONTENT.into_response());
    }
    let (mut done, mut failed, mut deferred) = (0, 0, 0);
    for upload in candidates {
        if space.is_some_and(|s| s != upload.space_id) {
            return Err(DENY);
        }
        if purge_one(b, upload).await.is_ok() {
            done += 1;
        } else {
            failed += 1;
            if b.call::<()>(InternalCall::Backoff { upload }).await.is_ok() {
                deferred += 1;
            }
        }
    }
    let status = if failed == 0 {
        StatusCode::ACCEPTED
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    Ok((
        status,
        axum::Json(serde_json::json!({"completed":done,"failed":failed,"deferred":deferred})),
    )
        .into_response())
}
async fn no_store(mut response: Response) -> Response {
    response.headers_mut().insert(
        "cache-control",
        axum::http::HeaderValue::from_static("no-store"),
    );
    response
}
/// Construct only with explicitly provided loopback listeners and distinct
/// synthetic tokens. No production service route or arbitrary target URL.
#[must_use]
pub fn loopback_routes(c: LoopbackConfig) -> Option<(Router, Arc<AtomicU64>)> {
    let tokens = [
        &c.internal_token,
        &c.client_token,
        &c.cleanup_token,
        &c.provider_write,
        &c.provider_delete,
    ];
    if !c.app.ip().is_loopback()
        || !c.provider.ip().is_loopback()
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
        internal_token: c.internal_token,
        client_token: c.client_token,
        cleanup_token: c.cleanup_token,
        provider: Client::loopback(c.provider, c.provider_write, c.provider_delete)?,
        audit: audit.clone(),
    });
    let router = Router::new()
        .route("/v1/dev/upload/parts/{ticket}", put(part))
        .route("/v1/dev/upload/complete/{object}", post(complete))
        .route("/v1/dev/upload/purge", post(purge))
        .route("/v1/dev/upload/sweep", post(sweep))
        .route("/v1/dev/upload/sweep/{space}", post(scoped_sweep))
        .layer(axum::middleware::map_response(no_store))
        .with_state(state);
    Some((router, audit))
}

#[cfg(test)]
mod sweep_regression {
    // Real loopback broker calls to a synthetic app and provider. The PG17
    // adapter separately proves that the deferred candidates are durable.
    #![allow(clippy::unwrap_used)]
    use super::*;
    use axum::{Json, extract::State, routing::post};
    use serde_json::{Value, json};
    use std::collections::HashSet;
    use tokio::{net::TcpListener, sync::Mutex};
    type SweepState = (Vec<UploadRef>, HashSet<Uuid>, Vec<Uuid>, Vec<Uuid>);
    #[derive(Clone)]
    struct App {
        state: Arc<Mutex<SweepState>>,
        good: Uuid,
    }
    async fn dispatch(
        State(app): State<App>,
        Json(call): Json<Value>,
    ) -> Result<Json<Value>, StatusCode> {
        let mut st = app.state.lock().await;
        let kind = call["kind"].as_str().ok_or(DENY)?;
        if kind == "scan" {
            return Ok(Json(json!(
                st.0.iter()
                    .filter(|u| !st.1.contains(&u.upload_id))
                    .take(16)
                    .collect::<Vec<_>>()
            )));
        }
        let u: UploadRef = serde_json::from_value(call["upload"].clone()).map_err(|_| DENY)?;
        if kind == "claim" {
            st.2.push(u.upload_id);
            if u.upload_id == app.good {
                return Ok(Json(json!([])));
            }
            return Err(DENY);
        }
        if kind == "backoff" {
            st.1.insert(u.upload_id);
            return Ok(Json(Value::Null));
        }
        if kind == "close" && u.upload_id == app.good {
            st.3.push(u.upload_id);
            st.1.insert(u.upload_id);
            return Ok(Json(Value::Null));
        }
        Err(DENY)
    }
    async fn listen(router: Router) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a = l.local_addr().unwrap();
        (
            a,
            tokio::spawn(async move { axum::serve(l, router).await.unwrap() }),
        )
    }
    async fn request(addr: SocketAddr, token: &str) -> (u16, Vec<u8>) {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(format!("POST /v1/dev/upload/sweep HTTP/1.1\r\nHost: fixture\r\nAuthorization: Bearer {token}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
        let mut b = Vec::new();
        s.read_to_end(&mut b).await.unwrap();
        let h = b.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        (
            std::str::from_utf8(&b[..h])
                .unwrap()
                .split_whitespace()
                .nth(1)
                .unwrap()
                .parse()
                .unwrap(),
            b[h + 4..].to_vec(),
        )
    }
    #[tokio::test]
    async fn sixteen_bad_candidates_do_not_starve_the_next_valid_candidate() {
        let uploads = (0..17)
            .map(|_| UploadRef {
                space_id: Uuid::new_v4(),
                upload_id: Uuid::new_v4(),
                operation_id: Uuid::new_v4(),
            })
            .collect::<Vec<_>>();
        let good = uploads[16].upload_id;
        let state = Arc::new(Mutex::new((
            uploads,
            HashSet::new(),
            Vec::new(),
            Vec::new(),
        )));
        let (app, a) = listen(
            Router::new()
                .route("/internal/dev/upload", post(dispatch))
                .with_state(App {
                    state: state.clone(),
                    good,
                }),
        )
        .await;
        let tokens = (b'a'..=b'e')
            .map(|c| String::from_utf8(vec![c; 64]).unwrap())
            .collect::<Vec<_>>();
        let (provider, p) =
            listen(crate::fake_provider::router(&tokens[3], &tokens[4]).unwrap()).await;
        let (routes, _) = loopback_routes(LoopbackConfig {
            app,
            provider,
            internal_token: tokens[0].clone(),
            client_token: tokens[1].clone(),
            cleanup_token: tokens[2].clone(),
            provider_write: tokens[3].clone(),
            provider_delete: tokens[4].clone(),
        })
        .unwrap();
        let (broker, b) = listen(routes).await;
        let (status, _) = request(broker, &tokens[2]).await;
        assert_eq!(
            state.lock().await.2.len(),
            16,
            "one failure must not stop remainder of round"
        );
        assert_eq!(status, 503);
        assert_eq!(
            state.lock().await.1.len(),
            16,
            "failed candidates durably deferred"
        );
        assert_eq!(request(broker, &tokens[2]).await.0, 202);
        assert_eq!(state.lock().await.3, vec![good]);
        assert_eq!(request(broker, &tokens[2]).await.0, 204);
        a.abort();
        p.abort();
        b.abort();
    }
}

#[cfg(test)]
mod finish_regression {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use axum::middleware::Next;
    use serde_json::{Value, json};
    use tokio::{net::TcpListener, sync::Mutex};

    #[derive(Clone, Copy)]
    enum Reply {
        Ack,
        DropOnce,
        DropTwice,
        DenyOnce,
        Deny,
    }

    #[derive(Default)]
    struct Observed {
        calls: Vec<Value>,
        commits: usize,
    }

    async fn read_call(socket: &mut TcpStream) -> Value {
        let mut wire = Vec::new();
        let cut = loop {
            wire.push(socket.read_u8().await.unwrap());
            assert!(wire.len() <= 4096);
            if wire.ends_with(b"\r\n\r\n") {
                break wire.len() - 4;
            }
        };
        let headers = std::str::from_utf8(&wire[..cut]).unwrap();
        assert!(headers.starts_with("POST /internal/dev/upload HTTP/1.1\r\n"));
        let length: usize = headers
            .lines()
            .find_map(|line| line.strip_prefix("Content-Length: "))
            .unwrap()
            .parse()
            .unwrap();
        assert!(length <= 4096);
        let mut body = vec![0; length];
        socket.read_exact(&mut body).await.unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    async fn respond(socket: &mut TcpStream, status: &str, body: &Value) {
        let body = serde_json::to_vec(body).unwrap();
        socket
            .write_all(
                format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        socket.write_all(&body).await.unwrap();
    }

    async fn exercise(reply: Reply, expected_status: StatusCode, expected_calls: &[&str]) {
        let bytes = b"synthetic multipart bytes";
        let size = u64::try_from(bytes.len()).unwrap();
        let digest: [u8; 32] = Sha256::digest(bytes).into();
        let ticket = Uuid::new_v4();
        let object = Uuid::new_v4();
        let owner = Uuid::new_v4();
        let facts = WriteFacts {
            ticket,
            object,
            scope: Scope {
                space: Uuid::new_v4(),
                owner,
                connection: Uuid::new_v4(),
                connection_owner: owner,
            },
            part: 0,
            size,
            digest,
            deadline: i64::try_from(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs(),
            )
            .unwrap()
                + 60,
        };
        let observed = Arc::new(Mutex::new(Observed::default()));
        let app_observed = observed.clone();
        let app_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let app = app_listener.local_addr().unwrap();
        let app_task = tokio::spawn(async move {
            let mut finishes = 0;
            loop {
                let (mut socket, _) = app_listener.accept().await.unwrap();
                let call = read_call(&mut socket).await;
                let mut st = app_observed.lock().await;
                st.calls.push(call.clone());
                match call["kind"].as_str().unwrap() {
                    "consume" => respond(&mut socket, "200 OK", &json!(facts)).await,
                    "finish" => {
                        finishes += 1;
                        if matches!(reply, Reply::Deny)
                            || (matches!(reply, Reply::DenyOnce) && finishes == 1)
                        {
                            respond(&mut socket, "404 Not Found", &Value::Null).await;
                            continue;
                        }
                        // Commit the synthetic record before dropping its ACK.
                        // A repeated exact Finish is only an acknowledgement.
                        if st.commits == 0 {
                            st.commits = 1;
                        }
                        if (matches!(reply, Reply::DropOnce) && finishes == 1)
                            || matches!(reply, Reply::DropTwice)
                        {
                            drop(socket);
                            continue;
                        }
                        respond(&mut socket, "200 OK", &Value::Null).await;
                    }
                    "abort" => {
                        let status = if st.commits == 0 {
                            "200 OK"
                        } else {
                            "404 Not Found"
                        };
                        respond(&mut socket, status, &Value::Null).await;
                    }
                    _ => panic!("unexpected call"),
                }
            }
        });
        let tokens = (b'a'..=b'e')
            .map(|c| String::from_utf8(vec![c; 64]).unwrap())
            .collect::<Vec<_>>();
        let put_count = Arc::new(AtomicU64::new(0));
        let counter = put_count.clone();
        let provider_routes = crate::fake_provider::router(&tokens[3], &tokens[4])
            .unwrap()
            .layer(axum::middleware::from_fn(
                move |request: Request, next: Next| {
                    let counter = counter.clone();
                    async move {
                        if request.method() == axum::http::Method::PUT {
                            counter.fetch_add(1, Ordering::SeqCst);
                        }
                        next.run(request).await
                    }
                },
            ));
        let provider_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let provider = provider_listener.local_addr().unwrap();
        let provider_task = tokio::spawn(async move {
            axum::serve(provider_listener, provider_routes)
                .await
                .unwrap();
        });
        let (routes, audit) = loopback_routes(LoopbackConfig {
            app,
            provider,
            internal_token: tokens[0].clone(),
            client_token: tokens[1].clone(),
            cleanup_token: tokens[2].clone(),
            provider_write: tokens[3].clone(),
            provider_delete: tokens[4].clone(),
        })
        .unwrap();
        let broker_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let broker = broker_listener.local_addr().unwrap();
        let broker_task = tokio::spawn(async move {
            axum::serve(broker_listener, routes).await.unwrap();
        });
        let mut socket = TcpStream::connect(broker).await.unwrap();
        socket.write_all(format!("PUT /v1/dev/upload/parts/{ticket} HTTP/1.1\r\nHost: fixture\r\nAuthorization: Bearer {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", tokens[1], bytes.len()).as_bytes()).await.unwrap();
        socket.write_all(bytes).await.unwrap();
        let mut wire = Vec::new();
        tokio::time::timeout(Duration::from_secs(30), socket.read_to_end(&mut wire))
            .await
            .unwrap()
            .unwrap();
        let cut = wire.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let status: u16 = std::str::from_utf8(&wire[..cut])
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let st = observed.lock().await;
        assert_eq!(status, expected_status.as_u16());
        assert_eq!(st.calls.len(), expected_calls.len());
        for (call, kind) in st.calls.iter().zip(expected_calls) {
            assert_eq!(
                call,
                &json!({"kind":kind,"ticket":ticket,"size":size,"digest":digest})
            );
        }
        assert_eq!(st.commits, usize::from(!matches!(reply, Reply::Deny)));
        assert_eq!(put_count.load(Ordering::SeqCst), 1);
        assert_eq!(audit.load(Ordering::SeqCst), 1);
        app_task.abort();
        provider_task.abort();
        broker_task.abort();
    }

    #[tokio::test]
    async fn finish_lost_after_commit_retries_exact_ack_without_another_put_or_abort() {
        exercise(
            Reply::DropOnce,
            StatusCode::NO_CONTENT,
            &["consume", "finish", "finish"],
        )
        .await;
    }

    #[tokio::test]
    async fn finish_two_lost_responses_are_bounded_and_abort_cannot_undo_commit() {
        exercise(
            Reply::DropTwice,
            DENY,
            &["consume", "finish", "finish", "abort"],
        )
        .await;
    }

    #[tokio::test]
    async fn finish_repeated_denial_aborts_after_exact_bounded_retry() {
        exercise(Reply::Deny, DENY, &["consume", "finish", "finish", "abort"]).await;
    }

    #[tokio::test]
    async fn finish_first_failure_before_commit_retries_exact_request() {
        exercise(
            Reply::DenyOnce,
            StatusCode::NO_CONTENT,
            &["consume", "finish", "finish"],
        )
        .await;
    }

    #[tokio::test]
    async fn finish_normal_ack_does_not_retry() {
        exercise(Reply::Ack, StatusCode::NO_CONTENT, &["consume", "finish"]).await;
    }
}
