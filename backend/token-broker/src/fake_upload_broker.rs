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
    response::Response,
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
    let receipt = b
        .provider
        .write_part(f.scope.connection, f.object, f.part, &bytes)
        .await
        .map_err(|_| DENY)?;
    if receipt.size != size || receipt.sha256 != format!("{:x}", Sha256::digest(&bytes)) {
        return Err(DENY);
    }
    let _: () = b
        .call(InternalCall::Finish {
            ticket,
            size,
            digest,
        })
        .await?;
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
async fn sweep(State(b): State<Arc<Broker>>, headers: HeaderMap) -> Result<StatusCode, StatusCode> {
    sweep_round(&b, &headers, None).await
}
async fn scoped_sweep(
    State(b): State<Arc<Broker>>,
    Path(space): Path<Uuid>,
    headers: HeaderMap,
) -> Result<StatusCode, StatusCode> {
    if space.is_nil() {
        return Err(DENY);
    }
    sweep_round(&b, &headers, Some(space)).await
}
async fn sweep_round(
    b: &Broker,
    headers: &HeaderMap,
    space: Option<Uuid>,
) -> Result<StatusCode, StatusCode> {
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
        return Ok(StatusCode::NO_CONTENT);
    }
    for upload in candidates {
        if space.is_some_and(|s| s != upload.space_id) {
            return Err(DENY);
        }
        purge_one(b, upload).await?;
    }
    Ok(StatusCode::ACCEPTED)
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
