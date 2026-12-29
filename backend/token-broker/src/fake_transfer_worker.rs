//! Explicit development-only ownership copy and purge. Every provider call
//! re-resolves the exact durable app claim; no DB or real provider material.
use crate::{
    fake_read_broker::{WireReply, exchange},
    operation_guard::{
        BrokerDecision, BrokerMode, BrokerOperation, BrokerPurpose, BrokerRequest, CopyDestination,
        MaterialKind, ObjectRegistration, TokenMaterialLatch, authorize,
    },
};
use duovault_domain::{
    cloud_connection::CloudServingState,
    ids::{AccountId, CloudConnectionId, SpaceId},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::{
    fmt,
    net::SocketAddr,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::time::Instant;
use uuid::Uuid;

const CHUNK: u64 = 1024 * 1024;
const MAX_OBJECT: u64 = 64 * CHUNK;
const MAX_CAPACITY: u64 = 128 * CHUNK;
const META: u64 = 8192;
const TIMEOUT: Duration = Duration::from_secs(8);
const LEASE: Duration = Duration::from_secs(120);
const DELAY: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CopyEndpoint {
    pub connection: Uuid,
    pub object: Uuid,
    pub owner: Uuid,
}
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CopyPlan {
    pub claim: Uuid,
    pub fence: u64,
    pub deadline: i64,
    pub transfer: Uuid,
    pub space: Uuid,
    pub source: CopyEndpoint,
    pub destination: CopyEndpoint,
    pub size: u64,
    pub digest: [u8; 32],
}
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PurgeKind {
    CancelledDestination,
    RetiredSource,
}
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PurgePlan {
    pub claim: Uuid,
    pub fence: u64,
    pub deadline: i64,
    pub transfer: Uuid,
    pub space: Uuid,
    pub endpoint: CopyEndpoint,
    pub kind: PurgeKind,
}
#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum CopyCall {
    Claim {
        worker: Uuid,
    },
    Resolve {
        worker: Uuid,
        claim: Uuid,
        fence: u64,
    },
    Verified {
        worker: Uuid,
        claim: Uuid,
        fence: u64,
        size: u64,
        digest: [u8; 32],
    },
}
#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum PurgeCall {
    Claim {
        worker: Uuid,
    },
    Resolve {
        worker: Uuid,
        claim: Uuid,
        fence: u64,
    },
    Complete {
        worker: Uuid,
        claim: Uuid,
        fence: u64,
        object: Uuid,
    },
}
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapacityObservation {
    pub connection: Uuid,
    pub available_bytes: u64,
}

pub struct TransferCopyConfig {
    pub app: SocketAddr,
    pub source_provider: SocketAddr,
    pub destination_provider: SocketAddr,
    pub internal_token: String,
    pub provider_read: String,
    pub provider_write: String,
    pub worker: Uuid,
    pub after_verified_delay: Duration,
}
pub struct TransferPurgeConfig {
    pub app: SocketAddr,
    pub source_provider: SocketAddr,
    pub destination_provider: SocketAddr,
    pub internal_token: String,
    pub source_delete: String,
    pub destination_delete: String,
    pub worker: Uuid,
    pub after_verified_delay: Duration,
}
pub struct LoopbackTransferCopyWorker(TransferCopyConfig);
pub struct LoopbackTransferPurgeWorker(TransferPurgeConfig);
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferStep {
    Idle,
    Completed,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransferError;
impl fmt::Display for TransferError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("fixture transfer unavailable")
    }
}
impl std::error::Error for TransferError {}

struct Budget {
    deadline: i64,
    monotonic: Instant,
}
impl Budget {
    fn absolute(deadline: i64) -> Result<Duration, TransferError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| TransferError)?;
        Duration::from_secs(u64::try_from(deadline).map_err(|_| TransferError)?)
            .checked_sub(now)
            .filter(|v| !v.is_zero())
            .ok_or(TransferError)
    }
    fn new(deadline: i64) -> Result<Self, TransferError> {
        let remaining = Self::absolute(deadline)?;
        if remaining > LEASE {
            return Err(TransferError);
        }
        Ok(Self {
            deadline,
            monotonic: Instant::now().checked_add(remaining).ok_or(TransferError)?,
        })
    }
    fn remaining(&self) -> Result<Duration, TransferError> {
        let remaining = Self::absolute(self.deadline)?
            .min(self.monotonic.saturating_duration_since(Instant::now()));
        if remaining.is_zero() {
            Err(TransferError)
        } else {
            Ok(remaining)
        }
    }
}
fn valid(t: &str) -> bool {
    t.len() == 64
        && t.bytes()
            .all(|c| c.is_ascii_digit() || matches!(c, b'a'..=b'f'))
}
fn valid_config(a: [SocketAddr; 3], t: [&str; 3], worker: Uuid, delay: Duration) -> bool {
    a.iter().all(|v| v.ip().is_loopback() && v.port() != 0)
        && a[0] != a[1]
        && a[0] != a[2]
        && a[1] != a[2]
        && t.iter().all(|v| valid(v))
        && t[0] != t[1]
        && t[0] != t[2]
        && t[1] != t[2]
        && !worker.is_nil()
        && delay <= DELAY
}
fn endpoint(e: CopyEndpoint) -> Result<(AccountId, CloudConnectionId), TransferError> {
    if e.object.is_nil() {
        return Err(TransferError);
    }
    Ok((
        AccountId::from_uuid(e.owner).ok_or(TransferError)?,
        CloudConnectionId::from_uuid(e.connection).ok_or(TransferError)?,
    ))
}
fn hex(digest: [u8; 32]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(64);
    for b in digest {
        let _ = write!(s, "{b:02x}");
    }
    s
}
fn json<T: DeserializeOwned>(reply: WireReply, code: u16) -> Result<T, TransferError> {
    if reply.code != code || reply.content_type.as_deref() != Some("application/json") {
        return Err(TransferError);
    }
    serde_json::from_slice(&reply.body).map_err(|_| TransferError)
}
async fn app_call<T: DeserializeOwned, C: Serialize>(
    app: SocketAddr,
    token: &str,
    path: &str,
    call: C,
    budget: Duration,
) -> Result<T, TransferError> {
    let body = serde_json::to_vec(&call).map_err(|_| TransferError)?;
    let head = format!(
        "POST {path} HTTP/1.1\r\nHost: fixture-app\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    json(
        exchange(app, &head, &body, META, budget)
            .await
            .map_err(|_| TransferError)?,
        200,
    )
}
#[allow(clippy::too_many_arguments)] // Typed endpoint, fixed method/suffix, exact range; never caller URL.
async fn provider(
    addr: SocketAddr,
    token: &str,
    method: &str,
    e: CopyEndpoint,
    suffix: &str,
    body: &[u8],
    range: Option<(u64, u64)>,
    budget: Duration,
) -> Result<WireReply, TransferError> {
    endpoint(e)?;
    if body.len() > usize::try_from(CHUNK).map_err(|_| TransferError)? {
        return Err(TransferError);
    }
    let range = range.map_or_else(String::new, |(a, b)| format!("Range: bytes={a}-{b}\r\n"));
    let head = format!(
        "{method} /internal/fake/v1/objects/{}/{}{suffix} HTTP/1.1\r\nHost: fixture-provider\r\nAuthorization: Bearer {token}\r\nContent-Length: {}\r\nContent-Type: application/octet-stream\r\n{range}Connection: close\r\n\r\n",
        e.connection,
        e.object,
        body.len()
    );
    exchange(
        addr,
        &head,
        body,
        if range.is_empty() { META } else { CHUNK },
        budget,
    )
    .await
    .map_err(|_| TransferError)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Status {
    connection: Uuid,
    object: Uuid,
    state: String,
    size: Option<u64>,
    sha256: Option<String>,
    parts: Option<u32>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Part {
    connection: Uuid,
    object: Uuid,
    part: u32,
    state: String,
    size: Option<u64>,
    sha256: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    size: u64,
    sha256: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Absence {
    connection: Uuid,
    object: Uuid,
    state: String,
}

fn copy_authority(p: CopyPlan) -> Result<(), TransferError> {
    if p.claim.is_nil()
        || p.transfer.is_nil()
        || p.fence == 0
        || !(1..=MAX_OBJECT).contains(&p.size)
    {
        return Err(TransferError);
    }
    let space = SpaceId::from_uuid(p.space).ok_or(TransferError)?;
    let (owner, c) = endpoint(p.source)?;
    let (dest_owner, d) = endpoint(p.destination)?;
    if owner == dest_owner || c == d || p.source.object == p.destination.object {
        return Err(TransferError);
    }
    let req = BrokerRequest {
        connection_id: c,
        connection_owner: owner,
        space_owner: owner,
        space_id: space,
        serving_state: CloudServingState::Usable,
        mode: BrokerMode::Normal,
        purpose: BrokerPurpose::OwnershipTransferCopy,
        operation: BrokerOperation::CopyObject,
        object: ObjectRegistration::Registered {
            space_id: space,
            connection_id: c,
        },
        destination: Some(CopyDestination {
            connection_id: d,
            serving_state: CloudServingState::Usable,
        }),
    };
    let BrokerDecision::Permit(permit) = authorize(
        &req,
        &TokenMaterialLatch::genesis_stored(c, MaterialKind::ConnectionRefresh),
    ) else {
        return Err(TransferError);
    };
    let _effect = permit.into_audit_effect();
    Ok(())
}
fn purge_authority(p: PurgePlan) -> Result<(), TransferError> {
    if p.claim.is_nil() || p.transfer.is_nil() || p.fence == 0 {
        return Err(TransferError);
    }
    let space = SpaceId::from_uuid(p.space).ok_or(TransferError)?;
    let (owner, c) = endpoint(p.endpoint)?;
    // Historical owner from the exclusive app purge claim, not today's owner.
    let req = BrokerRequest {
        connection_id: c,
        connection_owner: owner,
        space_owner: owner,
        space_id: space,
        serving_state: CloudServingState::LockedCloud,
        mode: BrokerMode::DeleteOnly,
        purpose: BrokerPurpose::BackgroundDeletion,
        operation: BrokerOperation::DeleteObject,
        object: match p.kind {
            PurgeKind::CancelledDestination => ObjectRegistration::OrphanPendingDelete {
                space_id: space,
                connection_id: c,
            },
            PurgeKind::RetiredSource => ObjectRegistration::Registered {
                space_id: space,
                connection_id: c,
            },
        },
        destination: None,
    };
    let BrokerDecision::Permit(permit) = authorize(
        &req,
        &TokenMaterialLatch::genesis_stored(c, MaterialKind::DeleteOnly),
    ) else {
        return Err(TransferError);
    };
    let _effect = permit.into_audit_effect();
    Ok(())
}
const COPY_PATH: &str = "/internal/dev/transfer-copy";
const PURGE_PATH: &str = "/internal/dev/transfer-purge";
impl LoopbackTransferCopyWorker {
    /// Separate fixed listeners and credentials: copy has no delete material.
    #[must_use]
    pub fn new(c: TransferCopyConfig) -> Option<Self> {
        valid_config(
            [c.app, c.source_provider, c.destination_provider],
            [&c.internal_token, &c.provider_read, &c.provider_write],
            c.worker,
            c.after_verified_delay,
        )
        .then_some(Self(c))
    }
    async fn call<T: DeserializeOwned>(
        &self,
        c: CopyCall,
        budget: Duration,
    ) -> Result<T, TransferError> {
        app_call(self.0.app, &self.0.internal_token, COPY_PATH, c, budget).await
    }
    async fn resolve(&self, p: CopyPlan, b: &Budget) -> Result<(), TransferError> {
        let current: CopyPlan = self
            .call(
                CopyCall::Resolve {
                    worker: self.0.worker,
                    claim: p.claim,
                    fence: p.fence,
                },
                b.remaining()?,
            )
            .await?;
        if current != p {
            return Err(TransferError);
        }
        copy_authority(current)
    }
    async fn status(&self, p: CopyPlan, b: &Budget) -> Result<Status, TransferError> {
        self.resolve(p, b).await?;
        let status: Status = json(
            provider(
                self.0.destination_provider,
                &self.0.provider_write,
                "GET",
                p.destination,
                "/copy-status",
                &[],
                None,
                b.remaining()?,
            )
            .await?,
            200,
        )?;
        if status.connection != p.destination.connection || status.object != p.destination.object {
            return Err(TransferError);
        }
        Ok(status)
    }
    /// Independently observe fake provider capacity for the app-selected
    /// destination connection. This is a bounded fixture observation only.
    /// # Errors
    /// Refuses malformed/wrong connection or ambiguous provider responses.
    pub async fn observe_capacity(
        &self,
        connection: Uuid,
    ) -> Result<CapacityObservation, TransferError> {
        provider_capacity(
            self.0.destination_provider,
            &self.0.provider_write,
            connection,
        )
        .await
    }
    /// One claimed object. Source ranges and destination parts never exceed
    /// one MiB, retry verifies exact prior part before skipping; no overwrite.
    /// # Errors
    /// Generic unavailable/stale/mismatched provider/app outcomes.
    pub async fn copy_step(&self) -> Result<TransferStep, TransferError> {
        self.copy_step_with_verified(|| {}).await
    }
    /// Test-only marker after independent destination verification, before CAS.
    /// # Errors
    /// Generic closed failure; no inferred completion or inline retry.
    pub async fn copy_step_with_verified<F: FnOnce()>(
        &self,
        marker: F,
    ) -> Result<TransferStep, TransferError> {
        let Some(p): Option<CopyPlan> = self
            .call(
                CopyCall::Claim {
                    worker: self.0.worker,
                },
                TIMEOUT,
            )
            .await?
        else {
            return Ok(TransferStep::Idle);
        };
        let b = Budget::new(p.deadline)?;
        let want = hex(p.digest);
        let status = self.status(p, &b).await?;
        if p.fence == 1 && status.state != "unknown" {
            return Err(TransferError);
        }
        let already_complete = status.state == "complete"
            && status.size == Some(p.size)
            && status.sha256.as_deref() == Some(&want)
            && status.parts.is_none();
        if !already_complete {
            let parts = u32::try_from(p.size.div_ceil(CHUNK)).map_err(|_| TransferError)?;
            let empty = status.state == "unknown"
                && status.size.is_none()
                && status.sha256.is_none()
                && status.parts.is_none();
            let pending = status.state == "multipart"
                && status.size.is_some_and(|s| s <= p.size)
                && status.sha256.is_none()
                && status.parts.is_some_and(|n| n <= parts);
            if !empty && !pending {
                return Err(TransferError);
            }
            let mut hash = Sha256::new();
            for index in 0..parts {
                let start = u64::from(index) * CHUNK;
                let end = (start + CHUNK).min(p.size) - 1;
                self.resolve(p, &b).await?;
                let read = provider(
                    self.0.source_provider,
                    &self.0.provider_read,
                    "GET",
                    p.source,
                    "/range",
                    &[],
                    Some((start, end)),
                    b.remaining()?,
                )
                .await?;
                if read.code != 206
                    || read.content_type.as_deref() != Some("application/octet-stream")
                    || read.content_range.as_deref()
                        != Some(&format!("bytes {start}-{end}/{}", p.size))
                    || u64::try_from(read.body.len()).map_err(|_| TransferError)? != end - start + 1
                {
                    return Err(TransferError);
                }
                hash.update(&read.body);
                let digest = hex(Sha256::digest(&read.body).into());
                let size = end - start + 1;
                self.resolve(p, &b).await?;
                let part: Part = json(
                    provider(
                        self.0.destination_provider,
                        &self.0.provider_write,
                        "GET",
                        p.destination,
                        &format!("/parts/{index}/copy-status"),
                        &[],
                        None,
                        b.remaining()?,
                    )
                    .await?,
                    200,
                )?;
                if part.connection != p.destination.connection
                    || part.object != p.destination.object
                    || part.part != index
                {
                    return Err(TransferError);
                }
                if part.state == "present" {
                    if part.size != Some(size) || part.sha256.as_deref() != Some(&digest) {
                        return Err(TransferError);
                    }
                    continue;
                }
                if part.state != "missing" || part.size.is_some() || part.sha256.is_some() {
                    return Err(TransferError);
                }
                self.resolve(p, &b).await?;
                let receipt: Receipt = json(
                    provider(
                        self.0.destination_provider,
                        &self.0.provider_write,
                        "PUT",
                        p.destination,
                        &format!("/parts/{index}"),
                        &read.body,
                        None,
                        b.remaining()?,
                    )
                    .await?,
                    201,
                )?;
                if receipt.size != size || receipt.sha256 != digest {
                    return Err(TransferError);
                }
            }
            if hex(hash.finalize().into()) != want {
                return Err(TransferError);
            }
            self.resolve(p, &b).await?;
            let body =
                serde_json::to_vec(&serde_json::json!({"parts":parts,"size":p.size,"sha256":want}))
                    .map_err(|_| TransferError)?;
            let receipt: Receipt = json(
                provider(
                    self.0.destination_provider,
                    &self.0.provider_write,
                    "POST",
                    p.destination,
                    "/complete",
                    &body,
                    None,
                    b.remaining()?,
                )
                .await?,
                200,
            )?;
            if receipt.size != p.size || receipt.sha256 != want {
                return Err(TransferError);
            }
        }
        let status = self.status(p, &b).await?;
        if status.state != "complete"
            || status.size != Some(p.size)
            || status.sha256.as_deref() != Some(&want)
            || status.parts.is_some()
        {
            return Err(TransferError);
        }
        marker();
        if !self.0.after_verified_delay.is_zero() {
            tokio::time::timeout(
                b.remaining()?,
                tokio::time::sleep(self.0.after_verified_delay),
            )
            .await
            .map_err(|_| TransferError)?;
        }
        self.resolve(p, &b).await?;
        self.call::<()>(
            CopyCall::Verified {
                worker: self.0.worker,
                claim: p.claim,
                fence: p.fence,
                size: p.size,
                digest: p.digest,
            },
            b.remaining()?,
        )
        .await?;
        Ok(TransferStep::Completed)
    }
}
impl LoopbackTransferPurgeWorker {
    /// Purge has no read/write material. Distinct fixed source and destination
    /// listeners and delete tokens, selected only by the durable purge kind.
    #[must_use]
    pub fn new(c: TransferPurgeConfig) -> Option<Self> {
        valid_config(
            [c.app, c.source_provider, c.destination_provider],
            [&c.internal_token, &c.source_delete, &c.destination_delete],
            c.worker,
            c.after_verified_delay,
        )
        .then_some(Self(c))
    }
    async fn call<T: DeserializeOwned>(
        &self,
        c: PurgeCall,
        budget: Duration,
    ) -> Result<T, TransferError> {
        app_call(self.0.app, &self.0.internal_token, PURGE_PATH, c, budget).await
    }
    async fn resolve(&self, p: PurgePlan, b: &Budget) -> Result<(), TransferError> {
        let current: PurgePlan = self
            .call(
                PurgeCall::Resolve {
                    worker: self.0.worker,
                    claim: p.claim,
                    fence: p.fence,
                },
                b.remaining()?,
            )
            .await?;
        if current != p {
            return Err(TransferError);
        }
        purge_authority(current)
    }
    /// One exact durable purge; DELETE plus explicit authenticated tombstone,
    /// never generic 404, then app CAS.
    /// # Errors
    /// Generic closed refusal on unavailable or stale result.
    pub async fn purge_step(&self) -> Result<TransferStep, TransferError> {
        self.purge_step_with_verified(|| {}).await
    }
    /// Test-only marker after absence verified, before app CAS.
    /// # Errors
    /// Generic closed refusal; no inferred completion.
    pub async fn purge_step_with_verified<F: FnOnce()>(
        &self,
        marker: F,
    ) -> Result<TransferStep, TransferError> {
        let Some(p): Option<PurgePlan> = self
            .call(
                PurgeCall::Claim {
                    worker: self.0.worker,
                },
                TIMEOUT,
            )
            .await?
        else {
            return Ok(TransferStep::Idle);
        };
        let b = Budget::new(p.deadline)?;
        let (addr, token) = match p.kind {
            PurgeKind::CancelledDestination => {
                (self.0.destination_provider, &self.0.destination_delete)
            }
            PurgeKind::RetiredSource => (self.0.source_provider, &self.0.source_delete),
        };
        self.resolve(p, &b).await?;
        let response = provider(
            addr,
            token,
            "DELETE",
            p.endpoint,
            "",
            &[],
            None,
            b.remaining()?,
        )
        .await?;
        if response.code != 204 || !response.body.is_empty() {
            return Err(TransferError);
        }
        self.resolve(p, &b).await?;
        let absence: Absence = json(
            provider(
                addr,
                token,
                "GET",
                p.endpoint,
                "/verification",
                &[],
                None,
                b.remaining()?,
            )
            .await?,
            200,
        )?;
        if absence.connection != p.endpoint.connection
            || absence.object != p.endpoint.object
            || absence.state != "absent"
        {
            return Err(TransferError);
        }
        marker();
        if !self.0.after_verified_delay.is_zero() {
            tokio::time::timeout(
                b.remaining()?,
                tokio::time::sleep(self.0.after_verified_delay),
            )
            .await
            .map_err(|_| TransferError)?;
        }
        self.resolve(p, &b).await?;
        self.call::<()>(
            PurgeCall::Complete {
                worker: self.0.worker,
                claim: p.claim,
                fence: p.fence,
                object: p.endpoint.object,
            },
            b.remaining()?,
        )
        .await?;
        Ok(TransferStep::Completed)
    }
}

async fn provider_capacity(
    destination_provider: SocketAddr,
    provider_write: &str,
    connection: Uuid,
) -> Result<CapacityObservation, TransferError> {
    if connection.is_nil() {
        return Err(TransferError);
    }
    let head = format!(
        "GET /internal/fake/v1/capacity/{connection} HTTP/1.1\r\nHost: fixture-provider\r\nAuthorization: Bearer {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        provider_write
    );
    let facts: CapacityObservation = json(
        exchange(destination_provider, &head, &[], META, TIMEOUT)
            .await
            .map_err(|_| TransferError)?,
        200,
    )?;
    if facts.connection != connection || facts.available_bytes > MAX_CAPACITY {
        return Err(TransferError);
    }
    Ok(facts)
}

/// Separate fake capacity verifier: only the broker holds provider write
/// material (the existing fixture capacity/status credential).
pub struct CapacityVerifierConfig {
    pub provider: SocketAddr,
    pub provider_write: String,
    pub app_token: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CapacityRequest {
    connection: Uuid,
}

#[must_use]
pub fn capacity_verifier_routes(config: CapacityVerifierConfig) -> Option<axum::Router> {
    use axum::{Router, routing::post};
    if !config.provider.ip().is_loopback()
        || config.provider.port() == 0
        || !valid(&config.provider_write)
        || !valid(&config.app_token)
        || config.provider_write == config.app_token
    {
        return None;
    }
    Some(
        Router::new()
            .route("/internal/dev/transfer-capacity", post(capacity_route))
            .layer(axum::middleware::map_response(capacity_no_store))
            .with_state(std::sync::Arc::new(config)),
    )
}
async fn capacity_no_store(mut response: axum::response::Response) -> axum::response::Response {
    response.headers_mut().insert(
        "cache-control",
        axum::http::HeaderValue::from_static("no-store"),
    );
    response
}
async fn capacity_route(
    axum::extract::State(config): axum::extract::State<std::sync::Arc<CapacityVerifierConfig>>,
    request: axum::extract::Request,
) -> Result<axum::Json<CapacityObservation>, axum::http::StatusCode> {
    use subtle::ConstantTimeEq;
    let deny = axum::http::StatusCode::NOT_FOUND;
    let mut values = request.headers().get_all("authorization").iter();
    let raw = values
        .next()
        .and_then(|v| v.as_bytes().strip_prefix(b"Bearer "))
        .ok_or(deny)?;
    if values.next().is_some()
        || raw.len() != config.app_token.len()
        || !bool::from(raw.ct_eq(config.app_token.as_bytes()))
    {
        return Err(deny);
    }
    let body = axum::body::to_bytes(request.into_body(), 1024)
        .await
        .map_err(|_| deny)?;
    let v: CapacityRequest = serde_json::from_slice(&body).map_err(|_| deny)?;
    provider_capacity(config.provider, &config.provider_write, v.connection)
        .await
        .map(axum::Json)
        .map_err(|_| deny)
}

/// App-side caller holds only the distinct internal capacity-verifier token.
/// # Errors
/// Denies malformed, unauthenticated, wrong or unbounded capacity response.
pub async fn observe_transfer_capacity(
    broker: SocketAddr,
    token: &str,
    connection: Uuid,
) -> Result<CapacityObservation, TransferError> {
    if !broker.ip().is_loopback() || broker.port() == 0 || !valid(token) || connection.is_nil() {
        return Err(TransferError);
    }
    let facts: CapacityObservation = app_call(
        broker,
        token,
        "/internal/dev/transfer-capacity",
        CapacityRequest { connection },
        TIMEOUT,
    )
    .await?;
    if facts.connection != connection || facts.available_bytes > MAX_CAPACITY {
        return Err(TransferError);
    }
    Ok(facts)
}
