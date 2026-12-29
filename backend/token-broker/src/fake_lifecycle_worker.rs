//! Explicit development-only delete worker. App remains the sole DB writer:
//! Claim CAS -> Resolve current exclusive claim -> broker DeleteOnly guard
//! -> actual fake-provider DELETE and authenticated exact-object absence
//! -> app Complete CAS. No provider list without exact durable claim, no
//! caller-selected host/path, DB credentials, write/read provider material,
//! or offline cached authorization. No production service or real-provider
//! API claim. Ambiguous results never result in Complete.
use crate::{
    fake_upload_broker::Scope,
    operation_guard::{
        BrokerDecision, BrokerMode, BrokerOperation, BrokerPurpose, BrokerRequest, MaterialKind,
        ObjectRegistration, TokenMaterialLatch, authorize,
    },
};
use duovault_domain::{
    cloud_connection::CloudServingState,
    ids::{AccountId, CloudConnectionId, SpaceId},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    fmt,
    net::SocketAddr,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::Instant,
};
use uuid::Uuid;

const MAX_WIRE_BODY: u64 = 8192;
const MAX_HEADERS: usize = 8192;
const CALL_TIMEOUT: Duration = Duration::from_secs(8);
// Ember's proposed 120s claim lease is a fixture-only ceiling. Durable
// app row/clock/fence is authoritative; this worker never extends leases.
const FIXTURE_LEASE_MAX: Duration = Duration::from_secs(120);
const MAX_TEST_DELAY: Duration = Duration::from_secs(30);

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum LifecycleCall {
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
    ReportDefinitiveFailure {
        worker: Uuid,
        receipt: DefinitiveFailureReceipt,
    },
}

/// The app chooses this exact durable job and object scope. `orphan=false`
/// is lawful here ONLY if app has exclusively authorized deletion of the
/// registered object (lifecycle transition already recorded); this worker
/// does not infer object eligibility from a provider response or local clock.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteClaim {
    pub claim: Uuid,
    pub fence: u64,
    pub deadline: i64,
    pub object: Uuid,
    pub scope: Scope,
    pub orphan: bool,
    /// Exact whole-Space deletion episode; item-only jobs have no episode.
    #[serde(default)]
    pub episode: Option<Uuid>,
}
/// Server-derived attempt binding; never accepted from a public client.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeletionAttempt {
    pub space: Uuid,
    pub episode: Uuid,
    pub claim: Uuid,
    pub fence: u64,
    pub connection: Uuid,
    pub object: Uuid,
}
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureKind {
    DefinitiveFailure,
}
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DefinitiveFailureReceipt {
    pub receipt_id: Uuid,
    pub kind: FailureKind,
    pub attempt: DeletionAttempt,
}
impl DeletionAttempt {
    #[must_use]
    pub fn from_claim(c: DeleteClaim) -> Option<Self> {
        Some(Self {
            space: c.scope.space,
            episode: c.episode?,
            claim: c.claim,
            fence: c.fence,
            connection: c.scope.connection,
            object: c.object,
        })
    }
}

pub struct LoopbackWorkerConfig {
    pub app: SocketAddr,
    pub provider: SocketAddr,
    pub internal_token: String,
    pub provider_delete: String,
    pub worker: Uuid,
    /// Explicit test-only fault-injection window after verified provider
    /// absence, before Complete. App fixture may SIGKILL child here.
    pub after_verified_delay: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepOutcome {
    Idle,
    Completed,
    /// Exact provider failure verified; no object absence/completion claim.
    DefinitiveFailure,
}

/// All worker errors are opaque. No provider URL, claim IDs, tokens, scope
/// labels or HTTP body are surfaced in errors or logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkerError;
impl fmt::Display for WorkerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("lifecycle cleanup unavailable")
    }
}
impl std::error::Error for WorkerError {}

pub struct LoopbackCleanupWorker {
    app: SocketAddr,
    provider: SocketAddr,
    internal_token: String,
    provider_delete: String,
    worker: Uuid,
    after_verified_delay: Duration,
}

fn valid_token(token: &str) -> bool {
    token.len() == 64
        && token
            .bytes()
            .all(|c| c.is_ascii_digit() || matches!(c, b'a'..=b'f'))
}

struct ClaimBudget {
    deadline: i64,
    monotonic: Instant,
}
impl ClaimBudget {
    fn actual_remaining(deadline: i64) -> Result<Duration, WorkerError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| WorkerError)?;
        let expiry = Duration::from_secs(u64::try_from(deadline).map_err(|_| WorkerError)?);
        expiry
            .checked_sub(now)
            .filter(|v| !v.is_zero())
            .ok_or(WorkerError)
    }
    fn new(deadline: i64) -> Result<Self, WorkerError> {
        let remaining = Self::actual_remaining(deadline)?;
        if remaining > FIXTURE_LEASE_MAX {
            return Err(WorkerError);
        }
        Ok(Self {
            deadline,
            monotonic: Instant::now().checked_add(remaining).ok_or(WorkerError)?,
        })
    }
    fn remaining(&self) -> Result<Duration, WorkerError> {
        let remaining = Self::actual_remaining(self.deadline)?
            .min(self.monotonic.saturating_duration_since(Instant::now()));
        if remaining.is_zero() {
            Err(WorkerError)
        } else {
            Ok(remaining)
        }
    }
}

struct WireReply {
    code: u16,
    content_type: Option<String>,
    body: Vec<u8>,
}
/// Strict bounded internal HTTP, no redirects, retries, arbitrary addresses,
/// compressed/chunked responses or ambiguous EOF-only success. Only fixed
/// route literals and typed UUID paths are constructed by the caller.
async fn exchange(
    addr: SocketAddr,
    head: &str,
    body: &[u8],
    budget: Duration,
) -> Result<WireReply, WorkerError> {
    if !addr.ip().is_loopback() || budget.is_zero() {
        return Err(WorkerError);
    }
    let cap = MAX_WIRE_BODY
        .checked_add(u64::try_from(MAX_HEADERS).map_err(|_| WorkerError)?)
        .ok_or(WorkerError)?;
    tokio::time::timeout(CALL_TIMEOUT.min(budget), async {
        let mut socket = TcpStream::connect(addr).await.map_err(|_| WorkerError)?;
        socket
            .write_all(head.as_bytes())
            .await
            .map_err(|_| WorkerError)?;
        socket.write_all(body).await.map_err(|_| WorkerError)?;
        let mut wire = Vec::new();
        socket
            .take(cap + 1)
            .read_to_end(&mut wire)
            .await
            .map_err(|_| WorkerError)?;
        if u64::try_from(wire.len()).map_err(|_| WorkerError)? > cap {
            return Err(WorkerError);
        }
        let cut = wire
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or(WorkerError)?;
        if cut > MAX_HEADERS {
            return Err(WorkerError);
        }
        let mut lines = std::str::from_utf8(&wire[..cut])
            .map_err(|_| WorkerError)?
            .split("\r\n");
        let code = lines
            .next()
            .ok_or(WorkerError)?
            .strip_prefix("HTTP/1.1 ")
            .ok_or(WorkerError)?
            .split_once(' ')
            .ok_or(WorkerError)?
            .0
            .parse::<u16>()
            .map_err(|_| WorkerError)?;
        let mut size = None;
        let mut content_type = None;
        for line in lines {
            let (name, value) = line.split_once(':').ok_or(WorkerError)?;
            if name.eq_ignore_ascii_case("transfer-encoding")
                || name.eq_ignore_ascii_case("content-encoding")
            {
                return Err(WorkerError);
            }
            if name.eq_ignore_ascii_case("content-length") {
                if size.is_some() {
                    return Err(WorkerError);
                }
                size = Some(value.trim().parse::<usize>().map_err(|_| WorkerError)?);
            } else if name.eq_ignore_ascii_case("content-type") {
                if content_type.is_some() {
                    return Err(WorkerError);
                }
                content_type = Some(value.trim().to_owned());
            }
        }
        let payload = wire.get(cut + 4..).ok_or(WorkerError)?;
        if u64::try_from(payload.len()).map_err(|_| WorkerError)? > MAX_WIRE_BODY
            || (size != Some(payload.len())
                && !(code == 204 && payload.is_empty() && size.is_none()))
        {
            return Err(WorkerError);
        }
        // 204 must never carry bytes (even an exact Content-Length).
        if code == 204 && !payload.is_empty() {
            return Err(WorkerError);
        }
        Ok(WireReply {
            code,
            content_type,
            body: payload.to_vec(),
        })
    })
    .await
    .map_err(|_| WorkerError)?
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum VerificationState {
    Absent,
    Present,
    Unknown,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Verification {
    state: VerificationState,
    connection: Uuid,
    object: Uuid,
}

impl LoopbackCleanupWorker {
    /// Explicit loopback-only configuration accepts strictly separate fake
    /// internal and delete credentials; no provider write/read credential.
    #[must_use]
    pub fn new(c: LoopbackWorkerConfig) -> Option<Self> {
        if !c.app.ip().is_loopback()
            || !c.provider.ip().is_loopback()
            || c.app.port() == 0
            || c.provider.port() == 0
            || c.app == c.provider
            || c.worker.is_nil()
            || !valid_token(&c.internal_token)
            || !valid_token(&c.provider_delete)
            || c.internal_token == c.provider_delete
            || c.after_verified_delay > MAX_TEST_DELAY
        {
            return None;
        }
        Some(Self {
            app: c.app,
            provider: c.provider,
            internal_token: c.internal_token,
            provider_delete: c.provider_delete,
            worker: c.worker,
            after_verified_delay: c.after_verified_delay,
        })
    }
    async fn call<T: DeserializeOwned>(
        &self,
        call: LifecycleCall,
        budget: Duration,
    ) -> Result<T, WorkerError> {
        let body = serde_json::to_vec(&call).map_err(|_| WorkerError)?;
        let head = format!(
            "POST /internal/dev/lifecycle-worker HTTP/1.1\r\nHost: fixture-app\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.internal_token,
            body.len()
        );
        let reply = exchange(self.app, &head, &body, budget).await?;
        if reply.code != 200 || reply.content_type.as_deref() != Some("application/json") {
            return Err(WorkerError);
        }
        serde_json::from_slice(&reply.body).map_err(|_| WorkerError)
    }
    fn authorize_claim(c: DeleteClaim) -> Result<(), WorkerError> {
        if c.claim.is_nil() || c.object.is_nil() || c.fence == 0 {
            return Err(WorkerError);
        }
        let space = SpaceId::from_uuid(c.scope.space).ok_or(WorkerError)?;
        let connection = CloudConnectionId::from_uuid(c.scope.connection).ok_or(WorkerError)?;
        let owner = AccountId::from_uuid(c.scope.owner).ok_or(WorkerError)?;
        let connection_owner = AccountId::from_uuid(c.scope.connection_owner).ok_or(WorkerError)?;
        let request = BrokerRequest {
            connection_id: connection,
            connection_owner,
            space_owner: owner,
            space_id: space,
            // Delete-only allowlist handles locked cloud explicitly.
            serving_state: CloudServingState::LockedCloud,
            mode: BrokerMode::DeleteOnly,
            purpose: BrokerPurpose::BackgroundDeletion,
            operation: BrokerOperation::DeleteObject,
            object: if c.orphan {
                ObjectRegistration::OrphanPendingDelete {
                    space_id: space,
                    connection_id: connection,
                }
            } else {
                ObjectRegistration::Registered {
                    space_id: space,
                    connection_id: connection,
                }
            },
            destination: None,
        };
        let latch = TokenMaterialLatch::genesis_stored(connection, MaterialKind::DeleteOnly);
        let BrokerDecision::Permit(permit) = authorize(&request, &latch) else {
            return Err(WorkerError);
        };
        // Consume one synthetic key-use effect before provider I/O. Real
        // persistent OCI key-use audit remains a separate production gate.
        let _event = permit.into_audit_effect();
        Ok(())
    }
    async fn delete_and_verify(
        &self,
        c: DeleteClaim,
        budget: &ClaimBudget,
    ) -> Result<Option<DefinitiveFailureReceipt>, WorkerError> {
        // Whole-space claims have an exact immutable deletion episode. A
        // separate fixture route binds a genuine explicit failure to that
        // episode and this claim, not to generic HTTP/network errors.
        let reply = if let Some(attempt) = DeletionAttempt::from_claim(c) {
            let body = serde_json::to_vec(&attempt).map_err(|_| WorkerError)?;
            let head = format!(
                "POST /internal/fake/v1/objects/{}/{}/lifecycle-attempt HTTP/1.1\r\nHost: fixture-provider\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                c.scope.connection,
                c.object,
                self.provider_delete,
                body.len()
            );
            let reply = exchange(self.provider, &head, &body, budget.remaining()?).await?;
            if reply.code == 422 && reply.content_type.as_deref() == Some("application/json") {
                let receipt: DefinitiveFailureReceipt =
                    serde_json::from_slice(&reply.body).map_err(|_| WorkerError)?;
                if receipt.receipt_id.is_nil()
                    || receipt.kind != FailureKind::DefinitiveFailure
                    || receipt.attempt != attempt
                {
                    return Err(WorkerError);
                }
                let head = format!(
                    "GET /internal/fake/v1/objects/{}/{}/lifecycle-failure/{} HTTP/1.1\r\nHost: fixture-provider\r\nAuthorization: Bearer {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    c.scope.connection, c.object, receipt.receipt_id, self.provider_delete
                );
                let proof = exchange(self.provider, &head, &[], budget.remaining()?).await?;
                if proof.code != 200 || proof.content_type.as_deref() != Some("application/json") {
                    return Err(WorkerError);
                }
                let verified: DefinitiveFailureReceipt =
                    serde_json::from_slice(&proof.body).map_err(|_| WorkerError)?;
                if verified != receipt {
                    return Err(WorkerError);
                }
                budget.remaining()?;
                return Ok(Some(verified));
            }
            reply
        } else {
            let head = format!(
                "DELETE /internal/fake/v1/objects/{}/{} HTTP/1.1\r\nHost: fixture-provider\r\nAuthorization: Bearer {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                c.scope.connection, c.object, self.provider_delete
            );
            exchange(self.provider, &head, &[], budget.remaining()?).await?
        };
        if reply.code != 204 || !reply.body.is_empty() {
            return Err(WorkerError);
        }
        // DELETE success alone is never confirmation. Query separate exact
        // authenticated absence status. Generic 404 (including wrong auth),
        // unknown/present, malformed or swapped ID all fail closed.
        let head = format!(
            "GET /internal/fake/v1/objects/{}/{}/verification HTTP/1.1\r\nHost: fixture-provider\r\nAuthorization: Bearer {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            c.scope.connection, c.object, self.provider_delete
        );
        let reply = exchange(self.provider, &head, &[], budget.remaining()?).await?;
        if reply.code != 200 || reply.content_type.as_deref() != Some("application/json") {
            return Err(WorkerError);
        }
        let v: Verification = serde_json::from_slice(&reply.body).map_err(|_| WorkerError)?;
        if !matches!(v.state, VerificationState::Absent)
            || v.connection != c.scope.connection
            || v.object != c.object
        {
            return Err(WorkerError);
        }
        budget.remaining()?;
        Ok(None)
    }
    /// Process at most one app-claimed object. Never retries within this
    /// step or returns Completed on ambiguous provider/app outcome. The
    /// app lease expiry/fence enables next bounded worker round/restart.
    /// # Errors
    /// Generic closed failure on any unavailable/stale/mismatched response.
    pub async fn step(&self) -> Result<StepOutcome, WorkerError> {
        self.step_with_verified(|| {}).await
    }

    /// Same as step, with an explicit fixture notification after actual
    /// provider deletion + absence verify, prior to Complete CAS. The
    /// child process test uses this window to SIGKILL/restart. Callback
    /// receives no identity/credential; it does not change authority.
    /// # Errors
    /// Generic closed failure; no successful completion inferred.
    pub async fn step_with_verified<F: FnOnce()>(
        &self,
        on_verified: F,
    ) -> Result<StepOutcome, WorkerError> {
        let Some(claim): Option<DeleteClaim> = self
            .call(
                LifecycleCall::Claim {
                    worker: self.worker,
                },
                CALL_TIMEOUT,
            )
            .await?
        else {
            return Ok(StepOutcome::Idle);
        };
        if claim.claim.is_nil() || claim.fence == 0 || claim.object.is_nil() {
            return Err(WorkerError);
        }
        let budget = ClaimBudget::new(claim.deadline)?;
        // Renewing or replacing a lease is app's responsibility; this
        // worker must never continue if any fact/axis/fence changed.
        let current: DeleteClaim = self
            .call(
                LifecycleCall::Resolve {
                    worker: self.worker,
                    claim: claim.claim,
                    fence: claim.fence,
                },
                budget.remaining()?,
            )
            .await?;
        if current != claim {
            return Err(WorkerError);
        }
        Self::authorize_claim(current)?;
        if let Some(receipt) = self.delete_and_verify(current, &budget).await? {
            self.call::<()>(
                LifecycleCall::ReportDefinitiveFailure {
                    worker: self.worker,
                    receipt,
                },
                budget.remaining()?,
            )
            .await?;
            return Ok(StepOutcome::DefinitiveFailure);
        }
        on_verified();
        if !self.after_verified_delay.is_zero() {
            tokio::time::timeout(
                budget.remaining()?,
                tokio::time::sleep(self.after_verified_delay),
            )
            .await
            .map_err(|_| WorkerError)?;
        }
        // No DB lock/transaction spans provider IO. App rechecks deadline,
        // active worker/claim/fence, exact object and durable eligibility on
        // Complete CAS; a stale worker must not advance or release quota.
        self.call::<()>(
            LifecycleCall::Complete {
                worker: self.worker,
                claim: current.claim,
                fence: current.fence,
                object: current.object,
            },
            budget.remaining()?,
        )
        .await?;
        Ok(StepOutcome::Completed)
    }
}
