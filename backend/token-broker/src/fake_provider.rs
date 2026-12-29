//! Development provider stand-in. Only opaque ciphertext bytes are stored;
//! no provider SDK, real token, URL, object name or plaintext metadata.
//! The binary exposes these routes only with a dev-only Cargo feature AND
//! explicit APP_ENV=dev opt-in. The fake provider is a separate process;
//! app/broker restart does not destroy its in-memory object store.
use axum::{
    Json, Router,
    body::{Body, to_bytes},
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap},
    sync::Arc,
};
use subtle::ConstantTimeEq;
use tokio::sync::{Mutex, Semaphore};
use uuid::Uuid;

const MAX_OBJECT: usize = 64 * 1024 * 1024;
const MAX_TOTAL: usize = 128 * 1024 * 1024;
const MAX_ROWS: usize = 1000;
const MAX_PARTS: u32 = 128;
type Key = (Uuid, Uuid);
#[derive(Default)]
struct Store {
    objects: HashMap<Key, Object>,
    bytes: usize,
    #[cfg(feature = "dev-lifecycle-worker")]
    failure_target: Option<FailureTarget>,
    #[cfg(feature = "dev-lifecycle-worker")]
    failure_receipts: HashMap<Uuid, crate::fake_lifecycle_worker::DefinitiveFailureReceipt>,
}
#[cfg(feature = "dev-lifecycle-worker")]
#[derive(Clone, Copy)]
struct FailureTarget {
    space: Uuid,
    episode: Uuid,
    key: Key,
}
enum Object {
    Complete {
        data: Vec<u8>,
        sha256: String,
        // Only a successful multipart completion establishes this receipt.
        // A one-shot object remains write-once and cannot impersonate it.
        multipart_parts: Option<u32>,
    },
    Multipart {
        parts: BTreeMap<u32, Vec<u8>>,
        bytes: usize,
    },
    Purged,
}
struct Provider {
    write_token: Vec<u8>,
    delete_token: Vec<u8>,
    #[cfg(feature = "dev-read")]
    read_token: Option<Vec<u8>>,
    store: Mutex<Store>,
    admission: Semaphore,
    max_total: usize,
}
fn valid_token(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|c| c.is_ascii_digit() || matches!(c, b'a'..=b'f'))
}
fn key(a: &str, b: &str) -> Option<Key> {
    let a = Uuid::parse_str(a).ok()?;
    let b = Uuid::parse_str(b).ok()?;
    (!a.is_nil() && !b.is_nil()).then_some((a, b))
}
fn auth(headers: &HeaderMap, token: &[u8]) -> bool {
    let mut values = headers.get_all(axum::http::header::AUTHORIZATION).iter();
    let Some(value) = values.next() else {
        return false;
    };
    if values.next().is_some() {
        return false;
    }
    let Some(raw) = value.as_bytes().strip_prefix(b"Bearer ") else {
        return false;
    };
    raw.len() == token.len() && bool::from(raw.ct_eq(token))
}
fn deny() -> Response {
    StatusCode::NOT_FOUND.into_response()
}
fn retry() -> Response {
    StatusCode::SERVICE_UNAVAILABLE.into_response()
}
fn conflict() -> Response {
    StatusCode::CONFLICT.into_response()
}
fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn receipt(size: usize, sha256: &str) -> Json<serde_json::Value> {
    Json(serde_json::json!({"size":size,"sha256":sha256}))
}

/// Dev-only process uses a distinct fake write and delete token. No fallback
/// credentials, no token is ever returned in a response or logged.
#[must_use]
pub fn router(write: &str, delete: &str) -> Option<Router> {
    build_router(write, delete, None, false, MAX_TOTAL)
}

/// Separate synthetic read credential, only for the explicit dev-read
/// fixture. Neither write nor delete credentials can fetch ciphertext.
#[cfg(feature = "dev-read")]
#[must_use]
pub fn read_capable_router(write: &str, delete: &str, read: &str) -> Option<Router> {
    if !valid_token(read)
        || bool::from(read.as_bytes().ct_eq(write.as_bytes()))
        || bool::from(read.as_bytes().ct_eq(delete.as_bytes()))
    {
        return None;
    }
    build_router(write, delete, Some(read), false, MAX_TOTAL)
}

/// Explicit copy fixture with independently authenticated metadata and capacity.
#[cfg(feature = "dev-transfer")]
#[must_use]
pub fn transfer_capable_router(write: &str, delete: &str, read: &str) -> Option<Router> {
    transfer_capable_router_with_capacity(write, delete, read, MAX_TOTAL)
}

/// A smaller explicit synthetic storage budget for actual capacity refusal
/// and byte accounting tests; every write uses the same enforced bound.
#[cfg(feature = "dev-transfer")]
#[must_use]
pub fn transfer_capable_router_with_capacity(
    write: &str,
    delete: &str,
    read: &str,
    max_total: usize,
) -> Option<Router> {
    if !valid_token(read)
        || read == write
        || read == delete
        || !(1..=MAX_TOTAL).contains(&max_total)
    {
        return None;
    }
    build_router(write, delete, Some(read), true, max_total)
}

// Tiny cap for exact retry capacity tests only; public router keeps the fixed cap.
#[cfg(test)]
pub(crate) fn router_with_test_total(write: &str, delete: &str, total: usize) -> Option<Router> {
    build_router(write, delete, None, false, total)
}

fn build_router(
    write: &str,
    delete: &str,
    read: Option<&str>,
    transfer: bool,
    max_total: usize,
) -> Option<Router> {
    build_router_with_state(write, delete, read, transfer, max_total).map(|(router, _)| router)
}
fn build_router_with_state(
    write: &str,
    delete: &str,
    read: Option<&str>,
    transfer: bool,
    max_total: usize,
) -> Option<(Router, Arc<Provider>)> {
    #[cfg(not(feature = "dev-transfer"))]
    let _ = transfer;
    #[cfg(not(feature = "dev-read"))]
    let _ = read;
    if !valid_token(write)
        || !valid_token(delete)
        || bool::from(write.as_bytes().ct_eq(delete.as_bytes()))
    {
        return None;
    }
    let state = Arc::new(Provider {
        write_token: write.as_bytes().to_vec(),
        delete_token: delete.as_bytes().to_vec(),
        #[cfg(feature = "dev-read")]
        read_token: read.map(|token| token.as_bytes().to_vec()),
        store: Mutex::new(Store::default()),
        admission: Semaphore::new(4),
        max_total,
    });
    let routes = Router::new()
        .route(
            "/internal/fake/v1/objects/{connection}/{object}",
            put(write_object).get(metadata).delete(purge),
        )
        .route(
            "/internal/fake/v1/objects/{connection}/{object}/parts/{part}",
            put(write_part),
        )
        .route(
            "/internal/fake/v1/objects/{connection}/{object}/complete",
            post(complete),
        )
        .route(
            "/internal/fake/v1/objects/{connection}/{object}/status",
            get(metadata),
        );
    #[cfg(feature = "dev-read")]
    let routes = routes.route(
        "/internal/fake/v1/objects/{connection}/{object}/range",
        get(read_range),
    );
    #[cfg(feature = "dev-lifecycle-worker")]
    let routes = routes
        .route(
            "/internal/fake/v1/objects/{connection}/{object}/verification",
            get(verify_exact_deletion),
        )
        .route(
            "/internal/fake/v1/objects/{connection}/{object}/lifecycle-attempt",
            post(lifecycle_attempt),
        )
        .route(
            "/internal/fake/v1/objects/{connection}/{object}/lifecycle-failure/{receipt}",
            get(verify_lifecycle_failure),
        );
    #[cfg(feature = "dev-transfer")]
    let routes = if transfer {
        routes
            .route(
                "/internal/fake/v1/capacity/{connection}",
                get(copy_capacity),
            )
            .route(
                "/internal/fake/v1/objects/{connection}/{object}/copy-status",
                get(copy_status),
            )
            .route(
                "/internal/fake/v1/objects/{connection}/{object}/parts/{part}/copy-status",
                get(copy_part_status),
            )
    } else {
        routes
    };
    Some((routes.with_state(state.clone()), state))
}
/// Explicit synthetic fault controller, no HTTP configuration route.
/// The test harness can install one exact fault only on a real complete
/// object already held by this same fake provider. It cannot select an
/// arbitrary unknown object or change the receipt after observation.
#[cfg(all(feature = "dev-lifecycle-worker", feature = "dev-read"))]
pub struct LifecycleFailureControl {
    state: Arc<Provider>,
}
#[cfg(all(feature = "dev-lifecycle-worker", feature = "dev-read"))]
impl LifecycleFailureControl {
    pub async fn configure(
        &self,
        space: Uuid,
        episode: Uuid,
        connection: Uuid,
        object: Uuid,
    ) -> bool {
        if [space, episode, connection, object]
            .iter()
            .any(Uuid::is_nil)
        {
            return false;
        }
        let mut store = self.state.store.lock().await;
        let key = (connection, object);
        if store.failure_target.is_some()
            || !matches!(store.objects.get(&key), Some(Object::Complete { .. }))
        {
            return false;
        }
        store.failure_target = Some(FailureTarget {
            space,
            episode,
            key,
        });
        true
    }
}
#[cfg(all(feature = "dev-lifecycle-worker", feature = "dev-read"))]
#[must_use]
pub fn lifecycle_failure_router(
    write: &str,
    delete: &str,
    read: &str,
) -> Option<(Router, LifecycleFailureControl)> {
    if !valid_token(read) || read == write || read == delete {
        return None;
    }
    let (router, state) = build_router_with_state(write, delete, Some(read), false, MAX_TOTAL)?;
    Some((router, LifecycleFailureControl { state }))
}

async fn write_object(
    State(s): State<Arc<Provider>>,
    Path((c, o)): Path<(String, String)>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    if !auth(&headers, &s.write_token) {
        return deny();
    }
    let Some(key) = key(&c, &o) else {
        return deny();
    };
    let Ok(_permit) = s.admission.try_acquire() else {
        return retry();
    };
    let Ok(bytes) = to_bytes(body, MAX_OBJECT).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    if bytes.is_empty() {
        return deny();
    }
    let mut store = s.store.lock().await;
    if store.objects.contains_key(&key) {
        return conflict();
    }
    if store.objects.len() >= MAX_ROWS
        || store
            .bytes
            .checked_add(bytes.len())
            .is_none_or(|v| v > s.max_total)
    {
        return retry();
    }
    store.bytes += bytes.len();
    let sha256 = digest(&bytes);
    let reply = receipt(bytes.len(), &sha256);
    store.objects.insert(
        key,
        Object::Complete {
            data: bytes.to_vec(),
            sha256,
            multipart_parts: None,
        },
    );
    (StatusCode::CREATED, reply).into_response()
}
async fn write_part(
    State(s): State<Arc<Provider>>,
    Path((c, o, p)): Path<(String, String, u32)>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    if !auth(&headers, &s.write_token) || p >= MAX_PARTS {
        return deny();
    }
    let Some(key) = key(&c, &o) else {
        return deny();
    };
    let Ok(_permit) = s.admission.try_acquire() else {
        return retry();
    };
    let Ok(bytes) = to_bytes(body, MAX_OBJECT).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    if bytes.is_empty() {
        return deny();
    }
    let mut store = s.store.lock().await;
    // Classify replay and immutable object state under the same lock as
    // admission/accounting. An exact accepted part needs no new capacity.
    match store.objects.get(&key) {
        Some(Object::Multipart {
            parts,
            bytes: total,
        }) => {
            if let Some(previous) = parts.get(&p) {
                return if previous.as_slice() == bytes.as_ref() {
                    (
                        StatusCode::CREATED,
                        receipt(previous.len(), &digest(previous)),
                    )
                        .into_response()
                } else {
                    conflict()
                };
            }
            if total
                .checked_add(bytes.len())
                .is_none_or(|v| v > MAX_OBJECT)
            {
                return conflict();
            }
        }
        Some(_) => return conflict(), // completed or tombstoned
        None if store.objects.len() >= MAX_ROWS => return retry(),
        None => {}
    }
    if store
        .bytes
        .checked_add(bytes.len())
        .is_none_or(|v| v > s.max_total)
    {
        return retry();
    }
    let entry = store
        .objects
        .entry(key)
        .or_insert_with(|| Object::Multipart {
            parts: BTreeMap::new(),
            bytes: 0,
        });
    let Object::Multipart {
        parts,
        bytes: total,
    } = entry
    else {
        return conflict();
    };
    *total += bytes.len();
    parts.insert(p, bytes.to_vec());
    store.bytes += bytes.len();
    (StatusCode::CREATED, receipt(bytes.len(), &digest(&bytes))).into_response()
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Complete {
    parts: u32,
    size: usize,
    sha256: String,
}
async fn complete(
    State(s): State<Arc<Provider>>,
    Path((c, o)): Path<(String, String)>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    if !auth(&headers, &s.write_token) {
        return deny();
    }
    let Some(key) = key(&c, &o) else {
        return deny();
    };
    let Ok(bytes) = to_bytes(body, 1024).await else {
        return deny();
    };
    let Ok(want) = serde_json::from_slice::<Complete>(&bytes) else {
        return deny();
    };
    if !(1..=MAX_PARTS).contains(&want.parts)
        || want.size == 0
        || want.size > MAX_OBJECT
        || !valid_token(&want.sha256)
    {
        return deny();
    }
    let mut store = s.store.lock().await;
    let (parts, bytes) = match store.objects.get(&key) {
        // Lost response: only the exact completion of this multipart object
        // is acknowledged. No mutation, replacement, or accounting occurs.
        Some(Object::Complete {
            data,
            sha256,
            multipart_parts: Some(parts),
        }) if *parts == want.parts && data.len() == want.size && sha256 == &want.sha256 => {
            return receipt(data.len(), sha256).into_response();
        }
        Some(Object::Multipart { parts, bytes }) => (parts, bytes),
        _ => return conflict(),
    };
    if *bytes != want.size || parts.len() != usize::try_from(want.parts).unwrap_or(0) {
        return conflict();
    }
    let mut hash = Sha256::new();
    for n in 0..want.parts {
        let Some(part) = parts.get(&n) else {
            return conflict();
        };
        hash.update(part);
    }
    let got = format!("{:x}", hash.finalize());
    if got != want.sha256 {
        return conflict();
    }
    // All parts and the exact ciphertext hash are verified before becoming
    // complete. No mutation on failed finalization.
    let mut whole = Vec::with_capacity(want.size);
    for part in parts.values() {
        whole.extend_from_slice(part);
    }
    let reply = receipt(want.size, &got);
    store.objects.insert(
        key,
        Object::Complete {
            data: whole,
            sha256: got,
            multipart_parts: Some(want.parts),
        },
    );
    reply.into_response()
}
async fn metadata(
    State(s): State<Arc<Provider>>,
    Path((c, o)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    if !auth(&headers, &s.write_token) && !auth(&headers, &s.delete_token) {
        return deny();
    }
    let Some(key) = key(&c, &o) else {
        return deny();
    };
    let store = s.store.lock().await;
    match store.objects.get(&key) {
        Some(Object::Complete { data, sha256, .. }) => {
            Json(serde_json::json!({"state":"complete","size":data.len(),"sha256":sha256}))
                .into_response()
        }
        Some(Object::Multipart { parts, bytes }) => {
            Json(serde_json::json!({"state":"multipart","parts":parts.len(),"size":bytes}))
                .into_response()
        }
        _ => deny(),
    }
}
async fn purge(
    State(s): State<Arc<Provider>>,
    Path((c, o)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    if !auth(&headers, &s.delete_token) {
        return deny();
    }
    let Some(key) = key(&c, &o) else {
        return deny();
    };
    let mut store = s.store.lock().await;
    if failure_target_matches(&store, key) {
        return deny();
    }
    if !store.objects.contains_key(&key) && store.objects.len() >= MAX_ROWS {
        return retry();
    }
    let previous = store.objects.insert(key, Object::Purged);
    let freed = match previous {
        Some(Object::Complete { data, .. }) => data.len(),
        Some(Object::Multipart { bytes, .. }) => bytes,
        _ => 0,
    };
    store.bytes -= freed;
    StatusCode::NO_CONTENT.into_response()
}

#[cfg(feature = "dev-lifecycle-worker")]
fn failure_target_matches(store: &Store, key: Key) -> bool {
    store.failure_target.is_some_and(|t| t.key == key)
}
#[cfg(not(feature = "dev-lifecycle-worker"))]
fn failure_target_matches(_store: &Store, _key: Key) -> bool {
    false
}
#[cfg(feature = "dev-lifecycle-worker")]
fn failure_no_store(mut response: Response) -> Response {
    response.headers_mut().insert(
        "cache-control",
        axum::http::HeaderValue::from_static("no-store"),
    );
    response
}
#[cfg(feature = "dev-lifecycle-worker")]
async fn lifecycle_attempt(
    State(s): State<Arc<Provider>>,
    Path((c, o)): Path<(String, String)>,
    request: axum::extract::Request,
) -> Response {
    use crate::fake_lifecycle_worker::{DefinitiveFailureReceipt, DeletionAttempt, FailureKind};
    if !auth(request.headers(), &s.delete_token) {
        return failure_no_store(deny());
    }
    let Some(key) = key(&c, &o) else {
        return failure_no_store(deny());
    };
    let Ok(body) = to_bytes(request.into_body(), 1024).await else {
        return failure_no_store(deny());
    };
    let Ok(attempt) = serde_json::from_slice::<DeletionAttempt>(&body) else {
        return failure_no_store(deny());
    };
    if attempt.connection != key.0
        || attempt.object != key.1
        || attempt.space.is_nil()
        || attempt.episode.is_nil()
        || attempt.claim.is_nil()
        || attempt.fence == 0
    {
        return failure_no_store(deny());
    }
    let mut store = s.store.lock().await;
    if let Some(target) = store.failure_target.filter(|t| t.key == key) {
        if target.space != attempt.space
            || target.episode != attempt.episode
            || !matches!(store.objects.get(&key), Some(Object::Complete { .. }))
        {
            return failure_no_store(deny());
        }
        let receipt = if let Some(existing) = store
            .failure_receipts
            .values()
            .find(|r| r.attempt == attempt)
        {
            *existing
        } else {
            if store.failure_receipts.len() >= MAX_ROWS {
                return failure_no_store(retry());
            }
            let receipt = DefinitiveFailureReceipt {
                receipt_id: Uuid::new_v4(),
                kind: FailureKind::DefinitiveFailure,
                attempt,
            };
            store.failure_receipts.insert(receipt.receipt_id, receipt);
            receipt
        };
        return failure_no_store((StatusCode::UNPROCESSABLE_ENTITY, Json(receipt)).into_response());
    }
    if !store.objects.contains_key(&key) && store.objects.len() >= MAX_ROWS {
        return failure_no_store(retry());
    }
    let old = store.objects.insert(key, Object::Purged);
    let freed = match old {
        Some(Object::Complete { data, .. }) => data.len(),
        Some(Object::Multipart { bytes, .. }) => bytes,
        _ => 0,
    };
    store.bytes -= freed;
    failure_no_store(StatusCode::NO_CONTENT.into_response())
}
#[cfg(feature = "dev-lifecycle-worker")]
async fn verify_lifecycle_failure(
    State(s): State<Arc<Provider>>,
    Path((c, o, r)): Path<(String, String, String)>,
    request: axum::extract::Request,
) -> Response {
    if !auth(request.headers(), &s.delete_token) {
        return failure_no_store(deny());
    }
    let (Some(key), Ok(id)) = (key(&c, &o), Uuid::parse_str(&r)) else {
        return failure_no_store(deny());
    };
    if !matches!(to_bytes(request.into_body(),0).await,Ok(bytes) if bytes.is_empty()) {
        return failure_no_store(deny());
    }
    let store = s.store.lock().await;
    let Some(receipt) = store.failure_receipts.get(&id) else {
        return failure_no_store(deny());
    };
    if receipt.attempt.connection != key.0
        || receipt.attempt.object != key.1
        || !matches!(store.objects.get(&key), Some(Object::Complete { .. }))
        || !store.failure_target.is_some_and(|t| {
            t.key == key && t.space == receipt.attempt.space && t.episode == receipt.attempt.episode
        })
    {
        return failure_no_store(deny());
    }
    failure_no_store(Json(*receipt).into_response())
}

// Closed byte range grammar. Reject suffix, open, multiple and ambiguous
// ranges; only one <=1 MiB chunk is permitted per request. Never clamp a
// request beyond the actual object bounds, or read multipart/purged rows.
#[cfg(feature = "dev-read")]
fn exact_range(headers: &HeaderMap) -> Option<(usize, usize)> {
    let mut values = headers.get_all(axum::http::header::RANGE).iter();
    let range = values.next()?.to_str().ok()?.strip_prefix("bytes=")?;
    if values.next().is_some() {
        return None;
    }
    let (a, b) = range.split_once('-')?;
    let canonical = |v: &str| {
        !v.is_empty() && v.bytes().all(|c| c.is_ascii_digit()) && (v == "0" || !v.starts_with('0'))
    };
    if !canonical(a) || !canonical(b) {
        return None;
    }
    let start = a.parse::<usize>().ok()?;
    let end = b.parse::<usize>().ok()?.checked_add(1)?;
    let len = end.checked_sub(start)?;
    (len > 0 && len <= 1024 * 1024).then_some((start, end))
}

#[cfg(feature = "dev-read")]
async fn read_range(
    State(s): State<Arc<Provider>>,
    Path((c, o)): Path<(String, String)>,
    request: axum::extract::Request,
) -> Response {
    let no_store = |mut response: Response| {
        response.headers_mut().insert(
            axum::http::header::CACHE_CONTROL,
            axum::http::HeaderValue::from_static("no-store"),
        );
        response
    };
    let Some(token) = s.read_token.as_deref() else {
        return no_store(deny());
    };
    if request.method() != axum::http::Method::GET || !auth(request.headers(), token) {
        return no_store(deny());
    }
    let Some(key) = key(&c, &o) else {
        return no_store(deny());
    };
    let Some((start, end)) = exact_range(request.headers()) else {
        return no_store(deny());
    };
    // GET with a body is never a valid range operation. Keep body reads
    // bounded/fast even for malformed fixture requests.
    if !matches!(tokio::time::timeout(std::time::Duration::from_secs(2), to_bytes(request.into_body(), 0)).await, Ok(Ok(bytes)) if bytes.is_empty())
    {
        return no_store(deny());
    }
    let store = s.store.lock().await;
    let Some(Object::Complete { data: bytes, .. }) = store.objects.get(&key) else {
        return no_store(deny());
    };
    let Some(range) = bytes.get(start..end) else {
        return no_store(deny());
    };
    let content_range = format!("bytes {start}-{}/{}", end - 1, bytes.len());
    no_store(
        (
            StatusCode::PARTIAL_CONTENT,
            [
                (
                    axum::http::header::CONTENT_TYPE,
                    "application/octet-stream".to_owned(),
                ),
                (axum::http::header::CONTENT_RANGE, content_range),
            ],
            range.to_vec(),
        )
            .into_response(),
    )
}

// Authenticated, exact-ID status check. A generic 404 cannot prove absence:
// it might be an authorization failure, route mismatch or opaque provider
// error. The fixture therefore returns explicit 200 state only under its
// delete-only token. Unknown rows (including provider crash/restart) are
// not proof; a fresh successful idempotent DELETE must create the tombstone.
#[cfg(feature = "dev-lifecycle-worker")]
async fn verify_exact_deletion(
    State(s): State<Arc<Provider>>,
    Path((c, o)): Path<(String, String)>,
    request: axum::extract::Request,
) -> Response {
    let no_store = |mut response: Response| {
        response.headers_mut().insert(
            axum::http::header::CACHE_CONTROL,
            axum::http::HeaderValue::from_static("no-store"),
        );
        response
    };
    if request.method() != axum::http::Method::GET || !auth(request.headers(), &s.delete_token) {
        return no_store(deny());
    }
    let Some(key) = key(&c, &o) else {
        return no_store(deny());
    };
    if !matches!(tokio::time::timeout(std::time::Duration::from_secs(2), to_bytes(request.into_body(), 0)).await, Ok(Ok(bytes)) if bytes.is_empty())
    {
        return no_store(deny());
    }
    let store = s.store.lock().await;
    let state = match store.objects.get(&key) {
        Some(Object::Purged) => "absent",
        Some(Object::Complete { .. } | Object::Multipart { .. }) => "present",
        None => "unknown",
    };
    no_store(
        Json(serde_json::json!({"state":state,"connection":key.0,"object":key.1})).into_response(),
    )
}

#[cfg(feature = "dev-transfer")]
fn copy_no_store(mut response: Response) -> Response {
    response.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    response
}

#[cfg(feature = "dev-transfer")]
async fn copy_empty(request: axum::extract::Request, token: &[u8]) -> bool {
    request.method() == axum::http::Method::GET
        && auth(request.headers(), token)
        && matches!(tokio::time::timeout(std::time::Duration::from_secs(2), to_bytes(request.into_body(),0)).await, Ok(Ok(bytes)) if bytes.is_empty())
}

#[cfg(feature = "dev-transfer")]
async fn copy_capacity(
    State(s): State<Arc<Provider>>,
    Path(connection): Path<String>,
    request: axum::extract::Request,
) -> Response {
    let Some(connection) = Uuid::parse_str(&connection).ok().filter(|v| !v.is_nil()) else {
        return copy_no_store(deny());
    };
    if !copy_empty(request, &s.write_token).await {
        return copy_no_store(deny());
    }
    let store = s.store.lock().await;
    // Shared in-memory fake storage budget; never claim provider quota.
    let available = if store.objects.len() >= MAX_ROWS {
        0
    } else {
        s.max_total.saturating_sub(store.bytes)
    };
    copy_no_store(
        Json(serde_json::json!({"connection":connection,"available_bytes":available}))
            .into_response(),
    )
}

#[cfg(feature = "dev-transfer")]
async fn copy_status(
    State(s): State<Arc<Provider>>,
    Path((connection, object)): Path<(String, String)>,
    request: axum::extract::Request,
) -> Response {
    let Some((connection, object)) = key(&connection, &object) else {
        return copy_no_store(deny());
    };
    if !copy_empty(request, &s.write_token).await {
        return copy_no_store(deny());
    }
    let store = s.store.lock().await;
    let (state, size, sha256, parts) = match store.objects.get(&(connection, object)) {
        None => ("unknown", None, None, None),
        Some(Object::Purged) => ("purged", None, None, None),
        Some(Object::Complete { data: bytes, .. }) => {
            ("complete", Some(bytes.len()), Some(digest(bytes)), None)
        }
        Some(Object::Multipart { parts, bytes }) => {
            ("multipart", Some(*bytes), None, Some(parts.len()))
        }
    };
    copy_no_store(Json(serde_json::json!({"connection":connection,"object":object,"state":state,"size":size,"sha256":sha256,"parts":parts})).into_response())
}

#[cfg(feature = "dev-transfer")]
async fn copy_part_status(
    State(s): State<Arc<Provider>>,
    Path((connection, object, part)): Path<(String, String, u32)>,
    request: axum::extract::Request,
) -> Response {
    let Some((connection, object)) = key(&connection, &object) else {
        return copy_no_store(deny());
    };
    if part >= MAX_PARTS || !copy_empty(request, &s.write_token).await {
        return copy_no_store(deny());
    }
    let store = s.store.lock().await;
    let (state, size, sha256) = match store.objects.get(&(connection, object)) {
        None => ("missing", None, None),
        Some(Object::Multipart { parts, .. }) => match parts.get(&part) {
            Some(bytes) => ("present", Some(bytes.len()), Some(digest(bytes))),
            None => ("missing", None, None),
        },
        Some(Object::Purged) => ("purged", None, None),
        Some(Object::Complete { .. }) => ("complete", None, None),
    };
    copy_no_store(Json(serde_json::json!({"connection":connection,"object":object,"part":part,"state":state,"size":size,"sha256":sha256})).into_response())
}
