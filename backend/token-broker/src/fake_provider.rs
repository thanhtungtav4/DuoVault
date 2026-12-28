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
    router_with_total(write, delete, MAX_TOTAL)
}

// A small capacity in tests permits a full-store TCP check without allocating
// the real 128 MiB cap. The public dev router always uses MAX_TOTAL.
#[cfg(test)]
pub(crate) fn router_with_test_total(write: &str, delete: &str, total: usize) -> Option<Router> {
    router_with_total(write, delete, total)
}

fn router_with_total(write: &str, delete: &str, max_total: usize) -> Option<Router> {
    if !valid_token(write)
        || !valid_token(delete)
        || bool::from(write.as_bytes().ct_eq(delete.as_bytes()))
    {
        return None;
    }
    let state = Arc::new(Provider {
        write_token: write.as_bytes().to_vec(),
        delete_token: delete.as_bytes().to_vec(),
        store: Mutex::new(Store::default()),
        admission: Semaphore::new(4),
        max_total,
    });
    Some(
        Router::new()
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
            )
            .with_state(state),
    )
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
