//! Only disposable PG17 tests can install typed verified actor facts and
//! this loopback HTTP app verifier. The normal executable has no such route.
#![allow(clippy::unwrap_used)]
use crate::{
    dev_login_issue::tests::{admin, store},
    dev_space_http::fixture::{create_input, seed_actor},
};
use axum::{
    Json, Router,
    body::to_bytes,
    extract::{Request, State},
    http::{HeaderMap, StatusCode},
    response::Response,
    routing::post,
};
use duovault_domain::{
    ids::{ItemId, SpaceId, StorageConnectionId, UploadId, UploadOperationId},
    upload::UploadObjectKind,
};
use duovault_postgres::{
    FixtureCommitUpload, FixtureOrphanClaim, FixtureReserveUpload, FixtureUploadObject,
    FixtureVerifiedDevice, FixtureWriteTicket, PgStore,
};
use duovault_token_broker::fake_upload_broker::{
    CompleteFacts, InternalCall, LoopbackConfig, PurgeFacts, Scope, UploadRef, WriteFacts,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    net::SocketAddr,
    sync::{Arc, atomic::Ordering},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use uuid::Uuid;
const DENY: StatusCode = StatusCode::NOT_FOUND;
struct Fixture {
    pg: PgStore,
    actor: FixtureVerifiedDevice,
    internal_token: String,
    client_token: String,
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
fn reference(u: UploadRef) -> Result<FixtureCommitUpload, StatusCode> {
    Ok(FixtureCommitUpload {
        space_id: SpaceId::from_uuid(u.space_id).ok_or(DENY)?,
        upload_id: UploadId::from_uuid(u.upload_id).ok_or(DENY)?,
        operation_id: UploadOperationId::from_uuid(u.operation_id).ok_or(DENY)?,
    })
}
fn internal_response<T: serde::Serialize>(value: T) -> Result<Json<Value>, StatusCode> {
    Ok(Json(serde_json::to_value(value).map_err(|_| DENY)?))
}
async fn internal(
    State(f): State<Arc<Fixture>>,
    request: Request,
) -> Result<Json<Value>, StatusCode> {
    if !auth(request.headers(), &f.internal_token) {
        return Err(DENY);
    }
    let body = to_bytes(request.into_body(), 4096)
        .await
        .map_err(|_| DENY)?;
    let call: InternalCall = serde_json::from_slice(&body).map_err(|_| DENY)?;
    match call {
        InternalCall::Scan { space } => {
            let scope = space
                .map(|s| SpaceId::from_uuid(s).ok_or(DENY))
                .transpose()?;
            let uploads =
                f.pg.scan_fake_upload_orphans(scope)
                    .await
                    .map_err(|_| DENY)?;
            internal_response(
                uploads
                    .iter()
                    .map(|u| UploadRef {
                        space_id: u.space_id.as_uuid(),
                        upload_id: u.upload_id.as_uuid(),
                        operation_id: u.operation_id.as_uuid(),
                    })
                    .collect::<Vec<_>>(),
            )
        }
        InternalCall::Consume {
            ticket,
            size,
            digest,
        } => {
            let p =
                f.pg.consume_fake_write_ticket(ticket, digest, size)
                    .await
                    .map_err(|_| DENY)?;
            internal_response(WriteFacts {
                ticket: p.ticket_id,
                object: p.object_id,
                scope: Scope {
                    space: p.space_id,
                    owner: p.owner,
                    connection: p.cloud_connection_id,
                    connection_owner: p.connection_owner,
                },
                part: p.part_index,
                size: p.byte_count,
                digest: p.body_digest,
                deadline: p.deadline,
            })
        }
        InternalCall::Finish {
            ticket,
            size,
            digest,
        } => {
            f.pg.finish_fake_write_ticket(ticket, digest, size)
                .await
                .map_err(|_| DENY)?;
            internal_response(())
        }
        InternalCall::Prepare { object } => {
            let p =
                f.pg.prepare_fake_object_complete(f.actor, object)
                    .await
                    .map_err(|_| DENY)?;
            internal_response(CompleteFacts {
                object: p.object_id,
                scope: Scope {
                    space: p.space_id,
                    owner: p.owner,
                    connection: p.cloud_connection_id,
                    connection_owner: p.connection_owner,
                },
                parts: p.part_count,
                size: p.ciphertext_size,
                digest: p.ciphertext_digest,
            })
        }
        InternalCall::Uploaded {
            object,
            size,
            digest,
        } => {
            f.pg.mark_fake_object_uploaded(f.actor, object, size, digest)
                .await
                .map_err(|_| DENY)?;
            internal_response(())
        }
        InternalCall::Claim { upload } => {
            let claims =
                f.pg.claim_fake_upload_cleanup(reference(upload)?)
                    .await
                    .map_err(|_| DENY)?;
            internal_response(
                claims
                    .iter()
                    .map(|c| PurgeFacts {
                        object: c.object_id,
                        claim: c.claim_id,
                        storage: c.destination.as_uuid(),
                        scope: Scope {
                            space: c.space_id.as_uuid(),
                            owner: c.space_owner,
                            connection: c.cloud_connection_id,
                            connection_owner: c.connection_owner,
                        },
                    })
                    .collect::<Vec<_>>(),
            )
        }
        InternalCall::Purged { upload, claim } => {
            f.pg.mark_fake_orphan_purged(
                reference(upload)?,
                FixtureOrphanClaim {
                    object_id: claim.object,
                    claim_id: claim.claim,
                    space_id: SpaceId::from_uuid(claim.scope.space).ok_or(DENY)?,
                    destination: StorageConnectionId::from_uuid(claim.storage).ok_or(DENY)?,
                    cloud_connection_id: claim.scope.connection,
                    space_owner: claim.scope.owner,
                    connection_owner: claim.scope.connection_owner,
                },
            )
            .await
            .map_err(|_| DENY)?;
            internal_response(())
        }
        InternalCall::Close { upload } => {
            // A distinct fresh system operation ID is allocated server side.
            let mut input = reference(upload)?;
            input.operation_id = UploadOperationId::new();
            f.pg.close_fake_upload_cleanup(input)
                .await
                .map_err(|_| DENY)?;
            internal_response(())
        }
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reserve {
    space: Uuid,
    upload: Uuid,
    item: Uuid,
    operation: Uuid,
    objects: Vec<Object>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Object {
    id: Uuid,
    kind: String,
    size: u64,
    digest: [u8; 32],
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Issue {
    ticket: Uuid,
    object: Uuid,
    part: u32,
    offset: u64,
    size: u64,
    digest: [u8; 32],
}
async fn read<T: serde::de::DeserializeOwned>(
    f: &Fixture,
    request: Request,
) -> Result<T, StatusCode> {
    if !auth(request.headers(), &f.client_token) {
        return Err(DENY);
    }
    serde_json::from_slice(
        &to_bytes(request.into_body(), 4096)
            .await
            .map_err(|_| DENY)?,
    )
    .map_err(|_| DENY)
}
async fn reserve(
    State(f): State<Arc<Fixture>>,
    request: Request,
) -> Result<StatusCode, StatusCode> {
    let r: Reserve = read(&f, request).await?;
    let objects = r
        .objects
        .iter()
        .map(|o| {
            Ok(FixtureUploadObject {
                object_id: o.id,
                kind: match o.kind.as_str() {
                    "original" => UploadObjectKind::Original,
                    "optimized" => UploadObjectKind::Optimized,
                    "preview" => UploadObjectKind::Preview,
                    _ => return Err(DENY),
                },
                bytes: o.size,
                digest: o.digest,
            })
        })
        .collect::<Result<Vec<_>, StatusCode>>()?;
    f.pg.reserve_fake_space_upload(
        f.actor,
        FixtureReserveUpload {
            space_id: SpaceId::from_uuid(r.space).ok_or(DENY)?,
            upload_id: UploadId::from_uuid(r.upload).ok_or(DENY)?,
            item_id: ItemId::from_uuid(r.item).ok_or(DENY)?,
            reserve_operation: UploadOperationId::from_uuid(r.operation).ok_or(DENY)?,
            objects,
        },
    )
    .await
    .map_err(|_| DENY)?;
    Ok(StatusCode::NO_CONTENT)
}
async fn issue(State(f): State<Arc<Fixture>>, request: Request) -> Result<StatusCode, StatusCode> {
    let r: Issue = read(&f, request).await?;
    f.pg.issue_fake_write_ticket(
        f.actor,
        FixtureWriteTicket {
            ticket_id: r.ticket,
            object_id: r.object,
            part_index: r.part,
            byte_offset: r.offset,
            byte_count: r.size,
            body_digest: r.digest,
        },
    )
    .await
    .map_err(|_| DENY)?;
    Ok(StatusCode::NO_CONTENT)
}
async fn commit(State(f): State<Arc<Fixture>>, request: Request) -> Result<StatusCode, StatusCode> {
    let input: UploadRef = read(&f, request).await?;
    f.pg.commit_fake_space_upload(f.actor, reference(input)?)
        .await
        .map_err(|_| DENY)?;
    Ok(StatusCode::NO_CONTENT)
}
async fn no_store(mut response: Response) -> Response {
    response.headers_mut().insert(
        "cache-control",
        axum::http::HeaderValue::from_static("no-store"),
    );
    response
}
async fn listen(router: Router) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    (addr, task)
}
async fn http(addr: SocketAddr, method: &str, path: &str, token: &str, body: &[u8]) -> u16 {
    tokio::time::timeout(Duration::from_secs(10),async{
        let mut s=TcpStream::connect(addr).await.unwrap();
        let mut req=format!("{method} {path} HTTP/1.1\r\nHost: fixture\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",body.len()).into_bytes();
        req.extend_from_slice(body);
        s.write_all(&req).await.unwrap();
        let mut wire=Vec::new();
        let result=s.take(16384).read_to_end(&mut wire).await;
        if let Err(e)=result { assert!(e.kind()==std::io::ErrorKind::ConnectionReset && wire.windows(4).any(|w|w==b"\r\n\r\n"),"fixture HTTP failed before response: {method} {path} {e}"); }
        let cut=wire.windows(4).position(|w|w==b"\r\n\r\n").unwrap();
        let h=std::str::from_utf8(&wire[..cut]).unwrap();
        assert!(h.to_ascii_lowercase().contains("cache-control: no-store"));
        h.split_whitespace().nth(1).unwrap().parse().unwrap()
    }).await.unwrap()
}
fn token() -> String {
    format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
}
fn digest(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}
fn encoded<T: serde::Serialize>(v: &T) -> Vec<u8> {
    serde_json::to_vec(v).unwrap()
}
#[tokio::test]
async fn fixture_app_broker_provider_tcp_upload_orphan_journey() {
    let pg = store().await;
    let (actor, cloud) = seed_actor(&pg).await;
    pg.bind_fake_verified_device(actor).await.unwrap();
    let input = create_input(cloud);
    pg.create_fake_space(actor, input).await.unwrap();
    let space = input.space_id.as_uuid();
    let internal_token = token();
    let client_token = token();
    let cleanup_token = token();
    // Explicit isolated Compose companion only. Normal CI uses a fresh
    // loopback provider server inside this test. Never accept a remote URL.
    let compose = std::env::var("DOT_FIXTURE_UPLOAD_COMPOSE").ok().as_deref() == Some("1");
    let provider_vars = [
        "DOT_FIXTURE_UPLOAD_PROVIDER_ADDR",
        "DOT_FIXTURE_UPLOAD_WRITE_TOKEN",
        "DOT_FIXTURE_UPLOAD_DELETE_TOKEN",
    ];
    assert!(compose || provider_vars.iter().all(|v| std::env::var_os(v).is_none()));
    let provider_write = if compose {
        std::env::var(provider_vars[1]).unwrap()
    } else {
        token()
    };
    let provider_delete = if compose {
        std::env::var(provider_vars[2]).unwrap()
    } else {
        token()
    };
    let app = Router::new()
        .route("/internal/dev/upload", post(internal))
        .route("/v1/dev/upload/reserve", post(reserve))
        .route("/v1/dev/upload/issue", post(issue))
        .route("/v1/dev/upload/commit", post(commit))
        .layer(axum::middleware::map_response(no_store))
        .with_state(Arc::new(Fixture {
            pg: pg.clone(),
            actor,
            internal_token: internal_token.clone(),
            client_token: client_token.clone(),
        }));
    let (app, a) = listen(app).await;
    let (provider, p) = if compose {
        let addr: SocketAddr = std::env::var(provider_vars[0]).unwrap().parse().unwrap();
        assert!(addr.ip().is_loopback() && addr.port() != 0);
        (addr, None)
    } else {
        let (addr, task) = listen(
            duovault_token_broker::fake_provider::router(&provider_write, &provider_delete)
                .unwrap(),
        )
        .await;
        (addr, Some(task))
    };
    let (broker, audit) =
        duovault_token_broker::fake_upload_broker::loopback_routes(LoopbackConfig {
            app,
            provider,
            internal_token,
            client_token: client_token.clone(),
            cleanup_token: cleanup_token.clone(),
            provider_write,
            provider_delete,
        })
        .unwrap();
    let (broker, b) = listen(broker).await;
    let good = b"opaque-fixture-ciphertext";
    let stale = b"temporary-fixture";
    let good_upload = Uuid::new_v4();
    let stale_upload = Uuid::new_v4();
    let good_object = Uuid::new_v4();
    let stale_object = Uuid::new_v4();
    for (upload, object, data) in [
        (good_upload, good_object, good.as_slice()),
        (stale_upload, stale_object, stale.as_slice()),
    ] {
        let reserve = encoded(
            &json!({"space":space,"upload":upload,"item":Uuid::new_v4(),"operation":Uuid::new_v4(),"objects":[{"id":object,"kind":"original","size":data.len(),"digest":digest(data)}]}),
        );
        assert_eq!(
            http(app, "POST", "/v1/dev/upload/reserve", &token(), &reserve).await,
            404
        );
        assert_eq!(
            http(
                app,
                "POST",
                "/v1/dev/upload/reserve",
                &client_token,
                &reserve
            )
            .await,
            204
        );
        let mut conn = admin().await;
        let registered:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM app.space_upload_object_registry WHERE object_id=$1 AND state='pending')").bind(object).fetch_one(&mut conn).await.unwrap();
        assert!(registered);
        let (first, second) = data.split_at(5);
        for (index, part, offset) in [(0, first, 0), (1, second, 5)] {
            let ticket = Uuid::new_v4();
            let issue = encoded(
                &json!({"ticket":ticket,"object":object,"part":index,"offset":offset,"size":part.len(),"digest":digest(part)}),
            );
            assert_eq!(
                http(app, "POST", "/v1/dev/upload/issue", &client_token, &issue).await,
                204
            );
            let path = format!("/v1/dev/upload/parts/{ticket}");
            assert_eq!(
                http(broker, "PUT", &path, &client_token, b"wrong").await,
                404
            );
            assert_eq!(http(broker, "PUT", &path, &client_token, part).await, 204);
            assert_eq!(http(broker, "PUT", &path, &client_token, part).await, 404);
        }
        assert_eq!(
            http(
                broker,
                "POST",
                &format!("/v1/dev/upload/complete/{object}"),
                &client_token,
                &[]
            )
            .await,
            204
        );
    }
    assert_eq!(
        http(
            broker,
            "POST",
            &format!("/v1/dev/upload/sweep/{space}"),
            &cleanup_token,
            &[]
        )
        .await,
        204
    );
    let good_ref = UploadRef {
        space_id: space,
        upload_id: good_upload,
        operation_id: Uuid::new_v4(),
    };
    let stale_ref = UploadRef {
        space_id: space,
        upload_id: stale_upload,
        operation_id: Uuid::new_v4(),
    };
    assert_eq!(
        http(
            app,
            "POST",
            "/v1/dev/upload/commit",
            &client_token,
            &encoded(&good_ref)
        )
        .await,
        204
    );
    assert_eq!(
        http(
            app,
            "POST",
            "/v1/dev/upload/commit",
            &client_token,
            &encoded(&good_ref)
        )
        .await,
        204
    );
    assert_eq!(
        http(
            app,
            "POST",
            "/v1/dev/upload/commit",
            &client_token,
            &encoded(&stale_ref)
        )
        .await,
        404
    );
    assert_eq!(
        http(
            broker,
            "POST",
            "/v1/dev/upload/purge",
            &cleanup_token,
            &encoded(&good_ref)
        )
        .await,
        404
    );
    assert_eq!(
        http(
            broker,
            "POST",
            &format!("/v1/dev/upload/sweep/{space}"),
            &client_token,
            &[]
        )
        .await,
        404
    );
    assert_eq!(
        http(
            broker,
            "POST",
            &format!("/v1/dev/upload/sweep/{space}"),
            &cleanup_token,
            &[]
        )
        .await,
        202
    );
    assert_eq!(
        http(
            broker,
            "POST",
            &format!("/v1/dev/upload/sweep/{space}"),
            &cleanup_token,
            &[]
        )
        .await,
        204
    );
    assert_eq!(
        http(
            broker,
            "POST",
            "/v1/dev/upload/purge",
            &client_token,
            &encoded(&stale_ref)
        )
        .await,
        404
    );
    assert_eq!(
        http(
            broker,
            "POST",
            "/v1/dev/upload/purge",
            &cleanup_token,
            &encoded(&stale_ref)
        )
        .await,
        204
    );
    let mut conn = admin().await;
    for (uid, want) in [
        (good_upload, ("committed", "committed", "used")),
        (stale_upload, ("closed", "purged", "released")),
    ] {
        let result:(String,String,String)=sqlx::query_as("SELECT u.state,o.state,q.state FROM app.space_item_uploads u JOIN app.space_upload_object_registry o USING(upload_id) JOIN app.account_quota_ledger_entries q ON q.upload_id=u.upload_id WHERE u.upload_id=$1").bind(uid).fetch_one(&mut conn).await.unwrap();
        assert_eq!(
            (result.0.as_str(), result.1.as_str(), result.2.as_str()),
            want
        );
    }
    assert_eq!(audit.load(Ordering::SeqCst), 7);
    a.abort();
    if let Some(p) = p {
        p.abort();
    }
    b.abort();
}

/// Opt-in host evidence. Capture the bounded requests at loopback ingress, never
/// on the normal server. The fixed fake plaintext sentinel must not cross HTTP.
pub(crate) async fn peer_host_upload(binary: &std::path::Path) {
    peer_host_journey(binary, false, false).await;
}
pub(crate) async fn peer_host_upload_download(binary: &std::path::Path) {
    peer_host_journey(binary, true, false).await;
    peer_host_journey(binary, true, true).await;
}
async fn peer_host_journey(binary: &std::path::Path, two_actor: bool, device_revoke: bool) {
    use axum::{
        body::Body,
        middleware::{Next, from_fn},
    };
    use std::sync::Mutex;
    let pg = store().await;
    let (actor, cloud) = crate::dev_space_http::fixture::seed_actor_with_otp(&pg, true).await;
    pg.bind_fake_verified_device(actor).await.unwrap();
    let input = create_input(cloud);
    pg.create_fake_space(actor, input).await.unwrap();
    let space = input.space_id.as_uuid();
    let upload = Uuid::new_v4();
    let object = Uuid::new_v4();
    let client_token = token();
    let internal_token = token();
    let cleanup_token = token();
    let mut member_data = None;
    let mut reader = None;
    let mut member_primary = None;
    if two_actor {
        let member = if device_revoke {
            let (primary, member) =
                crate::dev_space_http::fixture::seed_peer_with_secondary(&pg).await;
            member_primary = Some(primary);
            member
        } else {
            let (member, _) = crate::dev_space_http::fixture::seed_actor_with_otp(&pg, true).await;
            pg.bind_fake_verified_device(member).await.unwrap();
            member
        };
        crate::dev_read_http::setup_member(&pg, actor, member, input.space_id).await;
        let version: i64 =
            sqlx::query_scalar("SELECT membership_version FROM app.spaces WHERE space_id=$1")
                .bind(space)
                .fetch_one(&mut admin().await)
                .await
                .unwrap();
        assert!(version > 0);
        let member_token = token();
        let mut h = crate::dev_read_http::Harness::start_peer(
            &pg,
            vec![
                (client_token.clone(), actor),
                (member_token.clone(), member),
            ],
        )
        .await;
        let proxy = h.proxy(Duration::ZERO).await;
        member_data = Some((
            member,
            member_token,
            version,
            h.app,
            proxy,
            h.client_token.clone(),
        ));
        reader = Some(h);
    }
    let provider_write = reader.as_ref().map_or_else(token, |h| h.write.clone());
    let provider_delete = reader.as_ref().map_or_else(token, |h| h.delete.clone());
    let observed = Arc::new(Mutex::new(Vec::<(bool, usize, [u8; 32])>::new()));
    let capture = {
        let observed = observed.clone();
        move |request: Request, next: Next| {
            let observed = observed.clone();
            async move {
                let (parts, body) = request.into_parts();
                let bytes = to_bytes(body, 131_072).await.unwrap();
                assert!(crate::dev_peer_capture::plaintext_free(&bytes));
                if parts.uri.path().starts_with("/v1/dev/upload/") {
                    let is_part = parts.method == axum::http::Method::PUT;
                    if is_part {
                        assert!(bytes.len() > 822 && bytes.starts_with(b"DVFC"));
                    } else {
                        assert!(bytes.len() <= 4096);
                    }
                    observed
                        .lock()
                        .unwrap()
                        .push((is_part, bytes.len(), digest(&bytes)));
                }
                next.run(Request::from_parts(parts, Body::from(bytes)))
                    .await
            }
        }
    };
    let mut routes = Router::new()
        .route("/internal/dev/upload", post(internal))
        .route("/v1/dev/upload/reserve", post(reserve))
        .route("/v1/dev/upload/issue", post(issue))
        .route("/v1/dev/upload/commit", post(commit));
    if let Some((member, ..)) = &member_data {
        let member = *member;
        let peer_pg = pg.clone();
        let owner_proof = client_token.clone();
        routes = routes.route(
            "/v1/dev/upload/peer-depart",
            post(move |request: Request| {
                let pg = peer_pg.clone();
                let proof = owner_proof.clone();
                async move {
                    if !auth(request.headers(), &proof)
                        || !to_bytes(request.into_body(), 1)
                            .await
                            .map_err(|_| DENY)?
                            .is_empty()
                    {
                        return Err(DENY);
                    }
                    // Client has received its bytes; wait for the real terminal
                    // report before testing denial after member revocation.
                    tokio::time::timeout(Duration::from_secs(5), async {
                        loop {
                            let count:i64=sqlx::query_scalar("SELECT count(*) FROM app.account_access_ticket_entries WHERE space_id=$1 AND account_id=$2 AND state_kind='completed'").bind(space).bind(member.expected.account_id.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
                            if count == 1 { break; }
                            tokio::time::sleep(Duration::from_millis(20)).await;
                        }
                    }).await.map_err(|_| DENY)?;
                    crate::dev_read_http::depart(&pg, actor, member, input.space_id).await;
                    Ok(StatusCode::NO_CONTENT)
                }
            }),
        );
    }
    if let (Some((secondary, ..)), Some(primary)) = (&member_data, member_primary) {
        let secondary = *secondary;
        let peer_pg = pg.clone();
        let owner_proof = client_token.clone();
        routes = routes.route(
            "/v1/dev/upload/peer-revoke",
            post(move |request: Request| {
                let pg = peer_pg.clone();
                let proof = owner_proof.clone();
                async move {
                    if !auth(request.headers(), &proof)
                        || !to_bytes(request.into_body(), 1)
                            .await
                            .map_err(|_| DENY)?
                            .is_empty()
                    {
                        return Err(DENY);
                    }
                    crate::dev_space_http::fixture::revoke_peer_secondary(&pg, primary, secondary)
                        .await;
                    Ok(StatusCode::NO_CONTENT)
                }
            }),
        );
    }
    let routes = routes
        .layer(axum::middleware::map_response(no_store))
        .layer(from_fn(capture.clone()))
        .with_state(Arc::new(Fixture {
            pg: pg.clone(),
            actor,
            internal_token: internal_token.clone(),
            client_token: client_token.clone(),
        }));
    let (app, a) = listen(routes).await;
    let (provider, p) = if let Some(h) = &reader {
        (h.provider, None)
    } else {
        let (addr, task) = listen(
            duovault_token_broker::fake_provider::router(&provider_write, &provider_delete)
                .unwrap(),
        )
        .await;
        (addr, Some(task))
    };
    let (broker, _) = duovault_token_broker::fake_upload_broker::loopback_routes(LoopbackConfig {
        app,
        provider,
        internal_token,
        client_token: client_token.clone(),
        cleanup_token,
        provider_write,
        provider_delete,
    })
    .unwrap();
    let (broker, b) = listen(broker.layer(from_fn(capture))).await;
    let revoked = if device_revoke {
        member_data.as_ref().map(|(actor, ..)| *actor)
    } else {
        None
    };
    let binary = binary.to_path_buf();
    let status = tokio::task::spawn_blocking(move || {
        let mut command = std::process::Command::new(binary);
        command
            .env_clear()
            .env("DUETVAULT_PEER_UPLOAD_APP_PORT", app.port().to_string())
            .env(
                "DUETVAULT_PEER_UPLOAD_BROKER_PORT",
                broker.port().to_string(),
            )
            .env("DUETVAULT_PEER_UPLOAD_PROOF", client_token)
            .env("DUETVAULT_PEER_SPACE", space.to_string())
            .env("DUETVAULT_PEER_UPLOAD_ID", upload.to_string())
            .env("DUETVAULT_PEER_OBJECT_ID", object.to_string());
        if let Some((member, member_token, version, read_app, proxy, proxy_proof)) = member_data {
            command
                .env(
                    "DUETVAULT_PEER_OWNER_DEVICE",
                    actor.device_id.as_uuid().to_string(),
                )
                .env(
                    "DUETVAULT_PEER_MEMBER_DEVICE",
                    member.device_id.as_uuid().to_string(),
                )
                .env("DUETVAULT_PEER_MEMBERSHIP_VERSION", version.to_string())
                .env("DUETVAULT_PEER_READ_APP_PORT", read_app.port().to_string())
                .env("DUETVAULT_PEER_READ_PROXY_PORT", proxy.port().to_string())
                .env(
                    "DUETVAULT_PEER_DEVICE_REVOKE",
                    if device_revoke { "1" } else { "0" },
                )
                .env("DUETVAULT_PEER_READ_MEMBER_PROOF", member_token)
                .env("DUETVAULT_PEER_READ_PROXY_PROOF", proxy_proof);
        }
        let mut child = command.spawn().unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(90);
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if std::time::Instant::now() >= deadline {
                child.kill().unwrap();
                let _ = child.wait();
                panic!("native upload host fixture timed out");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    })
    .await
    .unwrap();
    assert!(status.success(), "native upload host failed");
    let mut conn = admin().await;
    let (u,o,q,size,hash):(String,String,String,i64,Vec<u8>)=sqlx::query_as("SELECT u.state,o.state,q.state,o.ciphertext_size,o.ciphertext_digest FROM app.space_item_uploads u JOIN app.space_upload_object_registry o USING(upload_id) JOIN app.account_quota_ledger_entries q ON q.upload_id=u.upload_id WHERE u.upload_id=$1 AND o.object_id=$2").bind(upload).bind(object).fetch_one(&mut conn).await.unwrap();
    assert_eq!(
        (u.as_str(), o.as_str(), q.as_str()),
        ("committed", "committed", "used")
    );
    {
        let captured = observed.lock().unwrap();
        assert_eq!(captured.len(), if two_actor { 10 } else { 9 });
        let parts: Vec<_> = captured.iter().filter(|x| x.0).collect();
        assert_eq!(parts.len(), 2, "one ciphertext part plus a denied replay");
        for (_, len, d) in parts {
            assert_eq!(i64::try_from(*len).unwrap(), size);
            assert_eq!(d.as_slice(), hash.as_slice());
        }
    }
    if two_actor {
        if !device_revoke {
            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    let complete:i64=sqlx::query_scalar("SELECT count(*) FROM app.account_access_ticket_entries WHERE space_id=$1 AND state_kind='completed'").bind(space).fetch_one(&mut conn).await.unwrap();
                    if complete == 2 { break; }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }).await.unwrap();
        }
        let complete:i64=sqlx::query_scalar("SELECT count(*) FROM app.account_access_ticket_entries WHERE space_id=$1 AND state_kind='completed'").bind(space).fetch_one(&mut conn).await.unwrap();
        assert_eq!(
            complete,
            if device_revoke { 1 } else { 2 },
            "H1 grace is distinct from hard device revocation"
        );
        // Independent durable evidence prevents a host from silently skipping
        // revocation between ticket and read. The second ticket was issued but
        // not consumed: no subsequent ticket or ciphertext egress can appear.
        let (total, unused, unused_egress): (i64, i64, i64) = sqlx::query_as(
            "SELECT count(*), count(*) FILTER (WHERE t.state_kind <> 'completed'), COALESCE(sum(p.egress_bytes) FILTER (WHERE t.state_kind <> 'completed'),0)::bigint FROM app.account_access_ticket_entries t LEFT JOIN app.space_fixture_read_progress p USING(ticket_id) WHERE t.space_id=$1",
        ).bind(space).fetch_one(&mut conn).await.unwrap();
        assert_eq!(
            (total, unused, unused_egress),
            if device_revoke { (2, 1, 0) } else { (2, 0, 0) }
        );
        let charges:i64 = sqlx::query_scalar("SELECT COALESCE(sum(c.charge_bytes),0)::bigint FROM app.account_access_ticket_mark_charges c JOIN app.account_access_ticket_entries t ON t.ticket_id=c.ticket_id AND t.account_id=c.account_id WHERE t.space_id=$1").bind(space).fetch_one(&mut conn).await.unwrap();
        assert_eq!(charges, if device_revoke { 0 } else { size });
        if let Some(revoked) = revoked {
            let session_revoked: bool = sqlx::query_scalar("SELECT revoked_at IS NOT NULL AND revoke_reason='device_revoked' FROM app.account_auth_sessions WHERE session_id=$1 AND account_id=$2").bind(revoked.session_id).bind(revoked.expected.account_id.as_uuid()).fetch_one(&mut conn).await.unwrap();
            assert!(session_revoked);
            let leases:(i64,i64)=sqlx::query_as("SELECT count(*), count(*) FILTER(WHERE state='revoked') FROM app.leases WHERE space_id=$1 AND account_id=$2 AND device_id=$3").bind(space).bind(revoked.expected.account_id.as_uuid()).bind(revoked.device_id.as_uuid()).fetch_one(&mut conn).await.unwrap();
            assert_eq!(leases, (3, 3));
            let state: String = sqlx::query_scalar("SELECT state_kind FROM app.account_access_ticket_entries WHERE space_id=$1 AND state_kind <> 'completed'").bind(space).fetch_one(&mut conn).await.unwrap();
            assert_eq!(state, "revoked");
        }
    }
    a.abort();
    b.abort();
    if let Some(p) = p {
        p.abort();
    }
    if let Some(reader) = &reader {
        reader.assert_peer_observations();
    }
    drop(reader);
}
