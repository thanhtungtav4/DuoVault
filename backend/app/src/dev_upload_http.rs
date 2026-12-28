//! Only disposable PG17 tests can install typed verified actor facts and
//! this loopback HTTP app verifier. The normal executable has no such route.
#![allow(clippy::unwrap_used)]
use crate::{
    dev_login_issue::tests::{admin, store},
    dev_space_http::fixture::{create_input, seed_actor},
};
use axum::{
    Json, Router,
    body::{Body, Bytes, to_bytes},
    extract::{Request, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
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
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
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
    fail_finish_before: Arc<AtomicUsize>,
    dropped_finish: Arc<Mutex<Option<(Uuid, String)>>>,
    exact_finish_ack: Arc<AtomicBool>,
    fail_uploaded_once: Arc<AtomicBool>,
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
fn internal_response<T: serde::Serialize>(value: T) -> Result<Response, StatusCode> {
    Ok(Json(serde_json::to_value(value).map_err(|_| DENY)?).into_response())
}
async fn internal(State(f): State<Arc<Fixture>>, request: Request) -> Result<Response, StatusCode> {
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
            if f.fail_finish_before
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_ok()
            {
                return Err(DENY);
            }
            f.pg.finish_fake_write_ticket(ticket, digest, size)
                .await
                .map_err(|_| DENY)?;
            // Actual PG transaction has returned successfully; independently
            // observe the exact finished row before deliberately breaking the
            // response body. Test-only state never selects authority.
            let fingerprint:String=sqlx::query_scalar("SELECT md5(to_jsonb(t)::text) FROM app.space_fixture_write_tickets t WHERE ticket_id=$1 AND state='finished'").bind(ticket).fetch_one(&mut admin().await).await.unwrap();
            let mut lost = f.dropped_finish.lock().unwrap();
            match lost.as_ref() {
                None => {
                    *lost = Some((ticket, fingerprint));
                    drop(lost);
                    // Hyper aborts the HTTP body after the commit. The client
                    // observes a failed/truncated response, not an app denial.
                    let stream = futures_util::stream::once(async {
                        Err::<Bytes, _>(std::io::Error::other("synthetic lost finish response"))
                    });
                    return Ok(Response::builder()
                        .status(StatusCode::OK)
                        .header("content-length", "4")
                        .body(Body::from_stream(stream))
                        .unwrap());
                }
                Some((old, fp)) if *old == ticket => {
                    assert_eq!(&fingerprint, fp, "exact Finish ACK must not mutate row");
                    f.exact_finish_ack.store(true, Ordering::SeqCst);
                }
                _ => {}
            }
            drop(lost);
            internal_response(())
        }
        InternalCall::Abort {
            ticket,
            size,
            digest,
        } => {
            f.pg.abort_fake_write_ticket(ticket, digest, size)
                .await
                .map_err(|_| DENY)?;
            internal_response(())
        }
        InternalCall::Backoff { upload } => {
            f.pg.backoff_fake_upload_cleanup(reference(upload)?)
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
            if f.fail_uploaded_once.swap(false, Ordering::SeqCst) {
                return Err(DENY);
            }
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
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct CommitBody {
        space_id: Uuid,
        upload_id: Uuid,
        operation_id: Uuid,
        expected_manifest_version: u64,
    }
    let input: CommitBody = read(&f, request).await?;
    f.pg.commit_fake_space_upload(
        f.actor,
        reference(UploadRef {
            space_id: input.space_id,
            upload_id: input.upload_id,
            operation_id: input.operation_id,
        })?,
        input.expected_manifest_version,
    )
    .await
    .map_err(|_| DENY)?;
    Ok(StatusCode::NO_CONTENT)
}
async fn manifest(
    State(f): State<Arc<Fixture>>,
    request: Request,
) -> Result<Json<Value>, StatusCode> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Input {
        object: Uuid,
    }
    let input: Input = read(&f, request).await?;
    let version =
        f.pg.fake_upload_manifest_version(f.actor, input.object)
            .await
            .map_err(|_| DENY)?;
    Ok(Json(json!({"manifest_version":version})))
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
    let fail_finish_before = Arc::new(AtomicUsize::new(2));
    let dropped_finish = Arc::new(Mutex::new(None));
    let exact_finish_ack = Arc::new(AtomicBool::new(false));
    let fail_uploaded_once = Arc::new(AtomicBool::new(true));
    let app = Router::new()
        .route("/internal/dev/upload", post(internal))
        .route("/v1/dev/upload/reserve", post(reserve))
        .route("/v1/dev/upload/issue", post(issue))
        .route("/v1/dev/upload/commit", post(commit))
        .route("/v1/dev/upload/manifest", post(manifest))
        .layer(axum::middleware::map_response(no_store))
        .with_state(Arc::new(Fixture {
            pg: pg.clone(),
            actor,
            internal_token: internal_token.clone(),
            client_token: client_token.clone(),
            fail_finish_before: fail_finish_before.clone(),
            dropped_finish: dropped_finish.clone(),
            exact_finish_ack: exact_finish_ack.clone(),
            fail_uploaded_once: fail_uploaded_once.clone(),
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
            let path = if upload == good_upload && index == 0 {
                assert_eq!(http(broker, "PUT", &path, &client_token, part).await, 404);
                let state: String = sqlx::query_scalar(
                    "SELECT state FROM app.space_fixture_write_tickets WHERE ticket_id=$1",
                )
                .bind(ticket)
                .fetch_one(&mut conn)
                .await
                .unwrap();
                assert_eq!(state, "aborted");
                let ticket = Uuid::new_v4();
                let issue = encoded(
                    &json!({"ticket":ticket,"object":object,"part":index,"offset":offset,"size":part.len(),"digest":digest(part)}),
                );
                assert_eq!(
                    http(app, "POST", "/v1/dev/upload/issue", &client_token, &issue).await,
                    204
                );
                format!("/v1/dev/upload/parts/{ticket}")
            } else {
                path
            };
            assert_eq!(http(broker, "PUT", &path, &client_token, part).await, 204);
            assert_eq!(http(broker, "PUT", &path, &client_token, part).await, 404);
        }
        if upload == good_upload {
            assert_eq!(
                http(
                    broker,
                    "POST",
                    &format!("/v1/dev/upload/complete/{object}"),
                    &client_token,
                    &[]
                )
                .await,
                404
            );
            let state: String = sqlx::query_scalar(
                "SELECT state FROM app.space_upload_object_registry WHERE object_id=$1",
            )
            .bind(object)
            .fetch_one(&mut conn)
            .await
            .unwrap();
            assert_eq!(state, "pending");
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
            &encoded(&json!({"space_id":good_ref.space_id,"upload_id":good_ref.upload_id,"operation_id":good_ref.operation_id,"expected_manifest_version":1}))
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
            &encoded(&json!({"space_id":good_ref.space_id,"upload_id":good_ref.upload_id,"operation_id":good_ref.operation_id,"expected_manifest_version":1}))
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
            &encoded(&json!({"space_id":stale_ref.space_id,"upload_id":stale_ref.upload_id,"operation_id":stale_ref.operation_id,"expected_manifest_version":1}))
        )
        .await,
        404
    );
    // Refresh through authenticated fixture API, not an admin read. Native
    // both-order tests commit using the returned new version.
    assert_eq!(
        http(
            app,
            "POST",
            "/v1/dev/upload/manifest",
            &client_token,
            &encoded(&json!({"object":stale_object}))
        )
        .await,
        200
    );
    assert_eq!(
        pg.fake_upload_manifest_version(actor, stale_object)
            .await
            .unwrap(),
        2
    );
    assert_eq!(
        http(
            app,
            "POST",
            "/v1/dev/upload/manifest",
            &token(),
            &encoded(&json!({"object":stale_object}))
        )
        .await,
        404
    );
    // A CAS loser is not stale simply because another object published.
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
    // Actual app-role nonmanifest head change, guarded by PG; separate native
    // tests exercise real revoke and lifecycle denial.
    {
        use sqlx::Connection;
        let mut c = admin().await;
        let mut tx = c.begin().await.unwrap();
        sqlx::query("SET LOCAL ROLE duetvault_app")
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query("UPDATE app.spaces SET generation=generation+1,updated_at=date_trunc('second',clock_timestamp()) WHERE space_id=$1").bind(space).execute(&mut *tx).await.unwrap();
        tx.commit().await.unwrap();
    }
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
    assert!(dropped_finish.lock().unwrap().is_some());
    assert!(exact_finish_ack.load(Ordering::SeqCst));
    assert_eq!(audit.load(Ordering::SeqCst), 9);
    a.abort();
    if let Some(p) = p {
        p.abort();
    }
    b.abort();
}
