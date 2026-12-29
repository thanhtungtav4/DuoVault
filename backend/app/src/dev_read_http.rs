//! PG17-only fixture app authority over actual TCP proxy/broker/provider.
//! Distinct fake service identities, no proof parser in ordinary executable.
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
    ids::*,
    invite::UnixSeconds,
    lease::PolicyVersion,
    membership::VerifiedMemberKeyProvisionAssertion,
    sensitive_action::{
        GrantSessionBinding, ReauthenticationMethod, SensitiveAction, VerifiedReauthentication,
    },
    space::Epoch,
    upload::UploadObjectKind,
};
use duovault_postgres::{
    FixtureCommitUpload, FixtureConfirmMember, FixtureInviteIssue, FixtureInviteProof,
    FixtureMemberDeparture, FixtureReadPresentation, FixtureReserveUpload, FixtureUploadObject,
    FixtureVerifiedDevice, FixtureWriteTicket, PgStore, fixture_confirm_member_binding,
    fixture_departure_binding,
};
use duovault_proxy::dev_read_proxy::{
    ConsumeFacts, InternalCall, LoopbackReadConfig as ProxyConfig, PermitFacts, ReadRequest,
};
use duovault_token_broker::{
    fake_read_broker::{LoopbackReadConfig as BrokerConfig, ServeCall, ServeFacts},
    fake_upload_broker::Scope,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    net::SocketAddr,
    process::{Child, Command, Stdio},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use uuid::Uuid;
const DENY: StatusCode = StatusCode::NOT_FOUND;
const MIB: usize = 1024 * 1024;
struct App {
    pg: PgStore,
    proxy_internal: String,
    broker_internal: String,
    actors: Vec<(String, FixtureVerifiedDevice)>,
}
pub(super) fn bearer(h: &HeaderMap) -> Option<&str> {
    let mut values = h.get_all("authorization").iter();
    let v = values.next()?.to_str().ok()?.strip_prefix("Bearer ")?;
    if values.next().is_some() {
        None
    } else {
        Some(v)
    }
}
fn reply<T: serde::Serialize>(v: T) -> Result<Json<Value>, StatusCode> {
    Ok(Json(serde_json::to_value(v).map_err(|_| DENY)?))
}
async fn internal(State(a): State<Arc<App>>, request: Request) -> Result<Json<Value>, StatusCode> {
    let token = bearer(request.headers()).ok_or(DENY)?;
    let proxy = token == a.proxy_internal;
    let broker = token == a.broker_internal;
    if proxy == broker {
        return Err(DENY);
    }
    let body = to_bytes(request.into_body(), 4096)
        .await
        .map_err(|_| DENY)?;
    if broker {
        let ServeCall::Serve { permit } =
            serde_json::from_slice::<ServeCall>(&body).map_err(|_| DENY)?;
        let p =
            a.pg.serve_fake_read_permit(permit)
                .await
                .map_err(|_| DENY)?;
        return reply(ServeFacts {
            permit: p.permit,
            object: p.object,
            scope: Scope {
                space: p.space.as_uuid(),
                owner: p.owner.as_uuid(),
                connection: p.connection,
                connection_owner: p.connection_owner.as_uuid(),
            },
            start: p.start,
            len: p.len,
            deadline: p.deadline,
        });
    }
    let request: InternalCall = serde_json::from_slice(&body).map_err(|_| DENY)?;
    match request {
        InternalCall::Consume {
            ticket,
            challenge,
            proof,
            start,
            len,
        } => {
            let p =
                a.pg.consume_fake_read_ticket(FixtureReadPresentation {
                    ticket: TicketId::from_uuid(ticket).ok_or(DENY)?,
                    challenge,
                    proof,
                    start,
                    len,
                })
                .await
                .map_err(|_| DENY)?;
            reply(ConsumeFacts {
                ticket: p.ticket.as_uuid(),
                deadline: p.deadline,
                total: p.total,
            })
        }
        InternalCall::Permit { ticket, max_bytes } => {
            let p =
                a.pg.permit_fake_read_chunk(TicketId::from_uuid(ticket).ok_or(DENY)?, max_bytes)
                    .await
                    .map_err(|_| DENY)?;
            reply(PermitFacts {
                permit: p.permit,
                len: p.len,
                deadline: p.deadline,
            })
        }
        InternalCall::Egress { permit, len } => {
            a.pg.egress_fake_read_permit(permit, len)
                .await
                .map_err(|_| DENY)?;
            reply(())
        }
        InternalCall::Finish { ticket, completed } => {
            a.pg.finish_fake_read_ticket(TicketId::from_uuid(ticket).ok_or(DENY)?, completed)
                .await
                .map_err(|_| DENY)?;
            reply(())
        }
    }
}
async fn client<T: serde::de::DeserializeOwned>(
    a: &App,
    request: Request,
) -> Result<(FixtureVerifiedDevice, T), StatusCode> {
    let token = bearer(request.headers()).ok_or(DENY)?;
    let actor = a.actors.iter().find(|(t, _)| t == token).ok_or(DENY)?.1;
    let body = to_bytes(request.into_body(), 4096)
        .await
        .map_err(|_| DENY)?;
    Ok((actor, serde_json::from_slice(&body).map_err(|_| DENY)?))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LeaseInput {
    space: Uuid,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TicketInput {
    space: Uuid,
    lease: Uuid,
    object: Uuid,
    start: u64,
    len: u64,
    prefetch: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChallengeInput {
    ticket: Uuid,
}
async fn lease(State(a): State<Arc<App>>, request: Request) -> Result<Json<Value>, StatusCode> {
    let (actor, r): (_, LeaseInput) = client(&a, request).await?;
    let f =
        a.pg.issue_fake_read_lease(actor, SpaceId::from_uuid(r.space).ok_or(DENY)?)
            .await
            .map_err(|_| DENY)?;
    reply(
        json!({"lease":f.lease_id.as_uuid(),"view_session":f.view_session_id.as_uuid(),"expires":f.expires_at,"renew_after":f.renew_after,"absolute_deadline":f.absolute_deadline}),
    )
}
async fn ticket_handler(
    State(a): State<Arc<App>>,
    request: Request,
) -> Result<Json<Value>, StatusCode> {
    let (actor, r): (_, TicketInput) = client(&a, request).await?;
    let t =
        a.pg.issue_fake_read_ticket(
            actor,
            SpaceId::from_uuid(r.space).ok_or(DENY)?,
            LeaseId::from_uuid(r.lease).ok_or(DENY)?,
            r.object,
            r.start,
            r.len,
            r.prefetch,
        )
        .await
        .map_err(|_| DENY)?;
    reply(
        json!({"ticket":t.ticket_id.as_uuid(),"expires":t.expires_at,"start":t.start,"len":t.len}),
    )
}
async fn challenge(State(a): State<Arc<App>>, request: Request) -> Result<Json<Value>, StatusCode> {
    let (actor, r): (_, ChallengeInput) = client(&a, request).await?;
    let c =
        a.pg.issue_fake_read_challenge(actor, TicketId::from_uuid(r.ticket).ok_or(DENY)?)
            .await
            .map_err(|_| DENY)?;
    reply(json!({"challenge":c.challenge_id,"proof":c.proof,"expires":c.expires_at}))
}
pub(super) async fn no_store(mut response: Response) -> Response {
    response.headers_mut().insert(
        "cache-control",
        axum::http::HeaderValue::from_static("no-store"),
    );
    response
}
pub(super) async fn listen(router: Router) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    (addr, task)
}
pub(super) fn token() -> String {
    format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
}
fn digest(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}
pub(super) fn encoded<T: serde::Serialize>(v: &T) -> Vec<u8> {
    serde_json::to_vec(v).unwrap()
}
pub(super) fn now() -> UnixSeconds {
    UnixSeconds::new(
        i64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        )
        .unwrap(),
    )
}
struct Wire {
    socket: TcpStream,
    status: Option<u16>,
    bytes: Vec<u8>,
}
async fn open(addr: SocketAddr, method: &str, path: &str, token: &str, data: &[u8]) -> Wire {
    let mut s = TcpStream::connect(addr).await.unwrap();
    let head = format!(
        "{method} {path} HTTP/1.1\r\nHost: fixture\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
        data.len()
    );
    s.write_all(head.as_bytes()).await.unwrap();
    s.write_all(data).await.unwrap();
    let mut buffer = Vec::new();
    let mut temp = vec![0; 65536];
    loop {
        let n = match tokio::time::timeout(Duration::from_secs(15), s.read(&mut temp))
            .await
            .unwrap()
        {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => 0,
            Err(e) => panic!("fixture TCP header: {e}"),
        };
        if n == 0 {
            return Wire {
                socket: s,
                status: None,
                bytes: Vec::new(),
            };
        }
        buffer.extend_from_slice(&temp[..n]);
        if let Some(cut) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
            let h = std::str::from_utf8(&buffer[..cut]).unwrap();
            let status = h.split_whitespace().nth(1).unwrap().parse().unwrap();
            if !path.starts_with("/internal/fake/") {
                assert!(
                    h.to_ascii_lowercase().contains("cache-control: no-store"),
                    "missing no-store: {path}"
                );
            }
            return Wire {
                socket: s,
                status: Some(status),
                bytes: buffer[cut + 4..].to_vec(),
            };
        }
        assert!(buffer.len() < 65536);
    }
}
async fn first(w: &mut Wire, size: usize) {
    let mut buf = vec![0; 65536];
    while w.bytes.len() < size {
        let n = tokio::time::timeout(Duration::from_secs(15), w.socket.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(n, 0);
        w.bytes.extend_from_slice(&buf[..n]);
    }
}
async fn finish_wire(mut w: Wire, max: usize) -> (Option<u16>, Vec<u8>) {
    let mut temp = vec![0; 65536];
    loop {
        let n = match tokio::time::timeout(Duration::from_secs(15), w.socket.read(&mut temp))
            .await
            .unwrap()
        {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => 0,
            Err(e) => panic!("fixture TCP body: {e}"),
        };
        if n == 0 {
            break;
        }
        w.bytes.extend_from_slice(&temp[..n]);
        assert!(w.bytes.len() <= max);
    }
    (w.status, w.bytes)
}
pub(super) async fn http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    token: &str,
    data: &[u8],
    max: usize,
) -> (Option<u16>, Vec<u8>) {
    finish_wire(open(addr, method, path, token, data).await, max).await
}
pub(super) async fn api(addr: SocketAddr, path: &str, token: &str, v: Value) -> Value {
    let (status, bytes) = http(addr, "POST", path, token, &encoded(&v), 4096).await;
    assert_eq!(status, Some(200), "{path}");
    serde_json::from_slice(&bytes).unwrap()
}
fn uuid(v: &Value, key: &str) -> Uuid {
    Uuid::parse_str(v[key].as_str().unwrap()).unwrap()
}
pub(crate) async fn setup_member(
    pg: &PgStore,
    owner: FixtureVerifiedDevice,
    member: FixtureVerifiedDevice,
    space: SpaceId,
) {
    let i = FixtureInviteIssue {
        space,
        invite: InviteId::new(),
        expected_generation: pg.fake_invite_generation(owner, space).await.unwrap(),
        digest: digest(Uuid::new_v4().as_bytes()),
    };
    pg.issue_fake_invite(owner, i).await.unwrap();
    let p = FixtureInviteProof {
        space,
        owner: owner.expected.account_id,
        invite: i.invite,
        attempt: JoinAttemptId::new(),
        digest: i.digest,
        ip_tag: digest(Uuid::new_v4().as_bytes()),
    };
    pg.consume_fake_invite(member, p).await.unwrap();
    let input = FixtureConfirmMember {
        space,
        candidate: member.expected.account_id,
        invite: i.invite,
        attempt: p.attempt,
        alias: WatermarkAliasId::new(),
        membership_operation: MembershipOperationId::new(),
        lifecycle_operation: LifecycleOperationId::new(),
        epoch: Epoch::from_raw(1).unwrap(),
        policy_version: PolicyVersion::new(1),
    };
    let at = crate::dev_space_http::fixture::fixture_db_now().await;
    let until = UnixSeconds::new(at.get() + 60);
    let provision = VerifiedMemberKeyProvisionAssertion::from_server_verification(
        space,
        owner.expected.account_id,
        owner.device_id,
        input.candidate,
        input.invite,
        input.attempt,
        input.epoch,
        input.policy_version,
        input.membership_operation,
        at,
        until,
    );
    let grant = VerifiedReauthentication::from_server_verification_with_binding_and_session(
        owner.expected.account_id,
        Some(owner.device_id),
        SensitiveOperationId::from_uuid(input.membership_operation.as_uuid()).unwrap(),
        SensitiveAction::ConfirmMember {
            space,
            member: input.candidate,
        },
        ReauthenticationMethod::VaultPassword,
        at,
        until,
        fixture_confirm_member_binding(owner, input),
        GrantSessionBinding::from_server_session(owner.session_id).unwrap(),
    );
    pg.confirm_fake_space_member(owner, input, provision, grant)
        .await
        .unwrap();
}
pub(crate) async fn depart(
    pg: &PgStore,
    owner: FixtureVerifiedDevice,
    member: FixtureVerifiedDevice,
    space: SpaceId,
) {
    let input = FixtureMemberDeparture {
        space,
        owner: owner.expected.account_id,
        member: member.expected.account_id,
        membership_operation: MembershipOperationId::new(),
        lifecycle_operation: LifecycleOperationId::new(),
        epoch: Epoch::from_raw(1).unwrap(),
        policy_version: PolicyVersion::new(2),
    };
    let at = crate::dev_space_http::fixture::fixture_db_now().await;
    let grant = VerifiedReauthentication::from_server_verification_with_binding_and_session(
        owner.expected.account_id,
        Some(owner.device_id),
        SensitiveOperationId::from_uuid(input.membership_operation.as_uuid()).unwrap(),
        SensitiveAction::RevokeMember {
            space,
            member: input.member,
        },
        ReauthenticationMethod::VaultPassword,
        at,
        UnixSeconds::new(at.get() + 60),
        fixture_departure_binding(owner, input, true),
        GrantSessionBinding::from_server_session(owner.session_id).unwrap(),
    );
    pg.depart_fake_space_member(owner, input, Some(grant))
        .await
        .unwrap();
}
pub(super) async fn publish(
    pg: &PgStore,
    actor: FixtureVerifiedDevice,
    space: SpaceId,
    cloud: CloudConnectionId,
    provider: SocketAddr,
    write: &str,
    data: &[u8],
) -> Uuid {
    let object = Uuid::new_v4();
    let upload_id = UploadId::new();
    let size = u64::try_from(data.len()).unwrap();
    let hash = digest(data);
    let r = FixtureReserveUpload {
        space_id: space,
        upload_id,
        item_id: ItemId::new(),
        reserve_operation: UploadOperationId::new(),
        objects: vec![FixtureUploadObject {
            object_id: object,
            kind: UploadObjectKind::Original,
            bytes: size,
            digest: hash,
        }],
    };
    pg.reserve_fake_space_upload(actor, r).await.unwrap();
    let t = FixtureWriteTicket {
        ticket_id: Uuid::new_v4(),
        object_id: object,
        part_index: 0,
        byte_offset: 0,
        byte_count: size,
        body_digest: hash,
    };
    pg.issue_fake_write_ticket(actor, t).await.unwrap();
    pg.consume_fake_write_ticket(t.ticket_id, hash, size)
        .await
        .unwrap();
    let path = format!("/internal/fake/v1/objects/{}/{object}", cloud.as_uuid());
    let (status, bytes) = http(
        provider,
        "PUT",
        &format!("{path}/parts/0"),
        write,
        data,
        4096,
    )
    .await;
    assert_eq!(status, Some(201));
    let hex = format!("{:x}", Sha256::digest(data));
    let receipt: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(receipt["size"], size);
    assert_eq!(receipt["sha256"], hex);
    pg.finish_fake_write_ticket(t.ticket_id, hash, size)
        .await
        .unwrap();
    let permit = pg
        .prepare_fake_object_complete(actor, object)
        .await
        .unwrap();
    assert_eq!(permit.cloud_connection_id, cloud.as_uuid());
    assert_eq!(
        http(
            provider,
            "POST",
            &format!("{path}/complete"),
            write,
            &encoded(&json!({"parts":1,"size":size,"sha256":hex})),
            4096
        )
        .await
        .0,
        Some(200)
    );
    let (status, body) = http(provider, "GET", &path, write, &[], 4096).await;
    assert_eq!(status, Some(200));
    let meta: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(meta["sha256"], hex);
    assert_eq!(meta["size"], size);
    pg.mark_fake_object_uploaded(actor, object, size, hash)
        .await
        .unwrap();
    let expected_manifest_version = pg
        .fake_upload_manifest_version(actor, object)
        .await
        .unwrap();
    pg.commit_fake_space_upload(
        actor,
        FixtureCommitUpload {
            space_id: space,
            upload_id,
            operation_id: UploadOperationId::new(),
        },
        expected_manifest_version,
    )
    .await
    .unwrap();
    object
}
// Host exchange evidence only. Captures bodies at every read-side loopback
// ingress; provider receives precisely one opaque candidate ciphertext PUT.
struct PeerObservations {
    calls: [std::sync::atomic::AtomicUsize; 4],
    provider_writes: std::sync::atomic::AtomicUsize,
}
fn observe_peer(router: Router, observations: Arc<PeerObservations>, lane: usize) -> Router {
    router.layer(axum::middleware::from_fn(
        move |request: Request, next: axum::middleware::Next| {
            let observed = observations.clone();
            async move {
                use std::sync::atomic::Ordering;
                let (parts, body) = request.into_parts();
                let provider = lane == 2;
                let bytes = to_bytes(body, if provider { 131_072 } else { 4096 })
                    .await
                    .unwrap();
                assert!(crate::dev_peer_capture::plaintext_free(&bytes));
                if provider && parts.method == axum::http::Method::PUT {
                    assert!(bytes.len() > 822 && bytes.starts_with(b"DVFC"));
                    observed.provider_writes.fetch_add(1, Ordering::Relaxed);
                }
                observed.calls[lane].fetch_add(1, Ordering::Relaxed);
                next.run(Request::from_parts(parts, axum::body::Body::from(bytes)))
                    .await
            }
        },
    ))
}
pub(crate) struct Harness {
    pub(crate) app: SocketAddr,
    broker: SocketAddr,
    pub(crate) provider: SocketAddr,
    proxy_internal: String,
    proxy_token: String,
    pub(crate) client_token: String,
    pub(crate) write: String,
    pub(crate) delete: String,
    peer_observations: Option<Arc<PeerObservations>>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}
impl Drop for Harness {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}
impl Harness {
    async fn start(pg: &PgStore, actors: Vec<(String, FixtureVerifiedDevice)>) -> Self {
        Self::start_inner(pg, actors, false, None).await
    }
    pub(crate) async fn start_peer(
        pg: &PgStore,
        actors: Vec<(String, FixtureVerifiedDevice)>,
    ) -> Self {
        Self::start_inner(pg, actors, true, None).await
    }
    // Existing verified transfer read harness uses a caller-owned source
    // provider. It never acquires write/delete credentials or claims host
    // capture across an external router.
    async fn start_on_source(
        pg: &PgStore,
        actors: Vec<(String, FixtureVerifiedDevice)>,
        provider: SocketAddr,
        read: String,
    ) -> Self {
        Self::start_inner(pg, actors, false, Some((provider, read))).await
    }
    async fn start_inner(
        pg: &PgStore,
        actors: Vec<(String, FixtureVerifiedDevice)>,
        peer_capture: bool,
        external_source: Option<(SocketAddr, String)>,
    ) -> Self {
        let proxy_internal = token();
        let broker_internal = token();
        let client_token = token();
        let proxy_token = token();
        let app = Router::new()
            .route("/internal/dev/read", post(internal))
            .route("/v1/dev/read/lease", post(lease))
            .route("/v1/dev/read/ticket", post(ticket_handler))
            .route("/v1/dev/read/challenge", post(challenge))
            .layer(axum::middleware::map_response(no_store))
            .with_state(Arc::new(App {
                pg: pg.clone(),
                proxy_internal: proxy_internal.clone(),
                broker_internal: broker_internal.clone(),
                actors,
            }));
        let peer_observations = peer_capture.then(|| {
            Arc::new(PeerObservations {
                calls: std::array::from_fn(|_| std::sync::atomic::AtomicUsize::new(0)),
                provider_writes: std::sync::atomic::AtomicUsize::new(0),
            })
        });
        let app = if let Some(obs) = &peer_observations {
            observe_peer(app, obs.clone(), 0)
        } else {
            app
        };
        let (app, a) = listen(app).await;
        let (provider, read, write, delete, provider_task) = if let Some((provider, read)) =
            external_source
        {
            (provider, read, String::new(), String::new(), None)
        } else {
            let write = token();
            let delete = token();
            let read = token();
            let router =
                duovault_token_broker::fake_provider::read_capable_router(&write, &delete, &read)
                    .unwrap();
            let router = if let Some(obs) = &peer_observations {
                observe_peer(router, obs.clone(), 2)
            } else {
                router
            };
            let (provider, task) = listen(router).await;
            (provider, read, write, delete, Some(task))
        };
        let (broker, _audit) =
            duovault_token_broker::fake_read_broker::loopback_read_routes(BrokerConfig {
                app,
                provider,
                internal_token: broker_internal,
                proxy_token: proxy_token.clone(),
                provider_read: read,
            })
            .unwrap();
        let broker = if let Some(obs) = &peer_observations {
            observe_peer(broker, obs.clone(), 1)
        } else {
            broker
        };
        let (broker, b) = listen(broker).await;
        Self {
            app,
            broker,
            provider,
            proxy_internal,
            proxy_token,
            client_token,
            write,
            delete,
            peer_observations,
            tasks: [Some(a), provider_task, Some(b)]
                .into_iter()
                .flatten()
                .collect(),
        }
    }
    pub(crate) async fn proxy(&mut self, delay: Duration) -> SocketAddr {
        let server = duovault_proxy::dev_read_proxy::LoopbackReadServer::new(ProxyConfig {
            app: self.app,
            broker: self.broker,
            internal_token: self.proxy_internal.clone(),
            client_token: self.client_token.clone(),
            broker_token: self.proxy_token.clone(),
            chunk_delay: delay,
        })
        .unwrap();
        let server = if let Some(obs) = &self.peer_observations {
            let obs = obs.clone();
            server
                .with_host_observation(move |body| {
                    assert!(crate::dev_peer_capture::plaintext_free(body));
                    obs.calls[3].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                })
                .unwrap()
        } else {
            server
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let t = tokio::spawn(async move { server.serve(listener).await.unwrap() });
        self.tasks.push(t);
        addr
    }
    pub(crate) fn assert_peer_observations(&self) {
        use std::sync::atomic::Ordering;
        let observed = self.peer_observations.as_ref().unwrap();
        assert!(
            observed.calls.iter().all(|n| n.load(Ordering::Relaxed) > 0),
            "all read-side transport lanes must be exercised"
        );
        assert_eq!(
            observed.provider_writes.load(Ordering::Relaxed),
            1,
            "actual provider must receive one ciphertext PUT only"
        );
    }
    async fn child(&self, delay: Duration) -> ProxyChild {
        let bin = std::env::var_os("DOT_FIXTURE_READ_CHILD_BIN")
            .map(std::path::PathBuf::from)
            .or_else(|| {
                std::env::var_os("CARGO_TARGET_DIR")
                    .map(|p| std::path::PathBuf::from(p).join("debug/duovault-dev-read-fixture"))
            })
            .expect("build explicit proxy fixture binary");
        assert!(bin.is_absolute() && bin.is_file());
        let addr = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let child = Command::new(bin)
            .env_clear()
            .env("APP_ENV", "dev")
            .env("DOT_FIXTURE_READ_CHILD", "1")
            .env("BIND_ADDR", addr.to_string())
            .env("DOT_FIXTURE_READ_APP_ADDR", self.app.to_string())
            .env("DOT_FIXTURE_READ_BROKER_ADDR", self.broker.to_string())
            .env("DOT_FIXTURE_READ_INTERNAL_TOKEN", &self.proxy_internal)
            .env("DOT_FIXTURE_READ_CLIENT_TOKEN", &self.client_token)
            .env("DOT_FIXTURE_READ_BROKER_TOKEN", &self.proxy_token)
            .env(
                "DOT_FIXTURE_READ_CHUNK_DELAY_MS",
                delay.as_millis().to_string(),
            )
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut guard = ProxyChild {
            addr,
            child: Some(child),
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if TcpStream::connect(addr).await.is_ok() {
                    break;
                }
                assert!(guard.child.as_mut().unwrap().try_wait().unwrap().is_none());
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
        guard
    }
    async fn read_ticket(
        &self,
        token: &str,
        space: SpaceId,
        lease: Uuid,
        object: Uuid,
        len: usize,
    ) -> (Uuid, ReadRequest) {
        let t=api(self.app,"/v1/dev/read/ticket",token,json!({"space":space.as_uuid(),"lease":lease,"object":object,"start":0,"len":len,"prefetch":false})).await;
        let id = uuid(&t, "ticket");
        let c = api(
            self.app,
            "/v1/dev/read/challenge",
            token,
            json!({"ticket":id}),
        )
        .await;
        (
            id,
            ReadRequest {
                challenge: uuid(&c, "challenge"),
                proof: serde_json::from_value(c["proof"].clone()).unwrap(),
                start: 0,
                len: u64::try_from(len).unwrap(),
            },
        )
    }
}
struct ProxyChild {
    addr: SocketAddr,
    child: Option<Child>,
}
impl ProxyChild {
    fn kill(&mut self) {
        use std::os::unix::process::ExitStatusExt;
        let mut child = self.child.take().unwrap();
        child.kill().unwrap();
        assert_eq!(child.wait().unwrap().signal(), Some(9));
    }
}
impl Drop for ProxyChild {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}
pub(super) fn fixture_bytes(size: usize) -> Vec<u8> {
    (0..size).map(|i| u8::try_from(i % 251).unwrap()).collect()
}
async fn read_start(h: &Harness, proxy: SocketAddr, id: Uuid, r: &ReadRequest) -> Wire {
    open(
        proxy,
        "POST",
        &format!("/v1/dev/read/{id}"),
        &h.client_token,
        &encoded(r),
    )
    .await
}
async fn wait_finished(ids: &[Uuid]) {
    tokio::time::timeout(Duration::from_secs(5),async{loop{
        let count:i64=sqlx::query_scalar("SELECT count(*) FROM app.account_access_ticket_entries WHERE ticket_id=ANY($1) AND state_kind='completed'").bind(ids).fetch_one(&mut admin().await).await.unwrap();
        if usize::try_from(count).unwrap()==ids.len(){break}tokio::time::sleep(Duration::from_millis(20)).await;
    }}).await.unwrap();
}
#[tokio::test]
async fn fixture_read_tcp_two_proxies_and_four_member_streams_after_revoke() {
    let pg = store().await;
    let (owner, cloud) = seed_actor(&pg).await;
    let (member, _) = seed_actor(&pg).await;
    for actor in [owner, member] {
        pg.bind_fake_verified_device(actor).await.unwrap();
    }
    let create = create_input(cloud);
    let space = create.space_id;
    pg.create_fake_space(owner, create).await.unwrap();
    setup_member(&pg, owner, member, space).await;
    let owner_token = token();
    let member_token = token();
    let mut h = Harness::start(
        &pg,
        vec![(owner_token.clone(), owner), (member_token.clone(), member)],
    )
    .await;
    let data = fixture_bytes(3 * MIB + 17);
    let object = publish(&pg, owner, space, cloud, h.provider, &h.write, &data).await;
    let p1 = h.proxy(Duration::from_millis(300)).await;
    let p2 = h.proxy(Duration::from_millis(300)).await;
    let ol = api(
        h.app,
        "/v1/dev/read/lease",
        &owner_token,
        json!({"space":space.as_uuid()}),
    )
    .await;
    let ol = uuid(&ol, "lease");
    let (t, r) = h
        .read_ticket(&owner_token, space, ol, object, data.len())
        .await;
    // Bad proof burns only challenge. New proof can still be issued and
    // consumed by exactly one of two independent proxy instances.
    let bad = ReadRequest {
        proof: [0; 32],
        ..r
    };
    let (status, body) = finish_wire(read_start(&h, p1, t, &bad).await, data.len()).await;
    assert_eq!(status, Some(404));
    assert!(body.is_empty());
    let c = api(
        h.app,
        "/v1/dev/read/challenge",
        &owner_token,
        json!({"ticket":t}),
    )
    .await;
    let a = ReadRequest {
        challenge: uuid(&c, "challenge"),
        proof: serde_json::from_value(c["proof"].clone()).unwrap(),
        start: 0,
        len: u64::try_from(data.len()).unwrap(),
    };
    let c = api(
        h.app,
        "/v1/dev/read/challenge",
        &owner_token,
        json!({"ticket":t}),
    )
    .await;
    let b = ReadRequest {
        challenge: uuid(&c, "challenge"),
        proof: serde_json::from_value(c["proof"].clone()).unwrap(),
        start: 0,
        len: u64::try_from(data.len()).unwrap(),
    };
    let (x, y) = tokio::join!(
        async { finish_wire(read_start(&h, p1, t, &a).await, data.len()).await },
        async { finish_wire(read_start(&h, p2, t, &b).await, data.len()).await }
    );
    assert_ne!(x.0, y.0);
    for (status, body) in [x, y] {
        if status == Some(200) {
            assert_eq!(body, data)
        } else {
            assert_eq!(status, Some(404));
            assert!(body.is_empty())
        }
    }
    wait_finished(&[t]).await;
    // Real app key cutover after a socket has already delivered one chunk.
    // The next demand must be denied, not a full successful byte response.
    let fresh = uuid(
        &api(
            h.app,
            "/v1/dev/read/lease",
            &owner_token,
            json!({"space":space.as_uuid()}),
        )
        .await,
        "lease",
    );
    let (ticket, presentation) = h
        .read_ticket(&owner_token, space, fresh, object, data.len())
        .await;
    let slow = h.proxy(Duration::from_secs(2)).await;
    let mut wire = read_start(&h, slow, ticket, &presentation).await;
    assert_eq!(wire.status, Some(200));
    first(&mut wire, MIB).await;
    pg.rotate_fake_read_key_epoch().await.unwrap();
    let (_, partial) = finish_wire(wire, data.len()).await;
    assert_eq!(partial, data[..MIB]);
    let egress: i64 = sqlx::query_scalar(
        "SELECT egress_bytes FROM app.space_fixture_read_progress WHERE ticket_id=$1",
    )
    .bind(ticket)
    .fetch_one(&mut admin().await)
    .await
    .unwrap();
    assert_eq!(egress, i64::try_from(MIB).unwrap());
    let ml = api(
        h.app,
        "/v1/dev/read/lease",
        &member_token,
        json!({"space":space.as_uuid()}),
    )
    .await;
    let ml = uuid(&ml, "lease");
    let p3 = h.proxy(Duration::from_millis(900)).await;
    let p4 = h.proxy(Duration::from_millis(900)).await;
    let mut requests = Vec::new();
    for _ in 0..4 {
        requests.push(
            h.read_ticket(&member_token, space, ml, object, data.len())
                .await,
        )
    }
    let fifth=http(h.app,"POST","/v1/dev/read/ticket",&member_token,&encoded(&json!({"space":space.as_uuid(),"lease":ml,"object":object,"start":0,"len":1,"prefetch":false})),4096).await;
    assert_eq!(fifth.0, Some(404));
    let mut streams =
        futures_util::future::join_all(requests.iter().enumerate().map(|(i, (id, r))| {
            let h = &h;
            async move {
                let proxy = if i < 2 { p3 } else { p4 };
                let mut w = read_start(h, proxy, *id, r).await;
                assert_eq!(w.status, Some(200));
                first(&mut w, MIB).await;
                w
            }
        }))
        .await;
    let before: usize = streams.iter().map(|w| w.bytes.len()).sum();
    depart(&pg, owner, member, space).await;
    assert_eq!(
        http(
            h.app,
            "POST",
            "/v1/dev/read/lease",
            &member_token,
            &encoded(&json!({"space":space.as_uuid()})),
            4096
        )
        .await
        .0,
        Some(404)
    );
    let results =
        futures_util::future::join_all(streams.drain(..).map(|w| finish_wire(w, data.len()))).await;
    let total: usize = results.iter().map(|(_, b)| b.len()).sum();
    for (code, b) in results {
        assert_eq!(code, Some(200));
        assert_eq!(b, data);
    }
    let ids: Vec<Uuid> = requests.iter().map(|(t, _)| *t).collect();
    wait_finished(&ids).await;
    let charge:i64=sqlx::query_scalar("SELECT sum(charge_bytes)::bigint FROM app.account_access_ticket_mark_charges WHERE account_id=$1").bind(member.expected.account_id.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(charge, i64::try_from(4 * data.len()).unwrap());
    assert!(
        total >= before
            && total - before <= usize::try_from(charge).unwrap()
            && total - before <= 256 * MIB
    );
    eprintln!(
        "fixture observed post-mark client bytes <= {}; conservative H1 bytes {}",
        total - before,
        charge
    );
}
#[tokio::test]
async fn fixture_read_tcp_real_proxy_kill_restart_and_slot_deadline() {
    let pg = store().await;
    let (owner, cloud) = seed_actor(&pg).await;
    pg.bind_fake_verified_device(owner).await.unwrap();
    let create = create_input(cloud);
    let space = create.space_id;
    pg.create_fake_space(owner, create).await.unwrap();
    let app_token = token();
    let h = Harness::start(&pg, vec![(app_token.clone(), owner)]).await;
    let data = fixture_bytes(3 * MIB + 17);
    let object = publish(&pg, owner, space, cloud, h.provider, &h.write, &data).await;
    let lease = uuid(
        &api(
            h.app,
            "/v1/dev/read/lease",
            &app_token,
            json!({"space":space.as_uuid()}),
        )
        .await,
        "lease",
    );
    let mut child = h.child(Duration::from_millis(900)).await;
    let mut requests = Vec::new();
    for _ in 0..4 {
        requests.push(
            h.read_ticket(&app_token, space, lease, object, data.len())
                .await,
        )
    }
    let addr = child.addr;
    let streams = futures_util::future::join_all(requests.iter().map(|(t, r)| async {
        let mut w = read_start(&h, addr, *t, r).await;
        first(&mut w, MIB).await;
        w
    }))
    .await;
    child.kill();
    drop(streams);
    let count:i64=sqlx::query_scalar("SELECT count(*) FROM app.account_access_ticket_entries WHERE account_id=$1 AND state_kind='in_flight'").bind(owner.expected.account_id.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(count, 4);
    let restarted = h.child(Duration::ZERO).await;
    let (t, r) = &requests[0];
    let (status, body) = finish_wire(read_start(&h, restarted.addr, *t, r).await, data.len()).await;
    assert_eq!(status, Some(404));
    assert!(body.is_empty());
    let issue = json!({"space":space.as_uuid(),"lease":lease,"object":object,"start":0,"len":1,"prefetch":false});
    assert_eq!(
        http(
            h.app,
            "POST",
            "/v1/dev/read/ticket",
            &app_token,
            &encoded(&issue),
            4096
        )
        .await
        .0,
        Some(404)
    );
    let deadline:i64=sqlx::query_scalar("SELECT max(extract(epoch FROM expires_at))::bigint FROM app.account_access_ticket_entries WHERE account_id=$1").bind(owner.expected.account_id.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    tokio::time::sleep(Duration::from_secs(
        u64::try_from((deadline - now().get()).max(0) + 1).unwrap(),
    ))
    .await;
    // No terminal worker has observed the deadline. The actual abandoned
    // slots/offsets still exist; issue must itself observe and purge eligible
    // terminal rows without reusing any old ticket/challenge/permit refs.
    let (in_flight,granted):(i64,i64)=sqlx::query_as("SELECT count(*) FILTER(WHERE t.state_kind='in_flight'),COALESCE(sum(p.granted_bytes),0)::bigint FROM app.account_access_ticket_entries t LEFT JOIN app.space_fixture_read_progress p USING(ticket_id) WHERE t.account_id=$1").bind(owner.expected.account_id.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(in_flight, 4);
    assert!(granted >= i64::try_from(4 * MIB).unwrap());
    assert_eq!(
        http(
            h.app,
            "POST",
            "/v1/dev/read/ticket",
            &app_token,
            &encoded(&issue),
            4096
        )
        .await
        .0,
        Some(200)
    );
    let old: Vec<Uuid> = requests.iter().map(|(ticket, _)| *ticket).collect();
    let retained:(i64,i64,i64,i64,i64,i64)=sqlx::query_as("SELECT (SELECT count(*) FROM app.account_access_ticket_entries WHERE account_id=$1 AND ticket_id=ANY($2)),(SELECT count(*) FROM app.space_fixture_read_bindings WHERE ticket_id=ANY($2)),(SELECT count(*) FROM app.space_fixture_read_challenges WHERE ticket_id=ANY($2)),(SELECT count(*) FROM app.space_fixture_read_progress WHERE ticket_id=ANY($2)),(SELECT count(*) FROM app.space_fixture_read_permits WHERE ticket_id=ANY($2)),(SELECT count(*) FROM app.account_access_ticket_refs WHERE account_id=$1 AND ticket_id=ANY($2))").bind(owner.expected.account_id.as_uuid()).bind(&old).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(retained, (0, 0, 0, 0, 0, 4));
    let issued:i64=sqlx::query_scalar("SELECT count(*) FROM app.account_access_ticket_entries WHERE account_id=$1 AND state_kind='issued'").bind(owner.expected.account_id.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(issued, 1);
    let (status, body) = finish_wire(read_start(&h, restarted.addr, *t, r).await, data.len()).await;
    assert_eq!(status, Some(404));
    assert!(body.is_empty());
}

/// Actual current owner/member read the existing source through the guarded
/// TCP proxy; the excluded object must not be an app read object (verified
/// transfer destination, or unrelated provider filler in cloud-lock tests).
#[allow(clippy::too_many_arguments)]
pub(super) async fn assert_current_source_read_tcp(
    pg: &PgStore,
    owner: FixtureVerifiedDevice,
    member: FixtureVerifiedDevice,
    space: SpaceId,
    source: Uuid,
    destination: Uuid,
    provider: SocketAddr,
    provider_read: &str,
    expected: &[u8],
) {
    let owner_token = token();
    let member_token = token();
    let mut h = Harness::start_on_source(
        pg,
        vec![(owner_token.clone(), owner), (member_token.clone(), member)],
        provider,
        provider_read.to_owned(),
    )
    .await;
    let proxy = h.proxy(Duration::ZERO).await;
    let mut completed = Vec::new();
    for actor_token in [&owner_token, &member_token] {
        let lease = api(
            h.app,
            "/v1/dev/read/lease",
            actor_token,
            json!({"space":space.as_uuid()}),
        )
        .await;
        let lease = uuid(&lease, "lease");
        let deny = json!({"space":space.as_uuid(),"lease":lease,"object":destination,"start":0,"len":expected.len(),"prefetch":false});
        assert_eq!(
            http(
                h.app,
                "POST",
                "/v1/dev/read/ticket",
                actor_token,
                &encoded(&deny),
                4096
            )
            .await
            .0,
            Some(404)
        );
        let (t, r) = h
            .read_ticket(actor_token, space, lease, source, expected.len())
            .await;
        let (status, body) = finish_wire(read_start(&h, proxy, t, &r).await, expected.len()).await;
        assert_eq!(status, Some(200));
        assert_eq!(body, expected);
        completed.push(t);
    }
    wait_finished(&completed).await;
}

/// No current-epoch key/manifest migration evidence exists in the transfer
/// fixture. Verify old owner and old-epoch copied object remain denied by the
/// actual app authority. Never mint a challenge or contact provider via app.
pub(super) async fn assert_transfer_read_fail_closed(
    pg: &PgStore,
    old: FixtureVerifiedDevice,
    new: FixtureVerifiedDevice,
    space: SpaceId,
    old_object: Uuid,
    current_object: Uuid,
    size: usize,
) {
    let old_token = token();
    let new_token = token();
    let (app, a) = listen(
        Router::new()
            .route("/v1/dev/read/lease", post(lease))
            .route("/v1/dev/read/ticket", post(ticket_handler))
            .layer(axum::middleware::map_response(no_store))
            .with_state(Arc::new(App {
                pg: pg.clone(),
                proxy_internal: token(),
                broker_internal: token(),
                actors: vec![(old_token.clone(), old), (new_token.clone(), new)],
            })),
    )
    .await;
    assert_eq!(
        http(
            app,
            "POST",
            "/v1/dev/read/lease",
            &old_token,
            &encoded(&json!({"space":space.as_uuid()})),
            4096
        )
        .await
        .0,
        Some(404)
    );
    let (status, body) = http(
        app,
        "POST",
        "/v1/dev/read/lease",
        &new_token,
        &encoded(&json!({"space":space.as_uuid()})),
        4096,
    )
    .await;
    if status == Some(200) {
        let response: Value = serde_json::from_slice(&body).unwrap();
        let lease = uuid(&response, "lease");
        for object in [old_object, current_object] {
            let request = json!({"space":space.as_uuid(),"lease":lease,"object":object,"start":0,"len":size,"prefetch":false});
            assert_eq!(
                http(
                    app,
                    "POST",
                    "/v1/dev/read/ticket",
                    &new_token,
                    &encoded(&request),
                    4096
                )
                .await
                .0,
                Some(404),
                "no current-epoch cryptographic authority"
            );
        }
    } else {
        assert_eq!(status, Some(404))
    }
    a.abort();
}
