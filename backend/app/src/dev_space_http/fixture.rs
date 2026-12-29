//! Test-only transport proof; the verifier holds typed server facts, not
//! identity, reauth or key assertions parsed from the caller.
#![allow(clippy::unwrap_used)]
use super::*;
use crate::dev_login_issue::tests::{admin, keys, request, seed, store};
use axum::body::{Body, to_bytes};
use duovault_domain::{
    device_registry::ExpectedDeviceBinding,
    ids::*,
    invite::{JoinOutcome, UnixSeconds},
    lease::{AccessMode, PolicyVersion},
    lifecycle::DeleteMode,
    membership::VerifiedMemberKeyProvisionAssertion,
    otp_passkey_defence::{
        AccountOtpDefence, OtpPurpose, OtpRecordOutcome, OtpVerificationOutcome,
    },
    permission::MemberPermissions,
    sensitive_action::{
        GrantSessionBinding, ReauthenticationMethod, SensitiveAction, VerifiedReauthentication,
    },
    space::{Epoch, Role},
    space_config::{SpaceConfig, UnknownDevicePolicy},
};
use duovault_postgres::{
    FixtureConfirmMember, FixtureInviteIssue, FixtureInviteOutcome, FixtureInviteProof,
    FixtureMemberDeparture, FixturePendingAction, FixtureSpaceCreate, FixtureSpaceCreateOutcome,
    FixtureVerifiedDevice, PgStore, fixture_confirm_member_binding, fixture_departure_binding,
};
use sqlx::Connection;
use std::{net::SocketAddr, sync::Mutex, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
};
use uuid::Uuid;

#[derive(Clone, Copy)]
enum Action {
    Create(FixtureSpaceCreate),
    List,
    Generation(SpaceId),
    Issue(FixtureInviteIssue),
    Consume(FixtureInviteProof),
    Cancel(SpaceId, InviteId),
    End(FixtureInviteProof, AccountId, FixturePendingAction),
    Confirm(FixtureConfirmMember),
    Depart(FixtureMemberDeparture, bool),
}
impl Action {
    fn op(self) -> Operation {
        match self {
            Self::Create(_) => Operation::Create,
            Self::List => Operation::List,
            Self::Generation(_) => Operation::InviteGeneration,
            Self::Issue(_) => Operation::InviteIssue,
            Self::Consume(_) => Operation::InviteConsume,
            Self::Cancel(..) => Operation::InviteCancel,
            Self::End(_, _, FixturePendingAction::OwnerReject) => Operation::PendingReject,
            Self::End(_, _, FixturePendingAction::CandidateWithdraw) => Operation::PendingWithdraw,
            Self::End(_, _, FixturePendingAction::ObserveExpiry) => Operation::PendingExpiry,
            Self::Confirm(_) => Operation::Confirm,
            Self::Depart(_, true) => Operation::Revoke,
            Self::Depart(_, false) => Operation::Leave,
        }
    }
}
#[derive(Clone, Copy)]
pub(super) struct VerifiedAction {
    actor: FixtureVerifiedDevice,
    action: Action,
}
// Only test orchestration can install typed facts; the TCP client cannot
// send identity/action/reauth/key provision in a request body.
struct Verifier(Arc<Mutex<Option<VerifiedAction>>>);
impl SpaceVerifier for Verifier {
    fn verify(&self, headers: &HeaderMap, op: Operation) -> Option<Verified> {
        let mut proofs = headers.get_all("x-test-space-proof").iter();
        if proofs.next()?.to_str().ok()? != "disposable-space-proof" || proofs.next().is_some() {
            return None;
        }
        let action = *self.0.lock().ok()?;
        action.filter(|a| a.action.op() == op)
    }
}
struct Port(PgStore);
fn outcome(value: FixtureInviteOutcome) -> &'static str {
    match value {
        FixtureInviteOutcome::Pending | FixtureInviteOutcome::Retry(JoinOutcome::Pending) => {
            "pending"
        }
        FixtureInviteOutcome::Retry(JoinOutcome::Accepted) => "accepted",
        FixtureInviteOutcome::Rejected | FixtureInviteOutcome::Retry(JoinOutcome::Rejected) => {
            "rejected"
        }
        FixtureInviteOutcome::Withdrawn | FixtureInviteOutcome::Retry(JoinOutcome::Withdrawn) => {
            "withdrawn"
        }
        FixtureInviteOutcome::Expired | FixtureInviteOutcome::Retry(JoinOutcome::Expired) => {
            "expired"
        }
        FixtureInviteOutcome::JoinLimitReached => "join_limit",
        FixtureInviteOutcome::Cancelled => "cancelled",
        FixtureInviteOutcome::Retry(JoinOutcome::VerificationFailed) => "verification_failed",
    }
}
impl SpacePort for Port {
    fn execute(&self, action: Verified, request: Request) -> ReplyFuture<'_> {
        Box::pin(async move {
            if !matches!(to_bytes(request.into_body(), 0).await, Ok(b) if b.is_empty()) {
                return denied();
            }
            let VerifiedAction { actor, action } = action;
            let pg = &self.0;
            match action {
                Action::Create(input) => match pg.create_fake_space(actor,input).await {
                    Ok(FixtureSpaceCreateOutcome::Created) => (StatusCode::CREATED,Json(serde_json::json!({"space_id":input.space_id.as_uuid().to_string()}))).into_response(),
                    Ok(FixtureSpaceCreateOutcome::AlreadyCreated) => Json(serde_json::json!({"space_id":input.space_id.as_uuid().to_string()})).into_response(),
                    _ => denied(),
                },
                Action::List => match pg.list_fake_spaces(actor).await {
                    Ok(rows) => Json(serde_json::json!({"spaces":rows.iter().map(|s| serde_json::json!({"space_id":s.space.as_uuid().to_string(),"role":if s.role==Role::Owner {"owner"} else {"member"},"locked":s.locked})).collect::<Vec<_>>()})).into_response(),
                    Err(_) => denied(),
                },
                Action::Generation(s) => match pg.fake_invite_generation(actor,s).await {
                    Ok(g) => Json(serde_json::json!({"generation":g})).into_response(), Err(_) => denied(),
                },
                Action::Issue(i) => match pg.issue_fake_invite(actor,i).await {
                    Ok(v) => (StatusCode::CREATED,Json(serde_json::json!({"invite_id":v.invite_id.as_uuid().to_string(),"generation":v.generation,"expires_at":v.expires_at.get()}))).into_response(), Err(_) => denied(),
                },
                Action::Consume(i) => match pg.consume_fake_invite(actor,i).await {
                    Ok(v) => Json(serde_json::json!({"outcome":outcome(v)})).into_response(), Err(_) => denied(),
                },
                Action::Cancel(s,i) => match pg.cancel_fake_invite(actor,s,i).await {
                    Ok(v) => Json(serde_json::json!({"outcome":outcome(v)})).into_response(), Err(_) => denied(),
                },
                Action::End(proof,candidate,how) => match pg.end_fake_pending(actor,proof,candidate,how).await {
                    Ok(v) => Json(serde_json::json!({"outcome":outcome(v)})).into_response(), Err(_) => denied(),
                },
                Action::Depart(input,revoke) => {
                    let at = fixture_db_now().await;
                    let until = UnixSeconds::new(at.get()+60);
                    let reauth=revoke.then(||VerifiedReauthentication::from_server_verification_with_binding_and_session(actor.expected.account_id,Some(actor.device_id),SensitiveOperationId::from_uuid(input.membership_operation.as_uuid()).unwrap(),SensitiveAction::RevokeMember{space:input.space,member:input.member},ReauthenticationMethod::VaultPassword,at,until,fixture_departure_binding(actor,input,true),GrantSessionBinding::from_server_session(actor.session_id).unwrap()));
                    match pg.depart_fake_space_member(actor,input,reauth).await {Ok(())=>StatusCode::NO_CONTENT.into_response(),Err(_)=>denied()}
                },
                Action::Confirm(input) => {
                    let at = fixture_db_now().await;
                    let until = UnixSeconds::new(at.get()+60);
                    let provision=VerifiedMemberKeyProvisionAssertion::from_server_verification(input.space,actor.expected.account_id,actor.device_id,input.candidate,input.invite,input.attempt,input.epoch,input.policy_version,input.membership_operation,at,until);
                    let reauth=VerifiedReauthentication::from_server_verification_with_binding_and_session(actor.expected.account_id,Some(actor.device_id),SensitiveOperationId::from_uuid(input.membership_operation.as_uuid()).unwrap(),SensitiveAction::ConfirmMember{space:input.space,member:input.candidate},ReauthenticationMethod::VaultPassword,at,until,fixture_confirm_member_binding(actor,input),GrantSessionBinding::from_server_session(actor.session_id).unwrap());
                    match pg.confirm_fake_space_member(actor,input,provision,reauth).await {Ok(())=>StatusCode::NO_CONTENT.into_response(),Err(_)=>denied()}
                },
            }
        })
    }
}
// Work10 read-only native metadata harness, no mutation or identity chosen by
// the client. Keep these capabilities inside the test process and never log or
// return them as production credentials. Normal executable verifier is Deny.
struct PeerReadVerifier(Vec<(String, FixtureVerifiedDevice)>);
impl SpaceVerifier for PeerReadVerifier {
    fn verify(&self, headers: &HeaderMap, op: Operation) -> Option<Verified> {
        if op != Operation::List {
            return None;
        }
        let mut proofs = headers.get_all("x-test-peer-proof").iter();
        let presented = proofs.next()?.to_str().ok()?;
        if proofs.next().is_some() {
            return None;
        }
        let (_, actor) = self.0.iter().find(|(proof, _)| proof == presented)?;
        Some(VerifiedAction {
            actor: *actor,
            action: Action::List,
        })
    }
}
async fn peer_host_check(
    pg: &PgStore,
    binary: &std::path::Path,
    owner: FixtureVerifiedDevice,
    candidate: FixtureVerifiedDevice,
    space: SpaceId,
    joined: bool,
) {
    let opaque = || format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let owner_proof = opaque();
    let candidate_proof = opaque();
    let peers = vec![
        (owner_proof.clone(), owner),
        (candidate_proof.clone(), candidate),
    ];
    let space_routes = router(SpaceHttp {
        verifier: Box::new(PeerReadVerifier(peers.clone())),
        port: Box::new(Port(pg.clone())),
    });
    let routes = space_routes.merge(crate::dev_device_registry_http::fixture::peer_read_router(
        pg, peers,
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move { axum::serve(listener, routes).await.unwrap() });
    // Even the owner's valid read-only capability cannot choose a mutation.
    for path in ["/v1/dev/devices/revoke", "/v1/dev/spaces/revoke"] {
        let mut socket = TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port))
            .await
            .unwrap();
        let request = format!(
            "POST {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: 0\r\nX-Test-Peer-Proof: {owner_proof}\r\n\r\n"
        );
        socket.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        tokio::time::timeout(
            Duration::from_secs(5),
            socket.take(4096).read_to_end(&mut response),
        )
        .await
        .unwrap()
        .unwrap();
        let head = std::str::from_utf8(&response).unwrap();
        assert!(
            !head.starts_with("HTTP/1.1 2"),
            "read capability authorized a mutation"
        );
        assert!(
            head.lines()
                .any(|line| line.eq_ignore_ascii_case("cache-control: no-store"))
        );
    }
    let binary = binary.to_path_buf();
    let status = tokio::task::spawn_blocking(move || {
        let mut child = std::process::Command::new(binary)
            .env_clear()
            .env("DUETVAULT_PEER_HOST_PORT", port.to_string())
            .env("DUETVAULT_PEER_OWNER_PROOF", owner_proof)
            .env("DUETVAULT_PEER_MEMBER_PROOF", candidate_proof)
            .env(
                "DUETVAULT_PEER_OWNER_DEVICE",
                owner.device_id.as_uuid().to_string(),
            )
            .env(
                "DUETVAULT_PEER_MEMBER_DEVICE",
                candidate.device_id.as_uuid().to_string(),
            )
            .env("DUETVAULT_PEER_SPACE", space.as_uuid().to_string())
            .env(
                "DUETVAULT_PEER_EXPECT_JOINED",
                if joined { "1" } else { "0" },
            )
            .spawn()
            .unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(45);
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if std::time::Instant::now() >= deadline {
                child.kill().unwrap();
                let _ = child.wait();
                panic!("native host fixture timed out");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    })
    .await
    .unwrap();
    server.abort();
    assert!(status.success(), "native host metadata check failed");
}

struct TcpFixture {
    addr: SocketAddr,
    action: Arc<Mutex<Option<VerifiedAction>>>,
    server: JoinHandle<()>,
}
impl TcpFixture {
    async fn start(pg: &PgStore) -> Self {
        let action = Arc::new(Mutex::new(None));
        let routes = router(SpaceHttp {
            verifier: Box::new(Verifier(action.clone())),
            port: Box::new(Port(pg.clone())),
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, routes).await.unwrap() });
        Self {
            addr,
            action,
            server,
        }
    }
}
impl Drop for TcpFixture {
    fn drop(&mut self) {
        self.server.abort();
    }
}
async fn call(
    fixture: &TcpFixture,
    actor: FixtureVerifiedDevice,
    action: Action,
    path: &str,
    proof: bool,
) -> Response {
    *fixture.action.lock().unwrap() = Some(VerifiedAction { actor, action });
    let mut socket = TcpStream::connect(fixture.addr).await.unwrap();
    let header = if proof {
        "X-Test-Space-Proof: disposable-space-proof\r\n"
    } else {
        ""
    };
    let request = format!(
        "POST /v1/dev/spaces/{path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: 0\r\n{header}\r\n"
    );
    socket.write_all(request.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), socket.read_to_end(&mut raw))
        .await
        .unwrap()
        .unwrap();
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = std::str::from_utf8(&raw[..split]).unwrap();
    assert!(head.starts_with("HTTP/1.1 "));
    assert!(
        head.lines()
            .any(|line| line.eq_ignore_ascii_case("cache-control: no-store")),
        "{head}"
    );
    assert!(
        !head
            .to_ascii_lowercase()
            .contains("transfer-encoding: chunked")
    );
    let status: u16 = head.split_whitespace().nth(1).unwrap().parse().unwrap();
    Response::builder()
        .status(status)
        .body(Body::from(raw[split + 4..].to_vec()))
        .unwrap()
}
async fn json(r: Response) -> serde_json::Value {
    assert!(r.status().is_success());
    serde_json::from_slice(&to_bytes(r.into_body(), 4096).await.unwrap()).unwrap()
}
fn random_tag() -> [u8; 32] {
    let mut b = [0; 32];
    b[..16].copy_from_slice(Uuid::new_v4().as_bytes());
    b[16..].copy_from_slice(Uuid::new_v4().as_bytes());
    b
}
// Read the actual PostgreSQL clock after preceding mutations, never reuse a
// timestamp taken before a different transaction when building assertions.
pub(crate) async fn fixture_db_now() -> UnixSeconds {
    UnixSeconds::new(
        sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
            .fetch_one(&mut admin().await)
            .await
            .unwrap(),
    )
}
async fn actual_fixture_otp_session(pg: &PgStore, email: &str, account: AccountId) -> Uuid {
    // Real OTP issue/verify service and persisted session, but fake mail code
    // is captured in the test process. This does NOT claim native OTP HTTP,
    // Mailpit or real device proof. The separate fixture bind is still required.
    let cfg = AppConfig::for_test(AppEnv::Dev, Some(keys()));
    let login_keys = cfg.login_keys().unwrap();
    let install = Uuid::new_v4();
    let ip = std::net::Ipv4Addr::new(192, 0, 2, 201);
    let (accepted, pending) = crate::dev_login_issue::DevLoginIssue::from_config(&cfg)
        .unwrap()
        .issue(pg, ip, request(email, install))
        .await
        .unwrap()
        .into_parts();
    let reference =
        zeroize::Zeroizing::new(serde_json::to_string(&accepted.login_request).unwrap());
    let pending = pending.unwrap();
    let payload = zeroize::Zeroizing::new(format!(
        r#"{{"login_request":{},"code":"{}","installation_id":"{install}"}}"#,
        reference.as_str(),
        std::str::from_utf8(pending.code_for_test()).unwrap()
    ));
    let assertion = crate::dev_login_verify::DevLoginVerify::from_config(&cfg)
        .unwrap()
        .verify(
            pg,
            ip,
            duovault_contracts::login::OtpVerification::from_json_bytes(payload.as_bytes())
                .unwrap(),
        )
        .await
        .unwrap()
        .unwrap();
    let tag = login_keys
        .session_token
        .digest(&[assertion.session_token.as_bytes()]);
    let session = pg
        .lookup_otp_session(*tag.as_bytes(), 1)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(session.account_id(), account);
    session.session_id()
}
pub(crate) async fn seed_actor(pg: &PgStore) -> (FixtureVerifiedDevice, CloudConnectionId) {
    seed_actor_with_otp(pg, false).await
}
pub(crate) async fn seed_actor_with_otp(
    pg: &PgStore,
    actual_otp: bool,
) -> (FixtureVerifiedDevice, CloudConnectionId) {
    let (actor, cloud, _) = seed_actor_with_otp_details(pg, actual_otp, false).await;
    (actor, cloud)
}
async fn seed_actor_with_otp_details(
    pg: &PgStore,
    actual_otp: bool,
    cross_genesis_second: bool,
) -> (FixtureVerifiedDevice, CloudConnectionId, String) {
    let fake_email = format!("space-http-{}@example.test", Uuid::new_v4());
    let account = seed(pg, &keys(), &fake_email).await;
    let mut admin = admin().await;
    if cross_genesis_second {
        // Force the actual DB clock across the account genesis second. The
        // quota genesis must remain anchored to that persisted instant, not
        // freshly dated; independent later events use fresh DB time below.
        sqlx::query("SELECT pg_sleep(greatest(0,extract(epoch FROM (created_at+interval '1 second')-clock_timestamp()))) FROM app.accounts WHERE account_id=$1")
            .bind(account.as_uuid()).execute(&mut admin).await.unwrap();
        let crossed: bool = sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp())) > extract(epoch FROM created_at) FROM app.accounts WHERE account_id=$1")
            .bind(account.as_uuid()).fetch_one(&mut admin).await.unwrap();
        assert!(crossed);
    }
    let identity: Uuid = sqlx::query_scalar(
        "SELECT current_identity_id FROM app.account_email_changes WHERE account_id=$1",
    )
    .bind(account.as_uuid())
    .fetch_one(&mut admin)
    .await
    .unwrap();
    let email = EmailIdentityId::from_uuid(identity).unwrap();
    let primary: Uuid = sqlx::query_scalar(
        "SELECT primary_device_id FROM app.account_device_registries WHERE account_id=$1",
    )
    .bind(account.as_uuid())
    .fetch_one(&mut admin)
    .await
    .unwrap();
    let primary = DeviceId::from_uuid(primary).unwrap();
    let cloud = CloudConnectionId::new();
    let storage = Uuid::new_v4();
    let op = Uuid::new_v4();
    let mut tx = admin.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    let at: i64 = sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO app.account_quota_ledgers(account_id,phase,max_tracked_entries,terminal_retention_seconds,generation,entries_created,entries_purged,entries_transferred_in,entries_transferred_out,markers_purged,reserve_writes,convert_writes,release_writes,hold_writes,migration_release_writes,space_release_writes,transfer_writes,purge_writes,close_writes,delete_writes,created_at,last_operation_at) SELECT account_id,'open',1000,31536000,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,created_at,created_at FROM app.accounts WHERE account_id=$1").bind(account.as_uuid()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO app.account_cloud_connections(cloud_connection_id,owner_account_id,storage_connection_id,provider,provider_account_ref_id,oauth_scope_binding_id,state_kind,created_at,last_event_at,generation,last_operation_id,last_operation_kind,last_operation_outcome,last_operation_recorded_at,last_operation_device_id,last_operation_base_generation,last_operation_resulting_generation,last_operation_resulting_state_kind) VALUES($1,$2,$3,'google_drive',$4,$5,'connected',to_timestamp($6),to_timestamp($6),1,$7,'create','applied',to_timestamp($6),$8,0,1,'connected')").bind(cloud.as_uuid()).bind(account.as_uuid()).bind(storage).bind(Uuid::new_v4()).bind(Uuid::new_v4()).bind(at).bind(op).bind(primary.as_uuid()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO app.account_operation_ledger_entries(account_id,operation_id,sequence,fingerprint,family,kind,outcome,resulting_generation,recorded_at) VALUES($1,$2,2,$3,'cloud_connection','create','applied',1,to_timestamp($4))").bind(account.as_uuid()).bind(op).bind(random_tag().as_slice()).bind(at).execute(&mut *tx).await.unwrap();
    sqlx::query("UPDATE app.account_operation_ledgers SET generation=3,entry_count=2,next_sequence=3,updated_at=to_timestamp($2) WHERE account_id=$1").bind(account.as_uuid()).bind(at).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    let session_id = if actual_otp {
        actual_fixture_otp_session(pg, &fake_email, account).await
    } else {
        let t = fixture_db_now().await;
        let mut otp = AccountOtpDefence::genesis(account, t);
        let challenge = OtpChallengeId::new();
        let attempt = OtpVerificationAttemptId::new();
        let _ = otp.issue(challenge, OtpPurpose::SignIn, email, t);
        let _ = otp.begin_verification(challenge, attempt, OtpPurpose::SignIn, email, t);
        let OtpRecordOutcome::Verified { assertion, .. } =
            otp.record_outcome(challenge, attempt, OtpVerificationOutcome::CodeMatched, t)
        else {
            panic!("fixture OTP")
        };
        let mut tx = pg.begin().await.unwrap();
        let session = tx
            .create_otp_session(assertion, random_tag(), 1)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        session.session_id()
    };
    let actor = FixtureVerifiedDevice {
        expected: ExpectedDeviceBinding {
            account_id: account,
            generation: 1,
            primary_device_id: primary,
        },
        session_id,
        device_id: primary,
    };
    (actor, cloud, fake_email)
}

/// Separate real OTP sessions, followed by explicit trusted fixture approval.
/// The test-only authority is never inferred from OTP itself.
pub(crate) async fn seed_peer_with_secondary(
    pg: &PgStore,
) -> (FixtureVerifiedDevice, FixtureVerifiedDevice) {
    use duovault_domain::device_registry::{
        PendingDeviceBinding, VerifiedPendingDeviceRequestAssertion,
        VerifiedPrimaryDeviceApprovalAssertion,
    };
    use duovault_postgres::{FixtureDeviceMutation, FixturePendingResult};
    let (mut primary, _, email) = seed_actor_with_otp_details(pg, true, true).await;
    pg.bind_fake_verified_device(primary).await.unwrap();
    let account = primary.expected.account_id;
    // Actual OTP has a fixed 60-second same-purpose resend window. Wait on
    // real PostgreSQL time instead of bypassing or backdating that policy.
    let next = fixture_db_now().await.get() + 61;
    sqlx::query(
        "SELECT pg_sleep(greatest(0,extract(epoch FROM to_timestamp($1)-clock_timestamp())))",
    )
    .bind(next)
    .execute(&mut admin().await)
    .await
    .unwrap();
    let session = actual_fixture_otp_session(pg, &email, account).await;
    let candidate = DeviceId::new();
    let pending = PendingDeviceEnrollmentId::new();
    let binding = PendingDeviceBinding {
        fingerprint_digest: random_tag(),
        platform_digest: random_tag(),
        digest_version: 1,
    };
    let at = fixture_db_now().await;
    let begin = VerifiedPendingDeviceRequestAssertion::from_server_verification_with_session(
        account,
        pending,
        candidate,
        binding,
        at,
        UnixSeconds::new(at.get() + 60),
        GrantSessionBinding::from_server_session(session).unwrap(),
    );
    assert_eq!(
        pg.begin_fake_device_pending(primary.expected, session, begin)
            .await
            .unwrap(),
        FixturePendingResult::Created
    );
    primary.expected.generation += 1;
    let op = DeviceOperationId::new();
    let at = fixture_db_now().await;
    let assertion = VerifiedPrimaryDeviceApprovalAssertion::from_server_verification_with_session(
        account,
        op,
        primary.device_id,
        candidate,
        pending,
        binding,
        at,
        UnixSeconds::new(at.get() + 60),
        GrantSessionBinding::from_server_session(primary.session_id).unwrap(),
    );
    let grant = VerifiedReauthentication::from_server_verification_with_binding_and_session(
        account,
        Some(primary.device_id),
        SensitiveOperationId::from_uuid(op.as_uuid()).unwrap(),
        SensitiveAction::AddDevice {
            new_device: candidate,
        },
        ReauthenticationMethod::VaultPassword,
        at,
        UnixSeconds::new(at.get() + 60),
        duovault_postgres::fixture_device_grant_binding(primary, op, candidate, true),
        GrantSessionBinding::from_server_session(primary.session_id).unwrap(),
    );
    assert_eq!(
        pg.approve_fake_device(primary, session, candidate, op, assertion, grant)
            .await
            .unwrap(),
        FixtureDeviceMutation::Applied
    );
    primary.expected.generation += 1;
    let secondary = FixtureVerifiedDevice {
        expected: primary.expected,
        device_id: candidate,
        session_id: session,
    };
    (primary, secondary)
}

pub(crate) async fn revoke_peer_secondary(
    pg: &PgStore,
    primary: FixtureVerifiedDevice,
    secondary: FixtureVerifiedDevice,
) {
    let op = DeviceOperationId::new();
    let at = fixture_db_now().await;
    let grant = VerifiedReauthentication::from_server_verification_with_binding_and_session(
        primary.expected.account_id,
        Some(primary.device_id),
        SensitiveOperationId::from_uuid(op.as_uuid()).unwrap(),
        SensitiveAction::RevokeDevice {
            target_device: secondary.device_id,
        },
        ReauthenticationMethod::VaultPassword,
        at,
        UnixSeconds::new(at.get() + 60),
        duovault_postgres::fixture_device_grant_binding(primary, op, secondary.device_id, false),
        GrantSessionBinding::from_server_session(primary.session_id).unwrap(),
    );
    assert_eq!(
        pg.revoke_fake_device(primary, secondary.device_id, op, grant)
            .await
            .unwrap(),
        duovault_postgres::FixtureDeviceMutation::Applied
    );
}
pub(crate) fn create_input(cloud: CloudConnectionId) -> FixtureSpaceCreate {
    let config = SpaceConfig::new(
        MemberPermissions {
            can_view: true,
            can_add: false,
            can_delete_own_items: false,
            can_delete_space: false,
        },
        AccessMode::Free,
        None,
        true,
        false,
        UnknownDevicePolicy::Block,
    )
    .unwrap();
    FixtureSpaceCreate {
        space_id: SpaceId::new(),
        operation_id: SpaceCreationOperationId::new(),
        config_operation_id: SpaceConfigOperationId::new(),
        storage_operation_id: SpaceCloudMigrationOperationId::new(),
        cloud_connection_id: cloud,
        config,
        delete_mode: DeleteMode::Recovery24h,
    }
}

#[tokio::test]
async fn fixture_space_tcp_create_invite_confirm_depart_and_scoped_list() {
    run_peer_native_metadata_journey(None).await;
}
// Called from the explicit, ignored Work10 test only; Work5's ordinary HTTP
// test runs the exact same journey without a native executable.
pub(crate) async fn run_peer_native_metadata_journey(peer_binary: Option<&std::path::Path>) {
    let pg = store().await;
    let tcp = TcpFixture::start(&pg).await;
    let (owner, cloud) = seed_actor_with_otp(&pg, peer_binary.is_some()).await;
    let (candidate, _) = seed_actor_with_otp(&pg, peer_binary.is_some()).await;
    let (stranger, _) = seed_actor_with_otp(&pg, peer_binary.is_some()).await;
    let create = create_input(cloud);
    assert!(
        !call(&tcp, owner, Action::Create(create), "create", true)
            .await
            .status()
            .is_success()
    );
    for actor in [owner, candidate, stranger] {
        pg.bind_fake_verified_device(actor).await.unwrap();
    }
    assert!(
        !call(&tcp, owner, Action::Create(create), "create", false)
            .await
            .status()
            .is_success()
    );
    let s = create.space_id;
    assert_eq!(
        call(&tcp, owner, Action::Create(create), "create", true)
            .await
            .status(),
        StatusCode::CREATED
    );
    assert_eq!(
        json(call(&tcp, owner, Action::List, "list", true).await).await["spaces"][0]["role"],
        "owner"
    );
    assert_eq!(
        json(call(&tcp, stranger, Action::List, "list", true).await).await["spaces"],
        serde_json::json!([])
    );
    let g = json(
        call(
            &tcp,
            owner,
            Action::Generation(s),
            "invite-generation",
            true,
        )
        .await,
    )
    .await["generation"]
        .as_i64()
        .unwrap();
    let i = FixtureInviteIssue {
        space: s,
        invite: InviteId::new(),
        expected_generation: g,
        digest: random_tag(),
    };
    assert_eq!(
        call(&tcp, owner, Action::Issue(i), "invite-issue", true)
            .await
            .status(),
        StatusCode::CREATED
    );
    let p = FixtureInviteProof {
        space: s,
        owner: owner.expected.account_id,
        invite: i.invite,
        attempt: JoinAttemptId::new(),
        digest: i.digest,
        ip_tag: random_tag(),
    };
    assert_eq!(
        json(call(&tcp, candidate, Action::Consume(p), "invite-consume", true).await).await["outcome"],
        "pending"
    );
    assert_eq!(
        json(call(&tcp, candidate, Action::List, "list", true).await).await["spaces"],
        serde_json::json!([])
    );
    if let Some(binary) = peer_binary {
        peer_host_check(&pg, binary, owner, candidate, s, false).await;
    }
    let input = FixtureConfirmMember {
        space: s,
        candidate: candidate.expected.account_id,
        invite: i.invite,
        attempt: p.attempt,
        alias: WatermarkAliasId::new(),
        membership_operation: MembershipOperationId::new(),
        lifecycle_operation: LifecycleOperationId::new(),
        epoch: Epoch::from_raw(1).unwrap(),
        policy_version: PolicyVersion::new(1),
    };
    assert!(
        !call(&tcp, stranger, Action::Confirm(input), "confirm", true)
            .await
            .status()
            .is_success()
    );
    assert_eq!(
        call(&tcp, owner, Action::Confirm(input), "confirm", true)
            .await
            .status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        json(call(&tcp, candidate, Action::List, "list", true).await).await["spaces"][0]["role"],
        "member"
    );
    if let Some(binary) = peer_binary {
        peer_host_check(&pg, binary, owner, candidate, s, true).await;
    }
    assert_eq!(
        json(call(&tcp, stranger, Action::List, "list", true).await).await["spaces"],
        serde_json::json!([])
    );
    assert!(
        !call(
            &tcp,
            owner,
            Action::Cancel(s, i.invite),
            "invite-cancel",
            true
        )
        .await
        .status()
        .is_success()
    );
    assert!(
        !call(
            &tcp,
            candidate,
            Action::End(
                p,
                candidate.expected.account_id,
                FixturePendingAction::CandidateWithdraw
            ),
            "pending-withdraw",
            true
        )
        .await
        .status()
        .is_success()
    );
    assert_eq!(
        call(
            &tcp,
            owner,
            Action::Confirm(FixtureConfirmMember {
                policy_version: PolicyVersion::new(2),
                ..input
            }),
            "confirm",
            true
        )
        .await
        .status(),
        StatusCode::NO_CONTENT
    );

    let leave = FixtureMemberDeparture {
        space: s,
        owner: owner.expected.account_id,
        member: candidate.expected.account_id,
        membership_operation: MembershipOperationId::new(),
        lifecycle_operation: LifecycleOperationId::new(),
        epoch: Epoch::from_raw(1).unwrap(),
        policy_version: PolicyVersion::new(2),
    };
    assert!(
        !call(&tcp, stranger, Action::Depart(leave, false), "leave", true)
            .await
            .status()
            .is_success()
    );
    assert_eq!(
        call(&tcp, candidate, Action::Depart(leave, false), "leave", true)
            .await
            .status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        json(call(&tcp, candidate, Action::List, "list", true).await).await["spaces"],
        serde_json::json!([])
    );
    let after = FixtureMemberDeparture {
        epoch: Epoch::from_raw(2).unwrap(),
        policy_version: PolicyVersion::new(3),
        ..leave
    };
    assert_eq!(
        call(&tcp, candidate, Action::Depart(after, false), "leave", true)
            .await
            .status(),
        StatusCode::NO_CONTENT
    );
    let g = json(
        call(
            &tcp,
            owner,
            Action::Generation(s),
            "invite-generation",
            true,
        )
        .await,
    )
    .await["generation"]
        .as_i64()
        .unwrap();
    let i2 = FixtureInviteIssue {
        space: s,
        invite: InviteId::new(),
        expected_generation: g,
        digest: random_tag(),
    };
    assert_eq!(
        call(&tcp, owner, Action::Issue(i2), "invite-issue", true)
            .await
            .status(),
        StatusCode::CREATED
    );
    let p2 = FixtureInviteProof {
        invite: i2.invite,
        attempt: JoinAttemptId::new(),
        digest: i2.digest,
        ip_tag: random_tag(),
        ..p
    };
    assert_eq!(
        json(call(&tcp, candidate, Action::Consume(p2), "invite-consume", true).await).await["outcome"],
        "pending"
    );
    let join2 = FixtureConfirmMember {
        invite: i2.invite,
        attempt: p2.attempt,
        alias: WatermarkAliasId::new(),
        membership_operation: MembershipOperationId::new(),
        lifecycle_operation: LifecycleOperationId::new(),
        epoch: Epoch::from_raw(2).unwrap(),
        policy_version: PolicyVersion::new(3),
        ..input
    };
    assert_eq!(
        call(&tcp, owner, Action::Confirm(join2), "confirm", true)
            .await
            .status(),
        StatusCode::NO_CONTENT
    );
    let revoke = FixtureMemberDeparture {
        membership_operation: MembershipOperationId::new(),
        lifecycle_operation: LifecycleOperationId::new(),
        epoch: Epoch::from_raw(2).unwrap(),
        policy_version: PolicyVersion::new(4),
        ..leave
    };
    assert!(
        !call(
            &tcp,
            candidate,
            Action::Depart(revoke, true),
            "revoke",
            true
        )
        .await
        .status()
        .is_success()
    );
    assert_eq!(
        call(&tcp, owner, Action::Depart(revoke, true), "revoke", true)
            .await
            .status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        json(call(&tcp, candidate, Action::List, "list", true).await).await["spaces"],
        serde_json::json!([])
    );
    if let Some(binary) = peer_binary {
        peer_host_check(&pg, binary, owner, candidate, s, false).await;
    }
    let retry = FixtureMemberDeparture {
        epoch: Epoch::from_raw(3).unwrap(),
        policy_version: PolicyVersion::new(5),
        ..revoke
    };
    assert_eq!(
        call(&tcp, owner, Action::Depart(retry, true), "revoke", true)
            .await
            .status(),
        StatusCode::NO_CONTENT
    );
    let state:(i64,i64,i64,i64)=sqlx::query_as("SELECT s.epoch,s.policy_version,s.membership_version,a.last_sequence FROM app.spaces s JOIN app.space_audit_logs a USING(space_id) WHERE s.space_id=$1").bind(s.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(state, (3, 5, 5, 5));
}
