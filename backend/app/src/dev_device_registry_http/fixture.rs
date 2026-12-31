//! Fixture-only proof injection. All session and registry reads/writes execute
//! against the disposable PG17 app role, after actual OTP issue/verification.
#![allow(clippy::unwrap_used)]
use super::*;
use crate::dev_login_issue::{
    DevLoginIssue,
    tests::{admin, keys, request, seed, store},
};
use crate::dev_login_verify::DevLoginVerify;
use axum::{body::Body, http::Request as HttpRequest};
use duovault_contracts::login::OtpVerification;
use duovault_domain::{
    device_registry::{DeviceStatus, PendingDeviceBinding, VerifiedPrimaryDeviceApprovalAssertion},
    ids::{DeviceOperationId, PendingDeviceEnrollmentId, SensitiveOperationId},
    invite::UnixSeconds,
    sensitive_action::{
        GrantSessionBinding, ReauthenticationMethod, SensitiveAction, VerifiedReauthentication,
    },
};
use duovault_postgres::{
    FixtureCandidateStatus, FixtureDeviceMutation, FixturePendingResult, FixtureVerifiedDevice,
    PgStore, fixture_device_grant_binding,
};
use std::net::Ipv4Addr;
use tower::ServiceExt;
use zeroize::Zeroizing;

/// Proof time is sampled from the authoritative database clock. The database
/// denies proofs dated after its own clock, so a host clock running ahead of
/// the disposable cluster would otherwise deny a valid fixture proof.
async fn fixture_proof_time() -> UnixSeconds {
    UnixSeconds::new(
        sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
            .fetch_one(&mut admin().await)
            .await
            .unwrap(),
    )
}
struct CandidateProof {
    expected: ExpectedDeviceBinding,
    session: Uuid,
    candidate: DeviceId,
    pending: PendingDeviceEnrollmentId,
}
struct FixtureVerifier(CandidateProof, UnixSeconds);
impl DeviceVerifier for FixtureVerifier {
    fn verify(&self, h: &HeaderMap, op: Operation) -> Option<VerifiedCandidate> {
        let mut values = h.get_all("x-test-device-proof").iter();
        if values.next()?.to_str().ok()? != "disposable-candidate-proof" || values.next().is_some()
        {
            return None;
        }
        let p = &self.0;
        let at = self.1;
        let assertion = match op {
            Operation::Pending => Some(
                VerifiedPendingDeviceRequestAssertion::from_server_verification_with_session(
                    p.expected.account_id,
                    p.pending,
                    p.candidate,
                    PendingDeviceBinding {
                        fingerprint_digest: [1; 32],
                        platform_digest: [2; 32],
                        digest_version: 1,
                    },
                    at,
                    UnixSeconds::new(at.get() + 60),
                    GrantSessionBinding::from_server_session(p.session)?,
                ),
            ),
            Operation::PendingStatus => None,
            _ => return None,
        };
        Some(VerifiedCandidate {
            expected: p.expected,
            session: p.session,
            candidate: p.candidate,
            assertion,
            trusted_action: None,
        })
    }
}
pub(super) enum TrustedAction {
    Bind,
    List,
    Approve {
        candidate_session: Uuid,
        candidate: DeviceId,
        op: DeviceOperationId,
        assertion: VerifiedPrimaryDeviceApprovalAssertion,
        reauth: VerifiedReauthentication,
    },
    Revoke {
        target: DeviceId,
        op: DeviceOperationId,
        reauth: VerifiedReauthentication,
    },
}
struct TrustedProof {
    actor: FixtureVerifiedDevice,
    action: Operation,
    candidate_session: Uuid,
    target: DeviceId,
    pending: PendingDeviceEnrollmentId,
    op: DeviceOperationId,
}
struct TrustedVerifier(TrustedProof, UnixSeconds);
impl DeviceVerifier for TrustedVerifier {
    fn verify(&self, h: &HeaderMap, op: Operation) -> Option<VerifiedCandidate> {
        let mut values = h.get_all("x-test-device-proof").iter();
        if values.next()?.to_str().ok()? != "disposable-trusted-proof" || values.next().is_some() {
            return None;
        }
        let p = &self.0;
        if std::mem::discriminant(&op) != std::mem::discriminant(&p.action) {
            return None;
        }
        let at = self.1;
        let make_reauth = |enroll| {
            VerifiedReauthentication::from_server_verification_with_binding_and_session(
                p.actor.expected.account_id,
                Some(p.actor.device_id),
                SensitiveOperationId::from_uuid(p.op.as_uuid()).unwrap(),
                if enroll {
                    SensitiveAction::AddDevice {
                        new_device: p.target,
                    }
                } else {
                    SensitiveAction::RevokeDevice {
                        target_device: p.target,
                    }
                },
                ReauthenticationMethod::VaultPassword,
                at,
                UnixSeconds::new(at.get() + 60),
                fixture_device_grant_binding(p.actor, p.op, p.target, enroll),
                GrantSessionBinding::from_server_session(p.actor.session_id).unwrap(),
            )
        };
        let trusted_action = match op {
            Operation::Bind => TrustedAction::Bind,
            Operation::List => TrustedAction::List,
            Operation::Approve => TrustedAction::Approve {
                candidate_session: p.candidate_session,
                candidate: p.target,
                op: p.op,
                assertion:
                    VerifiedPrimaryDeviceApprovalAssertion::from_server_verification_with_session(
                        p.actor.expected.account_id,
                        p.op,
                        p.actor.device_id,
                        p.target,
                        p.pending,
                        PendingDeviceBinding {
                            fingerprint_digest: [1; 32],
                            platform_digest: [2; 32],
                            digest_version: 1,
                        },
                        at,
                        UnixSeconds::new(at.get() + 60),
                        GrantSessionBinding::from_server_session(p.actor.session_id)?,
                    ),
                reauth: make_reauth(true),
            },
            Operation::Revoke => TrustedAction::Revoke {
                target: p.target,
                op: p.op,
                reauth: make_reauth(false),
            },
            _ => return None,
        };
        Some(VerifiedCandidate {
            expected: p.actor.expected,
            session: p.actor.session_id,
            candidate: p.actor.device_id,
            assertion: None,
            trusted_action: Some(trusted_action),
        })
    }
}
// Work10 metadata harness. Each opaque, randomly generated test capability is
// attached to ONE independently bound fixture actor; no caller-supplied role,
// ID or body can choose the actor. This verifier can only list devices and
// cannot perform bind/approve/revoke or be part of the ordinary executable.
struct PeerReadVerifier(Vec<(String, FixtureVerifiedDevice)>);
impl DeviceVerifier for PeerReadVerifier {
    fn verify(&self, headers: &HeaderMap, op: Operation) -> Option<VerifiedCandidate> {
        if !matches!(op, Operation::List) {
            return None;
        }
        let mut proofs = headers.get_all("x-test-peer-proof").iter();
        let presented = proofs.next()?.to_str().ok()?;
        if proofs.next().is_some() {
            return None;
        }
        let (_, actor) = self.0.iter().find(|(proof, _)| proof == presented)?;
        Some(VerifiedCandidate {
            expected: actor.expected,
            session: actor.session_id,
            candidate: actor.device_id,
            assertion: None,
            trusted_action: Some(TrustedAction::List),
        })
    }
}
pub(crate) fn peer_read_router(
    store: &PgStore,
    peers: Vec<(String, FixtureVerifiedDevice)>,
) -> Router {
    router(RegistryHttp {
        verifier: Box::new(PeerReadVerifier(peers)),
        port: Box::new(FixturePort(store.clone())),
    })
}

async fn trusted_router(store: &PgStore, proof: TrustedProof) -> Router {
    router(RegistryHttp {
        verifier: Box::new(TrustedVerifier(proof, fixture_proof_time().await)),
        port: Box::new(FixturePort(store.clone())),
    })
}
struct FixturePort(PgStore);
impl RegistryPort for FixturePort {
    fn execute(
        &self,
        operation: Operation,
        actor: VerifiedCandidate,
        request: Request,
    ) -> ReplyFuture<'_> {
        Box::pin(async move {
            // No request body or caller-supplied identity joins the authority.
            if !matches!(axum::body::to_bytes(request.into_body(),0).await,Ok(bytes) if bytes.is_empty())
            {
                return denied();
            }
            if let Some(action) = actor.trusted_action {
                let a = FixtureVerifiedDevice {
                    expected: actor.expected,
                    session_id: actor.session,
                    device_id: actor.candidate,
                };
                return match (operation,action){
                    (Operation::Bind,TrustedAction::Bind)=>match self.0.bind_fake_verified_device(a).await{Ok(())=>StatusCode::NO_CONTENT.into_response(),Err(_)=>denied()},
                    (Operation::List,TrustedAction::List)=>match self.0.list_fake_devices(a).await{Ok(devices)=>Json(serde_json::json!({"devices":devices.iter().map(|d|serde_json::json!({"device_id":d.device_id.as_uuid().to_string(),"status":if d.status==DeviceStatus::Active{"active"}else{"revoked"},"primary":d.device_id==a.expected.primary_device_id})).collect::<Vec<_>>()})).into_response(),Err(_)=>denied()},
                    (Operation::Approve,TrustedAction::Approve{candidate_session,candidate,op,assertion,reauth})=>match self.0.approve_fake_device(a,candidate_session,candidate,op,assertion,reauth).await {Ok(FixtureDeviceMutation::Applied|FixtureDeviceMutation::AlreadyApplied)=>StatusCode::NO_CONTENT.into_response(),Err(_)=>denied()},
                    (Operation::Revoke,TrustedAction::Revoke{target,op,reauth})=>match self.0.revoke_fake_device(a,target,op,reauth).await{Ok(FixtureDeviceMutation::Applied|FixtureDeviceMutation::AlreadyApplied)=>StatusCode::NO_CONTENT.into_response(),Err(_)=>denied()},
                    _=>denied(),
                };
            }
            match (operation,actor.assertion) {
                (Operation::Pending,Some(assertion))=>match self.0.begin_fake_device_pending(actor.expected,actor.session,assertion).await {
                    Ok(FixturePendingResult::Created)=>StatusCode::CREATED.into_response(),
                    Ok(FixturePendingResult::AlreadyPending)=>StatusCode::NO_CONTENT.into_response(),
                    Err(_)=>denied(),
                },
                (Operation::PendingStatus,None)=>match self.0.fake_candidate_status(actor.expected,actor.session,actor.candidate).await {
                    Ok(status)=>Json(serde_json::json!({"status":match status{FixtureCandidateStatus::Absent=>"absent",FixtureCandidateStatus::Pending=>"pending",FixtureCandidateStatus::Expired=>"expired",FixtureCandidateStatus::Consumed=>"consumed",FixtureCandidateStatus::Cancelled=>"cancelled"}})).into_response(),
                    Err(_)=>denied(),
                },
                _=>denied(),
            }
        })
    }
}
async fn fixture_router(store: &PgStore, proof: CandidateProof) -> Router {
    router(RegistryHttp {
        verifier: Box::new(FixtureVerifier(proof, fixture_proof_time().await)),
        port: Box::new(FixturePort(store.clone())),
    })
}
async fn call(routes: &Router, path: &str, proof: bool) -> Response {
    let mut request = HttpRequest::post(format!("/v1/dev/devices/{path}"));
    if proof {
        request = request.header("x-test-device-proof", "disposable-candidate-proof");
    }
    routes
        .clone()
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap()
}

#[tokio::test]
async fn actual_otp_candidate_registers_pending_but_cannot_list_or_approve() {
    let store = store().await;
    let cfg = AppConfig::for_test(AppEnv::Dev, Some(keys()));
    let keys = cfg.login_keys().unwrap();
    let email = format!("devices-{}@example.test", Uuid::new_v4());
    let account = seed(&store, keys, &email).await;
    let ip = Ipv4Addr::new(192, 0, 2, 192);
    let install = Uuid::new_v4();
    let (accepted, mail) = DevLoginIssue::from_config(&cfg)
        .unwrap()
        .issue(&store, ip, request(&email, install))
        .await
        .unwrap()
        .into_parts();
    let reference = Zeroizing::new(serde_json::to_string(&accepted.login_request).unwrap());
    let code = mail.unwrap();
    let payload = Zeroizing::new(format!(
        r#"{{"login_request":{},"code":"{}","installation_id":"{install}"}}"#,
        reference.as_str(),
        std::str::from_utf8(code.code_for_test()).unwrap()
    ));
    let verifier = DevLoginVerify::from_config(&cfg).unwrap();
    let verified = verifier
        .verify(
            &store,
            ip,
            OtpVerification::from_json_bytes(payload.as_bytes()).unwrap(),
        )
        .await
        .unwrap()
        .unwrap();
    let tag = keys
        .session_token
        .digest(&[verified.session_token.as_bytes()]);
    let authenticated = store
        .lookup_otp_session(*tag.as_bytes(), 1)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(authenticated.account_id(), account);
    let session = authenticated.session_id();
    let candidate = DeviceId::new();
    assert_ne!(candidate, authenticated.device_id());
    // The test verifier independently knows the seeded primary; token lookup
    // is performed using the real app role, not the administrative query.
    let primary: Uuid = sqlx::query_scalar(
        "SELECT primary_device_id FROM app.account_device_registries WHERE account_id=$1",
    )
    .bind(account.as_uuid())
    .fetch_one(&mut admin().await)
    .await
    .unwrap();
    let primary = DeviceId::from_uuid(primary).unwrap();
    let pending = PendingDeviceEnrollmentId::new();
    let make = |generation| CandidateProof {
        expected: ExpectedDeviceBinding {
            account_id: account,
            generation,
            primary_device_id: primary,
        },
        session,
        candidate,
        pending,
    };
    let r = fixture_router(&store, make(1)).await;
    assert!(!call(&r, "pending", false).await.status().is_success());
    assert_eq!(
        call(&r, "pending", true).await.status(),
        StatusCode::CREATED
    );
    let r = fixture_router(&store, make(2)).await;
    assert_eq!(
        call(&r, "pending", true).await.status(),
        StatusCode::NO_CONTENT
    );
    let response = call(&r, "pending-status", true).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 4096)
        .await
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
        serde_json::json!({"status":"pending"})
    );
    for path in ["list", "approve", "revoke"] {
        assert!(!call(&r, path, true).await.status().is_success());
    }
    verifier
        .logout(&store, ip.into(), &verified.session_token)
        .await
        .unwrap();
    assert!(!call(&r, "pending-status", true).await.status().is_success());
}

#[tokio::test]
async fn fixture_http_trusted_device_binding_approval_list_and_revoke() {
    use duovault_domain::{
        ids::{EmailIdentityId, OtpChallengeId, OtpVerificationAttemptId},
        otp_passkey_defence::{
            AccountOtpDefence, OtpPurpose, OtpRecordOutcome, OtpVerificationOutcome,
        },
    };
    let store = store().await;
    let keys = keys();
    let email = format!("device-http-{}@example.test", Uuid::new_v4());
    let account = seed(&store, &keys, &email).await;
    let (primary,identity,now):(Uuid,Uuid,i64)=sqlx::query_as("SELECT r.primary_device_id,e.current_identity_id,floor(extract(epoch FROM clock_timestamp()))::bigint FROM app.account_device_registries r JOIN app.account_email_changes e USING(account_id) WHERE account_id=$1").bind(account.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    let primary = DeviceId::from_uuid(primary).unwrap();
    let identity = EmailIdentityId::from_uuid(identity).unwrap();
    let now = UnixSeconds::new(now);
    // Synthetic verified OTP assertions create actual PostgreSQL sessions; the
    // separate preceding test exercises the real OTP issue/verify service.
    let issue = || {
        let mut r = AccountOtpDefence::genesis(account, now);
        let c = OtpChallengeId::new();
        let a = OtpVerificationAttemptId::new();
        let _ = r.issue(c, OtpPurpose::SignIn, identity, now);
        let _ = r.begin_verification(c, a, OtpPurpose::SignIn, identity, now);
        let OtpRecordOutcome::Verified { assertion, .. } =
            r.record_outcome(c, a, OtpVerificationOutcome::CodeMatched, now)
        else {
            panic!("fixture OTP")
        };
        assertion
    };
    let mut tx = store.begin().await.unwrap();
    let p = tx.create_otp_session(issue(), [7u8; 32], 1).await.unwrap();
    tx.commit().await.unwrap();
    let mut tx = store.begin().await.unwrap();
    let c = tx.create_otp_session(issue(), [8u8; 32], 1).await.unwrap();
    tx.commit().await.unwrap();
    let candidate = DeviceId::new();
    assert_ne!(candidate, c.device_id());
    let pending = PendingDeviceEnrollmentId::new();
    let approval = DeviceOperationId::new();
    let revoke = DeviceOperationId::new();
    let expected = |generation| ExpectedDeviceBinding {
        account_id: account,
        generation,
        primary_device_id: primary,
    };
    let actor = |generation| FixtureVerifiedDevice {
        expected: expected(generation),
        session_id: p.session_id(),
        device_id: primary,
    };
    let cand = |generation| FixtureVerifiedDevice {
        expected: expected(generation),
        session_id: c.session_id(),
        device_id: candidate,
    };
    let proof = |actor, action, op| TrustedProof {
        actor,
        action,
        candidate_session: c.session_id(),
        target: candidate,
        pending,
        op,
    };
    async fn trusted_call(r: Router, path: &str) -> Response {
        r.oneshot(
            HttpRequest::post(format!("/v1/dev/devices/{path}"))
                .header("x-test-device-proof", "disposable-trusted-proof")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap()
    }
    assert!(
        !trusted_call(
            trusted_router(&store, proof(actor(1), Operation::List, approval)).await,
            "list"
        )
        .await
        .status()
        .is_success()
    );
    assert_eq!(
        trusted_call(
            trusted_router(&store, proof(actor(1), Operation::Bind, approval)).await,
            "bind"
        )
        .await
        .status(),
        StatusCode::NO_CONTENT
    );
    let r = fixture_router(
        &store,
        CandidateProof {
            expected: expected(1),
            session: c.session_id(),
            candidate,
            pending,
        },
    )
    .await;
    assert_eq!(
        call(&r, "pending", true).await.status(),
        StatusCode::CREATED
    );
    assert_eq!(
        trusted_call(
            trusted_router(&store, proof(actor(2), Operation::Approve, approval)).await,
            "approve"
        )
        .await
        .status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        trusted_call(
            trusted_router(&store, proof(actor(3), Operation::Approve, approval)).await,
            "approve"
        )
        .await
        .status(),
        StatusCode::NO_CONTENT
    );
    let list = trusted_call(
        trusted_router(&store, proof(cand(3), Operation::List, approval)).await,
        "list",
    )
    .await;
    assert_eq!(list.status(), StatusCode::OK);
    let value: serde_json::Value =
        serde_json::from_slice(&axum::body::to_bytes(list.into_body(), 4096).await.unwrap())
            .unwrap();
    assert_eq!(value["devices"].as_array().unwrap().len(), 2);
    assert_eq!(
        trusted_call(
            trusted_router(&store, proof(actor(3), Operation::Revoke, revoke)).await,
            "revoke"
        )
        .await
        .status(),
        StatusCode::NO_CONTENT
    );
    assert!(
        !trusted_call(
            trusted_router(&store, proof(cand(4), Operation::List, approval)).await,
            "list"
        )
        .await
        .status()
        .is_success()
    );
    assert!(
        store
            .lookup_otp_session([8; 32], 1)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .lookup_otp_session([7; 32], 1)
            .await
            .unwrap()
            .is_some()
    );
}
