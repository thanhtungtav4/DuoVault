//! Test-only fixture app, actual TCP provider and isolated cleanup worker.
//! The normal executable has no fixture action/proof parser or worker token.
#![allow(clippy::unwrap_used)]
use crate::{
    dev_login_issue::tests::{admin, store},
    dev_read_http::{
        api, bearer, encoded, fixture_bytes, http, listen, no_store, now, publish, token,
    },
    dev_space_http::fixture::{create_input, seed_actor},
};
use axum::{
    Json, Router,
    body::to_bytes,
    extract::{Request, State},
    http::StatusCode,
    routing::post,
};
use duovault_domain::{
    ids::{LifecycleOperationId, SensitiveOperationId, SpaceId},
    invite::UnixSeconds,
    lease::PolicyVersion,
    lifecycle::DeleteMode,
    sensitive_action::{
        GrantSessionBinding, ReauthenticationMethod, SensitiveAction, VerifiedReauthentication,
    },
    space::Epoch,
};
use duovault_postgres::{
    FixtureDeletionClaim, FixtureLifecycleOperation, FixtureLifecycleRestoreProof,
    FixtureVerifiedDevice, PgStore, fixture_lifecycle_binding,
};
use duovault_token_broker::{
    fake_lifecycle_worker::{DeleteClaim, LifecycleCall},
    fake_upload_broker::Scope,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    io::{BufRead, BufReader},
    net::SocketAddr,
    process::{Child, Command, Stdio},
    sync::Arc,
    time::Duration,
};
use uuid::Uuid;
const DENY: StatusCode = StatusCode::NOT_FOUND;
struct StateData {
    pg: PgStore,
    actor: FixtureVerifiedDevice,
    client: String,
    worker: String,
}
fn claim(f: FixtureDeletionClaim) -> DeleteClaim {
    DeleteClaim {
        claim: f.claim,
        fence: f.fence,
        deadline: f.deadline,
        object: f.object,
        scope: Scope {
            space: f.space,
            owner: f.owner,
            connection: f.connection,
            connection_owner: f.connection_owner,
        },
        orphan: false,
        episode: f.episode,
    }
}
async fn internal(
    State(a): State<Arc<StateData>>,
    req: Request,
) -> Result<Json<Value>, StatusCode> {
    if bearer(req.headers()) != Some(a.worker.as_str()) {
        return Err(DENY);
    }
    let body = to_bytes(req.into_body(), 4096).await.map_err(|_| DENY)?;
    let call: LifecycleCall = serde_json::from_slice(&body).map_err(|_| DENY)?;
    let value = match call {
        LifecycleCall::Claim { worker } => {
            if worker.is_nil() {
                return Err(DENY);
            }
            // One bounded, independent operational-audit attempt per genuine
            // internal worker Claim. Failure is retried on a later pass and
            // must not block unrelated verified provider deletion. No source,
            // account, object or receipt identifiers enter the log.
            if a.pg.escalate_due_fake_space_deletion().await.is_err() {
                tracing::warn!("fixture deletion escalation deferred");
            }
            serde_json::to_value(
                a.pg.claim_fake_deletion(worker)
                    .await
                    .map_err(|_| DENY)?
                    .map(claim),
            )
            .map_err(|_| DENY)?
        }
        LifecycleCall::Resolve {
            worker,
            claim: cid,
            fence,
        } => serde_json::to_value(claim(
            a.pg.resolve_fake_deletion(worker, cid, fence)
                .await
                .map_err(|_| DENY)?,
        ))
        .map_err(|_| DENY)?,
        LifecycleCall::ReportDefinitiveFailure { worker, receipt } => {
            let at = receipt.attempt;
            a.pg.report_fake_provider_definitive_failure(
                worker,
                duovault_postgres::FixtureDefinitiveFailureReceipt {
                    receipt_id: receipt.receipt_id,
                    claim: at.claim,
                    fence: at.fence,
                    space: at.space,
                    episode: at.episode,
                    connection: at.connection,
                    object: at.object,
                },
            )
            .await
            .map_err(|_| DENY)?;
            Value::Null
        }
        LifecycleCall::Complete {
            worker,
            claim: cid,
            fence,
            object,
        } => {
            a.pg.complete_fake_deletion(worker, cid, fence, object)
                .await
                .map_err(|_| DENY)?;
            Value::Null
        }
    };
    Ok(Json(value))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Operation {
    space: Uuid,
    operation: Uuid,
    epoch: u32,
    policy_version: u64,
}
async fn apply(a: Arc<StateData>, req: Request, recover: bool) -> Result<Json<Value>, StatusCode> {
    if bearer(req.headers()) != Some(a.client.as_str()) {
        return Err(DENY);
    }
    let body = to_bytes(req.into_body(), 4096).await.map_err(|_| DENY)?;
    let r: Operation = serde_json::from_slice(&body).map_err(|_| DENY)?;
    let op = FixtureLifecycleOperation {
        space: SpaceId::from_uuid(r.space).ok_or(DENY)?,
        operation: LifecycleOperationId::from_uuid(r.operation).ok_or(DENY)?,
        epoch: Epoch::from_raw(r.epoch).ok_or(DENY)?,
        policy_version: PolicyVersion::new(r.policy_version),
    };
    let at = now();
    let until = UnixSeconds::new(at.get() + 60);
    let out = if recover {
        a.pg.recover_fake_space(
            a.actor,
            op,
            FixtureLifecycleRestoreProof::from_server_verification(
                a.actor,
                op,
                ReauthenticationMethod::VaultPassword,
                at,
                until,
            ),
        )
        .await
    } else {
        let proof = VerifiedReauthentication::from_server_verification_with_binding_and_session(
            a.actor.expected.account_id,
            Some(a.actor.device_id),
            SensitiveOperationId::from_uuid(r.operation).ok_or(DENY)?,
            SensitiveAction::DeleteSpace { space: op.space },
            ReauthenticationMethod::VaultPassword,
            at,
            until,
            fixture_lifecycle_binding(a.actor, op, false),
            GrantSessionBinding::from_server_session(a.actor.session_id).ok_or(DENY)?,
        );
        a.pg.request_fake_space_delete(a.actor, op, proof).await
    }
    .map_err(|_| DENY)?;
    Ok(Json(
        json!({"phase":out.phase,"epoch":out.epoch,"policy_version":out.policy_version,"deadline":out.recovery_deadline}),
    ))
}
async fn delete(State(a): State<Arc<StateData>>, req: Request) -> Result<Json<Value>, StatusCode> {
    apply(a, req, false).await
}
async fn recover(State(a): State<Arc<StateData>>, req: Request) -> Result<Json<Value>, StatusCode> {
    apply(a, req, true).await
}
fn worker_child(
    app: SocketAddr,
    provider: SocketAddr,
    internal: &str,
    delete: &str,
    delay: u64,
) -> Child {
    let bin = std::env::var_os("DOT_FIXTURE_LIFECYCLE_CHILD_BIN")
        .map(std::path::PathBuf::from)
        .or_else(|| {
            std::env::var_os("CARGO_TARGET_DIR")
                .map(|p| std::path::PathBuf::from(p).join("debug/duovault-dev-lifecycle-worker"))
        })
        .expect("build explicit worker fixture child");
    assert!(bin.is_absolute() && bin.is_file());
    Command::new(bin)
        .env_clear()
        .env("APP_ENV", "dev")
        .env("DOT_FIXTURE_LIFECYCLE_WORKER", "1")
        .env("DOT_FIXTURE_LIFECYCLE_APP_ADDR", app.to_string())
        .env("DOT_FIXTURE_LIFECYCLE_PROVIDER_ADDR", provider.to_string())
        .env("DOT_FIXTURE_LIFECYCLE_INTERNAL_TOKEN", internal)
        .env("DOT_FIXTURE_LIFECYCLE_DELETE_TOKEN", delete)
        .env(
            "DOT_FIXTURE_LIFECYCLE_WORKER_ID",
            Uuid::new_v4().to_string(),
        )
        .env(
            "DOT_FIXTURE_LIFECYCLE_AFTER_VERIFY_DELAY_MS",
            delay.to_string(),
        )
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap()
}
struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
async fn marker(child: &mut ChildGuard) -> String {
    let stdout = child.0.stdout.take().unwrap();
    let (stdout, lines) = tokio::task::spawn_blocking(move || {
        let mut reader = BufReader::new(stdout);
        let mut lines = String::new();
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap() == 0 {
                break;
            }
            lines.push_str(&line);
            if line.contains("fixture provider verified absence") {
                break;
            }
        }
        (reader.into_inner(), lines)
    })
    .await
    .unwrap();
    child.0.stdout = Some(stdout);
    lines
}
async fn exited(mut child: ChildGuard) -> String {
    tokio::task::spawn_blocking(move || {
        let mut output = String::new();
        let stdout = child.0.stdout.take().unwrap();
        for line in BufReader::new(stdout).lines() {
            let line = line.unwrap();
            output.push_str(&line);
            output.push('\n')
        }
        assert!(child.0.wait().unwrap().success());
        output
    })
    .await
    .unwrap()
}
/// Item-only deletion leaves the Space open for a real new invite. The
/// first candidate's registry topology can therefore change while the
/// worker discovers its lock set; it must not block an unrelated Space.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fixture_lifecycle_tcp_deletion_queue_skips_topology_drift() {
    use duovault_domain::ids::{InviteId, ItemId, ItemOperationId, JoinAttemptId};
    use duovault_postgres::{
        FixtureInviteIssue, FixtureInviteProof, FixtureItemMutation, FixtureItemOperation,
        FixtureTopologyEvent, FixtureTopologyProbe, fixture_item_binding,
    };
    use sha2::{Digest, Sha256};
    let pg = store().await;
    let (a, ac) = seed_actor(&pg).await;
    let (b, bc) = seed_actor(&pg).await;
    pg.bind_fake_verified_device(a).await.unwrap();
    pg.bind_fake_verified_device(b).await.unwrap();
    let mut c1 = create_input(ac);
    c1.delete_mode = DeleteMode::Immediate;
    let mut c2 = create_input(bc);
    c2.delete_mode = DeleteMode::Immediate;
    let s1 = c1.space_id;
    let s2 = c2.space_id;
    pg.create_fake_space(a, c1).await.unwrap();
    pg.create_fake_space(b, c2).await.unwrap();
    let ((blocked, blocked_cloud, blocked_space), (healthy, healthy_cloud, healthy_space)) =
        if s1.as_uuid() < s2.as_uuid() {
            ((a, ac, s1), (b, bc, s2))
        } else {
            ((b, bc, s2), (a, ac, s1))
        };
    let write = token();
    let delete_token = token();
    let read = token();
    let (provider, _provider_task) = listen(
        duovault_token_broker::fake_provider::read_capable_router(&write, &delete_token, &read)
            .unwrap(),
    )
    .await;
    let blocked_object = publish(
        &pg,
        blocked,
        blocked_space,
        blocked_cloud,
        provider,
        &write,
        &fixture_bytes(129),
    )
    .await;
    let healthy_object = publish(
        &pg,
        healthy,
        healthy_space,
        healthy_cloud,
        provider,
        &write,
        &fixture_bytes(141),
    )
    .await;
    for (actor, space, object) in [
        (blocked, blocked_space, blocked_object),
        (healthy, healthy_space, healthy_object),
    ] {
        let (item,epoch,policy,generation):(Uuid,i64,i64,i64)=sqlx::query_as("SELECT i.item_id,s.epoch,s.policy_version,i.generation FROM app.space_upload_object_registry o JOIN app.space_item_uploads u USING(upload_id) JOIN app.space_item_deletions i ON i.space_id=u.space_id AND i.item_id=u.item_id JOIN app.spaces s ON s.space_id=u.space_id WHERE o.object_id=$1").bind(object).fetch_one(&mut admin().await).await.unwrap();
        let input = FixtureItemOperation {
            space_id: space,
            item_id: ItemId::from_uuid(item).unwrap(),
            operation_id: ItemOperationId::new(),
            item_generation: u64::try_from(generation).unwrap(),
            epoch: Epoch::from_raw(u32::try_from(epoch).unwrap()).unwrap(),
            policy_version: PolicyVersion::new(u64::try_from(policy).unwrap()),
        };
        let at = now();
        let proof = VerifiedReauthentication::from_server_verification_with_binding_and_session(
            actor.expected.account_id,
            Some(actor.device_id),
            SensitiveOperationId::from_uuid(input.operation_id.as_uuid()).unwrap(),
            SensitiveAction::DeleteItem {
                space,
                item: input.item_id,
            },
            ReauthenticationMethod::VaultPassword,
            at,
            UnixSeconds::new(at.get() + 60),
            fixture_item_binding(actor, input, false),
            GrantSessionBinding::from_server_session(actor.session_id).unwrap(),
        );
        assert_eq!(
            pg.request_fake_item_delete(actor, input, proof)
                .await
                .unwrap(),
            FixtureItemMutation::Applied
        );
    }
    let (candidate, _) = seed_actor(&pg).await;
    pg.bind_fake_verified_device(candidate).await.unwrap();
    let invite = FixtureInviteIssue {
        space: blocked_space,
        invite: InviteId::new(),
        expected_generation: pg
            .fake_invite_generation(blocked, blocked_space)
            .await
            .unwrap(),
        digest: Sha256::digest(Uuid::new_v4().as_bytes()).into(),
    };
    pg.issue_fake_invite(blocked, invite).await.unwrap();
    let (events, mut seen) = tokio::sync::mpsc::channel(1);
    let (resume, go) = tokio::sync::mpsc::channel(1);
    let worker = Uuid::new_v4();
    let claim_pg = pg.clone();
    let mut task = tokio::spawn(async move {
        let mut probe = FixtureTopologyProbe::new(events, go);
        claim_pg
            .claim_fake_deletion_with_probe(worker, &mut probe)
            .await
    });
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(5), seen.recv())
            .await
            .unwrap(),
        Some(FixtureTopologyEvent::Discovered(1))
    );
    pg.consume_fake_invite(
        candidate,
        FixtureInviteProof {
            space: blocked_space,
            owner: blocked.expected.account_id,
            invite: invite.invite,
            attempt: JoinAttemptId::new(),
            digest: invite.digest,
            ip_tag: Sha256::digest(Uuid::new_v4().as_bytes()).into(),
        },
    )
    .await
    .unwrap();
    resume.send(()).await.unwrap();
    let result=tokio::time::timeout(Duration::from_secs(10),async {loop{tokio::select!{r=&mut task=>break r.unwrap(),event=seen.recv()=>{match event{Some(e)=>{assert_ne!(e,FixtureTopologyEvent::Locked(1));resume.send(()).await.unwrap();},None=>break task.await.unwrap()}}}}}).await.unwrap();
    let unchanged:(String,String,i64)=sqlx::query_as("SELECT i.state,q.state,(SELECT count(*) FROM app.space_fixture_deletion_jobs j WHERE j.object_id=o.object_id AND j.state<>'pending') FROM app.space_upload_object_registry o JOIN app.space_item_uploads u USING(upload_id) JOIN app.space_item_deletions i ON i.space_id=u.space_id AND i.item_id=u.item_id JOIN app.account_quota_ledger_entries q ON q.space_id=u.space_id AND q.entry_id=u.item_id WHERE o.object_id=$1").bind(blocked_object).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(
        unchanged,
        ("delete_pending_provider".into(), "used".into(), 0)
    );
    let check = |connection: Uuid, object: Uuid| {
        format!("/internal/fake/v1/objects/{connection}/{object}/verification")
    };
    let (status, body) = http(
        provider,
        "GET",
        &check(blocked_cloud.as_uuid(), blocked_object),
        &delete_token,
        &[],
        4096,
    )
    .await;
    assert_eq!(status, Some(200));
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["state"],
        "present"
    );
    let plan = result
        .expect("stale first topology must not starve healthy deletion")
        .expect("healthy deletion candidate");
    assert_eq!(plan.space, healthy_space.as_uuid());
    assert_eq!(plan.object, healthy_object);
    assert_eq!(plan.episode, None);
    async fn erase(
        pg: &PgStore,
        worker: Uuid,
        plan: FixtureDeletionClaim,
        provider: SocketAddr,
        token: &str,
    ) {
        assert_eq!(
            pg.resolve_fake_deletion(worker, plan.claim, plan.fence)
                .await
                .unwrap(),
            plan
        );
        // Wrong registered object cannot acknowledge or spend this claim.
        assert!(
            pg.complete_fake_deletion(worker, plan.claim, plan.fence, Uuid::new_v4())
                .await
                .is_err()
        );
        let unchanged: (String, i64) = sqlx::query_as(
            "SELECT state,generation FROM app.space_fixture_deletion_jobs WHERE claim_id=$1",
        )
        .bind(plan.claim)
        .fetch_one(&mut admin().await)
        .await
        .unwrap();
        assert_eq!(
            unchanged,
            ("claimed".to_owned(), i64::try_from(plan.fence).unwrap())
        );
        let path = format!(
            "/internal/fake/v1/objects/{}/{}",
            plan.connection, plan.object
        );
        assert_eq!(
            http(provider, "DELETE", &path, token, &[], 4096).await.0,
            Some(204)
        );
        let (status, body) = http(
            provider,
            "GET",
            &format!("{path}/verification"),
            token,
            &[],
            4096,
        )
        .await;
        assert_eq!(status, Some(200));
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap()["state"],
            "absent"
        );
        pg.complete_fake_deletion(worker, plan.claim, plan.fence, plan.object)
            .await
            .unwrap();
    }
    erase(&pg, worker, plan, provider, &delete_token).await;
    let complete: String =
        sqlx::query_scalar("SELECT state FROM app.space_fixture_deletion_jobs WHERE object_id=$1")
            .bind(healthy_object)
            .fetch_one(&mut admin().await)
            .await
            .unwrap();
    assert_eq!(complete, "verified");
    let exact:(String,Uuid,Uuid,String)=sqlx::query_as("SELECT q.last_operation_kind,q.last_operation_space_id,q.last_operation_added_by_account_id,e.state FROM app.account_quota_ledgers q JOIN app.account_quota_ledger_entries e ON e.account_id=q.account_id AND e.entry_id=q.last_operation_item_id JOIN app.space_item_uploads u ON u.space_id=e.space_id AND u.item_id=e.entry_id JOIN app.space_upload_object_registry o ON o.upload_id=u.upload_id WHERE o.object_id=$1").bind(healthy_object).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(
        exact,
        (
            "release_item".to_owned(),
            healthy_space.as_uuid(),
            healthy.expected.account_id.as_uuid(),
            "released".to_owned()
        )
    );
    let worker = Uuid::new_v4();
    let first = pg.claim_fake_deletion(worker).await.unwrap().unwrap();
    assert_eq!(first.object, blocked_object);
    erase(&pg, worker, first, provider, &delete_token).await;
}

#[tokio::test]
async fn fixture_lifecycle_tcp_real_worker_kill_restart_verified_absence() {
    use std::os::unix::process::ExitStatusExt;
    let pg = store().await;
    let (owner, cloud) = seed_actor(&pg).await;
    pg.bind_fake_verified_device(owner).await.unwrap();
    let mut create = create_input(cloud);
    create.delete_mode = DeleteMode::Immediate;
    let space = create.space_id;
    pg.create_fake_space(owner, create).await.unwrap();
    let client = token();
    let internal_token = token();
    let write = token();
    let delete_token = token();
    let read = token();
    let (app, a) = listen(
        Router::new()
            .route("/internal/dev/lifecycle-worker", post(internal))
            .route("/v1/dev/lifecycle/delete", post(delete))
            .route("/v1/dev/lifecycle/recover", post(recover))
            .layer(axum::middleware::map_response(no_store))
            .with_state(Arc::new(StateData {
                pg: pg.clone(),
                actor: owner,
                client: client.clone(),
                worker: internal_token.clone(),
            })),
    )
    .await;
    let (provider, p) = listen(
        duovault_token_broker::fake_provider::read_capable_router(&write, &delete_token, &read)
            .unwrap(),
    )
    .await;
    let object = publish(
        &pg,
        owner,
        space,
        cloud,
        provider,
        &write,
        &fixture_bytes(1024 * 1024 + 17),
    )
    .await;
    let op =
        json!({"space":space.as_uuid(),"operation":Uuid::new_v4(),"epoch":1,"policy_version":1});
    assert_eq!(
        http(
            app,
            "POST",
            "/v1/dev/lifecycle/delete",
            &internal_token,
            &encoded(&op),
            4096
        )
        .await
        .0,
        Some(404)
    );
    let out = api(app, "/v1/dev/lifecycle/delete", &client, op).await;
    assert_eq!(out["phase"], "delete_pending_provider");
    let (malformed, _) = http(
        app,
        "POST",
        "/internal/dev/lifecycle-worker",
        &internal_token,
        &encoded(&LifecycleCall::Claim {
            worker: Uuid::nil(),
        }),
        4096,
    )
    .await;
    assert_eq!(malformed, Some(404));
    let audit_before:(i64,i64)=sqlx::query_as("SELECT (SELECT count(*) FROM app.space_fixture_deletion_episodes WHERE space_id=$1),(SELECT count(*) FROM app.space_fixture_deletion_escalations WHERE space_id=$1)").bind(space.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(audit_before, (1, 0));
    let mut child = ChildGuard(worker_child(
        app,
        provider,
        &internal_token,
        &delete_token,
        30000,
    ));
    let lines = tokio::time::timeout(Duration::from_secs(10), marker(&mut child))
        .await
        .unwrap();
    assert!(lines.contains("fixture provider verified absence"));
    child.0.kill().unwrap();
    assert_eq!(child.0.wait().unwrap().signal(), Some(9));
    let (deadline,state,fence):(i64,String,i64)=sqlx::query_as("SELECT extract(epoch FROM lease_until)::bigint,state,generation FROM app.space_fixture_deletion_jobs WHERE object_id=$1").bind(object).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(state, "claimed");
    let early = exited(ChildGuard(worker_child(
        app,
        provider,
        &internal_token,
        &delete_token,
        0,
    )))
    .await;
    assert!(early.contains("fixture lifecycle idle"));
    assert!(!early.contains("fixture lifecycle completed"));
    let phase: String =
        sqlx::query_scalar("SELECT phase_kind FROM app.space_lifecycles WHERE space_id=$1")
            .bind(space.as_uuid())
            .fetch_one(&mut admin().await)
            .await
            .unwrap();
    assert_eq!(phase, "delete_pending_provider");
    let audit_early: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM app.space_fixture_deletion_escalations WHERE space_id=$1",
    )
    .bind(space.as_uuid())
    .fetch_one(&mut admin().await)
    .await
    .unwrap();
    assert_eq!(audit_early, 0);
    tokio::time::sleep(Duration::from_secs(
        u64::try_from((deadline - now().get()).max(0) + 1).unwrap(),
    ))
    .await;
    let late = exited(ChildGuard(worker_child(
        app,
        provider,
        &internal_token,
        &delete_token,
        0,
    )))
    .await;
    assert!(
        late.contains("fixture provider verified absence")
            && late.contains("fixture lifecycle completed")
    );
    let (phase,job,final_fence,attempts,markers):(String,String,i64,i64,i64)=sqlx::query_as("SELECT l.phase_kind,j.state,j.generation,j.attempts,(SELECT count(*) FROM app.account_quota_ledger_markers WHERE space_id=l.space_id AND marker_kind='space_release') FROM app.space_lifecycles l JOIN app.space_fixture_deletion_jobs j USING(space_id) WHERE l.space_id=$1").bind(space.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(
        (phase.as_str(), job.as_str(), final_fence, attempts, markers),
        ("deleted", "verified", fence + 2, 2, 1)
    );
    let audit_after:(i64,i64)=sqlx::query_as("SELECT (SELECT count(*) FROM app.space_fixture_deletion_episodes WHERE space_id=$1),(SELECT count(*) FROM app.space_fixture_deletion_escalations WHERE space_id=$1)").bind(space.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(audit_after, (1, 0));
    let verify = format!(
        "/internal/fake/v1/objects/{}/{}/verification",
        cloud.as_uuid(),
        object
    );
    let (status, bytes) = http(provider, "GET", &verify, &delete_token, &[], 4096).await;
    assert_eq!(status, Some(200));
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes).unwrap()["state"],
        "absent"
    );
    a.abort();
    p.abort();
}

pub(super) async fn secondary_for_failure_test(
    pg: &PgStore,
    actor: &mut FixtureVerifiedDevice,
) -> FixtureVerifiedDevice {
    use duovault_domain::{
        device_registry::{
            PendingDeviceBinding, VerifiedPendingDeviceRequestAssertion,
            VerifiedPrimaryDeviceApprovalAssertion,
        },
        ids::{
            DeviceId, DeviceOperationId, EmailIdentityId, OtpChallengeId, OtpVerificationAttemptId,
            PendingDeviceEnrollmentId,
        },
        otp_passkey_defence::{
            AccountOtpDefence, OtpPurpose, OtpRecordOutcome, OtpVerificationOutcome,
        },
    };
    use duovault_postgres::{
        FixtureDeviceMutation, FixturePendingResult, fixture_device_grant_binding,
    };
    use sha2::{Digest, Sha256};
    let account = actor.expected.account_id;
    let identity: Uuid = sqlx::query_scalar(
        "SELECT current_identity_id FROM app.account_email_changes WHERE account_id=$1",
    )
    .bind(account.as_uuid())
    .fetch_one(&mut admin().await)
    .await
    .unwrap();
    let identity = EmailIdentityId::from_uuid(identity).unwrap();
    let at = now();
    let mut otp = AccountOtpDefence::genesis(account, at);
    let challenge = OtpChallengeId::new();
    let attempt = OtpVerificationAttemptId::new();
    let _ = otp.issue(challenge, OtpPurpose::SignIn, identity, at);
    let _ = otp.begin_verification(challenge, attempt, OtpPurpose::SignIn, identity, at);
    let OtpRecordOutcome::Verified { assertion, .. } =
        otp.record_outcome(challenge, attempt, OtpVerificationOutcome::CodeMatched, at)
    else {
        panic!("fixture OTP")
    };
    let mut tx = pg.begin().await.unwrap();
    let session = tx
        .create_otp_session(
            assertion,
            Sha256::digest(Uuid::new_v4().as_bytes()).into(),
            1,
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let device = DeviceId::new();
    let pending = PendingDeviceEnrollmentId::new();
    let binding = PendingDeviceBinding {
        fingerprint_digest: Sha256::digest(Uuid::new_v4().as_bytes()).into(),
        platform_digest: Sha256::digest(Uuid::new_v4().as_bytes()).into(),
        digest_version: 1,
    };
    let at = now();
    let until = UnixSeconds::new(at.get() + 60);
    let session_binding =
        || GrantSessionBinding::from_server_session(session.session_id()).unwrap();
    let begin = VerifiedPendingDeviceRequestAssertion::from_server_verification_with_session(
        account,
        pending,
        device,
        binding,
        at,
        until,
        session_binding(),
    );
    assert_eq!(
        pg.begin_fake_device_pending(actor.expected, session.session_id(), begin)
            .await
            .unwrap(),
        FixturePendingResult::Created
    );
    actor.expected.generation += 1;
    let at = now();
    let until = UnixSeconds::new(at.get() + 60);
    let operation = DeviceOperationId::new();
    let approved = VerifiedPrimaryDeviceApprovalAssertion::from_server_verification_with_session(
        account,
        operation,
        actor.device_id,
        device,
        pending,
        binding,
        at,
        until,
        GrantSessionBinding::from_server_session(actor.session_id).unwrap(),
    );
    let reauth = VerifiedReauthentication::from_server_verification_with_binding_and_session(
        account,
        Some(actor.device_id),
        SensitiveOperationId::from_uuid(operation.as_uuid()).unwrap(),
        SensitiveAction::AddDevice { new_device: device },
        ReauthenticationMethod::VaultPassword,
        at,
        until,
        fixture_device_grant_binding(*actor, operation, device, true),
        GrantSessionBinding::from_server_session(actor.session_id).unwrap(),
    );
    assert_eq!(
        pg.approve_fake_device(
            *actor,
            session.session_id(),
            device,
            operation,
            approved,
            reauth
        )
        .await
        .unwrap(),
        FixtureDeviceMutation::Applied
    );
    actor.expected.generation += 1;
    FixtureVerifiedDevice {
        expected: actor.expected,
        device_id: device,
        session_id: session.session_id(),
    }
}

/// The fault is actual present ciphertext in the same fake provider. It
/// is not a timeout/404/503, never a successful deletion or quota refund.
#[tokio::test]
async fn fixture_lifecycle_tcp_definitive_failure_mixed_space_revoke_zero_new_bytes() {
    use crate::{dev_read_http::setup_member, dev_transfer_http::stage_cloud_test_upload};
    use duovault_domain::ids::{DeviceOperationId, UploadOperationId};
    use duovault_postgres::{
        FixtureCommitUpload, FixtureDeviceMutation, FixtureReadPresentation,
        fixture_device_grant_binding,
    };
    use duovault_token_broker::{
        fake_lifecycle_worker::{
            DefinitiveFailureReceipt, DeletionAttempt, FailureKind, LoopbackCleanupWorker,
            LoopbackWorkerConfig, StepOutcome,
        },
        fake_provider::lifecycle_failure_router,
    };
    use sqlx::Connection;
    let pg = store().await;
    let (mut owner, cloud) = seed_actor(&pg).await;
    pg.bind_fake_verified_device(owner).await.unwrap();
    let lost = secondary_for_failure_test(&pg, &mut owner).await;
    let (other, other_cloud) = seed_actor(&pg).await;
    pg.bind_fake_verified_device(other).await.unwrap();
    let mut create = create_input(cloud);
    create.delete_mode = DeleteMode::Immediate;
    let failed_space = create.space_id;
    pg.create_fake_space(owner, create).await.unwrap();
    let active_create = create_input(other_cloud);
    let active_space = active_create.space_id;
    pg.create_fake_space(other, active_create).await.unwrap();
    setup_member(&pg, other, owner, active_space).await;
    let write = token();
    let delete_token = token();
    let read = token();
    let internal_token = token();
    let client = token();
    let (router, fault) = lifecycle_failure_router(&write, &delete_token, &read).unwrap();
    let (provider, provider_task) = listen(router).await;
    let data = fixture_bytes(129);
    let failed_object = publish(&pg, owner, failed_space, cloud, provider, &write, &data).await;
    let active_object = publish(
        &pg,
        other,
        active_space,
        other_cloud,
        provider,
        &write,
        &fixture_bytes(100),
    )
    .await;
    // Existing lawfully served member and owner read permits, and verified
    // old upload, on the second Space where owner is current member.
    let (old_upload, old_object, _) = stage_cloud_test_upload(
        &pg,
        other,
        active_space,
        other_cloud,
        provider,
        &write,
        &fixture_bytes(50),
        true,
    )
    .await;
    let current_manifest = pg
        .fake_upload_manifest_version(other, old_object)
        .await
        .unwrap();
    let mut permits = Vec::new();
    for actor in [owner, other] {
        let lease = pg.issue_fake_read_lease(actor, active_space).await.unwrap();
        let t = pg
            .issue_fake_read_ticket(
                actor,
                active_space,
                lease.lease_id,
                active_object,
                0,
                100,
                false,
            )
            .await
            .unwrap();
        let c = pg
            .issue_fake_read_challenge(actor, t.ticket_id)
            .await
            .unwrap();
        pg.consume_fake_read_ticket(FixtureReadPresentation {
            ticket: t.ticket_id,
            challenge: c.challenge_id,
            proof: c.proof,
            start: 0,
            len: 100,
        })
        .await
        .unwrap();
        let permit = pg.permit_fake_read_chunk(t.ticket_id, 100).await.unwrap();
        pg.serve_fake_read_permit(permit.permit).await.unwrap();
        permits.push((t.ticket_id, permit.permit));
    }
    let (app, app_task) = listen(
        Router::new()
            .route("/internal/dev/lifecycle-worker", post(internal))
            .route("/v1/dev/lifecycle/delete", post(delete))
            .layer(axum::middleware::map_response(no_store))
            .with_state(Arc::new(StateData {
                pg: pg.clone(),
                actor: owner,
                client: client.clone(),
                worker: internal_token.clone(),
            })),
    )
    .await;
    let episode = Uuid::new_v4();
    let out = api(
        app,
        "/v1/dev/lifecycle/delete",
        &client,
        json!({"space":failed_space.as_uuid(),"operation":episode,"epoch":1,"policy_version":1}),
    )
    .await;
    assert_eq!(out["phase"], "delete_pending_provider");
    assert!(
        !fault
            .configure(
                failed_space.as_uuid(),
                episode,
                cloud.as_uuid(),
                Uuid::new_v4()
            )
            .await
    );
    assert!(
        fault
            .configure(
                failed_space.as_uuid(),
                episode,
                cloud.as_uuid(),
                failed_object
            )
            .await
    );
    let worker_id = Uuid::new_v4();
    let worker = LoopbackCleanupWorker::new(LoopbackWorkerConfig {
        app,
        provider,
        internal_token: internal_token.clone(),
        provider_delete: delete_token.clone(),
        worker: worker_id,
        after_verified_delay: Duration::ZERO,
    })
    .unwrap();
    // Actual TCP DELETE-attempt typed refusal and independent exact receipt
    // verification reached PG; no absence/Complete signal is emitted.
    assert_eq!(worker.step().await.unwrap(), StepOutcome::DefinitiveFailure);
    let (receipt,claim,fence,provider_object,provider_connection,episode_found):(Uuid,Uuid,i64,Uuid,Uuid,Uuid)=sqlx::query_as("SELECT receipt_id,claim_id,fence,provider_object_id,connection_id,episode_operation_id FROM app.space_fixture_provider_failure_receipts WHERE space_id=$1").bind(failed_space.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(
        (provider_object, provider_connection, episode_found),
        (failed_object, cloud.as_uuid(), episode)
    );
    let fence = u64::try_from(fence).unwrap();
    let snapshot = async || {
        let state:(String,String,bool,i64,i64,String,i64,i64)=sqlx::query_as("SELECT l.phase_kind,l.provider_failure_kind,l.provider_definitive_failure,l.provider_progress_total_bytes::bigint,l.provider_progress_deleted_bytes::bigint,j.state,(SELECT sum(bytes)::bigint FROM app.account_quota_ledger_entries WHERE space_id=$1 AND state='used'),(SELECT count(*) FROM app.space_audit_log_entries WHERE space_id=$1 AND kind='provider_deletion_failed') FROM app.space_lifecycles l JOIN app.space_fixture_deletion_jobs j USING(space_id) WHERE l.space_id=$1").bind(failed_space.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
        assert_eq!(
            state,
            (
                "delete_pending_provider".into(),
                "definitive_failure".into(),
                true,
                129,
                0,
                "claimed".into(),
                129,
                1
            )
        );
    };
    snapshot().await;
    let path = format!(
        "/internal/fake/v1/objects/{}/{failed_object}/verification",
        cloud.as_uuid()
    );
    let (status, present) = http(provider, "GET", &path, &delete_token, &[], 4096).await;
    assert_eq!(status, Some(200));
    assert_eq!(
        serde_json::from_slice::<Value>(&present).unwrap()["state"],
        "present"
    );
    let path = format!(
        "/internal/fake/v1/objects/{}/{failed_object}",
        cloud.as_uuid()
    );
    let (status, meta) = http(provider, "GET", &path, &write, &[], 4096).await;
    assert_eq!(status, Some(200));
    assert_eq!(serde_json::from_slice::<Value>(&meta).unwrap()["size"], 129);
    let mut attempt = DeletionAttempt {
        space: failed_space.as_uuid(),
        episode,
        claim,
        fence,
        connection: cloud.as_uuid(),
        object: failed_object,
    };
    let exact = DefinitiveFailureReceipt {
        receipt_id: receipt,
        kind: FailureKind::DefinitiveFailure,
        attempt,
    };
    assert_eq!(
        http(
            app,
            "POST",
            "/internal/dev/lifecycle-worker",
            &internal_token,
            &encoded(&LifecycleCall::ReportDefinitiveFailure {
                worker: worker_id,
                receipt: exact
            }),
            4096
        )
        .await
        .0,
        Some(200)
    );
    attempt.object = Uuid::new_v4();
    let wrong = DefinitiveFailureReceipt { attempt, ..exact };
    assert_eq!(
        http(
            app,
            "POST",
            "/internal/dev/lifecycle-worker",
            &internal_token,
            &encoded(&LifecycleCall::ReportDefinitiveFailure {
                worker: worker_id,
                receipt: wrong
            }),
            4096
        )
        .await
        .0,
        Some(404)
    );
    assert_eq!(
        http(
            app,
            "POST",
            "/internal/dev/lifecycle-worker",
            &internal_token,
            &encoded(&LifecycleCall::Complete {
                worker: worker_id,
                claim,
                fence,
                object: failed_object
            }),
            4096
        )
        .await
        .0,
        Some(404)
    );
    let mut db = admin().await;
    let mut tx = db.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    assert!(sqlx::query("UPDATE app.space_fixture_deletion_jobs SET state='verified',generation=generation+1,verified_at=date_trunc('second',clock_timestamp()),updated_at=date_trunc('second',clock_timestamp()) WHERE claim_id=$1").bind(claim).execute(&mut *tx).await.is_err());
    tx.rollback().await.unwrap();
    snapshot().await;
    // Real device revocation across failure-bearing owner Space and active
    // member Space must commit; no malformed lifecycle loader can roll it back.
    let op = DeviceOperationId::new();
    let at = now();
    let reauth = VerifiedReauthentication::from_server_verification_with_binding_and_session(
        owner.expected.account_id,
        Some(owner.device_id),
        SensitiveOperationId::from_uuid(op.as_uuid()).unwrap(),
        SensitiveAction::RevokeDevice {
            target_device: lost.device_id,
        },
        ReauthenticationMethod::VaultPassword,
        at,
        UnixSeconds::new(at.get() + 60),
        fixture_device_grant_binding(owner, op, lost.device_id, false),
        GrantSessionBinding::from_server_session(owner.session_id).unwrap(),
    );
    assert_eq!(
        pg.revoke_fake_device(owner, lost.device_id, op, reauth)
            .await
            .unwrap(),
        FixtureDeviceMutation::Applied
    );
    let revoked:bool=sqlx::query_scalar("SELECT d.status='revoked' AND a.revoked_at IS NOT NULL FROM app.account_devices d JOIN app.account_auth_sessions a ON a.account_id=d.account_id WHERE d.account_id=$1 AND d.device_id=$2 AND a.session_id=$3").bind(owner.expected.account_id.as_uuid()).bind(lost.device_id.as_uuid()).bind(lost.session_id).fetch_one(&mut admin().await).await.unwrap();
    assert!(revoked);
    for (ticket, permit) in permits {
        assert!(pg.egress_fake_read_permit(permit, 100).await.is_err());
        assert!(pg.permit_fake_read_chunk(ticket, 1).await.is_err());
        let bytes: i64 = sqlx::query_scalar(
            "SELECT egress_bytes FROM app.space_fixture_read_progress WHERE ticket_id=$1",
        )
        .bind(ticket.as_uuid())
        .fetch_one(&mut admin().await)
        .await
        .unwrap();
        assert_eq!(bytes, 0);
    }
    assert!(
        pg.commit_fake_space_upload(
            other,
            FixtureCommitUpload {
                space_id: active_space,
                upload_id: old_upload,
                operation_id: UploadOperationId::new()
            },
            current_manifest
        )
        .await
        .is_err()
    );
    let stale: String =
        sqlx::query_scalar("SELECT state FROM app.space_item_uploads WHERE upload_id=$1")
            .bind(old_upload.as_uuid())
            .fetch_one(&mut admin().await)
            .await
            .unwrap();
    assert_eq!(stale, "reserved");
    let fenced:bool=sqlx::query_scalar("SELECT l.security_lock OR EXISTS(SELECT 1 FROM app.space_fixture_security_fences f WHERE f.space_id=l.space_id) FROM app.space_lifecycles l WHERE space_id=$1").bind(active_space.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert!(fenced);
    let fallback:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM app.space_fixture_security_fences WHERE space_id=$1 AND device_operation_id=$2)").bind(failed_space.as_uuid()).bind(op.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert!(fallback);
    snapshot().await;
    app_task.abort();
    provider_task.abort();
}
