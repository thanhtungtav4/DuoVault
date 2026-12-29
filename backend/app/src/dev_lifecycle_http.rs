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
