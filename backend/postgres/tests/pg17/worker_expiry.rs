//! Exercise safe expiry sweeps on actual app-enqueued fixture rows and the
//! actual worker role. Raw historical state setup is test-only, not a product
//! claim/dispatch/dead-letter API.
use super::otp_write::seed_login_account;
use super::worker_store::{WORKER_URL_VAR, worker_config};
use super::*;
use duovault_domain::ids::EmailIdentityId;
use duovault_postgres::{NotificationExpiryOutcome, WorkerPgStore};

async fn worker_conn() -> PgConnection {
    PgConnection::connect(url(WORKER_URL_VAR).as_str())
        .await
        .map_err(|_| "worker connection")
        .unwrap()
}

async fn current_second() -> i64 {
    sqlx::query_scalar("SELECT EXTRACT(EPOCH FROM date_trunc('second', clock_timestamp()))::bigint")
        .fetch_one(&mut admin().await)
        .await
        .unwrap()
}

async fn pending(
    account: AccountId,
    identity: EmailIdentityId,
    offset: i64,
    age: i64,
    max_attempts: i64,
) -> (Uuid, i64) {
    let delivery = Uuid::new_v4();
    let at = current_second().await - offset;
    let mut app = PgConnection::connect(url(APP_URL_VAR).as_str())
        .await
        .map_err(|_| "app connection")
        .unwrap();
    sqlx::query("INSERT INTO app.notification_deliveries(
        delivery_id,source_kind,source_operation_id,kind_otp_purpose,kind_otp_suppressed_burns,
        recipient_kind,recipient_account_id,recipient_identity_id,context_kind,context_account_id,
        policy_max_attempts,policy_initial_backoff_seconds,policy_max_backoff_seconds,
        policy_jitter_percent,policy_claim_ttl_seconds,policy_max_delivery_age_seconds,
        policy_terminal_retention_seconds,occurred_at,created_at,state_kind,attempt_count,next_attempt_at,generation)
        VALUES($1,'otp_attempt',$2,'sign_in',0,'email_identity',$3,$4,'account',$3,
        $5,1,100,0,60,$6,86400,to_timestamp($7),to_timestamp($7),'pending',0,to_timestamp($7),1)")
        .bind(delivery).bind(Uuid::new_v4()).bind(account.as_uuid()).bind(identity.as_uuid())
        .bind(max_attempts).bind(age).bind(at).execute(&mut app).await.unwrap();
    (delivery, at)
}

async fn claim_fixture(delivery: Uuid, at: i64) -> Uuid {
    let claim = Uuid::new_v4();
    sqlx::query(
        "UPDATE app.notification_deliveries SET generation=2,state_kind='claimed',
        attempt_count=1,next_attempt_at=NULL,claim_id=$2,claimed_at=to_timestamp($3),
        claim_expires_at=to_timestamp($3)+interval '60 seconds',last_operation_id=$4,
        last_operation_kind='claim',last_operation_at=to_timestamp($3),last_claim_id=$2,
        last_eligibility_class='recipient_still_eligible',last_observed_at=to_timestamp($3),
        last_attempt=1,last_claim_expires_at=to_timestamp($3)+interval '60 seconds',
        resulting_generation=2 WHERE delivery_id=$1",
    )
    .bind(delivery)
    .bind(claim)
    .bind(at)
    .bind(Uuid::new_v4())
    .execute(&mut worker_conn().await)
    .await
    .unwrap();
    claim
}

async fn retry_fixture(delivery: Uuid, at: i64, claim: Uuid) {
    sqlx::query("UPDATE app.notification_deliveries SET generation=3,state_kind='retry_scheduled',
        claim_id=NULL,claimed_at=NULL,claim_expires_at=NULL,next_attempt_at=to_timestamp($2)+interval '1 second',
        failure_kind='transient_provider',last_operation_id=$3,last_operation_kind='record_outcome',
        last_operation_at=to_timestamp($2),last_claim_id=$4,last_eligibility_class=NULL,
        last_observed_at=NULL,last_claim_expires_at=NULL,last_outcome_kind='failed',
        last_failure_kind='transient_provider',last_jitter_seconds=0,last_applied_backoff_seconds=1,
        last_next_attempt_at=to_timestamp($2)+interval '1 second',resulting_generation=3
        WHERE delivery_id=$1")
        .bind(delivery).bind(at).bind(Uuid::new_v4()).bind(claim)
        .execute(&mut worker_conn().await).await.unwrap();
}

async fn facts(delivery: Uuid) -> (String, i64, i64, Option<String>, Option<i64>) {
    sqlx::query_as(
        "SELECT state_kind,generation,attempt_count,last_operation_kind,last_attempts_done
        FROM app.notification_deliveries WHERE delivery_id=$1",
    )
    .bind(delivery)
    .fetch_one(&mut admin().await)
    .await
    .unwrap()
}

#[tokio::test]
#[cfg_attr(not(pg17_tests), ignore = "needs PostgreSQL 17: tools/db/test_pg17.py")]
async fn expired_pending_retry_and_nonfinal_claim_only() {
    let app = store().await;
    let (account, identity) = seed_login_account(&app, 100).await;
    let worker = WorkerPgStore::connect(&worker_config()).await.unwrap();
    let (pending_due, _) = pending(account, identity, 120, 60, 3).await;
    let (claimed_due, at) = pending(account, identity, 110, 60, 3).await;
    claim_fixture(claimed_due, at).await;
    let (last_claim, at) = pending(account, identity, 100, 60, 1).await;
    claim_fixture(last_claim, at).await;
    let (live_claim, at) = pending(account, identity, 3, 1, 3).await;
    claim_fixture(live_claim, at).await;
    let (not_due, _) = pending(account, identity, 0, 1000, 3).await;
    let (retry_due, at) = pending(account, identity, 0, 5, 3).await;
    let claim = claim_fixture(retry_due, at).await;
    retry_fixture(retry_due, at, claim).await;
    // Genuine database-clock age boundary; no clock override.
    tokio::time::timeout(Duration::from_secs(15), async {
        while current_second().await <= at + 5 {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .expect("database clock reaches fixture age boundary");
    let baseline = worker.dead_letter_backlog_count().await.unwrap();
    assert_eq!(
        worker.observe_expired_notification().await.unwrap(),
        NotificationExpiryOutcome::Expired { attempts_done: 0 },
    );
    for _ in 0..2 {
        assert_eq!(
            worker.observe_expired_notification().await.unwrap(),
            NotificationExpiryOutcome::Expired { attempts_done: 1 },
        );
    }
    assert_eq!(
        worker.observe_expired_notification().await.unwrap(),
        NotificationExpiryOutcome::NoDue
    );
    assert_eq!(
        facts(pending_due).await,
        ("expired".into(), 2, 0, Some("observe_time".into()), Some(0))
    );
    assert_eq!(
        facts(claimed_due).await,
        ("expired".into(), 3, 1, Some("observe_time".into()), Some(1))
    );
    assert_eq!(
        facts(retry_due).await,
        ("expired".into(), 4, 1, Some("observe_time".into()), Some(1))
    );
    // Final expired claim stays claimed; no dead-letter write/alert.
    assert_eq!(
        facts(last_claim).await,
        ("claimed".into(), 2, 1, Some("claim".into()), None)
    );
    assert_eq!(
        facts(live_claim).await,
        ("claimed".into(), 2, 1, Some("claim".into()), None)
    );
    assert_eq!(facts(not_due).await, ("pending".into(), 1, 0, None, None));
    assert_eq!(worker.dead_letter_backlog_count().await.unwrap(), baseline);
    // Clean up the live claim without modifying clocks: test-only fixture,
    // so no due row can surprise later concurrent tests.
    sqlx::query("WITH instant AS MATERIALIZED (SELECT date_trunc('second',clock_timestamp()) AS at) UPDATE app.notification_deliveries SET generation=3,state_kind='suppressed',
        claim_id=NULL,claimed_at=NULL,claim_expires_at=NULL,terminal_at=instant.at,
        suppression_reason='email_identity_superseded',last_operation_id=$2,last_operation_kind='suppress',
        last_operation_at=instant.at,last_claim_id=NULL,
        last_eligibility_class=NULL,last_observed_at=NULL,last_attempt=NULL,last_claim_expires_at=NULL,
        last_reason='email_identity_superseded',last_attempts_done=1,resulting_generation=3
        FROM instant WHERE delivery_id=$1")
        .bind(live_claim).bind(Uuid::new_v4()).execute(&mut worker_conn().await).await.unwrap();
    worker.close().await;
}

#[tokio::test]
#[cfg_attr(not(pg17_tests), ignore = "needs PostgreSQL 17: tools/db/test_pg17.py")]
async fn concurrent_sweep_skips_locked_and_updates_one_row_once() {
    let app = store().await;
    let (account, identity) = seed_login_account(&app, 100).await;
    let (delivery, _) = pending(account, identity, 100, 60, 3).await;
    let worker = WorkerPgStore::connect(&worker_config()).await.unwrap();
    let mut conn = worker_conn().await;
    let mut locked = conn.begin().await.unwrap();
    sqlx::query(
        "SELECT delivery_id FROM app.notification_deliveries WHERE delivery_id=$1 FOR UPDATE",
    )
    .bind(delivery)
    .fetch_one(&mut *locked)
    .await
    .unwrap();
    assert_eq!(
        worker.observe_expired_notification().await.unwrap(),
        NotificationExpiryOutcome::NoDue
    );
    assert_eq!(facts(delivery).await.0, "pending");
    locked.rollback().await.unwrap();
    let (first, second) = tokio::join!(
        worker.observe_expired_notification(),
        worker.observe_expired_notification()
    );
    let results = [first.unwrap(), second.unwrap()];
    assert_eq!(
        results
            .iter()
            .filter(|r| **r == NotificationExpiryOutcome::Expired { attempts_done: 0 })
            .count(),
        1
    );
    assert_eq!(
        results
            .iter()
            .filter(|r| **r == NotificationExpiryOutcome::NoDue)
            .count(),
        1
    );
    assert_eq!(
        facts(delivery).await,
        ("expired".into(), 2, 0, Some("observe_time".into()), Some(0))
    );
    worker.close().await;
}

#[tokio::test]
#[cfg_attr(not(pg17_tests), ignore = "needs PostgreSQL 17: tools/db/test_pg17.py")]
async fn durable_dead_letter_count_is_read_only_and_has_no_identifiers() {
    let app = store().await;
    let (account, identity) = seed_login_account(&app, 100).await;
    let worker = WorkerPgStore::connect(&worker_config()).await.unwrap();
    let before = worker.dead_letter_backlog_count().await.unwrap();
    let (delivery, at) = pending(account, identity, 100, 60, 1).await;
    claim_fixture(delivery, at).await;
    assert_eq!(
        worker.observe_expired_notification().await.unwrap(),
        NotificationExpiryOutcome::NoDue
    );
    // Test-only legacy dead-letter row using existing SQL guard. The product
    // worker API deliberately has no such transition and no ops sink.
    sqlx::query("WITH instant AS MATERIALIZED (SELECT date_trunc('second',clock_timestamp()) AS at) UPDATE app.notification_deliveries SET generation=3,state_kind='dead_letter',
        claim_id=NULL,claimed_at=NULL,claim_expires_at=NULL,terminal_at=instant.at,
        failure_kind='claim_expired_unknown_outcome',last_operation_id=$2,last_operation_kind='observe_time',
        last_operation_at=instant.at,last_claim_id=NULL,last_eligibility_class=NULL,
        last_observed_at=NULL,last_attempt=NULL,last_claim_expires_at=NULL,
        last_attempts_done=1,resulting_generation=3 FROM instant WHERE delivery_id=$1")
        .bind(delivery).bind(Uuid::new_v4()).execute(&mut worker_conn().await).await.unwrap();
    assert_eq!(
        worker.dead_letter_backlog_count().await.unwrap(),
        before + 1
    );
    assert_eq!(
        worker.observe_expired_notification().await.unwrap(),
        NotificationExpiryOutcome::NoDue
    );
    assert_eq!(facts(delivery).await.0, "dead_letter");
    worker.close().await;
}

#[tokio::test]
#[cfg_attr(not(pg17_tests), ignore = "needs PostgreSQL 17: tools/db/test_pg17.py")]
async fn sweep_rechecks_catalog_before_mutation_on_existing_pool() {
    let app = store().await;
    let (account, identity) = seed_login_account(&app, 100).await;
    let (delivery, _) = pending(account, identity, 100, 60, 3).await;
    let worker = WorkerPgStore::connect(&worker_config()).await.unwrap();
    assert_eq!(worker.check_ready().await, Ok(()));
    let mut root = admin().await;
    // Disposable drift only; restored before assertions.
    sqlx::query("GRANT SELECT ON app.accounts TO duetvault_worker")
        .execute(&mut root)
        .await
        .unwrap();
    let refused = worker.observe_expired_notification().await;
    let count_refused = worker.dead_letter_backlog_count().await;
    sqlx::query("REVOKE SELECT ON app.accounts FROM duetvault_worker")
        .execute(&mut root)
        .await
        .unwrap();
    assert_eq!(refused, Err(StoreError::Unavailable));
    assert_eq!(count_refused, Err(StoreError::Unavailable));
    assert_eq!(facts(delivery).await, ("pending".into(), 1, 0, None, None));
    assert_eq!(
        worker.observe_expired_notification().await.unwrap(),
        NotificationExpiryOutcome::Expired { attempts_done: 0 }
    );
    worker.close().await;
}
