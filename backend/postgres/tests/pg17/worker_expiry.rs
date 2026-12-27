//! Exercise safe expiry sweeps on actual app-enqueued fixture rows and the
//! actual worker role. Raw historical state setup is test-only, not a product
//! claim/dispatch/dead-letter API.
use super::otp_write::seed_login_account;
use super::worker_store::{WORKER_URL_VAR, worker_config};
use super::*;
use duovault_domain::ids::EmailIdentityId;
use duovault_postgres::{NotificationExpiryOutcome, WorkerPgStore};

pub(super) async fn worker_conn() -> PgConnection {
    PgConnection::connect(url(WORKER_URL_VAR).as_str())
        .await
        .map_err(|_| "worker connection")
        .unwrap()
}

pub(super) async fn current_second() -> i64 {
    sqlx::query_scalar("SELECT EXTRACT(EPOCH FROM date_trunc('second', clock_timestamp()))::bigint")
        .fetch_one(&mut admin().await)
        .await
        .unwrap()
}

pub(super) async fn pending(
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

// Fixture only. A real sign-in issue, four failed attempts and durable
// admission are followed by the guarded fake fifth outcome + audit + queue
// in one app-role transaction. The short policy is permitted by the schema;
// no guard bypass, clock override or new product API is used.
pub(super) async fn projected_pending(
    store: &PgStore,
    age: i64,
    ttl: i64,
    max_attempts: i64,
) -> (Uuid, i64, AccountId, EmailIdentityId) {
    let (account, identity) = seed_login_account(store, 100).await;
    let ticket = super::otp_effects::prepare_burn(store, account, identity).await;
    let attempt = ticket.attempt_id();
    let mut app = PgConnection::connect(url(APP_URL_VAR).as_str())
        .await
        .map_err(|_| "app connection")
        .unwrap();
    let mut tx = app.begin().await.unwrap();
    for lock in [
        "SELECT account_id FROM app.account_device_registries WHERE account_id=$1 FOR SHARE",
        "SELECT account_id FROM app.account_audit_logs WHERE account_id=$1 FOR UPDATE",
        "SELECT account_id FROM app.account_locks WHERE account_id=$1 FOR UPDATE",
        "SELECT account_id FROM app.account_otp_defences WHERE account_id=$1 FOR UPDATE",
        "SELECT account_id FROM app.account_closures WHERE account_id=$1 FOR SHARE",
        "SELECT account_id FROM app.account_email_changes WHERE account_id=$1 FOR SHARE",
    ] {
        let _: Uuid = sqlx::query_scalar(lock)
            .bind(account.as_uuid())
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    }
    let at: i64 = sqlx::query_scalar(
        "SELECT extract(epoch FROM date_trunc('second',clock_timestamp()))::bigint",
    )
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert!(at < ticket.expires_at().get());
    let affected = sqlx::query(
        "UPDATE app.account_otp_defences SET
        last_terminal_challenge_id=sign_in_challenge_id,last_attempt_id=$2,
        last_attempt_challenge_id=sign_in_challenge_id,last_attempt_outcome='failed',
        sign_in_challenge_id=NULL,sign_in_email_identity_id=NULL,sign_in_issued_at=NULL,
        sign_in_expires_at=NULL,sign_in_failed_attempts=NULL,sign_in_in_flight_attempt_id=NULL,
        sign_in_in_flight_begun_at=NULL,last_burn_witness_at=to_timestamp($3),suppressed_burns=0,
        generation=generation+1,last_event_at=to_timestamp($3),
        last_mutation_kind='outcome_failed',last_mutation_id=$2
        WHERE account_id=$1 AND sign_in_failed_attempts=4 AND sign_in_in_flight_attempt_id=$2",
    )
    .bind(account.as_uuid())
    .bind(attempt.as_uuid())
    .bind(at)
    .execute(&mut *tx)
    .await
    .unwrap()
    .rows_affected();
    assert_eq!(affected, 1);
    let sequence:i64=sqlx::query_scalar("UPDATE app.account_audit_logs SET
        generation=generation+1,last_sequence=last_sequence+1,last_occurred_at=to_timestamp($3),
        last_operation_kind='append',last_operation_id=$2,last_operation_recorded_at=to_timestamp($3),
        last_operation_source_kind='otp_attempt',last_operation_entry_kind='otp_challenge_burned',last_operation_sequence=last_sequence+1,
        last_operation_actor_kind='account',last_operation_actor_device_id=NULL,last_operation_subject_kind='none',last_operation_subject_id=NULL,
        last_operation_otp_purpose='sign_in',last_operation_otp_suppressed_burns=0,last_operation_otp_attempt_expired=false,last_operation_otp_previous_failed_attempts=NULL,
        last_operation_enrollment_method=NULL,last_operation_was_primary=NULL,last_operation_transfer_path=NULL,last_operation_cancellation_channel=NULL,
        last_operation_transfer_channel=NULL,last_operation_failure_cause=NULL,last_operation_purged_count=NULL,last_operation_through_sequence=NULL,
        last_operation_recovery_purpose=NULL,last_operation_recovery_consecutive_failures=NULL,last_operation_recovery_attempt_expired=NULL,
        last_operation_recovery_previous_consecutive_failures=NULL,last_operation_recovery_key_version=NULL,
        last_operation_account_lock_reason=NULL,last_operation_account_lock_authority=NULL
        WHERE account_id=$1 AND phase='open' RETURNING last_sequence")
        .bind(account.as_uuid()).bind(attempt.as_uuid()).bind(at).fetch_one(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO app.account_audit_log_entries(account_id,sequence,source_kind,source_operation_id,kind,actor_kind,subject_kind,occurred_at,otp_purpose,otp_suppressed_burns,otp_attempt_expired) VALUES($1,$2,'otp_attempt',$3,'otp_challenge_burned','account','none',to_timestamp($4),'sign_in',0,false)")
        .bind(account.as_uuid()).bind(sequence).bind(attempt.as_uuid()).bind(at).execute(&mut *tx).await.unwrap();
    let delivery = Uuid::new_v4();
    sqlx::query("INSERT INTO app.notification_deliveries(delivery_id,source_kind,source_operation_id,kind_otp_purpose,kind_otp_suppressed_burns,
        recipient_kind,recipient_account_id,recipient_identity_id,context_kind,context_account_id,
        policy_max_attempts,policy_initial_backoff_seconds,policy_max_backoff_seconds,policy_jitter_percent,
        policy_claim_ttl_seconds,policy_max_delivery_age_seconds,policy_terminal_retention_seconds,
        occurred_at,created_at,state_kind,attempt_count,next_attempt_at,generation)
        VALUES($1,'otp_attempt',$2,'sign_in',0,'email_identity',$3,$4,'account',$3,
        $5,1,100,0,$6,$7,86400,to_timestamp($8),to_timestamp($8),'pending',0,to_timestamp($8),1)")
        .bind(delivery).bind(attempt.as_uuid()).bind(account.as_uuid()).bind(identity.as_uuid())
        .bind(max_attempts).bind(ttl).bind(age).bind(at).execute(&mut *tx).await.unwrap();
    sqlx::query(
        "INSERT INTO app.notification_eligibility(delivery_id,eligible,version) VALUES($1,true,1)",
    )
    .bind(delivery)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    (delivery, at, account, identity)
}

pub(super) async fn claim_with_fence(
    conn: &mut PgConnection,
    delivery: Uuid,
    at: i64,
    version: Option<i64>,
) -> Result<Uuid, sqlx::Error> {
    let claim = Uuid::new_v4();
    sqlx::query("UPDATE app.notification_deliveries SET generation=2,state_kind='claimed',
        attempt_count=1,next_attempt_at=NULL,claim_id=$2,claimed_at=to_timestamp($3),
        claim_expires_at=to_timestamp($3)+policy_claim_ttl_seconds*interval '1 second',last_operation_id=$4,
        last_operation_kind='claim',last_operation_at=to_timestamp($3),last_claim_id=$2,
        last_eligibility_class='recipient_still_eligible',last_observed_at=to_timestamp($3),
        last_attempt=1,last_claim_expires_at=to_timestamp($3)+policy_claim_ttl_seconds*interval '1 second',
        last_claim_projection_version=$5,resulting_generation=2 WHERE delivery_id=$1")
        .bind(delivery).bind(claim).bind(at).bind(Uuid::new_v4()).bind(version)
        .execute(conn).await?;
    Ok(claim)
}

async fn claim_fixture(delivery: Uuid, at: i64) -> Uuid {
    claim_with_fence(&mut worker_conn().await, delivery, at, Some(1))
        .await
        .unwrap()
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
    let (claimed_due, at, _, _) = projected_pending(&app, 1, 2, 3).await;
    claim_fixture(claimed_due, at).await;
    let (last_claim, at, _, _) = projected_pending(&app, 1, 2, 1).await;
    claim_fixture(last_claim, at).await;
    let (live_claim, at, _, _) = projected_pending(&app, 1, 60, 3).await;
    claim_fixture(live_claim, at).await;
    let (not_due, _) = pending(account, identity, 0, 1000, 3).await;
    let (retry_due, at, _, _) = projected_pending(&app, 5, 60, 3).await;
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
    let worker = WorkerPgStore::connect(&worker_config()).await.unwrap();
    let before = worker.dead_letter_backlog_count().await.unwrap();
    let (delivery, at, _, _) = projected_pending(&app, 1, 2, 1).await;
    claim_fixture(delivery, at).await;
    tokio::time::timeout(Duration::from_secs(10), async {
        while current_second().await < at + 2 {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("real claim expiry");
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
