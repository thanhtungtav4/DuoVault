//! Exercise safe expiry sweeps on actual app-enqueued fixture rows and the
//! actual worker role. Raw historical state setup is test-only, not a product
//! claim/dispatch/dead-letter API.
use super::otp_write::seed_login_account;
use super::worker_store::{WORKER_URL_VAR, worker_config};
use super::*;
use duovault_domain::ids::EmailIdentityId;
use duovault_postgres::{
    NotificationExpiryOutcome, SecurityExpiryAlert, SecurityExpiryAlertSink,
    SecurityExpirySinkError, WorkerPgStore,
};
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use tokio::sync::{Barrier, Notify};

#[derive(Clone, Copy, Default)]
enum Y4Mode {
    #[default]
    Normal,
    BeforeAcceptance,
    AfterAcceptance,
    WrongKey,
}
#[derive(Default)]
struct Y4ReceiverState {
    accepted: BTreeSet<[u8; 32]>,
    calls: Vec<[u8; 32]>,
    mode: Y4Mode,
}
#[derive(Clone, Default)]
struct Y4FakeSink {
    receiver: Arc<Mutex<Y4ReceiverState>>,
    paused: Option<(Arc<Notify>, Arc<Barrier>)>,
}
impl Y4FakeSink {
    fn mode(&self, mode: Y4Mode) {
        self.receiver.lock().unwrap().mode = mode;
    }
    fn accepted(&self) -> BTreeSet<[u8; 32]> {
        self.receiver.lock().unwrap().accepted.clone()
    }
    fn calls(&self) -> Vec<[u8; 32]> {
        self.receiver.lock().unwrap().calls.clone()
    }
}
impl SecurityExpiryAlertSink for Y4FakeSink {
    async fn publish(
        &self,
        alert: SecurityExpiryAlert,
    ) -> Result<[u8; 32], SecurityExpirySinkError> {
        assert!(alert.attempts_done() <= 8);
        if let Some((entered, barrier)) = &self.paused {
            entered.notify_one();
            barrier.wait().await;
        }
        let key = alert.idempotency_key();
        let mut receiver = self.receiver.lock().unwrap();
        receiver.calls.push(key);
        match receiver.mode {
            Y4Mode::BeforeAcceptance => Err(SecurityExpirySinkError),
            Y4Mode::WrongKey => {
                let mut wrong = key;
                wrong[0] ^= 1;
                Ok(wrong)
            }
            Y4Mode::Normal | Y4Mode::AfterAcceptance => {
                // Model an atomic durable receiver dedupe record. No message,
                // account, email or external provider is involved.
                receiver.accepted.insert(key);
                if matches!(receiver.mode, Y4Mode::AfterAcceptance) {
                    Err(SecurityExpirySinkError)
                } else {
                    Ok(key)
                }
            }
        }
    }
}
fn y4_expected_key(delivery: Uuid) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    hash.update(b"duetvault/ops/security-email-expired/idempotency/v1\0");
    hash.update(delivery.as_bytes());
    hash.finalize().into()
}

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

// Direct worker-role terminal claim: no acquired claim or dispatch authority.
async fn y3_expire_by_claim(conn: &mut PgConnection, delivery: Uuid) -> Result<u64, sqlx::Error> {
    sqlx::query("WITH instant AS MATERIALIZED (SELECT date_trunc('second',clock_timestamp()) AS at)
        UPDATE app.notification_deliveries d SET generation=d.generation+1,state_kind='expired',
        next_attempt_at=NULL,claim_id=NULL,claimed_at=NULL,claim_expires_at=NULL,
        failure_kind=NULL,failure_retry_after_seconds=NULL,terminal_at=instant.at,
        last_operation_id=$2,last_operation_kind='claim',last_operation_at=instant.at,
        last_claim_id=$3,last_eligibility_class='recipient_still_eligible',last_observed_at=instant.at,
        last_attempt=d.attempt_count,last_claim_expires_at=NULL,
        last_reclaimed_attempt=CASE WHEN d.state_kind='claimed' THEN d.attempt_count END,
        last_outcome_kind=NULL,last_failure_kind=NULL,last_failure_retry_after_seconds=NULL,
        last_jitter_seconds=NULL,last_applied_backoff_seconds=NULL,last_next_attempt_at=NULL,
        last_reason=NULL,last_attempts_done=NULL,resulting_generation=d.generation+1
        FROM instant WHERE d.delivery_id=$1")
        .bind(delivery).bind(Uuid::new_v4()).bind(Uuid::new_v4()).execute(conn).await.map(|r|r.rows_affected())
}

async fn y3_alert(delivery: Uuid) -> Option<(String, i64, bool)> {
    sqlx::query_as("SELECT alert_kind,attempts_done,consumed_at IS NOT NULL FROM app.notification_security_expiry_alerts WHERE delivery_id=$1")
      .bind(delivery).fetch_optional(&mut admin().await).await.unwrap()
}

#[tokio::test]
#[cfg_attr(not(pg17_tests), ignore = "needs PostgreSQL 17: tools/db/test_pg17.py")]
async fn y3_security_expiry_all_paths_atomic_once() {
    let sink = Y4FakeSink::default();
    let app = store().await;
    let worker = WorkerPgStore::connect(&worker_config()).await.unwrap();
    let (account, identity) = seed_login_account(&app, 100).await;
    let (pending_due, _) = pending(account, identity, 120, 60, 3).await;
    let (observe_due, _) = pending(account, identity, 120, 60, 3).await;
    let (retry_due, at, _, _) = projected_pending(&app, 4, 2, 3).await;
    let claim = claim_fixture(retry_due, at).await;
    retry_fixture(retry_due, at, claim).await;
    let (abandoned, at, _, _) = projected_pending(&app, 4, 2, 3).await;
    claim_fixture(abandoned, at).await;
    let (last, at, _, _) = projected_pending(&app, 4, 2, 1).await;
    claim_fixture(last, at).await;
    let (outcome_due, outcome_at, _, _) = projected_pending(&app, 60, 60, 3).await;
    let outcome_claim = claim_fixture(outcome_due, outcome_at).await;
    // A live claim's transient retry-after deadline exceeds its delivery age.
    sqlx::query("WITH instant AS MATERIALIZED (SELECT date_trunc('second',clock_timestamp()) AS at)
         UPDATE app.notification_deliveries SET generation=3,state_kind='expired',
         claim_id=NULL,claimed_at=NULL,claim_expires_at=NULL,terminal_at=instant.at,
         last_operation_id=$2,last_operation_kind='record_outcome',last_operation_at=instant.at,
         last_claim_id=$3,last_eligibility_class=NULL,last_observed_at=NULL,last_claim_expires_at=NULL,
         last_outcome_kind='failed',last_failure_kind='rate_limited',last_failure_retry_after_seconds=100,
         last_jitter_seconds=0,last_applied_backoff_seconds=1,last_next_attempt_at=instant.at+interval '100 seconds',resulting_generation=3
         FROM instant WHERE delivery_id=$1")
      .bind(outcome_due).bind(Uuid::new_v4()).bind(outcome_claim).execute(&mut worker_conn().await).await.unwrap();
    assert_eq!(
        y3_alert(outcome_due).await,
        Some(("security_email_expired".into(), 1, false))
    );
    // Atomic rollback: receipt visible exactly once inside the transition, absent outside after rollback.
    let mut c = worker_conn().await;
    let mut tx = c.begin().await.unwrap();
    assert_eq!(y3_expire_by_claim(&mut tx, pending_due).await.unwrap(), 1);
    let n: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM app.notification_security_expiry_alerts WHERE delivery_id=$1",
    )
    .bind(pending_due)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(n, 1);
    tx.rollback().await.unwrap();
    assert_eq!(facts(pending_due).await.0, "pending");
    assert_eq!(y3_alert(pending_due).await, None);
    assert_eq!(y3_expire_by_claim(&mut c, pending_due).await.unwrap(), 1);
    assert!(y3_expire_by_claim(&mut c, pending_due).await.is_err());
    // The final expired lease is still reserved to its existing dead-letter path.
    tokio::time::timeout(Duration::from_secs(12), async {
        while current_second().await <= at + 4 {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(y3_expire_by_claim(&mut c, retry_due).await.unwrap(), 1);
    assert_eq!(y3_expire_by_claim(&mut c, abandoned).await.unwrap(), 1);
    assert!(y3_expire_by_claim(&mut c, last).await.is_err());
    assert_eq!(facts(last).await.0, "claimed");
    assert_eq!(y3_alert(last).await, None);
    // Observe path uses the real worker API, no dispatch.
    for _ in 0..100 {
        if facts(observe_due).await.0 == "expired" {
            break;
        }
        assert!(matches!(
            worker.observe_expired_notification().await.unwrap(),
            NotificationExpiryOutcome::Expired { .. }
        ));
    }
    for (d, attempts) in [
        (pending_due, 0),
        (observe_due, 0),
        (retry_due, 1),
        (abandoned, 1),
        (outcome_due, 1),
    ] {
        assert_eq!(facts(d).await.0, "expired");
        assert_eq!(
            y3_alert(d).await,
            Some(("security_email_expired".into(), attempts, false))
        );
    }
    // Receipt is persistent, immutable except the one worker acknowledgement.
    let mut denied = worker_conn().await;
    assert!(sqlx::query("INSERT INTO app.notification_security_expiry_alerts(alert_kind,delivery_id,occurred_at,attempts_done) SELECT 'security_email_expired',delivery_id,occurred_at,attempt_count FROM app.notification_deliveries WHERE delivery_id=$1").bind(last).execute(&mut denied).await.is_err());
    assert!(sqlx::query("UPDATE app.notification_security_expiry_alerts SET attempts_done=8 WHERE delivery_id=$1").bind(pending_due).execute(&mut denied).await.is_err());
    let (one, two) = tokio::join!(
        worker.publish_security_email_expiry_alert(&sink),
        worker.publish_security_email_expiry_alert(&sink)
    );
    assert!(one.unwrap());
    assert!(two.unwrap());
    for _ in 0..500 {
        if !worker
            .publish_security_email_expiry_alert(&sink)
            .await
            .unwrap()
        {
            break;
        }
    }
    assert!(
        !worker
            .publish_security_email_expiry_alert(&sink)
            .await
            .unwrap()
    );
    for delivery in [pending_due, observe_due, retry_due, abandoned, outcome_due] {
        assert!(sink.accepted().contains(&y4_expected_key(delivery)));
    }
    for (d, attempts) in [
        (pending_due, 0),
        (observe_due, 0),
        (retry_due, 1),
        (abandoned, 1),
        (outcome_due, 1),
    ] {
        assert_eq!(
            y3_alert(d).await,
            Some(("security_email_expired".into(), attempts, true))
        );
    }
    assert!(sqlx::query("UPDATE app.notification_security_expiry_alerts SET consumed_at=NULL WHERE delivery_id=$1").bind(pending_due).execute(&mut denied).await.is_err());
    worker.close().await;
}

#[tokio::test]
#[cfg_attr(not(pg17_tests), ignore = "needs PostgreSQL 17: tools/db/test_pg17.py")]
async fn y3_security_expiry_ignores_standard_email_and_security_push() {
    let app = store().await;
    let worker = WorkerPgStore::connect(&worker_config()).await.unwrap();
    let (account, identity) = seed_login_account(&app, 100).await;
    let at = current_second().await - 120;
    let mut c = PgConnection::connect(url(APP_URL_VAR).as_str())
        .await
        .unwrap();
    let primary: Uuid = sqlx::query_scalar(
        "SELECT primary_device_id FROM app.account_device_registries WHERE account_id=$1",
    )
    .bind(account.as_uuid())
    .fetch_one(&mut c)
    .await
    .unwrap();
    let standard = Uuid::new_v4();
    let push = Uuid::new_v4();
    sqlx::query("INSERT INTO app.notification_deliveries(delivery_id,source_kind,source_operation_id,variant_kind,subkind,recipient_kind,recipient_account_id,recipient_identity_id,context_kind,context_account_id,policy_max_attempts,policy_initial_backoff_seconds,policy_max_backoff_seconds,policy_jitter_percent,policy_claim_ttl_seconds,policy_max_delivery_age_seconds,policy_terminal_retention_seconds,occurred_at,created_at,state_kind,attempt_count,next_attempt_at,generation) VALUES($1,'vault_backup',$2,'owner','backup_completed','email_identity',$3,$4,'account',$3,3,1,100,0,60,60,86400,to_timestamp($5),to_timestamp($5),'pending',0,to_timestamp($5),1)").bind(standard).bind(Uuid::new_v4()).bind(account.as_uuid()).bind(identity.as_uuid()).bind(at).execute(&mut c).await.unwrap();
    sqlx::query("INSERT INTO app.notification_deliveries(delivery_id,source_kind,source_operation_id,kind_otp_purpose,kind_otp_suppressed_burns,recipient_kind,recipient_account_id,recipient_device_id,context_kind,context_account_id,policy_max_attempts,policy_initial_backoff_seconds,policy_max_backoff_seconds,policy_jitter_percent,policy_claim_ttl_seconds,policy_max_delivery_age_seconds,policy_terminal_retention_seconds,occurred_at,created_at,state_kind,attempt_count,next_attempt_at,generation) VALUES($1,'otp_attempt',$2,'sign_in',0,'push_device',$3,$4,'account',$3,3,1,100,0,60,60,86400,to_timestamp($5),to_timestamp($5),'pending',0,to_timestamp($5),1)").bind(push).bind(Uuid::new_v4()).bind(account.as_uuid()).bind(primary).bind(at).execute(&mut c).await.unwrap();
    for d in [standard, push] {
        assert!(
            y3_expire_by_claim(&mut worker_conn().await, d)
                .await
                .is_err()
        );
        assert_eq!(facts(d).await.0, "pending");
    }
    for _ in 0..100 {
        if facts(standard).await.0 == "expired" && facts(push).await.0 == "expired" {
            break;
        }
        assert!(matches!(
            worker.observe_expired_notification().await.unwrap(),
            NotificationExpiryOutcome::Expired { .. }
        ));
    }
    for d in [standard, push] {
        assert_eq!(facts(d).await.0, "expired");
        assert_eq!(y3_alert(d).await, None);
    }
    worker.close().await;
}

fn y3_guard_code<T>(result: Result<T, sqlx::Error>) -> Option<String> {
    result.err().and_then(|e| {
        e.as_database_error()
            .and_then(|d| d.code().map(|v| v.into_owned()))
    })
}

/// Raw app/worker transaction controls also run against disposable function
/// mutants without passing through the readiness fingerprint check.
#[tokio::test]
#[cfg_attr(not(pg17_tests), ignore = "needs PostgreSQL 17: tools/db/test_pg17.py")]
async fn y3_security_expiry_raw_guard_and_deferred_witness() {
    let app = store().await;
    let (a, i) = seed_login_account(&app, 100).await;
    let (d, _) = pending(a, i, 120, 60, 3).await;
    let (future, _) = pending(a, i, 0, 1000, 3).await;
    let mut c = worker_conn().await;
    assert_eq!(
        y3_guard_code(y3_expire_by_claim(&mut c, future).await).as_deref(),
        Some("55000"),
        "expiry age fence"
    );
    assert_eq!(
        y3_expire_by_claim(&mut c, d).await.ok(),
        Some(1),
        "aged security email claim terminal"
    );
    assert_eq!(
        y3_alert(d).await,
        Some(("security_email_expired".into(), 0, false)),
        "exact outbox alert"
    );
    let replay=sqlx::query("INSERT INTO app.notification_security_expiry_alerts(alert_kind,delivery_id,occurred_at,attempts_done) SELECT 'security_email_expired',delivery_id,terminal_at,attempt_count FROM app.notification_deliveries WHERE delivery_id=$1").bind(d).execute(&mut c).await;
    assert_eq!(
        y3_guard_code(replay).as_deref(),
        Some("55000"),
        "raw insert rejected by nested provenance guard, not just unique"
    );
    let future_ack=sqlx::query("UPDATE app.notification_security_expiry_alerts SET consumed_at=clock_timestamp()+interval '60 seconds' WHERE delivery_id=$1").bind(d).execute(&mut c).await;
    assert_eq!(
        y3_guard_code(future_ack).as_deref(),
        Some("55000"),
        "future consume timestamp rejected"
    );
    assert_eq!(sqlx::query("UPDATE app.notification_security_expiry_alerts SET consumed_at=clock_timestamp() WHERE delivery_id=$1").bind(d).execute(&mut c).await.ok().map(|r|r.rows_affected()),Some(1),"first worker ack accepted");
    let repeated=sqlx::query("UPDATE app.notification_security_expiry_alerts SET consumed_at=clock_timestamp() WHERE delivery_id=$1").bind(d).execute(&mut c).await;
    assert_eq!(
        y3_guard_code(repeated).as_deref(),
        Some("55000"),
        "second direct acknowledgement rejected"
    );
    // Independently verify deferred commit protection against a missing
    // receipt. This DDL is rollback-only on the owned synthetic cluster.
    let (missing, _) = pending(a, i, 120, 60, 3).await;
    let mut root = admin().await;
    let mut tx = root.begin().await.unwrap();
    sqlx::query("ALTER TABLE app.notification_deliveries DISABLE TRIGGER trg_notification_security_expiry_alert").execute(&mut *tx).await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_worker")
        .execute(&mut *tx)
        .await
        .unwrap();
    assert_eq!(
        y3_expire_by_claim(&mut tx, missing).await.ok(),
        Some(1),
        "head transition without outbox reaches deferred boundary"
    );
    let result = sqlx::query("SET CONSTRAINTS ALL IMMEDIATE")
        .execute(&mut *tx)
        .await;
    assert_eq!(
        y3_guard_code(result).as_deref(),
        Some("55000"),
        "deferred exact alert witness"
    );
    tx.rollback().await.unwrap();
    assert_eq!(facts(missing).await.0, "pending");
    assert_eq!(y3_alert(missing).await, None);
    // Settle the test row rather than leave a due row for another test.
    assert_eq!(y3_expire_by_claim(&mut c, missing).await.ok(), Some(1));
}

#[tokio::test]
#[cfg_attr(not(pg17_tests), ignore = "needs PostgreSQL 17: tools/db/test_pg17.py")]
async fn y3_security_expiry_consume_race_one_receipt() {
    let sink = Y4FakeSink::default();
    let app = store().await;
    let worker = WorkerPgStore::connect(&worker_config()).await.unwrap();
    // Same full-suite lane may contain earlier synthetic alerts; drain them first.
    for _ in 0..500 {
        if !worker
            .publish_security_email_expiry_alert(&sink)
            .await
            .unwrap()
        {
            break;
        }
    }
    assert!(
        !worker
            .publish_security_email_expiry_alert(&sink)
            .await
            .unwrap()
    );
    let (a, i) = seed_login_account(&app, 100).await;
    let (d, _) = pending(a, i, 120, 60, 3).await;
    assert_eq!(
        y3_expire_by_claim(&mut worker_conn().await, d)
            .await
            .unwrap(),
        1
    );
    let mut c = worker_conn().await;
    let mut tx = c.begin().await.unwrap();
    sqlx::query("SELECT delivery_id FROM app.notification_security_expiry_alerts WHERE delivery_id=$1 FOR UPDATE").bind(d).fetch_one(&mut *tx).await.unwrap();
    assert!(
        !worker
            .publish_security_email_expiry_alert(&sink)
            .await
            .unwrap()
    );
    assert_eq!(
        y3_alert(d).await,
        Some(("security_email_expired".into(), 0, false))
    );
    tx.rollback().await.unwrap();
    let entered = Arc::new(Notify::new());
    let racing = Y4FakeSink {
        receiver: Arc::default(),
        paused: Some((entered.clone(), Arc::new(Barrier::new(2)))),
    };
    let (x, y) = tokio::join!(worker.publish_security_email_expiry_alert(&racing), async {
        entered.notified().await;
        worker.publish_security_email_expiry_alert(&racing).await
    });
    assert_eq!(racing.calls(), vec![y4_expected_key(d); 2]);
    assert_eq!(racing.accepted(), BTreeSet::from([y4_expected_key(d)]));
    assert_ne!(
        x.unwrap(),
        y.unwrap(),
        "exactly one worker consumes one receipt"
    );
    worker.close().await;
    let reopened = WorkerPgStore::connect(&worker_config()).await.unwrap();
    assert!(
        !reopened
            .publish_security_email_expiry_alert(&sink)
            .await
            .unwrap()
    );
    assert_eq!(
        y3_alert(d).await,
        Some(("security_email_expired".into(), 0, true))
    );
    reopened.close().await;
}

// Baseline red: composing the existing consume API with a failed publication
// cannot preserve the pending alert. The intended adapter must publish first.
async fn y4_dispatch_unavailable_sink(worker: &WorkerPgStore) -> Result<(), StoreError> {
    let sink = Y4FakeSink::default();
    sink.mode(Y4Mode::BeforeAcceptance);
    worker
        .publish_security_email_expiry_alert(&sink)
        .await
        .map(|_| ())
}

#[tokio::test]
#[cfg_attr(not(pg17_tests), ignore = "needs PostgreSQL 17: tools/db/test_pg17.py")]
async fn y4_security_expiry_failure_never_acknowledges() {
    let drain = Y4FakeSink::default();
    let app = store().await;
    let worker = WorkerPgStore::connect(&worker_config()).await.unwrap();
    // Only synthetic alerts already committed by this fixture lane.
    for _ in 0..500 {
        if !worker
            .publish_security_email_expiry_alert(&drain)
            .await
            .unwrap()
        {
            break;
        }
    }
    assert!(
        !worker
            .publish_security_email_expiry_alert(&drain)
            .await
            .unwrap()
    );
    let sink = Y4FakeSink::default();
    let (account, identity) = seed_login_account(&app, 100).await;
    let (delivery, _) = pending(account, identity, 120, 60, 3).await;
    assert_eq!(
        y3_expire_by_claim(&mut worker_conn().await, delivery)
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        y3_alert(delivery).await,
        Some(("security_email_expired".into(), 0, false))
    );
    assert_eq!(
        y4_dispatch_unavailable_sink(&worker).await,
        Err(StoreError::Unavailable)
    );
    assert_eq!(
        y3_alert(delivery).await,
        Some(("security_email_expired".into(), 0, false)),
        "failed receiver must leave the committed alert pending"
    );
    sink.mode(Y4Mode::WrongKey);
    assert_eq!(
        worker.publish_security_email_expiry_alert(&sink).await,
        Err(StoreError::Unavailable)
    );
    assert!(sink.accepted().is_empty());
    assert_eq!(
        y3_alert(delivery).await,
        Some(("security_email_expired".into(), 0, false))
    );
    sink.mode(Y4Mode::Normal);
    assert!(
        worker
            .publish_security_email_expiry_alert(&sink)
            .await
            .unwrap()
    );
    assert_eq!(
        y3_alert(delivery).await,
        Some(("security_email_expired".into(), 0, true))
    );
    assert_eq!(sink.accepted(), BTreeSet::from([y4_expected_key(delivery)]));
    worker.close().await;
}

#[tokio::test]
#[cfg_attr(not(pg17_tests), ignore = "needs PostgreSQL 17: tools/db/test_pg17.py")]
async fn y4_security_expiry_lost_receiver_reply_retries_same_key() {
    let app = store().await;
    let worker = WorkerPgStore::connect(&worker_config()).await.unwrap();
    let drain = Y4FakeSink::default();
    for _ in 0..500 {
        if !worker
            .publish_security_email_expiry_alert(&drain)
            .await
            .unwrap()
        {
            break;
        }
    }
    assert!(
        !worker
            .publish_security_email_expiry_alert(&drain)
            .await
            .unwrap()
    );
    let (account, identity) = seed_login_account(&app, 100).await;
    let (delivery, _) = pending(account, identity, 120, 60, 3).await;
    assert_eq!(
        y3_expire_by_claim(&mut worker_conn().await, delivery)
            .await
            .unwrap(),
        1
    );
    let sink = Y4FakeSink::default();
    sink.mode(Y4Mode::AfterAcceptance);
    assert_eq!(
        worker.publish_security_email_expiry_alert(&sink).await,
        Err(StoreError::Unavailable)
    );
    assert_eq!(sink.accepted(), BTreeSet::from([y4_expected_key(delivery)]));
    assert_eq!(
        y3_alert(delivery).await,
        Some(("security_email_expired".into(), 0, false))
    );
    worker.close().await;
    // New worker, same durable receiver. Retry same key, one visible alert.
    let reopened = WorkerPgStore::connect(&worker_config()).await.unwrap();
    sink.mode(Y4Mode::Normal);
    assert!(
        reopened
            .publish_security_email_expiry_alert(&sink)
            .await
            .unwrap()
    );
    assert_eq!(sink.calls(), vec![y4_expected_key(delivery); 2]);
    assert_eq!(sink.accepted(), BTreeSet::from([y4_expected_key(delivery)]));
    assert_eq!(
        y3_alert(delivery).await,
        Some(("security_email_expired".into(), 0, true))
    );
    assert!(
        !reopened
            .publish_security_email_expiry_alert(&sink)
            .await
            .unwrap()
    );
    assert_eq!(sink.calls().len(), 2);
    reopened.close().await;
}

#[tokio::test]
#[cfg_attr(not(pg17_tests), ignore = "needs PostgreSQL 17: tools/db/test_pg17.py")]
async fn y4_security_expiry_ack_lock_timeout_retries_same_key() {
    let app = store().await;
    let worker = WorkerPgStore::connect(&worker_config()).await.unwrap();
    let drain = Y4FakeSink::default();
    for _ in 0..500 {
        if !worker
            .publish_security_email_expiry_alert(&drain)
            .await
            .unwrap()
        {
            break;
        }
    }
    assert!(
        !worker
            .publish_security_email_expiry_alert(&drain)
            .await
            .unwrap()
    );
    let (account, identity) = seed_login_account(&app, 100).await;
    let (delivery, _) = pending(account, identity, 120, 60, 3).await;
    assert_eq!(
        y3_expire_by_claim(&mut worker_conn().await, delivery)
            .await
            .unwrap(),
        1
    );
    let entered = Arc::new(Notify::new());
    let barrier = Arc::new(Barrier::new(2));
    let sink = Y4FakeSink {
        receiver: Arc::default(),
        paused: Some((entered.clone(), barrier.clone())),
    };
    // The receiver starting while the row remains pending proves no ACK has
    // happened yet. Acquire an independent lock before allowing acceptance;
    // leave it held until the strictly bounded acknowledgement attempt fails.
    let mut connection = worker_conn().await;
    let (outcome, held) = tokio::join!(worker.publish_security_email_expiry_alert(&sink), async {
        tokio::time::timeout(Duration::from_secs(5), entered.notified())
            .await
            .unwrap();
        assert_eq!(
            y3_alert(delivery).await,
            Some(("security_email_expired".into(), 0, false))
        );
        let mut tx = connection.begin().await.unwrap();
        sqlx::query("SELECT delivery_id FROM app.notification_security_expiry_alerts WHERE delivery_id=$1 FOR UPDATE NOWAIT")
            .bind(delivery).fetch_one(&mut *tx).await.unwrap();
        barrier.wait().await;
        tx
    });
    // The server's 3s lock_timeout precedes the client's 8s bound. Preserve
    // the sanitized SQLSTATE rather than treating the receiver ACK as success.
    assert!(matches!(outcome, Err(StoreError::Rejected(state)) if state.as_str() == "55P03"));
    assert_eq!(sink.accepted(), BTreeSet::from([y4_expected_key(delivery)]));
    held.rollback().await.unwrap();
    worker.close().await;
    assert_eq!(
        y3_alert(delivery).await,
        Some(("security_email_expired".into(), 0, false))
    );
    let reopened = WorkerPgStore::connect(&worker_config()).await.unwrap();
    let resumed = Y4FakeSink {
        receiver: sink.receiver.clone(),
        paused: None,
    };
    assert!(
        reopened
            .publish_security_email_expiry_alert(&resumed)
            .await
            .unwrap()
    );
    assert_eq!(resumed.calls(), vec![y4_expected_key(delivery); 2]);
    assert_eq!(
        resumed.accepted(),
        BTreeSet::from([y4_expected_key(delivery)])
    );
    assert_eq!(
        y3_alert(delivery).await,
        Some(("security_email_expired".into(), 0, true))
    );
    reopened.close().await;
}
