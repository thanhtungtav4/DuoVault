//! Actual app/worker roles and real PostgreSQL 17 races. No product claim API.
use super::otp_effects::fixture_apply_authority;
use super::otp_write::seed_login_account;
use super::worker_expiry::{
    claim_with_fence, current_second, pending, projected_pending, worker_conn,
};
use super::*;

fn denied(error: sqlx::Error) {
    assert_eq!(
        error.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("55000")
    );
}

async fn queue(delivery: Uuid) -> (String, i64, Option<i64>) {
    sqlx::query_as("SELECT state_kind,generation,last_claim_projection_version FROM app.notification_deliveries WHERE delivery_id=$1")
        .bind(delivery).fetch_one(&mut admin().await).await.unwrap()
}

async fn projection(delivery: Uuid) -> (bool, i64) {
    sqlx::query_as("SELECT eligible,version FROM app.notification_eligibility WHERE delivery_id=$1")
        .bind(delivery)
        .fetch_one(&mut admin().await)
        .await
        .unwrap()
}

async fn app_conn() -> PgConnection {
    PgConnection::connect(url(APP_URL_VAR).as_str())
        .await
        .map_err(|_| "app connection")
        .unwrap()
}

async fn wait_blocked(pid: i32) {
    let mut observer = admin().await;
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let blocked: bool = sqlx::query_scalar("SELECT cardinality(pg_blocking_pids($1))>0")
                .bind(pid)
                .fetch_one(&mut observer)
                .await
                .unwrap();
            if blocked {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("actual lock wait");
}

#[tokio::test]
#[cfg_attr(not(pg17_tests), ignore = "needs PostgreSQL 17: tools/db/test_pg17.py")]
async fn direct_claim_fence_requires_current_authority_and_preserves_version() {
    let store = store().await;
    let (account, identity) = seed_login_account(&store, 100).await;
    let (orphan, at) = pending(account, identity, 0, 3600, 3).await;
    let mut worker = worker_conn().await;
    denied(
        claim_with_fence(&mut worker, orphan, at, Some(1))
            .await
            .unwrap_err(),
    );
    assert_eq!(queue(orphan).await, ("pending".into(), 1, None));
    let (delivery, at, _, _) = projected_pending(&store, 3600, 60, 3).await;
    for version in [None, Some(2)] {
        denied(
            claim_with_fence(&mut worker, delivery, at, version)
                .await
                .unwrap_err(),
        );
        assert_eq!(queue(delivery).await, ("pending".into(), 1, None));
    }
    for isolation in ["REPEATABLE READ", "SERIALIZABLE"] {
        let mut tx = worker.begin().await.unwrap();
        sqlx::query(&format!("SET TRANSACTION ISOLATION LEVEL {isolation}"))
            .execute(&mut *tx)
            .await
            .unwrap();
        denied(
            claim_with_fence(&mut tx, delivery, at, Some(1))
                .await
                .unwrap_err(),
        );
        tx.rollback().await.unwrap();
        assert_eq!(queue(delivery).await, ("pending".into(), 1, None));
    }
    let claim = claim_with_fence(&mut worker, delivery, at, Some(1))
        .await
        .unwrap();
    assert_eq!(queue(delivery).await, ("claimed".into(), 2, Some(1)));
    // A fully valid, still-live old outcome is refused only when it tries
    // to rewrite the stored version; preserving the last fence is allowed.
    let at = current_second().await;
    let sql="UPDATE app.notification_deliveries SET generation=3,state_kind='retry_scheduled',
        claim_id=NULL,claimed_at=NULL,claim_expires_at=NULL,next_attempt_at=to_timestamp($2)+interval '1 second',
        failure_kind='transient_provider',last_operation_id=$3,last_operation_kind='record_outcome',
        last_operation_at=to_timestamp($2),last_claim_id=$4,last_eligibility_class=NULL,
        last_observed_at=NULL,last_claim_expires_at=NULL,last_outcome_kind='failed',
        last_failure_kind='transient_provider',last_jitter_seconds=0,last_applied_backoff_seconds=1,
        last_next_attempt_at=to_timestamp($2)+interval '1 second',resulting_generation=3,
        last_claim_projection_version=$5 WHERE delivery_id=$1";
    denied(
        sqlx::query(sql)
            .bind(delivery)
            .bind(at)
            .bind(Uuid::new_v4())
            .bind(claim)
            .bind(None::<i64>)
            .execute(&mut worker)
            .await
            .unwrap_err(),
    );
    assert_eq!(queue(delivery).await, ("claimed".into(), 2, Some(1)));
    sqlx::query(sql)
        .bind(delivery)
        .bind(at)
        .bind(Uuid::new_v4())
        .bind(claim)
        .bind(1_i64)
        .execute(&mut worker)
        .await
        .unwrap();
    assert_eq!(
        queue(delivery).await,
        ("retry_scheduled".into(), 3, Some(1))
    );
}

#[tokio::test]
#[cfg_attr(not(pg17_tests), ignore = "needs PostgreSQL 17: tools/db/test_pg17.py")]
async fn direct_claim_fence_source_first_uses_fresh_version_after_wait() {
    let store = store().await;
    let (delivery, _, account, identity) = projected_pending(&store, 3600, 60, 3).await;
    let mut source = app_conn().await;
    let mut change = source.begin().await.unwrap();
    fixture_apply_authority(&mut change, account, identity, "email").await;
    assert_eq!(projection(delivery).await, (true, 1));
    let mut worker = worker_conn().await;
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut worker)
        .await
        .unwrap();
    sqlx::query("SET statement_timeout='15s'")
        .execute(&mut worker)
        .await
        .unwrap();
    let at = current_second().await;
    let pending_claim =
        tokio::spawn(async move { claim_with_fence(&mut worker, delivery, at, Some(1)).await });
    wait_blocked(pid).await;
    change.commit().await.unwrap();
    denied(pending_claim.await.unwrap().unwrap_err());
    assert_eq!(projection(delivery).await, (false, 2));
    assert_eq!(queue(delivery).await, ("pending".into(), 1, None));
}

#[tokio::test]
#[cfg_attr(not(pg17_tests), ignore = "needs PostgreSQL 17: tools/db/test_pg17.py")]
async fn direct_claim_fence_claim_first_becomes_stale_and_cannot_reclaim() {
    let store = store().await;
    let (delivery, at, account, identity) = projected_pending(&store, 3600, 2, 3).await;
    let mut worker = worker_conn().await;
    let mut claim_tx = worker.begin().await.unwrap();
    claim_with_fence(&mut claim_tx, delivery, at, Some(1))
        .await
        .unwrap();
    assert_eq!(queue(delivery).await, ("pending".into(), 1, None));
    let mut source = app_conn().await;
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut source)
        .await
        .unwrap();
    sqlx::query("SET statement_timeout='15s'")
        .execute(&mut source)
        .await
        .unwrap();
    let pending_change = tokio::spawn(async move {
        let mut change = source.begin().await.unwrap();
        fixture_apply_authority(&mut change, account, identity, "close").await;
        change.commit().await.unwrap();
    });
    wait_blocked(pid).await;
    claim_tx.commit().await.unwrap();
    pending_change.await.unwrap();
    assert_eq!(queue(delivery).await, ("claimed".into(), 2, Some(1)));
    assert_eq!(projection(delivery).await, (false, 2));
    tokio::time::timeout(Duration::from_secs(10), async {
        while current_second().await < at + 2 {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("real half-open lease expiry");
    let sql = "WITH instant AS MATERIALIZED (SELECT date_trunc('second',clock_timestamp()) AS at) UPDATE app.notification_deliveries d SET generation=3,attempt_count=2,claim_id=$2,claimed_at=instant.at,claim_expires_at=instant.at+d.policy_claim_ttl_seconds*interval '1 second',last_operation_kind='claim',last_operation_id=$3,last_operation_at=instant.at,last_claim_id=$2,last_observed_at=instant.at,last_attempt=2,last_claim_expires_at=instant.at+d.policy_claim_ttl_seconds*interval '1 second',last_reclaimed_attempt=1,resulting_generation=3,last_claim_projection_version=$4 FROM instant WHERE delivery_id=$1";
    for version in [1_i64, 2] {
        denied(
            sqlx::query(sql)
                .bind(delivery)
                .bind(Uuid::new_v4())
                .bind(Uuid::new_v4())
                .bind(version)
                .execute(&mut worker)
                .await
                .unwrap_err(),
        );
        assert_eq!(queue(delivery).await, ("claimed".into(), 2, Some(1)));
    }
}
