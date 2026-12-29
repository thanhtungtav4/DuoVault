//! Disposable PG17 integration of the separate local queue worker role.
use super::*;
use duovault_postgres::{
    WorkerConfigError, WorkerConnectError, WorkerDatabaseConfig, WorkerPgStore,
};

pub(super) const WORKER_URL_VAR: &str = "DUETVAULT_TEST_PG17_WORKER_URL";

pub(super) fn worker_config() -> WorkerDatabaseConfig {
    WorkerDatabaseConfig::from_url(url(WORKER_URL_VAR).as_str()).unwrap()
}

#[tokio::test]
#[cfg_attr(not(pg17_tests), ignore = "needs PostgreSQL 17: tools/db/test_pg17.py")]
async fn actual_worker_role_ready_and_app_worker_cross_refused() {
    let config = worker_config();
    let worker = WorkerPgStore::connect(&config).await.unwrap();
    assert_eq!(worker.check_ready().await, Ok(()));
    assert_eq!(
        WorkerDatabaseConfig::from_url(url(APP_URL_VAR).as_str()).unwrap_err(),
        WorkerConfigError::TargetRefused
    );
    assert_eq!(
        PgStore::connect(&DatabaseConfig::from_url(url(WORKER_URL_VAR).as_str()).unwrap())
            .await
            .unwrap_err(),
        ConnectError::Role(RoleRefusal::UnexpectedRole)
    );
    worker.close().await;
    assert_eq!(worker.check_ready().await, Err(NotReady::Unavailable));
}

#[tokio::test]
#[cfg_attr(not(pg17_tests), ignore = "needs PostgreSQL 17: tools/db/test_pg17.py")]
async fn worker_role_cannot_read_app_or_migration_tables_or_create_rows() {
    // Test only: the product WorkerPgStore intentionally exposes no generic SQL.
    let mut conn = PgConnection::connect(url(WORKER_URL_VAR).as_str())
        .await
        .map_err(|_| "worker connection")
        .unwrap();
    for query in [
        "SELECT count(*) FROM app.notification_deliveries",
        "SELECT count(*) FROM app.outbox_events",
        "SELECT count(*) FROM app.notification_delivery_undeleted_refs",
        "SELECT count(*) FROM app.notification_eligibility",
    ] {
        let _: i64 = sqlx::query_scalar(query)
            .fetch_one(&mut conn)
            .await
            .unwrap();
    }
    // Empty set: exercise granted update without synthesizing work.
    assert_eq!(
        sqlx::query("UPDATE app.notification_deliveries SET generation=generation WHERE false")
            .execute(&mut conn)
            .await
            .unwrap()
            .rows_affected(),
        0
    );
    for query in [
        "SELECT count(*) FROM app.accounts",
        "SELECT count(*) FROM app.account_email_changes",
        "SELECT count(*) FROM app.account_closures",
        "SELECT count(*) FROM app.account_otp_defences",
        "SELECT count(*) FROM app.otp_login_requests",
        "DELETE FROM app.otp_login_requests WHERE false",
        "SELECT count(*) FROM app.auth_rate_limits",
        "DELETE FROM app.auth_rate_limits WHERE false",
        "SELECT count(*) FROM app.account_otp_defence_refs",
        "SELECT count(*) FROM app.account_audit_log_entries",
        "SELECT delivery_id FROM app.notification_eligibility FOR SHARE",
        "UPDATE app.notification_eligibility SET eligible=false WHERE false",
        "INSERT INTO app.notification_eligibility DEFAULT VALUES",
        "DELETE FROM app.notification_eligibility WHERE false",
        "SELECT count(*) FROM migration.applied_migrations",
        "INSERT INTO app.notification_deliveries DEFAULT VALUES",
        "DELETE FROM app.notification_deliveries WHERE false",
        "CREATE TABLE app.fake_worker_test (n int)",
    ] {
        let error = sqlx::query(query).execute(&mut conn).await.unwrap_err();
        assert_eq!(
            error.as_database_error().and_then(|e| e.code()).as_deref(),
            Some("42501")
        );
    }
    conn.close().await.unwrap();
}

/// Readiness of the already-open pooled connection while the catalog drifts.
///
/// sqlx returns a connection to the pool from a spawned task. A check that
/// overtakes it opens a new connection, which the guard refuses until the
/// readiness budget ends: `Unavailable`, still closed but not the existing
/// connection under test. Only that outcome is retried, a bounded number of
/// times; `Ok` or any other result is returned at once.
async fn existing_pool_readiness(worker: &WorkerPgStore) -> Result<(), NotReady> {
    let mut readiness = worker.check_ready().await;
    for _ in 0..2 {
        if readiness != Err(NotReady::Unavailable) {
            break;
        }
        readiness = worker.check_ready().await;
    }
    readiness
}

#[tokio::test]
#[cfg_attr(not(pg17_tests), ignore = "needs PostgreSQL 17: tools/db/test_pg17.py")]
async fn worker_startup_and_existing_pool_fail_closed_on_role_or_acl_drift() {
    let config = worker_config();
    let worker = WorkerPgStore::connect(&config).await.unwrap();
    assert_eq!(worker.check_ready().await, Ok(()));
    let mut root = admin().await;

    // Disposable catalog drift only, restored before assertions.
    sqlx::query("ALTER ROLE duetvault_worker BYPASSRLS")
        .execute(&mut root)
        .await
        .unwrap();
    let readiness = existing_pool_readiness(&worker).await;
    let startup = WorkerPgStore::connect(&config).await.unwrap_err();
    sqlx::query("ALTER ROLE duetvault_worker NOBYPASSRLS")
        .execute(&mut root)
        .await
        .unwrap();
    assert_eq!(readiness, Err(NotReady::SchemaMismatch));
    assert_eq!(startup, WorkerConnectError::Role(RoleRefusal::BypassRls));
    assert_eq!(worker.check_ready().await, Ok(()));

    sqlx::query("GRANT UPDATE(eligible) ON app.notification_eligibility TO duetvault_worker")
        .execute(&mut root)
        .await
        .unwrap();
    let projection_drift = existing_pool_readiness(&worker).await;
    let projection_startup = WorkerPgStore::connect(&config).await;
    sqlx::query("REVOKE UPDATE(eligible) ON app.notification_eligibility FROM duetvault_worker")
        .execute(&mut root)
        .await
        .unwrap();
    assert_eq!(projection_drift, Err(NotReady::SchemaMismatch));
    assert_eq!(
        projection_startup.unwrap_err(),
        WorkerConnectError::Schema(NotReady::SchemaMismatch)
    );
    assert_eq!(worker.check_ready().await, Ok(()));

    sqlx::query("GRANT SELECT ON app.accounts TO duetvault_worker")
        .execute(&mut root)
        .await
        .unwrap();
    let readiness = existing_pool_readiness(&worker).await;
    let startup = WorkerPgStore::connect(&config).await.unwrap_err();
    sqlx::query("REVOKE SELECT ON app.accounts FROM duetvault_worker")
        .execute(&mut root)
        .await
        .unwrap();
    assert_eq!(readiness, Err(NotReady::SchemaMismatch));
    assert_eq!(
        startup,
        WorkerConnectError::Schema(NotReady::SchemaMismatch)
    );
    assert_eq!(worker.check_ready().await, Ok(()));

    sqlx::query("GRANT duetvault_app TO duetvault_worker")
        .execute(&mut root)
        .await
        .unwrap();
    let readiness = existing_pool_readiness(&worker).await;
    let startup = WorkerPgStore::connect(&config).await.unwrap_err();
    sqlx::query("REVOKE duetvault_app FROM duetvault_worker")
        .execute(&mut root)
        .await
        .unwrap();
    assert_eq!(readiness, Err(NotReady::SchemaMismatch));
    assert_eq!(startup, WorkerConnectError::Role(RoleRefusal::RoleMember));
    assert_eq!(worker.check_ready().await, Ok(()));
    worker.close().await;
}
