//! Test tích hợp trên PostgreSQL 17 thật, đã áp đủ chuỗi migration.
//!
//! Chạy qua `python3 backend/postgres/tests/run_pg17.py --bindir …`: script
//! dựng cụm tạm, áp migration và đặt hai biến môi trường. Thiếu biến lúc
//! build thì mọi test ở đây hiện là `ignored` (xem `build.rs`).
#![allow(clippy::unwrap_used)]

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use duovault_domain::ids::AccountId;
use duovault_domain::invite::UnixSeconds;
use duovault_domain::operation_ledger::{
    AccountOperationLedger, AccountOperationLedgerPolicy, OperationIntentFingerprint,
};
use duovault_postgres::{
    ConnectError, DatabaseConfig, EXPECTED_SCHEMA_SHA256, LedgerGenesisOutcome, NotReady, PgStore,
    RoleRefusal, StoreError,
};
use duovault_runtime::{Router, ServiceInfo, with_ready};
use sqlx::{Connection, Executor, PgConnection};
use tower::ServiceExt;
use url::Url;
use uuid::Uuid;

#[path = "pg17/claim_fence.rs"]
mod claim_fence;

#[path = "pg17/worker_expiry.rs"]
mod worker_expiry;

#[path = "pg17/worker_store.rs"]
mod worker_store;

#[path = "pg17/otp_effects.rs"]
mod otp_effects;

#[path = "pg17/otp_write.rs"]
mod otp_write;

#[path = "pg17/relay_admission.rs"]
mod relay_admission;

#[cfg(pg17_tests)]
#[path = "pg17/device_registry.rs"]
mod device_registry;

#[cfg(pg17_tests)]
#[path = "pg17/space_fixture.rs"]
mod space_fixture;
#[cfg(pg17_tests)]
#[path = "pg17/space_read_fixture.rs"]
mod space_read_fixture;
#[cfg(pg17_tests)]
#[path = "pg17/space_upload_fixture.rs"]
mod space_upload_fixture;

#[cfg(pg17_tests)]
#[path = "pg17/space_item_deletion_fixture.rs"]
mod space_item_deletion_fixture;

#[cfg(pg17_tests)]
#[path = "pg17/space_lifecycle_fixture.rs"]
mod space_lifecycle_fixture;

#[cfg(pg17_tests)]
#[path = "pg17/space_expiry_extension_guard_fixture.rs"]
mod space_expiry_extension_guard_fixture;

#[cfg(pg17_tests)]
#[path = "pg17/space_extension_fixture.rs"]
mod space_extension_fixture;

#[cfg(pg17_tests)]
#[path = "pg17/space_transfer_fixture.rs"]
mod space_transfer_fixture;

#[cfg(all(unix, pg17_tests))]
#[path = "pg17/space_transfer_clock_fixture.rs"]
mod space_transfer_clock_fixture;

#[cfg(pg17_tests)]
#[path = "pg17/space_upload_fence_fixture.rs"]
mod space_upload_fence_fixture;

const ADMIN_URL_VAR: &str = "DUETVAULT_TEST_PG17_ADMIN_URL";
const APP_URL_VAR: &str = "DUETVAULT_TEST_PG17_APP_URL";

/// Lỗi thay vì bỏ qua: tới được đây nghĩa là test đã được yêu cầu chạy.
fn url(var: &str) -> Url {
    let value = std::env::var(var).unwrap_or_else(|_| panic!("{var} must be set"));
    Url::parse(&value).unwrap_or_else(|_| panic!("{var} must be a URL"))
}

fn config(url: &Url) -> DatabaseConfig {
    DatabaseConfig::from_url(url.as_str()).unwrap()
}

async fn admin() -> PgConnection {
    PgConnection::connect(url(ADMIN_URL_VAR).as_str())
        .await
        .map_err(|_| "admin connection")
        .unwrap()
}

async fn store() -> PgStore {
    PgStore::connect(&config(&url(APP_URL_VAR))).await.unwrap()
}

fn now() -> i64 {
    let elapsed = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    i64::try_from(elapsed.as_secs()).unwrap()
}

/// The observer takes any due Space, lowest ID first. Earlier tests in the same
/// database leave Spaces that become due later, so observe all of them, then
/// let the caller check its own Space. Bounded: an observer that reports work
/// without settling it must fail here instead of hanging the suite.
#[cfg(pg17_tests)]
async fn observe_every_due_space(pg: &duovault_postgres::PgStore) {
    for _ in 0..1_000 {
        if !pg.observe_due_fake_space_expiry().await.unwrap() {
            return;
        }
    }
    panic!("expiry observer never drained the due Spaces");
}

// Positive verifier fixture assertions must use the same DB clock that the
// real adapter checks. Never use the synthetic host-ahead regression hint
// as authority, and never adjust system or database time.
#[cfg(pg17_tests)]
async fn fixture_positive_proof_at(host_ahead_for_regression: Option<i64>) -> UnixSeconds {
    let db: i64 = sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
        .fetch_one(&mut admin().await)
        .await
        .unwrap();
    if let Some(ahead) = host_ahead_for_regression {
        // The controlled hint proves the regression is a future host sample,
        // but the proof is observed on the authoritative DB clock.
        assert!(db.checked_add(ahead).is_some_and(|host| host > db));
    }
    UnixSeconds::new(db)
}

fn ledger(account: AccountId, operation: Uuid, fingerprint: u8, at: i64) -> AccountOperationLedger {
    AccountOperationLedger::create_genesis(
        account,
        AccountOperationLedgerPolicy {
            max_tracked_entries: 200_000,
        },
        operation,
        OperationIntentFingerprint::from_bytes([fingerprint; 32]),
        UnixSeconds::new(at),
    )
    .unwrap()
    .0
}

/// (tài khoản, đầu sổ, mục) đang có, đọc bằng admin.
async fn row_counts(account: AccountId) -> (i64, i64, i64) {
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM app.accounts WHERE account_id = $1),
            (SELECT count(*) FROM app.account_operation_ledgers WHERE account_id = $1),
            (SELECT count(*) FROM app.account_operation_ledger_entries WHERE account_id = $1)",
    )
    .bind(account.as_uuid())
    .fetch_one(&mut admin().await)
    .await
    .unwrap()
}

#[tokio::test]
#[cfg_attr(not(pg17_tests), ignore = "needs PostgreSQL 17: tests/run_pg17.py")]
async fn server_is_postgresql_17() {
    let version: String = sqlx::query_scalar("SHOW server_version_num")
        .fetch_one(&mut admin().await)
        .await
        .unwrap();
    assert!(version.starts_with("17"), "server_version_num {version}");
}

#[tokio::test]
#[cfg_attr(not(pg17_tests), ignore = "needs PostgreSQL 17: tests/run_pg17.py")]
async fn application_role_connects_and_the_migrated_schema_is_ready() {
    let store = store().await;
    // So chuỗi trước để khi nâng mức migration, lần đỏ in ra giá trị mới.
    assert_eq!(
        store.schema_fingerprint().await.as_deref(),
        Ok(EXPECTED_SCHEMA_SHA256)
    );
    assert_eq!(store.check_ready().await, Ok(()));
    store.close().await;
    assert_eq!(store.check_ready().await, Err(NotReady::Unavailable));
}

/// Đường HTTP → pool → PostgreSQL, như `duovault-app` nối trong `main`.
#[tokio::test]
#[cfg_attr(not(pg17_tests), ignore = "needs PostgreSQL 17: tests/run_pg17.py")]
async fn ready_endpoint_follows_the_database() {
    for closed in [false, true] {
        let store = store().await;
        if closed {
            store.close().await;
        }
        let info = ServiceInfo {
            name: "app",
            version: "0.0.0",
        };
        let router = with_ready(info, Router::new(), move || {
            let store = store.clone();
            async move { store.check_ready().await.is_ok() }
        });
        let response = router
            .oneshot(Request::get("/v1/ready").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let expected = if closed {
            StatusCode::SERVICE_UNAVAILABLE
        } else {
            StatusCode::OK
        };
        assert_eq!(response.status(), expected);
    }
}

#[tokio::test]
#[cfg_attr(not(pg17_tests), ignore = "needs PostgreSQL 17: tests/run_pg17.py")]
async fn application_role_cannot_read_the_migration_ledger() {
    // Lý do readiness dùng dấu vân tay catalog; nếu một migration sau cấp
    // quyền này thì nên chuyển sang đọc thẳng sổ.
    let allowed: bool = sqlx::query_scalar(
        "SELECT has_schema_privilege('duetvault_app', 'migration', 'USAGE')
            OR has_table_privilege('duetvault_app', 'migration.applied_migrations', 'SELECT')",
    )
    .fetch_one(&mut admin().await)
    .await
    .unwrap();
    assert!(!allowed);
}

#[tokio::test]
#[cfg_attr(not(pg17_tests), ignore = "needs PostgreSQL 17: tests/run_pg17.py")]
async fn startup_refuses_every_privileged_role() {
    let mut admin = admin().await;
    let admin_url = url(ADMIN_URL_VAR);
    assert_eq!(
        PgStore::connect(&config(&admin_url)).await.unwrap_err(),
        ConnectError::Role(RoleRefusal::Superuser)
    );

    // Role tạm, mật khẩu sinh ngẫu nhiên; object chỉ nằm trong schema riêng.
    let cases = [
        ("BYPASSRLS", "", RoleRefusal::BypassRls),
        ("CREATEROLE", "", RoleRefusal::Administrative),
        (
            "",
            "CREATE SCHEMA {role} AUTHORIZATION {role}",
            RoleRefusal::Owner,
        ),
        (
            "",
            "GRANT duetvault_owner TO {role}",
            RoleRefusal::RoleMember,
        ),
        ("", "", RoleRefusal::UnexpectedRole),
    ];
    for (attributes, setup, expected) in cases {
        let role = format!("t_{}", Uuid::new_v4().simple());
        let password = Uuid::new_v4().simple().to_string();
        run(
            &mut admin,
            format!("CREATE ROLE {role} LOGIN {attributes} PASSWORD '{password}'"),
        )
        .await;
        let database = admin_url.path().trim_start_matches('/');
        run(
            &mut admin,
            format!("GRANT CONNECT ON DATABASE {database} TO {role}"),
        )
        .await;
        run(&mut admin, setup.replace("{role}", &role)).await;

        let mut url = admin_url.clone();
        url.set_username(&role).unwrap();
        url.set_password(Some(&password)).unwrap();
        let result = PgStore::connect(&config(&url)).await;

        run(&mut admin, format!("DROP OWNED BY {role} CASCADE")).await;
        run(&mut admin, format!("DROP ROLE {role}")).await;
        assert_eq!(result.unwrap_err(), ConnectError::Role(expected));
    }
}

async fn run(conn: &mut PgConnection, sql: String) {
    conn.execute(sql.as_str()).await.unwrap();
}

#[tokio::test]
#[cfg_attr(not(pg17_tests), ignore = "needs PostgreSQL 17: tests/run_pg17.py")]
async fn connection_failures_are_typed_and_carry_no_secret() {
    let mut wrong = url(APP_URL_VAR);
    wrong.set_password(Some("wrong-password-value")).unwrap();
    let error = PgStore::connect(&config(&wrong)).await.unwrap_err();
    assert!(matches!(error, ConnectError::Refused(code) if code.as_str() == "28P01"));
    assert!(!format!("{error} {error:?}").contains("wrong-password-value"));

    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = closed.local_addr().unwrap().port();
    drop(closed);
    wrong.set_port(Some(port)).unwrap();
    assert_eq!(
        PgStore::connect(&config(&wrong)).await.unwrap_err(),
        ConnectError::Unreachable
    );
}

/// Database riêng, bản sao của database đã migrate (script tạo sẵn), nên đổi
/// schema ở đây không chạm các test chạy song song.
#[tokio::test]
#[cfg_attr(not(pg17_tests), ignore = "needs PostgreSQL 17: tests/run_pg17.py")]
async fn readiness_detects_every_kind_of_schema_drift() {
    let on_drift_database = |var: &str| {
        let mut url = url(var);
        let path = format!("{}_drift", url.path());
        url.set_path(&path);
        url
    };
    let store = PgStore::connect(&config(&on_drift_database(APP_URL_VAR)))
        .await
        .unwrap();
    let mut admin = PgConnection::connect(on_drift_database(ADMIN_URL_VAR).as_str())
        .await
        .unwrap();
    assert_eq!(
        store.schema_fingerprint().await.as_deref(),
        Ok(EXPECTED_SCHEMA_SHA256)
    );
    assert_eq!(store.check_ready().await, Ok(()));

    let drifts = [
        (
            "CREATE TABLE app.from_a_newer_migration (id uuid)",
            "DROP TABLE app.from_a_newer_migration",
        ),
        (
            "ALTER TABLE app.accounts ADD COLUMN extra text",
            "ALTER TABLE app.accounts DROP COLUMN extra",
        ),
        (
            "ALTER TABLE app.accounts DISABLE TRIGGER trg_accounts_guard",
            "ALTER TABLE app.accounts ENABLE TRIGGER trg_accounts_guard",
        ),
        (
            "ALTER FUNCTION app.guard_fail() SECURITY DEFINER",
            "ALTER FUNCTION app.guard_fail() SECURITY INVOKER",
        ),
        (
            "ALTER TABLE app.accounts DROP CONSTRAINT ck_accounts_generation",
            "ALTER TABLE app.accounts ADD CONSTRAINT ck_accounts_generation
                CHECK (generation BETWEEN 1 AND 1000000000)",
        ),
    ];
    for (apply, revert) in drifts {
        run(&mut admin, apply.to_owned()).await;
        assert_eq!(
            store.check_ready().await,
            Err(NotReady::SchemaMismatch),
            "{apply}"
        );
        run(&mut admin, revert.to_owned()).await;
        assert_eq!(store.check_ready().await, Ok(()), "{revert}");
    }

    // Security drift must affect actual HTTP readiness even on the same
    // already-open pool. Collect all observations before asserting, so a
    // legacy miss at the first case does not skip the later RED cases.
    let router = with_ready(
        ServiceInfo {
            name: "app",
            version: "0.0.0",
        },
        Router::new(),
        {
            let store = store.clone();
            move || {
                let store = store.clone();
                async move { store.check_ready().await.is_ok() }
            }
        },
    );
    let security_drifts = [
        (
            "GRANT UPDATE ON app.account_operation_ledger_entries TO duetvault_app",
            "REVOKE UPDATE ON app.account_operation_ledger_entries FROM duetvault_app",
        ),
        (
            "GRANT UPDATE (account_id) ON app.account_access_ticket_refs TO duetvault_app",
            "REVOKE UPDATE (account_id) ON app.account_access_ticket_refs FROM duetvault_app",
        ),
        (
            "CREATE POLICY drift_policy ON app.accounts TO duetvault_app USING (true)",
            "DROP POLICY drift_policy ON app.accounts",
        ),
        (
            "ALTER DEFAULT PRIVILEGES FOR ROLE duetvault_owner IN SCHEMA app GRANT SELECT ON TABLES TO duetvault_worker",
            "ALTER DEFAULT PRIVILEGES FOR ROLE duetvault_owner IN SCHEMA app REVOKE SELECT ON TABLES FROM duetvault_worker",
        ),
        (
            "GRANT USAGE ON SCHEMA migration TO duetvault_app",
            "REVOKE USAGE ON SCHEMA migration FROM duetvault_app",
        ),
        (
            "GRANT EXECUTE ON FUNCTION app.guard_fail() TO PUBLIC",
            "REVOKE EXECUTE ON FUNCTION app.guard_fail() FROM PUBLIC",
        ),
        (
            "ALTER DEFAULT PRIVILEGES FOR ROLE duetvault_owner GRANT EXECUTE ON FUNCTIONS TO duetvault_worker",
            "ALTER DEFAULT PRIVILEGES FOR ROLE duetvault_owner REVOKE EXECUTE ON FUNCTIONS FROM duetvault_worker",
        ),
    ];
    let mut observed = Vec::new();
    for (apply, revert) in security_drifts {
        run(&mut admin, apply.to_owned()).await;
        let code = router
            .clone()
            .oneshot(Request::get("/v1/ready").body(Body::empty()).unwrap())
            .await
            .unwrap()
            .status();
        observed.push(code);
        run(&mut admin, revert.to_owned()).await;
        assert_eq!(store.check_ready().await, Ok(()), "{revert}");
    }
    let startup_drifts = [
        (
            "GRANT USAGE ON SCHEMA migration TO duetvault_app",
            "REVOKE USAGE ON SCHEMA migration FROM duetvault_app",
        ),
        (
            "GRANT CREATE ON SCHEMA app TO duetvault_app",
            "REVOKE CREATE ON SCHEMA app FROM duetvault_app",
        ),
        (
            "DO $$ BEGIN EXECUTE format('GRANT TEMP ON DATABASE %I TO duetvault_app', current_database()); END $$",
            "DO $$ BEGIN EXECUTE format('REVOKE TEMP ON DATABASE %I FROM duetvault_app', current_database()); END $$",
        ),
    ];
    let mut startup_denied = Vec::new();
    for (apply, revert) in startup_drifts {
        run(&mut admin, apply.to_owned()).await;
        startup_denied.push(
            PgStore::connect(&config(&on_drift_database(APP_URL_VAR)))
                .await
                .unwrap_err()
                == ConnectError::Role(RoleRefusal::UnexpectedGrant),
        );
        run(&mut admin, revert.to_owned()).await;
        assert_eq!(store.check_ready().await, Ok(()), "{revert}");
    }
    assert_eq!(
        (observed, startup_denied),
        (
            vec![StatusCode::SERVICE_UNAVAILABLE; security_drifts.len()],
            vec![true; startup_drifts.len()]
        )
    );
    run(&mut admin, "DROP SCHEMA app CASCADE".to_owned()).await;
    assert_eq!(store.check_ready().await, Err(NotReady::SchemaMismatch));
}

#[tokio::test]
#[cfg_attr(not(pg17_tests), ignore = "needs PostgreSQL 17: tests/run_pg17.py")]
async fn ledger_genesis_is_written_once_and_exact_retry_is_recognised() {
    let store = store().await;
    let account = AccountId::new();
    let operation = Uuid::new_v4();
    let at = now();

    let mut tx = store.begin().await.unwrap();
    assert_eq!(
        tx.insert_account_ledger_genesis(&ledger(account, operation, 1, at))
            .await,
        Ok(LedgerGenesisOutcome::Created)
    );
    assert_eq!(
        row_counts(account).await,
        (0, 0, 0),
        "visible before commit"
    );
    tx.commit().await.unwrap();
    assert_eq!(row_counts(account).await, (1, 1, 1));

    let stored: (i64, i64, i64, Uuid, Vec<u8>, i64) = sqlx::query_as(
        "SELECT a.generation, l.generation, l.max_tracked_entries,
            e.operation_id, e.fingerprint, extract(epoch FROM e.recorded_at)::bigint
        FROM app.accounts AS a
        JOIN app.account_operation_ledgers AS l USING (account_id)
        JOIN app.account_operation_ledger_entries AS e USING (account_id)
        WHERE a.account_id = $1",
    )
    .bind(account.as_uuid())
    .fetch_one(&mut admin().await)
    .await
    .unwrap();
    assert_eq!(stored, (1, 2, 200_000, operation, vec![1; 32], at));

    // Thử lại mang mốc thời gian mà guard INSERT đã coi là quá cũ.
    let mut tx = store.begin().await.unwrap();
    assert_eq!(
        tx.insert_account_ledger_genesis(&ledger(account, operation, 1, at - 4_000))
            .await,
        Ok(LedgerGenesisOutcome::AlreadyCreated)
    );
    tx.commit().await.unwrap();

    // Khác fingerprint hoặc khác operation là thao tác khác.
    for other in [
        ledger(account, operation, 2, at),
        ledger(account, Uuid::new_v4(), 1, at),
    ] {
        let mut tx = store.begin().await.unwrap();
        assert_eq!(
            tx.insert_account_ledger_genesis(&other).await,
            Err(StoreError::AlreadyExists)
        );
        assert_eq!(tx.commit().await, Err(StoreError::TransactionFailed));
    }
    assert_eq!(row_counts(account).await, (1, 1, 1));
}

#[tokio::test]
#[cfg_attr(not(pg17_tests), ignore = "needs PostgreSQL 17: tests/run_pg17.py")]
async fn dropped_or_failed_transactions_write_nothing() {
    let store = store().await;
    let dropped = AccountId::new();
    let mut tx = store.begin().await.unwrap();
    tx.insert_account_ledger_genesis(&ledger(dropped, Uuid::new_v4(), 1, now()))
        .await
        .unwrap();
    drop(tx);
    assert_eq!(row_counts(dropped).await, (0, 0, 0));

    // Tài khoản thứ nhất hợp lệ, thứ hai bị guard đồng hồ từ chối: cả hai
    // phải mất, dù PostgreSQL trả lời COMMIT mà không báo lỗi.
    let (good, stale) = (AccountId::new(), AccountId::new());
    let mut tx = store.begin().await.unwrap();
    tx.insert_account_ledger_genesis(&ledger(good, Uuid::new_v4(), 1, now()))
        .await
        .unwrap();
    let error = tx
        .insert_account_ledger_genesis(&ledger(stale, Uuid::new_v4(), 1, now() - 4_000))
        .await
        .unwrap_err();
    assert!(matches!(error, StoreError::Rejected(code) if code.as_str() == "55000"));
    assert_eq!(
        tx.insert_account_ledger_genesis(&ledger(good, Uuid::new_v4(), 1, now()))
            .await,
        Err(StoreError::TransactionFailed)
    );
    assert_eq!(tx.commit().await, Err(StoreError::TransactionFailed));
    assert_eq!(row_counts(good).await, (0, 0, 0));
    assert_eq!(row_counts(stale).await, (0, 0, 0));
}

#[tokio::test(flavor = "multi_thread")]
#[cfg_attr(not(pg17_tests), ignore = "needs PostgreSQL 17: tests/run_pg17.py")]
async fn concurrent_genesis_has_exactly_one_writer() {
    let store = store().await;
    let account = AccountId::new();
    let operation = Uuid::new_v4();
    let at = now();

    // Giao dịch thứ hai phải chờ khóa của giao dịch thứ nhất, rồi nhận ra
    // đúng thao tác đó thay vì lỗi trùng khóa.
    let mut first = store.begin().await.unwrap();
    first
        .insert_account_ledger_genesis(&ledger(account, operation, 1, at))
        .await
        .unwrap();
    let second = tokio::spawn({
        let store = store.clone();
        async move {
            let mut tx = store.begin().await?;
            let outcome = tx
                .insert_account_ledger_genesis(&ledger(account, operation, 1, at))
                .await?;
            tx.commit().await?;
            Ok::<_, StoreError>(outcome)
        }
    });
    wait_for_blocked_backend().await;
    assert!(!second.is_finished());
    first.commit().await.unwrap();
    assert_eq!(
        second.await.unwrap(),
        Ok(LedgerGenesisOutcome::AlreadyCreated)
    );
    assert_eq!(row_counts(account).await, (1, 1, 1));
}

async fn wait_for_blocked_backend() {
    let mut admin = admin().await;
    for _ in 0..100 {
        let blocked: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity
                WHERE usename = 'duetvault_app' AND wait_event_type = 'Lock')",
        )
        .fetch_one(&mut admin)
        .await
        .unwrap();
        if blocked {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("second transaction never waited for the first");
}

#[path = "pg17/rate_limit.rs"]
mod rate_limit;

#[path = "pg17/session_store.rs"]
mod session_store;

#[path = "pg17/otp_read.rs"]
mod otp_read;

#[cfg(pg17_tests)]
#[path = "pg17/space_system_departure_fixture.rs"]
mod space_system_departure_fixture;

#[cfg(pg17_tests)]
#[path = "pg17/space_notice_fixture.rs"]
mod space_notice_fixture;

#[cfg(pg17_tests)]
#[path = "pg17/space_security_fallback_fixture.rs"]
mod space_security_fallback_fixture;

#[cfg(all(unix, pg17_tests))]
#[path = "pg17/space_delete_mode_fixture.rs"]
mod space_delete_mode_fixture;
#[cfg(all(unix, pg17_tests))]
#[path = "pg17/space_provider_failure_fixture.rs"]
mod space_provider_failure_fixture;

#[cfg(all(unix, pg17_tests))]
#[path = "pg17/space_cloud_migration_fixture.rs"]
mod space_cloud_migration_fixture;
