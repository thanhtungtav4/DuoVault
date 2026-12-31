//! Separate local worker connection boundary. No worker route, raw SQL or
//! concrete provider implementation is exposed by this slice.
use std::{fmt, time::Duration};

use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{Connection, PgPool};
use thiserror::Error;
use tokio::time::timeout;
use url::Url;

use crate::config::DatabaseConfig;
use crate::pool::ConnectError;
use crate::role::{self, RoleRefusal, WORKER_ROLE};
use crate::schema::{self, NotReady};

mod expiry;
pub use expiry::NotificationExpiryOutcome;
mod security_expiry_alert;
pub use security_expiry_alert::{
    SecurityExpiryAlert, SecurityExpiryAlertSink, SecurityExpirySinkError,
};

pub const WORKER_DATABASE_URL_VAR: &str = "WORKER_DATABASE_URL";
const WORKER_APPLICATION_NAME: &str = "duetvault-worker";
const MAX_CONNECTIONS: u32 = 2;
const ACQUIRE_TIMEOUT: Duration = Duration::from_secs(3);
const STARTUP_TIMEOUT: Duration = Duration::from_secs(10);
const READY_TIMEOUT: Duration = Duration::from_secs(2);
const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);

/// The local-only worker config never inherits the app connection string.
/// No remote plaintext or real deployment target in this TLS-disabled build.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum WorkerConfigError {
    #[error("WORKER_DATABASE_URL is not set")]
    Missing,
    #[error("WORKER_DATABASE_URL is invalid; explicit local connection parameters are required")]
    Invalid,
    #[error("WORKER_DATABASE_URL must use the local worker database role and target")]
    TargetRefused,
}

#[derive(Clone)]
pub struct WorkerDatabaseConfig {
    options: PgConnectOptions,
}

impl fmt::Debug for WorkerDatabaseConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WorkerDatabaseConfig(<redacted>)")
    }
}

impl WorkerDatabaseConfig {
    /// Read only WORKER_DATABASE_URL (no DATABASE_URL fallback).
    ///
    /// # Errors
    /// Sanitized config refusal; no URL is echoed.
    pub fn from_env() -> Result<Self, WorkerConfigError> {
        match std::env::var(WORKER_DATABASE_URL_VAR) {
            Ok(value) => Self::from_url(&value),
            Err(std::env::VarError::NotPresent) => Err(WorkerConfigError::Missing),
            Err(std::env::VarError::NotUnicode(_)) => Err(WorkerConfigError::Invalid),
        }
    }

    /// Require explicit password, port, role, closed database name, and explicit
    /// plaintext mode only on the fixed development Compose or disposable
    /// loopback target. No TLS/remote provider is enabled.
    ///
    /// # Errors
    /// Invalid or nonlocal config without revealing supplied parameters.
    pub fn from_url(value: &str) -> Result<Self, WorkerConfigError> {
        let url = Url::parse(value).map_err(|_| WorkerConfigError::Invalid)?;
        if url.password().is_none_or(str::is_empty)
            || url.port().is_none()
            || url.fragment().is_some()
        {
            return Err(WorkerConfigError::Invalid);
        }
        // Reuse the existing explicit scheme/SSL/query and safe logging parser.
        let base = DatabaseConfig::from_url(value).map_err(|_| WorkerConfigError::Invalid)?;
        let options = base.connect_options();
        let allowed_target = match (
            options.get_host(),
            options.get_port(),
            options.get_database(),
        ) {
            ("postgres", 5432, Some("duovault")) => true,
            ("127.0.0.1", port, Some("duovault" | "duetvault_fixture" | "duetvault_test"))
                if port >= 1024 && port != 5432 =>
            {
                true
            }
            _ => false,
        };
        if options.get_username() != WORKER_ROLE || !allowed_target {
            return Err(WorkerConfigError::TargetRefused);
        }
        Ok(Self {
            options: options.clone().application_name(WORKER_APPLICATION_NAME),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum WorkerConnectError {
    #[error("worker database connection failed: {0}")]
    Connection(ConnectError),
    #[error("worker database role refused")]
    Role(RoleRefusal),
    #[error("worker database not ready: {0}")]
    Schema(NotReady),
}

impl From<sqlx::Error> for WorkerConnectError {
    fn from(error: sqlx::Error) -> Self {
        Self::Connection(error.into())
    }
}

async fn check_guard(conn: &mut sqlx::PgConnection) -> Result<(), WorkerConnectError> {
    if let Some(refusal) = role::worker_refusal(conn).await? {
        return Err(WorkerConnectError::Role(refusal));
    }
    schema::check(conn)
        .await
        .map_err(WorkerConnectError::Schema)
}

/// Worker cannot be used as an app transaction source, and exposes no raw pool.
///
/// ```compile_fail
/// use duovault_postgres::WorkerPgStore;
/// fn raw(worker: WorkerPgStore) { let _ = worker.pool; }
/// ```
/// ```compile_fail
/// use duovault_postgres::WorkerPgStore;
/// async fn app_tx(worker: WorkerPgStore) { let _ = worker.begin().await; }
/// ```
#[derive(Clone)]
pub struct WorkerPgStore {
    pool: PgPool,
}

impl fmt::Debug for WorkerPgStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WorkerPgStore(..)")
    }
}

impl WorkerPgStore {
    /// Probe actual role and exact catalog before constructing the separate
    /// capped pool. All later connections must pass the same guard.
    ///
    /// # Errors
    /// Typed, sanitized refusal. No worker processing on schema drift.
    pub async fn connect(config: &WorkerDatabaseConfig) -> Result<Self, WorkerConnectError> {
        timeout(STARTUP_TIMEOUT, async {
            let mut conn = sqlx::PgConnection::connect_with(&config.options).await?;
            let result = check_guard(&mut conn).await;
            let _ = conn.close().await;
            result
        })
        .await
        .map_err(|_| WorkerConnectError::Connection(ConnectError::Unreachable))??;
        let pool = PgPoolOptions::new()
            .max_connections(MAX_CONNECTIONS)
            .acquire_timeout(ACQUIRE_TIMEOUT)
            .idle_timeout(Duration::from_secs(300))
            .max_lifetime(Duration::from_secs(1800))
            .after_connect(|conn, _| {
                Box::pin(async move {
                    check_guard(conn).await.map_err(|_| {
                        sqlx::Error::Protocol("worker connection guard refused".into())
                    })
                })
            })
            .connect_lazy_with(config.options.clone());
        Ok(Self { pool })
    }

    /// Recheck both role and exact schema on an already-open connection.
    /// Future worker operations must also recheck at their transaction
    /// boundary; readiness alone is not dispatch authority.
    ///
    /// # Errors
    /// Typed not-ready result without external details.
    pub async fn check_ready(&self) -> Result<(), NotReady> {
        timeout(READY_TIMEOUT, async {
            let mut conn = self
                .pool
                .acquire()
                .await
                .map_err(|_| NotReady::Unavailable)?;
            check_guard(&mut conn)
                .await
                .map_err(|failure| match failure {
                    WorkerConnectError::Role(_) => NotReady::SchemaMismatch,
                    WorkerConnectError::Schema(reason) => reason,
                    WorkerConnectError::Connection(_) => NotReady::Unavailable,
                })
        })
        .await
        .unwrap_or(Err(NotReady::Unavailable))
    }

    pub async fn close(&self) {
        let _ = timeout(CLOSE_TIMEOUT, self.pool.close()).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worker_url_is_explicit_safe_and_separate() {
        let config = WorkerDatabaseConfig::from_url(
            "postgres://duetvault_worker:fake@127.0.0.1:32123/duovault?sslmode=disable",
        )
        .unwrap();
        assert_eq!(format!("{config:?}"), "WorkerDatabaseConfig(<redacted>)");
        assert!(
            WorkerDatabaseConfig::from_url(
                "postgres://duetvault_worker:fake@postgres:5432/duovault?sslmode=disable"
            )
            .is_ok()
        );
        for db in ["duetvault_fixture", "duetvault_test"] {
            assert!(
                WorkerDatabaseConfig::from_url(&format!(
                    "postgres://duetvault_worker:fake@127.0.0.1:32123/{db}?sslmode=disable"
                ))
                .is_ok()
            );
        }
        for bad in [
            "postgres://duetvault_worker:fake@postgres:5432/duetvault_fixture?sslmode=disable",
            "postgres://duetvault_worker:fake@127.0.0.1:5432/duetvault_fixture?sslmode=disable",
            "postgres://duetvault_app:fake@postgres:5432/duovault?sslmode=disable",
            "postgres://duetvault_worker:fake@postgres:5433/duovault?sslmode=disable",
            "postgres://duetvault_worker:fake@127.0.0.1:5432/duovault?sslmode=disable",
            "postgres://duetvault_worker:fake@outside.invalid:5432/duovault?sslmode=disable",
            "postgres://duetvault_worker:fake@127.0.0.1:32123/other?sslmode=disable",
            "postgres://duetvault_worker:fake@127.0.0.1:32123/duovault?sslmode=prefer",
            "postgres://duetvault_worker:fake@127.0.0.1:32123/duovault?sslmode=require",
            "postgres://duetvault_worker:fake@127.0.0.1:32123/duovault",
            "postgres://duetvault_worker@127.0.0.1:32123/duovault?sslmode=disable",
            "postgres://duetvault_worker:fake@postgres/duovault?sslmode=disable",
            "postgres://duetvault_worker:fake@127.0.0.1:32123/duovault?sslmode=disable&host=evil",
        ] {
            let error = WorkerDatabaseConfig::from_url(bad).unwrap_err();
            assert!(!error.to_string().contains("fake"));
        }
    }
}
