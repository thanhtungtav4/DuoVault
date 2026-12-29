//! Explicit fixture-only delete worker child process for SIGKILL/restart
//! tests. Never compiled without dev-lifecycle-worker. Ordinary broker main
//! is unchanged. No listen socket, external URL, DB/read/write credential,
//! or token on argv/logs. Parent test launches with env_clear().
#![forbid(unsafe_code)]

use duovault_token_broker::fake_lifecycle_worker::{
    LoopbackCleanupWorker, LoopbackWorkerConfig, StepOutcome,
};
use std::{io::Write, net::SocketAddr, process::ExitCode, time::Duration};
use uuid::Uuid;

fn addr(name: &str) -> Option<SocketAddr> {
    std::env::var(name)
        .ok()?
        .parse::<SocketAddr>()
        .ok()
        .filter(|v| v.ip().is_loopback() && v.port() != 0)
}
fn config() -> Option<(LoopbackWorkerConfig, u32)> {
    if std::env::var("APP_ENV").ok().as_deref() != Some("dev")
        || std::env::var("DOT_FIXTURE_LIFECYCLE_WORKER")
            .ok()
            .as_deref()
            != Some("1")
        || std::env::vars_os().any(|(k, _)| {
            let k = k.to_string_lossy().to_ascii_uppercase();
            k.starts_with("PG")
                || k.contains("DATABASE_URL")
                || k.starts_with("DUETVAULT_TEST_PG17_")
                || k.starts_with("DEV_FAKE_PROVIDER_")
                || k.starts_with("DOT_FIXTURE_UPLOAD_")
                || k.starts_with("DOT_FIXTURE_READ_")
        })
    {
        return None;
    }
    let after_verified_delay = match std::env::var("DOT_FIXTURE_LIFECYCLE_AFTER_VERIFY_DELAY_MS") {
        Ok(v) => Duration::from_millis(v.parse().ok()?),
        Err(std::env::VarError::NotPresent) => Duration::ZERO,
        Err(std::env::VarError::NotUnicode(_)) => return None,
    };
    let steps = match std::env::var("DOT_FIXTURE_LIFECYCLE_MAX_STEPS") {
        Ok(v) => v.parse::<u32>().ok()?,
        Err(std::env::VarError::NotPresent) => 16,
        Err(std::env::VarError::NotUnicode(_)) => return None,
    };
    if !(1..=16).contains(&steps) {
        return None;
    }
    let c = LoopbackWorkerConfig {
        app: addr("DOT_FIXTURE_LIFECYCLE_APP_ADDR")?,
        provider: addr("DOT_FIXTURE_LIFECYCLE_PROVIDER_ADDR")?,
        internal_token: std::env::var("DOT_FIXTURE_LIFECYCLE_INTERNAL_TOKEN").ok()?,
        provider_delete: std::env::var("DOT_FIXTURE_LIFECYCLE_DELETE_TOKEN").ok()?,
        worker: Uuid::parse_str(&std::env::var("DOT_FIXTURE_LIFECYCLE_WORKER_ID").ok()?).ok()?,
        after_verified_delay,
    };
    Some((c, steps))
}
fn marker(s: &str) {
    println!("{s}");
    let _ = std::io::stdout().flush();
}
async fn run() -> Option<()> {
    let (config, steps) = config()?;
    let worker = LoopbackCleanupWorker::new(config)?;
    marker("fixture lifecycle worker ready");
    for _ in 0..steps {
        match worker
            .step_with_verified(|| marker("fixture provider verified absence"))
            .await
            .ok()?
        {
            StepOutcome::Idle => {
                marker("fixture lifecycle idle");
                break;
            }
            StepOutcome::Completed => marker("fixture lifecycle completed"),
            StepOutcome::DefinitiveFailure => {
                marker("fixture lifecycle definitive failure recorded");
                break;
            }
        }
    }
    // This exit is just completion of a bounded worker round. It is not a
    // claim that all provider objects have been deleted. App decides that.
    Some(())
}
#[tokio::main]
async fn main() -> ExitCode {
    if run().await.is_some() {
        ExitCode::SUCCESS
    } else {
        eprintln!("dev lifecycle worker unavailable");
        ExitCode::FAILURE
    }
}
