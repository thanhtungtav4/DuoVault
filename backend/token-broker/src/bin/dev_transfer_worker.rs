//! Separate opt-in transfer fixture child; no database or provider URLs.
#![forbid(unsafe_code)]
use duovault_token_broker::fake_transfer_worker::{
    LoopbackTransferCopyWorker, LoopbackTransferPurgeWorker, TransferCopyConfig,
    TransferPurgeConfig, TransferStep,
};
use std::{io::Write, net::SocketAddr, process::ExitCode, time::Duration};
use uuid::Uuid;
fn env(k: &str) -> Option<String> {
    std::env::var(k).ok()
}
fn addr(k: &str) -> Option<SocketAddr> {
    env(k)?
        .parse()
        .ok()
        .filter(|v: &SocketAddr| v.ip().is_loopback() && v.port() != 0)
}
fn marker(v: &str) {
    println!("{v}");
    let _ = std::io::stdout().flush();
}
async fn run() -> Option<()> {
    if env("APP_ENV").as_deref() != Some("dev")
        || env("DOT_FIXTURE_TRANSFER_WORKER").as_deref() != Some("1")
        || std::env::vars_os().any(|(k, _)| {
            let k = k.to_string_lossy().to_ascii_uppercase();
            k.starts_with("PG")
                || k.contains("DATABASE_URL")
                || k.starts_with("DUETVAULT_TEST_PG17_")
                || k.starts_with("DOT_FIXTURE_READ_")
                || k.starts_with("DOT_FIXTURE_UPLOAD_")
                || k.starts_with("DOT_FIXTURE_LIFECYCLE_")
                || k.starts_with("DEV_FAKE_PROVIDER_")
        })
    {
        return None;
    }
    let app = addr("DOT_FIXTURE_TRANSFER_APP_ADDR")?;
    let source_provider = addr("DOT_FIXTURE_TRANSFER_SOURCE_ADDR")?;
    let destination_provider = addr("DOT_FIXTURE_TRANSFER_DESTINATION_ADDR")?;
    let internal_token = env("DOT_FIXTURE_TRANSFER_INTERNAL_TOKEN")?;
    let worker = Uuid::parse_str(&env("DOT_FIXTURE_TRANSFER_WORKER_ID")?).ok()?;
    let after_verified_delay = match std::env::var("DOT_FIXTURE_TRANSFER_AFTER_VERIFY_DELAY_MS") {
        Ok(v) => Duration::from_millis(v.parse().ok()?),
        Err(std::env::VarError::NotPresent) => Duration::ZERO,
        Err(_) => return None,
    };
    let steps = match std::env::var("DOT_FIXTURE_TRANSFER_MAX_STEPS") {
        Ok(v) => v.parse::<u32>().ok()?,
        Err(std::env::VarError::NotPresent) => 16,
        Err(_) => return None,
    };
    if !(1..=16).contains(&steps) {
        return None;
    }
    match env("DOT_FIXTURE_TRANSFER_MODE")?.as_str() {
        "copy" => {
            if std::env::var_os("DOT_FIXTURE_TRANSFER_SOURCE_DELETE").is_some()
                || std::env::var_os("DOT_FIXTURE_TRANSFER_DESTINATION_DELETE").is_some()
            {
                return None;
            }
            let w = LoopbackTransferCopyWorker::new(TransferCopyConfig {
                app,
                source_provider,
                destination_provider,
                internal_token,
                provider_read: env("DOT_FIXTURE_TRANSFER_SOURCE_READ")?,
                provider_write: env("DOT_FIXTURE_TRANSFER_DESTINATION_WRITE")?,
                worker,
                after_verified_delay,
            })?;
            marker("fixture transfer copy ready");
            for _ in 0..steps {
                match w
                    .copy_step_with_verified(|| marker("fixture transfer copy verified"))
                    .await
                    .ok()?
                {
                    TransferStep::Idle => {
                        marker("fixture transfer copy idle");
                        break;
                    }
                    TransferStep::Completed => marker("fixture transfer copy completed"),
                }
            }
        }
        "purge" => {
            if std::env::var_os("DOT_FIXTURE_TRANSFER_SOURCE_READ").is_some()
                || std::env::var_os("DOT_FIXTURE_TRANSFER_DESTINATION_WRITE").is_some()
            {
                return None;
            }
            let w = LoopbackTransferPurgeWorker::new(TransferPurgeConfig {
                app,
                source_provider,
                destination_provider,
                internal_token,
                source_delete: env("DOT_FIXTURE_TRANSFER_SOURCE_DELETE")?,
                destination_delete: env("DOT_FIXTURE_TRANSFER_DESTINATION_DELETE")?,
                worker,
                after_verified_delay,
            })?;
            marker("fixture transfer purge ready");
            for _ in 0..steps {
                match w
                    .purge_step_with_verified(|| marker("fixture transfer purge verified"))
                    .await
                    .ok()?
                {
                    TransferStep::Idle => {
                        marker("fixture transfer purge idle");
                        break;
                    }
                    TransferStep::Completed => marker("fixture transfer purge completed"),
                }
            }
        }
        _ => return None,
    }
    Some(())
}
#[tokio::main]
async fn main() -> ExitCode {
    if run().await.is_some() {
        ExitCode::SUCCESS
    } else {
        eprintln!("dev transfer worker unavailable");
        ExitCode::FAILURE
    }
}
