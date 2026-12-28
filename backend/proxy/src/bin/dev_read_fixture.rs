//! Separate explicit development-read fixture executable for real child
//! process interruption tests. Not built without `dev-read`. Ordinary
//! `duovault-proxy` executable never registers the fake proof parser.
//! No database environment, no URLs, no non-loopback listen, no credentials
//! on argv/logs. Parent test should use `env_clear()` then exact config below.
#![forbid(unsafe_code)]

use duovault_proxy::dev_read_proxy::{LoopbackReadConfig, loopback_read_routes};
use std::{io::Write, net::SocketAddr, process::ExitCode, time::Duration};

fn addr(name: &str) -> Option<SocketAddr> {
    std::env::var(name)
        .ok()?
        .parse::<SocketAddr>()
        .ok()
        .filter(|v| v.ip().is_loopback())
}
fn config() -> Option<(SocketAddr, LoopbackReadConfig)> {
    if std::env::var("APP_ENV").ok().as_deref()!=Some("dev")
        || std::env::var("DOT_FIXTURE_READ_CHILD").ok().as_deref()!=Some("1")
        // Fail closed on any known PG client setting/DB URL instead of
        // inheriting app secrets into the separate test process.
        || std::env::vars_os().any(|(k,_)| {
            let k=k.to_string_lossy().to_ascii_uppercase();
            k.starts_with("PG") || k.contains("DATABASE_URL") || k.starts_with("DUETVAULT_TEST_PG17_")
                || k.starts_with("DEV_FAKE_PROVIDER_") || k.starts_with("DOT_FIXTURE_UPLOAD_")
        })
    {
        return None;
    }
    let bind = addr("BIND_ADDR")?;
    let delay = match std::env::var("DOT_FIXTURE_READ_CHUNK_DELAY_MS") {
        Ok(v) => Duration::from_millis(v.parse().ok()?),
        Err(std::env::VarError::NotPresent) => Duration::ZERO,
        Err(std::env::VarError::NotUnicode(_)) => return None,
    };
    let config = LoopbackReadConfig {
        app: addr("DOT_FIXTURE_READ_APP_ADDR")?,
        broker: addr("DOT_FIXTURE_READ_BROKER_ADDR")?,
        internal_token: std::env::var("DOT_FIXTURE_READ_INTERNAL_TOKEN").ok()?,
        client_token: std::env::var("DOT_FIXTURE_READ_CLIENT_TOKEN").ok()?,
        broker_token: std::env::var("DOT_FIXTURE_READ_BROKER_TOKEN").ok()?,
        chunk_delay: delay,
    };
    Some((bind, config))
}
async fn run() -> Option<()> {
    let (bind, config) = config()?;
    let routes = loopback_read_routes(config)?;
    let listener = tokio::net::TcpListener::bind(bind).await.ok()?;
    let addr = listener.local_addr().ok()?;
    println!("fixture proxy ready {addr}");
    std::io::stdout().flush().ok()?;
    axum::serve(listener, routes).await.ok()?;
    Some(())
}
#[tokio::main]
async fn main() -> ExitCode {
    if run().await.is_some() {
        ExitCode::SUCCESS
    } else {
        eprintln!("dev read fixture unavailable");
        ExitCode::FAILURE
    }
}
