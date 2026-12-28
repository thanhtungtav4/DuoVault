//! Token broker: giữ refresh token của provider (mã hóa bằng khóa trong OCI Vault),
//! làm mới access token, thực hiện thao tác provider theo danh sách cho phép (kế hoạch §3.4).
//!
//! Không bao giờ có API trả refresh token ra ngoài (security-rules §3).
#![forbid(unsafe_code)]
#![warn(clippy::pedantic)]

use std::process::ExitCode;

use duovault_runtime::{Router, ServiceInfo, healthcheck_exit_code, healthcheck_requested, run};

const INFO: ServiceInfo = ServiceInfo {
    name: "token-broker",
    version: env!("CARGO_PKG_VERSION"),
};

#[tokio::main]
async fn main() -> ExitCode {
    if healthcheck_requested(std::env::args().skip(1)) {
        return healthcheck_exit_code();
    }
    // Feature-independent guard: accidentally enabling the fake provider
    // in the regular/release binary refuses startup, not a silent fallback.
    let enabled = match std::env::var("DEV_FAKE_PROVIDER_ENABLED") {
        Ok(v) if v == "true" => true,
        Ok(v) if v == "false" => false,
        Err(std::env::VarError::NotPresent) => false,
        _ => return ExitCode::FAILURE,
    };
    let routes = if enabled {
        if std::env::var("APP_ENV").ok().as_deref() != Some("dev") {
            return ExitCode::FAILURE;
        }
        #[cfg(not(feature = "dev-upload"))]
        return ExitCode::FAILURE;
        #[cfg(feature = "dev-upload")]
        {
            let Ok(write) = std::env::var("DEV_FAKE_PROVIDER_WRITE_TOKEN") else {
                return ExitCode::FAILURE;
            };
            let Ok(delete) = std::env::var("DEV_FAKE_PROVIDER_DELETE_TOKEN") else {
                return ExitCode::FAILURE;
            };
            match duovault_token_broker::fake_provider::router(&write, &delete) {
                Some(routes) => routes,
                None => return ExitCode::FAILURE,
            }
        }
    } else {
        Router::new()
    };
    match run(INFO, routes).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("token-broker: {error}");
            ExitCode::FAILURE
        }
    }
}
