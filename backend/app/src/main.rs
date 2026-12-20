//! App nghiệp vụ: HTTP API JSON cho app di động (spec §5–§11).
//!
//! Khung tạm bằng Axum qua `duovault-runtime`; spike S11 quyết định giữ Axum hay
//! chuyển sang Laravel Rust (ADR-0003). Quy tắc nghiệp vụ nằm ở `duovault-domain`.
#![forbid(unsafe_code)]

use std::process::ExitCode;

use duovault_runtime::{Router, ServiceInfo, healthcheck_exit_code, healthcheck_requested, run};

const INFO: ServiceInfo = ServiceInfo {
    name: "app",
    version: env!("CARGO_PKG_VERSION"),
};

#[tokio::main]
async fn main() -> ExitCode {
    if healthcheck_requested(std::env::args().skip(1)) {
        return healthcheck_exit_code();
    }
    match run(INFO, Router::new()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("app: {error}");
            ExitCode::FAILURE
        }
    }
}
