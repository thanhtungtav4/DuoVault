//! App nghiệp vụ: HTTP API JSON cho app di động (spec §5–§11).
//!
//! Khung tạm bằng Axum qua `duovault-runtime`; spike S11 quyết định giữ Axum hay
//! chuyển sang Laravel Rust (ADR-0003). Quy tắc nghiệp vụ nằm ở `duovault-domain`,
//! router và danh tính dịch vụ ở thư viện `duovault_app`.
#![forbid(unsafe_code)]

use std::process::ExitCode;

use duovault_app::{SERVICE_INFO, build_router};
use duovault_runtime::{healthcheck_exit_code, healthcheck_requested, run};

#[tokio::main]
async fn main() -> ExitCode {
    if healthcheck_requested(std::env::args().skip(1)) {
        return healthcheck_exit_code();
    }
    match run(SERVICE_INFO, build_router()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("app: {error}");
            ExitCode::FAILURE
        }
    }
}
