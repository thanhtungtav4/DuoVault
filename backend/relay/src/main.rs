//! Relay: chuyển két thời gian thực và lưu tạm 7 ngày (kế hoạch §3.4, FR-02a).
//!
//! Chỉ thấy ciphertext (ADR-0007).
#![forbid(unsafe_code)]

use std::process::ExitCode;

use duovault_runtime::{Router, ServiceInfo, healthcheck_exit_code, healthcheck_requested, run};

const INFO: ServiceInfo = ServiceInfo {
    name: "relay",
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
            eprintln!("relay: {error}");
            ExitCode::FAILURE
        }
    }
}
