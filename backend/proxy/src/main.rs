//! Proxy: chuyển luồng ciphertext của space, range request, upload hai pha (kế hoạch §3.4).
//!
//! Không trạng thái; chỉ thấy ciphertext (ADR-0007).
#![forbid(unsafe_code)]

use std::process::ExitCode;

use duovault_runtime::{Router, ServiceInfo, healthcheck_exit_code, healthcheck_requested, run};

const INFO: ServiceInfo = ServiceInfo {
    name: "proxy",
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
            eprintln!("proxy: {error}");
            ExitCode::FAILURE
        }
    }
}
