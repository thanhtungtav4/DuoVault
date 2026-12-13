//! Relay: chuyển két thời gian thực và lưu tạm 7 ngày (kế hoạch §3.4, FR-02a).
//!
//! Chỉ thấy ciphertext (ADR-0007).
#![forbid(unsafe_code)]

use std::process::ExitCode;

use duovault_runtime::{Router, ServiceInfo, run};

const INFO: ServiceInfo = ServiceInfo {
    name: "relay",
    version: env!("CARGO_PKG_VERSION"),
};

#[tokio::main]
async fn main() -> ExitCode {
    match run(INFO, Router::new()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("relay: {error}");
            ExitCode::FAILURE
        }
    }
}
