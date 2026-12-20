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
    match run(INFO, Router::new()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("token-broker: {error}");
            ExitCode::FAILURE
        }
    }
}
