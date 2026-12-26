//! App nghiệp vụ: HTTP API JSON cho app di động (spec §5–§11).
//!
//! Khung tạm bằng Axum qua `duovault-runtime`; spike S11 quyết định giữ Axum hay
//! chuyển sang Laravel Rust (ADR-0003). Quy tắc nghiệp vụ nằm ở `duovault-domain`,
//! router và danh tính dịch vụ ở thư viện `duovault_app`.
//!
//! `APP_ENV` bắt buộc; đăng nhập tắt mặc định và chỉ bật được ở `dev`
//! ([`duovault_app::config`]).
//!
//! `DATABASE_URL` bắt buộc và phải là role ứng dụng ít quyền: thiếu biến, không
//! kết nối được hoặc role có đặc quyền thì process không khởi động. Sai mức
//! migration thì vẫn chạy, chỉ `GET /v1/ready` trả 503.
#![forbid(unsafe_code)]

use std::process::ExitCode;

use duovault_app::config::AppConfig;
use duovault_app::{SERVICE_INFO, build_router};
use duovault_postgres::{DatabaseConfig, PgStore};
use duovault_runtime::{healthcheck_exit_code, healthcheck_requested, run, with_ready};

#[tokio::main]
async fn main() -> ExitCode {
    if healthcheck_requested(std::env::args().skip(1)) {
        return healthcheck_exit_code();
    }
    match serve().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("app: {error}");
            ExitCode::FAILURE
        }
    }
}

async fn serve() -> Result<(), Box<dyn std::error::Error>> {
    // Kiểm trước khi chạm CSDL. Chưa route đăng nhập nào dùng kết quả nên khóa
    // được xóa khỏi bộ nhớ ngay sau khi kiểm.
    AppConfig::from_env()?;
    let store = PgStore::connect(&DatabaseConfig::from_env()?).await?;
    let routes = with_ready(SERVICE_INFO, build_router(), {
        let store = store.clone();
        move || {
            let store = store.clone();
            async move {
                let ready = store.check_ready().await;
                if let Err(reason) = ready {
                    tracing::warn!(%reason, "not ready");
                }
                ready.is_ok()
            }
        }
    });
    let result = run(SERVICE_INFO, routes).await;
    store.close().await;
    Ok(result?)
}
