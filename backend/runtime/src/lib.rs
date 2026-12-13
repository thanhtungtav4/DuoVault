//! Khung chạy dịch vụ HTTP dùng chung cho app, token-broker, proxy, relay.
//!
//! Cấu hình qua biến môi trường:
//! - `BIND_ADDR` (mặc định `0.0.0.0:8080`)
//! - `RUST_LOG` (mặc định `info`)
#![forbid(unsafe_code)]

use std::net::SocketAddr;

pub use axum::Router;
use axum::{Json, routing::get};
use duovault_contracts::HealthResponse;
use thiserror::Error;
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

const DEFAULT_BIND_ADDR: &str = "0.0.0.0:8080";

/// Tên và phiên bản dịch vụ, trả về ở `/v1/health` và ghi vào log.
#[derive(Debug, Clone, Copy)]
pub struct ServiceInfo {
    pub name: &'static str,
    pub version: &'static str,
}

#[derive(Debug, Error)]
pub enum RuntimeError {
    #[error("invalid BIND_ADDR {value:?}: {source}")]
    InvalidBindAddr {
        value: String,
        #[source]
        source: std::net::AddrParseError,
    },
    #[error("cannot bind {addr}: {source}")]
    Bind {
        addr: SocketAddr,
        #[source]
        source: std::io::Error,
    },
    #[error("server error: {0}")]
    Serve(#[source] std::io::Error),
}

/// Thêm `GET /v1/health` vào router của dịch vụ.
pub fn with_health(info: ServiceInfo, routes: Router) -> Router {
    routes.route(
        "/v1/health",
        get(move || async move { Json(HealthResponse::ok(info.name, info.version)) }),
    )
}

/// Chạy dịch vụ cho tới khi nhận Ctrl-C hoặc SIGTERM.
///
/// # Errors
///
/// Trả lỗi khi `BIND_ADDR` sai, không bind được cổng, hoặc server dừng vì lỗi I/O.
pub async fn run(info: ServiceInfo, routes: Router) -> Result<(), RuntimeError> {
    init_tracing();
    let addr = bind_addr()?;
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|source| RuntimeError::Bind { addr, source })?;
    tracing::info!(service = info.name, version = info.version, %addr, "listening");
    axum::serve(listener, with_health(info, routes))
        .with_graceful_shutdown(shutdown_signal())
        .await
        .map_err(RuntimeError::Serve)?;
    tracing::info!(service = info.name, "stopped");
    Ok(())
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    // Bỏ qua lỗi khi subscriber đã được cài trước đó (ví dụ trong test).
    let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();
}

fn bind_addr() -> Result<SocketAddr, RuntimeError> {
    let value = std::env::var("BIND_ADDR").unwrap_or_else(|_| DEFAULT_BIND_ADDR.to_owned());
    value
        .parse()
        .map_err(|source| RuntimeError::InvalidBindAddr { value, source })
}

async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(error) = tokio::signal::ctrl_c().await {
            tracing::warn!(%error, "cannot listen for Ctrl-C");
            std::future::pending::<()>().await;
        }
    };

    #[cfg(unix)]
    let terminate = async {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut stream) => {
                stream.recv().await;
            }
            Err(error) => {
                tracing::warn!(%error, "cannot listen for SIGTERM");
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    #[tokio::test]
    async fn health_reports_service_and_version() {
        let info = ServiceInfo {
            name: "test",
            version: "0.0.0",
        };
        let response = with_health(info, Router::new())
            .oneshot(Request::get("/v1/health").body(Body::empty()).unwrap())
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let body: HealthResponse = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body, HealthResponse::ok("test", "0.0.0"));
    }
}
