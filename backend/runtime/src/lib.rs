//! Khung chạy dịch vụ HTTP dùng chung cho app, token-broker, proxy, relay.
//!
//! Cấu hình qua biến môi trường:
//! - `BIND_ADDR` (mặc định `0.0.0.0:8080`)
//! - `RUST_LOG` (mặc định `info`)
//!
//! Tham số dòng lệnh `--healthcheck`: tự gọi `GET /v1/health` trên
//! `127.0.0.1` (cổng lấy từ `BIND_ADDR`, mặc định `0.0.0.0:8080` khi biến
//! không đặt) rồi thoát 0/1, không chạy server. `BIND_ADDR` đặt nhưng sai
//! định dạng thì thoát 1 ngay, không fallback về cổng 8080. Tổng thời gian
//! healthcheck (kết nối + ghi + đọc) bị chặn ở 2 giây, dưới timeout 3 giây
//! của healthcheck Compose dev. Dùng cho healthcheck của Docker Compose vì
//! image distroless không có `curl`/`wget`/shell.
#![forbid(unsafe_code)]

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::process::ExitCode;
use std::time::{Duration, Instant};

pub use axum::Router;
use axum::{Json, routing::get};
use duovault_contracts::HealthResponse;
use thiserror::Error;
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

const DEFAULT_BIND_ADDR: &str = "0.0.0.0:8080";

/// Tham số dòng lệnh yêu cầu chế độ healthcheck (xem tài liệu đầu crate).
pub const HEALTHCHECK_ARG: &str = "--healthcheck";

/// Ngân sách tổng cho cả healthcheck (kết nối + ghi + đọc), dưới timeout
/// 3 giây của healthcheck Compose dev để tiến trình tự thoát trước khi bị giết.
const HEALTHCHECK_TOTAL_TIMEOUT: Duration = Duration::from_secs(2);

/// Giới hạn byte đọc khi chờ dòng trạng thái HTTP kết thúc bằng `\r\n`.
const HEALTHCHECK_MAX_HEAD_BYTES: usize = 1024;

/// Có tham số `--healthcheck` trong danh sách đối số (đã bỏ tên chương trình) không.
#[must_use]
pub fn healthcheck_requested<I, S>(args: I) -> bool
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    args.into_iter().any(|arg| arg.as_ref() == HEALTHCHECK_ARG)
}

/// Chạy healthcheck đồng bộ: `GET http://127.0.0.1:<cổng BIND_ADDR>/v1/health`.
///
/// Trả [`ExitCode::SUCCESS`] khi nhận HTTP 200, [`ExitCode::FAILURE`] trong
/// mọi trường hợp còn lại (`BIND_ADDR` sai định dạng, không kết nối được,
/// hết thời gian, mã khác 200). `BIND_ADDR` sai không fallback về cổng
/// 8080: cấu hình sai phải lộ ra thành healthcheck đỏ. Không ghi log và
/// không in nội dung phản hồi.
#[must_use]
pub fn healthcheck_exit_code() -> ExitCode {
    match healthcheck_addr(bind_addr()) {
        Some(addr) if probe_health(addr) => ExitCode::SUCCESS,
        _ => ExitCode::FAILURE,
    }
}

/// Địa chỉ healthcheck từ kết quả đọc `BIND_ADDR`: giữ cổng, ép host về
/// `127.0.0.1`; `BIND_ADDR` sai (`Err`) cho `None` thay vì cổng mặc định.
fn healthcheck_addr(bind: Result<SocketAddr, RuntimeError>) -> Option<SocketAddr> {
    bind.ok()
        .map(|addr| SocketAddr::from((Ipv4Addr::LOCALHOST, addr.port())))
}

/// Thời gian còn lại tới hạn chót, `None` khi đã hết (timeout 0 bị
/// `connect_timeout` coi là panic nên phải chặn ở đây).
fn remaining(deadline: Instant) -> Option<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
}

fn probe_health(addr: SocketAddr) -> bool {
    // Một hạn chót chung cho kết nối + ghi + đọc: tổng thời gian không vượt
    // HEALTHCHECK_TOTAL_TIMEOUT dù từng bước chậm.
    let deadline = Instant::now() + HEALTHCHECK_TOTAL_TIMEOUT;
    let Some(connect_timeout) = remaining(deadline) else {
        return false;
    };
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, connect_timeout) else {
        return false;
    };
    let Some(write_timeout) = remaining(deadline) else {
        return false;
    };
    if stream.set_write_timeout(Some(write_timeout)).is_err() {
        return false;
    }
    let request = "GET /v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
    if stream.write_all(request.as_bytes()).is_err() {
        return false;
    }
    // Đọc vòng tới khi đủ dòng trạng thái (gặp `\r\n`), hết kết nối, hoặc
    // chạm giới hạn byte: một lần read() duy nhất có thể chỉ nhận một phần
    // dòng trạng thái khi TCP chia segment, gây false-negative.
    let mut head: Vec<u8> = Vec::new();
    let mut buf = [0_u8; 256];
    while head.len() < HEALTHCHECK_MAX_HEAD_BYTES && !head.windows(2).any(|pair| pair == b"\r\n") {
        let Some(read_timeout) = remaining(deadline) else {
            return false;
        };
        if stream.set_read_timeout(Some(read_timeout)).is_err() {
            return false;
        }
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(read) => head.extend_from_slice(&buf[..read]),
            Err(_) => return false,
        }
    }
    is_http_200_status_line(&head)
}

/// Dòng đầu tiên của phản hồi có phải dòng trạng thái HTTP 200 không.
/// Mã phải kết thúc đúng ở ranh giới (khoảng trắng/tab/hết dòng) để
/// `2000` không bị nhận nhầm thành `200`.
fn is_http_200_status_line(head: &[u8]) -> bool {
    let line_end = head
        .iter()
        .position(|byte| *byte == b'\n')
        .unwrap_or(head.len());
    let line = &head[..line_end];
    [b"HTTP/1.1 200".as_slice(), b"HTTP/1.0 200".as_slice()]
        .iter()
        .any(|prefix| {
            line.starts_with(prefix)
                && matches!(line.get(prefix.len()), None | Some(b' ' | b'\t' | b'\r'))
        })
}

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

    #[test]
    fn healthcheck_arg_is_detected() {
        assert!(healthcheck_requested(["--healthcheck"]));
        assert!(healthcheck_requested(["--other", "--healthcheck"]));
        assert!(!healthcheck_requested(["--other"]));
        assert!(!healthcheck_requested(Vec::<&str>::new()));
    }

    fn serve_once(status_line: &'static str) -> SocketAddr {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0_u8; 256];
                let _ = stream.read(&mut buf);
                let response = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                );
                let _ = stream.write_all(response.as_bytes());
            }
        });
        addr
    }

    #[test]
    fn probe_health_accepts_http_200() {
        assert!(probe_health(serve_once("200 OK")));
    }

    #[test]
    fn probe_health_rejects_non_200() {
        assert!(!probe_health(serve_once("500 Internal Server Error")));
    }

    #[test]
    fn probe_health_accepts_status_line_split_across_segments() {
        // Dòng trạng thái bị chia thành nhiều segment TCP nhỏ, kèm độ trễ,
        // để một lần read() duy nhất không thể thấy đủ "HTTP/1.1 200".
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0_u8; 256];
                let _ = stream.read(&mut buf);
                for chunk in ["HT", "TP/1.1 20", "0 OK\r", "\nContent-Length: 2\r\n\r\nok"] {
                    let _ = stream.write_all(chunk.as_bytes());
                    let _ = stream.flush();
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        });
        assert!(probe_health(addr));
    }

    #[test]
    fn healthcheck_addr_rejects_invalid_bind_addr() {
        // BIND_ADDR sai phải cho None (thoát failure), không fallback 8080.
        let invalid = RuntimeError::InvalidBindAddr {
            value: "khong-phai-dia-chi".to_owned(),
            source: "khong-phai-dia-chi".parse::<SocketAddr>().unwrap_err(),
        };
        assert_eq!(healthcheck_addr(Err(invalid)), None);
        // Compose dev ghim 0.0.0.0:8080: healthcheck gọi 127.0.0.1:8080.
        let pinned: SocketAddr = "0.0.0.0:8080".parse().unwrap();
        assert_eq!(
            healthcheck_addr(Ok(pinned)),
            Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 8080)))
        );
    }

    #[test]
    fn probe_health_rejects_closed_port() {
        // Bind rồi thả ngay để lấy một cổng gần như chắc chắn đang đóng.
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        assert!(!probe_health(addr));
    }
}
