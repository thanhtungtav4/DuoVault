//! Khung chạy dịch vụ HTTP dùng chung cho app, token-broker, proxy, relay.
//!
//! Cấu hình qua biến môi trường:
//! - `BIND_ADDR` (mặc định `0.0.0.0:8080`)
//! - `RUST_LOG` (mặc định `info`)
//!
//! Tham số dòng lệnh `--healthcheck`: tự gọi `GET /v1/health` tới địa
//! chỉ suy từ `BIND_ADDR` (mặc định `0.0.0.0:8080` khi biến không đặt):
//! bind unspecified (`0.0.0.0`/`[::]`) thì gọi loopback cùng họ địa chỉ
//! (`127.0.0.1`/`[::1]`), bind địa chỉ cụ thể thì gọi chính địa chỉ đó,
//! rồi thoát 0/1, không chạy server. `BIND_ADDR` đặt nhưng sai
//! định dạng thì thoát 1 ngay, không fallback về cổng 8080. Tổng thời gian
//! healthcheck (kết nối + ghi + đọc) bị chặn ở 2 giây, dưới timeout 3 giây
//! của healthcheck Compose dev. Dùng cho healthcheck của Docker Compose vì
//! image distroless không có `curl`/`wget`/shell.
//!
//! `/v1/health` chỉ nói process còn sống. Dịch vụ có phụ thuộc (CSDL) gắn
//! thêm `GET /v1/ready` bằng [`with_ready`]; crate này không biết phụ thuộc
//! đó là gì.
#![forbid(unsafe_code)]

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub use axum::Router;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::{Json, routing::get};
use duovault_contracts::{
    ApiError, ApiErrorBody, ErrorTransport, HealthResponse, SERVICE_UNAVAILABLE,
};
use thiserror::Error;
use tokio::net::TcpListener;
use tokio::sync::{Mutex, Semaphore};
use tracing_subscriber::EnvFilter;

const DEFAULT_BIND_ADDR: &str = "0.0.0.0:8080";

/// Tham số dòng lệnh yêu cầu chế độ healthcheck (xem tài liệu đầu crate).
pub const HEALTHCHECK_ARG: &str = "--healthcheck";

/// Ngân sách tổng cho cả healthcheck (kết nối + ghi + đọc), dưới timeout
/// 3 giây của healthcheck Compose dev để tiến trình tự thoát trước khi bị giết.
const HEALTHCHECK_TOTAL_TIMEOUT: Duration = Duration::from_secs(2);

/// Giới hạn byte đọc khi chờ dòng trạng thái HTTP kết thúc bằng `\r\n`.
const HEALTHCHECK_MAX_HEAD_BYTES: usize = 1024;

/// Kết quả readiness được dùng lại trong khoảng này: endpoint không cần xác
/// thực nên không được để mỗi request thành một truy vấn CSDL.
const READY_CACHE_TTL: Duration = Duration::from_secs(1);

/// Trần cho một lượt kiểm readiness, kể cả khi hàm kiểm quên tự đặt.
const READY_CHECK_TIMEOUT: Duration = Duration::from_secs(3);

/// Bound all in-flight readiness requests (one check + waiters).
/// Operational guard; not a product quota or gate.
const READY_REQUEST_LIMIT: usize = 16;

/// Có tham số `--healthcheck` trong danh sách đối số (đã bỏ tên chương trình) không.
#[must_use]
pub fn healthcheck_requested<I, S>(args: I) -> bool
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    args.into_iter().any(|arg| arg.as_ref() == HEALTHCHECK_ARG)
}

/// Chạy healthcheck đồng bộ: `GET /v1/health` tới địa chỉ suy từ
/// `BIND_ADDR` (xem [`healthcheck_addr`]).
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

/// Địa chỉ healthcheck từ kết quả đọc `BIND_ADDR`: giữ cổng; bind
/// unspecified (`0.0.0.0`/`[::]`) thì gọi loopback cùng họ địa chỉ,
/// bind địa chỉ cụ thể thì gọi chính địa chỉ đó (ép mọi bind về
/// `127.0.0.1` sẽ false-negative khi dịch vụ chỉ nghe IPv6 hoặc một
/// địa chỉ loopback/LAN cụ thể). `BIND_ADDR` sai (`Err`) cho `None`
/// thay vì cổng mặc định.
fn healthcheck_addr(bind: Result<SocketAddr, RuntimeError>) -> Option<SocketAddr> {
    bind.ok().map(|addr| {
        let ip = if addr.ip().is_unspecified() {
            match addr.ip() {
                IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::LOCALHOST),
            }
        } else {
            addr.ip()
        };
        SocketAddr::new(ip, addr.port())
    })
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
    let request = format!("GET /v1/health HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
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
///
/// Phản hồi health được dựng **một lần** tại đây, lúc khởi tạo router:
/// `ServiceInfo` sai (rỗng/quá dài/ký tự điều khiển hay format) panic
/// ngay lúc khởi động thay vì trong handler của từng request; handler
/// chỉ clone bản đã dựng.
///
/// # Panics
///
/// Panic nếu `info.name`/`info.version` không hợp lệ theo
/// `HealthResponse::try_ok`: đây là hằng số lúc biên dịch của dịch vụ,
/// sai là lỗi lập trình phải lộ ngay khi khởi động.
pub fn with_health(info: ServiceInfo, routes: Router) -> Router {
    let health = HealthResponse::try_ok(info.name, info.version).expect(
        "health service name and version must be 1..=64 bytes without control or format characters",
    );
    routes.route(
        "/v1/health",
        get(move || {
            let health = health.clone();
            async move { Json(health) }
        }),
    )
}

/// Thêm `GET /v1/ready` vào router của dịch vụ.
///
/// `check` trả `true` khi mọi phụ thuộc sẵn sàng. Sẵn sàng thì `200` với
/// cùng thân như `/v1/health`; không thì `503` với thân lỗi generic
/// `service.unavailable`, không nói phụ thuộc nào hỏng (lý do chỉ ghi log
/// phía hàm kiểm). Mỗi lúc chạy tối đa một lượt kiểm, kết quả dùng lại
/// [`READY_CACHE_TTL`]. Tối đa 16 request readiness đồng thời;
/// vượt trần trả generic 503 ngay, không xếp thêm hàng.
///
/// # Panics
///
/// Panic lúc dựng router nếu `info` không hợp lệ, như [`with_health`].
pub fn with_ready<F, Fut>(info: ServiceInfo, routes: Router, check: F) -> Router
where
    F: Fn() -> Fut + Send + Sync + 'static,
    Fut: Future<Output = bool> + Send + 'static,
{
    let ready = HealthResponse::try_ok(info.name, info.version).expect(
        "health service name and version must be 1..=64 bytes without control or format characters",
    );
    let transport =
        ErrorTransport::for_code(SERVICE_UNAVAILABLE).expect("service.unavailable is registered");
    let unavailable_status =
        StatusCode::from_u16(transport.http_status()).expect("registry status is valid");
    let unavailable = ApiError::from_public_code(SERVICE_UNAVAILABLE)
        .expect("service.unavailable is registered")
        .into_body();
    let state = Arc::new(ReadyState {
        check,
        ready,
        unavailable,
        unavailable_status,
        last: Mutex::new(None),
        admission: Semaphore::new(READY_REQUEST_LIMIT),
    });
    routes.route(
        "/v1/ready",
        get(move || {
            let state = Arc::clone(&state);
            async move { state.respond().await }
        }),
    )
}

struct ReadyState<F> {
    check: F,
    ready: HealthResponse,
    unavailable: ApiErrorBody,
    unavailable_status: StatusCode,
    last: Mutex<Option<(tokio::time::Instant, bool)>>,
    admission: Semaphore,
}

impl<F, Fut> ReadyState<F>
where
    F: Fn() -> Fut,
    Fut: Future<Output = bool>,
{
    async fn is_ready(&self) -> bool {
        // Giữ khóa suốt lượt kiểm: request đến cùng lúc chờ rồi dùng chung
        // kết quả thay vì tự kiểm.
        let mut last = self.last.lock().await;
        if let Some((at, ready)) = *last
            && at.elapsed() < READY_CACHE_TTL
        {
            return ready;
        }
        let ready = tokio::time::timeout(READY_CHECK_TIMEOUT, (self.check)())
            .await
            .unwrap_or(false);
        *last = Some((tokio::time::Instant::now(), ready));
        ready
    }

    async fn respond(&self) -> Response {
        let no_store = [(header::CACHE_CONTROL, "no-store")];
        // No unbounded queue behind the single-flight mutex. Cancellation
        // and timeout release the permit automatically, no cached result is
        // changed by a refused request.
        let ready = match self.admission.try_acquire() {
            Ok(_permit) => self.is_ready().await,
            Err(_) => false,
        };
        if ready {
            (no_store, Json(self.ready.clone())).into_response()
        } else {
            let body = Json(self.unavailable.clone());
            (self.unavailable_status, no_store, body).into_response()
        }
    }
}

/// Chạy dịch vụ cho tới khi nhận Ctrl-C hoặc SIGTERM.
///
/// # Panics
///
/// Panic trước khi bind nếu `info` không hợp lệ (xem [`with_health`]).
///
/// # Errors
///
/// Trả lỗi khi `BIND_ADDR` sai, không bind được cổng, hoặc server dừng vì lỗi I/O.
pub async fn run(info: ServiceInfo, routes: Router) -> Result<(), RuntimeError> {
    init_tracing();
    // Dựng router + health trước khi bind/log "listening": ServiceInfo
    // sai panic ngay lúc khởi động, không bind cổng hay báo listening
    // rồi mới hỏng.
    let router = with_health(info, routes);
    let addr = bind_addr()?;
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|source| RuntimeError::Bind { addr, source })?;
    tracing::info!(service = info.name, version = info.version, %addr, "listening");
    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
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

    const INFO: ServiceInfo = ServiceInfo {
        name: "test",
        version: "0.0.0",
    };

    async fn get_ready(router: &Router) -> (StatusCode, String, Vec<u8>) {
        let response = router
            .clone()
            .oneshot(Request::get("/v1/ready").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let cache = response.headers()[header::CACHE_CONTROL]
            .to_str()
            .unwrap()
            .to_owned();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        (status, cache, bytes.to_vec())
    }

    #[tokio::test]
    async fn ready_reports_ok_or_a_generic_503() {
        let up = with_ready(INFO, Router::new(), || async { true });
        let (status, cache, body) = get_ready(&up).await;
        assert_eq!((status, cache.as_str()), (StatusCode::OK, "no-store"));
        assert_eq!(
            HealthResponse::from_json_bytes(&body).unwrap(),
            HealthResponse::ok("test", "0.0.0")
        );

        let down = with_ready(INFO, Router::new(), || async { false });
        let (status, cache, body) = get_ready(&down).await;
        assert_eq!(
            (status, cache.as_str()),
            (StatusCode::SERVICE_UNAVAILABLE, "no-store")
        );
        let body = ApiErrorBody::from_json_bytes(&body).unwrap();
        assert_eq!(body.error().code(), SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn health_does_not_run_the_readiness_check() {
        let routes = with_ready(INFO, Router::new(), || async {
            panic!("health must not depend on readiness")
        });
        let response = with_health(INFO, routes)
            .oneshot(Request::get("/v1/health").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test(start_paused = true)]
    async fn ready_shares_one_check_and_refreshes_after_the_ttl() {
        use std::sync::atomic::{AtomicU32, Ordering};

        let calls = Arc::new(AtomicU32::new(0));
        let router = with_ready(INFO, Router::new(), {
            let calls = Arc::clone(&calls);
            move || {
                // Lượt đầu lỗi, các lượt sau đạt.
                let ready = calls.fetch_add(1, Ordering::SeqCst) > 0;
                async move {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    ready
                }
            }
        });
        let (first, second) = tokio::join!(get_ready(&router), get_ready(&router));
        assert_eq!(first.0, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(second.0, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        tokio::time::advance(READY_CACHE_TTL).await;
        assert_eq!(get_ready(&router).await.0, StatusCode::OK);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn readiness_capacity_refuses_excess_without_queue_and_recovers_after_cancel() {
        use std::{
            future::Future,
            task::{Context, Waker},
        };
        // Hold futures by polling directly: no timing-dependent task scheduling.
        let router = with_ready(INFO, Router::new(), std::future::pending::<bool>);
        let mut requests: Vec<_> = (0..READY_REQUEST_LIMIT)
            .map(|_| Box::pin(get_ready(&router)))
            .collect();
        let mut context = Context::from_waker(Waker::noop());
        for future in &mut requests {
            assert!(future.as_mut().poll(&mut context).is_pending());
        }
        let (status, cache, body) =
            tokio::time::timeout(Duration::from_millis(1), get_ready(&router))
                .await
                .expect("excess readiness must not queue behind an in-flight check");
        assert_eq!(
            (status, cache.as_str()),
            (StatusCode::SERVICE_UNAVAILABLE, "no-store")
        );
        assert!(
            String::from_utf8(body)
                .unwrap()
                .contains("service.unavailable")
        );
        drop(requests.pop().unwrap());
        let mut admitted = Box::pin(get_ready(&router));
        assert!(admitted.as_mut().poll(&mut context).is_pending());
    }

    #[tokio::test(start_paused = true)]
    async fn a_hung_readiness_check_becomes_503() {
        let router = with_ready(INFO, Router::new(), std::future::pending::<bool>);
        assert_eq!(get_ready(&router).await.0, StatusCode::SERVICE_UNAVAILABLE);
    }

    #[test]
    #[should_panic(expected = "health service name")]
    fn with_health_panics_at_startup_on_invalid_service_info() {
        // ServiceInfo sai phải panic lúc dựng router (khởi động), không
        // chờ request health đầu tiên.
        let info = ServiceInfo {
            name: "",
            version: "0.0.0",
        };
        let _ = with_health(info, Router::new());
    }

    #[test]
    fn security_poc_health_invalid_info_panics_at_build_not_request() {
        // Mọi ServiceInfo sai (rỗng, quá 64 byte, ký tự điều khiển,
        // format/bidi) panic ngay lúc dựng router; biên đúng 64 byte
        // dựng được. Panic lúc khởi động, không phải trong handler.
        let over_long: &'static str = Box::leak("a".repeat(65).into_boxed_str());
        let at_limit: &'static str = Box::leak("a".repeat(64).into_boxed_str());
        for info in [
            ServiceInfo {
                name: "",
                version: "0.0.0",
            },
            ServiceInfo {
                name: "app",
                version: "",
            },
            ServiceInfo {
                name: over_long,
                version: "0.0.0",
            },
            ServiceInfo {
                name: "app",
                version: over_long,
            },
            ServiceInfo {
                name: "app\ninjected",
                version: "0.0.0",
            },
            ServiceInfo {
                name: "app\u{202e}evil",
                version: "0.0.0",
            },
            ServiceInfo {
                name: "app",
                version: "0.0.0\u{200b}",
            },
        ] {
            let built = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                with_health(info, Router::new())
            }));
            assert!(
                built.is_err(),
                "ServiceInfo sai phải panic lúc dựng: {info:?}"
            );
        }
        let _ = with_health(
            ServiceInfo {
                name: at_limit,
                version: at_limit,
            },
            Router::new(),
        );
    }

    #[tokio::test]
    async fn security_poc_health_only_get_and_no_other_routes() {
        // Health chỉ GET; method khác 405, không route ẩn nào khác
        // được runtime gắn kèm.
        let info = ServiceInfo {
            name: "test",
            version: "0.0.0",
        };
        let router = with_health(info, Router::new());
        for (method, path, expected) in [
            ("GET", "/v1/health", StatusCode::OK),
            ("POST", "/v1/health", StatusCode::METHOD_NOT_ALLOWED),
            ("DELETE", "/v1/health", StatusCode::METHOD_NOT_ALLOWED),
            ("GET", "/v1/health/extra", StatusCode::NOT_FOUND),
            ("GET", "/health", StatusCode::NOT_FOUND),
        ] {
            let response = router
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(path)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), expected, "{method} {path}");
        }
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

    // --- QA độc lập: biên healthcheck/health chưa được khóa ở trên ---

    #[test]
    fn qa_healthcheck_addr_preserves_bind_family_and_specific_ip() {
        // Bind unspecified: loopback cùng họ địa chỉ, giữ cổng.
        for (bind, expected) in [
            ("0.0.0.0:9000", "127.0.0.1:9000"),
            ("[::]:9000", "[::1]:9000"),
            // Bind cụ thể: gọi chính địa chỉ đó, không ép về
            // 127.0.0.1 (dịch vụ chỉ nghe ở địa chỉ này sẽ
            // false-negative nếu ép).
            ("[::1]:9000", "[::1]:9000"),
            ("127.0.0.2:9000", "127.0.0.2:9000"),
            ("192.0.2.10:9000", "192.0.2.10:9000"),
        ] {
            assert_eq!(
                healthcheck_addr(Ok(bind.parse().unwrap())),
                Some(expected.parse().unwrap()),
                "BIND_ADDR {bind}"
            );
        }

        // Tích hợp: server chỉ nghe IPv6 loopback thì địa chỉ suy từ
        // bind [::] phải probe được (bỏ qua nếu môi trường không có
        // IPv6 loopback).
        if let Ok(listener) = std::net::TcpListener::bind((Ipv6Addr::LOCALHOST, 0)) {
            let port = listener.local_addr().unwrap().port();
            std::thread::spawn(move || {
                if let Ok((mut stream, _)) = listener.accept() {
                    let mut buf = [0_u8; 256];
                    let _ = stream.read(&mut buf);
                    let _ = stream.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    );
                }
            });
            let bind: SocketAddr = format!("[::]:{port}").parse().unwrap();
            let target = healthcheck_addr(Ok(bind)).unwrap();
            assert!(probe_health(target), "probe IPv6 loopback {target}");
        }
    }

    #[test]
    fn qa_healthcheck_arg_and_status_line_near_misses() {
        // Chỉ đúng chuỗi "--healthcheck" mới kích hoạt; gần đúng thì
        // không (tiến trình chạy server như thường).
        for args in [
            vec!["--healthcheck=1"],
            vec!["--Healthcheck"],
            vec!["--healthchek"],
            vec![" --healthcheck"],
            vec!["--healthcheck "],
            vec!["healthcheck"],
        ] {
            assert!(!healthcheck_requested(args.clone()), "{args:?}");
        }
        assert!(healthcheck_requested(["--healthcheck", "--healthcheck"]));

        // Dòng trạng thái: chỉ HTTP/1.0|1.1 + mã đúng 200 ở ranh giới.
        for (head, expected) in [
            (b"HTTP/1.1 200 OK\r\n".as_slice(), true),
            (b"HTTP/1.0 200 OK\r\n".as_slice(), true),
            (b"HTTP/1.1 200\tOK\r\n".as_slice(), true),
            (b"HTTP/1.1 2000 Weird\r\n".as_slice(), false),
            (b"HTTP/1.1 20 OK\r\n".as_slice(), false),
            (b"HTTP/1.1 204 No Content\r\n".as_slice(), false),
            (b"HTTP/2 200 OK\r\n".as_slice(), false),
            (b"http/1.1 200 OK\r\n".as_slice(), false),
            (b" HTTP/1.1 200 OK\r\n".as_slice(), false),
            (b"HTTP/1.1  200 OK\r\n".as_slice(), false),
            (b"".as_slice(), false),
        ] {
            assert_eq!(
                is_http_200_status_line(head),
                expected,
                "{:?}",
                String::from_utf8_lossy(head)
            );
        }

        // Qua socket thật: mã 2000 và phản hồi rác đều bị từ chối.
        assert!(!probe_health(serve_once("2000 Weird")));
        assert!(!probe_health(serve_once("204 No Content")));
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0_u8; 256];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(b"HELLO\r\n\r\n");
            }
        });
        assert!(!probe_health(addr));
    }

    #[tokio::test]
    async fn qa_health_head_query_and_trailing_slash() {
        // HEAD đi kèm GET của axum (200, thân rỗng theo HTTP), query
        // string không đổi route, dấu gạch chéo cuối là route khác.
        let info = ServiceInfo {
            name: "test",
            version: "0.0.0",
        };
        let router = with_health(info, Router::new());
        for (method, path, expected) in [
            ("HEAD", "/v1/health", StatusCode::OK),
            ("GET", "/v1/health?probe=1", StatusCode::OK),
            ("GET", "/v1/health/", StatusCode::NOT_FOUND),
            ("PUT", "/v1/health", StatusCode::METHOD_NOT_ALLOWED),
        ] {
            let response = router
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(path)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), expected, "{method} {path}");
            if method == "HEAD" {
                let bytes = response.into_body().collect().await.unwrap().to_bytes();
                assert!(bytes.is_empty(), "HEAD không được có thân");
            }
        }
    }
}
