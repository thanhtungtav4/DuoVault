//! Local-dev HTTP transport for OTP. The normal binary will install this
//! only after validated dev login configuration.
//! Request headers are untrusted except Caddy's overwrite on the private
//! login network, with the real TCP peer checked before parsing the header.

use std::{
    convert::Infallible,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use axum::{
    Json, Router,
    body::{Body, Bytes},
    extract::{ConnectInfo, Request, State},
    http::{HeaderValue, StatusCode, header},
    middleware,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use duovault_contracts::{
    AUTH_NOT_AVAILABLE, ApiError, ErrorTransport, OTP_NOT_AVAILABLE, REQUEST_INVALID,
    REQUEST_TOO_LARGE, SERVICE_UNAVAILABLE,
    login::{
        MAX_OTP_REQUEST_BODY_BYTES, MAX_OTP_VERIFICATION_BODY_BYTES,
        MAX_SESSION_REQUEST_BODY_BYTES, OtpRequest, OtpVerification, SessionToken,
    },
};
use duovault_postgres::PgStore;
use http_body_util::BodyExt;
use tokio::{
    sync::mpsc,
    time::{Instant, sleep_until, timeout},
};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    config::AppConfig,
    dev_login_issue::{DevLoginIssue, IssueError, PendingOtpMail},
    dev_login_verify::DevLoginVerify,
    dev_mailpit::MailpitSender,
};

const CADDY_LOGIN_PEER: Ipv4Addr = Ipv4Addr::new(172, 30, 254, 2);
const CLIENT_IP_HEADER: &str = "x-duetvault-client-ip";
const BODY_DEADLINE: Duration = Duration::from_secs(5);
const ISSUE_FLOOR: Duration = Duration::from_millis(100);
const MAIL_QUEUE: usize = 16;

struct LoginHttp {
    config: AppConfig,
    store: PgStore,
    mail: mpsc::Sender<PendingOtpMail>,
}

fn client_ip(request: &Request) -> Option<IpAddr> {
    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()?
        .0
        .ip();
    if peer != IpAddr::V4(CADDY_LOGIN_PEER) {
        return None;
    }
    let headers = request.headers().get_all(CLIENT_IP_HEADER);
    let mut values = headers.iter();
    let ip = values.next()?.to_str().ok()?.parse().ok()?;
    values.next().is_none().then_some(ip)
}

fn otp_ip(ip: IpAddr) -> Option<Ipv4Addr> {
    match ip {
        IpAddr::V4(ip) => Some(ip),
        IpAddr::V6(ip) => ip.to_ipv4_mapped(), // Q10: dev OTP remains IPv4
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyFailure {
    Invalid,
    TooLarge,
}

async fn bounded_body(mut body: Body, cap: usize) -> Result<Zeroizing<Vec<u8>>, BodyFailure> {
    timeout(BODY_DEADLINE, async {
        let mut bytes = Zeroizing::new(Vec::with_capacity(cap));
        while let Some(frame) = body.frame().await {
            let data = frame
                .map_err(|_| BodyFailure::Invalid)?
                .into_data()
                .map_err(|_| BodyFailure::Invalid)?;
            if data.len() > cap - bytes.len() {
                if let Ok(mut unique) = data.try_into_mut() {
                    unique.as_mut().zeroize();
                }
                return Err(BodyFailure::TooLarge);
            }
            bytes.extend_from_slice(&data);
            // Best effort wipe a uniquely owned frame. Shared framework/network
            // buffers cannot be wiped here; all our explicit copies zeroize.
            if let Ok(mut unique) = data.try_into_mut() {
                unique.as_mut().zeroize();
            }
        }
        Ok(bytes)
    })
    .await
    .map_err(|_| BodyFailure::Invalid)?
}

fn error(code: &'static str) -> Response {
    let transport = ErrorTransport::for_code(code).expect("closed registry code");
    let status = StatusCode::from_u16(transport.http_status()).expect("registry HTTP status");
    let body = ApiError::from_public_code(code)
        .expect("closed registry code")
        .into_body();
    (status, Json(body)).into_response()
}

fn body_error(failure: BodyFailure) -> Response {
    error(match failure {
        BodyFailure::Invalid => REQUEST_INVALID,
        BodyFailure::TooLarge => REQUEST_TOO_LARGE,
    })
}

fn json_request(request: &Request) -> bool {
    let values = request.headers().get_all(header::CONTENT_TYPE);
    let mut headers = values.iter();
    let Some(content_type) = headers.next().and_then(|v| v.to_str().ok()) else {
        return false;
    };
    headers.next().is_none()
        && content_type
            .split(';')
            .next()
            .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("application/json"))
}

// First frame is always the response; only a subsequent poll at body end
// hands off pending mail. Neither handler nor first-byte poll sends mail.
// A body dropped before end drops the code, no detached retry.
enum AfterBody<T> {
    Data(Bytes, Option<T>, mpsc::Sender<T>),
    Finish(Option<T>, mpsc::Sender<T>),
}

fn body_then_enqueue<T: Send + 'static>(
    bytes: Bytes,
    pending: Option<T>,
    sender: mpsc::Sender<T>,
) -> Body {
    let stream = futures_util::stream::unfold(
        AfterBody::Data(bytes, pending, sender),
        |phase| async move {
            match phase {
                AfterBody::Data(bytes, pending, sender) => Some((
                    Ok::<Bytes, Infallible>(bytes),
                    AfterBody::Finish(pending, sender),
                )),
                AfterBody::Finish(pending, sender) => {
                    if let Some(pending) = pending
                        && sender.try_send(pending).is_err()
                    {
                        tracing::warn!("dev mail queue unavailable");
                    }
                    None
                }
            }
        },
    );
    Body::from_stream(stream)
}

async fn no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn issue(State(state): State<Arc<LoginHttp>>, request: Request) -> Response {
    let Some(ip) = client_ip(&request).and_then(otp_ip) else {
        return error(REQUEST_INVALID);
    };
    if !json_request(&request) {
        return error(REQUEST_INVALID);
    }
    let body = match bounded_body(request.into_body(), MAX_OTP_REQUEST_BODY_BYTES).await {
        Ok(body) => body,
        Err(failure) => return body_error(failure),
    };
    let req = match OtpRequest::from_json_bytes(&body) {
        Ok(req) => req,
        Err(e) => return error(e.public_code()),
    };
    drop(body);
    let Some(service) = DevLoginIssue::from_config(&state.config) else {
        return error(SERVICE_UNAVAILABLE);
    };
    let deadline = Instant::now() + ISSUE_FLOOR;
    let result = service.issue(&state.store, ip, req).await;
    sleep_until(deadline).await;
    let (accepted, pending) = match result {
        Ok(reply) => reply.into_parts(),
        Err(IssueError::Invalid) => return error(REQUEST_INVALID),
        Err(IssueError::Unavailable) => return error(SERVICE_UNAVAILABLE),
    };
    let Ok(bytes) = serde_json::to_vec(&accepted) else {
        return error(SERVICE_UNAVAILABLE);
    };
    (
        StatusCode::ACCEPTED,
        [(header::CONTENT_TYPE, "application/json")],
        body_then_enqueue(Bytes::from(bytes), pending, state.mail.clone()),
    )
        .into_response()
}

async fn verify(State(state): State<Arc<LoginHttp>>, request: Request) -> Response {
    let Some(ip) = client_ip(&request).and_then(otp_ip) else {
        return error(REQUEST_INVALID);
    };
    if !json_request(&request) {
        return error(REQUEST_INVALID);
    }
    let body = match bounded_body(request.into_body(), MAX_OTP_VERIFICATION_BODY_BYTES).await {
        Ok(body) => body,
        Err(failure) => return body_error(failure),
    };
    let req = match OtpVerification::from_json_bytes(&body) {
        Ok(req) => req,
        Err(e) => return error(e.public_code()),
    };
    drop(body);
    let Some(service) = DevLoginVerify::from_config(&state.config) else {
        return error(SERVICE_UNAVAILABLE);
    };
    match service.verify(&state.store, ip, req).await {
        Ok(Some(verified)) => (StatusCode::OK, Json(verified)).into_response(),
        Ok(None) => error(OTP_NOT_AVAILABLE),
        Err(_) => error(SERVICE_UNAVAILABLE),
    }
}

fn bearer(request: &Request) -> Option<SessionToken> {
    let mut headers = request.headers().get_all(header::AUTHORIZATION).iter();
    let token = SessionToken::from_authorization_header(headers.next()?.as_bytes())?;
    headers.next().is_none().then_some(token)
}

// Bodyless contract applies before auth failure. Never pass raw bearer
// to logs or the rate store, and never acknowledge a denied logout.
async fn session_request(request: Request) -> Result<(IpAddr, SessionToken), &'static str> {
    let ip = client_ip(&request);
    let token = bearer(&request);
    bounded_body(request.into_body(), MAX_SESSION_REQUEST_BODY_BYTES)
        .await
        .map_err(|failure| match failure {
            BodyFailure::Invalid => REQUEST_INVALID,
            BodyFailure::TooLarge => REQUEST_TOO_LARGE,
        })?;
    ip.zip(token).ok_or(AUTH_NOT_AVAILABLE)
}

async fn session(State(state): State<Arc<LoginHttp>>, request: Request) -> Response {
    let (ip, token) = match session_request(request).await {
        Ok(parts) => parts,
        Err(code) => return error(code),
    };
    let Some(service) = DevLoginVerify::from_config(&state.config) else {
        return error(SERVICE_UNAVAILABLE);
    };
    match service.session(&state.store, ip, &token).await {
        Ok(Some(status)) => (StatusCode::OK, Json(status)).into_response(),
        Ok(None) => error(AUTH_NOT_AVAILABLE),
        Err(_) => error(SERVICE_UNAVAILABLE),
    }
}

async fn logout(State(state): State<Arc<LoginHttp>>, request: Request) -> Response {
    let (ip, token) = match session_request(request).await {
        Ok(parts) => parts,
        Err(code) => return error(code),
    };
    let Some(service) = DevLoginVerify::from_config(&state.config) else {
        return error(SERVICE_UNAVAILABLE);
    };
    match service.logout(&state.store, ip, &token).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(_) => error(SERVICE_UNAVAILABLE),
    }
}

/// Only construct with validated dev login config. The queue is bounded and
/// sender errors never retry, log a code/address, or change the response.
#[must_use]
pub fn build_dev_login_router(config: AppConfig, store: PgStore) -> Option<Router> {
    let sender = MailpitSender::from_config(&config)?;
    let (mail, mut receiver) = mpsc::channel::<PendingOtpMail>(MAIL_QUEUE);
    tokio::spawn(async move {
        while let Some(pending) = receiver.recv().await {
            if pending.send(&sender).await.is_err() {
                tracing::warn!("dev Mailpit send unavailable");
            }
        }
    });
    let state = Arc::new(LoginHttp {
        config,
        store,
        mail,
    });
    Some(
        Router::new()
            .route("/v1/auth/otp/requests", post(issue))
            .route("/v1/auth/otp/verifications", post(verify))
            .route("/v1/session", get(session).delete(logout))
            .with_state(state)
            .layer(middleware::map_response(no_store)),
    )
}

#[cfg(test)]
mod tests;
