//! Local device-registry transport. Until ADR-0010 has an approved real
//! verifier, the executable never accepts an OTP token as a device proof.
//! Even when explicitly enabled in dev, every request fails closed before
//! reading body bytes. The disposable fixture uses a private typed verifier.
use crate::config::{AppConfig, AppEnv};
use axum::{
    Json, Router,
    extract::{Request, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
};
use duovault_contracts::{ApiError, DEVICE_REGISTRY_NOT_AVAILABLE, ErrorTransport};
use duovault_domain::{
    device_registry::{ExpectedDeviceBinding, VerifiedPendingDeviceRequestAssertion},
    ids::DeviceId,
};
use std::{future::Future, pin::Pin, sync::Arc};
use uuid::Uuid;

#[derive(Clone, Copy)]
enum Operation {
    Bind,
    Pending,
    PendingStatus,
    List,
    Approve,
    Revoke,
}
// Fixture-only business authority. The ordinary executable has no such value.
#[cfg(all(test, unix, pg17_tests))]
type TrustedActionSlot = Option<fixture::TrustedAction>;
#[cfg(not(all(test, unix, pg17_tests)))]
type TrustedActionSlot = ();
// Private capabilities: verified server facts, not deserializable client IDs.
struct VerifiedCandidate {
    expected: ExpectedDeviceBinding,
    session: Uuid,
    candidate: DeviceId,
    assertion: Option<VerifiedPendingDeviceRequestAssertion>,
    trusted_action: TrustedActionSlot,
}
trait DeviceVerifier: Send + Sync {
    fn verify(&self, headers: &HeaderMap, operation: Operation) -> Option<VerifiedCandidate>;
}
type ReplyFuture<'a> = Pin<Box<dyn Future<Output = Response> + Send + 'a>>;
trait RegistryPort: Send + Sync {
    fn execute(
        &self,
        operation: Operation,
        actor: VerifiedCandidate,
        request: Request,
    ) -> ReplyFuture<'_>;
}
struct Deny;
impl DeviceVerifier for Deny {
    fn verify(&self, _: &HeaderMap, _: Operation) -> Option<VerifiedCandidate> {
        None
    }
}
impl RegistryPort for Deny {
    fn execute(&self, _: Operation, actor: VerifiedCandidate, _: Request) -> ReplyFuture<'_> {
        let VerifiedCandidate {
            expected,
            session,
            candidate,
            assertion,
            trusted_action,
        } = actor;
        let _ = (expected, session, candidate, assertion, trusted_action);
        Box::pin(async { denied() })
    }
}
struct RegistryHttp {
    verifier: Box<dyn DeviceVerifier>,
    port: Box<dyn RegistryPort>,
}
fn denied() -> Response {
    let error = ApiError::from_public_code(DEVICE_REGISTRY_NOT_AVAILABLE).expect("closed code");
    let status = ErrorTransport::for_code(DEVICE_REGISTRY_NOT_AVAILABLE).expect("closed code");
    (
        StatusCode::from_u16(status.http_status()).expect("closed status"),
        Json(error.into_body()),
    )
        .into_response()
}
async fn dispatch(state: Arc<RegistryHttp>, operation: Operation, request: Request) -> Response {
    let mut reply = if let Some(actor) = state.verifier.verify(request.headers(), operation) {
        state.port.execute(operation, actor, request).await
    } else {
        denied()
    };
    reply.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    reply
}
fn router(state: RegistryHttp) -> Router {
    macro_rules! op {
        ($operation:ident) => {
            post(
                |State(state): State<Arc<RegistryHttp>>, request: Request| async move {
                    dispatch(state, Operation::$operation, request).await
                },
            )
        };
    }
    Router::new()
        .route("/v1/dev/devices/bind", op!(Bind))
        .route("/v1/dev/devices/pending", op!(Pending))
        .route("/v1/dev/devices/pending-status", op!(PendingStatus))
        .route("/v1/dev/devices/list", op!(List))
        .route("/v1/dev/devices/approve", op!(Approve))
        .route("/v1/dev/devices/revoke", op!(Revoke))
        .with_state(Arc::new(state))
}
/// Only validated local dev may install these routes; real proof is unwired.
#[must_use]
pub fn build_dev_device_registry_router(config: &AppConfig) -> Option<Router> {
    (config.env() == AppEnv::Dev && config.device_registry_enabled()).then(|| {
        router(RegistryHttp {
            verifier: Box::new(Deny),
            port: Box::new(Deny),
        })
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, http::Request};
    use tower::ServiceExt;
    #[tokio::test]
    async fn forged_headers_and_otp_token_cannot_act_as_a_device() {
        let routes = router(RegistryHttp {
            verifier: Box::new(Deny),
            port: Box::new(Deny),
        });
        let mut expected = None;
        for path in [
            "bind",
            "pending",
            "pending-status",
            "list",
            "approve",
            "revoke",
        ] {
            let reply = routes
                .clone()
                .oneshot(
                    Request::post(format!("/v1/dev/devices/{path}"))
                        .header("authorization", "Bearer fake-otp-token")
                        .header("x-device-id", "43e56d8c-7259-4621-b014-6c32725fb10f")
                        .body(Body::from("ignored test input"))
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = reply.status();
            let body = axum::body::to_bytes(reply.into_body(), 4096).await.unwrap();
            assert!(!status.is_success());
            assert!(!String::from_utf8_lossy(&body).contains("fake-otp-token"));
            if let Some((s, b)) = &expected {
                assert_eq!(status, *s);
                assert_eq!(&body, b);
            } else {
                expected = Some((status, body));
            }
        }
    }
}

#[cfg(all(test, unix, pg17_tests))]
pub(crate) mod fixture;
