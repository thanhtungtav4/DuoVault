//! Local Space transport. Actual proof/key provisioning is unimplemented;
//! the ordinary executable denies every request before reading the body.
//! The disposable PG17 fixture supplies independent typed proof and action.
use crate::config::{AppConfig, AppEnv};
use axum::{
    Json, Router,
    extract::{Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header::CACHE_CONTROL},
    response::{IntoResponse, Response},
    routing::post,
};
use duovault_contracts::{ApiError, ErrorTransport, SPACE_MEMBERSHIP_NOT_AVAILABLE};
use std::{future::Future, pin::Pin, sync::Arc};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Operation {
    Create,
    List,
    InviteGeneration,
    InviteIssue,
    InviteConsume,
    InviteCancel,
    PendingReject,
    PendingWithdraw,
    PendingExpiry,
    Confirm,
    Revoke,
    Leave,
}
#[cfg(all(test, unix, pg17_tests))]
type Verified = fixture::VerifiedAction;
#[cfg(not(all(test, unix, pg17_tests)))]
struct Verified;
trait SpaceVerifier: Send + Sync {
    fn verify(&self, headers: &HeaderMap, op: Operation) -> Option<Verified>;
}
type ReplyFuture<'a> = Pin<Box<dyn Future<Output = Response> + Send + 'a>>;
trait SpacePort: Send + Sync {
    fn execute(&self, action: Verified, request: Request) -> ReplyFuture<'_>;
}
struct Deny;
impl SpaceVerifier for Deny {
    fn verify(&self, _: &HeaderMap, _: Operation) -> Option<Verified> {
        None
    }
}
impl SpacePort for Deny {
    fn execute(&self, _: Verified, _: Request) -> ReplyFuture<'_> {
        Box::pin(async { denied() })
    }
}
struct SpaceHttp {
    verifier: Box<dyn SpaceVerifier>,
    port: Box<dyn SpacePort>,
}
fn denied() -> Response {
    let code = SPACE_MEMBERSHIP_NOT_AVAILABLE;
    let error = ApiError::from_public_code(code).expect("known closed code");
    let status = ErrorTransport::for_code(code).expect("known closed status");
    (
        StatusCode::from_u16(status.http_status()).expect("known closed status"),
        Json(error.into_body()),
    )
        .into_response()
}
async fn dispatch(state: Arc<SpaceHttp>, operation: Operation, request: Request) -> Response {
    let Some(action) = state.verifier.verify(request.headers(), operation) else {
        return denied();
    };
    state.port.execute(action, request).await
}
async fn no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}
fn router(state: SpaceHttp) -> Router {
    macro_rules! op {
        ($operation:ident) => {
            post(
                |State(state): State<Arc<SpaceHttp>>, request: Request| async move {
                    dispatch(state, Operation::$operation, request).await
                },
            )
        };
    }
    Router::new()
        .route("/v1/dev/spaces/create", op!(Create))
        .route("/v1/dev/spaces/list", op!(List))
        .route("/v1/dev/spaces/invite-generation", op!(InviteGeneration))
        .route("/v1/dev/spaces/invite-issue", op!(InviteIssue))
        .route("/v1/dev/spaces/invite-consume", op!(InviteConsume))
        .route("/v1/dev/spaces/invite-cancel", op!(InviteCancel))
        .route("/v1/dev/spaces/pending-reject", op!(PendingReject))
        .route("/v1/dev/spaces/pending-withdraw", op!(PendingWithdraw))
        .route("/v1/dev/spaces/pending-expiry", op!(PendingExpiry))
        .route("/v1/dev/spaces/confirm", op!(Confirm))
        .route("/v1/dev/spaces/revoke", op!(Revoke))
        .route("/v1/dev/spaces/leave", op!(Leave))
        .layer(axum::middleware::map_response(no_store))
        .with_state(Arc::new(state))
}
/// Validated dev config only; no real verifier exists.
#[must_use]
pub fn build_dev_space_router(config: &AppConfig) -> Option<Router> {
    (config.env() == AppEnv::Dev && config.space_enabled()).then(|| {
        router(SpaceHttp {
            verifier: Box::new(Deny),
            port: Box::new(Deny),
        })
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::{Body, to_bytes},
        http::Request,
    };
    use tower::ServiceExt;
    #[tokio::test]
    async fn forged_space_headers_are_generically_denied() {
        let r = router(SpaceHttp {
            verifier: Box::new(Deny),
            port: Box::new(Deny),
        });
        let mut expected = None;
        for path in [
            "create",
            "list",
            "invite-generation",
            "invite-issue",
            "invite-consume",
            "invite-cancel",
            "pending-reject",
            "pending-withdraw",
            "pending-expiry",
            "confirm",
            "revoke",
            "leave",
        ] {
            let response = r
                .clone()
                .oneshot(
                    Request::post(format!("/v1/dev/spaces/{path}"))
                        .header("authorization", "Bearer fixture-otp-token")
                        .header("x-test-space-proof", "disposable-space-proof")
                        .body(Body::from("invalid caller body"))
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = response.status();
            assert_eq!(response.headers().get(CACHE_CONTROL).unwrap(), "no-store");
            assert!(!status.is_success());
            let bytes = to_bytes(response.into_body(), 4096).await.unwrap();
            if let Some((s, b)) = &expected {
                assert_eq!(status, *s);
                assert_eq!(&bytes, b);
            } else {
                expected = Some((status, bytes));
            }
        }
    }
}
#[cfg(all(test, unix, pg17_tests))]
pub(crate) mod fixture;
