//! Local-only relay HTTP composition. The normal executable has no verified
//! device-PoP provider: even with RELAY_ENABLED, all operations deny before
//! reading the body. Test injection lives only in this module's test harness.
//! Fixed paths keep account, transfer, object and request IDs out of URI logs.
use std::{future::Future, pin::Pin, sync::Arc};

use axum::{
    Json, Router,
    extract::{Request, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
};
use duovault_contracts::{ApiError, ErrorTransport, VAULT_TRANSFER_NOT_AVAILABLE};
use duovault_domain::{
    ids::{AccountId, DeviceId, VaultTransferId},
    sensitive_action::GrantSessionBinding,
};

use crate::config::{AppConfig, AppEnv};

#[derive(Clone, Copy)]
enum Operation {
    Admit,
    Begin,
    Upload,
    Stored,
    Download,
    Receipt,
    Cancel,
    Cleanup,
}

/// Private capability, never deserialized or taken from request metadata.
/// Production cannot construct it until a real device proof provider is wired.
struct VerifiedActor {
    account: AccountId,
    transfer: VaultTransferId,
    device: DeviceId,
    session: GrantSessionBinding,
    assertion_session: GrantSessionBinding,
}

trait DeviceProofVerifier: Send + Sync {
    fn verify(&self, headers: &HeaderMap, operation: Operation) -> Option<VerifiedActor>;
}

type ReplyFuture<'a> = Pin<Box<dyn Future<Output = Response> + Send + 'a>>;
trait RelayPort: Send + Sync {
    fn execute(
        &self,
        operation: Operation,
        actor: VerifiedActor,
        request: Request,
    ) -> ReplyFuture<'_>;
}

struct Deny;
impl DeviceProofVerifier for Deny {
    fn verify(&self, _: &HeaderMap, _: Operation) -> Option<VerifiedActor> {
        None
    }
}
impl RelayPort for Deny {
    fn execute(&self, _: Operation, actor: VerifiedActor, _: Request) -> ReplyFuture<'_> {
        // Defensive refusal even if a future verifier were attached alone.
        let VerifiedActor {
            account,
            transfer,
            device,
            session,
            assertion_session,
        } = actor;
        let _ = (account, transfer, device, session, assertion_session);
        Box::pin(async { denied() })
    }
}

struct RelayHttp {
    verifier: Box<dyn DeviceProofVerifier>,
    port: Box<dyn RelayPort>,
}

fn denied() -> Response {
    let error = ApiError::from_public_code(VAULT_TRANSFER_NOT_AVAILABLE).expect("closed code");
    let status = ErrorTransport::for_code(VAULT_TRANSFER_NOT_AVAILABLE).expect("closed code");
    (
        StatusCode::from_u16(status.http_status()).expect("closed status"),
        Json(error.into_body()),
    )
        .into_response()
}

async fn dispatch(state: Arc<RelayHttp>, operation: Operation, request: Request) -> Response {
    let Some(actor) = state.verifier.verify(request.headers(), operation) else {
        return denied();
    };
    state.port.execute(operation, actor, request).await
}

fn router(state: RelayHttp) -> Router {
    macro_rules! op {
        ($operation:ident) => {
            post(
                |State(state): State<Arc<RelayHttp>>, request: Request| async move {
                    dispatch(state, Operation::$operation, request).await
                },
            )
        };
    }
    Router::new()
        .route("/v1/dev/relay/admit", op!(Admit))
        .route("/v1/dev/relay/begin", op!(Begin))
        .route("/v1/dev/relay/part", op!(Upload))
        .route("/v1/dev/relay/stored", op!(Stored))
        .route("/v1/dev/relay/download", op!(Download))
        .route("/v1/dev/relay/receipt", op!(Receipt))
        .route("/v1/dev/relay/cancel", op!(Cancel))
        .route("/v1/dev/relay/cleanup", op!(Cleanup))
        .with_state(Arc::new(state))
}

/// Install only in validated local dev. No environment variable or request
/// header can enable fixture proof in the normal executable.
#[must_use]
pub fn build_dev_relay_router(config: &AppConfig) -> Option<Router> {
    (config.env() == AppEnv::Dev && config.relay_enabled()).then(|| {
        router(RelayHttp {
            verifier: Box::new(Deny),
            port: Box::new(Deny),
        })
    })
}

#[cfg(test)]
mod tests;

#[cfg(all(test, unix, pg17_tests))]
mod fixture;
