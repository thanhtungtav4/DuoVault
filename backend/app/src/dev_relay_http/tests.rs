use super::*;
use axum::{body::Body, http::Request};
use tower::ServiceExt;

#[tokio::test]
async fn default_verifier_denies_every_operation_and_never_uses_headers_as_proof() {
    let routes = router(RelayHttp {
        verifier: Box::new(Deny),
        port: Box::new(Deny),
    });
    let mut expected = None;
    for path in [
        "admit", "begin", "part", "stored", "download", "receipt", "cancel", "cleanup",
    ] {
        let response = routes
            .clone()
            .oneshot(
                Request::post(format!("/v1/dev/relay/{path}"))
                    .header("authorization", "Bearer synthetic-not-a-device-proof")
                    .header("x-device-id", "43e56d8c-7259-4621-b014-6c32725fb10f")
                    .body(Body::from("ignored test input"))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        assert!(!status.is_success());
        assert!(!String::from_utf8_lossy(&bytes).contains("synthetic-not-a-device-proof"));
        if let Some((expected_status, expected_bytes)) = &expected {
            assert_eq!(status, *expected_status);
            assert_eq!(&bytes, expected_bytes);
        } else {
            expected = Some((status, bytes));
        }
    }
}
