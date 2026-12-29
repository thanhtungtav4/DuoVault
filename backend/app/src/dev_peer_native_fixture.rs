//! Explicit Work10 host test, not a simulator/emulator or real PoP claim.
//! Kept outside the ordinary Space HTTP group; an absent host binary can
//! never silently count as a successful native integration test.
#![allow(clippy::unwrap_used)]

#[tokio::test]
#[ignore = "requires explicit compiled local Swift host executable and disposable PG17"]
async fn actual_two_host_metadata_sessions() {
    let binary = std::path::PathBuf::from(std::env::var_os("DUETVAULT_PEER_HOST_BIN").unwrap());
    let path = binary.canonicalize().unwrap();
    assert!(path.is_file());
    assert_eq!(path.file_name().unwrap(), "dev-peer-metadata-host");
    assert!(
        path.starts_with(std::env::temp_dir().canonicalize().unwrap())
            || path.starts_with("/private/tmp")
            || path.starts_with("/tmp")
    );
    crate::dev_space_http::fixture::run_peer_native_metadata_journey(Some(&path)).await;
}

#[tokio::test]
#[ignore = "requires explicitly compiled local Swift host with synthetic core and disposable PG17"]
async fn actual_host_encrypted_image_upload() {
    let binary =
        std::path::PathBuf::from(std::env::var_os("DUETVAULT_PEER_UPLOAD_HOST_BIN").unwrap());
    let path = binary.canonicalize().unwrap();
    assert!(path.is_file());
    assert_eq!(path.file_name().unwrap(), "dev-peer-upload-host");
    assert!(path.starts_with("/private/tmp") || path.starts_with("/tmp"));
    crate::dev_upload_http::peer_host_upload(&path).await;
}

#[tokio::test]
#[ignore = "requires explicitly compiled local Swift host with synthetic core and disposable PG17"]
async fn actual_two_host_encrypted_image_exchange() {
    let binary =
        std::path::PathBuf::from(std::env::var_os("DUETVAULT_PEER_UPLOAD_HOST_BIN").unwrap());
    let path = binary.canonicalize().unwrap();
    assert!(path.is_file());
    assert_eq!(path.file_name().unwrap(), "dev-peer-upload-host");
    assert!(path.starts_with("/private/tmp") || path.starts_with("/tmp"));
    crate::dev_upload_http::peer_host_upload_download(&path).await;
}
