#![allow(clippy::unwrap_used)]
use super::*;

fn request(peer: &str, ips: &[&str]) -> Request {
    let mut request = Request::new(Body::empty());
    request
        .extensions_mut()
        .insert(ConnectInfo(peer.parse::<SocketAddr>().unwrap()));
    for ip in ips {
        request
            .headers_mut()
            .append(CLIENT_IP_HEADER, HeaderValue::from_str(ip).unwrap());
    }
    request
}

#[test]
fn trusted_peer_and_single_client_ip_only() {
    let trusted = "172.30.254.2:12345";
    let mut req = request(trusted, &["192.0.2.1"]);
    req.headers_mut()
        .insert("x-forwarded-for", HeaderValue::from_static("192.0.2.2"));
    assert_eq!(client_ip(&req), Some("192.0.2.1".parse().unwrap()));
    assert_eq!(
        client_ip(&request("172.30.254.3:12345", &["192.0.2.1"])),
        None
    );
    assert_eq!(
        client_ip(&request(trusted, &["192.0.2.1", "192.0.2.1"])),
        None
    );
    assert_eq!(
        client_ip(&request(trusted, &["192.0.2.1, 192.0.2.2"])),
        None
    );
    assert_eq!(client_ip(&request(trusted, &[])), None);
    assert_eq!(
        client_ip(&request(trusted, &["2001:db8:1:2::1"])),
        Some("2001:db8:1:2::1".parse().unwrap())
    );
    assert_eq!(otp_ip("2001:db8:1:2::1".parse().unwrap()), None);
    assert_eq!(
        otp_ip("::ffff:192.0.2.1".parse().unwrap()),
        Some(Ipv4Addr::new(192, 0, 2, 1))
    );
}

#[tokio::test]
async fn body_caps_include_chunked_and_bodyless() {
    assert_eq!(
        bounded_body(Body::from("abc"), 3).await.unwrap().as_slice(),
        b"abc"
    );
    assert_eq!(
        bounded_body(Body::from("abcd"), 3).await.unwrap_err(),
        BodyFailure::TooLarge
    );
    let chunks = futures_util::stream::iter([
        Ok::<_, Infallible>(Bytes::from_static(b"ab")),
        Ok(Bytes::from_static(b"cd")),
    ]);
    assert_eq!(
        bounded_body(Body::from_stream(chunks), 3)
            .await
            .unwrap_err(),
        BodyFailure::TooLarge
    );
    assert!(bounded_body(Body::empty(), 0).await.unwrap().is_empty());
    assert_eq!(
        bounded_body(Body::from("x"), 0).await.unwrap_err(),
        BodyFailure::TooLarge
    );
}

#[tokio::test]
async fn mail_is_not_queued_until_acceptance_body_end() {
    let (tx, mut rx) = mpsc::channel::<u8>(1);
    let mut body = body_then_enqueue(Bytes::from_static(b"accepted"), Some(42), tx.clone());
    assert!(rx.try_recv().is_err());
    assert_eq!(
        body.frame().await.unwrap().unwrap().into_data().unwrap(),
        Bytes::from_static(b"accepted")
    );
    assert!(rx.try_recv().is_err());
    assert!(body.frame().await.is_none());
    assert_eq!(rx.try_recv().unwrap(), 42);
    let mut aborted = body_then_enqueue(Bytes::from_static(b"accepted"), Some(43), tx);
    assert!(aborted.frame().await.is_some());
    drop(aborted);
    assert!(rx.try_recv().is_err());
}

#[test]
fn strict_single_json_content_type() {
    let mut req = Request::new(Body::empty());
    assert!(!json_request(&req));
    req.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    assert!(json_request(&req));
    req.headers_mut().append(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    assert!(!json_request(&req));
    req.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
    assert!(!json_request(&req));
}

#[tokio::test]
async fn bearer_is_single_bodyless_and_preserves_ipv6() {
    let mut req = request("172.30.254.2:12345", &["2001:db8:1:2::1"]);
    let auth = HeaderValue::from_str(&format!("Bearer {}", "ab".repeat(32))).unwrap();
    req.headers_mut()
        .append(header::AUTHORIZATION, auth.clone());
    let (ip, token) = session_request(req).await.unwrap();
    assert_eq!(ip, "2001:db8:1:2::1".parse::<IpAddr>().unwrap());
    assert_eq!(token.as_bytes(), &[0xab; 32]);

    let mut req = request("172.30.254.2:12345", &["192.0.2.1"]);
    req.headers_mut()
        .append(header::AUTHORIZATION, auth.clone());
    req.headers_mut()
        .append(header::AUTHORIZATION, auth.clone());
    assert_eq!(session_request(req).await.unwrap_err(), AUTH_NOT_AVAILABLE);

    let mut req = request("172.30.254.3:12345", &["192.0.2.1"]);
    req.headers_mut().append(header::AUTHORIZATION, auth);
    assert_eq!(session_request(req).await.unwrap_err(), AUTH_NOT_AVAILABLE);

    let mut req = request("172.30.254.2:12345", &["192.0.2.1"]);
    *req.body_mut() = Body::from("x");
    assert_eq!(session_request(req).await.unwrap_err(), REQUEST_TOO_LARGE);
}
