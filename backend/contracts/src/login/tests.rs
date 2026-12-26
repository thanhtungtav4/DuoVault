use super::*;
use crate::{ApiError, ErrorTransport};

const ID: &str = "3F2504E0-4F89-41D3-9A0C-0305E82C3301";
const HEX: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

fn counting_bytes() -> Zeroizing<[u8; OPAQUE_BYTES]> {
    Zeroizing::new(std::array::from_fn(|i| u8::try_from(i).unwrap()))
}

fn request(email: &str, id: &str) -> Result<OtpRequest, LoginRequestError> {
    let body = serde_json::json!({ "email": email, "installation_id": id });
    OtpRequest::from_json_bytes(body.to_string().as_bytes())
}

fn verification(
    reference: &str,
    code: &str,
    id: &str,
) -> Result<OtpVerification, LoginRequestError> {
    let body = serde_json::json!({
        "login_request": reference, "code": code, "installation_id": id
    });
    OtpVerification::from_json_bytes(body.to_string().as_bytes())
}

#[test]
fn accepts_well_formed_requests() {
    let parsed = request("An.Nguyen+x@example.test", ID).unwrap();
    assert_eq!(parsed.email.as_str(), "An.Nguyen+x@example.test");
    assert_eq!(
        parsed.installation_id.as_rate_limit_key()[..2],
        [0x3f, 0x25]
    );
    assert!(request("a@b.test", &ID.to_lowercase()).is_ok());

    let parsed = verification(HEX, "012345", ID).unwrap();
    assert_eq!(parsed.login_request.as_bytes(), &*counting_bytes());
    assert_eq!(parsed.code.as_bytes(), b"012345");
    assert_eq!(
        parsed.installation_id.as_rate_limit_key()[..2],
        [0x3f, 0x25]
    );
}

#[test]
fn rejects_malformed_json_shapes() {
    let pair = format!(r#""email":"a@b.test","installation_id":"{ID}""#);
    assert!(OtpRequest::from_json_bytes(format!("{{{pair}}}").as_bytes()).is_ok());
    let cases = [
        String::new(),
        "null".into(),
        "{}".into(),
        format!("{{{pair}"),
        format!("{{{pair}}}x"),
        format!("{{{pair},\"device_id\":\"{ID}\"}}"),
        format!("{{{pair},\"email\":\"c@d.test\"}}"),
        format!(r#"["a@b.test","{ID}"]"#),
        format!("[{{{pair}}}]"),
        r#"{"email":"a@b.test"}"#.into(),
        format!(r#"{{"email":null,"installation_id":"{ID}"}}"#),
        format!(r#"{{"email":["a@b.test"],"installation_id":"{ID}"}}"#),
        format!(r#"{{"Email":"a@b.test","installation_id":"{ID}"}}"#),
    ];
    for body in cases {
        assert_eq!(
            OtpRequest::from_json_bytes(body.as_bytes()).unwrap_err(),
            LoginRequestError::Invalid,
            "{body}"
        );
    }
    let not_utf8 = [
        b"{\"email\":\"\xff\",\"installation_id\":\"".as_slice(),
        ID.as_bytes(),
        b"\"}",
    ]
    .concat();
    assert!(OtpRequest::from_json_bytes(&not_utf8).is_err());

    let fields = format!(r#""login_request":"{HEX}","installation_id":"{ID}""#);
    assert!(
        OtpVerification::from_json_bytes(format!(r#"{{{fields},"code":"012345"}}"#).as_bytes())
            .is_ok()
    );
    for body in [
        format!(r#"["{HEX}","012345","{ID}"]"#),
        format!(r#"{{"login_request":"{HEX}","code":"012345"}}"#),
        format!(r#"{{{fields}}}"#),
        format!(r#"{{{fields},"code":123456}}"#),
        format!(r#"{{{fields},"code":"012345","code":"012345"}}"#),
        format!(r#"{{{fields},"code":"012345","challenge_id":"{ID}"}}"#),
        format!(r#"{{{fields},"code":"012345","device_id":"{ID}"}}"#),
    ] {
        assert_eq!(
            OtpVerification::from_json_bytes(body.as_bytes()).unwrap_err(),
            LoginRequestError::Invalid,
            "{body}"
        );
    }
}

#[test]
fn rejects_bad_field_values() {
    assert!(request("", ID).is_err());
    assert!(request(&"a".repeat(MAX_EMAIL_BYTES), ID).is_ok());
    assert!(request(&"a".repeat(MAX_EMAIL_BYTES + 1), ID).is_err());
    for id in [
        "",
        "00000000-0000-0000-0000-000000000000",
        "ffffffff-ffff-ffff-ffff-ffffffffffff",
        "3f2504e0-4f89-11d3-9a0c-0305e82c3301", // v1
        "3f2504e0-4f89-41d3-1a0c-0305e82c3301", // sai variant
        "3f2504e04f8941d39a0c0305e82c3301",
        "{3f2504e0-4f89-41d3-9a0c-0305e82c3301}",
        "3f2504e0-4f89-41d3-9a0c-0305e82c330g",
    ] {
        assert!(request("a@b.test", id).is_err(), "{id}");
        assert!(verification(HEX, "012345", id).is_err(), "{id}");
    }
    for code in ["", "12345", "1234567", "12345a", " 12345", "-12345", "１２"] {
        assert!(verification(HEX, code, ID).is_err(), "{code}");
    }
    for reference in [
        &HEX[1..],
        &format!("{HEX}00"),
        &HEX.to_uppercase(),
        &HEX.replace('f', "g"),
    ] {
        assert!(
            verification(reference, "012345", ID).is_err(),
            "{reference}"
        );
    }
}

#[test]
fn body_caps_apply_before_parsing() {
    let body = serde_json::json!({ "email": "a@b.test", "installation_id": ID }).to_string();
    let mut padded = body.into_bytes();
    padded.resize(MAX_OTP_REQUEST_BODY_BYTES, b' ');
    assert!(OtpRequest::from_json_bytes(&padded).is_ok());
    padded.push(b' ');
    assert_eq!(
        OtpRequest::from_json_bytes(&padded).unwrap_err(),
        LoginRequestError::TooLarge
    );
    let junk = vec![b'x'; MAX_OTP_VERIFICATION_BODY_BYTES + 1];
    assert_eq!(
        OtpVerification::from_json_bytes(&junk).unwrap_err(),
        LoginRequestError::TooLarge
    );
}

#[test]
fn bearer_header_is_strict() {
    for scheme in ["Bearer", "bearer", "BEARER"] {
        let header = format!("{scheme} {HEX}");
        let token = SessionToken::from_authorization_header(header.as_bytes()).unwrap();
        assert_eq!(token.as_bytes(), &*counting_bytes());
    }
    for header in [
        String::new(),
        "Bearer".into(),
        "Bearer ".into(),
        HEX.into(),
        format!("Basic  {HEX}"),
        format!("Bearer  {HEX}"),
        format!("Bearer\t{HEX}"),
        format!("Bearer {HEX} "),
        format!("Bearer {HEX},Bearer {HEX}"),
        format!("Bearer {}", HEX.to_uppercase()),
    ] {
        assert!(
            SessionToken::from_authorization_header(header.as_bytes()).is_none(),
            "{header}"
        );
    }
    assert!(SessionToken::from_authorization_header(b"Bearer \xff").is_none());
}

fn issued() -> OtpVerified {
    OtpVerified {
        session_token: SessionToken::from_random(counting_bytes()),
        session: IssuedSession {
            level: SessionLevel::OtpOnly,
            expires_at: 1_800_000_000,
        },
    }
}

#[test]
fn responses_have_the_documented_shape() {
    let accepted = OtpRequestAccepted {
        login_request: LoginRequestRef::from_random(counting_bytes()),
        expires_in_seconds: 600,
        resend_after_seconds: 60,
    };
    assert_eq!(
        serde_json::to_string(&accepted).unwrap(),
        format!(
            r#"{{"login_request":"{HEX}","expires_in_seconds":600,"resend_after_seconds":60}}"#
        )
    );
    assert_eq!(
        serde_json::to_string(&issued()).unwrap(),
        format!(
            r#"{{"session_token":"{HEX}","session":{{"level":"otp_only","expires_at":1800000000}}}}"#
        )
    );
    let status = SessionStatus {
        level: SessionLevel::OtpOnly,
        expires_at: 1_800_000_000,
        server_time: 1_799_999_999,
    };
    assert_eq!(
        serde_json::to_string(&status).unwrap(),
        r#"{"level":"otp_only","expires_at":1800000000,"server_time":1799999999}"#
    );
}

#[test]
fn debug_and_errors_never_echo_input() {
    let printed = format!(
        "{:?} {:?} {:?}",
        request("canary@example.test", ID).unwrap(),
        verification(HEX, "987654", ID).unwrap(),
        issued(),
    );
    assert_eq!(printed.matches("<redacted>").count(), 6, "{printed}");
    for canary in ["canary", "3f2504", "3F2504", "987654", "000102", "0, 1, 2"] {
        assert!(!printed.contains(canary), "{canary}: {printed}");
    }
    // Lỗi gốc của serde_json lặp lại tên trường lạ và giá trị sai kiểu.
    for body in [
        r#"{"canary":1}"#,
        r#"{"email":"canary","installation_id":7}"#,
    ] {
        let error = OtpRequest::from_json_bytes(body.as_bytes()).unwrap_err();
        assert_eq!(format!("{error} {error:?}"), "request.invalid Invalid");
    }
}

#[test]
fn request_errors_use_existing_registry_codes() {
    for (error, status) in [
        (LoginRequestError::Invalid, 400),
        (LoginRequestError::TooLarge, 413),
    ] {
        let code = error.public_code();
        assert!(ApiError::from_public_code(code).is_some());
        assert_eq!(
            ErrorTransport::for_code(code).unwrap().http_status(),
            status
        );
    }
}
