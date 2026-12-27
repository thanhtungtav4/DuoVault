#![allow(clippy::unwrap_used)]

use super::*;
use tokio::io::{AsyncBufReadExt, BufStream, duplex};

#[test]
fn sender_requires_dev_and_enabled_login() {
    use crate::config::LoginKeys;
    use duovault_server_digest::{DigestKey, DigestPurpose, KeyVersion};
    let key =
        |purpose, byte| DigestKey::new(purpose, KeyVersion::new(1).unwrap(), &[byte; 32]).unwrap();
    for env in [AppEnv::Dev, AppEnv::Staging, AppEnv::Production] {
        let config = AppConfig::for_test(env, None);
        assert!(MailpitSender::from_config(&config).is_none());
        let config = AppConfig::for_test(
            env,
            Some(LoginKeys {
                email_lookup: key(DigestPurpose::EmailLookup, 1),
                otp_code: key(DigestPurpose::OtpCode, 2),
                session_token: key(DigestPurpose::SessionToken, 3),
                login_request: key(DigestPurpose::LoginRequest, 4),
                rate_limit: key(DigestPurpose::RateLimitKey, 5),
            }),
        );
        assert_eq!(
            MailpitSender::from_config(&config).is_some(),
            env == AppEnv::Dev
        );
    }
}

#[test]
fn rejects_non_test_recipient_or_bad_code_without_network() {
    for address in ["person@example.invalid", "person@example.test.invalid"] {
        let email = NormalizedEmail::parse(address).unwrap();
        assert_eq!(validate(&email, b"123456"), Err(MailError::InvalidMessage));
    }
    let email = NormalizedEmail::parse("person+tag@example.test").unwrap();
    for code in [b"12345".as_slice(), b"1\r3456", b"1234567"] {
        assert_eq!(validate(&email, code), Err(MailError::InvalidMessage));
    }
    assert!(validate(&email, b"123456").is_ok());
}

async fn read_expected(server: &mut BufStream<tokio::io::DuplexStream>, expected: &str) {
    let mut line = String::new();
    server.read_line(&mut line).await.unwrap();
    assert_eq!(line, expected);
}

async fn reply(server: &mut BufStream<tokio::io::DuplexStream>, wire: &[u8]) {
    server.write_all(wire).await.unwrap();
    server.flush().await.unwrap();
}

#[tokio::test]
async fn fixed_protocol_sends_one_mail_and_no_auth_or_extra_recipients() {
    let (client, server) = duplex(4096);
    let exchange = tokio::spawn(async move {
        let mut server = BufStream::new(server);
        reply(&mut server, b"220 fake Mailpit\r\n").await;
        read_expected(&mut server, "EHLO duetvault-dev\r\n").await;
        reply(&mut server, b"250-fake Mailpit\r\n250 SIZE 102400\r\n").await;
        read_expected(&mut server, "MAIL FROM:<otp@example.test>\r\n").await;
        reply(&mut server, b"250 sender ok\r\n").await;
        read_expected(&mut server, "RCPT TO:<person+tag@example.test>\r\n").await;
        reply(&mut server, b"250 recipient ok\r\n").await;
        read_expected(&mut server, "DATA\r\n").await;
        reply(&mut server, b"354 go ahead\r\n").await;
        for line in [
            "From: otp@example.test\r\n",
            "To: person+tag@example.test\r\n",
            "Subject: DuetVault dev OTP\r\n",
            "MIME-Version: 1.0\r\n",
            "Content-Type: text/plain; charset=us-ascii\r\n",
            "\r\n",
            "Code: 123456\r\n",
            ".\r\n",
        ] {
            read_expected(&mut server, line).await;
        }
        reply(&mut server, b"250 accepted\r\n").await;
        read_expected(&mut server, "QUIT\r\n").await;
    });
    let email = NormalizedEmail::parse("person+tag@example.test").unwrap();
    assert_eq!(send_on(client, &email, b"123456").await, Ok(()));
    exchange.await.unwrap();
}

#[tokio::test]
async fn rejection_and_malformed_response_are_generic() {
    for bytes in [
        b"421 unavailable recipient or code\r\n".as_slice(),
        b"220 invalid\n",
        b"220-hello\r\n250 mismatch\r\n",
        b"22 invalid\r\n",
    ] {
        let (client, server) = duplex(4096);
        let send = tokio::spawn(async move {
            let mut server = BufStream::new(server);
            reply(&mut server, bytes).await;
        });
        let email = NormalizedEmail::parse("person@example.test").unwrap();
        assert_eq!(
            send_on(client, &email, b"123456").await,
            Err(MailError::Unavailable)
        );
        send.await.unwrap();
    }
    let (client, server) = duplex(4096);
    let send = tokio::spawn(async move {
        let mut server = BufStream::new(server);
        let mut oversize = b"220 ".to_vec();
        oversize.extend(std::iter::repeat_n(b'x', MAX_REPLY_LINE));
        oversize.extend_from_slice(b"\r\n");
        reply(&mut server, &oversize).await;
    });
    let email = NormalizedEmail::parse("person@example.test").unwrap();
    assert_eq!(
        send_on(client, &email, b"123456").await,
        Err(MailError::Unavailable)
    );
    send.await.unwrap();
}

/// Run only against a disposable Mailpit with a random published loopback
/// port. The public sender uses the fixed in-network DNS name instead; this
/// exercises the exact SMTP exchange over a real TCP connection.
#[tokio::test]
#[ignore = "requires a disposable local Mailpit SMTP listener; run explicitly"]
async fn smtp_exchange_against_disposable_mailpit() {
    let port: u16 = std::env::var("DUETVAULT_TEST_MAILPIT_PORT")
        .unwrap()
        .parse()
        .unwrap();
    assert!(port >= 1024);
    let email = NormalizedEmail::parse("sender-fixture@example.test").unwrap();
    let stream = TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port))
        .await
        .unwrap();
    assert_eq!(
        timeout(SEND_DEADLINE, send_on(stream, &email, b"123456"))
            .await
            .unwrap(),
        Ok(())
    );
}
