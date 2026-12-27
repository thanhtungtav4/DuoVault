//! Narrow, dev-only SMTP client for the local fake Mailpit sink (ADR-0014).
//! No relay, authentication, alternate host, provider configuration or retry.
//! Production/staging login is refused by `AppConfig`; this sender additionally
//! requires dev + enabled login and an exact `example.test` recipient.
//! Sending must be scheduled only after a successful issue transaction and
//! after the HTTP acceptance response has been returned (route slice).

use std::time::Duration;

use duovault_contracts::login::DEV_ONLY_OTP_CODE_DIGITS;
use duovault_domain::email_address::NormalizedEmail;
use thiserror::Error;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};
use zeroize::Zeroizing;

use crate::config::{AppConfig, AppEnv, MAILPIT_ADDRESS};

const SEND_DEADLINE: Duration = Duration::from_secs(5);
const MAX_REPLY_LINE: usize = 512;
const MAX_REPLY_LINES: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum MailError {
    #[error("invalid dev mail message")]
    InvalidMessage,
    #[error("dev mail unavailable")]
    Unavailable,
}

/// Constructed only for an enabled dev login configuration. No public setter,
/// address parameter, or production transport. The fixed DNS name is resolved
/// on the separate local Docker mail network, not taken from a request.
pub struct MailpitSender {
    _dev_enabled: (),
}

impl MailpitSender {
    #[must_use]
    pub fn from_config(config: &AppConfig) -> Option<Self> {
        (config.env() == AppEnv::Dev && config.login_keys().is_some())
            .then_some(Self { _dev_enabled: () })
    }

    /// Sends one fake email from memory; no response body or address is logged.
    /// The entire connect/exchange is bounded. An ambiguous failure is never
    /// retried here: the user may request a fresh code after the cooldown.
    pub async fn send_code(&self, email: &NormalizedEmail, code: &[u8]) -> Result<(), MailError> {
        validate(email, code)?;
        timeout(SEND_DEADLINE, async {
            let stream = TcpStream::connect(MAILPIT_ADDRESS)
                .await
                .map_err(|_| MailError::Unavailable)?;
            send_on(stream, email, code).await
        })
        .await
        .map_err(|_| MailError::Unavailable)?
    }
}

fn validate(email: &NormalizedEmail, code: &[u8]) -> Result<(), MailError> {
    if !email.as_str().ends_with("@example.test")
        || code.len() != DEV_ONLY_OTP_CODE_DIGITS
        || !code.iter().all(u8::is_ascii_digit)
    {
        return Err(MailError::InvalidMessage);
    }
    Ok(())
}

// Only this private protocol seam accepts an arbitrary stream (in-memory in
// tests); public sending always connects to the fixed Mailpit address.
async fn send_on<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    email: &NormalizedEmail,
    code: &[u8],
) -> Result<(), MailError> {
    validate(email, code)?;
    expect_reply(&mut stream, b"220").await?;
    command(&mut stream, b"EHLO duetvault-dev\r\n", b"250").await?;
    command(&mut stream, b"MAIL FROM:<otp@example.test>\r\n", b"250").await?;
    let recipient = Zeroizing::new(format!("RCPT TO:<{}>\r\n", email.as_str()));
    command(&mut stream, recipient.as_bytes(), b"250").await?;
    command(&mut stream, b"DATA\r\n", b"354").await?;
    // NormalizedEmail rejects control characters / header-address syntax and
    // validate restricts the code to six ASCII digits: no CRLF or dot injection.
    let digits = std::str::from_utf8(code).map_err(|_| MailError::InvalidMessage)?;
    let message = Zeroizing::new(format!(
        "From: otp@example.test\r\nTo: {}\r\nSubject: DuetVault dev OTP\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=us-ascii\r\n\r\nCode: {digits}\r\n.\r\n",
        email.as_str()
    ));
    command(&mut stream, message.as_bytes(), b"250").await?;
    // 250 after DATA is acceptance. QUIT is best effort, no retry or new mail.
    if stream.write_all(b"QUIT\r\n").await.is_ok() {
        let _ = stream.flush().await;
    }
    Ok(())
}

async fn command<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    wire: &[u8],
    expected: &[u8; 3],
) -> Result<(), MailError> {
    stream
        .write_all(wire)
        .await
        .map_err(|_| MailError::Unavailable)?;
    stream.flush().await.map_err(|_| MailError::Unavailable)?;
    expect_reply(stream, expected).await
}

async fn expect_reply<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    expected: &[u8; 3],
) -> Result<(), MailError> {
    // Read directly, without an extra buffer holding the mail body.
    // SMTP replies may be multiline (EHLO). Every line must carry the same
    // expected code; a final space terminates it. Bound both bytes and lines
    // before reading the next byte; never propagate server text to the caller.
    for _ in 0..MAX_REPLY_LINES {
        let mut line = Zeroizing::new(Vec::with_capacity(MAX_REPLY_LINE));
        while line.len() < MAX_REPLY_LINE {
            let byte = stream.read_u8().await.map_err(|_| MailError::Unavailable)?;
            line.push(byte);
            if byte == b'\n' {
                break;
            }
        }
        if line.len() < 6 || !line.ends_with(b"\r\n") || &line[..3] != expected {
            return Err(MailError::Unavailable);
        }
        match line[3] {
            b' ' => return Ok(()),
            b'-' => {}
            _ => return Err(MailError::Unavailable),
        }
    }
    Err(MailError::Unavailable)
}

#[cfg(test)]
mod tests;
