//! Dev-only OTP issue service (ADR-0014), independent of the HTTP framework.
//! Admission commits before issue; accepted response does not reveal existence.
//! No mail is sent here: the caller must return the acceptance before sending.

use std::net::Ipv4Addr;

use duovault_contracts::login::{LoginRequestRef, OtpRequest, OtpRequestAccepted};
use duovault_domain::{
    cto_policy::{OTP_CHALLENGE_TTL_SECS, OTP_RESEND_COOLDOWN_SECS},
    email_address::NormalizedEmail,
    ids::OtpChallengeId,
};
use duovault_postgres::{OtpIssueWriteOutcome, OtpRequestTags, PgStore};
use duovault_server_digest::{DevOtpCode, random_256, random_dev_otp_code};
use thiserror::Error;

use crate::{
    config::{AppConfig, AppEnv, LoginKeys},
    dev_mailpit::{MailError, MailpitSender},
};

/// No database, address, reference, or code details leave this boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum IssueError {
    #[error("invalid OTP issue request")]
    Invalid,
    #[error("OTP issue unavailable")]
    Unavailable,
}

/// Only an issued request with a confirmed commit can produce this value.
/// It holds the original zeroizing code, never a plaintext clone. No Debug.
pub struct PendingOtpMail {
    email: NormalizedEmail,
    code: DevOtpCode,
}

impl PendingOtpMail {
    #[cfg(test)]
    pub(crate) fn code_for_test(&self) -> &[u8] {
        self.code.as_bytes()
    }

    /// Consume once, only after the generic HTTP acceptance has been returned.
    /// # Errors
    /// Generic SMTP failure; do not retry or replace the acceptance.
    pub async fn send(self, sender: &MailpitSender) -> Result<(), MailError> {
        sender.send_code(&self.email, self.code.as_bytes()).await
    }
}

/// Not serializable: only the acceptance is the public HTTP body.
pub struct IssueReply {
    accepted: OtpRequestAccepted,
    pending: Option<PendingOtpMail>,
}

impl IssueReply {
    #[must_use]
    pub fn into_parts(self) -> (OtpRequestAccepted, Option<PendingOtpMail>) {
        (self.accepted, self.pending)
    }
}

/// Capability for dev + explicitly enabled login, using keys loaded at startup.
pub struct DevLoginIssue<'a> {
    keys: &'a LoginKeys,
}

impl<'a> DevLoginIssue<'a> {
    #[must_use]
    pub fn from_config(config: &'a AppConfig) -> Option<Self> {
        if config.env != AppEnv::Dev {
            return None;
        }
        config.login.as_ref().map(|keys| Self { keys })
    }

    /// IP must be supplied by a trusted transport adapter, never a request
    /// field. Installation UUID is only an untrusted rate-limit axis.
    /// # Errors
    /// Invalid normalized email or DB/random failure. No refund after rate
    /// admission, no mail on failed/uncertain commit.
    pub async fn issue(
        &self,
        store: &PgStore,
        ip: Ipv4Addr,
        request: OtpRequest,
    ) -> Result<IssueReply, IssueError> {
        let keys = self.keys;
        let email =
            NormalizedEmail::parse(request.email.as_str()).map_err(|_| IssueError::Invalid)?;
        let reference =
            LoginRequestRef::from_random(random_256().map_err(|_| IssueError::Unavailable)?);
        let ip_tag = keys.rate_limit.digest(&[b"otp_request_ip", &ip.octets()]);
        let device_tag = keys.rate_limit.digest(&[
            b"otp_request_device",
            request.installation_id.as_rate_limit_key(),
        ]);
        let email_rate_tag = keys
            .rate_limit
            .digest(&[b"otp_request_email", email.as_str().as_bytes()]);
        let admitted = store
            .admit_otp_request(
                *ip_tag.as_bytes(),
                *device_tag.as_bytes(),
                *email_rate_tag.as_bytes(),
            )
            .await
            .map_err(|_| IssueError::Unavailable)?;
        let accepted = OtpRequestAccepted {
            login_request: reference,
            expires_in_seconds: u32::try_from(OTP_CHALLENGE_TTL_SECS)
                .map_err(|_| IssueError::Unavailable)?,
            resend_after_seconds: u32::try_from(OTP_RESEND_COOLDOWN_SECS)
                .map_err(|_| IssueError::Unavailable)?,
        };
        if !admitted {
            // Do not create unlimited rows past the cap; same opaque reference
            // shape and timings are checked by the eventual HTTP suite.
            return Ok(IssueReply {
                accepted,
                pending: None,
            });
        }
        // Equal preparation for admitted real/decoy cases, including cases
        // outside the fake-only recipient suffix; never issue outside it.
        let code = random_dev_otp_code().map_err(|_| IssueError::Unavailable)?;
        let decoy = random_256().map_err(|_| IssueError::Unavailable)?;
        let request_tag = keys
            .login_request
            .digest(&[accepted.login_request.as_bytes()]);
        let code_tag = keys
            .otp_code
            .digest(&[accepted.login_request.as_bytes(), code.as_bytes()]);
        let lookup_tag = keys.email_lookup.digest(&[email.as_str().as_bytes()]);
        let version = keys.otp_code.version().get();
        let mut tx = store.begin().await.map_err(|_| IssueError::Unavailable)?;
        // Even non-fake recipient requests get the generic decoy treatment;
        // no real data is seeded or sent. The writer must recheck the pair.
        let candidate = tx
            .lookup_login_email(lookup_tag.as_bytes())
            .await
            .map_err(|_| IssueError::Unavailable)?;
        let issued = if let Some(candidate) =
            candidate.filter(|_| email.as_str().ends_with("@example.test"))
        {
            tx.issue_sign_in_otp(
                candidate.account_id(),
                candidate.email_identity_id(),
                OtpChallengeId::new(),
                OtpRequestTags::new(request_tag.as_bytes(), code_tag.as_bytes(), version),
            )
            .await
            .map_err(|_| IssueError::Unavailable)?
                == OtpIssueWriteOutcome::Issued
        } else {
            false
        };
        if !issued {
            tx.insert_decoy_otp_request(OtpRequestTags::new(
                request_tag.as_bytes(),
                &decoy,
                version,
            ))
            .await
            .map_err(|_| IssueError::Unavailable)?;
        }
        tx.commit().await.map_err(|_| IssueError::Unavailable)?;
        let pending = issued.then_some(PendingOtpMail { email, code });
        Ok(IssueReply { accepted, pending })
    }
}

#[cfg(test)]
pub(crate) mod tests;
