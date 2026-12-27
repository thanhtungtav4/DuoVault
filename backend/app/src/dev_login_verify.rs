//! Dev-only verification and OTP-only sessions, independent of HTTP.
//! Rate admission commits first; real comparison happens only after durable
//! begin_otp_login_attempt. The verified outcome and session are one Tx2.
//! Failures share a minimum latency, not a constant-time endpoint guarantee.

use std::{
    net::{IpAddr, Ipv4Addr},
    time::Duration,
};

use duovault_contracts::login::{
    IssuedSession, OtpVerification, OtpVerified, SessionLevel, SessionStatus, SessionToken,
};
use duovault_postgres::{OtpVerificationWriteOutcome, PgStore, StoreError};
use duovault_server_digest::{DigestTag, KeyVersion, random_256};
use thiserror::Error;
use tokio::time::{Instant, sleep_until};

use crate::config::{AppConfig, AppEnv, LoginKeys};

// Dev-only floor, based on the disposable PG timing regression. A slower
// database can exceed this; the route suite must measure the full path too.
const FAILURE_FLOOR: Duration = Duration::from_millis(100);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum VerifyError {
    #[error("OTP service unavailable")]
    Unavailable,
}

pub struct DevLoginVerify<'a> {
    keys: &'a LoginKeys,
}

impl<'a> DevLoginVerify<'a> {
    #[must_use]
    pub fn from_config(config: &'a AppConfig) -> Option<Self> {
        if config.env() != AppEnv::Dev {
            return None;
        }
        config.login_keys().map(|keys| Self { keys })
    }

    /// None is a uniform authentication failure; unavailable is generic 503.
    /// Never retry uncertain commit, never return a token before commit.
    /// # Errors
    /// A database/OS availability failure; callers must not expose details.
    pub async fn verify(
        &self,
        store: &PgStore,
        ip: Ipv4Addr,
        request: OtpVerification,
    ) -> Result<Option<OtpVerified>, VerifyError> {
        let deadline = Instant::now() + FAILURE_FLOOR;
        let result = self.verify_inner(store, ip, request).await;
        if !matches!(result, Ok(Some(_))) {
            sleep_until(deadline).await;
        }
        result
    }

    async fn verify_inner(
        &self,
        store: &PgStore,
        ip: Ipv4Addr,
        request: OtpVerification,
    ) -> Result<Option<OtpVerified>, VerifyError> {
        let keys = self.keys;
        let ip_tag = keys.rate_limit.digest(&[b"otp_verify_ip", &ip.octets()]);
        let device_tag = keys.rate_limit.digest(&[
            b"otp_verify_device",
            request.installation_id.as_rate_limit_key(),
        ]);
        if !store
            .admit_otp_verification(*ip_tag.as_bytes(), *device_tag.as_bytes())
            .await
            .map_err(|_| VerifyError::Unavailable)?
        {
            return Ok(None);
        }
        let ref_tag = keys
            .login_request
            .digest(&[request.login_request.as_bytes()]);
        let ticket = match store.begin_otp_login_attempt(ref_tag.as_bytes()).await {
            Ok(ticket) => ticket,
            Err(StoreError::Unavailable) => return Err(VerifyError::Unavailable),
            Err(_) => {
                // Failure after confirmed rate admission but before a real
                // ticket: never compare with a real stored code.
                self.dummy_compare(&request, None);
                return Ok(None);
            }
        };
        let Some(ticket) = ticket else {
            // The decoy comparison is against the admitted decoy row itself.
            // A bound row (audit full, expired, revoked, etc.) MUST NOT be
            // compared with its true digest without an admitted ticket.
            let mut tx = store.begin().await.map_err(|_| VerifyError::Unavailable)?;
            let row = tx
                .read_otp_login_request(ref_tag.as_bytes())
                .await
                .map_err(|_| VerifyError::Unavailable)?;
            tx.commit().await.map_err(|_| VerifyError::Unavailable)?;
            let dummy = row
                .as_ref()
                .filter(|row| row.binding().is_none())
                .and_then(|row| {
                    KeyVersion::new(row.tag_key_version())
                        .and_then(|version| DigestTag::from_stored(version, row.code_tag()))
                });
            self.dummy_compare(&request, dummy.as_ref());
            return Ok(None);
        };

        // Tx1 is now durably committed. Comparator only executes under Tx2
        // locks. Track whether the store called it, so no second comparison
        // follows a real comparison even when Tx2 fails.
        let mut tx = store.begin().await.map_err(|_| VerifyError::Unavailable)?;
        let mut compared = false;
        let result = tx
            .complete_otp_login(ticket, |tag, version| {
                let expected = KeyVersion::new(version)
                    .and_then(|version| DigestTag::from_stored(version, tag))
                    .ok_or(StoreError::InvalidStoredState)?;
                compared = true;
                Ok(keys.otp_code.verify(
                    &[request.login_request.as_bytes(), request.code.as_bytes()],
                    &expected,
                ))
            })
            .await;
        if !compared {
            self.dummy_compare(&request, None);
        }
        let proof = match result {
            Ok(OtpVerificationWriteOutcome::Verified { assertion }) => assertion,
            Ok(OtpVerificationWriteOutcome::Failed | OtpVerificationWriteOutcome::NotAvailable) => {
                // Wrong/expired result still commits its state transition.
                return match tx.commit().await {
                    Ok(()) => Ok(None),
                    Err(error) => deny_store_failure(error),
                };
            }
            // Dropped/poisoned transaction rolls back; durable admission is
            // left to expire exactly once. Audit failure and wrong code have
            // identical outward failure; never refund or mint a session.
            Err(error) => return deny_store_failure(error),
        };
        let token = SessionToken::from_random(random_256().map_err(|_| VerifyError::Unavailable)?);
        let token_tag = keys.session_token.digest(&[token.as_bytes()]);
        let session = match tx
            .create_otp_session(
                proof,
                *token_tag.as_bytes(),
                keys.session_token.version().get(),
            )
            .await
        {
            Ok(session) => session,
            Err(error) => return deny_store_failure(error),
        };
        if let Err(error) = tx.commit().await {
            return deny_store_failure(error);
        }
        Ok(Some(OtpVerified {
            session_token: token,
            session: IssuedSession {
                level: SessionLevel::OtpOnly,
                expires_at: session.expires_at().get(),
            },
        }))
    }

    fn dummy_compare(&self, request: &OtpVerification, stored: Option<&DigestTag>) {
        let fallback = DigestTag::from_stored(self.keys.otp_code.version(), &[0; 32]);
        if let Some(expected) = stored.or(fallback.as_ref()) {
            // Consume the comparison result without ever using it as proof.
            std::hint::black_box(self.keys.otp_code.verify(
                &[request.login_request.as_bytes(), request.code.as_bytes()],
                expected,
            ));
        }
    }

    // IP and token axes are separate from all OTP counters. Token rate tag
    // is derived from the existing session HMAC tag, never raw bearer bytes.
    fn session_ip_tag(&self, ip: IpAddr) -> DigestTag {
        let key = &self.keys.rate_limit;
        match ip {
            IpAddr::V4(ip) => key.digest(&[b"session_ip", b"v4", &ip.octets()]),
            IpAddr::V6(ip) => match ip.to_ipv4_mapped() {
                Some(mapped) => key.digest(&[b"session_ip", b"v4", &mapped.octets()]),
                None => key.digest(&[b"session_ip", b"v6/64", &ip.octets()[..8]]),
            },
        }
    }

    async fn admit_session(
        &self,
        store: &PgStore,
        ip: IpAddr,
        token: &SessionToken,
    ) -> Result<DigestTag, VerifyError> {
        let tag = self.keys.session_token.digest(&[token.as_bytes()]);
        let ip_tag = self.session_ip_tag(ip);
        let rate_tag = self
            .keys
            .rate_limit
            .digest(&[b"session_token", tag.as_bytes()]);
        if !store
            .admit_session_request(*ip_tag.as_bytes(), *rate_tag.as_bytes())
            .await
            .map_err(|_| VerifyError::Unavailable)?
        {
            // Especially for logout: no false success; the session remains
            // unchanged and the caller receives the same generic 503.
            return Err(VerifyError::Unavailable);
        }
        Ok(tag)
    }

    /// Fresh status for the presented bearer only; no authority upgrade.
    /// Committed admission is never refunded even if lookup fails.
    /// # Errors
    /// Generic rate cap or database failure.
    pub async fn session(
        &self,
        store: &PgStore,
        ip: IpAddr,
        token: &SessionToken,
    ) -> Result<Option<SessionStatus>, VerifyError> {
        let tag = self.admit_session(store, ip, token).await?;
        let row = store
            .lookup_otp_session(*tag.as_bytes(), tag.version().get())
            .await
            .map_err(|_| VerifyError::Unavailable)?;
        Ok(row.map(|row| SessionStatus {
            level: SessionLevel::OtpOnly,
            expires_at: row.expires_at().get(),
            server_time: row.server_time().get(),
        }))
    }

    /// Idempotent logout, exactly the presented token. No mutation on cap.
    /// # Errors
    /// Generic rate cap or database failure, never false success.
    pub async fn logout(
        &self,
        store: &PgStore,
        ip: IpAddr,
        token: &SessionToken,
    ) -> Result<(), VerifyError> {
        let tag = self.admit_session(store, ip, token).await?;
        store
            .logout_otp_session(*tag.as_bytes(), tag.version().get())
            .await
            .map_err(|_| VerifyError::Unavailable)
    }
}

fn deny_store_failure(error: StoreError) -> Result<Option<OtpVerified>, VerifyError> {
    if error == StoreError::Unavailable {
        Err(VerifyError::Unavailable)
    } else {
        Ok(None)
    }
}

#[cfg(test)]
mod tests;
