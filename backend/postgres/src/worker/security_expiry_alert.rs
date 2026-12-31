//! A committed security-email expiry alert is sent before its durable ACK.
//! The receiver must deduplicate by the stable idempotency key and acknowledge
//! only durable acceptance. No provider, recipient, external route or real
//! delivery loop is introduced here. The DB worker role remains trusted.
use std::{fmt, future::Future};

use sha2::{Digest, Sha256};
use tokio::time::timeout;
use uuid::Uuid;

use super::{WorkerPgStore, check_guard};
use crate::{StoreError, pool::OPERATION_TIMEOUT};

// Bounded work when another worker acknowledges between peek and ACK.
const MAX_ACK_RACES: usize = 8;
const KEY_DOMAIN: &[u8] = b"duetvault/ops/security-email-expired/idempotency/v1\0";

/// Sanitized notice, containing no recipient, raw delivery ID, account, Space,
/// email address or message content. The receiver uses a deployment-specific
/// idempotency namespace and the same 32-byte key across restarts/retries.
/// This internal deduplication key must not appear in an operations-facing
/// alert payload, log, metric label or external recipient message.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SecurityExpiryAlert {
    key: [u8; 32],
    attempts_done: u32,
}
impl fmt::Debug for SecurityExpiryAlert {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecurityExpiryAlert(<redacted>)")
    }
}
impl SecurityExpiryAlert {
    #[must_use]
    pub const fn idempotency_key(self) -> [u8; 32] {
        self.key
    }
    #[must_use]
    pub const fn attempts_done(self) -> u32 {
        self.attempts_done
    }
}

/// Generic refusal or uncertain receiver outcome. No addresses or provider
/// response details are propagated to the caller or logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("security expiry alert sink unavailable")]
pub struct SecurityExpirySinkError;

/// Trusted sink adapter contract: publish using the supplied key, atomically
/// deduplicate at the receiver, authenticate the receiver acknowledgement, and
/// return its exact key **only after durable acceptance** (including an exact
/// idempotent replay). A network error, unverified acknowledgement or uncertain
/// response is not acceptance. This interface is not evidence that an arbitrary
/// implementation or SMTP transport can satisfy the contract.
pub trait SecurityExpiryAlertSink: Sync {
    fn publish(
        &self,
        alert: SecurityExpiryAlert,
    ) -> impl Future<Output = Result<[u8; 32], SecurityExpirySinkError>> + Send;
}

struct Candidate {
    delivery: Uuid,
    attempts: i64,
}
impl Candidate {
    fn notice(&self) -> Result<SecurityExpiryAlert, StoreError> {
        let attempts_done =
            u32::try_from(self.attempts).map_err(|_| StoreError::InvalidStoredState)?;
        if attempts_done > 8 {
            return Err(StoreError::InvalidStoredState);
        }
        let mut digest = Sha256::new();
        digest.update(KEY_DOMAIN);
        digest.update(self.delivery.as_bytes());
        Ok(SecurityExpiryAlert {
            key: digest.finalize().into(),
            attempts_done,
        })
    }
}

impl WorkerPgStore {
    /// Publish one available, already-committed outbox notice, then write its
    /// exact durable acknowledgement. No transaction/row lock is held during
    /// the sink call. Concurrent/restarted workers can submit the same key;
    /// visible exactly-once delivery depends on receiver deduplication, while
    /// 0074 independently permits only one committed ACK. A competing ACK may
    /// lead to another available candidate, within a bounded loop and timeout.
    /// `true` means this call committed one ACK, not that it was the first
    /// receiver submission; `false` means no candidate was available or
    /// competing acknowledgements exhausted the bounded attempts.
    ///
    /// # Errors
    /// Generic refusal or unknown outcome; never ACK a failed/unknown or
    /// mismatched sink response. Retry with the same key while pending.
    pub async fn publish_security_email_expiry_alert(
        &self,
        sink: &impl SecurityExpiryAlertSink,
    ) -> Result<bool, StoreError> {
        timeout(OPERATION_TIMEOUT, async {
            for _ in 0..MAX_ACK_RACES {
                let Some(candidate) = self.peek_security_expiry_alert().await? else {
                    return Ok(false);
                };
                let notice = candidate.notice()?;
                let accepted = sink
                    .publish(notice)
                    .await
                    .map_err(|_| StoreError::Unavailable)?;
                if accepted != notice.idempotency_key() {
                    return Err(StoreError::Unavailable);
                }
                if self.acknowledge_security_expiry_alert(&candidate).await? {
                    return Ok(true);
                }
            }
            Ok(false)
        })
        .await
        .unwrap_or(Err(StoreError::Unavailable))
    }

    async fn peek_security_expiry_alert(&self) -> Result<Option<Candidate>, StoreError> {
        let mut tx = self.pool.begin().await?;
        check_guard(&mut tx)
            .await
            .map_err(|_| StoreError::Unavailable)?;
        let row: Option<(Uuid, i64)> = sqlx::query_as(include_str!("expiry_alert_peek.sql"))
            .fetch_optional(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(row.map(|(delivery, attempts)| Candidate { delivery, attempts }))
    }

    async fn acknowledge_security_expiry_alert(
        &self,
        candidate: &Candidate,
    ) -> Result<bool, StoreError> {
        let mut tx = self.pool.begin().await?;
        check_guard(&mut tx)
            .await
            .map_err(|_| StoreError::Unavailable)?;
        let acknowledged: Option<bool> = sqlx::query_scalar(include_str!("expiry_alert.sql"))
            .bind(candidate.delivery)
            .bind(candidate.attempts)
            .fetch_optional(&mut *tx)
            .await?;
        let newly_acknowledged = if acknowledged == Some(true) {
            true
        } else {
            // Distinguish a competing worker's exact ACK from an unavailable,
            // future-dated or missing row. Do not silently consume another row.
            let consumed:Option<bool>=sqlx::query_scalar("SELECT consumed_at IS NOT NULL FROM app.notification_security_expiry_alerts WHERE alert_kind='security_email_expired' AND delivery_id=$1 AND attempts_done=$2").bind(candidate.delivery).bind(candidate.attempts).fetch_optional(&mut *tx).await?;
            match consumed {
                Some(true) => false,
                Some(false) => return Err(StoreError::Unavailable),
                None => return Err(StoreError::InvalidStoredState),
            }
        };
        tx.commit().await?;
        Ok(newly_acknowledged)
    }
}
