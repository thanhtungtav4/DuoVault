//! Local-dev OTP-only login session persistence (ADR-0014 Q3, Q4, Q13).
//! Only tags are accepted by this repository, and all time is PostgreSQL time.
//! No token generation, transport, or production authentication route here.

use std::fmt;

use duovault_domain::ids::{AccountId, DeviceId};
use duovault_domain::invite::UnixSeconds;
use duovault_domain::otp_passkey_defence::{OtpPurpose, VerifiedOtpAssertion};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::{PgStore, StoreError, StoreTransaction};

/// Q3 (ADR-0014): absolute authentication lifetime, not a content lease.
const AUTH_SESSION_TTL_SECS: i64 = 604_800;
const AUTH_SESSION_MAX_ACTIVE: i16 = 5;

/// A persisted OTP-only session. No token tag, no raw token, no serializer.
/// The IDs are server-issued; a session ID alone proves nothing.
pub struct OtpSession {
    session_id: Uuid,
    account_id: AccountId,
    device_id: DeviceId,
    issued_at: UnixSeconds,
    expires_at: UnixSeconds,
    server_time: UnixSeconds,
}

impl fmt::Debug for OtpSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OtpSession(..)")
    }
}

impl OtpSession {
    #[must_use]
    pub const fn session_id(&self) -> Uuid {
        self.session_id
    }
    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.account_id
    }
    #[must_use]
    pub const fn device_id(&self) -> DeviceId {
        self.device_id
    }
    #[must_use]
    pub const fn issued_at(&self) -> UnixSeconds {
        self.issued_at
    }
    #[must_use]
    pub const fn expires_at(&self) -> UnixSeconds {
        self.expires_at
    }
    #[must_use]
    pub const fn server_time(&self) -> UnixSeconds {
        self.server_time
    }
}

fn session(row: (Uuid, Uuid, Uuid, i64, i64, i64)) -> Result<OtpSession, StoreError> {
    let (session_id, account, device, issued, expires, now) = row;
    if session_id.is_nil()
        || issued.checked_add(AUTH_SESSION_TTL_SECS) != Some(expires)
        || now < issued
        || now >= expires
    {
        return Err(StoreError::InvalidStoredState);
    }
    Ok(OtpSession {
        session_id,
        account_id: AccountId::from_uuid(account).ok_or(StoreError::InvalidStoredState)?,
        device_id: DeviceId::from_uuid(device).ok_or(StoreError::InvalidStoredState)?,
        issued_at: UnixSeconds::new(issued),
        expires_at: UnixSeconds::new(expires),
        server_time: UnixSeconds::new(now),
    })
}

async fn db_now(conn: &mut PgConnection) -> Result<i64, StoreError> {
    Ok(sqlx::query_scalar("SELECT EXTRACT(EPOCH FROM pg_catalog.date_trunc('second',pg_catalog.clock_timestamp()))::bigint")
        .fetch_one(conn).await?)
}

impl StoreTransaction {
    /// The verification service must consume the OTP and persist the verified
    /// aggregate + any effects in THIS transaction before calling this method
    /// (L6). Only the sealed, consumed-on-call domain proof from a correct
    /// SignIn code may create a session. Wrong/expired/capped codes never call
    /// it. Do not return the bearer to the caller before commit succeeds.
    ///
    /// Q13: release expired slots, then evict precisely the oldest live session
    /// (ties broken by session UUID) only if all five slots are occupied.
    /// Creation/eviction is part of the caller transaction, never commits on
    /// its own, and any error irreversibly poisons the transaction wrapper.
    ///
    /// # Errors
    /// [`StoreError::InvalidOtpSessionProof`] for a non-current signin proof,
    /// unusable account/identity or bad key version; typed, redacted DB errors.
    pub async fn create_otp_session(
        &mut self,
        proof: VerifiedOtpAssertion,
        token_tag: [u8; 32],
        tag_key_version: i32,
    ) -> Result<OtpSession, StoreError> {
        self.run(async |conn| {
            if proof.purpose() != OtpPurpose::SignIn || tag_key_version < 1 {
                return Err(StoreError::InvalidOtpSessionProof);
            }
            let account = proof.account_id().as_uuid();
            let identity = proof.email_identity().as_uuid();
            // Required lock ordering: account lock head (already held by L6's
            // OTP transaction), closure before email head per 0015, then
            // session rows. Missing heads deny; no snapshot from caller.
            let unlocked: Option<bool> = sqlx::query_scalar(
                "SELECT state_kind='unlocked' FROM app.account_locks WHERE account_id=$1 FOR UPDATE")
                .bind(account).fetch_optional(&mut *conn).await?;
            if unlocked != Some(true) { return Err(StoreError::InvalidOtpSessionProof); }
            let active: Option<bool> = sqlx::query_scalar(
                "SELECT state_kind='active' FROM app.account_closures WHERE account_id=$1 FOR SHARE")
                .bind(account).fetch_optional(&mut *conn).await?;
            let current: Option<Uuid> = sqlx::query_scalar(
                "SELECT current_identity_id FROM app.account_email_changes WHERE account_id=$1 FOR SHARE")
                .bind(account).fetch_optional(&mut *conn).await?;
            if active != Some(true) || current != Some(identity) {
                return Err(StoreError::InvalidOtpSessionProof);
            }
            // Lock all unrevoked rows (<=5 by schema); concurrently signed-out
            // sessions release slots rather than evicting another live row.
            let _: Vec<Uuid> = sqlx::query_scalar(
                "SELECT session_id FROM app.account_auth_sessions WHERE account_id=$1 AND revoked_at IS NULL ORDER BY issued_at,session_id FOR UPDATE")
                .bind(account).fetch_all(&mut *conn).await?;
            let now = db_now(conn).await?;
            if proof.observed_at().get() > now || proof.valid_until().get() <= now {
                return Err(StoreError::InvalidOtpSessionProof);
            }
            let expires = now.checked_add(AUTH_SESSION_TTL_SECS).ok_or(StoreError::InvalidStoredState)?;
            sqlx::query("UPDATE app.account_auth_sessions SET revoked_at=pg_catalog.to_timestamp($2::bigint::double precision),revoke_reason='expired' WHERE account_id=$1 AND revoked_at IS NULL AND expires_at<=pg_catalog.to_timestamp($2::bigint::double precision)")
                .bind(account).bind(now).execute(&mut *conn).await?;
            let free: Option<i16> = sqlx::query_scalar(
                "SELECT free.slot::smallint FROM pg_catalog.generate_series(1,$2::smallint) AS free(slot) WHERE NOT EXISTS (SELECT 1 FROM app.account_auth_sessions s WHERE s.account_id=$1 AND s.revoked_at IS NULL AND s.slot=free.slot) ORDER BY free.slot LIMIT 1")
                .bind(account).bind(AUTH_SESSION_MAX_ACTIVE).fetch_optional(&mut *conn).await?;
            let slot = if let Some(slot) = free { slot } else {
                let evicted: Option<i16> = sqlx::query_scalar("UPDATE app.account_auth_sessions SET revoked_at=pg_catalog.to_timestamp($2::bigint::double precision),revoke_reason='session_limit' WHERE session_id=(SELECT session_id FROM app.account_auth_sessions WHERE account_id=$1 AND revoked_at IS NULL ORDER BY issued_at,session_id LIMIT 1) AND revoked_at IS NULL RETURNING slot")
                    .bind(account).bind(now).fetch_optional(&mut *conn).await?;
                evicted.ok_or(StoreError::InvalidStoredState)?
            };
            let session_id = Uuid::new_v4();
            let device = Uuid::new_v4();
            sqlx::query("INSERT INTO app.account_auth_sessions (session_id,account_id,slot,device_id,email_identity_id,level,token_tag,tag_key_version,issued_at,expires_at) VALUES ($1,$2,$3,$4,$5,'otp_only',$6,$7,pg_catalog.to_timestamp($8::bigint::double precision),pg_catalog.to_timestamp($9::bigint::double precision))")
                .bind(session_id).bind(account).bind(slot).bind(device).bind(identity).bind(token_tag.as_slice()).bind(tag_key_version).bind(now).bind(expires)
                .execute(conn).await?;
            session((session_id, account, device, now, expires, now))
        }).await
    }
}

impl PgStore {
    /// Fresh lookup on every request. Does not extend the absolute lifetime;
    /// unknown/expired/revoked/wrong-version tokens and unusable accounts
    /// share the same `None` outcome.
    ///
    /// # Errors
    /// Redacted [`StoreError`] when the database is unavailable or rejects.
    pub async fn lookup_otp_session(
        &self,
        token_tag: [u8; 32],
        tag_key_version: i32,
    ) -> Result<Option<OtpSession>, StoreError> {
        let mut tx = self.begin().await?;
        let result = tx.run(async |conn| {
            let row: Option<(Uuid,Uuid,Uuid,i64,i64,i64)> = sqlx::query_as(
                "WITH t AS MATERIALIZED (SELECT pg_catalog.date_trunc('second',pg_catalog.clock_timestamp()) AS now) SELECT s.session_id,s.account_id,s.device_id,EXTRACT(EPOCH FROM s.issued_at)::bigint,EXTRACT(EPOCH FROM s.expires_at)::bigint,EXTRACT(EPOCH FROM t.now)::bigint FROM app.account_auth_sessions s JOIN app.account_locks l USING(account_id) JOIN app.account_closures c USING(account_id) JOIN app.account_email_changes e USING(account_id) CROSS JOIN t WHERE s.token_tag=$1 AND s.tag_key_version=$2 AND s.level='otp_only' AND s.revoked_at IS NULL AND s.issued_at<=t.now AND s.expires_at>t.now AND l.state_kind='unlocked' AND c.state_kind='active' AND e.current_identity_id=s.email_identity_id")
                .bind(token_tag.as_slice()).bind(tag_key_version).fetch_optional(conn).await?;
            row.map(session).transpose()
        }).await?;
        tx.commit().await?;
        Ok(result)
    }

    /// Idempotent logout for precisely the presented token; never touches a
    /// different slot. Unknown, expired or already-revoked rows are no-ops.
    ///
    /// # Errors
    /// Redacted [`StoreError`] when the database cannot complete the operation.
    pub async fn logout_otp_session(
        &self,
        token_tag: [u8; 32],
        tag_key_version: i32,
    ) -> Result<(), StoreError> {
        let mut tx = self.begin().await?;
        tx.run(async |conn| {
            sqlx::query("WITH t AS MATERIALIZED (SELECT pg_catalog.date_trunc('second',pg_catalog.clock_timestamp()) AS now) UPDATE app.account_auth_sessions s SET revoked_at=t.now,revoke_reason='signed_out' FROM t WHERE s.token_tag=$1 AND s.tag_key_version=$2 AND s.level='otp_only' AND s.revoked_at IS NULL AND s.issued_at<=t.now AND s.expires_at>t.now")
                .bind(token_tag.as_slice()).bind(tag_key_version).execute(conn).await?;
            Ok(())
        }).await?;
        tx.commit().await
    }
}
