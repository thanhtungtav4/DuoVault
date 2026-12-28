//! Repository of pre-authentication counts (0033, ADR-0014 §7, Q7).
//! The caller supplies already-computed tags, not IPs, email or device IDs.
//! The account axis for issuance stays in 0022; no second account counter.
use duovault_domain::cto_policy::{
    OTP_ISSUE_WINDOW_SECS, OTP_MAX_CHALLENGES_PER_DEVICE_PER_HOUR,
    OTP_MAX_CHALLENGES_PER_EMAIL_PER_HOUR, OTP_MAX_CHALLENGES_PER_IP_PER_HOUR,
};
use sqlx::PgConnection;

use crate::{PgStore, StoreError};

// Separate Q7 policy for verification, not the existing login-attempt axis.
const VERIFY_DEVICE_CAP: i64 = 20;
const VERIFY_IP_CAP: i64 = 60;
const VERIFY_WINDOW_SECS: i64 = 3600;

// Session status and logout share two independent axes (approved 27/12).
const SESSION_IP_CAP: i64 = 120;
const SESSION_TOKEN_CAP: i64 = 30;
const SESSION_WINDOW_SECS: i64 = 60;

// Materialization samples the database clock once for each row; in particular
// two calls to clock_timestamp() must not cross a second between hits and
// last_hit_at. ON CONFLICT serializes both first insert and existing row.
// Keep future hits when the clock moves back (conservative), and don't move
// the last timestamp backward. Exactly the lower window boundary is expired.
const HIT: &str = "WITH t AS MATERIALIZED (
        SELECT pg_catalog.date_trunc('second', pg_catalog.clock_timestamp()) AS stamp
    )
    INSERT INTO app.auth_rate_limits AS r (axis, key_tag, hits, last_hit_at)
    SELECT $1, $2, ARRAY[t.stamp], t.stamp FROM t
    ON CONFLICT (axis, key_tag) DO UPDATE SET
        hits = ARRAY(SELECT h FROM pg_catalog.unnest(r.hits) AS h
            WHERE h > EXCLUDED.last_hit_at - ($3::bigint * interval '1 second')
            ORDER BY h) || GREATEST(EXCLUDED.last_hit_at, r.last_hit_at),
        last_hit_at = GREATEST(EXCLUDED.last_hit_at, r.last_hit_at)
    WHERE (SELECT count(*) FROM pg_catalog.unnest(r.hits) AS h
        WHERE h > EXCLUDED.last_hit_at - ($3::bigint * interval '1 second')) < $4
    RETURNING 1";

async fn hit(
    conn: &mut PgConnection,
    axis: &'static str,
    key: [u8; 32],
    cap: i64,
    window: i64,
) -> Result<bool, StoreError> {
    Ok(sqlx::query_scalar::<_, i32>(HIT)
        .bind(axis)
        .bind(key.as_slice())
        .bind(window)
        .bind(cap)
        .fetch_optional(conn)
        .await?
        .is_some())
}

impl PgStore {
    /// Admission for one OTP request. All three axes are committed in a
    /// separate transaction *before* issuance. False means none counted;
    /// there is no refund or idempotent replay after a successful return.
    /// The order IP → device → email is fixed across all callers.
    ///
    /// # Errors
    /// [`StoreError`] if any database operation or commit fails. Do not
    /// continue with OTP issuance or retry blindly; commit may be uncertain.
    pub async fn admit_otp_request(
        &self,
        ip: [u8; 32],
        device: [u8; 32],
        email: [u8; 32],
    ) -> Result<bool, StoreError> {
        self.admit_auth_hits(
            &[
                (
                    "otp_request_ip",
                    ip,
                    OTP_MAX_CHALLENGES_PER_IP_PER_HOUR.into(),
                ),
                (
                    "otp_request_device",
                    device,
                    OTP_MAX_CHALLENGES_PER_DEVICE_PER_HOUR.into(),
                ),
                (
                    "otp_request_email",
                    email,
                    OTP_MAX_CHALLENGES_PER_EMAIL_PER_HOUR.into(),
                ),
            ],
            OTP_ISSUE_WINDOW_SECS,
        )
        .await
    }

    /// Admission for one OTP verification, under Q7's separate limits.
    /// Commits both IP and device axes before verification; false counts
    /// neither. As for issuance, a successful count is never refunded.
    ///
    /// # Errors
    /// [`StoreError`]; fail closed and do not start verification on error.
    pub async fn admit_otp_verification(
        &self,
        ip: [u8; 32],
        device: [u8; 32],
    ) -> Result<bool, StoreError> {
        self.admit_auth_hits(
            &[
                ("otp_verify_ip", ip, VERIFY_IP_CAP),
                ("otp_verify_device", device, VERIFY_DEVICE_CAP),
            ],
            VERIFY_WINDOW_SECS,
        )
        .await
    }

    /// Admission for GET/DELETE session access. Distinct HMAC-tag axes share
    /// one half-open 60 second window; commit both or roll back both.
    /// # Errors
    /// Database or uncertain commit failure; fail closed, no retry/refund.
    pub async fn admit_session_request(
        &self,
        ip: [u8; 32],
        token: [u8; 32],
    ) -> Result<bool, StoreError> {
        self.admit_auth_hits(
            &[
                ("session_ip", ip, SESSION_IP_CAP),
                ("session_token", token, SESSION_TOKEN_CAP),
            ],
            SESSION_WINDOW_SECS,
        )
        .await
    }

    /// One verified fixture account admission for Space creation. Caller
    /// first checks exact committed retry, then charges once on every other path.
    /// # Errors
    /// Database/commit failure; fail closed, no refund.
    #[cfg(pg17_tests)]
    pub(crate) async fn admit_fixture_space_create(
        &self,
        account_tag: [u8; 32],
    ) -> Result<bool, StoreError> {
        use duovault_domain::cto_policy::{
            SPACE_CREATION_MAX_PER_ACCOUNT_PER_HOUR, SPACE_CREATION_WINDOW_SECS,
        };
        self.admit_auth_hits(
            &[(
                "space_create_account",
                account_tag,
                SPACE_CREATION_MAX_PER_ACCOUNT_PER_HOUR.into(),
            )],
            SPACE_CREATION_WINDOW_SECS,
        )
        .await
    }

    /// Independent issue and generation limits; cancellation has no limiter.
    /// # Errors
    /// Database/commit failure; fail closed, no refund.
    #[cfg(pg17_tests)]
    pub(crate) async fn admit_fixture_space_invite(
        &self,
        account_tag: [u8; 32],
        issue: bool,
    ) -> Result<bool, StoreError> {
        use duovault_domain::cto_policy::{
            INVITE_GENERATION_MAX_PER_ACCOUNT_PER_HOUR, INVITE_GENERATION_WINDOW_SECS,
            INVITE_ISSUE_MAX_PER_ACCOUNT_PER_HOUR, INVITE_ISSUE_WINDOW_SECS,
        };
        let (axis, cap, window) = if issue {
            (
                "space_invite_issue_account",
                INVITE_ISSUE_MAX_PER_ACCOUNT_PER_HOUR,
                INVITE_ISSUE_WINDOW_SECS,
            )
        } else {
            (
                "space_invite_generation_account",
                INVITE_GENERATION_MAX_PER_ACCOUNT_PER_HOUR,
                INVITE_GENERATION_WINDOW_SECS,
            )
        };
        self.admit_auth_hits(&[(axis, account_tag, cap.into())], window)
            .await
    }

    /// Presentation charges before lookup, with both axes in the same commit.
    /// # Errors
    /// Database/commit failure; fail closed, no refund.
    #[cfg(pg17_tests)]
    pub(crate) async fn admit_fixture_space_invite_presentation(
        &self,
        ip_tag: [u8; 32],
        device_tag: [u8; 32],
    ) -> Result<bool, StoreError> {
        use duovault_domain::cto_policy::{
            INVITE_CONSUME_MAX_PER_DEVICE_PER_HOUR, INVITE_CONSUME_MAX_PER_IP_PER_HOUR,
            INVITE_CONSUME_WINDOW_SECS,
        };
        self.admit_auth_hits(
            &[
                (
                    "space_invite_present_ip",
                    ip_tag,
                    INVITE_CONSUME_MAX_PER_IP_PER_HOUR.into(),
                ),
                (
                    "space_invite_present_device",
                    device_tag,
                    INVITE_CONSUME_MAX_PER_DEVICE_PER_HOUR.into(),
                ),
            ],
            INVITE_CONSUME_WINDOW_SECS,
        )
        .await
    }

    async fn admit_auth_hits(
        &self,
        axes: &[(&'static str, [u8; 32], i64)],
        window: i64,
    ) -> Result<bool, StoreError> {
        // Same fail-closed rejection of a placeholder tag as the memory
        // limiter. The SQL shape alone permits a zero-valued byte array.
        if axes.iter().any(|(_, key, _)| *key == [0; 32]) {
            return Ok(false);
        }
        let mut tx = self.begin().await?;
        let admitted = tx
            .run(async |conn| {
                for &(axis, key, cap) in axes {
                    if !hit(conn, axis, key, cap, window).await? {
                        return Ok(false);
                    }
                }
                Ok(true)
            })
            .await?;
        if admitted {
            tx.commit().await?;
        } else {
            tx.rollback().await?;
        }
        Ok(admitted)
    }

    /// Remove at most 100 keys past their own window (OTP one hour, session one minute).
    /// Call after admission writes, in a separate transaction. The lock
    /// is shared with other login cleanup and skipped if unavailable;
    /// busy rows are skipped too. This never refunds a live count.
    ///
    /// # Errors
    /// [`StoreError`]; this cannot roll back previously committed admission.
    pub async fn cleanup_expired_auth_rate_limits(&self) -> Result<u64, StoreError> {
        let mut tx = self.begin().await?;
        let removed = tx
            .run(async |conn| {
                let locked: bool =
                    sqlx::query_scalar("SELECT pg_catalog.pg_try_advisory_xact_lock(33, 1)")
                        .fetch_one(&mut *conn)
                        .await?;
                if !locked {
                    return Ok(0);
                }
                Ok(sqlx::query(
                    "WITH t AS MATERIALIZED (
                    SELECT pg_catalog.date_trunc('second',pg_catalog.clock_timestamp()) AS now
                ), dead AS MATERIALIZED (
                    SELECT r.axis, r.key_tag FROM app.auth_rate_limits r CROSS JOIN t
                    WHERE r.last_hit_at <= t.now - ($1::bigint * interval '1 second')
                      AND (r.axis IN ('session_ip','session_token')
                        OR r.last_hit_at <= t.now - ($2::bigint * interval '1 second'))
                    ORDER BY r.last_hit_at LIMIT 100 FOR UPDATE OF r SKIP LOCKED
                ) DELETE FROM app.auth_rate_limits r USING dead
                  WHERE (r.axis,r.key_tag) = (dead.axis,dead.key_tag)",
                )
                .bind(SESSION_WINDOW_SECS)
                .bind(VERIFY_WINDOW_SECS)
                .execute(conn)
                .await?
                .rows_affected())
            })
            .await?;
        tx.commit().await?;
        Ok(removed)
    }
}
