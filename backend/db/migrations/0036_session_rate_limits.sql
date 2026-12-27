-- DuetVault dev OTP session access limits, slice 0036.
-- DRAFT / NHAP: disposable PostgreSQL 17 only, no gate/AC.
-- Keep every 0033 OTP axis; add distinct session IP/token axes only.
-- docs/design-notes/postgres-schema-session-rate-limits.md
BEGIN;

DO $preflight$
BEGIN
    IF (SELECT count(*) FROM pg_catalog.pg_constraint
        WHERE conrelid = 'app.auth_rate_limits'::regclass
          AND conname = 'ck_auth_rate_limits_axis_cap'
          AND contype = 'c' AND convalidated
          AND pg_catalog.md5(pg_catalog.pg_get_constraintdef(oid))
            = '57e9bfac8ef4ab1d944b3b6b60a4838a') <> 1 THEN
        RAISE EXCEPTION 'duetvault session rate limits preflight failed';
    END IF;
END;
$preflight$;

ALTER TABLE app.auth_rate_limits DROP CONSTRAINT ck_auth_rate_limits_axis_cap;
ALTER TABLE app.auth_rate_limits ADD CONSTRAINT ck_auth_rate_limits_axis_cap CHECK (
    CASE axis
        WHEN 'otp_request_email' THEN cardinality(hits) <= 5
        WHEN 'otp_request_device' THEN cardinality(hits) <= 5
        WHEN 'otp_request_ip' THEN cardinality(hits) <= 20
        WHEN 'otp_verify_device' THEN cardinality(hits) <= 20
        WHEN 'otp_verify_ip' THEN cardinality(hits) <= 60
        WHEN 'session_ip' THEN cardinality(hits) <= 120
        WHEN 'session_token' THEN cardinality(hits) <= 30
        ELSE false
    END
);

COMMIT;
