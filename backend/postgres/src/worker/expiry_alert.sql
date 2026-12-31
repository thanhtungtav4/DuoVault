WITH instant AS MATERIALIZED (
    SELECT pg_catalog.date_trunc('second',pg_catalog.clock_timestamp()) AS at
)
UPDATE app.notification_security_expiry_alerts a SET consumed_at=i.at
FROM instant i
WHERE a.alert_kind='security_email_expired' AND a.delivery_id=$1 AND a.attempts_done=$2
    AND a.consumed_at IS NULL AND a.occurred_at <= i.at
RETURNING true
