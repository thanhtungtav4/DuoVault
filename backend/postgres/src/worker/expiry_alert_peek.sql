WITH instant AS MATERIALIZED (
    SELECT pg_catalog.date_trunc('second',pg_catalog.clock_timestamp()) AS at
)
SELECT a.delivery_id,a.attempts_done
FROM app.notification_security_expiry_alerts a CROSS JOIN instant i
WHERE a.alert_kind = 'security_email_expired' AND a.consumed_at IS NULL AND a.occurred_at <= i.at
ORDER BY a.occurred_at,a.delivery_id LIMIT 1 FOR UPDATE OF a SKIP LOCKED
