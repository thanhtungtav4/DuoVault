WITH instant AS MATERIALIZED (
    SELECT pg_catalog.date_trunc('second',pg_catalog.clock_timestamp()) AS at
), candidate AS MATERIALIZED (
    SELECT a.alert_kind,a.delivery_id,i.at
    FROM app.notification_security_expiry_alerts a CROSS JOIN instant i
    WHERE a.consumed_at IS NULL AND a.occurred_at <= i.at
    ORDER BY a.occurred_at,a.delivery_id LIMIT 1 FOR UPDATE OF a SKIP LOCKED
)
UPDATE app.notification_security_expiry_alerts a SET consumed_at=c.at
FROM candidate c
WHERE a.alert_kind=c.alert_kind AND a.delivery_id=c.delivery_id AND a.consumed_at IS NULL
RETURNING true
