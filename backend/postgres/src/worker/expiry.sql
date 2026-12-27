WITH instant AS MATERIALIZED (
    SELECT pg_catalog.date_trunc('second', pg_catalog.clock_timestamp()) AS at
),
candidate AS MATERIALIZED (
    SELECT d.delivery_id, d.generation, i.at
    FROM app.notification_deliveries AS d CROSS JOIN instant AS i
    WHERE i.at >= COALESCE(d.last_operation_at, d.created_at)
      AND EXTRACT(EPOCH FROM i.at) >
          EXTRACT(EPOCH FROM d.occurred_at) + d.policy_max_delivery_age_seconds
      AND (
        (d.state_kind IN ('pending', 'retry_scheduled') AND d.next_attempt_at <= i.at)
        OR (d.state_kind = 'claimed'
            AND d.claim_expires_at <= i.at
            AND d.attempt_count < d.policy_max_attempts)
      )
    ORDER BY d.occurred_at, d.delivery_id
    LIMIT 1
    FOR UPDATE OF d SKIP LOCKED
)
UPDATE app.notification_deliveries AS d
SET state_kind = 'expired',
    next_attempt_at = NULL,
    claim_id = NULL, claimed_at = NULL, claim_expires_at = NULL,
    failure_kind = NULL, failure_retry_after_seconds = NULL,
    suppression_reason = NULL, terminal_kind = NULL, terminal_at = c.at,
    generation = d.generation + 1,
    last_operation_id = $1, last_operation_kind = 'observe_time',
    last_operation_at = c.at, last_claim_id = NULL,
    last_eligibility_class = NULL, last_observed_at = NULL,
    last_attempt = NULL, last_claim_expires_at = NULL,
    last_reclaimed_attempt = NULL, last_outcome_kind = NULL,
    last_failure_kind = NULL, last_failure_retry_after_seconds = NULL,
    last_jitter_seconds = NULL, last_applied_backoff_seconds = NULL,
    last_next_attempt_at = NULL, last_reason = NULL,
    last_attempts_done = d.attempt_count,
    resulting_generation = d.generation + 1
FROM candidate AS c
WHERE d.delivery_id = c.delivery_id AND d.generation = c.generation
RETURNING d.attempt_count
