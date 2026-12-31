-- Security email expiry is one atomic, append-only operations receipt.
-- No provider dispatch or historical backfill. All functions are invoker-only.
BEGIN;

DO $preflight$
DECLARE observed text;
BEGIN
    SELECT actual INTO observed FROM (
WITH ns AS (
    SELECT oid FROM pg_catalog.pg_namespace WHERE nspname = 'app'
), user_ns AS (
    SELECT oid, nspname, nspowner, nspacl
        FROM pg_catalog.pg_namespace
        WHERE nspname !~ '^pg_' AND nspname <> 'information_schema'
), acl_objects (kind, identity, owner_oid, privileges) AS (
    SELECT 'database', pg_catalog.jsonb_build_array('database'), d.datdba,
            COALESCE(d.datacl, pg_catalog.acldefault('d', d.datdba))
        FROM pg_catalog.pg_database AS d
        WHERE d.datname = pg_catalog.current_database()
    UNION ALL
    SELECT 'schema', pg_catalog.jsonb_build_array(n.nspname), n.nspowner,
            COALESCE(n.nspacl, pg_catalog.acldefault('n', n.nspowner))
        FROM user_ns AS n
    UNION ALL
    SELECT 'relation', pg_catalog.jsonb_build_array(n.nspname, c.relname),
            c.relowner, COALESCE(c.relacl, CASE WHEN c.relkind = 'S'
                THEN pg_catalog.acldefault('s', c.relowner)
                ELSE pg_catalog.acldefault('r', c.relowner) END)
        FROM pg_catalog.pg_class AS c JOIN user_ns AS n ON n.oid = c.relnamespace
        WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S')
    UNION ALL
    SELECT 'column', pg_catalog.jsonb_build_array(n.nspname, c.relname, a.attname),
            c.relowner, a.attacl
        FROM pg_catalog.pg_attribute AS a
        JOIN pg_catalog.pg_class AS c ON c.oid = a.attrelid
        JOIN user_ns AS n ON n.oid = c.relnamespace
        WHERE a.attnum > 0 AND NOT a.attisdropped AND a.attacl IS NOT NULL
    UNION ALL
    SELECT 'function', pg_catalog.jsonb_build_array(n.nspname, p.proname,
            pg_catalog.pg_get_function_identity_arguments(p.oid)),
            p.proowner, COALESCE(p.proacl, pg_catalog.acldefault('f', p.proowner))
        FROM pg_catalog.pg_proc AS p JOIN user_ns AS n ON n.oid = p.pronamespace
    UNION ALL
    SELECT 'type', pg_catalog.jsonb_build_array(n.nspname, t.typname),
            t.typowner, COALESCE(t.typacl, pg_catalog.acldefault('T', t.typowner))
        FROM pg_catalog.pg_type AS t JOIN user_ns AS n ON n.oid = t.typnamespace
    UNION ALL
    SELECT 'default', pg_catalog.jsonb_build_array(n.nspname,
            pg_catalog.pg_get_userbyid(d.defaclrole), d.defaclobjtype),
            d.defaclrole, d.defaclacl
        FROM pg_catalog.pg_default_acl AS d
        LEFT JOIN user_ns AS n ON n.oid = d.defaclnamespace
        WHERE d.defaclnamespace = 0 OR n.oid IS NOT NULL
), facts (fact) AS (
    SELECT pg_catalog.concat_ws('|', 'rel', c.relname, c.relkind,
            c.relrowsecurity, c.relforcerowsecurity,
            CASE WHEN c.relkind IN ('i', 'I')
                THEN pg_catalog.pg_get_indexdef(c.oid) END)
        FROM pg_catalog.pg_class AS c
        WHERE c.relnamespace = (SELECT oid FROM ns)
    UNION ALL
    SELECT pg_catalog.concat_ws('|', 'col', c.relname, a.attnum, a.attname,
            pg_catalog.format_type(a.atttypid, a.atttypmod), a.attnotnull,
            pg_catalog.pg_get_expr(d.adbin, d.adrelid))
        FROM pg_catalog.pg_class AS c
        JOIN pg_catalog.pg_attribute AS a ON a.attrelid = c.oid
        LEFT JOIN pg_catalog.pg_attrdef AS d
            ON d.adrelid = a.attrelid AND d.adnum = a.attnum
        WHERE c.relnamespace = (SELECT oid FROM ns)
            AND c.relkind NOT IN ('i', 'I')
            AND a.attnum > 0 AND NOT a.attisdropped
    UNION ALL
    SELECT pg_catalog.concat_ws('|', 'con', k.conrelid::pg_catalog.regclass,
            k.conname, k.convalidated, pg_catalog.pg_get_constraintdef(k.oid))
        FROM pg_catalog.pg_constraint AS k
        WHERE k.connamespace = (SELECT oid FROM ns)
    UNION ALL
    SELECT pg_catalog.concat_ws('|', 'trg', c.relname, t.tgenabled,
            pg_catalog.pg_get_triggerdef(t.oid))
        FROM pg_catalog.pg_class AS c
        JOIN pg_catalog.pg_trigger AS t ON t.tgrelid = c.oid
        WHERE c.relnamespace = (SELECT oid FROM ns) AND NOT t.tgisinternal
    UNION ALL
    SELECT pg_catalog.concat_ws('|', 'fn', p.proname,
            pg_catalog.pg_get_function_identity_arguments(p.oid), p.prosecdef,
            p.proconfig, pg_catalog.md5(p.prosrc))
        FROM pg_catalog.pg_proc AS p
        WHERE p.pronamespace = (SELECT oid FROM ns)
    UNION ALL
    SELECT pg_catalog.jsonb_build_array('acl-owner', a.kind, a.identity,
            CASE WHEN a.kind = 'database' THEN pg_catalog.jsonb_build_array('database-owner')
                ELSE pg_catalog.jsonb_build_array('role', pg_catalog.pg_get_userbyid(a.owner_oid)) END)::text
        FROM acl_objects AS a WHERE a.kind <> 'column'
    UNION ALL
    SELECT pg_catalog.jsonb_build_array('acl', a.kind, a.identity,
            CASE WHEN a.kind = 'database' AND x.grantor = a.owner_oid
                THEN pg_catalog.jsonb_build_array('database-owner')
                ELSE pg_catalog.jsonb_build_array('role', pg_catalog.pg_get_userbyid(x.grantor)) END,
            CASE WHEN x.grantee = 0 THEN pg_catalog.jsonb_build_array('public')
                WHEN a.kind = 'database' AND x.grantee = a.owner_oid THEN pg_catalog.jsonb_build_array('database-owner')
                ELSE pg_catalog.jsonb_build_array('role', pg_catalog.pg_get_userbyid(x.grantee)) END,
            x.privilege_type, x.is_grantable)::text
        FROM acl_objects AS a CROSS JOIN LATERAL pg_catalog.aclexplode(a.privileges) AS x
    UNION ALL
    SELECT pg_catalog.jsonb_build_array('rls-policy', n.nspname, c.relname,
            p.polname, p.polcmd, p.polpermissive,
            ARRAY(SELECT role_name FROM (
                SELECT CASE WHEN role_oid = 0 THEN NULL
                    ELSE pg_catalog.pg_get_userbyid(role_oid)::text END AS role_name
                FROM pg_catalog.unnest(p.polroles) AS roles(role_oid)
            ) AS names ORDER BY role_name COLLATE "C" NULLS FIRST),
            pg_catalog.pg_get_expr(p.polqual, p.polrelid),
            pg_catalog.pg_get_expr(p.polwithcheck, p.polrelid))::text
        FROM pg_catalog.pg_policy AS p
        JOIN pg_catalog.pg_class AS c ON c.oid = p.polrelid
        JOIN user_ns AS n ON n.oid = c.relnamespace
)
SELECT pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(
        COALESCE(pg_catalog.string_agg(fact, E'\n' ORDER BY fact COLLATE "C"), ''),
        'UTF8')), 'hex')
FROM facts ) AS pinned(actual);
    IF observed IS DISTINCT FROM
        '726270f497842efd3347a52b0028ca2e129c47c5ae974ea71ed4c7493f32c045' THEN
        RAISE EXCEPTION 'duetvault security email expiry preflight failed';
    END IF;
END;
$preflight$;

ALTER TABLE app.notification_deliveries DROP CONSTRAINT ck_notification_deliveries_operation_matrix, DROP CONSTRAINT ck_notification_deliveries_feasible_generation;
ALTER TABLE app.notification_deliveries ADD CONSTRAINT ck_notification_deliveries_operation_matrix CHECK ((
        num_nonnulls(last_operation_id, last_operation_kind,
            last_operation_at, resulting_generation) IN (0, 4)
        AND (last_operation_id IS NULL
            OR (resulting_generation = generation
                AND last_operation_id <> source_operation_id
                AND last_operation_id <> delivery_id
                AND last_operation_at >= created_at))
        AND (last_claim_id IS NULL
            OR (last_claim_id <> source_operation_id
                AND last_claim_id <> delivery_id
                AND last_claim_id IS DISTINCT FROM last_operation_id))
        AND (
            (last_operation_id IS NULL
                AND state_kind = 'pending' AND generation = 1
                AND num_nonnulls(last_claim_id, last_eligibility_class,
                    last_observed_at, last_attempt, last_claim_expires_at,
                    last_reclaimed_attempt, last_outcome_kind,
                    last_failure_kind, last_failure_retry_after_seconds,
                    last_jitter_seconds, last_applied_backoff_seconds,
                    last_next_attempt_at, last_reason, last_attempts_done) =
                    0)
            OR (last_operation_kind = 'claim'
                AND num_nonnulls(last_claim_id, last_eligibility_class,
                    last_observed_at, last_attempt) = 4
                AND num_nonnulls(last_outcome_kind, last_failure_kind,
                    last_failure_retry_after_seconds, last_jitter_seconds,
                    last_applied_backoff_seconds, last_next_attempt_at,
                    last_reason, last_attempts_done) = 0
                AND last_eligibility_class = (CASE WHEN (source_kind =
                    'lifecycle' AND notify_target IN ('former_owner',
                    'former_member', 'former_owner_email')) OR (source_kind
                    = 'email_change' AND variant_kind = 'old_address') OR
                    source_kind = 'account_closure' THEN
                    'former_recipient_notice' ELSE
                    'recipient_still_eligible' END)
                AND last_observed_at = last_operation_at
                AND ((state_kind = 'claimed'
                        AND last_attempt = attempt_count
                        AND last_claim_id = claim_id
                        AND claimed_at = last_operation_at
                        AND last_claim_expires_at = claim_expires_at
                        AND EXTRACT(EPOCH FROM claim_expires_at)
                            - EXTRACT(EPOCH FROM claimed_at)
                            = policy_claim_ttl_seconds
                        AND ((last_reclaimed_attempt IS NULL
                                AND (attempt_count = 1
                                    OR attempt_count >= 2))
                            OR (attempt_count >= 2
                                AND last_reclaimed_attempt
                                    = attempt_count - 1)))
                    OR (state_kind = 'dead_letter'
                        AND failure_kind
                            = 'claim_expired_unknown_outcome'
                        AND attempt_count = policy_max_attempts
                        AND last_attempt = attempt_count
                        AND last_reclaimed_attempt = attempt_count
                        AND last_claim_expires_at IS NULL
                        AND terminal_at = last_operation_at)
                    OR (state_kind = 'expired'
                        AND (recipient_kind IN ('email_identity', 'former_owner_email', 'retained_closure_contact')
            AND (source_kind IN ('email_change', 'device_registry', 'vault_transfer', 'account_closure',
                'recovery_key_attempt', 'otp_attempt', 'account_lock')
                OR (source_kind = 'lifecycle' AND subkind IN ('security_lock_set', 'security_lock_cleared', 'account_closed_deleting_space'))
                OR (source_kind IN ('cloud_connection', 'vault_backup') AND variant_kind = 'owner_security_event')))
                        AND attempt_count < policy_max_attempts
                        AND last_attempt = attempt_count
                        AND last_claim_expires_at IS NULL
                        AND (last_reclaimed_attempt IS NULL OR
                            (attempt_count > 0 AND last_reclaimed_attempt = attempt_count))
                        AND terminal_at = last_operation_at
                        AND EXTRACT(EPOCH FROM last_operation_at) > EXTRACT(EPOCH FROM occurred_at) + policy_max_delivery_age_seconds)))
            OR (last_operation_kind = 'record_outcome'
                AND num_nonnulls(last_claim_id, last_attempt,
                    last_outcome_kind, last_jitter_seconds) = 4
                AND num_nonnulls(last_eligibility_class, last_observed_at,
                    last_claim_expires_at, last_reclaimed_attempt,
                    last_reason, last_attempts_done) = 0
                AND last_attempt = attempt_count
                AND last_attempt BETWEEN 1 AND policy_max_attempts
                AND ((last_outcome_kind = 'delivered'
                        AND state_kind = 'delivered'
                        AND terminal_at = last_operation_at
                        AND last_jitter_seconds = 0
                        AND num_nonnulls(last_failure_kind,
                            last_failure_retry_after_seconds,
                            last_applied_backoff_seconds,
                            last_next_attempt_at) = 0)
                    OR (last_outcome_kind = 'failed'
                        AND last_failure_kind IS NOT NULL
                        AND last_failure_kind
                            <> 'claim_expired_unknown_outcome'
                        AND ((last_failure_kind
                                = 'recipient_unreachable'
                                AND state_kind = 'suppressed'
                                AND suppression_reason
                                    = 'recipient_unreachable'
                                AND terminal_at = last_operation_at
                                AND last_jitter_seconds = 0
                                AND
                                    num_nonnulls(last_applied_backoff_seconds,
                                    last_next_attempt_at) = 0)
                            OR ((last_failure_kind
                                    = 'permanent_provider'
                                    OR (last_failure_kind IN (
                                            'transient_provider',
                                            'rate_limited',
                                            'unknown_outcome')
                                        AND last_attempt
                                            = policy_max_attempts))
                                AND state_kind = 'dead_letter'
                                AND failure_kind = last_failure_kind
                                AND failure_retry_after_seconds
                                    IS NOT DISTINCT FROM
                                    last_failure_retry_after_seconds
                                AND terminal_at = last_operation_at
                                AND last_jitter_seconds = 0
                                AND
                                    num_nonnulls(last_applied_backoff_seconds,
                                    last_next_attempt_at) = 0)
                            OR (last_failure_kind IN (
                                    'transient_provider',
                                    'rate_limited', 'unknown_outcome')
                                AND last_attempt < policy_max_attempts
                                AND last_applied_backoff_seconds
                                    = LEAST(policy_max_backoff_seconds,
                                        policy_initial_backoff_seconds *
                                        (CASE last_attempt WHEN 1 THEN 1
                                        WHEN 2 THEN 2 WHEN 3 THEN 4 WHEN 4
                                        THEN 8 WHEN 5 THEN 16 WHEN 6 THEN 32
                                        WHEN 7 THEN 64 ELSE 128 END))
                                AND last_jitter_seconds BETWEEN
                                    -((LEAST(policy_max_backoff_seconds,
                                        policy_initial_backoff_seconds *
                                        (CASE last_attempt WHEN 1 THEN 1
                                        WHEN 2 THEN 2 WHEN 3 THEN 4 WHEN 4
                                        THEN 8 WHEN 5 THEN 16 WHEN 6 THEN 32
                                        WHEN 7 THEN 64 ELSE 128 END)))
                                        * policy_jitter_percent / 100)
                                    AND ((LEAST(policy_max_backoff_seconds,
                                        policy_initial_backoff_seconds *
                                        (CASE last_attempt WHEN 1 THEN 1
                                        WHEN 2 THEN 2 WHEN 3 THEN 4 WHEN 4
                                        THEN 8 WHEN 5 THEN 16 WHEN 6 THEN 32
                                        WHEN 7 THEN 64 ELSE 128 END)))
                                        * policy_jitter_percent / 100)
                                AND ((state_kind = 'retry_scheduled'
                                        AND failure_kind
                                            = last_failure_kind
                                        AND failure_retry_after_seconds
                                            IS NOT DISTINCT FROM
                                            last_failure_retry_after_seconds
                                        AND last_next_attempt_at
                                            = next_attempt_at
                                        AND EXTRACT(EPOCH FROM
                                                last_next_attempt_at)
                                            = (EXTRACT(EPOCH FROM
                                                last_operation_at) +
                                                GREATEST(COALESCE(last_failure_retry_after_seconds,
                                                0),
                                                last_applied_backoff_seconds
                                                + last_jitter_seconds))
                                        AND (EXTRACT(EPOCH FROM
                                            last_operation_at) +
                                            GREATEST(COALESCE(last_failure_retry_after_seconds,
                                            0), last_applied_backoff_seconds
                                            + last_jitter_seconds))
                                            <= (EXTRACT(EPOCH FROM
                                                occurred_at) +
                                                policy_max_delivery_age_seconds))
                                    OR (state_kind = 'expired'
                                        AND terminal_at
                                            = last_operation_at
                                        AND (EXTRACT(EPOCH FROM
                                            last_operation_at) +
                                            GREATEST(COALESCE(last_failure_retry_after_seconds,
                                            0), last_applied_backoff_seconds
                                            + last_jitter_seconds))
                                            > (EXTRACT(EPOCH FROM
                                                occurred_at) +
                                                policy_max_delivery_age_seconds)
                                        AND ((last_next_attempt_at
                                                IS NOT NULL
                                                AND EXTRACT(EPOCH FROM
                                                    last_next_attempt_at)
                                                    = (EXTRACT(EPOCH FROM
                                                        last_operation_at) +
                                                        GREATEST(COALESCE(last_failure_retry_after_seconds,
                                                        0),
                                                        last_applied_backoff_seconds
                                                        +
                                                        last_jitter_seconds)))
                                            OR (last_next_attempt_at
                                                    IS NULL
                                                AND (EXTRACT(EPOCH FROM
                                                    last_operation_at) +
                                                    GREATEST(COALESCE(last_failure_retry_after_seconds,
                                                    0),
                                                    last_applied_backoff_seconds
                                                    + last_jitter_seconds))
                                                    > 253402300799)))))))))
            OR (last_operation_kind = 'suppress'
                AND num_nonnulls(last_reason, last_attempts_done) = 2
                AND num_nonnulls(last_claim_id, last_eligibility_class,
                    last_observed_at, last_attempt, last_claim_expires_at,
                    last_reclaimed_attempt, last_outcome_kind,
                    last_failure_kind, last_failure_retry_after_seconds,
                    last_jitter_seconds, last_applied_backoff_seconds,
                    last_next_attempt_at) = 0
                AND state_kind = 'suppressed'
                AND suppression_reason = last_reason
                AND last_reason <> 'recipient_unreachable'
                AND ((last_reason = 'account_closed' AND (CASE WHEN
                    (source_kind = 'lifecycle' AND notify_target IN
                    ('former_owner', 'former_member', 'former_owner_email'))
                    OR (source_kind = 'email_change' AND variant_kind =
                    'old_address') OR source_kind = 'account_closure' THEN
                    'former_recipient_notice' ELSE
                    'recipient_still_eligible' END) =
                    'recipient_still_eligible') OR (last_reason IN
                    ('device_revoked_or_logged_out', 'push_token_missing')
                    AND recipient_kind = 'push_device') OR (last_reason =
                    'email_identity_superseded' AND recipient_kind =
                    'email_identity' AND (CASE WHEN (source_kind =
                    'lifecycle' AND notify_target IN ('former_owner',
                    'former_member', 'former_owner_email')) OR (source_kind
                    = 'email_change' AND variant_kind = 'old_address') OR
                    source_kind = 'account_closure' THEN
                    'former_recipient_notice' ELSE
                    'recipient_still_eligible' END) =
                    'recipient_still_eligible') OR (last_reason =
                    'no_longer_space_member' AND source_kind IN
                    ('lifecycle', 'item_deletion', 'upload',
                    'space_cloud_migration') AND (CASE WHEN (source_kind =
                    'lifecycle' AND notify_target IN ('former_owner',
                    'former_member', 'former_owner_email')) OR (source_kind
                    = 'email_change' AND variant_kind = 'old_address') OR
                    source_kind = 'account_closure' THEN
                    'former_recipient_notice' ELSE
                    'recipient_still_eligible' END) =
                    'recipient_still_eligible'))
                AND last_attempts_done = attempt_count
                AND terminal_at = last_operation_at)
            OR (last_operation_kind = 'observe_time'
                AND last_attempts_done IS NOT NULL
                AND num_nonnulls(last_claim_id, last_eligibility_class,
                    last_observed_at, last_attempt, last_claim_expires_at,
                    last_reclaimed_attempt, last_outcome_kind,
                    last_failure_kind, last_failure_retry_after_seconds,
                    last_jitter_seconds, last_applied_backoff_seconds,
                    last_next_attempt_at, last_reason) = 0
                AND last_attempts_done = attempt_count
                AND terminal_at = last_operation_at
                AND ((state_kind = 'expired'
                        AND EXTRACT(EPOCH FROM last_operation_at)
                            > (EXTRACT(EPOCH FROM occurred_at) +
                                policy_max_delivery_age_seconds))
                    OR (state_kind = 'dead_letter'
                        AND failure_kind
                            = 'claim_expired_unknown_outcome'
                        AND attempt_count = policy_max_attempts)))
            OR (last_operation_kind = 'purge_terminal'
                AND num_nonnulls(last_claim_id, last_eligibility_class,
                    last_observed_at, last_attempt, last_claim_expires_at,
                    last_reclaimed_attempt, last_outcome_kind,
                    last_failure_kind, last_failure_retry_after_seconds,
                    last_jitter_seconds, last_applied_backoff_seconds,
                    last_next_attempt_at, last_reason, last_attempts_done) =
                    0
                AND state_kind = 'deleted'
                AND EXTRACT(EPOCH FROM terminal_at)
                    + policy_terminal_retention_seconds
                    <= EXTRACT(EPOCH FROM last_operation_at))
        )
    ) IS TRUE),
ADD CONSTRAINT ck_notification_deliveries_feasible_generation
        CHECK ((
        generation BETWEEN 1 AND 19
        AND (
            (last_operation_id IS NULL AND generation = 1)
            OR (state_kind = 'claimed'
                AND last_operation_kind = 'claim'
                AND ((last_reclaimed_attempt IS NOT NULL
                        AND attempt_count >= 2
                        AND generation - 1 BETWEEN attempt_count
                            AND 2 * attempt_count - 2)
                    OR (last_reclaimed_attempt IS NULL
                        AND attempt_count = 1
                        AND generation = 2)
                    OR (last_reclaimed_attempt IS NULL
                        AND attempt_count >= 2
                        AND generation - 1
                            BETWEEN attempt_count + 1
                            AND 2 * attempt_count - 1)))
            OR (state_kind = 'expired'
                AND last_operation_kind = 'claim'
                AND attempt_count < policy_max_attempts
                AND ((attempt_count = 0 AND last_reclaimed_attempt IS NULL AND generation = 2)
                    OR (attempt_count >= 1 AND last_reclaimed_attempt = attempt_count
                        AND generation - 1 BETWEEN attempt_count + 1 AND 2 * attempt_count)
                    OR (attempt_count >= 1 AND last_reclaimed_attempt IS NULL
                        AND generation - 1 BETWEEN attempt_count + 2 AND 2 * attempt_count + 1)))
            OR (state_kind = 'dead_letter'
                AND last_operation_kind IN ('claim', 'observe_time')
                AND attempt_count = policy_max_attempts
                AND generation - 1 BETWEEN attempt_count + 1
                    AND 2 * attempt_count)
            OR (state_kind IN ('retry_scheduled', 'expired')
                AND last_operation_kind = 'record_outcome'
                AND attempt_count >= 1
                AND attempt_count < policy_max_attempts
                AND generation - 1 BETWEEN attempt_count + 1
                    AND 2 * attempt_count)
            OR (state_kind IN ('delivered', 'dead_letter')
                AND last_operation_kind = 'record_outcome'
                AND attempt_count BETWEEN 1 AND policy_max_attempts
                AND generation - 1 BETWEEN attempt_count + 1
                    AND 2 * attempt_count)
            OR (state_kind = 'suppressed'
                AND last_operation_kind = 'record_outcome'
                AND suppression_reason = 'recipient_unreachable'
                AND attempt_count BETWEEN 1 AND policy_max_attempts
                AND generation - 1 BETWEEN attempt_count + 1
                    AND 2 * attempt_count)
            OR (state_kind = 'suppressed'
                AND last_operation_kind = 'suppress'
                AND ((attempt_count = 0 AND generation = 2)
                    OR (attempt_count >= 1
                        AND generation - 1
                            BETWEEN attempt_count + 1
                            AND 2 * attempt_count + 1)))
            OR (state_kind = 'expired'
                AND last_operation_kind = 'observe_time'
                AND attempt_count < policy_max_attempts
                AND ((attempt_count = 0 AND generation = 2)
                    OR (attempt_count >= 1
                        AND generation - 1
                            BETWEEN attempt_count + 1
                            AND 2 * attempt_count + 1)))
            OR (state_kind = 'deleted'
                AND last_operation_kind = 'purge_terminal'
                AND (((terminal_kind IN ('delivered', 'dead_letter')
                        OR (terminal_kind = 'suppressed'
                            AND suppression_reason
                                = 'recipient_unreachable'))
                    AND attempt_count BETWEEN 1
                        AND policy_max_attempts
                    AND generation - 1 BETWEEN attempt_count + 2
                        AND 2 * attempt_count + 1)
                    OR ((terminal_kind = 'expired'
                            OR (terminal_kind = 'suppressed'
                                AND suppression_reason
                                    <> 'recipient_unreachable'))
                        AND ((attempt_count = 0
                                AND generation - 1 = 2)
                            OR (attempt_count >= 1
                                AND attempt_count
                                    <= policy_max_attempts
                                AND generation - 1
                                    BETWEEN attempt_count + 2
                                    AND 2 * attempt_count + 2)))))
        )
    ) IS TRUE);

CREATE OR REPLACE FUNCTION app.guard_notification_deliveries()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        PERFORM app.guard_fail();
    ELSIF TG_OP = 'INSERT' THEN
        -- Genesis row only: pending at generation 1 with no
        -- attempt spent, the next attempt at the occurred
        -- instant, no last operation and the created instant
        -- inside the database clock window, so a late genesis
        -- cannot be backdated or freshly dated into existence;
        -- a later backfill slice must replace this guard
        -- explicitly, never bypass it ad hoc. This guard alone
        -- does not prove the enqueue authority, the pinned
        -- recipient or the rest of the bundle: those are the
        -- caller's transaction, and the deferred validator
        -- still demands the undeleted child set of a closure
        -- result.
        IF NEW.state_kind <> 'pending'
            OR NEW.generation <> 1
            OR NEW.attempt_count <> 0
            OR NEW.next_attempt_at IS DISTINCT FROM
                NEW.occurred_at
            OR NEW.last_operation_id IS NOT NULL
            OR NEW.created_at
                > clock_timestamp() + interval '60 seconds'
            OR NEW.created_at
                < clock_timestamp() - interval '300 seconds'
        THEN
            PERFORM app.guard_fail();
        END IF;
    ELSE
        -- CAS step common to every transition: the generation
        -- advances exactly one step, the operation identifier
        -- is fresh against the recorded one, the source, the
        -- delivery, the claim in flight and the recorded claim,
        -- and every genesis axis -- source, kind,
        -- recipient, context, policy snapshot and the occurred
        -- and created instants -- is immutable, so a no-write
        -- exact retry or no-change outcome never reaches this
        -- update and a replayed write fails on the generation
        -- alone. The operation instant never moves backwards
        -- from the previous event and stays inside the database
        -- clock window; keeping the same instant as the
        -- previous event is allowed on every transition, as in
        -- the domain monotonic clock.
        IF NEW.generation <> OLD.generation + 1
            OR NEW.last_operation_id IS NULL
            OR NEW.last_operation_id
                IS NOT DISTINCT FROM OLD.last_operation_id
            OR NEW.last_operation_id
                IS NOT DISTINCT FROM NEW.source_operation_id
            OR NEW.last_operation_id
                IS NOT DISTINCT FROM NEW.delivery_id
            OR NEW.last_operation_id
                IS NOT DISTINCT FROM OLD.claim_id
            OR NEW.last_operation_id
                IS NOT DISTINCT FROM OLD.last_claim_id
            OR NEW.delivery_id IS DISTINCT FROM OLD.delivery_id
            OR NEW.source_kind IS DISTINCT FROM OLD.source_kind
            OR NEW.source_operation_id IS DISTINCT FROM
                OLD.source_operation_id
            OR NEW.notify_target IS DISTINCT FROM OLD.notify_target
            OR NEW.variant_kind IS DISTINCT FROM OLD.variant_kind
            OR NEW.subkind IS DISTINCT FROM OLD.subkind
            OR NEW.kind_subject_device_id IS DISTINCT FROM
                OLD.kind_subject_device_id
            OR NEW.kind_from_device_id IS DISTINCT FROM
                OLD.kind_from_device_id
            OR NEW.kind_to_device_id IS DISTINCT FROM OLD.kind_to_device_id
            OR NEW.kind_primary_device_id IS DISTINCT FROM
                OLD.kind_primary_device_id
            OR NEW.kind_to_identity_id IS DISTINCT FROM
                OLD.kind_to_identity_id
            OR NEW.closure_outcome IS DISTINCT FROM OLD.closure_outcome
            OR NEW.kind_recovery_consecutive_failures IS DISTINCT FROM OLD.kind_recovery_consecutive_failures
            OR NEW.kind_otp_purpose IS DISTINCT FROM OLD.kind_otp_purpose
            OR NEW.kind_otp_suppressed_burns IS DISTINCT FROM OLD.kind_otp_suppressed_burns
            OR NEW.kind_account_lock_phase IS DISTINCT FROM OLD.kind_account_lock_phase
            OR NEW.kind_pending_cancelled_by IS DISTINCT FROM OLD.kind_pending_cancelled_by
            OR NEW.recipient_kind IS DISTINCT FROM OLD.recipient_kind
            OR NEW.recipient_account_id IS DISTINCT FROM
                OLD.recipient_account_id
            OR NEW.recipient_device_id IS DISTINCT FROM
                OLD.recipient_device_id
            OR NEW.recipient_identity_id IS DISTINCT FROM
                OLD.recipient_identity_id
            OR NEW.recipient_closure_id IS DISTINCT FROM
                OLD.recipient_closure_id
            OR NEW.context_kind IS DISTINCT FROM OLD.context_kind
            OR NEW.context_space_id IS DISTINCT FROM OLD.context_space_id
            OR NEW.context_account_id IS DISTINCT FROM
                OLD.context_account_id
            OR NEW.policy_max_attempts IS DISTINCT FROM
                OLD.policy_max_attempts
            OR NEW.policy_initial_backoff_seconds IS DISTINCT FROM
                OLD.policy_initial_backoff_seconds
            OR NEW.policy_max_backoff_seconds IS DISTINCT FROM
                OLD.policy_max_backoff_seconds
            OR NEW.policy_jitter_percent IS DISTINCT FROM
                OLD.policy_jitter_percent
            OR NEW.policy_claim_ttl_seconds IS DISTINCT FROM
                OLD.policy_claim_ttl_seconds
            OR NEW.policy_max_delivery_age_seconds IS DISTINCT FROM
                OLD.policy_max_delivery_age_seconds
            OR NEW.policy_terminal_retention_seconds IS DISTINCT FROM
                OLD.policy_terminal_retention_seconds
            OR NEW.occurred_at IS DISTINCT FROM OLD.occurred_at
            OR NEW.created_at IS DISTINCT FROM OLD.created_at
            OR NEW.last_operation_at IS NULL
            OR NEW.last_operation_at
                < COALESCE(OLD.last_operation_at, OLD.created_at)
            OR NEW.last_operation_at
                > clock_timestamp() + interval '60 seconds'
            OR NEW.last_operation_at
                < clock_timestamp() - interval '300 seconds'
        THEN
            PERFORM app.guard_fail();
        END IF;
        -- Exactly one of five closed transitions, keyed by the
        -- recorded kind. The CHECK matrices pin the fingerprint
        -- exact against the produced state; each branch here
        -- pins the produced row against the previous row, so no
        -- transition can rewrite the attempt it claims to
        -- continue.
        IF NEW.last_operation_kind = 'claim' THEN
            IF NEW.last_eligibility_class
                    IS DISTINCT FROM (CASE WHEN (NEW.source_kind =
                        'lifecycle' AND NEW.notify_target IN
                        ('former_owner', 'former_member',
                        'former_owner_email')) OR (NEW.source_kind =
                        'email_change' AND NEW.variant_kind = 'old_address')
                        OR NEW.source_kind = 'account_closure' THEN
                        'former_recipient_notice' ELSE
                        'recipient_still_eligible' END)
                OR NEW.last_observed_at IS NULL
                OR NEW.last_observed_at IS DISTINCT FROM NEW.last_operation_at
                OR NEW.last_claim_id IS NULL
                OR NEW.last_claim_id
                    IS NOT DISTINCT FROM OLD.claim_id
                OR NEW.last_claim_id
                    IS NOT DISTINCT FROM OLD.last_claim_id
                OR NEW.last_claim_id
                    IS NOT DISTINCT FROM NEW.source_operation_id
                OR NEW.last_claim_id
                    IS NOT DISTINCT FROM NEW.delivery_id
                OR NEW.last_claim_id
                    IS NOT DISTINCT FROM NEW.last_operation_id
                OR NOT ((
                    (OLD.state_kind IN ('pending', 'retry_scheduled')
                        AND NEW.state_kind = 'claimed'
                        AND NEW.attempt_count = OLD.attempt_count + 1
                        AND NEW.last_reclaimed_attempt IS NULL
                        AND OLD.next_attempt_at
                            <= NEW.last_operation_at
                        AND EXTRACT(EPOCH FROM NEW.last_operation_at)
                            <= EXTRACT(EPOCH FROM NEW.occurred_at)
                                + NEW.policy_max_delivery_age_seconds)
                    OR (OLD.state_kind IN ('pending', 'retry_scheduled')
                        AND NEW.state_kind = 'expired'
                        AND (NEW.recipient_kind IN ('email_identity', 'former_owner_email', 'retained_closure_contact')
            AND (NEW.source_kind IN ('email_change', 'device_registry', 'vault_transfer', 'account_closure',
                'recovery_key_attempt', 'otp_attempt', 'account_lock')
                OR (NEW.source_kind = 'lifecycle' AND NEW.subkind IN ('security_lock_set', 'security_lock_cleared', 'account_closed_deleting_space'))
                OR (NEW.source_kind IN ('cloud_connection', 'vault_backup') AND NEW.variant_kind = 'owner_security_event')))
                        AND NEW.attempt_count = OLD.attempt_count
                        AND OLD.attempt_count < OLD.policy_max_attempts
                        AND NEW.last_reclaimed_attempt IS NULL
                        AND OLD.next_attempt_at <= NEW.last_operation_at
                        AND EXTRACT(EPOCH FROM NEW.last_operation_at)
                            > EXTRACT(EPOCH FROM NEW.occurred_at) + NEW.policy_max_delivery_age_seconds)
                    OR (OLD.state_kind = 'claimed'
                        AND NEW.last_operation_at
                            >= OLD.claim_expires_at
                        AND pg_catalog.clock_timestamp()
                            >= OLD.claim_expires_at
                        AND ((OLD.attempt_count
                                < OLD.policy_max_attempts
                                AND NEW.state_kind = 'claimed'
                                AND NEW.attempt_count
                                    = OLD.attempt_count + 1
                                AND NEW.last_reclaimed_attempt
                                    = OLD.attempt_count
                                AND EXTRACT(EPOCH FROM
                                        NEW.last_operation_at)
                                    <= EXTRACT(EPOCH FROM
                                        NEW.occurred_at)
                                        +
                                            NEW.policy_max_delivery_age_seconds)
                            OR (OLD.attempt_count < OLD.policy_max_attempts
                                AND NEW.state_kind = 'expired'
                                AND (NEW.recipient_kind IN ('email_identity', 'former_owner_email', 'retained_closure_contact')
            AND (NEW.source_kind IN ('email_change', 'device_registry', 'vault_transfer', 'account_closure',
                'recovery_key_attempt', 'otp_attempt', 'account_lock')
                OR (NEW.source_kind = 'lifecycle' AND NEW.subkind IN ('security_lock_set', 'security_lock_cleared', 'account_closed_deleting_space'))
                OR (NEW.source_kind IN ('cloud_connection', 'vault_backup') AND NEW.variant_kind = 'owner_security_event')))
                                AND NEW.attempt_count = OLD.attempt_count
                                AND NEW.last_reclaimed_attempt = OLD.attempt_count
                                AND EXTRACT(EPOCH FROM NEW.last_operation_at)
                                    > EXTRACT(EPOCH FROM NEW.occurred_at) + NEW.policy_max_delivery_age_seconds)
                            OR (OLD.attempt_count
                                    = OLD.policy_max_attempts
                                AND NEW.state_kind = 'dead_letter'
                                AND NEW.attempt_count
                                    = OLD.attempt_count
                                AND NEW.last_reclaimed_attempt
                                    = OLD.attempt_count)))
                ) IS TRUE)
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSIF NEW.last_operation_kind = 'record_outcome' THEN
            IF OLD.state_kind <> 'claimed'
                OR NEW.last_operation_at >= OLD.claim_expires_at
                OR pg_catalog.clock_timestamp() >= OLD.claim_expires_at
                OR NEW.last_claim_id IS NULL
                OR NEW.last_claim_id IS DISTINCT FROM OLD.claim_id
                OR NEW.last_attempt IS DISTINCT FROM
                    OLD.attempt_count
                OR NEW.attempt_count <> OLD.attempt_count
                OR NEW.state_kind NOT IN (
                    'delivered', 'retry_scheduled', 'dead_letter',
                    'suppressed', 'expired'
                )
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSIF NEW.last_operation_kind = 'suppress' THEN
            IF OLD.state_kind NOT IN (
                    'pending', 'retry_scheduled', 'claimed'
                )
                OR NEW.state_kind <> 'suppressed'
                OR NEW.attempt_count <> OLD.attempt_count
                OR NEW.last_reason IS NULL
                OR NEW.last_reason
                    IS NOT DISTINCT FROM 'recipient_unreachable'
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSIF NEW.last_operation_kind = 'observe_time' THEN
            IF NEW.attempt_count <> OLD.attempt_count
                OR NOT ((
                    (OLD.state_kind IN ('pending', 'retry_scheduled')
                        AND NEW.state_kind = 'expired'
                        AND EXTRACT(EPOCH FROM NEW.last_operation_at)
                            > EXTRACT(EPOCH FROM NEW.occurred_at)
                                + NEW.policy_max_delivery_age_seconds)
                    OR (OLD.state_kind = 'claimed'
                        AND NEW.last_operation_at
                            >= OLD.claim_expires_at
                        AND pg_catalog.clock_timestamp()
                            >= OLD.claim_expires_at
                        AND ((OLD.attempt_count
                                = OLD.policy_max_attempts
                                AND NEW.state_kind = 'dead_letter')
                            OR (OLD.attempt_count
                                    < OLD.policy_max_attempts
                                AND NEW.state_kind = 'expired'
                                AND EXTRACT(EPOCH FROM
                                        NEW.last_operation_at)
                                    > EXTRACT(EPOCH FROM
                                        NEW.occurred_at)
                                        +
                                            NEW.policy_max_delivery_age_seconds)))
                ) IS TRUE)
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSIF NEW.last_operation_kind = 'purge_terminal' THEN
            IF OLD.state_kind NOT IN (
                    'delivered', 'dead_letter', 'suppressed',
                    'expired'
                )
                OR NEW.state_kind <> 'deleted'
                OR NEW.terminal_kind IS DISTINCT FROM
                    OLD.state_kind
                OR NEW.attempt_count <> OLD.attempt_count
                OR NEW.terminal_at IS DISTINCT FROM OLD.terminal_at
                OR NEW.failure_kind IS DISTINCT FROM OLD.failure_kind
                OR NEW.failure_retry_after_seconds
                    IS DISTINCT FROM OLD.failure_retry_after_seconds
                OR NEW.suppression_reason
                    IS DISTINCT FROM OLD.suppression_reason
                OR OLD.terminal_at IS NULL
                OR EXTRACT(EPOCH FROM OLD.terminal_at)
                    + OLD.policy_terminal_retention_seconds
                    > EXTRACT(EPOCH FROM NEW.last_operation_at)
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSE
            PERFORM app.guard_fail();
        END IF;
    END IF;
    RETURN NEW;
END;
$$;


CREATE TABLE app.notification_security_expiry_alerts (
    alert_kind text NOT NULL,
    delivery_id uuid NOT NULL,
    occurred_at timestamptz NOT NULL,
    attempts_done bigint NOT NULL,
    consumed_at timestamptz,
    CONSTRAINT pk_notification_security_expiry_alerts PRIMARY KEY (alert_kind, delivery_id),
    CONSTRAINT fk_notification_security_expiry_delivery FOREIGN KEY (delivery_id)
        REFERENCES app.notification_deliveries(delivery_id) ON DELETE RESTRICT,
    CONSTRAINT ck_notification_security_expiry_alerts CHECK (
        alert_kind = 'security_email_expired' AND attempts_done BETWEEN 0 AND 8
        AND (consumed_at IS NULL OR consumed_at >= occurred_at))
);
CREATE INDEX ix_notification_security_expiry_unconsumed ON app.notification_security_expiry_alerts(occurred_at,delivery_id) WHERE consumed_at IS NULL;

CREATE FUNCTION app.guard_notification_security_expiry_alerts() RETURNS trigger
LANGUAGE plpgsql SET search_path = '' AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        -- Only nested delivery transition trigger may create a receipt.
        IF pg_catalog.pg_trigger_depth() <> 2 OR NEW.consumed_at IS NOT NULL
            OR NOT EXISTS(SELECT 1 FROM app.notification_deliveries d
                WHERE d.delivery_id=NEW.delivery_id AND d.state_kind='expired'
                    AND (d.recipient_kind IN ('email_identity', 'former_owner_email', 'retained_closure_contact')
            AND (d.source_kind IN ('email_change', 'device_registry', 'vault_transfer', 'account_closure',
                'recovery_key_attempt', 'otp_attempt', 'account_lock')
                OR (d.source_kind = 'lifecycle' AND d.subkind IN ('security_lock_set', 'security_lock_cleared', 'account_closed_deleting_space'))
                OR (d.source_kind IN ('cloud_connection', 'vault_backup') AND d.variant_kind = 'owner_security_event')))
                    AND d.terminal_at=NEW.occurred_at AND d.attempt_count=NEW.attempts_done)
        THEN PERFORM app.guard_fail(); END IF;
    ELSIF TG_OP = 'UPDATE' THEN
        -- One durable operations acknowledgement, never delete/reopen.
        IF current_user <> 'duetvault_worker' OR OLD.consumed_at IS NOT NULL
            OR NEW.alert_kind IS DISTINCT FROM OLD.alert_kind
            OR NEW.delivery_id IS DISTINCT FROM OLD.delivery_id
            OR NEW.occurred_at IS DISTINCT FROM OLD.occurred_at
            OR NEW.attempts_done IS DISTINCT FROM OLD.attempts_done
            OR NEW.consumed_at IS NULL OR NEW.consumed_at < OLD.occurred_at
            OR NEW.consumed_at > pg_catalog.clock_timestamp()
        THEN PERFORM app.guard_fail(); END IF;
    ELSE PERFORM app.guard_fail();
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_notification_security_expiry_alerts_guard
    BEFORE INSERT OR UPDATE OR DELETE ON app.notification_security_expiry_alerts
    FOR EACH ROW EXECUTE FUNCTION app.guard_notification_security_expiry_alerts();

CREATE FUNCTION app.enqueue_notification_security_expiry_alert() RETURNS trigger
LANGUAGE plpgsql SET search_path = '' AS $$
BEGIN
    IF OLD.state_kind <> 'expired' AND NEW.state_kind = 'expired'
        AND (NEW.recipient_kind IN ('email_identity', 'former_owner_email', 'retained_closure_contact')
            AND (NEW.source_kind IN ('email_change', 'device_registry', 'vault_transfer', 'account_closure',
                'recovery_key_attempt', 'otp_attempt', 'account_lock')
                OR (NEW.source_kind = 'lifecycle' AND NEW.subkind IN ('security_lock_set', 'security_lock_cleared', 'account_closed_deleting_space'))
                OR (NEW.source_kind IN ('cloud_connection', 'vault_backup') AND NEW.variant_kind = 'owner_security_event')))
    THEN
        INSERT INTO app.notification_security_expiry_alerts(alert_kind,delivery_id,occurred_at,attempts_done)
        VALUES('security_email_expired',NEW.delivery_id,NEW.terminal_at,NEW.attempt_count);
    END IF;
    RETURN NULL;
END;
$$;
CREATE TRIGGER trg_notification_security_expiry_alert
    AFTER UPDATE ON app.notification_deliveries
    FOR EACH ROW EXECUTE FUNCTION app.enqueue_notification_security_expiry_alert();

-- Preserve closure child validation; also require the exact new alert snapshot.
-- Historical already-expired rows are not re-enqueued on purge.
CREATE OR REPLACE FUNCTION app.validate_notification_delivery()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    parent_outcome text;
    child_count bigint;
BEGIN
    SELECT closure_outcome INTO parent_outcome
    FROM app.notification_deliveries
    WHERE delivery_id = NEW.delivery_id;
    SELECT COUNT(*) INTO child_count
    FROM app.notification_delivery_undeleted_refs
    WHERE delivery_id = NEW.delivery_id;
    IF (child_count > 0)
            IS DISTINCT FROM
            COALESCE(parent_outcome = 'some_objects_undeleted',
                false)
    THEN
        PERFORM app.guard_fail();
    END IF;
    IF TG_TABLE_NAME = 'notification_deliveries' THEN
        IF TG_OP = 'UPDATE' THEN
            IF OLD.state_kind <> 'expired' AND NEW.state_kind='expired'
                AND (NEW.recipient_kind IN ('email_identity', 'former_owner_email', 'retained_closure_contact')
            AND (NEW.source_kind IN ('email_change', 'device_registry', 'vault_transfer', 'account_closure',
                'recovery_key_attempt', 'otp_attempt', 'account_lock')
                OR (NEW.source_kind = 'lifecycle' AND NEW.subkind IN ('security_lock_set', 'security_lock_cleared', 'account_closed_deleting_space'))
                OR (NEW.source_kind IN ('cloud_connection', 'vault_backup') AND NEW.variant_kind = 'owner_security_event')))
                AND NOT EXISTS(SELECT 1 FROM app.notification_security_expiry_alerts a
                    WHERE a.alert_kind='security_email_expired' AND a.delivery_id=NEW.delivery_id
                        AND a.occurred_at=NEW.terminal_at AND a.attempts_done=NEW.attempt_count)
            THEN PERFORM app.guard_fail(); END IF;
        END IF;
    END IF;
    RETURN NULL;
END;
$$;

REVOKE ALL ON TABLE app.notification_security_expiry_alerts FROM PUBLIC;
GRANT SELECT, INSERT ON TABLE app.notification_security_expiry_alerts TO duetvault_app, duetvault_worker;
GRANT UPDATE (consumed_at) ON TABLE app.notification_security_expiry_alerts TO duetvault_worker;
REVOKE ALL ON FUNCTION app.guard_notification_security_expiry_alerts(), app.enqueue_notification_security_expiry_alert() FROM PUBLIC;

COMMIT;
