-- Equivalent ordered account-ticket history validation; no new authority.
BEGIN;

-- Exact prior catalog/ACL fingerprint; ignores ledger contents.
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
        'd517fe57f840f3ac943c8f106d62160b9f52316979637acc72bed1eb2f93be5b' THEN
        RAISE EXCEPTION 'duetvault account ticket history order preflight failed';
    END IF;
END;
$preflight$;

-- For non-NULL sequence/time groups ordered by distinct seq, the old
-- strict earlier/later inversion exists iff adjacent groups have
-- previous max(at) > current min(at). Same-sequence pairs are excluded;
-- the separate duplicate-sequence check is unchanged. The three deferred
-- row triggers, generic rejection, all other predicates and ACL stay intact.
CREATE OR REPLACE FUNCTION app.validate_account_access_tickets()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    acct uuid;
    h record;
    floor_total bigint;
BEGIN
    IF TG_OP = 'DELETE' THEN
        acct := OLD.account_id;
    ELSE
        acct := NEW.account_id;
    END IF;
    SELECT * INTO h
    FROM app.account_access_tickets
    WHERE account_id = acct;
    IF h.account_id IS NULL THEN
        PERFORM app.guard_fail();
    END IF;
    SELECT 1 + count(*)
        INTO floor_total
    FROM app.account_access_ticket_entries
    WHERE account_id = acct;
    SELECT floor_total + count(*) INTO floor_total
    FROM app.account_access_ticket_entries
    WHERE account_id = acct
        AND consume_sequence IS NOT NULL;
    SELECT floor_total + count(*) INTO floor_total
    FROM app.account_access_ticket_entries
    WHERE account_id = acct
        AND finish_sequence IS NOT NULL;
    SELECT floor_total + count(*) INTO floor_total
    FROM app.account_access_ticket_revocation_marks
    WHERE account_id = acct;
    IF h.generation < floor_total THEN
        PERFORM app.guard_fail();
    END IF;
    IF EXISTS (
        WITH sequenced AS (
            SELECT sequence AS seq, issued_at AS at
            FROM app.account_access_ticket_entries
            WHERE account_id = acct
            UNION ALL
            SELECT consume_sequence, consumed_at
            FROM app.account_access_ticket_entries
            WHERE account_id = acct
                AND consume_sequence IS NOT NULL
            UNION ALL
            SELECT finish_sequence, state_at
            FROM app.account_access_ticket_entries
            WHERE account_id = acct
                AND finish_sequence IS NOT NULL
            UNION ALL
            SELECT sequence, recorded_at
            FROM app.account_access_ticket_revocation_marks
            WHERE account_id = acct
        )
        SELECT 1
        FROM sequenced
        WHERE seq >= h.next_sequence
            OR at < h.created_at
            OR at > h.last_event_at
    ) OR EXISTS (
        WITH sequenced AS (
            SELECT sequence AS seq, issued_at AS at
            FROM app.account_access_ticket_entries
            WHERE account_id = acct
            UNION ALL
            SELECT consume_sequence, consumed_at
            FROM app.account_access_ticket_entries
            WHERE account_id = acct
                AND consume_sequence IS NOT NULL
            UNION ALL
            SELECT finish_sequence, state_at
            FROM app.account_access_ticket_entries
            WHERE account_id = acct
                AND finish_sequence IS NOT NULL
            UNION ALL
            SELECT sequence, recorded_at
            FROM app.account_access_ticket_revocation_marks
            WHERE account_id = acct
        )
        SELECT 1
        FROM (
            SELECT min_at, lag(max_at) OVER (ORDER BY seq) AS previous_max_at
            FROM (
                SELECT seq, min(at) AS min_at, max(at) AS max_at
                FROM sequenced
                WHERE seq IS NOT NULL AND at IS NOT NULL
                GROUP BY seq
            ) AS sequence_groups
        ) AS ordered_groups
        WHERE min_at < previous_max_at
    ) OR (
        WITH sequenced AS (
            SELECT sequence AS seq
            FROM app.account_access_ticket_entries
            WHERE account_id = acct
            UNION ALL
            SELECT consume_sequence
            FROM app.account_access_ticket_entries
            WHERE account_id = acct
                AND consume_sequence IS NOT NULL
            UNION ALL
            SELECT finish_sequence
            FROM app.account_access_ticket_entries
            WHERE account_id = acct
                AND finish_sequence IS NOT NULL
            UNION ALL
            SELECT sequence
            FROM app.account_access_ticket_revocation_marks
            WHERE account_id = acct
        )
        SELECT count(*) <> count(DISTINCT seq)
        FROM sequenced
    ) THEN
        PERFORM app.guard_fail();
    END IF;
    IF EXISTS (
        SELECT 1
        FROM app.account_access_ticket_entries
        WHERE account_id = acct
            AND (issued_at < h.created_at
                OR issued_at > h.last_event_at
                OR expires_at
                    <> issued_at
                        + h.policy_ttl_secs
                            * interval '1 second'
                OR (range_len IS NOT NULL
                    AND range_len
                        > h.policy_max_range_bytes)
                OR (state_at IS NOT NULL
                    AND state_at > h.last_event_at)
                OR (consumed_at IS NOT NULL
                    AND consumed_at > h.last_event_at)
                OR (consume_valid_until IS NOT NULL
                    AND consume_valid_until
                        > consume_observed_at
                            + h.policy_ttl_secs
                                * interval '1 second')
                OR (destructive_valid_until IS NOT NULL
                    AND destructive_valid_until
                        > destructive_observed_at
                            + h.policy_ttl_secs
                                * interval '1 second'))
    ) THEN
        PERFORM app.guard_fail();
    END IF;
    IF EXISTS (
        SELECT 1
        FROM app.account_access_ticket_entries AS entry_row
        CROSS JOIN LATERAL (
            SELECT count(*) AS account_total,
                count(*) FILTER (
                    WHERE other_row.device_id
                            = entry_row.device_id
                        AND other_row.space_id
                            = entry_row.space_id
                ) AS device_space_total
            FROM app.account_access_ticket_entries
                AS other_row
            WHERE other_row.account_id = acct
                AND other_row.sequence
                    <= entry_row.sequence
                AND other_row.issued_at
                    <= entry_row.issued_at
                AND entry_row.issued_at
                    < other_row.expires_at
                        AND (other_row.state_kind IN (
                                'issued', 'in_flight',
                                'expired'
                            )
                            OR (other_row.state_kind
                                    IN ('completed', 'aborted')
                                AND other_row.abort_cause
                                    IS DISTINCT FROM
                                        'revoked_immediate'
                                AND other_row.abort_cause
                                    IS DISTINCT FROM
                                        'deadline'
                                AND other_row.finish_sequence
                                    > entry_row.sequence)
                            OR (other_row.state_kind
                                    = 'aborted'
                                AND other_row.abort_cause
                                    = 'deadline'
                                AND (other_row
                                        .finish_sequence
                                        IS NULL
                                    OR other_row
                                        .finish_sequence
                                        > entry_row
                                            .sequence))
                            OR (other_row.state_kind
                                    = 'aborted'
                                AND other_row.abort_cause
                                    = 'revoked_immediate'
                                AND EXISTS (
                                    SELECT 1
                                    FROM app
                                        .account_access_ticket_revocation_marks
                                        AS mark_row
                                    WHERE mark_row.account_id
                                            = acct
                                        AND mark_row.sequence
                                            > other_row
                                                .sequence
                                        AND mark_row.sequence
                                            > entry_row
                                                .sequence
                                        AND other_row
                                                .consume_sequence
                                            < mark_row.sequence
                                        AND mark_row.recorded_at
                                            = other_row
                                                .state_at
                                        AND (mark_row.scope_kind
                                                = 'account'
                                            OR (mark_row
                                                    .scope_kind
                                                    IN (
                                                        'member',
                                                        'space_locked'
                                                    )
                                                AND mark_row
                                                        .scope_space_id
                                                    = other_row
                                                        .space_id)
                                            OR (mark_row
                                                    .scope_kind
                                                    = 'device'
                                                AND mark_row
                                                        .scope_device_id
                                                    = other_row
                                                        .device_id))
                                        AND NOT EXISTS (
                                            SELECT 1
                                            FROM app
                                                .account_access_ticket_mark_charges
                                                AS charge_row
                                            WHERE charge_row
                                                    .account_id
                                                    = acct
                                                AND charge_row
                                                        .mark_sequence
                                                    = mark_row
                                                        .sequence
                                                AND charge_row
                                                        .ticket_id
                                                    = other_row
                                                        .ticket_id
                                        ))
                                AND NOT EXISTS (
                                    SELECT 1
                                    FROM app
                                        .account_access_ticket_revocation_marks
                                        AS mark_row
                                    WHERE mark_row.account_id
                                            = acct
                                        AND mark_row.sequence
                                            > other_row
                                                .sequence
                                        AND mark_row.sequence
                                            <= entry_row
                                                .sequence
                                        AND other_row
                                                .consume_sequence
                                            < mark_row.sequence
                                        AND mark_row.recorded_at
                                            = other_row
                                                .state_at
                                        AND (mark_row.scope_kind
                                                = 'account'
                                            OR (mark_row
                                                    .scope_kind
                                                    IN (
                                                        'member',
                                                        'space_locked'
                                                    )
                                                AND mark_row
                                                        .scope_space_id
                                                    = other_row
                                                        .space_id)
                                            OR (mark_row
                                                    .scope_kind
                                                    = 'device'
                                                AND mark_row
                                                        .scope_device_id
                                                    = other_row
                                                        .device_id))
                                        AND NOT EXISTS (
                                            SELECT 1
                                            FROM app
                                                .account_access_ticket_mark_charges
                                                AS charge_row
                                            WHERE charge_row
                                                    .account_id
                                                    = acct
                                                AND charge_row
                                                        .mark_sequence
                                                    = mark_row
                                                        .sequence
                                                AND charge_row
                                                        .ticket_id
                                                    = other_row
                                                        .ticket_id
                                        )))
                            OR (other_row.state_kind
                                    = 'revoked'
                                AND EXISTS (
                                    SELECT 1
                                    FROM app
                                        .account_access_ticket_revocation_marks
                                        AS mark_row
                                    WHERE mark_row.account_id
                                            = acct
                                        AND mark_row.sequence
                                            > other_row
                                                .sequence
                                        AND mark_row.sequence
                                            > entry_row
                                                .sequence
                                        AND mark_row.scope_kind
                                            IN (
                                                'account',
                                                'space_locked'
                                            )
                                        AND mark_row.recorded_at
                                            = other_row
                                                .state_at
                                        AND (mark_row.scope_kind
                                                = 'account'
                                            OR mark_row
                                                    .scope_space_id
                                                = other_row
                                                    .space_id))
                                AND NOT EXISTS (
                                    SELECT 1
                                    FROM app
                                        .account_access_ticket_revocation_marks
                                        AS mark_row
                                    WHERE mark_row.account_id
                                            = acct
                                        AND mark_row.sequence
                                            > other_row
                                                .sequence
                                        AND mark_row.sequence
                                            <= entry_row
                                                .sequence
                                        AND mark_row.scope_kind
                                            IN (
                                                'account',
                                                'space_locked'
                                            )
                                        AND mark_row.recorded_at
                                            = other_row
                                                .state_at
                                        AND (mark_row.scope_kind
                                                = 'account'
                                            OR mark_row
                                                    .scope_space_id
                                                = other_row
                                                    .space_id))))
        ) AS outstanding_row
        WHERE entry_row.account_id = acct
            AND (outstanding_row.account_total
                    > h.policy_max_outstanding_per_account
                OR outstanding_row.device_space_total
                    > h.policy_max_outstanding_per_device_space
                OR (SELECT count(*)
                    FROM app.account_access_ticket_entries
                        AS other_row
                    WHERE other_row.account_id = acct
                        AND other_row.issued_at
                            <= entry_row.issued_at
                        AND other_row.issued_at
                            > entry_row.issued_at
                                - interval '60 seconds')
                    > h.policy_max_issued_per_minute)
    ) THEN
        PERFORM app.guard_fail();
    END IF;
    IF EXISTS (
        SELECT 1
        FROM app.account_access_ticket_entries AS entry_row
        JOIN app.account_access_ticket_revocation_marks
            AS mark_row
            ON mark_row.account_id = entry_row.account_id
            AND mark_row.sequence < entry_row.sequence
        WHERE entry_row.account_id = acct
            AND ((mark_row.scope_kind = 'device'
                    AND mark_row.scope_device_id
                        = entry_row.device_id)
                OR (mark_row.scope_kind = 'member'
                    AND mark_row.scope_space_id
                        = entry_row.space_id
                    AND entry_row.fence_membership_version
                        <= mark_row.fence_membership_version
                    AND entry_row.fence_epoch
                        <= mark_row.fence_epoch)
                OR (mark_row.scope_kind = 'account'
                    AND NOT EXISTS (
                        SELECT 1
                        FROM app
                            .account_access_ticket_revocation_marks
                            AS unlock_row
                        WHERE unlock_row.account_id = acct
                            AND unlock_row.scope_kind
                                = 'account_unlock'
                            AND unlock_row.sequence
                                > mark_row.sequence
                            AND unlock_row.sequence
                                < entry_row.sequence
                    ))
                OR (mark_row.scope_kind = 'space_locked'
                    AND mark_row.scope_space_id
                        = entry_row.space_id
                    AND entry_row.fence_epoch
                        <= mark_row.fence_epoch
                    AND entry_row.fence_state_version
                        <= mark_row.fence_state_version))
    ) THEN
        PERFORM app.guard_fail();
    END IF;
    IF EXISTS (
        SELECT 1
        FROM app.account_access_ticket_entries AS entry_row
        JOIN app.account_access_ticket_revocation_marks
            AS mark_row
            ON mark_row.account_id = entry_row.account_id
            AND mark_row.sequence > entry_row.sequence
            AND mark_row.scope_kind IN (
                'account', 'space_locked'
            )
            AND (mark_row.scope_kind = 'account'
                OR mark_row.scope_space_id
                    = entry_row.space_id)
        WHERE entry_row.account_id = acct
            AND (entry_row.state_kind IN (
                    'issued', 'in_flight'
                )
                OR entry_row.consume_sequence
                    > mark_row.sequence
                OR entry_row.finish_sequence
                    > mark_row.sequence
                OR entry_row.state_at > mark_row.recorded_at)
    ) THEN
        PERFORM app.guard_fail();
    END IF;
    IF EXISTS (
        SELECT 1
        FROM app.account_access_ticket_entries AS entry_row
        WHERE entry_row.account_id = acct
            AND ((entry_row.state_kind = 'revoked'
                    AND NOT EXISTS (
                        SELECT 1
                        FROM app
                            .account_access_ticket_revocation_marks
                            AS mark_row
                        WHERE mark_row.account_id = acct
                            AND mark_row.sequence
                                > entry_row.sequence
                            AND mark_row.scope_kind IN (
                                'account', 'space_locked'
                            )
                            AND mark_row.recorded_at
                                = entry_row.state_at
                            AND (mark_row.scope_kind
                                    = 'account'
                                OR mark_row.scope_space_id
                                    = entry_row.space_id)
                    ))
                OR (entry_row.state_kind = 'aborted'
                    AND entry_row.abort_cause
                        = 'revoked_immediate'
                    AND NOT EXISTS (
                        SELECT 1
                        FROM app
                            .account_access_ticket_revocation_marks
                            AS mark_row
                        WHERE mark_row.account_id = acct
                            AND mark_row.sequence
                                > entry_row.sequence
                            AND entry_row.consume_sequence
                                < mark_row.sequence
                            AND mark_row.recorded_at
                                = entry_row.state_at
                            AND (mark_row.scope_kind
                                    = 'account'
                                OR (mark_row.scope_kind IN (
                                        'member',
                                        'space_locked'
                                    )
                                    AND mark_row
                                            .scope_space_id
                                        = entry_row.space_id)
                                OR (mark_row.scope_kind
                                        = 'device'
                                    AND mark_row
                                            .scope_device_id
                                        = entry_row
                                            .device_id))
                            AND NOT EXISTS (
                                SELECT 1
                                FROM app
                                    .account_access_ticket_mark_charges
                                    AS charge_row
                                WHERE charge_row.account_id
                                        = acct
                                    AND charge_row
                                            .mark_sequence
                                        = mark_row.sequence
                                    AND charge_row.ticket_id
                                        = entry_row.ticket_id
                            )
                    )))
    ) THEN
        PERFORM app.guard_fail();
    END IF;
    IF EXISTS (
        SELECT 1
        FROM app.account_access_ticket_revocation_marks
        WHERE account_id = acct
            AND (recorded_at < h.created_at
                OR recorded_at > h.last_event_at)
    ) OR EXISTS (
        SELECT 1
        FROM app.account_access_ticket_mark_served
            AS served_row
        JOIN app.account_access_ticket_revocation_marks
            AS mark_row
            ON mark_row.account_id = served_row.account_id
            AND mark_row.sequence = served_row.mark_sequence
        LEFT JOIN app.account_access_ticket_entries
            AS entry_row
            ON entry_row.account_id = served_row.account_id
            AND entry_row.ticket_id = served_row.ticket_id
        WHERE served_row.account_id = acct
            AND (mark_row.scope_kind = 'account_unlock'
                OR served_row.served_bytes
                    > h.policy_max_range_bytes
                OR (entry_row.ticket_id IS NOT NULL
                    AND (entry_row.sequence
                            >= mark_row.sequence
                        OR NOT (mark_row.scope_kind
                                = 'account'
                            OR (mark_row.scope_kind IN (
                                    'member',
                                    'space_locked'
                                )
                                AND mark_row.scope_space_id
                                    = entry_row.space_id)
                            OR (mark_row.scope_kind
                                    = 'device'
                                AND mark_row
                                        .scope_device_id
                                    = entry_row.device_id))
                        OR entry_row.consume_sequence IS NULL
                        OR entry_row.consume_sequence
                            >= mark_row.sequence
                        OR entry_row.finish_sequence
                            < mark_row.sequence
                        OR (entry_row.finish_sequence IS NULL
                            AND entry_row.state_kind IN (
                                'completed', 'aborted'
                            )
                            AND entry_row.state_at
                                < mark_row.recorded_at)
                        OR served_row.served_bytes
                            > COALESCE(
                                entry_row.range_len, 0))))
    ) OR EXISTS (
        SELECT 1
        FROM app.account_access_ticket_mark_charges
            AS charge_row
        JOIN app.account_access_ticket_revocation_marks
            AS mark_row
            ON mark_row.account_id = charge_row.account_id
            AND mark_row.sequence = charge_row.mark_sequence
        LEFT JOIN app.account_access_ticket_entries
            AS entry_row
            ON entry_row.account_id = charge_row.account_id
            AND entry_row.ticket_id = charge_row.ticket_id
        WHERE charge_row.account_id = acct
            AND (mark_row.scope_kind NOT IN (
                    'member', 'device'
                )
                OR charge_row.charge_bytes
                    > h.policy_max_range_bytes
                OR (entry_row.ticket_id IS NOT NULL
                    AND (entry_row.sequence
                            >= mark_row.sequence
                        OR NOT (
                            (mark_row.scope_kind = 'member'
                                AND mark_row.scope_space_id
                                    = entry_row.space_id)
                            OR (mark_row.scope_kind
                                    = 'device'
                                AND mark_row
                                        .scope_device_id
                                    = entry_row.device_id))
                        OR entry_row.consume_sequence IS NULL
                        OR charge_row.device_id
                            <> entry_row.device_id
                        OR charge_row.space_id
                            <> entry_row.space_id
                        OR charge_row.membership_version
                            <> entry_row
                                .fence_membership_version
                        OR charge_row.epoch
                            <> entry_row.fence_epoch
                        OR charge_row.charge_bytes
                            > COALESCE(
                                entry_row.range_len, 0))))
    ) OR EXISTS (
        SELECT 1
        FROM app.account_access_ticket_mark_charges
        WHERE account_id = acct
        GROUP BY mark_sequence
        HAVING sum(charge_bytes)
            > h.policy_post_revocation_max_bytes_per_account
    ) OR EXISTS (
        SELECT 1
        FROM app.account_access_ticket_mark_charges
        WHERE account_id = acct
        GROUP BY mark_sequence, device_id, space_id,
            membership_version, epoch
        HAVING sum(charge_bytes)
            > h.policy_post_revocation_max_bytes_per_device_space
    ) THEN
        PERFORM app.guard_fail();
    END IF;
    IF EXISTS (
        SELECT 1
        FROM app.account_access_ticket_entries AS entry_row
        JOIN app.account_access_ticket_revocation_marks
            AS mark_row
            ON mark_row.account_id = entry_row.account_id
            AND mark_row.sequence > entry_row.sequence
            AND mark_row.scope_kind IN ('member', 'device')
            AND ((mark_row.scope_kind = 'member'
                    AND mark_row.scope_space_id
                        = entry_row.space_id)
                OR (mark_row.scope_kind = 'device'
                    AND mark_row.scope_device_id
                        = entry_row.device_id))
        LEFT JOIN app.account_access_ticket_mark_charges
            AS charge_row
            ON charge_row.account_id = entry_row.account_id
            AND charge_row.mark_sequence = mark_row.sequence
            AND charge_row.ticket_id = entry_row.ticket_id
        LEFT JOIN app.account_access_ticket_mark_served
            AS served_row
            ON served_row.account_id = entry_row.account_id
            AND served_row.mark_sequence = mark_row.sequence
            AND served_row.ticket_id = entry_row.ticket_id
        WHERE entry_row.account_id = acct
            AND ((entry_row.consume_sequence IS NULL
                    AND charge_row.ticket_id IS NOT NULL)
                OR (entry_row.consume_sequence
                        > mark_row.sequence
                    AND (entry_row.operation_kind <> 'read'
                        OR charge_row.ticket_id IS NULL
                        OR charge_row.charge_bytes
                            <> COALESCE(
                                entry_row.range_len, 0)))
                OR (entry_row.consume_sequence
                        < mark_row.sequence
                    AND entry_row.finish_sequence
                        < mark_row.sequence
                    AND charge_row.ticket_id IS NOT NULL)
                OR (entry_row.consume_sequence
                        < mark_row.sequence
                    AND charge_row.ticket_id IS NOT NULL
                    AND entry_row.state_kind IN (
                        'completed', 'aborted'
                    )
                    AND entry_row.state_at
                        < mark_row.recorded_at)
                OR (entry_row.consume_sequence
                        < mark_row.sequence
                    AND (entry_row.finish_sequence IS NULL
                        OR entry_row.finish_sequence
                            >= mark_row.sequence)
                    AND charge_row.ticket_id IS NOT NULL
                    AND charge_row.charge_bytes
                        <> COALESCE(entry_row.range_len, 0)
                            - COALESCE(
                                served_row.served_bytes, 0)
                    AND (entry_row.finish_sequence
                            IS NOT NULL
                        OR entry_row.state_kind
                            = 'in_flight'
                        OR served_row.ticket_id IS NOT NULL
                        OR (entry_row.state_kind IN (
                                'completed', 'aborted'
                            )
                            AND entry_row.state_at
                                >= mark_row.recorded_at)))
                OR (entry_row.consume_sequence
                        < mark_row.sequence
                    AND (entry_row.finish_sequence IS NULL
                        OR entry_row.finish_sequence
                            >= mark_row.sequence)
                    AND charge_row.ticket_id IS NULL
                    AND NOT (entry_row.state_kind = 'aborted'
                        AND entry_row.abort_cause
                            = 'revoked_immediate'
                        AND entry_row.state_at
                            = mark_row.recorded_at)
                    AND (entry_row.finish_sequence
                            IS NOT NULL
                        OR entry_row.state_kind
                            = 'in_flight'
                        OR served_row.ticket_id IS NOT NULL
                        OR (entry_row.state_kind IN (
                                'completed', 'aborted'
                            )
                            AND entry_row.state_at
                                > mark_row.recorded_at))))
    ) THEN
        PERFORM app.guard_fail();
    END IF;
    IF EXISTS (
        SELECT 1
        FROM app.account_access_ticket_entries AS entry_row
        JOIN app.account_access_ticket_revocation_marks
            AS mark_row
            ON mark_row.account_id = entry_row.account_id
            AND mark_row.sequence > entry_row.sequence
            AND mark_row.scope_kind IN ('member', 'device')
            AND ((mark_row.scope_kind = 'member'
                    AND mark_row.scope_space_id
                        = entry_row.space_id)
                OR (mark_row.scope_kind = 'device'
                    AND mark_row.scope_device_id
                        = entry_row.device_id))
        WHERE entry_row.account_id = acct
            AND entry_row.consume_sequence < mark_row.sequence
            AND (entry_row.finish_sequence IS NULL
                OR entry_row.finish_sequence
                    >= mark_row.sequence)
            AND entry_row.state_kind = 'aborted'
            AND entry_row.abort_cause = 'revoked_immediate'
            AND entry_row.state_at = mark_row.recorded_at
            AND NOT EXISTS (
                SELECT 1
                FROM app.account_access_ticket_mark_charges
                    AS charge_row
                WHERE charge_row.account_id = acct
                    AND charge_row.mark_sequence
                        = mark_row.sequence
                    AND charge_row.ticket_id
                        = entry_row.ticket_id
            )
            AND NOT EXISTS (
                SELECT 1
                FROM app.account_access_ticket_revocation_marks
                    AS earlier_row
                WHERE earlier_row.account_id = acct
                    AND earlier_row.sequence
                        < mark_row.sequence
                    AND earlier_row.sequence
                        > entry_row.sequence
                    AND entry_row.consume_sequence
                        < earlier_row.sequence
                    AND earlier_row.recorded_at
                        = mark_row.recorded_at
                    AND (earlier_row.scope_kind = 'account'
                        OR (earlier_row.scope_kind IN (
                                'member', 'space_locked'
                            )
                            AND earlier_row.scope_space_id
                                = entry_row.space_id)
                        OR (earlier_row.scope_kind = 'device'
                            AND earlier_row.scope_device_id
                                = entry_row.device_id))
                    AND NOT EXISTS (
                        SELECT 1
                        FROM app
                            .account_access_ticket_mark_charges
                            AS charge_row
                        WHERE charge_row.account_id = acct
                            AND charge_row.mark_sequence
                                = earlier_row.sequence
                            AND charge_row.ticket_id
                                = entry_row.ticket_id
                    )
            )
            AND (SELECT COALESCE(
                        sum(charge_row.charge_bytes), 0)
                    FROM app
                        .account_access_ticket_mark_charges
                        AS charge_row
                    LEFT JOIN app
                        .account_access_ticket_entries
                        AS other_row
                        ON other_row.account_id
                            = charge_row.account_id
                        AND other_row.ticket_id
                            = charge_row.ticket_id
                    WHERE charge_row.account_id = acct
                        AND charge_row.mark_sequence
                            = mark_row.sequence
                        AND (other_row.ticket_id IS NULL
                            OR NOT (other_row.sequence
                                    > entry_row.sequence
                                OR other_row
                                        .consume_sequence
                                    > mark_row.sequence)))
                + COALESCE(entry_row.range_len, 0)
                - COALESCE((
                    SELECT served_bytes
                    FROM app
                        .account_access_ticket_mark_served
                    WHERE account_id = acct
                        AND mark_sequence
                            = mark_row.sequence
                        AND ticket_id = entry_row.ticket_id
                ), 0)
                <= h.policy_post_revocation_max_bytes_per_account
            AND (SELECT COALESCE(
                        sum(charge_row.charge_bytes), 0)
                    FROM app
                        .account_access_ticket_mark_charges
                        AS charge_row
                    LEFT JOIN app
                        .account_access_ticket_entries
                        AS other_row
                        ON other_row.account_id
                            = charge_row.account_id
                        AND other_row.ticket_id
                            = charge_row.ticket_id
                    WHERE charge_row.account_id = acct
                        AND charge_row.mark_sequence
                            = mark_row.sequence
                        AND charge_row.device_id
                            = entry_row.device_id
                        AND charge_row.space_id
                            = entry_row.space_id
                        AND charge_row.membership_version
                            = entry_row
                                .fence_membership_version
                        AND charge_row.epoch
                            = entry_row.fence_epoch
                        AND (other_row.ticket_id IS NULL
                            OR NOT (other_row.sequence
                                    > entry_row.sequence
                                OR other_row
                                        .consume_sequence
                                    > mark_row.sequence)))
                + COALESCE(entry_row.range_len, 0)
                - COALESCE((
                    SELECT served_bytes
                    FROM app
                        .account_access_ticket_mark_served
                    WHERE account_id = acct
                        AND mark_sequence
                            = mark_row.sequence
                        AND ticket_id = entry_row.ticket_id
                ), 0)
                <= h.policy_post_revocation_max_bytes_per_device_space
    ) THEN
        PERFORM app.guard_fail();
    END IF;
    IF EXISTS (
        SELECT 1
        FROM app.account_access_ticket_entries AS entry_row
        WHERE entry_row.account_id = acct
            AND (NOT EXISTS (
                    SELECT 1
                    FROM app.account_access_ticket_refs
                    WHERE account_id = acct
                        AND ticket_id = entry_row.ticket_id
                )
                OR NOT EXISTS (
                    SELECT 1
                    FROM app.account_access_ticket_refs
                    WHERE account_id = acct
                        AND operation_id
                            = entry_row.issue_operation_id
                )
                OR (entry_row.consume_operation_id IS NOT NULL
                    AND NOT EXISTS (
                        SELECT 1
                        FROM app.account_access_ticket_refs
                        WHERE account_id = acct
                            AND operation_id
                                = entry_row
                                    .consume_operation_id
                    ))
                OR (entry_row.finish_operation_id IS NOT NULL
                    AND NOT EXISTS (
                        SELECT 1
                        FROM app.account_access_ticket_refs
                        WHERE account_id = acct
                            AND operation_id
                                = entry_row
                                    .finish_operation_id
                    )))
    ) OR EXISTS (
        SELECT 1
        FROM app.account_access_ticket_revocation_marks
            AS mark_row
        WHERE mark_row.account_id = acct
            AND NOT EXISTS (
                SELECT 1
                FROM app.account_access_ticket_refs
                WHERE account_id = acct
                    AND operation_id = mark_row.operation_id
            )
    ) THEN
        PERFORM app.guard_fail();
    END IF;
    IF h.last_mutation_kind IS NULL THEN
        IF EXISTS (
            SELECT 1
            FROM app.account_access_ticket_entries
            WHERE account_id = acct
        ) OR EXISTS (
            SELECT 1
            FROM app.account_access_ticket_revocation_marks
            WHERE account_id = acct
        ) OR EXISTS (
            SELECT 1
            FROM app.account_access_ticket_mark_served
            WHERE account_id = acct
        ) OR EXISTS (
            SELECT 1
            FROM app.account_access_ticket_mark_charges
            WHERE account_id = acct
        ) OR EXISTS (
            SELECT 1
            FROM app.account_access_ticket_refs
            WHERE account_id = acct
        ) THEN
            PERFORM app.guard_fail();
        END IF;
    ELSIF h.last_mutation_kind = 'issue' THEN
        IF NOT (EXISTS (
            SELECT 1
            FROM app.account_access_ticket_entries
            WHERE account_id = acct
                AND sequence = h.last_mutation_sequence
                AND ticket_id = h.last_mutation_ticket_id
                AND issue_operation_id
                    = h.last_mutation_operation_id
                AND issued_at = h.last_event_at
                AND state_kind = 'issued'
        )) THEN
            PERFORM app.guard_fail();
        END IF;
    ELSIF h.last_mutation_kind = 'consume' THEN
        IF NOT (EXISTS (
            SELECT 1
            FROM app.account_access_ticket_entries
            WHERE account_id = acct
                AND ticket_id = h.last_mutation_ticket_id
                AND consume_sequence
                    = h.last_mutation_sequence
                AND consume_operation_id
                    = h.last_mutation_operation_id
                AND consumed_at = h.last_event_at
                AND state_kind = 'in_flight'
        )) THEN
            PERFORM app.guard_fail();
        END IF;
    ELSIF h.last_mutation_kind = 'finish' THEN
        IF NOT (EXISTS (
            SELECT 1
            FROM app.account_access_ticket_entries
            WHERE account_id = acct
                AND ticket_id = h.last_mutation_ticket_id
                AND finish_sequence
                    = h.last_mutation_sequence
                AND finish_operation_id
                    = h.last_mutation_operation_id
                AND state_at = h.last_event_at
                AND state_kind IN ('completed', 'aborted')
        )) THEN
            PERFORM app.guard_fail();
        END IF;
    ELSIF h.last_mutation_kind = 'mark_revocation' THEN
        IF NOT (EXISTS (
            SELECT 1
            FROM app.account_access_ticket_revocation_marks
            WHERE account_id = acct
                AND sequence = h.last_mutation_sequence
                AND operation_id
                    = h.last_mutation_operation_id
                AND recorded_at = h.last_event_at
        )) THEN
            PERFORM app.guard_fail();
        END IF;
    ELSIF h.last_mutation_kind = 'observe_cut_batch' THEN
        IF NOT app.account_ticket_cut_batch_trace(h.account_id,h.generation,h.last_event_at)
        THEN PERFORM app.guard_fail(); END IF;
    ELSIF h.last_mutation_kind = 'observe_time' THEN
        IF NOT (EXISTS (
            SELECT 1
            FROM app.account_access_ticket_entries
            WHERE account_id = acct
                AND state_at = h.last_event_at
                AND ((state_kind = 'expired')
                    OR (state_kind = 'aborted'
                        AND abort_cause = 'deadline'
                        AND finish_sequence IS NULL))
        )) OR EXISTS (
            SELECT 1
            FROM app.account_access_ticket_entries
            WHERE account_id = acct
                AND state_kind IN ('issued', 'in_flight')
                AND expires_at <= h.last_event_at
        ) THEN
            PERFORM app.guard_fail();
        END IF;
    ELSE
        IF EXISTS (
            SELECT 1
            FROM app.account_access_ticket_entries
            WHERE account_id = acct
                AND state_kind IN (
                    'completed', 'aborted', 'expired',
                    'revoked'
                )
                AND expires_at <= h.last_event_at
                AND issued_at + interval '60 seconds'
                    <= h.last_event_at
        ) THEN
            PERFORM app.guard_fail();
        END IF;
    END IF;
    RETURN NULL;
END;
$$;
COMMIT;
