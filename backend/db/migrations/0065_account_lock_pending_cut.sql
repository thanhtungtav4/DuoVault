-- Native account-lock pending cancellation: exact source provenance.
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
        'c9573524ae2b8ae70ea26e4e528d342844127031f146dace1f9f095053093a16' THEN
        RAISE EXCEPTION 'duetvault account cut alert preflight failed';
    END IF;
END;
$preflight$;

ALTER TABLE app.account_device_registries
    ADD COLUMN pending_cancelled_by_account_lock_operation_id uuid,
    ADD CONSTRAINT fk_device_registry_pending_lock_source
        FOREIGN KEY (account_id,pending_cancelled_by_account_lock_operation_id)
        REFERENCES app.account_lock_operations (account_id,operation_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION;

ALTER TABLE app.account_device_registries
    ADD CONSTRAINT ck_account_device_registries_pending_matrix_0065
    CHECK (
        (
            pending_status IS NULL
            AND pending_id IS NULL
            AND pending_candidate_device_id IS NULL
            AND pending_fingerprint_digest IS NULL
            AND pending_platform_digest IS NULL
            AND pending_digest_version IS NULL
            AND pending_created_at IS NULL
            AND pending_expires_at IS NULL
            AND pending_terminal_at IS NULL
            AND pending_cancelled_by_device_id IS NULL
                    AND pending_cancelled_by_account_lock_operation_id IS NULL
        )
        OR (
            pending_status IS NOT NULL
            AND generation >= 2
            AND pending_id IS NOT NULL
            AND pending_candidate_device_id IS NOT NULL
            AND pending_fingerprint_digest IS NOT NULL
            AND octet_length(pending_fingerprint_digest) = 32
            AND pending_fingerprint_digest
                <> '\x0000000000000000000000000000000000000000000000000000000000000000'::bytea
            AND pending_platform_digest IS NOT NULL
            AND octet_length(pending_platform_digest) = 32
            AND pending_platform_digest
                <> '\x0000000000000000000000000000000000000000000000000000000000000000'::bytea
            AND pending_digest_version IS NOT NULL
            AND pending_digest_version = 1
            AND pending_created_at IS NOT NULL
            AND pending_created_at >= created_at
            AND pending_created_at <= last_event_at
            AND pending_expires_at IS NOT NULL
            AND EXTRACT(EPOCH FROM pending_expires_at)
                - EXTRACT(EPOCH FROM pending_created_at) = 900
            AND (
                (
                    pending_status = 'pending'
                    AND pending_terminal_at IS NULL
                    AND pending_cancelled_by_device_id IS NULL
                    AND pending_cancelled_by_account_lock_operation_id IS NULL
                )
                OR (
                    pending_status = 'consumed'
                    AND pending_terminal_at IS NOT NULL
                    AND pending_terminal_at >= pending_created_at
                    AND pending_terminal_at < pending_expires_at
                    AND pending_terminal_at <= last_event_at
                    AND pending_cancelled_by_device_id IS NULL
                    AND pending_cancelled_by_account_lock_operation_id IS NULL
                )
                OR (
                    pending_status = 'cancelled'
                    AND pending_terminal_at IS NOT NULL
                    AND pending_terminal_at >= pending_created_at
                    AND pending_terminal_at < pending_expires_at
                    AND pending_terminal_at <= last_event_at
                    AND pg_catalog.num_nonnulls(pending_cancelled_by_device_id, pending_cancelled_by_account_lock_operation_id) = 1
                )
            )
        )
    ) NOT VALID;
ALTER TABLE app.account_device_registries
    VALIDATE CONSTRAINT ck_account_device_registries_pending_matrix_0065;
ALTER TABLE app.account_device_registries
    DROP CONSTRAINT ck_account_device_registries_pending_matrix;
ALTER TABLE app.account_device_registries
    RENAME CONSTRAINT ck_account_device_registries_pending_matrix_0065
        TO ck_account_device_registries_pending_matrix;

-- Replacements preserve all existing device actor, generation and last
-- operation rules, extending only the exact system-source cancellation.
CREATE OR REPLACE FUNCTION app.guard_account_device_registries()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    target_status text;
    actor_status text;
    from_status text;
    from_revoked timestamptz;
    account_created timestamptz;
    prev_target_status text;
    prev_target_enrolled timestamptz;
    prev_target_revoked timestamptz;
    prev_actor_status text;
    prev_from_status text;
    prev_entry_count bigint;
    primary_status text;
    hour_count bigint;
    day_count bigint;
    is_begin boolean;
    is_cancel boolean;
    is_recorded boolean;
BEGIN
    -- Keep the actor-bearing device cancellation path unchanged. A
    -- system cancellation may only be introduced in the same transaction
    -- as the exact fresh immutable account-lock source, and only against
    -- the still-pending slot. No caller may attach an old source.
    IF TG_OP = 'INSERT' THEN
        IF NEW.pending_cancelled_by_account_lock_operation_id IS NOT NULL THEN
            PERFORM app.guard_fail();
        END IF;
    ELSIF TG_OP = 'UPDATE' THEN
        IF NEW.pending_cancelled_by_account_lock_operation_id IS DISTINCT FROM
                OLD.pending_cancelled_by_account_lock_operation_id THEN
            IF NEW.pending_cancelled_by_account_lock_operation_id IS NOT NULL THEN
                IF OLD.pending_cancelled_by_account_lock_operation_id IS NOT NULL
                    OR OLD.pending_status IS DISTINCT FROM 'pending'
                    OR NEW.pending_status IS DISTINCT FROM 'cancelled'
                    OR NEW.pending_id IS DISTINCT FROM OLD.pending_id
                    OR NEW.pending_cancelled_by_device_id IS NOT NULL
                    OR NOT EXISTS (
                        SELECT 1 FROM app.account_lock_operations o
                        JOIN app.account_locks h ON h.account_id=o.account_id
                        WHERE o.account_id=NEW.account_id
                          AND o.operation_id=NEW.pending_cancelled_by_account_lock_operation_id
                          AND o.operation_kind='locked'
                          AND o.resulting_state_kind='locked'
                          AND o.occurred_at=NEW.pending_terminal_at
                          AND o.resulting_generation=h.generation
                          AND o.resulting_lock_epoch=h.lock_epoch
                          AND h.state_kind='locked'
                          AND h.last_operation_id=o.operation_id
                          AND h.last_event_at=o.occurred_at
                          AND o.xmin=pg_current_xact_id()::xid
                          AND h.xmin=pg_current_xact_id()::xid
                    )
                THEN
                    PERFORM app.guard_fail();
                END IF;
            ELSIF NOT (OLD.pending_status = 'cancelled'
                       AND NEW.pending_status = 'pending'
                       AND NEW.pending_id IS DISTINCT FROM OLD.pending_id)
            THEN
                PERFORM app.guard_fail();
            END IF;
        END IF;
    END IF;
    IF TG_OP = 'DELETE' THEN
        PERFORM app.guard_fail();
    ELSIF TG_OP = 'INSERT' THEN
        -- Genesis head only, exactly as slice 0002, with the
        -- pending slot empty: a pending slot is born only by a
        -- begin transition on an existing head.
        IF NEW.generation <> 1
            OR NEW.last_operation_kind IS NOT NULL
            OR NEW.last_event_at <> NEW.created_at
            OR NEW.pending_status IS NOT NULL
            OR NEW.pending_id IS NOT NULL
            OR NEW.pending_candidate_device_id IS NOT NULL
            OR NEW.pending_fingerprint_digest IS NOT NULL
            OR NEW.pending_platform_digest IS NOT NULL
            OR NEW.pending_digest_version IS NOT NULL
            OR NEW.pending_created_at IS NOT NULL
            OR NEW.pending_expires_at IS NOT NULL
            OR NEW.pending_terminal_at IS NOT NULL
            OR NEW.pending_cancelled_by_device_id IS NOT NULL
            OR NEW.last_operation_pending_id IS NOT NULL
            OR NEW.last_operation_pending_fingerprint_digest IS NOT NULL
            OR NEW.last_operation_pending_platform_digest IS NOT NULL
            OR NEW.last_operation_pending_digest_version IS NOT NULL
            OR NEW.last_operation_snapshot_sequence IS NOT NULL
            OR NEW.last_operation_begin_operation_id IS NOT NULL
            OR NEW.last_operation_complete_operation_id IS NOT NULL
            OR NEW.last_operation_manifest_digest IS NOT NULL
            OR NEW.last_operation_restore_completed_at IS NOT NULL
            OR NEW.last_operation_latest_complete_sequence IS NOT NULL
            OR NEW.last_operation_writing_present IS NOT NULL
            OR NEW.last_operation_newer_complete_all_unusable IS NOT NULL
            OR NEW.created_at > clock_timestamp() + interval '60 seconds'
            OR NEW.created_at < clock_timestamp() - interval '300 seconds'
        THEN
            PERFORM app.guard_fail();
        END IF;
        SELECT created_at INTO account_created FROM app.accounts
            WHERE account_id = NEW.account_id;
        IF account_created IS DISTINCT FROM NEW.created_at THEN
            PERFORM app.guard_fail();
        END IF;
    ELSE
        -- Exactly one transition. A recorded operation changes
        -- the last-operation axes to a fresh operation; a begin
        -- or cancel keeps every last-operation axis exact. The
        -- three shapes are told apart by the slot movement, and
        -- a head write matching none of them fails.
        is_recorded := NEW.last_operation_id
            IS DISTINCT FROM OLD.last_operation_id;
        -- COALESCE to false: a null pending status on either
        -- side makes the shape test null, and a null shape
        -- must fail closed below, never slip past the
        -- exactly-one-transition test as a null condition.
        is_begin := COALESCE(NOT is_recorded
            AND NEW.pending_status = 'pending'
            AND NEW.pending_id IS DISTINCT FROM OLD.pending_id,
            false);
        is_cancel := COALESCE(NOT is_recorded
            AND OLD.pending_status = 'pending'
            AND NEW.pending_status = 'cancelled'
            AND NEW.pending_id IS NOT DISTINCT FROM OLD.pending_id,
            false);
        IF NEW.account_id <> OLD.account_id
            OR NEW.created_at <> OLD.created_at
            OR NEW.generation <> OLD.generation + 1
            OR NEW.last_event_at < OLD.last_event_at
            OR NEW.last_event_at
                > clock_timestamp() + interval '60 seconds'
            OR NEW.last_event_at
                < clock_timestamp() - interval '300 seconds'
            OR NOT (is_recorded OR is_begin OR is_cancel)
            OR (is_recorded AND (is_begin OR is_cancel))
        THEN
            PERFORM app.guard_fail();
        END IF;
        -- Previous-bundle completeness, as slice 0002 plus the
        -- pending axis: the operation already recorded on the
        -- head must be fully reflected in the entries with its
        -- ledger entry present, genesis must hold its single
        -- active primary entry before any first transition, a
        -- head with no recorded operation past genesis (begin
        -- and cancel only) must still hold exactly that entry,
        -- and a present slot must already carry its begin
        -- reference, so a begin whose reference write was
        -- skipped cannot be covered by the next transition.
        -- A recorded enrollment carrying the pending axes
        -- must already carry its begin reference under the
        -- axes pending identifier; a grandfather
        -- enrollment with every axis null is accepted as
        -- the pre-axes state it is only with a trusted
        -- actor the resulting primary, and the previous
        -- last event must be exact as the later of the
        -- recorded instant and the pending event instant
        -- (the terminal instant beside a consumed or
        -- cancelled slot, the begin instant beside a
        -- pending slot, no pending instant beside an empty
        -- slot), so a begin or cancel in a later second
        -- stands but an unexplained last event cannot be
        -- covered by the next transition.
        SELECT status, enrolled_at, revoked_at
            INTO prev_target_status, prev_target_enrolled,
                 prev_target_revoked
            FROM app.account_devices
            WHERE account_id = NEW.account_id
                AND device_id
                    = OLD.last_operation_target_device_id
            FOR SHARE;
        SELECT status INTO prev_actor_status
            FROM app.account_devices
            WHERE account_id = NEW.account_id
                AND device_id = OLD.last_operation_actor_device_id
            FOR SHARE;
        SELECT status INTO prev_from_status
            FROM app.account_devices
            WHERE account_id = NEW.account_id
                AND device_id = OLD.last_operation_from_device_id
            FOR SHARE;
        SELECT count(*) INTO prev_entry_count
            FROM app.account_devices
            WHERE account_id = NEW.account_id;
        IF (OLD.last_operation_kind IS NULL
                AND (prev_entry_count <> 1
                    OR NOT EXISTS (
                        SELECT 1 FROM app.account_devices
                        WHERE account_id = NEW.account_id
                            AND device_id = OLD.primary_device_id
                            AND status = 'active'
                            AND enrolled_at = OLD.created_at
                    )))
            OR (OLD.last_operation_kind = 'enroll'
                AND (prev_target_status IS DISTINCT FROM 'active'
                    OR prev_target_enrolled
                        IS DISTINCT FROM
                            OLD.last_operation_recorded_at
                    OR (OLD.last_operation_enrollment_method
                            = 'trusted_device_approval'
                        AND prev_actor_status
                            IS DISTINCT FROM 'active')))
            OR (OLD.last_operation_kind = 'revoke'
                AND (prev_target_status IS DISTINCT FROM 'revoked'
                    OR prev_target_revoked
                        IS DISTINCT FROM
                            OLD.last_operation_recorded_at
                    OR prev_actor_status
                        IS DISTINCT FROM 'active'))
            OR (OLD.last_operation_kind = 'promote'
                AND (OLD.last_operation_target_device_id
                        <> OLD.primary_device_id
                    OR prev_target_status
                        IS DISTINCT FROM 'active'
                    OR prev_from_status IS NULL
                    OR (OLD.last_operation_transfer_path
                            = 'backup_restore'
                        AND prev_from_status <> 'revoked')))
            OR (OLD.last_operation_kind = 'enroll'
                AND OLD.last_operation_enrollment_method
                    = 'trusted_device_approval'
                AND OLD.last_operation_actor_device_id
                    IS DISTINCT FROM
                        OLD.last_operation_resulting_primary_device_id)
            OR (OLD.last_operation_kind IS NOT NULL
                AND OLD.last_event_at IS DISTINCT FROM GREATEST(
                    OLD.last_operation_recorded_at,
                    COALESCE(OLD.pending_terminal_at,
                        OLD.pending_created_at)))
            OR (OLD.last_operation_kind = 'enroll'
                AND OLD.last_operation_pending_id IS NOT NULL
                AND NOT EXISTS (
                    SELECT 1
                    FROM app.account_pending_device_begin_refs
                    WHERE account_id = NEW.account_id
                        AND pending_id
                            = OLD.last_operation_pending_id
                ))
            OR (OLD.last_operation_kind IS NOT NULL
                AND NOT EXISTS (
                    SELECT 1
                    FROM app.account_operation_ledger_entries
                    WHERE account_id = NEW.account_id
                        AND operation_id = OLD.last_operation_id
                ))
            OR (OLD.pending_status IS NOT NULL
                AND NOT EXISTS (
                    SELECT 1
                    FROM app.account_pending_device_begin_refs
                    WHERE account_id = NEW.account_id
                        AND pending_id = OLD.pending_id
                        AND begun_at = OLD.pending_created_at
                        AND resulting_generation
                            <= OLD.generation
                ))
        THEN
            PERFORM app.guard_fail();
        END IF;
        IF is_begin OR is_cancel THEN
            -- Begin and cancel record no operation: every
            -- last-operation axis and the primary pointer stay
            -- exact, and the last event is the begin or cancel
            -- instant itself.
            IF NEW.primary_device_id <> OLD.primary_device_id
                OR NEW.last_operation_kind
                    IS DISTINCT FROM OLD.last_operation_kind
                OR NEW.last_operation_recorded_at
                    IS DISTINCT FROM OLD.last_operation_recorded_at
                OR NEW.last_operation_resulting_primary_device_id
                    IS DISTINCT FROM
                        OLD.last_operation_resulting_primary_device_id
                OR NEW.last_operation_target_device_id
                    IS DISTINCT FROM OLD.last_operation_target_device_id
                OR NEW.last_operation_from_device_id
                    IS DISTINCT FROM OLD.last_operation_from_device_id
                OR NEW.last_operation_actor_device_id
                    IS DISTINCT FROM OLD.last_operation_actor_device_id
                OR NEW.last_operation_enrollment_method
                    IS DISTINCT FROM OLD.last_operation_enrollment_method
                OR NEW.last_operation_reauth_method
                    IS DISTINCT FROM OLD.last_operation_reauth_method
                OR NEW.last_operation_transfer_path
                    IS DISTINCT FROM OLD.last_operation_transfer_path
                OR NEW.last_operation_was_primary
                    IS DISTINCT FROM OLD.last_operation_was_primary
                OR NEW.last_operation_vault_snapshot_id
                    IS DISTINCT FROM OLD.last_operation_vault_snapshot_id
                OR NEW.last_operation_pending_id
                    IS DISTINCT FROM OLD.last_operation_pending_id
                OR NEW.last_operation_pending_fingerprint_digest
                    IS DISTINCT FROM OLD.last_operation_pending_fingerprint_digest
                OR NEW.last_operation_pending_platform_digest
                    IS DISTINCT FROM OLD.last_operation_pending_platform_digest
                OR NEW.last_operation_pending_digest_version
                    IS DISTINCT FROM OLD.last_operation_pending_digest_version
                OR NEW.last_operation_snapshot_sequence
                    IS DISTINCT FROM OLD.last_operation_snapshot_sequence
                OR NEW.last_operation_begin_operation_id
                    IS DISTINCT FROM OLD.last_operation_begin_operation_id
                OR NEW.last_operation_complete_operation_id
                    IS DISTINCT FROM OLD.last_operation_complete_operation_id
                OR NEW.last_operation_manifest_digest
                    IS DISTINCT FROM OLD.last_operation_manifest_digest
                OR NEW.last_operation_restore_completed_at
                    IS DISTINCT FROM OLD.last_operation_restore_completed_at
                OR NEW.last_operation_latest_complete_sequence
                    IS DISTINCT FROM OLD.last_operation_latest_complete_sequence
                OR NEW.last_operation_writing_present
                    IS DISTINCT FROM OLD.last_operation_writing_present
                OR NEW.last_operation_newer_complete_all_unusable
                    IS DISTINCT FROM OLD.last_operation_newer_complete_all_unusable
            THEN
                PERFORM app.guard_fail();
            END IF;
        END IF;
        IF is_begin THEN
            -- Begin replaces an empty, terminal or expired slot
            -- only: a pending slot still inside its half-open
            -- window is never overwritten, an exact retry writes
            -- nothing, and the fresh slot is pending with no
            -- terminal axis at the begin instant.
            IF NEW.pending_terminal_at IS NOT NULL
                OR NEW.pending_cancelled_by_device_id IS NOT NULL
                OR NEW.pending_created_at <> NEW.last_event_at
                OR (OLD.pending_status = 'pending'
                    AND OLD.pending_expires_at
                        > NEW.pending_created_at)
                OR EXISTS (
                    SELECT 1
                    FROM app.account_pending_device_begin_refs
                    WHERE account_id = NEW.account_id
                        AND pending_id = NEW.pending_id
                )
                OR EXISTS (
                    SELECT 1 FROM app.account_devices
                    WHERE account_id = NEW.account_id
                        AND device_id
                            = NEW.pending_candidate_device_id
                )
                OR NEW.pending_candidate_device_id
                    = NEW.primary_device_id
            THEN
                PERFORM app.guard_fail();
            END IF;
            -- Begin rate ceiling over the permanent references:
            -- at most 5 successful begins in the half-open
            -- window (begin - 3600, begin] and 10 in
            -- (begin - 86400, begin], counting every candidate
            -- and digest. The counts here are pre-insert, so
            -- reaching the ceiling already rejects; the
            -- reference guard recounts at the reference write
            -- and the deferred validator recounts every window.
            SELECT count(*) INTO hour_count
                FROM app.account_pending_device_begin_refs
                WHERE account_id = NEW.account_id
                    AND begun_at
                        > NEW.pending_created_at
                            - interval '3600 seconds'
                    AND begun_at <= NEW.pending_created_at;
            SELECT count(*) INTO day_count
                FROM app.account_pending_device_begin_refs
                WHERE account_id = NEW.account_id
                    AND begun_at
                        > NEW.pending_created_at
                            - interval '86400 seconds'
                    AND begun_at <= NEW.pending_created_at;
            IF hour_count >= 5 OR day_count >= 10 THEN
                PERFORM app.guard_fail();
            END IF;
        ELSIF is_cancel THEN
            -- Cancel moves the pending slot to cancelled with
            -- every other slot axis exact, the terminal instant
            -- inside [created, expires) at the last event, by
            -- the candidate itself or by the current primary
            -- while it is active.
            SELECT status INTO primary_status
                FROM app.account_devices
                WHERE account_id = NEW.account_id
                    AND device_id = OLD.primary_device_id
                FOR SHARE;
            IF NEW.pending_candidate_device_id
                    IS DISTINCT FROM OLD.pending_candidate_device_id
                OR NEW.pending_fingerprint_digest
                    IS DISTINCT FROM OLD.pending_fingerprint_digest
                OR NEW.pending_platform_digest
                    IS DISTINCT FROM OLD.pending_platform_digest
                OR NEW.pending_digest_version
                    IS DISTINCT FROM OLD.pending_digest_version
                OR NEW.pending_created_at
                    IS DISTINCT FROM OLD.pending_created_at
                OR NEW.pending_expires_at
                    IS DISTINCT FROM OLD.pending_expires_at
                OR NEW.pending_terminal_at <> NEW.last_event_at
                OR NEW.pending_terminal_at
                    < OLD.pending_created_at
                OR NEW.pending_terminal_at
                    >= OLD.pending_expires_at
                OR (NEW.pending_cancelled_by_account_lock_operation_id IS NULL
                    AND (NEW.pending_cancelled_by_device_id IS NULL
                         OR (NEW.pending_cancelled_by_device_id
                                <> OLD.pending_candidate_device_id
                             AND NOT (
                                NEW.pending_cancelled_by_device_id
                                    = OLD.primary_device_id
                                AND primary_status = 'active'))))
                OR (NEW.pending_cancelled_by_account_lock_operation_id IS NOT NULL
                    AND NEW.pending_cancelled_by_device_id IS NOT NULL)
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSE
            -- Recorded operation, the slice 0002 CAS: fresh
            -- operation identifier, recorded instant at the last
            -- event, resulting primary equal to the pointer,
            -- pointer movement only on promote.
            IF NEW.last_operation_kind IS NULL
                OR NEW.last_operation_recorded_at
                    <> NEW.last_event_at
                OR NEW.last_operation_resulting_primary_device_id
                    <> NEW.primary_device_id
                OR (NEW.last_operation_kind IN ('enroll', 'revoke')
                    AND NEW.primary_device_id
                        <> OLD.primary_device_id)
                OR (NEW.last_operation_kind = 'promote'
                    AND (OLD.primary_device_id
                            <> NEW.last_operation_from_device_id
                        OR NEW.primary_device_id
                            <> NEW.last_operation_target_device_id))
            THEN
                PERFORM app.guard_fail();
            END IF;
            -- Slot movement of a recorded operation: enroll
            -- consumes the exact pending slot of its target
            -- inside [created, expires) at the recorded instant
            -- in this same head write, every other slot axis
            -- exact; revoke and promote keep the whole slot
            -- exact, pending, terminal or empty alike.
            IF (NEW.last_operation_kind = 'enroll'
                    AND (OLD.pending_status IS DISTINCT FROM 'pending'
                        OR OLD.pending_candidate_device_id
                            IS DISTINCT FROM
                                NEW.last_operation_target_device_id
                        OR NEW.pending_status <> 'consumed'
                        OR NEW.pending_id
                            IS DISTINCT FROM OLD.pending_id
                        OR NEW.pending_candidate_device_id
                            IS DISTINCT FROM
                                OLD.pending_candidate_device_id
                        OR NEW.pending_fingerprint_digest
                            IS DISTINCT FROM
                                OLD.pending_fingerprint_digest
                        OR NEW.pending_platform_digest
                            IS DISTINCT FROM
                                OLD.pending_platform_digest
                        OR NEW.pending_digest_version
                            IS DISTINCT FROM
                                OLD.pending_digest_version
                        OR NEW.pending_created_at
                            IS DISTINCT FROM OLD.pending_created_at
                        OR NEW.pending_expires_at
                            IS DISTINCT FROM OLD.pending_expires_at
                        OR NEW.pending_terminal_at
                            <> NEW.last_operation_recorded_at
                        OR NEW.pending_terminal_at
                            < OLD.pending_created_at
                        OR NEW.pending_terminal_at
                            >= OLD.pending_expires_at
                        OR NEW.pending_cancelled_by_device_id
                            IS NOT NULL))
                OR (NEW.last_operation_kind IN ('revoke', 'promote')
                    AND (NEW.pending_status
                            IS DISTINCT FROM OLD.pending_status
                        OR NEW.pending_id
                            IS DISTINCT FROM OLD.pending_id
                        OR NEW.pending_candidate_device_id
                            IS DISTINCT FROM
                                OLD.pending_candidate_device_id
                        OR NEW.pending_fingerprint_digest
                            IS DISTINCT FROM
                                OLD.pending_fingerprint_digest
                        OR NEW.pending_platform_digest
                            IS DISTINCT FROM
                                OLD.pending_platform_digest
                        OR NEW.pending_digest_version
                            IS DISTINCT FROM
                                OLD.pending_digest_version
                        OR NEW.pending_created_at
                            IS DISTINCT FROM OLD.pending_created_at
                        OR NEW.pending_expires_at
                            IS DISTINCT FROM OLD.pending_expires_at
                        OR NEW.pending_terminal_at
                            IS DISTINCT FROM OLD.pending_terminal_at
                        OR NEW.pending_cancelled_by_device_id
                            IS DISTINCT FROM
                                OLD.pending_cancelled_by_device_id))
            THEN
                PERFORM app.guard_fail();
            END IF;
            -- Recorded enrollment axes: the pending axes
            -- recorded on the head are the exact slot axes
            -- this enrollment consumes, never a second copy
            -- that could drift from the slot, and a trusted
            -- approval actor is the primary pointer before
            -- the transition, never a secondary.
            IF (NEW.last_operation_kind = 'enroll'
                    AND (NEW.last_operation_pending_id
                            IS DISTINCT FROM OLD.pending_id
                        OR NEW.last_operation_pending_fingerprint_digest
                            IS DISTINCT FROM
                                OLD.pending_fingerprint_digest
                        OR NEW.last_operation_pending_platform_digest
                            IS DISTINCT FROM
                                OLD.pending_platform_digest
                        OR NEW.last_operation_pending_digest_version
                            IS DISTINCT FROM
                                OLD.pending_digest_version
                        OR (NEW.last_operation_enrollment_method
                                = 'trusted_device_approval'
                            AND NEW.last_operation_actor_device_id
                                IS DISTINCT FROM
                                    OLD.primary_device_id)))
            THEN
                PERFORM app.guard_fail();
            END IF;
            -- Pre-operation entry state under share lock, as
            -- slice 0002.
            SELECT status INTO target_status FROM app.account_devices
                WHERE account_id = NEW.account_id
                    AND device_id = NEW.last_operation_target_device_id
                FOR SHARE;
            SELECT status INTO actor_status FROM app.account_devices
                WHERE account_id = NEW.account_id
                    AND device_id = NEW.last_operation_actor_device_id
                FOR SHARE;
            SELECT status, revoked_at
                INTO from_status, from_revoked
                FROM app.account_devices
                WHERE account_id = NEW.account_id
                    AND device_id = NEW.last_operation_from_device_id
                FOR SHARE;
            IF (NEW.last_operation_kind = 'enroll'
                    AND target_status IS NOT NULL)
                OR (NEW.last_operation_kind IN ('revoke', 'promote')
                    AND target_status IS DISTINCT FROM 'active')
                OR (NEW.last_operation_kind IN ('enroll', 'revoke')
                    AND NEW.last_operation_actor_device_id IS NOT NULL
                    AND actor_status IS DISTINCT FROM 'active')
                OR (NEW.last_operation_kind = 'promote'
                    AND from_status IS NULL)
                OR (NEW.last_operation_kind = 'promote'
                    AND NEW.last_operation_transfer_path
                        = 'backup_restore'
                    AND from_status <> 'revoked')
                OR (NEW.last_operation_kind = 'promote'
                    AND NEW.last_operation_transfer_path
                        = 'backup_restore'
                    AND (NEW.last_operation_restore_completed_at
                            IS NULL
                        OR from_revoked IS NULL
                        OR from_revoked
                            > NEW.last_operation_restore_completed_at))
            THEN
                PERFORM app.guard_fail();
            END IF;
            -- Operation identifiers are never reused, as slice
            -- 0002: the ledger entry for the current operation
            -- is written last in its transaction, so a fresh
            -- identifier is never present here yet.
            IF EXISTS (
                SELECT 1 FROM app.account_operation_ledger_entries
                WHERE account_id = NEW.account_id
                    AND operation_id = NEW.last_operation_id
            ) THEN
                PERFORM app.guard_fail();
            END IF;
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION app.validate_account_device_registry()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    head_primary uuid;
    head_generation bigint;
    head_created timestamptz;
    head_last_event timestamptz;
    head_operation_id uuid;
    head_kind text;
    head_recorded timestamptz;
    head_target uuid;
    head_from uuid;
    head_actor uuid;
    head_enrollment_method text;
    head_reauth_method text;
    head_transfer_path text;
    head_was_primary boolean;
    head_last_operation_pending_id uuid;
    head_last_operation_pending_fingerprint_digest bytea;
    head_last_operation_pending_platform_digest bytea;
    head_last_operation_pending_digest_version bigint;
    head_last_operation_snapshot_sequence bigint;
    head_last_operation_begin_operation_id uuid;
    head_last_operation_complete_operation_id uuid;
    head_last_operation_manifest_digest bytea;
    head_last_operation_restore_completed_at timestamptz;
    head_last_operation_latest_complete_sequence bigint;
    head_last_operation_writing_present boolean;
    head_last_operation_newer_complete_all_unusable boolean;
    head_pending_fingerprint_digest bytea;
    head_pending_platform_digest bytea;
    head_pending_digest_version bigint;
    first_begun_at timestamptz;
    candidate_enrolled timestamptz;
    from_revoked timestamptz;
    legacy_provable boolean;
    enroll_axes_full boolean;
    promote_axes_full boolean;
    head_pending_id uuid;
    head_pending_candidate uuid;
    head_pending_status text;
    head_pending_created timestamptz;
    head_pending_terminal timestamptz;
    head_pending_cancelled_by uuid;
    head_pending_lock_source uuid;
    entry_count bigint;
    active_count bigint;
    revoked_count bigint;
    ref_count bigint;
    primary_enrolled timestamptz;
    min_promotes bigint;
BEGIN
    SELECT primary_device_id, generation, created_at,
           last_event_at, last_operation_id, last_operation_kind,
           last_operation_recorded_at,
           last_operation_target_device_id,
           last_operation_from_device_id,
           last_operation_actor_device_id,
           last_operation_enrollment_method,
           last_operation_reauth_method,
           last_operation_transfer_path,
           last_operation_was_primary,
           last_operation_pending_id,
           last_operation_pending_fingerprint_digest,
           last_operation_pending_platform_digest,
           last_operation_pending_digest_version,
           last_operation_snapshot_sequence,
           last_operation_begin_operation_id,
           last_operation_complete_operation_id,
           last_operation_manifest_digest,
           last_operation_restore_completed_at,
           last_operation_latest_complete_sequence,
           last_operation_writing_present,
           last_operation_newer_complete_all_unusable,
           pending_id, pending_candidate_device_id,
           pending_status, pending_fingerprint_digest,
           pending_platform_digest, pending_digest_version,
           pending_created_at,
           pending_terminal_at, pending_cancelled_by_device_id, pending_cancelled_by_account_lock_operation_id
        INTO head_primary, head_generation, head_created,
             head_last_event, head_operation_id, head_kind,
             head_recorded,
             head_target, head_from, head_actor,
             head_enrollment_method, head_reauth_method,
             head_transfer_path,
             head_was_primary,
             head_last_operation_pending_id,
             head_last_operation_pending_fingerprint_digest,
             head_last_operation_pending_platform_digest,
             head_last_operation_pending_digest_version,
             head_last_operation_snapshot_sequence,
             head_last_operation_begin_operation_id,
             head_last_operation_complete_operation_id,
             head_last_operation_manifest_digest,
             head_last_operation_restore_completed_at,
             head_last_operation_latest_complete_sequence,
             head_last_operation_writing_present,
             head_last_operation_newer_complete_all_unusable,
             head_pending_id, head_pending_candidate,
             head_pending_status,
             head_pending_fingerprint_digest,
             head_pending_platform_digest,
             head_pending_digest_version,
             head_pending_created,
             head_pending_terminal, head_pending_cancelled_by, head_pending_lock_source
        FROM app.account_device_registries
        WHERE account_id = NEW.account_id;
    SELECT count(*),
           count(*) FILTER (WHERE status = 'active'),
           count(*) FILTER (WHERE status = 'revoked')
        INTO entry_count, active_count, revoked_count
        FROM app.account_devices
        WHERE account_id = NEW.account_id;
    SELECT count(*) INTO ref_count
        FROM app.account_pending_device_begin_refs
        WHERE account_id = NEW.account_id;
    SELECT min(begun_at) INTO first_begun_at
        FROM app.account_pending_device_begin_refs
        WHERE account_id = NEW.account_id;
    SELECT enrolled_at INTO candidate_enrolled
        FROM app.account_devices
        WHERE account_id = NEW.account_id
            AND device_id = head_target;
    SELECT revoked_at INTO from_revoked
        FROM app.account_devices
        WHERE account_id = NEW.account_id
            AND device_id = head_from;
    legacy_provable := head_kind = 'enroll'
        AND (ref_count = 0
            OR COALESCE(candidate_enrolled < first_begun_at,
                false));
    enroll_axes_full :=
        head_last_operation_pending_id IS NOT NULL
        AND head_last_operation_pending_fingerprint_digest
            IS NOT NULL
        AND head_last_operation_pending_platform_digest
            IS NOT NULL
        AND head_last_operation_pending_digest_version
            IS NOT NULL;
    promote_axes_full :=
        head_last_operation_snapshot_sequence IS NOT NULL
        AND head_last_operation_begin_operation_id IS NOT NULL
        AND head_last_operation_complete_operation_id IS NOT NULL
        AND head_last_operation_manifest_digest IS NOT NULL
        AND head_last_operation_restore_completed_at IS NOT NULL
        AND head_last_operation_latest_complete_sequence
            IS NOT NULL
        AND head_last_operation_writing_present IS NOT NULL
        AND head_last_operation_newer_complete_all_unusable
            IS NOT NULL;
    SELECT enrolled_at INTO primary_enrolled
        FROM app.account_devices
        WHERE account_id = NEW.account_id
            AND device_id = head_primary;
    IF head_created IS NULL
        OR entry_count < 1
        OR primary_enrolled IS NULL
        OR active_count < 1
        OR active_count > 10
        OR entry_count > head_generation
        OR NOT EXISTS (
            SELECT 1 FROM app.account_devices
            WHERE account_id = NEW.account_id
                AND enrolled_at = head_created
        )
        OR EXISTS (
            SELECT 1 FROM app.account_devices
            WHERE account_id = NEW.account_id
                AND (enrolled_at < head_created
                    OR enrolled_at > head_last_event
                    OR revoked_at > head_last_event)
        )
        OR (head_kind IS NOT NULL
            AND NOT EXISTS (
                SELECT 1
                FROM app.account_operation_ledger_entries
                WHERE account_id = NEW.account_id
                    AND operation_id = head_operation_id
            ))
        -- Every recorded branch: the last event is exact
        -- as the later of the recorded instant and the
        -- pending event instant (the terminal instant
        -- beside a consumed or cancelled slot, the begin
        -- instant beside a pending slot, no pending
        -- instant beside an empty slot), so a begin or
        -- cancel after the recorded operation in a later
        -- second stands and no other last event does.
        OR (head_kind IS NOT NULL
            AND head_last_event IS DISTINCT FROM GREATEST(
                head_recorded,
                COALESCE(head_pending_terminal,
                    head_pending_created)))
    THEN
        PERFORM app.guard_fail();
    END IF;
    -- Begin references against the slot: an empty slot has no
    -- reference (a begin always leaves its slot behind, only a
    -- later begin replaces it), a present slot is the latest
    -- reference by resulting generation begun at its creation,
    -- every reference sits inside the head lifetime at a
    -- generation the head has reached, begun instants never
    -- step backwards as generation grows, and every half-open
    -- rate window ending at a begun instant stays within the
    -- ceiling.
    IF (head_pending_status IS NULL AND ref_count <> 0)
        OR (head_pending_status IS NOT NULL
            AND NOT EXISTS (
                SELECT 1
                FROM app.account_pending_device_begin_refs
                WHERE account_id = NEW.account_id
                    AND pending_id = head_pending_id
                    AND begun_at = head_pending_created
                    AND resulting_generation = (
                        SELECT max(resulting_generation)
                        FROM app.account_pending_device_begin_refs
                        WHERE account_id = NEW.account_id
                    )
            ))
        OR EXISTS (
            SELECT 1
            FROM app.account_pending_device_begin_refs
            WHERE account_id = NEW.account_id
                AND (begun_at < head_created
                    OR begun_at > head_last_event
                    OR resulting_generation > head_generation)
        )
        OR EXISTS (
            SELECT 1
            FROM app.account_pending_device_begin_refs AS earlier
            JOIN app.account_pending_device_begin_refs AS later
                ON later.account_id = earlier.account_id
                AND later.resulting_generation
                    > earlier.resulting_generation
                AND later.begun_at < earlier.begun_at
            WHERE earlier.account_id = NEW.account_id
        )
        OR EXISTS (
            SELECT 1
            FROM app.account_pending_device_begin_refs AS anchor
            WHERE anchor.account_id = NEW.account_id
                AND (
                    (SELECT count(*)
                     FROM app.account_pending_device_begin_refs
                     WHERE account_id = NEW.account_id
                         AND begun_at
                             > anchor.begun_at
                                 - interval '3600 seconds'
                         AND begun_at <= anchor.begun_at) > 5
                    OR (SELECT count(*)
                        FROM app.account_pending_device_begin_refs
                        WHERE account_id = NEW.account_id
                            AND begun_at
                                > anchor.begun_at
                                    - interval '86400 seconds'
                            AND begun_at <= anchor.begun_at) > 10
                )
        )
    THEN
        PERFORM app.guard_fail();
    END IF;
    -- Slot consistency against the entries.
    IF head_pending_status IS NOT NULL AND (
        (head_pending_status IN ('pending', 'cancelled')
            AND (head_pending_candidate = head_primary
                OR EXISTS (
                    SELECT 1 FROM app.account_devices
                    WHERE account_id = NEW.account_id
                        AND device_id = head_pending_candidate
                )))
        OR (head_pending_status = 'consumed'
            AND (NOT EXISTS (
                    SELECT 1 FROM app.account_devices
                    WHERE account_id = NEW.account_id
                        AND device_id = head_pending_candidate
                        AND enrolled_at = head_pending_terminal
                )
                OR (EXISTS (
                        SELECT 1 FROM app.account_devices
                        WHERE account_id = NEW.account_id
                            AND device_id = head_pending_candidate
                            AND enrolled_at = head_created
                    )
                    AND (SELECT count(*)
                         FROM app.account_devices
                         WHERE account_id = NEW.account_id
                             AND enrolled_at = head_created) = 1)))
        OR EXISTS (
            SELECT 1 FROM app.account_devices
            WHERE account_id = NEW.account_id
                AND enrolled_at > head_pending_created
                AND NOT (head_pending_status = 'consumed'
                    AND device_id = head_pending_candidate)
        )
        OR (head_pending_lock_source IS NOT NULL
            AND NOT EXISTS (
                SELECT 1 FROM app.account_lock_operations o
                WHERE o.account_id=NEW.account_id
                  AND o.operation_id=head_pending_lock_source
                  AND o.operation_kind='locked'
                  AND o.resulting_state_kind='locked'
                  AND o.occurred_at=head_pending_terminal
            ))
        OR (head_pending_status = 'cancelled'
            AND head_pending_lock_source IS NULL
            AND head_pending_cancelled_by
                <> head_pending_candidate
            AND NOT EXISTS (
                SELECT 1 FROM app.account_devices
                WHERE account_id = NEW.account_id
                    AND device_id = head_pending_cancelled_by
                    AND enrolled_at <= head_pending_terminal
                    AND (revoked_at IS NULL
                        OR revoked_at >= head_pending_terminal)
            ))
        OR (head_pending_status = 'cancelled'
            AND head_pending_lock_source IS NULL
            AND head_pending_cancelled_by
                <> head_pending_candidate
            AND head_kind IS NOT NULL
            AND (head_pending_terminal > head_recorded
                OR (head_pending_terminal = head_recorded
                    AND head_kind = 'enroll'))
            AND NOT EXISTS (
                SELECT 1 FROM app.account_devices
                WHERE account_id = NEW.account_id
                    AND device_id = head_primary
                    AND status = 'active'
            ))
        OR (head_pending_status = 'cancelled'
            AND head_pending_lock_source IS NULL
            AND head_pending_cancelled_by
                <> head_pending_candidate
            AND head_kind IS NOT NULL
            AND (head_pending_terminal > head_recorded
                OR (head_pending_terminal = head_recorded
                    AND head_kind = 'enroll'))
            AND head_pending_cancelled_by <> head_primary)
    ) THEN
        PERFORM app.guard_fail();
    END IF;
    -- Generation floor: generation minus entry count is the
    -- number of recorded non-enroll transitions, which must
    -- cover every revoked entry, the minimum promotes, every
    -- begin reference and the current cancel when the slot is
    -- cancelled.
    min_promotes := 0;
    IF head_kind = 'promote' OR primary_enrolled > head_created THEN
        min_promotes := 1;
    END IF;
    IF head_generation - entry_count
            < revoked_count + min_promotes + ref_count
                + (CASE WHEN head_pending_status = 'cancelled'
                    THEN 1 ELSE 0 END)
    THEN
        PERFORM app.guard_fail();
    END IF;
    IF head_kind IS NULL THEN
        IF head_last_operation_pending_id IS NOT NULL
            OR head_last_operation_pending_fingerprint_digest IS NOT NULL
            OR head_last_operation_pending_platform_digest IS NOT NULL
            OR head_last_operation_pending_digest_version IS NOT NULL
            OR head_last_operation_snapshot_sequence IS NOT NULL
            OR head_last_operation_begin_operation_id IS NOT NULL
            OR head_last_operation_complete_operation_id IS NOT NULL
            OR head_last_operation_manifest_digest IS NOT NULL
            OR head_last_operation_restore_completed_at IS NOT NULL
            OR head_last_operation_latest_complete_sequence IS NOT NULL
            OR head_last_operation_writing_present IS NOT NULL
            OR head_last_operation_newer_complete_all_unusable IS NOT NULL
        THEN
            PERFORM app.guard_fail();
        END IF;
        IF head_generation = 1 THEN
            -- Genesis committed state, as slice 0002, with the
            -- slot empty and no begin reference.
            IF head_reauth_method IS NOT NULL
                OR entry_count <> 1
                OR active_count <> 1
                OR head_last_event <> head_created
                OR primary_enrolled <> head_created
                OR head_pending_status IS NOT NULL
                OR ref_count <> 0
                OR NOT EXISTS (
                    SELECT 1 FROM app.account_devices
                    WHERE account_id = NEW.account_id
                        AND device_id = head_primary
                        AND status = 'active'
                        AND enrolled_at = head_created
                )
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSE
            -- Begin and cancel only: still the single genesis
            -- entry, a pending or cancelled slot (a consumed
            -- slot is an enrollment and records an operation),
            -- and the generation exactly one plus the begins
            -- plus the cancels, the cancels between the current
            -- cancel and every begin except a still pending
            -- slot's own.
            IF entry_count <> 1
                OR active_count <> 1
                OR primary_enrolled <> head_created
                OR head_pending_status IS NULL
                OR head_pending_status = 'consumed'
                OR ref_count < 1
                OR head_generation - 1 - ref_count < 0
                OR head_generation - 1 - ref_count > ref_count
                OR (head_pending_status = 'pending'
                    AND head_generation - 1 - ref_count
                        > ref_count - 1)
                OR (head_pending_status = 'cancelled'
                    AND head_generation - 1 - ref_count < 1)
                OR head_last_event <> COALESCE(
                    head_pending_terminal, head_pending_created)
            THEN
                PERFORM app.guard_fail();
            END IF;
        END IF;
    ELSIF head_kind = 'enroll' THEN
        IF (NOT EXISTS (
                SELECT 1 FROM app.account_devices
                WHERE account_id = NEW.account_id
                    AND device_id = head_target
                    AND status = 'active'
                    AND enrolled_at = head_recorded
            ))
            OR head_target = head_primary
            -- Promote axes beside an enrollment, or a partial
            -- pending axis set, is no grandfather shape.
            OR head_last_operation_snapshot_sequence IS NOT NULL
            OR head_last_operation_begin_operation_id IS NOT NULL
            OR head_last_operation_complete_operation_id IS NOT NULL
            OR head_last_operation_manifest_digest IS NOT NULL
            OR head_last_operation_restore_completed_at IS NOT NULL
            OR head_last_operation_latest_complete_sequence IS NOT NULL
            OR head_last_operation_writing_present IS NOT NULL
            OR head_last_operation_newer_complete_all_unusable IS NOT NULL
            OR NOT ((
                    head_last_operation_pending_id IS NULL
                    AND head_last_operation_pending_fingerprint_digest IS NULL
                    AND head_last_operation_pending_platform_digest IS NULL
                    AND head_last_operation_pending_digest_version IS NULL
                )
                OR enroll_axes_full)
            -- Legacy-provable enrollment (no begin reference,
            -- or the candidate enrolled before the first
            -- begin) carries no axes and no reauth; a full
            -- axis set there is an upgrade claim the bundle
            -- cannot prove.
            OR (legacy_provable
                AND (enroll_axes_full
                    OR head_reauth_method IS NOT NULL))
            -- Grandfather enrollment: every axis null and no
            -- reauth, exactly the pre-axes head.
            OR (NOT legacy_provable
                AND NOT enroll_axes_full
                AND head_reauth_method IS NOT NULL)
            OR (head_enrollment_method = 'trusted_device_approval'
                AND NOT EXISTS (
                    SELECT 1 FROM app.account_devices
                    WHERE account_id = NEW.account_id
                        AND device_id = head_actor
                        AND status = 'active'
                ))
            -- A trusted actor is the primary pointer on
            -- every enroll branch, legacy and grandfather
            -- included; only the reauth demand is
            -- full-axis alone.
            OR (head_enrollment_method
                    = 'trusted_device_approval'
                AND head_actor IS DISTINCT FROM head_primary)
            OR (enroll_axes_full
                AND head_enrollment_method
                    = 'trusted_device_approval'
                AND (head_reauth_method IS NULL
                    OR head_reauth_method NOT IN (
                        'vault_password', 'biometric_current_set'
                    )))
            OR (head_enrollment_method = 'recovery_key'
                AND head_actor IS NOT NULL)
            OR (enroll_axes_full
                AND head_enrollment_method = 'recovery_key'
                AND head_reauth_method IS NOT NULL)
            -- Full axes: the begin reference exists and the
            -- recorded instant lies in the half-open pending
            -- window after it.
            OR (enroll_axes_full
                AND NOT EXISTS (
                    SELECT 1
                    FROM app.account_pending_device_begin_refs
                    WHERE account_id = NEW.account_id
                        AND pending_id
                            = head_last_operation_pending_id
                        AND EXTRACT(EPOCH FROM head_recorded)
                            - EXTRACT(EPOCH FROM begun_at) >= 0
                        AND EXTRACT(EPOCH FROM head_recorded)
                            - EXTRACT(EPOCH FROM begun_at) < 900
                ))
            -- Slot relation of a full-axis enrollment, as
            -- the domain judges it: the slot is never empty;
            -- the consumed slot of this enrollment matches
            -- identifier, candidate, digests, version and
            -- recorded instant exact; any other slot is
            -- pending or cancelled begun no earlier than
            -- the recorded instant.
            OR (enroll_axes_full
                AND (head_pending_status IS NULL
                    OR (head_pending_id
                            = head_last_operation_pending_id
                        AND NOT (
                            head_pending_status = 'consumed'
                            AND head_pending_candidate = head_target
                            AND head_pending_fingerprint_digest
                                = head_last_operation_pending_fingerprint_digest
                            AND head_pending_platform_digest
                                = head_last_operation_pending_platform_digest
                            AND head_pending_digest_version
                                = head_last_operation_pending_digest_version
                            AND head_pending_terminal
                                = head_recorded
                        ))
                    OR (head_pending_id
                            <> head_last_operation_pending_id
                        AND NOT (
                            head_pending_status IN (
                                'pending', 'cancelled'
                            )
                            AND head_pending_created
                                >= head_recorded
                        ))))
            -- Slot beside a recorded enrollment: empty only as
            -- the legacy pre-slice state, consumed only as the
            -- exact slot of this enrollment, pending or
            -- cancelled only begun at or after the recorded
            -- instant (a later begin replacing the consumed
            -- slot, the same second included).
            OR (head_pending_status = 'consumed'
                AND (head_pending_candidate <> head_target
                    OR head_pending_terminal <> head_recorded))
            OR (head_pending_status IN ('pending', 'cancelled')
                AND head_pending_created < head_recorded)
        THEN
            PERFORM app.guard_fail();
        END IF;
    ELSIF head_kind = 'revoke' THEN
        IF (NOT EXISTS (
                SELECT 1 FROM app.account_devices
                WHERE account_id = NEW.account_id
                    AND device_id = head_target
                    AND status = 'revoked'
                    AND revoked_at = head_recorded
            ))
            OR NOT EXISTS (
                SELECT 1 FROM app.account_devices
                WHERE account_id = NEW.account_id
                    AND device_id = head_actor
                    AND status = 'active'
            )
            OR head_was_primary
                IS DISTINCT FROM (head_target = head_primary)
            OR head_last_operation_pending_id IS NOT NULL
            OR head_last_operation_pending_fingerprint_digest IS NOT NULL
            OR head_last_operation_pending_platform_digest IS NOT NULL
            OR head_last_operation_pending_digest_version IS NOT NULL
            OR head_last_operation_snapshot_sequence IS NOT NULL
            OR head_last_operation_begin_operation_id IS NOT NULL
            OR head_last_operation_complete_operation_id IS NOT NULL
            OR head_last_operation_manifest_digest IS NOT NULL
            OR head_last_operation_restore_completed_at IS NOT NULL
            OR head_last_operation_latest_complete_sequence IS NOT NULL
            OR head_last_operation_writing_present IS NOT NULL
            OR head_last_operation_newer_complete_all_unusable IS NOT NULL
            OR head_reauth_method IS NULL
            OR NOT (
                head_reauth_method IN (
                    'vault_password', 'biometric_current_set'
                )
                OR (
                    head_reauth_method = 'recovery_key'
                    AND head_was_primary IS TRUE
                    AND head_target = head_primary
                )
            )
            -- A consumed slot beside a later recorded operation
            -- was consumed by an enrollment no later than it.
            OR (head_pending_status = 'consumed'
                AND head_pending_terminal > head_recorded)
        THEN
            PERFORM app.guard_fail();
        END IF;
    ELSE
        IF head_target <> head_primary
            OR NOT EXISTS (
                SELECT 1 FROM app.account_devices
                WHERE account_id = NEW.account_id
                    AND device_id = head_target
                    AND status = 'active'
            )
            OR NOT EXISTS (
                SELECT 1 FROM app.account_devices
                WHERE account_id = NEW.account_id
                    AND device_id = head_from
            )
            OR head_last_operation_pending_id IS NOT NULL
            OR head_last_operation_pending_fingerprint_digest IS NOT NULL
            OR head_last_operation_pending_platform_digest IS NOT NULL
            OR head_last_operation_pending_digest_version IS NOT NULL
            OR (head_transfer_path = 'direct_transfer'
                AND (head_actor IS DISTINCT FROM head_from
                    OR head_reauth_method IS NULL
                    OR head_reauth_method NOT IN (
                        'vault_password', 'biometric_current_set'
                    )
                    OR head_last_operation_snapshot_sequence IS NOT NULL
                    OR head_last_operation_begin_operation_id IS NOT NULL
                    OR head_last_operation_complete_operation_id IS NOT NULL
                    OR head_last_operation_manifest_digest IS NOT NULL
                    OR head_last_operation_restore_completed_at IS NOT NULL
                    OR head_last_operation_latest_complete_sequence IS NOT NULL
                    OR head_last_operation_writing_present IS NOT NULL
                    OR head_last_operation_newer_complete_all_unusable IS NOT NULL))
            OR (head_transfer_path = 'backup_restore'
                AND (head_actor IS NOT NULL
                    OR NOT EXISTS (
                        SELECT 1 FROM app.account_devices
                        WHERE account_id = NEW.account_id
                            AND device_id = head_from
                            AND status = 'revoked'
                    )
                    OR NOT ((
                            head_last_operation_snapshot_sequence IS NULL
                            AND head_last_operation_begin_operation_id IS NULL
                            AND head_last_operation_complete_operation_id IS NULL
                            AND head_last_operation_manifest_digest IS NULL
                            AND head_last_operation_restore_completed_at IS NULL
                            AND head_last_operation_latest_complete_sequence IS NULL
                            AND head_last_operation_writing_present IS NULL
                            AND head_last_operation_newer_complete_all_unusable IS NULL
                            AND head_reauth_method
                                = 'recovery_key'
                        )
                        OR (
                            promote_axes_full
                            AND head_reauth_method IN (
                                'vault_password', 'recovery_key'
                            )
                            AND head_last_operation_snapshot_sequence
                                BETWEEN 1 AND 1000000000
                            AND head_last_operation_latest_complete_sequence
                                BETWEEN 1 AND 1000000000
                            AND head_last_operation_latest_complete_sequence
                                >= head_last_operation_snapshot_sequence
                            AND head_last_operation_writing_present
                                IS FALSE
                            AND (
                                head_last_operation_snapshot_sequence
                                    = head_last_operation_latest_complete_sequence
                                OR head_last_operation_newer_complete_all_unusable
                                    IS TRUE
                            )
                            AND octet_length(
                                head_last_operation_manifest_digest
                            ) = 32
                            AND head_last_operation_manifest_digest
                                <> '\x0000000000000000000000000000000000000000000000000000000000000000'::bytea
                            AND head_last_operation_begin_operation_id
                                <> head_last_operation_complete_operation_id
                            AND head_last_operation_begin_operation_id
                                <> head_operation_id
                            AND head_last_operation_complete_operation_id
                                <> head_operation_id
                            AND from_revoked IS NOT NULL
                            AND from_revoked
                                <= head_last_operation_restore_completed_at
                            AND head_last_operation_restore_completed_at
                                <= head_recorded
                            AND EXTRACT(EPOCH FROM head_recorded)
                                - EXTRACT(EPOCH FROM
                                    head_last_operation_restore_completed_at)
                                < 2592000
                        ))))
            OR (head_pending_status = 'consumed'
                AND head_pending_terminal > head_recorded)
        THEN
            PERFORM app.guard_fail();
        END IF;
    END IF;
    RETURN NULL;
END;
$$;

COMMIT;
