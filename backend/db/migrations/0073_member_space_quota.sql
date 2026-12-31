-- Enforce CTO-QUOTA-01 at reserve admission under the existing quota head lock.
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
        '8add076034c6aeb97adb35eac6f2d34b9968db680ef7f3fddfb33a368941bea0' THEN
        RAISE EXCEPTION 'duetvault member quota preflight failed';
    END IF;
END;
$preflight$;

CREATE OR REPLACE FUNCTION app.guard_account_quota_ledgers()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    account_created timestamptz;
    space_owner uuid;
    tracked_total bigint;
    used_total numeric;
    reserved_total numeric;
    held_expired_total numeric;
    provider_reserved_total numeric;
    member_contribution_total numeric;
    eligible_entries bigint;
    eligible_markers bigint;
    moving_count bigint;
    moving_bytes numeric;
    other_account uuid;
    other_phase text;
    other_kind text;
    other_operation_id uuid;
    other_space_id uuid;
    other_from_owner uuid;
    other_to_owner uuid;
    other_transfer_id uuid;
    other_occurred timestamptz;
    other_entry_count bigint;
    other_bytes numeric;
BEGIN
    IF TG_OP = 'DELETE' THEN
        PERFORM app.guard_fail();
    ELSIF TG_OP = 'INSERT' THEN
        -- Genesis head only, empty and open at generation 1:
        -- every counter zero, no close or occurrence or
        -- operation axis, creation equal to the last operation
        -- instant and to the account creation instant (one
        -- genesis instant in the account creation bundle), so a
        -- late genesis for an account created outside the clock
        -- window cannot be backdated or freshly dated into
        -- existence; a later backfill slice must replace this
        -- guard explicitly, never bypass it ad hoc.
        IF NEW.generation <> 1
            OR NEW.phase <> 'open'
            OR NEW.closed_at IS NOT NULL
            OR NEW.last_occurred_at IS NOT NULL
            OR NEW.last_operation_at <> NEW.created_at
            OR NEW.last_operation_kind IS NOT NULL
            OR NEW.entries_created <> 0
            OR NEW.entries_purged <> 0
            OR NEW.entries_transferred_in <> 0
            OR NEW.entries_transferred_out <> 0
            OR NEW.markers_purged <> 0
            OR NEW.reserve_writes <> 0
            OR NEW.convert_writes <> 0
            OR NEW.release_writes <> 0
            OR NEW.hold_writes <> 0
            OR NEW.migration_release_writes <> 0
            OR NEW.space_release_writes <> 0
            OR NEW.transfer_writes <> 0
            OR NEW.purge_writes <> 0
            OR NEW.close_writes <> 0
            OR NEW.delete_writes <> 0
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
        -- CAS head: identity, policy and creation immutable,
        -- generation exactly one step, phase and counter deltas
        -- exact per operation kind, instants monotone. Source
        -- operations (every kind except purge and delete) set
        -- the last occurrence to their occurrence; purge and
        -- delete keep it. Close stamps the close instant from
        -- its occurrence and no later write moves it. The
        -- no-write outcomes never reach this update.
        IF NEW.account_id <> OLD.account_id
            OR NEW.max_tracked_entries <> OLD.max_tracked_entries
            OR NEW.terminal_retention_seconds
                <> OLD.terminal_retention_seconds
            OR NEW.created_at <> OLD.created_at
            OR NEW.generation <> OLD.generation + 1
            OR NEW.last_operation_id IS NULL
            OR NEW.last_operation_id = OLD.last_operation_id
            OR NEW.last_operation_at < OLD.last_operation_at
            OR NEW.last_operation_at
                > clock_timestamp() + interval '60 seconds'
            OR NEW.last_operation_at
                < clock_timestamp() - interval '300 seconds'
            OR NEW.last_operation_occurred_at IS NULL
            OR NEW.last_operation_occurred_at
                > clock_timestamp() + interval '60 seconds'
            OR NEW.last_operation_occurred_at
                < clock_timestamp() - interval '300 seconds'
            OR (NEW.last_operation_kind IN ('purge', 'delete')
                AND NEW.last_operation_occurred_at
                    IS DISTINCT FROM NEW.last_operation_at)
            OR (OLD.last_occurred_at IS NOT NULL
                AND NEW.last_operation_occurred_at
                    < OLD.last_occurred_at)
            OR (NEW.last_operation_kind IN (
                    'reserve', 'convert', 'release_item',
                    'hold_migration', 'release_migration',
                    'release_space', 'transfer', 'close'
                )
                AND NEW.last_occurred_at
                    IS DISTINCT FROM
                    NEW.last_operation_occurred_at)
            OR (NEW.last_operation_kind IN ('purge', 'delete')
                AND NEW.last_occurred_at
                    IS DISTINCT FROM OLD.last_occurred_at)
            OR NOT (
                (OLD.phase = 'open' AND NEW.phase = 'open'
                    AND NEW.last_operation_kind IN (
                        'reserve', 'convert', 'release_item',
                        'hold_migration', 'release_migration',
                        'release_space', 'transfer', 'purge'
                    )
                    AND NEW.closed_at IS NULL)
                OR (OLD.phase = 'open' AND NEW.phase = 'closed'
                    AND NEW.last_operation_kind = 'close'
                    AND NEW.closed_at
                        = NEW.last_operation_occurred_at)
                OR (OLD.phase = 'closed' AND NEW.phase = 'closed'
                    AND NEW.last_operation_kind = 'purge'
                    AND NEW.closed_at = OLD.closed_at)
                OR (OLD.phase = 'closed' AND NEW.phase = 'deleted'
                    AND NEW.last_operation_kind = 'delete'
                    AND NEW.closed_at = OLD.closed_at)
            )
            OR NEW.entries_created <> OLD.entries_created
                + (CASE WHEN NEW.last_operation_kind IN (
                        'reserve', 'hold_migration'
                    ) THEN 1 ELSE 0 END)
            OR NEW.entries_purged <> OLD.entries_purged
                + (CASE WHEN NEW.last_operation_kind = 'purge'
                    THEN NEW.last_operation_entries_purged
                    ELSE 0 END)
            OR NEW.entries_transferred_in
                <> OLD.entries_transferred_in
                + (CASE WHEN NEW.last_operation_kind = 'transfer'
                        AND NEW.account_id
                            = NEW.last_operation_to_owner_account_id
                    THEN NEW.last_operation_entry_count
                    ELSE 0 END)
            OR NEW.entries_transferred_out
                <> OLD.entries_transferred_out
                + (CASE WHEN NEW.last_operation_kind = 'transfer'
                        AND NEW.account_id
                            = NEW.last_operation_from_owner_account_id
                    THEN NEW.last_operation_entry_count
                    ELSE 0 END)
            OR NEW.markers_purged <> OLD.markers_purged
                + (CASE WHEN NEW.last_operation_kind = 'purge'
                    THEN NEW.last_operation_markers_purged
                    ELSE 0 END)
            OR NEW.reserve_writes <> OLD.reserve_writes
                + (CASE WHEN NEW.last_operation_kind = 'reserve'
                    THEN 1 ELSE 0 END)
            OR NEW.convert_writes <> OLD.convert_writes
                + (CASE WHEN NEW.last_operation_kind = 'convert'
                    THEN 1 ELSE 0 END)
            OR NEW.release_writes <> OLD.release_writes
                + (CASE WHEN NEW.last_operation_kind
                        = 'release_item'
                    THEN 1 ELSE 0 END)
            OR NEW.hold_writes <> OLD.hold_writes
                + (CASE WHEN NEW.last_operation_kind
                        = 'hold_migration'
                    THEN 1 ELSE 0 END)
            OR NEW.migration_release_writes
                <> OLD.migration_release_writes
                + (CASE WHEN NEW.last_operation_kind
                        = 'release_migration'
                    THEN 1 ELSE 0 END)
            OR NEW.space_release_writes
                <> OLD.space_release_writes
                + (CASE WHEN NEW.last_operation_kind
                        = 'release_space'
                    THEN 1 ELSE 0 END)
            OR NEW.transfer_writes <> OLD.transfer_writes
                + (CASE WHEN NEW.last_operation_kind = 'transfer'
                    THEN 1 ELSE 0 END)
            OR NEW.purge_writes <> OLD.purge_writes
                + (CASE WHEN NEW.last_operation_kind = 'purge'
                    THEN 1 ELSE 0 END)
            OR NEW.close_writes <> OLD.close_writes
                + (CASE WHEN NEW.last_operation_kind = 'close'
                    THEN 1 ELSE 0 END)
            OR NEW.delete_writes <> OLD.delete_writes
                + (CASE WHEN NEW.last_operation_kind = 'delete'
                    THEN 1 ELSE 0 END)
        THEN
            PERFORM app.guard_fail();
        END IF;
        -- Previous-bundle completeness: the operation already
        -- recorded on the head must be fully reflected in the
        -- entries and markers before the next operation is
        -- recorded. The deferred validator only sees the final
        -- recorded operation, so without this check a
        -- multi-operation transaction could record an operation
        -- on the head, skip its entry or marker writes, record
        -- a further operation whose bundle is complete, and
        -- commit with the earlier operation phantom while its
        -- source effects stand. Genesis reflects as emptiness.
        -- Each other kind pins its reflection exactly: the
        -- entry or marker it wrote, in the state it left, with
        -- every fingerprint axis matching; a previous purge
        -- left nothing eligible at its recorded instant; a
        -- previous close left no active entry; a previous
        -- transfer left its marker and the used set of the
        -- space on the side the fingerprint names.
        IF (OLD.last_operation_kind IS NULL
                AND (EXISTS (
                        SELECT 1
                        FROM app.account_quota_ledger_entries
                        WHERE account_id = NEW.account_id
                    )
                    OR EXISTS (
                        SELECT 1
                        FROM app.account_quota_ledger_markers
                        WHERE account_id = NEW.account_id
                    )))
            OR (OLD.last_operation_kind = 'reserve'
                AND NOT EXISTS (
                    SELECT 1
                    FROM app.account_quota_ledger_entries
                    WHERE account_id = NEW.account_id
                        AND entry_kind = 'item'
                        AND entry_id = OLD.last_operation_item_id
                        AND space_id = OLD.last_operation_space_id
                        AND state = 'reserved'
                        AND bytes = OLD.last_operation_bytes
                        AND upload_id = OLD.last_operation_upload_id
                        AND reserve_operation_id
                            = OLD.last_operation_reserve_operation_id
                        AND actor_account_id
                            = OLD.last_operation_actor_account_id
                        AND device_id = OLD.last_operation_device_id
                        AND owner_at_reserve_account_id
                            = OLD.last_operation_owner_at_reserve_account_id
                        AND destination_connection_id
                            = OLD.last_operation_destination_connection_id
                        AND epoch = OLD.last_operation_epoch
                        AND policy_version
                            = OLD.last_operation_policy_version
                        AND bundle_original_bytes IS NOT DISTINCT FROM
                            OLD.last_operation_bundle_original_bytes
                        AND bundle_optimized_bytes
                            IS NOT DISTINCT FROM
                            OLD.last_operation_bundle_optimized_bytes
                        AND bundle_preview_bytes IS NOT DISTINCT FROM
                            OLD.last_operation_bundle_preview_bytes
                        AND provider_reserved
                            = OLD.last_operation_provider_reserved
                        AND reserved_at
                            = OLD.last_operation_occurred_at
                        AND deadline_at
                            = OLD.last_operation_deadline_at
                        AND max_evidence_window_secs
                            = OLD.last_operation_max_evidence_window_secs
                ))
            OR (OLD.last_operation_kind = 'convert'
                AND NOT EXISTS (
                    SELECT 1
                    FROM app.account_quota_ledger_entries
                    WHERE account_id = NEW.account_id
                        AND entry_kind = 'item'
                        AND entry_id = OLD.last_operation_item_id
                        AND space_id = OLD.last_operation_space_id
                        AND state = 'used'
                        AND bytes = OLD.last_operation_bytes
                        AND converted_at
                            = OLD.last_operation_occurred_at
                ))
            OR (OLD.last_operation_kind = 'release_item'
                AND NOT EXISTS (
                    SELECT 1
                    FROM app.account_quota_ledger_entries
                    WHERE account_id = NEW.account_id
                        AND entry_kind = 'item'
                        AND entry_id = OLD.last_operation_item_id
                        AND state = 'released'
                        AND release_cause
                            = OLD.last_operation_release_cause
                        AND bytes = OLD.last_operation_bytes
                        AND released_at
                            = OLD.last_operation_occurred_at
                        AND (OLD.last_operation_release_cause
                                <> 'item_deleted'
                            OR (space_id
                                    = OLD.last_operation_space_id
                                AND actor_account_id
                                    = OLD.last_operation_added_by_account_id))
                ))
            OR (OLD.last_operation_kind = 'hold_migration'
                AND NOT EXISTS (
                    SELECT 1
                    FROM app.account_quota_ledger_entries
                    WHERE account_id = NEW.account_id
                        AND entry_kind = 'migration_copy'
                        AND entry_id
                            = OLD.last_operation_migration_id
                        AND space_id = OLD.last_operation_space_id
                        AND state = 'held'
                        AND bytes = OLD.last_operation_bytes
                        AND from_connection_id
                            = OLD.last_operation_from_connection_id
                        AND to_connection_id
                            = OLD.last_operation_to_connection_id
                        AND held_at
                            = OLD.last_operation_occurred_at
                ))
            OR (OLD.last_operation_kind = 'release_migration'
                AND NOT EXISTS (
                    SELECT 1
                    FROM app.account_quota_ledger_entries
                    WHERE account_id = NEW.account_id
                        AND entry_kind = 'migration_copy'
                        AND entry_id
                            = OLD.last_operation_migration_id
                        AND space_id = OLD.last_operation_space_id
                        AND state = 'released'
                        AND release_cause = 'migration_terminal'
                        AND bytes = OLD.last_operation_bytes
                        AND released_at
                            = OLD.last_operation_occurred_at
                ))
            OR (OLD.last_operation_kind = 'release_space'
                AND (NOT EXISTS (
                        SELECT 1
                        FROM app.account_quota_ledger_markers
                        WHERE account_id = NEW.account_id
                            AND space_id
                                = OLD.last_operation_space_id
                            AND marker_kind = 'space_release'
                            AND entry_count
                                = OLD.last_operation_entry_count
                            AND bytes = OLD.last_operation_bytes
                            AND at = OLD.last_operation_occurred_at
                    )
                    OR EXISTS (
                        SELECT 1
                        FROM app.account_quota_ledger_entries
                        WHERE account_id = NEW.account_id
                            AND space_id
                                = OLD.last_operation_space_id
                            AND entry_kind = 'item'
                            AND state = 'used'
                    )))
            OR (OLD.last_operation_kind = 'transfer'
                AND (NOT EXISTS (
                        SELECT 1
                        FROM app.account_quota_ledger_markers
                        WHERE account_id = NEW.account_id
                            AND space_id
                                = OLD.last_operation_space_id
                            AND marker_kind = CASE
                                WHEN NEW.account_id
                                    = OLD.last_operation_from_owner_account_id
                                THEN 'transfer_out'
                                ELSE 'transfer_in'
                            END
                            AND other_owner_account_id = CASE
                                WHEN NEW.account_id
                                    = OLD.last_operation_from_owner_account_id
                                THEN OLD.last_operation_to_owner_account_id
                                ELSE OLD.last_operation_from_owner_account_id
                            END
                            AND transfer_id
                                = OLD.last_operation_transfer_id
                            AND entry_count
                                = OLD.last_operation_entry_count
                            AND bytes = OLD.last_operation_bytes
                            AND at = OLD.last_operation_occurred_at
                    )
                    OR (NEW.account_id
                            = OLD.last_operation_from_owner_account_id
                        AND EXISTS (
                            SELECT 1
                            FROM app.account_quota_ledger_entries
                            WHERE account_id = NEW.account_id
                                AND space_id
                                    = OLD.last_operation_space_id
                                AND entry_kind = 'item'
                                AND state = 'used'
                        ))
                    OR (NEW.account_id
                            = OLD.last_operation_to_owner_account_id
                        AND (SELECT count(*)
                                FROM app.account_quota_ledger_entries
                                WHERE account_id = NEW.account_id
                                    AND space_id
                                        = OLD.last_operation_space_id
                                    AND entry_kind = 'item'
                                    AND state = 'used')
                            IS DISTINCT FROM
                            OLD.last_operation_entry_count)))
            OR (OLD.last_operation_kind = 'purge'
                AND (EXISTS (
                        SELECT 1
                        FROM app.account_quota_ledger_entries
                        WHERE account_id = NEW.account_id
                            AND state = 'released'
                            AND EXTRACT(EPOCH FROM (
                                    OLD.last_operation_occurred_at
                                    - released_at
                                )) >= OLD.terminal_retention_seconds
                            AND (entry_kind = 'item'
                                OR EXTRACT(EPOCH FROM (
                                        OLD.last_operation_occurred_at
                                        - held_at
                                    )) >= 2592000)
                    )
                    OR EXISTS (
                        SELECT 1
                        FROM app.account_quota_ledger_markers
                        WHERE account_id = NEW.account_id
                            AND EXTRACT(EPOCH FROM (
                                    OLD.last_operation_occurred_at
                                    - at
                                )) >= OLD.terminal_retention_seconds
                    )))
            OR (OLD.last_operation_kind = 'close'
                AND EXISTS (
                    SELECT 1
                    FROM app.account_quota_ledger_entries
                    WHERE account_id = NEW.account_id
                        AND state IN ('reserved', 'used', 'held')
                ))
            OR OLD.last_operation_kind = 'delete'
        THEN
            PERFORM app.guard_fail();
        END IF;
        -- Space fence: the space named by the operation is
        -- share-locked and its current owner must be this
        -- ledger account, or one side of a transfer, so a
        -- concurrent ownership change cannot slip accounting
        -- into the wrong ledger. The caller takes the same
        -- share lock before the head lock in protocol order;
        -- this guard rechecks under it.
        IF NEW.last_operation_space_id IS NOT NULL THEN
            SELECT owner_account_id INTO space_owner
                FROM app.spaces
                WHERE space_id = NEW.last_operation_space_id
                FOR SHARE;
            IF space_owner IS NULL
                OR (NEW.last_operation_kind = 'transfer'
                    AND space_owner NOT IN (
                        NEW.last_operation_from_owner_account_id,
                        NEW.last_operation_to_owner_account_id
                    ))
                OR (NEW.last_operation_kind <> 'transfer'
                    AND space_owner <> NEW.account_id)
            THEN
                PERFORM app.guard_fail();
            END IF;
        END IF;
        -- Pre-operation state for the operation being recorded,
        -- read before any entry or marker write of this bundle
        -- while the head row lock serialises writers of this
        -- account. Admission and the tracked-entry ceiling are
        -- checked at record time, not only in the deferred
        -- validator: otherwise one transaction could reserve
        -- past the limit, issue the source effects, release
        -- back under it, and commit with the over-limit reserve
        -- standing.
        IF NEW.last_operation_kind IN ('reserve', 'hold_migration')
        THEN
            SELECT
                (SELECT count(*)
                    FROM app.account_quota_ledger_entries
                    WHERE account_id = NEW.account_id)
                + (SELECT count(*)
                    FROM app.account_quota_ledger_markers
                    WHERE account_id = NEW.account_id),
                COALESCE(sum(bytes) FILTER (
                    WHERE entry_kind = 'item' AND state = 'used'
                ), 0),
                COALESCE(sum(bytes) FILTER (
                    WHERE entry_kind = 'item'
                        AND state = 'reserved'
                ), 0),
                COALESCE(sum(bytes) FILTER (
                    WHERE entry_kind = 'migration_copy'
                        AND state = 'held'
                        AND EXTRACT(EPOCH FROM (
                                NEW.last_operation_at - held_at
                            )) >= 604800
                ), 0)
                INTO tracked_total, used_total, reserved_total,
                     held_expired_total
                FROM app.account_quota_ledger_entries
                WHERE account_id = NEW.account_id;
            IF tracked_total >= OLD.max_tracked_entries THEN
                PERFORM app.guard_fail();
            END IF;
        END IF;
        IF NEW.last_operation_kind = 'reserve' THEN
            -- Current ledger owner is the quota subject, not the historical
            -- owner at reserve. Only active item entries in this exact space
            -- and actor are counted. The UPDATE already holds the head row
            -- lock, and the existing entry guard binds the new item to it.
            -- Do not re-admit convert or transfer: legacy data is retained.
            IF NEW.last_operation_actor_account_id <> NEW.account_id THEN
                SELECT COALESCE(sum(bytes), 0)
                    INTO member_contribution_total
                    FROM app.account_quota_ledger_entries
                    WHERE account_id = NEW.account_id
                        AND space_id = NEW.last_operation_space_id
                        AND actor_account_id = NEW.last_operation_actor_account_id
                        AND entry_kind = 'item'
                        AND state IN ('used', 'reserved');
                -- The current native fixture has only the Free plan. A SQL
                -- writer cannot increase that verified ceiling by asserting a
                -- larger limit; a lower verified limit remains conservative.
                IF NEW.last_operation_limit_bytes > 5368709120
                    OR member_contribution_total + NEW.last_operation_bytes
                        > floor(NEW.last_operation_limit_bytes / 4)
                THEN
                    PERFORM app.guard_fail();
                END IF;
            END IF;
            SELECT COALESCE(sum(bytes), 0)
                INTO provider_reserved_total
                FROM app.account_quota_ledger_entries
                WHERE account_id = NEW.account_id
                    AND entry_kind = 'item'
                    AND state = 'reserved'
                    AND provider_reserved
                    AND destination_connection_id
                        = NEW.last_operation_destination_connection_id;
            IF EXISTS (
                    SELECT 1
                    FROM app.account_quota_ledger_entries
                    WHERE account_id = NEW.account_id
                        AND (entry_id = NEW.last_operation_item_id
                            OR upload_id
                                = NEW.last_operation_upload_id
                            OR reserve_operation_id
                                = NEW.last_operation_reserve_operation_id)
                )
                OR EXISTS (
                    SELECT 1
                    FROM app.account_quota_ledger_markers
                    WHERE account_id = NEW.account_id
                        AND space_id = NEW.last_operation_space_id
                        AND marker_kind IN (
                            'space_release', 'transfer_out'
                        )
                )
                OR used_total + reserved_total + held_expired_total
                    + NEW.last_operation_bytes
                    > NEW.last_operation_limit_bytes
                OR (NEW.last_operation_provider_available_bytes
                        IS NOT NULL
                    AND provider_reserved_total
                        + NEW.last_operation_bytes
                        > NEW.last_operation_provider_available_bytes)
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSIF NEW.last_operation_kind = 'hold_migration' THEN
            IF EXISTS (
                    SELECT 1
                    FROM app.account_quota_ledger_entries
                    WHERE account_id = NEW.account_id
                        AND (entry_id
                                = NEW.last_operation_migration_id
                            OR (entry_kind = 'migration_copy'
                                AND state = 'held'
                                AND space_id
                                    = NEW.last_operation_space_id))
                )
                OR EXISTS (
                    SELECT 1
                    FROM app.account_quota_ledger_markers
                    WHERE account_id = NEW.account_id
                        AND space_id = NEW.last_operation_space_id
                        AND marker_kind IN (
                            'space_release', 'transfer_out'
                        )
                )
                OR (SELECT count(*)
                        FROM app.account_quota_ledger_entries
                        WHERE account_id = NEW.account_id
                            AND entry_kind = 'migration_copy'
                            AND held_at
                                > NEW.last_operation_occurred_at
                                    - interval '2592000 seconds'
                            AND held_at
                                <= NEW.last_operation_occurred_at)
                    >= 3
                OR used_total + reserved_total + held_expired_total
                    > NEW.last_operation_limit_bytes
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSIF NEW.last_operation_kind = 'convert' THEN
            IF NEW.last_operation_owner_account_id
                    <> NEW.account_id
                OR NOT EXISTS (
                    SELECT 1
                    FROM app.account_quota_ledger_entries
                    WHERE account_id = NEW.account_id
                        AND entry_kind = 'item'
                        AND entry_id = NEW.last_operation_item_id
                        AND space_id = NEW.last_operation_space_id
                        AND state = 'reserved'
                        AND bytes = NEW.last_operation_bytes
                )
                OR EXISTS (
                    SELECT 1
                    FROM app.account_quota_ledger_markers
                    WHERE account_id = NEW.account_id
                        AND space_id = NEW.last_operation_space_id
                        AND marker_kind IN (
                            'space_release', 'transfer_out'
                        )
                )
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSIF NEW.last_operation_kind = 'release_item' THEN
            -- The upload-closed fingerprint carries no space
            -- axis, so its fence locks the entry space row.
            SELECT owner_account_id INTO space_owner
                FROM app.spaces
                WHERE space_id = (
                    SELECT space_id
                    FROM app.account_quota_ledger_entries
                    WHERE account_id = NEW.account_id
                        AND entry_id = NEW.last_operation_item_id
                )
                FOR SHARE;
            IF space_owner IS DISTINCT FROM NEW.account_id
                OR NEW.last_operation_owner_account_id
                    <> NEW.account_id
                OR NOT EXISTS (
                    SELECT 1
                    FROM app.account_quota_ledger_entries
                    WHERE account_id = NEW.account_id
                        AND entry_kind = 'item'
                        AND entry_id = NEW.last_operation_item_id
                        AND bytes = NEW.last_operation_bytes
                        AND (
                            (NEW.last_operation_release_cause
                                    = 'upload_closed'
                                AND state = 'reserved')
                            OR (NEW.last_operation_release_cause
                                    = 'item_deleted'
                                AND state = 'used'
                                AND space_id
                                    = NEW.last_operation_space_id
                                AND actor_account_id
                                    = NEW.last_operation_added_by_account_id)
                        )
                )
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSIF NEW.last_operation_kind = 'release_migration' THEN
            IF NEW.last_operation_owner_account_id
                    <> NEW.account_id
                OR NOT EXISTS (
                    SELECT 1
                    FROM app.account_quota_ledger_entries
                    WHERE account_id = NEW.account_id
                        AND entry_kind = 'migration_copy'
                        AND entry_id
                            = NEW.last_operation_migration_id
                        AND space_id = NEW.last_operation_space_id
                        AND state = 'held'
                        AND bytes = NEW.last_operation_bytes
                )
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSIF NEW.last_operation_kind = 'release_space' THEN
            SELECT count(*), COALESCE(sum(bytes), 0)
                INTO moving_count, moving_bytes
                FROM app.account_quota_ledger_entries
                WHERE account_id = NEW.account_id
                    AND space_id = NEW.last_operation_space_id
                    AND entry_kind = 'item'
                    AND state = 'used';
            IF NEW.last_operation_owner_account_id
                    <> NEW.account_id
                OR moving_count
                    IS DISTINCT FROM NEW.last_operation_entry_count
                OR moving_bytes
                    IS DISTINCT FROM NEW.last_operation_bytes
                OR EXISTS (
                    SELECT 1
                    FROM app.account_quota_ledger_markers
                    WHERE account_id = NEW.account_id
                        AND space_id = NEW.last_operation_space_id
                        AND marker_kind IN (
                            'space_release', 'transfer_out'
                        )
                )
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSIF NEW.last_operation_kind = 'transfer' THEN
            -- Two-head transfer: the other ledger is locked and
            -- the lower account records first, so concurrent
            -- transfers between the same pair serialise in one
            -- order. Entries have not moved yet at either head
            -- record, so both records check the same
            -- pre-operation state: the source used set of the
            -- space is the moving set, the source carries no
            -- space-release or transfer-out marker of the space
            -- (a released or already transferred space cannot be
            -- transferred again), no reserved or held entry
            -- of the space blocks it, the destination tracks
            -- nothing of the space and no moving key collides
            -- there in the unified item, upload and reserve
            -- operation key space, and the transfer identifier
            -- is unused on both ledgers.
            other_account := CASE
                WHEN NEW.account_id
                    = NEW.last_operation_from_owner_account_id
                THEN NEW.last_operation_to_owner_account_id
                ELSE NEW.last_operation_from_owner_account_id
            END;
            SELECT phase, last_operation_kind, last_operation_id,
                   last_operation_space_id,
                   last_operation_from_owner_account_id,
                   last_operation_to_owner_account_id,
                   last_operation_transfer_id,
                   last_operation_occurred_at,
                   last_operation_entry_count, last_operation_bytes
                INTO other_phase, other_kind, other_operation_id,
                     other_space_id, other_from_owner,
                     other_to_owner, other_transfer_id,
                     other_occurred, other_entry_count, other_bytes
                FROM app.account_quota_ledgers
                WHERE account_id = other_account
                FOR UPDATE;
            SELECT count(*), COALESCE(sum(bytes), 0)
                INTO moving_count, moving_bytes
                FROM app.account_quota_ledger_entries
                WHERE account_id
                        = NEW.last_operation_from_owner_account_id
                    AND space_id = NEW.last_operation_space_id
                    AND entry_kind = 'item'
                    AND state = 'used';
            IF other_phase IS DISTINCT FROM 'open'
                OR (NEW.account_id < other_account
                    AND other_kind = 'transfer'
                    AND other_operation_id
                        = NEW.last_operation_id)
                OR (NEW.account_id > other_account
                    AND (other_kind IS DISTINCT FROM 'transfer'
                        OR other_operation_id
                            IS DISTINCT FROM NEW.last_operation_id
                        OR other_space_id
                            IS DISTINCT FROM
                            NEW.last_operation_space_id
                        OR other_from_owner IS DISTINCT FROM
                            NEW.last_operation_from_owner_account_id
                        OR other_to_owner IS DISTINCT FROM
                            NEW.last_operation_to_owner_account_id
                        OR other_transfer_id IS DISTINCT FROM
                            NEW.last_operation_transfer_id
                        OR other_occurred IS DISTINCT FROM
                            NEW.last_operation_occurred_at
                        OR other_entry_count IS DISTINCT FROM
                            NEW.last_operation_entry_count
                        OR other_bytes IS DISTINCT FROM
                            NEW.last_operation_bytes))
                OR moving_count
                    IS DISTINCT FROM NEW.last_operation_entry_count
                OR moving_bytes
                    IS DISTINCT FROM NEW.last_operation_bytes
                OR EXISTS (
                    SELECT 1
                    FROM app.account_quota_ledger_markers
                    WHERE account_id
                            = NEW.last_operation_from_owner_account_id
                        AND space_id = NEW.last_operation_space_id
                        AND marker_kind IN (
                            'space_release', 'transfer_out'
                        )
                )
                OR EXISTS (
                    SELECT 1
                    FROM app.account_quota_ledger_entries
                    WHERE account_id
                            = NEW.last_operation_from_owner_account_id
                        AND space_id = NEW.last_operation_space_id
                        AND ((entry_kind = 'item'
                                AND state = 'reserved')
                            OR (entry_kind = 'migration_copy'
                                AND state = 'held'))
                )
                OR EXISTS (
                    SELECT 1
                    FROM app.account_quota_ledger_entries
                    WHERE account_id
                            = NEW.last_operation_to_owner_account_id
                        AND space_id = NEW.last_operation_space_id
                )
                OR EXISTS (
                    SELECT 1
                    FROM app.account_quota_ledger_markers
                    WHERE account_id
                            = NEW.last_operation_to_owner_account_id
                        AND space_id = NEW.last_operation_space_id
                )
                OR EXISTS (
                    SELECT 1
                    FROM app.account_quota_ledger_entries AS moving
                    JOIN app.account_quota_ledger_entries AS held
                        ON held.account_id
                            = NEW.last_operation_to_owner_account_id
                        AND (held.entry_id IN (
                                moving.entry_id, moving.upload_id,
                                moving.reserve_operation_id
                            )
                            OR held.upload_id IN (
                                moving.entry_id, moving.upload_id,
                                moving.reserve_operation_id
                            )
                            OR held.reserve_operation_id IN (
                                moving.entry_id, moving.upload_id,
                                moving.reserve_operation_id
                            ))
                    WHERE moving.account_id
                            = NEW.last_operation_from_owner_account_id
                        AND moving.space_id
                            = NEW.last_operation_space_id
                        AND moving.entry_kind = 'item'
                        AND moving.state = 'used'
                )
                OR EXISTS (
                    SELECT 1
                    FROM app.account_quota_ledger_markers
                    WHERE account_id IN (
                            NEW.last_operation_from_owner_account_id,
                            NEW.last_operation_to_owner_account_id
                        )
                        AND transfer_id
                            = NEW.last_operation_transfer_id
                )
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSIF NEW.last_operation_kind = 'purge' THEN
            -- Exactly the eligible set: released entries past
            -- retention at the recorded instant, migration
            -- copies also past the 2592000 second start-history
            -- floor from held_at so purge cannot erase the rate
            -- window, and markers past retention. None eligible
            -- is the no-write NoChange outcome and never reaches
            -- this update.
            SELECT count(*) INTO eligible_entries
                FROM app.account_quota_ledger_entries
                WHERE account_id = NEW.account_id
                    AND state = 'released'
                    AND EXTRACT(EPOCH FROM (
                            NEW.last_operation_occurred_at
                            - released_at
                        )) >= NEW.terminal_retention_seconds
                    AND (entry_kind = 'item'
                        OR EXTRACT(EPOCH FROM (
                                NEW.last_operation_occurred_at
                                - held_at
                            )) >= 2592000);
            SELECT count(*) INTO eligible_markers
                FROM app.account_quota_ledger_markers
                WHERE account_id = NEW.account_id
                    AND EXTRACT(EPOCH FROM (
                            NEW.last_operation_occurred_at - at
                        )) >= NEW.terminal_retention_seconds;
            IF eligible_entries
                    IS DISTINCT FROM
                    NEW.last_operation_entries_purged
                OR eligible_markers
                    IS DISTINCT FROM
                    NEW.last_operation_markers_purged
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSIF NEW.last_operation_kind = 'close' THEN
            IF EXISTS (
                SELECT 1
                FROM app.account_quota_ledger_entries
                WHERE account_id = NEW.account_id
                    AND state IN ('reserved', 'used', 'held')
            ) THEN
                PERFORM app.guard_fail();
            END IF;
        ELSIF NEW.last_operation_kind = 'delete' THEN
            IF EXISTS (
                    SELECT 1
                    FROM app.account_quota_ledger_entries
                    WHERE account_id = NEW.account_id
                )
                OR EXISTS (
                    SELECT 1
                    FROM app.account_quota_ledger_markers
                    WHERE account_id = NEW.account_id
                )
            THEN
                PERFORM app.guard_fail();
            END IF;
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

COMMIT;
