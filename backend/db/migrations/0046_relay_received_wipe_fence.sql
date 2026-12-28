-- Vault transfer wipe cause and transactional destination fences.
-- docs/design-notes/postgres-schema-relay-cto02.md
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
        '712e80979bd01a19838208662cf9e4dfc131d8635cf1d37f7f6da9005fecdb22' THEN
        RAISE EXCEPTION 'duetvault relay wipe preflight failed';
    END IF;
END;
$preflight$;

-- Preserve historical rows; exact new cause values and no other widening.
ALTER TABLE app.account_device_directive_entries DROP CONSTRAINT ck_account_device_directive_entries_axes_matrix;
ALTER TABLE app.account_device_directive_entries ADD CONSTRAINT ck_account_device_directive_entries_axes_matrix CHECK (
        (
            kind = 'wipe_vault'
            AND space_id IS NULL
            AND item_id IS NULL
            AND source = 'device_registry'
            AND cause_code IN (
                'primary_revoked', 'former_primary_demoted'
            )
        )
        OR (
            kind = 'wipe_vault'
            AND space_id IS NULL
            AND item_id IS NULL
            AND source = 'vault_transfer'
            AND cause_code IN ('received_vault_destination_revoked', 'received_vault_transfer_cancelled', 'received_vault_transfer_expired')
        )
        OR (
            kind = 'clear_space_cache'
            AND space_id IS NOT NULL
            AND item_id IS NULL
            AND source = 'space_config'
            AND cause_code = 'cache_disabled'
        )
        OR (
            kind = 'clear_space_cache'
            AND space_id IS NOT NULL
            AND item_id IS NULL
            AND source = 'lifecycle'
            AND cause_code IN (
                'lifecycle_delete_requested',
                'lifecycle_account_closed_deleting_space',
                'lifecycle_space_recovered',
                'lifecycle_provider_deletion_started',
                'lifecycle_transfer_timed_out',
                'lifecycle_space_deleted',
                'lifecycle_transfer_committed',
                'lifecycle_account_closure_transfer_started',
                'lifecycle_space_expired_access_ceased',
                'lifecycle_security_lock_set',
                'lifecycle_cloud_lock_set',
                'lifecycle_member_departed'
            )
        )
        OR (
            kind = 'clear_item_cache'
            AND space_id IS NOT NULL
            AND item_id IS NOT NULL
            AND source = 'item_deletion'
            AND cause_code = 'deletion_requested'
        )
    );

-- Run before the original directive guard (alphabetical trigger order).
-- Registry -> transfer: the same lock order required for promotion. The
-- immutable operation reference proves that the directive belongs to this
-- exact terminal transition, not an earlier received row or caller assertion.
CREATE FUNCTION app.guard_vault_transfer_wipe_destination() RETURNS trigger LANGUAGE plpgsql SET search_path = '' AS $$
DECLARE primary_id uuid; transfer_row record; this_xid pg_catalog.xid; expected_cause text;
BEGIN
    IF NEW.source<>'vault_transfer' THEN RETURN NEW; END IF;
    IF pg_catalog.current_setting('transaction_isolation')<>'read committed' OR NEW.kind<>'wipe_vault' THEN PERFORM app.guard_fail(); END IF;
    SELECT primary_device_id INTO primary_id FROM app.account_device_registries WHERE account_id=NEW.account_id FOR SHARE;
    IF primary_id IS NULL OR primary_id=NEW.device_id THEN PERFORM app.guard_fail(); END IF;
    SELECT t.*,t.xmin AS transition_xmin,o.xmin AS operation_xmin INTO transfer_row
        FROM app.account_vault_transfer_operations o JOIN app.account_vault_transfers t USING(account_id,transfer_id)
        WHERE o.account_id=NEW.account_id AND o.operation_id=NEW.source_operation_uuid
          AND t.last_operation_id=o.operation_id AND t.generation=o.resulting_generation AND t.last_event_at=o.recorded_at AND t.last_operation_kind=o.kind
        FOR SHARE OF t;
    this_xid:=pg_catalog.pg_current_xact_id()::pg_catalog.xid;
    expected_cause:=CASE WHEN transfer_row.phase='invalidated' AND transfer_row.last_operation_kind='invalidate_destination_revoked' THEN 'received_vault_destination_revoked'
        WHEN transfer_row.phase='cancelled' AND transfer_row.last_operation_kind='cancel' AND transfer_row.promote_effectuated_at IS NULL THEN 'received_vault_transfer_cancelled'
        WHEN transfer_row.phase='expired' AND transfer_row.last_operation_kind='observe_time' AND transfer_row.promote_effectuated_at IS NULL THEN 'received_vault_transfer_expired' END;
    IF transfer_row.transfer_id IS NULL OR transfer_row.transition_xmin IS DISTINCT FROM this_xid OR transfer_row.operation_xmin IS DISTINCT FROM this_xid
        OR transfer_row.received_verified_at IS NULL OR transfer_row.received_bytes<>transfer_row.total_bytes
        OR NEW.device_id IS DISTINCT FROM transfer_row.destination_device_id OR NEW.device_id=transfer_row.source_device_id
        OR expected_cause IS NULL OR NEW.cause_code IS DISTINCT FROM expected_cause
        OR NEW.enqueued_at IS DISTINCT FROM transfer_row.last_event_at
        OR EXISTS(SELECT 1 FROM app.account_device_directive_entries d JOIN app.account_vault_transfer_operations o ON o.account_id=d.account_id AND o.operation_id=d.source_operation_uuid
            WHERE d.account_id=NEW.account_id AND d.source='vault_transfer' AND o.transfer_id=transfer_row.transfer_id) THEN PERFORM app.guard_fail(); END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_00_vault_transfer_wipe_destination BEFORE INSERT ON app.account_device_directive_entries FOR EACH ROW EXECUTE FUNCTION app.guard_vault_transfer_wipe_destination();
REVOKE ALL ON FUNCTION app.guard_vault_transfer_wipe_destination() FROM PUBLIC;

-- Required effects must be present at COMMIT, including the final registry
-- pointer (a later same-transaction promote cannot sneak past the insert).
-- This is intentionally only the received -> terminal edge; no pre-receipt
-- terminal operation can produce a wipe. Old records are not rewritten.
CREATE FUNCTION app.validate_required_vault_transfer_wipe() RETURNS trigger LANGUAGE plpgsql SET search_path = '' AS $$
DECLARE primary_id uuid; expected_cause text; matching bigint;
BEGIN
    SELECT primary_device_id INTO primary_id FROM app.account_device_registries WHERE account_id=NEW.account_id FOR SHARE;
    expected_cause:=CASE NEW.phase WHEN 'cancelled' THEN 'received_vault_transfer_cancelled' WHEN 'expired' THEN 'received_vault_transfer_expired' WHEN 'invalidated' THEN 'received_vault_destination_revoked' END;
    SELECT count(*) INTO matching FROM app.account_device_directive_entries d JOIN app.account_vault_transfer_operations o ON o.account_id=d.account_id AND o.operation_id=d.source_operation_uuid
        WHERE d.account_id=NEW.account_id AND o.transfer_id=NEW.transfer_id AND d.kind='wipe_vault' AND d.source='vault_transfer'
          AND d.source_operation_uuid=NEW.last_operation_id AND d.device_id=NEW.destination_device_id AND d.cause_code=expected_cause
          AND d.enqueued_at=NEW.last_event_at AND d.xmin=pg_catalog.pg_current_xact_id()::pg_catalog.xid;
    IF primary_id IS NULL OR primary_id=NEW.destination_device_id OR matching<>1 THEN PERFORM app.guard_fail(); END IF;
    RETURN NULL;
END;
$$;
CREATE CONSTRAINT TRIGGER trg_required_vault_transfer_wipe AFTER UPDATE ON app.account_vault_transfers DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
    WHEN (OLD.phase IN ('received_verified','promote_pending') AND NEW.phase IN ('cancelled','expired','invalidated')) EXECUTE FUNCTION app.validate_required_vault_transfer_wipe();
REVOKE ALL ON FUNCTION app.validate_required_vault_transfer_wipe() FROM PUBLIC;
COMMIT;
