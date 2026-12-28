-- DRAFT: immutable opaque package/object declaration before any byte writes.
-- docs/design-notes/postgres-schema-relay-upload-layout.md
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
        '7a1caaf3a5050de1c57778c7d2b5de335ed1b7dd4aa633c57d742773856df18a' THEN
        RAISE EXCEPTION 'duetvault relay upload layout preflight failed';
    END IF;
END;
$preflight$;

-- Operational limits provisioned by owner, no default/route. An operator
-- change applies only to new immutable declarations; app has SELECT only.
CREATE TABLE app.relay_upload_layout_limits (
    singleton boolean PRIMARY KEY CHECK (singleton),
    chunk_bytes bigint NOT NULL CHECK (chunk_bytes BETWEEN 1 AND 1048576),
    max_objects bigint NOT NULL CHECK (max_objects>0),
    max_parts bigint NOT NULL CHECK (max_parts>0),
    max_attempts bigint NOT NULL CHECK (max_attempts>=max_parts),
    object_metadata_bytes bigint NOT NULL CHECK (object_metadata_bytes>0),
    part_metadata_bytes bigint NOT NULL CHECK (part_metadata_bytes>0),
    attempt_metadata_bytes bigint NOT NULL CHECK (attempt_metadata_bytes>0)
);

CREATE TABLE app.relay_upload_packages (
    account_id uuid NOT NULL,
    transfer_id uuid NOT NULL,
    total_bytes bigint NOT NULL CHECK (total_bytes>0),
    object_count bigint NOT NULL CHECK (object_count>0),
    part_count bigint NOT NULL CHECK (part_count>=object_count),
    chunk_bytes bigint NOT NULL CHECK (chunk_bytes BETWEEN 1 AND 1048576),
    attempt_limit bigint NOT NULL CHECK (attempt_limit>=part_count),
    allocated_inodes bigint NOT NULL CHECK (allocated_inodes>0),
    -- Explicit space reserved for future durable egress history. Zero grants
    -- no egress capacity; policy/allowance is a separate later slice.
    egress_metadata_reserved_bytes bigint NOT NULL DEFAULT 0 CHECK (egress_metadata_reserved_bytes>=0),
    CONSTRAINT pk_relay_upload_packages PRIMARY KEY(account_id,transfer_id),
    CONSTRAINT fk_relay_upload_packages_storage FOREIGN KEY(account_id,transfer_id)
        REFERENCES app.relay_storage_reservations(account_id,transfer_id) ON DELETE RESTRICT
);

CREATE TABLE app.relay_upload_objects (
    account_id uuid NOT NULL,
    transfer_id uuid NOT NULL,
    object_id uuid NOT NULL CHECK (object_id<>'00000000-0000-0000-0000-000000000000'::uuid),
    kind text NOT NULL CHECK (kind IN ('key_package','ciphertext_file')),
    expected_bytes bigint NOT NULL CHECK (expected_bytes>0),
    expected_sha256 bytea NOT NULL CHECK (octet_length(expected_sha256)=32),
    ordinal bigint NOT NULL CHECK (ordinal>0),
    CONSTRAINT pk_relay_upload_objects PRIMARY KEY(account_id,transfer_id,object_id),
    CONSTRAINT uq_relay_upload_object_ordinal UNIQUE(account_id,transfer_id,ordinal),
    CONSTRAINT fk_relay_upload_objects_package FOREIGN KEY(account_id,transfer_id)
        REFERENCES app.relay_upload_packages(account_id,transfer_id) ON DELETE RESTRICT
);
CREATE UNIQUE INDEX uq_relay_upload_key_package ON app.relay_upload_objects(account_id,transfer_id)
    WHERE kind='key_package';

-- Exact total is copied from already validated 0023 transfer, never a new
-- package-size policy or meter allowance. Caller owns live PoP/phase/probe.
-- Serialize declaration under transfer -> meter -> reservation -> budget.
CREATE FUNCTION app.guard_relay_upload_packages() RETURNS trigger
    LANGUAGE plpgsql SET search_path = ''
AS $$
DECLARE
    expected_total numeric;
    transfer_channel text;
    transfer_phase text;
    meter_used numeric;
    storage_state text;
    allocation bigint;
    budget_exists boolean;
    configured record;
    required_allocation numeric;
BEGIN
    IF TG_OP<>'INSERT' OR pg_catalog.current_setting('transaction_isolation')<>'read committed' THEN
        PERFORM app.guard_fail();
    END IF;
    SELECT total_bytes,channel,phase INTO expected_total,transfer_channel,transfer_phase
        FROM app.account_vault_transfers WHERE account_id=NEW.account_id AND transfer_id=NEW.transfer_id FOR SHARE;
    SELECT used_bytes INTO meter_used FROM app.account_relay_admission_meters
        WHERE account_id=NEW.account_id AND transfer_id=NEW.transfer_id FOR SHARE;
    SELECT state,allocation_bytes INTO storage_state,allocation FROM app.relay_storage_reservations
        WHERE account_id=NEW.account_id AND transfer_id=NEW.transfer_id FOR SHARE;
    SELECT singleton INTO budget_exists FROM app.relay_storage_budget WHERE singleton FOR UPDATE;
    SELECT * INTO configured FROM app.relay_upload_layout_limits WHERE singleton;
    IF NOT FOUND OR budget_exists IS DISTINCT FROM true OR transfer_channel IS DISTINCT FROM 'store_and_forward'
        OR transfer_phase NOT IN ('paired','transferring') OR meter_used IS DISTINCT FROM 0
        OR storage_state IS DISTINCT FROM 'reserved' OR expected_total IS DISTINCT FROM NEW.total_bytes::numeric
        OR NEW.chunk_bytes IS DISTINCT FROM configured.chunk_bytes OR NEW.object_count>configured.max_objects
        OR NEW.part_count>configured.max_parts OR NEW.attempt_limit IS DISTINCT FROM configured.max_attempts
        OR NEW.allocated_inodes::numeric<NEW.part_count::numeric+2 THEN
        PERFORM app.guard_fail();
    END IF;
    -- Conservative physical + DB metadata reservation. This enforces an
    -- operational floor, not the domain ingress/retry calculation.
    required_allocation := NEW.total_bytes::numeric + NEW.chunk_bytes::numeric
        + NEW.object_count::numeric*configured.object_metadata_bytes
        + NEW.part_count::numeric*configured.part_metadata_bytes
        + NEW.attempt_limit::numeric*configured.attempt_metadata_bytes
        + NEW.egress_metadata_reserved_bytes::numeric;
    IF required_allocation>allocation THEN PERFORM app.guard_fail(); END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_relay_upload_packages_guard BEFORE INSERT OR UPDATE OR DELETE ON app.relay_upload_packages
    FOR EACH ROW EXECUTE FUNCTION app.guard_relay_upload_packages();

-- Children may only be declared in the same transaction creating parent.
-- Parent is immutable and app has no UPDATE/DELETE, so no row lock needed.
CREATE FUNCTION app.guard_relay_upload_objects() RETURNS trigger
    LANGUAGE plpgsql SET search_path = ''
AS $$
DECLARE parent_xmin pg_catalog.xid; parent_count bigint;
BEGIN
    IF TG_OP<>'INSERT' OR pg_catalog.current_setting('transaction_isolation')<>'read committed' THEN
        PERFORM app.guard_fail();
    END IF;
    SELECT xmin,object_count INTO parent_xmin,parent_count FROM app.relay_upload_packages
        WHERE account_id=NEW.account_id AND transfer_id=NEW.transfer_id;
    IF NOT FOUND OR parent_xmin IS DISTINCT FROM pg_catalog.pg_current_xact_id()::pg_catalog.xid
        OR NEW.ordinal>parent_count THEN
        PERFORM app.guard_fail();
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_relay_upload_objects_guard BEFORE INSERT OR UPDATE OR DELETE ON app.relay_upload_objects
    FOR EACH ROW EXECUTE FUNCTION app.guard_relay_upload_objects();

CREATE FUNCTION app.validate_relay_upload_layout() RETURNS trigger
    LANGUAGE plpgsql SET search_path = ''
AS $$
DECLARE
    parent_row app.relay_upload_packages%ROWTYPE;
    actual_total numeric;
    actual_objects bigint;
    actual_parts numeric;
    actual_keys bigint;
BEGIN
    SELECT * INTO parent_row FROM app.relay_upload_packages
        WHERE account_id=NEW.account_id AND transfer_id=NEW.transfer_id;
    IF NOT FOUND THEN PERFORM app.guard_fail(); END IF;
    SELECT COALESCE(sum(expected_bytes),0),count(*),
        COALESCE(sum(ceil(expected_bytes::numeric/parent_row.chunk_bytes)),0),
        count(*) FILTER(WHERE kind='key_package')
        INTO actual_total,actual_objects,actual_parts,actual_keys FROM app.relay_upload_objects
        WHERE account_id=NEW.account_id AND transfer_id=NEW.transfer_id;
    IF actual_total IS DISTINCT FROM parent_row.total_bytes::numeric
        OR actual_objects IS DISTINCT FROM parent_row.object_count
        OR actual_parts IS DISTINCT FROM parent_row.part_count::numeric OR actual_keys<>1 THEN
        PERFORM app.guard_fail();
    END IF;
    RETURN NULL;
END;
$$;
CREATE CONSTRAINT TRIGGER trg_relay_upload_packages_valid AFTER INSERT ON app.relay_upload_packages
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION app.validate_relay_upload_layout();
-- One deferred aggregate per immutable parent, not one per object. Unique
-- bounded ordinal + exact count means even SET CONSTRAINTS IMMEDIATE after
-- a valid declaration cannot permit another child afterwards. The same-xact
-- guard and lack of update/delete prohibit later modification.

REVOKE ALL ON app.relay_upload_layout_limits,app.relay_upload_packages,app.relay_upload_objects FROM PUBLIC;
REVOKE ALL ON FUNCTION app.guard_relay_upload_packages(),app.guard_relay_upload_objects(),app.validate_relay_upload_layout() FROM PUBLIC;
GRANT SELECT ON app.relay_upload_layout_limits TO duetvault_app;
GRANT SELECT,INSERT ON app.relay_upload_packages,app.relay_upload_objects TO duetvault_app;
COMMIT;
