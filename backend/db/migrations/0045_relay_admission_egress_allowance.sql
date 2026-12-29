-- Dev relay allowance creation: app INSERT only in the admission transaction.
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
        'c9bf8e45e4303843dd3ef5cd7060af4a92139461a2e1f9488cb9ecfdfaf608b9' THEN
        RAISE EXCEPTION 'duetvault relay allowance preflight failed';
    END IF;
END;
$preflight$;

-- CTO-approved grant is narrowly scoped. Owner's existing migration/fixture
-- ability is unchanged; app may insert only when it created all admission
-- rows in this very transaction. Permissions never authorize caller-selected
-- policy. Current transaction identity is not a request value.
CREATE OR REPLACE FUNCTION app.guard_relay_egress_allowance() RETURNS trigger LANGUAGE plpgsql SET search_path = ''
AS $$
DECLARE package_bytes bigint; parts bigint; metadata_reserved bigint; metadata_unit bigint;
    package_xmin pg_catalog.xid; reservation_xmin pg_catalog.xid; admission_xmin pg_catalog.xid;
    meter_xmin pg_catalog.xid; reservation_state text; holder uuid; used bigint;
    now_phase text; this_xid pg_catalog.xid;
BEGIN
    IF TG_OP<>'INSERT' OR pg_catalog.current_setting('transaction_isolation')<>'read committed' OR NEW.limit_bytes<=0 OR NEW.max_reader_lease_secs<=0 THEN PERFORM app.guard_fail(); END IF;
    -- Follow transfer -> admission head -> meter -> reservation -> package.
    SELECT phase INTO now_phase FROM app.account_vault_transfers WHERE account_id=NEW.account_id AND transfer_id=NEW.transfer_id AND channel='store_and_forward' FOR SHARE;
    SELECT active_store_forward_transfer_id INTO holder FROM app.account_relay_admission_ledgers WHERE account_id=NEW.account_id FOR SHARE;
    SELECT m.xmin,m.used_bytes INTO meter_xmin,used FROM app.account_relay_admission_meters m WHERE m.account_id=NEW.account_id AND m.transfer_id=NEW.transfer_id FOR SHARE;
    SELECT r.xmin,r.state INTO reservation_xmin,reservation_state FROM app.relay_storage_reservations r WHERE r.account_id=NEW.account_id AND r.transfer_id=NEW.transfer_id FOR SHARE;
    SELECT p.xmin,p.total_bytes,p.part_count,p.egress_metadata_reserved_bytes,p.egress_request_metadata_bytes INTO package_xmin,package_bytes,parts,metadata_reserved,metadata_unit
        FROM app.relay_upload_packages p WHERE p.account_id=NEW.account_id AND p.transfer_id=NEW.transfer_id;
    IF NOT FOUND OR reservation_state IS DISTINCT FROM 'reserved' OR holder IS DISTINCT FROM NEW.transfer_id OR meter_xmin IS NULL
        OR metadata_unit IS NULL OR NEW.request_metadata_bytes IS DISTINCT FROM metadata_unit
        OR NEW.limit_bytes::numeric IS DISTINCT FROM 2*package_bytes::numeric+16777216
        OR NEW.max_requests::numeric IS DISTINCT FROM 2*parts::numeric+16
        OR NEW.max_reader_lease_secs<>60
        OR NEW.max_requests::numeric*NEW.request_metadata_bytes>metadata_reserved THEN PERFORM app.guard_fail(); END IF;
    IF current_user='duetvault_app' THEN
        this_xid:=pg_catalog.pg_current_xact_id()::pg_catalog.xid;
        SELECT a.xmin INTO admission_xmin FROM app.account_relay_admissions a WHERE a.account_id=NEW.account_id AND a.transfer_id=NEW.transfer_id;
        IF now_phase NOT IN ('paired','transferring') OR used IS DISTINCT FROM 0
            OR admission_xmin IS DISTINCT FROM this_xid OR meter_xmin IS DISTINCT FROM this_xid
            OR reservation_xmin IS DISTINCT FROM this_xid OR package_xmin IS DISTINCT FROM this_xid THEN PERFORM app.guard_fail(); END IF;
    END IF;
    RETURN NEW;
END;
$$;
GRANT INSERT ON app.relay_egress_allowances TO duetvault_app;
COMMIT;
