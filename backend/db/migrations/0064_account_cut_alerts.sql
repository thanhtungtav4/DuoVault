-- Durable account cut reconciliation diagnostics; no success authority.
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
        '491742feb281f3933a01974a3a6a10ee131bb34a83215239d136883f413e10dd' THEN
        RAISE EXCEPTION 'duetvault account cut alert preflight failed';
    END IF;
END;
$preflight$;

CREATE TABLE app.account_ticket_cut_alerts (
    account_id uuid NOT NULL,
    source_kind text NOT NULL,
    source_operation_id uuid NOT NULL,
    reason text NOT NULL,
    disposition text NOT NULL,
    observed_at timestamptz NOT NULL,
    -- Preserve initial drain evidence and a later terminal quarantine.
    PRIMARY KEY(account_id,source_kind,source_operation_id,disposition),
    FOREIGN KEY(account_id,source_kind,source_operation_id)
        REFERENCES app.account_ticket_cut_obligations(account_id,source_kind,source_operation_id),
    CHECK ((reason IN ('history_too_large','unsupported_history') AND disposition='drain')
         OR (reason IN ('invalid_domain_record','manual_review') AND disposition='quarantine'))
);
CREATE FUNCTION app.guard_account_ticket_cut_alert() RETURNS trigger
LANGUAGE plpgsql SET search_path='' AS $$
DECLARE o record;
BEGIN
    IF TG_OP<>'INSERT' THEN PERFORM app.guard_fail(); END IF;
    PERFORM 1 FROM app.account_device_registries WHERE account_id=NEW.account_id FOR UPDATE;
    IF NOT FOUND THEN PERFORM app.guard_fail(); END IF;
    PERFORM 1 FROM app.account_locks WHERE account_id=NEW.account_id FOR SHARE;
    IF NOT FOUND THEN PERFORM app.guard_fail(); END IF;
    PERFORM 1 FROM app.account_closures WHERE account_id=NEW.account_id FOR SHARE;
    IF NOT FOUND THEN PERFORM app.guard_fail(); END IF;
    PERFORM 1 FROM app.account_access_tickets WHERE account_id=NEW.account_id FOR UPDATE;
    SELECT o0.*,o0.xmin AS source_xmin INTO o FROM app.account_ticket_cut_obligations o0
        WHERE (o0.account_id,o0.source_kind,o0.source_operation_id)
            =(NEW.account_id,NEW.source_kind,NEW.source_operation_id);
    IF NOT FOUND OR EXISTS(SELECT 1 FROM app.account_ticket_cut_expiry_receipts r
        WHERE (r.account_id,r.source_kind,r.source_operation_id)
            =(NEW.account_id,NEW.source_kind,NEW.source_operation_id)) THEN PERFORM app.guard_fail(); END IF;
    -- Two data-dependent diagnostic predicates are independently checked
    -- under the same locked journal. Domain-invalid is a quarantine
    -- assertion, never completion evidence. An unclassified worker fault
    -- may quarantine only an already committed source, not swallow a
    -- native transaction's generic failure.
    IF NEW.reason='history_too_large' AND NOT (
        EXISTS(SELECT 1 FROM app.account_access_ticket_entries WHERE account_id=NEW.account_id OFFSET 4096 LIMIT 1)
        OR EXISTS(SELECT 1 FROM app.account_access_ticket_revocation_marks WHERE account_id=NEW.account_id OFFSET 4096 LIMIT 1)
        OR EXISTS(SELECT 1 FROM app.account_access_ticket_mark_charges WHERE account_id=NEW.account_id OFFSET 4096 LIMIT 1)
        OR EXISTS(SELECT 1 FROM app.account_access_ticket_mark_served WHERE account_id=NEW.account_id OFFSET 4096 LIMIT 1)
    ) THEN PERFORM app.guard_fail(); END IF;
    IF NEW.reason='unsupported_history' AND NOT EXISTS(
        SELECT 1 FROM app.account_access_ticket_entries WHERE account_id=NEW.account_id AND operation_kind<>'read'
    ) THEN PERFORM app.guard_fail(); END IF;
    IF NEW.reason='manual_review' AND o.source_xmin=pg_current_xact_id()::xid
        THEN PERFORM app.guard_fail(); END IF;
    NEW.observed_at:=date_trunc('second',clock_timestamp());
    IF NEW.observed_at<o.observed_at THEN PERFORM app.guard_fail(); END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_account_ticket_cut_alert BEFORE INSERT OR UPDATE OR DELETE ON app.account_ticket_cut_alerts
    FOR EACH ROW EXECUTE FUNCTION app.guard_account_ticket_cut_alert();
REVOKE ALL ON TABLE app.account_ticket_cut_alerts FROM PUBLIC;
GRANT SELECT,INSERT ON TABLE app.account_ticket_cut_alerts TO duetvault_app;
-- A quarantined source is denied until a separately reviewed
-- resolution protocol exists. Even real expiry cannot silently turn an
-- unknown diagnostic into completion. Serialize with alert insertion.
CREATE FUNCTION app.guard_account_ticket_cut_quarantine_receipt() RETURNS trigger
LANGUAGE plpgsql SET search_path='' AS $$
BEGIN
    PERFORM 1 FROM app.account_device_registries WHERE account_id=NEW.account_id FOR UPDATE;
    IF EXISTS(SELECT 1 FROM app.account_ticket_cut_alerts a
        WHERE (a.account_id,a.source_kind,a.source_operation_id)
            =(NEW.account_id,NEW.source_kind,NEW.source_operation_id)
            AND a.disposition='quarantine') THEN PERFORM app.guard_fail(); END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_account_ticket_cut_quarantine_receipt BEFORE INSERT ON app.account_ticket_cut_expiry_receipts
    FOR EACH ROW EXECUTE FUNCTION app.guard_account_ticket_cut_quarantine_receipt();
REVOKE ALL ON FUNCTION app.guard_account_ticket_cut_alert(),app.guard_account_ticket_cut_quarantine_receipt() FROM PUBLIC;
COMMIT;
