-- Membership operation immutable target axes for durable join/leave/revoke.
-- docs/design-notes/dev-space-http.md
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
        'adaa4e9f68dd1cdb9954930623ed4ec180687e43e8cc9c588e7ce93471b4ce55' THEN
        RAISE EXCEPTION 'duetvault membership operation refs preflight failed';
    END IF;
END;
$preflight$;

-- Keep the generic ledgers unchanged. Each new membership operation records
-- its exact target and the same-transaction lifecycle operation, enabling
-- validated domain rehydration without reconstructing missing old axes.
CREATE TABLE app.space_membership_operation_refs (
    account_id uuid NOT NULL,
    operation_id uuid NOT NULL,
    space_id uuid NOT NULL,
    member_account_id uuid NOT NULL,
    lifecycle_operation_id uuid NOT NULL,
    kind text NOT NULL CHECK (kind IN ('join','leave','revoke')),
    PRIMARY KEY (account_id,operation_id),
    UNIQUE (space_id,lifecycle_operation_id),
    FOREIGN KEY (account_id,operation_id) REFERENCES app.account_operation_ledger_entries(account_id,operation_id),
    FOREIGN KEY (space_id,lifecycle_operation_id) REFERENCES app.space_operation_ledger_entries(space_id,operation_id),
    FOREIGN KEY (member_account_id) REFERENCES app.accounts(account_id)
);
CREATE FUNCTION app.guard_membership_operation_ref() RETURNS trigger LANGUAGE plpgsql SET search_path = '' AS $$
DECLARE m record; l record; a record; sl record; xid_now pg_catalog.xid;
BEGIN
    IF TG_OP<>'INSERT' THEN PERFORM app.guard_fail(); END IF;
    xid_now:=pg_catalog.pg_current_xact_id()::pg_catalog.xid;
    SELECT *,xmin AS written_xid INTO m FROM app.space_memberships WHERE space_id=NEW.space_id FOR SHARE;
    SELECT *,xmin AS written_xid INTO l FROM app.space_lifecycles WHERE space_id=NEW.space_id FOR SHARE;
    SELECT *,xmin AS written_xid INTO a FROM app.account_operation_ledger_entries WHERE account_id=NEW.account_id AND operation_id=NEW.operation_id;
    SELECT *,xmin AS written_xid INTO sl FROM app.space_operation_ledger_entries WHERE space_id=NEW.space_id AND operation_id=NEW.lifecycle_operation_id;
    IF m.written_xid IS DISTINCT FROM xid_now OR l.written_xid IS DISTINCT FROM xid_now OR a.written_xid IS DISTINCT FROM xid_now OR sl.written_xid IS DISTINCT FROM xid_now
        OR m.last_operation_id IS DISTINCT FROM NEW.operation_id OR m.last_operation_kind IS DISTINCT FROM NEW.kind OR m.last_operation_member_account_id IS DISTINCT FROM NEW.member_account_id
        OR l.last_operation_id IS DISTINCT FROM NEW.lifecycle_operation_id OR l.last_param_member_account_id IS DISTINCT FROM NEW.member_account_id
        OR a.family IS DISTINCT FROM 'membership' OR a.kind IS DISTINCT FROM NEW.kind OR a.resulting_generation IS DISTINCT FROM m.generation
        OR sl.family IS DISTINCT FROM 'lifecycle' OR sl.resulting_generation IS DISTINCT FROM l.generation
        OR (NEW.kind='join' AND (NEW.account_id IS DISTINCT FROM NEW.member_account_id OR a.outcome IS DISTINCT FROM 'joined' OR sl.kind IS DISTINCT FROM 'member_joined' OR l.last_operation_kind IS DISTINCT FROM 'member_joined'))
        OR (NEW.kind='leave' AND (NEW.account_id IS DISTINCT FROM NEW.member_account_id OR a.outcome IS DISTINCT FROM 'left' OR sl.kind IS DISTINCT FROM 'member_departed' OR l.last_operation_kind IS DISTINCT FROM 'member_departed'))
        OR (NEW.kind='revoke' AND (NEW.account_id IS DISTINCT FROM m.last_operation_owner_account_id OR a.outcome IS DISTINCT FROM 'revoked' OR sl.kind IS DISTINCT FROM 'member_departed' OR l.last_operation_kind IS DISTINCT FROM 'member_departed')) THEN PERFORM app.guard_fail(); END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_membership_operation_ref_guard BEFORE INSERT OR UPDATE OR DELETE ON app.space_membership_operation_refs FOR EACH ROW EXECUTE FUNCTION app.guard_membership_operation_ref();
REVOKE ALL ON FUNCTION app.guard_membership_operation_ref() FROM PUBLIC;
REVOKE ALL ON TABLE app.space_membership_operation_refs FROM PUBLIC;
GRANT SELECT,INSERT ON app.space_membership_operation_refs TO duetvault_app;
-- Exact Space target of newly recorded account creation operations. Old
-- generic ledger entries are not reverse-engineered from opaque digests.
CREATE TABLE app.space_creation_operation_refs (
    account_id uuid NOT NULL,
    operation_id uuid NOT NULL,
    space_id uuid NOT NULL UNIQUE,
    PRIMARY KEY (account_id,operation_id),
    FOREIGN KEY (account_id,operation_id) REFERENCES app.account_operation_ledger_entries(account_id,operation_id),
    FOREIGN KEY (space_id) REFERENCES app.spaces(space_id)
);
CREATE FUNCTION app.guard_space_creation_operation_ref() RETURNS trigger LANGUAGE plpgsql SET search_path = '' AS $$
DECLARE s record; a record; xid_now pg_catalog.xid;
BEGIN
    IF TG_OP<>'INSERT' THEN PERFORM app.guard_fail(); END IF;
    xid_now:=pg_catalog.pg_current_xact_id()::pg_catalog.xid;
    SELECT *,xmin AS written_xid INTO s FROM app.spaces WHERE space_id=NEW.space_id FOR SHARE;
    SELECT *,xmin AS written_xid INTO a FROM app.account_operation_ledger_entries WHERE account_id=NEW.account_id AND operation_id=NEW.operation_id;
    IF s.written_xid IS DISTINCT FROM xid_now OR a.written_xid IS DISTINCT FROM xid_now
        OR s.owner_account_id IS DISTINCT FROM NEW.account_id OR s.generation IS DISTINCT FROM 1
        OR a.family IS DISTINCT FROM 'space_creation' OR a.kind IS DISTINCT FROM 'create' OR a.outcome IS DISTINCT FROM 'created'
        OR a.resulting_generation IS NOT NULL THEN PERFORM app.guard_fail(); END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_space_creation_operation_ref_guard BEFORE INSERT OR UPDATE OR DELETE ON app.space_creation_operation_refs FOR EACH ROW EXECUTE FUNCTION app.guard_space_creation_operation_ref();
REVOKE ALL ON FUNCTION app.guard_space_creation_operation_ref() FROM PUBLIC;
REVOKE ALL ON TABLE app.space_creation_operation_refs FROM PUBLIC;
GRANT SELECT,INSERT ON app.space_creation_operation_refs TO duetvault_app;
COMMIT;
