-- Typed account-source revocation mark fingerprint.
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
        '10fb59fbe2436884619dfbc902f29c461f8c20bf23c3637a14bdc12f6266a964' THEN
        RAISE EXCEPTION 'duetvault account cut fence preflight failed';
    END IF;
END;
$preflight$;

-- Keep the five space axes intact for historic rows (including old
-- account/unlock fingerprints). A new account mark instead records the
-- exact typed source and immutable cutoff, never a fabricated SpaceFence.
ALTER TABLE app.account_access_ticket_revocation_marks
    ALTER COLUMN fence_epoch DROP NOT NULL,
    ALTER COLUMN fence_policy_version DROP NOT NULL,
    ALTER COLUMN fence_membership_version DROP NOT NULL,
    ALTER COLUMN fence_manifest_version DROP NOT NULL,
    ALTER COLUMN fence_state_version DROP NOT NULL,
    ADD COLUMN account_cut_source_kind text,
    ADD COLUMN account_cut_source_operation_id uuid,
    ADD COLUMN account_cut_source_generation bigint,
    ADD COLUMN account_cut_lock_epoch bigint,
    ADD COLUMN account_cut_sequence bigint,
    DROP CONSTRAINT ck_account_access_ticket_revocation_marks_bounds,
    ADD CONSTRAINT ck_account_ticket_typed_mark_fence CHECK ((
        sequence BETWEEN 1 AND 1000000000
        AND (
            (num_nonnulls(account_cut_source_kind,account_cut_source_operation_id,
              account_cut_source_generation,account_cut_lock_epoch,account_cut_sequence)=0
             AND fence_epoch BETWEEN 1 AND 4294967295
             AND fence_policy_version BETWEEN 1 AND 1000000000
             AND fence_membership_version BETWEEN 1 AND 1000000000
             AND fence_manifest_version BETWEEN 1 AND 1000000000
             AND fence_state_version BETWEEN 1 AND 1000000000)
            OR
            (num_nonnulls(fence_epoch,fence_policy_version,fence_membership_version,
                          fence_manifest_version,fence_state_version)=0
             AND account_cut_source_operation_id=operation_id
             AND account_cut_source_generation BETWEEN 2 AND 1000000000
             AND account_cut_sequence BETWEEN 0 AND 999999999
             AND sequence=account_cut_sequence+1
             AND ((account_cut_source_kind='lock'
                   AND account_cut_lock_epoch BETWEEN 1 AND 1000000000
                   AND ((scope_kind='account' AND account_cut_lock_epoch%2=1)
                     OR (scope_kind='account_unlock' AND account_cut_lock_epoch%2=0)))
               OR (account_cut_source_kind='closure' AND scope_kind='account'
                   AND account_cut_source_generation=2 AND account_cut_lock_epoch IS NULL)))
        )) IS TRUE),
    ADD CONSTRAINT fk_account_ticket_typed_mark_source
      FOREIGN KEY(account_id,account_cut_source_kind,account_cut_source_operation_id)
      REFERENCES app.account_ticket_cut_obligations(account_id,source_kind,source_operation_id),
    ADD CONSTRAINT uq_account_ticket_typed_mark_source
      UNIQUE(account_id,account_cut_source_kind,account_cut_source_operation_id);

-- Keep the existing mark guard and its head/clock checks. New account
-- marks need same-transaction source evidence; later receipt processing
-- cannot create a mark, move cutoff or reinterpret old counters.
CREATE FUNCTION app.guard_account_ticket_typed_mark() RETURNS trigger
LANGUAGE plpgsql SET search_path='' AS $$
BEGIN
    IF TG_OP<>'INSERT' THEN PERFORM app.guard_fail(); END IF;
    IF NEW.scope_kind IN ('account','account_unlock') THEN
        IF NEW.account_cut_source_kind IS NULL OR NOT EXISTS (
            SELECT 1 FROM app.account_ticket_cut_obligations o
            JOIN app.space_fixture_account_read_cuts c
              USING(account_id,source_kind,source_operation_id)
            WHERE o.account_id=NEW.account_id AND o.source_kind=NEW.account_cut_source_kind
              AND o.source_operation_id=NEW.account_cut_source_operation_id
              AND o.mark_kind=NEW.scope_kind
              AND o.source_generation=NEW.account_cut_source_generation
              AND o.lock_epoch IS NOT DISTINCT FROM NEW.account_cut_lock_epoch
              AND o.cutoff_sequence=NEW.account_cut_sequence
              AND c.recorded_at=NEW.recorded_at
              AND o.xmin=pg_current_xact_id()::xid
              AND c.xmin=pg_current_xact_id()::xid
        ) THEN PERFORM app.guard_fail(); END IF;
    ELSIF NEW.account_cut_source_kind IS NOT NULL THEN PERFORM app.guard_fail();
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_account_ticket_typed_mark BEFORE INSERT ON app.account_access_ticket_revocation_marks
    FOR EACH ROW EXECUTE FUNCTION app.guard_account_ticket_typed_mark();
REVOKE ALL ON FUNCTION app.guard_account_ticket_typed_mark() FROM PUBLIC;
COMMIT;
