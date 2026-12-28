-- Exact pending-confirmation clock and terminal outcomes, CTO-SLOT-01.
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
        '2ee26cbf49728bd1783c9e378dc90d9afe55a933977bed808a541a06b8fe0321' THEN
        RAISE EXCEPTION 'duetvault pending invite clock preflight failed';
    END IF;
END;
$preflight$;

-- Existing rows remain unchanged. For a historical still-pending row its
-- updated_at is exactly the consumption timestamp (the old guard allows no
-- interim updates). Historical terminal consumption time is not inferred.
ALTER TABLE app.space_invites ADD COLUMN consumed_at timestamptz;
ALTER TABLE app.space_invites ADD CONSTRAINT ck_space_invites_consumed_at CHECK (
    consumed_at IS NULL OR (state='consumed' AND consumed_at>=created_at AND consumed_at<expires_at)
);
ALTER TABLE app.space_invites DROP CONSTRAINT ck_space_invites_join_outcome;
ALTER TABLE app.space_invites ADD CONSTRAINT ck_space_invites_join_outcome CHECK (
    join_outcome IS NULL OR join_outcome IN ('pending','accepted','rejected','verification_failed','withdrawn','expired')
);
CREATE UNIQUE INDEX uq_space_invites_one_pending_per_space ON app.space_invites(space_id)
    WHERE state='consumed' AND join_outcome='pending';
-- Previous exact transition body retained, only extend terminal vocabulary.
CREATE OR REPLACE FUNCTION app.guard_space_invites() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    current_owner uuid;
BEGIN
    IF TG_OP = 'DELETE' THEN
        PERFORM app.guard_fail();
    ELSIF TG_OP = 'INSERT' THEN
        IF NEW.generation <> 1 OR NEW.state <> 'active'
            OR NEW.code_digest IS NULL
            OR NEW.consumed_by_account_id IS NOT NULL
            OR NEW.join_attempt_id IS NOT NULL
            OR NEW.join_outcome IS NOT NULL
            OR NEW.updated_at <> NEW.created_at
            OR NEW.created_at > clock_timestamp() + interval '60 seconds'
            OR NEW.created_at < clock_timestamp() - interval '300 seconds'
        THEN
            PERFORM app.guard_fail();
        END IF;
        -- An active invite's owner is the space's current owner.
        SELECT owner_account_id INTO current_owner FROM app.spaces
            WHERE space_id = NEW.space_id FOR SHARE;
        IF current_owner IS NULL OR NEW.owner_account_id <> current_owner THEN
            PERFORM app.guard_fail();
        END IF;
    ELSE
        IF NEW.invite_id <> OLD.invite_id
            OR NEW.space_id <> OLD.space_id
            OR NEW.owner_account_id <> OLD.owner_account_id
            OR NEW.created_at <> OLD.created_at
            OR NEW.expires_at <> OLD.expires_at
            OR NEW.generation <> OLD.generation + 1
            OR NEW.code_digest IS NOT NULL
            OR NEW.updated_at < OLD.updated_at
            OR NEW.updated_at > clock_timestamp() + interval '60 seconds'
            OR NEW.updated_at < clock_timestamp() - interval '300 seconds'
        THEN
            PERFORM app.guard_fail();
        END IF;
        IF OLD.state = 'active' THEN
            -- Consumption enters as pending; other terminals carry
            -- no consumed triple (also a CHECK). No active->active.
            IF NEW.state NOT IN ('consumed', 'cancelled', 'superseded', 'expired')
                OR (NEW.state = 'consumed' AND NEW.join_outcome <> 'pending')
                OR (NEW.state = 'consumed'
                    AND NEW.updated_at >= OLD.expires_at)
                OR (NEW.state = 'expired'
                    AND NEW.updated_at < OLD.expires_at)
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSIF OLD.state = 'consumed' AND OLD.join_outcome = 'pending' THEN
            -- The one post-terminal update: record the final join
            -- outcome once. Identity and consumed triple frozen.
            IF NEW.state <> 'consumed'
                OR NEW.consumed_by_account_id <> OLD.consumed_by_account_id
                OR NEW.join_attempt_id <> OLD.join_attempt_id
                OR NEW.join_outcome NOT IN
                    ('accepted', 'rejected', 'verification_failed', 'withdrawn', 'expired')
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

-- Runs after the original guard. Lock-wait time is included because a
-- BEFORE UPDATE trigger runs after PostgreSQL acquires the row lock. Use
-- server DB seconds (domain UnixSeconds), never caller timestamps, for new
-- consumption and pending completion. No transition at/after deadline except
-- expiry; no terminal-to-pending. An old pending row's consumption axis is
-- its exact previous updated_at, not a new timestamp.
CREATE FUNCTION app.guard_space_invite_pending_clock() RETURNS trigger LANGUAGE plpgsql SET search_path = '' AS $$
DECLARE observed timestamptz; consumed timestamptz;
BEGIN
    observed:=pg_catalog.date_trunc('second',pg_catalog.clock_timestamp());
    IF TG_OP='INSERT' THEN
        IF NEW.consumed_at IS NOT NULL OR EXISTS (SELECT 1 FROM app.space_invites i WHERE i.space_id=NEW.space_id AND i.state='consumed' AND i.join_outcome='pending') THEN PERFORM app.guard_fail(); END IF;
        RETURN NEW;
    END IF;
    IF OLD.state='active' THEN
        IF NEW.consumed_at IS NOT NULL OR observed<OLD.created_at OR observed<OLD.updated_at THEN PERFORM app.guard_fail(); END IF;
        IF NEW.state='consumed' THEN
            IF observed>=OLD.expires_at THEN PERFORM app.guard_fail(); END IF;
            NEW.consumed_at:=observed;
            NEW.updated_at:=observed;
        ELSIF NEW.state='expired' AND observed<OLD.expires_at THEN
            PERFORM app.guard_fail();
        ELSIF NEW.state IN ('cancelled','superseded') AND observed>=OLD.expires_at THEN
            PERFORM app.guard_fail();
        END IF;
    ELSIF OLD.state='consumed' AND OLD.join_outcome='pending' THEN
        consumed:=COALESCE(OLD.consumed_at,OLD.updated_at);
        IF (NEW.consumed_at IS DISTINCT FROM OLD.consumed_at AND NEW.consumed_at IS DISTINCT FROM consumed)
            OR observed<consumed OR observed<OLD.updated_at OR consumed<OLD.created_at OR consumed>=OLD.expires_at
            OR ((observed>=consumed+interval '259200 seconds') IS DISTINCT FROM (NEW.join_outcome='expired')) THEN PERFORM app.guard_fail(); END IF;
        NEW.consumed_at:=consumed;
        NEW.updated_at:=observed;
    ELSE
        PERFORM app.guard_fail();
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_space_invites_pending_clock BEFORE INSERT OR UPDATE ON app.space_invites FOR EACH ROW EXECUTE FUNCTION app.guard_space_invite_pending_clock();
REVOKE ALL ON FUNCTION app.guard_space_invite_pending_clock() FROM PUBLIC;
COMMIT;
