-- Dev/native fixture: a live departure pauses FromJoin, an elapsed one
-- preserves the effective deadline until the existing extension protocol.
-- Legacy departures without a trustworthy old origin remain fail-closed.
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
        '5d81d9823a993282a2a178da1226b112d2efba87501a5b00b326992394a911c5' THEN
        RAISE EXCEPTION 'duetvault from join rejoin preflight failed';
    END IF;
END;
$preflight$;

ALTER TABLE app.space_memberships
    ADD COLUMN fixture_departure_expiry_known boolean NOT NULL DEFAULT false,
    ADD COLUMN fixture_departure_expiry_deadline timestamptz,
    ADD CONSTRAINT ck_membership_fixture_departure_expiry CHECK (
        (NOT fixture_departure_expiry_known OR last_departure_account_id IS NOT NULL)
        AND (fixture_departure_expiry_deadline IS NULL OR fixture_departure_expiry_known));

CREATE OR REPLACE FUNCTION app.space_fixture_expiry_deadline(p_space uuid)
RETURNS TABLE(known boolean,deadline timestamptz,behavior text,extension_operation_id uuid)
LANGUAGE sql STABLE SET search_path='' AS $$
 SELECT
   CASE
     -- A deadline proven elapsed must not become live if the DB clock
     -- moves backward. Keep the exact deadline, but deny authority until
     -- the clock catches up; a later real extension supersedes the latch.
     WHEN m.fixture_departure_expiry_deadline IS NOT NULL
          AND (x.operation_id IS NULL OR m.fixture_departure_expiry_deadline>=x.new_deadline)
          AND pg_catalog.statement_timestamp()<m.fixture_departure_expiry_deadline THEN false
     WHEN x.operation_id IS NOT NULL THEN c.expiry_duration_secs IS NOT NULL AND c.expiry_behavior='cease_access'
     WHEN c.expiry_duration_secs IS NULL THEN c.expiry_start IS NULL AND c.expiry_behavior IS NULL
     WHEN c.expiry_start='from_creation' AND c.expiry_duration_secs>0 THEN true
     WHEN c.expiry_start='from_join' AND c.expiry_duration_secs>0 THEN
         m.last_departure_account_id IS NULL OR m.fixture_departure_expiry_known
     ELSE false
   END AS known,
   CASE
     WHEN x.operation_id IS NOT NULL THEN x.new_deadline
     WHEN c.expiry_duration_secs IS NULL THEN NULL
     WHEN c.expiry_start='from_creation' THEN c.created_at+make_interval(secs=>c.expiry_duration_secs::double precision)
     WHEN c.expiry_start='from_join' AND (m.last_departure_account_id IS NULL OR m.fixture_departure_expiry_known) THEN
         COALESCE(m.fixture_departure_expiry_deadline,m.current_joined_at+make_interval(secs=>c.expiry_duration_secs::double precision))
     ELSE NULL
   END AS deadline,
   c.expiry_behavior,
   x.operation_id
 FROM app.space_configurations c JOIN app.space_memberships m USING(space_id)
 LEFT JOIN LATERAL (
     SELECT e.operation_id,e.new_deadline FROM app.space_fixture_expiry_extensions e
     WHERE e.space_id=c.space_id ORDER BY e.lifecycle_generation DESC LIMIT 1
 ) x ON true
 WHERE c.space_id=p_space
$$;

-- All three departure writers pass through this derived field. The caller
-- cannot write the latch, clear it, or supply a historical join instant. Use
-- the canonical Space lock and DB clock (conservatively retain at a boundary
-- crossed while waiting); defensive departure itself is still allowed.
CREATE FUNCTION app.guard_fixture_departure_expiry() RETURNS trigger
LANGUAGE plpgsql SET search_path='' AS $$
DECLARE effective record; origin text; observed timestamptz; expired boolean;
BEGIN
    IF TG_OP='INSERT' THEN
        IF NEW.fixture_departure_expiry_known OR NEW.fixture_departure_expiry_deadline IS NOT NULL THEN PERFORM app.guard_fail(); END IF;
        RETURN NEW;
    END IF;
    IF NEW.fixture_departure_expiry_known IS DISTINCT FROM OLD.fixture_departure_expiry_known
       OR NEW.fixture_departure_expiry_deadline IS DISTINCT FROM OLD.fixture_departure_expiry_deadline
    THEN PERFORM app.guard_fail(); END IF;
    IF OLD.current_account_id IS NULL AND NEW.current_account_id IS NULL THEN RETURN NEW; END IF;
    PERFORM 1 FROM app.spaces WHERE space_id=NEW.space_id FOR SHARE NOWAIT;
    IF NOT FOUND THEN PERFORM app.guard_fail(); END IF;
    SELECT c.expiry_start,l.expired_awaiting_extension INTO origin,expired
       FROM app.space_configurations c JOIN app.space_lifecycles l USING(space_id) WHERE c.space_id=NEW.space_id;
    -- Historical structural membership tests without the fixture lifecycle
    -- have no authority here; their original guards remain unchanged.
    IF NOT FOUND THEN RETURN NEW; END IF;
    SELECT * INTO effective FROM app.space_fixture_expiry_deadline(NEW.space_id);
    IF NOT FOUND THEN PERFORM app.guard_fail(); END IF;
    observed:=GREATEST(NEW.last_event_at,pg_catalog.date_trunc('second',pg_catalog.clock_timestamp()));
    IF OLD.current_account_id IS NULL AND NEW.current_account_id IS NOT NULL THEN
        IF NOT effective.known OR expired OR (effective.deadline IS NOT NULL AND effective.deadline<=observed)
        THEN PERFORM app.guard_fail(); END IF;
    ELSIF OLD.current_account_id IS NOT NULL AND NEW.current_account_id IS NULL THEN
        NEW.fixture_departure_expiry_known:=effective.known;
        NEW.fixture_departure_expiry_deadline:=CASE WHEN effective.known AND origin='from_join'
           AND (expired OR effective.deadline<=observed) THEN effective.deadline ELSE NULL END;
        IF origin='from_join' AND expired AND effective.deadline IS NULL THEN
            NEW.fixture_departure_expiry_known:=false;
        END IF;
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_fixture_departure_expiry BEFORE INSERT OR UPDATE ON app.space_memberships
FOR EACH ROW EXECUTE FUNCTION app.guard_fixture_departure_expiry();

-- An already elapsed/persisted extension may not be laundered by editing
-- configuration or by creating/accepting a new invite after departure.
CREATE FUNCTION app.guard_fixture_config_expiry_projection() RETURNS trigger
LANGUAGE plpgsql SET search_path='' AS $$
DECLARE effective record; changed boolean; observed timestamptz;
BEGIN
    IF NEW.last_operation_id IS NOT DISTINCT FROM OLD.last_operation_id THEN RETURN NEW; END IF;
    IF NOT EXISTS(SELECT 1 FROM app.space_lifecycles WHERE space_id=NEW.space_id) THEN RETURN NEW; END IF;
    PERFORM 1 FROM app.spaces WHERE space_id=NEW.space_id FOR SHARE NOWAIT;
    IF NOT FOUND THEN PERFORM app.guard_fail(); END IF;
    SELECT * INTO effective FROM app.space_fixture_expiry_deadline(NEW.space_id);
    IF NOT FOUND THEN PERFORM app.guard_fail(); END IF;
    changed:=(NEW.expiry_start,NEW.expiry_duration_secs,NEW.expiry_behavior) IS DISTINCT FROM
        (OLD.expiry_start,OLD.expiry_duration_secs,OLD.expiry_behavior);
    observed:=GREATEST(NEW.last_event_at,pg_catalog.date_trunc('second',pg_catalog.clock_timestamp()));
    IF (changed AND (NOT effective.known OR effective.extension_operation_id IS NOT NULL
        OR (effective.deadline IS NOT NULL AND effective.deadline<=observed)))
       OR (NEW.access_mode='time_limited' AND (NOT effective.known OR (effective.deadline IS NOT NULL AND effective.deadline<=observed)))
    THEN PERFORM app.guard_fail(); END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_fixture_config_expiry_projection BEFORE UPDATE ON app.space_configurations
FOR EACH ROW EXECUTE FUNCTION app.guard_fixture_config_expiry_projection();

CREATE FUNCTION app.guard_fixture_invite_expiry_projection() RETURNS trigger
LANGUAGE plpgsql SET search_path='' AS $$
DECLARE effective record; observed timestamptz;
BEGIN
    IF NOT (NEW.state='active' OR (NEW.state='consumed' AND NEW.join_outcome IN ('pending','accepted'))) THEN RETURN NEW; END IF;
    IF NOT EXISTS(SELECT 1 FROM app.space_lifecycles WHERE space_id=NEW.space_id) THEN RETURN NEW; END IF;
    PERFORM 1 FROM app.spaces WHERE space_id=NEW.space_id FOR SHARE NOWAIT;
    IF NOT FOUND THEN PERFORM app.guard_fail(); END IF;
    SELECT * INTO effective FROM app.space_fixture_expiry_deadline(NEW.space_id);
    observed:=GREATEST(NEW.updated_at,pg_catalog.date_trunc('second',pg_catalog.clock_timestamp()));
    IF NOT FOUND OR NOT effective.known OR (effective.deadline IS NOT NULL AND effective.deadline<=observed)
       OR EXISTS(SELECT 1 FROM app.space_lifecycles l WHERE l.space_id=NEW.space_id AND l.expired_awaiting_extension)
    THEN PERFORM app.guard_fail(); END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_fixture_invite_expiry_projection BEFORE INSERT OR UPDATE ON app.space_invites
FOR EACH ROW EXECUTE FUNCTION app.guard_fixture_invite_expiry_projection();
-- TimeLimited's existing lease CHECK requires an actual deadline. The
-- owner alone has effective Free *lease* mode while the configured FromJoin
-- clock is paused. Never change the Space configuration or give this mode
-- to a member. Both the native reader and raw lease guard use this authority.
CREATE FUNCTION app.space_fixture_effective_lease_mode(p_space uuid,p_account uuid)
RETURNS text LANGUAGE sql STABLE SET search_path='' AS $$
 SELECT CASE
   WHEN c.access_mode='time_limited' AND e.deadline IS NULL THEN
     CASE WHEN c.expiry_start='from_join' AND m.current_account_id IS NULL
            AND c.owner_account_id=p_account AND e.extension_operation_id IS NULL THEN 'free' END
   ELSE c.access_mode END
 FROM app.space_configurations c JOIN app.space_memberships m USING(space_id)
 CROSS JOIN LATERAL app.space_fixture_expiry_deadline(c.space_id) e
 WHERE c.space_id=p_space AND e.known
$$;
REVOKE ALL ON FUNCTION app.space_fixture_effective_lease_mode(uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app.space_fixture_effective_lease_mode(uuid,uuid) TO duetvault_app;
CREATE OR REPLACE FUNCTION app.guard_space_fixture_expiry_lease() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
DECLARE observed timestamptz;
BEGIN
    IF NEW.state<>'active' THEN RETURN NEW; END IF;
    PERFORM 1 FROM app.spaces WHERE space_id=NEW.space_id FOR SHARE NOWAIT;
    IF NOT FOUND THEN PERFORM app.guard_fail(); END IF;
    observed:=pg_catalog.date_trunc('second',pg_catalog.clock_timestamp());
    IF NOT EXISTS(SELECT 1 FROM app.space_fixture_expiry_deadline(NEW.space_id) e
       WHERE e.known AND NEW.access_mode=app.space_fixture_effective_lease_mode(NEW.space_id,NEW.account_id)
       AND (e.deadline IS NULL OR observed<e.deadline) AND NEW.space_deadline IS NOT DISTINCT FROM e.deadline)
    THEN PERFORM app.guard_fail(); END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION app.guard_fixture_departure_expiry(),app.guard_fixture_config_expiry_projection(),app.guard_fixture_invite_expiry_projection() FROM PUBLIC;
COMMIT;
