-- Account epoch snapshots for fixture content authority.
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
        '7f5059d7e72771eea86d87dd906b47be69536eac11646c35c86b5618d3f6bb95' THEN
        RAISE EXCEPTION 'duetvault account content epoch preflight failed';
    END IF;
END;
$preflight$;

-- Historic rows are deliberately unbound. Never infer current authority
-- from a reservation or view created before this migration.
ALTER TABLE app.space_item_uploads
 ADD COLUMN actor_lock_epoch bigint,
 ADD COLUMN actor_closure_generation bigint,
 ADD COLUMN owner_lock_epoch bigint,
 ADD COLUMN owner_closure_generation bigint,
 ADD CONSTRAINT ck_space_item_upload_account_epoch CHECK (
  num_nonnulls(actor_lock_epoch,actor_closure_generation,owner_lock_epoch,owner_closure_generation) IN (0,4)
  AND actor_lock_epoch BETWEEN 0 AND 1000000000 AND actor_lock_epoch%2=0
  AND owner_lock_epoch BETWEEN 0 AND 1000000000 AND owner_lock_epoch%2=0
  AND actor_closure_generation BETWEEN 1 AND 1000000000
  AND owner_closure_generation BETWEEN 1 AND 1000000000);
ALTER TABLE app.space_fixture_view_sessions
 ADD COLUMN owner_account_id uuid REFERENCES app.accounts(account_id),
 ADD COLUMN actor_lock_epoch bigint,
 ADD COLUMN actor_closure_generation bigint,
 ADD COLUMN owner_lock_epoch bigint,
 ADD COLUMN owner_closure_generation bigint,
 ADD CONSTRAINT ck_space_fixture_view_account_epoch CHECK (
  num_nonnulls(owner_account_id,actor_lock_epoch,actor_closure_generation,owner_lock_epoch,owner_closure_generation) IN (0,5)
  AND actor_lock_epoch BETWEEN 0 AND 1000000000 AND actor_lock_epoch%2=0
  AND owner_lock_epoch BETWEEN 0 AND 1000000000 AND owner_lock_epoch%2=0
  AND actor_closure_generation BETWEEN 1 AND 1000000000
  AND owner_closure_generation BETWEEN 1 AND 1000000000);

-- Registry first, then ordered account heads. Existing application callers
-- already own participant registry locks. SQL callers must acquire the same
-- locks; missing account axes cannot become a default active snapshot.
CREATE FUNCTION app.space_fixture_account_pair_snapshot(actor uuid, owner_id uuid)
RETURNS TABLE(actor_epoch bigint,actor_closure bigint,owner_epoch bigint,owner_closure bigint)
LANGUAGE plpgsql SET search_path='' AS $$
BEGIN
 PERFORM 1 FROM app.account_device_registries WHERE account_id IN(actor,owner_id) ORDER BY account_id FOR UPDATE;
 PERFORM 1 FROM app.account_locks WHERE account_id IN(actor,owner_id) ORDER BY account_id FOR SHARE;
 PERFORM 1 FROM app.account_closures WHERE account_id IN(actor,owner_id) ORDER BY account_id FOR SHARE;
 RETURN QUERY SELECT a.lock_epoch,ac.generation,o.lock_epoch,oc.generation
   FROM app.account_locks a JOIN app.account_closures ac USING(account_id)
   CROSS JOIN app.account_locks o JOIN app.account_closures oc ON oc.account_id=o.account_id
  WHERE a.account_id=actor AND o.account_id=owner_id AND a.state_kind='unlocked' AND o.state_kind='unlocked'
    AND ac.state_kind='active' AND oc.state_kind='active'
    AND EXISTS(SELECT 1 FROM app.account_device_registries r WHERE r.account_id=actor)
    AND EXISTS(SELECT 1 FROM app.account_device_registries r WHERE r.account_id=owner_id);
END;
$$;

CREATE FUNCTION app.space_fixture_upload_account_current(p_upload uuid) RETURNS boolean
LANGUAGE plpgsql SET search_path='' AS $$
DECLARE u record; stamp record;
BEGIN
 SELECT i.*,s.owner_account_id INTO u FROM app.space_item_uploads i JOIN app.spaces s USING(space_id) WHERE i.upload_id=p_upload;
 IF NOT FOUND OR u.owner_account_id<>u.owner_at_reserve_account_id OR u.actor_lock_epoch IS NULL THEN RETURN false; END IF;
 SELECT * INTO stamp FROM app.space_fixture_account_pair_snapshot(u.actor_account_id,u.owner_at_reserve_account_id);
 RETURN FOUND AND (u.actor_lock_epoch,u.actor_closure_generation,u.owner_lock_epoch,u.owner_closure_generation)
   IS NOT DISTINCT FROM (stamp.actor_epoch,stamp.actor_closure,stamp.owner_epoch,stamp.owner_closure);
END;
$$;
CREATE FUNCTION app.space_fixture_view_account_current(p_view uuid) RETURNS boolean
LANGUAGE plpgsql SET search_path='' AS $$
DECLARE v record; stamp record;
BEGIN
 SELECT x.*,s.owner_account_id AS current_owner INTO v FROM app.space_fixture_view_sessions x JOIN app.spaces s USING(space_id) WHERE x.view_session_id=p_view;
 IF NOT FOUND OR v.owner_account_id IS NULL OR v.owner_account_id<>v.current_owner THEN RETURN false; END IF;
 SELECT * INTO stamp FROM app.space_fixture_account_pair_snapshot(v.account_id,v.owner_account_id);
 RETURN FOUND AND (v.actor_lock_epoch,v.actor_closure_generation,v.owner_lock_epoch,v.owner_closure_generation)
   IS NOT DISTINCT FROM (stamp.actor_epoch,stamp.actor_closure,stamp.owner_epoch,stamp.owner_closure);
END;
$$;

CREATE FUNCTION app.guard_space_fixture_upload_account_epoch() RETURNS trigger
LANGUAGE plpgsql SET search_path='' AS $$
DECLARE stamp record;
BEGIN
 IF TG_OP='INSERT' THEN
   IF num_nonnulls(NEW.actor_lock_epoch,NEW.actor_closure_generation,NEW.owner_lock_epoch,NEW.owner_closure_generation)<>0 THEN PERFORM app.guard_fail(); END IF;
   SELECT * INTO stamp FROM app.space_fixture_account_pair_snapshot(NEW.actor_account_id,NEW.owner_at_reserve_account_id);
   IF NOT FOUND THEN PERFORM app.guard_fail(); END IF;
   NEW.actor_lock_epoch:=stamp.actor_epoch; NEW.actor_closure_generation:=stamp.actor_closure;
   NEW.owner_lock_epoch:=stamp.owner_epoch; NEW.owner_closure_generation:=stamp.owner_closure;
 ELSE
   IF (NEW.actor_lock_epoch,NEW.actor_closure_generation,NEW.owner_lock_epoch,NEW.owner_closure_generation)
       IS DISTINCT FROM (OLD.actor_lock_epoch,OLD.actor_closure_generation,OLD.owner_lock_epoch,OLD.owner_closure_generation) THEN PERFORM app.guard_fail(); END IF;
   IF NEW.state IN ('reserved','committed') AND NOT app.space_fixture_upload_account_current(OLD.upload_id) THEN PERFORM app.guard_fail(); END IF;
 END IF;
 RETURN NEW;
END;
$$;
CREATE TRIGGER trg_space_item_upload_account_epoch BEFORE INSERT OR UPDATE ON app.space_item_uploads
 FOR EACH ROW EXECUTE FUNCTION app.guard_space_fixture_upload_account_epoch();

CREATE FUNCTION app.guard_space_fixture_upload_positive_epoch() RETURNS trigger
LANGUAGE plpgsql SET search_path='' AS $$
DECLARE target uuid;
BEGIN
 IF TG_TABLE_NAME='space_upload_object_registry' THEN
   IF NEW.state NOT IN ('pending','uploaded','committed') THEN RETURN NEW; END IF;
   target:=NEW.upload_id;
 ELSE
   IF NEW.state='aborted' THEN RETURN NEW; END IF;
   SELECT upload_id INTO target FROM app.space_upload_object_registry WHERE object_id=NEW.object_id;
 END IF;
 IF target IS NULL OR NOT app.space_fixture_upload_account_current(target) THEN PERFORM app.guard_fail(); END IF;
 RETURN NEW;
END;
$$;
CREATE TRIGGER trg_space_upload_object_positive_epoch BEFORE INSERT OR UPDATE ON app.space_upload_object_registry
 FOR EACH ROW EXECUTE FUNCTION app.guard_space_fixture_upload_positive_epoch();
CREATE TRIGGER trg_space_write_ticket_positive_epoch BEFORE INSERT OR UPDATE ON app.space_fixture_write_tickets
 FOR EACH ROW EXECUTE FUNCTION app.guard_space_fixture_upload_positive_epoch();

CREATE FUNCTION app.guard_space_fixture_view_account_epoch() RETURNS trigger
LANGUAGE plpgsql SET search_path='' AS $$
DECLARE stamp record; owner_id uuid;
BEGIN
 IF num_nonnulls(NEW.owner_account_id,NEW.actor_lock_epoch,NEW.actor_closure_generation,NEW.owner_lock_epoch,NEW.owner_closure_generation)<>0 THEN PERFORM app.guard_fail(); END IF;
 SELECT owner_account_id INTO owner_id FROM app.spaces WHERE space_id=NEW.space_id;
 SELECT * INTO stamp FROM app.space_fixture_account_pair_snapshot(NEW.account_id,owner_id);
 IF NOT FOUND THEN PERFORM app.guard_fail(); END IF;
 NEW.owner_account_id:=owner_id; NEW.actor_lock_epoch:=stamp.actor_epoch; NEW.actor_closure_generation:=stamp.actor_closure;
 NEW.owner_lock_epoch:=stamp.owner_epoch; NEW.owner_closure_generation:=stamp.owner_closure;
 RETURN NEW;
END;
$$;
CREATE TRIGGER trg_space_fixture_view_account_epoch BEFORE INSERT ON app.space_fixture_view_sessions
 FOR EACH ROW EXECUTE FUNCTION app.guard_space_fixture_view_account_epoch();

CREATE FUNCTION app.guard_space_fixture_binding_view_epoch() RETURNS trigger
LANGUAGE plpgsql SET search_path='' AS $$
BEGIN
 IF NOT app.space_fixture_view_account_current(NEW.view_session_id) OR NOT EXISTS(
   SELECT 1 FROM app.space_fixture_view_sessions v WHERE v.view_session_id=NEW.view_session_id AND v.account_id=NEW.account_id
     AND v.actor_lock_epoch=NEW.account_lock_epoch AND v.actor_closure_generation=NEW.account_closure_generation
 ) THEN PERFORM app.guard_fail(); END IF;
 RETURN NEW;
END;
$$;
CREATE TRIGGER trg_space_fixture_binding_view_epoch BEFORE INSERT ON app.space_fixture_read_bindings
 FOR EACH ROW EXECUTE FUNCTION app.guard_space_fixture_binding_view_epoch();
REVOKE ALL ON FUNCTION app.space_fixture_account_pair_snapshot(uuid,uuid),app.space_fixture_upload_account_current(uuid),app.space_fixture_view_account_current(uuid),app.guard_space_fixture_upload_account_epoch(),app.guard_space_fixture_upload_positive_epoch(),app.guard_space_fixture_view_account_epoch(),app.guard_space_fixture_binding_view_epoch() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app.space_fixture_account_pair_snapshot(uuid,uuid),app.space_fixture_upload_account_current(uuid),app.space_fixture_view_account_current(uuid) TO duetvault_app;
COMMIT;
