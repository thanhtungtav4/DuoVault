-- Immediate account cut applies to readers and the issuing/current Space owner.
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
        '27d0f6fcc378ab6a3b86798ffc963fdc1478cf47e971d373bb1ef5a943ec4fef' THEN
        RAISE EXCEPTION 'duetvault owner live read cut preflight failed';
    END IF;
END;
$preflight$;

-- Positive read/consume authority takes the same canonical account pair as
-- 0061/0067. A direct UPDATE has already acquired its target row: never
-- wait for an earlier registry/head/Space lock from that trigger path.
-- NOWAIT is fail-closed on contention; adapters take the pair first.
CREATE FUNCTION app.space_fixture_live_pair_snapshot(p_actor uuid,p_space uuid)
RETURNS TABLE(owner_id uuid,actor_epoch bigint,actor_closure bigint,owner_epoch bigint,owner_closure bigint)
LANGUAGE plpgsql SET search_path='' AS $$
DECLARE candidate uuid; current_owner uuid; stamp record;
BEGIN
 SELECT owner_account_id INTO candidate FROM app.spaces WHERE space_id=p_space;
 IF NOT FOUND OR p_actor IS NULL THEN RETURN; END IF;
 PERFORM 1 FROM app.account_device_registries WHERE account_id IN(p_actor,candidate) ORDER BY account_id FOR UPDATE NOWAIT;
 PERFORM 1 FROM app.account_locks WHERE account_id IN(p_actor,candidate) ORDER BY account_id FOR SHARE NOWAIT;
 PERFORM 1 FROM app.account_closures WHERE account_id IN(p_actor,candidate) ORDER BY account_id FOR SHARE NOWAIT;
 SELECT * INTO stamp FROM app.space_fixture_account_pair_snapshot(p_actor,candidate);
 IF NOT FOUND THEN RETURN; END IF;
 SELECT owner_account_id INTO current_owner FROM app.spaces WHERE space_id=p_space FOR SHARE NOWAIT;
 IF NOT FOUND OR current_owner IS DISTINCT FROM candidate THEN RETURN; END IF;
 RETURN QUERY SELECT candidate,stamp.actor_epoch,stamp.actor_closure,stamp.owner_epoch,stamp.owner_closure;
END;
$$;

-- The immutable view is the issuance-time owner and account-epoch stamp.
-- Missing legacy stamps, owner change, or a changed epoch cannot revive an
-- old read. This also strengthens the already existing lease/binding check.
CREATE OR REPLACE FUNCTION app.space_fixture_view_account_current(p_view uuid) RETURNS boolean
LANGUAGE plpgsql SET search_path='' AS $$
DECLARE v record; stamp record;
BEGIN
 SELECT * INTO v FROM app.space_fixture_view_sessions WHERE view_session_id=p_view;
 IF NOT FOUND OR v.owner_account_id IS NULL THEN RETURN false; END IF;
 SELECT * INTO stamp FROM app.space_fixture_live_pair_snapshot(v.account_id,v.space_id);
 RETURN FOUND AND v.owner_account_id=stamp.owner_id
  AND (v.actor_lock_epoch,v.actor_closure_generation,v.owner_lock_epoch,v.owner_closure_generation)
    IS NOT DISTINCT FROM (stamp.actor_epoch,stamp.actor_closure,stamp.owner_epoch,stamp.owner_closure);
END;
$$;

-- Independent gate on every positive binding/challenge/progress/permit
-- mutation. Challenge burn, terminal finish, expiry and purge are unchanged.
CREATE OR REPLACE FUNCTION app.guard_space_fixture_read_live_cut() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
DECLARE b record; t record;
BEGIN
    IF TG_TABLE_NAME='space_fixture_read_bindings' THEN
        b:=NEW;
    ELSIF TG_TABLE_NAME='account_access_ticket_entries' THEN
        SELECT * INTO b FROM app.space_fixture_read_bindings WHERE account_id=NEW.account_id AND sequence=NEW.sequence AND ticket_id=NEW.ticket_id;
        IF NOT FOUND THEN
            IF NOT EXISTS(SELECT 1 FROM app.space_fixture_live_pair_snapshot(NEW.account_id,NEW.space_id)) THEN PERFORM app.guard_fail(); END IF;
            RETURN NEW;
        END IF;
    ELSE
        SELECT * INTO b FROM app.space_fixture_read_bindings WHERE ticket_id=NEW.ticket_id;
        IF NOT FOUND THEN PERFORM app.guard_fail(); END IF;
    END IF;
    SELECT * INTO t FROM app.account_access_ticket_entries WHERE account_id=b.account_id AND sequence=b.sequence AND ticket_id=b.ticket_id;
    IF NOT FOUND OR NOT app.space_fixture_view_account_current(b.view_session_id)
       OR NOT app.space_fixture_read_account_current(b.account_id,b.account_lock_epoch,b.account_closure_generation)
       OR app.space_fixture_read_debt_denies(t.account_id,t.space_id,t.fence_epoch,t.fence_policy_version,t.fence_membership_version,t.fence_state_version)
    THEN PERFORM app.guard_fail(); END IF;
    RETURN NEW;
END;
$$;

-- Legacy signed non-read entries have no read sidecar. A positive consume
-- or claim of successful completion must still check both accounts; abort
-- is cleanup only and retains the original exact 0066 transition guard.
CREATE FUNCTION app.guard_account_signed_nonread_live_cut() RETURNS trigger
LANGUAGE plpgsql SET search_path='' AS $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM app.space_fixture_live_pair_snapshot(NEW.account_id,NEW.space_id))
 THEN PERFORM app.guard_fail(); END IF;
 RETURN NEW;
END;
$$;
CREATE TRIGGER trg_account_signed_nonread_live_cut BEFORE UPDATE ON app.account_access_ticket_entries
 FOR EACH ROW WHEN(OLD.operation_kind<>'read' AND
 ((OLD.state_kind='issued' AND NEW.state_kind='in_flight') OR
  (OLD.state_kind='in_flight' AND NEW.state_kind='completed')))
 EXECUTE FUNCTION app.guard_account_signed_nonread_live_cut();

-- Shared due predicate for receipt, worker and selector. The old owner is
-- retained by the immutable view stamp; also consider the current owner.
-- No member ticket is mutated or drained by the owner's worker. An expired
-- binding/permit/challenge cannot authorize bytes; terminal parent or
-- burned/egressed sidecars need no wait (other live sidecars expire normally).
-- Caller holds the affected owner registry/head for receipt; positive paths
-- serialize on that same registry, with no reverse member-row lock here.
CREATE FUNCTION app.space_fixture_owner_read_wait_until(p_owner uuid,p_cut timestamptz,p_now timestamptz) RETURNS timestamptz
LANGUAGE sql STABLE SET search_path='' AS $$
 WITH scoped AS MATERIALIZED (
  SELECT b.ticket_id,t.state_kind,t.expires_at
  FROM app.space_fixture_read_bindings b
  JOIN app.space_fixture_view_sessions v USING(view_session_id)
  JOIN app.account_access_ticket_entries t ON (t.account_id,t.sequence,t.ticket_id)=(b.account_id,b.sequence,b.ticket_id)
  JOIN app.spaces s ON s.space_id=t.space_id
  WHERE b.account_id<>p_owner AND t.issued_at<=p_cut
    AND (v.owner_account_id=p_owner OR s.owner_account_id=p_owner)
 ), deadlines AS (
  SELECT expires_at AS until_at FROM scoped WHERE state_kind IN ('issued','in_flight')
  UNION ALL SELECT p.deadline_at FROM scoped b JOIN app.space_fixture_read_permits p USING(ticket_id) WHERE p.state IN ('issued','served')
  UNION ALL SELECT c.expires_at FROM scoped b JOIN app.space_fixture_read_challenges c USING(ticket_id) WHERE c.burned_at IS NULL
 )
 SELECT min(until_at) FROM deadlines WHERE until_at>p_now;
$$;

CREATE OR REPLACE FUNCTION app.guard_account_ticket_cut_expiry_receipt() RETURNS trigger
LANGUAGE plpgsql SET search_path='' AS $$
DECLARE o record; observed timestamptz;
BEGIN
 IF TG_OP<>'INSERT' THEN PERFORM app.guard_fail(); END IF;
 PERFORM 1 FROM app.account_device_registries WHERE account_id=NEW.account_id FOR UPDATE;
 IF NOT FOUND THEN PERFORM app.guard_fail(); END IF;
 PERFORM 1 FROM app.account_locks WHERE account_id=NEW.account_id FOR SHARE;
 PERFORM 1 FROM app.account_closures WHERE account_id=NEW.account_id FOR SHARE;
 PERFORM 1 FROM app.account_access_tickets WHERE account_id=NEW.account_id FOR UPDATE;
 SELECT * INTO o FROM app.account_ticket_cut_obligations WHERE account_id=NEW.account_id AND source_kind=NEW.source_kind AND source_operation_id=NEW.source_operation_id;
 IF NOT FOUND THEN PERFORM app.guard_fail(); END IF;
 observed:=date_trunc('second',clock_timestamp());
 IF observed<o.observed_at OR EXISTS(
  SELECT 1 FROM app.account_access_ticket_entries t WHERE t.account_id=o.account_id AND t.sequence<=o.cutoff_sequence
    AND (t.state_kind IN ('issued','in_flight') OR t.expires_at>observed OR t.issued_at+interval '60 seconds'>observed)
 ) OR EXISTS(
  SELECT 1 FROM app.space_fixture_write_tickets t WHERE t.account_id=o.account_id AND t.issued_at<=o.observed_at
    AND (t.state IN ('issued','in_flight') OR t.deadline_at>observed OR t.issued_at+interval '60 seconds'>observed)
 ) OR EXISTS(
  SELECT 1 FROM app.space_fixture_read_bindings b JOIN app.space_fixture_read_permits p USING(ticket_id)
   WHERE b.account_id=o.account_id AND b.sequence<=o.cutoff_sequence AND p.state IN ('issued','served') AND p.deadline_at>observed
 ) OR EXISTS(
  SELECT 1 FROM app.space_fixture_read_bindings b JOIN app.space_fixture_read_challenges c USING(ticket_id)
   WHERE b.account_id=o.account_id AND b.sequence<=o.cutoff_sequence AND c.burned_at IS NULL AND c.expires_at>observed
 ) OR app.space_fixture_owner_read_wait_until(o.account_id,o.observed_at,observed) IS NOT NULL THEN PERFORM app.guard_fail(); END IF;
 NEW.observed_at:=observed;
 RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION app.space_fixture_live_pair_snapshot(uuid,uuid),app.guard_account_signed_nonread_live_cut(),app.space_fixture_owner_read_wait_until(uuid,timestamptz,timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app.space_fixture_live_pair_snapshot(uuid,uuid),app.space_fixture_owner_read_wait_until(uuid,timestamptz,timestamptz) TO duetvault_app;
COMMIT;
