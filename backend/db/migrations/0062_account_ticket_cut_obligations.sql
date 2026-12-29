-- Account cut journal obligations and expiration receipts.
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
        'f53b64d932b22f2f59155123bdedb174675066bbfaa6c623ddcab6864c695ec8' THEN
        RAISE EXCEPTION 'duetvault account cut obligation preflight failed';
    END IF;
    -- A previously committed cut has no trustworthy historic cutoff at
    -- this prefix. Serialize the check with old authority/cut writers
    -- until the new cut trigger is installed in this transaction.
    LOCK TABLE app.account_locks, app.account_closures,
               app.space_fixture_account_read_cuts IN SHARE ROW EXCLUSIVE MODE;
    -- Refuse to upgrade a currently restricted account with such history
    -- rather than inventing an obligation or declaring it settled.
    -- In particular an unlock-pending account is still locked.
    IF EXISTS (
        SELECT 1 FROM app.space_fixture_account_read_cuts AS c
        WHERE c.mark_kind = 'account'
          AND (
            EXISTS (SELECT 1 FROM app.account_locks AS l
                    WHERE l.account_id = c.account_id
                      AND l.state_kind IN ('locked', 'unlock_pending'))
            OR EXISTS (SELECT 1 FROM app.account_closures AS a
                       WHERE a.account_id = c.account_id
                         AND a.state_kind = 'closed')
          )
    ) THEN
        RAISE EXCEPTION 'duetvault account cut obligation preflight failed';
    END IF;
END;
$preflight$;

-- A source cut is real authority, not proof a ticket-domain mark ran.
-- Persist a pending journal obligation in the source transaction. There
-- is no failure-reason API until the authorized native journal caller
-- can classify its savepoint result. Never fabricate an audit/mark.
CREATE TABLE app.account_ticket_cut_obligations (
    account_id uuid NOT NULL,
    source_kind text NOT NULL,
    source_operation_id uuid NOT NULL,
    mark_kind text NOT NULL CHECK(mark_kind IN ('account','account_unlock')),
    source_generation bigint NOT NULL CHECK(source_generation BETWEEN 2 AND 1000000000),
    lock_epoch bigint CHECK(lock_epoch BETWEEN 1 AND 1000000000),
    cutoff_sequence bigint NOT NULL CHECK(cutoff_sequence BETWEEN 0 AND 1000000000),
    observed_at timestamptz NOT NULL,
    PRIMARY KEY(account_id,source_kind,source_operation_id),
    UNIQUE(account_id,source_kind,mark_kind,source_generation),
    FOREIGN KEY(account_id,source_kind,source_operation_id)
     REFERENCES app.space_fixture_account_read_cuts(account_id,source_kind,source_operation_id)
);
CREATE TABLE app.account_ticket_cut_expiry_receipts (
    account_id uuid NOT NULL,
    source_kind text NOT NULL,
    source_operation_id uuid NOT NULL,
    observed_at timestamptz NOT NULL,
    PRIMARY KEY(account_id,source_kind,source_operation_id),
    FOREIGN KEY(account_id,source_kind,source_operation_id)
     REFERENCES app.account_ticket_cut_obligations(account_id,source_kind,source_operation_id)
);
CREATE FUNCTION app.guard_account_ticket_cut_obligation() RETURNS trigger
LANGUAGE plpgsql SET search_path='' AS $$
DECLARE c record; cutoff bigint;
BEGIN
 IF TG_OP<>'INSERT' OR pg_trigger_depth()<>3 THEN PERFORM app.guard_fail(); END IF;
 SELECT * INTO c FROM app.space_fixture_account_read_cuts WHERE account_id=NEW.account_id AND source_kind=NEW.source_kind AND source_operation_id=NEW.source_operation_id AND xmin=pg_current_xact_id()::xid;
 IF NOT FOUND OR (NEW.mark_kind,NEW.source_generation,NEW.lock_epoch) IS DISTINCT FROM (c.mark_kind,c.source_generation,c.lock_epoch) THEN PERFORM app.guard_fail(); END IF;
 SELECT next_sequence-1 INTO cutoff FROM app.account_access_tickets WHERE account_id=NEW.account_id FOR UPDATE;
 NEW.cutoff_sequence:=COALESCE(cutoff,0);
 NEW.observed_at:=date_trunc('second',clock_timestamp());
 RETURN NEW;
END;
$$;
CREATE TRIGGER trg_account_ticket_cut_obligation BEFORE INSERT OR UPDATE OR DELETE ON app.account_ticket_cut_obligations
 FOR EACH ROW EXECUTE FUNCTION app.guard_account_ticket_cut_obligation();
CREATE FUNCTION app.record_account_ticket_cut_obligation() RETURNS trigger
LANGUAGE plpgsql SET search_path='' AS $$
BEGIN
 INSERT INTO app.account_ticket_cut_obligations(account_id,source_kind,source_operation_id,mark_kind,source_generation,lock_epoch,cutoff_sequence,observed_at)
 VALUES(NEW.account_id,NEW.source_kind,NEW.source_operation_id,NEW.mark_kind,NEW.source_generation,NEW.lock_epoch,0,NEW.recorded_at);
 RETURN NULL;
END;
$$;
CREATE TRIGGER trg_account_ticket_cut_obligation_record AFTER INSERT ON app.space_fixture_account_read_cuts
 FOR EACH ROW EXECUTE FUNCTION app.record_account_ticket_cut_obligation();

CREATE FUNCTION app.account_ticket_cut_pending(target uuid) RETURNS boolean
LANGUAGE sql SET search_path='' AS $$
 SELECT EXISTS(SELECT 1 FROM app.account_ticket_cut_obligations o
 WHERE o.account_id=target AND NOT EXISTS(SELECT 1 FROM app.account_ticket_cut_expiry_receipts r
  WHERE (r.account_id,r.source_kind,r.source_operation_id)=(o.account_id,o.source_kind,o.source_operation_id)));
$$;

CREATE OR REPLACE FUNCTION app.space_fixture_account_pair_snapshot(actor uuid, owner_id uuid)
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
    AND NOT app.account_ticket_cut_pending(actor) AND NOT app.account_ticket_cut_pending(owner_id)
    AND EXISTS(SELECT 1 FROM app.account_device_registries r WHERE r.account_id=actor)
    AND EXISTS(SELECT 1 FROM app.account_device_registries r WHERE r.account_id=owner_id);
END;
$$;

-- The receipt is an expiry/terminal evidence record, never a new revocation
-- mark and never moves the source watermark. Holding the account and head
-- locks serializes issue and receipt; a duplicate is not a fresh conclusion.
CREATE FUNCTION app.guard_account_ticket_cut_expiry_receipt() RETURNS trigger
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
 ) THEN PERFORM app.guard_fail(); END IF;
 NEW.observed_at:=observed;
 RETURN NEW;
END;
$$;
CREATE TRIGGER trg_account_ticket_cut_expiry_receipt BEFORE INSERT OR UPDATE OR DELETE ON app.account_ticket_cut_expiry_receipts
 FOR EACH ROW EXECUTE FUNCTION app.guard_account_ticket_cut_expiry_receipt();

-- Common signed-ticket admission, independent of operation kind or scope.
-- Separate write-ticket and view/lease admission are also blocked. Existing
-- expiry observations and terminal cleanup do not create a new authority.
CREATE FUNCTION app.guard_account_ticket_cut_issue() RETURNS trigger
LANGUAGE plpgsql SET search_path='' AS $$
BEGIN
 PERFORM 1 FROM app.account_device_registries WHERE account_id=NEW.account_id FOR UPDATE;
 PERFORM 1 FROM app.account_locks WHERE account_id=NEW.account_id FOR SHARE;
 PERFORM 1 FROM app.account_closures WHERE account_id=NEW.account_id FOR SHARE;
 IF app.account_ticket_cut_pending(NEW.account_id) THEN PERFORM app.guard_fail(); END IF;
 RETURN NEW;
END;
$$;
CREATE TRIGGER trg_account_access_ticket_cut_issue BEFORE INSERT ON app.account_access_ticket_entries
 FOR EACH ROW EXECUTE FUNCTION app.guard_account_ticket_cut_issue();
CREATE TRIGGER trg_space_fixture_write_ticket_cut_issue BEFORE INSERT ON app.space_fixture_write_tickets
 FOR EACH ROW EXECUTE FUNCTION app.guard_account_ticket_cut_issue();
CREATE TRIGGER trg_space_fixture_view_cut_issue BEFORE INSERT ON app.space_fixture_view_sessions
 FOR EACH ROW EXECUTE FUNCTION app.guard_account_ticket_cut_issue();
CREATE TRIGGER trg_lease_cut_issue BEFORE INSERT ON app.leases
 FOR EACH ROW EXECUTE FUNCTION app.guard_account_ticket_cut_issue();
CREATE FUNCTION app.guard_account_unlock_pending_ticket_cut() RETURNS trigger
LANGUAGE plpgsql SET search_path='' AS $$
BEGIN
 IF app.account_ticket_cut_pending(NEW.account_id) THEN PERFORM app.guard_fail(); END IF;
 RETURN NEW;
END;
$$;
CREATE TRIGGER trg_account_unlock_ticket_cut BEFORE UPDATE ON app.account_locks
 FOR EACH ROW WHEN(OLD.lock_epoch IS DISTINCT FROM NEW.lock_epoch AND NEW.state_kind='unlocked')
 EXECUTE FUNCTION app.guard_account_unlock_pending_ticket_cut();
REVOKE ALL ON TABLE app.account_ticket_cut_obligations,app.account_ticket_cut_expiry_receipts FROM PUBLIC;
GRANT SELECT,INSERT ON app.account_ticket_cut_obligations,app.account_ticket_cut_expiry_receipts TO duetvault_app;
REVOKE ALL ON FUNCTION app.guard_account_ticket_cut_obligation(),app.record_account_ticket_cut_obligation(),app.account_ticket_cut_pending(uuid),app.guard_account_ticket_cut_expiry_receipt(),app.guard_account_ticket_cut_issue(),app.guard_account_unlock_pending_ticket_cut() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app.account_ticket_cut_pending(uuid) TO duetvault_app;
COMMIT;
