-- Global durable storage reservation, no route or policy limit default.
-- docs/design-notes/postgres-schema-relay-storage-capacity.md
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
        '926877fdabc20e4c0e0fe2003ac76127e0474e5bd2a11a5b833d59ce2e534abd' THEN
        RAISE EXCEPTION 'duetvault relay storage capacity preflight failed';
    END IF;
END;
$preflight$;

-- The owner/operator must provision one limit row explicitly. No default
-- number or enabled route. The app can only advance the reserved counter.
CREATE TABLE app.relay_storage_budget (
    singleton boolean PRIMARY KEY CHECK (singleton),
    limit_bytes bigint NOT NULL CHECK (limit_bytes > 0),
    pg_margin_bytes bigint NOT NULL CHECK (pg_margin_bytes > 0),
    reserved_bytes bigint NOT NULL CHECK (reserved_bytes >= 0 AND reserved_bytes <= limit_bytes),
    generation bigint NOT NULL CHECK (generation BETWEEN 1 AND 1000000000)
);

CREATE TABLE app.relay_storage_reservations (
    account_id uuid NOT NULL,
    transfer_id uuid NOT NULL,
    allocation_bytes bigint NOT NULL CHECK (allocation_bytes > 0),
    state text NOT NULL CHECK (state IN ('reserved','released')),
    generation bigint NOT NULL,
    CONSTRAINT pk_relay_storage_reservations PRIMARY KEY (account_id,transfer_id),
    CONSTRAINT fk_relay_storage_reservations_meter FOREIGN KEY (account_id,transfer_id)
        REFERENCES app.account_relay_admission_meters (account_id,transfer_id) ON DELETE RESTRICT,
    CONSTRAINT ck_relay_storage_reservations_generation CHECK (
        (state='reserved' AND generation=1) OR (state='released' AND generation=2))
);
CREATE INDEX ix_relay_storage_reservations_reserved ON app.relay_storage_reservations (account_id,transfer_id)
    INCLUDE (allocation_bytes) WHERE state='reserved';

CREATE FUNCTION app.guard_relay_storage_budget() RETURNS trigger
    LANGUAGE plpgsql SET search_path = ''
AS $$
BEGIN
    IF TG_OP='DELETE' THEN
        PERFORM app.guard_fail();
    ELSIF TG_OP='INSERT' THEN
        IF NEW.reserved_bytes<>0 OR NEW.generation<>1 THEN
            PERFORM app.guard_fail();
        END IF;
    ELSIF NEW.singleton IS DISTINCT FROM OLD.singleton OR NEW.generation<>OLD.generation+1 THEN
        PERFORM app.guard_fail();
    ELSIF NEW.limit_bytes IS DISTINCT FROM OLD.limit_bytes OR NEW.pg_margin_bytes IS DISTINCT FROM OLD.pg_margin_bytes THEN
        -- Owner-only configuration change, serialized on the singleton. No
        -- simultaneous reservation counter changes or underfunded limit.
        IF current_user<>'duetvault_owner' OR NEW.reserved_bytes IS DISTINCT FROM OLD.reserved_bytes
            OR NEW.limit_bytes<OLD.reserved_bytes THEN PERFORM app.guard_fail(); END IF;
    ELSIF NEW.reserved_bytes=OLD.reserved_bytes THEN
        PERFORM app.guard_fail();
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_relay_storage_budget_guard BEFORE INSERT OR UPDATE OR DELETE
    ON app.relay_storage_budget FOR EACH ROW EXECUTE FUNCTION app.guard_relay_storage_budget();

-- Caller holds authoritative transfer -> admission head -> meter -> global
-- budget in that order. The global head serializes admissions across accounts.
-- Reservation covers opaque bytes plus caller-computed metadata overhead;
-- this is NOT a second declaration/ingress policy. No re-reserve after release.
CREATE FUNCTION app.guard_relay_storage_reservations() RETURNS trigger
    LANGUAGE plpgsql SET search_path = ''
AS $$
DECLARE
    transfer_channel text;
    transfer_phase text;
    cleanup_state text;
    active_holder uuid;
    meter_used numeric;
    current_limit bigint;
    current_reserved bigint;
BEGIN
    IF TG_OP='DELETE' OR pg_catalog.current_setting('transaction_isolation')<>'read committed' THEN
        PERFORM app.guard_fail();
    END IF;
    SELECT channel,phase,relay_cleanup INTO transfer_channel,transfer_phase,cleanup_state
        FROM app.account_vault_transfers WHERE account_id=NEW.account_id AND transfer_id=NEW.transfer_id FOR SHARE;
    SELECT active_store_forward_transfer_id INTO active_holder
        FROM app.account_relay_admission_ledgers WHERE account_id=NEW.account_id FOR SHARE;
    SELECT used_bytes INTO meter_used
        FROM app.account_relay_admission_meters WHERE account_id=NEW.account_id AND transfer_id=NEW.transfer_id FOR SHARE;
    SELECT limit_bytes,reserved_bytes INTO current_limit,current_reserved
        FROM app.relay_storage_budget WHERE singleton FOR UPDATE;
    IF transfer_channel IS DISTINCT FROM 'store_and_forward' OR meter_used IS NULL OR current_limit IS NULL THEN
        PERFORM app.guard_fail();
    END IF;
    IF TG_OP='INSERT' THEN
        IF NEW.state<>'reserved' OR NEW.generation<>1 OR meter_used<>0
            OR active_holder IS DISTINCT FROM NEW.transfer_id OR transfer_phase NOT IN ('paired','transferring')
            OR NEW.allocation_bytes::numeric+current_reserved>current_limit THEN
            PERFORM app.guard_fail();
        END IF;
    ELSE
        -- SQL sees domain cleanup confirmation, not filesystem evidence.
        -- The trusted adapter must first confirm physical namespace absence
        -- with no old reader/writer open; not_required is only allowed on a
        -- terminal transfer and still needs that same absence check.
        IF NEW.account_id IS DISTINCT FROM OLD.account_id OR NEW.transfer_id IS DISTINCT FROM OLD.transfer_id
            OR NEW.allocation_bytes IS DISTINCT FROM OLD.allocation_bytes
            OR OLD.state<>'reserved' OR NEW.state<>'released' OR NEW.generation<>2
            OR NOT (cleanup_state='confirmed' OR (cleanup_state='not_required'
                AND transfer_phase IN ('completed','cancelled','expired','invalidated','failed'))) THEN
            PERFORM app.guard_fail();
        END IF;
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_relay_storage_reservations_guard BEFORE INSERT OR UPDATE OR DELETE
    ON app.relay_storage_reservations FOR EACH ROW EXECUTE FUNCTION app.guard_relay_storage_reservations();

-- Strict sum under the global lock; reservation and budget CAS must commit in
-- one bundle. No scan of released history in the normal partial-index path.
CREATE FUNCTION app.validate_relay_storage_capacity() RETURNS trigger
    LANGUAGE plpgsql SET search_path = ''
AS $$
DECLARE
    current_reserved bigint;
    current_generation bigint;
    actual_reserved numeric;
BEGIN
    SELECT reserved_bytes,generation INTO current_reserved,current_generation FROM app.relay_storage_budget WHERE singleton;
    -- Each queued snapshot must still refer to its exact non-deleted budget
    -- or reservation. Later transitions in the same tx may advance the
    -- generation, so this check does not demand intermediate sums.
    IF TG_TABLE_NAME = 'relay_storage_budget' THEN
        IF NOT NEW.singleton OR current_generation IS NULL OR current_generation<NEW.generation THEN
            PERFORM app.guard_fail();
        END IF;
    ELSE
        IF NOT EXISTS (SELECT 1 FROM app.relay_storage_reservations
            WHERE account_id=NEW.account_id AND transfer_id=NEW.transfer_id
                AND allocation_bytes=NEW.allocation_bytes AND generation>=NEW.generation) THEN
            PERFORM app.guard_fail();
        END IF;
    END IF;
    SELECT COALESCE(sum(allocation_bytes),0) INTO actual_reserved
        FROM app.relay_storage_reservations WHERE state='reserved';
    IF current_reserved IS NULL OR actual_reserved IS DISTINCT FROM current_reserved::numeric THEN
        PERFORM app.guard_fail();
    END IF;
    RETURN NULL;
END;
$$;
CREATE CONSTRAINT TRIGGER trg_relay_storage_budget_valid AFTER INSERT OR UPDATE ON app.relay_storage_budget
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION app.validate_relay_storage_capacity();
CREATE CONSTRAINT TRIGGER trg_relay_storage_reservations_valid AFTER INSERT OR UPDATE ON app.relay_storage_reservations
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION app.validate_relay_storage_capacity();

-- Meter's existing ingress cap remains the business rule. Journaled physical
-- allocations cover physical bytes, not retry wire traffic. A release
-- gets the same meter lock, so no successful meter spend can race past release.
-- Historical 0024 meters without a reservation are unchanged; new real route
-- MUST require reservation before any disk write. No fake backfill.
CREATE FUNCTION app.guard_relay_storage_meter() RETURNS trigger
    LANGUAGE plpgsql SET search_path = ''
AS $$
DECLARE
    storage_state text;
BEGIN
    IF pg_catalog.current_setting('transaction_isolation')<>'read committed' THEN
        PERFORM app.guard_fail();
    END IF;
    SELECT state INTO storage_state FROM app.relay_storage_reservations
        WHERE account_id=NEW.account_id AND transfer_id=NEW.transfer_id;
    IF FOUND AND storage_state<>'reserved' THEN
        PERFORM app.guard_fail();
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_relay_storage_meter_guard BEFORE UPDATE ON app.account_relay_admission_meters
    FOR EACH ROW EXECUTE FUNCTION app.guard_relay_storage_meter();

REVOKE ALL ON app.relay_storage_budget,app.relay_storage_reservations FROM PUBLIC;
REVOKE ALL ON FUNCTION app.guard_relay_storage_budget(),app.guard_relay_storage_reservations(),
    app.validate_relay_storage_capacity(),app.guard_relay_storage_meter() FROM PUBLIC;
GRANT SELECT,UPDATE (reserved_bytes,generation) ON app.relay_storage_budget TO duetvault_app;
GRANT SELECT,INSERT,UPDATE (state,generation) ON app.relay_storage_reservations TO duetvault_app;
COMMIT;
