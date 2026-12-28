-- DRAFT: separate durable egress accounting and reader lease, no policy defaults.
-- docs/design-notes/postgres-schema-relay-egress.md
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
        'b143114b238371274ec1609d601d416ac2fbe05d8fc5ed57723324da12e3a7de' THEN
        RAISE EXCEPTION 'duetvault relay egress preflight failed';
    END IF;
END;
$preflight$;

-- No default, seed, numeric formula or route. A future approved policy
-- authority must explicitly provision an allowance; the app cannot invent it.
-- Per-transfer immutable inputs are structural, not the pending CTO formula.
CREATE TABLE app.relay_egress_allowances (
    account_id uuid NOT NULL,
    transfer_id uuid NOT NULL,
    limit_bytes bigint NOT NULL CHECK (limit_bytes>0),
    max_reader_lease_secs bigint NOT NULL CHECK (max_reader_lease_secs>0),
    max_requests bigint NOT NULL CHECK (max_requests BETWEEN 1 AND 999999999),
    request_metadata_bytes bigint NOT NULL CHECK (request_metadata_bytes>0),
    CONSTRAINT pk_relay_egress_allowances PRIMARY KEY(account_id,transfer_id),
    CONSTRAINT fk_relay_egress_allowance_package FOREIGN KEY(account_id,transfer_id)
        REFERENCES app.relay_upload_packages(account_id,transfer_id) ON DELETE RESTRICT
);
CREATE TABLE app.relay_egress_meters (
    account_id uuid NOT NULL,
    transfer_id uuid NOT NULL,
    used_bytes bigint NOT NULL CHECK (used_bytes>=0),
    generation bigint NOT NULL CHECK (generation BETWEEN 1 AND 1000000000),
    CONSTRAINT pk_relay_egress_meters PRIMARY KEY(account_id,transfer_id),
    CONSTRAINT fk_relay_egress_meter_allowance FOREIGN KEY(account_id,transfer_id)
        REFERENCES app.relay_egress_allowances(account_id,transfer_id) ON DELETE RESTRICT
);
CREATE TABLE app.relay_egress_readers (
    account_id uuid NOT NULL,
    transfer_id uuid NOT NULL,
    request_id uuid NOT NULL CHECK (request_id<>'00000000-0000-0000-0000-000000000000'::uuid),
    object_id uuid NOT NULL,
    owner_fence uuid NOT NULL CHECK (owner_fence<>'00000000-0000-0000-0000-000000000000'::uuid),
    offset_bytes bigint NOT NULL CHECK (offset_bytes>=0),
    range_bytes bigint NOT NULL CHECK (range_bytes>0),
    created_at timestamptz NOT NULL DEFAULT date_trunc('second',clock_timestamp()),
    lease_until timestamptz NOT NULL,
    state text NOT NULL CHECK (state IN ('reserved','completed','aborted')),
    generation bigint NOT NULL CHECK (generation IN (1,2)),
    CONSTRAINT pk_relay_egress_readers PRIMARY KEY(account_id,transfer_id,request_id),
    CONSTRAINT fk_relay_egress_reader_meter FOREIGN KEY(account_id,transfer_id)
        REFERENCES app.relay_egress_meters(account_id,transfer_id) ON DELETE RESTRICT,
    CONSTRAINT fk_relay_egress_reader_object FOREIGN KEY(account_id,transfer_id,object_id)
        REFERENCES app.relay_upload_objects(account_id,transfer_id,object_id) ON DELETE RESTRICT,
    CONSTRAINT ck_relay_egress_reader_window CHECK (isfinite(created_at) AND isfinite(lease_until)
        AND created_at<lease_until AND extract(epoch FROM created_at)=floor(extract(epoch FROM created_at))
        AND extract(epoch FROM lease_until)=floor(extract(epoch FROM lease_until))),
    CONSTRAINT ck_relay_egress_reader_generation CHECK ((state='reserved' AND generation=1)
        OR (state IN ('completed','aborted') AND generation=2))
);
CREATE UNIQUE INDEX uq_relay_egress_reserved_reader ON app.relay_egress_readers(account_id,transfer_id) WHERE state='reserved';
CREATE INDEX ix_relay_egress_reader_object ON app.relay_egress_readers(account_id,transfer_id,object_id);

CREATE FUNCTION app.guard_relay_egress_allowance() RETURNS trigger LANGUAGE plpgsql SET search_path = ''
AS $$
DECLARE package_bytes bigint; parts bigint; metadata_reserved bigint;
BEGIN
    IF TG_OP<>'INSERT' OR pg_catalog.current_setting('transaction_isolation')<>'read committed' OR NEW.limit_bytes<=0 OR NEW.max_reader_lease_secs<=0 THEN PERFORM app.guard_fail(); END IF;
    SELECT total_bytes,part_count,egress_metadata_reserved_bytes INTO package_bytes,parts,metadata_reserved
        FROM app.relay_upload_packages WHERE account_id=NEW.account_id AND transfer_id=NEW.transfer_id;
    IF NOT FOUND OR NEW.limit_bytes<package_bytes OR NEW.max_requests<parts
        OR NEW.max_requests::numeric*NEW.request_metadata_bytes>metadata_reserved THEN PERFORM app.guard_fail(); END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_relay_egress_allowance_guard BEFORE INSERT OR UPDATE OR DELETE ON app.relay_egress_allowances
    FOR EACH ROW EXECUTE FUNCTION app.guard_relay_egress_allowance();

-- Canonical application order: transfer -> admission head -> ingress meter
-- -> storage reservation -> egress meter. A source revoked after Stored is
-- not a destination denial. No claim of session/PoP or physical reader drain.
CREATE FUNCTION app.guard_relay_egress_scope(a uuid,t uuid,require_active boolean) RETURNS timestamptz
LANGUAGE plpgsql SET search_path = '' AS $$
DECLARE
    phase_now text;
    deadline timestamptz;
    destination uuid;
    destination_state text;
    holder uuid;
    ingress_generation bigint;
    storage_state text;
BEGIN
    IF pg_catalog.current_setting('transaction_isolation')<>'read committed' THEN PERFORM app.guard_fail(); END IF;
    SELECT phase,retention_deadline,destination_device_id INTO phase_now,deadline,destination
        FROM app.account_vault_transfers WHERE account_id=a AND transfer_id=t AND channel='store_and_forward' FOR SHARE;
    SELECT active_store_forward_transfer_id INTO holder FROM app.account_relay_admission_ledgers WHERE account_id=a FOR SHARE;
    SELECT generation INTO ingress_generation FROM app.account_relay_admission_meters WHERE account_id=a AND transfer_id=t FOR SHARE;
    SELECT state INTO storage_state FROM app.relay_storage_reservations WHERE account_id=a AND transfer_id=t FOR SHARE;
    IF phase_now IS NULL OR ingress_generation IS NULL OR storage_state IS DISTINCT FROM 'reserved' THEN PERFORM app.guard_fail(); END IF;
    IF require_active THEN
        SELECT status INTO destination_state FROM app.account_devices WHERE account_id=a AND device_id=destination FOR SHARE;
        IF phase_now NOT IN ('stored_on_relay','receiving') OR holder IS DISTINCT FROM t OR destination_state IS DISTINCT FROM 'active'
            OR deadline IS NULL OR NOT isfinite(deadline) OR pg_catalog.clock_timestamp()>=deadline
            OR NOT EXISTS(SELECT 1 FROM app.relay_upload_packages WHERE account_id=a AND transfer_id=t)
            OR EXISTS(SELECT 1 FROM app.relay_upload_objects o LEFT JOIN app.relay_upload_progress p USING(account_id,transfer_id,object_id)
                WHERE o.account_id=a AND o.transfer_id=t AND p.committed_bytes IS DISTINCT FROM o.expected_bytes)
            OR EXISTS(SELECT 1 FROM app.relay_upload_attempts WHERE account_id=a AND transfer_id=t AND state='reserved') THEN PERFORM app.guard_fail(); END IF;
    END IF;
    RETURN deadline;
END;
$$;

CREATE FUNCTION app.guard_relay_egress_meter() RETURNS trigger LANGUAGE plpgsql SET search_path = '' AS $$
DECLARE allowed bigint; request_cap bigint;
BEGIN
    IF TG_OP='DELETE' THEN PERFORM app.guard_fail(); END IF;
    PERFORM app.guard_relay_egress_scope(NEW.account_id,NEW.transfer_id,true);
    SELECT limit_bytes,max_requests INTO allowed,request_cap FROM app.relay_egress_allowances WHERE account_id=NEW.account_id AND transfer_id=NEW.transfer_id;
    IF allowed IS NULL OR NEW.used_bytes>allowed OR NEW.generation>request_cap+1 THEN PERFORM app.guard_fail(); END IF;
    IF TG_OP='INSERT' THEN
        IF NEW.used_bytes<>0 OR NEW.generation<>1 THEN PERFORM app.guard_fail(); END IF;
    ELSE
        IF NEW.account_id IS DISTINCT FROM OLD.account_id OR NEW.transfer_id IS DISTINCT FROM OLD.transfer_id
            OR NEW.generation<>OLD.generation+1 OR NEW.used_bytes<=OLD.used_bytes THEN PERFORM app.guard_fail(); END IF;
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_relay_egress_meter_guard BEFORE INSERT OR UPDATE OR DELETE ON app.relay_egress_meters
    FOR EACH ROW EXECUTE FUNCTION app.guard_relay_egress_meter();

CREATE FUNCTION app.guard_relay_egress_reader() RETURNS trigger LANGUAGE plpgsql SET search_path = '' AS $$
DECLARE
    deadline timestamptz;
    meter_generation bigint;
    object_bytes bigint;
    lease_max bigint;
    chunk_size bigint;
    request_cap bigint;
    now_at timestamptz;
BEGIN
    IF TG_OP='DELETE' THEN PERFORM app.guard_fail(); END IF;
    deadline:=app.guard_relay_egress_scope(NEW.account_id,NEW.transfer_id,TG_OP='INSERT' OR NEW.state='completed');
    SELECT generation INTO meter_generation FROM app.relay_egress_meters WHERE account_id=NEW.account_id AND transfer_id=NEW.transfer_id FOR UPDATE;
    IF meter_generation IS NULL THEN PERFORM app.guard_fail(); END IF;
    IF TG_OP='INSERT' THEN
        SELECT o.expected_bytes,p.chunk_bytes INTO object_bytes,chunk_size FROM app.relay_upload_objects o
            JOIN app.relay_upload_packages p USING(account_id,transfer_id)
            WHERE o.account_id=NEW.account_id AND o.transfer_id=NEW.transfer_id AND o.object_id=NEW.object_id;
        SELECT max_reader_lease_secs,max_requests INTO lease_max,request_cap FROM app.relay_egress_allowances WHERE account_id=NEW.account_id AND transfer_id=NEW.transfer_id;
        -- Fresh DB clock after locks. App-supplied created_at cannot extend a lease.
        now_at:=pg_catalog.date_trunc('second',pg_catalog.clock_timestamp());
        NEW.created_at:=now_at;
        IF NEW.state<>'reserved' OR NEW.generation<>1 OR object_bytes IS NULL OR lease_max IS NULL
            OR NEW.offset_bytes::numeric+NEW.range_bytes>object_bytes OR NEW.offset_bytes%chunk_size<>0
            OR NEW.range_bytes<>LEAST(chunk_size,object_bytes-NEW.offset_bytes)
            OR meter_generation-1>=request_cap OR NEW.lease_until<=now_at
            OR NEW.lease_until>deadline OR extract(epoch FROM NEW.lease_until-now_at)>lease_max THEN PERFORM app.guard_fail(); END IF;
    ELSE
        IF NEW.account_id IS DISTINCT FROM OLD.account_id OR NEW.transfer_id IS DISTINCT FROM OLD.transfer_id OR NEW.request_id IS DISTINCT FROM OLD.request_id
            OR NEW.object_id IS DISTINCT FROM OLD.object_id OR NEW.owner_fence IS DISTINCT FROM OLD.owner_fence OR NEW.offset_bytes IS DISTINCT FROM OLD.offset_bytes
            OR NEW.range_bytes IS DISTINCT FROM OLD.range_bytes OR NEW.created_at IS DISTINCT FROM OLD.created_at OR NEW.lease_until IS DISTINCT FROM OLD.lease_until
            OR OLD.state<>'reserved' OR NEW.state NOT IN ('completed','aborted') OR NEW.generation<>2
            OR (NEW.state='completed' AND pg_catalog.clock_timestamp()>=OLD.lease_until) THEN PERFORM app.guard_fail(); END IF;
        -- Expiry alone is not drain evidence: only trusted composition may
        -- abort after quiescing an old reader/owner; no refund from any closure.
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_relay_egress_reader_guard BEFORE INSERT OR UPDATE OR DELETE ON app.relay_egress_readers
    FOR EACH ROW EXECUTE FUNCTION app.guard_relay_egress_reader();

CREATE FUNCTION app.validate_relay_egress_sum() RETURNS trigger LANGUAGE plpgsql SET search_path = '' AS $$
DECLARE current_used bigint; current_generation bigint; actual_used numeric; actual_count bigint;
BEGIN
    SELECT used_bytes,generation INTO current_used,current_generation FROM app.relay_egress_meters WHERE account_id=NEW.account_id AND transfer_id=NEW.transfer_id;
    SELECT COALESCE(sum(range_bytes),0),count(*) INTO actual_used,actual_count FROM app.relay_egress_readers WHERE account_id=NEW.account_id AND transfer_id=NEW.transfer_id;
    IF current_used IS DISTINCT FROM actual_used OR current_generation IS DISTINCT FROM actual_count+1 THEN PERFORM app.guard_fail(); END IF;
    RETURN NULL;
END;
$$;
CREATE CONSTRAINT TRIGGER trg_relay_egress_meter_sum AFTER INSERT OR UPDATE ON app.relay_egress_meters
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION app.validate_relay_egress_sum();
CREATE CONSTRAINT TRIGGER trg_relay_egress_reader_sum AFTER INSERT OR UPDATE ON app.relay_egress_readers
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION app.validate_relay_egress_sum();

CREATE FUNCTION app.guard_relay_egress_release() RETURNS trigger LANGUAGE plpgsql SET search_path = '' AS $$
BEGIN
    IF NEW.state='released' AND EXISTS(SELECT 1 FROM app.relay_egress_readers WHERE account_id=NEW.account_id AND transfer_id=NEW.transfer_id AND state='reserved') THEN PERFORM app.guard_fail(); END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_relay_egress_release_guard BEFORE UPDATE ON app.relay_storage_reservations
    FOR EACH ROW EXECUTE FUNCTION app.guard_relay_egress_release();

REVOKE ALL ON app.relay_egress_allowances,app.relay_egress_meters,app.relay_egress_readers FROM PUBLIC;
REVOKE ALL ON FUNCTION app.guard_relay_egress_allowance(),app.guard_relay_egress_scope(uuid,uuid,boolean),app.guard_relay_egress_meter(),app.guard_relay_egress_reader(),app.validate_relay_egress_sum(),app.guard_relay_egress_release() FROM PUBLIC;
GRANT SELECT ON app.relay_egress_allowances TO duetvault_app;
GRANT SELECT,INSERT,UPDATE (used_bytes,generation) ON app.relay_egress_meters TO duetvault_app;
GRANT SELECT,INSERT,UPDATE (state,generation) ON app.relay_egress_readers TO duetvault_app;
GRANT EXECUTE ON FUNCTION app.guard_relay_egress_scope(uuid,uuid,boolean) TO duetvault_app;
COMMIT;
