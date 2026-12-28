-- DRAFT: opaque part/attempt journal and exact durable ingress accounting.
-- docs/design-notes/postgres-schema-relay-upload-attempts.md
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
        '8da46738275d66ada4b58ae38a1e4d842f1f1284f53b82f6ae8dcae082dd9f38' THEN
        RAISE EXCEPTION 'duetvault relay upload attempt preflight failed';
    END IF;
END;
$preflight$;

-- Operational initial dev implementation serializes pending part/attempt per
-- transfer. No new business quota, retry allowance, deadline or egress rule;
-- existing domain transfer/ingress rules and 0041 limits still govern.
CREATE TABLE app.relay_upload_progress (
    account_id uuid NOT NULL,
    transfer_id uuid NOT NULL,
    object_id uuid NOT NULL,
    committed_bytes bigint NOT NULL CHECK (committed_bytes>=0),
    generation bigint NOT NULL CHECK (generation BETWEEN 1 AND 1000000000),
    last_part_id uuid,
    CONSTRAINT pk_relay_upload_progress PRIMARY KEY(account_id,transfer_id,object_id),
    CONSTRAINT fk_relay_upload_progress_object FOREIGN KEY(account_id,transfer_id,object_id)
        REFERENCES app.relay_upload_objects(account_id,transfer_id,object_id) ON DELETE RESTRICT,
    CONSTRAINT ck_relay_upload_progress_genesis CHECK ((generation=1 AND committed_bytes=0 AND last_part_id IS NULL)
        OR (generation>1 AND committed_bytes>0 AND last_part_id IS NOT NULL))
);
CREATE TABLE app.relay_upload_parts (
    account_id uuid NOT NULL,
    transfer_id uuid NOT NULL,
    part_id uuid NOT NULL CHECK (part_id<>'00000000-0000-0000-0000-000000000000'::uuid),
    object_id uuid NOT NULL,
    offset_bytes bigint NOT NULL CHECK (offset_bytes>=0),
    part_bytes bigint NOT NULL CHECK (part_bytes BETWEEN 1 AND 1048576),
    sha256 bytea NOT NULL CHECK (octet_length(sha256)=32),
    state text NOT NULL CHECK (state IN ('pending','committed')),
    generation bigint NOT NULL CHECK (generation IN (1,2)),
    CONSTRAINT pk_relay_upload_parts PRIMARY KEY(account_id,transfer_id,part_id),
    CONSTRAINT uq_relay_upload_parts_offset UNIQUE(account_id,transfer_id,object_id,offset_bytes),
    CONSTRAINT fk_relay_upload_parts_progress FOREIGN KEY(account_id,transfer_id,object_id)
        REFERENCES app.relay_upload_progress(account_id,transfer_id,object_id) ON DELETE RESTRICT,
    CONSTRAINT ck_relay_upload_parts_generation CHECK ((state='pending' AND generation=1) OR (state='committed' AND generation=2))
);
CREATE UNIQUE INDEX uq_relay_upload_pending_part ON app.relay_upload_parts(account_id,transfer_id) WHERE state='pending';
CREATE TABLE app.relay_upload_attempts (
    account_id uuid NOT NULL,
    transfer_id uuid NOT NULL,
    part_id uuid NOT NULL,
    attempt_id uuid NOT NULL CHECK (attempt_id<>'00000000-0000-0000-0000-000000000000'::uuid),
    owner_fence uuid NOT NULL CHECK (owner_fence<>'00000000-0000-0000-0000-000000000000'::uuid),
    reserved_bytes bigint NOT NULL CHECK (reserved_bytes BETWEEN 1 AND 1048576),
    attempt_kind text NOT NULL CHECK (attempt_kind IN ('initial','retry')),
    state text NOT NULL CHECK (state IN ('reserved','committed','aborted')),
    generation bigint NOT NULL CHECK (generation IN (1,2)),
    CONSTRAINT pk_relay_upload_attempts PRIMARY KEY(account_id,transfer_id,attempt_id),
    CONSTRAINT fk_relay_upload_attempts_part FOREIGN KEY(account_id,transfer_id,part_id)
        REFERENCES app.relay_upload_parts(account_id,transfer_id,part_id) ON DELETE RESTRICT,
    CONSTRAINT ck_relay_upload_attempts_generation CHECK ((state='reserved' AND generation=1)
        OR (state IN ('committed','aborted') AND generation=2))
);
CREATE INDEX ix_relay_upload_attempts_part ON app.relay_upload_attempts(account_id,transfer_id,part_id);
CREATE UNIQUE INDEX uq_relay_upload_reserved_attempt ON app.relay_upload_attempts(account_id,transfer_id) WHERE state='reserved';
CREATE UNIQUE INDEX uq_relay_upload_committed_attempt ON app.relay_upload_attempts(account_id,transfer_id,part_id) WHERE state='committed';

-- Every mutation is under the authoritative transfer and meter, capacity row,
-- progress, part, and attempt in canonical application lock order (when
-- required). No SQL evidence that bytes were actually written or deleted:
-- trusted composition must enforce live PoP/phase/deadline and disk fences.
CREATE FUNCTION app.guard_relay_upload_progress() RETURNS trigger
    LANGUAGE plpgsql SET search_path = ''
AS $$
DECLARE
    phase_now text;
    used_now numeric;
    capacity_state text;
    object_bytes bigint;
    part_row app.relay_upload_parts%ROWTYPE;
BEGIN
    IF TG_OP='DELETE' OR pg_catalog.current_setting('transaction_isolation')<>'read committed' THEN PERFORM app.guard_fail(); END IF;
    SELECT phase INTO phase_now FROM app.account_vault_transfers WHERE account_id=NEW.account_id AND transfer_id=NEW.transfer_id FOR SHARE;
    SELECT used_bytes INTO used_now FROM app.account_relay_admission_meters WHERE account_id=NEW.account_id AND transfer_id=NEW.transfer_id FOR SHARE;
    SELECT state INTO capacity_state FROM app.relay_storage_reservations WHERE account_id=NEW.account_id AND transfer_id=NEW.transfer_id FOR SHARE;
    SELECT expected_bytes INTO object_bytes FROM app.relay_upload_objects WHERE account_id=NEW.account_id AND transfer_id=NEW.transfer_id AND object_id=NEW.object_id;
    IF phase_now IS DISTINCT FROM 'transferring' OR used_now IS NULL OR capacity_state IS DISTINCT FROM 'reserved' OR object_bytes IS NULL THEN PERFORM app.guard_fail(); END IF;
    IF TG_OP='INSERT' THEN
        IF NEW.committed_bytes<>0 OR NEW.generation<>1 OR NEW.last_part_id IS NOT NULL THEN PERFORM app.guard_fail(); END IF;
    ELSE
        IF NEW.account_id IS DISTINCT FROM OLD.account_id OR NEW.transfer_id IS DISTINCT FROM OLD.transfer_id OR NEW.object_id IS DISTINCT FROM OLD.object_id
            OR NEW.generation<>OLD.generation+1 OR NEW.committed_bytes<=OLD.committed_bytes OR NEW.committed_bytes>object_bytes THEN PERFORM app.guard_fail(); END IF;
        SELECT * INTO part_row FROM app.relay_upload_parts WHERE account_id=NEW.account_id AND transfer_id=NEW.transfer_id AND part_id=NEW.last_part_id;
        IF NOT FOUND OR part_row.object_id IS DISTINCT FROM NEW.object_id OR part_row.state IS DISTINCT FROM 'committed'
            OR part_row.offset_bytes IS DISTINCT FROM OLD.committed_bytes OR NEW.committed_bytes::numeric IS DISTINCT FROM OLD.committed_bytes::numeric+part_row.part_bytes THEN PERFORM app.guard_fail(); END IF;
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_relay_upload_progress_guard BEFORE INSERT OR UPDATE OR DELETE ON app.relay_upload_progress
    FOR EACH ROW EXECUTE FUNCTION app.guard_relay_upload_progress();

CREATE FUNCTION app.guard_relay_upload_parts() RETURNS trigger
    LANGUAGE plpgsql SET search_path = ''
AS $$
DECLARE
    phase_now text;
    used_now numeric;
    capacity_state text;
    prefix_bytes bigint;
    object_bytes bigint;
    chunk_size bigint;
BEGIN
    IF TG_OP='DELETE' OR pg_catalog.current_setting('transaction_isolation')<>'read committed' THEN PERFORM app.guard_fail(); END IF;
    SELECT phase INTO phase_now FROM app.account_vault_transfers WHERE account_id=NEW.account_id AND transfer_id=NEW.transfer_id FOR SHARE;
    SELECT used_bytes INTO used_now FROM app.account_relay_admission_meters WHERE account_id=NEW.account_id AND transfer_id=NEW.transfer_id FOR SHARE;
    SELECT state INTO capacity_state FROM app.relay_storage_reservations WHERE account_id=NEW.account_id AND transfer_id=NEW.transfer_id FOR SHARE;
    SELECT committed_bytes INTO prefix_bytes FROM app.relay_upload_progress WHERE account_id=NEW.account_id AND transfer_id=NEW.transfer_id AND object_id=NEW.object_id FOR UPDATE;
    SELECT o.expected_bytes,p.chunk_bytes INTO object_bytes,chunk_size FROM app.relay_upload_objects o JOIN app.relay_upload_packages p USING(account_id,transfer_id)
        WHERE o.account_id=NEW.account_id AND o.transfer_id=NEW.transfer_id AND o.object_id=NEW.object_id;
    IF phase_now IS DISTINCT FROM 'transferring' OR used_now IS NULL OR capacity_state IS DISTINCT FROM 'reserved' OR prefix_bytes IS NULL OR object_bytes IS NULL OR chunk_size IS NULL
        OR NEW.offset_bytes IS DISTINCT FROM prefix_bytes OR NEW.offset_bytes>=object_bytes OR NEW.offset_bytes%chunk_size<>0
        OR NEW.part_bytes IS DISTINCT FROM least(chunk_size,object_bytes-NEW.offset_bytes) THEN PERFORM app.guard_fail(); END IF;
    IF TG_OP='INSERT' THEN
        IF NEW.state<>'pending' OR NEW.generation<>1 THEN PERFORM app.guard_fail(); END IF;
    ELSE
        IF NEW.account_id IS DISTINCT FROM OLD.account_id OR NEW.transfer_id IS DISTINCT FROM OLD.transfer_id OR NEW.part_id IS DISTINCT FROM OLD.part_id
            OR NEW.object_id IS DISTINCT FROM OLD.object_id OR NEW.offset_bytes IS DISTINCT FROM OLD.offset_bytes OR NEW.part_bytes IS DISTINCT FROM OLD.part_bytes OR NEW.sha256 IS DISTINCT FROM OLD.sha256
            OR OLD.state<>'pending' OR NEW.state<>'committed' OR NEW.generation<>2
            OR NOT EXISTS(SELECT 1 FROM app.relay_upload_attempts WHERE account_id=NEW.account_id AND transfer_id=NEW.transfer_id AND part_id=NEW.part_id AND state='committed') THEN PERFORM app.guard_fail(); END IF;
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_relay_upload_parts_guard BEFORE INSERT OR UPDATE OR DELETE ON app.relay_upload_parts
    FOR EACH ROW EXECUTE FUNCTION app.guard_relay_upload_parts();

CREATE FUNCTION app.guard_relay_upload_attempts() RETURNS trigger
    LANGUAGE plpgsql SET search_path = ''
AS $$
DECLARE
    phase_now text;
    meter_generation bigint;
    capacity_state text;
    attempt_limit bigint;
    part_row app.relay_upload_parts%ROWTYPE;
    existing_count bigint;
    previous_part_attempt boolean;
BEGIN
    IF TG_OP='DELETE' OR pg_catalog.current_setting('transaction_isolation')<>'read committed' THEN PERFORM app.guard_fail(); END IF;
    SELECT phase INTO phase_now FROM app.account_vault_transfers WHERE account_id=NEW.account_id AND transfer_id=NEW.transfer_id FOR SHARE;
    SELECT generation INTO meter_generation FROM app.account_relay_admission_meters WHERE account_id=NEW.account_id AND transfer_id=NEW.transfer_id FOR UPDATE;
    SELECT state INTO capacity_state FROM app.relay_storage_reservations WHERE account_id=NEW.account_id AND transfer_id=NEW.transfer_id FOR SHARE;
    SELECT p.* INTO part_row FROM app.relay_upload_parts p WHERE account_id=NEW.account_id AND transfer_id=NEW.transfer_id AND part_id=NEW.part_id FOR UPDATE;
    SELECT p.attempt_limit INTO attempt_limit FROM app.relay_upload_packages p WHERE account_id=NEW.account_id AND transfer_id=NEW.transfer_id;
    IF meter_generation IS NULL OR capacity_state IS DISTINCT FROM 'reserved' OR part_row.part_id IS NULL OR attempt_limit IS NULL
        OR NEW.reserved_bytes IS DISTINCT FROM part_row.part_bytes OR part_row.state IS DISTINCT FROM 'pending' THEN PERFORM app.guard_fail(); END IF;
    IF TG_OP='INSERT' THEN
        SELECT count(*),COALESCE(bool_or(part_id=NEW.part_id),false) INTO existing_count,previous_part_attempt
            FROM app.relay_upload_attempts WHERE account_id=NEW.account_id AND transfer_id=NEW.transfer_id;
        IF phase_now IS DISTINCT FROM 'transferring' OR NEW.state<>'reserved' OR NEW.generation<>1 OR existing_count>=attempt_limit
            OR NEW.attempt_kind IS DISTINCT FROM (CASE WHEN previous_part_attempt THEN 'retry' ELSE 'initial' END) THEN PERFORM app.guard_fail(); END IF;
    ELSE
        IF NEW.account_id IS DISTINCT FROM OLD.account_id OR NEW.transfer_id IS DISTINCT FROM OLD.transfer_id OR NEW.part_id IS DISTINCT FROM OLD.part_id
            OR NEW.attempt_id IS DISTINCT FROM OLD.attempt_id OR NEW.owner_fence IS DISTINCT FROM OLD.owner_fence OR NEW.reserved_bytes IS DISTINCT FROM OLD.reserved_bytes
            OR NEW.attempt_kind IS DISTINCT FROM OLD.attempt_kind OR OLD.state<>'reserved' OR NEW.state NOT IN ('committed','aborted') OR NEW.generation<>2
            OR (NEW.state='committed' AND phase_now IS DISTINCT FROM 'transferring') THEN PERFORM app.guard_fail(); END IF;
        -- Aborting is also allowed after domain terminal while capacity is
        -- still reserved. Caller has fenced/drained the old writer first.
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_relay_upload_attempts_guard BEFORE INSERT OR UPDATE OR DELETE ON app.relay_upload_attempts
    FOR EACH ROW EXECUTE FUNCTION app.guard_relay_upload_attempts();

-- Only for declared packages: every attempt charges its full reserved bytes,
-- even aborted; no refund. Existing 0024 legacy rows remain unchanged.
CREATE FUNCTION app.validate_relay_upload_attempt_meter() RETURNS trigger
    LANGUAGE plpgsql SET search_path = ''
AS $$
DECLARE
    current_used numeric;
    current_generation bigint;
    actual_used numeric;
    actual_attempts bigint;
BEGIN
    IF NOT EXISTS(SELECT 1 FROM app.relay_upload_packages WHERE account_id=NEW.account_id AND transfer_id=NEW.transfer_id) THEN
        IF TG_TABLE_NAME='relay_upload_attempts' THEN PERFORM app.guard_fail(); END IF;
        RETURN NULL;
    END IF;
    SELECT used_bytes,generation INTO current_used,current_generation FROM app.account_relay_admission_meters WHERE account_id=NEW.account_id AND transfer_id=NEW.transfer_id;
    SELECT COALESCE(sum(reserved_bytes),0),count(*) INTO actual_used,actual_attempts FROM app.relay_upload_attempts WHERE account_id=NEW.account_id AND transfer_id=NEW.transfer_id;
    IF current_used IS DISTINCT FROM actual_used OR current_generation IS DISTINCT FROM actual_attempts+1 THEN PERFORM app.guard_fail(); END IF;
    RETURN NULL;
END;
$$;
CREATE CONSTRAINT TRIGGER trg_relay_upload_attempt_meter_valid AFTER INSERT OR UPDATE ON app.relay_upload_attempts
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION app.validate_relay_upload_attempt_meter();
CREATE CONSTRAINT TRIGGER trg_relay_upload_meter_attempt_valid AFTER UPDATE ON app.account_relay_admission_meters
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION app.validate_relay_upload_attempt_meter();

-- At commit, the affected object's prefix matches committed part history,
-- and a pending part has an attempt history but no committed attempt. Full
-- contiguous grid is established by insert/advance guards at write time.
CREATE FUNCTION app.validate_relay_upload_progress() RETURNS trigger
    LANGUAGE plpgsql SET search_path = ''
AS $$
DECLARE
    affected_object uuid;
    progress_row app.relay_upload_progress%ROWTYPE;
    actual_prefix numeric;
    actual_parts bigint;
BEGIN
    IF TG_TABLE_NAME = 'relay_upload_attempts' THEN
        SELECT object_id INTO affected_object FROM app.relay_upload_parts WHERE account_id=NEW.account_id AND transfer_id=NEW.transfer_id AND part_id=NEW.part_id;
    ELSE
        affected_object := NEW.object_id;
    END IF;
    SELECT * INTO progress_row FROM app.relay_upload_progress WHERE account_id=NEW.account_id AND transfer_id=NEW.transfer_id AND object_id=affected_object;
    IF NOT FOUND THEN PERFORM app.guard_fail(); END IF;
    SELECT COALESCE(sum(part_bytes),0),count(*) INTO actual_prefix,actual_parts FROM app.relay_upload_parts
        WHERE account_id=NEW.account_id AND transfer_id=NEW.transfer_id AND object_id=affected_object AND state='committed';
    IF actual_prefix IS DISTINCT FROM progress_row.committed_bytes::numeric OR progress_row.generation IS DISTINCT FROM actual_parts+1
        OR EXISTS(SELECT 1 FROM app.relay_upload_parts p WHERE p.account_id=NEW.account_id AND p.transfer_id=NEW.transfer_id AND p.object_id=affected_object
            AND (NOT EXISTS(SELECT 1 FROM app.relay_upload_attempts a WHERE (a.account_id,a.transfer_id,a.part_id)=(p.account_id,p.transfer_id,p.part_id))
                OR (p.state='committed') IS DISTINCT FROM EXISTS(SELECT 1 FROM app.relay_upload_attempts a WHERE (a.account_id,a.transfer_id,a.part_id)=(p.account_id,p.transfer_id,p.part_id) AND a.state='committed')
                OR (p.state='committed' AND EXISTS(SELECT 1 FROM app.relay_upload_attempts a WHERE (a.account_id,a.transfer_id,a.part_id)=(p.account_id,p.transfer_id,p.part_id) AND a.state='reserved')))) THEN PERFORM app.guard_fail(); END IF;
    RETURN NULL;
END;
$$;
CREATE CONSTRAINT TRIGGER trg_relay_upload_progress_valid AFTER INSERT OR UPDATE ON app.relay_upload_progress
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION app.validate_relay_upload_progress();
CREATE CONSTRAINT TRIGGER trg_relay_upload_parts_valid AFTER INSERT OR UPDATE ON app.relay_upload_parts
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION app.validate_relay_upload_progress();
CREATE CONSTRAINT TRIGGER trg_relay_upload_attempts_valid AFTER INSERT OR UPDATE ON app.relay_upload_attempts
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION app.validate_relay_upload_progress();

-- Storage reservation release must not bypass an outstanding writer. Caller
-- holds authoritative meter lock and verifies actual filesystem absence.
CREATE FUNCTION app.guard_relay_upload_release() RETURNS trigger
    LANGUAGE plpgsql SET search_path = ''
AS $$
BEGIN
    IF NEW.state='released' AND EXISTS(SELECT 1 FROM app.relay_upload_attempts WHERE account_id=NEW.account_id AND transfer_id=NEW.transfer_id AND state='reserved') THEN PERFORM app.guard_fail(); END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_relay_upload_release_guard BEFORE UPDATE ON app.relay_storage_reservations
    FOR EACH ROW EXECUTE FUNCTION app.guard_relay_upload_release();

REVOKE ALL ON app.relay_upload_progress,app.relay_upload_parts,app.relay_upload_attempts FROM PUBLIC;
REVOKE ALL ON FUNCTION app.guard_relay_upload_progress(),app.guard_relay_upload_parts(),app.guard_relay_upload_attempts(),app.validate_relay_upload_attempt_meter(),app.validate_relay_upload_progress(),app.guard_relay_upload_release() FROM PUBLIC;
GRANT SELECT,INSERT,UPDATE (committed_bytes,generation,last_part_id) ON app.relay_upload_progress TO duetvault_app;
GRANT SELECT,INSERT,UPDATE (state,generation) ON app.relay_upload_parts,app.relay_upload_attempts TO duetvault_app;
COMMIT;
