-- Fixture-only pre-copy cloud migration abort; provisional prior pin pending.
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
        '6fef03a74db3a6930fbee43757c57df57410c32a6691ed15790bdc1f8fa19b39' THEN
        RAISE EXCEPTION 'duetvault cloud migration fixture preflight failed';
    END IF;
END;
$preflight$;

-- First fixture migration only; normal provider authorization remains absent.
-- One durable run preserves genesis for ledger rehydration permanently.
ALTER TABLE app.space_fixture_object_ids DROP CONSTRAINT space_fixture_object_ids_origin_check;
ALTER TABLE app.space_fixture_object_ids ADD CONSTRAINT ck_space_fixture_object_ids_origin
    CHECK(origin IN('upload','transfer_destination','cloud_migration_destination'));

CREATE TABLE app.space_fixture_cloud_migration_runs (
    migration_id uuid PRIMARY KEY CHECK(migration_id<>'00000000-0000-0000-0000-000000000000'),
    space_id uuid NOT NULL UNIQUE REFERENCES app.spaces(space_id),
    owner uuid NOT NULL REFERENCES app.accounts(account_id),
    member uuid REFERENCES app.accounts(account_id),
    actor_device uuid NOT NULL CHECK(actor_device<>'00000000-0000-0000-0000-000000000000'),
    actor_session uuid NOT NULL CHECK(actor_session<>'00000000-0000-0000-0000-000000000000'),
    CHECK(member IS NULL OR member<>owner),
    source_cloud uuid NOT NULL REFERENCES app.account_cloud_connections(cloud_connection_id),
    source_storage uuid NOT NULL REFERENCES app.account_cloud_connections(storage_connection_id),
    destination_cloud uuid NOT NULL REFERENCES app.account_cloud_connections(cloud_connection_id),
    destination_storage uuid NOT NULL REFERENCES app.account_cloud_connections(storage_connection_id),
    source_storage_genesis_operation uuid NOT NULL,
    epoch bigint NOT NULL CHECK(epoch>0),
    policy_version bigint NOT NULL CHECK(policy_version>0),
    manifest_version bigint NOT NULL CHECK(manifest_version>0),
    total_objects bigint NOT NULL CHECK(total_objects>0 AND total_objects<=1024),
    total_bytes numeric NOT NULL CHECK(total_bytes>0),
    availability_bytes numeric NOT NULL CHECK(availability_bytes>=total_bytes),
    begin_operation uuid NOT NULL UNIQUE,
    hold_quota_operation uuid NOT NULL UNIQUE,
    begin_at timestamptz NOT NULL,
    begin_txid xid8 NOT NULL,
    phase text NOT NULL CHECK(phase IN('copying','aborted_cleanup_pending','complete')),
    abort_operation uuid UNIQUE,
    abort_at timestamptz,
    abort_txid xid8,
    cleanup_operation uuid UNIQUE,
    release_quota_operation uuid UNIQUE,
    cleanup_at timestamptz,
    cleanup_txid xid8,
    CHECK(source_cloud<>destination_cloud AND source_storage<>destination_storage),
    CHECK((phase='copying' AND num_nonnulls(abort_operation,abort_at,abort_txid,cleanup_operation,release_quota_operation,cleanup_at,cleanup_txid)=0)
       OR (phase='aborted_cleanup_pending' AND num_nonnulls(abort_operation,abort_at,abort_txid)=3 AND num_nonnulls(cleanup_operation,release_quota_operation,cleanup_at,cleanup_txid)=0)
       OR (phase='complete' AND num_nonnulls(abort_operation,abort_at,abort_txid,cleanup_operation,release_quota_operation,cleanup_at,cleanup_txid)=7)),
    CHECK(abort_at IS NULL OR abort_at>=begin_at),
    CHECK(cleanup_at IS NULL OR cleanup_at>=abort_at),
    FOREIGN KEY(space_id,source_storage_genesis_operation) REFERENCES app.space_operation_ledger_entries(space_id,operation_id),
    FOREIGN KEY(space_id,begin_operation) REFERENCES app.space_operation_ledger_entries(space_id,operation_id) DEFERRABLE INITIALLY DEFERRED,
    FOREIGN KEY(space_id,abort_operation) REFERENCES app.space_operation_ledger_entries(space_id,operation_id) DEFERRABLE INITIALLY DEFERRED,
    FOREIGN KEY(space_id,cleanup_operation) REFERENCES app.space_operation_ledger_entries(space_id,operation_id) DEFERRABLE INITIALLY DEFERRED
);
CREATE TABLE app.space_fixture_cloud_migration_objects (
    migration_id uuid NOT NULL REFERENCES app.space_fixture_cloud_migration_runs(migration_id),
    source_object uuid NOT NULL REFERENCES app.space_upload_object_registry(object_id),
    destination_object uuid NOT NULL UNIQUE REFERENCES app.space_fixture_object_ids(object_id),
    ciphertext_size numeric NOT NULL CHECK(ciphertext_size>0),
    ciphertext_digest bytea NOT NULL CHECK(octet_length(ciphertext_digest)=32),
    state text NOT NULL CHECK(state IN('reserved','purge_claimed','purged')),
    fence bigint NOT NULL CHECK(fence>=0),
    claim_worker uuid,
    claim_until timestamptz,
    purge_confirmed_at timestamptz,
    PRIMARY KEY(migration_id,source_object),
    CHECK(source_object<>destination_object),
    CHECK((state='reserved' AND fence=0 AND num_nonnulls(claim_worker,claim_until,purge_confirmed_at)=0)
      OR (state='purge_claimed' AND fence>0 AND num_nonnulls(claim_worker,claim_until)=2 AND purge_confirmed_at IS NULL)
      OR (state='purged' AND fence>0 AND num_nonnulls(claim_worker,claim_until)=0 AND purge_confirmed_at IS NOT NULL))
);
CREATE FUNCTION app.guard_space_fixture_cloud_migration_run() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
DECLARE st record; s record; l record;
BEGIN
    IF TG_OP='DELETE' THEN PERFORM app.guard_fail(); END IF;
    SELECT * INTO s FROM app.spaces WHERE space_id=NEW.space_id FOR UPDATE;
    SELECT * INTO st FROM app.space_cloud_storages WHERE space_id=NEW.space_id FOR UPDATE;
    SELECT * INTO l FROM app.space_lifecycles WHERE space_id=NEW.space_id FOR SHARE;
    IF s.owner_account_id IS DISTINCT FROM NEW.owner OR st.owner_account_id IS DISTINCT FROM NEW.owner
        OR (st.destination_cloud_connection_id,st.destination_storage_connection_id) IS DISTINCT FROM (NEW.source_cloud,NEW.source_storage) THEN
        PERFORM app.guard_fail();
    END IF;
    IF TG_OP='INSERT' THEN
        IF NEW.phase<>'copying' OR NEW.begin_txid<>pg_current_xact_id() OR NEW.begin_at>clock_timestamp()
          OR st.phase<>'idle' OR st.generation<>1 OR st.last_operation_kind<>'genesis'
          OR st.last_operation_id<>NEW.source_storage_genesis_operation
          OR NEW.member IS NULL OR NEW.member IS DISTINCT FROM l.member_account_id
          OR NOT EXISTS(SELECT 1 FROM app.account_device_registries dr
              JOIN app.account_devices d ON d.account_id=dr.account_id AND d.device_id=dr.primary_device_id
              JOIN app.account_auth_session_device_bindings b ON b.account_id=d.account_id AND b.device_id=d.device_id
              JOIN app.account_auth_sessions a ON a.account_id=b.account_id AND a.session_id=b.session_id
              JOIN app.account_locks lk ON lk.account_id=dr.account_id
              JOIN app.account_closures cl ON cl.account_id=dr.account_id
              JOIN app.account_email_changes em ON em.account_id=dr.account_id
              WHERE dr.account_id=NEW.owner AND d.device_id=NEW.actor_device AND d.status='active'
              AND b.session_id=NEW.actor_session AND a.level='otp_only' AND a.revoked_at IS NULL
              AND a.issued_at<=NEW.begin_at AND a.expires_at>NEW.begin_at AND a.email_identity_id=em.current_identity_id
              AND lk.state_kind='unlocked' AND cl.state_kind='active' AND em.state_kind='idle')
          OR (s.epoch,s.policy_version,s.manifest_version) IS DISTINCT FROM (NEW.epoch,NEW.policy_version,NEW.manifest_version)
          OR l.phase_kind<>'open' OR l.security_lock OR l.cloud_quota_policy_lock OR l.expired_awaiting_extension OR l.over_limit_since IS NOT NULL
          OR EXISTS(SELECT 1 FROM app.space_fixture_security_fences f WHERE f.space_id=NEW.space_id)
          OR NOT EXISTS(SELECT 1 FROM app.account_cloud_connections a,app.account_cloud_connections b
              WHERE a.owner_account_id=NEW.owner AND b.owner_account_id=NEW.owner
              AND (a.cloud_connection_id,a.storage_connection_id)=(NEW.source_cloud,NEW.source_storage)
              AND (b.cloud_connection_id,b.storage_connection_id)=(NEW.destination_cloud,NEW.destination_storage)
              AND a.state_kind='connected' AND b.state_kind='connected' AND a.generation=1 AND b.generation=1
              AND (a.provider,a.provider_account_ref_id)<>(b.provider,b.provider_account_ref_id))
        THEN PERFORM app.guard_fail(); END IF;
    ELSE
        IF (to_jsonb(NEW)-ARRAY['phase','abort_operation','abort_at','abort_txid','cleanup_operation','release_quota_operation','cleanup_at','cleanup_txid'])
           IS DISTINCT FROM (to_jsonb(OLD)-ARRAY['phase','abort_operation','abort_at','abort_txid','cleanup_operation','release_quota_operation','cleanup_at','cleanup_txid'])
        THEN PERFORM app.guard_fail(); END IF;
        IF OLD.phase='copying' AND NEW.phase='aborted_cleanup_pending'
          AND st.phase='copying' AND st.migration_id=OLD.migration_id AND NEW.abort_at<=clock_timestamp()
          AND NEW.abort_txid=pg_current_xact_id() AND NEW.member IS NOT DISTINCT FROM l.member_account_id
        THEN RETURN NEW; END IF;
        IF OLD.phase='aborted_cleanup_pending' AND NEW.phase='complete'
          AND st.phase='aborted_cleanup_pending' AND st.migration_id=OLD.migration_id
          AND NEW.abort_operation=OLD.abort_operation AND NEW.abort_at=OLD.abort_at AND NEW.abort_txid=OLD.abort_txid
          AND NEW.cleanup_at<=clock_timestamp() AND NEW.cleanup_txid=pg_current_xact_id()
          AND NOT EXISTS(SELECT 1 FROM app.space_fixture_cloud_migration_objects o WHERE o.migration_id=OLD.migration_id AND o.state<>'purged')
        THEN RETURN NEW; END IF;
        PERFORM app.guard_fail();
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_space_fixture_cloud_migration_run BEFORE INSERT OR UPDATE OR DELETE ON app.space_fixture_cloud_migration_runs FOR EACH ROW EXECUTE FUNCTION app.guard_space_fixture_cloud_migration_run();
CREATE FUNCTION app.guard_space_fixture_cloud_migration_object() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
DECLARE r record; now_at timestamptz;
BEGIN
    IF TG_OP='DELETE' THEN PERFORM app.guard_fail(); END IF;
    SELECT * INTO r FROM app.space_fixture_cloud_migration_runs WHERE migration_id=NEW.migration_id FOR UPDATE;
    IF NOT FOUND THEN PERFORM app.guard_fail(); END IF;
    IF TG_OP='INSERT' THEN
        IF r.phase<>'copying' OR r.begin_txid<>pg_current_xact_id() OR NEW.state<>'reserved'
          OR NOT EXISTS(SELECT 1 FROM app.space_upload_object_registry o JOIN app.space_item_uploads u USING(upload_id)
            JOIN app.space_item_deletions i ON i.space_id=u.space_id AND i.item_id=u.item_id
            WHERE o.object_id=NEW.source_object AND o.space_id=r.space_id AND o.state='committed' AND u.state='committed'
            AND i.state='present' AND (o.cloud_connection_id,o.storage_connection_id)=(r.source_cloud,r.source_storage)
            AND o.ciphertext_size=NEW.ciphertext_size AND o.ciphertext_digest=NEW.ciphertext_digest)
        THEN PERFORM app.guard_fail(); END IF;
        RETURN NEW;
    END IF;
    IF (to_jsonb(NEW)-ARRAY['state','fence','claim_worker','claim_until','purge_confirmed_at'])
       IS DISTINCT FROM (to_jsonb(OLD)-ARRAY['state','fence','claim_worker','claim_until','purge_confirmed_at'])
       OR r.phase<>'aborted_cleanup_pending' THEN PERFORM app.guard_fail(); END IF;
    now_at:=clock_timestamp();
    IF NEW.state='purge_claimed' AND NEW.fence=OLD.fence+1 AND NEW.claim_until>now_at
       AND NEW.claim_until<=now_at+interval '120 seconds'
       AND (OLD.state='reserved' OR (OLD.state='purge_claimed' AND OLD.claim_until<=now_at))
    THEN RETURN NEW; END IF;
    IF NEW.state='purged' AND OLD.state='purge_claimed' AND NEW.fence=OLD.fence
       AND OLD.claim_until>now_at AND NEW.purge_confirmed_at<=now_at
       AND NEW.purge_confirmed_at>=r.abort_at
    THEN RETURN NEW; END IF;
    PERFORM app.guard_fail();
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_space_fixture_cloud_migration_object BEFORE INSERT OR UPDATE OR DELETE ON app.space_fixture_cloud_migration_objects FOR EACH ROW EXECUTE FUNCTION app.guard_space_fixture_cloud_migration_object();
CREATE FUNCTION app.reserve_space_fixture_cloud_migration_destination_id() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
BEGIN
    INSERT INTO app.space_fixture_object_ids(object_id,origin) VALUES(NEW.destination_object,'cloud_migration_destination');
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_space_fixture_cloud_migration_reserve_id BEFORE INSERT ON app.space_fixture_cloud_migration_objects FOR EACH ROW EXECUTE FUNCTION app.reserve_space_fixture_cloud_migration_destination_id();

-- A storage phase transition consumes the existing full xid8 one-use head
-- witness and also matches its independent run. No app-only bypass to Idle.
CREATE FUNCTION app.guard_cloud_migration_fixture_storage() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
DECLARE r record;
BEGIN
    IF NEW.last_operation_id=OLD.last_operation_id THEN RETURN NEW; END IF;
    IF NEW.last_operation_kind='observe_ownership_transfer' THEN
        IF EXISTS(SELECT 1 FROM app.space_fixture_cloud_migration_runs WHERE space_id=NEW.space_id) THEN PERFORM app.guard_fail(); END IF;
        RETURN NEW;
    END IF;
    SELECT * INTO r FROM app.space_fixture_cloud_migration_runs WHERE space_id=NEW.space_id FOR SHARE;
    IF NOT FOUND OR NEW.owner_account_id<>r.owner
        OR (NEW.destination_cloud_connection_id,NEW.destination_storage_connection_id)<>(r.source_cloud,r.source_storage)
        OR NEW.generation<>OLD.generation+1 THEN PERFORM app.guard_fail(); END IF;
    IF OLD.phase='idle' AND NEW.phase='copying' AND NEW.last_operation_kind='begin'
      AND r.phase='copying' AND r.begin_txid=pg_current_xact_id() AND NEW.last_operation_id=r.begin_operation
      AND NEW.last_event_at=r.begin_at AND NEW.actor_account_id=r.owner AND NEW.device_id=r.actor_device AND NEW.mode='manual'
      AND NEW.method='vault_password' AND NEW.free_space_bytes=r.availability_bytes
      AND (NEW.operation_epoch,NEW.operation_policy_version)=(r.epoch,r.policy_version)
      AND EXISTS(SELECT 1 FROM app.account_cloud_connections a,app.account_cloud_connections b
          WHERE a.owner_account_id=r.owner AND b.owner_account_id=r.owner
            AND (a.cloud_connection_id,a.storage_connection_id)=(r.source_cloud,r.source_storage)
            AND (b.cloud_connection_id,b.storage_connection_id)=(r.destination_cloud,r.destination_storage)
            AND a.state_kind='connected' AND b.state_kind='connected'
            AND (NEW.source_provider,NEW.source_provider_account_ref_id,NEW.source_oauth_scope_binding_id)=(a.provider,a.provider_account_ref_id,a.oauth_scope_binding_id)
            AND (NEW.destination_provider,NEW.destination_provider_account_ref_id,NEW.destination_oauth_scope_binding_id)=(b.provider,b.provider_account_ref_id,b.oauth_scope_binding_id)
            AND NEW.source_serving='usable' AND NEW.destination_serving='usable')
      AND NEW.quota_limit_bytes=5368709120
      AND (NEW.quota_used_bytes,NEW.quota_reserved_bytes)=(SELECT
          COALESCE(sum(q.bytes) FILTER(WHERE q.state='used'),0),
          COALESCE(sum(q.bytes) FILTER(WHERE q.state='reserved' OR (q.entry_kind='migration_copy' AND q.state='held' AND q.held_at+interval '7 days'<=r.begin_at)),0)
          FROM app.account_quota_ledger_entries q WHERE q.account_id=r.owner)
      AND NEW.migration_id=r.migration_id AND NEW.last_migration_id=r.migration_id
      AND (NEW.from_cloud_connection_id,NEW.from_storage_connection_id,NEW.to_cloud_connection_id,NEW.to_storage_connection_id)=(r.source_cloud,r.source_storage,r.destination_cloud,r.destination_storage)
      AND (NEW.total_objects,NEW.total_bytes,NEW.copied_objects,NEW.copied_bytes)=(r.total_objects,r.total_bytes,0,0)
      AND (NEW.fence_epoch,NEW.fence_policy_version)=(r.epoch,r.policy_version)
    THEN RETURN NEW; END IF;
    IF OLD.phase='copying' AND NEW.phase='aborted_cleanup_pending' AND NEW.last_operation_kind='abort'
      AND r.phase='aborted_cleanup_pending' AND NEW.last_operation_id=r.abort_operation AND NEW.last_event_at=r.abort_at
      AND NEW.actor_account_id=r.owner AND NEW.aborter='owner' AND NEW.migration_id=r.migration_id
      AND (NEW.from_cloud_connection_id,NEW.from_storage_connection_id,NEW.to_cloud_connection_id,NEW.to_storage_connection_id)=(r.source_cloud,r.source_storage,r.destination_cloud,r.destination_storage)
      AND (NEW.total_objects,NEW.total_bytes,NEW.copied_objects,NEW.copied_bytes)=(r.total_objects,r.total_bytes,0,0)
      AND (NEW.fence_epoch,NEW.fence_policy_version)=(r.epoch,r.policy_version)
    THEN RETURN NEW; END IF;
    IF OLD.phase='aborted_cleanup_pending' AND NEW.phase='idle' AND NEW.last_operation_kind='confirm_cleanup'
      AND r.phase='complete' AND NEW.last_operation_id=r.cleanup_operation AND NEW.last_event_at=r.cleanup_at
      AND NEW.last_migration_id=r.migration_id AND NEW.cleanup_kind='partial_destination_copy' AND NEW.cleanup_conclusion='confirmed'
    THEN RETURN NEW; END IF;
    PERFORM app.guard_fail();
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_cloud_migration_fixture_storage BEFORE UPDATE ON app.space_cloud_storages FOR EACH ROW EXECUTE FUNCTION app.guard_cloud_migration_fixture_storage();

-- Validate the whole atomic source, plan and native quota/audit effects.
CREATE FUNCTION app.validate_cloud_migration_fixture_run() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
DECLARE r record; st record; q record; n bigint; b numeric;
BEGIN
    SELECT * INTO r FROM app.space_fixture_cloud_migration_runs WHERE migration_id=NEW.migration_id;
    SELECT * INTO st FROM app.space_cloud_storages WHERE space_id=r.space_id;
    SELECT * INTO q FROM app.account_quota_ledger_entries WHERE account_id=r.owner AND entry_id=r.migration_id;
    SELECT count(*),coalesce(sum(ciphertext_size),0) INTO n,b FROM app.space_fixture_cloud_migration_objects WHERE migration_id=r.migration_id;
    IF n<>r.total_objects OR b<>r.total_bytes OR q.entry_kind IS DISTINCT FROM 'migration_copy'
      OR (q.space_id,q.bytes,q.from_connection_id,q.to_connection_id,q.held_at) IS DISTINCT FROM (r.space_id,r.total_bytes,r.source_storage,r.destination_storage,r.begin_at)
      OR (st.destination_cloud_connection_id,st.destination_storage_connection_id) IS DISTINCT FROM (r.source_cloud,r.source_storage)
      OR NOT EXISTS(SELECT 1 FROM app.space_operation_ledger_entries e JOIN app.space_audit_log_entries a ON a.space_id=e.space_id AND a.source_operation_id=e.operation_id
          WHERE e.space_id=r.space_id AND e.operation_id=r.begin_operation AND e.family='space_cloud_migration' AND e.kind='begin' AND e.outcome='applied'
          AND e.recorded_at=r.begin_at AND a.source_kind='migration' AND a.kind='migration_begun' AND a.migration_mode='manual' AND a.actor_account_id=r.owner AND a.occurred_at=r.begin_at)
    THEN PERFORM app.guard_fail(); END IF;
    IF TG_OP='INSERT' AND NOT EXISTS(
        SELECT 1 FROM app.account_quota_ledgers h
        WHERE h.account_id=r.owner AND h.last_operation_id=r.hold_quota_operation
          AND h.last_operation_kind='hold_migration' AND h.last_operation_occurred_at=r.begin_at
          AND h.last_operation_migration_id=r.migration_id AND h.last_operation_space_id=r.space_id
          AND h.last_operation_owner_account_id=r.owner AND h.last_operation_bytes=r.total_bytes
          AND h.last_operation_from_connection_id=r.source_storage AND h.last_operation_to_connection_id=r.destination_storage
          AND h.last_operation_limit_bytes=st.quota_limit_bytes
          AND r.begin_txid=pg_current_xact_id()
    ) THEN PERFORM app.guard_fail(); END IF;
    IF NEW.phase='complete' AND NOT EXISTS(
        SELECT 1 FROM app.account_quota_ledgers h
        WHERE h.account_id=r.owner AND h.last_operation_id=r.release_quota_operation
          AND h.last_operation_kind='release_migration' AND h.last_operation_occurred_at=r.cleanup_at
          AND h.last_operation_migration_id=r.migration_id AND h.last_operation_space_id=r.space_id
          AND h.last_operation_owner_account_id=r.owner AND h.last_operation_bytes=r.total_bytes
          AND r.cleanup_txid=pg_current_xact_id()
    ) THEN PERFORM app.guard_fail(); END IF;
    IF TG_OP='INSERT' AND EXISTS(SELECT 1 FROM app.space_upload_object_registry o JOIN app.space_item_uploads u USING(upload_id)
        WHERE o.space_id=r.space_id AND o.state='committed' AND u.state='committed'
        AND NOT EXISTS(SELECT 1 FROM app.space_fixture_cloud_migration_objects p WHERE p.migration_id=r.migration_id AND p.source_object=o.object_id))
    THEN PERFORM app.guard_fail(); END IF;
    IF r.phase='copying' AND (st.phase<>'copying' OR st.last_operation_id<>r.begin_operation OR q.state<>'held') THEN PERFORM app.guard_fail(); END IF;
    IF r.phase IN('aborted_cleanup_pending','complete') AND NOT EXISTS(
      SELECT 1 FROM app.space_operation_ledger_entries e JOIN app.space_audit_log_entries a ON a.space_id=e.space_id AND a.source_operation_id=e.operation_id
      WHERE e.space_id=r.space_id AND e.operation_id=r.abort_operation AND e.family='space_cloud_migration' AND e.kind='abort' AND e.outcome='applied'
      AND e.recorded_at=r.abort_at AND a.source_kind='migration' AND a.kind='migration_aborted' AND a.aborter='owner' AND a.actor_account_id=r.owner AND a.occurred_at=r.abort_at
    ) THEN PERFORM app.guard_fail(); END IF;
    IF r.phase='aborted_cleanup_pending' AND (st.phase<>'aborted_cleanup_pending' OR st.last_operation_id<>r.abort_operation OR q.state<>'held') THEN PERFORM app.guard_fail(); END IF;
    IF r.phase='complete' AND (
        st.phase<>'idle' OR st.last_operation_id<>r.cleanup_operation OR q.state<>'released' OR q.release_cause<>'migration_terminal' OR q.released_at<>r.cleanup_at
        OR EXISTS(SELECT 1 FROM app.space_fixture_cloud_migration_objects o WHERE o.migration_id=r.migration_id AND o.state<>'purged')
        OR NOT EXISTS(SELECT 1 FROM app.space_operation_ledger_entries e JOIN app.space_audit_log_entries a ON a.space_id=e.space_id AND a.source_operation_id=e.operation_id
            WHERE e.space_id=r.space_id AND e.operation_id=r.cleanup_operation AND e.family='space_cloud_migration' AND e.kind='confirm_cleanup' AND e.outcome='applied'
            AND e.recorded_at=r.cleanup_at AND a.source_kind='migration' AND a.kind='migration_cleanup_confirmed' AND a.cleanup_kind='partial_destination_copy' AND a.actor_kind='system' AND a.occurred_at=r.cleanup_at)
    ) THEN PERFORM app.guard_fail(); END IF;
    RETURN NULL;
END;
$$;
CREATE CONSTRAINT TRIGGER trg_cloud_migration_fixture_run_valid AFTER INSERT OR UPDATE ON app.space_fixture_cloud_migration_runs DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION app.validate_cloud_migration_fixture_run();

REVOKE ALL ON TABLE app.space_fixture_cloud_migration_runs,app.space_fixture_cloud_migration_objects FROM PUBLIC;
GRANT SELECT,INSERT,UPDATE ON app.space_fixture_cloud_migration_runs,app.space_fixture_cloud_migration_objects TO duetvault_app;
REVOKE ALL ON FUNCTION app.guard_space_fixture_cloud_migration_run(),app.guard_space_fixture_cloud_migration_object(),app.reserve_space_fixture_cloud_migration_destination_id(),app.guard_cloud_migration_fixture_storage(),app.validate_cloud_migration_fixture_run() FROM PUBLIC;
-- Durable native event/audience snapshot; pending only. A raw role
-- cannot claim an unrelated migration operation or historical recipient.
CREATE FUNCTION app.guard_cloud_migration_fixture_notice() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
DECLARE r record;
BEGIN
    IF NEW.source_kind<>'space_cloud_migration' THEN RETURN NEW; END IF;
    SELECT * INTO r FROM app.space_fixture_cloud_migration_runs m
      WHERE m.space_id=NEW.context_space_id AND (
        (NEW.subkind='begun' AND m.begin_operation=NEW.source_operation_id AND m.begin_at=NEW.occurred_at AND m.begin_txid=pg_current_xact_id())
        OR (NEW.subkind='aborted' AND m.abort_operation=NEW.source_operation_id AND m.abort_at=NEW.occurred_at AND m.abort_txid=pg_current_xact_id())
      );
    IF NOT FOUND OR NEW.context_kind<>'space' OR NEW.state_kind<>'pending'
      OR (NEW.recipient_account_id IS DISTINCT FROM r.owner AND NEW.recipient_account_id IS DISTINCT FROM r.member) OR NEW.recipient_account_id IS NULL
      OR NOT EXISTS(SELECT 1 FROM app.space_audit_log_entries a
          WHERE a.space_id=r.space_id AND a.source_kind='migration' AND a.source_operation_id=NEW.source_operation_id
            AND a.kind=CASE NEW.subkind WHEN 'begun' THEN 'migration_begun' ELSE 'migration_aborted' END AND a.occurred_at=NEW.occurred_at)
      OR NOT (
        (NEW.recipient_kind='push_device' AND EXISTS(SELECT 1 FROM app.account_devices d WHERE d.account_id=NEW.recipient_account_id AND d.device_id=NEW.recipient_device_id AND d.status='active'))
        OR (NEW.recipient_kind='email_identity' AND EXISTS(SELECT 1 FROM app.account_email_changes e WHERE e.account_id=NEW.recipient_account_id AND e.current_identity_id=NEW.recipient_identity_id))
      )
    THEN PERFORM app.guard_fail(); END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_cloud_migration_fixture_notice BEFORE INSERT ON app.notification_deliveries FOR EACH ROW EXECUTE FUNCTION app.guard_cloud_migration_fixture_notice();
REVOKE ALL ON FUNCTION app.guard_cloud_migration_fixture_notice() FROM PUBLIC;

CREATE OR REPLACE FUNCTION app.space_fixture_read_source_current(p_space uuid,p_object uuid) RETURNS boolean
LANGUAGE sql STABLE SET search_path='' AS $$
 SELECT EXISTS(
   SELECT 1 FROM app.spaces s
   JOIN app.space_lifecycles l USING(space_id)
   JOIN app.space_upload_object_registry o ON o.space_id=s.space_id
   JOIN app.space_item_uploads u ON u.upload_id=o.upload_id AND u.space_id=s.space_id
   JOIN app.account_cloud_connections c ON c.cloud_connection_id=o.cloud_connection_id AND c.storage_connection_id=o.storage_connection_id
   JOIN app.space_cloud_storages st ON st.space_id=s.space_id AND st.owner_account_id=s.owner_account_id
     AND st.destination_cloud_connection_id=o.cloud_connection_id AND st.destination_storage_connection_id=o.storage_connection_id
   WHERE s.space_id=p_space AND o.object_id=p_object AND o.state='committed' AND u.state='committed'
     AND c.owner_account_id=s.owner_account_id AND c.state_kind='connected'
     AND (st.phase='idle' OR (st.phase IN('copying','aborted_cleanup_pending') AND EXISTS(
         SELECT 1 FROM app.space_fixture_cloud_migration_runs m
         JOIN app.space_fixture_cloud_migration_objects p USING(migration_id)
         WHERE m.space_id=s.space_id AND m.owner=s.owner_account_id AND m.migration_id=st.migration_id
           AND m.phase=st.phase AND (m.source_cloud,m.source_storage)=(o.cloud_connection_id,o.storage_connection_id)
           AND (m.epoch,m.policy_version,m.manifest_version)=(s.epoch,s.policy_version,s.manifest_version)
           AND p.source_object=o.object_id AND p.ciphertext_size=o.ciphertext_size
           AND p.ciphertext_digest=o.ciphertext_digest
     )))
     AND NOT l.security_lock AND NOT l.cloud_quota_policy_lock AND NOT l.expired_awaiting_extension AND l.over_limit_since IS NULL
     AND NOT EXISTS(SELECT 1 FROM app.space_fixture_security_fences f WHERE f.space_id=s.space_id)
     AND NOT EXISTS(SELECT 1 FROM app.space_fixture_transfer_objects x JOIN app.space_fixture_transfer_runs r USING(transfer_id)
                    WHERE x.source_object=o.object_id AND r.phase IN('published','complete'))
     AND NOT EXISTS(SELECT 1 FROM app.space_fixture_transfer_objects x WHERE x.destination_object=o.object_id)
     AND (l.phase_kind IN ('open','transfer_waiting') OR
       (l.phase_kind='transfer_copying' AND l.transfer_origin='voluntary' AND EXISTS(
          SELECT 1 FROM app.space_fixture_transfer_runs r
          JOIN app.space_fixture_transfer_objects x USING(transfer_id)
          WHERE r.transfer_id=l.transfer_id AND r.phase='copying' AND r.space_id=s.space_id
            AND r.from_owner=s.owner_account_id AND r.to_owner=l.transfer_to_member_account_id
            AND r.source_cloud=o.cloud_connection_id AND r.source_storage=o.storage_connection_id
            AND r.source_epoch=s.epoch AND r.copy_policy=s.policy_version
            AND r.membership_version=s.membership_version AND r.manifest_version=s.manifest_version
            AND r.state_version=s.generation AND x.source_object=o.object_id
            AND x.ciphertext_size=o.ciphertext_size AND x.ciphertext_digest=o.ciphertext_digest
            AND x.state IN ('reserved','copy_claimed','verified')
       )))
 )
$$;

-- Existing source content reads are lawful; ordinary writes and mutations
-- freeze until verified terminal cleanup. Independent defensive lock and
-- verified provider cleanup must remain available.
CREATE FUNCTION app.guard_cloud_migration_fixture_freeze() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
DECLARE target uuid;
BEGIN
    IF TG_TABLE_NAME='space_item_uploads' THEN
        IF NEW.state NOT IN('reserved','committed') THEN RETURN NEW; END IF;
        target:=NEW.space_id;
    ELSIF TG_TABLE_NAME='space_upload_object_registry' THEN
        IF NEW.state IN('delete_claimed','purged') THEN RETURN NEW; END IF;
        target:=NEW.space_id;
    ELSIF TG_TABLE_NAME='space_fixture_write_tickets' THEN
        IF NEW.state='aborted' THEN RETURN NEW; END IF;
        target:=NEW.space_id;
    ELSIF TG_TABLE_NAME='space_invites' THEN
        IF NEW.state NOT IN('active','consumed') THEN RETURN NEW; END IF;
        IF NEW.state='consumed' AND NEW.join_outcome NOT IN('pending','accepted') THEN RETURN NEW; END IF;
        target:=NEW.space_id;
    ELSIF TG_TABLE_NAME='space_memberships' THEN
        target:=NEW.space_id;
    ELSIF TG_TABLE_NAME='space_configurations' THEN
        target:=NEW.space_id;
    ELSIF TG_TABLE_NAME='space_item_deletions' THEN
        target:=NEW.space_id;
        IF TG_OP='UPDATE' AND OLD.state<>'present' AND NEW.state<>'present' THEN RETURN NEW; END IF;
    ELSIF TG_TABLE_NAME='space_lifecycles' THEN
        IF NEW.last_operation_id=OLD.last_operation_id OR NEW.last_operation_kind='set_security_lock' THEN RETURN NEW; END IF;
        target:=NEW.space_id;
    ELSE PERFORM app.guard_fail();
    END IF;
    PERFORM 1 FROM app.spaces WHERE space_id=target FOR SHARE;
    IF NOT FOUND OR EXISTS(SELECT 1 FROM app.space_cloud_storages WHERE space_id=target AND phase<>'idle') THEN PERFORM app.guard_fail(); END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_cloud_migration_freeze_upload BEFORE INSERT OR UPDATE ON app.space_item_uploads FOR EACH ROW EXECUTE FUNCTION app.guard_cloud_migration_fixture_freeze();
CREATE TRIGGER trg_cloud_migration_freeze_object BEFORE INSERT OR UPDATE ON app.space_upload_object_registry FOR EACH ROW EXECUTE FUNCTION app.guard_cloud_migration_fixture_freeze();
CREATE TRIGGER trg_cloud_migration_freeze_write_ticket BEFORE INSERT OR UPDATE ON app.space_fixture_write_tickets FOR EACH ROW EXECUTE FUNCTION app.guard_cloud_migration_fixture_freeze();
CREATE TRIGGER trg_cloud_migration_freeze_invite BEFORE INSERT OR UPDATE ON app.space_invites FOR EACH ROW EXECUTE FUNCTION app.guard_cloud_migration_fixture_freeze();
CREATE TRIGGER trg_cloud_migration_freeze_membership BEFORE UPDATE ON app.space_memberships FOR EACH ROW EXECUTE FUNCTION app.guard_cloud_migration_fixture_freeze();
CREATE TRIGGER trg_cloud_migration_freeze_config BEFORE UPDATE ON app.space_configurations FOR EACH ROW EXECUTE FUNCTION app.guard_cloud_migration_fixture_freeze();
CREATE TRIGGER trg_cloud_migration_freeze_item BEFORE INSERT OR UPDATE ON app.space_item_deletions FOR EACH ROW EXECUTE FUNCTION app.guard_cloud_migration_fixture_freeze();
CREATE TRIGGER trg_cloud_migration_freeze_lifecycle BEFORE UPDATE ON app.space_lifecycles FOR EACH ROW EXECUTE FUNCTION app.guard_cloud_migration_fixture_freeze();
REVOKE ALL ON FUNCTION app.guard_cloud_migration_fixture_freeze() FROM PUBLIC;
COMMIT;
