-- Durable fixture transfer identities and verified copy/purge lifecycle.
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
        '375528eb1dc7776e5627288367997823f9482b791182facaa8d3c9d7a30ed9b3' THEN
        RAISE EXCEPTION 'duetvault transfer fixture preflight failed';
    END IF;
END;
$preflight$;

-- Additive candidate after exact final 0053 preflight. Existing committed
-- object IDs and ciphertext historical upload bindings are never rewritten.
-- Permanent cross-workflow identity namespace. Historical upload IDs
-- backfilled only into the new table, never altered in their original rows.
CREATE TABLE app.space_fixture_object_ids (
    object_id uuid PRIMARY KEY CHECK(object_id<>'00000000-0000-0000-0000-000000000000'),
    origin text NOT NULL CHECK(origin IN ('upload','transfer_destination'))
);
INSERT INTO app.space_fixture_object_ids(object_id,origin)
    SELECT object_id,'upload' FROM app.space_upload_object_registry;
CREATE FUNCTION app.guard_space_fixture_object_ids() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
BEGIN
    -- Namespace entries are minted only by the two nested registry insert
    -- triggers. Direct app insert and every mutation of an old ID deny.
    IF TG_OP<>'INSERT' OR pg_catalog.pg_trigger_depth()<>2 THEN PERFORM app.guard_fail(); END IF;
    IF NEW.object_id IS NULL OR NEW.origin IS NULL THEN PERFORM app.guard_fail(); END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_space_fixture_object_ids BEFORE INSERT OR UPDATE OR DELETE ON app.space_fixture_object_ids FOR EACH ROW EXECUTE FUNCTION app.guard_space_fixture_object_ids();
CREATE FUNCTION app.reserve_space_fixture_upload_id() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
BEGIN
    INSERT INTO app.space_fixture_object_ids(object_id,origin) VALUES(NEW.object_id,'upload');
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_space_fixture_upload_id BEFORE INSERT ON app.space_upload_object_registry FOR EACH ROW EXECUTE FUNCTION app.reserve_space_fixture_upload_id();
ALTER TABLE app.space_upload_object_registry ADD CONSTRAINT fk_space_fixture_upload_id FOREIGN KEY(object_id) REFERENCES app.space_fixture_object_ids(object_id);
CREATE TABLE app.space_fixture_transfer_runs (
    transfer_id uuid PRIMARY KEY CHECK(transfer_id <> '00000000-0000-0000-0000-000000000000'),
    space_id uuid NOT NULL REFERENCES app.spaces(space_id),
    from_owner uuid NOT NULL REFERENCES app.accounts(account_id),
    to_owner uuid NOT NULL REFERENCES app.accounts(account_id),
    recipient_device uuid NOT NULL,
    recipient_session uuid NOT NULL REFERENCES app.account_auth_sessions(session_id),
    source_cloud uuid NOT NULL REFERENCES app.account_cloud_connections(cloud_connection_id),
    source_storage uuid NOT NULL,
    source_storage_genesis_operation uuid NOT NULL,
    destination_cloud uuid NOT NULL REFERENCES app.account_cloud_connections(cloud_connection_id),
    destination_storage uuid NOT NULL,
    source_epoch bigint NOT NULL CHECK(source_epoch BETWEEN 1 AND 4294967295),
    copy_policy bigint NOT NULL CHECK(copy_policy BETWEEN 1 AND 1000000000),
    membership_version bigint NOT NULL CHECK(membership_version BETWEEN 1 AND 1000000000),
    manifest_version bigint NOT NULL CHECK(manifest_version BETWEEN 1 AND 1000000000),
    state_version bigint NOT NULL CHECK(state_version BETWEEN 1 AND 1000000000),
    expected_count bigint NOT NULL CHECK(expected_count BETWEEN 1 AND 120000),
    expected_bytes bigint NOT NULL CHECK(expected_bytes BETWEEN 1 AND 5497558138880),
    begin_operation uuid NOT NULL,
    commit_operation uuid,
    storage_observation_operation uuid,
    quota_operation uuid,
    source_cleanup_operation uuid,
    generation bigint NOT NULL CHECK(generation BETWEEN 1 AND 4),
    phase text NOT NULL CHECK(phase IN ('copying','cancelled','published','complete')),
    started_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL CHECK(updated_at>=started_at),
    UNIQUE(space_id,begin_operation),
    UNIQUE(space_id,commit_operation),
    UNIQUE(space_id,storage_observation_operation),
    UNIQUE(quota_operation),
    UNIQUE(space_id,source_cleanup_operation),
    FOREIGN KEY(space_id,begin_operation)
      REFERENCES app.space_operation_ledger_entries(space_id,operation_id) DEFERRABLE INITIALLY DEFERRED,
    FOREIGN KEY(space_id,source_storage_genesis_operation) REFERENCES app.space_operation_ledger_entries(space_id,operation_id),
    FOREIGN KEY(space_id,storage_observation_operation) REFERENCES app.space_operation_ledger_entries(space_id,operation_id) DEFERRABLE INITIALLY DEFERRED,
    FOREIGN KEY(space_id,commit_operation) REFERENCES app.space_operation_ledger_entries(space_id,operation_id) DEFERRABLE INITIALLY DEFERRED,
    FOREIGN KEY(space_id,source_cleanup_operation) REFERENCES app.space_operation_ledger_entries(space_id,operation_id) DEFERRABLE INITIALLY DEFERRED,
    CHECK((phase IN ('published','complete'))=(commit_operation IS NOT NULL)),
    CHECK((commit_operation IS NOT NULL)=(storage_observation_operation IS NOT NULL) AND (commit_operation IS NOT NULL)=(quota_operation IS NOT NULL)),
    CHECK((phase='complete')=(source_cleanup_operation IS NOT NULL)),
    CHECK(from_owner<>to_owner AND source_cloud<>destination_cloud AND source_storage<>destination_storage)
);
CREATE UNIQUE INDEX uq_space_fixture_transfer_run_open ON app.space_fixture_transfer_runs(space_id)
  WHERE phase IN ('copying','published');
CREATE TABLE app.space_fixture_transfer_objects (
    transfer_id uuid NOT NULL REFERENCES app.space_fixture_transfer_runs(transfer_id),
    source_object uuid NOT NULL REFERENCES app.space_upload_object_registry(object_id),
    destination_object uuid NOT NULL UNIQUE REFERENCES app.space_fixture_object_ids(object_id) CHECK(destination_object<>'00000000-0000-0000-0000-000000000000'),
    ciphertext_size bigint NOT NULL CHECK(ciphertext_size BETWEEN 1 AND 5368709120),
    ciphertext_digest bytea NOT NULL CHECK(octet_length(ciphertext_digest)=32 AND ciphertext_digest<>decode(repeat('00',32),'hex')),
    generation bigint NOT NULL CHECK(generation BETWEEN 1 AND 1000000000),
    state text NOT NULL CHECK(state IN ('reserved','copy_claimed','verified','destination_purge_pending','destination_purge_claimed','destination_purged','published','source_purge_claimed','source_purged')),
    worker_id uuid,
    claim_id uuid UNIQUE,
    lease_until timestamptz,
    verified_at timestamptz,
    purged_at timestamptz,
    updated_at timestamptz NOT NULL,
    PRIMARY KEY(transfer_id,source_object),
    CHECK(source_object<>destination_object),
    CHECK((state IN ('copy_claimed','destination_purge_claimed','source_purge_claimed') AND worker_id IS NOT NULL AND claim_id IS NOT NULL AND lease_until IS NOT NULL)
       OR (state NOT IN ('copy_claimed','destination_purge_claimed','source_purge_claimed') AND worker_id IS NULL AND claim_id IS NULL AND lease_until IS NULL)),
    CHECK((state IN ('verified','published','source_purge_claimed','source_purged') AND verified_at IS NOT NULL)
       OR (state NOT IN ('verified','published','source_purge_claimed','source_purged'))),
    CHECK((state IN ('destination_purged','source_purged') AND purged_at IS NOT NULL)
       OR (state NOT IN ('destination_purged','source_purged') AND purged_at IS NULL))
);
CREATE INDEX ix_space_fixture_transfer_copy_due ON app.space_fixture_transfer_objects(state,lease_until,transfer_id,source_object);

CREATE FUNCTION app.guard_space_fixture_transfer_runs() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
DECLARE l record; s record; c record; t record;
BEGIN
    IF TG_OP='DELETE' THEN PERFORM app.guard_fail(); END IF;
    SELECT * INTO l FROM app.space_lifecycles WHERE space_id=NEW.space_id;
    SELECT * INTO s FROM app.spaces WHERE space_id=NEW.space_id;
    SELECT * INTO c FROM app.space_cloud_storages WHERE space_id=NEW.space_id;
    SELECT * INTO t FROM app.account_cloud_connections WHERE cloud_connection_id=NEW.destination_cloud;
    IF TG_OP='INSERT' THEN
        IF NEW.phase<>'copying' OR NEW.generation<>1 OR NEW.started_at<>NEW.updated_at
            OR l.phase_kind<>'transfer_copying' OR l.transfer_origin<>'voluntary'
            OR l.transfer_id<>NEW.transfer_id OR l.owner_account_id<>NEW.from_owner OR l.member_account_id<>NEW.to_owner
            OR l.copy_started_at<>NEW.started_at OR l.required_copy_total_bytes<>NEW.expected_bytes
            OR l.last_operation_id<>NEW.begin_operation
            OR (NEW.source_epoch,NEW.copy_policy,NEW.membership_version,NEW.manifest_version,NEW.state_version)
                IS DISTINCT FROM (s.epoch,s.policy_version,s.membership_version,s.manifest_version,s.generation)
            OR c.owner_account_id<>NEW.from_owner OR c.phase<>'idle' OR c.last_operation_kind<>'genesis' OR c.last_operation_id<>NEW.source_storage_genesis_operation
            OR c.destination_cloud_connection_id<>NEW.source_cloud OR c.destination_storage_connection_id<>NEW.source_storage
            OR t.owner_account_id<>NEW.to_owner OR t.storage_connection_id<>NEW.destination_storage OR t.state_kind<>'connected'
            OR NOT EXISTS(SELECT 1 FROM app.account_auth_sessions a JOIN app.account_auth_session_device_bindings b USING(session_id,account_id) JOIN app.account_devices d ON d.account_id=a.account_id AND d.device_id=b.device_id JOIN app.account_device_registries dr ON dr.account_id=a.account_id
                WHERE a.account_id=NEW.to_owner AND a.session_id=NEW.recipient_session AND b.device_id=NEW.recipient_device AND dr.primary_device_id=NEW.recipient_device AND d.status='active' AND a.revoked_at IS NULL AND a.issued_at<=NEW.started_at AND a.expires_at>NEW.started_at)
            OR NOT EXISTS(SELECT 1 FROM app.account_cloud_connections src WHERE src.cloud_connection_id=NEW.source_cloud AND src.owner_account_id=NEW.from_owner AND src.storage_connection_id=NEW.source_storage AND src.state_kind='connected')
        THEN PERFORM app.guard_fail(); END IF;
    ELSE
        IF (to_jsonb(NEW)-ARRAY['phase','generation','updated_at','commit_operation','storage_observation_operation','quota_operation','source_cleanup_operation']) IS DISTINCT FROM (to_jsonb(OLD)-ARRAY['phase','generation','updated_at','commit_operation','storage_observation_operation','quota_operation','source_cleanup_operation'])
            OR NEW.generation<>OLD.generation+1 OR NEW.updated_at<OLD.updated_at
        THEN PERFORM app.guard_fail(); END IF;
        IF OLD.phase='copying' AND NEW.phase='cancelled' THEN
            IF NEW.commit_operation IS NOT NULL OR NEW.source_cleanup_operation IS NOT NULL THEN PERFORM app.guard_fail(); END IF;
            IF l.phase_kind='transfer_copying' AND l.transfer_id=NEW.transfer_id THEN PERFORM app.guard_fail(); END IF;
        ELSIF OLD.phase='copying' AND NEW.phase='published' THEN
            IF NEW.commit_operation IS NULL OR NEW.storage_observation_operation IS NULL OR NEW.quota_operation IS NULL OR c.last_operation_id<>NEW.storage_observation_operation OR c.last_operation_kind<>'observe_ownership_transfer' OR l.last_operation_id<>NEW.commit_operation OR l.last_operation_kind<>'commit_transfer' OR l.owner_account_id<>NEW.to_owner OR l.member_account_id IS NOT NULL OR l.pending_source_transfer_id IS DISTINCT FROM NEW.transfer_id OR l.pending_source_former_owner_account_id IS DISTINCT FROM NEW.from_owner
                OR s.owner_account_id<>NEW.to_owner OR s.epoch<>NEW.source_epoch+1 OR s.policy_version<>NEW.copy_policy+1
                OR s.generation<>NEW.state_version+1 OR s.membership_version<>NEW.membership_version+1 OR s.manifest_version<>NEW.manifest_version
                OR c.owner_account_id<>NEW.to_owner OR c.destination_cloud_connection_id<>NEW.destination_cloud OR c.destination_storage_connection_id<>NEW.destination_storage OR c.phase<>'idle'
                OR c.operation_epoch IS DISTINCT FROM s.epoch OR c.operation_policy_version IS DISTINCT FROM s.policy_version OR c.old_owner_account_id IS DISTINCT FROM NEW.from_owner
                OR NOT EXISTS(SELECT 1 FROM app.space_memberships m
                    JOIN app.space_fixture_system_departure_refs d ON d.space_id=m.space_id AND d.operation_id=m.last_operation_id
                    JOIN app.space_operation_ledger_entries e ON e.space_id=d.space_id AND e.operation_id=d.operation_id
                    WHERE m.space_id=NEW.space_id AND m.current_account_id IS NULL AND m.generation=s.membership_version
                      AND m.last_operation_kind='system_departure' AND m.last_operation_system_cause='ownership_transfer_committed'
                      AND m.last_operation_owner_account_id=NEW.from_owner AND m.last_operation_member_account_id=NEW.to_owner
                      AND m.last_operation_device_id=NEW.recipient_device AND m.last_departure_account_id=NEW.to_owner
                      AND d.member_account_id=NEW.to_owner AND d.cause='ownership_transfer_committed' AND d.lifecycle_operation_id=NEW.commit_operation
                      AND e.family='membership_system_departure' AND e.kind='system_departure_ownership_transfer_committed' AND e.outcome='system_departure_recorded'
                      AND e.resulting_generation=m.generation AND e.recorded_at=NEW.updated_at)
                OR NOT EXISTS(SELECT 1 FROM app.space_configurations cfg JOIN app.space_invite_slots i USING(space_id)
                    WHERE cfg.space_id=NEW.space_id AND cfg.owner_account_id=NEW.to_owner AND i.owner_account_id=NEW.to_owner AND i.current_invite_id IS NULL)
                OR NOT EXISTS(SELECT 1 FROM app.space_operation_ledger_entries e JOIN app.space_operation_ledger_entries k ON k.space_id=e.space_id
                    WHERE e.space_id=NEW.space_id AND e.operation_id=NEW.commit_operation AND e.family='lifecycle' AND e.kind='commit_transfer'
                      AND e.outcome='applied' AND e.resulting_generation=l.generation AND e.recorded_at=NEW.updated_at
                      AND k.operation_id=NEW.storage_observation_operation AND k.family='space_cloud_migration' AND k.kind='observe_ownership_transfer'
                      AND k.outcome='applied' AND k.resulting_generation=c.generation AND k.recorded_at=NEW.updated_at AND k.sequence=e.sequence+1)
                OR NOT EXISTS(SELECT 1 FROM app.account_quota_ledgers qf JOIN app.account_quota_ledgers qt ON qt.account_id=NEW.to_owner
                    JOIN app.account_quota_ledger_markers mo ON mo.account_id=qf.account_id AND mo.space_id=NEW.space_id AND mo.marker_kind='transfer_out'
                    JOIN app.account_quota_ledger_markers mi ON mi.account_id=qt.account_id AND mi.space_id=NEW.space_id AND mi.marker_kind='transfer_in'
                    WHERE qf.account_id=NEW.from_owner AND qf.last_operation_id=NEW.quota_operation AND qt.last_operation_id=NEW.quota_operation
                      AND qf.last_operation_kind='transfer' AND qt.last_operation_kind='transfer'
                      AND qf.last_operation_space_id=NEW.space_id AND qt.last_operation_space_id=NEW.space_id
                      AND qf.last_operation_from_owner_account_id=NEW.from_owner AND qt.last_operation_from_owner_account_id=NEW.from_owner
                      AND qf.last_operation_to_owner_account_id=NEW.to_owner AND qt.last_operation_to_owner_account_id=NEW.to_owner
                      AND qf.last_operation_transfer_id=NEW.transfer_id AND qt.last_operation_transfer_id=NEW.transfer_id
                      AND qf.last_operation_occurred_at=NEW.updated_at AND qt.last_operation_occurred_at=NEW.updated_at
                      AND qf.last_operation_bytes=NEW.expected_bytes AND qt.last_operation_bytes=NEW.expected_bytes
                      AND qf.last_operation_entry_count=mo.entry_count AND qt.last_operation_entry_count=mi.entry_count
                      AND mo.other_owner_account_id=NEW.to_owner AND mi.other_owner_account_id=NEW.from_owner
                      AND mo.transfer_id=NEW.transfer_id AND mi.transfer_id=NEW.transfer_id AND mo.at=NEW.updated_at AND mi.at=NEW.updated_at
                      AND mo.bytes=NEW.expected_bytes AND mi.bytes=NEW.expected_bytes AND mo.entry_count=mi.entry_count
                      AND (SELECT count(*) FROM app.account_quota_ledger_entries q WHERE q.account_id=NEW.to_owner AND q.space_id=NEW.space_id AND q.entry_kind='item' AND q.state='used')=mi.entry_count
                      AND (SELECT COALESCE(sum(q.bytes),0) FROM app.account_quota_ledger_entries q WHERE q.account_id=NEW.to_owner AND q.space_id=NEW.space_id AND q.entry_kind='item' AND q.state='used')=mi.bytes)
                OR EXISTS(SELECT 1 FROM app.account_quota_ledger_entries q WHERE q.account_id=NEW.from_owner AND q.space_id=NEW.space_id AND q.state='used')
                OR NOT EXISTS(SELECT 1 FROM app.space_audit_log_entries a WHERE a.space_id=NEW.space_id AND a.source_kind='lifecycle' AND a.source_operation_id=NEW.commit_operation
                    AND a.kind='transfer_committed' AND a.actor_kind='account' AND a.actor_account_id=NEW.to_owner AND a.occurred_at=NEW.updated_at
                    AND ((l.over_limit_since IS NOT NULL AND EXISTS(SELECT 1 FROM app.space_audit_log_entries b WHERE b.space_id=a.space_id AND b.source_kind='lifecycle'
                         AND b.source_operation_id=a.source_operation_id AND b.kind='over_limit_started' AND b.sequence=a.sequence+1 AND b.actor_kind='account' AND b.actor_account_id=NEW.to_owner AND b.occurred_at=NEW.updated_at))
                      OR (l.over_limit_since IS NULL AND NOT EXISTS(SELECT 1 FROM app.space_audit_log_entries b WHERE b.space_id=a.space_id AND b.source_operation_id=a.source_operation_id AND b.kind='over_limit_started'))))
                OR EXISTS(SELECT 1 FROM app.space_fixture_transfer_objects o WHERE o.transfer_id=NEW.transfer_id AND o.state<>'verified')
            THEN PERFORM app.guard_fail(); END IF;
        ELSIF OLD.phase='published' AND NEW.phase='complete' THEN
            IF NEW.commit_operation IS DISTINCT FROM OLD.commit_operation OR NEW.storage_observation_operation IS DISTINCT FROM OLD.storage_observation_operation OR NEW.quota_operation IS DISTINCT FROM OLD.quota_operation OR NEW.source_cleanup_operation IS NULL OR l.pending_source_transfer_id IS NOT NULL OR l.last_source_deletion_confirmed_transfer_id IS DISTINCT FROM NEW.transfer_id
                OR NOT EXISTS(SELECT 1 FROM app.space_operation_ledger_entries e JOIN app.space_audit_log_entries a ON a.space_id=e.space_id AND a.source_operation_id=e.operation_id
                    WHERE e.space_id=NEW.space_id AND e.operation_id=NEW.source_cleanup_operation AND e.family='lifecycle' AND e.kind='confirm_source_deletion'
                      AND e.outcome='applied' AND e.resulting_generation=l.generation AND e.recorded_at=NEW.updated_at
                      AND a.source_kind='lifecycle' AND a.kind='source_deletion_confirmed' AND a.actor_kind='system' AND a.actor_account_id IS NULL AND a.occurred_at=NEW.updated_at)
                OR EXISTS(SELECT 1 FROM app.space_fixture_transfer_objects o WHERE o.transfer_id=NEW.transfer_id AND o.state<>'source_purged')
            THEN PERFORM app.guard_fail(); END IF;
        ELSE PERFORM app.guard_fail(); END IF;
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_space_fixture_transfer_run BEFORE INSERT OR UPDATE OR DELETE ON app.space_fixture_transfer_runs FOR EACH ROW EXECUTE FUNCTION app.guard_space_fixture_transfer_runs();

CREATE FUNCTION app.guard_space_fixture_transfer_objects() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
DECLARE r record; source record; l record; s record; observed timestamptz;
BEGIN
    IF TG_OP='DELETE' THEN PERFORM app.guard_fail(); END IF;
    observed:=pg_catalog.date_trunc('second',pg_catalog.clock_timestamp());
    SELECT * INTO r FROM app.space_fixture_transfer_runs WHERE transfer_id=NEW.transfer_id;
    SELECT * INTO source FROM app.space_upload_object_registry WHERE object_id=NEW.source_object;
    SELECT * INTO l FROM app.space_lifecycles WHERE space_id=r.space_id;
    SELECT * INTO s FROM app.spaces WHERE space_id=r.space_id;
    IF source.space_id<>r.space_id OR source.cloud_connection_id<>r.source_cloud OR source.storage_connection_id<>r.source_storage
        OR source.state<>'committed' OR source.ciphertext_size<>NEW.ciphertext_size OR source.ciphertext_digest<>NEW.ciphertext_digest
        OR NEW.updated_at>observed OR NEW.updated_at<observed-interval '2 seconds'
    THEN PERFORM app.guard_fail(); END IF;
    IF TG_OP='INSERT' THEN
        IF r.phase<>'copying' OR NEW.state<>'reserved' OR NEW.generation<>1 OR NEW.updated_at<>r.started_at
          OR NEW.verified_at IS NOT NULL OR EXISTS (SELECT 1 FROM app.space_upload_object_registry o WHERE o.object_id=NEW.destination_object)
          OR NOT EXISTS (SELECT 1 FROM app.space_item_uploads u JOIN app.space_item_deletions i USING(space_id,item_id) WHERE u.upload_id=source.upload_id AND u.state='committed' AND i.state='present')
        THEN PERFORM app.guard_fail(); END IF;
    ELSE
        IF (to_jsonb(NEW)-ARRAY['state','generation','worker_id','claim_id','lease_until','verified_at','purged_at','updated_at']) IS DISTINCT FROM (to_jsonb(OLD)-ARRAY['state','generation','worker_id','claim_id','lease_until','verified_at','purged_at','updated_at'])
          OR NEW.generation<>OLD.generation+1 OR NEW.updated_at<OLD.updated_at THEN PERFORM app.guard_fail(); END IF;
        IF NEW.state='copy_claimed' THEN
            IF NOT (OLD.state='reserved' OR (OLD.state='copy_claimed' AND OLD.lease_until<=observed)) OR r.phase<>'copying'
                OR NEW.lease_until<>observed+interval '120 seconds'
                OR (NEW.worker_id,NEW.claim_id) IS NOT DISTINCT FROM (OLD.worker_id,OLD.claim_id)
                OR l.phase_kind<>'transfer_copying' OR l.transfer_id<>r.transfer_id OR l.security_lock OR l.cloud_quota_policy_lock OR l.expired_awaiting_extension
                OR EXISTS(SELECT 1 FROM app.space_fixture_security_fences f WHERE f.space_id=r.space_id)
                OR NOT EXISTS(SELECT 1 FROM app.account_auth_sessions a JOIN app.account_auth_session_device_bindings b USING(session_id,account_id) JOIN app.account_devices d ON d.account_id=a.account_id AND d.device_id=b.device_id JOIN app.account_device_registries dr ON dr.account_id=a.account_id
                       WHERE a.account_id=r.to_owner AND a.session_id=r.recipient_session AND b.device_id=r.recipient_device AND dr.primary_device_id=r.recipient_device AND d.status='active' AND a.revoked_at IS NULL AND a.issued_at<=observed AND a.expires_at>observed)
                OR (r.source_epoch,r.copy_policy,r.membership_version,r.manifest_version,r.state_version) IS DISTINCT FROM (s.epoch,s.policy_version,s.membership_version,s.manifest_version,s.generation)
            THEN PERFORM app.guard_fail(); END IF;
        ELSIF NEW.state='verified' THEN
            IF OLD.state<>'copy_claimed' OR OLD.lease_until<=observed OR r.phase<>'copying' OR l.phase_kind<>'transfer_copying' OR l.transfer_id<>r.transfer_id OR l.security_lock OR l.cloud_quota_policy_lock OR l.expired_awaiting_extension OR NEW.verified_at<>observed
                OR EXISTS(SELECT 1 FROM app.space_fixture_security_fences f WHERE f.space_id=r.space_id)
                OR NOT EXISTS(SELECT 1 FROM app.account_auth_sessions a JOIN app.account_auth_session_device_bindings b USING(session_id,account_id) JOIN app.account_devices d ON d.account_id=a.account_id AND d.device_id=b.device_id JOIN app.account_device_registries dr ON dr.account_id=a.account_id
                       WHERE a.account_id=r.to_owner AND a.session_id=r.recipient_session AND b.device_id=r.recipient_device AND dr.primary_device_id=r.recipient_device AND d.status='active' AND a.revoked_at IS NULL AND a.issued_at<=observed AND a.expires_at>observed)
                OR (r.source_epoch,r.copy_policy,r.membership_version,r.manifest_version,r.state_version) IS DISTINCT FROM (s.epoch,s.policy_version,s.membership_version,s.manifest_version,s.generation)
            THEN PERFORM app.guard_fail(); END IF;
        ELSIF NEW.state='destination_purge_pending' THEN
            IF r.phase<>'cancelled' OR OLD.state NOT IN ('reserved','copy_claimed','verified') THEN PERFORM app.guard_fail(); END IF;
        ELSIF NEW.state='destination_purge_claimed' THEN
            IF r.phase<>'cancelled' OR NOT (OLD.state='destination_purge_pending' OR (OLD.state='destination_purge_claimed' AND OLD.lease_until<=observed))
                OR NEW.lease_until<>observed+interval '120 seconds' THEN PERFORM app.guard_fail(); END IF;
        ELSIF NEW.state='destination_purged' THEN
            IF r.phase<>'cancelled' OR OLD.state<>'destination_purge_claimed' OR OLD.lease_until<=observed OR NEW.purged_at<>observed THEN PERFORM app.guard_fail(); END IF;
        ELSIF NEW.state='published' THEN
            IF r.phase<>'published' OR OLD.state<>'verified' OR NEW.verified_at IS DISTINCT FROM OLD.verified_at THEN PERFORM app.guard_fail(); END IF;
        ELSIF NEW.state='source_purge_claimed' THEN
            IF r.phase<>'published' OR NOT (OLD.state='published' OR (OLD.state='source_purge_claimed' AND OLD.lease_until<=observed)) OR NEW.lease_until<>observed+interval '120 seconds' OR NEW.verified_at IS DISTINCT FROM OLD.verified_at
            THEN PERFORM app.guard_fail(); END IF;
        ELSIF NEW.state='source_purged' THEN
            IF r.phase<>'published' OR OLD.state<>'source_purge_claimed' OR OLD.lease_until<=observed OR NEW.purged_at<>observed OR NEW.verified_at IS DISTINCT FROM OLD.verified_at THEN PERFORM app.guard_fail(); END IF;
        ELSE PERFORM app.guard_fail(); END IF;
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_space_fixture_transfer_object BEFORE INSERT OR UPDATE OR DELETE ON app.space_fixture_transfer_objects FOR EACH ROW EXECUTE FUNCTION app.guard_space_fixture_transfer_objects();
CREATE FUNCTION app.reserve_space_fixture_transfer_destination_id() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
BEGIN
    INSERT INTO app.space_fixture_object_ids(object_id,origin) VALUES(NEW.destination_object,'transfer_destination');
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_space_fixture_transfer_object_id BEFORE INSERT ON app.space_fixture_transfer_objects FOR EACH ROW EXECUTE FUNCTION app.reserve_space_fixture_transfer_destination_id();

-- Final statement/transaction coverage: no omitted committed present source
-- object and no extra destination. Current source remains immutable in 0051.
CREATE FUNCTION app.validate_space_fixture_transfer_coverage() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
DECLARE r record; cnt bigint; bytes numeric;
BEGIN
    SELECT * INTO r FROM app.space_fixture_transfer_runs WHERE transfer_id=NEW.transfer_id;
    SELECT count(*),coalesce(sum(ciphertext_size),0) INTO cnt,bytes FROM app.space_fixture_transfer_objects WHERE transfer_id=r.transfer_id;
    IF cnt<>r.expected_count OR bytes<>r.expected_bytes THEN PERFORM app.guard_fail(); END IF;
    IF r.phase='copying' AND EXISTS(
      SELECT 1 FROM app.space_upload_object_registry src JOIN app.space_item_uploads u USING(upload_id)
       JOIN app.space_item_deletions i ON i.space_id=u.space_id AND i.item_id=u.item_id
      WHERE src.space_id=r.space_id AND src.state='committed' AND i.state='present' AND u.state='committed'
        AND NOT EXISTS (SELECT 1 FROM app.space_fixture_transfer_objects dst WHERE dst.transfer_id=r.transfer_id AND dst.source_object=src.object_id)
    ) THEN PERFORM app.guard_fail(); END IF;
    IF r.phase='cancelled' AND EXISTS(SELECT 1 FROM app.space_fixture_transfer_objects o WHERE o.transfer_id=r.transfer_id AND o.state NOT IN ('destination_purge_pending','destination_purge_claimed','destination_purged')) THEN PERFORM app.guard_fail(); END IF;
    IF r.phase='published' AND EXISTS(SELECT 1 FROM app.space_fixture_transfer_objects o WHERE o.transfer_id=r.transfer_id AND o.state NOT IN ('published','source_purge_claimed','source_purged')) THEN PERFORM app.guard_fail(); END IF;
    RETURN NULL;
END;
$$;
CREATE CONSTRAINT TRIGGER trg_space_fixture_transfer_run_coverage AFTER INSERT OR UPDATE ON app.space_fixture_transfer_runs DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION app.validate_space_fixture_transfer_coverage();
CREATE CONSTRAINT TRIGGER trg_space_fixture_transfer_object_coverage AFTER INSERT OR UPDATE ON app.space_fixture_transfer_objects DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION app.validate_space_fixture_transfer_coverage();
REVOKE ALL ON FUNCTION app.guard_space_fixture_object_ids(),app.reserve_space_fixture_upload_id(),app.reserve_space_fixture_transfer_destination_id(),app.guard_space_fixture_transfer_runs(),app.guard_space_fixture_transfer_objects(),app.validate_space_fixture_transfer_coverage() FROM PUBLIC;
REVOKE ALL ON TABLE app.space_fixture_transfer_runs,app.space_fixture_transfer_objects FROM PUBLIC;
GRANT SELECT,INSERT,UPDATE ON app.space_fixture_transfer_runs,app.space_fixture_transfer_objects TO duetvault_app;

REVOKE ALL ON TABLE app.space_fixture_object_ids FROM PUBLIC;
GRANT SELECT,INSERT ON app.space_fixture_object_ids TO duetvault_app;

ALTER TABLE app.space_fixture_system_departure_refs DROP CONSTRAINT space_fixture_system_departure_refs_cause_check, ADD CHECK(cause IN('space_recovered_after_deletion','space_deleted','ownership_transfer_committed'));
CREATE OR REPLACE FUNCTION app.guard_space_fixture_system_departure_refs() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
BEGIN
    IF TG_OP<>'INSERT' OR NOT EXISTS(
      SELECT 1 FROM app.space_operation_ledger_entries e JOIN app.space_memberships m USING(space_id)
      JOIN app.space_operation_ledger_entries l ON l.space_id=e.space_id AND l.operation_id=NEW.lifecycle_operation_id
      WHERE e.space_id=NEW.space_id AND e.operation_id=NEW.operation_id AND e.family='membership_system_departure'
        AND e.kind='system_departure_'||NEW.cause AND e.outcome='system_departure_recorded' AND e.resulting_generation=m.generation
        AND m.last_operation_id=NEW.operation_id AND m.last_operation_kind='system_departure'
        AND m.last_operation_system_cause=NEW.cause AND m.last_departure_account_id=NEW.member_account_id
        AND l.family='lifecycle' AND l.outcome='applied' AND l.kind=CASE NEW.cause WHEN 'space_deleted' THEN 'member_departed' WHEN 'ownership_transfer_committed' THEN 'commit_transfer' ELSE 'recover' END
        AND (NEW.cause<>'ownership_transfer_committed' OR EXISTS(SELECT 1 FROM app.space_fixture_transfer_runs r JOIN app.space_lifecycles lc ON lc.space_id=r.space_id WHERE r.space_id=NEW.space_id AND r.to_owner=NEW.member_account_id AND lc.owner_account_id=r.to_owner AND lc.last_operation_id=NEW.lifecycle_operation_id AND lc.last_operation_kind='commit_transfer'))
    ) THEN PERFORM app.guard_fail(); END IF;
    RETURN NEW;
END;
$$;

-- Install after Work8 transfer tables, before the 0054 read item guards.
-- A read uses the current owner's exact committed source registry, never
-- a pending destination or a retired source. During voluntary copying
-- the durable plan must still match every head fence; no closure origin.
CREATE FUNCTION app.space_fixture_read_source_current(p_space uuid,p_object uuid) RETURNS boolean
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
     AND c.owner_account_id=s.owner_account_id AND c.state_kind='connected' AND st.phase='idle'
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
REVOKE ALL ON FUNCTION app.space_fixture_read_source_current(uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app.space_fixture_read_source_current(uuid,uuid) TO duetvault_app;
-- Source helper additive to the independently durable item/recovery guards.
CREATE OR REPLACE FUNCTION app.guard_space_fixture_read_item_generation() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
BEGIN
    IF NEW.item_generation IS NULL OR NEW.recovery_generation IS NULL OR NOT EXISTS(
      SELECT 1 FROM app.space_upload_object_registry o JOIN app.space_item_uploads u USING(upload_id)
      JOIN app.space_item_deletions i ON i.space_id=u.space_id AND i.item_id=u.item_id
      WHERE o.object_id=NEW.object_id AND app.space_fixture_read_source_current(i.space_id,o.object_id)
        AND i.state='present' AND i.generation=NEW.item_generation AND NEW.recovery_generation=(SELECT COALESCE(max(e.resulting_generation),0) FROM app.space_operation_ledger_entries e WHERE e.space_id=i.space_id AND e.family='lifecycle' AND e.kind='recover' AND e.outcome='applied')
    ) THEN PERFORM app.guard_fail(); END IF;
    RETURN NEW;
END;
$$;
CREATE OR REPLACE FUNCTION app.guard_space_fixture_read_permit_item() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
BEGIN
    IF NOT EXISTS(
      SELECT 1 FROM app.space_fixture_read_bindings b JOIN app.space_upload_object_registry o USING(object_id)
      JOIN app.space_item_uploads u USING(upload_id) JOIN app.space_item_deletions i ON i.space_id=u.space_id AND i.item_id=u.item_id
      WHERE b.ticket_id=NEW.ticket_id AND app.space_fixture_read_source_current(i.space_id,o.object_id)
        AND i.state='present' AND i.generation=b.item_generation AND b.recovery_generation=(SELECT COALESCE(max(e.resulting_generation),0) FROM app.space_operation_ledger_entries e WHERE e.space_id=i.space_id AND e.family='lifecycle' AND e.kind='recover' AND e.outcome='applied')
    ) THEN PERFORM app.guard_fail(); END IF;
    RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION app.guard_space_fixture_read_permit() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
DECLARE t record; p record; observed timestamptz; binding record;
BEGIN
    IF TG_OP='DELETE' THEN
        IF pg_catalog.pg_trigger_depth()<>2 OR NOT app.space_fixture_read_purge_eligible(OLD.ticket_id) THEN PERFORM app.guard_fail(); END IF;
        RETURN OLD;
    END IF;
    SELECT * INTO binding FROM app.space_fixture_read_bindings WHERE ticket_id=NEW.ticket_id;
    SELECT * INTO t FROM app.account_access_ticket_entries WHERE account_id=binding.account_id AND sequence=binding.sequence;
    SELECT * INTO p FROM app.space_fixture_read_progress WHERE ticket_id=NEW.ticket_id;
    observed:=pg_catalog.date_trunc('second',pg_catalog.clock_timestamp());
    IF t.ticket_id IS NULL OR t.state_kind<>'in_flight' OR observed>=t.expires_at OR NEW.deadline_at<>t.expires_at
        OR NEW.start_byte<t.range_start OR NEW.start_byte+NEW.byte_count>t.range_start+t.range_len
        OR NOT EXISTS(SELECT 1 FROM app.space_fixture_read_key_epoch k WHERE k.singleton AND k.active_version=binding.key_version)
        OR NOT EXISTS(SELECT 1 FROM app.space_lifecycles l WHERE l.space_id=t.space_id AND (l.phase_kind IN ('open','transfer_waiting') OR (l.phase_kind='transfer_copying' AND l.transfer_origin='voluntary')) AND NOT l.security_lock AND NOT l.cloud_quota_policy_lock AND NOT l.expired_awaiting_extension AND l.over_limit_since IS NULL)
        OR NOT EXISTS(SELECT 1 FROM app.account_locks l JOIN app.account_closures c USING(account_id) JOIN app.account_email_changes e USING(account_id) WHERE l.account_id=t.account_id AND l.state_kind='unlocked' AND c.state_kind='active' AND e.state_kind='idle')
        OR NOT EXISTS(SELECT 1 FROM app.space_fixture_view_sessions v JOIN app.account_auth_sessions a ON a.account_id=v.account_id AND a.session_id=v.auth_session_id JOIN app.account_auth_session_device_bindings b ON b.account_id=a.account_id AND b.session_id=a.session_id WHERE v.view_session_id=binding.view_session_id AND b.device_id=t.device_id AND a.revoked_at IS NULL AND a.expires_at>observed)
        THEN PERFORM app.guard_fail(); END IF;
    IF TG_OP='INSERT' THEN
        IF NEW.state<>'issued' OR NEW.issued_at>observed OR NEW.issued_at<observed-interval '1 second'
            OR NEW.start_byte+NEW.byte_count<>t.range_start+p.granted_bytes THEN PERFORM app.guard_fail(); END IF;
    ELSE
        IF OLD.state='issued' AND NEW.state='served' THEN NEW.served_at:=observed; END IF;
        IF OLD.state='served' AND NEW.state='egressed' THEN NEW.egress_at:=observed; END IF;
        IF (to_jsonb(NEW)-ARRAY['state','generation','served_at','egress_at']) IS DISTINCT FROM (to_jsonb(OLD)-ARRAY['state','generation','served_at','egress_at'])
            OR NEW.generation<>OLD.generation+1
            OR NOT ((OLD.state='issued' AND NEW.state='served' AND NEW.served_at=observed)
                OR (OLD.state='served' AND NEW.state='egressed' AND NEW.served_at=OLD.served_at AND NEW.egress_at=observed AND p.egress_bytes=NEW.start_byte+NEW.byte_count-t.range_start))
            THEN PERFORM app.guard_fail(); END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION app.guard_space_fixture_notice_receipts() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
DECLARE candidate record;
BEGIN
    IF TG_OP<>'INSERT' THEN PERFORM app.guard_fail(); END IF;
    SELECT d.recipient_account_id,s.owner_account_id,s.space_id INTO candidate
      FROM app.notification_deliveries d JOIN app.spaces s ON s.space_id=d.context_space_id WHERE d.delivery_id=NEW.delivery_id;
    IF NOT FOUND THEN PERFORM app.guard_fail(); END IF;
    PERFORM account_id FROM app.account_device_registries WHERE account_id IN(candidate.owner_account_id,candidate.recipient_account_id) ORDER BY account_id FOR UPDATE;
    PERFORM account_id FROM app.account_closures WHERE account_id=candidate.recipient_account_id FOR SHARE;
    PERFORM account_id FROM app.account_email_changes WHERE account_id=candidate.recipient_account_id FOR SHARE;
    PERFORM space_id FROM app.spaces WHERE space_id=candidate.space_id FOR UPDATE;
    PERFORM space_id FROM app.space_memberships WHERE space_id=candidate.space_id FOR UPDATE;
    IF TG_OP<>'INSERT' OR NEW.observed_at>clock_timestamp() OR NEW.observed_at<clock_timestamp()-interval '2 seconds' OR NOT EXISTS(
        SELECT 1 FROM app.notification_deliveries d JOIN app.spaces s ON s.space_id=d.context_space_id
        JOIN app.space_memberships m ON m.space_id=s.space_id JOIN app.account_closures c ON c.account_id=d.recipient_account_id
        WHERE d.delivery_id=NEW.delivery_id AND d.context_kind='space' AND d.state_kind='pending' AND d.generation=1 AND d.attempt_count=0
          AND d.next_attempt_at<=NEW.observed_at AND d.occurred_at+make_interval(secs=>d.policy_max_delivery_age_seconds::double precision)>NEW.observed_at
          AND c.state_kind='active'
          AND ((d.notify_target='owner' AND d.recipient_account_id=s.owner_account_id) OR
            (d.notify_target='member' AND d.recipient_account_id=m.current_account_id AND m.current_joined_at<=d.occurred_at AND (m.last_departure_at IS NULL OR m.last_departure_at<d.occurred_at))
            OR (d.notify_target='former_owner' AND d.source_kind='lifecycle'
                AND d.subkind IN ('transfer_committed','source_deletion_confirmed') AND s.owner_account_id<>d.recipient_account_id))
          AND ((d.recipient_kind='push_device' AND EXISTS(SELECT 1 FROM app.account_devices v WHERE v.account_id=d.recipient_account_id AND v.device_id=d.recipient_device_id AND v.status='active'))
            OR (d.recipient_kind='email_identity' AND EXISTS(SELECT 1 FROM app.account_email_changes e WHERE e.account_id=d.recipient_account_id AND e.current_identity_id=d.recipient_identity_id)))
          AND EXISTS(SELECT 1 FROM app.space_operation_ledger_entries e WHERE e.space_id=s.space_id AND e.operation_id=d.source_operation_id AND e.outcome='applied' AND e.recorded_at=d.occurred_at AND e.family=CASE d.source_kind WHEN 'lifecycle' THEN 'lifecycle' WHEN 'item_deletion' THEN 'item' END
            AND (d.notify_target='former_owner' OR NOT EXISTS(
                SELECT 1 FROM app.space_fixture_transfer_runs r JOIN app.space_operation_ledger_entries t
                  ON t.space_id=r.space_id AND t.operation_id=r.commit_operation
                WHERE r.space_id=s.space_id AND r.phase IN ('published','complete') AND t.sequence>e.sequence)))
          AND (
            (d.source_kind='lifecycle' AND (
                (d.subkind='delete_requested' AND EXISTS(SELECT 1 FROM app.space_fixture_lifecycle_refs f WHERE f.space_id=s.space_id AND f.operation_id=d.source_operation_id AND ((f.kind='request_delete' AND ((d.notify_target='member' AND f.actor_account_id=s.owner_account_id) OR (d.notify_target='owner' AND f.actor_account_id<>s.owner_account_id))) OR (f.kind='observe_space_expiry' AND f.actor_account_id IS NULL))))
                OR (d.subkind='space_recovered' AND d.notify_target='member' AND EXISTS(SELECT 1 FROM app.space_fixture_lifecycle_refs f WHERE f.space_id=s.space_id AND f.operation_id=d.source_operation_id AND f.kind='recover' AND f.actor_account_id=s.owner_account_id))
                OR (d.subkind='member_departed' AND d.notify_target='owner' AND EXISTS(SELECT 1 FROM app.space_fixture_system_departure_refs f WHERE f.space_id=s.space_id AND f.lifecycle_operation_id=d.source_operation_id AND f.cause='space_deleted'))
                OR (d.subkind IN ('provider_deletion_started','provider_deletion_progress','provider_deletion_failed','space_deleted') AND EXISTS(SELECT 1 FROM app.space_fixture_lifecycle_refs f WHERE f.space_id=s.space_id AND f.operation_id=d.source_operation_id AND f.kind IN ('observe_time','confirm_provider_deletion')))
                OR (d.subkind IN ('cloud_lock_set','cloud_lock_cleared') AND d.notify_target IN ('owner','member') AND EXISTS(SELECT 1 FROM app.space_fixture_lifecycle_refs f WHERE f.space_id=s.space_id AND f.operation_id=d.source_operation_id AND f.kind=CASE d.subkind WHEN 'cloud_lock_set' THEN 'set_cloud_lock' ELSE 'clear_cloud_lock' END AND f.actor_account_id IS NULL))
                OR (d.subkind='space_expired_access_ceased' AND EXISTS(SELECT 1 FROM app.space_fixture_lifecycle_refs f WHERE f.space_id=s.space_id AND f.operation_id=d.source_operation_id AND f.kind='observe_space_expiry'))
                OR (d.subkind IN ('transfer_committed','over_limit_started','source_deletion_confirmed')
                    AND EXISTS(SELECT 1 FROM app.space_fixture_transfer_runs r
                      WHERE r.space_id=s.space_id AND r.to_owner=s.owner_account_id
                        AND ((r.phase IN ('published','complete') AND r.commit_operation=d.source_operation_id
                              AND d.subkind IN ('transfer_committed','over_limit_started'))
                          OR (r.phase='complete' AND r.source_cleanup_operation=d.source_operation_id
                              AND d.subkind='source_deletion_confirmed'))
                        AND ((d.notify_target='owner' AND r.to_owner=d.recipient_account_id)
                          OR (d.notify_target='former_owner' AND r.from_owner=d.recipient_account_id
                              AND d.subkind IN ('transfer_committed','source_deletion_confirmed')))))
                OR (d.subkind='transfer_copy_started' AND EXISTS(SELECT 1 FROM app.space_fixture_transfer_runs r
                     WHERE r.space_id=s.space_id AND r.begin_operation=d.source_operation_id AND r.started_at=d.occurred_at
                       AND ((d.notify_target='owner' AND r.from_owner=d.recipient_account_id)
                         OR (d.notify_target='member' AND r.to_owner=d.recipient_account_id))))
                OR (d.subkind IN ('transfer_requested','transfer_cancelled') AND d.notify_target='member' AND EXISTS(SELECT 1 FROM app.space_fixture_transfer_refs f WHERE f.space_id=s.space_id AND f.operation_id=d.source_operation_id AND f.recipient_account_id=d.recipient_account_id AND f.actor_account_id=s.owner_account_id AND f.kind=CASE d.subkind WHEN 'transfer_requested' THEN 'request_transfer' ELSE 'cancel_transfer' END))
            ))
            OR (d.source_kind='item_deletion' AND EXISTS(
                SELECT 1 FROM app.space_item_operation_refs f JOIN app.space_item_deletions i ON i.space_id=f.space_id AND i.item_id=f.item_id
                WHERE f.space_id=s.space_id AND f.operation_id=d.source_operation_id AND (
                    (d.subkind='deletion_requested' AND ((f.kind='request_deletion_ordinary' AND f.actor_account_id=s.owner_account_id AND d.notify_target='member' AND i.added_by_account_id=d.recipient_account_id) OR (f.kind='request_deletion_withdraw_on_leave' AND d.notify_target='owner' AND f.actor_account_id=i.added_by_account_id)))
                    OR (d.subkind='restored' AND f.kind='restore' AND f.actor_account_id=s.owner_account_id AND d.notify_target='member' AND i.added_by_account_id=d.recipient_account_id)
                    OR (d.subkind='provider_deletion_failed' AND f.kind='confirm_provider_deletion' AND d.notify_target='owner')
                )
            ))
          )
          AND (
            (d.source_kind='lifecycle' AND d.subkind IN('delete_requested','space_recovered','provider_deletion_started','provider_deletion_progress','provider_deletion_failed','member_departed','transfer_requested','transfer_cancelled','transfer_copy_started','space_expired_access_ceased','cloud_lock_set','cloud_lock_cleared','transfer_committed','over_limit_started','source_deletion_confirmed')
                AND EXISTS(SELECT 1 FROM app.space_audit_log_entries a WHERE a.space_id=s.space_id AND a.source_kind='lifecycle' AND a.source_operation_id=d.source_operation_id AND a.kind=d.subkind AND a.occurred_at=d.occurred_at))
            OR (d.source_kind='item_deletion' AND d.subkind IN('deletion_requested','restored','provider_deletion_failed')
                AND EXISTS(SELECT 1 FROM app.space_audit_log_entries a WHERE a.space_id=s.space_id AND a.source_kind='item' AND a.source_operation_id=d.source_operation_id AND a.kind='item_'||d.subkind AND a.occurred_at=d.occurred_at))
            OR (d.source_kind='lifecycle' AND d.subkind='space_deleted' AND d.notify_target='owner'
                AND EXISTS(SELECT 1 FROM app.space_audit_logs a JOIN app.space_fixture_lifecycle_refs f ON f.space_id=a.space_id AND f.operation_id=a.last_operation_id WHERE a.space_id=s.space_id AND a.phase='deleted' AND a.last_operation_id=d.source_operation_id AND a.last_operation_entry_kind='space_deleted' AND a.last_occurred_at=d.occurred_at AND f.kind='confirm_provider_deletion'))
          )
    ) THEN PERFORM app.guard_fail(); END IF;
    RETURN NEW;
END;
$$;

-- Each real non-manifest Space head advance supplies one transaction-local
-- authority witness. The immutable 0051 trigger owns upload_state_version;
-- caller-provided version, xmin, a manifest-only advance, or a previous
-- transaction cannot supply evidence for a new lifecycle transition. Retain
-- the consumed row until deferred cleanup so the same version cannot be reused.
CREATE TABLE app.space_upload_fence_witnesses (
    space_id uuid NOT NULL REFERENCES app.spaces(space_id),
    txid xid8 NOT NULL,
    upload_version bigint NOT NULL CHECK(upload_version BETWEEN 2 AND 1000000000),
    head_generation bigint NOT NULL CHECK(head_generation BETWEEN 2 AND 1000000000),
    old_owner uuid NOT NULL,
    new_owner uuid NOT NULL,
    consumer text CHECK(consumer IN('lifecycle','storage','ownership_composite')),
    transfer_id uuid,
    lifecycle_operation uuid,
    storage_operation uuid,
    PRIMARY KEY(space_id,txid,upload_version),
    CHECK((transfer_id IS NULL)=(lifecycle_operation IS NULL)),
    CHECK((consumer IS NOT DISTINCT FROM 'ownership_composite')=(storage_operation IS NOT NULL)),
    CHECK(transfer_id IS NULL OR (old_owner<>new_owner AND consumer IN('lifecycle','ownership_composite')))
);
CREATE FUNCTION app.guard_space_upload_fence_witness() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
BEGIN
    -- These writes only occur inside the fixed source/consumer/cleanup
    -- triggers. A nested call alone supplies no authority: the actual current
    -- version, transaction and single-use original witness must also match.
    IF pg_trigger_depth()<>2 THEN PERFORM app.guard_fail(); END IF;
    IF TG_OP='DELETE' THEN
        IF OLD.txid<>pg_current_xact_id() THEN PERFORM app.guard_fail(); END IF;
        RETURN OLD;
    END IF;
    IF NEW.txid<>pg_current_xact_id() OR NOT EXISTS(
        SELECT 1 FROM app.spaces s WHERE s.space_id=NEW.space_id AND s.upload_state_version=NEW.upload_version
          AND s.generation=NEW.head_generation AND s.owner_account_id=NEW.new_owner
    ) THEN PERFORM app.guard_fail(); END IF;
    IF TG_OP='INSERT' THEN
        IF NEW.consumer IS NOT NULL OR num_nonnulls(NEW.transfer_id,NEW.lifecycle_operation,NEW.storage_operation)<>0 THEN PERFORM app.guard_fail(); END IF;
    ELSE
        IF (NEW.space_id,NEW.txid,NEW.upload_version,NEW.head_generation,NEW.old_owner,NEW.new_owner)
            IS DISTINCT FROM (OLD.space_id,OLD.txid,OLD.upload_version,OLD.head_generation,OLD.old_owner,OLD.new_owner)
            OR NOT (
                (OLD.consumer IS NULL AND NEW.consumer IN('lifecycle','storage') AND NEW.storage_operation IS NULL)
                OR (OLD.consumer='lifecycle' AND OLD.transfer_id IS NOT NULL AND NEW.consumer='ownership_composite'
                    AND (NEW.transfer_id,NEW.lifecycle_operation) IS NOT DISTINCT FROM (OLD.transfer_id,OLD.lifecycle_operation)
                    AND NEW.storage_operation IS NOT NULL)
            ) THEN PERFORM app.guard_fail(); END IF;
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_space_upload_fence_witness_guard BEFORE INSERT OR UPDATE OR DELETE ON app.space_upload_fence_witnesses FOR EACH ROW EXECUTE FUNCTION app.guard_space_upload_fence_witness();
CREATE FUNCTION app.record_space_upload_fence_witness() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
BEGIN
    IF NEW.upload_state_version<>OLD.upload_state_version+1 OR NEW.generation<>OLD.generation+1 THEN PERFORM app.guard_fail(); END IF;
    INSERT INTO app.space_upload_fence_witnesses(space_id,txid,upload_version,head_generation,old_owner,new_owner)
      VALUES(NEW.space_id,pg_current_xact_id(),NEW.upload_state_version,NEW.generation,OLD.owner_account_id,NEW.owner_account_id);
    RETURN NULL;
END;
$$;
CREATE TRIGGER trg_space_upload_fence_witness_source AFTER UPDATE ON app.spaces FOR EACH ROW WHEN(NEW.upload_state_version IS DISTINCT FROM OLD.upload_state_version) EXECUTE FUNCTION app.record_space_upload_fence_witness();
CREATE FUNCTION app.require_space_lifecycle_upload_fence() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
DECLARE witness_count integer; transfer uuid; operation uuid;
BEGIN
    -- Rights axes rather than the journal generation: no invalidation solely
    -- for a verified retired-source cleanup or provider progress receipt.
    -- Any future distinct phase is caught without enumerating phase names.
    IF (NEW.owner_account_id,NEW.member_account_id,NEW.delete_mode,NEW.phase_kind,NEW.security_lock,NEW.cloud_quota_policy_lock,
        NEW.over_limit_since,NEW.over_limit_resolve_by,NEW.expired_awaiting_extension,NEW.epoch,NEW.policy_version,
        NEW.transfer_id,NEW.transfer_to_member_account_id,NEW.transfer_origin,NEW.recovery_deadline,NEW.closure_deadline)
        IS NOT DISTINCT FROM (OLD.owner_account_id,OLD.member_account_id,OLD.delete_mode,OLD.phase_kind,OLD.security_lock,OLD.cloud_quota_policy_lock,
        OLD.over_limit_since,OLD.over_limit_resolve_by,OLD.expired_awaiting_extension,OLD.epoch,OLD.policy_version,
        OLD.transfer_id,OLD.transfer_to_member_account_id,OLD.transfer_origin,OLD.recovery_deadline,OLD.closure_deadline) THEN RETURN NEW; END IF;
    IF NEW.owner_account_id<>OLD.owner_account_id THEN
        IF OLD.phase_kind<>'transfer_copying' OR NEW.phase_kind<>'open' OR NEW.last_operation_kind IS DISTINCT FROM 'commit_transfer'
            OR NEW.pending_source_transfer_id IS DISTINCT FROM OLD.transfer_id OR NEW.pending_source_former_owner_account_id IS DISTINCT FROM OLD.owner_account_id
            OR NEW.last_operation_id IS NULL OR NOT EXISTS(SELECT 1 FROM app.space_fixture_transfer_runs r
                WHERE r.transfer_id=OLD.transfer_id AND r.space_id=NEW.space_id AND r.phase='copying'
                  AND r.from_owner=OLD.owner_account_id AND r.to_owner=NEW.owner_account_id
                  AND r.source_epoch=OLD.epoch AND r.copy_policy=OLD.policy_version) THEN PERFORM app.guard_fail(); END IF;
        transfer:=OLD.transfer_id; operation:=NEW.last_operation_id;
    END IF;
    UPDATE app.space_upload_fence_witnesses w SET consumer='lifecycle',transfer_id=transfer,lifecycle_operation=operation
      FROM app.spaces s WHERE s.space_id=NEW.space_id AND (s.owner_account_id,s.epoch,s.policy_version)=(NEW.owner_account_id,NEW.epoch,NEW.policy_version)
        AND w.space_id=s.space_id AND w.txid=pg_current_xact_id() AND w.upload_version=s.upload_state_version AND w.head_generation=s.generation
        AND w.old_owner=OLD.owner_account_id AND w.new_owner=NEW.owner_account_id AND w.consumer IS NULL;
    GET DIAGNOSTICS witness_count=ROW_COUNT;
    IF witness_count<>1 THEN PERFORM app.guard_fail(); END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_space_lifecycle_upload_fence BEFORE UPDATE ON app.space_lifecycles FOR EACH ROW EXECUTE FUNCTION app.require_space_lifecycle_upload_fence();
CREATE FUNCTION app.require_space_storage_upload_fence() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
DECLARE witness_count integer;
BEGIN
    IF (NEW.owner_account_id,NEW.destination_cloud_connection_id,NEW.destination_storage_connection_id,NEW.phase,NEW.migration_id,
        NEW.from_cloud_connection_id,NEW.from_storage_connection_id,NEW.to_cloud_connection_id,NEW.to_storage_connection_id)
        IS NOT DISTINCT FROM (OLD.owner_account_id,OLD.destination_cloud_connection_id,OLD.destination_storage_connection_id,OLD.phase,OLD.migration_id,
        OLD.from_cloud_connection_id,OLD.from_storage_connection_id,OLD.to_cloud_connection_id,OLD.to_storage_connection_id) THEN RETURN NEW; END IF;
    IF OLD.owner_account_id<>NEW.owner_account_id THEN
        -- Only one exact typed ownership composite may consume both axes on
        -- one head witness; unrelated storage and lifecycle changes may not.
        IF NEW.last_operation_kind<>'observe_ownership_transfer' OR OLD.phase<>'idle' OR NEW.phase<>'idle' THEN PERFORM app.guard_fail(); END IF;
        UPDATE app.space_upload_fence_witnesses w SET consumer='ownership_composite',storage_operation=NEW.last_operation_id
          FROM app.spaces s JOIN app.space_lifecycles l USING(space_id),app.space_fixture_transfer_runs r
          WHERE s.space_id=NEW.space_id AND l.owner_account_id=NEW.owner_account_id AND l.last_operation_kind='commit_transfer'
            AND w.space_id=s.space_id AND w.txid=pg_current_xact_id() AND w.upload_version=s.upload_state_version AND w.head_generation=s.generation
            AND w.consumer='lifecycle' AND w.old_owner=OLD.owner_account_id AND w.new_owner=NEW.owner_account_id
            AND w.transfer_id=r.transfer_id AND l.pending_source_transfer_id=r.transfer_id AND w.lifecycle_operation=l.last_operation_id
            AND r.space_id=s.space_id AND r.phase='copying' AND r.from_owner=OLD.owner_account_id AND r.to_owner=NEW.owner_account_id
            AND r.source_storage_genesis_operation=OLD.last_operation_id AND r.state_version+1=w.head_generation
            AND (r.source_cloud,r.source_storage,r.destination_cloud,r.destination_storage)=(OLD.destination_cloud_connection_id,OLD.destination_storage_connection_id,NEW.destination_cloud_connection_id,NEW.destination_storage_connection_id);
    ELSE
        UPDATE app.space_upload_fence_witnesses w SET consumer='storage'
          FROM app.spaces s WHERE s.space_id=NEW.space_id AND s.owner_account_id=NEW.owner_account_id AND w.space_id=s.space_id
            AND w.txid=pg_current_xact_id() AND w.upload_version=s.upload_state_version AND w.head_generation=s.generation
            AND w.old_owner=OLD.owner_account_id AND w.new_owner=NEW.owner_account_id AND w.consumer IS NULL;
    END IF;
    GET DIAGNOSTICS witness_count=ROW_COUNT;
    IF witness_count<>1 THEN PERFORM app.guard_fail(); END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_space_storage_upload_fence BEFORE UPDATE ON app.space_cloud_storages FOR EACH ROW EXECUTE FUNCTION app.require_space_storage_upload_fence();
CREATE FUNCTION app.clear_space_upload_fence_witness() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
DECLARE witness record; removed integer;
BEGIN
    SELECT * INTO witness FROM app.space_upload_fence_witnesses w WHERE (w.space_id,w.txid,w.upload_version)=(NEW.space_id,NEW.txid,NEW.upload_version);
    IF NOT FOUND OR witness.txid<>pg_current_xact_id() THEN PERFORM app.guard_fail(); END IF;
    IF witness.old_owner<>witness.new_owner THEN
        IF witness.consumer IS DISTINCT FROM 'ownership_composite' OR NOT EXISTS(SELECT 1 FROM app.space_fixture_transfer_runs r
          WHERE r.transfer_id=witness.transfer_id AND r.space_id=witness.space_id AND r.from_owner=witness.old_owner AND r.to_owner=witness.new_owner
            AND r.state_version+1=witness.head_generation AND r.phase IN('published','complete')
            AND r.commit_operation=witness.lifecycle_operation AND r.storage_observation_operation=witness.storage_operation) THEN PERFORM app.guard_fail(); END IF;
    END IF;
    DELETE FROM app.space_upload_fence_witnesses w WHERE (w.space_id,w.txid,w.upload_version)=(NEW.space_id,NEW.txid,NEW.upload_version);
    GET DIAGNOSTICS removed=ROW_COUNT;
    IF removed<>1 THEN PERFORM app.guard_fail(); END IF;
    RETURN NULL;
END;
$$;
CREATE CONSTRAINT TRIGGER trg_space_upload_fence_witness_clear AFTER INSERT ON app.space_upload_fence_witnesses DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION app.clear_space_upload_fence_witness();
REVOKE ALL ON TABLE app.space_upload_fence_witnesses FROM PUBLIC;
GRANT SELECT,INSERT,UPDATE,DELETE ON app.space_upload_fence_witnesses TO duetvault_app;
REVOKE ALL ON FUNCTION app.guard_space_upload_fence_witness(),app.record_space_upload_fence_witness(),app.require_space_lifecycle_upload_fence(),app.require_space_storage_upload_fence(),app.clear_space_upload_fence_witness() FROM PUBLIC;

COMMIT;
