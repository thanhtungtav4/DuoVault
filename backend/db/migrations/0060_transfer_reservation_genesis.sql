-- Exact same-transaction transfer reservation provenance.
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
        '7a590b6118e122f2aef7adfe12f1e5c9f6911784a12d46902ddb76579ded9899' THEN
        RAISE EXCEPTION 'duetvault transfer reservation provenance preflight failed';
    END IF;
END;
$preflight$;

-- Reordered predecessor 0059; measure actual catalog before executing.
-- Historical runs intentionally retain NULL. No default, backfill, or ACL change.
ALTER TABLE app.space_fixture_transfer_runs ADD COLUMN genesis_txid xid8;

CREATE OR REPLACE FUNCTION app.guard_space_fixture_transfer_runs() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
DECLARE l record; s record; c record; t record;
BEGIN
    IF TG_OP='DELETE' THEN PERFORM app.guard_fail(); END IF;
    SELECT * INTO l FROM app.space_lifecycles WHERE space_id=NEW.space_id;
    SELECT * INTO s FROM app.spaces WHERE space_id=NEW.space_id;
    SELECT * INTO c FROM app.space_cloud_storages WHERE space_id=NEW.space_id;
    SELECT * INTO t FROM app.account_cloud_connections WHERE cloud_connection_id=NEW.destination_cloud;
    IF TG_OP='INSERT' THEN
        -- No caller-supplied (or historical) transaction provenance.
        IF NEW.genesis_txid IS NOT NULL THEN PERFORM app.guard_fail(); END IF;
        NEW.genesis_txid := pg_catalog.pg_current_xact_id();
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

CREATE OR REPLACE FUNCTION app.guard_space_fixture_transfer_objects() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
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
        OR NEW.updated_at IS NULL OR NEW.updated_at>observed
        OR (TG_OP<>'INSERT' AND NEW.updated_at<observed-interval '2 seconds')
    THEN PERFORM app.guard_fail(); END IF;
    IF TG_OP='INSERT' THEN
        -- Reservations are one native BeginTransferCopy transaction's
        -- immutable object plan, not independent worker-clock events.
        -- Historical NULL provenance and later transactions fail closed.
        IF r.genesis_txid IS DISTINCT FROM pg_catalog.pg_current_xact_id()
          OR r.phase<>'copying' OR r.generation<>1 OR r.updated_at IS DISTINCT FROM r.started_at
          OR NEW.state<>'reserved' OR NEW.generation<>1 OR NEW.updated_at IS DISTINCT FROM r.started_at
          OR (l.phase_kind,l.transfer_origin,l.transfer_id,l.owner_account_id,l.member_account_id,
              l.copy_started_at,l.required_copy_total_bytes,l.last_event_at,l.last_operation_id,
              l.last_operation_kind,l.last_operation_actor_account_id,l.last_operation_outcome,
              l.epoch,l.policy_version,l.last_operation_resulting_policy_version)
            IS DISTINCT FROM ('transfer_copying'::text,'voluntary'::text,r.transfer_id,r.from_owner,r.to_owner,
              r.started_at,r.expected_bytes,r.started_at,r.begin_operation,
              'begin_transfer_copy'::text,r.to_owner,'applied'::text,r.source_epoch,r.copy_policy,r.copy_policy)
          OR (s.owner_account_id,s.epoch,s.policy_version,s.membership_version,s.manifest_version,s.generation)
            IS DISTINCT FROM (r.from_owner,r.source_epoch,r.copy_policy,r.membership_version,r.manifest_version,r.state_version)
          OR NOT EXISTS(SELECT 1 FROM app.space_operation_ledger_entries e
                WHERE e.space_id=r.space_id AND e.operation_id=r.begin_operation
                  AND e.family='lifecycle' AND e.kind='begin_transfer_copy' AND e.outcome='applied'
                  AND e.resulting_generation=l.generation AND e.recorded_at=r.started_at)
          OR NEW.verified_at IS NOT NULL OR EXISTS (SELECT 1 FROM app.space_upload_object_registry o WHERE o.object_id=NEW.destination_object)
          OR NOT EXISTS (SELECT 1 FROM app.space_item_uploads u JOIN app.space_item_deletions i USING(space_id,item_id) WHERE u.upload_id=source.upload_id AND u.state='committed' AND i.state='present')
        THEN PERFORM app.guard_fail(); END IF;
    ELSE
        IF (to_jsonb(NEW)-ARRAY['state','generation','worker_id','claim_id','lease_until','verified_at','purged_at','updated_at']) IS DISTINCT FROM (to_jsonb(OLD)-ARRAY['state','generation','worker_id','claim_id','lease_until','verified_at','purged_at','updated_at'])
          OR NEW.generation<>OLD.generation+1 OR NEW.updated_at<OLD.updated_at THEN PERFORM app.guard_fail(); END IF;
        IF NEW.state='copy_claimed' THEN
            IF NOT (OLD.state='reserved' OR (OLD.state='copy_claimed' AND OLD.lease_until<=observed)) OR r.phase<>'copying'
                OR NEW.lease_until IS DISTINCT FROM NEW.updated_at+interval '120 seconds'
                OR (NEW.worker_id,NEW.claim_id) IS NOT DISTINCT FROM (OLD.worker_id,OLD.claim_id)
                OR l.phase_kind<>'transfer_copying' OR l.transfer_id<>r.transfer_id OR l.security_lock OR l.cloud_quota_policy_lock OR l.expired_awaiting_extension
                OR EXISTS(SELECT 1 FROM app.space_fixture_security_fences f WHERE f.space_id=r.space_id)
                OR NOT EXISTS(SELECT 1 FROM app.account_auth_sessions a JOIN app.account_auth_session_device_bindings b USING(session_id,account_id) JOIN app.account_devices d ON d.account_id=a.account_id AND d.device_id=b.device_id JOIN app.account_device_registries dr ON dr.account_id=a.account_id
                       WHERE a.account_id=r.to_owner AND a.session_id=r.recipient_session AND b.device_id=r.recipient_device AND dr.primary_device_id=r.recipient_device AND d.status='active' AND a.revoked_at IS NULL AND a.issued_at<=observed AND a.expires_at>observed)
                OR (r.source_epoch,r.copy_policy,r.membership_version,r.manifest_version,r.state_version) IS DISTINCT FROM (s.epoch,s.policy_version,s.membership_version,s.manifest_version,s.generation)
            THEN PERFORM app.guard_fail(); END IF;
        ELSIF NEW.state='verified' THEN
            IF OLD.state<>'copy_claimed' OR OLD.lease_until<=observed OR r.phase<>'copying' OR l.phase_kind<>'transfer_copying' OR l.transfer_id<>r.transfer_id OR l.security_lock OR l.cloud_quota_policy_lock OR l.expired_awaiting_extension OR NEW.verified_at IS DISTINCT FROM NEW.updated_at
                OR EXISTS(SELECT 1 FROM app.space_fixture_security_fences f WHERE f.space_id=r.space_id)
                OR NOT EXISTS(SELECT 1 FROM app.account_auth_sessions a JOIN app.account_auth_session_device_bindings b USING(session_id,account_id) JOIN app.account_devices d ON d.account_id=a.account_id AND d.device_id=b.device_id JOIN app.account_device_registries dr ON dr.account_id=a.account_id
                       WHERE a.account_id=r.to_owner AND a.session_id=r.recipient_session AND b.device_id=r.recipient_device AND dr.primary_device_id=r.recipient_device AND d.status='active' AND a.revoked_at IS NULL AND a.issued_at<=observed AND a.expires_at>observed)
                OR (r.source_epoch,r.copy_policy,r.membership_version,r.manifest_version,r.state_version) IS DISTINCT FROM (s.epoch,s.policy_version,s.membership_version,s.manifest_version,s.generation)
            THEN PERFORM app.guard_fail(); END IF;
        ELSIF NEW.state='destination_purge_pending' THEN
            IF r.phase<>'cancelled' OR OLD.state NOT IN ('reserved','copy_claimed','verified') THEN PERFORM app.guard_fail(); END IF;
        ELSIF NEW.state='destination_purge_claimed' THEN
            IF r.phase<>'cancelled' OR NOT (OLD.state='destination_purge_pending' OR (OLD.state='destination_purge_claimed' AND OLD.lease_until<=observed))
                OR NEW.lease_until IS DISTINCT FROM NEW.updated_at+interval '120 seconds' THEN PERFORM app.guard_fail(); END IF;
        ELSIF NEW.state='destination_purged' THEN
            IF r.phase<>'cancelled' OR OLD.state<>'destination_purge_claimed' OR OLD.lease_until<=observed OR NEW.purged_at IS DISTINCT FROM NEW.updated_at THEN PERFORM app.guard_fail(); END IF;
        ELSIF NEW.state='published' THEN
            IF r.phase<>'published' OR OLD.state<>'verified' OR NEW.verified_at IS DISTINCT FROM OLD.verified_at THEN PERFORM app.guard_fail(); END IF;
        ELSIF NEW.state='source_purge_claimed' THEN
            IF r.phase<>'published' OR NOT (OLD.state='published' OR (OLD.state='source_purge_claimed' AND OLD.lease_until<=observed)) OR NEW.lease_until IS DISTINCT FROM NEW.updated_at+interval '120 seconds' OR NEW.verified_at IS DISTINCT FROM OLD.verified_at
            THEN PERFORM app.guard_fail(); END IF;
        ELSIF NEW.state='source_purged' THEN
            IF r.phase<>'published' OR OLD.state<>'source_purge_claimed' OR OLD.lease_until<=observed OR NEW.purged_at IS DISTINCT FROM NEW.updated_at OR NEW.verified_at IS DISTINCT FROM OLD.verified_at THEN PERFORM app.guard_fail(); END IF;
        ELSE PERFORM app.guard_fail(); END IF;
        -- Worker CAS proposals still prove their exact relationship to the
        -- submitted recent timestamp above. The locked-row trigger samples
        -- DB time once and owns the final lease/event instant. Eligibility
        -- and expired-claim rejection continue using that actual instant;
        -- no post-expiry resurrection or client-supplied longer lease.
        IF NEW.state IN ('copy_claimed','destination_purge_claimed','source_purge_claimed') THEN
            NEW.updated_at := observed;
            NEW.lease_until := observed + interval '120 seconds';
        ELSIF NEW.state='verified' THEN
            NEW.updated_at := observed;
            NEW.verified_at := observed;
        ELSIF NEW.state IN ('destination_purged','source_purged') THEN
            NEW.updated_at := observed;
            NEW.purged_at := observed;
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

COMMIT;
