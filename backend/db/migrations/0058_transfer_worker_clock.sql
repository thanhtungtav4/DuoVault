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
        'ff4e26674d761ad3478a47976ee8ee1e1d5e719954bfc17ba9593263d5d96cd5' THEN
        RAISE EXCEPTION 'duetvault transfer worker clock preflight failed';
    END IF;
END;
$preflight$;

-- Exact predecessor 0057 measured on PostgreSQL 17.12.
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
        OR NEW.updated_at IS NULL OR NEW.updated_at>observed OR NEW.updated_at<observed-interval '2 seconds'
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
