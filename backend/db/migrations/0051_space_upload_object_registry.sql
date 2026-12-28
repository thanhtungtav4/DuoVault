-- Durable object registration before bytes, write tickets and purge receipt.
-- ADR-0016 draft, fixture adapter; no migration/backfill of legacy uploads.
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
        '70d01bd6e10321dfb833866a1fce38ec1932f1156b1d080f33759294c2846d3c' THEN
        RAISE EXCEPTION 'duetvault upload registry preflight failed';
    END IF;
END;
$preflight$;

-- Registry is permanent, including purged ID tombstones. A bundle has at
-- most one object per domain kind and retains expected ciphertext hash/size.
CREATE TABLE app.space_upload_object_registry (
    object_id uuid PRIMARY KEY CHECK (object_id <> '00000000-0000-0000-0000-000000000000'),
    upload_id uuid NOT NULL REFERENCES app.space_item_uploads(upload_id),
    space_id uuid NOT NULL REFERENCES app.spaces(space_id),
    cloud_connection_id uuid NOT NULL REFERENCES app.account_cloud_connections(cloud_connection_id),
    storage_connection_id uuid NOT NULL,
    kind text NOT NULL CHECK (kind IN ('original','optimized','preview')),
    ciphertext_size bigint NOT NULL CHECK (ciphertext_size BETWEEN 1 AND 5368709120),
    ciphertext_digest bytea NOT NULL CHECK (octet_length(ciphertext_digest)=32 AND ciphertext_digest<>decode(repeat('00',32),'hex')),
    epoch bigint NOT NULL CHECK(epoch BETWEEN 1 AND 4294967295),
    policy_version bigint NOT NULL CHECK(policy_version BETWEEN 1 AND 1000000000),
    membership_version bigint NOT NULL CHECK(membership_version BETWEEN 1 AND 1000000000),
    manifest_version bigint NOT NULL CHECK(manifest_version BETWEEN 1 AND 1000000000),
    state_version bigint NOT NULL CHECK(state_version BETWEEN 1 AND 1000000000),
    reserved_at timestamptz NOT NULL,
    retain_until timestamptz NOT NULL CHECK(retain_until>reserved_at AND retain_until<=reserved_at+interval '7 days'),
    state text NOT NULL CHECK(state IN ('pending','uploaded','committed','delete_claimed','purged')),
    generation bigint NOT NULL CHECK(generation BETWEEN 1 AND 4),
    updated_at timestamptz NOT NULL CHECK(updated_at>=reserved_at),
    uploaded_at timestamptz,
    committed_at timestamptz,
    purge_claim_id uuid,
    purged_at timestamptz,
    UNIQUE(upload_id,kind),
    CHECK (
        (state='pending' AND num_nonnulls(uploaded_at,committed_at,purge_claim_id,purged_at)=0)
        OR (state='uploaded' AND uploaded_at IS NOT NULL AND num_nonnulls(committed_at,purge_claim_id,purged_at)=0)
        OR (state='committed' AND uploaded_at IS NOT NULL AND committed_at IS NOT NULL AND num_nonnulls(purge_claim_id,purged_at)=0)
        OR (state='delete_claimed' AND committed_at IS NULL AND purge_claim_id IS NOT NULL AND purged_at IS NULL)
        OR (state='purged' AND committed_at IS NULL AND purge_claim_id IS NOT NULL AND purged_at IS NOT NULL)
    )
);
CREATE INDEX ix_space_upload_orphan_due ON app.space_upload_object_registry (state,retain_until,space_id,object_id)
    WHERE state IN ('pending','uploaded','delete_claimed');

-- One use per typed part/range. No local broker counter. A dead in-flight
-- holder stops counting after its database deadline; byte admission remains
-- consumed. This fixture ledger is separate from the existing signed ticket
-- schema until the Work7 shared adapter; both are counted at issue.
CREATE TABLE app.space_fixture_write_tickets (
    ticket_id uuid PRIMARY KEY CHECK(ticket_id<>'00000000-0000-0000-0000-000000000000'),
    object_id uuid NOT NULL REFERENCES app.space_upload_object_registry(object_id),
    account_id uuid NOT NULL REFERENCES app.accounts(account_id),
    device_id uuid NOT NULL,
    session_id uuid NOT NULL REFERENCES app.account_auth_sessions(session_id),
    space_id uuid NOT NULL REFERENCES app.spaces(space_id),
    part_index integer NOT NULL CHECK(part_index BETWEEN 0 AND 127),
    byte_offset bigint NOT NULL CHECK(byte_offset>=0 AND byte_offset<=5368709120),
    byte_count bigint NOT NULL CHECK(byte_count BETWEEN 1 AND 67108864),
    body_digest bytea NOT NULL CHECK(octet_length(body_digest)=32 AND body_digest<>decode(repeat('00',32),'hex')),
    issued_at timestamptz NOT NULL,
    deadline_at timestamptz NOT NULL CHECK(deadline_at>issued_at AND deadline_at<=issued_at+interval '90 seconds'),
    state text NOT NULL CHECK(state IN ('issued','in_flight','finished','aborted')),
    generation bigint NOT NULL CHECK(generation BETWEEN 1 AND 3),
    updated_at timestamptz NOT NULL CHECK(updated_at>=issued_at),
    UNIQUE(object_id,part_index),
    FOREIGN KEY(account_id,device_id) REFERENCES app.account_devices(account_id,device_id)
);
CREATE INDEX ix_space_fixture_tickets_account_time ON app.space_fixture_write_tickets(account_id,issued_at);
CREATE INDEX ix_space_fixture_tickets_device_space ON app.space_fixture_write_tickets(account_id,device_id,space_id,deadline_at)
    WHERE state IN ('issued','in_flight');

CREATE FUNCTION app.guard_space_upload_object_registry() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
DECLARE u record; s record; c record; t record; observed timestamptz;
BEGIN
    IF TG_OP='DELETE' THEN PERFORM app.guard_fail(); END IF;
    SELECT * INTO s FROM app.spaces WHERE space_id=NEW.space_id FOR SHARE;
    SELECT * INTO c FROM app.space_cloud_storages WHERE space_id=NEW.space_id FOR SHARE;
    SELECT * INTO u FROM app.space_item_uploads WHERE upload_id=NEW.upload_id FOR SHARE;
    observed:=pg_catalog.date_trunc('second',pg_catalog.clock_timestamp());
    IF u.upload_id IS NULL OR s.space_id IS NULL OR c.space_id IS NULL
        OR u.space_id<>NEW.space_id OR u.destination_connection_id<>NEW.storage_connection_id
        OR NEW.ciphertext_size IS DISTINCT FROM (CASE NEW.kind WHEN 'original' THEN u.bundle_original_bytes WHEN 'optimized' THEN u.bundle_optimized_bytes ELSE u.bundle_preview_bytes END)
        OR (NEW.epoch,NEW.policy_version,NEW.reserved_at,NEW.retain_until) IS DISTINCT FROM (u.epoch,u.policy_version,u.reserved_at,u.deadline_at)
        OR NEW.updated_at>observed OR NEW.updated_at<observed-interval '1 second' THEN PERFORM app.guard_fail(); END IF;
    IF TG_OP='INSERT' THEN
        IF NEW.state<>'pending' OR NEW.generation<>1 OR u.state<>'reserved'
            OR NEW.updated_at<>NEW.reserved_at OR observed>=NEW.retain_until
            OR c.phase<>'idle' OR c.destination_cloud_connection_id<>NEW.cloud_connection_id
            OR c.destination_storage_connection_id<>NEW.storage_connection_id
            OR (NEW.epoch,NEW.policy_version,NEW.membership_version,NEW.manifest_version,NEW.state_version)
                IS DISTINCT FROM (s.epoch,s.policy_version,s.membership_version,s.manifest_version,s.generation)
        THEN PERFORM app.guard_fail(); END IF;
    ELSE
        IF (pg_catalog.to_jsonb(NEW)-ARRAY['state','generation','updated_at','uploaded_at','committed_at','purge_claim_id','purged_at'])
            IS DISTINCT FROM (pg_catalog.to_jsonb(OLD)-ARRAY['state','generation','updated_at','uploaded_at','committed_at','purge_claim_id','purged_at'])
            OR NEW.generation<>OLD.generation+1 OR NEW.updated_at<OLD.updated_at
            OR (OLD.uploaded_at IS NOT NULL AND NEW.uploaded_at IS DISTINCT FROM OLD.uploaded_at)
        THEN PERFORM app.guard_fail(); END IF;
        IF OLD.state='pending' AND NEW.state='uploaded' THEN
            SELECT count(*) AS total,count(*) FILTER(WHERE state='finished') AS finished,
                sum(byte_count) AS bytes,min(byte_offset) AS start,max(byte_offset+byte_count) AS stop,max(part_index) AS max_part
                INTO t FROM app.space_fixture_write_tickets WHERE object_id=NEW.object_id;
            IF u.state<>'reserved' OR observed>=NEW.retain_until OR NEW.uploaded_at<>NEW.updated_at
                OR t.total=0 OR t.total<>t.finished OR t.bytes<>NEW.ciphertext_size OR t.start<>0
                OR t.stop<>NEW.ciphertext_size OR t.max_part<>t.total-1
                OR (NEW.epoch,NEW.policy_version,NEW.membership_version,NEW.manifest_version,NEW.state_version)
                    IS DISTINCT FROM (s.epoch,s.policy_version,s.membership_version,s.manifest_version,s.generation)
            THEN PERFORM app.guard_fail(); END IF;
        ELSIF OLD.state='uploaded' AND NEW.state='committed' THEN
            IF u.state<>'committed' OR observed>=NEW.retain_until OR NEW.committed_at<>NEW.updated_at OR u.committed_at<>NEW.updated_at
                OR (NEW.epoch,NEW.policy_version,NEW.membership_version,NEW.manifest_version+1,NEW.state_version+1)
                    IS DISTINCT FROM (s.epoch,s.policy_version,s.membership_version,s.manifest_version,s.generation)
            THEN PERFORM app.guard_fail(); END IF;
        ELSIF OLD.state IN ('pending','uploaded') AND NEW.state='delete_claimed' THEN
            IF u.state<>'cleanup_pending' OR NEW.purge_claim_id='00000000-0000-0000-0000-000000000000'
                OR NEW.uploaded_at IS DISTINCT FROM OLD.uploaded_at THEN PERFORM app.guard_fail(); END IF;
        ELSIF OLD.state='delete_claimed' AND NEW.state='purged' THEN
            IF u.state<>'cleanup_pending' OR NEW.purge_claim_id IS DISTINCT FROM OLD.purge_claim_id
                OR NEW.purged_at<>NEW.updated_at OR NEW.uploaded_at IS DISTINCT FROM OLD.uploaded_at THEN PERFORM app.guard_fail(); END IF;
        ELSE PERFORM app.guard_fail();
        END IF;
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_space_upload_object_guard BEFORE INSERT OR UPDATE OR DELETE ON app.space_upload_object_registry FOR EACH ROW EXECUTE FUNCTION app.guard_space_upload_object_registry();

CREATE FUNCTION app.guard_space_fixture_write_ticket() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
DECLARE o record; u record; s record; l record; observed timestamptz; active_count bigint; device_count bigint; recent_count bigint;
BEGIN
    IF TG_OP='DELETE' THEN PERFORM app.guard_fail(); END IF;
    -- Caller already holds this registry before the Space anchor; serialize
    -- globally for this account, including existing signed-ticket rows.
    PERFORM 1 FROM app.account_device_registries WHERE account_id=NEW.account_id FOR UPDATE;
    IF NOT FOUND THEN PERFORM app.guard_fail(); END IF;
    SELECT * INTO s FROM app.spaces WHERE space_id=NEW.space_id FOR SHARE;
    SELECT * INTO l FROM app.space_lifecycles WHERE space_id=NEW.space_id FOR SHARE;
    SELECT * INTO u FROM app.space_item_uploads WHERE upload_id=(SELECT upload_id FROM app.space_upload_object_registry WHERE object_id=NEW.object_id) FOR SHARE;
    SELECT * INTO o FROM app.space_upload_object_registry WHERE object_id=NEW.object_id FOR SHARE;
    -- The database decides the event instant after the registry, Space,
    -- upload and object locks. A second rollover between app clock
    -- sampling and this statement cannot reject a valid ticket or move
    -- its issue window backwards. Deadline checks still use this actual
    -- post-lock instant; app cannot choose a future or earlier event.
    observed:=pg_catalog.date_trunc('second',pg_catalog.clock_timestamp());
    IF TG_OP='INSERT' THEN NEW.issued_at:=observed; END IF;
    NEW.updated_at:=observed;
    IF o.object_id IS NULL OR u.upload_id IS NULL OR s.space_id IS NULL OR l.space_id IS NULL
        OR o.space_id<>NEW.space_id OR u.actor_account_id<>NEW.account_id OR u.device_id<>NEW.device_id
        OR NEW.byte_offset+NEW.byte_count>o.ciphertext_size
        OR NEW.deadline_at>o.retain_until OR NEW.updated_at<>observed THEN PERFORM app.guard_fail(); END IF;
    IF TG_OP='INSERT' OR NEW.state IN ('in_flight','finished') THEN
        IF o.state<>'pending' OR u.state<>'reserved' OR observed>=NEW.deadline_at
            OR l.phase_kind<>'open' OR l.security_lock OR l.cloud_quota_policy_lock OR l.expired_awaiting_extension OR l.over_limit_since IS NOT NULL
            OR (o.epoch,o.policy_version,o.membership_version,o.manifest_version,o.state_version)
                IS DISTINCT FROM (s.epoch,s.policy_version,s.membership_version,s.manifest_version,s.generation)
            OR NOT EXISTS(SELECT 1 FROM app.account_devices d WHERE d.account_id=NEW.account_id AND d.device_id=NEW.device_id AND d.status='active')
            OR NOT EXISTS(SELECT 1 FROM app.account_auth_sessions a JOIN app.account_auth_session_device_bindings b USING(account_id,session_id) WHERE a.account_id=NEW.account_id AND a.session_id=NEW.session_id AND b.device_id=NEW.device_id AND a.revoked_at IS NULL AND a.issued_at<=observed AND a.expires_at>observed)
            OR NOT EXISTS(SELECT 1 FROM app.account_locks WHERE account_id=NEW.account_id AND state_kind='unlocked')
            OR NOT EXISTS(SELECT 1 FROM app.account_closures WHERE account_id=NEW.account_id AND state_kind='active')
            OR NOT EXISTS(SELECT 1 FROM app.account_email_changes WHERE account_id=NEW.account_id AND state_kind='idle')
            OR NOT (s.owner_account_id=NEW.account_id OR EXISTS(SELECT 1 FROM app.space_memberships m JOIN app.space_configurations c USING(space_id) WHERE m.space_id=NEW.space_id AND m.current_account_id=NEW.account_id AND c.member_can_add))
        THEN PERFORM app.guard_fail(); END IF;
    END IF;
    IF TG_OP='INSERT' THEN
        IF NEW.state<>'issued' OR NEW.generation<>1 OR NEW.issued_at<>observed
            OR EXISTS(SELECT 1 FROM app.space_fixture_write_tickets t WHERE t.object_id=NEW.object_id AND t.byte_offset<NEW.byte_offset+NEW.byte_count AND NEW.byte_offset<t.byte_offset+t.byte_count)
        THEN PERFORM app.guard_fail(); END IF;
        SELECT count(*) FILTER(WHERE active),count(*) FILTER(WHERE active AND device_id=NEW.device_id AND space_id=NEW.space_id),count(*) FILTER(WHERE issued_at>observed-interval '60 seconds')
            INTO active_count,device_count,recent_count FROM (
                SELECT device_id,space_id,issued_at,(state IN ('issued','in_flight') AND deadline_at>observed) AS active FROM app.space_fixture_write_tickets WHERE account_id=NEW.account_id
                UNION ALL
                SELECT device_id,space_id,issued_at,(state_kind IN ('issued','in_flight') AND expires_at>observed) FROM app.account_access_ticket_entries WHERE account_id=NEW.account_id
            ) issued;
        IF active_count>=20 OR device_count>=4 OR recent_count>=60 THEN PERFORM app.guard_fail(); END IF;
    ELSE
        IF (pg_catalog.to_jsonb(NEW)-ARRAY['state','generation','updated_at'])
            IS DISTINCT FROM (pg_catalog.to_jsonb(OLD)-ARRAY['state','generation','updated_at'])
            OR NEW.generation<>OLD.generation+1 OR NEW.updated_at<OLD.updated_at
            OR NOT ((OLD.state='issued' AND NEW.state IN ('in_flight','aborted')) OR (OLD.state='in_flight' AND NEW.state IN ('finished','aborted')))
        THEN PERFORM app.guard_fail(); END IF;
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_space_fixture_write_ticket_guard BEFORE INSERT OR UPDATE OR DELETE ON app.space_fixture_write_tickets FOR EACH ROW EXECUTE FUNCTION app.guard_space_fixture_write_ticket();

CREATE FUNCTION app.validate_space_upload_registry() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
DECLARE u record; total bigint; valid bigint; bytes numeric;
BEGIN
    SELECT * INTO u FROM app.space_item_uploads WHERE upload_id=NEW.upload_id;
    SELECT count(*),sum(ciphertext_size),count(*) FILTER(WHERE CASE u.state WHEN 'reserved' THEN state IN ('pending','uploaded') WHEN 'committed' THEN state='committed' WHEN 'cleanup_pending' THEN state IN ('delete_claimed','purged') WHEN 'closed' THEN state='purged' ELSE false END)
        INTO total,bytes,valid FROM app.space_upload_object_registry WHERE upload_id=NEW.upload_id;
    -- Historical uploads without the new registry remain untouched; new
    -- fixture authorizations require a complete bundle before any ticket.
    IF total<>0 AND (total<>num_nonnulls(u.bundle_original_bytes,u.bundle_optimized_bytes,u.bundle_preview_bytes) OR bytes<>u.quota_bytes OR valid<>total) THEN PERFORM app.guard_fail(); END IF;
    RETURN NULL;
END;
$$;
CREATE CONSTRAINT TRIGGER trg_space_upload_registry_valid AFTER INSERT OR UPDATE ON app.space_upload_object_registry DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION app.validate_space_upload_registry();
CREATE CONSTRAINT TRIGGER trg_space_upload_registry_upload_valid AFTER UPDATE ON app.space_item_uploads DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION app.validate_space_upload_registry();
-- Durable typed target axes for each upload ledger operation. In particular
-- cleanup confirmation is a new journal operation, not a guessed target
-- from a later aggregate head.
CREATE TABLE app.space_upload_operation_refs (
    space_id uuid NOT NULL,
    operation_id uuid NOT NULL,
    upload_id uuid NOT NULL REFERENCES app.space_item_uploads(upload_id),
    item_id uuid NOT NULL,
    actor_account_id uuid REFERENCES app.accounts(account_id),
    kind text NOT NULL CHECK(kind IN ('reserve','commit','cancel_by_actor','abort_by_system','observe_time','confirm_cleanup')),
    PRIMARY KEY(space_id,operation_id),
    FOREIGN KEY(space_id,operation_id) REFERENCES app.space_operation_ledger_entries(space_id,operation_id)
);
CREATE FUNCTION app.guard_space_upload_operation_ref() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
DECLARE u record; e record; xid_now pg_catalog.xid;
BEGIN
    IF TG_OP<>'INSERT' THEN PERFORM app.guard_fail(); END IF;
    xid_now:=pg_catalog.pg_current_xact_id()::pg_catalog.xid;
    SELECT *,xmin AS written_xid INTO u FROM app.space_item_uploads WHERE upload_id=NEW.upload_id FOR SHARE;
    SELECT *,xmin AS written_xid INTO e FROM app.space_operation_ledger_entries WHERE space_id=NEW.space_id AND operation_id=NEW.operation_id;
    IF u.written_xid IS DISTINCT FROM xid_now OR e.written_xid IS DISTINCT FROM xid_now
        OR u.space_id IS DISTINCT FROM NEW.space_id OR u.item_id IS DISTINCT FROM NEW.item_id
        OR e.family IS DISTINCT FROM 'upload' OR e.kind IS DISTINCT FROM NEW.kind OR e.outcome IS DISTINCT FROM 'applied'
        OR e.resulting_generation IS DISTINCT FROM u.generation
        OR ((NEW.kind IN ('reserve','commit','cancel_by_actor')) IS DISTINCT FROM (NEW.actor_account_id IS NOT NULL))
        OR (NEW.actor_account_id IS NOT NULL AND NEW.actor_account_id<>u.actor_account_id)
        OR (NEW.kind='reserve' AND (u.state<>'reserved' OR u.reserve_operation_id<>NEW.operation_id))
        OR (NEW.kind='commit' AND (u.state<>'committed' OR u.last_operation_id<>NEW.operation_id))
        OR (NEW.kind IN ('cancel_by_actor','abort_by_system','observe_time') AND u.state<>'cleanup_pending')
        OR (NEW.kind='confirm_cleanup' AND u.state<>'closed') THEN PERFORM app.guard_fail(); END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_space_upload_operation_ref_guard BEFORE INSERT OR UPDATE OR DELETE ON app.space_upload_operation_refs FOR EACH ROW EXECUTE FUNCTION app.guard_space_upload_operation_ref();
REVOKE ALL ON FUNCTION app.guard_space_upload_operation_ref() FROM PUBLIC;
REVOKE ALL ON TABLE app.space_upload_operation_refs FROM PUBLIC;
GRANT SELECT,INSERT ON app.space_upload_operation_refs TO duetvault_app;
REVOKE ALL ON FUNCTION app.guard_space_upload_object_registry(),app.guard_space_fixture_write_ticket(),app.validate_space_upload_registry() FROM PUBLIC;
REVOKE ALL ON TABLE app.space_upload_object_registry,app.space_fixture_write_tickets FROM PUBLIC;
GRANT SELECT,INSERT,UPDATE ON app.space_upload_object_registry,app.space_fixture_write_tickets TO duetvault_app;
COMMIT;
