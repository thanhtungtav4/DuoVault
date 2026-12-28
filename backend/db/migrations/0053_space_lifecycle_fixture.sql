-- Fixture lifecycle verified deletion jobs and immutable operation refs.
-- No shared provider credential, no historical inference.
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
        '624bd7fcb5aee53b41b8e3e289c4c2bd7a890839ba81f4c9bd04e7ff6296be0d' THEN
        RAISE EXCEPTION 'duetvault lifecycle fixture preflight failed';
    END IF;
END;
$preflight$;

CREATE TABLE app.space_fixture_lifecycle_refs (
    space_id uuid NOT NULL,
    operation_id uuid NOT NULL,
    actor_account_id uuid REFERENCES app.accounts(account_id),
    kind text NOT NULL CHECK(kind IN('request_delete','recover','observe_time','confirm_provider_deletion','observe_space_expiry','set_cloud_lock','clear_cloud_lock')),
    PRIMARY KEY(space_id,operation_id),
    FOREIGN KEY(space_id,operation_id) REFERENCES app.space_operation_ledger_entries(space_id,operation_id),
    CHECK((actor_account_id IS NOT NULL)=(kind IN('request_delete','recover')))
);
CREATE TABLE app.space_fixture_transfer_refs (
    space_id uuid NOT NULL,
    operation_id uuid NOT NULL,
    transfer_id uuid NOT NULL,
    recipient_account_id uuid NOT NULL REFERENCES app.accounts(account_id),
    actor_account_id uuid NOT NULL REFERENCES app.accounts(account_id),
    kind text NOT NULL CHECK(kind IN('request_transfer','cancel_transfer')),
    PRIMARY KEY(space_id,operation_id),
    FOREIGN KEY(space_id,operation_id) REFERENCES app.space_operation_ledger_entries(space_id,operation_id),
    CHECK(actor_account_id<>recipient_account_id)
);
CREATE UNIQUE INDEX uq_space_fixture_transfer_request ON app.space_fixture_transfer_refs(space_id,transfer_id) WHERE kind='request_transfer';
CREATE FUNCTION app.guard_space_fixture_transfer_refs() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
BEGIN
    IF TG_OP<>'INSERT' OR NOT EXISTS(
      SELECT 1 FROM app.space_operation_ledger_entries e JOIN app.space_lifecycles l USING(space_id)
      WHERE e.space_id=NEW.space_id AND e.operation_id=NEW.operation_id AND e.family='lifecycle'
        AND e.kind=NEW.kind AND e.outcome='applied' AND e.resulting_generation=l.generation
        AND l.last_operation_id=NEW.operation_id AND l.last_operation_actor_account_id=NEW.actor_account_id
        AND (
          (NEW.kind='request_transfer' AND l.last_param_transfer_id=NEW.transfer_id AND l.phase_kind='transfer_waiting' AND l.transfer_to_member_account_id=NEW.recipient_account_id)
          OR (NEW.kind='cancel_transfer' AND l.last_param_transfer_id IS NULL AND l.phase_kind='open' AND EXISTS(SELECT 1 FROM app.space_fixture_transfer_refs r WHERE r.space_id=NEW.space_id AND r.transfer_id=NEW.transfer_id AND r.kind='request_transfer' AND r.recipient_account_id=NEW.recipient_account_id AND r.actor_account_id=NEW.actor_account_id))
        )
    ) THEN PERFORM app.guard_fail(); END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_space_fixture_transfer_refs BEFORE INSERT OR UPDATE OR DELETE ON app.space_fixture_transfer_refs FOR EACH ROW EXECUTE FUNCTION app.guard_space_fixture_transfer_refs();
CREATE TABLE app.space_fixture_system_departure_refs (
    space_id uuid NOT NULL,
    operation_id uuid NOT NULL,
    member_account_id uuid NOT NULL REFERENCES app.accounts(account_id),
    cause text NOT NULL CHECK(cause IN('space_recovered_after_deletion','space_deleted')),
    lifecycle_operation_id uuid NOT NULL,
    PRIMARY KEY(space_id,operation_id),
    UNIQUE(space_id,lifecycle_operation_id),
    FOREIGN KEY(space_id,operation_id) REFERENCES app.space_operation_ledger_entries(space_id,operation_id),
    FOREIGN KEY(space_id,lifecycle_operation_id) REFERENCES app.space_operation_ledger_entries(space_id,operation_id)
);
CREATE FUNCTION app.guard_space_fixture_system_departure_refs() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
BEGIN
    IF TG_OP<>'INSERT' OR NOT EXISTS(
      SELECT 1 FROM app.space_operation_ledger_entries e JOIN app.space_memberships m USING(space_id)
      JOIN app.space_operation_ledger_entries l ON l.space_id=e.space_id AND l.operation_id=NEW.lifecycle_operation_id
      WHERE e.space_id=NEW.space_id AND e.operation_id=NEW.operation_id AND e.family='membership_system_departure'
        AND e.kind='system_departure_'||NEW.cause AND e.outcome='system_departure_recorded' AND e.resulting_generation=m.generation
        AND m.last_operation_id=NEW.operation_id AND m.last_operation_kind='system_departure'
        AND m.last_operation_system_cause=NEW.cause AND m.last_departure_account_id=NEW.member_account_id
        AND l.family='lifecycle' AND l.outcome='applied' AND l.kind=CASE WHEN NEW.cause='space_deleted' THEN 'member_departed' ELSE 'recover' END
    ) THEN PERFORM app.guard_fail(); END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_space_fixture_system_departure_refs BEFORE INSERT OR UPDATE OR DELETE ON app.space_fixture_system_departure_refs FOR EACH ROW EXECUTE FUNCTION app.guard_space_fixture_system_departure_refs();
CREATE TABLE app.space_item_operation_refs (
    space_id uuid NOT NULL,
    operation_id uuid NOT NULL,
    item_id uuid NOT NULL,
    actor_account_id uuid REFERENCES app.accounts(account_id),
    kind text NOT NULL CHECK(kind IN('request_deletion_ordinary','request_deletion_withdraw_on_leave','restore','observe_time','confirm_provider_deletion')),
    PRIMARY KEY(space_id,operation_id),
    FOREIGN KEY(space_id,operation_id) REFERENCES app.space_operation_ledger_entries(space_id,operation_id),
    FOREIGN KEY(space_id,item_id) REFERENCES app.space_item_deletions(space_id,item_id),
    CHECK((actor_account_id IS NOT NULL)=(kind IN('request_deletion_ordinary','request_deletion_withdraw_on_leave','restore')))
);
CREATE FUNCTION app.guard_space_fixture_lifecycle_refs() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
BEGIN
    IF TG_OP<>'INSERT' OR NOT EXISTS(
        SELECT 1 FROM app.space_operation_ledger_entries e JOIN app.space_lifecycles l USING(space_id)
        WHERE e.space_id=NEW.space_id AND e.operation_id=NEW.operation_id AND e.family='lifecycle'
          AND e.kind=NEW.kind AND e.outcome='applied' AND e.resulting_generation=l.generation
          AND (NEW.actor_account_id IS NULL OR (l.last_operation_id=NEW.operation_id AND l.last_operation_actor_account_id=NEW.actor_account_id))
          AND (NEW.kind NOT IN('set_cloud_lock','clear_cloud_lock') OR (l.last_operation_id=NEW.operation_id AND l.last_operation_kind=NEW.kind AND l.last_operation_actor_account_id IS NULL AND e.recorded_at=l.last_event_at AND l.last_param_cloud_policy_state=CASE NEW.kind WHEN 'set_cloud_lock' THEN 'locked' ELSE 'restored' END AND l.cloud_quota_policy_lock=(NEW.kind='set_cloud_lock')))
    ) THEN PERFORM app.guard_fail(); END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_space_fixture_lifecycle_refs BEFORE INSERT OR UPDATE OR DELETE ON app.space_fixture_lifecycle_refs FOR EACH ROW EXECUTE FUNCTION app.guard_space_fixture_lifecycle_refs();
-- Operational audit: no new domain lifecycle kind, no terminal transition.
CREATE TABLE app.space_fixture_deletion_episodes (
    space_id uuid NOT NULL,
    episode_operation_id uuid NOT NULL,
    episode_started_at timestamptz NOT NULL,
    cause text NOT NULL CHECK(cause IN ('requested','space_expiry')),
    PRIMARY KEY(space_id,episode_operation_id),
    FOREIGN KEY(space_id,episode_operation_id) REFERENCES app.space_operation_ledger_entries(space_id,operation_id)
);
CREATE FUNCTION app.guard_space_fixture_deletion_episodes() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
BEGIN
    IF TG_OP<>'INSERT' OR NOT EXISTS(
      SELECT 1 FROM app.space_lifecycles l JOIN app.space_operation_ledger_entries e USING(space_id)
      JOIN app.space_fixture_lifecycle_refs r ON r.space_id=e.space_id AND r.operation_id=e.operation_id
      WHERE l.space_id=NEW.space_id AND l.last_operation_id=NEW.episode_operation_id AND l.last_event_at=NEW.episode_started_at
        AND l.phase_kind IN ('recovery_hold','delete_pending_provider') AND l.delete_cause=NEW.cause AND l.last_operation_outcome='applied'
        AND e.operation_id=NEW.episode_operation_id AND e.family='lifecycle' AND e.outcome='applied' AND e.recorded_at=NEW.episode_started_at AND e.resulting_generation=l.generation
        AND ((NEW.cause='requested' AND e.kind='request_delete' AND r.kind='request_delete' AND l.last_operation_kind='request_delete' AND r.actor_account_id=l.last_operation_actor_account_id)
          OR (NEW.cause='space_expiry' AND e.kind='observe_space_expiry' AND r.kind='observe_space_expiry' AND l.last_operation_kind='observe_space_expiry' AND l.last_param_expiry_behavior='delete_space' AND r.actor_account_id IS NULL))
    ) THEN PERFORM app.guard_fail(); END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_space_fixture_deletion_episodes BEFORE INSERT OR UPDATE OR DELETE ON app.space_fixture_deletion_episodes FOR EACH ROW EXECUTE FUNCTION app.guard_space_fixture_deletion_episodes();
CREATE TABLE app.space_fixture_deletion_escalations (
    space_id uuid NOT NULL,
    episode_operation_id uuid NOT NULL,
    episode_started_at timestamptz NOT NULL,
    observed_at timestamptz NOT NULL,
    phase_kind text NOT NULL CHECK(phase_kind IN ('recovery_hold','delete_pending_provider')),
    provider_total_bytes numeric,
    provider_deleted_bytes numeric,
    PRIMARY KEY(space_id,episode_operation_id),
    FOREIGN KEY(space_id,episode_operation_id) REFERENCES app.space_fixture_deletion_episodes(space_id,episode_operation_id),
    CHECK(observed_at>=episode_started_at+interval '2592000 seconds'),
    CHECK((provider_total_bytes IS NULL AND provider_deleted_bytes IS NULL) OR
          (num_nonnulls(provider_total_bytes,provider_deleted_bytes)=2 AND provider_total_bytes>=0 AND provider_deleted_bytes>=0 AND provider_deleted_bytes<=provider_total_bytes))
);
CREATE FUNCTION app.guard_space_fixture_deletion_escalations() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
DECLARE observed timestamptz;
BEGIN
    IF TG_OP<>'INSERT' THEN PERFORM app.guard_fail(); END IF;
    -- This receipt takes only the Space lock, then reads immutable episode
    -- facts; no account or provider mutation, quota release, or notification.
    PERFORM 1 FROM app.spaces WHERE space_id=NEW.space_id FOR UPDATE;
    observed:=pg_catalog.date_trunc('second',pg_catalog.clock_timestamp());
    IF NEW.observed_at>observed OR NEW.observed_at<observed-interval '1 second' OR NOT EXISTS(
      SELECT 1 FROM app.space_fixture_deletion_episodes d JOIN app.space_lifecycles l USING(space_id)
      JOIN app.space_operation_ledger_entries e ON e.space_id=d.space_id AND e.operation_id=d.episode_operation_id
      JOIN app.spaces s ON s.space_id=d.space_id
      WHERE d.space_id=NEW.space_id AND d.episode_operation_id=NEW.episode_operation_id AND d.episode_started_at=NEW.episode_started_at
        AND l.phase_kind=NEW.phase_kind AND l.delete_cause=d.cause AND l.phase_kind IN ('recovery_hold','delete_pending_provider')
        AND NEW.observed_at>=d.episode_started_at+interval '2592000 seconds'
        AND NEW.provider_total_bytes IS NOT DISTINCT FROM l.provider_progress_total_bytes
        AND NEW.provider_deleted_bytes IS NOT DISTINCT FROM l.provider_progress_deleted_bytes
        AND NOT EXISTS(SELECT 1 FROM app.space_operation_ledger_entries later WHERE later.space_id=d.space_id AND later.sequence>e.sequence AND later.family='lifecycle' AND later.kind='recover' AND later.outcome='applied')
        AND NOT EXISTS(SELECT 1 FROM app.space_fixture_deletion_episodes later JOIN app.space_operation_ledger_entries le ON le.space_id=later.space_id AND le.operation_id=later.episode_operation_id WHERE later.space_id=d.space_id AND le.sequence>e.sequence)
        AND NOT EXISTS(SELECT 1 FROM app.account_quota_ledger_markers q WHERE q.account_id=s.owner_account_id AND q.space_id=d.space_id AND q.marker_kind='space_release')
    ) THEN PERFORM app.guard_fail(); END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_space_fixture_deletion_escalations BEFORE INSERT OR UPDATE OR DELETE ON app.space_fixture_deletion_escalations FOR EACH ROW EXECUTE FUNCTION app.guard_space_fixture_deletion_escalations();
REVOKE ALL ON FUNCTION app.guard_space_fixture_deletion_episodes(),app.guard_space_fixture_deletion_escalations() FROM PUBLIC;
REVOKE ALL ON TABLE app.space_fixture_deletion_episodes,app.space_fixture_deletion_escalations FROM PUBLIC;
GRANT SELECT,INSERT ON app.space_fixture_deletion_episodes,app.space_fixture_deletion_escalations TO duetvault_app;

CREATE FUNCTION app.guard_space_item_operation_refs() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
BEGIN
    IF TG_OP<>'INSERT' OR NOT EXISTS(
        SELECT 1 FROM app.space_operation_ledger_entries e JOIN app.space_item_deletions i USING(space_id)
        WHERE e.space_id=NEW.space_id AND e.operation_id=NEW.operation_id AND i.item_id=NEW.item_id
          AND e.family='item' AND e.kind=NEW.kind AND e.outcome='applied' AND e.resulting_generation=i.generation
          AND (NEW.actor_account_id IS NULL OR i.last_operation_id=NEW.operation_id)
          AND EXISTS(SELECT 1 FROM app.space_audit_log_entries a WHERE a.space_id=e.space_id AND a.source_kind='item' AND a.source_operation_id=e.operation_id AND a.item_id=i.item_id AND a.actor_account_id IS NOT DISTINCT FROM NEW.actor_account_id)
    ) THEN PERFORM app.guard_fail(); END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_space_item_operation_refs BEFORE INSERT OR UPDATE OR DELETE ON app.space_item_operation_refs FOR EACH ROW EXECUTE FUNCTION app.guard_space_item_operation_refs();

-- Committed registry is an immutable historical upload commitment. Purge
-- proof is separate; never mutate it into a Work6 orphan or release quota
-- before independently verifying provider absence.
CREATE TABLE app.space_fixture_deletion_jobs (
    object_id uuid PRIMARY KEY REFERENCES app.space_upload_object_registry(object_id),
    space_id uuid NOT NULL,
    item_id uuid NOT NULL,
    state text NOT NULL CHECK(state IN('pending','claimed','verified')),
    generation bigint NOT NULL CHECK(generation BETWEEN 1 AND 1000000000),
    claim_id uuid UNIQUE,
    worker_id uuid,
    lease_until timestamptz,
    attempts bigint NOT NULL CHECK(attempts BETWEEN 0 AND 1000000000),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL CHECK(updated_at>=created_at),
    verified_at timestamptz,
    FOREIGN KEY(space_id,item_id) REFERENCES app.space_item_deletions(space_id,item_id),
    CHECK((state='pending' AND num_nonnulls(claim_id,worker_id,lease_until,verified_at)=0 AND attempts=0)
       OR (state='claimed' AND num_nonnulls(claim_id,worker_id,lease_until)=3 AND verified_at IS NULL AND attempts>0)
       OR (state='verified' AND num_nonnulls(claim_id,worker_id,lease_until,verified_at)=4 AND attempts>0 AND verified_at<lease_until))
);
CREATE INDEX ix_space_fixture_deletion_jobs_due ON app.space_fixture_deletion_jobs(state,lease_until,space_id,object_id);
CREATE FUNCTION app.guard_space_fixture_deletion_jobs() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
DECLARE observed timestamptz;
BEGIN
    observed:=pg_catalog.date_trunc('second',pg_catalog.clock_timestamp());
    IF TG_OP='DELETE' OR NEW.updated_at<observed-interval '2 seconds' OR NEW.updated_at>observed
       OR NOT EXISTS(
         SELECT 1 FROM app.space_upload_object_registry o JOIN app.space_item_uploads u USING(upload_id)
         JOIN app.space_item_deletions i ON i.space_id=u.space_id AND i.item_id=u.item_id
         JOIN app.space_lifecycles l ON l.space_id=i.space_id
         WHERE o.object_id=NEW.object_id AND o.space_id=NEW.space_id AND u.item_id=NEW.item_id AND o.state='committed'
           AND (i.state='delete_pending_provider' OR l.phase_kind='delete_pending_provider')
       ) THEN PERFORM app.guard_fail(); END IF;
    IF TG_OP='INSERT' THEN
        IF NEW.state<>'pending' OR NEW.generation<>1 OR NEW.created_at<>NEW.updated_at THEN PERFORM app.guard_fail(); END IF;
    ELSE
        IF (to_jsonb(NEW)-ARRAY['state','generation','claim_id','worker_id','lease_until','attempts','updated_at','verified_at']) IS DISTINCT FROM
           (to_jsonb(OLD)-ARRAY['state','generation','claim_id','worker_id','lease_until','attempts','updated_at','verified_at'])
           OR NEW.generation<>OLD.generation+1 OR NEW.updated_at<OLD.updated_at
           OR NOT (
             (NEW.state='claimed' AND (OLD.state='pending' OR (OLD.state='claimed' AND observed>=OLD.lease_until)) AND NEW.claim_id IS DISTINCT FROM OLD.claim_id
                AND NEW.attempts=OLD.attempts+1 AND NEW.lease_until=NEW.updated_at+interval '120 seconds')
             OR (OLD.state='claimed' AND NEW.state='verified' AND observed<OLD.lease_until
                AND NEW.claim_id=OLD.claim_id AND NEW.worker_id=OLD.worker_id AND NEW.lease_until=OLD.lease_until AND NEW.attempts=OLD.attempts AND NEW.verified_at=NEW.updated_at)
           ) THEN PERFORM app.guard_fail(); END IF;
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_space_fixture_deletion_jobs BEFORE INSERT OR UPDATE OR DELETE ON app.space_fixture_deletion_jobs FOR EACH ROW EXECUTE FUNCTION app.guard_space_fixture_deletion_jobs();

-- Existing issued fixture read rows cannot infer historical item version.
-- A newly issued read must pin exact present item's generation. Restoring
-- a deleted item does not resurrect or upgrade old signed read authority.
ALTER TABLE app.space_fixture_read_bindings ADD COLUMN item_generation bigint CHECK(item_generation BETWEEN 0 AND 1000000000), ADD COLUMN recovery_generation bigint CHECK(recovery_generation BETWEEN 0 AND 1000000000);
-- Add in 0053 after lifecycle refs/ledger and read sidecar columns.
-- An actual applied domain cut is permanent for old read authority. Do not
-- confuse harmless manifest churn, voluntary transfer or member departure
-- (H1 grace) with an immediate cut. Expiry-cease only cuts non-owner read;
-- expiry deletion can only reopen through Recover (global cut). Extend is
-- not supported by this fixture and is not included.
ALTER TABLE app.space_fixture_read_bindings ADD COLUMN lifecycle_read_cut_generation bigint CHECK(lifecycle_read_cut_generation BETWEEN 0 AND 1000000000);
CREATE FUNCTION app.space_fixture_lifecycle_read_cut_generation(p_space uuid,p_account uuid) RETURNS bigint LANGUAGE sql VOLATILE SET search_path='' AS $$
 SELECT COALESCE(max(e.resulting_generation),0)::bigint FROM app.space_operation_ledger_entries e
 JOIN app.spaces s ON s.space_id=e.space_id
 WHERE e.space_id=p_space AND e.family='lifecycle' AND e.outcome='applied'
 AND (e.kind IN ('request_delete','recover','set_cloud_lock','set_security_lock','commit_transfer')
      OR (e.kind='observe_space_expiry' AND p_account<>s.owner_account_id))
$$;
REVOKE ALL ON FUNCTION app.space_fixture_lifecycle_read_cut_generation(uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app.space_fixture_lifecycle_read_cut_generation(uuid,uuid) TO duetvault_app;
CREATE FUNCTION app.guard_space_fixture_lifecycle_read_cut() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
DECLARE b record; t record;
BEGIN
 IF TG_TABLE_NAME='space_fixture_read_bindings' THEN b:=NEW;
 ELSIF TG_TABLE_NAME='account_access_ticket_entries' THEN
   SELECT * INTO b FROM app.space_fixture_read_bindings WHERE account_id=NEW.account_id AND sequence=NEW.sequence AND ticket_id=NEW.ticket_id;
   IF NOT FOUND THEN RETURN NEW; END IF;
 ELSE
   SELECT * INTO b FROM app.space_fixture_read_bindings WHERE ticket_id=NEW.ticket_id;
   IF NOT FOUND THEN PERFORM app.guard_fail(); END IF;
 END IF;
 SELECT * INTO t FROM app.account_access_ticket_entries WHERE account_id=b.account_id AND sequence=b.sequence AND ticket_id=b.ticket_id;
 IF NOT FOUND THEN PERFORM app.guard_fail(); END IF;
 PERFORM 1 FROM app.spaces WHERE space_id=t.space_id FOR SHARE;
 IF NOT FOUND OR b.lifecycle_read_cut_generation IS NULL OR b.lifecycle_read_cut_generation<>app.space_fixture_lifecycle_read_cut_generation(t.space_id,t.account_id) THEN PERFORM app.guard_fail(); END IF;
 RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION app.guard_space_fixture_lifecycle_read_cut() FROM PUBLIC;
CREATE TRIGGER trg_space_fixture_read_binding_lifecycle_cut BEFORE INSERT ON app.space_fixture_read_bindings FOR EACH ROW EXECUTE FUNCTION app.guard_space_fixture_lifecycle_read_cut();
CREATE TRIGGER trg_space_fixture_read_challenge_lifecycle_cut BEFORE INSERT ON app.space_fixture_read_challenges FOR EACH ROW EXECUTE FUNCTION app.guard_space_fixture_lifecycle_read_cut();
CREATE TRIGGER trg_space_fixture_read_progress_lifecycle_cut BEFORE INSERT OR UPDATE ON app.space_fixture_read_progress FOR EACH ROW EXECUTE FUNCTION app.guard_space_fixture_lifecycle_read_cut();
CREATE TRIGGER trg_space_fixture_read_permit_lifecycle_cut BEFORE INSERT OR UPDATE ON app.space_fixture_read_permits FOR EACH ROW EXECUTE FUNCTION app.guard_space_fixture_lifecycle_read_cut();
CREATE TRIGGER trg_account_access_ticket_fixture_lifecycle_cut BEFORE UPDATE ON app.account_access_ticket_entries FOR EACH ROW WHEN(OLD.state_kind='issued' AND NEW.state_kind='in_flight' AND NEW.operation_kind='read') EXECUTE FUNCTION app.guard_space_fixture_lifecycle_read_cut();

CREATE FUNCTION app.guard_space_fixture_read_item_generation() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
BEGIN
    IF NEW.item_generation IS NULL OR NEW.recovery_generation IS NULL OR NOT EXISTS(
      SELECT 1 FROM app.space_upload_object_registry o JOIN app.space_item_uploads u USING(upload_id)
      JOIN app.space_item_deletions i ON i.space_id=u.space_id AND i.item_id=u.item_id
      WHERE o.object_id=NEW.object_id AND i.state='present' AND i.generation=NEW.item_generation AND NEW.recovery_generation=(SELECT COALESCE(max(e.resulting_generation),0) FROM app.space_operation_ledger_entries e WHERE e.space_id=i.space_id AND e.family='lifecycle' AND e.kind='recover' AND e.outcome='applied')
    ) THEN PERFORM app.guard_fail(); END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_space_fixture_read_item_generation BEFORE INSERT ON app.space_fixture_read_bindings FOR EACH ROW EXECUTE FUNCTION app.guard_space_fixture_read_item_generation();
CREATE FUNCTION app.guard_space_fixture_read_permit_item() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
BEGIN
    IF NOT EXISTS(
      SELECT 1 FROM app.space_fixture_read_bindings b JOIN app.space_upload_object_registry o USING(object_id)
      JOIN app.space_item_uploads u USING(upload_id) JOIN app.space_item_deletions i ON i.space_id=u.space_id AND i.item_id=u.item_id
      WHERE b.ticket_id=NEW.ticket_id AND i.state='present' AND i.generation=b.item_generation AND b.recovery_generation=(SELECT COALESCE(max(e.resulting_generation),0) FROM app.space_operation_ledger_entries e WHERE e.space_id=i.space_id AND e.family='lifecycle' AND e.kind='recover' AND e.outcome='applied')
    ) THEN PERFORM app.guard_fail(); END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_space_fixture_read_permit_item BEFORE INSERT OR UPDATE ON app.space_fixture_read_permits FOR EACH ROW EXECUTE FUNCTION app.guard_space_fixture_read_permit_item();
-- Separate fake-channel receipt only; OTP projection/production worker
-- eligibility and notification delivery rows are not changed.
CREATE TABLE app.space_fixture_notice_receipts (
    delivery_id uuid PRIMARY KEY REFERENCES app.notification_deliveries(delivery_id),
    observed_at timestamptz NOT NULL
);
CREATE FUNCTION app.guard_space_fixture_notice_receipts() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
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
            (d.notify_target='member' AND d.recipient_account_id=m.current_account_id AND m.current_joined_at<=d.occurred_at AND (m.last_departure_at IS NULL OR m.last_departure_at<d.occurred_at)))
          AND ((d.recipient_kind='push_device' AND EXISTS(SELECT 1 FROM app.account_devices v WHERE v.account_id=d.recipient_account_id AND v.device_id=d.recipient_device_id AND v.status='active'))
            OR (d.recipient_kind='email_identity' AND EXISTS(SELECT 1 FROM app.account_email_changes e WHERE e.account_id=d.recipient_account_id AND e.current_identity_id=d.recipient_identity_id)))
          AND EXISTS(SELECT 1 FROM app.space_operation_ledger_entries e WHERE e.space_id=s.space_id AND e.operation_id=d.source_operation_id AND e.outcome='applied' AND e.recorded_at=d.occurred_at AND e.family=CASE d.source_kind WHEN 'lifecycle' THEN 'lifecycle' WHEN 'item_deletion' THEN 'item' END)
          AND (
            (d.source_kind='lifecycle' AND (
                (d.subkind='delete_requested' AND EXISTS(SELECT 1 FROM app.space_fixture_lifecycle_refs f WHERE f.space_id=s.space_id AND f.operation_id=d.source_operation_id AND ((f.kind='request_delete' AND ((d.notify_target='member' AND f.actor_account_id=s.owner_account_id) OR (d.notify_target='owner' AND f.actor_account_id<>s.owner_account_id))) OR (f.kind='observe_space_expiry' AND f.actor_account_id IS NULL))))
                OR (d.subkind='space_recovered' AND d.notify_target='member' AND EXISTS(SELECT 1 FROM app.space_fixture_lifecycle_refs f WHERE f.space_id=s.space_id AND f.operation_id=d.source_operation_id AND f.kind='recover' AND f.actor_account_id=s.owner_account_id))
                OR (d.subkind='member_departed' AND d.notify_target='owner' AND EXISTS(SELECT 1 FROM app.space_fixture_system_departure_refs f WHERE f.space_id=s.space_id AND f.lifecycle_operation_id=d.source_operation_id AND f.cause='space_deleted'))
                OR (d.subkind IN ('provider_deletion_started','provider_deletion_progress','provider_deletion_failed','space_deleted') AND EXISTS(SELECT 1 FROM app.space_fixture_lifecycle_refs f WHERE f.space_id=s.space_id AND f.operation_id=d.source_operation_id AND f.kind IN ('observe_time','confirm_provider_deletion')))
                OR (d.subkind IN ('cloud_lock_set','cloud_lock_cleared') AND d.notify_target IN ('owner','member') AND EXISTS(SELECT 1 FROM app.space_fixture_lifecycle_refs f WHERE f.space_id=s.space_id AND f.operation_id=d.source_operation_id AND f.kind=CASE d.subkind WHEN 'cloud_lock_set' THEN 'set_cloud_lock' ELSE 'clear_cloud_lock' END AND f.actor_account_id IS NULL))
                OR (d.subkind='space_expired_access_ceased' AND EXISTS(SELECT 1 FROM app.space_fixture_lifecycle_refs f WHERE f.space_id=s.space_id AND f.operation_id=d.source_operation_id AND f.kind='observe_space_expiry'))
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
            (d.source_kind='lifecycle' AND d.subkind IN('delete_requested','space_recovered','provider_deletion_started','provider_deletion_progress','provider_deletion_failed','member_departed','transfer_requested','transfer_cancelled','space_expired_access_ceased','cloud_lock_set','cloud_lock_cleared')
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
CREATE TRIGGER trg_space_fixture_notice_receipts BEFORE INSERT OR UPDATE OR DELETE ON app.space_fixture_notice_receipts FOR EACH ROW EXECUTE FUNCTION app.guard_space_fixture_notice_receipts();
-- Check durable expiration at every write admission and final commit,
-- independently of asynchronous observation. Never block cleanup/erasure.
CREATE FUNCTION app.guard_space_fixture_expiry_write() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
DECLARE observed timestamptz;
BEGIN
    IF TG_TABLE_NAME='space_item_uploads' AND TG_OP='UPDATE' AND NEW.state<>'committed' THEN RETURN NEW; END IF;
    IF TG_TABLE_NAME='space_fixture_write_tickets' AND TG_OP='UPDATE' AND NEW.state NOT IN('issued','in_flight','finished') THEN RETURN NEW; END IF;
    observed:=pg_catalog.date_trunc('second',pg_catalog.clock_timestamp());
    IF NOT EXISTS(
      SELECT 1 FROM app.space_configurations c JOIN app.space_memberships m USING(space_id)
      WHERE c.space_id=NEW.space_id AND (
        c.expiry_duration_secs IS NULL
        OR (c.expiry_start='from_creation' AND observed<c.created_at+make_interval(secs=>c.expiry_duration_secs::double precision))
        OR (c.expiry_start='from_join' AND m.last_departure_account_id IS NULL
            AND (m.current_joined_at IS NULL OR observed<m.current_joined_at+make_interval(secs=>c.expiry_duration_secs::double precision)))
      )
    ) THEN PERFORM app.guard_fail(); END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_space_fixture_upload_expiry BEFORE INSERT OR UPDATE ON app.space_item_uploads FOR EACH ROW EXECUTE FUNCTION app.guard_space_fixture_expiry_write();
CREATE TRIGGER trg_space_fixture_ticket_expiry BEFORE INSERT OR UPDATE ON app.space_fixture_write_tickets FOR EACH ROW EXECUTE FUNCTION app.guard_space_fixture_expiry_write();
REVOKE ALL ON FUNCTION app.guard_space_fixture_expiry_write(),app.guard_space_fixture_lifecycle_refs(),app.guard_space_fixture_transfer_refs(),app.guard_space_fixture_notice_receipts(),app.guard_space_fixture_system_departure_refs(),app.guard_space_item_operation_refs(),app.guard_space_fixture_deletion_jobs(),app.guard_space_fixture_read_item_generation(),app.guard_space_fixture_read_permit_item() FROM PUBLIC;
REVOKE ALL ON TABLE app.space_fixture_lifecycle_refs,app.space_fixture_transfer_refs,app.space_fixture_notice_receipts,app.space_fixture_system_departure_refs,app.space_item_operation_refs,app.space_fixture_deletion_jobs FROM PUBLIC;
GRANT SELECT,INSERT ON app.space_fixture_lifecycle_refs,app.space_fixture_transfer_refs,app.space_fixture_notice_receipts,app.space_fixture_system_departure_refs,app.space_item_operation_refs TO duetvault_app;
GRANT SELECT,INSERT,UPDATE ON app.space_fixture_deletion_jobs TO duetvault_app;
-- A voluntary waiting transfer is still Active: read only, unchanged fences.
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
        OR NOT EXISTS(SELECT 1 FROM app.space_lifecycles l WHERE l.space_id=t.space_id AND l.phase_kind IN ('open','transfer_waiting') AND NOT l.security_lock AND NOT l.cloud_quota_policy_lock AND NOT l.expired_awaiting_extension AND l.over_limit_since IS NULL)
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
-- Explicit fail-closed security marker for an actual device revoke when
-- the fixture cannot journal a Space lock or its ticket cut. An append in
-- the same transaction advances the existing external policy fence; it
-- does not assert lifecycle SecurityLockSet or DEK rotation. No clearing
-- path is exposed by this fixture.
CREATE TABLE app.space_fixture_security_fences (
    space_id uuid NOT NULL REFERENCES app.spaces(space_id),
    account_id uuid NOT NULL,
    device_id uuid NOT NULL,
    device_operation_id uuid NOT NULL CHECK(device_operation_id<>'00000000-0000-0000-0000-000000000000'),
    policy_version bigint NOT NULL CHECK(policy_version BETWEEN 1 AND 1000000000),
    recorded_at timestamptz NOT NULL,
    reason text NOT NULL CHECK(reason IN('lifecycle_phase','unsupported_or_full_journal','ticket_journal_unavailable')),
    PRIMARY KEY(space_id,device_operation_id),
    FOREIGN KEY(account_id,device_id) REFERENCES app.account_devices(account_id,device_id)
);
CREATE FUNCTION app.guard_space_fixture_security_fence() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
BEGIN
    IF TG_OP<>'INSERT' OR NEW.recorded_at<>pg_catalog.date_trunc('second',NEW.recorded_at)
       OR NEW.recorded_at>pg_catalog.clock_timestamp() OR NEW.recorded_at<pg_catalog.clock_timestamp()-interval '300 seconds'
       OR NOT EXISTS(
           SELECT 1 FROM app.spaces s JOIN app.space_lifecycles l USING(space_id) JOIN app.space_memberships m USING(space_id)
           WHERE s.space_id=NEW.space_id AND l.phase_kind<>'deleted'
             AND (s.owner_account_id=NEW.account_id OR m.current_account_id=NEW.account_id)
             AND s.policy_version=NEW.policy_version AND l.policy_version=NEW.policy_version
             AND s.updated_at=NEW.recorded_at
       ) THEN PERFORM app.guard_fail(); END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_space_fixture_security_fence BEFORE INSERT OR UPDATE OR DELETE ON app.space_fixture_security_fences FOR EACH ROW EXECUTE FUNCTION app.guard_space_fixture_security_fence();
CREATE FUNCTION app.validate_space_fixture_security_fence() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
BEGIN
    IF NOT EXISTS(
        SELECT 1 FROM app.account_devices d JOIN app.account_device_registries r ON r.account_id=d.account_id
        JOIN app.account_operation_ledger_entries e ON e.account_id=d.account_id AND e.operation_id=NEW.device_operation_id
        JOIN app.account_audit_log_entries a ON a.account_id=d.account_id AND a.source_operation_id=NEW.device_operation_id AND a.source_kind='device'
        WHERE d.account_id=NEW.account_id AND d.device_id=NEW.device_id AND d.status='revoked' AND d.revoked_at=NEW.recorded_at
          AND r.last_operation_id=NEW.device_operation_id AND r.last_operation_kind='revoke' AND r.last_operation_target_device_id=NEW.device_id
          AND e.family='device' AND e.kind='revoke' AND e.outcome='revoked' AND e.recorded_at=NEW.recorded_at
          AND a.kind='device_revoked' AND a.subject_kind='device' AND a.subject_id=NEW.device_id AND a.occurred_at=NEW.recorded_at
          AND d.xmin=pg_catalog.pg_current_xact_id()::pg_catalog.xid AND e.xmin=pg_catalog.pg_current_xact_id()::pg_catalog.xid
    ) THEN PERFORM app.guard_fail(); END IF;
    RETURN NULL;
END;
$$;
CREATE CONSTRAINT TRIGGER trg_space_fixture_security_fence_valid AFTER INSERT ON app.space_fixture_security_fences DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION app.validate_space_fixture_security_fence();

-- Defence in depth over the existing fixture app authority SQL. The normal
-- adapters also consult the marker under the canonical Space lock. Block
-- new content/lease/ticket/write/join/copy authorization, not destructive
-- cleanup or safe cancellation/terminal state changes.
CREATE FUNCTION app.guard_space_fixture_security_authority() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
DECLARE target uuid;
BEGIN
    IF TG_TABLE_NAME='space_fixture_read_bindings' THEN
        SELECT space_id INTO target FROM app.space_upload_object_registry WHERE object_id=NEW.object_id;
    ELSIF TG_TABLE_NAME='space_fixture_read_permits' THEN
        SELECT o.space_id INTO target FROM app.space_fixture_read_bindings b JOIN app.space_upload_object_registry o USING(object_id) WHERE b.ticket_id=NEW.ticket_id;
    ELSIF TG_TABLE_NAME='space_fixture_write_tickets' THEN
        IF NEW.state='aborted' THEN RETURN NEW; END IF;
        target:=NEW.space_id;
    ELSIF TG_TABLE_NAME='space_upload_object_registry' THEN
        IF NEW.state IN('delete_claimed','purged') THEN RETURN NEW; END IF;
        target:=NEW.space_id;
    ELSIF TG_TABLE_NAME='space_item_uploads' THEN
        IF NEW.state NOT IN('reserved','committed') THEN RETURN NEW; END IF;
        target:=NEW.space_id;
    ELSIF TG_TABLE_NAME='space_invites' THEN
        IF NOT (NEW.state='active' OR (NEW.state='consumed' AND NEW.join_outcome IN('pending','accepted'))) THEN RETURN NEW; END IF;
        target:=NEW.space_id;
    ELSIF TG_TABLE_NAME='space_memberships' THEN
        IF NEW.current_account_id IS NULL THEN RETURN NEW; END IF;
        target:=NEW.space_id;
    ELSIF TG_TABLE_NAME='account_access_ticket_entries' THEN
        IF NEW.state_kind NOT IN('issued','in_flight') THEN RETURN NEW; END IF;
        target:=NEW.space_id;
    ELSIF TG_TABLE_NAME='leases' THEN
        IF NEW.state<>'active' THEN RETURN NEW; END IF;
        target:=NEW.space_id;
    ELSIF TG_TABLE_NAME='space_item_deletions' THEN
        IF TG_OP='UPDATE' AND OLD.state<>'present' AND NEW.state<>'present' THEN RETURN NEW; END IF;
        target:=NEW.space_id;
    ELSIF TG_TABLE_NAME='space_lifecycles' THEN
        IF NEW.last_operation_kind NOT IN('request_transfer','begin_transfer_copy','commit_transfer')
           OR NEW.last_operation_id IS NOT DISTINCT FROM OLD.last_operation_id THEN RETURN NEW; END IF;
        target:=NEW.space_id;
    ELSE PERFORM app.guard_fail();
    END IF;
    IF target IS NULL THEN PERFORM app.guard_fail(); END IF;
    PERFORM 1 FROM app.spaces WHERE space_id=target FOR SHARE;
    IF NOT FOUND OR EXISTS(SELECT 1 FROM app.space_fixture_security_fences WHERE space_id=target) THEN PERFORM app.guard_fail(); END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_space_security_read_binding BEFORE INSERT ON app.space_fixture_read_bindings FOR EACH ROW EXECUTE FUNCTION app.guard_space_fixture_security_authority();
CREATE TRIGGER trg_space_security_read_permit BEFORE INSERT OR UPDATE ON app.space_fixture_read_permits FOR EACH ROW EXECUTE FUNCTION app.guard_space_fixture_security_authority();
CREATE TRIGGER trg_space_security_write_ticket BEFORE INSERT OR UPDATE ON app.space_fixture_write_tickets FOR EACH ROW EXECUTE FUNCTION app.guard_space_fixture_security_authority();
CREATE TRIGGER trg_space_security_object_registry BEFORE INSERT OR UPDATE ON app.space_upload_object_registry FOR EACH ROW EXECUTE FUNCTION app.guard_space_fixture_security_authority();
CREATE TRIGGER trg_space_security_upload BEFORE INSERT OR UPDATE ON app.space_item_uploads FOR EACH ROW EXECUTE FUNCTION app.guard_space_fixture_security_authority();
CREATE TRIGGER trg_space_security_invites BEFORE INSERT OR UPDATE ON app.space_invites FOR EACH ROW EXECUTE FUNCTION app.guard_space_fixture_security_authority();
CREATE TRIGGER trg_space_security_membership BEFORE INSERT OR UPDATE ON app.space_memberships FOR EACH ROW EXECUTE FUNCTION app.guard_space_fixture_security_authority();
CREATE TRIGGER trg_space_security_signed_ticket BEFORE INSERT OR UPDATE ON app.account_access_ticket_entries FOR EACH ROW EXECUTE FUNCTION app.guard_space_fixture_security_authority();
CREATE TRIGGER trg_space_security_lease BEFORE INSERT ON app.leases FOR EACH ROW EXECUTE FUNCTION app.guard_space_fixture_security_authority();
CREATE TRIGGER trg_space_security_item BEFORE INSERT OR UPDATE ON app.space_item_deletions FOR EACH ROW EXECUTE FUNCTION app.guard_space_fixture_security_authority();
CREATE TRIGGER trg_space_security_transfer BEFORE UPDATE ON app.space_lifecycles FOR EACH ROW EXECUTE FUNCTION app.guard_space_fixture_security_authority();
REVOKE ALL ON FUNCTION app.guard_space_fixture_security_fence(),app.validate_space_fixture_security_fence(),app.guard_space_fixture_security_authority() FROM PUBLIC;
REVOKE ALL ON TABLE app.space_fixture_security_fences FROM PUBLIC;
GRANT SELECT,INSERT ON app.space_fixture_security_fences TO duetvault_app;
COMMIT;
