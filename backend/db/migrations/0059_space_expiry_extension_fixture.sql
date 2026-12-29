-- Durable fixture expiry observation/extension authority; no production route.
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
        '73dd088cdda25a84898b28036abdcb6b21502c45c96c7236c1628d72981a793d' THEN
        RAISE EXCEPTION 'duetvault expiry extension fixture preflight failed';
    END IF;
END;
$preflight$;

-- Immutable actual source receipts. No pre-0059 unknown history is
-- inferred; a historical expired head without a typed observation
-- cannot extend through this fixture.
CREATE TABLE app.space_fixture_expiry_observations (
    space_id uuid NOT NULL REFERENCES app.spaces(space_id),
    operation_id uuid NOT NULL CHECK(operation_id<>'00000000-0000-0000-0000-000000000000'),
    deadline timestamptz NOT NULL,
    behavior text NOT NULL CHECK(behavior='cease_access'),
    lifecycle_generation bigint NOT NULL CHECK(lifecycle_generation BETWEEN 1 AND 1000000000),
    recorded_at timestamptz NOT NULL CHECK(recorded_at>=deadline),
    source_txid xid8 NOT NULL,
    PRIMARY KEY(space_id,operation_id),
    UNIQUE(space_id,lifecycle_generation),
    FOREIGN KEY(space_id,operation_id) REFERENCES app.space_operation_ledger_entries(space_id,operation_id) DEFERRABLE INITIALLY DEFERRED
);
CREATE TABLE app.space_fixture_expiry_extensions (
    space_id uuid NOT NULL REFERENCES app.spaces(space_id),
    operation_id uuid NOT NULL CHECK(operation_id<>'00000000-0000-0000-0000-000000000000'),
    actor_account_id uuid NOT NULL REFERENCES app.accounts(account_id),
    member_account_id uuid REFERENCES app.accounts(account_id),
    expiry_operation_id uuid NOT NULL,
    prior_deadline timestamptz NOT NULL,
    prior_lifecycle_event_at timestamptz NOT NULL,
    new_deadline timestamptz NOT NULL,
    behavior text NOT NULL CHECK(behavior='cease_access'),
    lifecycle_generation bigint NOT NULL CHECK(lifecycle_generation>1),
    recorded_at timestamptz NOT NULL CHECK(prior_lifecycle_event_at>=prior_deadline AND recorded_at>=prior_lifecycle_event_at AND new_deadline>recorded_at),
    source_txid xid8 NOT NULL,
    PRIMARY KEY(space_id,operation_id),
    UNIQUE(space_id,lifecycle_generation),
    UNIQUE(space_id,expiry_operation_id),
    CHECK(member_account_id IS NULL OR member_account_id<>actor_account_id),
    FOREIGN KEY(space_id,expiry_operation_id) REFERENCES app.space_fixture_expiry_observations(space_id,operation_id),
    FOREIGN KEY(space_id,operation_id) REFERENCES app.space_operation_ledger_entries(space_id,operation_id) DEFERRABLE INITIALLY DEFERRED
);
CREATE TABLE app.space_fixture_extension_proof_uses (
    proof_id uuid PRIMARY KEY CHECK(proof_id<>'00000000-0000-0000-0000-000000000000'),
    space_id uuid NOT NULL,
    operation_id uuid NOT NULL,
    actor_account_id uuid NOT NULL REFERENCES app.accounts(account_id),
    device_id uuid NOT NULL CHECK(device_id<>'00000000-0000-0000-0000-000000000000'),
    session_id uuid NOT NULL CHECK(session_id<>'00000000-0000-0000-0000-000000000000'),
    new_deadline timestamptz NOT NULL,
    method text NOT NULL CHECK(method IN('vault_password','biometric_current_set')),
    observed_at timestamptz NOT NULL,
    valid_until timestamptz NOT NULL,
    recorded_at timestamptz NOT NULL,
    expected_epoch bigint NOT NULL CHECK(expected_epoch BETWEEN 1 AND 4294967295),
    expected_policy_version bigint NOT NULL CHECK(expected_policy_version BETWEEN 1 AND 1000000000),
    source_kind text NOT NULL CHECK(source_kind IN('applied','exact_retry')),
    source_txid xid8 NOT NULL DEFAULT pg_current_xact_id(),
    CHECK(observed_at<=recorded_at AND recorded_at<valid_until AND valid_until<=observed_at+interval '300 seconds'),
    CHECK(new_deadline>recorded_at),
    FOREIGN KEY(space_id,operation_id) REFERENCES app.space_fixture_expiry_extensions(space_id,operation_id)
);
CREATE UNIQUE INDEX uq_space_fixture_extension_applied_proof ON app.space_fixture_extension_proof_uses(space_id,operation_id) WHERE source_kind='applied';

-- Single authority projection. NULL with known=true means no deadline (or
-- initial FromJoin before joining); NULL with known=false is never a grant.
-- Historical post-departure FromJoin is ambiguous in this fixture.
CREATE FUNCTION app.space_fixture_expiry_deadline(p_space uuid)
RETURNS TABLE(known boolean,deadline timestamptz,behavior text,extension_operation_id uuid)
LANGUAGE sql STABLE SET search_path='' AS $$
 SELECT
   CASE
     WHEN x.operation_id IS NOT NULL AND (c.expiry_duration_secs IS NULL OR c.expiry_behavior<>'cease_access') THEN false
     WHEN c.expiry_duration_secs IS NULL THEN c.expiry_start IS NULL AND c.expiry_behavior IS NULL
     WHEN c.expiry_start='from_creation' AND c.expiry_duration_secs>0 THEN true
     WHEN c.expiry_start='from_join' AND c.expiry_duration_secs>0 AND m.last_departure_account_id IS NULL THEN true
     ELSE false
   END AS known,
   CASE
     WHEN x.operation_id IS NOT NULL THEN x.new_deadline
     WHEN c.expiry_duration_secs IS NULL THEN NULL
     WHEN c.expiry_start='from_creation' THEN c.created_at+make_interval(secs=>c.expiry_duration_secs::double precision)
     WHEN c.expiry_start='from_join' AND m.last_departure_account_id IS NULL THEN m.current_joined_at+make_interval(secs=>c.expiry_duration_secs::double precision)
     ELSE NULL
   END AS deadline,
   c.expiry_behavior,
   x.operation_id
 FROM app.space_configurations c JOIN app.space_memberships m USING(space_id)
 LEFT JOIN LATERAL (
     SELECT e.operation_id,e.new_deadline FROM app.space_fixture_expiry_extensions e
     WHERE e.space_id=c.space_id ORDER BY e.lifecycle_generation DESC LIMIT 1
 ) x ON true
 WHERE c.space_id=p_space
$$;
REVOKE ALL ON FUNCTION app.space_fixture_expiry_deadline(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app.space_fixture_expiry_deadline(uuid) TO duetvault_app;

CREATE FUNCTION app.guard_space_fixture_expiry_observation() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
BEGIN
    IF TG_OP<>'INSERT' OR pg_trigger_depth()<>2 OR NEW.source_txid<>pg_current_xact_id()
       OR NOT EXISTS(SELECT 1 FROM app.space_lifecycles l WHERE l.space_id=NEW.space_id
          AND l.last_operation_id=NEW.operation_id AND l.last_operation_kind='observe_space_expiry'
          AND l.last_operation_outcome='applied' AND l.last_operation_actor_account_id IS NULL
          AND l.expired_awaiting_extension AND l.last_param_expiry_deadline=NEW.deadline
          AND l.last_param_expiry_behavior=NEW.behavior AND l.generation=NEW.lifecycle_generation
          AND l.last_event_at=NEW.recorded_at)
    THEN PERFORM app.guard_fail(); END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_space_fixture_expiry_observation_guard BEFORE INSERT OR UPDATE OR DELETE ON app.space_fixture_expiry_observations FOR EACH ROW EXECUTE FUNCTION app.guard_space_fixture_expiry_observation();
CREATE FUNCTION app.guard_space_fixture_expiry_extension() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
BEGIN
    IF TG_OP<>'INSERT' OR pg_trigger_depth()<>2 OR NEW.source_txid<>pg_current_xact_id()
       OR NOT EXISTS(SELECT 1 FROM app.space_lifecycles l WHERE l.space_id=NEW.space_id
          AND l.last_operation_id=NEW.operation_id AND l.last_operation_kind='extend_space'
          AND l.last_operation_outcome='applied' AND l.last_operation_actor_account_id=NEW.actor_account_id
          AND l.owner_account_id=NEW.actor_account_id AND l.member_account_id IS NOT DISTINCT FROM NEW.member_account_id
          AND NOT l.expired_awaiting_extension AND l.last_param_new_deadline=NEW.new_deadline
          AND l.generation=NEW.lifecycle_generation AND l.last_event_at=NEW.recorded_at)
    THEN PERFORM app.guard_fail(); END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_space_fixture_expiry_extension_guard BEFORE INSERT OR UPDATE OR DELETE ON app.space_fixture_expiry_extensions FOR EACH ROW EXECUTE FUNCTION app.guard_space_fixture_expiry_extension();
CREATE FUNCTION app.record_space_fixture_expiry_transition() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
DECLARE effective record; prior record;
BEGIN
    IF NEW.last_operation_id IS NOT DISTINCT FROM OLD.last_operation_id OR NEW.last_operation_outcome<>'applied' THEN RETURN NULL; END IF;
    IF NEW.last_operation_kind='observe_space_expiry' THEN
        SELECT * INTO effective FROM app.space_fixture_expiry_deadline(NEW.space_id);
        IF NOT FOUND OR NOT effective.known OR effective.deadline IS NULL
            OR NEW.last_param_expiry_deadline IS DISTINCT FROM effective.deadline
            OR NEW.last_param_expiry_behavior IS DISTINCT FROM effective.behavior
            OR NEW.last_event_at<effective.deadline OR NEW.last_event_at>clock_timestamp()
        THEN PERFORM app.guard_fail(); END IF;
        IF NEW.last_param_expiry_behavior='cease_access' THEN
            IF OLD.expired_awaiting_extension OR NOT NEW.expired_awaiting_extension THEN PERFORM app.guard_fail(); END IF;
            INSERT INTO app.space_fixture_expiry_observations(space_id,operation_id,deadline,behavior,lifecycle_generation,recorded_at,source_txid)
                VALUES(NEW.space_id,NEW.last_operation_id,effective.deadline,effective.behavior,NEW.generation,NEW.last_event_at,pg_current_xact_id());
        END IF;
    ELSIF NEW.last_operation_kind='extend_space' THEN
        SELECT * INTO effective FROM app.space_fixture_expiry_deadline(NEW.space_id);
        IF NOT FOUND OR NOT effective.known OR effective.deadline IS NULL OR effective.behavior<>'cease_access'
           OR NOT OLD.expired_awaiting_extension OR NEW.expired_awaiting_extension
           OR NEW.last_operation_actor_account_id<>OLD.owner_account_id
           OR NEW.last_param_new_deadline<=NEW.last_event_at
           OR NEW.last_event_at<effective.deadline OR NEW.last_event_at>clock_timestamp()
        THEN PERFORM app.guard_fail(); END IF;
        SELECT * INTO prior FROM app.space_fixture_expiry_observations o WHERE o.space_id=NEW.space_id ORDER BY o.lifecycle_generation DESC LIMIT 1;
        IF NOT FOUND OR prior.deadline<>effective.deadline OR prior.lifecycle_generation>OLD.generation OR prior.recorded_at>OLD.last_event_at
           OR EXISTS(SELECT 1 FROM app.space_fixture_expiry_extensions e WHERE e.space_id=NEW.space_id AND e.expiry_operation_id=prior.operation_id)
        THEN PERFORM app.guard_fail(); END IF;
        INSERT INTO app.space_fixture_expiry_extensions(space_id,operation_id,actor_account_id,member_account_id,expiry_operation_id,prior_deadline,prior_lifecycle_event_at,new_deadline,behavior,lifecycle_generation,recorded_at,source_txid)
          VALUES(NEW.space_id,NEW.last_operation_id,NEW.last_operation_actor_account_id,NEW.member_account_id,prior.operation_id,effective.deadline,OLD.last_event_at,NEW.last_param_new_deadline,effective.behavior,NEW.generation,NEW.last_event_at,pg_current_xact_id());
    END IF;
    RETURN NULL;
END;
$$;
CREATE TRIGGER trg_space_fixture_expiry_transition AFTER UPDATE ON app.space_lifecycles FOR EACH ROW EXECUTE FUNCTION app.record_space_fixture_expiry_transition();

-- App's test-only verification boundary writes one proof use after the
-- actual native result. PostgreSQL verifies provenance and one-use ID, not
-- vault password/biometrics. No source receipt can commit without this row.
CREATE FUNCTION app.guard_space_fixture_extension_proof_use() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
DECLARE extension record; lifecycle record; observed timestamptz;
BEGIN
    IF TG_OP<>'INSERT' OR NEW.source_txid<>pg_current_xact_id() THEN PERFORM app.guard_fail(); END IF;
    observed:=pg_catalog.date_trunc('second',pg_catalog.clock_timestamp());
    SELECT * INTO extension FROM app.space_fixture_expiry_extensions e WHERE e.space_id=NEW.space_id AND e.operation_id=NEW.operation_id;
    IF NOT FOUND THEN PERFORM app.guard_fail(); END IF;
    SELECT * INTO lifecycle FROM app.space_lifecycles l WHERE l.space_id=NEW.space_id FOR SHARE;
    IF NOT FOUND OR NEW.actor_account_id<>extension.actor_account_id OR NEW.new_deadline<>extension.new_deadline
       OR NEW.recorded_at>observed OR NEW.valid_until<=observed
       OR NEW.expected_epoch<>lifecycle.epoch OR lifecycle.last_operation_id<>NEW.operation_id
       OR lifecycle.owner_account_id<>NEW.actor_account_id OR lifecycle.last_operation_kind<>'extend_space'
       OR lifecycle.expired_awaiting_extension OR lifecycle.last_param_new_deadline<>NEW.new_deadline
       OR NEW.expected_policy_version<>(lifecycle.policy_version-(CASE NEW.source_kind WHEN 'applied' THEN 1 ELSE 0 END))
       OR (NEW.source_kind='applied' AND (extension.source_txid<>pg_current_xact_id() OR extension.recorded_at<>NEW.recorded_at OR NEW.observed_at<extension.prior_lifecycle_event_at))
       OR (NEW.source_kind='exact_retry' AND (extension.source_txid=pg_current_xact_id() OR NEW.observed_at<lifecycle.last_event_at))
       OR NOT EXISTS(SELECT 1 FROM app.account_device_registries dr
          JOIN app.account_devices d ON d.account_id=dr.account_id AND d.device_id=dr.primary_device_id
          JOIN app.account_auth_session_device_bindings b ON b.account_id=d.account_id AND b.device_id=d.device_id
          JOIN app.account_auth_sessions a ON a.account_id=b.account_id AND a.session_id=b.session_id
          JOIN app.account_closures c ON c.account_id=dr.account_id
          JOIN app.account_email_changes e ON e.account_id=dr.account_id
          WHERE dr.account_id=NEW.actor_account_id AND d.device_id=NEW.device_id AND d.status='active'
             AND b.session_id=NEW.session_id AND a.level='otp_only' AND a.revoked_at IS NULL
             AND a.issued_at<=NEW.recorded_at AND a.expires_at>observed AND a.email_identity_id=e.current_identity_id
             AND c.state_kind='active')
    THEN PERFORM app.guard_fail(); END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_space_fixture_extension_proof_use BEFORE INSERT OR UPDATE OR DELETE ON app.space_fixture_extension_proof_uses FOR EACH ROW EXECUTE FUNCTION app.guard_space_fixture_extension_proof_use();

ALTER TABLE app.space_fixture_lifecycle_refs DROP CONSTRAINT ck_fixture_lifecycle_ref_kind_0055;
ALTER TABLE app.space_fixture_lifecycle_refs DROP CONSTRAINT ck_fixture_lifecycle_ref_actor_0055;
ALTER TABLE app.space_fixture_lifecycle_refs ADD CONSTRAINT ck_space_fixture_lifecycle_ref_kind CHECK(kind IN('request_delete','recover','observe_time','confirm_provider_deletion','observe_space_expiry','set_cloud_lock','clear_cloud_lock','change_delete_mode','extend_space'));
ALTER TABLE app.space_fixture_lifecycle_refs ADD CONSTRAINT ck_space_fixture_lifecycle_ref_actor CHECK((actor_account_id IS NOT NULL)=(kind IN('request_delete','recover','change_delete_mode','extend_space')));
CREATE OR REPLACE FUNCTION app.guard_space_fixture_lifecycle_refs() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
BEGIN
    IF TG_OP<>'INSERT' OR NOT EXISTS(
        SELECT 1 FROM app.space_operation_ledger_entries e JOIN app.space_lifecycles l USING(space_id)
        WHERE e.space_id=NEW.space_id AND e.operation_id=NEW.operation_id AND e.family='lifecycle'
          AND e.kind=NEW.kind AND e.outcome='applied' AND e.resulting_generation=l.generation
          AND (NEW.actor_account_id IS NULL OR (l.last_operation_id=NEW.operation_id AND l.last_operation_actor_account_id=NEW.actor_account_id))
          AND (NEW.kind<>'change_delete_mode' OR (l.last_operation_kind=NEW.kind AND l.last_operation_id=NEW.operation_id AND l.last_operation_actor_account_id=l.owner_account_id AND l.last_param_delete_mode=l.delete_mode AND EXISTS(SELECT 1 FROM app.space_fixture_delete_mode_refs d WHERE d.space_id=NEW.space_id AND d.operation_id=NEW.operation_id AND d.account_id=NEW.actor_account_id AND d.source_txid=pg_current_xact_id())))
          AND (NEW.kind NOT IN('set_cloud_lock','clear_cloud_lock') OR (l.last_operation_id=NEW.operation_id AND l.last_operation_kind=NEW.kind AND l.last_operation_actor_account_id IS NULL AND e.recorded_at=l.last_event_at AND l.last_param_cloud_policy_state=CASE NEW.kind WHEN 'set_cloud_lock' THEN 'locked' ELSE 'restored' END AND l.cloud_quota_policy_lock=(NEW.kind='set_cloud_lock')))
          AND (NEW.kind<>'extend_space' OR EXISTS(SELECT 1 FROM app.space_fixture_expiry_extensions x WHERE x.space_id=e.space_id AND x.operation_id=e.operation_id AND x.actor_account_id=NEW.actor_account_id AND x.lifecycle_generation=e.resulting_generation AND x.recorded_at=e.recorded_at AND x.source_txid=pg_current_xact_id()))
    ) THEN PERFORM app.guard_fail(); END IF;
    RETURN NEW;
END;
$$;
CREATE FUNCTION app.validate_space_fixture_expiry_observation() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
BEGIN
    IF NEW.source_txid<>pg_current_xact_id() OR NOT EXISTS(
       SELECT 1 FROM app.space_operation_ledger_entries e
       JOIN app.space_fixture_lifecycle_refs r ON r.space_id=e.space_id AND r.operation_id=e.operation_id
       JOIN app.space_audit_log_entries a ON a.space_id=e.space_id AND a.source_operation_id=e.operation_id
       WHERE e.space_id=NEW.space_id AND e.operation_id=NEW.operation_id AND e.family='lifecycle'
          AND e.kind='observe_space_expiry' AND e.outcome='applied' AND e.recorded_at=NEW.recorded_at AND e.resulting_generation=NEW.lifecycle_generation
          AND r.kind='observe_space_expiry' AND r.actor_account_id IS NULL
          AND a.source_kind='lifecycle' AND a.kind='space_expired_access_ceased' AND a.actor_kind='system' AND a.occurred_at=NEW.recorded_at
    ) THEN PERFORM app.guard_fail(); END IF;
    RETURN NULL;
END;
$$;
CREATE CONSTRAINT TRIGGER trg_space_fixture_expiry_observation_valid AFTER INSERT ON app.space_fixture_expiry_observations DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION app.validate_space_fixture_expiry_observation();
CREATE FUNCTION app.validate_space_fixture_expiry_extension() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
BEGIN
    IF NEW.source_txid<>pg_current_xact_id() OR NOT EXISTS(
       SELECT 1 FROM app.space_operation_ledger_entries e
       JOIN app.space_fixture_lifecycle_refs r ON r.space_id=e.space_id AND r.operation_id=e.operation_id
       JOIN app.space_audit_log_entries a ON a.space_id=e.space_id AND a.source_operation_id=e.operation_id
       JOIN app.space_fixture_extension_proof_uses p ON p.space_id=e.space_id AND p.operation_id=e.operation_id
       WHERE e.space_id=NEW.space_id AND e.operation_id=NEW.operation_id AND e.family='lifecycle'
          AND e.kind='extend_space' AND e.outcome='applied' AND e.recorded_at=NEW.recorded_at AND e.resulting_generation=NEW.lifecycle_generation
          AND r.kind='extend_space' AND r.actor_account_id=NEW.actor_account_id
          AND a.source_kind='lifecycle' AND a.kind='space_extended' AND a.actor_kind='account'
          AND a.actor_account_id=NEW.actor_account_id AND a.occurred_at=NEW.recorded_at
          AND p.source_kind='applied' AND p.source_txid=pg_current_xact_id() AND p.actor_account_id=NEW.actor_account_id AND p.new_deadline=NEW.new_deadline AND p.recorded_at=NEW.recorded_at
    ) THEN PERFORM app.guard_fail(); END IF;
    IF NEW.member_account_id IS NOT NULL AND (
      NOT EXISTS(SELECT 1 FROM app.notification_deliveries d JOIN app.account_email_changes e
        ON e.account_id=d.recipient_account_id AND e.current_identity_id=d.recipient_identity_id
        WHERE d.context_space_id=NEW.space_id AND d.source_kind='lifecycle' AND d.subkind='space_extended'
          AND d.source_operation_id=NEW.operation_id AND d.occurred_at=NEW.recorded_at
          AND d.notify_target='member' AND d.recipient_account_id=NEW.member_account_id
          AND d.recipient_kind='email_identity' AND d.state_kind='pending')
      OR EXISTS(SELECT 1 FROM app.account_devices v WHERE v.account_id=NEW.member_account_id AND v.status='active'
        AND NOT EXISTS(SELECT 1 FROM app.notification_deliveries d WHERE d.context_space_id=NEW.space_id
          AND d.source_kind='lifecycle' AND d.subkind='space_extended' AND d.source_operation_id=NEW.operation_id
          AND d.occurred_at=NEW.recorded_at AND d.notify_target='member' AND d.recipient_account_id=NEW.member_account_id
          AND d.recipient_kind='push_device' AND d.recipient_device_id=v.device_id AND d.state_kind='pending'))
    ) THEN PERFORM app.guard_fail(); END IF;
    RETURN NULL;
END;
$$;
CREATE CONSTRAINT TRIGGER trg_space_fixture_expiry_extension_valid AFTER INSERT ON app.space_fixture_expiry_extensions DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION app.validate_space_fixture_expiry_extension();

CREATE OR REPLACE FUNCTION app.space_fixture_lifecycle_read_cut_generation(p_space uuid,p_account uuid) RETURNS bigint LANGUAGE sql VOLATILE SET search_path='' AS $$
 SELECT COALESCE(max(e.resulting_generation),0)::bigint FROM app.space_operation_ledger_entries e
 JOIN app.spaces s ON s.space_id=e.space_id
 WHERE e.space_id=p_space AND e.family='lifecycle' AND e.outcome='applied'
 AND (e.kind IN ('request_delete','recover','set_cloud_lock','set_security_lock','commit_transfer','extend_space')
      OR (e.kind='observe_space_expiry' AND p_account<>s.owner_account_id))
$$;
CREATE OR REPLACE FUNCTION app.guard_space_fixture_expiry_write() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
DECLARE observed timestamptz;
BEGIN
    IF TG_TABLE_NAME='space_item_uploads' AND TG_OP='UPDATE' AND NEW.state<>'committed' THEN RETURN NEW; END IF;
    IF TG_TABLE_NAME='space_fixture_write_tickets' AND TG_OP='UPDATE' AND NEW.state NOT IN('issued','in_flight','finished') THEN RETURN NEW; END IF;
    observed:=pg_catalog.date_trunc('second',pg_catalog.clock_timestamp());
    IF NOT EXISTS(SELECT 1 FROM app.space_fixture_expiry_deadline(NEW.space_id) e WHERE e.known AND (e.deadline IS NULL OR observed<e.deadline))
    THEN PERFORM app.guard_fail(); END IF;
    RETURN NEW;
END;
$$;
CREATE FUNCTION app.guard_space_fixture_expiry_lease() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
DECLARE observed timestamptz;
BEGIN
    IF NEW.state<>'active' THEN RETURN NEW; END IF;
    -- The app already holds the canonical Space lock. A raw renewal must
    -- not wait holding a lease row against a defensive Space->lease cut.
    PERFORM 1 FROM app.spaces WHERE space_id=NEW.space_id FOR SHARE NOWAIT;
    IF NOT FOUND THEN PERFORM app.guard_fail(); END IF;
    observed:=pg_catalog.date_trunc('second',pg_catalog.clock_timestamp());
    IF NOT EXISTS(SELECT 1 FROM app.space_fixture_expiry_deadline(NEW.space_id) e JOIN app.space_configurations c ON c.space_id=NEW.space_id WHERE e.known AND NEW.access_mode=c.access_mode AND (e.deadline IS NULL OR observed<e.deadline) AND NEW.space_deadline IS NOT DISTINCT FROM e.deadline)
    THEN PERFORM app.guard_fail(); END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_space_fixture_expiry_lease BEFORE INSERT OR UPDATE ON app.leases FOR EACH ROW EXECUTE FUNCTION app.guard_space_fixture_expiry_lease();
REVOKE ALL ON TABLE app.space_fixture_expiry_observations,app.space_fixture_expiry_extensions,app.space_fixture_extension_proof_uses FROM PUBLIC;
GRANT SELECT,INSERT ON app.space_fixture_expiry_observations,app.space_fixture_expiry_extensions,app.space_fixture_extension_proof_uses TO duetvault_app;
REVOKE ALL ON FUNCTION app.guard_space_fixture_expiry_observation(),app.guard_space_fixture_expiry_extension(),app.record_space_fixture_expiry_transition(),app.guard_space_fixture_extension_proof_use(),app.validate_space_fixture_expiry_observation(),app.validate_space_fixture_expiry_extension(),app.guard_space_fixture_expiry_lease() FROM PUBLIC;
CREATE OR REPLACE FUNCTION app.space_fixture_read_source_current(p_space uuid,p_object uuid) RETURNS boolean
LANGUAGE sql VOLATILE SET search_path='' AS $$
 SELECT EXISTS(
   SELECT 1 FROM app.spaces s
   JOIN app.space_lifecycles l USING(space_id)
   JOIN app.space_upload_object_registry o ON o.space_id=s.space_id
   JOIN app.space_item_uploads u ON u.upload_id=o.upload_id AND u.space_id=s.space_id
   JOIN app.account_cloud_connections c ON c.cloud_connection_id=o.cloud_connection_id AND c.storage_connection_id=o.storage_connection_id
   JOIN app.space_cloud_storages st ON st.space_id=s.space_id AND st.owner_account_id=s.owner_account_id
     AND st.destination_cloud_connection_id=o.cloud_connection_id AND st.destination_storage_connection_id=o.storage_connection_id
   WHERE s.space_id=p_space AND o.object_id=p_object AND o.state='committed' AND u.state='committed'
     AND EXISTS(SELECT 1 FROM app.space_fixture_expiry_deadline(s.space_id) e WHERE e.known AND
       (e.deadline IS NULL OR pg_catalog.date_trunc('second',pg_catalog.clock_timestamp())<e.deadline))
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

-- Bind native pending notice source and audience at the actual event;
-- the existing receipt gate rechecks current tenure/contact on delivery.
CREATE FUNCTION app.guard_space_fixture_extension_notice() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
BEGIN
    IF NEW.source_kind<>'lifecycle' OR NEW.subkind<>'space_extended' THEN RETURN NEW; END IF;
    IF NOT EXISTS(SELECT 1 FROM app.space_fixture_expiry_extensions x WHERE x.space_id=NEW.context_space_id
          AND x.operation_id=NEW.source_operation_id AND x.member_account_id=NEW.recipient_account_id
          AND x.recorded_at=NEW.occurred_at AND x.source_txid=pg_current_xact_id())
      OR NEW.context_kind<>'space' OR NEW.notify_target<>'member' OR NEW.state_kind<>'pending'
      OR NOT (
        (NEW.recipient_kind='push_device' AND EXISTS(SELECT 1 FROM app.account_devices d WHERE d.account_id=NEW.recipient_account_id AND d.device_id=NEW.recipient_device_id AND d.status='active'))
        OR (NEW.recipient_kind='email_identity' AND EXISTS(SELECT 1 FROM app.account_email_changes e WHERE e.account_id=NEW.recipient_account_id AND e.current_identity_id=NEW.recipient_identity_id))
      )
    THEN PERFORM app.guard_fail(); END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_space_fixture_extension_notice BEFORE INSERT ON app.notification_deliveries FOR EACH ROW EXECUTE FUNCTION app.guard_space_fixture_extension_notice();
REVOKE ALL ON FUNCTION app.guard_space_fixture_extension_notice() FROM PUBLIC;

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
                OR (d.subkind='delete_mode_changed' AND d.notify_target='member' AND EXISTS(SELECT 1 FROM app.space_fixture_delete_mode_refs f WHERE f.space_id=s.space_id AND f.operation_id=d.source_operation_id AND f.account_id=s.owner_account_id))
                OR (d.subkind='space_extended' AND d.notify_target='member' AND EXISTS(
                    SELECT 1 FROM app.space_fixture_expiry_extensions x WHERE x.space_id=s.space_id
                      AND x.operation_id=d.source_operation_id AND x.actor_account_id=s.owner_account_id
                      AND x.member_account_id=d.recipient_account_id AND x.recorded_at=d.occurred_at))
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
            (d.source_kind='lifecycle' AND d.subkind IN('delete_requested','delete_mode_changed','space_recovered','space_extended','provider_deletion_started','provider_deletion_progress','provider_deletion_failed','member_departed','transfer_requested','transfer_cancelled','transfer_copy_started','space_expired_access_ceased','cloud_lock_set','cloud_lock_cleared','transfer_committed','over_limit_started','source_deletion_confirmed')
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
COMMIT;
