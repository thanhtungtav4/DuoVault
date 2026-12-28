-- Fixture read lease/session binding, challenge burn and bounded egress.
-- ADR-0016 draft: no legacy credential inference, no product PoP algorithm.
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
        'a34e525202a83a5d98aaa366d2e4d57079106e4cc933d295c75337339b2251cf' THEN
        RAISE EXCEPTION 'duetvault read fixture preflight failed';
    END IF;
END;
$preflight$;

-- Each fixture view session is bound to the exact device-authenticated
-- OTP session, never an inferred historical provisional device UUID.
CREATE TABLE app.space_fixture_view_sessions (
    view_session_id uuid PRIMARY KEY CHECK(view_session_id<>'00000000-0000-0000-0000-000000000000'),
    account_id uuid NOT NULL REFERENCES app.accounts(account_id),
    device_id uuid NOT NULL,
    auth_session_id uuid NOT NULL,
    space_id uuid NOT NULL REFERENCES app.spaces(space_id),
    created_at timestamptz NOT NULL,
    absolute_deadline timestamptz NOT NULL CHECK(absolute_deadline>created_at),
    FOREIGN KEY(account_id,device_id) REFERENCES app.account_devices(account_id,device_id),
    FOREIGN KEY(account_id,auth_session_id) REFERENCES app.account_auth_sessions(account_id,session_id)
);
CREATE TABLE app.space_fixture_read_key_epoch (
    singleton boolean PRIMARY KEY CHECK(singleton),
    active_version bigint NOT NULL CHECK(active_version BETWEEN 1 AND 1000000000),
    updated_at timestamptz NOT NULL
);
-- Existing signed ticket ledger remains source of truth for actual issue,
-- consume, finish and revocation charge. Sidecar pins provider object and
-- authentication session; never accepts URL/connection from the caller.
CREATE TABLE app.space_fixture_read_bindings (
    ticket_id uuid PRIMARY KEY CHECK(ticket_id<>'00000000-0000-0000-0000-000000000000'),
    account_id uuid NOT NULL,
    sequence bigint NOT NULL,
    view_session_id uuid NOT NULL REFERENCES app.space_fixture_view_sessions(view_session_id),
    object_id uuid NOT NULL REFERENCES app.space_upload_object_registry(object_id),
    key_version bigint NOT NULL CHECK(key_version BETWEEN 1 AND 1000000000),
    created_at timestamptz NOT NULL,
    account_lock_epoch bigint NOT NULL CHECK(account_lock_epoch BETWEEN 0 AND 1000000000),
    account_closure_generation bigint NOT NULL CHECK(account_closure_generation BETWEEN 1 AND 1000000000),
    FOREIGN KEY(account_id,sequence) REFERENCES app.account_access_ticket_entries(account_id,sequence)
);
CREATE TABLE app.space_fixture_read_challenges (
    challenge_id uuid PRIMARY KEY CHECK(challenge_id<>'00000000-0000-0000-0000-000000000000'),
    ticket_id uuid NOT NULL REFERENCES app.space_fixture_read_bindings(ticket_id),
    expected_digest bytea NOT NULL CHECK(octet_length(expected_digest)=32 AND expected_digest<>decode(repeat('00',32),'hex')),
    issued_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK(expires_at>issued_at AND expires_at<=issued_at+interval '90 seconds'),
    burned_at timestamptz CHECK(burned_at>=issued_at)
);
CREATE INDEX ix_space_fixture_challenges_ticket ON app.space_fixture_read_challenges(ticket_id,issued_at);
-- Granted byte offset never refunds on crash. Egress counts exact bytes
-- authorised immediately before the proxy yields them to the socket;
-- measurements of actual client delivery remain separate.
CREATE TABLE app.space_fixture_read_progress (
    ticket_id uuid PRIMARY KEY REFERENCES app.space_fixture_read_bindings(ticket_id),
    generation bigint NOT NULL CHECK(generation BETWEEN 1 AND 1000000000),
    granted_bytes bigint NOT NULL CHECK(granted_bytes BETWEEN 0 AND 67108864),
    egress_bytes bigint NOT NULL CHECK(egress_bytes BETWEEN 0 AND granted_bytes),
    updated_at timestamptz NOT NULL
);
CREATE TABLE app.space_fixture_read_permits (
    permit_id uuid PRIMARY KEY CHECK(permit_id<>'00000000-0000-0000-0000-000000000000'),
    ticket_id uuid NOT NULL REFERENCES app.space_fixture_read_progress(ticket_id),
    start_byte bigint NOT NULL CHECK(start_byte>=0),
    byte_count bigint NOT NULL CHECK(byte_count BETWEEN 1 AND 1048576),
    generation bigint NOT NULL CHECK(generation BETWEEN 1 AND 3),
    issued_at timestamptz NOT NULL,
    deadline_at timestamptz NOT NULL CHECK(deadline_at>issued_at),
    state text NOT NULL CHECK(state IN ('issued','served','egressed')),
    served_at timestamptz,
    egress_at timestamptz,
    CHECK (
        (state='issued' AND generation=1 AND num_nonnulls(served_at,egress_at)=0)
        OR (state='served' AND generation=2 AND served_at>=issued_at AND served_at<deadline_at AND egress_at IS NULL)
        OR (state='egressed' AND generation=3 AND served_at>=issued_at AND egress_at>=served_at AND egress_at<deadline_at)
    ),
    UNIQUE(ticket_id,start_byte)
);
CREATE UNIQUE INDEX uq_space_fixture_read_one_pending ON app.space_fixture_read_permits(ticket_id)
    WHERE state IN ('issued','served');

-- Insert after signed-read fixture tables and before any guard referencing
-- app.space_fixture_read_debt_denies; additive Work7 0052 source witness.
-- No foreign key to purgeable ticket entries; no clearing retroactive grace.
CREATE TABLE app.space_fixture_read_revocation_debts (
    affected_account_id uuid NOT NULL REFERENCES app.accounts(account_id),
    space_id uuid NOT NULL REFERENCES app.spaces(space_id),
    source_kind text NOT NULL CHECK(source_kind IN ('device','membership')),
    source_account_id uuid NOT NULL REFERENCES app.accounts(account_id),
    source_operation_id uuid NOT NULL,
    source_device_id uuid,
    lifecycle_operation_id uuid NOT NULL,
    cut_epoch bigint NOT NULL CHECK(cut_epoch BETWEEN 1 AND 4294967295),
    cut_policy_version bigint NOT NULL CHECK(cut_policy_version BETWEEN 1 AND 1000000000),
    cut_membership_version bigint NOT NULL CHECK(cut_membership_version BETWEEN 0 AND 1000000000),
    cut_manifest_version bigint NOT NULL CHECK(cut_manifest_version BETWEEN 0 AND 1000000000),
    cut_state_version bigint NOT NULL CHECK(cut_state_version BETWEEN 1 AND 1000000000),
    recorded_at timestamptz NOT NULL,
    reason text NOT NULL CHECK(reason IN('history_too_large','invalid_ticket_history_or_cas','ticket_guard_refused')),
    PRIMARY KEY (affected_account_id,space_id,source_kind,source_account_id,source_operation_id),
    FOREIGN KEY (source_account_id,source_operation_id) REFERENCES app.account_operation_ledger_entries(account_id,operation_id) DEFERRABLE INITIALLY DEFERRED,
    FOREIGN KEY (space_id,lifecycle_operation_id) REFERENCES app.space_operation_ledger_entries(space_id,operation_id) DEFERRABLE INITIALLY DEFERRED,
    CHECK((source_kind='device')=(source_device_id IS NOT NULL)),
    CHECK(source_operation_id<>'00000000-0000-0000-0000-000000000000' AND lifecycle_operation_id<>'00000000-0000-0000-0000-000000000000')
);
CREATE INDEX ix_space_fixture_read_debt_cut ON app.space_fixture_read_revocation_debts(affected_account_id,space_id,cut_policy_version);
CREATE FUNCTION app.guard_space_fixture_read_revocation_debt() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
DECLARE s record; l record; m record; observed timestamptz; xid_now pg_catalog.xid;
BEGIN
    IF TG_OP<>'INSERT' THEN PERFORM app.guard_fail(); END IF;
    observed:=pg_catalog.date_trunc('second',pg_catalog.clock_timestamp());
    xid_now:=pg_catalog.pg_current_xact_id()::pg_catalog.xid;
    SELECT *,xmin AS written_xid INTO s FROM app.spaces WHERE space_id=NEW.space_id FOR SHARE;
    SELECT *,xmin AS written_xid INTO l FROM app.space_lifecycles WHERE space_id=NEW.space_id FOR SHARE;
    SELECT * INTO m FROM app.space_memberships WHERE space_id=NEW.space_id FOR SHARE;
    IF s.written_xid IS DISTINCT FROM xid_now OR l.written_xid IS DISTINCT FROM xid_now
       OR (NEW.cut_epoch,NEW.cut_policy_version,NEW.cut_membership_version,NEW.cut_manifest_version,NEW.cut_state_version)
          IS DISTINCT FROM (s.epoch,s.policy_version,s.membership_version,s.manifest_version,s.generation)
       OR l.last_operation_id IS DISTINCT FROM NEW.lifecycle_operation_id
       OR NEW.recorded_at IS DISTINCT FROM l.last_event_at
       OR NEW.recorded_at>observed OR NEW.recorded_at<observed-interval '2 seconds'
       OR EXISTS(SELECT 1 FROM app.leases x WHERE x.space_id=NEW.space_id AND x.account_id=NEW.affected_account_id AND x.state='active')
       OR EXISTS(SELECT 1 FROM app.account_access_ticket_revocation_marks x WHERE x.account_id=NEW.affected_account_id AND x.scope_space_id=NEW.space_id AND x.recorded_at=NEW.recorded_at AND x.scope_kind=CASE NEW.source_kind WHEN 'device' THEN 'space_locked' ELSE 'member' END AND (x.fence_epoch,x.fence_policy_version,x.fence_membership_version,x.fence_manifest_version,x.fence_state_version)=(NEW.cut_epoch,NEW.cut_policy_version,NEW.cut_membership_version,NEW.cut_manifest_version,NEW.cut_state_version))
       OR (NEW.source_kind='device' AND (l.security_lock AND l.last_operation_kind='set_security_lock' AND NEW.source_account_id IN(s.owner_account_id,m.current_account_id) AND NEW.affected_account_id IN(s.owner_account_id,m.current_account_id)) IS NOT TRUE)
       OR (NEW.source_kind='membership' AND (l.last_operation_kind='member_departed' AND l.member_account_id IS NULL AND m.current_account_id IS NULL AND m.last_departure_account_id=NEW.affected_account_id AND m.last_operation_id=NEW.source_operation_id AND m.last_operation_owner_account_id=s.owner_account_id AND NEW.source_account_id IN(s.owner_account_id,NEW.affected_account_id)) IS NOT TRUE)
    THEN PERFORM app.guard_fail(); END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_space_fixture_read_debt_immutable BEFORE INSERT OR UPDATE OR DELETE ON app.space_fixture_read_revocation_debts FOR EACH ROW EXECUTE FUNCTION app.guard_space_fixture_read_revocation_debt();
-- Device source event is persisted after Space cut by the native fixture.
-- Defer only this exact source-composite check to outer commit; it must
-- prove same-xact final operation/device/audit, never infer from a label.
CREATE FUNCTION app.validate_space_fixture_read_revocation_debt() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
DECLARE a record; l record; xid_now pg_catalog.xid;
BEGIN
    xid_now:=pg_catalog.pg_current_xact_id()::pg_catalog.xid;
    SELECT *,xmin AS written_xid INTO a FROM app.account_operation_ledger_entries WHERE account_id=NEW.source_account_id AND operation_id=NEW.source_operation_id;
    SELECT *,xmin AS written_xid INTO l FROM app.space_operation_ledger_entries WHERE space_id=NEW.space_id AND operation_id=NEW.lifecycle_operation_id;
    IF a.written_xid IS DISTINCT FROM xid_now OR l.written_xid IS DISTINCT FROM xid_now
       OR a.recorded_at IS DISTINCT FROM NEW.recorded_at OR l.recorded_at IS DISTINCT FROM NEW.recorded_at
       OR l.family IS DISTINCT FROM 'lifecycle'
       OR (NEW.source_kind='device' AND (
           a.family IS DISTINCT FROM 'device' OR a.kind IS DISTINCT FROM 'revoke' OR a.outcome IS DISTINCT FROM 'revoked'
           OR l.kind IS DISTINCT FROM 'set_security_lock' OR l.outcome NOT IN ('applied','no_change')
           OR NOT EXISTS(SELECT 1 FROM app.account_devices d WHERE d.account_id=NEW.source_account_id AND d.device_id=NEW.source_device_id AND d.status='revoked' AND d.revoked_at=NEW.recorded_at AND d.xmin=xid_now)
           OR NOT EXISTS(SELECT 1 FROM app.account_audit_log_entries au WHERE au.account_id=NEW.source_account_id AND au.source_kind='device' AND au.source_operation_id=NEW.source_operation_id AND au.kind='device_revoked' AND au.subject_kind='device' AND au.subject_id=NEW.source_device_id AND au.occurred_at=NEW.recorded_at AND au.xmin=xid_now)
       )) OR (NEW.source_kind='membership' AND (
           a.family IS DISTINCT FROM 'membership' OR a.kind NOT IN ('revoke','leave') OR a.outcome NOT IN ('revoked','left')
           OR l.kind IS DISTINCT FROM 'member_departed' OR l.outcome IS DISTINCT FROM 'applied'
           OR NOT EXISTS(SELECT 1 FROM app.space_membership_operation_refs r WHERE r.account_id=NEW.source_account_id AND r.operation_id=NEW.source_operation_id AND r.space_id=NEW.space_id AND r.member_account_id=NEW.affected_account_id AND r.lifecycle_operation_id=NEW.lifecycle_operation_id AND r.kind=a.kind AND r.xmin=xid_now)
       )) THEN PERFORM app.guard_fail(); END IF;
    RETURN NULL;
END;
$$;
CREATE CONSTRAINT TRIGGER trg_space_fixture_read_debt_source AFTER INSERT ON app.space_fixture_read_revocation_debts DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION app.validate_space_fixture_read_revocation_debt();
CREATE FUNCTION app.space_fixture_read_debt_denies(p_account uuid,p_space uuid,p_epoch bigint,p_policy bigint,p_membership bigint,p_state bigint) RETURNS boolean LANGUAGE sql STABLE SET search_path='' AS $$
    SELECT EXISTS(SELECT 1 FROM app.space_fixture_read_revocation_debts d WHERE d.affected_account_id=p_account AND d.space_id=p_space AND (p_policy<d.cut_policy_version OR p_epoch<d.cut_epoch OR p_membership<d.cut_membership_version OR p_state<d.cut_state_version))
$$;
REVOKE ALL ON TABLE app.space_fixture_read_revocation_debts FROM PUBLIC;
GRANT SELECT,INSERT ON app.space_fixture_read_revocation_debts TO duetvault_app;
REVOKE ALL ON FUNCTION app.guard_space_fixture_read_revocation_debt(),app.validate_space_fixture_read_revocation_debt(),app.space_fixture_read_debt_denies(uuid,uuid,bigint,bigint,bigint,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app.space_fixture_read_debt_denies(uuid,uuid,bigint,bigint,bigint,bigint) TO duetvault_app;

-- Independent, append-only source cut witness. No account mutation route is
-- added here. Work9 must apply the domain Account/AccountUnlock effects with
-- its canonical account transaction; the existing authoritative account
-- heads cannot change without this durable read-cut receipt, even if a
-- ticket journal cannot be reconstructed. This does not claim that a
-- source cut is a fabricated signed-ticket journal mark.
CREATE TABLE app.space_fixture_account_read_cuts (
    account_id uuid NOT NULL REFERENCES app.accounts(account_id),
    source_kind text NOT NULL CHECK(source_kind IN ('lock','closure')),
    source_operation_id uuid NOT NULL CHECK(source_operation_id<>'00000000-0000-0000-0000-000000000000'),
    mark_kind text NOT NULL CHECK(mark_kind IN ('account','account_unlock')),
    source_generation bigint NOT NULL CHECK(source_generation BETWEEN 2 AND 1000000000),
    lock_epoch bigint CHECK(lock_epoch BETWEEN 1 AND 1000000000),
    recorded_at timestamptz NOT NULL,
    PRIMARY KEY(account_id,source_kind,source_operation_id),
    UNIQUE(account_id,source_kind,source_generation),
    CHECK((source_kind='lock' AND lock_epoch IS NOT NULL AND ((mark_kind='account' AND lock_epoch%2=1) OR (mark_kind='account_unlock' AND lock_epoch%2=0))) OR (source_kind='closure' AND lock_epoch IS NULL AND mark_kind='account' AND source_generation=2))
);
CREATE FUNCTION app.guard_space_fixture_account_read_cut() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
BEGIN
    IF TG_OP<>'INSERT' OR pg_trigger_depth()<>2 THEN PERFORM app.guard_fail(); END IF;
    IF NEW.source_kind='lock' THEN
        IF NOT EXISTS(SELECT 1 FROM app.account_locks l WHERE l.account_id=NEW.account_id AND l.generation=NEW.source_generation AND l.lock_epoch=NEW.lock_epoch AND l.last_operation_id=NEW.source_operation_id AND l.last_event_at=NEW.recorded_at AND l.xmin=pg_current_xact_id()::xid AND ((l.state_kind='locked' AND l.last_operation_kind='locked' AND NEW.mark_kind='account') OR (l.state_kind='unlocked' AND l.last_operation_kind='unlock_effectuated' AND NEW.mark_kind='account_unlock'))) THEN PERFORM app.guard_fail(); END IF;
    ELSIF NEW.source_kind='closure' THEN
        IF NOT EXISTS(SELECT 1 FROM app.account_closures c WHERE c.account_id=NEW.account_id AND c.generation=NEW.source_generation AND c.state_kind='closed' AND c.last_operation_kind='confirm_closure' AND c.last_operation_id=NEW.source_operation_id AND c.last_event_at=NEW.recorded_at AND c.xmin=pg_current_xact_id()::xid AND NEW.mark_kind='account') THEN PERFORM app.guard_fail(); END IF;
    ELSE PERFORM app.guard_fail(); END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_space_fixture_account_read_cut BEFORE INSERT OR UPDATE OR DELETE ON app.space_fixture_account_read_cuts FOR EACH ROW EXECUTE FUNCTION app.guard_space_fixture_account_read_cut();
CREATE FUNCTION app.validate_space_fixture_account_read_cut() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
BEGIN
    IF NEW.source_kind='lock' THEN
        IF NOT EXISTS(SELECT 1 FROM app.account_lock_operations o WHERE o.account_id=NEW.account_id AND o.operation_id=NEW.source_operation_id AND o.resulting_generation=NEW.source_generation AND o.resulting_lock_epoch=NEW.lock_epoch AND o.occurred_at=NEW.recorded_at AND ((o.operation_kind='locked' AND o.resulting_state_kind='locked' AND NEW.mark_kind='account') OR (o.operation_kind='unlock_effectuated' AND o.resulting_state_kind='unlocked' AND NEW.mark_kind='account_unlock'))) THEN PERFORM app.guard_fail(); END IF;
    ELSIF NEW.source_kind='closure' THEN
        IF NOT EXISTS(SELECT 1 FROM app.account_operation_ledger_entries o WHERE o.account_id=NEW.account_id AND o.operation_id=NEW.source_operation_id AND o.family='account_closure' AND o.kind='confirm_closure' AND o.resulting_generation=NEW.source_generation AND o.recorded_at=NEW.recorded_at) THEN PERFORM app.guard_fail(); END IF;
    ELSE PERFORM app.guard_fail(); END IF;
    RETURN NULL;
END;
$$;
CREATE CONSTRAINT TRIGGER trg_space_fixture_account_read_cut_valid AFTER INSERT ON app.space_fixture_account_read_cuts DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION app.validate_space_fixture_account_read_cut();
CREATE FUNCTION app.record_space_fixture_account_read_cut() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
BEGIN
    IF TG_TABLE_NAME='account_locks' THEN
        INSERT INTO app.space_fixture_account_read_cuts(account_id,source_kind,source_operation_id,mark_kind,source_generation,lock_epoch,recorded_at)
        VALUES(NEW.account_id,'lock',NEW.last_operation_id,CASE WHEN NEW.state_kind='unlocked' THEN 'account_unlock' ELSE 'account' END,NEW.generation,NEW.lock_epoch,NEW.last_event_at);
    ELSIF TG_TABLE_NAME='account_closures' THEN
        INSERT INTO app.space_fixture_account_read_cuts(account_id,source_kind,source_operation_id,mark_kind,source_generation,lock_epoch,recorded_at)
        VALUES(NEW.account_id,'closure',NEW.last_operation_id,'account',NEW.generation,NULL,NEW.last_event_at);
    ELSE PERFORM app.guard_fail(); END IF;
    RETURN NULL;
END;
$$;
CREATE TRIGGER trg_account_locks_fixture_read_cut AFTER UPDATE ON app.account_locks FOR EACH ROW WHEN(OLD.lock_epoch IS DISTINCT FROM NEW.lock_epoch) EXECUTE FUNCTION app.record_space_fixture_account_read_cut();
CREATE TRIGGER trg_account_closures_fixture_read_cut AFTER UPDATE ON app.account_closures FOR EACH ROW WHEN(OLD.state_kind='active' AND NEW.state_kind='closed') EXECUTE FUNCTION app.record_space_fixture_account_read_cut();

-- Monotonic exact snapshot comparator: current active/unlocked is not alone
-- sufficient. Reversal cannot reauthorize pre-lock tickets; no deadline
-- manipulation permits resurrection. The app canonical registry lock is
-- acquired before these account-head SHARE locks and the Space lock.
CREATE FUNCTION app.space_fixture_read_account_current(p_account uuid,p_epoch bigint,p_closure bigint) RETURNS boolean LANGUAGE plpgsql SET search_path='' AS $$
DECLARE e bigint; ls text; g bigint; cs text;
BEGIN
    SELECT lock_epoch,state_kind INTO e,ls FROM app.account_locks WHERE account_id=p_account FOR SHARE;
    IF NOT FOUND THEN RETURN false; END IF;
    SELECT generation,state_kind INTO g,cs FROM app.account_closures WHERE account_id=p_account FOR SHARE;
    RETURN COALESCE(FOUND AND ls='unlocked' AND cs='active' AND e=p_epoch AND g=p_closure,false);
END;
$$;

-- Independent guard on every sidecar authority mutation, not its eligible
-- terminal purge or challenge burn. Existing 0018 remains unchanged.
CREATE FUNCTION app.guard_space_fixture_read_live_cut() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
DECLARE b record; t record;
BEGIN
    IF TG_TABLE_NAME='space_fixture_read_bindings' THEN
        b:=NEW;
    ELSIF TG_TABLE_NAME='account_access_ticket_entries' THEN
        SELECT * INTO b FROM app.space_fixture_read_bindings WHERE account_id=NEW.account_id AND sequence=NEW.sequence AND ticket_id=NEW.ticket_id;
        IF NOT FOUND THEN RETURN NEW; END IF;
    ELSE
        SELECT * INTO b FROM app.space_fixture_read_bindings WHERE ticket_id=NEW.ticket_id;
        IF NOT FOUND THEN PERFORM app.guard_fail(); END IF;
    END IF;
    SELECT * INTO t FROM app.account_access_ticket_entries WHERE account_id=b.account_id AND sequence=b.sequence AND ticket_id=b.ticket_id;
    IF NOT FOUND OR NOT app.space_fixture_read_account_current(b.account_id,b.account_lock_epoch,b.account_closure_generation) OR app.space_fixture_read_debt_denies(t.account_id,t.space_id,t.fence_epoch,t.fence_policy_version,t.fence_membership_version,t.fence_state_version) THEN PERFORM app.guard_fail(); END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_space_fixture_read_binding_live_cut BEFORE INSERT ON app.space_fixture_read_bindings FOR EACH ROW EXECUTE FUNCTION app.guard_space_fixture_read_live_cut();
CREATE TRIGGER trg_space_fixture_read_challenge_live_cut BEFORE INSERT ON app.space_fixture_read_challenges FOR EACH ROW EXECUTE FUNCTION app.guard_space_fixture_read_live_cut();
CREATE TRIGGER trg_space_fixture_read_progress_live_cut BEFORE INSERT OR UPDATE ON app.space_fixture_read_progress FOR EACH ROW EXECUTE FUNCTION app.guard_space_fixture_read_live_cut();
CREATE TRIGGER trg_space_fixture_read_permit_live_cut BEFORE INSERT OR UPDATE ON app.space_fixture_read_permits FOR EACH ROW EXECUTE FUNCTION app.guard_space_fixture_read_live_cut();
CREATE TRIGGER trg_account_access_ticket_fixture_read_live_cut BEFORE UPDATE ON app.account_access_ticket_entries FOR EACH ROW WHEN(OLD.state_kind='issued' AND NEW.state_kind='in_flight' AND NEW.operation_kind='read') EXECUTE FUNCTION app.guard_space_fixture_read_live_cut();
REVOKE ALL ON TABLE app.space_fixture_account_read_cuts FROM PUBLIC;
GRANT SELECT,INSERT ON app.space_fixture_account_read_cuts TO duetvault_app;
REVOKE ALL ON FUNCTION app.guard_space_fixture_account_read_cut(),app.validate_space_fixture_account_read_cut(),app.record_space_fixture_account_read_cut(),app.space_fixture_read_account_current(uuid,bigint,bigint),app.guard_space_fixture_read_live_cut() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app.space_fixture_read_account_current(uuid,bigint,bigint) TO duetvault_app;

-- Existing 0018 guards count all signed tickets. Work6 fixture-write rows
-- are also counted in BOTH directions, serialized by the account registry.
-- The caller locks the registry before the ticket head; no caller-controlled
-- clock or local proxy counter can expand the account ceilings.
CREATE FUNCTION app.guard_space_fixture_combined_issue() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
DECLARE h record; observed timestamptz; active_count bigint; device_count bigint; recent_count bigint;
BEGIN
    PERFORM 1 FROM app.account_device_registries WHERE account_id=NEW.account_id FOR UPDATE;
    IF NOT FOUND THEN PERFORM app.guard_fail(); END IF;
    SELECT * INTO h FROM app.account_access_tickets WHERE account_id=NEW.account_id FOR SHARE;
    observed:=pg_catalog.date_trunc('second',pg_catalog.clock_timestamp());
    IF h.account_id IS NULL OR NEW.issued_at>observed OR NEW.issued_at<observed-interval '1 second' THEN PERFORM app.guard_fail(); END IF;
    SELECT count(*) FILTER(WHERE active),count(*) FILTER(WHERE active AND device_id=NEW.device_id AND space_id=NEW.space_id),count(*) FILTER(WHERE issued_at>NEW.issued_at-interval '60 seconds')
      INTO active_count,device_count,recent_count FROM (
        SELECT device_id,space_id,issued_at,(state_kind IN ('issued','in_flight') AND expires_at>NEW.issued_at) AS active FROM app.account_access_ticket_entries WHERE account_id=NEW.account_id AND issued_at>NEW.issued_at-interval '90 seconds'
        UNION ALL
        SELECT device_id,space_id,issued_at,(state IN ('issued','in_flight') AND deadline_at>NEW.issued_at) FROM app.space_fixture_write_tickets WHERE account_id=NEW.account_id AND issued_at>NEW.issued_at-interval '90 seconds'
      ) q;
    IF active_count>=h.policy_max_outstanding_per_account OR device_count>=h.policy_max_outstanding_per_device_space OR recent_count>=h.policy_max_issued_per_minute THEN PERFORM app.guard_fail(); END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_account_access_ticket_combined_issue BEFORE INSERT ON app.account_access_ticket_entries FOR EACH ROW EXECUTE FUNCTION app.guard_space_fixture_combined_issue();

CREATE FUNCTION app.guard_space_fixture_view_session() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
BEGIN
    IF TG_OP<>'INSERT' OR NOT EXISTS(
        SELECT 1 FROM app.leases l JOIN app.lease_lineage g ON g.session_id=l.session_id AND g.lease_id=l.lease_id
        WHERE l.session_id=NEW.view_session_id AND l.account_id=NEW.account_id AND l.device_id=NEW.device_id AND l.space_id=NEW.space_id AND l.issued_at=NEW.created_at AND l.absolute_deadline=NEW.absolute_deadline AND l.state='active' AND g.lineage_position=1)
        OR NOT EXISTS(SELECT 1 FROM app.account_auth_sessions a JOIN app.account_auth_session_device_bindings b USING(account_id,session_id)
        WHERE a.account_id=NEW.account_id AND a.session_id=NEW.auth_session_id AND b.device_id=NEW.device_id AND a.revoked_at IS NULL AND a.issued_at<=NEW.created_at AND a.expires_at>NEW.created_at)
        OR NOT EXISTS(SELECT 1 FROM app.account_locks a JOIN app.account_closures c USING(account_id) WHERE a.account_id=NEW.account_id AND app.space_fixture_read_account_current(a.account_id,a.lock_epoch,c.generation))
        THEN PERFORM app.guard_fail(); END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_space_fixture_view_session BEFORE INSERT OR UPDATE OR DELETE ON app.space_fixture_view_sessions FOR EACH ROW EXECUTE FUNCTION app.guard_space_fixture_view_session();
CREATE FUNCTION app.guard_space_fixture_read_key_epoch() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
BEGIN
    IF TG_OP='DELETE' OR (TG_OP='INSERT' AND NEW.active_version<>1)
        OR (TG_OP='UPDATE' AND (NEW.active_version<>OLD.active_version+1 OR NEW.updated_at<OLD.updated_at))
        OR NEW.updated_at>clock_timestamp() OR NEW.updated_at<clock_timestamp()-interval '2 seconds'
        THEN PERFORM app.guard_fail(); END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_space_fixture_read_key_epoch BEFORE INSERT OR UPDATE OR DELETE ON app.space_fixture_read_key_epoch FOR EACH ROW EXECUTE FUNCTION app.guard_space_fixture_read_key_epoch();

-- Sidecars are removed only while an actual terminal parent DELETE is
-- running under the exact same transaction's purge_terminal head mutation.
-- No changes to the merged 0018 guard/FKs or immutable marks/charges/refs.
CREATE UNIQUE INDEX uq_space_fixture_read_binding_entry ON app.space_fixture_read_bindings(account_id,sequence);
CREATE FUNCTION app.space_fixture_read_purge_eligible(target uuid) RETURNS boolean LANGUAGE sql SET search_path='' AS $$
    SELECT EXISTS(SELECT 1 FROM app.space_fixture_read_bindings b
      JOIN app.account_access_ticket_entries t ON t.account_id=b.account_id AND t.sequence=b.sequence AND t.ticket_id=b.ticket_id
      JOIN app.account_access_tickets h ON h.account_id=b.account_id
      WHERE b.ticket_id=target AND h.last_mutation_kind='purge_terminal' AND h.xmin=pg_catalog.pg_current_xact_id()::pg_catalog.xid
        AND t.operation_kind='read' AND t.state_kind IN ('completed','aborted','expired','revoked')
        AND t.expires_at<=h.last_event_at AND t.issued_at+interval '60 seconds'<=h.last_event_at
        AND h.last_event_at<=pg_catalog.clock_timestamp()+interval '60 seconds'
        AND h.last_event_at>=pg_catalog.clock_timestamp()-interval '300 seconds');
$$;
CREATE FUNCTION app.purge_space_fixture_read_sidecars() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
BEGIN
    IF NOT EXISTS(SELECT 1 FROM app.space_fixture_read_bindings b WHERE b.account_id=OLD.account_id AND b.sequence=OLD.sequence) THEN RETURN OLD; END IF;
    IF pg_catalog.pg_trigger_depth()<>1 OR NOT app.space_fixture_read_purge_eligible(OLD.ticket_id) THEN PERFORM app.guard_fail(); END IF;
    DELETE FROM app.space_fixture_read_permits WHERE ticket_id=OLD.ticket_id;
    DELETE FROM app.space_fixture_read_challenges WHERE ticket_id=OLD.ticket_id;
    DELETE FROM app.space_fixture_read_progress WHERE ticket_id=OLD.ticket_id;
    DELETE FROM app.space_fixture_read_bindings WHERE ticket_id=OLD.ticket_id AND account_id=OLD.account_id AND sequence=OLD.sequence;
    IF NOT FOUND THEN PERFORM app.guard_fail(); END IF;
    RETURN OLD;
END;
$$;
-- Name sorts after the existing BEFORE DELETE 0018 entry guard.
CREATE TRIGGER trg_account_access_ticket_entries_purge_fixture_sidecars BEFORE DELETE ON app.account_access_ticket_entries FOR EACH ROW EXECUTE FUNCTION app.purge_space_fixture_read_sidecars();
CREATE FUNCTION app.validate_space_fixture_read_purge() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
BEGIN
    IF TG_TABLE_NAME='space_fixture_read_bindings' THEN
        IF EXISTS(SELECT 1 FROM app.account_access_ticket_entries t WHERE t.account_id=OLD.account_id AND (t.sequence=OLD.sequence OR t.ticket_id=OLD.ticket_id)) THEN PERFORM app.guard_fail(); END IF;
    ELSE
        IF EXISTS(SELECT 1 FROM app.space_fixture_read_bindings b WHERE b.ticket_id=OLD.ticket_id) THEN PERFORM app.guard_fail(); END IF;
    END IF;
    RETURN NULL;
END;
$$;
CREATE CONSTRAINT TRIGGER trg_space_fixture_read_binding_purged AFTER DELETE ON app.space_fixture_read_bindings DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION app.validate_space_fixture_read_purge();
CREATE CONSTRAINT TRIGGER trg_space_fixture_read_challenge_purged AFTER DELETE ON app.space_fixture_read_challenges DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION app.validate_space_fixture_read_purge();
CREATE CONSTRAINT TRIGGER trg_space_fixture_read_progress_purged AFTER DELETE ON app.space_fixture_read_progress DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION app.validate_space_fixture_read_purge();
CREATE CONSTRAINT TRIGGER trg_space_fixture_read_permit_purged AFTER DELETE ON app.space_fixture_read_permits DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION app.validate_space_fixture_read_purge();
REVOKE ALL ON FUNCTION app.space_fixture_read_purge_eligible(uuid),app.purge_space_fixture_read_sidecars(),app.validate_space_fixture_read_purge() FROM PUBLIC;
-- Helper is invoker; guarded nested calls only. No app callable delete routine.
GRANT EXECUTE ON FUNCTION app.space_fixture_read_purge_eligible(uuid) TO duetvault_app;
GRANT DELETE ON app.space_fixture_read_bindings,app.space_fixture_read_challenges,app.space_fixture_read_progress,app.space_fixture_read_permits TO duetvault_app;

CREATE FUNCTION app.guard_space_fixture_read_binding() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
BEGIN
    IF TG_OP='DELETE' THEN
        IF pg_catalog.pg_trigger_depth()<>2 OR NOT app.space_fixture_read_purge_eligible(OLD.ticket_id) THEN PERFORM app.guard_fail(); END IF;
        RETURN OLD;
    END IF;
    IF TG_OP<>'INSERT' OR NOT EXISTS(
        SELECT 1 FROM app.account_access_ticket_entries t JOIN app.leases l ON l.lease_id=t.lease_id
        JOIN app.space_fixture_view_sessions v ON v.view_session_id=l.session_id
        JOIN app.space_upload_object_registry o ON o.object_id=NEW.object_id
        JOIN app.space_item_uploads u ON u.upload_id=o.upload_id
        JOIN app.spaces s ON s.space_id=t.space_id
        JOIN app.space_fixture_read_key_epoch k ON k.singleton
        WHERE t.account_id=NEW.account_id AND t.sequence=NEW.sequence AND t.ticket_id=NEW.ticket_id
            AND t.state_kind='issued' AND t.operation_kind='read' AND t.issued_at=NEW.created_at
            AND t.account_id=v.account_id AND t.device_id=v.device_id AND t.space_id=v.space_id
            AND v.view_session_id=NEW.view_session_id AND o.space_id=t.space_id AND o.state='committed'
            AND u.state='committed' AND u.item_id=t.item_id AND o.kind=t.object_kind AND t.object_version=1
            AND o.ciphertext_digest=t.ciphertext_digest AND o.ciphertext_size=t.object_ciphertext_size
            AND t.fence_state_version=s.generation AND k.active_version=NEW.key_version)
        THEN PERFORM app.guard_fail(); END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_space_fixture_read_binding BEFORE INSERT OR UPDATE OR DELETE ON app.space_fixture_read_bindings FOR EACH ROW EXECUTE FUNCTION app.guard_space_fixture_read_binding();

CREATE FUNCTION app.guard_space_fixture_read_challenge() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
DECLARE deadline timestamptz; current_state text; observed timestamptz;
BEGIN
    IF TG_OP='DELETE' THEN
        IF pg_catalog.pg_trigger_depth()<>2 OR NOT app.space_fixture_read_purge_eligible(OLD.ticket_id) THEN PERFORM app.guard_fail(); END IF;
        RETURN OLD;
    END IF;
    SELECT t.expires_at,t.state_kind INTO deadline,current_state FROM app.space_fixture_read_bindings b JOIN app.account_access_ticket_entries t ON t.account_id=b.account_id AND t.sequence=b.sequence WHERE b.ticket_id=NEW.ticket_id;
    observed:=pg_catalog.date_trunc('second',pg_catalog.clock_timestamp());
    IF deadline IS NULL OR NEW.expires_at>deadline THEN PERFORM app.guard_fail(); END IF;
    IF TG_OP='INSERT' THEN
        IF NEW.burned_at IS NOT NULL OR current_state<>'issued' OR observed>=NEW.expires_at OR NEW.issued_at>observed OR NEW.issued_at<observed-interval '1 second'
            OR (SELECT count(*) FROM app.space_fixture_read_challenges WHERE ticket_id=NEW.ticket_id AND issued_at>observed-interval '60 seconds')>=8
            THEN PERFORM app.guard_fail(); END IF;
    ELSE
        IF OLD.burned_at IS NULL AND NEW.burned_at IS NOT NULL THEN NEW.burned_at:=observed; END IF;
        IF OLD.burned_at IS NOT NULL OR NEW.burned_at IS NULL OR NEW.burned_at<>observed
            OR (to_jsonb(NEW)-'burned_at') IS DISTINCT FROM (to_jsonb(OLD)-'burned_at')
            THEN PERFORM app.guard_fail(); END IF;
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_space_fixture_read_challenge BEFORE INSERT OR UPDATE OR DELETE ON app.space_fixture_read_challenges FOR EACH ROW EXECUTE FUNCTION app.guard_space_fixture_read_challenge();

CREATE FUNCTION app.guard_space_fixture_read_progress() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
DECLARE ticket record;
BEGIN
    IF TG_OP='DELETE' THEN
        IF pg_catalog.pg_trigger_depth()<>2 OR NOT app.space_fixture_read_purge_eligible(OLD.ticket_id) THEN PERFORM app.guard_fail(); END IF;
        RETURN OLD;
    END IF;
    SELECT t.* INTO ticket FROM app.space_fixture_read_bindings b JOIN app.account_access_ticket_entries t ON t.account_id=b.account_id AND t.sequence=b.sequence WHERE b.ticket_id=NEW.ticket_id;
    IF ticket.ticket_id IS NULL OR ticket.state_kind<>'in_flight' OR NEW.granted_bytes>ticket.range_len
        OR NEW.updated_at>clock_timestamp() OR NEW.updated_at<clock_timestamp()-interval '2 seconds'
        THEN PERFORM app.guard_fail(); END IF;
    IF TG_OP='INSERT' THEN
        IF NEW.generation<>1 OR NEW.granted_bytes<>0 OR NEW.egress_bytes<>0 THEN PERFORM app.guard_fail(); END IF;
    ELSE
        IF NEW.ticket_id<>OLD.ticket_id OR NEW.generation<>OLD.generation+1 OR NEW.updated_at<OLD.updated_at
            OR NOT ((NEW.granted_bytes>OLD.granted_bytes AND NEW.granted_bytes-OLD.granted_bytes<=1048576 AND NEW.egress_bytes=OLD.egress_bytes)
                OR (NEW.granted_bytes=OLD.granted_bytes AND NEW.egress_bytes>OLD.egress_bytes AND NEW.egress_bytes-OLD.egress_bytes<=1048576))
            THEN PERFORM app.guard_fail(); END IF;
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_space_fixture_read_progress BEFORE INSERT OR UPDATE OR DELETE ON app.space_fixture_read_progress FOR EACH ROW EXECUTE FUNCTION app.guard_space_fixture_read_progress();

CREATE FUNCTION app.guard_space_fixture_read_permit() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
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
        OR NOT EXISTS(SELECT 1 FROM app.space_lifecycles l WHERE l.space_id=t.space_id AND l.phase_kind='open' AND NOT l.security_lock AND NOT l.cloud_quota_policy_lock AND NOT l.expired_awaiting_extension AND l.over_limit_since IS NULL)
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
CREATE TRIGGER trg_space_fixture_read_permit BEFORE INSERT OR UPDATE OR DELETE ON app.space_fixture_read_permits FOR EACH ROW EXECUTE FUNCTION app.guard_space_fixture_read_permit();
CREATE FUNCTION app.validate_space_fixture_read_progress() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
DECLARE p record; granted bigint; egress bigint;
BEGIN
    SELECT * INTO p FROM app.space_fixture_read_progress WHERE ticket_id=NEW.ticket_id;
    SELECT COALESCE(sum(byte_count),0),COALESCE(sum(byte_count) FILTER(WHERE state='egressed'),0)
      INTO granted,egress FROM app.space_fixture_read_permits WHERE ticket_id=NEW.ticket_id;
    IF p.ticket_id IS NULL OR p.granted_bytes<>granted OR p.egress_bytes<>egress THEN PERFORM app.guard_fail(); END IF;
    RETURN NULL;
END;
$$;
CREATE CONSTRAINT TRIGGER trg_space_fixture_read_progress_valid AFTER INSERT OR UPDATE ON app.space_fixture_read_progress DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION app.validate_space_fixture_read_progress();
CREATE CONSTRAINT TRIGGER trg_space_fixture_read_permit_valid AFTER INSERT OR UPDATE ON app.space_fixture_read_permits DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION app.validate_space_fixture_read_progress();
REVOKE ALL ON FUNCTION app.validate_space_fixture_read_progress() FROM PUBLIC;
REVOKE ALL ON FUNCTION app.guard_space_fixture_combined_issue(),app.guard_space_fixture_view_session(),app.guard_space_fixture_read_key_epoch(),app.guard_space_fixture_read_binding(),app.guard_space_fixture_read_challenge(),app.guard_space_fixture_read_progress(),app.guard_space_fixture_read_permit() FROM PUBLIC;
REVOKE ALL ON TABLE app.space_fixture_view_sessions,app.space_fixture_read_key_epoch,app.space_fixture_read_bindings,app.space_fixture_read_challenges,app.space_fixture_read_progress,app.space_fixture_read_permits FROM PUBLIC;
GRANT SELECT,INSERT ON app.space_fixture_view_sessions,app.space_fixture_read_bindings TO duetvault_app;
GRANT SELECT,INSERT,UPDATE ON app.space_fixture_read_key_epoch,app.space_fixture_read_challenges,app.space_fixture_read_progress,app.space_fixture_read_permits TO duetvault_app;
COMMIT;
