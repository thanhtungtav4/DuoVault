-- Immutable OTP session/device association after verified proof or exact approval.
-- docs/design-notes/dev-device-registry-http.md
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
        '283b782b8a587696eb09e50523b209d4c1331a4264676e45d1a5d602eaaf14f5' THEN
        RAISE EXCEPTION 'duetvault session device binding preflight failed';
    END IF;
END;
$preflight$;

-- No historical backfill: 0033's fresh per-login device UUID is NOT the
-- enrolled device. The association is separate, never elevates OTP-only.
ALTER TABLE app.account_auth_sessions ADD CONSTRAINT uq_auth_session_account UNIQUE (account_id,session_id);
-- Pending proof identifies the independently issued candidate, not the
-- placeholder device_id on an OTP session. Retain the immutable begin
-- reference but remove its session association only on lawful session expiry.
CREATE TABLE app.account_pending_device_session_bindings (
    account_id uuid NOT NULL,
    pending_id uuid NOT NULL,
    session_id uuid NOT NULL,
    candidate_device_id uuid NOT NULL CHECK (candidate_device_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    PRIMARY KEY (account_id,pending_id),
    CONSTRAINT fk_pending_session_binding_begin FOREIGN KEY (account_id,pending_id)
        REFERENCES app.account_pending_device_begin_refs(account_id,pending_id) ON DELETE RESTRICT,
    CONSTRAINT fk_pending_session_binding_session FOREIGN KEY (account_id,session_id)
        REFERENCES app.account_auth_sessions(account_id,session_id) ON DELETE CASCADE
);
CREATE INDEX ix_pending_session_binding_session ON app.account_pending_device_session_bindings(account_id,session_id);
CREATE FUNCTION app.guard_pending_device_session_binding() RETURNS trigger LANGUAGE plpgsql SET search_path = '' AS $$
DECLARE head record; ref_row record; session_row record; now_at timestamptz; this_xid pg_catalog.xid;
BEGIN
    IF TG_OP='UPDATE' THEN PERFORM app.guard_fail(); END IF;
    IF TG_OP='DELETE' THEN
        IF EXISTS(SELECT 1 FROM app.account_auth_sessions s WHERE s.account_id=OLD.account_id AND s.session_id=OLD.session_id) THEN PERFORM app.guard_fail(); END IF;
        RETURN OLD;
    END IF;
    IF pg_catalog.current_setting('transaction_isolation')<>'read committed' THEN PERFORM app.guard_fail(); END IF;
    SELECT r.*,r.xmin AS head_xmin INTO head FROM app.account_device_registries r WHERE r.account_id=NEW.account_id FOR SHARE;
    SELECT b.*,b.xmin AS ref_xmin INTO ref_row FROM app.account_pending_device_begin_refs b WHERE b.account_id=NEW.account_id AND b.pending_id=NEW.pending_id;
    SELECT s.* INTO session_row FROM app.account_auth_sessions s WHERE s.account_id=NEW.account_id AND s.session_id=NEW.session_id FOR UPDATE;
    now_at:=pg_catalog.date_trunc('second',pg_catalog.clock_timestamp());
    this_xid:=pg_catalog.pg_current_xact_id()::pg_catalog.xid;
    IF head.account_id IS NULL OR head.head_xmin IS DISTINCT FROM this_xid OR ref_row.ref_xmin IS DISTINCT FROM this_xid
        OR head.pending_id IS DISTINCT FROM NEW.pending_id OR head.pending_candidate_device_id IS DISTINCT FROM NEW.candidate_device_id
        OR head.pending_status IS DISTINCT FROM 'pending' OR head.generation IS DISTINCT FROM ref_row.resulting_generation
        OR head.pending_created_at IS DISTINCT FROM ref_row.begun_at
        OR session_row.session_id IS NULL OR session_row.level IS DISTINCT FROM 'otp_only' OR session_row.revoked_at IS NOT NULL
        OR now_at<session_row.issued_at OR now_at>=session_row.expires_at THEN PERFORM app.guard_fail(); END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_pending_device_session_binding_guard BEFORE INSERT OR UPDATE OR DELETE ON app.account_pending_device_session_bindings FOR EACH ROW EXECUTE FUNCTION app.guard_pending_device_session_binding();
REVOKE ALL ON FUNCTION app.guard_pending_device_session_binding() FROM PUBLIC;
REVOKE ALL ON TABLE app.account_pending_device_session_bindings FROM PUBLIC;
GRANT SELECT,INSERT ON app.account_pending_device_session_bindings TO duetvault_app;

CREATE TABLE app.account_auth_session_device_bindings (
    session_id uuid PRIMARY KEY,
    account_id uuid NOT NULL,
    device_id uuid NOT NULL,
    bound_at timestamptz NOT NULL,
    source_kind text NOT NULL CHECK (source_kind IN ('verified_device_proof','approved_pending')),
    CONSTRAINT fk_session_device_binding_session FOREIGN KEY (account_id,session_id)
        REFERENCES app.account_auth_sessions(account_id,session_id) ON DELETE CASCADE,
    CONSTRAINT fk_session_device_binding_device FOREIGN KEY (account_id,device_id)
        REFERENCES app.account_devices(account_id,device_id) ON DELETE RESTRICT,
    CONSTRAINT ck_session_device_binding_seconds CHECK (extract(epoch FROM bound_at)=floor(extract(epoch FROM bound_at)))
);
CREATE INDEX ix_session_device_binding_device ON app.account_auth_session_device_bindings(account_id,device_id);

-- Registry -> device -> session. The required proof is still an app authority
-- boundary, not a PostgreSQL cryptographic verifier. Approved-pending also
-- has an exact current transaction/database fence; never bind from UUID alone.
CREATE FUNCTION app.guard_auth_session_device_binding() RETURNS trigger LANGUAGE plpgsql SET search_path = '' AS $$
DECLARE head record; session_row record; device_status text; now_at timestamptz;
BEGIN
    IF TG_OP='UPDATE' THEN PERFORM app.guard_fail(); END IF;
    IF TG_OP='DELETE' THEN
        -- Only the existing expired-session retention path may cascade. No
        -- app DELETE privilege on associations; no live/revoked-session rebind.
        IF EXISTS(SELECT 1 FROM app.account_auth_sessions s WHERE s.account_id=OLD.account_id AND s.session_id=OLD.session_id) THEN PERFORM app.guard_fail(); END IF;
        RETURN OLD;
    END IF;
    IF pg_catalog.current_setting('transaction_isolation')<>'read committed' THEN PERFORM app.guard_fail(); END IF;
    SELECT r.*,r.xmin AS head_xmin INTO head FROM app.account_device_registries r WHERE r.account_id=NEW.account_id FOR SHARE;
    SELECT status INTO device_status FROM app.account_devices WHERE account_id=NEW.account_id AND device_id=NEW.device_id FOR SHARE;
    SELECT s.* INTO session_row FROM app.account_auth_sessions s WHERE s.account_id=NEW.account_id AND s.session_id=NEW.session_id FOR UPDATE;
    now_at:=pg_catalog.date_trunc('second',pg_catalog.clock_timestamp());
    IF head.account_id IS NULL OR device_status IS DISTINCT FROM 'active' OR session_row.session_id IS NULL
        OR session_row.level IS DISTINCT FROM 'otp_only' OR session_row.revoked_at IS NOT NULL
        OR now_at<session_row.issued_at OR now_at>=session_row.expires_at THEN PERFORM app.guard_fail(); END IF;
    IF NEW.source_kind='approved_pending' AND (head.head_xmin IS DISTINCT FROM pg_catalog.pg_current_xact_id()::pg_catalog.xid
        OR head.last_operation_kind IS DISTINCT FROM 'enroll' OR head.pending_status IS DISTINCT FROM 'consumed'
        OR head.pending_candidate_device_id IS DISTINCT FROM NEW.device_id OR head.last_operation_target_device_id IS DISTINCT FROM NEW.device_id
        OR NOT EXISTS(SELECT 1 FROM app.account_pending_device_session_bindings b
            WHERE b.account_id=NEW.account_id AND b.pending_id=head.pending_id AND b.session_id=NEW.session_id
                AND b.candidate_device_id=NEW.device_id)) THEN PERFORM app.guard_fail(); END IF;
    NEW.bound_at:=now_at;
    RETURN NEW;
END;
$$;
CREATE TRIGGER trg_auth_session_device_binding_guard BEFORE INSERT OR UPDATE OR DELETE ON app.account_auth_session_device_bindings FOR EACH ROW EXECUTE FUNCTION app.guard_auth_session_device_binding();
REVOKE ALL ON FUNCTION app.guard_auth_session_device_binding() FROM PUBLIC;
REVOKE ALL ON TABLE app.account_auth_session_device_bindings FROM PUBLIC;
GRANT SELECT,INSERT ON app.account_auth_session_device_bindings TO duetvault_app;

-- Do not allow any revocation path to forget the associated sessions. The
-- head lock serializes binding with revocation; deferred invariant validates
-- the final state, including stale, unrevoked expired sessions.
CREATE FUNCTION app.validate_revoked_device_sessions() RETURNS trigger LANGUAGE plpgsql SET search_path = '' AS $$
BEGIN
    IF EXISTS(SELECT 1 FROM app.account_auth_session_device_bindings b JOIN app.account_auth_sessions s USING(account_id,session_id)
        WHERE b.account_id=NEW.account_id AND b.device_id=NEW.device_id AND s.revoked_at IS NULL) THEN PERFORM app.guard_fail(); END IF;
    RETURN NULL;
END;
$$;
CREATE CONSTRAINT TRIGGER trg_revoked_device_sessions AFTER UPDATE ON app.account_devices DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
    WHEN (OLD.status='active' AND NEW.status='revoked') EXECUTE FUNCTION app.validate_revoked_device_sessions();
REVOKE ALL ON FUNCTION app.validate_revoked_device_sessions() FROM PUBLIC;
COMMIT;
