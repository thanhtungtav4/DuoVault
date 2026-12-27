-- DRAFT: first closed sign-in OTP email eligibility projection. No dispatch.
-- Worker reads only eligibility/version, never source tables. No gate/AC.
-- docs/design-notes/postgres-schema-notification-eligibility.md
BEGIN;

-- Exact 0037 prerequisite catalog/ACL snapshot, identical query to the
-- readiness fingerprint at that revision. Confirmed both actual app and owner
-- produce the same digest on the disposable migrated PostgreSQL 17 fixture.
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
        'cb6c4fc9ff074c5559c1b287c4edd749d5d99f75348c9ffd569d2a2dbc8ab0ba' THEN
        RAISE EXCEPTION 'duetvault notification projection preflight failed';
    END IF;
END;
$preflight$;

CREATE TABLE app.notification_eligibility (
    delivery_id uuid NOT NULL,
    eligible boolean NOT NULL,
    version bigint NOT NULL,
    CONSTRAINT pk_notification_eligibility PRIMARY KEY (delivery_id),
    CONSTRAINT fk_notification_eligibility_delivery FOREIGN KEY (delivery_id)
        REFERENCES app.notification_deliveries(delivery_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT ck_notification_eligibility_shape CHECK (
        (eligible AND version = 1) OR (NOT eligible AND version = 2)
    )
);

CREATE INDEX ix_notification_deliveries_otp_email_account
    ON app.notification_deliveries (recipient_account_id, delivery_id)
    WHERE source_kind = 'otp_attempt' AND kind_otp_purpose = 'sign_in'
        AND recipient_kind = 'email_identity' AND context_kind = 'account';

CREATE FUNCTION app.guard_notification_eligibility() RETURNS trigger
    LANGUAGE plpgsql VOLATILE SET search_path = ''
AS $$
DECLARE
    parent_row record;
    source_row record;
    closure_state text;
    current_identity uuid;
    current_xid pg_catalog.xid;
BEGIN
    IF pg_catalog.current_setting('transaction_isolation') <> 'read committed'
        OR TG_OP = 'DELETE' THEN
        PERFORM app.guard_fail();
    ELSIF TG_OP = 'UPDATE' THEN
        -- The row is already locked. Direct app DML and source invalidation
        -- take this same lock order; worker never row-locks the projection.
        IF NEW.delivery_id IS DISTINCT FROM OLD.delivery_id
            OR OLD.eligible IS DISTINCT FROM true
            OR NEW.eligible IS DISTINCT FROM false
            OR NEW.version IS DISTINCT FROM OLD.version + 1 THEN
            PERFORM app.guard_fail();
        END IF;
        PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
            'duetvault:notification-eligibility:' || NEW.delivery_id::text, 0));
    ELSE
        IF NEW.eligible IS DISTINCT FROM true OR NEW.version IS DISTINCT FROM 1 THEN
            PERFORM app.guard_fail();
        END IF;
        current_xid := pg_catalog.pg_current_xact_id()::pg_catalog.xid;
        SELECT d.*, d.xmin AS row_xmin INTO parent_row
            FROM app.notification_deliveries d WHERE d.delivery_id = NEW.delivery_id;
        IF NOT FOUND OR parent_row.row_xmin IS DISTINCT FROM current_xid
            OR parent_row.state_kind IS DISTINCT FROM 'pending'
            OR parent_row.generation IS DISTINCT FROM 1
            OR parent_row.source_kind IS DISTINCT FROM 'otp_attempt'
            OR parent_row.kind_otp_purpose IS DISTINCT FROM 'sign_in'
            OR parent_row.recipient_kind IS DISTINCT FROM 'email_identity'
            OR parent_row.context_kind IS DISTINCT FROM 'account'
            OR parent_row.context_account_id IS DISTINCT FROM parent_row.recipient_account_id
            OR parent_row.recipient_identity_id IS NULL THEN
            PERFORM app.guard_fail();
        END IF;
        -- Both apps and OTP persistence lock the defence/source in the
        -- canonical order (defence, closure, email), not the parent row.
        -- The defence head must be written by this actual burn transaction.
        SELECT h.last_attempt_id, h.last_attempt_outcome, h.last_burn_witness_at,
               h.xmin AS row_xmin INTO source_row
            FROM app.account_otp_defences h
            WHERE h.account_id = parent_row.recipient_account_id FOR SHARE;
        IF NOT FOUND OR source_row.row_xmin IS DISTINCT FROM current_xid
            OR source_row.last_attempt_id IS DISTINCT FROM parent_row.source_operation_id
            OR source_row.last_attempt_outcome IS DISTINCT FROM 'failed'
            OR source_row.last_burn_witness_at IS DISTINCT FROM parent_row.occurred_at THEN
            PERFORM app.guard_fail();
        END IF;
        IF NOT EXISTS (SELECT FROM app.account_otp_defence_refs r
            WHERE r.account_id = parent_row.recipient_account_id
              AND r.identifier = parent_row.source_operation_id
              AND r.identifier_kind = 'attempt' AND r.purpose = 'sign_in')
            OR NOT EXISTS (SELECT FROM app.account_audit_log_entries a
            WHERE a.account_id = parent_row.recipient_account_id
              AND a.source_kind = 'otp_attempt'
              AND a.source_operation_id = parent_row.source_operation_id
              AND a.kind = 'otp_challenge_burned'
              AND a.otp_purpose = 'sign_in'
              AND a.otp_suppressed_burns IS NOT DISTINCT FROM parent_row.kind_otp_suppressed_burns
              AND a.occurred_at = parent_row.occurred_at
              AND a.xmin = current_xid) THEN
            PERFORM app.guard_fail();
        END IF;
        SELECT c.state_kind INTO closure_state FROM app.account_closures c
            WHERE c.account_id = parent_row.recipient_account_id FOR SHARE;
        IF NOT FOUND OR closure_state IS DISTINCT FROM 'active' THEN
            PERFORM app.guard_fail();
        END IF;
        SELECT e.current_identity_id INTO current_identity FROM app.account_email_changes e
            WHERE e.account_id = parent_row.recipient_account_id FOR SHARE;
        IF NOT FOUND OR current_identity IS DISTINCT FROM parent_row.recipient_identity_id THEN
            PERFORM app.guard_fail();
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_notification_eligibility_guard
    BEFORE INSERT OR UPDATE OR DELETE ON app.notification_eligibility
    FOR EACH ROW EXECUTE FUNCTION app.guard_notification_eligibility();

-- Trigger only fires on the two relevant source transitions. It is invoker
-- code and updates solely the projection, in the source transaction. New
-- projections cannot race past the source row locks; old events never re-enable.
CREATE FUNCTION app.invalidate_notification_eligibility() RETURNS trigger
    LANGUAGE plpgsql VOLATILE SET search_path = ''
AS $$
DECLARE
    candidate uuid;
BEGIN
    IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
        PERFORM app.guard_fail();
    END IF;
    FOR candidate IN SELECT p.delivery_id
        FROM app.notification_eligibility p
        JOIN app.notification_deliveries d ON d.delivery_id = p.delivery_id
        WHERE p.eligible AND d.recipient_account_id = NEW.account_id
            AND d.source_kind = 'otp_attempt' AND d.kind_otp_purpose = 'sign_in'
            AND d.recipient_kind = 'email_identity' AND d.context_kind = 'account'
        ORDER BY pg_catalog.hashtextextended(
            'duetvault:notification-eligibility:' || p.delivery_id::text, 0), p.delivery_id
    LOOP
        UPDATE app.notification_eligibility p SET eligible = false, version = p.version + 1
            WHERE p.delivery_id = candidate AND p.eligible;
    END LOOP;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_account_email_invalidate_notification_eligibility
    AFTER UPDATE OF current_identity_id ON app.account_email_changes
    FOR EACH ROW WHEN (OLD.current_identity_id IS DISTINCT FROM NEW.current_identity_id)
    EXECUTE FUNCTION app.invalidate_notification_eligibility();
CREATE TRIGGER trg_account_closure_invalidate_notification_eligibility
    AFTER UPDATE OF state_kind ON app.account_closures
    FOR EACH ROW WHEN (OLD.state_kind = 'active' AND NEW.state_kind <> 'active')
    EXECUTE FUNCTION app.invalidate_notification_eligibility();

REVOKE ALL ON FUNCTION app.guard_notification_eligibility() FROM PUBLIC;
REVOKE ALL ON FUNCTION app.invalidate_notification_eligibility() FROM PUBLIC;
REVOKE ALL ON app.notification_eligibility FROM PUBLIC;
GRANT SELECT, INSERT ON app.notification_eligibility TO duetvault_app;
GRANT UPDATE (eligible, version) ON app.notification_eligibility TO duetvault_app;
GRANT SELECT ON app.notification_eligibility TO duetvault_worker;

COMMIT;
