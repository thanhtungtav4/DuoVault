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
        'a2b72824b32effa245d0474a6ed2d3313772cec7a50f4d8c50512bfc72b6f120' THEN
        RAISE EXCEPTION 'duetvault delete-mode fixture preflight failed';
    END IF;
END;
$preflight$;

-- New immutable paired sensitive account/Space target and old/new mode are
-- derived by the actual transition trigger, never asserted by a caller.
ALTER TABLE app.space_fixture_lifecycle_refs DROP CONSTRAINT space_fixture_lifecycle_refs_kind_check, DROP CONSTRAINT space_fixture_lifecycle_refs_check;
ALTER TABLE app.space_fixture_lifecycle_refs ADD CONSTRAINT ck_fixture_lifecycle_ref_kind_0055 CHECK(kind IN('request_delete','recover','observe_time','confirm_provider_deletion','observe_space_expiry','set_cloud_lock','clear_cloud_lock','change_delete_mode')),
ADD CONSTRAINT ck_fixture_lifecycle_ref_actor_0055 CHECK((actor_account_id IS NOT NULL)=(kind IN('request_delete','recover','change_delete_mode')));
CREATE TABLE app.space_fixture_delete_mode_refs(
    account_id uuid NOT NULL REFERENCES app.accounts(account_id),
    operation_id uuid NOT NULL,
    space_id uuid NOT NULL REFERENCES app.spaces(space_id),
    old_mode text NOT NULL CHECK(old_mode IN('immediate','recovery_24h')),
    new_mode text NOT NULL CHECK(new_mode IN('immediate','recovery_24h')),
    lifecycle_generation bigint NOT NULL,
    recorded_at timestamptz NOT NULL,
    source_txid xid8 NOT NULL,
    PRIMARY KEY(account_id,operation_id),
    UNIQUE(space_id,operation_id),
    CHECK(old_mode<>new_mode),
    FOREIGN KEY(account_id,operation_id) REFERENCES app.account_operation_ledger_entries(account_id,operation_id) DEFERRABLE INITIALLY DEFERRED,
    FOREIGN KEY(space_id,operation_id) REFERENCES app.space_operation_ledger_entries(space_id,operation_id) DEFERRABLE INITIALLY DEFERRED
);
CREATE FUNCTION app.guard_fixture_delete_mode_ref() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
BEGIN
 IF TG_OP<>'INSERT' OR pg_trigger_depth()<>2 OR NEW.source_txid<>pg_current_xact_id() OR NOT EXISTS(
 SELECT 1 FROM app.space_lifecycles l WHERE l.space_id=NEW.space_id AND l.owner_account_id=NEW.account_id
 AND l.last_operation_actor_account_id=NEW.account_id AND l.last_operation_id=NEW.operation_id AND l.last_operation_kind='change_delete_mode'
 AND l.last_operation_outcome='applied' AND l.delete_mode=NEW.new_mode AND l.last_param_delete_mode=NEW.new_mode AND l.generation=NEW.lifecycle_generation AND l.last_event_at=NEW.recorded_at
 ) THEN PERFORM app.guard_fail(); END IF; RETURN NEW;
END; $$;
CREATE TRIGGER trg_fixture_delete_mode_ref_guard BEFORE INSERT OR UPDATE OR DELETE ON app.space_fixture_delete_mode_refs FOR EACH ROW EXECUTE FUNCTION app.guard_fixture_delete_mode_ref();
CREATE FUNCTION app.record_fixture_delete_mode_ref() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
BEGIN
 IF NEW.last_operation_kind IS DISTINCT FROM 'change_delete_mode' OR NEW.last_operation_outcome IS DISTINCT FROM 'applied' OR NEW.delete_mode=OLD.delete_mode OR NEW.policy_version<>OLD.policy_version+1 OR NEW.generation<>OLD.generation+1 THEN PERFORM app.guard_fail(); END IF;
 INSERT INTO app.space_fixture_delete_mode_refs(account_id,operation_id,space_id,old_mode,new_mode,lifecycle_generation,recorded_at,source_txid)
 VALUES(NEW.owner_account_id,NEW.last_operation_id,NEW.space_id,OLD.delete_mode,NEW.delete_mode,NEW.generation,NEW.last_event_at,pg_current_xact_id()); RETURN NULL;
END; $$;
CREATE TRIGGER trg_fixture_delete_mode_ref_source AFTER UPDATE ON app.space_lifecycles FOR EACH ROW WHEN(NEW.delete_mode IS DISTINCT FROM OLD.delete_mode) EXECUTE FUNCTION app.record_fixture_delete_mode_ref();
CREATE FUNCTION app.validate_fixture_delete_mode_ref() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM app.account_operation_ledger_entries a JOIN app.space_operation_ledger_entries s ON s.space_id=NEW.space_id AND s.operation_id=a.operation_id
 JOIN app.space_fixture_lifecycle_refs r ON r.space_id=s.space_id AND r.operation_id=s.operation_id
 WHERE a.account_id=NEW.account_id AND a.operation_id=NEW.operation_id AND a.family='sensitive' AND a.kind='change_space_configuration' AND a.outcome='applied' AND a.resulting_generation IS NULL
 AND s.family='lifecycle' AND s.kind='change_delete_mode' AND s.outcome='applied' AND s.resulting_generation=NEW.lifecycle_generation AND s.fingerprint=a.fingerprint AND s.recorded_at=NEW.recorded_at AND a.recorded_at=NEW.recorded_at AND r.actor_account_id=NEW.account_id AND r.kind='change_delete_mode')
 OR NOT EXISTS(SELECT 1 FROM app.space_audit_log_entries a WHERE a.space_id=NEW.space_id AND a.source_operation_id=NEW.operation_id AND a.source_kind='lifecycle' AND a.kind='delete_mode_changed' AND a.actor_kind='account' AND a.actor_account_id=NEW.account_id AND a.occurred_at=NEW.recorded_at)
 THEN PERFORM app.guard_fail(); END IF; RETURN NULL;
END; $$;
CREATE CONSTRAINT TRIGGER trg_fixture_delete_mode_ref_valid AFTER INSERT ON app.space_fixture_delete_mode_refs DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION app.validate_fixture_delete_mode_ref();
REVOKE ALL ON TABLE app.space_fixture_delete_mode_refs FROM PUBLIC;
GRANT SELECT,INSERT ON app.space_fixture_delete_mode_refs TO duetvault_app;
REVOKE ALL ON FUNCTION app.guard_fixture_delete_mode_ref(),app.record_fixture_delete_mode_ref(),app.validate_fixture_delete_mode_ref() FROM PUBLIC;

CREATE OR REPLACE FUNCTION app.guard_space_fixture_lifecycle_refs() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
BEGIN
    IF TG_OP<>'INSERT' OR NOT EXISTS(
        SELECT 1 FROM app.space_operation_ledger_entries e JOIN app.space_lifecycles l USING(space_id)
        WHERE e.space_id=NEW.space_id AND e.operation_id=NEW.operation_id AND e.family='lifecycle'
          AND e.kind=NEW.kind AND e.outcome='applied' AND e.resulting_generation=l.generation
          AND (NEW.actor_account_id IS NULL OR (l.last_operation_id=NEW.operation_id AND l.last_operation_actor_account_id=NEW.actor_account_id))
          AND (NEW.kind<>'change_delete_mode' OR (l.last_operation_kind=NEW.kind AND l.last_operation_id=NEW.operation_id AND l.last_operation_actor_account_id=l.owner_account_id AND l.last_param_delete_mode=l.delete_mode AND EXISTS(SELECT 1 FROM app.space_fixture_delete_mode_refs d WHERE d.space_id=NEW.space_id AND d.operation_id=NEW.operation_id AND d.account_id=NEW.actor_account_id AND d.source_txid=pg_current_xact_id())))
          AND (NEW.kind NOT IN('set_cloud_lock','clear_cloud_lock') OR (l.last_operation_id=NEW.operation_id AND l.last_operation_kind=NEW.kind AND l.last_operation_actor_account_id IS NULL AND e.recorded_at=l.last_event_at AND l.last_param_cloud_policy_state=CASE NEW.kind WHEN 'set_cloud_lock' THEN 'locked' ELSE 'restored' END AND l.cloud_quota_policy_lock=(NEW.kind='set_cloud_lock')))
    ) THEN PERFORM app.guard_fail(); END IF;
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
                OR (d.subkind='delete_mode_changed' AND d.notify_target='member' AND EXISTS(SELECT 1 FROM app.space_fixture_delete_mode_refs f WHERE f.space_id=s.space_id AND f.operation_id=d.source_operation_id AND f.account_id=s.owner_account_id))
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
            (d.source_kind='lifecycle' AND d.subkind IN('delete_requested','delete_mode_changed','space_recovered','provider_deletion_started','provider_deletion_progress','provider_deletion_failed','member_departed','transfer_requested','transfer_cancelled','transfer_copy_started','space_expired_access_ceased','cloud_lock_set','cloud_lock_cleared','transfer_committed','over_limit_started','source_deletion_confirmed')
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
