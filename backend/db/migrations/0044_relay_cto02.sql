-- CTO-RELAY-02: fixed upload and wire/request budgets.
-- docs/design-notes/postgres-schema-relay-cto02.md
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
        'a360a0669239adb64da06f62bff15225fbbd993b51f747a2e0bdf105735a1fa9' THEN
        RAISE EXCEPTION 'duetvault relay CTO-02 preflight failed';
    END IF;
END;
$preflight$;

-- Metadata-only provenance for already persisted 0043 rows. Existing
-- historical expired rows stay terminal; new rows must use the 24h rule.
-- No data rewrite, no reset, no runtime bypass and no change to old hashes.
ALTER TABLE app.account_vault_transfers ADD COLUMN legacy_upload_expiry boolean NOT NULL DEFAULT true;
ALTER TABLE app.account_vault_transfers ALTER COLUMN legacy_upload_expiry SET DEFAULT false;
ALTER TABLE app.account_vault_transfers DROP CONSTRAINT ck_account_vault_transfers_deadlines;
ALTER TABLE app.account_vault_transfers ADD CONSTRAINT ck_account_vault_transfers_deadlines CHECK (
        ((
            created_at <= last_event_at
            AND EXTRACT(EPOCH FROM pairing_deadline)
                - EXTRACT(EPOCH FROM created_at)
                = pairing_ttl_secs
            AND ((channel = 'realtime_relay'
                    AND relay_deadline IS NOT NULL
                    AND EXTRACT(EPOCH FROM relay_deadline)
                        - EXTRACT(EPOCH FROM created_at)
                        = relay_session_ttl_secs)
                OR (channel <> 'realtime_relay'
                    AND relay_deadline IS NULL))
            AND ((channel = 'store_and_forward'
                    AND ((stored_at IS NULL
                            AND retention_deadline IS NULL)
                        OR (stored_at IS NOT NULL
                            AND retention_deadline IS NOT NULL
                            AND stored_at >= created_at
                            AND stored_at <= last_event_at
                            AND stored_at < created_at + interval '86400 seconds'
                            AND EXTRACT(
                                    EPOCH FROM retention_deadline)
                                - EXTRACT(EPOCH FROM stored_at)
                                = store_forward_retention_secs)))
                OR (channel <> 'store_and_forward'
                    AND stored_at IS NULL
                    AND retention_deadline IS NULL))
            AND (stored_at IS NOT NULL
                OR NOT (phase IN ('stored_on_relay', 'receiving')
                    OR (channel = 'store_and_forward'
                        AND phase IN (
                            'received_verified',
                            'promote_pending', 'completed'))
                    OR (channel = 'store_and_forward'
                        AND received_bytes > 0)))
            AND (phase NOT IN ('paired', 'transferring')
                OR stored_at IS NULL)
        ) IS TRUE)
    );
ALTER TABLE app.account_vault_transfers DROP CONSTRAINT ck_account_vault_transfers_clock;
ALTER TABLE app.account_vault_transfers ADD CONSTRAINT ck_account_vault_transfers_clock CHECK (
        ((
            CASE phase
            WHEN 'paired' THEN last_event_at < pairing_deadline
            WHEN 'transferring' THEN
                (channel = 'realtime_relay'
                    AND relay_deadline IS NOT NULL
                    AND last_event_at < relay_deadline)
                OR (channel = 'local' AND last_event_at < pairing_deadline)
                OR (channel = 'store_and_forward'
                    AND last_event_at < created_at + interval '86400 seconds')
            WHEN 'stored_on_relay' THEN
                retention_deadline IS NOT NULL
                AND last_event_at < retention_deadline
            WHEN 'receiving' THEN
                retention_deadline IS NOT NULL
                AND last_event_at < retention_deadline
            WHEN 'received_verified' THEN
                (received_deadline IS NOT NULL
                    AND last_event_at < received_deadline)
                OR (relay_cleanup = 'confirmed'
                    AND last_operation_kind
                        = 'confirm_relay_cleanup')
            WHEN 'promote_pending' THEN
                (received_deadline IS NOT NULL
                    AND last_event_at <= received_deadline)
                OR (relay_cleanup = 'confirmed'
                    AND last_operation_kind
                        = 'confirm_relay_cleanup')
            WHEN 'expired' THEN
                (promote_initiated_at IS NOT NULL
                    AND received_deadline IS NOT NULL
                    AND last_event_at > received_deadline)
                OR (promote_initiated_at IS NULL
                    AND received_verified_at IS NOT NULL
                    AND received_deadline IS NOT NULL
                    AND last_event_at >= received_deadline)
                OR (received_verified_at IS NULL
                    AND stored_at IS NOT NULL
                    AND retention_deadline IS NOT NULL
                    AND last_event_at >= retention_deadline)
                OR (received_verified_at IS NULL
                    AND stored_at IS NULL
                    AND channel = 'realtime_relay'
                    AND (sent_bytes > 0 OR generation >= 3)
                    AND relay_deadline IS NOT NULL
                    AND last_event_at >= relay_deadline)
                OR (received_verified_at IS NULL
                    AND stored_at IS NULL
                    AND channel = 'store_and_forward'
                    AND NOT legacy_upload_expiry
                    AND (sent_bytes > 0 OR generation >= 3)
                    AND last_event_at >= created_at + interval '86400 seconds')
                OR (received_verified_at IS NULL
                    AND stored_at IS NULL
                    AND NOT (channel = 'realtime_relay'
                        AND (sent_bytes > 0 OR generation >= 3))
                    AND NOT (channel = 'store_and_forward'
                        AND NOT legacy_upload_expiry
                        AND (sent_bytes > 0 OR generation >= 3))
                    AND last_event_at >= pairing_deadline)
            ELSE phase IN (
                'completed', 'cancelled', 'invalidated', 'failed'
            )
            END
        ) IS TRUE)
    );

-- No implicit owner configuration; missing metadata reservation fails closed.
-- Existing immutable layout/allowance rows stay intact.
ALTER TABLE app.relay_upload_layout_limits ADD COLUMN egress_request_metadata_bytes bigint CHECK (egress_request_metadata_bytes > 0);
ALTER TABLE app.relay_upload_packages ADD COLUMN egress_request_metadata_bytes bigint CHECK (egress_request_metadata_bytes > 0);

CREATE OR REPLACE FUNCTION app.guard_account_vault_transfers()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    account_found uuid;
    registry_primary uuid;
    destination_status text;
    active_count bigint;
    cleanup_on_end text;
    cleanup_same boolean;
    progress_same boolean;
    stored_same boolean;
    received_same boolean;
    promote_same boolean;
    branch_ok boolean;
BEGIN
    IF TG_OP = 'DELETE' THEN
        PERFORM app.guard_fail();
    ELSIF TG_OP = 'INSERT' THEN
        -- Genesis only: generation 1, paired, cleanup not
        -- required, zero progress, every stored, received and
        -- promote axis null, created equal to the last event
        -- instant inside the database clock window, the create
        -- kind with the source as actor and no method, reason
        -- or cause axis. The accounts row is read under a share
        -- lock and only its presence is demanded: no created
        -- instant equality and no account creation bundle, so an
        -- account that predates this slice gains its first
        -- transfer at its first pairing, and a missing transfer
        -- row stays unknown. The registry head is read under a
        -- share lock before its entries: the source must be the
        -- current primary and both devices active. The
        -- operation identifier must be fresh against both the
        -- operation references and the shared operation ledger.
        -- This guard alone does not prove the grant, the
        -- pairing assertion or the absence of another active
        -- transfer beyond the partial unique index: that is the
        -- caller's side under the ledger head lock.
        SELECT account_id INTO account_found
        FROM app.accounts
        WHERE account_id = NEW.account_id
        FOR SHARE;
        SELECT primary_device_id INTO registry_primary
        FROM app.account_device_registries
        WHERE account_id = NEW.account_id
        FOR SHARE;
        PERFORM 1
        FROM app.account_devices
        WHERE account_id = NEW.account_id
            AND device_id IN (
                NEW.source_device_id, NEW.destination_device_id)
            AND status = 'active'
        ORDER BY device_id
        FOR SHARE;
        GET DIAGNOSTICS active_count = ROW_COUNT;
        IF account_found IS NULL
            OR registry_primary IS DISTINCT FROM
                NEW.source_device_id
            OR active_count <> 2
            OR NEW.generation <> 1
            OR NEW.phase <> 'paired'
            OR NEW.relay_cleanup <> 'not_required'
            OR NEW.sent_bytes <> 0
            OR NEW.received_bytes <> 0
            OR num_nonnulls(
                NEW.stored_at,
                NEW.retention_deadline,
                NEW.received_verified_at,
                NEW.received_deadline,
                NEW.promote_initiated_at,
                NEW.promote_effective_at,
                NEW.promote_effectuated_at,
                NEW.last_operation_method,
                NEW.last_operation_reason,
                NEW.last_operation_cause
            ) <> 0
            OR NEW.legacy_upload_expiry
            OR NEW.last_operation_kind <> 'create'
            OR NEW.last_operation_actor_device_id
                IS DISTINCT FROM NEW.source_device_id
            OR NEW.created_at <> NEW.last_event_at
            OR NEW.last_event_at
                > clock_timestamp() + interval '60 seconds'
            OR NEW.last_event_at
                < clock_timestamp() - interval '300 seconds'
            OR EXISTS (
                SELECT 1
                FROM app.account_vault_transfer_operations
                WHERE account_id = NEW.account_id
                    AND operation_id = NEW.last_operation_id)
            OR EXISTS (
                SELECT 1
                FROM app.account_operation_ledger_entries
                WHERE account_id = NEW.account_id
                    AND operation_id = NEW.last_operation_id)
        THEN
            PERFORM app.guard_fail();
        END IF;
    ELSE
        -- CAS step common to every transition: the generation
        -- advances exactly one step, every immutable axis is
        -- exact, the event instant never moves backwards and
        -- stays inside the database clock window, keeping the
        -- same instant as the previous event allowed on every
        -- transition, as in the domain monotonic clock, and the
        -- operation identifier is fresh against both namespaces
        -- and is never the create kind again. An exact retry, an
        -- equal progress report, a repeated cleanup confirmation
        -- and an observation before expiry are no-write outcomes
        -- on the caller's side and never reach this update, so a
        -- replayed write fails here or on the transition below.
        IF NEW.generation <> OLD.generation + 1
            OR NEW.account_id <> OLD.account_id
            OR NEW.transfer_id <> OLD.transfer_id
            OR NEW.source_device_id <> OLD.source_device_id
            OR NEW.destination_device_id
                <> OLD.destination_device_id
            OR NEW.channel <> OLD.channel
            OR NEW.vault_snapshot_id <> OLD.vault_snapshot_id
            OR NEW.total_bytes <> OLD.total_bytes
            OR NEW.declared_vault_ciphertext_bytes
                <> OLD.declared_vault_ciphertext_bytes
            OR NEW.manifest_digest <> OLD.manifest_digest
            OR NEW.relay_consent <> OLD.relay_consent
            OR NEW.cellular_allowed <> OLD.cellular_allowed
            OR NEW.method <> OLD.method
            OR NEW.pairing_ttl_secs <> OLD.pairing_ttl_secs
            OR NEW.relay_session_ttl_secs
                <> OLD.relay_session_ttl_secs
            OR NEW.store_forward_retention_secs
                <> OLD.store_forward_retention_secs
            OR NEW.received_verified_ttl_secs
                <> OLD.received_verified_ttl_secs
            OR NEW.promote_cancellation_window_secs
                <> OLD.promote_cancellation_window_secs
            OR NEW.legacy_upload_expiry IS DISTINCT FROM OLD.legacy_upload_expiry
            OR NEW.created_at <> OLD.created_at
            OR NEW.pairing_deadline <> OLD.pairing_deadline
            OR NEW.relay_deadline IS DISTINCT FROM
                OLD.relay_deadline
            OR NEW.last_event_at < OLD.last_event_at
            OR NEW.last_event_at
                > clock_timestamp() + interval '60 seconds'
            OR NEW.last_event_at
                < clock_timestamp() - interval '300 seconds'
            OR NEW.last_operation_id = OLD.last_operation_id
            OR NEW.last_operation_kind = 'create'
            OR EXISTS (
                SELECT 1
                FROM app.account_vault_transfer_operations
                WHERE account_id = NEW.account_id
                    AND operation_id = NEW.last_operation_id)
            OR EXISTS (
                SELECT 1
                FROM app.account_operation_ledger_entries
                WHERE account_id = NEW.account_id
                    AND operation_id = NEW.last_operation_id)
        THEN
            PERFORM app.guard_fail();
        END IF;
        -- The registry and destination reads of the complete
        -- and invalidate transitions, under a share lock on the
        -- rows the same bundle has just written: complete
        -- demands the pointer already on the destination and
        -- the destination active, invalidate demands the
        -- destination entry revoked. Trust, restriction and
        -- assertion genuineness stay the caller's side.
        IF NEW.last_operation_kind = 'complete_promotion' THEN
            SELECT primary_device_id INTO registry_primary
            FROM app.account_device_registries
            WHERE account_id = NEW.account_id
            FOR SHARE;
            SELECT status INTO destination_status
            FROM app.account_devices
            WHERE account_id = NEW.account_id
                AND device_id = NEW.destination_device_id
            FOR SHARE;
            IF registry_primary IS DISTINCT FROM
                    NEW.destination_device_id
                OR destination_status IS DISTINCT FROM 'active'
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSIF NEW.last_operation_kind
                = 'invalidate_destination_revoked' THEN
            SELECT status INTO destination_status
            FROM app.account_devices
            WHERE account_id = NEW.account_id
                AND device_id = NEW.destination_device_id
            FOR SHARE;
            IF destination_status IS DISTINCT FROM 'revoked' THEN
                PERFORM app.guard_fail();
            END IF;
        END IF;
        -- The shared ending cleanup rule and the exact-keep
        -- axis groups every transition pins beside the axes it
        -- names.
        cleanup_on_end := CASE
            WHEN OLD.relay_cleanup = 'not_required'
                AND OLD.channel IN (
                    'realtime_relay', 'store_and_forward')
                AND (OLD.sent_bytes > 0
                    OR OLD.stored_at IS NOT NULL)
            THEN 'pending'
            ELSE OLD.relay_cleanup
            END;
        cleanup_same := NEW.relay_cleanup = OLD.relay_cleanup;
        progress_same := NEW.sent_bytes = OLD.sent_bytes
            AND NEW.received_bytes = OLD.received_bytes;
        stored_same := NEW.stored_at IS NOT DISTINCT FROM
                OLD.stored_at
            AND NEW.retention_deadline IS NOT DISTINCT FROM
                OLD.retention_deadline;
        received_same := NEW.received_verified_at
                IS NOT DISTINCT FROM OLD.received_verified_at
            AND NEW.received_deadline IS NOT DISTINCT FROM
                OLD.received_deadline;
        promote_same := NEW.promote_initiated_at
                IS NOT DISTINCT FROM OLD.promote_initiated_at
            AND NEW.promote_effective_at IS NOT DISTINCT FROM
                OLD.promote_effective_at
            AND NEW.promote_effectuated_at IS NOT DISTINCT FROM
                OLD.promote_effectuated_at;
        branch_ok := CASE NEW.last_operation_kind
            WHEN 'begin_transfer' THEN
                OLD.phase = 'paired'
                AND NEW.phase = 'transferring'
                AND NEW.last_operation_actor_device_id
                    = NEW.source_device_id
                AND NEW.last_event_at < NEW.pairing_deadline
                AND (NEW.channel <> 'store_and_forward'
                    OR (clock_timestamp() < NEW.pairing_deadline
                        AND clock_timestamp() >= OLD.last_event_at))
                AND cleanup_same AND progress_same
                AND stored_same AND received_same AND promote_same
            WHEN 'report_progress' THEN
                ((OLD.phase = 'transferring'
                        AND NEW.phase = 'transferring'
                        AND NEW.last_operation_actor_device_id
                            = NEW.source_device_id
                        AND NEW.sent_bytes > OLD.sent_bytes
                        AND NEW.received_bytes = OLD.received_bytes
                        AND ((NEW.channel = 'realtime_relay'
                                AND NEW.last_event_at
                                    < NEW.relay_deadline)
                            OR (NEW.channel = 'local'
                                AND NEW.last_event_at < NEW.pairing_deadline)
                            OR (NEW.channel = 'store_and_forward'
                                AND NEW.last_event_at < NEW.created_at + interval '86400 seconds'
                                AND clock_timestamp() < NEW.created_at + interval '86400 seconds'
                                AND clock_timestamp() >= OLD.last_event_at)))
                    OR (OLD.phase = 'receiving'
                        AND NEW.phase = 'receiving'
                        AND NEW.last_operation_actor_device_id
                            = NEW.destination_device_id
                        AND NEW.received_bytes > OLD.received_bytes
                        AND NEW.sent_bytes = OLD.sent_bytes
                        AND NEW.last_event_at
                            < OLD.retention_deadline))
                AND cleanup_same AND stored_same
                AND received_same AND promote_same
            WHEN 'mark_stored' THEN
                NEW.channel = 'store_and_forward'
                AND OLD.phase = 'transferring'
                AND NEW.phase = 'stored_on_relay'
                AND NEW.last_operation_actor_device_id
                    = NEW.source_device_id
                AND OLD.sent_bytes = OLD.total_bytes
                AND NEW.last_event_at < NEW.created_at + interval '86400 seconds'
                AND clock_timestamp() < NEW.created_at + interval '86400 seconds'
                AND clock_timestamp() >= OLD.last_event_at
                AND NEW.stored_at = NEW.last_event_at
                AND EXTRACT(EPOCH FROM NEW.retention_deadline)
                    - EXTRACT(EPOCH FROM NEW.stored_at)
                    = NEW.store_forward_retention_secs
                AND cleanup_same AND progress_same
                AND received_same AND promote_same
            WHEN 'begin_receipt' THEN
                OLD.phase = 'stored_on_relay'
                AND NEW.phase = 'receiving'
                AND NEW.last_operation_actor_device_id
                    = NEW.destination_device_id
                AND NEW.received_bytes = 0
                AND NEW.sent_bytes = OLD.sent_bytes
                AND NEW.last_event_at < OLD.retention_deadline
                AND cleanup_same AND stored_same
                AND received_same AND promote_same
            WHEN 'confirm_receipt' THEN
                NEW.last_operation_actor_device_id
                    = NEW.destination_device_id
                AND NEW.phase = 'received_verified'
                AND NEW.received_bytes = NEW.total_bytes
                AND NEW.sent_bytes = OLD.sent_bytes
                AND NEW.received_verified_at = NEW.last_event_at
                AND EXTRACT(EPOCH FROM NEW.received_deadline)
                    - EXTRACT(EPOCH FROM NEW.received_verified_at)
                    = NEW.received_verified_ttl_secs
                AND ((NEW.channel IN ('local', 'realtime_relay')
                        AND OLD.phase = 'transferring'
                        AND OLD.sent_bytes = OLD.total_bytes
                        AND ((NEW.channel = 'local'
                                AND NEW.last_event_at
                                    < NEW.pairing_deadline)
                            OR (NEW.channel = 'realtime_relay'
                                AND NEW.last_event_at
                                    < NEW.relay_deadline))
                        AND cleanup_same)
                    OR (NEW.channel = 'store_and_forward'
                        AND OLD.phase = 'receiving'
                        AND OLD.received_bytes = OLD.total_bytes
                        AND NEW.last_event_at
                            < OLD.retention_deadline
                        AND NEW.relay_cleanup = 'pending'))
                AND stored_same AND promote_same
            WHEN 'initiate_promotion' THEN
                OLD.phase = 'received_verified'
                AND NEW.phase = 'promote_pending'
                AND NEW.last_operation_actor_device_id
                    = NEW.destination_device_id
                AND NEW.promote_initiated_at = NEW.last_event_at
                AND NEW.promote_effective_at
                    <= OLD.received_deadline
                AND EXTRACT(EPOCH FROM NEW.promote_effective_at)
                    - EXTRACT(EPOCH FROM NEW.promote_initiated_at)
                    = NEW.promote_cancellation_window_secs
                AND NEW.promote_effectuated_at IS NULL
                AND cleanup_same AND progress_same
                AND stored_same AND received_same
            WHEN 'effectuate_promotion' THEN
                OLD.phase = 'promote_pending'
                AND NEW.phase = 'promote_pending'
                AND (NEW.last_operation_actor_device_id IS NULL
                    OR NEW.last_operation_actor_device_id
                        = NEW.destination_device_id)
                AND OLD.promote_effectuated_at IS NULL
                AND NEW.promote_effectuated_at = NEW.last_event_at
                AND OLD.promote_effective_at <= NEW.last_event_at
                AND NEW.last_event_at <= OLD.received_deadline
                AND NEW.promote_initiated_at
                    IS NOT DISTINCT FROM OLD.promote_initiated_at
                AND NEW.promote_effective_at
                    IS NOT DISTINCT FROM OLD.promote_effective_at
                AND cleanup_same AND progress_same
                AND stored_same AND received_same
            WHEN 'complete_promotion' THEN
                OLD.phase = 'promote_pending'
                AND OLD.promote_effectuated_at IS NOT NULL
                AND NEW.phase = 'completed'
                AND (NEW.last_operation_actor_device_id IS NULL
                    OR NEW.last_operation_actor_device_id
                        = NEW.destination_device_id)
                AND ((NEW.channel = 'realtime_relay'
                        AND NEW.relay_cleanup = 'pending')
                    OR (NEW.channel <> 'realtime_relay'
                        AND cleanup_same))
                AND progress_same AND stored_same
                AND received_same AND promote_same
            WHEN 'cancel' THEN
                OLD.phase IN (
                    'paired', 'transferring', 'stored_on_relay',
                    'receiving', 'received_verified',
                    'promote_pending')
                AND OLD.promote_effectuated_at IS NULL
                AND NEW.phase = 'cancelled'
                AND NEW.last_operation_actor_device_id IS NOT NULL
                AND (NEW.last_operation_actor_device_id
                        = NEW.source_device_id
                    OR NEW.last_operation_actor_device_id
                        = NEW.destination_device_id
                    OR OLD.received_verified_at IS NOT NULL)
                AND NEW.relay_cleanup = cleanup_on_end
                AND progress_same AND stored_same
                AND received_same AND promote_same
            WHEN 'fail' THEN
                OLD.phase IN (
                    'paired', 'transferring', 'stored_on_relay',
                    'receiving')
                AND NEW.phase = 'failed'
                AND (NEW.last_operation_actor_device_id IS NULL
                    OR NEW.last_operation_actor_device_id
                        = NEW.source_device_id
                    OR NEW.last_operation_actor_device_id
                        = NEW.destination_device_id)
                AND NEW.relay_cleanup = cleanup_on_end
                AND progress_same AND stored_same
                AND received_same AND promote_same
            WHEN 'invalidate_destination_revoked' THEN
                OLD.phase IN (
                    'paired', 'transferring', 'stored_on_relay',
                    'receiving', 'received_verified',
                    'promote_pending')
                AND NEW.phase = 'invalidated'
                AND (NEW.last_operation_actor_device_id IS NULL
                    OR NEW.last_operation_actor_device_id
                        = NEW.source_device_id
                    OR NEW.last_operation_actor_device_id
                        = NEW.destination_device_id)
                AND NEW.relay_cleanup = cleanup_on_end
                AND progress_same AND stored_same
                AND received_same AND promote_same
            WHEN 'observe_time' THEN
                NEW.phase = 'expired'
                AND (NEW.last_operation_actor_device_id IS NULL
                    OR NEW.last_operation_actor_device_id
                        = NEW.source_device_id
                    OR NEW.last_operation_actor_device_id
                        = NEW.destination_device_id)
                AND ((OLD.phase = 'paired'
                        AND NEW.last_event_at
                            >= OLD.pairing_deadline
                        AND (OLD.channel <> 'store_and_forward'
                            OR clock_timestamp() >= OLD.pairing_deadline))
                    OR (OLD.phase = 'transferring'
                        AND ((OLD.channel = 'realtime_relay'
                                AND NEW.last_event_at
                                    >= OLD.relay_deadline)
                            OR (OLD.channel = 'local'
                                AND NEW.last_event_at >= OLD.pairing_deadline)
                            OR (OLD.channel = 'store_and_forward'
                                AND NEW.last_event_at >= OLD.created_at + interval '86400 seconds'
                                AND clock_timestamp() >= OLD.created_at + interval '86400 seconds')))
                    OR (OLD.phase IN (
                            'stored_on_relay', 'receiving')
                        AND NEW.last_event_at
                            >= OLD.retention_deadline)
                    OR (OLD.phase = 'received_verified'
                        AND NEW.last_event_at
                            >= OLD.received_deadline)
                    OR (OLD.phase = 'promote_pending'
                        AND OLD.promote_effectuated_at IS NULL
                        AND NEW.last_event_at
                            > OLD.received_deadline))
                AND NEW.relay_cleanup = cleanup_on_end
                AND progress_same AND stored_same
                AND received_same AND promote_same
            ELSE NEW.last_operation_kind
                    = 'confirm_relay_cleanup'
                AND NEW.phase = OLD.phase
                AND OLD.phase IN (
                    'received_verified', 'promote_pending',
                    'completed', 'cancelled', 'expired',
                    'invalidated', 'failed')
                AND OLD.relay_cleanup = 'pending'
                AND NEW.relay_cleanup = 'confirmed'
                AND (NEW.last_operation_actor_device_id IS NULL
                    OR NEW.last_operation_actor_device_id
                        = NEW.source_device_id
                    OR NEW.last_operation_actor_device_id
                        = NEW.destination_device_id)
                AND progress_same AND stored_same
                AND received_same AND promote_same
            END;
        IF NOT COALESCE(branch_ok, FALSE) THEN
            PERFORM app.guard_fail();
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION app.guard_account_relay_admissions()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    result_row app.account_relay_admissions%ROWTYPE;
    transfer_channel text;
    transfer_phase text;
    transfer_created_at timestamptz;
    transfer_pairing_deadline timestamptz;
    transfer_last_event_at timestamptz;
    observed_now timestamptz;
    head_found uuid;
    head_last_observed_at timestamptz;
    head_holder uuid;
    latest_recorded_admitted_at timestamptz;
    in_window bigint;
BEGIN
    result_row := NEW;
    IF TG_OP = 'DELETE' THEN
        result_row := OLD;
        PERFORM app.guard_fail();
    ELSIF TG_OP = 'UPDATE' THEN
        PERFORM app.guard_fail();
    ELSE
        -- The caller's bundle locks the transfer row in the
        -- vault transfer phase before this record; the share
        -- lock here pins the row the channel, phase and
        -- deadline axes are read from. The head lock after it
        -- is the serialization point of admission: a missing
        -- head fails closed, never a zero admission state the
        -- count could start from.
        SELECT channel, phase, created_at, pairing_deadline, last_event_at
            INTO transfer_channel, transfer_phase,
                transfer_created_at, transfer_pairing_deadline, transfer_last_event_at
        FROM app.account_vault_transfers
        WHERE account_id = NEW.account_id
            AND transfer_id = NEW.transfer_id
        FOR SHARE;
        SELECT account_id, last_observed_at,
                active_store_forward_transfer_id
            INTO head_found, head_last_observed_at, head_holder
        FROM app.account_relay_admission_ledgers
        WHERE account_id = NEW.account_id
        FOR UPDATE;
        -- The latest admitted instant of every existing record
        -- of the account, either channel, read under the head
        -- lock above so it also sees records this same
        -- transaction has already written before any head CAS
        -- advanced the last observed instant. The admitted
        -- instant may never step behind it: admitted instants
        -- stay monotonic non-decreasing in record order, as
        -- the domain ledger demands at rehydrate and its clock
        -- reversal fence demands at admit, so a bundle cannot
        -- insert records at decreasing instants and slip each
        -- one past the window count below, which only counts
        -- records at or behind the new admitted instant. The
        -- head last observed instant alone cannot fence this:
        -- it only advances at the head CAS, after the records.
        SELECT max(admitted_at)
            INTO latest_recorded_admitted_at
        FROM app.account_relay_admissions
        WHERE account_id = NEW.account_id;
        -- Sessions of the same channel already admitted in the
        -- half-open window ending at the admitted instant: a
        -- record at exactly the lower bound no longer counts,
        -- a record at the admitted instant does. The channel
        -- comes from each record transfer row, the two channels
        -- count separately, and no phase filter applies, so a
        -- cancelled or failed session still counts against the
        -- window it was admitted in.
        SELECT count(*) INTO in_window
        FROM app.account_relay_admissions AS a
        JOIN app.account_vault_transfers AS t
            ON t.account_id = a.account_id
            AND t.transfer_id = a.transfer_id
        WHERE a.account_id = NEW.account_id
            AND t.channel = transfer_channel
            AND a.admitted_at > NEW.admitted_at - CASE
                transfer_channel
                WHEN 'realtime_relay'
                    THEN interval '86400 seconds'
                ELSE interval '2592000 seconds'
                END
            AND a.admitted_at <= NEW.admitted_at;
        observed_now := pg_catalog.clock_timestamp();
        IF transfer_channel IS NULL
            OR head_found IS NULL
            OR transfer_channel = 'local'
            OR transfer_phase NOT IN ('paired', 'transferring')
            OR NEW.admitted_at >= transfer_pairing_deadline
            OR (transfer_channel = 'store_and_forward'
                AND (observed_now >= transfer_pairing_deadline
                    OR observed_now < transfer_last_event_at
                    OR (head_last_observed_at IS NOT NULL AND observed_now < head_last_observed_at)))
            OR NEW.admitted_at < transfer_created_at
            OR NEW.admitted_at
                > clock_timestamp() + interval '60 seconds'
            OR NEW.admitted_at
                < clock_timestamp() - interval '300 seconds'
            OR (head_last_observed_at IS NOT NULL
                AND NEW.admitted_at < head_last_observed_at)
            OR (latest_recorded_admitted_at IS NOT NULL
                AND NEW.admitted_at
                    < latest_recorded_admitted_at)
            OR in_window >= 3
            OR (transfer_channel = 'store_and_forward'
                AND head_holder IS NOT NULL)
        THEN
            PERFORM app.guard_fail();
        END IF;
    END IF;
    RETURN result_row;
END;
$$;

CREATE OR REPLACE FUNCTION app.guard_account_relay_admission_meters()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    record_found uuid;
    transfer_channel text;
    declared_bytes numeric;
    cap_bytes numeric;
    budget_bytes numeric;
BEGIN
    IF TG_OP = 'DELETE' THEN
        PERFORM app.guard_fail();
    ELSIF TG_OP = 'INSERT' THEN
        -- Genesis only: used zero at generation 1, and only
        -- beside the admission record of the same account and
        -- transfer the admit bundle has just written. A meter
        -- without its record, or born with bytes already spent
        -- or a generation already advanced, is no genesis. The
        -- record is read without a row lock: it is append-only
        -- and immutable, the app role holds no update privilege
        -- on it (PostgreSQL demands that privilege for a share
        -- lock, so locking here would refuse every admission
        -- under the app role), and its presence is pinned by
        -- the primary key lookup and the meter foreign key.
        SELECT transfer_id INTO record_found
        FROM app.account_relay_admissions
        WHERE account_id = NEW.account_id
            AND transfer_id = NEW.transfer_id;
        IF record_found IS NULL
            OR NEW.used_bytes <> 0
            OR NEW.generation <> 1
        THEN
            PERFORM app.guard_fail();
        END IF;
    ELSE
        -- CAS accounting: the account and transfer are
        -- immutable, the generation advances exactly one step
        -- and used bytes strictly increase, never past the
        -- budget computed from the transfer row. An equal
        -- accounting report is a no-write outcome on the
        -- caller's side and never reaches this update, so a
        -- replayed chunk fails here instead of spending twice
        -- in silence; whether a chunk is a replay at all is
        -- the caller's side, recorded in the design note.
        SELECT t.channel, t.declared_vault_ciphertext_bytes
            INTO transfer_channel, declared_bytes
        FROM app.account_relay_admissions AS a
        JOIN app.account_vault_transfers AS t
            ON t.account_id = a.account_id
            AND t.transfer_id = a.transfer_id
        WHERE a.account_id = NEW.account_id
            AND a.transfer_id = NEW.transfer_id
        FOR SHARE OF t;
        cap_bytes := declared_bytes
            + floor(declared_bytes * 5 / 100) + 16777216;
        budget_bytes := CASE
            WHEN transfer_channel = 'realtime_relay'
                THEN cap_bytes + floor(cap_bytes * 10 / 100)
            WHEN transfer_channel = 'store_and_forward'
                THEN cap_bytes + greatest(16777216, floor(cap_bytes * 10 / 100))
            ELSE NULL
            END;
        IF transfer_channel IS NULL
            OR transfer_channel = 'local'
            OR NEW.account_id <> OLD.account_id
            OR NEW.transfer_id <> OLD.transfer_id
            OR NEW.generation <> OLD.generation + 1
            OR NEW.used_bytes <= OLD.used_bytes
            OR NEW.used_bytes > budget_bytes
        THEN
            PERFORM app.guard_fail();
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION app.guard_relay_storage_reservations() RETURNS trigger
    LANGUAGE plpgsql SET search_path = ''
AS $$
DECLARE
    transfer_channel text;
    transfer_phase text;
    transfer_until timestamptz;
    transfer_last_event_at timestamptz;
    observed_now timestamptz;
    cleanup_state text;
    active_holder uuid;
    meter_used numeric;
    current_limit bigint;
    current_reserved bigint;
BEGIN
    IF TG_OP='DELETE' OR pg_catalog.current_setting('transaction_isolation')<>'read committed' THEN
        PERFORM app.guard_fail();
    END IF;
    SELECT channel,phase,relay_cleanup,
        CASE WHEN phase='paired' THEN pairing_deadline ELSE created_at+interval '86400 seconds' END,last_event_at
        INTO transfer_channel,transfer_phase,cleanup_state,transfer_until,transfer_last_event_at
        FROM app.account_vault_transfers WHERE account_id=NEW.account_id AND transfer_id=NEW.transfer_id FOR SHARE;
    SELECT active_store_forward_transfer_id INTO active_holder
        FROM app.account_relay_admission_ledgers WHERE account_id=NEW.account_id FOR SHARE;
    SELECT used_bytes INTO meter_used
        FROM app.account_relay_admission_meters WHERE account_id=NEW.account_id AND transfer_id=NEW.transfer_id FOR SHARE;
    SELECT limit_bytes,reserved_bytes INTO current_limit,current_reserved
        FROM app.relay_storage_budget WHERE singleton FOR UPDATE;
    IF transfer_channel IS DISTINCT FROM 'store_and_forward' OR meter_used IS NULL OR current_limit IS NULL THEN
        PERFORM app.guard_fail();
    END IF;
    IF TG_OP='INSERT' THEN
        observed_now := pg_catalog.clock_timestamp();
        IF transfer_until IS NULL OR observed_now>=transfer_until OR observed_now<transfer_last_event_at
            OR NEW.state<>'reserved' OR NEW.generation<>1 OR meter_used<>0
            OR active_holder IS DISTINCT FROM NEW.transfer_id OR transfer_phase NOT IN ('paired','transferring')
            OR NEW.allocation_bytes::numeric+current_reserved>current_limit THEN
            PERFORM app.guard_fail();
        END IF;
    ELSE
        -- SQL sees domain cleanup confirmation, not filesystem evidence.
        -- The trusted adapter must first confirm physical namespace absence
        -- with no old reader/writer open; not_required is only allowed on a
        -- terminal transfer and still needs that same absence check.
        IF NEW.account_id IS DISTINCT FROM OLD.account_id OR NEW.transfer_id IS DISTINCT FROM OLD.transfer_id
            OR NEW.allocation_bytes IS DISTINCT FROM OLD.allocation_bytes
            OR OLD.state<>'reserved' OR NEW.state<>'released' OR NEW.generation<>2
            OR NOT (cleanup_state='confirmed' OR (cleanup_state='not_required'
                AND transfer_phase IN ('completed','cancelled','expired','invalidated','failed'))) THEN
            PERFORM app.guard_fail();
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION app.guard_relay_upload_packages() RETURNS trigger
    LANGUAGE plpgsql SET search_path = ''
AS $$
DECLARE
    expected_total numeric;
    transfer_channel text;
    transfer_phase text;
    transfer_until timestamptz;
    transfer_last_event_at timestamptz;
    observed_now timestamptz;
    meter_used numeric;
    storage_state text;
    allocation bigint;
    budget_exists boolean;
    configured record;
    required_allocation numeric;
BEGIN
    IF TG_OP<>'INSERT' OR pg_catalog.current_setting('transaction_isolation')<>'read committed' THEN
        PERFORM app.guard_fail();
    END IF;
    SELECT total_bytes,channel,phase,
        CASE WHEN phase='paired' THEN pairing_deadline ELSE created_at+interval '86400 seconds' END,last_event_at
        INTO expected_total,transfer_channel,transfer_phase,transfer_until,transfer_last_event_at
        FROM app.account_vault_transfers WHERE account_id=NEW.account_id AND transfer_id=NEW.transfer_id FOR SHARE;
    SELECT used_bytes INTO meter_used FROM app.account_relay_admission_meters
        WHERE account_id=NEW.account_id AND transfer_id=NEW.transfer_id FOR SHARE;
    SELECT state,allocation_bytes INTO storage_state,allocation FROM app.relay_storage_reservations
        WHERE account_id=NEW.account_id AND transfer_id=NEW.transfer_id FOR SHARE;
    SELECT singleton INTO budget_exists FROM app.relay_storage_budget WHERE singleton FOR UPDATE;
    SELECT * INTO configured FROM app.relay_upload_layout_limits WHERE singleton;
    observed_now := pg_catalog.clock_timestamp();
    IF NOT FOUND OR transfer_until IS NULL OR observed_now>=transfer_until OR observed_now<transfer_last_event_at OR budget_exists IS DISTINCT FROM true OR transfer_channel IS DISTINCT FROM 'store_and_forward'
        OR transfer_phase NOT IN ('paired','transferring') OR meter_used IS DISTINCT FROM 0
        OR storage_state IS DISTINCT FROM 'reserved' OR expected_total IS DISTINCT FROM NEW.total_bytes::numeric
        OR NEW.chunk_bytes IS DISTINCT FROM configured.chunk_bytes OR NEW.object_count>configured.max_objects
        OR NEW.part_count>configured.max_parts
        OR NEW.attempt_limit::numeric IS DISTINCT FROM 2*NEW.part_count::numeric+16
        OR NEW.attempt_limit>configured.max_attempts OR NEW.attempt_limit>999999999
        OR configured.egress_request_metadata_bytes IS NULL
        OR NEW.egress_metadata_reserved_bytes::numeric < (2*NEW.part_count::numeric+16)*configured.egress_request_metadata_bytes
        OR NEW.allocated_inodes::numeric<NEW.part_count::numeric+2 THEN
        PERFORM app.guard_fail();
    END IF;
    -- Snapshot the owner-provisioned metadata unit at admission.
    NEW.egress_request_metadata_bytes := configured.egress_request_metadata_bytes;
    -- Conservative physical + DB metadata reservation. This enforces an
    -- operational floor, not the domain ingress/retry calculation.
    required_allocation := NEW.total_bytes::numeric + NEW.chunk_bytes::numeric
        + NEW.object_count::numeric*configured.object_metadata_bytes
        + NEW.part_count::numeric*configured.part_metadata_bytes
        + NEW.attempt_limit::numeric*configured.attempt_metadata_bytes
        + NEW.egress_metadata_reserved_bytes::numeric;
    IF required_allocation>allocation THEN PERFORM app.guard_fail(); END IF;
    RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION app.guard_relay_upload_progress() RETURNS trigger
    LANGUAGE plpgsql SET search_path = ''
AS $$
DECLARE
    phase_now text;
    upload_until timestamptz;
    last_transfer_event timestamptz;
    used_now numeric;
    capacity_state text;
    object_bytes bigint;
    part_row app.relay_upload_parts%ROWTYPE;
BEGIN
    IF TG_OP='DELETE' OR pg_catalog.current_setting('transaction_isolation')<>'read committed' THEN PERFORM app.guard_fail(); END IF;
    SELECT phase, created_at + interval '86400 seconds', last_event_at INTO phase_now,upload_until,last_transfer_event FROM app.account_vault_transfers WHERE account_id=NEW.account_id AND transfer_id=NEW.transfer_id FOR SHARE;
    SELECT used_bytes INTO used_now FROM app.account_relay_admission_meters WHERE account_id=NEW.account_id AND transfer_id=NEW.transfer_id FOR SHARE;
    SELECT state INTO capacity_state FROM app.relay_storage_reservations WHERE account_id=NEW.account_id AND transfer_id=NEW.transfer_id FOR SHARE;
    SELECT expected_bytes INTO object_bytes FROM app.relay_upload_objects WHERE account_id=NEW.account_id AND transfer_id=NEW.transfer_id AND object_id=NEW.object_id;
    IF upload_until IS NULL OR pg_catalog.clock_timestamp()>=upload_until OR pg_catalog.clock_timestamp()<last_transfer_event THEN PERFORM app.guard_fail(); END IF;
    IF phase_now IS DISTINCT FROM 'transferring' OR used_now IS NULL OR capacity_state IS DISTINCT FROM 'reserved' OR object_bytes IS NULL THEN PERFORM app.guard_fail(); END IF;
    IF TG_OP='INSERT' THEN
        IF NEW.committed_bytes<>0 OR NEW.generation<>1 OR NEW.last_part_id IS NOT NULL THEN PERFORM app.guard_fail(); END IF;
    ELSE
        IF NEW.account_id IS DISTINCT FROM OLD.account_id OR NEW.transfer_id IS DISTINCT FROM OLD.transfer_id OR NEW.object_id IS DISTINCT FROM OLD.object_id
            OR NEW.generation<>OLD.generation+1 OR NEW.committed_bytes<=OLD.committed_bytes OR NEW.committed_bytes>object_bytes THEN PERFORM app.guard_fail(); END IF;
        SELECT * INTO part_row FROM app.relay_upload_parts WHERE account_id=NEW.account_id AND transfer_id=NEW.transfer_id AND part_id=NEW.last_part_id;
        IF NOT FOUND OR part_row.object_id IS DISTINCT FROM NEW.object_id OR part_row.state IS DISTINCT FROM 'committed'
            OR part_row.offset_bytes IS DISTINCT FROM OLD.committed_bytes OR NEW.committed_bytes::numeric IS DISTINCT FROM OLD.committed_bytes::numeric+part_row.part_bytes THEN PERFORM app.guard_fail(); END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION app.guard_relay_upload_parts() RETURNS trigger
    LANGUAGE plpgsql SET search_path = ''
AS $$
DECLARE
    phase_now text;
    upload_until timestamptz;
    last_transfer_event timestamptz;
    used_now numeric;
    capacity_state text;
    prefix_bytes bigint;
    object_bytes bigint;
    chunk_size bigint;
BEGIN
    IF TG_OP='DELETE' OR pg_catalog.current_setting('transaction_isolation')<>'read committed' THEN PERFORM app.guard_fail(); END IF;
    SELECT phase, created_at + interval '86400 seconds', last_event_at INTO phase_now,upload_until,last_transfer_event FROM app.account_vault_transfers WHERE account_id=NEW.account_id AND transfer_id=NEW.transfer_id FOR SHARE;
    SELECT used_bytes INTO used_now FROM app.account_relay_admission_meters WHERE account_id=NEW.account_id AND transfer_id=NEW.transfer_id FOR SHARE;
    SELECT state INTO capacity_state FROM app.relay_storage_reservations WHERE account_id=NEW.account_id AND transfer_id=NEW.transfer_id FOR SHARE;
    SELECT committed_bytes INTO prefix_bytes FROM app.relay_upload_progress WHERE account_id=NEW.account_id AND transfer_id=NEW.transfer_id AND object_id=NEW.object_id FOR UPDATE;
    SELECT o.expected_bytes,p.chunk_bytes INTO object_bytes,chunk_size FROM app.relay_upload_objects o JOIN app.relay_upload_packages p USING(account_id,transfer_id)
        WHERE o.account_id=NEW.account_id AND o.transfer_id=NEW.transfer_id AND o.object_id=NEW.object_id;
    IF upload_until IS NULL OR pg_catalog.clock_timestamp()>=upload_until OR pg_catalog.clock_timestamp()<last_transfer_event THEN PERFORM app.guard_fail(); END IF;
    IF phase_now IS DISTINCT FROM 'transferring' OR used_now IS NULL OR capacity_state IS DISTINCT FROM 'reserved' OR prefix_bytes IS NULL OR object_bytes IS NULL OR chunk_size IS NULL
        OR NEW.offset_bytes IS DISTINCT FROM prefix_bytes OR NEW.offset_bytes>=object_bytes OR NEW.offset_bytes%chunk_size<>0
        OR NEW.part_bytes IS DISTINCT FROM least(chunk_size,object_bytes-NEW.offset_bytes) THEN PERFORM app.guard_fail(); END IF;
    IF TG_OP='INSERT' THEN
        IF NEW.state<>'pending' OR NEW.generation<>1 THEN PERFORM app.guard_fail(); END IF;
    ELSE
        IF NEW.account_id IS DISTINCT FROM OLD.account_id OR NEW.transfer_id IS DISTINCT FROM OLD.transfer_id OR NEW.part_id IS DISTINCT FROM OLD.part_id
            OR NEW.object_id IS DISTINCT FROM OLD.object_id OR NEW.offset_bytes IS DISTINCT FROM OLD.offset_bytes OR NEW.part_bytes IS DISTINCT FROM OLD.part_bytes OR NEW.sha256 IS DISTINCT FROM OLD.sha256
            OR OLD.state<>'pending' OR NEW.state<>'committed' OR NEW.generation<>2
            OR NOT EXISTS(SELECT 1 FROM app.relay_upload_attempts WHERE account_id=NEW.account_id AND transfer_id=NEW.transfer_id AND part_id=NEW.part_id AND state='committed') THEN PERFORM app.guard_fail(); END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION app.guard_relay_upload_attempts() RETURNS trigger
    LANGUAGE plpgsql SET search_path = ''
AS $$
DECLARE
    phase_now text;
    upload_until timestamptz;
    last_transfer_event timestamptz;
    meter_generation bigint;
    capacity_state text;
    attempt_limit bigint;
    part_row app.relay_upload_parts%ROWTYPE;
    existing_count bigint;
    previous_part_attempt boolean;
BEGIN
    IF TG_OP='DELETE' OR pg_catalog.current_setting('transaction_isolation')<>'read committed' THEN PERFORM app.guard_fail(); END IF;
    SELECT phase, created_at + interval '86400 seconds', last_event_at INTO phase_now,upload_until,last_transfer_event FROM app.account_vault_transfers WHERE account_id=NEW.account_id AND transfer_id=NEW.transfer_id FOR SHARE;
    SELECT generation INTO meter_generation FROM app.account_relay_admission_meters WHERE account_id=NEW.account_id AND transfer_id=NEW.transfer_id FOR UPDATE;
    SELECT state INTO capacity_state FROM app.relay_storage_reservations WHERE account_id=NEW.account_id AND transfer_id=NEW.transfer_id FOR SHARE;
    SELECT p.* INTO part_row FROM app.relay_upload_parts p WHERE account_id=NEW.account_id AND transfer_id=NEW.transfer_id AND part_id=NEW.part_id FOR UPDATE;
    SELECT least(p.attempt_limit::numeric,2*p.part_count::numeric+16)::bigint INTO attempt_limit FROM app.relay_upload_packages p WHERE account_id=NEW.account_id AND transfer_id=NEW.transfer_id;
    IF meter_generation IS NULL OR capacity_state IS DISTINCT FROM 'reserved' OR part_row.part_id IS NULL OR attempt_limit IS NULL
        OR NEW.reserved_bytes IS DISTINCT FROM part_row.part_bytes OR part_row.state IS DISTINCT FROM 'pending' THEN PERFORM app.guard_fail(); END IF;
    IF (TG_OP='INSERT' OR NEW.state='committed')
        AND (upload_until IS NULL OR pg_catalog.clock_timestamp()>=upload_until
            OR pg_catalog.clock_timestamp()<last_transfer_event) THEN PERFORM app.guard_fail(); END IF;
    IF TG_OP='INSERT' THEN
        SELECT count(*),COALESCE(bool_or(part_id=NEW.part_id),false) INTO existing_count,previous_part_attempt
            FROM app.relay_upload_attempts WHERE account_id=NEW.account_id AND transfer_id=NEW.transfer_id;
        IF phase_now IS DISTINCT FROM 'transferring' OR NEW.state<>'reserved' OR NEW.generation<>1 OR existing_count>=attempt_limit
            OR NEW.attempt_kind IS DISTINCT FROM (CASE WHEN previous_part_attempt THEN 'retry' ELSE 'initial' END) THEN PERFORM app.guard_fail(); END IF;
    ELSE
        IF NEW.account_id IS DISTINCT FROM OLD.account_id OR NEW.transfer_id IS DISTINCT FROM OLD.transfer_id OR NEW.part_id IS DISTINCT FROM OLD.part_id
            OR NEW.attempt_id IS DISTINCT FROM OLD.attempt_id OR NEW.owner_fence IS DISTINCT FROM OLD.owner_fence OR NEW.reserved_bytes IS DISTINCT FROM OLD.reserved_bytes
            OR NEW.attempt_kind IS DISTINCT FROM OLD.attempt_kind OR OLD.state<>'reserved' OR NEW.state NOT IN ('committed','aborted') OR NEW.generation<>2
            OR (NEW.state='committed' AND phase_now IS DISTINCT FROM 'transferring') THEN PERFORM app.guard_fail(); END IF;
        -- Aborting is also allowed after domain terminal while capacity is
        -- still reserved. Caller has fenced/drained the old writer first.
    END IF;
    RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION app.guard_relay_egress_allowance() RETURNS trigger LANGUAGE plpgsql SET search_path = ''
AS $$
DECLARE package_bytes bigint; parts bigint; metadata_reserved bigint; metadata_unit bigint;
BEGIN
    IF TG_OP<>'INSERT' OR pg_catalog.current_setting('transaction_isolation')<>'read committed' OR NEW.limit_bytes<=0 OR NEW.max_reader_lease_secs<=0 THEN PERFORM app.guard_fail(); END IF;
    SELECT total_bytes,part_count,egress_metadata_reserved_bytes,egress_request_metadata_bytes INTO package_bytes,parts,metadata_reserved,metadata_unit
        FROM app.relay_upload_packages WHERE account_id=NEW.account_id AND transfer_id=NEW.transfer_id;
    IF NOT FOUND OR metadata_unit IS NULL
        OR NEW.request_metadata_bytes IS DISTINCT FROM metadata_unit
        OR NEW.limit_bytes::numeric IS DISTINCT FROM 2*package_bytes::numeric+16777216
        OR NEW.max_requests::numeric IS DISTINCT FROM 2*parts::numeric+16
        OR NEW.max_reader_lease_secs<>60
        OR NEW.max_requests::numeric*NEW.request_metadata_bytes>metadata_reserved THEN PERFORM app.guard_fail(); END IF;
    RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION app.guard_relay_egress_scope(a uuid,t uuid,require_active boolean) RETURNS timestamptz
LANGUAGE plpgsql SET search_path = '' AS $$
DECLARE
    phase_now text;
    deadline timestamptz;
    last_transfer_event timestamptz;
    destination uuid;
    destination_state text;
    holder uuid;
    ingress_generation bigint;
    storage_state text;
BEGIN
    IF pg_catalog.current_setting('transaction_isolation')<>'read committed' THEN PERFORM app.guard_fail(); END IF;
    SELECT phase,retention_deadline,destination_device_id,last_event_at INTO phase_now,deadline,destination,last_transfer_event
        FROM app.account_vault_transfers WHERE account_id=a AND transfer_id=t AND channel='store_and_forward' FOR SHARE;
    SELECT active_store_forward_transfer_id INTO holder FROM app.account_relay_admission_ledgers WHERE account_id=a FOR SHARE;
    SELECT generation INTO ingress_generation FROM app.account_relay_admission_meters WHERE account_id=a AND transfer_id=t FOR SHARE;
    SELECT state INTO storage_state FROM app.relay_storage_reservations WHERE account_id=a AND transfer_id=t FOR SHARE;
    IF phase_now IS NULL OR ingress_generation IS NULL OR storage_state IS DISTINCT FROM 'reserved' THEN PERFORM app.guard_fail(); END IF;
    IF require_active THEN
        SELECT status INTO destination_state FROM app.account_devices WHERE account_id=a AND device_id=destination FOR SHARE;
        IF phase_now NOT IN ('stored_on_relay','receiving') OR holder IS DISTINCT FROM t OR destination_state IS DISTINCT FROM 'active'
            OR deadline IS NULL OR NOT isfinite(deadline) OR pg_catalog.clock_timestamp()>=deadline
             OR pg_catalog.clock_timestamp()<last_transfer_event
            OR NOT EXISTS(SELECT 1 FROM app.relay_upload_packages WHERE account_id=a AND transfer_id=t)
            OR EXISTS(SELECT 1 FROM app.relay_upload_objects o LEFT JOIN app.relay_upload_progress p USING(account_id,transfer_id,object_id)
                WHERE o.account_id=a AND o.transfer_id=t AND p.committed_bytes IS DISTINCT FROM o.expected_bytes)
            OR EXISTS(SELECT 1 FROM app.relay_upload_attempts WHERE account_id=a AND transfer_id=t AND state='reserved') THEN PERFORM app.guard_fail(); END IF;
    END IF;
    RETURN deadline;
END;
$$;

CREATE OR REPLACE FUNCTION app.guard_relay_egress_meter() RETURNS trigger LANGUAGE plpgsql SET search_path = '' AS $$
DECLARE allowed bigint; request_cap bigint;
BEGIN
    IF TG_OP='DELETE' THEN PERFORM app.guard_fail(); END IF;
    PERFORM app.guard_relay_egress_scope(NEW.account_id,NEW.transfer_id,true);
    SELECT least(a.limit_bytes::numeric,2*p.total_bytes::numeric+16777216)::bigint,
        least(a.max_requests::numeric,2*p.part_count::numeric+16)::bigint
        INTO allowed,request_cap FROM app.relay_egress_allowances a
        JOIN app.relay_upload_packages p USING(account_id,transfer_id)
        WHERE a.account_id=NEW.account_id AND a.transfer_id=NEW.transfer_id;
    IF allowed IS NULL OR NEW.used_bytes>allowed OR NEW.generation>request_cap+1 THEN PERFORM app.guard_fail(); END IF;
    IF TG_OP='INSERT' THEN
        IF NEW.used_bytes<>0 OR NEW.generation<>1 THEN PERFORM app.guard_fail(); END IF;
    ELSE
        IF NEW.account_id IS DISTINCT FROM OLD.account_id OR NEW.transfer_id IS DISTINCT FROM OLD.transfer_id
            OR NEW.generation<>OLD.generation+1 OR NEW.used_bytes<=OLD.used_bytes THEN PERFORM app.guard_fail(); END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION app.guard_relay_egress_reader() RETURNS trigger LANGUAGE plpgsql SET search_path = '' AS $$
DECLARE
    deadline timestamptz;
    meter_generation bigint;
    object_bytes bigint;
    lease_max bigint;
    chunk_size bigint;
    request_cap bigint;
    now_at timestamptz;
BEGIN
    IF TG_OP='DELETE' THEN PERFORM app.guard_fail(); END IF;
    deadline:=app.guard_relay_egress_scope(NEW.account_id,NEW.transfer_id,TG_OP='INSERT' OR NEW.state='completed');
    SELECT generation INTO meter_generation FROM app.relay_egress_meters WHERE account_id=NEW.account_id AND transfer_id=NEW.transfer_id FOR UPDATE;
    IF meter_generation IS NULL THEN PERFORM app.guard_fail(); END IF;
    IF TG_OP='INSERT' THEN
        SELECT o.expected_bytes,p.chunk_bytes INTO object_bytes,chunk_size FROM app.relay_upload_objects o
            JOIN app.relay_upload_packages p USING(account_id,transfer_id)
            WHERE o.account_id=NEW.account_id AND o.transfer_id=NEW.transfer_id AND o.object_id=NEW.object_id;
        SELECT least(a.max_reader_lease_secs,60),
            least(a.max_requests::numeric,2*p.part_count::numeric+16)::bigint
            INTO lease_max,request_cap FROM app.relay_egress_allowances a
            JOIN app.relay_upload_packages p USING(account_id,transfer_id)
            WHERE a.account_id=NEW.account_id AND a.transfer_id=NEW.transfer_id;
        -- Fresh DB clock after locks. App-supplied created_at cannot extend a lease.
        now_at:=pg_catalog.date_trunc('second',pg_catalog.clock_timestamp());
        NEW.created_at:=now_at;
        IF NEW.state<>'reserved' OR NEW.generation<>1 OR object_bytes IS NULL OR lease_max IS NULL
            OR NEW.offset_bytes::numeric+NEW.range_bytes>object_bytes OR NEW.offset_bytes%chunk_size<>0
            OR NEW.range_bytes<>LEAST(chunk_size,object_bytes-NEW.offset_bytes)
            OR meter_generation-1>=request_cap OR NEW.lease_until<=now_at
            OR NEW.lease_until>deadline OR extract(epoch FROM NEW.lease_until-now_at)>lease_max THEN PERFORM app.guard_fail(); END IF;
    ELSE
        IF NEW.account_id IS DISTINCT FROM OLD.account_id OR NEW.transfer_id IS DISTINCT FROM OLD.transfer_id OR NEW.request_id IS DISTINCT FROM OLD.request_id
            OR NEW.object_id IS DISTINCT FROM OLD.object_id OR NEW.owner_fence IS DISTINCT FROM OLD.owner_fence OR NEW.offset_bytes IS DISTINCT FROM OLD.offset_bytes
            OR NEW.range_bytes IS DISTINCT FROM OLD.range_bytes OR NEW.created_at IS DISTINCT FROM OLD.created_at OR NEW.lease_until IS DISTINCT FROM OLD.lease_until
            OR OLD.state<>'reserved' OR NEW.state NOT IN ('completed','aborted') OR NEW.generation<>2
            OR (NEW.state='completed' AND pg_catalog.clock_timestamp()>=OLD.lease_until) THEN PERFORM app.guard_fail(); END IF;
        -- Expiry alone is not drain evidence: only trusted composition may
        -- abort after quiescing an old reader/owner; no refund from any closure.
    END IF;
    RETURN NEW;
END;
$$;

COMMIT;
