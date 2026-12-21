-- DuetVault grants, slice 0019.
-- DRAFT / NHAP: NOT APPLIED, NOT PARSER-VERIFIED.
-- Chua ap dung vao bat ky co so du lieu nao, chua duoc kiem chung
-- bang trinh phan tich cu phap cua PostgreSQL 17, va khong phai
-- bang chung cho bat ky cong kiem soat nao (khong tick gate).
-- Runs last, after bootstrap 0000_roles.sql and migrations
-- 0001..0018, in the same single runner session that ran the
-- chain: connected as duetvault_migrator with SET ROLE
-- duetvault_owner already issued, search_path pinned to '' and
-- session_replication_role at its 'origin' default, files sent
-- byte-identical (UTF8, LF) with ON_ERROR_STOP or the runner
-- equivalent -- never split a file into statements and skip
-- errors, never continue past a failed file. The migrator
-- credential is owner-equivalent; it belongs only to the
-- offline migration job, never to an application or worker
-- environment or a connection pooler (see design note).
-- The opening DO block asserts that exact session, the exact
-- role attributes and membership, and the inventory of slices
-- 0001..0018 by name, owner and asserted attributes (46 tables,
-- 69 functions, 136 indexes -- 76 explicit CREATE INDEX plus
-- 60 constraint-backed (43 PRIMARY KEY + 17 UNIQUE) -- and
-- 92 triggers, nothing else in schema app, no non-internal
-- trigger on an app table running a function outside schema
-- app and no index on an app table residing outside schema
-- app (the reverse direction: the name arrays below filter
-- on the object's own namespace, so an extra object anchored
-- on an app table from another schema would otherwise be
-- invisible to them), no SECURITY
-- DEFINER, no row security, no policy, no rewrite rule on an
-- app table, no extended statistics in or on schema app, no
-- inheritance with an app table as parent or child, no
-- foreign key crossing the schema boundary in either
-- direction, the internal RI triggers of the 113 foreign
-- keys inventoried exactly (four per key, 452 in all, no
-- other internal trigger), no support function or leakproof
-- flag on any of the 69 functions, and no pre-existing grant
-- drift in or outside schema app), plus definition hashes
-- over function prosrc/schema-qualified return type, trigger
-- schema-qualified function (pronamespace asserted equal to
-- schema app, so a same-named SECURITY DEFINER function
-- outside app cannot stand in for a guard/validator) and
-- type/deferrable binding, column name/type/nullability/
-- position/schema-qualified collation with provider and
-- deterministic flag,
-- constraint name/type/table and index name/schema-qualified
-- table/unique/primary/partial binding. That is not full definition
-- equivalence: check/FK constraint expressions and target
-- columns, index key columns/predicate/opclass and column
-- storage are not re-asserted here and rest on the reviewed
-- migration chain and its static hashes; drift by a privileged
-- role after this preflight is out of scope. It fails closed
-- on any asserted difference.
-- Least privilege afterwards: the app role reads and appends
-- everywhere, updates only the 30 mutable head/state tables,
-- deletes only the 7 purge tables whose guards already gate
-- DELETE; the worker role claims and completes outbox and
-- notification delivery rows, which means it can read those
-- three tables in full -- outbox payload and recipient/
-- aggregate/event metadata, notification recipient/device/
-- space/context metadata -- but no other app table. No
-- TRUNCATE, REFERENCES, TRIGGER, MAINTAIN, CREATE or GRANT
-- OPTION anywhere; no sequence grant (there are no sequences);
-- EXECUTE only on app.guard_fail(), the one function
-- application code paths call directly from inside
-- guard/validator trigger bodies. Row-level security is
-- deliberately deferred: see the design note for why a
-- session-variable policy would be theatre here and what must
-- be true before it is reopened.

BEGIN;

DO $$
DECLARE
    owner_oid oid;
    migrator_oid oid;
    app_oid oid;
    worker_oid oid;
    app_schema_oid oid;
BEGIN
    SELECT oid INTO owner_oid FROM pg_roles
        WHERE rolname = 'duetvault_owner';
    SELECT oid INTO migrator_oid FROM pg_roles
        WHERE rolname = 'duetvault_migrator';
    SELECT oid INTO app_oid FROM pg_roles
        WHERE rolname = 'duetvault_app';
    SELECT oid INTO worker_oid FROM pg_roles
        WHERE rolname = 'duetvault_worker';
    SELECT oid INTO app_schema_oid FROM pg_namespace
        WHERE nspname = 'app';
    IF owner_oid IS NULL OR migrator_oid IS NULL
        OR app_oid IS NULL OR worker_oid IS NULL
        OR app_schema_oid IS NULL THEN
        RAISE EXCEPTION 'duetvault grants preflight failed';
    END IF;
    -- The runner connects as the migrator and SET ROLEs to the
    -- owner before this file; anything else is the wrong session.
    IF session_user <> 'duetvault_migrator'
        OR current_user <> 'duetvault_owner'
        OR current_database() IN ('template0', 'template1',
            'postgres')
        OR current_setting('server_encoding') <> 'UTF8'
        OR current_setting('session_replication_role')
            <> 'origin' THEN
        RAISE EXCEPTION 'duetvault grants preflight failed';
    END IF;
    -- Exact attributes for all four roles: no superuser, no
    -- createdb/createrole/replication/bypassrls, no inheritance;
    -- only the owner is NOLOGIN.
    IF EXISTS (
        SELECT 1 FROM pg_roles
        WHERE rolname IN ('duetvault_owner', 'duetvault_migrator',
            'duetvault_app', 'duetvault_worker')
            AND (rolsuper OR rolcreatedb OR rolcreaterole
                OR rolreplication OR rolbypassrls OR rolinherit
                OR rolconnlimit <> -1
                OR rolvaliduntil IS NOT NULL
                OR rolcanlogin = (rolname = 'duetvault_owner'))
    ) THEN
        RAISE EXCEPTION 'duetvault grants preflight failed';
    END IF;
    -- Exactly one membership touches the four roles: migrator in
    -- owner, SET only, no inherit, no admin. In particular the
    -- app and worker roles are members of nothing, and nobody is
    -- a member of app, worker or migrator.
    IF (SELECT count(*) FROM pg_auth_members
        WHERE roleid IN (owner_oid, migrator_oid, app_oid,
                worker_oid)
            OR member IN (owner_oid, migrator_oid, app_oid,
                worker_oid)) <> 1
        OR NOT EXISTS (
            SELECT 1 FROM pg_auth_members
            WHERE roleid = owner_oid AND member = migrator_oid
                AND admin_option IS FALSE
                AND inherit_option IS FALSE
                AND set_option IS TRUE
                AND grantor NOT IN (owner_oid, migrator_oid,
                    app_oid, worker_oid)) THEN
        RAISE EXCEPTION 'duetvault grants preflight failed';
    END IF;
    -- Empty search_path pinned for all four roles, owner
    -- included (exactly that one global row per role, so a SET
    -- ROLE session inherits the empty path), with no
    -- per-database row for any of the four roles and no
    -- all-roles (setrole = 0) row, global or on this
    -- database, that could replace it here; the effective
    -- session value is empty too, which also catches a
    -- search_path smuggled in through connection options. The
    -- pinned row must equal exactly ARRAY['search_path='], not
    -- merely contain it: containment would let a second GUC
    -- ride along in the same row (for example
    -- session_replication_role, which disables triggers). And
    -- no parameter ACL entry may grant any parameter to the
    -- four roles or to PUBLIC, so none of them can SET a
    -- superuser-only parameter such as
    -- session_replication_role in a session either.
    IF (SELECT count(*) FROM pg_db_role_setting
        WHERE setrole IN (owner_oid, migrator_oid, app_oid,
                worker_oid)
            AND setdatabase = 0
            AND setconfig = ARRAY['search_path=']) <> 4
        OR EXISTS (
            SELECT 1 FROM pg_db_role_setting
            WHERE (setrole IN (owner_oid, migrator_oid, app_oid,
                        worker_oid)
                    AND setdatabase = (SELECT oid
                        FROM pg_database
                        WHERE datname = current_database()))
                OR (setrole = 0
                    AND setdatabase IN (0, (SELECT oid
                        FROM pg_database
                        WHERE datname = current_database()))))
        OR EXISTS (
            SELECT 1 FROM pg_parameter_acl AS pa
            CROSS JOIN LATERAL aclexplode(
                coalesce(pa.paracl, '{}'::aclitem[])) AS a
            WHERE a.grantee IN (0, owner_oid, migrator_oid,
                app_oid, worker_oid))
        OR current_setting('search_path') <> '' THEN
        RAISE EXCEPTION 'duetvault grants preflight failed';
    END IF;
    -- Database ACL: the database owner (datdba, an
    -- administrator, never one of the four roles) is the only
    -- entry allowed besides the three login roles, each with
    -- exactly one CONNECT entry without grant option -- the
    -- distinct-grantee count and the total entry count are
    -- both 3, so no login role is missing CONNECT and none
    -- holds a duplicate entry from a second grantor. PUBLIC,
    -- the owner role and every unknown grantee have nothing;
    -- no TEMP, no CREATE for anyone in the design.
    IF EXISTS (
            SELECT 1 FROM pg_database
            WHERE datname = current_database()
                AND datdba IN (owner_oid, migrator_oid, app_oid,
                    worker_oid))
        OR EXISTS (
            SELECT 1 FROM pg_database AS d
            CROSS JOIN LATERAL aclexplode(
                coalesce(d.datacl, '{}'::aclitem[])) AS a
            WHERE d.datname = current_database()
                AND (a.grantee NOT IN (migrator_oid, app_oid,
                        worker_oid, d.datdba)
                    OR (a.grantee IN (migrator_oid, app_oid,
                            worker_oid)
                        AND (a.privilege_type <> 'CONNECT'
                            OR a.is_grantable))))
        OR (SELECT count(DISTINCT a.grantee) <> 3
                OR count(*) <> 3
            FROM pg_database AS d
            CROSS JOIN LATERAL aclexplode(
                coalesce(d.datacl, '{}'::aclitem[])) AS a
            WHERE d.datname = current_database()
                AND a.grantee IN (migrator_oid, app_oid,
                    worker_oid)
                AND a.privilege_type = 'CONNECT') THEN
        RAISE EXCEPTION 'duetvault grants preflight failed';
    END IF;
    -- Schema public is the stock schema owned by
    -- pg_database_owner and its ACL carries exactly that
    -- entry: both USAGE and CREATE present (distinct-privilege
    -- count and total entry count both 2, so neither is
    -- missing and neither is duplicated by a second grantor),
    -- neither of them grantable. PUBLIC, the four roles and
    -- every unknown grantee have nothing there.
    IF NOT EXISTS (
            SELECT 1 FROM pg_namespace
            WHERE nspname = 'public'
                AND nspowner = (SELECT oid FROM pg_roles
                    WHERE rolname = 'pg_database_owner'))
        OR EXISTS (
            SELECT 1 FROM pg_namespace
            WHERE nspname = 'public' AND nspacl IS NULL)
        OR EXISTS (
            SELECT 1 FROM pg_namespace AS n
            CROSS JOIN LATERAL aclexplode(
                coalesce(n.nspacl, '{}'::aclitem[])) AS a
            WHERE n.nspname = 'public'
                AND (a.grantee <> (SELECT oid FROM pg_roles
                        WHERE rolname = 'pg_database_owner')
                    OR a.privilege_type NOT IN ('USAGE',
                        'CREATE')
                    OR a.is_grantable))
        OR (SELECT count(DISTINCT a.privilege_type) <> 2
                OR count(*) <> 2
            FROM pg_namespace AS n
            CROSS JOIN LATERAL aclexplode(
                coalesce(n.nspacl, '{}'::aclitem[])) AS a
            WHERE n.nspname = 'public') THEN
        RAISE EXCEPTION 'duetvault grants preflight failed';
    END IF;
    -- Schema app belongs to the owner, is the only schema the
    -- owner owns, and the other three roles own no schema.
    IF NOT EXISTS (
            SELECT 1 FROM pg_namespace
            WHERE oid = app_schema_oid AND nspowner = owner_oid)
        OR EXISTS (
            SELECT 1 FROM pg_namespace
            WHERE nspowner IN (migrator_oid, app_oid, worker_oid)
                OR (nspowner = owner_oid
                    AND oid <> app_schema_oid)) THEN
        RAISE EXCEPTION 'duetvault grants preflight failed';
    END IF;
    -- Exactly the 46 tables of slices 0001..0018, all owned by
    -- the owner, none with row security enabled or forced, and
    -- no policy on any of them (RLS is deferred, see design
    -- note; a policy appearing early is drift, not a bonus).
    IF (SELECT array_agg(relname
            ORDER BY relname COLLATE "C")
        FROM pg_class
        WHERE relnamespace = app_schema_oid
            AND relkind = 'r') IS DISTINCT FROM
                ARRAY['account_access_ticket_entries',
                    'account_access_ticket_mark_charges',
                    'account_access_ticket_mark_served',
                    'account_access_ticket_refs',
                    'account_access_ticket_revocation_marks',
                    'account_access_tickets',
                    'account_audit_log_entries',
                    'account_audit_logs',
                    'account_closure_connections',
                    'account_closure_obligations',
                    'account_closures', 'account_cloud_connections',
                    'account_device_directive_entries',
                    'account_device_directive_ledgers',
                    'account_device_registries', 'account_devices',
                    'account_email_changes',
                    'account_operation_ledger_entries',
                    'account_operation_ledgers',
                    'account_quota_ledger_entries',
                    'account_quota_ledger_markers',
                    'account_quota_ledgers',
                    'account_vault_backup_pruned_marks',
                    'account_vault_backup_snapshots',
                    'account_vault_backups', 'accounts',
                    'lease_lineage', 'leases',
                    'notification_deliveries',
                    'notification_delivery_undeleted_refs',
                    'outbox_events', 'owner_approval_consumptions',
                    'space_audit_log_entries', 'space_audit_logs',
                    'space_cloud_storages', 'space_configurations',
                    'space_invite_slots', 'space_invites',
                    'space_item_deletions', 'space_item_uploads',
                    'space_lifecycles', 'space_memberships',
                    'space_operation_ledger_entries',
                    'space_operation_ledgers', 'spaces',
                    'tombstones']
        OR EXISTS (
            SELECT 1 FROM pg_class
            WHERE relnamespace = app_schema_oid
                AND relkind = 'r'
                AND (relowner <> owner_oid OR relrowsecurity
                    OR relforcerowsecurity
                    OR relpersistence <> 'p'
                    OR relreplident <> 'd'
                    OR relispartition OR relhassubclass))
        OR EXISTS (
            SELECT 1 FROM pg_policy AS p
            JOIN pg_class AS c ON c.oid = p.polrelid
            WHERE c.relnamespace = app_schema_oid) THEN
        RAISE EXCEPTION 'duetvault grants preflight failed';
    END IF;
    -- Exactly the 69 functions of slices 0001..0018, all owned
    -- by the owner, all zero-argument plain plpgsql functions
    -- (the only language the slices use), all VOLATILE (no
    -- slice declares a volatility), none SECURITY DEFINER,
    -- none with a support function (prosupport = 0, so no
    -- planner support hook rides along) and none leakproof
    -- (so no function can be pushed into a security-barrier
    -- view or a row-security qual ahead of the rows it may
    -- see), each pinning exactly ARRAY['search_path='] as its whole
    -- proconfig, not merely containing it, so no second GUC
    -- (for example session_replication_role) rides along.
    IF (SELECT array_agg(proname
            ORDER BY proname COLLATE "C")
        FROM pg_proc
        WHERE pronamespace = app_schema_oid) IS DISTINCT FROM
                ARRAY['guard_account_access_ticket_entries',
                    'guard_account_access_ticket_mark_charges',
                    'guard_account_access_ticket_mark_served',
                    'guard_account_access_ticket_refs',
                    'guard_account_access_ticket_revocation_marks',
                    'guard_account_access_tickets',
                    'guard_account_audit_log_entries',
                    'guard_account_audit_logs',
                    'guard_account_closure_connections',
                    'guard_account_closure_obligations',
                    'guard_account_closures',
                    'guard_account_cloud_connections',
                    'guard_account_device_directive_entries',
                    'guard_account_device_directive_ledgers',
                    'guard_account_device_registries',
                    'guard_account_devices',
                    'guard_account_email_changes',
                    'guard_account_operation_ledger_entries',
                    'guard_account_operation_ledgers',
                    'guard_account_quota_ledger_entries',
                    'guard_account_quota_ledger_markers',
                    'guard_account_quota_ledgers',
                    'guard_account_vault_backup_pruned_marks',
                    'guard_account_vault_backup_snapshots',
                    'guard_account_vault_backups', 'guard_accounts',
                    'guard_fail', 'guard_lease_lineage',
                    'guard_leases', 'guard_notification_deliveries',
                    'guard_notification_delivery_undeleted_refs',
                    'guard_outbox_events',
                    'guard_owner_approval_consumptions',
                    'guard_space_audit_log_entries',
                    'guard_space_audit_logs',
                    'guard_space_cloud_storages',
                    'guard_space_configurations',
                    'guard_space_invite_slots',
                    'guard_space_invites',
                    'guard_space_item_deletions',
                    'guard_space_item_uploads',
                    'guard_space_lifecycles',
                    'guard_space_memberships',
                    'guard_space_operation_ledger_entries',
                    'guard_space_operation_ledgers', 'guard_spaces',
                    'guard_tombstones', 'reject_ledger_mutation',
                    'validate_account_access_tickets',
                    'validate_account_audit_log',
                    'validate_account_closure',
                    'validate_account_cloud_connection',
                    'validate_account_device_directive_ledger',
                    'validate_account_device_registry',
                    'validate_account_email_change',
                    'validate_account_ledger',
                    'validate_account_quota_ledger',
                    'validate_account_vault_backup',
                    'validate_invite_slot',
                    'validate_lease_session',
                    'validate_notification_delivery',
                    'validate_space_audit_log',
                    'validate_space_cloud_storage',
                    'validate_space_configuration',
                    'validate_space_item_deletion',
                    'validate_space_item_upload',
                    'validate_space_ledger',
                    'validate_space_lifecycle',
                    'validate_space_membership']
        OR EXISTS (
            SELECT 1 FROM pg_proc
            WHERE pronamespace = app_schema_oid
                AND (proowner <> owner_oid OR prosecdef
                    OR pronargs <> 0 OR prokind <> 'f'
                    OR provolatile <> 'v' OR proisstrict
                    OR proparallel <> 'u'
                    OR prosupport <> '0'::oid OR proleakproof
                    OR prolang <> (SELECT oid FROM pg_language
                        WHERE lanname = 'plpgsql')
                    OR proconfig IS DISTINCT FROM
                        ARRAY['search_path='])) THEN
        RAISE EXCEPTION 'duetvault grants preflight failed';
    END IF;
    -- No other object kind hides in schema app: no sequence,
    -- view, materialized view, foreign or partitioned table;
    -- exactly the 136 indexes of slices 0001..0018 as two
    -- exact name arrays -- the 76 explicit CREATE INDEX
    -- indexes (no backing constraint) and the 60
    -- constraint-backed indexes (43 PRIMARY KEY + 17 UNIQUE,
    -- asserted by constraint type as well as by name) -- all
    -- owned by the owner and valid/ready/live, each on a
    -- table in schema app (indrelid asserted in app, so an
    -- index in app planted on a same-named table outside app
    -- cannot stand in for a frozen index, and each primary
    -- key/unique constraint's conindid index asserted in app
    -- on that constraint's own table), and in the reverse
    -- direction no index on an app table residing outside
    -- schema app (pg_index indrelid in app with the index's
    -- own relnamespace outside app -- the name arrays above
    -- filter on relnamespace = app, so such an extra index,
    -- unique or expression or otherwise, would not appear in
    -- either array); exactly the
    -- 92 guard/validator triggers as an exact
    -- name:table:app.function array with the trigger
    -- function's pronamespace asserted equal to schema app
    -- (so the owner/no-SECURITY-DEFINER/proconfig inventory
    -- above applies to the function each trigger actually
    -- runs, and a same-named function outside app -- SECURITY
    -- DEFINER or not, PUBLIC revoked or not -- fails here),
    -- none internal, none disabled, and in the reverse
    -- direction no extra non-internal trigger on an app table
    -- running a function outside schema app (tgrelid in app
    -- with pronamespace outside app -- the exact array above
    -- filters on pronamespace = app, so such an extra trigger
    -- would not appear in it, yet it would still fire on
    -- every write the guards see; internal triggers are the
    -- RI inventory asserted separately below, whose
    -- pg_catalog functions are outside app by construction);
    -- no type beyond the
    -- table row types and their array types; no collation,
    -- operator, operator
    -- class/family, conversion, text-search object or
    -- extension in the schema; no rewrite rule on any app
    -- table (a DO INSTEAD rule would divert INSERT/UPDATE/
    -- DELETE around the guards, a DO ALSO rule would add a
    -- second write the guards never saw -- pg_rewrite is
    -- asserted empty for app tables, views included, of
    -- which there are none); no extended statistics object
    -- in schema app or on an app table from another schema
    -- (pg_statistic_ext, whose dependencies and planner
    -- estimates no slice defines); no inheritance row with
    -- an app table as parent or as child (pg_inherits --
    -- a child table outside app would read and write through
    -- the parent's rows, a parent outside app would smuggle
    -- columns and rows into an app table); and no publication can reach
    -- an app table, whether by naming the table, by naming
    -- the schema, or by publishing all tables.
    IF EXISTS (
            SELECT 1 FROM pg_class
            WHERE relnamespace = app_schema_oid
                AND relkind NOT IN ('r', 'i'))
        OR (SELECT array_agg(c.relname
                ORDER BY c.relname COLLATE "C")
            FROM pg_class AS c
            WHERE c.relnamespace = app_schema_oid
                AND c.relkind = 'i'
                AND NOT EXISTS (
                    SELECT 1 FROM pg_constraint AS con
                    WHERE con.conindid = c.oid))
            IS DISTINCT FROM
                ARRAY[
                    'ix_account_access_ticket_entries_issued_at',
                    'ix_account_access_ticket_entries_outstanding',
                    'ix_account_audit_log_entries_actor_device',
                    'ix_account_audit_log_entries_subject_device',
                    'ix_account_cloud_connections_owner',
                    'ix_account_device_directive_entries_delivery',
                    'ix_account_device_directive_entries_device',
                    'ix_account_device_directive_entries_purge',
                    'ix_account_device_directive_entries_space',
                    'ix_account_devices_active',
                    'ix_account_devices_enrolled',
                    'ix_account_email_changes_pending_effective',
                    'ix_account_quota_ledger_entries_released',
                    'ix_account_quota_ledger_entries_space_state',
                    'ix_account_quota_ledger_markers_space',
                    'ix_lease_lineage_lease',
                    'ix_leases_account_device',
                    'ix_leases_account_history',
                    'ix_leases_active_by_account',
                    'ix_leases_active_by_device',
                    'ix_leases_active_by_space',
                    'ix_leases_session_history',
                    'ix_leases_space_history',
                    'ix_notification_deliveries_claim_expiry',
                    'ix_notification_deliveries_due',
                    'ix_notification_deliveries_terminal_purge',
                    'ix_outbox_events_aggregate',
                    'ix_outbox_events_pending',
                    'ix_outbox_events_recipient_account',
                    'ix_outbox_events_recipient_pending',
                    'ix_owner_approval_consumptions_account',
                    'ix_owner_approval_consumptions_account_device',
                    'ix_owner_approval_consumptions_approver',
                    'ix_owner_approval_consumptions_first_lease',
                    'ix_owner_approval_consumptions_space',
                    'ix_space_audit_log_entries_actor_account',
                    'ix_space_audit_log_entries_item',
                    'ix_space_invite_slots_owner_account',
                    'ix_space_invites_consumed_by',
                    'ix_space_invites_owner_account',
                    'ix_space_invites_space_history',
                    'ix_space_item_deletions_hold_deadline',
                    'ix_space_item_deletions_pending_event',
                    'ix_space_item_uploads_reserved_deadline',
                    'ix_space_memberships_current_account',
                    'ix_spaces_owner_account',
                    'ix_tombstones_retain_until',
                    'uq_account_access_ticket_entries_consume_operation',
                    'uq_account_access_ticket_entries_device_challenge',
                    'uq_account_access_ticket_entries_finish_operation',
                    'uq_account_access_ticket_entries_issue_operation',
                    'uq_account_access_ticket_entries_ticket',
                    'uq_account_access_ticket_refs_operation',
                    'uq_account_access_ticket_refs_ticket',
                    'uq_account_access_ticket_revocation_marks_operation',
                    'uq_account_audit_log_entries_account_closed',
                    'uq_account_audit_log_entries_deletion_finished',
                    'uq_account_closure_obligations_backup',
                    'uq_account_closure_obligations_space',
                    'uq_account_closure_obligations_transfer',
                    'uq_account_cloud_connections_effective',
                    'uq_account_device_directive_entries_pending_axis',
                    'uq_account_device_directive_entries_source_tuple',
                    'uq_account_email_changes_pending_to',
                    'uq_account_quota_ledger_entries_held_space',
                    'uq_account_quota_ledger_entries_reserve_op',
                    'uq_account_quota_ledger_entries_upload',
                    'uq_account_quota_ledger_markers_transfer',
                    'uq_account_vault_backup_snapshots_snapshot',
                    'uq_leases_one_active_per_session',
                    'uq_notification_deliveries_dedupe',
                    'uq_space_invites_active_code_digest',
                    'uq_space_invites_one_active_per_space',
                    'uq_space_item_uploads_committed_item',
                    'uq_space_memberships_current_invite',
                    'uq_space_memberships_last_departure_invite']
        OR (SELECT array_agg(c.relname
                ORDER BY c.relname COLLATE "C")
            FROM pg_class AS c
            WHERE c.relnamespace = app_schema_oid
                AND c.relkind = 'i'
                AND EXISTS (
                    SELECT 1 FROM pg_constraint AS con
                    WHERE con.conindid = c.oid))
            IS DISTINCT FROM
                ARRAY[
                    'pk_account_access_ticket_entries',
                    'pk_account_access_ticket_mark_charges',
                    'pk_account_access_ticket_mark_served',
                    'pk_account_access_ticket_revocation_marks',
                    'pk_account_access_tickets',
                    'pk_account_audit_log_entries',
                    'pk_account_audit_logs',
                    'pk_account_closure_connections',
                    'pk_account_closures',
                    'pk_account_cloud_connections',
                    'pk_account_device_directive_entries',
                    'pk_account_device_directive_ledgers',
                    'pk_account_device_registries',
                    'pk_account_devices', 'pk_account_email_changes',
                    'pk_account_operation_ledger_entries',
                    'pk_account_operation_ledgers',
                    'pk_account_quota_ledger_entries',
                    'pk_account_quota_ledger_markers',
                    'pk_account_quota_ledgers',
                    'pk_account_vault_backup_pruned_marks',
                    'pk_account_vault_backup_snapshots',
                    'pk_account_vault_backups', 'pk_accounts',
                    'pk_lease_lineage', 'pk_leases',
                    'pk_notification_deliveries', 'pk_outbox_events',
                    'pk_owner_approval_consumptions',
                    'pk_space_audit_log_entries',
                    'pk_space_audit_logs', 'pk_space_cloud_storages',
                    'pk_space_configurations', 'pk_space_invite_slots',
                    'pk_space_invites', 'pk_space_item_deletions',
                    'pk_space_item_uploads', 'pk_space_lifecycles',
                    'pk_space_memberships',
                    'pk_space_operation_ledger_entries',
                    'pk_space_operation_ledgers', 'pk_spaces',
                    'pk_tombstones',
                    'uq_account_audit_log_entries_source_operation',
                    'uq_account_cloud_connections_storage',
                    'uq_account_device_directive_entries_directive',
                    'uq_account_devices_device_id',
                    'uq_account_email_changes_current',
                    'uq_account_operation_ledger_entries_sequence',
                    'uq_lease_lineage_session_position',
                    'uq_leases_lease_session',
                    'uq_notification_delivery_undeleted_refs_key',
                    'uq_outbox_events_dedupe_key',
                    'uq_owner_approval_consumptions_session',
                    'uq_space_audit_log_entries_source_operation',
                    'uq_space_invite_slots_current_invite',
                    'uq_space_invites_invite_space_owner',
                    'uq_space_item_uploads_space_reserve_operation',
                    'uq_space_operation_ledger_entries_sequence',
                    'uq_spaces_space_owner']
        OR (SELECT count(*) FROM pg_constraint AS con
            JOIN pg_class AS c ON c.oid = con.conrelid
            WHERE c.relnamespace = app_schema_oid
                AND con.contype = 'p') <> 43
        OR (SELECT count(*) FROM pg_constraint AS con
            JOIN pg_class AS c ON c.oid = con.conrelid
            WHERE c.relnamespace = app_schema_oid
                AND con.contype = 'u') <> 17
        OR EXISTS (
            SELECT 1 FROM pg_class
            WHERE relnamespace = app_schema_oid
                AND relkind = 'i' AND relowner <> owner_oid)
        OR EXISTS (
            SELECT 1 FROM pg_index AS ix
            JOIN pg_class AS c ON c.oid = ix.indexrelid
            WHERE c.relnamespace = app_schema_oid
                AND (NOT ix.indisvalid OR NOT ix.indisready
                    OR NOT ix.indislive))
        OR EXISTS (
            SELECT 1 FROM pg_index AS ix
            JOIN pg_class AS c ON c.oid = ix.indexrelid
            JOIN pg_class AS t ON t.oid = ix.indrelid
            WHERE c.relnamespace = app_schema_oid
                AND t.relnamespace <> app_schema_oid)
        OR EXISTS (
            SELECT 1 FROM pg_index AS ix
            JOIN pg_class AS ic ON ic.oid = ix.indexrelid
            JOIN pg_class AS t ON t.oid = ix.indrelid
            WHERE t.relnamespace = app_schema_oid
                AND ic.relnamespace <> app_schema_oid)
        OR EXISTS (
            SELECT 1 FROM pg_constraint AS con
            JOIN pg_class AS c ON c.oid = con.conrelid
            WHERE c.relnamespace = app_schema_oid
                AND con.contype IN ('p', 'u')
                AND NOT EXISTS (
                    SELECT 1 FROM pg_index AS ix
                    JOIN pg_class AS ic
                        ON ic.oid = ix.indexrelid
                    WHERE ix.indexrelid = con.conindid
                        AND ix.indrelid = con.conrelid
                        AND ic.relnamespace
                            = app_schema_oid))
        OR (SELECT array_agg(t.tgname || ':' || c.relname
                    || ':' || fn.nspname || '.' || p.proname
                ORDER BY t.tgname COLLATE "C")
            FROM pg_trigger AS t
            JOIN pg_class AS c ON c.oid = t.tgrelid
            JOIN pg_proc AS p ON p.oid = t.tgfoid
            JOIN pg_namespace AS fn
                ON fn.oid = p.pronamespace
            WHERE c.relnamespace = app_schema_oid
                AND p.pronamespace = app_schema_oid
                AND NOT t.tgisinternal) IS DISTINCT FROM
                ARRAY[
                    'trg_account_access_ticket_entries_guard:account_access_ticket_entries:app.guard_account_access_ticket_entries',
                    'trg_account_access_ticket_entries_valid:account_access_ticket_entries:app.validate_account_access_tickets',
                    'trg_account_access_ticket_mark_charges_guard:account_access_ticket_mark_charges:app.guard_account_access_ticket_mark_charges',
                    'trg_account_access_ticket_mark_charges_valid:account_access_ticket_mark_charges:app.validate_account_access_tickets',
                    'trg_account_access_ticket_mark_served_guard:account_access_ticket_mark_served:app.guard_account_access_ticket_mark_served',
                    'trg_account_access_ticket_mark_served_valid:account_access_ticket_mark_served:app.validate_account_access_tickets',
                    'trg_account_access_ticket_refs_guard:account_access_ticket_refs:app.guard_account_access_ticket_refs',
                    'trg_account_access_ticket_refs_valid:account_access_ticket_refs:app.validate_account_access_tickets',
                    'trg_account_access_ticket_revocation_marks_guard:account_access_ticket_revocation_marks:app.guard_account_access_ticket_revocation_marks',
                    'trg_account_access_ticket_revocation_marks_valid:account_access_ticket_revocation_marks:app.validate_account_access_tickets',
                    'trg_account_access_tickets_guard:account_access_tickets:app.guard_account_access_tickets',
                    'trg_account_access_tickets_valid:account_access_tickets:app.validate_account_access_tickets',
                    'trg_account_audit_log_entries_guard:account_audit_log_entries:app.guard_account_audit_log_entries',
                    'trg_account_audit_log_entries_valid:account_audit_log_entries:app.validate_account_audit_log',
                    'trg_account_audit_logs_guard:account_audit_logs:app.guard_account_audit_logs',
                    'trg_account_audit_logs_valid:account_audit_logs:app.validate_account_audit_log',
                    'trg_account_closure_connections_guard:account_closure_connections:app.guard_account_closure_connections',
                    'trg_account_closure_connections_valid:account_closure_connections:app.validate_account_closure',
                    'trg_account_closure_obligations_guard:account_closure_obligations:app.guard_account_closure_obligations',
                    'trg_account_closure_obligations_valid:account_closure_obligations:app.validate_account_closure',
                    'trg_account_closures_guard:account_closures:app.guard_account_closures',
                    'trg_account_closures_valid:account_closures:app.validate_account_closure',
                    'trg_account_cloud_connections_guard:account_cloud_connections:app.guard_account_cloud_connections',
                    'trg_account_cloud_connections_valid:account_cloud_connections:app.validate_account_cloud_connection',
                    'trg_account_device_directive_entries_guard:account_device_directive_entries:app.guard_account_device_directive_entries',
                    'trg_account_device_directive_entries_valid:account_device_directive_entries:app.validate_account_device_directive_ledger',
                    'trg_account_device_directive_ledgers_guard:account_device_directive_ledgers:app.guard_account_device_directive_ledgers',
                    'trg_account_device_directive_ledgers_valid:account_device_directive_ledgers:app.validate_account_device_directive_ledger',
                    'trg_account_device_registries_guard:account_device_registries:app.guard_account_device_registries',
                    'trg_account_device_registries_valid:account_device_registries:app.validate_account_device_registry',
                    'trg_account_devices_guard:account_devices:app.guard_account_devices',
                    'trg_account_devices_valid:account_devices:app.validate_account_device_registry',
                    'trg_account_email_changes_guard:account_email_changes:app.guard_account_email_changes',
                    'trg_account_email_changes_valid:account_email_changes:app.validate_account_email_change',
                    'trg_account_operation_ledger_entries_guard:account_operation_ledger_entries:app.guard_account_operation_ledger_entries',
                    'trg_account_operation_ledger_entries_immutable:account_operation_ledger_entries:app.reject_ledger_mutation',
                    'trg_account_operation_ledger_entries_valid:account_operation_ledger_entries:app.validate_account_ledger',
                    'trg_account_operation_ledgers_guard:account_operation_ledgers:app.guard_account_operation_ledgers',
                    'trg_account_operation_ledgers_valid:account_operation_ledgers:app.validate_account_ledger',
                    'trg_account_quota_ledger_entries_guard:account_quota_ledger_entries:app.guard_account_quota_ledger_entries',
                    'trg_account_quota_ledger_entries_valid:account_quota_ledger_entries:app.validate_account_quota_ledger',
                    'trg_account_quota_ledger_markers_guard:account_quota_ledger_markers:app.guard_account_quota_ledger_markers',
                    'trg_account_quota_ledger_markers_valid:account_quota_ledger_markers:app.validate_account_quota_ledger',
                    'trg_account_quota_ledgers_guard:account_quota_ledgers:app.guard_account_quota_ledgers',
                    'trg_account_quota_ledgers_valid:account_quota_ledgers:app.validate_account_quota_ledger',
                    'trg_account_vault_backup_pruned_marks_guard:account_vault_backup_pruned_marks:app.guard_account_vault_backup_pruned_marks',
                    'trg_account_vault_backup_pruned_marks_valid:account_vault_backup_pruned_marks:app.validate_account_vault_backup',
                    'trg_account_vault_backup_snapshots_guard:account_vault_backup_snapshots:app.guard_account_vault_backup_snapshots',
                    'trg_account_vault_backup_snapshots_valid:account_vault_backup_snapshots:app.validate_account_vault_backup',
                    'trg_account_vault_backups_guard:account_vault_backups:app.guard_account_vault_backups',
                    'trg_account_vault_backups_valid:account_vault_backups:app.validate_account_vault_backup',
                    'trg_accounts_guard:accounts:app.guard_accounts',
                    'trg_accounts_ledger_valid:accounts:app.validate_account_ledger',
                    'trg_lease_lineage_guard:lease_lineage:app.guard_lease_lineage',
                    'trg_lease_lineage_session_valid:lease_lineage:app.validate_lease_session',
                    'trg_leases_guard:leases:app.guard_leases',
                    'trg_leases_session_valid:leases:app.validate_lease_session',
                    'trg_notification_deliveries_guard:notification_deliveries:app.guard_notification_deliveries',
                    'trg_notification_deliveries_valid:notification_deliveries:app.validate_notification_delivery',
                    'trg_notification_delivery_undeleted_refs_guard:notification_delivery_undeleted_refs:app.guard_notification_delivery_undeleted_refs',
                    'trg_notification_delivery_undeleted_refs_valid:notification_delivery_undeleted_refs:app.validate_notification_delivery',
                    'trg_outbox_events_guard:outbox_events:app.guard_outbox_events',
                    'trg_owner_approval_consumptions_guard:owner_approval_consumptions:app.guard_owner_approval_consumptions',
                    'trg_space_audit_log_entries_guard:space_audit_log_entries:app.guard_space_audit_log_entries',
                    'trg_space_audit_log_entries_valid:space_audit_log_entries:app.validate_space_audit_log',
                    'trg_space_audit_logs_guard:space_audit_logs:app.guard_space_audit_logs',
                    'trg_space_audit_logs_valid:space_audit_logs:app.validate_space_audit_log',
                    'trg_space_cloud_storages_guard:space_cloud_storages:app.guard_space_cloud_storages',
                    'trg_space_cloud_storages_valid:space_cloud_storages:app.validate_space_cloud_storage',
                    'trg_space_configurations_guard:space_configurations:app.guard_space_configurations',
                    'trg_space_configurations_valid:space_configurations:app.validate_space_configuration',
                    'trg_space_invite_slots_guard:space_invite_slots:app.guard_space_invite_slots',
                    'trg_space_invite_slots_valid:space_invite_slots:app.validate_invite_slot',
                    'trg_space_invites_guard:space_invites:app.guard_space_invites',
                    'trg_space_invites_slot_valid:space_invites:app.validate_invite_slot',
                    'trg_space_item_deletions_guard:space_item_deletions:app.guard_space_item_deletions',
                    'trg_space_item_deletions_valid:space_item_deletions:app.validate_space_item_deletion',
                    'trg_space_item_uploads_guard:space_item_uploads:app.guard_space_item_uploads',
                    'trg_space_item_uploads_valid:space_item_uploads:app.validate_space_item_upload',
                    'trg_space_lifecycles_guard:space_lifecycles:app.guard_space_lifecycles',
                    'trg_space_lifecycles_valid:space_lifecycles:app.validate_space_lifecycle',
                    'trg_space_memberships_guard:space_memberships:app.guard_space_memberships',
                    'trg_space_memberships_valid:space_memberships:app.validate_space_membership',
                    'trg_space_operation_ledger_entries_guard:space_operation_ledger_entries:app.guard_space_operation_ledger_entries',
                    'trg_space_operation_ledger_entries_immutable:space_operation_ledger_entries:app.reject_ledger_mutation',
                    'trg_space_operation_ledger_entries_valid:space_operation_ledger_entries:app.validate_space_ledger',
                    'trg_space_operation_ledgers_guard:space_operation_ledgers:app.guard_space_operation_ledgers',
                    'trg_space_operation_ledgers_valid:space_operation_ledgers:app.validate_space_ledger',
                    'trg_spaces_guard:spaces:app.guard_spaces',
                    'trg_spaces_invite_slot_valid:spaces:app.validate_invite_slot',
                    'trg_spaces_ledger_valid:spaces:app.validate_space_ledger',
                    'trg_tombstones_guard:tombstones:app.guard_tombstones']
        OR EXISTS (
            SELECT 1 FROM pg_trigger AS t
            JOIN pg_class AS c ON c.oid = t.tgrelid
            WHERE c.relnamespace = app_schema_oid
                AND NOT t.tgisinternal
                AND t.tgenabled <> 'O')
        OR EXISTS (
            SELECT 1 FROM pg_trigger AS t
            JOIN pg_class AS c ON c.oid = t.tgrelid
            JOIN pg_proc AS p ON p.oid = t.tgfoid
            WHERE c.relnamespace = app_schema_oid
                AND NOT t.tgisinternal
                AND p.pronamespace <> app_schema_oid)
        OR EXISTS (
            SELECT 1 FROM pg_type AS t
            WHERE t.typnamespace = app_schema_oid
                AND t.typrelid NOT IN (
                    SELECT oid FROM pg_class
                    WHERE relnamespace = app_schema_oid
                        AND relkind = 'r')
                AND t.typelem NOT IN (
                    SELECT oid FROM pg_type
                    WHERE typnamespace = app_schema_oid
                        AND typrelid IN (
                            SELECT oid FROM pg_class
                            WHERE relnamespace = app_schema_oid
                                AND relkind = 'r')))
        OR EXISTS (SELECT 1 FROM pg_collation
            WHERE collnamespace = app_schema_oid)
        OR EXISTS (SELECT 1 FROM pg_operator
            WHERE oprnamespace = app_schema_oid)
        OR EXISTS (SELECT 1 FROM pg_opclass
            WHERE opcnamespace = app_schema_oid)
        OR EXISTS (SELECT 1 FROM pg_opfamily
            WHERE opfnamespace = app_schema_oid)
        OR EXISTS (SELECT 1 FROM pg_conversion
            WHERE connamespace = app_schema_oid)
        OR EXISTS (SELECT 1 FROM pg_ts_config
            WHERE cfgnamespace = app_schema_oid)
        OR EXISTS (SELECT 1 FROM pg_ts_dict
            WHERE dictnamespace = app_schema_oid)
        OR EXISTS (SELECT 1 FROM pg_ts_parser
            WHERE prsnamespace = app_schema_oid)
        OR EXISTS (SELECT 1 FROM pg_ts_template
            WHERE tmplnamespace = app_schema_oid)
        OR EXISTS (SELECT 1 FROM pg_extension
            WHERE extnamespace = app_schema_oid)
        OR EXISTS (
            SELECT 1 FROM pg_rewrite AS rw
            JOIN pg_class AS c ON c.oid = rw.ev_class
            WHERE c.relnamespace = app_schema_oid)
        OR EXISTS (
            SELECT 1 FROM pg_statistic_ext AS se
            WHERE se.stxnamespace = app_schema_oid
                OR se.stxrelid IN (
                    SELECT oid FROM pg_class
                    WHERE relnamespace = app_schema_oid
                        AND relkind = 'r'))
        OR EXISTS (
            SELECT 1 FROM pg_inherits AS inh
            WHERE inh.inhparent IN (
                    SELECT oid FROM pg_class
                    WHERE relnamespace = app_schema_oid
                        AND relkind = 'r')
                OR inh.inhrelid IN (
                    SELECT oid FROM pg_class
                    WHERE relnamespace = app_schema_oid
                        AND relkind = 'r'))
        OR EXISTS (SELECT 1 FROM pg_publication
            WHERE puballtables)
        OR EXISTS (SELECT 1 FROM pg_publication_namespace
            WHERE pnnspid = app_schema_oid)
        OR EXISTS (
            SELECT 1 FROM pg_publication_rel AS pr
            JOIN pg_class AS c ON c.oid = pr.prrelid
            WHERE c.relnamespace = app_schema_oid) THEN
        RAISE EXCEPTION 'duetvault grants preflight failed';
    END IF;
    -- Definition hashes, derived by the static checker from
    -- the frozen 0001..0018 inventories and file text, so a
    -- same-named object recreated with a different definition
    -- fails here instead of passing on name alone: function
    -- name/schema-qualified return type (pg_catalog.trigger
    -- or pg_catalog.void, never a same-named type from
    -- another schema)/SHA-256 of prosrc exactly as sent
    -- (UTF8, LF; a runner that rewrites line endings fails
    -- closed), trigger name/table/schema-qualified function
    -- (app.<function>, pronamespace asserted equal to schema
    -- app in the hash query as in the array above, so the
    -- hash cannot pass on proname alone for a same-named
    -- function outside app)/tgtype (timing,
    -- events, row) and deferrable flags with no WHEN clause,
    -- no trigger arguments and no transition tables, column
    -- table/name/type/nullability/position/collation, the
    -- collation as schema.name:provider:deterministic
    -- (pg_catalog.default:d:true for text) so a same-named
    -- collation from another schema, provider or determinism
    -- cannot pass on collname alone (the column type itself
    -- is format_type under the pinned empty search_path
    -- asserted above, which schema-qualifies any type
    -- outside pg_catalog, so a same-named type from another
    -- schema cannot pass on typname alone either), for all
    -- 846 columns
    -- with no dropped, generated or identity
    -- column and no column default, constraint table/name/
    -- type for all 618 constraints (401 check, 113 foreign
    -- key, 43 primary key, 17 unique, 44 constraint trigger;
    -- each constraint anchored by conrelid on a table in
    -- schema app, foreign keys additionally bounded by the
    -- confrelid schema-boundary assert below and primary
    -- key/unique constraints by the conindid assert above)
    -- with every foreign key RESTRICT/NO ACTION/match simple,
    -- validated, inheritable, local, and exactly the five
    -- deferrable-initially-deferred foreign keys, and index
    -- name/schema-qualified table (app.<table>, indrelid
    -- asserted in schema app in the hash query as above)/
    -- unique/primary/partial for all 136 indexes,
    -- none clustered or exclusion and all immediate. This is
    -- still not full definition equivalence: check/FK
    -- expressions and target columns, index key columns,
    -- predicate, opclass and ordering, and column storage
    -- rest on the reviewed migration chain (see header).
    IF encode(sha256(convert_to(coalesce((
            SELECT string_agg(p.proname || ':' || tn.nspname
                    || '.' || t.typname
                    || ':' || encode(sha256(convert_to(
                        p.prosrc, 'UTF8')), 'hex'), ','
                ORDER BY p.proname COLLATE "C")
            FROM pg_proc AS p
            JOIN pg_type AS t ON t.oid = p.prorettype
            JOIN pg_namespace AS tn ON tn.oid = t.typnamespace
            WHERE p.pronamespace = app_schema_oid), ''),
            'UTF8')), 'hex')
            <> 'e4a59a3fd3f5414fae4a2db35924de76904499fdb95ac4508aada1c19cf94c51'
        OR encode(sha256(convert_to(coalesce((
            SELECT string_agg(t.tgname || ':' || c.relname
                    || ':' || fn.nspname || '.' || p.proname
                    || ':' || t.tgtype
                    || ':' || t.tgdeferrable || ':'
                    || t.tginitdeferred, ','
                ORDER BY t.tgname COLLATE "C")
            FROM pg_trigger AS t
            JOIN pg_class AS c ON c.oid = t.tgrelid
            JOIN pg_proc AS p ON p.oid = t.tgfoid
            JOIN pg_namespace AS fn
                ON fn.oid = p.pronamespace
            WHERE c.relnamespace = app_schema_oid
                AND p.pronamespace = app_schema_oid
                AND NOT t.tgisinternal), ''), 'UTF8')),
            'hex')
            <> '3a512c2f193608414e0fe629f26924ae1b16cf99aaf39bc76c33d4638bfd1ea4'
        OR EXISTS (
            SELECT 1 FROM pg_trigger AS t
            JOIN pg_class AS c ON c.oid = t.tgrelid
            WHERE c.relnamespace = app_schema_oid
                AND NOT t.tgisinternal
                AND (t.tgqual IS NOT NULL
                    OR t.tgargs <> ''::bytea
                    OR t.tgoldtable IS NOT NULL
                    OR t.tgnewtable IS NOT NULL))
        OR encode(sha256(convert_to(coalesce((
            SELECT string_agg(c.relname || '.' || at.attname
                    || ':' || format_type(at.atttypid,
                        at.atttypmod)
                    || ':' || at.attnotnull || ':'
                    || at.attnum || ':'
                    || CASE WHEN at.attcollation = 0
                        THEN '-'
                        ELSE (SELECT cn.nspname || '.'
                                || co.collname || ':'
                                || co.collprovider || ':'
                                || co.collisdeterministic
                            FROM pg_collation AS co
                            JOIN pg_namespace AS cn
                                ON cn.oid = co.collnamespace
                            WHERE co.oid = at.attcollation)
                        END, ','
                ORDER BY c.relname COLLATE "C", at.attnum)
            FROM pg_attribute AS at
            JOIN pg_class AS c ON c.oid = at.attrelid
            WHERE c.relnamespace = app_schema_oid
                AND c.relkind = 'r' AND at.attnum > 0
                AND NOT at.attisdropped), ''), 'UTF8')),
            'hex')
            <> 'd46a53f98674e6788c64c735feff3c23e73d9036f1a31ceda37af82512ab23d3'
        OR EXISTS (
            SELECT 1 FROM pg_attribute AS at
            JOIN pg_class AS c ON c.oid = at.attrelid
            WHERE c.relnamespace = app_schema_oid
                AND c.relkind = 'r' AND at.attnum > 0
                AND (at.attisdropped
                    OR at.attgenerated <> ''
                    OR at.attidentity <> ''))
        OR EXISTS (
            SELECT 1 FROM pg_attrdef AS d
            JOIN pg_class AS c ON c.oid = d.adrelid
            WHERE c.relnamespace = app_schema_oid)
        OR encode(sha256(convert_to(coalesce((
            SELECT string_agg(c.relname || ':' || con.conname
                    || ':' || con.contype, ','
                ORDER BY c.relname COLLATE "C",
                    con.conname COLLATE "C")
            FROM pg_constraint AS con
            JOIN pg_class AS c ON c.oid = con.conrelid
            WHERE c.relnamespace = app_schema_oid), ''),
            'UTF8')), 'hex')
            <> '2e150c46dfab31014ef6388013a31023eb66c7696663addd17228195bb1e0948'
        OR (SELECT count(*) FROM pg_constraint AS con
            JOIN pg_class AS c ON c.oid = con.conrelid
            WHERE c.relnamespace = app_schema_oid
                AND con.contype = 'c') <> 401
        OR (SELECT count(*) FROM pg_constraint AS con
            JOIN pg_class AS c ON c.oid = con.conrelid
            WHERE c.relnamespace = app_schema_oid
                AND con.contype = 'f') <> 113
        OR (SELECT count(*) FROM pg_constraint AS con
            JOIN pg_class AS c ON c.oid = con.conrelid
            WHERE c.relnamespace = app_schema_oid
                AND con.contype = 't') <> 44
        OR (SELECT count(*) FROM pg_constraint AS con
            JOIN pg_class AS c ON c.oid = con.conrelid
            WHERE c.relnamespace = app_schema_oid
                AND con.contype = 'f' AND con.condeferrable
                AND con.coninitdeferred) <> 5
        OR EXISTS (
            SELECT 1 FROM pg_constraint AS con
            JOIN pg_class AS c ON c.oid = con.conrelid
            WHERE c.relnamespace = app_schema_oid
                AND (NOT con.convalidated OR con.connoinherit
                    OR NOT con.conislocal
                    OR con.coninhcount <> 0
                    OR (con.contype = 'f'
                        AND (con.confupdtype <> 'a'
                            OR con.confdeltype <> 'r'
                            OR con.confmatchtype <> 's'))
                    OR (con.condeferrable
                        AND NOT (con.contype = 'f'
                            AND con.coninitdeferred))
                    OR (con.coninitdeferred
                        AND NOT con.condeferrable)))
        OR encode(sha256(convert_to(coalesce((
            SELECT string_agg(c.relname || ':' || tn.nspname
                    || '.' || t.relname
                    || ':' || ix.indisunique || ':'
                    || ix.indisprimary || ':'
                    || (ix.indpred IS NOT NULL), ','
                ORDER BY c.relname COLLATE "C")
            FROM pg_index AS ix
            JOIN pg_class AS c ON c.oid = ix.indexrelid
            JOIN pg_class AS t ON t.oid = ix.indrelid
            JOIN pg_namespace AS tn
                ON tn.oid = t.relnamespace
            WHERE c.relnamespace = app_schema_oid
                AND t.relnamespace = app_schema_oid), ''),
            'UTF8')), 'hex')
            <> '4b84f1d851dbe050bea1bec9167bf3805594e380f5045afbd97005d97a640267'
        OR EXISTS (
            SELECT 1 FROM pg_index AS ix
            JOIN pg_class AS c ON c.oid = ix.indexrelid
            WHERE c.relnamespace = app_schema_oid
                AND (ix.indisclustered OR ix.indisexclusion
                    OR NOT ix.indimmediate)) THEN
        RAISE EXCEPTION 'duetvault grants preflight failed';
    END IF;
    -- No foreign key crosses the schema app boundary in
    -- either direction: a table outside app referencing an
    -- app table (confrelid in app, conrelid outside) would
    -- plant internal RI triggers on the app table that block
    -- purge deletes and updates the guards expect to work,
    -- and an app table referencing a table outside app would
    -- make the frozen 113 keys depend on an uninventoried
    -- target. The internal triggers those 113 keys create
    -- are then inventoried exactly, not merely ignored as
    -- tgisinternal: every internal trigger on an app table
    -- belongs to one of the 113 keys (tgconstraint set, both
    -- sides in app), runs one of the four pg_catalog RI
    -- functions the frozen actions produce -- check_ins and
    -- check_upd on the referencing table, restrict_del
    -- (ON DELETE RESTRICT) and noaction_upd (ON UPDATE
    -- NO ACTION) on the referenced table -- is enabled, and
    -- carries no WHEN clause, arguments or transition
    -- tables; each key has exactly those four distinct RI
    -- functions among its internal triggers (their namespace
    -- asserted pg_catalog by name, kept distinct from the
    -- schema-app namespace asserted for the 92 guard/
    -- validator trigger functions above), and the total
    -- on app tables is exactly 452 (113 x 4). Any other
    -- internal trigger, a missing or duplicated RI trigger,
    -- or an RI trigger of an app key planted on a table
    -- outside app (the per-key count is over all tables)
    -- fails here.
    IF EXISTS (
            SELECT 1 FROM pg_constraint AS con
            WHERE con.contype = 'f'
                AND ((con.confrelid IN (
                        SELECT oid FROM pg_class
                        WHERE relnamespace = app_schema_oid)
                    AND con.conrelid NOT IN (
                        SELECT oid FROM pg_class
                        WHERE relnamespace = app_schema_oid))
                OR (con.conrelid IN (
                        SELECT oid FROM pg_class
                        WHERE relnamespace = app_schema_oid)
                    AND con.confrelid NOT IN (
                        SELECT oid FROM pg_class
                        WHERE relnamespace = app_schema_oid))))
        OR EXISTS (
            SELECT 1 FROM pg_trigger AS t
            JOIN pg_class AS c ON c.oid = t.tgrelid
            WHERE c.relnamespace = app_schema_oid
                AND t.tgisinternal
                AND (t.tgconstraint = '0'::oid
                    OR t.tgenabled <> 'O'
                    OR t.tgqual IS NOT NULL
                    OR t.tgargs <> ''::bytea
                    OR t.tgoldtable IS NOT NULL
                    OR t.tgnewtable IS NOT NULL
                    OR NOT EXISTS (
                        SELECT 1 FROM pg_constraint AS con
                        JOIN pg_proc AS p ON p.oid = t.tgfoid
                        JOIN pg_namespace AS n
                            ON n.oid = p.pronamespace
                        WHERE con.oid = t.tgconstraint
                            AND con.contype = 'f'
                            AND con.conrelid IN (
                                SELECT oid FROM pg_class
                                WHERE relnamespace
                                    = app_schema_oid)
                            AND con.confrelid IN (
                                SELECT oid FROM pg_class
                                WHERE relnamespace
                                    = app_schema_oid)
                            AND n.nspname = 'pg_catalog'
                            AND ((p.proname IN (
                                    'RI_FKey_check_ins',
                                    'RI_FKey_check_upd')
                                AND t.tgrelid = con.conrelid)
                            OR (p.proname IN (
                                    'RI_FKey_restrict_del',
                                    'RI_FKey_noaction_upd')
                                AND t.tgrelid
                                    = con.confrelid)))))
        OR EXISTS (
            SELECT 1 FROM pg_constraint AS con
            JOIN pg_class AS c ON c.oid = con.conrelid
            WHERE c.relnamespace = app_schema_oid
                AND con.contype = 'f'
                AND ((SELECT count(*) FROM pg_trigger AS t
                        WHERE t.tgconstraint = con.oid
                            AND t.tgisinternal) <> 4
                    OR (SELECT count(DISTINCT t.tgfoid)
                        FROM pg_trigger AS t
                        WHERE t.tgconstraint = con.oid
                            AND t.tgisinternal) <> 4))
        OR (SELECT count(*) FROM pg_trigger AS t
            JOIN pg_class AS c ON c.oid = t.tgrelid
            WHERE c.relnamespace = app_schema_oid
                AND t.tgisinternal) <> 452 THEN
        RAISE EXCEPTION 'duetvault grants preflight failed';
    END IF;
    -- The owner owns nothing outside schema app, and the other
    -- three roles own no table, index, function or type at
    -- all: objects created as the migrator instead of via SET
    -- ROLE owner, or a broker schema prepared early, fail
    -- here. The only exception is TOAST storage of the app
    -- tables themselves: a toast table (reltoastrelid of an
    -- app table) and its index in pg_toast, and that toast
    -- table's row type and array type, are owned by the owner
    -- by construction and must not fail the preflight; any
    -- other pg_toast object owned by a design role still
    -- fails.
    IF EXISTS (
            SELECT 1 FROM pg_class AS c
            WHERE c.relowner IN (migrator_oid, app_oid,
                    worker_oid)
                OR (c.relowner = owner_oid
                    AND c.relnamespace <> app_schema_oid
                    AND NOT (c.relnamespace = (SELECT oid
                            FROM pg_namespace
                            WHERE nspname = 'pg_toast')
                        AND (c.oid IN (
                                SELECT reltoastrelid
                                FROM pg_class
                                WHERE relnamespace
                                        = app_schema_oid
                                    AND relkind = 'r'
                                    AND reltoastrelid <> 0)
                            OR c.oid IN (
                                SELECT indexrelid FROM pg_index
                                WHERE indrelid IN (
                                    SELECT reltoastrelid
                                    FROM pg_class
                                    WHERE relnamespace
                                            = app_schema_oid
                                        AND relkind = 'r'
                                        AND reltoastrelid
                                            <> 0))))))
        OR EXISTS (
            SELECT 1 FROM pg_proc
            WHERE proowner IN (migrator_oid, app_oid, worker_oid)
                OR (proowner = owner_oid
                    AND pronamespace <> app_schema_oid))
        OR EXISTS (
            SELECT 1 FROM pg_type AS t
            WHERE t.typowner IN (migrator_oid, app_oid,
                    worker_oid)
                OR (t.typowner = owner_oid
                    AND t.typnamespace <> app_schema_oid
                    AND NOT (t.typnamespace = (SELECT oid
                            FROM pg_namespace
                            WHERE nspname = 'pg_toast')
                        AND (t.typrelid IN (
                                SELECT reltoastrelid
                                FROM pg_class
                                WHERE relnamespace
                                        = app_schema_oid
                                    AND relkind = 'r'
                                    AND reltoastrelid <> 0)
                            OR t.typelem IN (
                                SELECT oid FROM pg_type
                                WHERE typrelid IN (
                                    SELECT reltoastrelid
                                    FROM pg_class
                                    WHERE relnamespace
                                            = app_schema_oid
                                        AND relkind = 'r'
                                        AND reltoastrelid
                                            <> 0)))))) THEN
        RAISE EXCEPTION 'duetvault grants preflight failed';
    END IF;
    -- No pre-existing grant drift: schema, table, function and
    -- type ACLs in app carry no entry for anyone but the owner
    -- (the grants below are the first ones ever made; a null
    -- typacl on a table row/array type is the implicit PUBLIC
    -- USAGE, gated by schema USAGE below and left in place,
    -- while future types lose it by default privilege), no
    -- column ACL exists, and no default-privilege row exists
    -- yet for any of the four roles in any schema.
    IF EXISTS (
            SELECT 1 FROM pg_namespace AS n
            CROSS JOIN LATERAL aclexplode(
                coalesce(n.nspacl, '{}'::aclitem[])) AS a
            WHERE n.oid = app_schema_oid
                AND (a.grantee <> owner_oid
                    OR a.grantor <> owner_oid))
        OR EXISTS (
            SELECT 1 FROM pg_class AS c
            CROSS JOIN LATERAL aclexplode(
                coalesce(c.relacl, '{}'::aclitem[])) AS a
            WHERE c.relnamespace = app_schema_oid
                AND (a.grantee <> owner_oid
                    OR a.grantor <> owner_oid))
        OR EXISTS (
            SELECT 1 FROM pg_proc AS p
            CROSS JOIN LATERAL aclexplode(
                coalesce(p.proacl, '{}'::aclitem[])) AS a
            WHERE p.pronamespace = app_schema_oid
                AND (a.grantee <> owner_oid
                    OR a.grantor <> owner_oid))
        OR EXISTS (
            SELECT 1 FROM pg_type AS t
            CROSS JOIN LATERAL aclexplode(
                coalesce(t.typacl, '{}'::aclitem[])) AS a
            WHERE t.typnamespace = app_schema_oid
                AND (a.grantee <> owner_oid
                    OR a.grantor <> owner_oid))
        OR EXISTS (
            SELECT 1 FROM pg_attribute AS at
            JOIN pg_class AS c ON c.oid = at.attrelid
            WHERE c.relnamespace = app_schema_oid
                AND at.attacl IS NOT NULL)
        OR EXISTS (
            SELECT 1 FROM pg_default_acl
            WHERE defaclrole IN (owner_oid, migrator_oid, app_oid,
                worker_oid)) THEN
        RAISE EXCEPTION 'duetvault grants preflight failed';
    END IF;
    -- No drift outside schema app either, whether it predates
    -- bootstrap or appeared during the chain: no event trigger
    -- or subscription in this database, and no grant to PUBLIC
    -- or to any of the four roles on any schema, relation,
    -- column, function (a null proacl is the implicit PUBLIC
    -- EXECUTE, SECURITY DEFINER or not) or type (a null typacl
    -- is the implicit PUBLIC USAGE) outside
    -- pg_catalog/information_schema/pg_toast and app, no
    -- foreign data wrapper/server grant or ownership, no user
    -- mapping for PUBLIC or the four roles, no large object
    -- owned by or granted to them, no publication, tablespace
    -- or language ownership or grant touching them (stock
    -- PUBLIC USAGE on languages and the pg_catalog/
    -- information_schema catalog baseline are left alone and
    -- recorded as residual), and no grant to the four roles on
    -- another database. A provider extension outside app is
    -- judged by its grants, not its existence: it may exist
    -- only insofar as none of its objects is granted that way,
    -- so an extension installed with default PUBLIC EXECUTE/
    -- USAGE fails here until an administrator revokes it.
    -- Temporary schemas of other sessions are excluded; TEMP
    -- privilege is asserted absent on this database above.
    IF EXISTS (SELECT 1 FROM pg_event_trigger)
        OR EXISTS (
            SELECT 1 FROM pg_subscription
            WHERE subdbid = (SELECT oid FROM pg_database
                WHERE datname = current_database()))
        OR EXISTS (
            SELECT 1 FROM pg_namespace AS n
            CROSS JOIN LATERAL aclexplode(
                coalesce(n.nspacl, '{}'::aclitem[])) AS a
            WHERE n.oid <> app_schema_oid
                AND n.nspname NOT IN ('pg_catalog',
                    'information_schema', 'pg_toast')
                AND n.nspname NOT LIKE 'pg\_temp\_%'
                AND n.nspname NOT LIKE 'pg\_toast\_temp\_%'
                AND a.grantee IN (0, owner_oid, migrator_oid,
                    app_oid, worker_oid))
        OR EXISTS (
            SELECT 1 FROM pg_class AS c
            JOIN pg_namespace AS n ON n.oid = c.relnamespace
            CROSS JOIN LATERAL aclexplode(
                coalesce(c.relacl, '{}'::aclitem[])) AS a
            WHERE n.oid <> app_schema_oid
                AND n.nspname NOT IN ('pg_catalog',
                    'information_schema', 'pg_toast')
                AND n.nspname NOT LIKE 'pg\_temp\_%'
                AND n.nspname NOT LIKE 'pg\_toast\_temp\_%'
                AND a.grantee IN (0, owner_oid, migrator_oid,
                    app_oid, worker_oid))
        OR EXISTS (
            SELECT 1 FROM pg_attribute AS at
            JOIN pg_class AS c ON c.oid = at.attrelid
            JOIN pg_namespace AS n ON n.oid = c.relnamespace
            CROSS JOIN LATERAL aclexplode(
                coalesce(at.attacl, '{}'::aclitem[])) AS a
            WHERE n.oid <> app_schema_oid
                AND n.nspname NOT IN ('pg_catalog',
                    'information_schema', 'pg_toast')
                AND n.nspname NOT LIKE 'pg\_temp\_%'
                AND n.nspname NOT LIKE 'pg\_toast\_temp\_%'
                AND a.grantee IN (0, owner_oid, migrator_oid,
                    app_oid, worker_oid))
        OR EXISTS (
            SELECT 1 FROM pg_proc AS p
            JOIN pg_namespace AS n ON n.oid = p.pronamespace
            WHERE n.oid <> app_schema_oid
                AND n.nspname NOT IN ('pg_catalog',
                    'information_schema', 'pg_toast')
                AND n.nspname NOT LIKE 'pg\_temp\_%'
                AND n.nspname NOT LIKE 'pg\_toast\_temp\_%'
                AND (p.proacl IS NULL
                    OR EXISTS (
                        SELECT 1 FROM aclexplode(p.proacl) AS a
                        WHERE a.grantee IN (0, owner_oid,
                            migrator_oid, app_oid,
                            worker_oid))))
        OR EXISTS (
            SELECT 1 FROM pg_type AS t
            JOIN pg_namespace AS n ON n.oid = t.typnamespace
            WHERE n.oid <> app_schema_oid
                AND n.nspname NOT IN ('pg_catalog',
                    'information_schema', 'pg_toast')
                AND n.nspname NOT LIKE 'pg\_temp\_%'
                AND n.nspname NOT LIKE 'pg\_toast\_temp\_%'
                AND (t.typacl IS NULL
                    OR EXISTS (
                        SELECT 1 FROM aclexplode(t.typacl) AS a
                        WHERE a.grantee IN (0, owner_oid,
                            migrator_oid, app_oid,
                            worker_oid))))
        OR EXISTS (
            SELECT 1 FROM pg_foreign_data_wrapper AS w
            WHERE w.fdwowner IN (owner_oid, migrator_oid,
                    app_oid, worker_oid)
                OR EXISTS (
                    SELECT 1 FROM aclexplode(
                        coalesce(w.fdwacl,
                            '{}'::aclitem[])) AS a
                    WHERE a.grantee IN (0, owner_oid,
                        migrator_oid, app_oid, worker_oid)))
        OR EXISTS (
            SELECT 1 FROM pg_foreign_server AS s
            WHERE s.srvowner IN (owner_oid, migrator_oid,
                    app_oid, worker_oid)
                OR EXISTS (
                    SELECT 1 FROM aclexplode(
                        coalesce(s.srvacl,
                            '{}'::aclitem[])) AS a
                    WHERE a.grantee IN (0, owner_oid,
                        migrator_oid, app_oid, worker_oid)))
        OR EXISTS (
            SELECT 1 FROM pg_user_mappings
            WHERE umuser IN (0, owner_oid, migrator_oid,
                app_oid, worker_oid))
        OR EXISTS (
            SELECT 1 FROM pg_largeobject_metadata AS lo
            WHERE lo.lomowner IN (owner_oid, migrator_oid,
                    app_oid, worker_oid)
                OR EXISTS (
                    SELECT 1 FROM aclexplode(
                        coalesce(lo.lomacl,
                            '{}'::aclitem[])) AS a
                    WHERE a.grantee IN (0, owner_oid,
                        migrator_oid, app_oid, worker_oid)))
        OR EXISTS (
            SELECT 1 FROM pg_publication
            WHERE pubowner IN (owner_oid, migrator_oid,
                app_oid, worker_oid))
        OR EXISTS (
            SELECT 1 FROM pg_tablespace AS ts
            WHERE ts.spcowner IN (owner_oid, migrator_oid,
                    app_oid, worker_oid)
                OR EXISTS (
                    SELECT 1 FROM aclexplode(
                        coalesce(ts.spcacl,
                            '{}'::aclitem[])) AS a
                    WHERE a.grantee IN (0, owner_oid,
                        migrator_oid, app_oid, worker_oid)))
        OR EXISTS (
            SELECT 1 FROM pg_language AS l
            WHERE l.lanowner IN (owner_oid, migrator_oid,
                    app_oid, worker_oid)
                OR EXISTS (
                    SELECT 1 FROM aclexplode(
                        coalesce(l.lanacl,
                            '{}'::aclitem[])) AS a
                    WHERE a.grantee IN (owner_oid, migrator_oid,
                        app_oid, worker_oid)))
        OR EXISTS (
            SELECT 1 FROM pg_database AS d
            WHERE d.datname <> current_database()
                AND (d.datdba IN (owner_oid, migrator_oid,
                        app_oid, worker_oid)
                    OR EXISTS (
                        SELECT 1 FROM aclexplode(
                            coalesce(d.datacl,
                                '{}'::aclitem[])) AS a
                        WHERE a.grantee IN (owner_oid,
                            migrator_oid, app_oid,
                            worker_oid)))) THEN
        RAISE EXCEPTION 'duetvault grants preflight failed';
    END IF;
END
$$;

-- PUBLIC starts from nothing on every object kind in schema app,
-- including the default EXECUTE on functions.
REVOKE ALL ON SCHEMA app FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA app FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA app FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA app FROM PUBLIC;

GRANT USAGE ON SCHEMA app TO duetvault_app, duetvault_worker;

-- App: read and append on all 46 tables, named one by one. A
-- future table gets nothing until a reviewed migration grants
-- it explicitly; GRANT ON ALL TABLES is never used for app or
-- worker.
GRANT SELECT, INSERT ON
    app.account_access_ticket_entries,
    app.account_access_ticket_mark_charges,
    app.account_access_ticket_mark_served,
    app.account_access_ticket_refs,
    app.account_access_ticket_revocation_marks,
    app.account_access_tickets, app.account_audit_log_entries,
    app.account_audit_logs, app.account_closure_connections,
    app.account_closure_obligations, app.account_closures,
    app.account_cloud_connections, app.account_device_directive_entries,
    app.account_device_directive_ledgers, app.account_device_registries,
    app.account_devices, app.account_email_changes,
    app.account_operation_ledger_entries, app.account_operation_ledgers,
    app.account_quota_ledger_entries, app.account_quota_ledger_markers,
    app.account_quota_ledgers, app.account_vault_backup_pruned_marks,
    app.account_vault_backup_snapshots, app.account_vault_backups,
    app.accounts, app.lease_lineage, app.leases,
    app.notification_deliveries,
    app.notification_delivery_undeleted_refs, app.outbox_events,
    app.owner_approval_consumptions, app.space_audit_log_entries,
    app.space_audit_logs, app.space_cloud_storages,
    app.space_configurations, app.space_invite_slots, app.space_invites,
    app.space_item_deletions, app.space_item_uploads,
    app.space_lifecycles, app.space_memberships,
    app.space_operation_ledger_entries, app.space_operation_ledgers,
    app.spaces, app.tombstones
    TO duetvault_app;

-- App: UPDATE only on the 30 mutable tables. The 16 excluded
-- tables are append-only or worker-owned: lease_lineage,
-- owner_approval_consumptions, the two operation-ledger entry
-- tables, tombstones, the two audit-log entry tables,
-- account_quota_ledger_markers,
-- notification_delivery_undeleted_refs,
-- account_vault_backup_pruned_marks, the five
-- account_access_ticket mark/ref tables, outbox_events and
-- notification_deliveries.
GRANT UPDATE ON
    app.account_access_ticket_entries, app.account_access_tickets,
    app.account_audit_logs, app.account_closure_connections,
    app.account_closure_obligations, app.account_closures,
    app.account_cloud_connections, app.account_device_directive_entries,
    app.account_device_directive_ledgers, app.account_device_registries,
    app.account_devices, app.account_email_changes,
    app.account_operation_ledgers, app.account_quota_ledger_entries,
    app.account_quota_ledgers, app.account_vault_backup_snapshots,
    app.account_vault_backups, app.accounts, app.leases,
    app.space_audit_logs, app.space_cloud_storages,
    app.space_configurations, app.space_invite_slots, app.space_invites,
    app.space_item_deletions, app.space_item_uploads,
    app.space_lifecycles, app.space_memberships,
    app.space_operation_ledgers, app.spaces
    TO duetvault_app;

-- App: DELETE only where a guard already gates a purge path:
-- device-directive entries, audit-log entries (both scopes),
-- quota-ledger entries and markers, vault-backup snapshots and
-- access-ticket entries.
GRANT DELETE ON
    app.account_access_ticket_entries, app.account_audit_log_entries,
    app.account_device_directive_entries,
    app.account_quota_ledger_entries, app.account_quota_ledger_markers,
    app.account_vault_backup_snapshots, app.space_audit_log_entries
    TO duetvault_app;

-- Worker: claim/complete delivery rows only. It cannot enqueue
-- (no INSERT) and cannot delete, and reads the undeleted-refs
-- guard table to decide deliverability. Within those three
-- tables its SELECT is whole-table: outbox payload and
-- recipient/aggregate/event metadata and notification
-- recipient/device/space/context metadata are readable by a
-- leaked worker credential, so outbox payload must never carry
-- plaintext secrets. It has no access to any other app table.
GRANT SELECT, UPDATE ON app.outbox_events,
    app.notification_deliveries TO duetvault_worker;
GRANT SELECT ON app.notification_delivery_undeleted_refs
    TO duetvault_worker;

-- Functions: PUBLIC EXECUTE is revoked above with ALL; restate
-- it explicitly, then grant the single direct-call helper.
-- Guard and validator functions run as triggers and need no
-- EXECUTE grant for the invoking role.
REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA app FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app.guard_fail()
    TO duetvault_app, duetvault_worker;

-- Future objects created by the owner in schema app start with
-- no PUBLIC access, types included (a new enum/domain/composite
-- type otherwise starts with PUBLIC USAGE), and a schema the
-- owner might create later starts with no PUBLIC access either.
-- There is deliberately no default grant to app or worker: a
-- new table, sequence, function or type is unusable by them
-- until a reviewed migration grants it by name and the static
-- checker matrix is updated in the same review.
ALTER DEFAULT PRIVILEGES FOR ROLE duetvault_owner
    IN SCHEMA app REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE duetvault_owner
    IN SCHEMA app REVOKE ALL ON SEQUENCES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE duetvault_owner
    IN SCHEMA app REVOKE ALL ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE duetvault_owner
    IN SCHEMA app REVOKE ALL ON TYPES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE duetvault_owner
    REVOKE ALL ON SCHEMAS FROM PUBLIC;

COMMIT;
