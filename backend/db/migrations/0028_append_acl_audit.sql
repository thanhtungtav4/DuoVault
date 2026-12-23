-- DuetVault append-after-grants ACL audit, slice 0028.
-- DRAFT / NHAP: NOT APPLIED, NOT PARSER-VERIFIED.
-- Chua ap dung vao bat ky co so du lieu nao, chua duoc kiem chung
-- bang trinh phan tich cu phap cua PostgreSQL 17, va khong phai
-- bang chung cho bat ky cong kiem soat nao (khong tick gate, khong
-- nang AC, khong khoa crypto).
-- Target dialect: PostgreSQL 17, plain SQL only. This is the
-- ninth append-after-grants slice and an audit-only slice: it
-- creates, alters, grants and revokes nothing. It runs only
-- after bootstrap 0000 and migrations 0001..0027, applied only
-- by the future G1 migration executor in the same single
-- pinned session that ran the chain (connected as
-- duetvault_migrator with SET ROLE duetvault_owner already
-- issued, search_path pinned to '', advisory lock held,
-- session_replication_role at its 'origin' default, files sent
-- byte-identical with the runner equivalent of ON_ERROR_STOP).
-- Slices 0002, 0019 and 0020..0027 are immutable: this slice
-- edits none of them. Running the chain by hand (for example
-- in psql) is not a valid path: without executor-created
-- state this file fails its preflight on purpose.
-- Why this slice exists: slices 0020..0024 created their
-- tables and functions without pinning the default-privilege
-- rows and revoked PUBLIC alone, so a default-privileges
-- plant present before they applied could have auto-granted
-- excess worker or app privileges onto their objects at
-- CREATE time; the exact default-privilege pin slice 0026
-- added blocks a plant still present when 0026 runs and
-- protects the 0026 objects, but it neither cleans nor
-- proves the ACL of the 0020..0024 objects. This slice is
-- that retroactive audit, fail-closed and read-only: it
-- asserts the exact end-state ACL of every object slices
-- 0020..0024 created -- 12 tables, 17 guard and validator
-- functions, and the 24 row and array types of those tables
-- -- plus the exact schema app ACL and the exact
-- default-privilege rows slice 0019 left for the four roles,
-- and rejects the whole transaction on any drift instead of
-- repairing it. Repair is deliberately not automated here:
-- no auto-revoke, because revoking on an unknown grantee's
-- behalf without investigation could mask an intrusion or
-- break a deliberate operational grant; the design note
-- carries the manual ops runbook (investigate first, then
-- exact revokes and re-grants outside any migration, then
-- re-apply this slice). Limit, stated plainly: this slice
-- proves the end state at the moment it runs; it does not
-- prove no plant ever existed, that no excess privilege was
-- ever exercised, or that data was never read through one.
-- Residuals, stated plainly: a guard or validator body
-- replaced in place (same name, same zero arguments, same
-- owner, same ACL, prosecdef still false) is not caught by
-- this slice, and neither is an audited table dropped and
-- recreated with its full pinned profile restored (same
-- columns in order, triggers with the same function, type
-- and enabled state, foreign keys, ACL and TOAST table):
-- this audit pins the end-state profile, not object
-- identity, history or definition text, so function-body
-- and other definition drift outside the pinned axes
-- rests on the reviewed chain and operations, outside
-- this audit's scope, and no claim below says otherwise.
-- The
-- array-type typacl pin (the owner USAGE entry alone on
-- each of the 12 array types) is
-- pinned by the same convention as the row types and has
-- not yet been confirmed on a real PostgreSQL 17 instance;
-- the disposable PG17 fixture plant and catalog checks are
-- what will prove or refute it, and until that fixture runs
-- green this slice must not be described as closing the
-- 0020..0024 residual gap.
-- Audit axes, each fail-closed in the one DO block below:
-- AA-B1 the exact executor session and roles of slice 0019
-- (session and current user, database, encoding, replication
-- role, empty search_path, exact role attributes, the sole
-- migrator-in-owner membership, empty search_path pinned for
-- all four roles, no parameter ACL entry for them or PUBLIC)
-- and the exact 28 applied rows
-- 1:0001_foundation.sql through 28:0028_append_acl_audit.sql
-- including this file's own row, which the executor inserts
-- in the same transaction before sending the file;
-- AA-B2 cheap identity pins, so a renamed or overloaded
-- object fails instead of passing by name alone (a body
-- replaced in place does not, per the residual above):
-- the 12 tables by relkind r, owner and relrowsecurity false,
-- the 17 functions by zero arguments, owner, trigger return
-- type and prosecdef false with no same-name overload, the
-- 12 row types joined to their table by typrelid and the 12
-- array types joined to their row type by typelem, and no
-- sequence and no domain anywhere in schema app;
-- AA-B3 the exact table ACL matrix exploded entry by entry
-- (grantee, privilege, is_grantable false, grantor the owner)
-- for all 12 tables: the owner holding the eight table
-- privileges, the app role holding select, insert and update
-- on the six head tables, select and insert on the five
-- append-only tables, and select, insert and delete on the
-- unlock initiate history alone, and no entry at all for the
-- worker role, PUBLIC, the migrator or any other grantee, an
-- empty or null ACL rendering one '-' row through the left
-- join so no table escapes the exact array;
-- AA-B4 the exact function ACL (the owner EXECUTE entry
-- alone on each of the 17 functions, granted by the owner,
-- not grantable) and the exact type ACL (the owner USAGE
-- entry alone on each of the 24 row and array types), the
-- same left-join '-' rendering for an empty or null ACL;
-- AA-B5 no column ACL anywhere on the 12 tables (attacl IS
-- NULL on every live column) and every TOAST table of the 12
-- owned by the owner with relacl NULL in schema pg_toast;
-- AA-B6 the exact schema app ACL and the exact
-- default-privilege rows slice 0019 left for the four roles
-- (the owner revoke-PUBLIC set only, no row at all for the
-- migrator, app or worker role), so a plant still present
-- fails here beside the object ACL it may already have
-- widened;
-- AA-B7 the inventory ban and exact name inventories: no
-- view, materialized view, partitioned table or index,
-- foreign table or standalone composite type in schema
-- app, migration or public, no security-definer function
-- in any of the three, no stray composite type beyond the
-- row types of their ordinary tables, and the exact name
-- inventories of schema app -- 59 ordinary tables, 87
-- pg_proc rows, 162 indexes and 118 user triggers by
-- table and name, under the definitions stated at the
-- check -- so an extra, dropped or renamed table,
-- function, index or trigger fails even when a compensating
-- drop and add would keep a bare count unchanged;
-- AA-B8 the indirect access paths pinned here over the 12
-- tables (no rewrite rule in schema app beyond a view
-- _RETURN rule and none at all in migration or public, no
-- row-security policy, no inheritance link in either
-- direction, no publication membership explicit, by
-- schema or all-tables) and deep identity pins: the exact
-- live column names in declaration order with no dropped
-- column, the exact user trigger profile of each audited
-- table (name, function schema and name, tgtype, enabled
-- state, no WHEN clause, no column list, no arguments,
-- deferrable and constraint shape as slices 0020..0024
-- created them), the exact foreign-key inventory (both
-- sides pinned to ordinary tables in schema app, so a key
-- retargeted at a same-name table in migration or public
-- fails), no foreign key into an audited table from any
-- other schema or table (a same-name referencing table in
-- another schema included), and the internal trigger
-- count and linkage behind the pinned keys, plus a
-- TOAST table present behind the eight audited tables
-- carrying text or bytea columns, so swapping two
-- same-ACL-profile audited tables, disabling or
-- retargeting a guard trigger, or dropping one table and
-- recreating it empty under the same name and grants
-- fails here. No claim is made beyond these pinned axes:
-- a recreation restoring the full pinned profile and a
-- body replaced in place pass, per the residuals above;
-- AA-B9 the schema inventory: no non-system schema
-- outside app, migration and public (the pg_temp and
-- pg_toast_temp families aside by exact left() prefix,
-- never a LIKE pattern whose escaping could widen the
-- exemption), the owner owning no
-- third schema and the other three roles owning none,
-- and schema public exactly as slice 0019 left it (owned
-- by pg_database_owner, its ACL the owner USAGE and
-- CREATE entries alone, neither grantable). Drift
-- outside these axes rests on the reviewed chain, the
-- executor state assert and operations, as recorded in
-- the design note. The one generic preflight error
-- carries no detail.

BEGIN;

-- ---------------------------------------------------------------------
-- Audit, fail-closed, read-only: the exact executor session
-- and roles, the exact 28 applied rows including this file's
-- own row, schema app owned by the owner with its exact ACL,
-- cheap identity pins for the 12 tables, 17 functions and 24
-- row and array types slices 0020..0024 created, the schema
-- app inventory ban with exact name inventories, the
-- schema inventory, the pinned indirect access paths over
-- the 12 tables, deep column, trigger-profile, foreign-key
-- and TOAST-presence identity pins, their exact
-- exploded ACL arrays (grantor and is_grantable included, an
-- empty ACL rendering one '-' row through the left join), no
-- column ACL, TOAST owner and null relacl, no sequence or
-- domain in schema app, and the exact default-privilege rows
-- slice 0019 left for the four roles. Nothing is granted,
-- revoked, altered or created: any drift rejects the whole
-- transaction for the manual ops runbook in the design note.
-- ---------------------------------------------------------------------
DO $$
DECLARE
    owner_oid oid;
    migrator_oid oid;
    app_oid oid;
    worker_oid oid;
    app_schema_oid oid;
    migration_schema_oid oid;
    public_schema_oid oid;
    state_table_oid oid;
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
    SELECT oid INTO migration_schema_oid FROM pg_namespace
        WHERE nspname = 'migration';
    SELECT oid INTO public_schema_oid FROM pg_namespace
        WHERE nspname = 'public';
    SELECT oid INTO state_table_oid FROM pg_class
        WHERE relnamespace = migration_schema_oid
            AND relname = 'applied_migrations';
    IF owner_oid IS NULL OR migrator_oid IS NULL
        OR app_oid IS NULL OR worker_oid IS NULL
        OR app_schema_oid IS NULL
        OR migration_schema_oid IS NULL
        OR public_schema_oid IS NULL
        OR state_table_oid IS NULL THEN
        RAISE EXCEPTION 'duetvault append acl audit preflight failed';
    END IF;
    -- The runner connects as the migrator and SET ROLEs to the
    -- owner before this file; anything else is the wrong
    -- session.
    IF session_user <> 'duetvault_migrator'
        OR current_user <> 'duetvault_owner'
        OR current_database() IN ('template0', 'template1',
            'postgres')
        OR current_setting('server_encoding') <> 'UTF8'
        OR current_setting('session_replication_role')
            <> 'origin'
        OR current_setting('search_path')
            <> pg_catalog.quote_ident('') THEN
        RAISE EXCEPTION 'duetvault append acl audit preflight failed';
    END IF;
    -- Exact attributes for all four roles, as asserted by slice
    -- 0019: no superuser, no createdb, createrole, replication
    -- or bypassrls, no inheritance, no connection limit, no
    -- validity bound; only the owner is NOLOGIN.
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
        RAISE EXCEPTION 'duetvault append acl audit preflight failed';
    END IF;
    -- Exactly one membership touches the four roles: migrator
    -- in owner, SET only, no inherit, no admin.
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
        RAISE EXCEPTION 'duetvault append acl audit preflight failed';
    END IF;
    -- Empty search_path pinned for all four roles, owner
    -- included, exactly that one global row per role, with no
    -- per-database row and no all-roles row, and no parameter
    -- ACL entry for the four roles or PUBLIC.
    IF (SELECT count(*) FROM pg_db_role_setting
        WHERE setrole IN (owner_oid, migrator_oid, app_oid,
                worker_oid)
            AND setdatabase = 0
            AND setconfig = ARRAY['search_path=' || pg_catalog.quote_ident('')]) <> 4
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
                nullif(pa.paracl, '{}'::aclitem[])) AS a
            WHERE a.grantee IN (0, owner_oid, migrator_oid,
                app_oid, worker_oid)) THEN
        RAISE EXCEPTION 'duetvault append acl audit preflight failed';
    END IF;
    -- Schemas app and migration belong to the owner, the state
    -- table belongs to the owner, and the applied rows are
    -- exactly the 28 version and name pairs of the chain
    -- including this file's own row, inserted by the executor
    -- in this same transaction before the file was sent.
    -- Checksums are the executor plan check, not re-asserted.
    IF NOT EXISTS (
            SELECT 1 FROM pg_namespace
            WHERE oid = app_schema_oid AND nspowner = owner_oid)
        OR NOT EXISTS (
            SELECT 1 FROM pg_namespace
            WHERE oid = migration_schema_oid
                AND nspowner = owner_oid)
        OR NOT EXISTS (
            SELECT 1 FROM pg_class
            WHERE oid = state_table_oid
                AND relowner = owner_oid
                AND relkind = 'r')
        OR (SELECT count(*)
            FROM migration.applied_migrations) <> 28
        OR (SELECT array_agg(version || ':' || name
                ORDER BY version)
            FROM migration.applied_migrations)
            IS DISTINCT FROM
                ARRAY[
                '1:0001_foundation.sql', '2:0002_device_registry.sql',
                '3:0003_device_directive.sql',
                '4:0004_account_audit_log.sql',
                '5:0005_space_audit_log.sql',
                '6:0006_account_quota_ledger.sql',
                '7:0007_space_membership.sql',
                '8:0008_space_configuration.sql',
                '9:0009_space_item_upload.sql',
                '10:0010_space_item_deletion.sql',
                '11:0011_account_cloud_connection.sql',
                '12:0012_account_email_change.sql',
                '13:0013_space_cloud_storage.sql',
                '14:0014_notification_delivery.sql',
                '15:0015_account_closure.sql',
                '16:0016_account_vault_backup.sql',
                '17:0017_space_lifecycle.sql',
                '18:0018_account_access_tickets.sql', '19:0019_grants.sql',
                '20:0020_account_lock.sql',
                '21:0021_account_recovery_key_attempts.sql',
                '22:0022_account_otp_defence.sql',
                '23:0023_account_vault_transfers.sql',
                '24:0024_account_relay_admission.sql',
                '25:0025_audit_notification_kinds.sql',
                '26:0026_pending_device.sql',
                '27:0027_former_recipient_notification.sql',
                '28:0028_append_acl_audit.sql'] THEN
        RAISE EXCEPTION 'duetvault append acl audit preflight failed';
    END IF;
    -- Cheap identity pins: the 12 tables exist in schema app
    -- as ordinary tables owned by the owner with row security
    -- off, the 17 functions exist with zero arguments, owned
    -- by the owner, returning trigger, prosecdef false, with
    -- no same-name overload beside them, the 12 row types are
    -- joined to their table by typrelid and the 12 array
    -- types to their row type by typelem, both owned by the
    -- owner in schema app, and schemas app, migration and
    -- public hold no sequence and no domain at all. A renamed table, an overloaded
    -- function or a planted sequence fails here instead of
    -- passing by name alone; a function body replaced in
    -- place does not, as the header residual records.
    IF (SELECT count(*) FROM pg_class
            WHERE relnamespace = app_schema_oid
                AND relkind = 'r'
                AND relowner = owner_oid
                AND NOT relrowsecurity
                AND NOT relforcerowsecurity
                AND relname IN (
                    'account_lock_operations', 'account_locks',
                    'account_otp_defence_refs', 'account_otp_defences',
                    'account_recovery_key_attempt_refs',
                    'account_recovery_key_attempts',
                    'account_relay_admission_ledgers',
                    'account_relay_admission_meters',
                    'account_relay_admissions',
                    'account_unlock_initiate_history',
                    'account_vault_transfer_operations',
                    'account_vault_transfers')) <> 12
        OR (SELECT count(*) FROM pg_proc AS p
            JOIN pg_type AS rt ON rt.oid = p.prorettype
            JOIN pg_namespace AS rtn
                ON rtn.oid = rt.typnamespace
            WHERE p.pronamespace = app_schema_oid
                AND p.pronargs = 0
                AND p.proowner = owner_oid
                AND NOT p.prosecdef
                AND rt.typname = 'trigger'
                AND rtn.nspname = 'pg_catalog'
                AND p.proname IN (
                    'guard_account_lock_operations', 'guard_account_locks',
                    'guard_account_otp_defence_refs',
                    'guard_account_otp_defences',
                    'guard_account_recovery_key_attempt_refs',
                    'guard_account_recovery_key_attempts',
                    'guard_account_relay_admission_ledgers',
                    'guard_account_relay_admission_meters',
                    'guard_account_relay_admissions',
                    'guard_account_unlock_initiate_history',
                    'guard_account_vault_transfer_operations',
                    'guard_account_vault_transfers',
                    'validate_account_lock',
                    'validate_account_otp_defences',
                    'validate_account_recovery_key_attempts',
                    'validate_account_relay_admissions',
                    'validate_account_vault_transfers')) <> 17
        OR EXISTS (
            SELECT 1 FROM pg_proc
            WHERE pronamespace = app_schema_oid
                AND pronargs <> 0
                AND proname IN (
                    'guard_account_lock_operations', 'guard_account_locks',
                    'guard_account_otp_defence_refs',
                    'guard_account_otp_defences',
                    'guard_account_recovery_key_attempt_refs',
                    'guard_account_recovery_key_attempts',
                    'guard_account_relay_admission_ledgers',
                    'guard_account_relay_admission_meters',
                    'guard_account_relay_admissions',
                    'guard_account_unlock_initiate_history',
                    'guard_account_vault_transfer_operations',
                    'guard_account_vault_transfers',
                    'validate_account_lock',
                    'validate_account_otp_defences',
                    'validate_account_recovery_key_attempts',
                    'validate_account_relay_admissions',
                    'validate_account_vault_transfers'))
        OR (SELECT count(*) FROM pg_type AS t
            JOIN pg_class AS c ON c.oid = t.typrelid
            WHERE t.typnamespace = app_schema_oid
                AND t.typowner = owner_oid
                AND t.typtype = 'c'
                AND c.relnamespace = app_schema_oid
                AND c.relkind = 'r'
                AND t.typname = c.relname
                AND c.relname IN (
                    'account_lock_operations', 'account_locks',
                    'account_otp_defence_refs', 'account_otp_defences',
                    'account_recovery_key_attempt_refs',
                    'account_recovery_key_attempts',
                    'account_relay_admission_ledgers',
                    'account_relay_admission_meters',
                    'account_relay_admissions',
                    'account_unlock_initiate_history',
                    'account_vault_transfer_operations',
                    'account_vault_transfers')) <> 12
        OR (SELECT count(*) FROM pg_type AS t
            JOIN pg_type AS e ON e.oid = t.typelem
            JOIN pg_class AS c ON c.oid = e.typrelid
            WHERE t.typnamespace = app_schema_oid
                AND t.typowner = owner_oid
                AND t.typname = '_' || c.relname
                AND e.typnamespace = app_schema_oid
                AND e.typtype = 'c'
                AND c.relnamespace = app_schema_oid
                AND c.relkind = 'r'
                AND c.relname IN (
                    'account_lock_operations', 'account_locks',
                    'account_otp_defence_refs', 'account_otp_defences',
                    'account_recovery_key_attempt_refs',
                    'account_recovery_key_attempts',
                    'account_relay_admission_ledgers',
                    'account_relay_admission_meters',
                    'account_relay_admissions',
                    'account_unlock_initiate_history',
                    'account_vault_transfer_operations',
                    'account_vault_transfers')) <> 12
        OR EXISTS (
            SELECT 1 FROM pg_class
            WHERE relnamespace IN (app_schema_oid,
                    migration_schema_oid, public_schema_oid)
                AND relkind = 'S')
        OR EXISTS (
            SELECT 1 FROM pg_type
            WHERE typnamespace IN (app_schema_oid,
                    migration_schema_oid, public_schema_oid)
                AND typtype = 'd') THEN
        RAISE EXCEPTION 'duetvault append acl audit preflight failed';
    END IF;
    -- Schema inventory: no non-system schema outside app,
    -- migration and public (a fresh schema is where a view
    -- or security-definer function over the audited tables
    -- would hide from every app-scoped pin; the temp
    -- families are exempted by exact left() prefix only,
    -- fail-closed, never a LIKE pattern whose underscore
    -- escaping depends on string settings and could widen
    -- the exemption), the owner owns
    -- app and migration and no third schema, the migrator,
    -- app and worker roles own no schema at all, and schema
    -- public is exactly as slice 0019 left it: owned by
    -- pg_database_owner with its ACL carrying that entry
    -- alone, USAGE and CREATE both present, neither
    -- grantable, nothing for PUBLIC, the four roles or any
    -- unknown grantee.
    IF EXISTS (
            SELECT 1 FROM pg_namespace
            WHERE nspname NOT IN ('app', 'migration', 'public',
                    'pg_catalog', 'information_schema',
                    'pg_toast')
                AND left(nspname, 8) <> 'pg_temp_'
                AND left(nspname, 14) <> 'pg_toast_temp_')
        OR EXISTS (
            SELECT 1 FROM pg_namespace
            WHERE nspowner IN (migrator_oid, app_oid,
                    worker_oid)
                OR (nspowner = owner_oid
                    AND oid NOT IN (app_schema_oid,
                        migration_schema_oid)))
        OR NOT EXISTS (
            SELECT 1 FROM pg_namespace
            WHERE oid = public_schema_oid
                AND nspowner = (SELECT oid FROM pg_roles
                    WHERE rolname = 'pg_database_owner')
                AND nspacl IS NOT NULL)
        OR EXISTS (
            SELECT 1 FROM pg_namespace AS n
            CROSS JOIN LATERAL aclexplode(
                nullif(n.nspacl, '{}'::aclitem[])) AS a
            WHERE n.oid = public_schema_oid
                AND (a.grantee <> (SELECT oid FROM pg_roles
                        WHERE rolname = 'pg_database_owner')
                    OR a.privilege_type NOT IN ('USAGE',
                        'CREATE')
                    OR a.is_grantable))
        OR (SELECT count(DISTINCT a.privilege_type) <> 2
                OR count(*) <> 2
            FROM pg_namespace AS n
            CROSS JOIN LATERAL aclexplode(
                nullif(n.nspacl, '{}'::aclitem[])) AS a
            WHERE n.oid = public_schema_oid) THEN
        RAISE EXCEPTION 'duetvault append acl audit preflight failed';
    END IF;
    -- Inventory ban and exact name inventories, so an
    -- indirect-access object the name lists above never
    -- mention still fails wherever it hides among the three
    -- non-system schemas: no view, materialized view,
    -- partitioned table or partitioned index, foreign table
    -- or standalone composite type in schema app, migration
    -- or public, no security-definer function in any of the
    -- three, and no stray composite type in any of the
    -- three beyond the row type of an ordinary table there
    -- (joined by typrelid, same name, same schema). Schema
    -- app then carries the exact name inventories of the
    -- reviewed chain -- 59 ordinary tables (pg_class
    -- relkind 'r' in schema app), 87 functions (every
    -- pg_proc row in schema app, procedures and aggregates
    -- included, so a same-name overload renders a duplicate
    -- entry), 162 indexes (pg_class relkind 'i' in schema
    -- app; TOAST indexes live in pg_toast and are not
    -- counted) and 118 user triggers by table and name
    -- (pg_trigger rows on schema app tables with
    -- tgisinternal false; internal foreign-key triggers are
    -- pinned separately below). Names, not bare counts: an
    -- extra object planted beside the audited ones fails
    -- even with no excess ACL entry, and a compensating
    -- drop-plus-add that would keep a count unchanged
    -- still moves the name array.
    IF EXISTS (
            SELECT 1 FROM pg_class
            WHERE relnamespace IN (app_schema_oid,
                    migration_schema_oid, public_schema_oid)
                AND relkind IN ('v', 'm', 'p', 'f', 'I', 'c'))
        OR EXISTS (
            SELECT 1 FROM pg_proc
            WHERE pronamespace IN (app_schema_oid,
                    migration_schema_oid, public_schema_oid)
                AND prosecdef)
        OR EXISTS (
            SELECT 1 FROM pg_type AS t
            WHERE t.typnamespace IN (app_schema_oid,
                    migration_schema_oid, public_schema_oid)
                AND t.typtype = 'c'
                AND NOT EXISTS (
                    SELECT 1 FROM pg_class AS c
                    WHERE c.oid = t.typrelid
                        AND c.relnamespace = t.typnamespace
                        AND c.relkind = 'r'
                        AND c.relname = t.typname))
        OR (SELECT array_agg(relname::text
                ORDER BY relname COLLATE "C")
            FROM pg_class
            WHERE relnamespace = app_schema_oid
                AND relkind = 'r')
            IS DISTINCT FROM ARRAY[
                'account_access_ticket_entries', 'account_access_ticket_mark_charges',
                'account_access_ticket_mark_served', 'account_access_ticket_refs',
                'account_access_ticket_revocation_marks', 'account_access_tickets',
                'account_audit_log_entries', 'account_audit_logs',
                'account_closure_connections', 'account_closure_obligations',
                'account_closures', 'account_cloud_connections',
                'account_device_directive_entries', 'account_device_directive_ledgers',
                'account_device_registries', 'account_devices',
                'account_email_changes', 'account_lock_operations',
                'account_locks', 'account_operation_ledger_entries',
                'account_operation_ledgers', 'account_otp_defence_refs',
                'account_otp_defences', 'account_pending_device_begin_refs',
                'account_quota_ledger_entries', 'account_quota_ledger_markers',
                'account_quota_ledgers', 'account_recovery_key_attempt_refs',
                'account_recovery_key_attempts', 'account_relay_admission_ledgers',
                'account_relay_admission_meters', 'account_relay_admissions',
                'account_unlock_initiate_history', 'account_vault_backup_pruned_marks',
                'account_vault_backup_snapshots', 'account_vault_backups',
                'account_vault_transfer_operations', 'account_vault_transfers',
                'accounts', 'lease_lineage',
                'leases', 'notification_deliveries',
                'notification_delivery_undeleted_refs', 'outbox_events',
                'owner_approval_consumptions', 'space_audit_log_entries',
                'space_audit_logs', 'space_cloud_storages',
                'space_configurations', 'space_invite_slots',
                'space_invites', 'space_item_deletions',
                'space_item_uploads', 'space_lifecycles',
                'space_memberships', 'space_operation_ledger_entries',
                'space_operation_ledgers', 'spaces',
                'tombstones']
        OR (SELECT array_agg(proname::text
                ORDER BY proname COLLATE "C")
            FROM pg_proc
            WHERE pronamespace = app_schema_oid)
            IS DISTINCT FROM ARRAY[
                'guard_account_access_ticket_entries', 'guard_account_access_ticket_mark_charges',
                'guard_account_access_ticket_mark_served', 'guard_account_access_ticket_refs',
                'guard_account_access_ticket_revocation_marks', 'guard_account_access_tickets',
                'guard_account_audit_log_entries', 'guard_account_audit_logs',
                'guard_account_closure_connections', 'guard_account_closure_obligations',
                'guard_account_closures', 'guard_account_cloud_connections',
                'guard_account_device_directive_entries', 'guard_account_device_directive_ledgers',
                'guard_account_device_registries', 'guard_account_devices',
                'guard_account_email_changes', 'guard_account_lock_operations',
                'guard_account_locks', 'guard_account_operation_ledger_entries',
                'guard_account_operation_ledgers', 'guard_account_otp_defence_refs',
                'guard_account_otp_defences', 'guard_account_pending_device_begin_refs',
                'guard_account_quota_ledger_entries', 'guard_account_quota_ledger_markers',
                'guard_account_quota_ledgers', 'guard_account_recovery_key_attempt_refs',
                'guard_account_recovery_key_attempts', 'guard_account_relay_admission_ledgers',
                'guard_account_relay_admission_meters', 'guard_account_relay_admissions',
                'guard_account_unlock_initiate_history', 'guard_account_vault_backup_pruned_marks',
                'guard_account_vault_backup_snapshots', 'guard_account_vault_backups',
                'guard_account_vault_transfer_operations', 'guard_account_vault_transfers',
                'guard_accounts', 'guard_fail',
                'guard_lease_lineage', 'guard_leases',
                'guard_notification_deliveries', 'guard_notification_delivery_undeleted_refs',
                'guard_outbox_events', 'guard_owner_approval_consumptions',
                'guard_space_audit_log_entries', 'guard_space_audit_logs',
                'guard_space_cloud_storages', 'guard_space_configurations',
                'guard_space_invite_slots', 'guard_space_invites',
                'guard_space_item_deletions', 'guard_space_item_uploads',
                'guard_space_lifecycles', 'guard_space_memberships',
                'guard_space_operation_ledger_entries', 'guard_space_operation_ledgers',
                'guard_spaces', 'guard_tombstones',
                'reject_ledger_mutation', 'validate_account_access_tickets',
                'validate_account_audit_log', 'validate_account_closure',
                'validate_account_cloud_connection', 'validate_account_device_directive_ledger',
                'validate_account_device_registry', 'validate_account_email_change',
                'validate_account_ledger', 'validate_account_lock',
                'validate_account_otp_defences', 'validate_account_quota_ledger',
                'validate_account_recovery_key_attempts', 'validate_account_relay_admissions',
                'validate_account_vault_backup', 'validate_account_vault_transfers',
                'validate_invite_slot', 'validate_lease_session',
                'validate_notification_delivery', 'validate_space_audit_log',
                'validate_space_cloud_storage', 'validate_space_configuration',
                'validate_space_item_deletion', 'validate_space_item_upload',
                'validate_space_ledger', 'validate_space_lifecycle',
                'validate_space_membership']
        OR (SELECT array_agg(relname::text
                ORDER BY relname COLLATE "C")
            FROM pg_class
            WHERE relnamespace = app_schema_oid
                AND relkind = 'i')
            IS DISTINCT FROM ARRAY[
                'ix_account_access_ticket_entries_issued_at', 'ix_account_access_ticket_entries_outstanding',
                'ix_account_audit_log_entries_actor_device', 'ix_account_audit_log_entries_subject_device',
                'ix_account_cloud_connections_owner', 'ix_account_device_directive_entries_delivery',
                'ix_account_device_directive_entries_device', 'ix_account_device_directive_entries_purge',
                'ix_account_device_directive_entries_space', 'ix_account_devices_active',
                'ix_account_devices_enrolled', 'ix_account_email_changes_pending_effective',
                'ix_account_locks_unlock_deadline', 'ix_account_pending_device_begin_refs_begun',
                'ix_account_quota_ledger_entries_released', 'ix_account_quota_ledger_entries_space_state',
                'ix_account_quota_ledger_markers_space', 'ix_account_relay_admissions_account_admitted',
                'ix_account_unlock_initiate_history_initiated', 'ix_account_vault_transfers_pairing_deadline',
                'ix_account_vault_transfers_received_deadline', 'ix_account_vault_transfers_relay_deadline',
                'ix_account_vault_transfers_retention_deadline', 'ix_lease_lineage_lease',
                'ix_leases_account_device', 'ix_leases_account_history',
                'ix_leases_active_by_account', 'ix_leases_active_by_device',
                'ix_leases_active_by_space', 'ix_leases_session_history',
                'ix_leases_space_history', 'ix_notification_deliveries_claim_expiry',
                'ix_notification_deliveries_due', 'ix_notification_deliveries_terminal_purge',
                'ix_outbox_events_aggregate', 'ix_outbox_events_pending',
                'ix_outbox_events_recipient_account', 'ix_outbox_events_recipient_pending',
                'ix_owner_approval_consumptions_account', 'ix_owner_approval_consumptions_account_device',
                'ix_owner_approval_consumptions_approver', 'ix_owner_approval_consumptions_first_lease',
                'ix_owner_approval_consumptions_space', 'ix_space_audit_log_entries_actor_account',
                'ix_space_audit_log_entries_item', 'ix_space_invite_slots_owner_account',
                'ix_space_invites_consumed_by', 'ix_space_invites_owner_account',
                'ix_space_invites_space_history', 'ix_space_item_deletions_hold_deadline',
                'ix_space_item_deletions_pending_event', 'ix_space_item_uploads_reserved_deadline',
                'ix_space_memberships_current_account', 'ix_spaces_owner_account',
                'ix_tombstones_retain_until', 'pk_account_access_ticket_entries',
                'pk_account_access_ticket_mark_charges', 'pk_account_access_ticket_mark_served',
                'pk_account_access_ticket_revocation_marks', 'pk_account_access_tickets',
                'pk_account_audit_log_entries', 'pk_account_audit_logs',
                'pk_account_closure_connections', 'pk_account_closures',
                'pk_account_cloud_connections', 'pk_account_device_directive_entries',
                'pk_account_device_directive_ledgers', 'pk_account_device_registries',
                'pk_account_devices', 'pk_account_email_changes',
                'pk_account_lock_operations', 'pk_account_locks',
                'pk_account_operation_ledger_entries', 'pk_account_operation_ledgers',
                'pk_account_otp_defence_refs', 'pk_account_otp_defences',
                'pk_account_pending_device_begin_refs', 'pk_account_quota_ledger_entries',
                'pk_account_quota_ledger_markers', 'pk_account_quota_ledgers',
                'pk_account_recovery_key_attempt_refs', 'pk_account_recovery_key_attempts',
                'pk_account_relay_admission_ledgers', 'pk_account_relay_admission_meters',
                'pk_account_relay_admissions', 'pk_account_unlock_initiate_history',
                'pk_account_vault_backup_pruned_marks', 'pk_account_vault_backup_snapshots',
                'pk_account_vault_backups', 'pk_account_vault_transfer_operations',
                'pk_account_vault_transfers', 'pk_accounts',
                'pk_lease_lineage', 'pk_leases',
                'pk_notification_deliveries', 'pk_outbox_events',
                'pk_owner_approval_consumptions', 'pk_space_audit_log_entries',
                'pk_space_audit_logs', 'pk_space_cloud_storages',
                'pk_space_configurations', 'pk_space_invite_slots',
                'pk_space_invites', 'pk_space_item_deletions',
                'pk_space_item_uploads', 'pk_space_lifecycles',
                'pk_space_memberships', 'pk_space_operation_ledger_entries',
                'pk_space_operation_ledgers', 'pk_spaces',
                'pk_tombstones', 'uq_account_access_ticket_entries_consume_operation',
                'uq_account_access_ticket_entries_device_challenge', 'uq_account_access_ticket_entries_finish_operation',
                'uq_account_access_ticket_entries_issue_operation', 'uq_account_access_ticket_entries_ticket',
                'uq_account_access_ticket_refs_operation', 'uq_account_access_ticket_refs_ticket',
                'uq_account_access_ticket_revocation_marks_operation', 'uq_account_audit_log_entries_account_closed',
                'uq_account_audit_log_entries_deletion_finished', 'uq_account_audit_log_entries_source_operation',
                'uq_account_closure_obligations_backup', 'uq_account_closure_obligations_space',
                'uq_account_closure_obligations_transfer', 'uq_account_cloud_connections_effective',
                'uq_account_cloud_connections_storage', 'uq_account_device_directive_entries_directive',
                'uq_account_device_directive_entries_pending_axis', 'uq_account_device_directive_entries_source_tuple',
                'uq_account_devices_device_id', 'uq_account_email_changes_current',
                'uq_account_email_changes_pending_to', 'uq_account_operation_ledger_entries_sequence',
                'uq_account_pending_device_begin_refs_generation', 'uq_account_quota_ledger_entries_held_space',
                'uq_account_quota_ledger_entries_reserve_op', 'uq_account_quota_ledger_entries_upload',
                'uq_account_quota_ledger_markers_transfer', 'uq_account_relay_admission_meters_transfer',
                'uq_account_relay_admissions_transfer', 'uq_account_vault_backup_snapshots_snapshot',
                'uq_account_vault_transfers_one_active', 'uq_account_vault_transfers_transfer',
                'uq_lease_lineage_session_position', 'uq_leases_lease_session',
                'uq_leases_one_active_per_session', 'uq_notification_deliveries_dedupe',
                'uq_notification_delivery_undeleted_refs_key', 'uq_outbox_events_dedupe_key',
                'uq_owner_approval_consumptions_session', 'uq_space_audit_log_entries_source_operation',
                'uq_space_invite_slots_current_invite', 'uq_space_invites_active_code_digest',
                'uq_space_invites_invite_space_owner', 'uq_space_invites_one_active_per_space',
                'uq_space_item_uploads_committed_item', 'uq_space_item_uploads_space_reserve_operation',
                'uq_space_memberships_current_invite', 'uq_space_memberships_last_departure_invite',
                'uq_space_operation_ledger_entries_sequence', 'uq_spaces_space_owner']
        OR (SELECT array_agg(
                c.relname || ':' || t.tgname
                ORDER BY c.relname COLLATE "C",
                    t.tgname COLLATE "C")
            FROM pg_trigger AS t
            JOIN pg_class AS c ON c.oid = t.tgrelid
            WHERE c.relnamespace = app_schema_oid
                AND NOT t.tgisinternal)
            IS DISTINCT FROM ARRAY[
                'account_access_ticket_entries:trg_account_access_ticket_entries_guard', 'account_access_ticket_entries:trg_account_access_ticket_entries_valid',
                'account_access_ticket_mark_charges:trg_account_access_ticket_mark_charges_guard', 'account_access_ticket_mark_charges:trg_account_access_ticket_mark_charges_valid',
                'account_access_ticket_mark_served:trg_account_access_ticket_mark_served_guard', 'account_access_ticket_mark_served:trg_account_access_ticket_mark_served_valid',
                'account_access_ticket_refs:trg_account_access_ticket_refs_guard', 'account_access_ticket_refs:trg_account_access_ticket_refs_valid',
                'account_access_ticket_revocation_marks:trg_account_access_ticket_revocation_marks_guard', 'account_access_ticket_revocation_marks:trg_account_access_ticket_revocation_marks_valid',
                'account_access_tickets:trg_account_access_tickets_guard', 'account_access_tickets:trg_account_access_tickets_valid',
                'account_audit_log_entries:trg_account_audit_log_entries_guard', 'account_audit_log_entries:trg_account_audit_log_entries_valid',
                'account_audit_logs:trg_account_audit_logs_guard', 'account_audit_logs:trg_account_audit_logs_valid',
                'account_closure_connections:trg_account_closure_connections_guard', 'account_closure_connections:trg_account_closure_connections_valid',
                'account_closure_obligations:trg_account_closure_obligations_guard', 'account_closure_obligations:trg_account_closure_obligations_valid',
                'account_closures:trg_account_closures_guard', 'account_closures:trg_account_closures_valid',
                'account_cloud_connections:trg_account_cloud_connections_guard', 'account_cloud_connections:trg_account_cloud_connections_valid',
                'account_device_directive_entries:trg_account_device_directive_entries_guard', 'account_device_directive_entries:trg_account_device_directive_entries_valid',
                'account_device_directive_ledgers:trg_account_device_directive_ledgers_guard', 'account_device_directive_ledgers:trg_account_device_directive_ledgers_valid',
                'account_device_registries:trg_account_device_registries_guard', 'account_device_registries:trg_account_device_registries_valid',
                'account_devices:trg_account_devices_guard', 'account_devices:trg_account_devices_valid',
                'account_email_changes:trg_account_email_changes_guard', 'account_email_changes:trg_account_email_changes_valid',
                'account_lock_operations:trg_account_lock_operations_guard', 'account_lock_operations:trg_account_lock_operations_valid',
                'account_locks:trg_account_locks_guard', 'account_locks:trg_account_locks_valid',
                'account_operation_ledger_entries:trg_account_operation_ledger_entries_guard', 'account_operation_ledger_entries:trg_account_operation_ledger_entries_immutable',
                'account_operation_ledger_entries:trg_account_operation_ledger_entries_valid', 'account_operation_ledgers:trg_account_operation_ledgers_guard',
                'account_operation_ledgers:trg_account_operation_ledgers_valid', 'account_otp_defence_refs:trg_account_otp_defence_refs_guard',
                'account_otp_defence_refs:trg_account_otp_defence_refs_valid', 'account_otp_defences:trg_account_otp_defences_guard',
                'account_otp_defences:trg_account_otp_defences_valid', 'account_pending_device_begin_refs:trg_account_pending_device_begin_refs_guard',
                'account_pending_device_begin_refs:trg_account_pending_device_begin_refs_valid', 'account_quota_ledger_entries:trg_account_quota_ledger_entries_guard',
                'account_quota_ledger_entries:trg_account_quota_ledger_entries_valid', 'account_quota_ledger_markers:trg_account_quota_ledger_markers_guard',
                'account_quota_ledger_markers:trg_account_quota_ledger_markers_valid', 'account_quota_ledgers:trg_account_quota_ledgers_guard',
                'account_quota_ledgers:trg_account_quota_ledgers_valid', 'account_recovery_key_attempt_refs:trg_account_recovery_key_attempt_refs_guard',
                'account_recovery_key_attempt_refs:trg_account_recovery_key_attempt_refs_valid', 'account_recovery_key_attempts:trg_account_recovery_key_attempts_guard',
                'account_recovery_key_attempts:trg_account_recovery_key_attempts_valid', 'account_relay_admission_ledgers:trg_account_relay_admission_ledgers_guard',
                'account_relay_admission_ledgers:trg_account_relay_admission_ledgers_valid', 'account_relay_admission_meters:trg_account_relay_admission_meters_guard',
                'account_relay_admission_meters:trg_account_relay_admission_meters_valid', 'account_relay_admissions:trg_account_relay_admissions_guard',
                'account_relay_admissions:trg_account_relay_admissions_valid', 'account_unlock_initiate_history:trg_account_unlock_initiate_history_guard',
                'account_unlock_initiate_history:trg_account_unlock_initiate_history_valid', 'account_vault_backup_pruned_marks:trg_account_vault_backup_pruned_marks_guard',
                'account_vault_backup_pruned_marks:trg_account_vault_backup_pruned_marks_valid', 'account_vault_backup_snapshots:trg_account_vault_backup_snapshots_guard',
                'account_vault_backup_snapshots:trg_account_vault_backup_snapshots_valid', 'account_vault_backups:trg_account_vault_backups_guard',
                'account_vault_backups:trg_account_vault_backups_valid', 'account_vault_transfer_operations:trg_account_vault_transfer_operations_guard',
                'account_vault_transfer_operations:trg_account_vault_transfer_operations_valid', 'account_vault_transfers:trg_account_vault_transfers_guard',
                'account_vault_transfers:trg_account_vault_transfers_valid', 'accounts:trg_accounts_guard',
                'accounts:trg_accounts_ledger_valid', 'lease_lineage:trg_lease_lineage_guard',
                'lease_lineage:trg_lease_lineage_session_valid', 'leases:trg_leases_guard',
                'leases:trg_leases_session_valid', 'notification_deliveries:trg_notification_deliveries_guard',
                'notification_deliveries:trg_notification_deliveries_valid', 'notification_delivery_undeleted_refs:trg_notification_delivery_undeleted_refs_guard',
                'notification_delivery_undeleted_refs:trg_notification_delivery_undeleted_refs_valid', 'outbox_events:trg_outbox_events_guard',
                'owner_approval_consumptions:trg_owner_approval_consumptions_guard', 'space_audit_log_entries:trg_space_audit_log_entries_guard',
                'space_audit_log_entries:trg_space_audit_log_entries_valid', 'space_audit_logs:trg_space_audit_logs_guard',
                'space_audit_logs:trg_space_audit_logs_valid', 'space_cloud_storages:trg_space_cloud_storages_guard',
                'space_cloud_storages:trg_space_cloud_storages_valid', 'space_configurations:trg_space_configurations_guard',
                'space_configurations:trg_space_configurations_valid', 'space_invite_slots:trg_space_invite_slots_guard',
                'space_invite_slots:trg_space_invite_slots_valid', 'space_invites:trg_space_invites_guard',
                'space_invites:trg_space_invites_slot_valid', 'space_item_deletions:trg_space_item_deletions_guard',
                'space_item_deletions:trg_space_item_deletions_valid', 'space_item_uploads:trg_space_item_uploads_guard',
                'space_item_uploads:trg_space_item_uploads_valid', 'space_lifecycles:trg_space_lifecycles_guard',
                'space_lifecycles:trg_space_lifecycles_valid', 'space_memberships:trg_space_memberships_guard',
                'space_memberships:trg_space_memberships_valid', 'space_operation_ledger_entries:trg_space_operation_ledger_entries_guard',
                'space_operation_ledger_entries:trg_space_operation_ledger_entries_immutable', 'space_operation_ledger_entries:trg_space_operation_ledger_entries_valid',
                'space_operation_ledgers:trg_space_operation_ledgers_guard', 'space_operation_ledgers:trg_space_operation_ledgers_valid',
                'spaces:trg_spaces_guard', 'spaces:trg_spaces_invite_slot_valid',
                'spaces:trg_spaces_ledger_valid', 'tombstones:trg_tombstones_guard'] THEN
        RAISE EXCEPTION 'duetvault append acl audit preflight failed';
    END IF;
    -- The pinned indirect access paths over the 12 audited
    -- tables: no rewrite rule on any schema app relation
    -- (the _RETURN rule of a view aside, and views
    -- themselves are banned above) and none at all on a
    -- migration or public relation, no row-security policy
    -- on an audited table, no inheritance link with an
    -- audited table as child or as parent, and no
    -- publication membership reaching an audited table,
    -- neither by explicit pg_publication_rel row, nor by a
    -- pg_publication_namespace row covering schema app,
    -- migration or public (FOR TABLES IN SCHEMA creates no
    -- pg_publication_rel row, so the namespace axis is the
    -- only place that plant shows), nor by an all-tables
    -- publication. Each of these could hand a grantee rows
    -- the exact table ACL matrix below never granted. No
    -- wider no-indirect-access claim is made: paths outside
    -- these pinned axes rest on the reviewed chain and
    -- operations, per the header residuals.
    IF EXISTS (
        WITH audited AS (
            SELECT oid FROM pg_class
            WHERE relnamespace = app_schema_oid
                AND relkind = 'r'
                AND relname IN (
                    'account_lock_operations', 'account_locks',
                    'account_otp_defence_refs', 'account_otp_defences',
                    'account_recovery_key_attempt_refs', 'account_recovery_key_attempts',
                    'account_relay_admission_ledgers', 'account_relay_admission_meters',
                    'account_relay_admissions', 'account_unlock_initiate_history',
                    'account_vault_transfer_operations', 'account_vault_transfers'))
        SELECT 1 FROM pg_rewrite AS rw
            JOIN pg_class AS c ON c.oid = rw.ev_class
            WHERE (c.relnamespace = app_schema_oid
                    AND rw.rulename <> '_RETURN')
                OR c.relnamespace IN (migration_schema_oid,
                    public_schema_oid)
        UNION ALL
        SELECT 1 FROM pg_policy
            WHERE polrelid IN (SELECT oid FROM audited)
        UNION ALL
        SELECT 1 FROM pg_inherits
            WHERE inhrelid IN (SELECT oid FROM audited)
                OR inhparent IN (SELECT oid FROM audited)
        UNION ALL
        SELECT 1 FROM pg_publication_rel
            WHERE prrelid IN (SELECT oid FROM audited)
        UNION ALL
        SELECT 1 FROM pg_publication_namespace
            WHERE pnnspid IN (app_schema_oid,
                migration_schema_oid, public_schema_oid)
        UNION ALL
        SELECT 1 FROM pg_publication
            WHERE puballtables) THEN
        RAISE EXCEPTION 'duetvault append acl audit preflight failed';
    END IF;
    -- Deep identity pins for the 12 audited tables: the exact
    -- live column names in declaration order (attnum order,
    -- dropped columns excluded from that array and banned
    -- outright below, so an add-then-drop column plant
    -- cannot hide behind the live-column pin), the exact
    -- user trigger profile on each table, the exact
    -- foreign-key inventory with its internal triggers, and
    -- a TOAST table present behind each of the eight
    -- audited tables carrying text or bytea columns. The
    -- trigger profile renders table, trigger name, function
    -- schema and name, tgtype, tgenabled, tgqual IS NULL,
    -- tgattr empty, tgnargs, tgdeferrable, tginitdeferred,
    -- tgconstraint present and tgparentid zero, exactly as
    -- slices 0020..0024 created them: every guard is BEFORE
    -- INSERT OR UPDATE OR DELETE FOR EACH ROW (tgtype 31),
    -- every validator an AFTER constraint trigger,
    -- DEFERRABLE INITIALLY DEFERRED (tgtype 21 for INSERT
    -- OR UPDATE, 5 for INSERT alone, 13 for the unlock
    -- history INSERT OR DELETE), none carries a WHEN clause
    -- or an UPDATE OF column list, and all are enabled in
    -- origin mode (tgenabled 'O'). Disabling a guard,
    -- retargeting it at another function, narrowing it with
    -- WHEN or a column list, or recreating it under the
    -- same name with a different shape therefore fails
    -- here, where a name-only pin would pass. The
    -- foreign-key array renders referencing table,
    -- constraint name, referenced table, convalidated and
    -- condeferrable for the 20 keys slices 0020..0024
    -- created, and its filter pins both sides to ordinary
    -- tables in schema app (referencing relkind 'r',
    -- referenced relnamespace app and relkind 'r'), so a
    -- key retargeted at a same-name table outside app --
    -- migration.accounts standing in for app.accounts --
    -- drops out of the array and fails instead of passing
    -- on the referenced name alone; no foreign key from
    -- outside the 12 points at an audited table, outside
    -- judged by schema as well as name, so a referencing
    -- table in another schema carrying an audited name
    -- still counts as external, and the internal triggers
    -- behind the keys number exactly 56 on the 12 tables
    -- (two per key on the referencing side, two per key on
    -- the referenced side for the eight keys whose
    -- referenced table is audited), every one enabled and
    -- linked by tgconstraint to a pinned key: the linked
    -- constraint's referencing table is an audited ordinary
    -- table in schema app, its referenced table an
    -- ordinary table in schema app, and the trigger sits
    -- on one of the two sides of that key, which together
    -- with the exact array above leaves only the 20
    -- pinned tuples a trigger can link to. Swapping the names of
    -- two audited tables with the same ACL profile, or
    -- dropping one and recreating it empty under the same
    -- name with the same grants, passes the name and ACL
    -- pins above and fails here: the columns, triggers and
    -- keys travel with the original table, and an empty
    -- recreation carries none of them nor, for the eight,
    -- its TOAST table. A recreation restoring the full
    -- pinned profile passes, per the header residual. The
    -- numeric-only meter table is not TOAST-pinned: whether
    -- its numeric column alone earns a TOAST table is not
    -- asserted here.
    IF (SELECT array_agg(
                c.relname || '.' || a.attname
                ORDER BY c.relname COLLATE "C", a.attnum)
            FROM pg_attribute AS a
            JOIN pg_class AS c ON c.oid = a.attrelid
            WHERE c.relnamespace = app_schema_oid
                AND c.relkind = 'r'
                AND a.attnum > 0
                AND NOT a.attisdropped
                AND c.relname IN (
                    'account_lock_operations', 'account_locks',
                    'account_otp_defence_refs', 'account_otp_defences',
                    'account_recovery_key_attempt_refs', 'account_recovery_key_attempts',
                    'account_relay_admission_ledgers', 'account_relay_admission_meters',
                    'account_relay_admissions', 'account_unlock_initiate_history',
                    'account_vault_transfer_operations', 'account_vault_transfers'))
            IS DISTINCT FROM ARRAY[
                'account_lock_operations.account_id', 'account_lock_operations.operation_id',
                'account_lock_operations.operation_kind', 'account_lock_operations.lock_id',
                'account_lock_operations.reason', 'account_lock_operations.authority',
                'account_lock_operations.actor_device_id', 'account_lock_operations.occurred_at',
                'account_lock_operations.resulting_state_kind', 'account_lock_operations.resulting_lock_epoch',
                'account_lock_operations.resulting_generation', 'account_locks.account_id',
                'account_locks.state_kind', 'account_locks.lock_id',
                'account_locks.locked_at', 'account_locks.lock_reason',
                'account_locks.lock_authority', 'account_locks.lock_actor_device_id',
                'account_locks.unlock_initiated_at', 'account_locks.unlock_deadline',
                'account_locks.unlock_initiator_kind', 'account_locks.unlock_initiator_device_id',
                'account_locks.lock_epoch', 'account_locks.generation',
                'account_locks.created_at', 'account_locks.last_event_at',
                'account_locks.last_operation_id', 'account_locks.last_operation_kind',
                'account_locks.last_operation_lock_id', 'account_locks.last_operation_reason',
                'account_locks.last_operation_authority', 'account_locks.last_operation_actor_device_id',
                'account_otp_defence_refs.account_id', 'account_otp_defence_refs.identifier',
                'account_otp_defence_refs.identifier_kind', 'account_otp_defence_refs.purpose',
                'account_otp_defence_refs.email_identity_id', 'account_otp_defence_refs.challenge_id',
                'account_otp_defence_refs.recorded_at', 'account_otp_defence_refs.resulting_generation',
                'account_otp_defences.account_id', 'account_otp_defences.sign_in_challenge_id',
                'account_otp_defences.sign_in_email_identity_id', 'account_otp_defences.sign_in_issued_at',
                'account_otp_defences.sign_in_expires_at', 'account_otp_defences.sign_in_failed_attempts',
                'account_otp_defences.sign_in_in_flight_attempt_id', 'account_otp_defences.sign_in_in_flight_begun_at',
                'account_otp_defences.account_creation_challenge_id', 'account_otp_defences.account_creation_email_identity_id',
                'account_otp_defences.account_creation_issued_at', 'account_otp_defences.account_creation_expires_at',
                'account_otp_defences.account_creation_failed_attempts', 'account_otp_defences.account_creation_in_flight_attempt_id',
                'account_otp_defences.account_creation_in_flight_begun_at', 'account_otp_defences.old_email_for_change_challenge_id',
                'account_otp_defences.old_email_for_change_email_identity_id', 'account_otp_defences.old_email_for_change_issued_at',
                'account_otp_defences.old_email_for_change_expires_at', 'account_otp_defences.old_email_for_change_failed_attempts',
                'account_otp_defences.old_email_for_change_in_flight_attempt_id', 'account_otp_defences.old_email_for_change_in_flight_begun_at',
                'account_otp_defences.new_email_for_change_challenge_id', 'account_otp_defences.new_email_for_change_email_identity_id',
                'account_otp_defences.new_email_for_change_issued_at', 'account_otp_defences.new_email_for_change_expires_at',
                'account_otp_defences.new_email_for_change_failed_attempts', 'account_otp_defences.new_email_for_change_in_flight_attempt_id',
                'account_otp_defences.new_email_for_change_in_flight_begun_at', 'account_otp_defences.defensive_old_email_challenge_id',
                'account_otp_defences.defensive_old_email_email_identity_id', 'account_otp_defences.defensive_old_email_issued_at',
                'account_otp_defences.defensive_old_email_expires_at', 'account_otp_defences.defensive_old_email_failed_attempts',
                'account_otp_defences.defensive_old_email_in_flight_attempt_id', 'account_otp_defences.defensive_old_email_in_flight_begun_at',
                'account_otp_defences.issue_1_purpose', 'account_otp_defences.issue_1_email_identity_id',
                'account_otp_defences.issue_1_issued_at', 'account_otp_defences.issue_2_purpose',
                'account_otp_defences.issue_2_email_identity_id', 'account_otp_defences.issue_2_issued_at',
                'account_otp_defences.issue_3_purpose', 'account_otp_defences.issue_3_email_identity_id',
                'account_otp_defences.issue_3_issued_at', 'account_otp_defences.issue_4_purpose',
                'account_otp_defences.issue_4_email_identity_id', 'account_otp_defences.issue_4_issued_at',
                'account_otp_defences.issue_5_purpose', 'account_otp_defences.issue_5_email_identity_id',
                'account_otp_defences.issue_5_issued_at', 'account_otp_defences.last_terminal_challenge_id',
                'account_otp_defences.last_attempt_id', 'account_otp_defences.last_attempt_challenge_id',
                'account_otp_defences.last_attempt_outcome', 'account_otp_defences.last_burn_witness_at',
                'account_otp_defences.suppressed_burns', 'account_otp_defences.last_event_at',
                'account_otp_defences.generation', 'account_otp_defences.last_mutation_kind',
                'account_otp_defences.last_mutation_id', 'account_recovery_key_attempt_refs.account_id',
                'account_recovery_key_attempt_refs.identifier', 'account_recovery_key_attempt_refs.identifier_kind',
                'account_recovery_key_attempt_refs.purpose', 'account_recovery_key_attempt_refs.recovery_key_version',
                'account_recovery_key_attempt_refs.resulting_generation', 'account_recovery_key_attempt_refs.recorded_at',
                'account_recovery_key_attempts.account_id', 'account_recovery_key_attempts.recovery_key_version',
                'account_recovery_key_attempts.consecutive_failures', 'account_recovery_key_attempts.last_failure_at',
                'account_recovery_key_attempts.cooldown_until', 'account_recovery_key_attempts.in_flight_attempt_id',
                'account_recovery_key_attempts.in_flight_purpose', 'account_recovery_key_attempts.in_flight_begun_at',
                'account_recovery_key_attempts.last_attempt_id', 'account_recovery_key_attempts.last_attempt_outcome',
                'account_recovery_key_attempts.last_event_at', 'account_recovery_key_attempts.generation',
                'account_recovery_key_attempts.last_mutation_kind', 'account_recovery_key_attempts.last_mutation_id',
                'account_relay_admission_ledgers.account_id', 'account_relay_admission_ledgers.last_observed_at',
                'account_relay_admission_ledgers.active_store_forward_transfer_id', 'account_relay_admission_ledgers.generation',
                'account_relay_admission_meters.account_id', 'account_relay_admission_meters.transfer_id',
                'account_relay_admission_meters.used_bytes', 'account_relay_admission_meters.generation',
                'account_relay_admissions.account_id', 'account_relay_admissions.transfer_id',
                'account_relay_admissions.admitted_at', 'account_unlock_initiate_history.account_id',
                'account_unlock_initiate_history.operation_id', 'account_unlock_initiate_history.initiated_at',
                'account_vault_transfer_operations.account_id', 'account_vault_transfer_operations.operation_id',
                'account_vault_transfer_operations.transfer_id', 'account_vault_transfer_operations.kind',
                'account_vault_transfer_operations.resulting_generation', 'account_vault_transfer_operations.recorded_at',
                'account_vault_transfers.account_id', 'account_vault_transfers.transfer_id',
                'account_vault_transfers.source_device_id', 'account_vault_transfers.destination_device_id',
                'account_vault_transfers.channel', 'account_vault_transfers.vault_snapshot_id',
                'account_vault_transfers.total_bytes', 'account_vault_transfers.declared_vault_ciphertext_bytes',
                'account_vault_transfers.manifest_digest', 'account_vault_transfers.relay_consent',
                'account_vault_transfers.cellular_allowed', 'account_vault_transfers.method',
                'account_vault_transfers.pairing_ttl_secs', 'account_vault_transfers.relay_session_ttl_secs',
                'account_vault_transfers.store_forward_retention_secs', 'account_vault_transfers.received_verified_ttl_secs',
                'account_vault_transfers.promote_cancellation_window_secs', 'account_vault_transfers.phase',
                'account_vault_transfers.relay_cleanup', 'account_vault_transfers.sent_bytes',
                'account_vault_transfers.received_bytes', 'account_vault_transfers.created_at',
                'account_vault_transfers.pairing_deadline', 'account_vault_transfers.relay_deadline',
                'account_vault_transfers.stored_at', 'account_vault_transfers.retention_deadline',
                'account_vault_transfers.received_verified_at', 'account_vault_transfers.received_deadline',
                'account_vault_transfers.promote_initiated_at', 'account_vault_transfers.promote_effective_at',
                'account_vault_transfers.promote_effectuated_at', 'account_vault_transfers.generation',
                'account_vault_transfers.last_event_at', 'account_vault_transfers.last_operation_id',
                'account_vault_transfers.last_operation_kind', 'account_vault_transfers.last_operation_actor_device_id',
                'account_vault_transfers.last_operation_method', 'account_vault_transfers.last_operation_reason',
                'account_vault_transfers.last_operation_cause']
        OR (SELECT array_agg(
                c.relname || ':' || t.tgname
                    || ':' || fn.nspname || '.' || f.proname
                    || ':' || t.tgtype::text
                    || ':' || t.tgenabled::text
                    || ':' || (t.tgqual IS NULL)::text
                    || ':' || (t.tgattr::text = '')::text
                    || ':' || t.tgnargs::text
                    || ':' || t.tgdeferrable::text
                    || ':' || t.tginitdeferred::text
                    || ':' || (t.tgconstraint <> 0)::text
                    || ':' || (t.tgparentid = 0)::text
                ORDER BY c.relname COLLATE "C",
                    t.tgname COLLATE "C")
            FROM pg_trigger AS t
            JOIN pg_class AS c ON c.oid = t.tgrelid
            JOIN pg_proc AS f ON f.oid = t.tgfoid
            JOIN pg_namespace AS fn
                ON fn.oid = f.pronamespace
            WHERE c.relnamespace = app_schema_oid
                AND c.relkind = 'r'
                AND NOT t.tgisinternal
                AND c.relname IN (
                    'account_lock_operations', 'account_locks',
                    'account_otp_defence_refs', 'account_otp_defences',
                    'account_recovery_key_attempt_refs', 'account_recovery_key_attempts',
                    'account_relay_admission_ledgers', 'account_relay_admission_meters',
                    'account_relay_admissions', 'account_unlock_initiate_history',
                    'account_vault_transfer_operations', 'account_vault_transfers'))
            IS DISTINCT FROM ARRAY[
                'account_lock_operations:trg_account_lock_operations_guard:app.guard_account_lock_operations:31:O:true:true:0:false:false:false:true', 'account_lock_operations:trg_account_lock_operations_valid:app.validate_account_lock:5:O:true:true:0:true:true:true:true',
                'account_locks:trg_account_locks_guard:app.guard_account_locks:31:O:true:true:0:false:false:false:true', 'account_locks:trg_account_locks_valid:app.validate_account_lock:21:O:true:true:0:true:true:true:true',
                'account_otp_defence_refs:trg_account_otp_defence_refs_guard:app.guard_account_otp_defence_refs:31:O:true:true:0:false:false:false:true', 'account_otp_defence_refs:trg_account_otp_defence_refs_valid:app.validate_account_otp_defences:5:O:true:true:0:true:true:true:true',
                'account_otp_defences:trg_account_otp_defences_guard:app.guard_account_otp_defences:31:O:true:true:0:false:false:false:true', 'account_otp_defences:trg_account_otp_defences_valid:app.validate_account_otp_defences:21:O:true:true:0:true:true:true:true',
                'account_recovery_key_attempt_refs:trg_account_recovery_key_attempt_refs_guard:app.guard_account_recovery_key_attempt_refs:31:O:true:true:0:false:false:false:true', 'account_recovery_key_attempt_refs:trg_account_recovery_key_attempt_refs_valid:app.validate_account_recovery_key_attempts:5:O:true:true:0:true:true:true:true',
                'account_recovery_key_attempts:trg_account_recovery_key_attempts_guard:app.guard_account_recovery_key_attempts:31:O:true:true:0:false:false:false:true', 'account_recovery_key_attempts:trg_account_recovery_key_attempts_valid:app.validate_account_recovery_key_attempts:21:O:true:true:0:true:true:true:true',
                'account_relay_admission_ledgers:trg_account_relay_admission_ledgers_guard:app.guard_account_relay_admission_ledgers:31:O:true:true:0:false:false:false:true', 'account_relay_admission_ledgers:trg_account_relay_admission_ledgers_valid:app.validate_account_relay_admissions:21:O:true:true:0:true:true:true:true',
                'account_relay_admission_meters:trg_account_relay_admission_meters_guard:app.guard_account_relay_admission_meters:31:O:true:true:0:false:false:false:true', 'account_relay_admission_meters:trg_account_relay_admission_meters_valid:app.validate_account_relay_admissions:21:O:true:true:0:true:true:true:true',
                'account_relay_admissions:trg_account_relay_admissions_guard:app.guard_account_relay_admissions:31:O:true:true:0:false:false:false:true', 'account_relay_admissions:trg_account_relay_admissions_valid:app.validate_account_relay_admissions:5:O:true:true:0:true:true:true:true',
                'account_unlock_initiate_history:trg_account_unlock_initiate_history_guard:app.guard_account_unlock_initiate_history:31:O:true:true:0:false:false:false:true', 'account_unlock_initiate_history:trg_account_unlock_initiate_history_valid:app.validate_account_lock:13:O:true:true:0:true:true:true:true',
                'account_vault_transfer_operations:trg_account_vault_transfer_operations_guard:app.guard_account_vault_transfer_operations:31:O:true:true:0:false:false:false:true', 'account_vault_transfer_operations:trg_account_vault_transfer_operations_valid:app.validate_account_vault_transfers:5:O:true:true:0:true:true:true:true',
                'account_vault_transfers:trg_account_vault_transfers_guard:app.guard_account_vault_transfers:31:O:true:true:0:false:false:false:true', 'account_vault_transfers:trg_account_vault_transfers_valid:app.validate_account_vault_transfers:21:O:true:true:0:true:true:true:true']
        OR EXISTS (
            SELECT 1 FROM pg_attribute AS a
            JOIN pg_class AS c ON c.oid = a.attrelid
            WHERE c.relnamespace = app_schema_oid
                AND c.relkind = 'r'
                AND a.attnum > 0
                AND a.attisdropped
                AND c.relname IN (
                    'account_lock_operations', 'account_locks',
                    'account_otp_defence_refs', 'account_otp_defences',
                    'account_recovery_key_attempt_refs', 'account_recovery_key_attempts',
                    'account_relay_admission_ledgers', 'account_relay_admission_meters',
                    'account_relay_admissions', 'account_unlock_initiate_history',
                    'account_vault_transfer_operations', 'account_vault_transfers'))
        OR (SELECT array_agg(
                c.relname || ':' || con.conname
                    || ':' || rc.relname
                    || ':' || con.convalidated::text
                    || ':' || con.condeferrable::text
                ORDER BY c.relname COLLATE "C",
                    con.conname COLLATE "C")
            FROM pg_constraint AS con
            JOIN pg_class AS c ON c.oid = con.conrelid
            JOIN pg_class AS rc ON rc.oid = con.confrelid
            WHERE con.contype = 'f'
                AND c.relnamespace = app_schema_oid
                AND c.relkind = 'r'
                AND rc.relnamespace = app_schema_oid
                AND rc.relkind = 'r'
                AND c.relname IN (
                    'account_lock_operations', 'account_locks',
                    'account_otp_defence_refs', 'account_otp_defences',
                    'account_recovery_key_attempt_refs', 'account_recovery_key_attempts',
                    'account_relay_admission_ledgers', 'account_relay_admission_meters',
                    'account_relay_admissions', 'account_unlock_initiate_history',
                    'account_vault_transfer_operations', 'account_vault_transfers'))
            IS DISTINCT FROM ARRAY[
                'account_lock_operations:fk_account_lock_operations_actor:account_devices:true:false',
                'account_lock_operations:fk_account_lock_operations_head:account_locks:true:false',
                'account_locks:fk_account_locks_account:accounts:true:false',
                'account_locks:fk_account_locks_last_operation_actor:account_devices:true:false',
                'account_locks:fk_account_locks_lock_actor:account_devices:true:false',
                'account_locks:fk_account_locks_unlock_initiator:account_devices:true:false',
                'account_otp_defence_refs:fk_account_otp_defence_refs_head:account_otp_defences:true:false',
                'account_otp_defences:fk_account_otp_defences_account:accounts:true:false',
                'account_recovery_key_attempt_refs:fk_account_recovery_key_attempt_refs_head:account_recovery_key_attempts:true:false',
                'account_recovery_key_attempts:fk_account_recovery_key_attempts_account:accounts:true:false',
                'account_relay_admission_ledgers:fk_account_relay_admission_ledgers_account:accounts:true:false',
                'account_relay_admission_ledgers:fk_account_relay_admission_ledgers_holder:account_relay_admissions:true:false',
                'account_relay_admission_meters:fk_account_relay_admission_meters_admission:account_relay_admissions:true:false',
                'account_relay_admissions:fk_account_relay_admissions_transfer:account_vault_transfers:true:false',
                'account_unlock_initiate_history:fk_account_unlock_initiate_history_operation:account_lock_operations:true:false',
                'account_vault_transfer_operations:fk_account_vault_transfer_operations_transfer:account_vault_transfers:true:false',
                'account_vault_transfers:fk_account_vault_transfers_account:accounts:true:false',
                'account_vault_transfers:fk_account_vault_transfers_actor_device:account_devices:true:false',
                'account_vault_transfers:fk_account_vault_transfers_destination_device:account_devices:true:false',
                'account_vault_transfers:fk_account_vault_transfers_source_device:account_devices:true:false']
        OR EXISTS (
            SELECT 1 FROM pg_constraint AS con
            JOIN pg_class AS rc ON rc.oid = con.confrelid
            JOIN pg_class AS c ON c.oid = con.conrelid
            WHERE con.contype = 'f'
                AND rc.relnamespace = app_schema_oid
                AND rc.relname IN (
                    'account_lock_operations', 'account_locks',
                    'account_otp_defence_refs', 'account_otp_defences',
                    'account_recovery_key_attempt_refs', 'account_recovery_key_attempts',
                    'account_relay_admission_ledgers', 'account_relay_admission_meters',
                    'account_relay_admissions', 'account_unlock_initiate_history',
                    'account_vault_transfer_operations', 'account_vault_transfers')
                AND (c.relnamespace <> app_schema_oid
                    OR c.relname NOT IN (
                    'account_lock_operations', 'account_locks',
                    'account_otp_defence_refs', 'account_otp_defences',
                    'account_recovery_key_attempt_refs', 'account_recovery_key_attempts',
                    'account_relay_admission_ledgers', 'account_relay_admission_meters',
                    'account_relay_admissions', 'account_unlock_initiate_history',
                    'account_vault_transfer_operations', 'account_vault_transfers')))
        OR (SELECT count(*) FROM pg_trigger AS t
            JOIN pg_class AS c ON c.oid = t.tgrelid
            WHERE c.relnamespace = app_schema_oid
                AND c.relkind = 'r'
                AND t.tgisinternal
                AND c.relname IN (
                    'account_lock_operations', 'account_locks',
                    'account_otp_defence_refs', 'account_otp_defences',
                    'account_recovery_key_attempt_refs', 'account_recovery_key_attempts',
                    'account_relay_admission_ledgers', 'account_relay_admission_meters',
                    'account_relay_admissions', 'account_unlock_initiate_history',
                    'account_vault_transfer_operations', 'account_vault_transfers')) <> 56
        OR EXISTS (
            SELECT 1 FROM pg_trigger AS t
            JOIN pg_class AS c ON c.oid = t.tgrelid
            WHERE c.relnamespace = app_schema_oid
                AND c.relkind = 'r'
                AND t.tgisinternal
                AND c.relname IN (
                    'account_lock_operations', 'account_locks',
                    'account_otp_defence_refs', 'account_otp_defences',
                    'account_recovery_key_attempt_refs', 'account_recovery_key_attempts',
                    'account_relay_admission_ledgers', 'account_relay_admission_meters',
                    'account_relay_admissions', 'account_unlock_initiate_history',
                    'account_vault_transfer_operations', 'account_vault_transfers')
                AND (t.tgenabled <> 'O'
                    OR NOT EXISTS (
                        SELECT 1 FROM pg_constraint AS con
                        JOIN pg_class AS fc
                            ON fc.oid = con.conrelid
                        JOIN pg_class AS rc
                            ON rc.oid = con.confrelid
                        WHERE con.oid = t.tgconstraint
                            AND con.contype = 'f'
                            AND fc.relnamespace
                                = app_schema_oid
                            AND fc.relkind = 'r'
                            AND fc.relname IN (
                    'account_lock_operations', 'account_locks',
                    'account_otp_defence_refs', 'account_otp_defences',
                    'account_recovery_key_attempt_refs', 'account_recovery_key_attempts',
                    'account_relay_admission_ledgers', 'account_relay_admission_meters',
                    'account_relay_admissions', 'account_unlock_initiate_history',
                    'account_vault_transfer_operations', 'account_vault_transfers')
                            AND rc.relnamespace
                                = app_schema_oid
                            AND rc.relkind = 'r'
                            AND (t.tgrelid = con.conrelid
                                OR t.tgrelid
                                    = con.confrelid))))
        OR EXISTS (
            SELECT 1 FROM pg_class
            WHERE relnamespace = app_schema_oid
                AND relkind = 'r'
                AND reltoastrelid = 0
                AND relname IN (
                    'account_lock_operations', 'account_locks',
                    'account_otp_defence_refs', 'account_otp_defences',
                    'account_recovery_key_attempt_refs', 'account_recovery_key_attempts',
                    'account_vault_transfer_operations', 'account_vault_transfers')) THEN
        RAISE EXCEPTION 'duetvault append acl audit preflight failed';
    END IF;
    -- The exact table ACL matrix, exploded entry by entry:
    -- the owner holding the eight table privileges on every
    -- one of the 12 tables, the app role holding select,
    -- insert and update on the six head tables, select and
    -- insert on the five append-only tables, and select,
    -- insert and delete on the unlock initiate history alone,
    -- every entry granted by the owner and not grantable, and
    -- no entry at all for the worker role, PUBLIC, the
    -- migrator or any other grantee. An empty or null relacl
    -- still renders one '-' entry through the left join, so
    -- no table escapes the exact array by carrying no
    -- privilege, and a revoked app or owner entry fails here
    -- beside a planted excess entry.
    IF (SELECT array_agg(
                c.relname || ':' || coalesce(gr.rolname, '-')
                    || ':' || coalesce(a.privilege_type, '-')
                    || ':' || coalesce(a.is_grantable::text, '-')
                    || ':' || coalesce(gt.rolname, '-')
                ORDER BY c.relname COLLATE "C",
                    coalesce(gr.rolname, '-') COLLATE "C",
                    coalesce(a.privilege_type, '-') COLLATE "C")
            FROM pg_class AS c
            LEFT JOIN LATERAL aclexplode(
                nullif(c.relacl, '{}'::aclitem[])) AS a
                ON true
            LEFT JOIN pg_roles AS gr ON gr.oid = a.grantee
            LEFT JOIN pg_roles AS gt ON gt.oid = a.grantor
            WHERE c.relnamespace = app_schema_oid
                AND c.relname IN (
                    'account_lock_operations', 'account_locks',
                    'account_otp_defence_refs', 'account_otp_defences',
                    'account_recovery_key_attempt_refs',
                    'account_recovery_key_attempts',
                    'account_relay_admission_ledgers',
                    'account_relay_admission_meters',
                    'account_relay_admissions',
                    'account_unlock_initiate_history',
                    'account_vault_transfer_operations',
                    'account_vault_transfers'))
            IS DISTINCT FROM ARRAY[
                'account_lock_operations:duetvault_app:INSERT:false:duetvault_owner',
                'account_lock_operations:duetvault_app:SELECT:false:duetvault_owner',
                'account_lock_operations:duetvault_owner:DELETE:false:duetvault_owner',
                'account_lock_operations:duetvault_owner:INSERT:false:duetvault_owner',
                'account_lock_operations:duetvault_owner:MAINTAIN:false:duetvault_owner',
                'account_lock_operations:duetvault_owner:REFERENCES:false:duetvault_owner',
                'account_lock_operations:duetvault_owner:SELECT:false:duetvault_owner',
                'account_lock_operations:duetvault_owner:TRIGGER:false:duetvault_owner',
                'account_lock_operations:duetvault_owner:TRUNCATE:false:duetvault_owner',
                'account_lock_operations:duetvault_owner:UPDATE:false:duetvault_owner',
                'account_locks:duetvault_app:INSERT:false:duetvault_owner',
                'account_locks:duetvault_app:SELECT:false:duetvault_owner',
                'account_locks:duetvault_app:UPDATE:false:duetvault_owner',
                'account_locks:duetvault_owner:DELETE:false:duetvault_owner',
                'account_locks:duetvault_owner:INSERT:false:duetvault_owner',
                'account_locks:duetvault_owner:MAINTAIN:false:duetvault_owner',
                'account_locks:duetvault_owner:REFERENCES:false:duetvault_owner',
                'account_locks:duetvault_owner:SELECT:false:duetvault_owner',
                'account_locks:duetvault_owner:TRIGGER:false:duetvault_owner',
                'account_locks:duetvault_owner:TRUNCATE:false:duetvault_owner',
                'account_locks:duetvault_owner:UPDATE:false:duetvault_owner',
                'account_otp_defence_refs:duetvault_app:INSERT:false:duetvault_owner',
                'account_otp_defence_refs:duetvault_app:SELECT:false:duetvault_owner',
                'account_otp_defence_refs:duetvault_owner:DELETE:false:duetvault_owner',
                'account_otp_defence_refs:duetvault_owner:INSERT:false:duetvault_owner',
                'account_otp_defence_refs:duetvault_owner:MAINTAIN:false:duetvault_owner',
                'account_otp_defence_refs:duetvault_owner:REFERENCES:false:duetvault_owner',
                'account_otp_defence_refs:duetvault_owner:SELECT:false:duetvault_owner',
                'account_otp_defence_refs:duetvault_owner:TRIGGER:false:duetvault_owner',
                'account_otp_defence_refs:duetvault_owner:TRUNCATE:false:duetvault_owner',
                'account_otp_defence_refs:duetvault_owner:UPDATE:false:duetvault_owner',
                'account_otp_defences:duetvault_app:INSERT:false:duetvault_owner',
                'account_otp_defences:duetvault_app:SELECT:false:duetvault_owner',
                'account_otp_defences:duetvault_app:UPDATE:false:duetvault_owner',
                'account_otp_defences:duetvault_owner:DELETE:false:duetvault_owner',
                'account_otp_defences:duetvault_owner:INSERT:false:duetvault_owner',
                'account_otp_defences:duetvault_owner:MAINTAIN:false:duetvault_owner',
                'account_otp_defences:duetvault_owner:REFERENCES:false:duetvault_owner',
                'account_otp_defences:duetvault_owner:SELECT:false:duetvault_owner',
                'account_otp_defences:duetvault_owner:TRIGGER:false:duetvault_owner',
                'account_otp_defences:duetvault_owner:TRUNCATE:false:duetvault_owner',
                'account_otp_defences:duetvault_owner:UPDATE:false:duetvault_owner',
                'account_recovery_key_attempt_refs:duetvault_app:INSERT:false:duetvault_owner',
                'account_recovery_key_attempt_refs:duetvault_app:SELECT:false:duetvault_owner',
                'account_recovery_key_attempt_refs:duetvault_owner:DELETE:false:duetvault_owner',
                'account_recovery_key_attempt_refs:duetvault_owner:INSERT:false:duetvault_owner',
                'account_recovery_key_attempt_refs:duetvault_owner:MAINTAIN:false:duetvault_owner',
                'account_recovery_key_attempt_refs:duetvault_owner:REFERENCES:false:duetvault_owner',
                'account_recovery_key_attempt_refs:duetvault_owner:SELECT:false:duetvault_owner',
                'account_recovery_key_attempt_refs:duetvault_owner:TRIGGER:false:duetvault_owner',
                'account_recovery_key_attempt_refs:duetvault_owner:TRUNCATE:false:duetvault_owner',
                'account_recovery_key_attempt_refs:duetvault_owner:UPDATE:false:duetvault_owner',
                'account_recovery_key_attempts:duetvault_app:INSERT:false:duetvault_owner',
                'account_recovery_key_attempts:duetvault_app:SELECT:false:duetvault_owner',
                'account_recovery_key_attempts:duetvault_app:UPDATE:false:duetvault_owner',
                'account_recovery_key_attempts:duetvault_owner:DELETE:false:duetvault_owner',
                'account_recovery_key_attempts:duetvault_owner:INSERT:false:duetvault_owner',
                'account_recovery_key_attempts:duetvault_owner:MAINTAIN:false:duetvault_owner',
                'account_recovery_key_attempts:duetvault_owner:REFERENCES:false:duetvault_owner',
                'account_recovery_key_attempts:duetvault_owner:SELECT:false:duetvault_owner',
                'account_recovery_key_attempts:duetvault_owner:TRIGGER:false:duetvault_owner',
                'account_recovery_key_attempts:duetvault_owner:TRUNCATE:false:duetvault_owner',
                'account_recovery_key_attempts:duetvault_owner:UPDATE:false:duetvault_owner',
                'account_relay_admission_ledgers:duetvault_app:INSERT:false:duetvault_owner',
                'account_relay_admission_ledgers:duetvault_app:SELECT:false:duetvault_owner',
                'account_relay_admission_ledgers:duetvault_app:UPDATE:false:duetvault_owner',
                'account_relay_admission_ledgers:duetvault_owner:DELETE:false:duetvault_owner',
                'account_relay_admission_ledgers:duetvault_owner:INSERT:false:duetvault_owner',
                'account_relay_admission_ledgers:duetvault_owner:MAINTAIN:false:duetvault_owner',
                'account_relay_admission_ledgers:duetvault_owner:REFERENCES:false:duetvault_owner',
                'account_relay_admission_ledgers:duetvault_owner:SELECT:false:duetvault_owner',
                'account_relay_admission_ledgers:duetvault_owner:TRIGGER:false:duetvault_owner',
                'account_relay_admission_ledgers:duetvault_owner:TRUNCATE:false:duetvault_owner',
                'account_relay_admission_ledgers:duetvault_owner:UPDATE:false:duetvault_owner',
                'account_relay_admission_meters:duetvault_app:INSERT:false:duetvault_owner',
                'account_relay_admission_meters:duetvault_app:SELECT:false:duetvault_owner',
                'account_relay_admission_meters:duetvault_app:UPDATE:false:duetvault_owner',
                'account_relay_admission_meters:duetvault_owner:DELETE:false:duetvault_owner',
                'account_relay_admission_meters:duetvault_owner:INSERT:false:duetvault_owner',
                'account_relay_admission_meters:duetvault_owner:MAINTAIN:false:duetvault_owner',
                'account_relay_admission_meters:duetvault_owner:REFERENCES:false:duetvault_owner',
                'account_relay_admission_meters:duetvault_owner:SELECT:false:duetvault_owner',
                'account_relay_admission_meters:duetvault_owner:TRIGGER:false:duetvault_owner',
                'account_relay_admission_meters:duetvault_owner:TRUNCATE:false:duetvault_owner',
                'account_relay_admission_meters:duetvault_owner:UPDATE:false:duetvault_owner',
                'account_relay_admissions:duetvault_app:INSERT:false:duetvault_owner',
                'account_relay_admissions:duetvault_app:SELECT:false:duetvault_owner',
                'account_relay_admissions:duetvault_owner:DELETE:false:duetvault_owner',
                'account_relay_admissions:duetvault_owner:INSERT:false:duetvault_owner',
                'account_relay_admissions:duetvault_owner:MAINTAIN:false:duetvault_owner',
                'account_relay_admissions:duetvault_owner:REFERENCES:false:duetvault_owner',
                'account_relay_admissions:duetvault_owner:SELECT:false:duetvault_owner',
                'account_relay_admissions:duetvault_owner:TRIGGER:false:duetvault_owner',
                'account_relay_admissions:duetvault_owner:TRUNCATE:false:duetvault_owner',
                'account_relay_admissions:duetvault_owner:UPDATE:false:duetvault_owner',
                'account_unlock_initiate_history:duetvault_app:DELETE:false:duetvault_owner',
                'account_unlock_initiate_history:duetvault_app:INSERT:false:duetvault_owner',
                'account_unlock_initiate_history:duetvault_app:SELECT:false:duetvault_owner',
                'account_unlock_initiate_history:duetvault_owner:DELETE:false:duetvault_owner',
                'account_unlock_initiate_history:duetvault_owner:INSERT:false:duetvault_owner',
                'account_unlock_initiate_history:duetvault_owner:MAINTAIN:false:duetvault_owner',
                'account_unlock_initiate_history:duetvault_owner:REFERENCES:false:duetvault_owner',
                'account_unlock_initiate_history:duetvault_owner:SELECT:false:duetvault_owner',
                'account_unlock_initiate_history:duetvault_owner:TRIGGER:false:duetvault_owner',
                'account_unlock_initiate_history:duetvault_owner:TRUNCATE:false:duetvault_owner',
                'account_unlock_initiate_history:duetvault_owner:UPDATE:false:duetvault_owner',
                'account_vault_transfer_operations:duetvault_app:INSERT:false:duetvault_owner',
                'account_vault_transfer_operations:duetvault_app:SELECT:false:duetvault_owner',
                'account_vault_transfer_operations:duetvault_owner:DELETE:false:duetvault_owner',
                'account_vault_transfer_operations:duetvault_owner:INSERT:false:duetvault_owner',
                'account_vault_transfer_operations:duetvault_owner:MAINTAIN:false:duetvault_owner',
                'account_vault_transfer_operations:duetvault_owner:REFERENCES:false:duetvault_owner',
                'account_vault_transfer_operations:duetvault_owner:SELECT:false:duetvault_owner',
                'account_vault_transfer_operations:duetvault_owner:TRIGGER:false:duetvault_owner',
                'account_vault_transfer_operations:duetvault_owner:TRUNCATE:false:duetvault_owner',
                'account_vault_transfer_operations:duetvault_owner:UPDATE:false:duetvault_owner',
                'account_vault_transfers:duetvault_app:INSERT:false:duetvault_owner',
                'account_vault_transfers:duetvault_app:SELECT:false:duetvault_owner',
                'account_vault_transfers:duetvault_app:UPDATE:false:duetvault_owner',
                'account_vault_transfers:duetvault_owner:DELETE:false:duetvault_owner',
                'account_vault_transfers:duetvault_owner:INSERT:false:duetvault_owner',
                'account_vault_transfers:duetvault_owner:MAINTAIN:false:duetvault_owner',
                'account_vault_transfers:duetvault_owner:REFERENCES:false:duetvault_owner',
                'account_vault_transfers:duetvault_owner:SELECT:false:duetvault_owner',
                'account_vault_transfers:duetvault_owner:TRIGGER:false:duetvault_owner',
                'account_vault_transfers:duetvault_owner:TRUNCATE:false:duetvault_owner',
                'account_vault_transfers:duetvault_owner:UPDATE:false:duetvault_owner'] THEN
        RAISE EXCEPTION 'duetvault append acl audit preflight failed';
    END IF;
    -- The exact function ACL: the owner EXECUTE entry alone
    -- on each of the 17 guard and validator functions,
    -- granted by the owner and not grantable, no entry for
    -- the app, worker or migrator role, PUBLIC or any other
    -- grantee, an empty or null proacl rendering one '-'
    -- entry through the left join. No same-name overload is
    -- filtered out here, so a planted overload widens this
    -- array and fails beside the identity pin above.
    IF (SELECT array_agg(
                p.proname || ':' || coalesce(gr.rolname, '-')
                    || ':' || coalesce(a.privilege_type, '-')
                    || ':' || coalesce(a.is_grantable::text, '-')
                    || ':' || coalesce(gt.rolname, '-')
                ORDER BY p.proname COLLATE "C",
                    coalesce(gr.rolname, '-') COLLATE "C",
                    coalesce(a.privilege_type, '-') COLLATE "C")
            FROM pg_proc AS p
            LEFT JOIN LATERAL aclexplode(
                nullif(p.proacl, '{}'::aclitem[])) AS a
                ON true
            LEFT JOIN pg_roles AS gr ON gr.oid = a.grantee
            LEFT JOIN pg_roles AS gt ON gt.oid = a.grantor
            WHERE p.pronamespace = app_schema_oid
                AND p.proname IN (
                    'guard_account_lock_operations', 'guard_account_locks',
                    'guard_account_otp_defence_refs',
                    'guard_account_otp_defences',
                    'guard_account_recovery_key_attempt_refs',
                    'guard_account_recovery_key_attempts',
                    'guard_account_relay_admission_ledgers',
                    'guard_account_relay_admission_meters',
                    'guard_account_relay_admissions',
                    'guard_account_unlock_initiate_history',
                    'guard_account_vault_transfer_operations',
                    'guard_account_vault_transfers',
                    'validate_account_lock',
                    'validate_account_otp_defences',
                    'validate_account_recovery_key_attempts',
                    'validate_account_relay_admissions',
                    'validate_account_vault_transfers'))
            IS DISTINCT FROM ARRAY[
                'guard_account_lock_operations:duetvault_owner:EXECUTE:false:duetvault_owner',
                'guard_account_locks:duetvault_owner:EXECUTE:false:duetvault_owner',
                'guard_account_otp_defence_refs:duetvault_owner:EXECUTE:false:duetvault_owner',
                'guard_account_otp_defences:duetvault_owner:EXECUTE:false:duetvault_owner',
                'guard_account_recovery_key_attempt_refs:duetvault_owner:EXECUTE:false:duetvault_owner',
                'guard_account_recovery_key_attempts:duetvault_owner:EXECUTE:false:duetvault_owner',
                'guard_account_relay_admission_ledgers:duetvault_owner:EXECUTE:false:duetvault_owner',
                'guard_account_relay_admission_meters:duetvault_owner:EXECUTE:false:duetvault_owner',
                'guard_account_relay_admissions:duetvault_owner:EXECUTE:false:duetvault_owner',
                'guard_account_unlock_initiate_history:duetvault_owner:EXECUTE:false:duetvault_owner',
                'guard_account_vault_transfer_operations:duetvault_owner:EXECUTE:false:duetvault_owner',
                'guard_account_vault_transfers:duetvault_owner:EXECUTE:false:duetvault_owner',
                'validate_account_lock:duetvault_owner:EXECUTE:false:duetvault_owner',
                'validate_account_otp_defences:duetvault_owner:EXECUTE:false:duetvault_owner',
                'validate_account_recovery_key_attempts:duetvault_owner:EXECUTE:false:duetvault_owner',
                'validate_account_relay_admissions:duetvault_owner:EXECUTE:false:duetvault_owner',
                'validate_account_vault_transfers:duetvault_owner:EXECUTE:false:duetvault_owner'] THEN
        RAISE EXCEPTION 'duetvault append acl audit preflight failed';
    END IF;
    -- The exact type ACL: the owner USAGE entry alone on each
    -- of the 24 row and array types of the 12 tables, granted
    -- by the owner and not grantable, no entry for the app,
    -- worker or migrator role, PUBLIC or any other grantee,
    -- an empty or null typacl rendering one '-' entry
    -- through the left join. The array-type half of this pin
    -- is convention-pinned and not yet confirmed on a real
    -- PostgreSQL 17 instance, as the header records.
    IF (SELECT array_agg(
                t.typname || ':' || coalesce(gr.rolname, '-')
                    || ':' || coalesce(a.privilege_type, '-')
                    || ':' || coalesce(a.is_grantable::text, '-')
                    || ':' || coalesce(gt.rolname, '-')
                ORDER BY t.typname COLLATE "C",
                    coalesce(gr.rolname, '-') COLLATE "C",
                    coalesce(a.privilege_type, '-') COLLATE "C")
            FROM pg_type AS t
            LEFT JOIN LATERAL aclexplode(
                nullif(t.typacl, '{}'::aclitem[])) AS a
                ON true
            LEFT JOIN pg_roles AS gr ON gr.oid = a.grantee
            LEFT JOIN pg_roles AS gt ON gt.oid = a.grantor
            WHERE t.typnamespace = app_schema_oid
                AND t.typname IN (
                    '_account_lock_operations', '_account_locks',
                    '_account_otp_defence_refs', '_account_otp_defences',
                    '_account_recovery_key_attempt_refs',
                    '_account_recovery_key_attempts',
                    '_account_relay_admission_ledgers',
                    '_account_relay_admission_meters',
                    '_account_relay_admissions',
                    '_account_unlock_initiate_history',
                    '_account_vault_transfer_operations',
                    '_account_vault_transfers', 'account_lock_operations',
                    'account_locks', 'account_otp_defence_refs',
                    'account_otp_defences',
                    'account_recovery_key_attempt_refs',
                    'account_recovery_key_attempts',
                    'account_relay_admission_ledgers',
                    'account_relay_admission_meters',
                    'account_relay_admissions',
                    'account_unlock_initiate_history',
                    'account_vault_transfer_operations',
                    'account_vault_transfers'))
            IS DISTINCT FROM ARRAY[
                '_account_lock_operations:duetvault_owner:USAGE:false:duetvault_owner',
                '_account_locks:duetvault_owner:USAGE:false:duetvault_owner',
                '_account_otp_defence_refs:duetvault_owner:USAGE:false:duetvault_owner',
                '_account_otp_defences:duetvault_owner:USAGE:false:duetvault_owner',
                '_account_recovery_key_attempt_refs:duetvault_owner:USAGE:false:duetvault_owner',
                '_account_recovery_key_attempts:duetvault_owner:USAGE:false:duetvault_owner',
                '_account_relay_admission_ledgers:duetvault_owner:USAGE:false:duetvault_owner',
                '_account_relay_admission_meters:duetvault_owner:USAGE:false:duetvault_owner',
                '_account_relay_admissions:duetvault_owner:USAGE:false:duetvault_owner',
                '_account_unlock_initiate_history:duetvault_owner:USAGE:false:duetvault_owner',
                '_account_vault_transfer_operations:duetvault_owner:USAGE:false:duetvault_owner',
                '_account_vault_transfers:duetvault_owner:USAGE:false:duetvault_owner',
                'account_lock_operations:duetvault_owner:USAGE:false:duetvault_owner',
                'account_locks:duetvault_owner:USAGE:false:duetvault_owner',
                'account_otp_defence_refs:duetvault_owner:USAGE:false:duetvault_owner',
                'account_otp_defences:duetvault_owner:USAGE:false:duetvault_owner',
                'account_recovery_key_attempt_refs:duetvault_owner:USAGE:false:duetvault_owner',
                'account_recovery_key_attempts:duetvault_owner:USAGE:false:duetvault_owner',
                'account_relay_admission_ledgers:duetvault_owner:USAGE:false:duetvault_owner',
                'account_relay_admission_meters:duetvault_owner:USAGE:false:duetvault_owner',
                'account_relay_admissions:duetvault_owner:USAGE:false:duetvault_owner',
                'account_unlock_initiate_history:duetvault_owner:USAGE:false:duetvault_owner',
                'account_vault_transfer_operations:duetvault_owner:USAGE:false:duetvault_owner',
                'account_vault_transfers:duetvault_owner:USAGE:false:duetvault_owner'] THEN
        RAISE EXCEPTION 'duetvault append acl audit preflight failed';
    END IF;
    -- No column ACL anywhere on the 12 tables, and every
    -- TOAST table behind them owned by the owner with relacl
    -- NULL in schema pg_toast: a column-level plant the table
    -- matrix cannot see, or a widened TOAST table, fails here.
    IF EXISTS (
            SELECT 1 FROM pg_attribute AS a
            JOIN pg_class AS c ON c.oid = a.attrelid
            WHERE c.relnamespace = app_schema_oid
                AND c.relkind = 'r'
                AND a.attnum > 0
                AND a.attacl IS NOT NULL
                AND c.relname IN (
                    'account_lock_operations', 'account_locks',
                    'account_otp_defence_refs', 'account_otp_defences',
                    'account_recovery_key_attempt_refs',
                    'account_recovery_key_attempts',
                    'account_relay_admission_ledgers',
                    'account_relay_admission_meters',
                    'account_relay_admissions',
                    'account_unlock_initiate_history',
                    'account_vault_transfer_operations',
                    'account_vault_transfers'))
        OR EXISTS (
            SELECT 1 FROM pg_class AS c
            JOIN pg_class AS tc ON tc.oid = c.reltoastrelid
            JOIN pg_namespace AS tn
                ON tn.oid = tc.relnamespace
            WHERE c.relnamespace = app_schema_oid
                AND c.relkind = 'r'
                AND c.relname IN (
                    'account_lock_operations', 'account_locks',
                    'account_otp_defence_refs', 'account_otp_defences',
                    'account_recovery_key_attempt_refs',
                    'account_recovery_key_attempts',
                    'account_relay_admission_ledgers',
                    'account_relay_admission_meters',
                    'account_relay_admissions',
                    'account_unlock_initiate_history',
                    'account_vault_transfer_operations',
                    'account_vault_transfers')
                AND (tc.relkind <> 't'
                    OR tc.relowner <> owner_oid
                    OR tc.relacl IS NOT NULL
                    OR tn.nspname <> 'pg_toast')) THEN
        RAISE EXCEPTION 'duetvault append acl audit preflight failed';
    END IF;
    -- Schema app owned by the owner with its exact ACL: usage
    -- for the app and worker roles, create and usage for the
    -- owner, every entry granted by the owner and not
    -- grantable, no entry for PUBLIC, the migrator or any
    -- other grantee, an empty or null nspacl rendering one
    -- '-' entry through the left join.
    IF (SELECT array_agg(
                coalesce(gr.rolname, '-')
                    || ':' || coalesce(a.privilege_type, '-')
                    || ':' || coalesce(a.is_grantable::text, '-')
                    || ':' || coalesce(gt.rolname, '-')
                ORDER BY coalesce(gr.rolname, '-') COLLATE "C",
                    coalesce(a.privilege_type, '-') COLLATE "C")
            FROM pg_namespace AS n
            LEFT JOIN LATERAL aclexplode(
                nullif(n.nspacl, '{}'::aclitem[])) AS a
                ON true
            LEFT JOIN pg_roles AS gr ON gr.oid = a.grantee
            LEFT JOIN pg_roles AS gt ON gt.oid = a.grantor
            WHERE n.oid = app_schema_oid
                AND n.nspowner = owner_oid)
            IS DISTINCT FROM ARRAY[
                'duetvault_app:USAGE:false:duetvault_owner',
                'duetvault_owner:CREATE:false:duetvault_owner',
                'duetvault_owner:USAGE:false:duetvault_owner',
                'duetvault_worker:USAGE:false:duetvault_owner'] THEN
        RAISE EXCEPTION 'duetvault append acl audit preflight failed';
    END IF;
    -- The exact default-privilege rows slice 0019 left for
    -- the four roles: the owner revoke-PUBLIC set only --
    -- tables, sequences, functions and types in schemas app
    -- and migration, schemas globally (the global row renders
    -- its namespace as '-') -- every exploded entry the owner
    -- alone, granted by the owner and not grantable, and no
    -- row at all for the migrator, app or worker role. A
    -- default-privileges plant still present fails here
    -- beside the object ACL it may already have widened; an
    -- extra row carrying an empty ACL still renders one '-'
    -- entry through the left join, so no row escapes the
    -- exact array by carrying no privilege.
    IF (SELECT array_agg(
                coalesce(r.rolname, '-')
                    || ':' || coalesce(n.nspname, '-')
                    || ':' || d.defaclobjtype::text
                    || ':' || coalesce(gr.rolname, '-')
                    || ':' || coalesce(a.privilege_type, '-')
                    || ':' || coalesce(a.is_grantable::text, '-')
                    || ':' || coalesce(gt.rolname, '-')
                ORDER BY coalesce(n.nspname, '-') COLLATE "C",
                    d.defaclobjtype,
                    coalesce(gr.rolname, '-') COLLATE "C",
                    coalesce(a.privilege_type, '-') COLLATE "C")
            FROM pg_default_acl AS d
            LEFT JOIN pg_roles AS r ON r.oid = d.defaclrole
            LEFT JOIN pg_namespace AS n
                ON n.oid = d.defaclnamespace
            LEFT JOIN LATERAL aclexplode(
                nullif(d.defaclacl, '{}'::aclitem[])) AS a
                ON true
            LEFT JOIN pg_roles AS gr ON gr.oid = a.grantee
            LEFT JOIN pg_roles AS gt ON gt.oid = a.grantor
            WHERE d.defaclrole IN (owner_oid, migrator_oid,
                app_oid, worker_oid))
            IS DISTINCT FROM ARRAY[
                'duetvault_owner:-:n:duetvault_owner:CREATE:false:duetvault_owner',
                'duetvault_owner:-:n:duetvault_owner:USAGE:false:duetvault_owner',
                'duetvault_owner:app:S:duetvault_owner:SELECT:false:duetvault_owner',
                'duetvault_owner:app:S:duetvault_owner:UPDATE:false:duetvault_owner',
                'duetvault_owner:app:S:duetvault_owner:USAGE:false:duetvault_owner',
                'duetvault_owner:app:T:duetvault_owner:USAGE:false:duetvault_owner',
                'duetvault_owner:app:f:duetvault_owner:EXECUTE:false:duetvault_owner',
                'duetvault_owner:app:r:duetvault_owner:DELETE:false:duetvault_owner',
                'duetvault_owner:app:r:duetvault_owner:INSERT:false:duetvault_owner',
                'duetvault_owner:app:r:duetvault_owner:MAINTAIN:false:duetvault_owner',
                'duetvault_owner:app:r:duetvault_owner:REFERENCES:false:duetvault_owner',
                'duetvault_owner:app:r:duetvault_owner:SELECT:false:duetvault_owner',
                'duetvault_owner:app:r:duetvault_owner:TRIGGER:false:duetvault_owner',
                'duetvault_owner:app:r:duetvault_owner:TRUNCATE:false:duetvault_owner',
                'duetvault_owner:app:r:duetvault_owner:UPDATE:false:duetvault_owner',
                'duetvault_owner:migration:S:duetvault_owner:SELECT:false:duetvault_owner',
                'duetvault_owner:migration:S:duetvault_owner:UPDATE:false:duetvault_owner',
                'duetvault_owner:migration:S:duetvault_owner:USAGE:false:duetvault_owner',
                'duetvault_owner:migration:T:duetvault_owner:USAGE:false:duetvault_owner',
                'duetvault_owner:migration:f:duetvault_owner:EXECUTE:false:duetvault_owner',
                'duetvault_owner:migration:r:duetvault_owner:DELETE:false:duetvault_owner',
                'duetvault_owner:migration:r:duetvault_owner:INSERT:false:duetvault_owner',
                'duetvault_owner:migration:r:duetvault_owner:MAINTAIN:false:duetvault_owner',
                'duetvault_owner:migration:r:duetvault_owner:REFERENCES:false:duetvault_owner',
                'duetvault_owner:migration:r:duetvault_owner:SELECT:false:duetvault_owner',
                'duetvault_owner:migration:r:duetvault_owner:TRIGGER:false:duetvault_owner',
                'duetvault_owner:migration:r:duetvault_owner:TRUNCATE:false:duetvault_owner',
                'duetvault_owner:migration:r:duetvault_owner:UPDATE:false:duetvault_owner'] THEN
        RAISE EXCEPTION 'duetvault append acl audit preflight failed';
    END IF;
END
$$;

COMMIT;
