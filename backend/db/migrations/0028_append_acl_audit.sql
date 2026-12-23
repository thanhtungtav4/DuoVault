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
-- Residual, stated plainly: the array-type typacl pin (the
-- owner USAGE entry alone on each of the 12 array types) is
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
-- AA-B2 cheap identity pins, so a renamed, replaced or
-- overloaded object fails instead of passing by name alone:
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
-- widened. Drift outside these axes rests on the reviewed
-- chain, the executor state assert and operations, as
-- recorded in the design note. The one generic preflight
-- error carries no detail.

BEGIN;

-- ---------------------------------------------------------------------
-- Audit, fail-closed, read-only: the exact executor session
-- and roles, the exact 28 applied rows including this file's
-- own row, schema app owned by the owner with its exact ACL,
-- cheap identity pins for the 12 tables, 17 functions and 24
-- row and array types slices 0020..0024 created, their exact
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
    SELECT oid INTO state_table_oid FROM pg_class
        WHERE relnamespace = migration_schema_oid
            AND relname = 'applied_migrations';
    IF owner_oid IS NULL OR migrator_oid IS NULL
        OR app_oid IS NULL OR worker_oid IS NULL
        OR app_schema_oid IS NULL
        OR migration_schema_oid IS NULL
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
    -- owner in schema app, and schema app holds no sequence
    -- and no domain at all. A renamed table, a replaced or
    -- overloaded function or a planted sequence fails here
    -- instead of passing by name alone.
    IF (SELECT count(*) FROM pg_class
            WHERE relnamespace = app_schema_oid
                AND relkind = 'r'
                AND relowner = owner_oid
                AND NOT relrowsecurity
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
            WHERE relnamespace = app_schema_oid
                AND relkind = 'S')
        OR EXISTS (
            SELECT 1 FROM pg_type
            WHERE typnamespace = app_schema_oid
                AND typtype = 'd') THEN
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
