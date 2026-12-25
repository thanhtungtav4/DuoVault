-- DuetVault account lock validator repair, slice 0030.
-- DRAFT / NHAP: NOT APPLIED, NOT PARSER-VERIFIED.
-- Chua ap dung vao bat ky co so du lieu nao, chua duoc kiem chung
-- bang trinh phan tich cu phap cua PostgreSQL 17, va khong phai
-- bang chung cho bat ky cong kiem soat nao (khong tick gate, khong
-- nang AC, khong khoa crypto).
-- Target dialect: PostgreSQL 17, plain SQL only. This is the
-- eleventh append-after-grants slice and a function-replace
-- repair slice: it runs only after bootstrap 0000 and
-- migrations 0001..0029, applied only by the future G1
-- migration executor in the same single pinned session that
-- ran the chain (connected as duetvault_migrator with SET
-- ROLE duetvault_owner already issued, search_path pinned
-- to '', advisory lock held, session_replication_role at
-- its 'origin' default, files sent byte-identical with the
-- runner equivalent of ON_ERROR_STOP). Earlier slices are
-- immutable: this slice edits none of their files, in
-- particular not slice 0020, whose validator it replaces,
-- not the slice 0028 audit pins and not the slice 0029
-- relay validator repair, and it asserts neither the 0019
-- inventory nor its grant matrix again. It carries its own
-- fail-closed preflight (the exact session and roles, the
-- exact 30 applied rows 1:0001_foundation.sql through
-- 30:0030_account_lock_validator.sql including this file's
-- own row, which the executor inserts in the same
-- transaction before sending the file, schemas app and
-- migration owned by the owner with the exact schema app
-- and schema migration ACLs and the exact state table ACL,
-- the exact default-privilege rows slice 0019 left for the
-- four roles as slices 0026 and 0027 pinned them,
-- guard_fail, the three slice 0020 guard functions and the
-- validator this slice replaces by full pg_proc profile,
-- exact proacl and return type and body digest, with no
-- same-name overload of any of them, the three slice 0020
-- tables by exact relacl, row and array type ACL, columns,
-- constraint, index, user-trigger, internal RI trigger and
-- column definition hashes, no row-security policy, rewrite
-- rule, inheritance link or publication membership over
-- them, all six of their user triggers (the three guards
-- and the three constraint triggers) by exact profile
-- including constraint identity and no transition tables,
-- the exact schema app object inventories of slice 0028 as
-- slice 0029 pinned them again, no extra object in schema
-- migration or public, no event trigger at all, and the
-- committed-state shape the slice 0020 body could actually
-- have produced -- the operation and history tables empty
-- and every head row, if any, in the exact genesis shape --
-- so a planted or drifted guard or validator body,
-- guard_fail included, a disabled guard trigger, a widened
-- table, column, function, type, schema or state ACL, a
-- default-privileges plant, a reshaped table, constraint
-- or trigger, an extra object, an operation or history row
-- or a non-genesis head row fails here instead of being
-- replaced over, adopted or silently widened). Running the
-- chain by hand (for example in psql) is not a valid path:
-- without executor-created state this file fails its
-- preflight on purpose.
-- Why this slice exists: the slice 0020 validator opens
-- with two per-snapshot IFs guarded as
-- TG_TABLE_NAME = 'account_locks' AND NEW.last_operation_*,
-- and both read a last_operation field of NEW. The
-- validator is one function behind three constraint
-- triggers, and only the head row carries those fields: a
-- queued operation snapshot and a queued history snapshot
-- carry no last_operation axis at all, and a queued
-- history DELETE snapshot has no NEW row, so when any of
-- those snapshots fires at commit the field read errors
-- instead of judging the bundle, the table-name conjunct
-- notwithstanding. Every lock transition bundle queues an
-- operation snapshot beside its head snapshot, and every
-- initiate bundle queues a history snapshot as well, so
-- no lock transition can commit under the slice 0020 body:
-- genesis alone, generation 1 at lock_epoch 0 unlocked
-- with no last operation and no operation or history row
-- yet, is the only bundle that queues a head snapshot
-- only and commits. Slice 0020 is immutable and already in
-- the chain, so the repair is this appended slice
-- replacing the one function body and nothing else.
-- The fix wraps exactly those two IFs in one outer
-- IF TG_TABLE_NAME = 'account_locks' THEN ... END IF and
-- drops the now redundant table-name conjunct from each
-- inner IF, so the last_operation fields are read only
-- for a queued head snapshot, the one row that carries
-- them; a queued operation or history snapshot, and a
-- history DELETE, enters no per-snapshot branch and is
-- judged by the current-head check alone, exactly as the
-- subject selection above it already assumed. Every other
-- line of the validator is the slice 0020 body verbatim:
-- the per-snapshot operation demand, the per-snapshot
-- initiate history demand with its retention-prune
-- exception, and the current-head history judgment are
-- unchanged, so no committed state the domain rejects
-- becomes admissible and none it admits becomes rejected;
-- only the spurious field error on the non-head snapshots
-- goes away.
-- No backfill: this slice writes no row and repairs no
-- data, and there is nothing to repair, because under the
-- reviewed chain the committed lock state is necessarily
-- genesis-only -- no transition bundle could ever have
-- committed past its queued operation snapshot, so the
-- operation and history tables are empty and every head
-- row still stands in the exact genesis shape (generation
-- 1, lock_epoch 0, unlocked, every episode, pending and
-- last operation axis null, created and event instants
-- equal and the created instant exactly the accounts row
-- created instant the slice 0020 head guard demanded, a
-- null accounts created instant failing closed under the
-- null-safe comparison, not passing on a null result) for
-- the replaced body to judge from here on. That
-- shape is asserted in the preflight, not merely stated
-- here: an operation or history row, or a head row past
-- genesis, planted past the guards by a route outside the
-- reviewed chain, is drift and fails this slice closed,
-- not a backfill obligation of it; a genesis head row is
-- the one committed state the old body admitted and this
-- slice must not reject it.
-- Residual, stated plainly: this slice is a draft, not
-- applied and not yet proven on a real PostgreSQL 17
-- instance; the disposable PG17 fixture (the preflight
-- plants, the old-body transition error plant before this
-- slice applies, the genesis row plant, the valid lock
-- transition bundle and the initiate bundle with its
-- history row judged at their commit state, and the
-- withheld-operation and withheld-history rejections) is
-- what will prove or refute the repair, and until that
-- fixture runs green this slice
-- must not be described as closing the defect. Drift elsewhere in the earlier
-- inventory or grant matrix after those slices ran is not
-- re-asserted here beyond the pins above: it rests on the
-- reviewed chain, the executor state assert and
-- operations, as recorded in the design note.
-- State guards (end of file) enforce, in the database
-- itself:
-- LV-B1 the fail-closed preflight above (exact executor
-- session and roles, sole migrator-in-owner membership,
-- empty search_path pinned for all four roles, no
-- parameter ACL entry for them or PUBLIC, the exact 30
-- applied rows including this file's own, schema app and
-- migration ownership with the exact schema app, schema
-- migration and state table ACLs, the exact slice 0019
-- default-privilege rows, guard_fail, the three guard
-- functions and the replaced validator by full pg_proc
-- profile and body digest with no overload, the three
-- tables by exact relacl, type ACL, columns and definition
-- hashes with no policy, rule, inheritance or publication
-- path over them, all six user triggers by exact profile
-- with constraint identity and no transition tables, the
-- exact schema app inventories, no extra migration or
-- public object, no event trigger, and the genesis-only
-- committed shape: operation and history tables empty,
-- every head row in the exact genesis shape, its created
-- instant exactly its accounts row created instant under
-- a null-safe comparison, a head row with no accounts row
-- or a null accounts created instant failing closed);
-- LV-B2 the two per-snapshot demands nested inside one
-- outer branch keyed on the trigger table, entered only
-- for a queued head snapshot, so an operation or history
-- snapshot and a history DELETE are judged by the
-- current-head check alone and never read a field their
-- row does not carry;
-- LV-B3 the rest of the slice 0020 validator verbatim
-- (the operation row present exact for every queued head
-- snapshot that carries a last operation, genesis skipped,
-- the exact history row present for every queued initiate
-- snapshot unless a later initiate operation at least
-- 86400 seconds after it proves a legitimate prune, and
-- the current head judged against the retained history
-- exactly as domain rehydrate: count, span, bounds, the
-- pending, locked and unlocked history rules, the deadline
-- rules of the last initiate, and the generation floor
-- including the retained history length);
-- LV-B4 the append-after-grants shape (the validator
-- CREATE OR REPLACE as its slice 0020 body with the two
-- per-snapshot IFs nested, PUBLIC revoked again on it, no
-- new table, column, constraint, index, trigger, function
-- or grant, the worker role granted nothing, the slice
-- 0019 and 0020 ACL standing unchanged), checked
-- statically by inventory, hash, marker and mutation
-- fixtures.
-- Authority evidence, snapshot freshness, restriction
-- composition and every effect of a transition are the
-- caller's side; see design note.

BEGIN;

-- ---------------------------------------------------------------------
-- Preflight, fail-closed, in the append-after-grants shape: the
-- exact executor session and roles of slice 0019, the exact 30
-- applied rows including this file's own row, schemas app and
-- migration owned by the owner with the exact schema app,
-- schema migration and state table ACLs, the exact
-- default-privilege rows slice 0019 left for the four roles,
-- guard_fail, the three slice 0020 guard functions and the
-- validator this slice replaces by full pg_proc profile,
-- exact proacl and return type and body digest with no
-- same-name overload, the three slice 0020 tables by exact
-- relacl, type ACL, columns and definition hashes, all six
-- of their user triggers by exact profile, the exact schema
-- app inventories with no extra migration or public object
-- and no event trigger, and the genesis-only committed
-- shape (operation and history tables empty, every head row
-- in the exact genesis shape). Drift elsewhere in the
-- earlier inventory or grant matrix after those slices ran
-- is not re-asserted here: it rests on the reviewed chain,
-- the executor state assert and operations, as recorded in
-- the design note. The one generic preflight error carries
-- no detail.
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
        RAISE EXCEPTION 'duetvault account lock validator preflight failed';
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
        RAISE EXCEPTION 'duetvault account lock validator preflight failed';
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
        RAISE EXCEPTION 'duetvault account lock validator preflight failed';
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
        RAISE EXCEPTION 'duetvault account lock validator preflight failed';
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
        RAISE EXCEPTION 'duetvault account lock validator preflight failed';
    END IF;
    -- Schemas app and migration belong to the owner, the state
    -- table belongs to the owner, and the applied rows are
    -- exactly the 30 version and name pairs of the chain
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
            FROM migration.applied_migrations) <> 30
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
                '28:0028_append_acl_audit.sql',
                '29:0029_account_relay_admission_validator.sql',
                '30:0030_account_lock_validator.sql'] THEN
        RAISE EXCEPTION 'duetvault account lock validator preflight failed';
    END IF;
    -- guard_fail, the three slice 0020 guard functions and
    -- the validator this slice replaces exist with their
    -- exact frozen attributes and body digests and no PUBLIC
    -- privilege (their exact proacl and return types are
    -- pinned with the ACL block below), and no name carries
    -- an overload in schema app: exactly the five pinned
    -- pg_proc rows stand under the five names, so a planted
    -- or drifted guard or validator body, guard_fail
    -- included -- a head guard that no longer holds the four
    -- closed transitions, a history guard that no longer
    -- floors the retention prune -- or a same-name function
    -- with arguments standing beside a zero-argument
    -- original fails here instead of being replaced over or
    -- left unexamined. The validator digest is the slice
    -- 0020 body exactly as that slice created it, AND-guarded
    -- per-snapshot IFs and all: a database where the body was
    -- already repaired, or drifted any other way, is not the
    -- chain this slice appends to.
    IF (SELECT count(*) FROM pg_proc
            WHERE pronamespace = app_schema_oid
                AND proname IN ('guard_fail',
                    'guard_account_locks',
                    'guard_account_lock_operations',
                    'guard_account_unlock_initiate_history',
                    'validate_account_lock')) <> 5
        OR NOT EXISTS (
            SELECT 1 FROM pg_proc
            WHERE pronamespace = app_schema_oid
                AND proname = 'guard_fail'
                AND proowner = owner_oid
                AND NOT prosecdef
                AND pronargs = 0
                AND prokind = 'f'
                AND provolatile = 'v'
                AND NOT proisstrict
                AND proparallel = 'u'
                AND prosupport = '0'::oid
                AND NOT proleakproof
                AND prolang = (SELECT oid FROM pg_language
                    WHERE lanname = 'plpgsql')
                AND proconfig IS NOT DISTINCT FROM
                    ARRAY['search_path='
                        || pg_catalog.quote_ident('')]
                AND md5(prosrc) = 'f0902d7f564eaaa87589650d26f73d6c'
                AND proacl IS NOT NULL
                AND NOT EXISTS (
                    SELECT 1
                    FROM aclexplode(
                        nullif(proacl, '{}'::aclitem[])) AS a
                    WHERE a.grantee = 0))
        OR NOT EXISTS (
            SELECT 1 FROM pg_proc
            WHERE pronamespace = app_schema_oid
                AND proname = 'guard_account_locks'
                AND proowner = owner_oid
                AND NOT prosecdef
                AND pronargs = 0
                AND prokind = 'f'
                AND provolatile = 'v'
                AND NOT proisstrict
                AND proparallel = 'u'
                AND prosupport = '0'::oid
                AND NOT proleakproof
                AND prolang = (SELECT oid FROM pg_language
                    WHERE lanname = 'plpgsql')
                AND proconfig IS NOT DISTINCT FROM
                    ARRAY['search_path='
                        || pg_catalog.quote_ident('')]
                AND md5(prosrc) = 'dcb4c11984897f58fa0429513a091857'
                AND proacl IS NOT NULL
                AND NOT EXISTS (
                    SELECT 1
                    FROM aclexplode(
                        nullif(proacl, '{}'::aclitem[])) AS a
                    WHERE a.grantee = 0))
        OR NOT EXISTS (
            SELECT 1 FROM pg_proc
            WHERE pronamespace = app_schema_oid
                AND proname = 'guard_account_lock_operations'
                AND proowner = owner_oid
                AND NOT prosecdef
                AND pronargs = 0
                AND prokind = 'f'
                AND provolatile = 'v'
                AND NOT proisstrict
                AND proparallel = 'u'
                AND prosupport = '0'::oid
                AND NOT proleakproof
                AND prolang = (SELECT oid FROM pg_language
                    WHERE lanname = 'plpgsql')
                AND proconfig IS NOT DISTINCT FROM
                    ARRAY['search_path='
                        || pg_catalog.quote_ident('')]
                AND md5(prosrc) = 'fe579b0bddf83ef3f17c74bd4e4f2e3b'
                AND proacl IS NOT NULL
                AND NOT EXISTS (
                    SELECT 1
                    FROM aclexplode(
                        nullif(proacl, '{}'::aclitem[])) AS a
                    WHERE a.grantee = 0))
        OR NOT EXISTS (
            SELECT 1 FROM pg_proc
            WHERE pronamespace = app_schema_oid
                AND proname = 'guard_account_unlock_initiate_history'
                AND proowner = owner_oid
                AND NOT prosecdef
                AND pronargs = 0
                AND prokind = 'f'
                AND provolatile = 'v'
                AND NOT proisstrict
                AND proparallel = 'u'
                AND prosupport = '0'::oid
                AND NOT proleakproof
                AND prolang = (SELECT oid FROM pg_language
                    WHERE lanname = 'plpgsql')
                AND proconfig IS NOT DISTINCT FROM
                    ARRAY['search_path='
                        || pg_catalog.quote_ident('')]
                AND md5(prosrc) = 'ecf73ad8bd3d9742057c0590561045fb'
                AND proacl IS NOT NULL
                AND NOT EXISTS (
                    SELECT 1
                    FROM aclexplode(
                        nullif(proacl, '{}'::aclitem[])) AS a
                    WHERE a.grantee = 0))
        OR NOT EXISTS (
            SELECT 1 FROM pg_proc
            WHERE pronamespace = app_schema_oid
                AND proname = 'validate_account_lock'
                AND proowner = owner_oid
                AND NOT prosecdef
                AND pronargs = 0
                AND prokind = 'f'
                AND provolatile = 'v'
                AND NOT proisstrict
                AND proparallel = 'u'
                AND prosupport = '0'::oid
                AND NOT proleakproof
                AND prolang = (SELECT oid FROM pg_language
                    WHERE lanname = 'plpgsql')
                AND proconfig IS NOT DISTINCT FROM
                    ARRAY['search_path='
                        || pg_catalog.quote_ident('')]
                AND md5(prosrc) = 'baa8f23ee71c751bc4ab2f176972de93'
                AND proacl IS NOT NULL
                AND NOT EXISTS (
                    SELECT 1
                    FROM aclexplode(
                        nullif(proacl, '{}'::aclitem[])) AS a
                    WHERE a.grantee = 0))
    THEN
        RAISE EXCEPTION 'duetvault account lock validator preflight failed';
    END IF;
    -- Exact ACLs, not merely no PUBLIC entry: the relacl of
    -- the three tables (the owner entry for every table
    -- privilege plus exactly the slice 0020 app grants --
    -- select, insert and update on the head, select and
    -- insert on the append-only operations, select, insert
    -- and delete on the history -- every entry granted by
    -- the owner and none grantable, a PUBLIC, worker,
    -- migrator or unknown grantee or grantor rendering as
    -- '-', an empty or null ACL rendering one '-' row
    -- through the left join so no table escapes the exact
    -- array), the nspacl of schema app (owner CREATE and
    -- USAGE, app and worker USAGE only) and of schema
    -- migration (the owner CREATE and USAGE entries alone,
    -- as the executor state DDL left it), the relacl of the
    -- state table (the owner entries alone), the typacl of
    -- the row and array types of the three tables (the
    -- owner USAGE entry alone on each), the proacl of
    -- guard_fail (owner, app and worker EXECUTE, the one
    -- direct-call helper slice 0019 grants) and of the three
    -- guard functions and the replaced validator (owner
    -- EXECUTE only, as slice 0020 left them), and the
    -- schema-qualified return type of all five functions, so
    -- a same-named function returning a type from another
    -- schema cannot stand in for a guard or the validator
    -- this slice replaces.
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
                AND c.relkind = 'r'
                AND c.relname IN ('account_locks',
                    'account_lock_operations',
                    'account_unlock_initiate_history'))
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
                'account_unlock_initiate_history:duetvault_owner:UPDATE:false:duetvault_owner']
        OR (SELECT array_agg(
                coalesce(gr.rolname, '-')
                    || ':' || a.privilege_type
                    || ':' || a.is_grantable
                    || ':' || coalesce(gt.rolname, '-')
                ORDER BY coalesce(gr.rolname, '-') COLLATE "C",
                    a.privilege_type COLLATE "C")
            FROM pg_namespace AS n
            CROSS JOIN LATERAL aclexplode(
                nullif(n.nspacl, '{}'::aclitem[])) AS a
            LEFT JOIN pg_roles AS gr ON gr.oid = a.grantee
            LEFT JOIN pg_roles AS gt ON gt.oid = a.grantor
            WHERE n.oid = app_schema_oid)
            IS DISTINCT FROM ARRAY[
                'duetvault_app:USAGE:false:duetvault_owner',
                'duetvault_owner:CREATE:false:duetvault_owner',
                'duetvault_owner:USAGE:false:duetvault_owner',
                'duetvault_worker:USAGE:false:duetvault_owner']
        OR (SELECT array_agg(
                coalesce(gr.rolname, '-')
                    || ':' || a.privilege_type
                    || ':' || a.is_grantable
                    || ':' || coalesce(gt.rolname, '-')
                ORDER BY coalesce(gr.rolname, '-') COLLATE "C",
                    a.privilege_type COLLATE "C")
            FROM pg_namespace AS n
            CROSS JOIN LATERAL aclexplode(
                nullif(n.nspacl, '{}'::aclitem[])) AS a
            LEFT JOIN pg_roles AS gr ON gr.oid = a.grantee
            LEFT JOIN pg_roles AS gt ON gt.oid = a.grantor
            WHERE n.oid = migration_schema_oid)
            IS DISTINCT FROM ARRAY[
                'duetvault_owner:CREATE:false:duetvault_owner',
                'duetvault_owner:USAGE:false:duetvault_owner']
        OR (SELECT array_agg(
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
            WHERE c.oid = state_table_oid)
            IS DISTINCT FROM ARRAY[
                'applied_migrations:duetvault_owner:DELETE:false:duetvault_owner',
                'applied_migrations:duetvault_owner:INSERT:false:duetvault_owner',
                'applied_migrations:duetvault_owner:MAINTAIN:false:duetvault_owner',
                'applied_migrations:duetvault_owner:REFERENCES:false:duetvault_owner',
                'applied_migrations:duetvault_owner:SELECT:false:duetvault_owner',
                'applied_migrations:duetvault_owner:TRIGGER:false:duetvault_owner',
                'applied_migrations:duetvault_owner:TRUNCATE:false:duetvault_owner',
                'applied_migrations:duetvault_owner:UPDATE:false:duetvault_owner']
        OR (SELECT array_agg(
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
                    'account_locks',
                    '_account_locks',
                    'account_lock_operations',
                    '_account_lock_operations',
                    'account_unlock_initiate_history',
                    '_account_unlock_initiate_history'))
            IS DISTINCT FROM ARRAY[
                '_account_lock_operations:duetvault_owner:USAGE:false:duetvault_owner',
                '_account_locks:duetvault_owner:USAGE:false:duetvault_owner',
                '_account_unlock_initiate_history:duetvault_owner:USAGE:false:duetvault_owner',
                'account_lock_operations:duetvault_owner:USAGE:false:duetvault_owner',
                'account_locks:duetvault_owner:USAGE:false:duetvault_owner',
                'account_unlock_initiate_history:duetvault_owner:USAGE:false:duetvault_owner']
        OR (SELECT array_agg(
                p.proname || ':' || coalesce(gr.rolname, '-')
                    || ':' || a.privilege_type
                    || ':' || a.is_grantable
                    || ':' || coalesce(gt.rolname, '-')
                ORDER BY p.proname COLLATE "C",
                    coalesce(gr.rolname, '-') COLLATE "C",
                    a.privilege_type COLLATE "C")
            FROM pg_proc AS p
            CROSS JOIN LATERAL aclexplode(
                nullif(p.proacl, '{}'::aclitem[])) AS a
            LEFT JOIN pg_roles AS gr ON gr.oid = a.grantee
            LEFT JOIN pg_roles AS gt ON gt.oid = a.grantor
            WHERE p.pronamespace = app_schema_oid
                AND p.proname IN ('guard_fail',
                    'guard_account_locks',
                    'guard_account_lock_operations',
                    'guard_account_unlock_initiate_history',
                    'validate_account_lock'))
            IS DISTINCT FROM ARRAY[
                'guard_account_lock_operations:duetvault_owner:EXECUTE:false:duetvault_owner',
                'guard_account_locks:duetvault_owner:EXECUTE:false:duetvault_owner',
                'guard_account_unlock_initiate_history:duetvault_owner:EXECUTE:false:duetvault_owner',
                'guard_fail:duetvault_app:EXECUTE:false:duetvault_owner',
                'guard_fail:duetvault_owner:EXECUTE:false:duetvault_owner',
                'guard_fail:duetvault_worker:EXECUTE:false:duetvault_owner',
                'validate_account_lock:duetvault_owner:EXECUTE:false:duetvault_owner']
        OR (SELECT array_agg(
                p.proname || ':' || tn.nspname || '.' || t.typname
                ORDER BY p.proname COLLATE "C")
            FROM pg_proc AS p
            JOIN pg_type AS t ON t.oid = p.prorettype
            JOIN pg_namespace AS tn ON tn.oid = t.typnamespace
            WHERE p.pronamespace = app_schema_oid
                AND p.proname IN ('guard_fail',
                    'guard_account_locks',
                    'guard_account_lock_operations',
                    'guard_account_unlock_initiate_history',
                    'validate_account_lock'))
            IS DISTINCT FROM ARRAY[
                'guard_account_lock_operations:pg_catalog.trigger',
                'guard_account_locks:pg_catalog.trigger',
                'guard_account_unlock_initiate_history:pg_catalog.trigger',
                'guard_fail:pg_catalog.void',
                'validate_account_lock:pg_catalog.trigger'] THEN
        RAISE EXCEPTION 'duetvault account lock validator preflight failed';
    END IF;
    -- The exact default-privilege rows slice 0019 left for
    -- the four roles: the owner revoke-PUBLIC set only --
    -- tables, sequences, functions and types in schemas app
    -- and migration, schemas globally (the global row renders
    -- its namespace as '-') -- every exploded entry the owner
    -- alone, granted by the owner and not grantable, and no
    -- row at all for the migrator, app or worker role. A
    -- planted ALTER DEFAULT PRIVILEGES grant to the worker
    -- role or excess app privileges in schema app is drift
    -- from the slice 0019 rows this slice stands on, past a
    -- final ACL that revoked PUBLIC alone on the replaced
    -- validator; drift here fails closed
    -- instead of being adopted or silently widened. An extra
    -- row carrying an empty ACL still renders one '-' entry
    -- through the left join, so no row escapes the exact
    -- array by carrying no privilege.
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
        RAISE EXCEPTION 'duetvault account lock validator preflight failed';
    END IF;
    -- The three tables by exact identity and storage shape:
    -- ordinary tables in schema app under the owner, row
    -- security and forced row security off, permanent, the
    -- default replica identity, no partition or subclass
    -- link, a non-null relacl with no PUBLIC entry (the
    -- exact entries are pinned with the ACL block above),
    -- no rewrite rule flag, heap access method, no
    -- tablespace or storage options, indexes and triggers
    -- present, the exact live column and check constraint
    -- counts, the exact columns by table, name,
    -- namespace-qualified type and nullability in attnum
    -- order, no default, identity or generated axis on any
    -- column, no dropped column, and every index valid,
    -- ready and live under the owner. A table dropped and
    -- recreated empty under the same name and grants, a
    -- column added, dropped, retyped or reordered, or row
    -- security switched on fails here.
    IF (SELECT count(*) FROM pg_class
            WHERE relnamespace = app_schema_oid
                AND relkind = 'r'
                AND relowner = owner_oid
                AND NOT relrowsecurity
                AND NOT relforcerowsecurity
                AND relpersistence = 'p'
                AND relreplident = 'd'
                AND NOT relispartition
                AND NOT relhassubclass
                AND NOT relhasrules
                AND reltablespace = '0'::oid
                AND reloptions IS NULL
                AND relam = (SELECT oid FROM pg_am
                    WHERE amname = 'heap')
                AND relhasindex
                AND relhastriggers
                AND relacl IS NOT NULL
                AND NOT EXISTS (
                    SELECT 1
                    FROM aclexplode(
                        nullif(relacl, '{}'::aclitem[])) AS a
                    WHERE a.grantee = 0)
                AND relname IN ('account_locks',
                    'account_lock_operations',
                    'account_unlock_initiate_history')) <> 3
        OR (SELECT array_agg(
                relname || ':' || relnatts || ':' || relchecks
                ORDER BY relname COLLATE "C")
            FROM pg_class
            WHERE relnamespace = app_schema_oid
                AND relkind = 'r'
                AND relname IN ('account_locks',
                    'account_lock_operations',
                    'account_unlock_initiate_history'))
            IS DISTINCT FROM ARRAY[
                'account_lock_operations:11:9',
                'account_locks:21:14',
                'account_unlock_initiate_history:3:2']
        OR (SELECT array_agg(
                c.relname || '.' || a.attname::text || ':'
                    || tn.nspname::text || '.' || ty.typname::text
                    || ':' || a.attnotnull::text
                ORDER BY c.relname COLLATE "C", a.attnum)
            FROM pg_attribute AS a
            JOIN pg_class AS c ON c.oid = a.attrelid
            JOIN pg_type AS ty ON ty.oid = a.atttypid
            JOIN pg_namespace AS tn ON tn.oid = ty.typnamespace
            WHERE c.relnamespace = app_schema_oid
                AND c.relname IN ('account_locks',
                    'account_lock_operations',
                    'account_unlock_initiate_history')
                AND a.attnum > 0 AND NOT a.attisdropped)
            IS DISTINCT FROM ARRAY[
                'account_lock_operations.account_id:pg_catalog.uuid:true',
                'account_lock_operations.operation_id:pg_catalog.uuid:true',
                'account_lock_operations.operation_kind:pg_catalog.text:true',
                'account_lock_operations.lock_id:pg_catalog.uuid:true',
                'account_lock_operations.reason:pg_catalog.text:false',
                'account_lock_operations.authority:pg_catalog.text:false',
                'account_lock_operations.actor_device_id:pg_catalog.uuid:false',
                'account_lock_operations.occurred_at:pg_catalog.timestamptz:true',
                'account_lock_operations.resulting_state_kind:pg_catalog.text:true',
                'account_lock_operations.resulting_lock_epoch:pg_catalog.int8:true',
                'account_lock_operations.resulting_generation:pg_catalog.int8:true',
                'account_locks.account_id:pg_catalog.uuid:true',
                'account_locks.state_kind:pg_catalog.text:true',
                'account_locks.lock_id:pg_catalog.uuid:false',
                'account_locks.locked_at:pg_catalog.timestamptz:false',
                'account_locks.lock_reason:pg_catalog.text:false',
                'account_locks.lock_authority:pg_catalog.text:false',
                'account_locks.lock_actor_device_id:pg_catalog.uuid:false',
                'account_locks.unlock_initiated_at:pg_catalog.timestamptz:false',
                'account_locks.unlock_deadline:pg_catalog.timestamptz:false',
                'account_locks.unlock_initiator_kind:pg_catalog.text:false',
                'account_locks.unlock_initiator_device_id:pg_catalog.uuid:false',
                'account_locks.lock_epoch:pg_catalog.int8:true',
                'account_locks.generation:pg_catalog.int8:true',
                'account_locks.created_at:pg_catalog.timestamptz:true',
                'account_locks.last_event_at:pg_catalog.timestamptz:true',
                'account_locks.last_operation_id:pg_catalog.uuid:false',
                'account_locks.last_operation_kind:pg_catalog.text:false',
                'account_locks.last_operation_lock_id:pg_catalog.uuid:false',
                'account_locks.last_operation_reason:pg_catalog.text:false',
                'account_locks.last_operation_authority:pg_catalog.text:false',
                'account_locks.last_operation_actor_device_id:pg_catalog.uuid:false',
                'account_unlock_initiate_history.account_id:pg_catalog.uuid:true',
                'account_unlock_initiate_history.operation_id:pg_catalog.uuid:true',
                'account_unlock_initiate_history.initiated_at:pg_catalog.timestamptz:true']
        OR EXISTS (
            SELECT 1 FROM pg_attribute AS a
            JOIN pg_class AS c ON c.oid = a.attrelid
            WHERE c.relnamespace = app_schema_oid
                AND c.relname IN ('account_locks',
                    'account_lock_operations',
                    'account_unlock_initiate_history')
                AND a.attnum > 0
                AND (a.attisdropped
                    OR (NOT a.attisdropped
                        AND (a.atthasdef
                            OR a.attidentity <> ''
                            OR a.attgenerated <> ''))))
        OR EXISTS (
            SELECT 1 FROM pg_index AS ix
            JOIN pg_class AS ic ON ic.oid = ix.indexrelid
            JOIN pg_class AS t ON t.oid = ix.indrelid
            WHERE t.relnamespace = app_schema_oid
                AND t.relname IN ('account_locks',
                    'account_lock_operations',
                    'account_unlock_initiate_history')
                AND (ic.relowner <> owner_oid
                    OR NOT ix.indisvalid OR NOT ix.indisready
                    OR NOT ix.indislive)) THEN
        RAISE EXCEPTION 'duetvault account lock validator preflight failed';
    END IF;
    -- Definition hashes, derived by the static checker from
    -- the frozen slice 0020 inventories and file text (never
    -- copied from this file), so a same-named object
    -- recreated with a different definition fails here
    -- instead of passing on name alone, exactly as slices
    -- 0025 to 0027 and 0029 pinned their target tables.
    -- Constraints: all 38 rows on the three tables (25
    -- check, 7 foreign key, 3 primary key, 3 constraint
    -- trigger) by table, name, type, validated, deferrable,
    -- deferred, no-inherit, local and inheritance-count
    -- flags, constraint namespace, conkey and confkey column
    -- lists in key order, confrelid as schema-qualified
    -- target table, confdeltype, confupdtype and
    -- confmatchtype, backing index name, the referenced
    -- constraint identity (its contype, conkey and conindid,
    -- so a primary key on a referenced table swapped for a
    -- unique constraint over the same columns under the same
    -- pk_ name fails), and for a check constraint the md5 of
    -- the normalized pg_get_expr(conbin) token stream plus
    -- the md5 of its exact literal multiset, under the same
    -- normalization chain slices 0025 to 0027 used (deparse
    -- spelling only is erased; token order, operators,
    -- identifiers and literals stay pinned). Indexes: all 5
    -- by name, namespace, table, unique, primary,
    -- nulls-not-distinct, immediate, clustered, exclusion,
    -- replica-identity, valid, ready and live flags,
    -- attribute and key counts, access method, tablespace,
    -- options, indkey columns, indclass operator classes,
    -- indcollation collations, indoption ordering, the
    -- normalized indpred predicate and indexprs IS NULL.
    -- User triggers: all 6 by name, table, schema-qualified
    -- function, tgtype, tgdeferrable, tginitdeferred,
    -- enabled state, tgqual IS NULL, tgattr empty, no
    -- arguments, no transition tables and the constraint
    -- name the trigger is bound to (the guard triggers bound
    -- to none). Internal RI triggers of the seven foreign
    -- keys touching the three tables: all 28 by constraint,
    -- table, schema-qualified function, tgtype, deferrable
    -- flags, enabled state and tgqual IS NULL, with no other
    -- internal trigger on the three tables, so a disabled,
    -- dropped or retargeted RI trigger, or a foreign key
    -- planted into a lock table from outside, fails here.
    -- Columns: all 35 by table, name, attcollation, attacl
    -- IS NULL (no column ACL anywhere on the three tables)
    -- and atttypmod.
    IF encode(sha256(convert_to(coalesce((
            SELECT string_agg(
                c.relname || ':' || con.conname || ':'
                    || con.contype::text
                    || ':' || con.convalidated
                    || ':' || con.condeferrable
                    || ':' || con.condeferred
                    || ':' || con.connoinherit
                    || ':' || con.conislocal
                    || ':' || con.coninhcount
                    || ':' || coalesce((
                        SELECT nspname FROM pg_namespace
                        WHERE oid = con.connamespace), '-')
                    || ':' || coalesce((
                        SELECT string_agg(a.attname::text, ','
                                ORDER BY k.ord)
                        FROM unnest(con.conkey)
                            WITH ORDINALITY AS k(attnum, ord)
                        JOIN pg_attribute AS a
                            ON a.attrelid = con.conrelid
                            AND a.attnum = k.attnum), '-')
                    || ':' || coalesce((
                        SELECT n.nspname || '.' || rc.relname
                        FROM pg_class AS rc
                        JOIN pg_namespace AS n
                            ON n.oid = rc.relnamespace
                        WHERE rc.oid = con.confrelid), '-')
                    || ':' || coalesce((
                        SELECT string_agg(a.attname::text, ','
                                ORDER BY k.ord)
                        FROM unnest(con.confkey)
                            WITH ORDINALITY AS k(attnum, ord)
                        JOIN pg_attribute AS a
                            ON a.attrelid = con.confrelid
                            AND a.attnum = k.attnum), '-')
                    || ':' || CASE WHEN con.contype = 'f'
                        THEN con.confdeltype::text ELSE '-' END
                    || ':' || CASE WHEN con.contype = 'f'
                        THEN con.confupdtype::text ELSE '-' END
                    || ':' || CASE WHEN con.contype = 'f'
                        THEN con.confmatchtype::text ELSE '-' END
                    || ':' || coalesce((
                        SELECT ic.relname::text FROM pg_class AS ic
                        WHERE ic.oid = con.conindid), '-')
                    || ':' || coalesce((
                        SELECT string_agg(rc.contype::text, ','
                                ORDER BY rc.conname COLLATE "C")
                        FROM pg_constraint AS rc
                        WHERE con.contype = 'f'
                            AND rc.conrelid = con.confrelid
                            AND rc.conindid = con.conindid), '-')
                    || ':' || coalesce((
                        SELECT string_agg(coalesce((
                                SELECT string_agg(
                                        a.attname::text, ','
                                        ORDER BY k.ord)
                                FROM unnest(rc.conkey)
                                    WITH ORDINALITY
                                        AS k(attnum, ord)
                                JOIN pg_attribute AS a
                                    ON a.attrelid = rc.conrelid
                                    AND a.attnum = k.attnum),
                                '-'), ','
                                ORDER BY rc.conname COLLATE "C")
                        FROM pg_constraint AS rc
                        WHERE con.contype = 'f'
                            AND rc.conrelid = con.confrelid
                            AND rc.conindid = con.conindid), '-')
                    || ':' || coalesce((
                        SELECT string_agg(ic.relname::text, ','
                                ORDER BY rc.conname COLLATE "C")
                        FROM pg_constraint AS rc
                        JOIN pg_class AS ic
                            ON ic.oid = rc.conindid
                        WHERE con.contype = 'f'
                            AND rc.conrelid = con.confrelid
                            AND rc.conindid = con.conindid), '-')
                    || ':' || CASE WHEN con.contype = 'c' THEN md5(
                        btrim(regexp_replace(regexp_replace(
                        regexp_replace(regexp_replace(regexp_replace(
                        regexp_replace(regexp_replace(regexp_replace(
                        regexp_replace(regexp_replace(lower(pg_get_expr(
                            con.conbin, con.conrelid)),
                            'pg_catalog\.', '', 'g'),
                            '''(-?[0-9]+)''\s*::\s*(bigint|numeric)',
                            '\1', 'g'),
                            '(''[^'']*'')\s*::\s*(?:text|uuid|bigint|integer|boolean|numeric|double precision|timestamp with time zone|timestamp without time zone|interval|date)',
                            '\1', 'g'),
                            'date_part\s*\(\s*''epoch''\s*,',
                            'extract(epoch from', 'g'),
                            '=\s*any\s*\(\s*array\s*\[', ' in (', 'g'),
                            '<>\s*all\s*\(\s*array\s*\[', ' not in (', 'g'),
                            '[()\[\]]', ' ', 'g'),
                            '(<>|<=|>=|=|<|>|\+|-|\*|/|%|,)',
                            ' \1 ', 'g'),
                            '::', ' :: ', 'g'),
                            '\s+', ' ', 'g')))
                        ELSE '-' END
                    || ':' || CASE WHEN con.contype = 'c' THEN md5(
                        coalesce((
                            SELECT string_agg(m[1], ','
                                    ORDER BY m[1] COLLATE "C")
                            FROM regexp_matches(
                                pg_get_expr(con.conbin,
                                    con.conrelid),
                                '''([^'']*)''(?:\s*::\s*(?:pg_catalog\.)?(text|uuid|bigint|integer|boolean|numeric|double precision|timestamp with time zone|timestamp without time zone|interval|date))?',
                                'g') AS m
                            WHERE m[1] <> 'epoch'
                                AND NOT (m[1] ~ '^-?[0-9]+$'
                                    AND m[2] IN ('bigint', 'numeric'))), ''))
                        ELSE '-' END,
                ',' ORDER BY c.relname COLLATE "C",
                    con.conname COLLATE "C")
            FROM pg_constraint AS con
            JOIN pg_class AS c ON c.oid = con.conrelid
            WHERE c.relnamespace = app_schema_oid
                AND c.relname IN ('account_locks',
                    'account_lock_operations',
                    'account_unlock_initiate_history')), ''),
            'UTF8')), 'hex')
            <> '4be73dfb926fd155aae173d0e97c8db97632d54ea971f2526fd5b5e0db5f27e3'
        OR encode(sha256(convert_to(coalesce((
            SELECT string_agg(
                ic.relname || ':'
                    || coalesce((
                        SELECT nspname FROM pg_namespace
                        WHERE oid = ic.relnamespace), '-')
                    || ':' || t.relname
                    || ':' || ix.indisunique
                    || ':' || ix.indisprimary
                    || ':' || ix.indnullsnotdistinct
                    || ':' || ix.indimmediate
                    || ':' || ix.indisclustered
                    || ':' || ix.indisexclusion
                    || ':' || ix.indisreplident
                    || ':' || ix.indisvalid
                    || ':' || ix.indisready
                    || ':' || ix.indislive
                    || ':' || ix.indnatts
                    || ':' || ix.indnkeyatts
                    || ':' || coalesce((
                        SELECT amname FROM pg_am
                        WHERE oid = ic.relam), '-')
                    || ':' || ic.reltablespace
                    || ':' || (ic.reloptions IS NULL)
                    || ':' || coalesce((
                        SELECT string_agg(
                                coalesce(a.attname::text, '-'),
                                ',' ORDER BY k.ord)
                        FROM unnest(string_to_array(
                                ix.indkey::text, ' ')::integer[])
                            WITH ORDINALITY AS k(attnum, ord)
                        LEFT JOIN pg_attribute AS a
                            ON a.attrelid = t.oid
                            AND a.attnum = k.attnum), '-')
                    || ':' || coalesce((
                        SELECT string_agg(coalesce(
                                n.nspname || '.' || oc.opcname::text,
                                '-'), ',' ORDER BY k.ord)
                        FROM unnest(string_to_array(
                                ix.indclass::text, ' ')::oid[])
                            WITH ORDINALITY AS k(opc, ord)
                        LEFT JOIN pg_opclass AS oc
                            ON oc.oid = k.opc
                        LEFT JOIN pg_namespace AS n
                            ON n.oid = oc.opcnamespace), '-')
                    || ':' || coalesce((
                        SELECT string_agg(
                                CASE WHEN k.col = '0'::oid
                                    THEN '-'
                                    ELSE coalesce((
                                        SELECT cn.nspname || '.'
                                                || co.collname || ':'
                                                || co.collprovider::text
                                                || ':'
                                                || co.collisdeterministic
                                        FROM pg_collation AS co
                                        JOIN pg_namespace AS cn
                                            ON cn.oid
                                                = co.collnamespace
                                        WHERE co.oid = k.col), '-')
                                    END,
                                ',' ORDER BY k.ord)
                        FROM unnest(string_to_array(
                                ix.indcollation::text, ' ')::oid[])
                            WITH ORDINALITY AS k(col, ord)), '-')
                    || ':' || replace(ix.indoption::text, ' ', ',')
                    || ':' || CASE WHEN ix.indpred IS NULL
                        THEN '-'
                        ELSE btrim(regexp_replace(regexp_replace(
                        regexp_replace(regexp_replace(regexp_replace(
                        regexp_replace(regexp_replace(regexp_replace(
                        regexp_replace(regexp_replace(lower(pg_get_expr(
                            ix.indpred, ix.indrelid)),
                            'pg_catalog\.', '', 'g'),
                            '''(-?[0-9]+)''\s*::\s*(bigint|numeric)',
                            '\1', 'g'),
                            '(''[^'']*'')\s*::\s*(?:text|uuid|bigint|integer|boolean|numeric|double precision|timestamp with time zone|timestamp without time zone|interval|date)',
                            '\1', 'g'),
                            'date_part\s*\(\s*''epoch''\s*,',
                            'extract(epoch from', 'g'),
                            '=\s*any\s*\(\s*array\s*\[', ' in (', 'g'),
                            '<>\s*all\s*\(\s*array\s*\[', ' not in (', 'g'),
                            '[()\[\]]', ' ', 'g'),
                            '(<>|<=|>=|=|<|>|\+|-|\*|/|%|,)',
                            ' \1 ', 'g'),
                            '::', ' :: ', 'g'),
                            '\s+', ' ', 'g'))
                        END
                    || ':' || (ix.indexprs IS NULL),
                ',' ORDER BY ic.relname COLLATE "C")
            FROM pg_index AS ix
            JOIN pg_class AS ic ON ic.oid = ix.indexrelid
            JOIN pg_class AS t ON t.oid = ix.indrelid
            WHERE t.relnamespace = app_schema_oid
                AND t.relname IN ('account_locks',
                    'account_lock_operations',
                    'account_unlock_initiate_history')), ''),
            'UTF8')), 'hex')
            <> 'cff987a8891999077bbdb88efb89f03ad273f0c084151d07f66cc8347ad8c991'
        OR encode(sha256(convert_to(coalesce((
            SELECT string_agg(
                tg.tgname || ':' || t.relname || ':'
                    || fn.nspname || '.' || p.proname
                    || ':' || tg.tgtype
                    || ':' || tg.tgdeferrable
                    || ':' || tg.tginitdeferred
                    || ':' || tg.tgenabled::text
                    || ':' || (tg.tgqual IS NULL)
                    || ':' || (tg.tgattr::text = '')
                    || ':' || (tg.tgargs = ''::bytea)
                    || ':' || (tg.tgoldtable IS NULL)
                    || ':' || (tg.tgnewtable IS NULL)
                    || ':' || coalesce((
                        SELECT conname::text FROM pg_constraint
                        WHERE oid = tg.tgconstraint), '-'),
                ',' ORDER BY tg.tgname COLLATE "C")
            FROM pg_trigger AS tg
            JOIN pg_class AS t ON t.oid = tg.tgrelid
            JOIN pg_proc AS p ON p.oid = tg.tgfoid
            JOIN pg_namespace AS fn ON fn.oid = p.pronamespace
            WHERE t.relnamespace = app_schema_oid
                AND t.relname IN ('account_locks',
                    'account_lock_operations',
                    'account_unlock_initiate_history')
                AND NOT tg.tgisinternal), ''), 'UTF8')), 'hex')
            <> 'cddf151a040cd8f980f2fee9e28bf995caf2781814858b554a2a8a5a822f9e5a'
        OR encode(sha256(convert_to(coalesce((
            SELECT string_agg(
                con.conname || ':' || t.relname || ':'
                    || fn.nspname || '.' || p.proname
                    || ':' || tg.tgtype
                    || ':' || tg.tgdeferrable
                    || ':' || tg.tginitdeferred
                    || ':' || tg.tgenabled::text
                    || ':' || (tg.tgqual IS NULL),
                ',' ORDER BY con.conname COLLATE "C",
                    t.relname COLLATE "C",
                    p.proname COLLATE "C")
            FROM pg_trigger AS tg
            JOIN pg_class AS t ON t.oid = tg.tgrelid
            JOIN pg_proc AS p ON p.oid = tg.tgfoid
            JOIN pg_namespace AS fn ON fn.oid = p.pronamespace
            JOIN pg_constraint AS con ON con.oid = tg.tgconstraint
            WHERE tg.tgisinternal
                AND con.contype = 'f'
                AND (con.conrelid IN (
                        SELECT oid FROM pg_class
                        WHERE relnamespace = app_schema_oid
                            AND relname IN (
                                'account_locks',
                                'account_lock_operations',
                                'account_unlock_initiate_history'))
                    OR con.confrelid IN (
                        SELECT oid FROM pg_class
                        WHERE relnamespace = app_schema_oid
                            AND relname IN (
                                'account_locks',
                                'account_lock_operations',
                                'account_unlock_initiate_history')))),
            ''), 'UTF8')), 'hex')
            <> 'a5adef14c1f21fbec8ee1dc0f6f4407a1e5ee3636724c1c737f2757fc2999e27'
        OR EXISTS (
            SELECT 1 FROM pg_trigger AS tg
            JOIN pg_class AS t ON t.oid = tg.tgrelid
            WHERE t.relnamespace = app_schema_oid
                AND t.relname IN ('account_locks',
                    'account_lock_operations',
                    'account_unlock_initiate_history')
                AND tg.tgisinternal
                AND NOT EXISTS (
                    SELECT 1 FROM pg_constraint AS con
                    WHERE con.oid = tg.tgconstraint
                        AND con.contype = 'f'
                        AND (con.conrelid IN (
                                SELECT oid FROM pg_class
                                WHERE relnamespace = app_schema_oid
                                    AND relname IN (
                                'account_locks',
                                'account_lock_operations',
                                'account_unlock_initiate_history'))
                            OR con.confrelid IN (
                                SELECT oid FROM pg_class
                                WHERE relnamespace = app_schema_oid
                                    AND relname IN (
                                'account_locks',
                                'account_lock_operations',
                                'account_unlock_initiate_history')))))
        OR encode(sha256(convert_to(coalesce((
            SELECT string_agg(
                c.relname || '.' || a.attname || ':'
                    || CASE WHEN a.attcollation = '0'::oid
                        THEN '-'
                        ELSE coalesce((
                            SELECT cn.nspname || '.' || co.collname
                                    || ':'
                                    || co.collprovider::text || ':'
                                    || co.collisdeterministic
                            FROM pg_collation AS co
                            JOIN pg_namespace AS cn
                                ON cn.oid = co.collnamespace
                            WHERE co.oid = a.attcollation), '-')
                        END
                    || ':' || (a.attacl IS NULL)
                    || ':' || a.atttypmod,
                ',' ORDER BY c.relname COLLATE "C", a.attnum)
            FROM pg_attribute AS a
            JOIN pg_class AS c ON c.oid = a.attrelid
            WHERE c.relnamespace = app_schema_oid
                AND c.relname IN ('account_locks',
                    'account_lock_operations',
                    'account_unlock_initiate_history')
                AND a.attnum > 0 AND NOT a.attisdropped), ''),
            'UTF8')), 'hex')
            <> '1a2a9a6bc329c4c40328d46781c4810e31ea48c2acf1b09d22616fca0607e990' THEN
        RAISE EXCEPTION 'duetvault account lock validator preflight failed';
    END IF;
    -- All six user triggers on the three tables by exact
    -- profile, rendered as one exact array so an extra,
    -- dropped, renamed, disabled, retargeted or reshaped
    -- trigger moves it: table, trigger name, the guard or
    -- validator function in schema app, tgtype (31 for the
    -- BEFORE INSERT OR UPDATE OR DELETE guards, 21 for the
    -- head AFTER INSERT OR UPDATE constraint trigger, 5 for
    -- the operation AFTER INSERT constraint trigger, 13 for
    -- the history AFTER INSERT OR DELETE constraint
    -- trigger), enabled in origin mode, tgqual IS NULL so
    -- no WHEN clause narrows a write or a snapshot, tgattr
    -- empty so no UPDATE OF column list does, no trigger
    -- arguments, the deferrable and initially deferred
    -- flags (the guards neither, the constraint triggers
    -- both, so every snapshot is still judged at commit),
    -- the constraint identity itself -- the name and type
    -- of the pg_constraint row tgconstraint points at, the
    -- constraint trigger's own name and type t, and no
    -- constraint at all behind a guard, never merely
    -- tgconstraint nonzero -- no parent trigger, no old or
    -- new transition table and an empty tgargs. Disabling a
    -- guard trigger, the transition and retention bypass
    -- this slice must not repair over, fails here.
    IF (SELECT array_agg(
                c.relname || ':' || tg.tgname
                    || ':' || fn.nspname || '.' || p.proname
                    || ':' || tg.tgtype
                    || ':' || tg.tgenabled
                    || ':' || (tg.tgqual IS NULL)
                    || ':' || (tg.tgattr::text = '')
                    || ':' || tg.tgnargs
                    || ':' || tg.tgdeferrable
                    || ':' || tg.tginitdeferred
                    || ':' || coalesce(con.conname::text, '-')
                    || ':' || coalesce(con.contype::text, '-')
                    || ':' || (tg.tgparentid = '0'::oid)
                    || ':' || (tg.tgoldtable IS NULL)
                    || ':' || (tg.tgnewtable IS NULL)
                    || ':' || (tg.tgargs = ''::bytea)
                ORDER BY c.relname COLLATE "C",
                    tg.tgname COLLATE "C")
            FROM pg_trigger AS tg
            JOIN pg_class AS c ON c.oid = tg.tgrelid
            JOIN pg_proc AS p ON p.oid = tg.tgfoid
            JOIN pg_namespace AS fn ON fn.oid = p.pronamespace
            LEFT JOIN pg_constraint AS con
                ON con.oid = tg.tgconstraint
            WHERE c.relnamespace = app_schema_oid
                AND c.relkind = 'r'
                AND NOT tg.tgisinternal
                AND c.relname IN ('account_locks',
                    'account_lock_operations',
                    'account_unlock_initiate_history'))
            IS DISTINCT FROM ARRAY[
                'account_lock_operations:trg_account_lock_operations_guard:app.guard_account_lock_operations:31:O:true:true:0:false:false:-:-:true:true:true:true',
                'account_lock_operations:trg_account_lock_operations_valid:app.validate_account_lock:5:O:true:true:0:true:true:trg_account_lock_operations_valid:t:true:true:true:true',
                'account_locks:trg_account_locks_guard:app.guard_account_locks:31:O:true:true:0:false:false:-:-:true:true:true:true',
                'account_locks:trg_account_locks_valid:app.validate_account_lock:21:O:true:true:0:true:true:trg_account_locks_valid:t:true:true:true:true',
                'account_unlock_initiate_history:trg_account_unlock_initiate_history_guard:app.guard_account_unlock_initiate_history:31:O:true:true:0:false:false:-:-:true:true:true:true',
                'account_unlock_initiate_history:trg_account_unlock_initiate_history_valid:app.validate_account_lock:13:O:true:true:0:true:true:trg_account_unlock_initiate_history_valid:t:true:true:true:true'] THEN
        RAISE EXCEPTION 'duetvault account lock validator preflight failed';
    END IF;
    -- The pinned indirect access paths over the three
    -- tables: no rewrite rule on any schema app relation
    -- (the _RETURN rule of a view aside, and views
    -- themselves are banned below) and none at all on a
    -- migration or public relation, no row-security policy
    -- on a lock table, no inheritance link with a lock
    -- table as child or as parent, no publication
    -- membership reaching a lock table (explicit, by
    -- schema or all-tables), and any TOAST table behind a
    -- lock table owned by the owner in pg_toast with a
    -- null relacl. Each of these could hand a grantee rows
    -- the exact relacl above never granted, or swallow the
    -- writes the guards expect to see.
    IF EXISTS (
        WITH audited AS (
            SELECT oid FROM pg_class
            WHERE relnamespace = app_schema_oid
                AND relkind = 'r'
                AND relname IN ('account_locks',
                    'account_lock_operations',
                    'account_unlock_initiate_history'))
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
            WHERE puballtables)
        OR EXISTS (
            SELECT 1 FROM pg_class AS c
            JOIN pg_class AS tc ON tc.oid = c.reltoastrelid
            WHERE c.relnamespace = app_schema_oid
                AND c.relname IN ('account_locks',
                    'account_lock_operations',
                    'account_unlock_initiate_history')
                AND c.reltoastrelid <> '0'::oid
                AND (tc.relowner <> owner_oid
                    OR tc.relkind <> 't'
                    OR tc.relnamespace <> (SELECT oid
                        FROM pg_namespace
                        WHERE nspname = 'pg_toast')
                    OR tc.relacl IS NOT NULL)) THEN
        RAISE EXCEPTION 'duetvault account lock validator preflight failed';
    END IF;
    -- Schema inventory: no non-system schema outside app,
    -- migration and public (a fresh schema is where a view
    -- or security-definer function over the lock tables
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
        RAISE EXCEPTION 'duetvault account lock validator preflight failed';
    END IF;
    -- No event trigger at all (an event trigger could
    -- rewrite or swallow the DDL of this very slice or of
    -- the next), no sequence and no domain in schema app,
    -- migration or public, schema migration carrying
    -- exactly the state table, its primary key index and
    -- its row and array types and nothing else (no other
    -- relation kind, no function, collation, operator,
    -- operator class or family, conversion, text search
    -- object or extension), the state table with no column
    -- ACL, and schema public carrying no table, index,
    -- sequence, view, function or type at all, so an extra
    -- object planted in migration or public after slice
    -- 0029 ran fails here instead of standing unexamined
    -- beside the state rows this preflight trusts. The
    -- exact schema migration and state table ACLs are
    -- pinned with the ACL block above.
    IF EXISTS (SELECT 1 FROM pg_event_trigger)
        OR EXISTS (
            SELECT 1 FROM pg_class
            WHERE relnamespace IN (app_schema_oid,
                    migration_schema_oid, public_schema_oid)
                AND relkind = 'S')
        OR EXISTS (
            SELECT 1 FROM pg_type
            WHERE typnamespace IN (app_schema_oid,
                    migration_schema_oid, public_schema_oid)
                AND typtype = 'd')
        OR (SELECT array_agg(relname::text
                ORDER BY relname COLLATE "C")
            FROM pg_class
            WHERE relnamespace = migration_schema_oid
                AND relkind = 'r')
            IS DISTINCT FROM ARRAY['applied_migrations']
        OR (SELECT array_agg(relname::text
                ORDER BY relname COLLATE "C")
            FROM pg_class
            WHERE relnamespace = migration_schema_oid
                AND relkind = 'i')
            IS DISTINCT FROM ARRAY['pk_applied_migrations']
        OR EXISTS (
            SELECT 1 FROM pg_class
            WHERE relnamespace = migration_schema_oid
                AND relkind NOT IN ('r', 'i'))
        OR (SELECT array_agg(typname::text
                ORDER BY typname COLLATE "C")
            FROM pg_type
            WHERE typnamespace = migration_schema_oid)
            IS DISTINCT FROM ARRAY[
                '_applied_migrations', 'applied_migrations']
        OR EXISTS (
            SELECT 1 FROM pg_proc
            WHERE pronamespace = migration_schema_oid)
        OR EXISTS (
            SELECT 1 FROM pg_collation
            WHERE collnamespace = migration_schema_oid)
        OR EXISTS (
            SELECT 1 FROM pg_operator
            WHERE oprnamespace = migration_schema_oid)
        OR EXISTS (
            SELECT 1 FROM pg_opclass
            WHERE opcnamespace = migration_schema_oid)
        OR EXISTS (
            SELECT 1 FROM pg_opfamily
            WHERE opfnamespace = migration_schema_oid)
        OR EXISTS (
            SELECT 1 FROM pg_conversion
            WHERE connamespace = migration_schema_oid)
        OR EXISTS (
            SELECT 1 FROM pg_ts_config
            WHERE cfgnamespace = migration_schema_oid)
        OR EXISTS (
            SELECT 1 FROM pg_ts_dict
            WHERE dictnamespace = migration_schema_oid)
        OR EXISTS (
            SELECT 1 FROM pg_ts_parser
            WHERE prsnamespace = migration_schema_oid)
        OR EXISTS (
            SELECT 1 FROM pg_ts_template
            WHERE tmplnamespace = migration_schema_oid)
        OR EXISTS (
            SELECT 1 FROM pg_extension
            WHERE extnamespace = migration_schema_oid)
        OR EXISTS (
            SELECT 1 FROM pg_attribute AS a
            WHERE a.attrelid = state_table_oid
                AND a.attnum > 0
                AND a.attacl IS NOT NULL)
        OR EXISTS (
            SELECT 1 FROM pg_class
            WHERE relnamespace = public_schema_oid)
        OR EXISTS (
            SELECT 1 FROM pg_proc
            WHERE pronamespace = public_schema_oid)
        OR EXISTS (
            SELECT 1 FROM pg_type
            WHERE typnamespace = public_schema_oid) THEN
        RAISE EXCEPTION 'duetvault account lock validator preflight failed';
    END IF;
    -- Inventory ban and exact name inventories, as slice
    -- 0028 pinned them: no view, materialized view,
    -- partitioned table or index, foreign table or
    -- standalone composite type in schema app, migration or
    -- public, no security-definer function in any of the
    -- three, no stray composite type beyond the row type of
    -- an ordinary table there, and schema app carrying the
    -- exact name inventories of the reviewed chain -- 59
    -- ordinary tables, 87 functions (every pg_proc row, so
    -- a same-name overload renders a duplicate entry), 162
    -- indexes and 118 user triggers by table and name. An
    -- extra object planted beside the lock tables after
    -- slice 0029 ran, or a compensating drop-plus-add that
    -- would keep a bare count unchanged, moves a name array
    -- and fails here instead of standing unexamined beside
    -- the replaced validator.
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
        RAISE EXCEPTION 'duetvault account lock validator preflight failed';
    END IF;
    -- The genesis-only committed shape, asserted, not
    -- merely stated in the header: under the reviewed chain
    -- no transition bundle could ever have committed past
    -- its queued operation snapshot, so the operation and
    -- history tables are empty and every head row still
    -- stands in the exact genesis shape the head guard
    -- admitted (generation 1, lock_epoch 0, unlocked, every
    -- episode, pending and last operation axis null, created
    -- and event instants equal, and the created instant
    -- exactly the accounts row created instant, the equality
    -- the slice 0020 head guard demanded at genesis insert
    -- and the validator itself never re-judges). An
    -- operation or history row, a head row past genesis, or
    -- a genesis-shaped head row whose created instant is
    -- off its account created instant (or whose account row
    -- is absent, which the left join fails closed, or whose
    -- account created instant is null, which the null-safe
    -- IS DISTINCT FROM comparison fails closed instead of
    -- passing on the null result a plain <> would yield)
    -- was planted past the guards by a route outside the
    -- reviewed chain and is
    -- drift the replaced body must not silently adopt and
    -- re-judge; a genesis head row on its account created
    -- instant, the one state the old body admitted, passes.
    IF EXISTS (
            SELECT 1 FROM app.account_lock_operations)
        OR EXISTS (
            SELECT 1 FROM app.account_unlock_initiate_history)
        OR EXISTS (
            SELECT 1 FROM app.account_locks
            WHERE NOT (
                generation = 1
                AND lock_epoch = 0
                AND state_kind = 'unlocked'
                AND num_nonnulls(
                    lock_id, locked_at, lock_reason,
                    lock_authority, lock_actor_device_id,
                    unlock_initiated_at, unlock_deadline,
                    unlock_initiator_kind,
                    unlock_initiator_device_id) = 0
                AND num_nonnulls(
                    last_operation_id, last_operation_kind,
                    last_operation_lock_id,
                    last_operation_reason,
                    last_operation_authority,
                    last_operation_actor_device_id) = 0
                AND created_at = last_event_at))
        OR EXISTS (
            SELECT 1
            FROM app.account_locks AS l
            LEFT JOIN app.accounts AS a
                ON a.account_id = l.account_id
            WHERE a.account_id IS NULL
                OR l.created_at IS DISTINCT FROM
                    a.created_at) THEN
        RAISE EXCEPTION 'duetvault account lock validator preflight failed';
    END IF;
END
$$;

-- The deferred commit validator runs at commit, after the
-- whole bundle, so the operation and history rows may be
-- written in bundle order around the head. The two
-- per-snapshot demands sit inside one outer branch keyed
-- on the trigger table, entered only for a queued head
-- snapshot, the one row that carries the last_operation
-- axes they read: as slice 0020 wrote them as two IFs
-- guarded by TG_TABLE_NAME = 'account_locks' AND
-- NEW.last_operation_*, a queued operation or history
-- snapshot, and a history DELETE with no NEW row, errored
-- on that field read at commit and no lock transition
-- could commit, which is the defect this slice repairs and
-- the only change it makes to the body. Per queued head
-- snapshot that carries a last operation, it re-requires
-- the operation row of that operation under the account,
-- exact on kind, fingerprint, occurred instant and
-- resulting state, epoch and generation, so an
-- intermediate operation dropped from the namespace cannot
-- commit behind a later one; a genesis snapshot carries
-- no operation and is skipped. Per queued head snapshot
-- whose last operation is an initiate, it likewise
-- re-requires that initiate's exact history row (account,
-- operation identifier, initiated instant the snapshot
-- event instant), so repeating initiate and cancel in one
-- transaction while omitting every intermediate history
-- row cannot commit behind a final head that is no longer
-- pending and refund the three-per-24-hour cap: judging
-- only the current head would demand a history row solely
-- while it stays pending. The one exception is a
-- legitimate retention prune inside the same transaction:
-- a later initiate operation of the account whose occurred
-- instant is at least 86400 seconds after the snapshot
-- event instant proves the row had left the half-open
-- window and could be pruned under the history guard,
-- whose delete branch demands exactly that distance
-- behind the new pending initiate; that later initiate
-- snapshot in turn demands its own history row or a still
-- later prune proof, so the chain always ends in a
-- retained row. It then judges the current head row
-- against the retained history exactly as domain
-- rehydrate, whichever of the three tables queued it. The
-- subject account is OLD.account_id on a history DELETE,
-- where NEW is null, and NEW.account_id on insert or
-- update, and every lookup below uses that one subject, so
-- a retention prune is judged against its own account
-- instead of failing on a null subject: at most three
-- retained instants spanning less than 86400 seconds
-- inside the account lifetime, the pending head retaining
-- its own initiate row with no stale row beside it, an
-- unlocked head of epoch at least two retaining a
-- non-empty history whose last initiate deadline the event
-- instant has reached, a locked head of epoch at least
-- three retaining a non-empty history, a just-locked head
-- retaining only instants of earlier episodes (none at
-- epoch one, the last at least 86400 seconds behind the
-- locked instant from the second episode on), a
-- just-cancelled head retaining the initiate it cancelled
-- inside its wait, and the generation floor of one plus
-- the epoch plus the retained count plus one for a final
-- cancel. Judging the current head, not each queued
-- snapshot, against the final history keeps several
-- transitions in one transaction valid while the
-- per-snapshot operation and initiate-history demands
-- above still pin every intermediate transition and its
-- retained instant. The caller must never force these
-- constraint triggers immediate (SET CONSTRAINTS) and then
-- mutate the three tables in the same transaction: the
-- bundle is judged when the trigger runs, and a later
-- mutation in that transaction is re-judged only at the
-- next write to one of the three tables. This validator
-- alone is not the whole of domain rehydrate: the
-- transition history is ensured by the guards at write
-- time and is not rescanned here, so validator plus guards
-- plus the CHECK matrices together mirror the committed
-- state. The triggers sit on the three slice tables only,
-- so an account with no head row is invisible here: the
-- genesis row in the account creation bundle is the
-- caller's obligation, and its absence is unknown, never
-- unlocked.
CREATE OR REPLACE FUNCTION app.validate_account_lock()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    subject_account_id uuid;
    head_row app.account_locks%ROWTYPE;
    history_count bigint;
    history_min timestamptz;
    history_max timestamptz;
BEGIN
    IF TG_OP = 'DELETE' THEN
        subject_account_id := OLD.account_id;
    ELSE
        subject_account_id := NEW.account_id;
    END IF;
    IF TG_TABLE_NAME = 'account_locks' THEN
        IF NEW.last_operation_id IS NOT NULL
            AND (NOT EXISTS (
                SELECT 1
                FROM app.account_lock_operations
                WHERE account_id = subject_account_id
                    AND operation_id = NEW.last_operation_id
                    AND operation_kind = NEW.last_operation_kind
                    AND lock_id = NEW.last_operation_lock_id
                    AND reason IS NOT DISTINCT FROM
                        NEW.last_operation_reason
                    AND authority IS NOT DISTINCT FROM
                        NEW.last_operation_authority
                    AND actor_device_id IS NOT DISTINCT FROM
                        NEW.last_operation_actor_device_id
                    AND occurred_at = NEW.last_event_at
                    AND resulting_state_kind = NEW.state_kind
                    AND resulting_lock_epoch = NEW.lock_epoch
                    AND resulting_generation = NEW.generation
            ))
        THEN
            PERFORM app.guard_fail();
        END IF;
        IF NEW.last_operation_kind = 'unlock_initiated'
            AND (NOT EXISTS (
                SELECT 1
                FROM app.account_unlock_initiate_history
                WHERE account_id = subject_account_id
                    AND operation_id = NEW.last_operation_id
                    AND initiated_at = NEW.last_event_at
            ))
            AND (NOT EXISTS (
                SELECT 1
                FROM app.account_lock_operations
                WHERE account_id = subject_account_id
                    AND operation_kind = 'unlock_initiated'
                    AND EXTRACT(EPOCH FROM occurred_at)
                        - EXTRACT(EPOCH FROM NEW.last_event_at)
                        >= 86400
            ))
        THEN
            PERFORM app.guard_fail();
        END IF;
    END IF;
    SELECT * INTO head_row
    FROM app.account_locks
    WHERE account_id = subject_account_id;
    SELECT count(*), min(initiated_at), max(initiated_at)
        INTO history_count, history_min, history_max
    FROM app.account_unlock_initiate_history
    WHERE account_id = subject_account_id;
    IF head_row.account_id IS NULL
        OR history_count > 3
        OR (history_count >= 1
            AND (history_min < head_row.created_at
                OR history_max > head_row.last_event_at))
        OR (history_count >= 2
            AND EXTRACT(EPOCH FROM history_max)
                - EXTRACT(EPOCH FROM history_min) >= 86400)
        OR head_row.generation
            < 1 + head_row.lock_epoch + history_count
                + (CASE
                    WHEN head_row.last_operation_kind
                        = 'unlock_cancelled' THEN 1
                    ELSE 0
                END)
        OR (head_row.state_kind = 'unlocked'
            AND head_row.lock_epoch >= 2
            AND (history_count = 0
                OR EXTRACT(EPOCH FROM head_row.last_event_at)
                    - EXTRACT(EPOCH FROM history_max)
                    < 86400))
        OR (head_row.state_kind = 'locked'
            AND head_row.lock_epoch >= 3
            AND history_count = 0)
        OR (head_row.state_kind = 'locked'
            AND head_row.last_operation_kind = 'locked'
            AND ((history_count >= 1
                    AND history_max > head_row.locked_at)
                OR (head_row.lock_epoch = 1
                    AND history_count <> 0)
                OR (head_row.lock_epoch >= 3
                    AND EXTRACT(EPOCH FROM head_row.locked_at)
                        - EXTRACT(EPOCH FROM history_max)
                        < 86400)))
        OR (head_row.state_kind = 'locked'
            AND head_row.last_operation_kind
                = 'unlock_cancelled'
            AND (history_count = 0
                OR history_max < head_row.locked_at
                OR EXTRACT(EPOCH FROM head_row.last_event_at)
                    - EXTRACT(EPOCH FROM history_max)
                    >= 86400))
        OR (head_row.state_kind = 'unlock_pending'
            AND (history_count = 0
                OR history_max
                    IS DISTINCT FROM
                        head_row.unlock_initiated_at
                OR EXTRACT(EPOCH FROM
                        head_row.unlock_initiated_at)
                    - EXTRACT(EPOCH FROM history_min)
                    >= 86400
                OR NOT EXISTS (
                    SELECT 1
                    FROM app.account_unlock_initiate_history
                    WHERE account_id = head_row.account_id
                        AND operation_id
                            = head_row.last_operation_id
                        AND initiated_at
                            = head_row.unlock_initiated_at
                )))
    THEN
        PERFORM app.guard_fail();
    END IF;
    RETURN NULL;
END;
$$;

-- ---------------------------------------------------------------------
-- Append-after-grants ACL for the replaced validator. CREATE
-- OR REPLACE keeps the existing owner and ACL, and slice 0020
-- already revoked PUBLIC on this function; the revoke below
-- restates that explicitly for the replaced body, exactly as
-- slice 0029 restated it on its replaced validator. Nothing
-- is granted: guard and validator functions run as triggers
-- and need no EXECUTE grant for the invoking role, the
-- worker role receives nothing, and the slice 0019 and 0020
-- table grants stand unchanged. No TRUNCATE, REFERENCES,
-- TRIGGER, MAINTAIN, CREATE or GRANT OPTION anywhere in this
-- block.
-- ---------------------------------------------------------------------
REVOKE ALL ON FUNCTION app.validate_account_lock() FROM PUBLIC;

COMMIT;
