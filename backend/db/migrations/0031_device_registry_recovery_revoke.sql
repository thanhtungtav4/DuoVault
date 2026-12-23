-- DuetVault device registry recovery revoke, slice 0031.
-- DRAFT / NHAP: NOT APPLIED, NOT PARSER-VERIFIED.
-- Chua ap dung vao bat ky co so du lieu nao, chua duoc kiem chung
-- bang trinh phan tich cu phap cua PostgreSQL 17, va khong phai
-- bang chung cho bat ky cong kiem soat nao (khong tick gate, khong
-- nang AC, khong khoa crypto).
-- Target dialect: PostgreSQL 17, plain SQL only. This is the
-- twelfth append-after-grants slice and an ALTER plus
-- function-replace slice: it runs only after bootstrap 0000 and
-- migrations 0001..0030, applied only by the future G1
-- migration executor in the same single pinned session that
-- ran the chain (connected as duetvault_migrator with SET
-- ROLE duetvault_owner already issued, search_path pinned
-- to '', advisory lock held, session_replication_role at
-- its 'origin' default, files sent byte-identical with the
-- runner equivalent of ON_ERROR_STOP). Earlier slices are
-- immutable: this slice edits none of their files, in
-- particular not slice 0002, whose last-operation matrix it
-- replaces, not slice 0026, whose validator it replaces, not
-- the slice 0028 audit pins and not the slice 0029 and 0030
-- validator repairs, and it asserts neither the 0019
-- inventory nor its grant matrix again. It carries its own
-- fail-closed preflight (the exact session and roles, the
-- advisory lock held by this session, the exact 31 applied
-- rows 1:0001_foundation.sql through
-- 31:0031_device_registry_recovery_revoke.sql including this
-- file's own row, which the executor inserts in the same
-- transaction before sending the file, schemas app and
-- migration owned by the owner with the exact schema app
-- and schema migration ACLs and the exact state table ACL,
-- the exact default-privilege rows slice 0019 left for the
-- four roles as slices 0026 and 0027 pinned them,
-- guard_fail, the two slice 0026 guard functions and the
-- validator this slice replaces by full pg_proc profile,
-- exact proacl and return type and body digest, with no
-- same-name overload of any of them, the three target tables
-- account_device_registries, account_devices and
-- account_operation_ledger_entries by exact relacl, row and
-- array type ACL, columns, constraint, index, user-trigger,
-- internal RI trigger and column definition hashes, no
-- row-security policy, rewrite rule, inheritance link or
-- publication membership over them, all seven of their user
-- triggers by exact profile including constraint identity
-- and no transition tables, the old last-operation matrix
-- constraint validated with its definition hash exact
-- against the frozen slice 0002 text and no _0031 constraint
-- standing anywhere in schema app, the exact schema app
-- object inventories of slice 0028 as slices 0029 and 0030
-- pinned them again, no extra object in schema migration or
-- public, no event trigger at all, and no committed head row
-- recording a recovery-key revoke, which the old matrix
-- could never have admitted -- so a planted or drifted guard
-- or validator body, guard_fail included, a disabled guard
-- trigger, a widened table, column, function, type, schema
-- or state ACL, a default-privileges plant, a reshaped
-- table, constraint or trigger, a leftover _0031 constraint,
-- an extra object or a recovery-key revoke head row fails
-- here instead of being replaced over, adopted or silently
-- widened). Running the chain by hand (for example in psql)
-- is not a valid path: without executor-created state this
-- file fails its preflight on purpose.
-- Why this slice exists: the domain admits a recovery-key
-- revoke of the primary device by an active secondary (the
-- lost-primary path: the primary is gone, a trusted
-- secondary presents the recovery key and revokes it, the
-- pointer staying on the revoked entry until a later
-- promote), but the slice 0002 last-operation matrix admits
-- only vault_password and biometric_current_set reauth on a
-- revoke, and the slice 0026 validator repeats that closed
-- pair, so the one revoke the recovery key exists for can
-- never commit: the head write fails the matrix CHECK
-- before the entry transition is even written. Slices 0002
-- and 0026 are immutable and already in the chain, so the
-- repair is this appended slice replacing the one matrix
-- constraint and the one validator body and nothing else.
-- The fix is one hunk in each text. In the matrix revoke
-- branch the reauth conjunct becomes vault_password or
-- biometric_current_set, or recovery_key with was_primary
-- true and the target equal to the resulting primary; in
-- the validator revoke branch the reauth demand becomes the
-- negation of that same disjunction over the head axes.
-- Every other axis stands verbatim: the actor stays present,
-- distinct from the target and, by the guards and the
-- validator, an active entry, was_primary stays exactly
-- target equals resulting primary, a recovery-key revoke of
-- a secondary stays rejected by both texts (was_primary
-- false and target off the pointer), a self revoke and an
-- actorless revoke stay rejected, and the enroll and
-- promote branches -- recovery-key enroll with no actor,
-- backup-restore promote with no actor and recovery-key
-- reauth -- are byte-identical, so no committed state the
-- domain rejects becomes admissible and none it admits
-- becomes rejected beyond the one recovery-key primary
-- revoke the domain already admits.
-- No backfill: this slice writes no row and repairs no
-- data, and there is nothing to repair, because under the
-- reviewed chain no recovery-key revoke head row can exist
-- -- the old matrix rejected every one at the head write --
-- and every existing head row already satisfies the widened
-- matrix, which admits a strict superset of the old revoke
-- reauth shapes and is otherwise identical, so validation
-- of the replacement constraint cannot fail on a row the
-- old constraint admitted and no row is rewritten. That
-- absence is asserted in the preflight, not merely stated
-- here: a head row recording a recovery-key revoke, planted
-- past the old matrix by a route outside the reviewed
-- chain, is drift and fails this slice closed, not a
-- backfill obligation of it.
-- Residual, stated plainly: this slice is a draft, not
-- applied and not yet proven on a real PostgreSQL 17
-- instance; the disposable PG17 fixture (the preflight
-- plants, the recovery-revoke-primary bundle failing the
-- old matrix CHECK before this slice applies, and after the
-- clean apply the recovery revoke of the primary by an
-- active secondary, the password revoke of a secondary, and
-- the recovery revoke of a secondary, revoked actor, self
-- actor, null actor and was_primary false rejections) is
-- what will prove or refute the repair, and until that
-- fixture runs green this slice must not be described as
-- closing the defect. Drift elsewhere in the earlier
-- inventory or grant matrix after those slices ran is not
-- re-asserted here beyond the pins above: it rests on the
-- reviewed chain, the executor state assert and
-- operations, as recorded in the design note.
-- State guards (end of file) enforce, in the database
-- itself:
-- RR-B1 the fail-closed preflight above (exact executor
-- session and roles, sole migrator-in-owner membership,
-- empty search_path pinned for all four roles, no
-- parameter ACL entry for them or PUBLIC, the advisory lock
-- held by this session, the exact 31 applied rows including
-- this file's own, schema app and migration ownership with
-- the exact schema app, schema migration and state table
-- ACLs, the exact slice 0019 default-privilege rows,
-- guard_fail, the two guard functions and the replaced
-- validator by full pg_proc profile and body digest with no
-- overload, the three tables by exact relacl, type ACL,
-- columns and definition hashes with no policy, rule,
-- inheritance or publication path over them, all seven user
-- triggers by exact profile with constraint identity and no
-- transition tables, the old matrix constraint validated
-- with its slice 0002 definition hash exact and no _0031
-- constraint standing, the exact schema app inventories, no
-- extra migration or public object, no event trigger, and
-- no committed recovery-key revoke head row);
-- RR-B2 the last-operation matrix as the frozen slice 0002
-- text with the one revoke reauth hunk (recovery_key only
-- with was_primary true and target the resulting primary,
-- the actor present and distinct from the target, every
-- other branch and axis verbatim), added NOT VALID under a
-- _0031 name while the original still stands, the original
-- dropped, the replacement validated against every existing
-- row and renamed to the canonical name, in that order;
-- RR-B3 the slice 0026 validator verbatim except the same
-- revoke reauth hunk over the head axes (the actor an active
-- entry, was_primary exactly target equals pointer, the
-- consumed slot and generation floor demands unchanged), so
-- the deferred bundle judgment and the CHECK matrix admit
-- exactly the same revoke shapes;
-- RR-B4 the append-after-grants shape (one ALTER sequence
-- and one CREATE OR REPLACE FUNCTION, PUBLIC revoked again
-- on the validator, no new table, column, index, trigger,
-- function or grant, the worker role granted nothing, the
-- slice 0019, 0002 and 0026 ACL standing unchanged),
-- checked statically by inventory, hash, marker and
-- mutation fixtures.
-- Authority evidence, snapshot freshness, restriction
-- composition and every effect of a transition are the
-- caller's side; see design note.

BEGIN;

-- ---------------------------------------------------------------------
-- Preflight, fail-closed, in the append-after-grants shape: the
-- exact executor session and roles of slice 0019, the advisory
-- lock held by this session, the exact 31 applied rows
-- including this file's own row, schemas app and migration
-- owned by the owner with the exact schema app, schema
-- migration and state table ACLs, the exact default-privilege
-- rows slice 0019 left for the four roles, guard_fail, the two
-- slice 0026 guard functions and the validator this slice
-- replaces by full pg_proc profile, exact proacl and return
-- type and body digest with no same-name overload, the three
-- target tables by exact relacl, type ACL, columns and
-- definition hashes, all seven of their user triggers by
-- exact profile, the old matrix constraint validated with its
-- slice 0002 definition hash exact and no _0031 constraint
-- standing, the exact schema app inventories with no extra
-- migration or public object and no event trigger, and no
-- committed recovery-key revoke head row. Drift elsewhere in
-- the earlier inventory or grant matrix after those slices ran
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
        RAISE EXCEPTION 'duetvault device registry recovery revoke preflight failed';
    END IF;
    -- The runner connects as the migrator and SET ROLEs to the
    -- owner before this file and holds the one migration
    -- advisory lock (the runner key rendered as its pg_locks
    -- classid, objid and objsubid) in this session; anything
    -- else is the wrong session.
    IF session_user <> 'duetvault_migrator'
        OR current_user <> 'duetvault_owner'
        OR current_database() IN ('template0', 'template1',
            'postgres')
        OR current_setting('server_encoding') <> 'UTF8'
        OR current_setting('session_replication_role')
            <> 'origin'
        OR current_setting('search_path')
            <> pg_catalog.quote_ident('')
        OR NOT EXISTS (
            SELECT 1 FROM pg_locks
            WHERE locktype = 'advisory'
                AND pid = pg_backend_pid()
                AND granted
                AND mode = 'ExclusiveLock'
                AND classid = 529953579::oid
                AND objid = 3079774004::oid
                AND objsubid = 1
                AND database = (SELECT oid FROM pg_database
                    WHERE datname = current_database())) THEN
        RAISE EXCEPTION 'duetvault device registry recovery revoke preflight failed';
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
        RAISE EXCEPTION 'duetvault device registry recovery revoke preflight failed';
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
        RAISE EXCEPTION 'duetvault device registry recovery revoke preflight failed';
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
        RAISE EXCEPTION 'duetvault device registry recovery revoke preflight failed';
    END IF;
    -- Schemas app and migration belong
    -- Schemas app and migration belong to the owner, the state
    -- table belongs to the owner, and the applied rows are
    -- exactly the 31 version and name pairs of the chain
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
            FROM migration.applied_migrations) <> 31
        OR (SELECT array_agg(version || ':' || name
                ORDER BY version)
            FROM migration.applied_migrations)
            IS DISTINCT FROM
                ARRAY[
                '1:0001_foundation.sql',
                '2:0002_device_registry.sql',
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
                '18:0018_account_access_tickets.sql',
                '19:0019_grants.sql',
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
                '30:0030_account_lock_validator.sql',
                '31:0031_device_registry_recovery_revoke.sql'] THEN
        RAISE EXCEPTION 'duetvault device registry recovery revoke preflight failed';
    END IF;
    -- guard_fail, the two slice 0026 guard functions and
    -- the validator this slice replaces exist with their
    -- exact frozen attributes and body digests and no PUBLIC
    -- privilege (their exact proacl and return types are
    -- pinned with the ACL block below), and no name carries
    -- an overload in schema app: exactly the four pinned
    -- pg_proc rows stand under the four names, so a planted
    -- or drifted guard or validator body, guard_fail
    -- included -- a head guard that no longer holds the
    -- pending slot movement, an entry guard that no longer
    -- matches the entry write to the recorded operation --
    -- or a same-name function with arguments standing beside
    -- a zero-argument original fails here instead of being
    -- replaced over or left unexamined. The validator digest
    -- is the slice 0026 body exactly as that slice created
    -- it, vault and biometric revoke reauth and all: a
    -- database where the body was already repaired, or
    -- drifted any other way, is not the chain this slice
    -- appends to.
    IF (SELECT count(*) FROM pg_proc
            WHERE pronamespace = app_schema_oid
                AND proname IN ('guard_fail',
                    'guard_account_device_registries',
                    'guard_account_devices',
                    'validate_account_device_registry')) <> 4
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
                AND proname = 'guard_account_device_registries'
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
                AND md5(prosrc) = '006b322b5c6ae2a68f6e03c6e68bd3f1'
                AND proacl IS NOT NULL
                AND NOT EXISTS (
                    SELECT 1
                    FROM aclexplode(
                        nullif(proacl, '{}'::aclitem[])) AS a
                    WHERE a.grantee = 0))
        OR NOT EXISTS (
            SELECT 1 FROM pg_proc
            WHERE pronamespace = app_schema_oid
                AND proname = 'guard_account_devices'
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
                AND md5(prosrc) = 'bd290961bdb6f7cab9ec13713f71c699'
                AND proacl IS NOT NULL
                AND NOT EXISTS (
                    SELECT 1
                    FROM aclexplode(
                        nullif(proacl, '{}'::aclitem[])) AS a
                    WHERE a.grantee = 0))
        OR NOT EXISTS (
            SELECT 1 FROM pg_proc
            WHERE pronamespace = app_schema_oid
                AND proname = 'validate_account_device_registry'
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
                AND md5(prosrc) = '4228ce858f5c4c3c1d28178d9d39ebac'
                AND proacl IS NOT NULL
                AND NOT EXISTS (
                    SELECT 1
                    FROM aclexplode(
                        nullif(proacl, '{}'::aclitem[])) AS a
                    WHERE a.grantee = 0))
    THEN
        RAISE EXCEPTION 'duetvault device registry recovery revoke preflight failed';
    END IF;
    -- Exact ACLs, not merely no PUBLIC entry: the relacl of
    -- the three tables (the owner entry for every table
    -- privilege plus exactly the slice 0019 app grants --
    -- select, insert and update on the head and the entries,
    -- select and insert on the append-only ledger entries --
    -- every entry granted by the owner and none grantable, a
    -- PUBLIC, worker, migrator or unknown grantee or grantor
    -- rendering as '-', an empty or null ACL rendering one
    -- '-' row through the left join so no table escapes the
    -- exact array), the nspacl of schema app (owner CREATE
    -- and USAGE, app and worker USAGE only) and of schema
    -- migration (the owner CREATE and USAGE entries alone,
    -- as the executor state DDL left it), the relacl of the
    -- state table (the owner entries alone), the typacl of
    -- the row and array types of the three tables (the
    -- owner USAGE entry alone on each), the proacl of
    -- guard_fail (owner, app and worker EXECUTE, the one
    -- direct-call helper slice 0019 grants) and of the two
    -- guard functions and the replaced validator (owner
    -- EXECUTE only, as slices 0019 and 0026 left them), and
    -- the schema-qualified return type of all four
    -- functions, so a same-named function returning a type
    -- from another schema cannot stand in for a guard or the
    -- validator this slice replaces.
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
                AND c.relname IN ('account_device_registries',
                    'account_devices',
                    'account_operation_ledger_entries'))
            IS DISTINCT FROM ARRAY[
                'account_device_registries:duetvault_app:INSERT:false:duetvault_owner',
                'account_device_registries:duetvault_app:SELECT:false:duetvault_owner',
                'account_device_registries:duetvault_app:UPDATE:false:duetvault_owner',
                'account_device_registries:duetvault_owner:DELETE:false:duetvault_owner',
                'account_device_registries:duetvault_owner:INSERT:false:duetvault_owner',
                'account_device_registries:duetvault_owner:MAINTAIN:false:duetvault_owner',
                'account_device_registries:duetvault_owner:REFERENCES:false:duetvault_owner',
                'account_device_registries:duetvault_owner:SELECT:false:duetvault_owner',
                'account_device_registries:duetvault_owner:TRIGGER:false:duetvault_owner',
                'account_device_registries:duetvault_owner:TRUNCATE:false:duetvault_owner',
                'account_device_registries:duetvault_owner:UPDATE:false:duetvault_owner',
                'account_devices:duetvault_app:INSERT:false:duetvault_owner',
                'account_devices:duetvault_app:SELECT:false:duetvault_owner',
                'account_devices:duetvault_app:UPDATE:false:duetvault_owner',
                'account_devices:duetvault_owner:DELETE:false:duetvault_owner',
                'account_devices:duetvault_owner:INSERT:false:duetvault_owner',
                'account_devices:duetvault_owner:MAINTAIN:false:duetvault_owner',
                'account_devices:duetvault_owner:REFERENCES:false:duetvault_owner',
                'account_devices:duetvault_owner:SELECT:false:duetvault_owner',
                'account_devices:duetvault_owner:TRIGGER:false:duetvault_owner',
                'account_devices:duetvault_owner:TRUNCATE:false:duetvault_owner',
                'account_devices:duetvault_owner:UPDATE:false:duetvault_owner',
                'account_operation_ledger_entries:duetvault_app:INSERT:false:duetvault_owner',
                'account_operation_ledger_entries:duetvault_app:SELECT:false:duetvault_owner',
                'account_operation_ledger_entries:duetvault_owner:DELETE:false:duetvault_owner',
                'account_operation_ledger_entries:duetvault_owner:INSERT:false:duetvault_owner',
                'account_operation_ledger_entries:duetvault_owner:MAINTAIN:false:duetvault_owner',
                'account_operation_ledger_entries:duetvault_owner:REFERENCES:false:duetvault_owner',
                'account_operation_ledger_entries:duetvault_owner:SELECT:false:duetvault_owner',
                'account_operation_ledger_entries:duetvault_owner:TRIGGER:false:duetvault_owner',
                'account_operation_ledger_entries:duetvault_owner:TRUNCATE:false:duetvault_owner',
                'account_operation_ledger_entries:duetvault_owner:UPDATE:false:duetvault_owner']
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
                    'account_device_registries',
                    '_account_device_registries',
                    'account_devices',
                    '_account_devices',
                    'account_operation_ledger_entries',
                    '_account_operation_ledger_entries'))
            IS DISTINCT FROM ARRAY[
                '_account_device_registries:duetvault_owner:USAGE:false:duetvault_owner',
                '_account_devices:duetvault_owner:USAGE:false:duetvault_owner',
                '_account_operation_ledger_entries:duetvault_owner:USAGE:false:duetvault_owner',
                'account_device_registries:duetvault_owner:USAGE:false:duetvault_owner',
                'account_devices:duetvault_owner:USAGE:false:duetvault_owner',
                'account_operation_ledger_entries:duetvault_owner:USAGE:false:duetvault_owner']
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
                    'guard_account_device_registries',
                    'guard_account_devices',
                    'validate_account_device_registry'))
            IS DISTINCT FROM ARRAY[
                'guard_account_device_registries:duetvault_owner:EXECUTE:false:duetvault_owner',
                'guard_account_devices:duetvault_owner:EXECUTE:false:duetvault_owner',
                'guard_fail:duetvault_app:EXECUTE:false:duetvault_owner',
                'guard_fail:duetvault_owner:EXECUTE:false:duetvault_owner',
                'guard_fail:duetvault_worker:EXECUTE:false:duetvault_owner',
                'validate_account_device_registry:duetvault_owner:EXECUTE:false:duetvault_owner']
        OR (SELECT array_agg(
                p.proname || ':' || tn.nspname || '.' || t.typname
                ORDER BY p.proname COLLATE "C")
            FROM pg_proc AS p
            JOIN pg_type AS t ON t.oid = p.prorettype
            JOIN pg_namespace AS tn ON tn.oid = t.typnamespace
            WHERE p.pronamespace = app_schema_oid
                AND p.proname IN ('guard_fail',
                    'guard_account_device_registries',
                    'guard_account_devices',
                    'validate_account_device_registry'))
            IS DISTINCT FROM ARRAY[
                'guard_account_device_registries:pg_catalog.trigger',
                'guard_account_devices:pg_catalog.trigger',
                'guard_fail:pg_catalog.void',
                'validate_account_device_registry:pg_catalog.trigger'] THEN
        RAISE EXCEPTION 'duetvault device registry recovery revoke preflight failed';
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
        RAISE EXCEPTION 'duetvault device registry recovery revoke preflight failed';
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
                AND relname IN ('account_device_registries',
                    'account_devices',
                    'account_operation_ledger_entries')) <> 3
        OR (SELECT array_agg(
                relname || ':' || relnatts || ':' || relchecks
                ORDER BY relname COLLATE "C")
            FROM pg_class
            WHERE relnamespace = app_schema_oid
                AND relkind = 'r'
                AND relname IN ('account_device_registries',
                    'account_devices',
                    'account_operation_ledger_entries'))
            IS DISTINCT FROM ARRAY[
                'account_device_registries:27:12',
                'account_devices:5:3',
                'account_operation_ledger_entries:9:8']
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
                AND c.relname IN ('account_device_registries',
                    'account_devices',
                    'account_operation_ledger_entries')
                AND a.attnum > 0 AND NOT a.attisdropped)
            IS DISTINCT FROM ARRAY[
                'account_device_registries.account_id:pg_catalog.uuid:true',
                'account_device_registries.primary_device_id:pg_catalog.uuid:true',
                'account_device_registries.generation:pg_catalog.int8:true',
                'account_device_registries.created_at:pg_catalog.timestamptz:true',
                'account_device_registries.last_event_at:pg_catalog.timestamptz:true',
                'account_device_registries.last_operation_id:pg_catalog.uuid:false',
                'account_device_registries.last_operation_kind:pg_catalog.text:false',
                'account_device_registries.last_operation_recorded_at:pg_catalog.timestamptz:false',
                'account_device_registries.last_operation_resulting_primary_device_id:pg_catalog.uuid:false',
                'account_device_registries.last_operation_target_device_id:pg_catalog.uuid:false',
                'account_device_registries.last_operation_from_device_id:pg_catalog.uuid:false',
                'account_device_registries.last_operation_actor_device_id:pg_catalog.uuid:false',
                'account_device_registries.last_operation_enrollment_method:pg_catalog.text:false',
                'account_device_registries.last_operation_reauth_method:pg_catalog.text:false',
                'account_device_registries.last_operation_transfer_path:pg_catalog.text:false',
                'account_device_registries.last_operation_was_primary:pg_catalog.bool:false',
                'account_device_registries.last_operation_vault_snapshot_id:pg_catalog.uuid:false',
                'account_device_registries.pending_id:pg_catalog.uuid:false',
                'account_device_registries.pending_candidate_device_id:pg_catalog.uuid:false',
                'account_device_registries.pending_fingerprint_digest:pg_catalog.bytea:false',
                'account_device_registries.pending_platform_digest:pg_catalog.bytea:false',
                'account_device_registries.pending_digest_version:pg_catalog.int8:false',
                'account_device_registries.pending_status:pg_catalog.text:false',
                'account_device_registries.pending_created_at:pg_catalog.timestamptz:false',
                'account_device_registries.pending_expires_at:pg_catalog.timestamptz:false',
                'account_device_registries.pending_terminal_at:pg_catalog.timestamptz:false',
                'account_device_registries.pending_cancelled_by_device_id:pg_catalog.uuid:false',
                'account_devices.account_id:pg_catalog.uuid:true',
                'account_devices.device_id:pg_catalog.uuid:true',
                'account_devices.status:pg_catalog.text:true',
                'account_devices.enrolled_at:pg_catalog.timestamptz:true',
                'account_devices.revoked_at:pg_catalog.timestamptz:false',
                'account_operation_ledger_entries.account_id:pg_catalog.uuid:true',
                'account_operation_ledger_entries.operation_id:pg_catalog.uuid:true',
                'account_operation_ledger_entries.sequence:pg_catalog.int8:true',
                'account_operation_ledger_entries.fingerprint:pg_catalog.bytea:true',
                'account_operation_ledger_entries.family:pg_catalog.text:true',
                'account_operation_ledger_entries.kind:pg_catalog.text:true',
                'account_operation_ledger_entries.outcome:pg_catalog.text:true',
                'account_operation_ledger_entries.resulting_generation:pg_catalog.int8:false',
                'account_operation_ledger_entries.recorded_at:pg_catalog.timestamptz:true']
        OR EXISTS (
            SELECT 1 FROM pg_attribute AS a
            JOIN pg_class AS c ON c.oid = a.attrelid
            WHERE c.relnamespace = app_schema_oid
                AND c.relname IN ('account_device_registries',
                    'account_devices',
                    'account_operation_ledger_entries')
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
                AND t.relname IN ('account_device_registries',
                    'account_devices',
                    'account_operation_ledger_entries')
                AND (ic.relowner <> owner_oid
                    OR NOT ix.indisvalid OR NOT ix.indisready
                    OR NOT ix.indislive)) THEN
        RAISE EXCEPTION 'duetvault device registry recovery revoke preflight failed';
    END IF;
    -- Definition hashes, derived by the static checker from
    -- the frozen slice 0001, 0002 and 0026 inventories and
    -- file text (never copied from this file), so a
    -- same-named object recreated with a different definition
    -- fails here instead of passing on name alone, exactly as
    -- slices 0025 to 0027 and 0029 to 0030 pinned their
    -- target tables. Constraints: all 34 rows on the three
    -- tables (23 check, 3 foreign key, 3 primary key, 2
    -- unique, 3 constraint trigger) by table, name, type,
    -- validated, deferrable, deferred, no-inherit, local and
    -- inheritance-count flags, constraint namespace, conkey
    -- and confkey column lists in key order, confrelid as
    -- schema-qualified target table, confdeltype, confupdtype
    -- and confmatchtype, backing index name, the referenced
    -- constraint identity (its contype, conkey and conindid,
    -- so a primary key on a referenced table swapped for a
    -- unique constraint over the same columns under the same
    -- pk_ name fails), and for a check constraint the md5 of
    -- the normalized pg_get_expr(conbin) token stream plus
    -- the md5 of its exact literal multiset, under the same
    -- normalization chain slices 0025 to 0027 used (deparse
    -- spelling only is erased; token order, operators,
    -- identifiers and literals stay pinned). Indexes: all 7
    -- by name, namespace, table, unique, primary,
    -- nulls-not-distinct, immediate, clustered, exclusion,
    -- replica-identity, valid, ready and live flags,
    -- attribute and key counts, access method, tablespace,
    -- options, indkey columns, indclass operator classes,
    -- indcollation collations, indoption ordering, the
    -- normalized indpred predicate and indexprs IS NULL.
    -- User triggers: all 7 by name, table, schema-qualified
    -- function, tgtype, tgdeferrable, tginitdeferred,
    -- enabled state, tgqual IS NULL, tgattr empty, no
    -- arguments, no transition tables and the constraint
    -- name the trigger is bound to (the guard and immutable
    -- triggers bound to none). Internal RI triggers of the
    -- eighteen foreign keys touching the three tables: all
    -- 72 by constraint, table, schema-qualified function,
    -- tgtype, deferrable flags, enabled state and tgqual IS
    -- NULL, with no other internal trigger on the three
    -- tables, so a disabled, dropped or retargeted RI
    -- trigger, or a foreign key planted into a target table
    -- from outside, fails here. Columns: all 41 by table,
    -- name, attcollation, attacl IS NULL (no column ACL
    -- anywhere on the three tables) and atttypmod.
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
                AND c.relname IN ('account_device_registries',
                    'account_devices',
                    'account_operation_ledger_entries')), ''),
            'UTF8')), 'hex')
            <> '5d9e6f5ff4dc43c7e0d8a9dba14fb5bbc6e3b330e395be8e65ddb036eb6b473c'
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
                AND t.relname IN ('account_device_registries',
                    'account_devices',
                    'account_operation_ledger_entries')), ''),
            'UTF8')), 'hex')
            <> '6c1b3a101fc074497c7362d1a475a4460f9e2375e3450dcba94e5f599e164cab'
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
                AND t.relname IN ('account_device_registries',
                    'account_devices',
                    'account_operation_ledger_entries')
                AND NOT tg.tgisinternal), ''), 'UTF8')), 'hex')
            <> '07688f861e13b67454c53c6600a039ddb3cfe37627381aa8f97762ffc3e6ff12'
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
                                'account_device_registries',
                                'account_devices',
                                'account_operation_ledger_entries'))
                    OR con.confrelid IN (
                        SELECT oid FROM pg_class
                        WHERE relnamespace = app_schema_oid
                            AND relname IN (
                                'account_device_registries',
                                'account_devices',
                                'account_operation_ledger_entries')))),
            ''), 'UTF8')), 'hex')
            <> '145b95299d1801ae27cf3701dabc2f10d08794efc775b03e69d67a71da195b7c'
        OR EXISTS (
            SELECT 1 FROM pg_trigger AS tg
            JOIN pg_class AS t ON t.oid = tg.tgrelid
            WHERE t.relnamespace = app_schema_oid
                AND t.relname IN ('account_device_registries',
                    'account_devices',
                    'account_operation_ledger_entries')
                AND tg.tgisinternal
                AND NOT EXISTS (
                    SELECT 1 FROM pg_constraint AS con
                    WHERE con.oid = tg.tgconstraint
                        AND con.contype = 'f'
                        AND (con.conrelid IN (
                                SELECT oid FROM pg_class
                                WHERE relnamespace = app_schema_oid
                                    AND relname IN (
                                'account_device_registries',
                                'account_devices',
                                'account_operation_ledger_entries'))
                            OR con.confrelid IN (
                                SELECT oid FROM pg_class
                                WHERE relnamespace = app_schema_oid
                                    AND relname IN (
                                'account_device_registries',
                                'account_devices',
                                'account_operation_ledger_entries')))))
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
                AND c.relname IN ('account_device_registries',
                    'account_devices',
                    'account_operation_ledger_entries')
                AND a.attnum > 0 AND NOT a.attisdropped), ''),
            'UTF8')), 'hex')
            <> 'cfad1ca737cac9071faf0d9de0412c196031c89166bd8f859f2b7b34cefa7174' THEN
        RAISE EXCEPTION 'duetvault device registry recovery revoke preflight failed';
    END IF;
    -- All seven user triggers on the three tables by exact
    -- profile, rendered as one exact array so an extra,
    -- dropped, renamed, disabled, retargeted or reshaped
    -- trigger moves it: table, trigger name, the guard,
    -- immutable or validator function in schema app, tgtype
    -- (31 for the BEFORE INSERT OR UPDATE OR DELETE head and
    -- entry guards, 21 for their AFTER INSERT OR UPDATE
    -- constraint triggers, 7 for the BEFORE INSERT ledger
    -- entry guard, 27 for its BEFORE UPDATE OR DELETE
    -- immutable trigger, 5 for its AFTER INSERT constraint
    -- trigger), enabled in origin mode, tgqual IS NULL so
    -- no WHEN clause narrows a write or a snapshot, tgattr
    -- empty so no UPDATE OF column list does, no trigger
    -- arguments, the deferrable and initially deferred
    -- flags (the guards and the immutable trigger neither,
    -- the constraint triggers both, so every snapshot is
    -- still judged at commit), the constraint identity
    -- itself -- the name and type of the pg_constraint row
    -- tgconstraint points at, the constraint trigger's own
    -- name and type t, and no constraint at all behind a
    -- guard, never merely tgconstraint nonzero -- no parent
    -- trigger, no old or new transition table and an empty
    -- tgargs. Disabling a guard trigger, the transition
    -- bypass this slice must not repair over, fails here.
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
                AND c.relname IN ('account_device_registries',
                    'account_devices',
                    'account_operation_ledger_entries'))
            IS DISTINCT FROM ARRAY[
                'account_device_registries:trg_account_device_registries_guard:app.guard_account_device_registries:31:O:true:true:0:false:false:-:-:true:true:true:true',
                'account_device_registries:trg_account_device_registries_valid:app.validate_account_device_registry:21:O:true:true:0:true:true:trg_account_device_registries_valid:t:true:true:true:true',
                'account_devices:trg_account_devices_guard:app.guard_account_devices:31:O:true:true:0:false:false:-:-:true:true:true:true',
                'account_devices:trg_account_devices_valid:app.validate_account_device_registry:21:O:true:true:0:true:true:trg_account_devices_valid:t:true:true:true:true',
                'account_operation_ledger_entries:trg_account_operation_ledger_entries_guard:app.guard_account_operation_ledger_entries:7:O:true:true:0:false:false:-:-:true:true:true:true',
                'account_operation_ledger_entries:trg_account_operation_ledger_entries_immutable:app.reject_ledger_mutation:27:O:true:true:0:false:false:-:-:true:true:true:true',
                'account_operation_ledger_entries:trg_account_operation_ledger_entries_valid:app.validate_account_ledger:5:O:true:true:0:true:true:trg_account_operation_ledger_entries_valid:t:true:true:true:true'] THEN
        RAISE EXCEPTION 'duetvault device registry recovery revoke preflight failed';
    END IF;
    -- The pinned indirect access paths over the three
    -- tables: no rewrite rule on any schema app relation
    -- (the _RETURN rule of a view aside, and views
    -- themselves are banned below) and none at all on a
    -- migration or public relation, no row-security policy
    -- on a lock table, no inheritance link with a target
    -- table as child or as parent, no publication
    -- membership reaching a target table (explicit, by
    -- schema or all-tables), and any TOAST table behind a
    -- target table owned by the owner in pg_toast with a
    -- null relacl. Each of these could hand a grantee rows
    -- the exact relacl above never granted, or swallow the
    -- writes the guards expect to see.
    IF EXISTS (
        WITH audited AS (
            SELECT oid FROM pg_class
            WHERE relnamespace = app_schema_oid
                AND relkind = 'r'
                AND relname IN ('account_device_registries',
                    'account_devices',
                    'account_operation_ledger_entries'))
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
                AND c.relname IN ('account_device_registries',
                    'account_devices',
                    'account_operation_ledger_entries')
                AND c.reltoastrelid <> '0'::oid
                AND (tc.relowner <> owner_oid
                    OR tc.relkind <> 't'
                    OR tc.relnamespace <> (SELECT oid
                        FROM pg_namespace
                        WHERE nspname = 'pg_toast')
                    OR tc.relacl IS NOT NULL)) THEN
        RAISE EXCEPTION 'duetvault device registry recovery revoke preflight failed';
    END IF;
    -- Schema inventory: no non-system schema outside app,
    -- migration and public (a fresh schema is where a view
    -- or security-definer function over the target tables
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
        RAISE EXCEPTION 'duetvault device registry recovery revoke preflight failed';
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
    -- 0030 ran fails here instead of standing unexamined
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
        RAISE EXCEPTION 'duetvault device registry recovery revoke preflight failed';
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
    -- extra object planted beside the target tables after
    -- slice 0030 ran, or a compensating drop-plus-add that
    -- would keep a bare count unchanged, moves a name array
    -- and fails here instead of standing unexamined beside
    -- the replaced matrix and validator.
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
        RAISE EXCEPTION 'duetvault device registry recovery revoke preflight failed';
    END IF;
    -- The old matrix constraint itself, pinned by name and
    -- definition before it is replaced: exactly the slice
    -- 0002 constraint on the head, a check constraint,
    -- validated, not deferrable, with the md5 of its
    -- normalized pg_get_expr(conbin) token stream and the
    -- md5 of its literal multiset exact against the frozen
    -- slice 0002 segment under the same normalization chain
    -- as the definition hashes above, and no constraint
    -- anywhere in schema app carrying a _0031 name, so a
    -- matrix already widened, narrowed, left unvalidated or
    -- renamed, or a leftover replacement constraint from a
    -- partial earlier attempt, fails here instead of being
    -- dropped and renamed over.
    IF NOT EXISTS (
            SELECT 1 FROM pg_constraint AS con
            JOIN pg_class AS c ON c.oid = con.conrelid
            WHERE c.relnamespace = app_schema_oid
                AND c.relname = 'account_device_registries'
                AND con.conname
                    = 'ck_account_device_registries_last_operation_matrix'
                AND con.contype = 'c'
                AND con.convalidated
                AND NOT con.condeferrable
                AND NOT con.condeferred
                AND md5(btrim(regexp_replace(regexp_replace(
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
                    = '01c4d6ac1bedffc6201e3ddb96eb5b17'
                AND md5(coalesce((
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
                    = 'ed3b20c777d2d3bc4d996bff3e6864fb')
        OR EXISTS (
            SELECT 1 FROM pg_constraint
            WHERE connamespace = app_schema_oid
                AND conname LIKE '%\_0031' ESCAPE '\') THEN
        RAISE EXCEPTION 'duetvault device registry recovery revoke preflight failed';
    END IF;
    -- The committed-state shape, asserted, not merely stated
    -- in the header: under the reviewed chain no head row
    -- recording a recovery-key revoke can exist, because the
    -- old matrix rejected that reauth on every revoke at the
    -- head write, so such a row was planted past the matrix
    -- by a route outside the reviewed chain and is drift the
    -- widened matrix and validator must not silently adopt
    -- and re-judge; every other committed head shape the old
    -- matrix and validator admitted passes, and the widened
    -- matrix admits each of them unchanged.
    IF EXISTS (
            SELECT 1 FROM app.account_device_registries
            WHERE last_operation_kind = 'revoke'
                AND last_operation_reauth_method
                    = 'recovery_key') THEN
        RAISE EXCEPTION 'duetvault device registry recovery revoke preflight failed';
    END IF;
END
$$;

-- ---------------------------------------------------------------------
-- Replacement matrix constraint, added NOT VALID under a
-- _0031 name while the original still stands: a NOT VALID
-- check constraint is still enforced for every new write, and
-- the access exclusive lock the ALTER takes on the head table
-- is held to commit, so no concurrent writer observes an
-- intermediate constraint state and the intersection state is
-- never observable. The matrix is the frozen slice 0002 text
-- verbatim with the one revoke reauth hunk: recovery_key
-- beside vault_password and biometric_current_set only with
-- was_primary true and the target equal to the resulting
-- primary, the actor still present and distinct from the
-- target and was_primary still exactly target equals
-- resulting primary. The original is then dropped, the
-- replacement validated against every existing row (each of
-- which the old matrix admitted, so validation cannot fail
-- on a reviewed-chain row) and renamed to the canonical
-- name, in that order: no committed state ever carries an
-- unvalidated or doubly named matrix.
-- ---------------------------------------------------------------------
ALTER TABLE app.account_device_registries
    ADD CONSTRAINT ck_account_device_registries_last_operation_matrix_0031 CHECK (
        (
            last_operation_kind IS NULL
            AND generation = 1
            AND last_event_at = created_at
            AND last_operation_id IS NULL
            AND last_operation_recorded_at IS NULL
            AND last_operation_resulting_primary_device_id IS NULL
            AND last_operation_target_device_id IS NULL
            AND last_operation_from_device_id IS NULL
            AND last_operation_actor_device_id IS NULL
            AND last_operation_enrollment_method IS NULL
            AND last_operation_reauth_method IS NULL
            AND last_operation_transfer_path IS NULL
            AND last_operation_was_primary IS NULL
            AND last_operation_vault_snapshot_id IS NULL
        )
        OR (
            last_operation_kind IS NOT NULL
            AND generation >= 2
            AND last_operation_id IS NOT NULL
            AND last_operation_recorded_at IS NOT NULL
            AND last_operation_recorded_at = last_event_at
            AND last_operation_resulting_primary_device_id IS NOT NULL
            AND last_operation_resulting_primary_device_id
                = primary_device_id
            AND last_operation_target_device_id IS NOT NULL
            AND (
                (
                    last_operation_kind = 'enroll'
                    AND last_operation_enrollment_method IS NOT NULL
                    AND last_operation_from_device_id IS NULL
                    AND last_operation_reauth_method IS NULL
                    AND last_operation_transfer_path IS NULL
                    AND last_operation_was_primary IS NULL
                    AND last_operation_vault_snapshot_id IS NULL
                    AND last_operation_target_device_id
                        <> last_operation_resulting_primary_device_id
                    AND (
                        (
                            last_operation_enrollment_method
                                = 'trusted_device_approval'
                            AND last_operation_actor_device_id IS NOT NULL
                            AND last_operation_actor_device_id
                                <> last_operation_target_device_id
                        )
                        OR (
                            last_operation_enrollment_method
                                = 'recovery_key'
                            AND last_operation_actor_device_id IS NULL
                        )
                    )
                )
                OR (
                    last_operation_kind = 'revoke'
                    AND last_operation_actor_device_id IS NOT NULL
                    AND last_operation_actor_device_id
                        <> last_operation_target_device_id
                    AND last_operation_reauth_method IS NOT NULL
                    AND (
                        last_operation_reauth_method IN (
                            'vault_password',
                            'biometric_current_set'
                        )
                        OR (
                            last_operation_reauth_method
                                = 'recovery_key'
                            AND last_operation_was_primary IS TRUE
                            AND last_operation_target_device_id
                                = last_operation_resulting_primary_device_id
                        )
                    )
                    AND last_operation_was_primary IS NOT NULL
                    AND last_operation_was_primary = (
                        last_operation_target_device_id
                            = last_operation_resulting_primary_device_id
                    )
                    AND last_operation_from_device_id IS NULL
                    AND last_operation_enrollment_method IS NULL
                    AND last_operation_transfer_path IS NULL
                    AND last_operation_vault_snapshot_id IS NULL
                )
                OR (
                    last_operation_kind = 'promote'
                    AND last_operation_from_device_id IS NOT NULL
                    AND last_operation_from_device_id
                        <> last_operation_target_device_id
                    AND last_operation_target_device_id
                        = last_operation_resulting_primary_device_id
                    AND last_operation_transfer_path IS NOT NULL
                    AND last_operation_vault_snapshot_id IS NOT NULL
                    AND last_operation_enrollment_method IS NULL
                    AND last_operation_was_primary IS NULL
                    AND last_operation_reauth_method IS NOT NULL
                    AND (
                        (
                            last_operation_transfer_path
                                = 'direct_transfer'
                            AND last_operation_actor_device_id IS NOT NULL
                            AND last_operation_actor_device_id
                                = last_operation_from_device_id
                            AND last_operation_reauth_method IN (
                                'vault_password',
                                'biometric_current_set'
                            )
                        )
                        OR (
                            last_operation_transfer_path
                                = 'backup_restore'
                            AND last_operation_actor_device_id IS NULL
                            AND last_operation_reauth_method
                                = 'recovery_key'
                        )
                    )
                )
            )
        )
    ) NOT VALID;

ALTER TABLE app.account_device_registries
    DROP CONSTRAINT ck_account_device_registries_last_operation_matrix;

ALTER TABLE app.account_device_registries
    VALIDATE CONSTRAINT ck_account_device_registries_last_operation_matrix_0031;

ALTER TABLE app.account_device_registries
    RENAME CONSTRAINT ck_account_device_registries_last_operation_matrix_0031
    TO ck_account_device_registries_last_operation_matrix;

-- ---------------------------------------------------------------------
-- Deferred bundle validator, the slice 0026 body verbatim
-- with the one revoke reauth hunk: a revoke reauth of
-- recovery_key is admitted only with was_primary true and
-- the target equal to the primary pointer, beside
-- vault_password and biometric_current_set exactly as
-- before, and a null reauth still fails closed on its own
-- disjunct, so the negation never yields null and passes.
-- The actor demand (an active entry), the was_primary
-- equality, the consumed slot demand and every other branch
-- stand unchanged, so the deferred judgment admits exactly
-- the revoke shapes the widened matrix admits and no other
-- committed state changes admissibility. The constraint
-- triggers of slices 0002 and 0026 stand; no trigger is
-- created, dropped or retargeted here.
-- ---------------------------------------------------------------------
CREATE OR REPLACE FUNCTION app.validate_account_device_registry()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    head_primary uuid;
    head_generation bigint;
    head_created timestamptz;
    head_last_event timestamptz;
    head_operation_id uuid;
    head_kind text;
    head_recorded timestamptz;
    head_target uuid;
    head_from uuid;
    head_actor uuid;
    head_enrollment_method text;
    head_reauth_method text;
    head_transfer_path text;
    head_was_primary boolean;
    head_pending_id uuid;
    head_pending_candidate uuid;
    head_pending_status text;
    head_pending_created timestamptz;
    head_pending_terminal timestamptz;
    head_pending_cancelled_by uuid;
    entry_count bigint;
    active_count bigint;
    revoked_count bigint;
    ref_count bigint;
    primary_enrolled timestamptz;
    min_promotes bigint;
BEGIN
    SELECT primary_device_id, generation, created_at,
           last_event_at, last_operation_id, last_operation_kind,
           last_operation_recorded_at,
           last_operation_target_device_id,
           last_operation_from_device_id,
           last_operation_actor_device_id,
           last_operation_enrollment_method,
           last_operation_reauth_method,
           last_operation_transfer_path,
           last_operation_was_primary,
           pending_id, pending_candidate_device_id,
           pending_status, pending_created_at,
           pending_terminal_at, pending_cancelled_by_device_id
        INTO head_primary, head_generation, head_created,
             head_last_event, head_operation_id, head_kind,
             head_recorded,
             head_target, head_from, head_actor,
             head_enrollment_method, head_reauth_method,
             head_transfer_path,
             head_was_primary,
             head_pending_id, head_pending_candidate,
             head_pending_status, head_pending_created,
             head_pending_terminal, head_pending_cancelled_by
        FROM app.account_device_registries
        WHERE account_id = NEW.account_id;
    SELECT count(*),
           count(*) FILTER (WHERE status = 'active'),
           count(*) FILTER (WHERE status = 'revoked')
        INTO entry_count, active_count, revoked_count
        FROM app.account_devices
        WHERE account_id = NEW.account_id;
    SELECT count(*) INTO ref_count
        FROM app.account_pending_device_begin_refs
        WHERE account_id = NEW.account_id;
    SELECT enrolled_at INTO primary_enrolled
        FROM app.account_devices
        WHERE account_id = NEW.account_id
            AND device_id = head_primary;
    IF head_created IS NULL
        OR entry_count < 1
        OR primary_enrolled IS NULL
        OR active_count < 1
        OR active_count > 10
        OR entry_count > head_generation
        OR NOT EXISTS (
            SELECT 1 FROM app.account_devices
            WHERE account_id = NEW.account_id
                AND enrolled_at = head_created
        )
        OR EXISTS (
            SELECT 1 FROM app.account_devices
            WHERE account_id = NEW.account_id
                AND (enrolled_at < head_created
                    OR enrolled_at > head_last_event
                    OR revoked_at > head_last_event)
        )
        OR (head_kind IS NOT NULL
            AND NOT EXISTS (
                SELECT 1
                FROM app.account_operation_ledger_entries
                WHERE account_id = NEW.account_id
                    AND operation_id = head_operation_id
            ))
    THEN
        PERFORM app.guard_fail();
    END IF;
    -- Begin references against the slot: an empty slot has no
    -- reference (a begin always leaves its slot behind, only a
    -- later begin replaces it), a present slot is the latest
    -- reference by resulting generation begun at its creation,
    -- every reference sits inside the head lifetime at a
    -- generation the head has reached, begun instants never
    -- step backwards as generation grows, and every half-open
    -- rate window ending at a begun instant stays within the
    -- ceiling.
    IF (head_pending_status IS NULL AND ref_count <> 0)
        OR (head_pending_status IS NOT NULL
            AND NOT EXISTS (
                SELECT 1
                FROM app.account_pending_device_begin_refs
                WHERE account_id = NEW.account_id
                    AND pending_id = head_pending_id
                    AND begun_at = head_pending_created
                    AND resulting_generation = (
                        SELECT max(resulting_generation)
                        FROM app.account_pending_device_begin_refs
                        WHERE account_id = NEW.account_id
                    )
            ))
        OR EXISTS (
            SELECT 1
            FROM app.account_pending_device_begin_refs
            WHERE account_id = NEW.account_id
                AND (begun_at < head_created
                    OR begun_at > head_last_event
                    OR resulting_generation > head_generation)
        )
        OR EXISTS (
            SELECT 1
            FROM app.account_pending_device_begin_refs AS earlier
            JOIN app.account_pending_device_begin_refs AS later
                ON later.account_id = earlier.account_id
                AND later.resulting_generation
                    > earlier.resulting_generation
                AND later.begun_at < earlier.begun_at
            WHERE earlier.account_id = NEW.account_id
        )
        OR EXISTS (
            SELECT 1
            FROM app.account_pending_device_begin_refs AS anchor
            WHERE anchor.account_id = NEW.account_id
                AND (
                    (SELECT count(*)
                     FROM app.account_pending_device_begin_refs
                     WHERE account_id = NEW.account_id
                         AND begun_at
                             > anchor.begun_at
                                 - interval '3600 seconds'
                         AND begun_at <= anchor.begun_at) > 5
                    OR (SELECT count(*)
                        FROM app.account_pending_device_begin_refs
                        WHERE account_id = NEW.account_id
                            AND begun_at
                                > anchor.begun_at
                                    - interval '86400 seconds'
                            AND begun_at <= anchor.begun_at) > 10
                )
        )
    THEN
        PERFORM app.guard_fail();
    END IF;
    -- Slot consistency against the entries.
    IF head_pending_status IS NOT NULL AND (
        (head_pending_status IN ('pending', 'cancelled')
            AND (head_pending_candidate = head_primary
                OR EXISTS (
                    SELECT 1 FROM app.account_devices
                    WHERE account_id = NEW.account_id
                        AND device_id = head_pending_candidate
                )))
        OR (head_pending_status = 'consumed'
            AND (NOT EXISTS (
                    SELECT 1 FROM app.account_devices
                    WHERE account_id = NEW.account_id
                        AND device_id = head_pending_candidate
                        AND enrolled_at = head_pending_terminal
                )
                OR (EXISTS (
                        SELECT 1 FROM app.account_devices
                        WHERE account_id = NEW.account_id
                            AND device_id = head_pending_candidate
                            AND enrolled_at = head_created
                    )
                    AND (SELECT count(*)
                         FROM app.account_devices
                         WHERE account_id = NEW.account_id
                             AND enrolled_at = head_created) = 1)))
        OR EXISTS (
            SELECT 1 FROM app.account_devices
            WHERE account_id = NEW.account_id
                AND enrolled_at > head_pending_created
                AND NOT (head_pending_status = 'consumed'
                    AND device_id = head_pending_candidate)
        )
        OR (head_pending_status = 'cancelled'
            AND head_pending_cancelled_by
                <> head_pending_candidate
            AND NOT EXISTS (
                SELECT 1 FROM app.account_devices
                WHERE account_id = NEW.account_id
                    AND device_id = head_pending_cancelled_by
                    AND enrolled_at <= head_pending_terminal
                    AND (revoked_at IS NULL
                        OR revoked_at >= head_pending_terminal)
            ))
        OR (head_pending_status = 'cancelled'
            AND head_pending_cancelled_by
                <> head_pending_candidate
            AND head_kind IS NOT NULL
            AND (head_pending_terminal > head_recorded
                OR (head_pending_terminal = head_recorded
                    AND head_kind = 'enroll'))
            AND NOT EXISTS (
                SELECT 1 FROM app.account_devices
                WHERE account_id = NEW.account_id
                    AND device_id = head_primary
                    AND status = 'active'
            ))
        OR (head_pending_status = 'cancelled'
            AND head_pending_cancelled_by
                <> head_pending_candidate
            AND head_kind IS NOT NULL
            AND (head_pending_terminal > head_recorded
                OR (head_pending_terminal = head_recorded
                    AND head_kind = 'enroll'))
            AND head_pending_cancelled_by <> head_primary)
    ) THEN
        PERFORM app.guard_fail();
    END IF;
    -- Generation floor: generation minus entry count is the
    -- number of recorded non-enroll transitions, which must
    -- cover every revoked entry, the minimum promotes, every
    -- begin reference and the current cancel when the slot is
    -- cancelled.
    min_promotes := 0;
    IF head_kind = 'promote' OR primary_enrolled > head_created THEN
        min_promotes := 1;
    END IF;
    IF head_generation - entry_count
            < revoked_count + min_promotes + ref_count
                + CASE WHEN head_pending_status = 'cancelled'
                    THEN 1 ELSE 0 END
    THEN
        PERFORM app.guard_fail();
    END IF;
    IF head_kind IS NULL THEN
        IF head_generation = 1 THEN
            -- Genesis committed state, as slice 0002, with the
            -- slot empty and no begin reference.
            IF head_reauth_method IS NOT NULL
                OR entry_count <> 1
                OR active_count <> 1
                OR head_last_event <> head_created
                OR primary_enrolled <> head_created
                OR head_pending_status IS NOT NULL
                OR ref_count <> 0
                OR NOT EXISTS (
                    SELECT 1 FROM app.account_devices
                    WHERE account_id = NEW.account_id
                        AND device_id = head_primary
                        AND status = 'active'
                        AND enrolled_at = head_created
                )
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSE
            -- Begin and cancel only: still the single genesis
            -- entry, a pending or cancelled slot (a consumed
            -- slot is an enrollment and records an operation),
            -- and the generation exactly one plus the begins
            -- plus the cancels, the cancels between the current
            -- cancel and every begin except a still pending
            -- slot's own.
            IF entry_count <> 1
                OR active_count <> 1
                OR primary_enrolled <> head_created
                OR head_pending_status IS NULL
                OR head_pending_status = 'consumed'
                OR ref_count < 1
                OR head_generation - 1 - ref_count < 0
                OR head_generation - 1 - ref_count > ref_count
                OR (head_pending_status = 'pending'
                    AND head_generation - 1 - ref_count
                        > ref_count - 1)
                OR (head_pending_status = 'cancelled'
                    AND head_generation - 1 - ref_count < 1)
                OR head_last_event <> COALESCE(
                    head_pending_terminal, head_pending_created)
            THEN
                PERFORM app.guard_fail();
            END IF;
        END IF;
    ELSIF head_kind = 'enroll' THEN
        IF (NOT EXISTS (
                SELECT 1 FROM app.account_devices
                WHERE account_id = NEW.account_id
                    AND device_id = head_target
                    AND status = 'active'
                    AND enrolled_at = head_recorded
            ))
            OR head_target = head_primary
            OR head_reauth_method IS NOT NULL
            OR (head_enrollment_method = 'trusted_device_approval'
                AND NOT EXISTS (
                    SELECT 1 FROM app.account_devices
                    WHERE account_id = NEW.account_id
                        AND device_id = head_actor
                        AND status = 'active'
                ))
            OR (head_enrollment_method = 'recovery_key'
                AND head_actor IS NOT NULL)
            -- Slot beside a recorded enrollment: empty only as
            -- the legacy pre-slice state, consumed only as the
            -- exact slot of this enrollment, pending or
            -- cancelled only begun at or after the recorded
            -- instant (a later begin replacing the consumed
            -- slot, the same second included).
            OR (head_pending_status = 'consumed'
                AND (head_pending_candidate <> head_target
                    OR head_pending_terminal <> head_recorded))
            OR (head_pending_status IN ('pending', 'cancelled')
                AND head_pending_created < head_recorded)
        THEN
            PERFORM app.guard_fail();
        END IF;
    ELSIF head_kind = 'revoke' THEN
        IF (NOT EXISTS (
                SELECT 1 FROM app.account_devices
                WHERE account_id = NEW.account_id
                    AND device_id = head_target
                    AND status = 'revoked'
                    AND revoked_at = head_recorded
            ))
            OR NOT EXISTS (
                SELECT 1 FROM app.account_devices
                WHERE account_id = NEW.account_id
                    AND device_id = head_actor
                    AND status = 'active'
            )
            OR head_was_primary
                IS DISTINCT FROM (head_target = head_primary)
            OR head_reauth_method IS NULL
            OR NOT (
                head_reauth_method IN (
                    'vault_password', 'biometric_current_set'
                )
                OR (
                    head_reauth_method = 'recovery_key'
                    AND head_was_primary IS TRUE
                    AND head_target = head_primary
                )
            )
            -- A consumed slot beside a later recorded operation
            -- was consumed by an enrollment no later than it.
            OR (head_pending_status = 'consumed'
                AND head_pending_terminal > head_recorded)
        THEN
            PERFORM app.guard_fail();
        END IF;
    ELSE
        IF head_target <> head_primary
            OR NOT EXISTS (
                SELECT 1 FROM app.account_devices
                WHERE account_id = NEW.account_id
                    AND device_id = head_target
                    AND status = 'active'
            )
            OR NOT EXISTS (
                SELECT 1 FROM app.account_devices
                WHERE account_id = NEW.account_id
                    AND device_id = head_from
            )
            OR (head_transfer_path = 'direct_transfer'
                AND (head_actor IS DISTINCT FROM head_from
                    OR head_reauth_method IS NULL
                    OR head_reauth_method NOT IN (
                        'vault_password', 'biometric_current_set'
                    )))
            OR (head_transfer_path = 'backup_restore'
                AND (head_actor IS NOT NULL
                    OR head_reauth_method
                        IS DISTINCT FROM 'recovery_key'
                    OR NOT EXISTS (
                        SELECT 1 FROM app.account_devices
                        WHERE account_id = NEW.account_id
                            AND device_id = head_from
                            AND status = 'revoked'
                    )))
            OR (head_pending_status = 'consumed'
                AND head_pending_terminal > head_recorded)
        THEN
            PERFORM app.guard_fail();
        END IF;
    END IF;
    RETURN NULL;
END;
$$;

-- ACL: the slice 0019 and 0026 grants on the head, the
-- entries and the ledger entries stand unchanged and nothing
-- is granted again; PUBLIC is revoked again on the replaced
-- validator, so no auto-grant a drifted default-privilege
-- row could have applied at CREATE OR REPLACE time survives
-- on it. The worker role ends granted nothing.
REVOKE ALL ON FUNCTION app.validate_account_device_registry()
    FROM PUBLIC;

COMMIT;
