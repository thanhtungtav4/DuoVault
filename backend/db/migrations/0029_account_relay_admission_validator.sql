-- DuetVault account relay admission validator repair,
-- slice 0029.
-- DRAFT / NHAP: NOT APPLIED, NOT PARSER-VERIFIED.
-- Chua ap dung vao bat ky co so du lieu nao, chua duoc kiem chung
-- bang trinh phan tich cu phap cua PostgreSQL 17, va khong phai
-- bang chung cho bat ky cong kiem soat nao (khong tick gate, khong
-- nang AC, khong khoa crypto).
-- Target dialect: PostgreSQL 17, plain SQL only. This is the
-- tenth append-after-grants slice and a function-replace
-- repair slice: it runs only after bootstrap 0000 and
-- migrations 0001..0028, applied only by the future G1
-- migration executor in the same single pinned session that
-- ran the chain (connected as duetvault_migrator with SET
-- ROLE duetvault_owner already issued, search_path pinned
-- to '', advisory lock held, session_replication_role at
-- its 'origin' default, files sent byte-identical with the
-- runner equivalent of ON_ERROR_STOP). Earlier slices are
-- immutable: this slice edits none of their files, in
-- particular not slice 0024, whose validator it replaces,
-- and not the slice 0028 audit pins, and it asserts neither
-- the 0019 inventory nor its grant matrix again. It carries
-- its own fail-closed preflight (the exact session and
-- roles, the exact 29 applied rows
-- 1:0001_foundation.sql through
-- 29:0029_account_relay_admission_validator.sql including
-- this file's own row, which the executor inserts in the
-- same transaction before sending the file, schemas app and
-- migration owned by the owner with the exact schema app
-- ACL, the exact default-privilege rows slice 0019 left for
-- the four roles as slices 0026 and 0027 pinned them,
-- guard_fail and the validator this slice replaces by full
-- pg_proc profile, exact proacl and return type and body
-- digest, with no same-name overload of either, and the
-- three slice 0024 constraint triggers by name, table,
-- tgtype, deferrable and initially deferred flags, enabled
-- state, target function, tgqual IS NULL, empty tgattr and
-- no arguments -- so a planted or drifted validator body,
-- guard_fail included, a widened function or schema ACL, a
-- default-privileges plant or a disabled, retargeted or
-- reshaped constraint trigger fails here instead of being
-- replaced over or silently widened). Running the chain by
-- hand (for example in psql) is not a valid path: without
-- executor-created state this file fails its preflight on
-- purpose.
-- Why this slice exists: the slice 0024 validator carries
-- its two pairing disjuncts inside the main IF OR-chain,
-- and both reference NEW.transfer_id. The validator is one
-- function behind three constraint triggers, and the head
-- table account_relay_admission_ledgers has no transfer_id
-- column, so when the queued head snapshot fires at commit
-- the chain reaches a disjunct that reads a field the head
-- row does not carry and the commit errors instead of
-- judging the bundle. Every admission bundle queues a head
-- snapshot (genesis or the head CAS, and the release CAS
-- likewise), so no relay admission bundle can commit under
-- the slice 0024 body: genesis alone, generation 1 with
-- both axes null and no record or meter yet, already
-- errors at commit. Slice 0024 is immutable and already in
-- the chain, so the repair is this appended slice replacing
-- the one function body and nothing else.
-- The fix moves exactly those two disjuncts out of the main
-- OR-chain into a nested branch after the main IF and
-- before the holder check: a queued admission record
-- demands its meter and a queued meter demands its record,
-- each branch entered only for the table whose row carries
-- transfer_id, and a queued head snapshot demands neither
-- pairing, the meter and record counts in the main chain
-- still judging it. Every other line of the validator is
-- the slice 0024 body verbatim: the generation equation,
-- the last observed instant, the slot holder counts and
-- the holder-is-latest check are unchanged, so no committed
-- state the domain rejects becomes admissible and none it
-- admits becomes rejected; only the spurious field error
-- on the head snapshot goes away.
-- No backfill: this slice writes no row and repairs no
-- data, and there is nothing to repair, because under the
-- reviewed chain the three slice 0024 tables are
-- necessarily empty -- no bundle writing a head, record or
-- meter row could ever have committed past the queued head
-- snapshot, so no committed admission state exists for the
-- replaced body to re-judge. Rows planted past the guards
-- by a route outside the reviewed chain are drift, not a
-- backfill obligation of this slice.
-- Residual, stated plainly: this slice is a draft, not
-- applied and not yet proven on a real PostgreSQL 17
-- instance; the disposable PG17 fixture (the preflight
-- plants and the genesis regression row plant) is what
-- will prove or refute the repair, and until that fixture
-- runs green this slice must not be described as closing
-- the defect. Drift elsewhere in the earlier inventory or
-- grant matrix after those slices ran is not re-asserted
-- here beyond the pins above: it rests on the reviewed
-- chain, the executor state assert and operations, as
-- recorded in the design note.
-- State guards (end of file) enforce, in the database
-- itself:
-- RV-B1 the fail-closed preflight above (exact executor
-- session and roles, sole migrator-in-owner membership,
-- empty search_path pinned for all four roles, no
-- parameter ACL entry for them or PUBLIC, the exact 29
-- applied rows including this file's own, schema app and
-- migration ownership with the exact schema app ACL, the
-- exact slice 0019 default-privilege rows, guard_fail and
-- the replaced validator by full pg_proc profile and body
-- digest with no overload, and the three constraint
-- triggers by their exact profile);
-- RV-B2 the pairing checks as a nested branch keyed on the
-- trigger table, entered only where the queued row carries
-- transfer_id, so the head snapshot is judged by the main
-- chain and the holder check alone and never reads a field
-- its row does not carry;
-- RV-B3 the rest of the slice 0024 validator verbatim
-- (generation equation, last observed instant, slot holder
-- counts, meter count equal to record count, holder is the
-- open store and forward record and the latest of its
-- channel, the release staying the caller's obligation in
-- the terminal transaction, genesis staying the caller's
-- obligation);
-- RV-B4 the append-after-grants shape (the validator
-- CREATE OR REPLACE as its slice 0024 body with the
-- pairing branch nested, PUBLIC revoked again on it, no
-- new table, column, constraint, index, trigger, function
-- or grant, the worker role granted nothing, the slice
-- 0019 and 0024 ACL standing unchanged), checked
-- statically by inventory, hash, marker and mutation
-- fixtures.
-- Whether a grant or pairing assertion is genuine, the
-- account, restriction and trust snapshot, audit and
-- notification effects and recipients, and the relay data
-- plane itself are the caller's side; see design note.

BEGIN;

-- ---------------------------------------------------------------------
-- Preflight, fail-closed, in the append-after-grants shape: the
-- exact executor session and roles of slice 0019, the exact 29
-- applied rows including this file's own row, schemas app and
-- migration owned by the owner with the exact schema app ACL,
-- the exact default-privilege rows slice 0019 left for the
-- four roles, guard_fail and the validator this slice
-- replaces by full pg_proc profile, exact proacl and return
-- type and body digest with no same-name overload, and the
-- three slice 0024 constraint triggers by exact profile.
-- Drift elsewhere in the earlier inventory or grant matrix
-- after those slices ran is not re-asserted here: it rests on
-- the reviewed chain, the executor state assert and
-- operations, as recorded in the design note. The one
-- generic preflight error carries no detail.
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
        RAISE EXCEPTION 'duetvault account relay admission validator preflight failed';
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
        RAISE EXCEPTION 'duetvault account relay admission validator preflight failed';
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
        RAISE EXCEPTION 'duetvault account relay admission validator preflight failed';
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
        RAISE EXCEPTION 'duetvault account relay admission validator preflight failed';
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
        RAISE EXCEPTION 'duetvault account relay admission validator preflight failed';
    END IF;
    -- Schemas app and migration belong to the owner, the state
    -- table belongs to the owner, and the applied rows are
    -- exactly the 29 version and name pairs of the chain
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
            FROM migration.applied_migrations) <> 29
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
                '29:0029_account_relay_admission_validator.sql'] THEN
        RAISE EXCEPTION 'duetvault account relay admission validator preflight failed';
    END IF;
    -- guard_fail and the validator this slice replaces exist
    -- with their exact frozen attributes and body digests and
    -- no PUBLIC privilege (their exact proacl and return
    -- types are pinned with the ACL block below), and neither
    -- name carries an overload in schema app: exactly the two
    -- pinned pg_proc rows stand under the two names, so a
    -- planted or drifted validator body, guard_fail included,
    -- or a same-name function with arguments standing beside
    -- the zero-argument original fails here instead of being
    -- replaced over or left unexamined. The validator digest
    -- is the slice 0024 body exactly as that slice created
    -- it, pairing disjuncts and all: a database where the
    -- body was already repaired, or drifted any other way,
    -- is not the chain this slice appends to.
    IF (SELECT count(*) FROM pg_proc
            WHERE pronamespace = app_schema_oid
                AND proname IN ('guard_fail',
                    'validate_account_relay_admissions')) <> 2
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
                AND proname = 'validate_account_relay_admissions'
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
                AND md5(prosrc) = '071289d00263f4161c2350c42e981db0'
                AND proacl IS NOT NULL
                AND NOT EXISTS (
                    SELECT 1
                    FROM aclexplode(
                        nullif(proacl, '{}'::aclitem[])) AS a
                    WHERE a.grantee = 0))
    THEN
        RAISE EXCEPTION 'duetvault account relay admission validator preflight failed';
    END IF;
    -- Exact ACLs, not merely no PUBLIC entry: the nspacl of
    -- schema app (owner CREATE and USAGE, app and worker
    -- USAGE only), the proacl of guard_fail (owner, app and
    -- worker EXECUTE, the one direct-call helper slice 0019
    -- grants) and of the replaced validator (owner EXECUTE
    -- only, as slice 0024 left it), and the schema-qualified
    -- return type of both functions, so a same-named function
    -- returning a type from another schema cannot stand in
    -- for the validator this slice replaces.
    IF (SELECT array_agg(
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
                    'validate_account_relay_admissions'))
            IS DISTINCT FROM ARRAY[
                'guard_fail:duetvault_app:EXECUTE:false:duetvault_owner',
                'guard_fail:duetvault_owner:EXECUTE:false:duetvault_owner',
                'guard_fail:duetvault_worker:EXECUTE:false:duetvault_owner',
                'validate_account_relay_admissions:duetvault_owner:EXECUTE:false:duetvault_owner']
        OR (SELECT array_agg(
                p.proname || ':' || tn.nspname || '.' || t.typname
                ORDER BY p.proname COLLATE "C")
            FROM pg_proc AS p
            JOIN pg_type AS t ON t.oid = p.prorettype
            JOIN pg_namespace AS tn ON tn.oid = t.typnamespace
            WHERE p.pronamespace = app_schema_oid
                AND p.proname IN ('guard_fail',
                    'validate_account_relay_admissions'))
            IS DISTINCT FROM ARRAY[
                'guard_fail:pg_catalog.void',
                'validate_account_relay_admissions:pg_catalog.trigger'] THEN
        RAISE EXCEPTION 'duetvault account relay admission validator preflight failed';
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
        RAISE EXCEPTION 'duetvault account relay admission validator preflight failed';
    END IF;
    -- The three slice 0024 constraint triggers by exact
    -- profile: name and table, the validator as target
    -- function in schema app, tgtype (21 for the head and
    -- meter AFTER INSERT OR UPDATE triggers, 5 for the
    -- record AFTER INSERT trigger), enabled in origin mode,
    -- tgqual IS NULL so no WHEN clause narrows a snapshot,
    -- tgattr empty so no UPDATE OF column list does, no
    -- trigger arguments, deferrable and initially deferred
    -- so every snapshot is still judged at commit, bound to
    -- a constraint and carrying no parent trigger. The
    -- array renders exactly the three rows: a disabled,
    -- dropped, renamed, retargeted or reshaped trigger, or
    -- a fourth trigger reusing one of the three names on
    -- another table, drops out of or adds to the array and
    -- fails here, where a name-only pin would pass.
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
                    || ':' || (tg.tgconstraint <> '0'::oid)
                    || ':' || (tg.tgparentid = '0'::oid)
                ORDER BY c.relname COLLATE "C",
                    tg.tgname COLLATE "C")
            FROM pg_trigger AS tg
            JOIN pg_class AS c ON c.oid = tg.tgrelid
            JOIN pg_proc AS p ON p.oid = tg.tgfoid
            JOIN pg_namespace AS fn ON fn.oid = p.pronamespace
            WHERE c.relnamespace = app_schema_oid
                AND c.relkind = 'r'
                AND NOT tg.tgisinternal
                AND tg.tgname IN (
                    'trg_account_relay_admission_ledgers_valid',
                    'trg_account_relay_admissions_valid',
                    'trg_account_relay_admission_meters_valid'))
            IS DISTINCT FROM ARRAY[
                'account_relay_admission_ledgers:trg_account_relay_admission_ledgers_valid:app.validate_account_relay_admissions:21:O:true:true:0:true:true:true:true',
                'account_relay_admission_meters:trg_account_relay_admission_meters_valid:app.validate_account_relay_admissions:21:O:true:true:0:true:true:true:true',
                'account_relay_admissions:trg_account_relay_admissions_valid:app.validate_account_relay_admissions:5:O:true:true:0:true:true:true:true'] THEN
        RAISE EXCEPTION 'duetvault account relay admission validator preflight failed';
    END IF;
END
$$;

-- The deferred commit validator runs at commit, after the
-- whole bundle, on all three tables. Every queued snapshot is
-- judged against the commit state of its account, never against
-- the snapshot alone: the head generation is exactly one plus
-- the admission record count plus the store and forward records
-- whose transfer phase is completed, cancelled, expired,
-- invalidated or failed, because genesis, each admission and
-- each release advance the generation exactly once and nothing
-- else may; the last observed instant is at or after the latest
-- admitted instant and present exactly when a record exists;
-- the slot holder is exactly the one open store and forward
-- record, the latest of its channel, and a free slot means no
-- open store and forward record remains; the meter count equals
-- the record count. A queued record additionally demands its
-- own meter and a queued meter its own record, so omitting the
-- head CAS or the meter cannot commit once a snapshot of one
-- of the three tables is queued; those two pairing checks sit
-- in a nested branch keyed on the trigger table, after the
-- main chain, because the head row carries no transfer_id for
-- the chain to read -- as slice 0024 wrote them inside the
-- main OR-chain, the queued head snapshot errored at commit
-- on that missing field and no bundle could commit, which is
-- the defect this slice repairs and the only change it makes
-- to the body. The release is different:
-- ending the holding transfer writes the slice 0023 table
-- alone and queues no snapshot here, so this validator does
-- not demand the release at that commit and a forgotten
-- release commits with the slot still held. The release in
-- the same transaction as the terminal transition is the
-- caller's obligation; the equation above then judges the
-- next write to one of the three tables, which cannot commit
-- until the release has advanced the generation, and the
-- stuck holder blocks the next store and forward admission
-- in the record guard meanwhile. An intermediate head
-- snapshot of a bundle that admits and releases in one
-- transaction is judged by the state the bundle commits,
-- not by its own generation. The
-- caller must never force these constraint triggers immediate
-- (SET CONSTRAINTS) and then mutate the three tables in the same
-- transaction: the bundle is judged when the trigger runs, and
-- a later mutation in that transaction is re-judged only at the
-- next write to one of the three tables. This validator alone
-- is not the whole of domain rehydrate: the admission history
-- is ensured by the guards at write time and is not rescanned
-- here, so validator plus guards plus the CHECK matrices
-- together mirror the committed state. The triggers sit on the
-- three slice tables only, so an account with no head row is
-- invisible here: the genesis row is the caller's obligation,
-- and its absence is unknown, never a zero admission state.
CREATE OR REPLACE FUNCTION app.validate_account_relay_admissions()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    head_row app.account_relay_admission_ledgers%ROWTYPE;
    record_count bigint;
    meter_count bigint;
    store_forward_ended_count bigint;
    store_forward_open_count bigint;
    latest_admitted_at timestamptz;
    holder_admitted_at timestamptz;
BEGIN
    SELECT * INTO head_row
    FROM app.account_relay_admission_ledgers
    WHERE account_id = NEW.account_id;
    SELECT count(*) INTO record_count
    FROM app.account_relay_admissions
    WHERE account_id = NEW.account_id;
    SELECT count(*) INTO meter_count
    FROM app.account_relay_admission_meters
    WHERE account_id = NEW.account_id;
    SELECT count(*) INTO store_forward_ended_count
    FROM app.account_relay_admissions AS a
    JOIN app.account_vault_transfers AS t
        ON t.account_id = a.account_id
        AND t.transfer_id = a.transfer_id
    WHERE a.account_id = NEW.account_id
        AND t.channel = 'store_and_forward'
        AND t.phase IN (
            'completed', 'cancelled', 'expired',
            'invalidated', 'failed');
    SELECT count(*) INTO store_forward_open_count
    FROM app.account_relay_admissions AS a
    JOIN app.account_vault_transfers AS t
        ON t.account_id = a.account_id
        AND t.transfer_id = a.transfer_id
    WHERE a.account_id = NEW.account_id
        AND t.channel = 'store_and_forward'
        AND t.phase NOT IN (
            'completed', 'cancelled', 'expired',
            'invalidated', 'failed');
    SELECT max(admitted_at) INTO latest_admitted_at
    FROM app.account_relay_admissions
    WHERE account_id = NEW.account_id;
    IF head_row.account_id IS NULL
        OR head_row.generation
            <> 1 + record_count + store_forward_ended_count
        OR meter_count <> record_count
        OR (record_count > 0
            AND (head_row.last_observed_at IS NULL
                OR head_row.last_observed_at
                    < latest_admitted_at))
        OR (record_count = 0
            AND head_row.last_observed_at IS NOT NULL)
        OR (head_row.active_store_forward_transfer_id IS NULL
            AND store_forward_open_count <> 0)
        OR (head_row.active_store_forward_transfer_id
                IS NOT NULL
            AND store_forward_open_count <> 1)
    THEN
        PERFORM app.guard_fail();
    END IF;
    -- The pairing checks, nested by trigger table: only a
    -- queued record or meter row carries transfer_id, so
    -- only those branches may read it. A queued head
    -- snapshot enters neither branch and is judged by the
    -- main chain above (meter count equal to record count
    -- included) and the holder check below.
    IF TG_TABLE_NAME = 'account_relay_admissions' THEN
        IF NOT EXISTS (
                SELECT 1
                FROM app.account_relay_admission_meters
                WHERE account_id = NEW.account_id
                    AND transfer_id = NEW.transfer_id)
        THEN
            PERFORM app.guard_fail();
        END IF;
    ELSIF TG_TABLE_NAME = 'account_relay_admission_meters' THEN
        IF NOT EXISTS (
                SELECT 1
                FROM app.account_relay_admissions
                WHERE account_id = NEW.account_id
                    AND transfer_id = NEW.transfer_id)
        THEN
            PERFORM app.guard_fail();
        END IF;
    END IF;
    -- The holder is the open store and forward record itself
    -- and the latest of its channel: a holder naming an ended
    -- or realtime record, or an older store and forward record
    -- behind a newer one, is a history the slot discipline
    -- cannot have produced.
    IF head_row.active_store_forward_transfer_id IS NOT NULL
    THEN
        SELECT a.admitted_at INTO holder_admitted_at
        FROM app.account_relay_admissions AS a
        JOIN app.account_vault_transfers AS t
            ON t.account_id = a.account_id
            AND t.transfer_id = a.transfer_id
        WHERE a.account_id = NEW.account_id
            AND a.transfer_id
                = head_row.active_store_forward_transfer_id
            AND t.channel = 'store_and_forward'
            AND t.phase NOT IN (
                'completed', 'cancelled', 'expired',
                'invalidated', 'failed');
        IF holder_admitted_at IS NULL
            OR EXISTS (
                SELECT 1
                FROM app.account_relay_admissions AS a
                JOIN app.account_vault_transfers AS t
                    ON t.account_id = a.account_id
                    AND t.transfer_id = a.transfer_id
                WHERE a.account_id = NEW.account_id
                    AND t.channel = 'store_and_forward'
                    AND a.admitted_at > holder_admitted_at)
        THEN
            PERFORM app.guard_fail();
        END IF;
    END IF;
    RETURN NULL;
END;
$$;

-- ---------------------------------------------------------------------
-- Append-after-grants ACL for the replaced validator. CREATE
-- OR REPLACE keeps the existing owner and ACL, and slice 0024
-- already revoked PUBLIC on this function; the revoke below
-- restates that explicitly for the replaced body, exactly as
-- slices 0025 and 0027 restated it on their replaced guards.
-- Nothing is granted: guard and validator functions run as
-- triggers and need no EXECUTE grant for the invoking role,
-- the worker role receives nothing, and the slice 0019 and
-- 0024 table grants stand unchanged. No TRUNCATE, REFERENCES,
-- TRIGGER, MAINTAIN, CREATE or GRANT OPTION anywhere in this
-- block.
-- ---------------------------------------------------------------------
REVOKE ALL ON FUNCTION app.validate_account_relay_admissions() FROM PUBLIC;

COMMIT;
