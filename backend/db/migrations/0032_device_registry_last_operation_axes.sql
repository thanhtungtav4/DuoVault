-- DuetVault device registry last operation axes, slice 0032.
-- DRAFT / NHAP: NOT APPLIED, NOT PARSER-VERIFIED.
-- Chua ap dung vao bat ky co so du lieu nao, chua duoc kiem chung
-- bang trinh phan tich cu phap cua PostgreSQL 17, va khong phai
-- bang chung cho bat ky cong kiem soat nao (khong tick gate, khong
-- nang AC, khong khoa crypto).
-- Target dialect: PostgreSQL 17, plain SQL only. This is the
-- thirteenth append-after-grants slice and an ALTER plus
-- function-replace slice: it runs only after bootstrap 0000 and
-- migrations 0001..0031, applied only by the future G1
-- migration executor in the same single pinned session that
-- ran the chain (connected as duetvault_migrator with SET
-- ROLE duetvault_owner already issued, search_path pinned
-- to '', advisory lock held, session_replication_role at
-- its 'origin' default, files sent byte-identical with the
-- runner equivalent of ON_ERROR_STOP). Earlier slices are
-- immutable: this slice edits none of their files, in
-- particular not slice 0002, whose last-operation matrix it
-- replaces again, not slice 0026, whose head guard it
-- replaces, not slice 0031, whose matrix and validator it
-- replaces, not the slice 0028 audit pins and not the slice
-- 0029 and 0030 validator repairs, and it asserts neither
-- the 0019 inventory nor its grant matrix again. It carries
-- its own fail-closed preflight (the exact session and
-- roles, the advisory lock held by this session, the exact
-- 32 applied rows 1:0001_foundation.sql through
-- 32:0032_device_registry_last_operation_axes.sql including
-- this file's own row, which the executor inserts in the
-- same transaction before sending the file, schemas app and
-- migration owned by the owner with the exact schema app
-- and schema migration ACLs and the exact state table ACL,
-- the exact default-privilege rows slice 0019 left for the
-- four roles as slices 0026 and 0027 pinned them,
-- guard_fail, the head guard body of slice 0026, the entry
-- guard of slice 0026 and the validator body of slice 0031
-- by full pg_proc profile, exact proacl and return type and
-- body digest, with no same-name overload of any of them,
-- the three target tables account_device_registries,
-- account_devices and account_operation_ledger_entries by
-- exact relacl, row and array type ACL, columns (the head
-- exact at 27 columns and 12 check constraints), constraint,
-- index, user-trigger, internal RI trigger and column
-- definition hashes, no row-security policy, rewrite rule,
-- inheritance link or publication membership over them, all
-- seven of their user triggers by exact profile including
-- constraint identity and no transition tables, the old
-- last-operation matrix constraint validated with its
-- definition hash exact against the frozen slice 0031 text
-- and no _0032 constraint standing anywhere in schema app,
-- the exact schema app object inventories of slice 0028 as
-- slices 0029 and 0030 pinned them again, no extra object
-- in schema migration or public, no event trigger at all,
-- no committed head row with no recorded operation past
-- genesis, no backup-restore promote recording a
-- vault-password reauth and no trusted enrollment whose
-- actor is not the resulting primary, the first two of
-- which the old matrix could never have admitted and the
-- third of which the domain could never have recorded
-- -- so a planted or drifted guard
-- or validator body, guard_fail included, a disabled guard
-- trigger, a widened table, column, function, type, schema
-- or state ACL, a default-privileges plant, a reshaped
-- table, constraint or trigger, a leftover _0032
-- constraint, an extra object or any impossible head
-- row fails here instead of being replaced over, adopted or
-- silently widened). Running the chain by hand (for example
-- in psql) is not a valid path: without executor-created
-- state this file fails its preflight on purpose.
-- Why this slice exists: the domain fingerprint of the last
-- recorded operation carries axes the head never stored --
-- the consumed pending identifier, its fingerprint and
-- platform digests and digest version and the reauth method
-- of an enrollment, and the snapshot sequence, begin and
-- complete operation identifiers, manifest digest, restore
-- completion instant and freshness axes of a backup-restore
-- promote -- so a normal trusted enrollment, a recovery
-- enrollment after its consumed slot is replaced and every
-- backup-restore promote cannot be rehydrated exact from
-- the head, and the old matrix also admitted the null kind
-- at generation 1 alone, so the first pending begin on a
-- genesis head (generation 2, no recorded operation, a
-- pending slot) fails the matrix CHECK before the begin
-- reference is even written; its recorded instant also
-- stands equal to the last event, so a pending begin or
-- cancel after a recorded operation in a later second,
-- which keeps every recorded axis exact and moves only
-- the last event to the pending instant, fails the same
-- CHECK, although the domain last event is the later of
-- the recorded instant and the pending event instant;
-- and a legacy or grandfather trusted enrollment whose
-- actor is a secondary device slips past the old matrix
-- and validator, although the domain approver is the
-- resulting primary exactly. Slices 0002, 0026 and 0031 are
-- immutable and already in the chain, so the repair is this
-- appended slice: twelve nullable axis columns with no
-- default, the matrix replaced with the grandfather and
-- full-axis shapes beside the fixed null kind, two new
-- constraints for the axis identifiers and the whole-second
-- restore instant, the head guard replaced so a recorded
-- enrollment stores the exact consumed slot axes and a
-- backup-restore promote stores a restore completion no
-- earlier than the source revocation, and the validator
-- replaced so the deferred bundle judgment admits exactly
-- the shapes the matrix admits, legacy-provable enrollments
-- carrying no axes at all, the recorded instant no later
-- than the last event with the validator judging the last
-- event exact as the later of the recorded and pending
-- event instants on every recorded branch, and a trusted
-- enrollment actor the resulting primary on the legacy,
-- grandfather and full-axis branches alike.
-- Grandfather shapes are the pre-axes heads exactly: an
-- enrollment with every axis null, no reauth and a
-- trusted actor the resulting primary, a
-- backup-restore promote with every axis null and the
-- recovery key, and they stay admissible as committed
-- state; they are never a shape a new recorded operation
-- can take, because the guard demands the exact consumed
-- slot axes of an enrollment and a restore completion
-- instant of a backup-restore promote, and a partial axis
-- set is rejected on every branch of the matrix, the guard
-- protocol and the validator alike.
-- No backfill: this slice writes no row and repairs no
-- data, and there is nothing to repair, because the twelve
-- columns arrive null on every existing head, which is
-- exactly the grandfather shape the widened matrix admits
-- for every committed head the old matrix admitted with a
-- domain-feasible trusted actor, and the three impossible
-- shapes above are asserted absent in the preflight, not
-- merely stated here: a head row with no recorded
-- operation past genesis, a backup-restore promote
-- recording a vault-password reauth, or a trusted
-- enrollment actor apart from the resulting primary,
-- planted past the old matrix or, for the actor shape,
-- recorded through it by a secondary approver the domain
-- never admits, is drift and fails this slice closed,
-- not a backfill obligation of it.
-- Residual, stated plainly: this slice is a draft, not
-- applied and not yet proven on a real PostgreSQL 17
-- instance; the disposable PG17 fixture (the preflight
-- plants, the trusted secondary-actor head among them,
-- the grandfather seed standing before this slice
-- applies, and after the clean apply the first begin on a
-- genesis head, the full-axis trusted and recovery
-- enrollments, the full-axis backup-restore promote, a
-- begin transition on the grandfather head, a begin
-- after a full-axis enrollment in a later second and a
-- cancel after that enrollment in a later second still,
-- and the partial-axis, wrong-actor, wrong-reauth,
-- stale-restore and freshness rejections) is what will
-- prove or refute the repair, and until that fixture
-- runs green this slice
-- must not be described as closing the defects. Drift
-- elsewhere in the earlier inventory or grant matrix
-- after those slices ran is not re-asserted here beyond
-- the pins above: it rests on the reviewed chain, the
-- executor state assert and operations, as recorded in
-- the design note.
-- State guards (end of file) enforce, in the database
-- itself:
-- AX-B1 the fail-closed preflight above (exact executor
-- session and roles, sole migrator-in-owner membership,
-- empty search_path pinned for all four roles, no
-- parameter ACL entry for them or PUBLIC, the advisory lock
-- held by this session, the exact 32 applied rows including
-- this file's own, schema app and migration ownership with
-- the exact schema app, schema migration and state table
-- ACLs, the exact slice 0019 default-privilege rows,
-- guard_fail, the head and entry guard bodies of slice 0026
-- and the replaced validator body of slice 0031 by full
-- pg_proc profile and body digest with no overload, the
-- three tables by exact relacl, type ACL, columns and
-- definition hashes with no policy, rule, inheritance or
-- publication path over them, all seven user triggers by
-- exact profile with constraint identity and no transition
-- tables, the old matrix constraint validated with its
-- slice 0031 definition hash exact and no _0032 constraint
-- standing, the exact schema app inventories, no extra
-- migration or public object, no event trigger, and none
-- of the three impossible head rows);
-- AX-B2 the twelve nullable axis columns with no default,
-- the last-operation matrix as the frozen slice 0031 text
-- with the axes hunk (the null kind at genesis with an
-- empty slot or past genesis with a present slot, every
-- axis null beside it; a recorded instant no later than
-- the last event, so a begin or cancel after a recorded
-- operation in a later second stands; grandfather and
-- full-axis enroll shapes by method with the reauth axis
-- exact and a trusted actor the resulting primary on
-- both; revoke as
-- slice 0031 with every axis null; direct promote with
-- every axis null; backup-restore promote grandfather with
-- the recovery key or full-axis with the vault password or
-- the recovery key, the sequence and freshness bounds and
-- the restore window exact; a partial axis set rejected on
-- every branch), added NOT VALID under a _0032 name while
-- the original still stands, beside the axis identifier
-- and whole-second constraints under _0032 names, the
-- original dropped, the replacements validated against
-- every existing row and renamed to the canonical names,
-- in that order;
-- AX-B3 the slice 0026 head guard verbatim except the axes
-- hunk (genesis axes null, begin and cancel keeping every
-- axis exact, a recorded enrollment storing the exact
-- consumed slot axes with a trusted actor the primary
-- pointer before the transition, a backup-restore promote
-- storing a restore completion no earlier than the source
-- revocation, a recorded write still recording at the
-- last event exact, and the previous bundle carrying its
-- begin reference, a trusted enrollment actor the
-- resulting primary and a last event exact as the later
-- of its recorded and pending event instants, while a
-- valid grandfather enrollment is accepted as it stands),
-- the entry and reference guards unchanged;
-- AX-B4 the slice 0031 validator verbatim except the axes
-- hunk (the twelve axes, the first begin instant and the
-- candidate enrollment instant read with the head, a
-- legacy-provable enrollment carrying no axes and no
-- reauth, a grandfather enrollment admitted as committed
-- state, a trusted actor the primary pointer on the
-- legacy, grandfather and full-axis branches alike, the
-- last event exact as the later of the recorded and
-- pending event instants on every recorded branch beside
-- a consumed, pending, cancelled or empty slot, a
-- full-axis enrollment judged against its begin
-- reference window, slot relation, actor and reauth, a
-- backup-restore promote grandfather or full-axis with the
-- revocation, restore and freshness judgment exact, direct
-- promote and the null kind carrying no axes), so the
-- deferred bundle judgment and the CHECK matrix admit
-- exactly the same shapes;
-- AX-B5 the append-after-grants shape (one ALTER sequence
-- and two CREATE OR REPLACE FUNCTION statements, PUBLIC
-- revoked again on both replaced functions, no new table,
-- index, trigger or grant, the worker role granted
-- nothing, the slice 0019, 0002, 0026 and 0031 ACL standing
-- unchanged), checked statically by inventory, hash, marker
-- and mutation fixtures.
-- Authority evidence, snapshot freshness, restriction
-- composition and every effect of a transition are the
-- caller's side; see design note.

BEGIN;

-- ---------------------------------------------------------------------
-- Preflight, fail-closed, in the append-after-grants shape: the
-- exact executor session and roles of slice 0019, the advisory
-- lock held by this session, the exact 32 applied rows
-- including this file's own row, schemas app and migration
-- owned by the owner with the exact schema app, schema
-- migration and state table ACLs, the exact default-privilege
-- rows slice 0019 left for the four roles, guard_fail, the two
-- slice 0026 guard functions and the slice 0031 validator this
-- slice replaces by full pg_proc profile, exact proacl and
-- return type and body digest with no same-name overload, the
-- three target tables by exact relacl, type ACL, columns and
-- definition hashes, all seven of their user triggers by
-- exact profile, the old matrix constraint validated with its
-- slice 0031 definition hash exact and no _0032 constraint
-- standing, the exact schema app inventories with no extra
-- migration or public object and no event trigger, and
-- none of the three impossible head rows. Drift
-- elsewhere in the earlier inventory or grant matrix
-- after those slices ran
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
        RAISE EXCEPTION 'duetvault device registry last operation axes preflight failed';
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
        RAISE EXCEPTION 'duetvault device registry last operation axes preflight failed';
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
        RAISE EXCEPTION 'duetvault device registry last operation axes preflight failed';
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
        RAISE EXCEPTION 'duetvault device registry last operation axes preflight failed';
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
        RAISE EXCEPTION 'duetvault device registry last operation axes preflight failed';
    END IF;
    -- Schemas app and migration belong to the owner, the state
    -- table belongs to the owner, and the applied rows are
    -- exactly the 32 version and name pairs of the chain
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
            FROM migration.applied_migrations) <> 32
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
                '31:0031_device_registry_recovery_revoke.sql',
                '32:0032_device_registry_last_operation_axes.sql'] THEN
        RAISE EXCEPTION 'duetvault device registry last operation axes preflight failed';
    END IF;
    -- guard_fail, the two slice 0026 guard functions and
    -- the slice 0031 validator this slice replaces exist
    -- with their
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
    -- is the slice 0031 body exactly as that slice created
    -- it, recovery-key revoke reauth and all: a database
    -- where the body was already extended with the axes
    -- judgment, or drifted any other way, is not the chain
    -- this slice appends to.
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
                AND md5(prosrc) = '9f2ab4cf675cc0f2cd2fc96f65dfa55d'
                AND proacl IS NOT NULL
                AND NOT EXISTS (
                    SELECT 1
                    FROM aclexplode(
                        nullif(proacl, '{}'::aclitem[])) AS a
                    WHERE a.grantee = 0))
    THEN
        RAISE EXCEPTION 'duetvault device registry last operation axes preflight failed';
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
    -- EXECUTE only, as slices 0019, 0026 and 0031 left them), and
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
        RAISE EXCEPTION 'duetvault device registry last operation axes preflight failed';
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
        RAISE EXCEPTION 'duetvault device registry last operation axes preflight failed';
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
        RAISE EXCEPTION 'duetvault device registry last operation axes preflight failed';
    END IF;
    -- Definition hashes, derived by the static checker from
    -- the frozen slice 0001, 0002, 0026 and 0031 inventories
    -- and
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
            <> '6f1f446981aa78400ac26c8fc134f14eac725999d8c5209bd4c18f4c3ff78778'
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
        RAISE EXCEPTION 'duetvault device registry last operation axes preflight failed';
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
        RAISE EXCEPTION 'duetvault device registry last operation axes preflight failed';
    END IF;
    -- The pinned indirect access paths over the three
    -- tables: no rewrite rule on any schema app relation
    -- (the _RETURN rule of a view aside, and views
    -- themselves are banned below) and none at all on a
    -- migration or public relation, no row-security policy
    -- on a target table, no inheritance link with a target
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
        RAISE EXCEPTION 'duetvault device registry last operation axes preflight failed';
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
        RAISE EXCEPTION 'duetvault device registry last operation axes preflight failed';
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
    -- 0031 ran fails here instead of standing unexamined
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
        RAISE EXCEPTION 'duetvault device registry last operation axes preflight failed';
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
    -- slice 0031 ran, or a compensating drop-plus-add that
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
        RAISE EXCEPTION 'duetvault device registry last operation axes preflight failed';
    END IF;
    -- The old matrix constraint itself, pinned by name and
    -- definition before it is replaced: exactly the slice
    -- 0031 constraint on the head, a check constraint,
    -- validated, not deferrable, with the md5 of its
    -- normalized pg_get_expr(conbin) token stream and the
    -- md5 of its literal multiset exact against the frozen
    -- slice 0031 segment under the same normalization chain
    -- as the definition hashes above, and no constraint
    -- anywhere in schema app carrying a _0032 name, so a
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
                    = '4b81d2d7ed57011297e9d341da13fa04'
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
                    = '2eaedb9cea377c0f5a5b383eb7f2bc73')
        OR EXISTS (
            SELECT 1 FROM pg_constraint
            WHERE connamespace = app_schema_oid
                AND conname LIKE '%\_0032' ESCAPE '\') THEN
        RAISE EXCEPTION 'duetvault device registry last operation axes preflight failed';
    END IF;
    -- The committed-state shape, asserted, not merely stated
    -- in the header: under the reviewed chain no head row
    -- with no recorded operation can stand past genesis,
    -- because the old matrix admitted the null kind at
    -- generation 1 alone, so the first pending begin on a
    -- genesis head could never commit, and no
    -- backup-restore promote can record a vault-password
    -- reauth, because the old matrix admitted the recovery
    -- key alone on that path. Either row was planted past
    -- the old matrix by a route outside the reviewed chain.
    -- No trusted enrollment can record an actor apart from
    -- the resulting primary either: the old matrix and
    -- validator admitted a secondary approver, but the
    -- domain approver is the resulting primary exact, so
    -- that row is domain-impossible drift, and asserting it
    -- absent here is what lets the widened matrix pin the
    -- trusted actor to the resulting primary on the
    -- grandfather branch and still validate every reviewed
    -- row. None of the three is drift the widened matrix
    -- and validator may silently adopt and re-judge as a
    -- grandfather row; every other committed head shape
    -- the old matrix and validator admitted passes, and
    -- the widened matrix admits each of them unchanged
    -- with every new axis null, the grandfather shape.
    IF EXISTS (
            SELECT 1 FROM app.account_device_registries
            WHERE last_operation_kind IS NULL
                AND generation > 1)
        OR EXISTS (
            SELECT 1 FROM app.account_device_registries
            WHERE last_operation_kind = 'promote'
                AND last_operation_transfer_path
                    = 'backup_restore'
                AND last_operation_reauth_method
                    = 'vault_password')
        OR EXISTS (
            SELECT 1 FROM app.account_device_registries
            WHERE last_operation_kind = 'enroll'
                AND last_operation_enrollment_method
                    = 'trusted_device_approval'
                AND last_operation_actor_device_id
                    IS DISTINCT FROM
                        last_operation_resulting_primary_device_id)
        THEN
        RAISE EXCEPTION 'duetvault device registry last operation axes preflight failed';
    END IF;
END
$$;

-- ---------------------------------------------------------------------
-- The twelve last-operation axis columns, nullable with no
-- default and no backfill: an existing head keeps every axis
-- null, which is exactly the grandfather shape the widened
-- matrix below admits for every committed head the old
-- matrix admitted, so no existing row fails validation and
-- no row is rewritten. The column additions take the access
-- exclusive lock on the head table and hold it to commit, so
-- no concurrent writer observes an intermediate constraint
-- state.
-- ---------------------------------------------------------------------
ALTER TABLE app.account_device_registries
    ADD COLUMN last_operation_pending_id uuid,
    ADD COLUMN last_operation_pending_fingerprint_digest bytea,
    ADD COLUMN last_operation_pending_platform_digest bytea,
    ADD COLUMN last_operation_pending_digest_version bigint,
    ADD COLUMN last_operation_snapshot_sequence bigint,
    ADD COLUMN last_operation_begin_operation_id uuid,
    ADD COLUMN last_operation_complete_operation_id uuid,
    ADD COLUMN last_operation_manifest_digest bytea,
    ADD COLUMN last_operation_restore_completed_at timestamptz,
    ADD COLUMN last_operation_latest_complete_sequence bigint,
    ADD COLUMN last_operation_writing_present boolean,
    ADD COLUMN last_operation_newer_complete_all_unusable boolean;

-- ---------------------------------------------------------------------
-- Replacement matrix constraint, added NOT VALID under a
-- _0032 name while the original still stands, beside the
-- axis identifier and whole-second constraints under _0032
-- names: a NOT VALID check constraint is still enforced for
-- every new write, and the access exclusive lock the ALTER
-- takes on the head table is held to commit, so no
-- concurrent writer observes an intermediate constraint
-- state and the intersection state is never observable. The
-- matrix is the frozen slice 0031 text with the axes hunk:
-- the null kind at genesis with an empty slot or past
-- genesis with a present slot and every axis null beside
-- it, a recorded instant inside the head lifetime and
-- no later than the last event (a begin or cancel after
-- a recorded operation in a later second keeps the
-- recorded axes exact and moves
-- the last event to the pending instant; the validator
-- below judges that last event exact), the grandfather
-- enrollment (every axis null, no reauth, a trusted actor
-- the resulting primary or the recovery key with no
-- actor) and the full-axis enrollment (the pending
-- identifier, both digests at 32 nonzero bytes and digest
-- version 1, a trusted actor the resulting primary with
-- vault-password or biometric reauth, or the recovery key
-- with no actor and no reauth), the revoke of
-- slice 0031 with every axis null, the direct promote with
-- every axis null, and the backup-restore promote either
-- grandfather (every axis null, the recovery key) or
-- full-axis (the vault password or the recovery key, both
-- sequences inside 1..1000000000, distinct begin and
-- complete identifiers apart from the recorded operation,
-- the manifest digest at 32 nonzero bytes, the restore
-- completion no later than the recorded instant and inside
-- the half-open 2592000 second window before it, no writing
-- snapshot present, and the latest complete sequence no
-- below the restored sequence with a newer complete set
-- all unusable beside any older restore). A partial axis
-- set matches no branch. The original is then dropped, the
-- replacements validated against every existing row (each
-- of which the old matrix admitted with every axis null
-- and, by the preflight assert above, no trusted actor
-- apart from the resulting primary, so validation cannot
-- fail on a reviewed-chain row) and
-- renamed to the canonical names, in that order: no
-- committed state ever carries an unvalidated or doubly
-- named matrix.
-- ---------------------------------------------------------------------
ALTER TABLE app.account_device_registries
    ADD CONSTRAINT ck_account_device_registries_last_operation_matrix_0032 CHECK (
        (
            last_operation_kind IS NULL
            AND (
                (
                    generation = 1
                    AND last_event_at = created_at
                    AND pending_status IS NULL
                )
                OR (
                    generation >= 2
                    AND pending_status IS NOT NULL
                )
            )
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
            AND last_operation_pending_id IS NULL
            AND last_operation_pending_fingerprint_digest IS NULL
            AND last_operation_pending_platform_digest IS NULL
            AND last_operation_pending_digest_version IS NULL
            AND last_operation_snapshot_sequence IS NULL
            AND last_operation_begin_operation_id IS NULL
            AND last_operation_complete_operation_id IS NULL
            AND last_operation_manifest_digest IS NULL
            AND last_operation_restore_completed_at IS NULL
            AND last_operation_latest_complete_sequence IS NULL
            AND last_operation_writing_present IS NULL
            AND last_operation_newer_complete_all_unusable IS NULL
        )
        OR (
            last_operation_kind IS NOT NULL
            AND generation >= 2
            AND last_operation_id IS NOT NULL
            AND last_operation_recorded_at IS NOT NULL
            AND last_operation_recorded_at >= created_at
            AND last_operation_recorded_at <= last_event_at
            AND last_operation_resulting_primary_device_id IS NOT NULL
            AND last_operation_resulting_primary_device_id
                = primary_device_id
            AND last_operation_target_device_id IS NOT NULL
            AND (
                (
                    last_operation_kind = 'enroll'
                    AND last_operation_enrollment_method IS NOT NULL
                    AND last_operation_from_device_id IS NULL
                    AND last_operation_transfer_path IS NULL
                    AND last_operation_was_primary IS NULL
                    AND last_operation_vault_snapshot_id IS NULL
                    AND last_operation_target_device_id
                        <> last_operation_resulting_primary_device_id
                    AND last_operation_snapshot_sequence IS NULL
                    AND last_operation_begin_operation_id IS NULL
                    AND last_operation_complete_operation_id IS NULL
                    AND last_operation_manifest_digest IS NULL
                    AND last_operation_restore_completed_at IS NULL
                    AND last_operation_latest_complete_sequence IS NULL
                    AND last_operation_writing_present IS NULL
                    AND last_operation_newer_complete_all_unusable IS NULL
                    AND (
                        (
                            last_operation_pending_id IS NULL
                            AND last_operation_pending_fingerprint_digest
                                IS NULL
                            AND last_operation_pending_platform_digest
                                IS NULL
                            AND last_operation_pending_digest_version
                                IS NULL
                            AND last_operation_reauth_method IS NULL
                            AND (
                                (
                                    last_operation_enrollment_method
                                        = 'trusted_device_approval'
                                    AND last_operation_actor_device_id
                                        IS NOT NULL
                                    AND last_operation_actor_device_id
                                        = last_operation_resulting_primary_device_id
                                )
                                OR (
                                    last_operation_enrollment_method
                                        = 'recovery_key'
                                    AND last_operation_actor_device_id
                                        IS NULL
                                )
                            )
                        )
                        OR (
                            last_operation_pending_id IS NOT NULL
                            AND last_operation_pending_fingerprint_digest
                                IS NOT NULL
                            AND octet_length(
                                last_operation_pending_fingerprint_digest
                            ) = 32
                            AND last_operation_pending_fingerprint_digest
                                <> '\x0000000000000000000000000000000000000000000000000000000000000000'::bytea
                            AND last_operation_pending_platform_digest
                                IS NOT NULL
                            AND octet_length(
                                last_operation_pending_platform_digest
                            ) = 32
                            AND last_operation_pending_platform_digest
                                <> '\x0000000000000000000000000000000000000000000000000000000000000000'::bytea
                            AND last_operation_pending_digest_version
                                IS NOT NULL
                            AND last_operation_pending_digest_version = 1
                            AND (
                                (
                                    last_operation_enrollment_method
                                        = 'trusted_device_approval'
                                    AND last_operation_actor_device_id
                                        IS NOT NULL
                                    AND last_operation_actor_device_id
                                        = last_operation_resulting_primary_device_id
                                    AND last_operation_reauth_method IN (
                                        'vault_password',
                                        'biometric_current_set'
                                    )
                                )
                                OR (
                                    last_operation_enrollment_method
                                        = 'recovery_key'
                                    AND last_operation_actor_device_id
                                        IS NULL
                                    AND last_operation_reauth_method
                                        IS NULL
                                )
                            )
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
                    AND last_operation_pending_id IS NULL
                    AND last_operation_pending_fingerprint_digest IS NULL
                    AND last_operation_pending_platform_digest IS NULL
                    AND last_operation_pending_digest_version IS NULL
                    AND last_operation_snapshot_sequence IS NULL
                    AND last_operation_begin_operation_id IS NULL
                    AND last_operation_complete_operation_id IS NULL
                    AND last_operation_manifest_digest IS NULL
                    AND last_operation_restore_completed_at IS NULL
                    AND last_operation_latest_complete_sequence IS NULL
                    AND last_operation_writing_present IS NULL
                    AND last_operation_newer_complete_all_unusable IS NULL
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
                    AND last_operation_pending_id IS NULL
                    AND last_operation_pending_fingerprint_digest IS NULL
                    AND last_operation_pending_platform_digest IS NULL
                    AND last_operation_pending_digest_version IS NULL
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
                            AND last_operation_snapshot_sequence IS NULL
                            AND last_operation_begin_operation_id IS NULL
                            AND last_operation_complete_operation_id IS NULL
                            AND last_operation_manifest_digest IS NULL
                            AND last_operation_restore_completed_at IS NULL
                            AND last_operation_latest_complete_sequence IS NULL
                            AND last_operation_writing_present IS NULL
                            AND last_operation_newer_complete_all_unusable IS NULL
                        )
                        OR (
                            last_operation_transfer_path
                                = 'backup_restore'
                            AND last_operation_actor_device_id IS NULL
                            AND last_operation_reauth_method
                                = 'recovery_key'
                            AND last_operation_snapshot_sequence IS NULL
                            AND last_operation_begin_operation_id IS NULL
                            AND last_operation_complete_operation_id IS NULL
                            AND last_operation_manifest_digest IS NULL
                            AND last_operation_restore_completed_at IS NULL
                            AND last_operation_latest_complete_sequence IS NULL
                            AND last_operation_writing_present IS NULL
                            AND last_operation_newer_complete_all_unusable IS NULL
                        )
                        OR (
                            last_operation_transfer_path
                                = 'backup_restore'
                            AND last_operation_actor_device_id IS NULL
                            AND last_operation_reauth_method IN (
                                'vault_password',
                                'recovery_key'
                            )
                            AND last_operation_snapshot_sequence
                                IS NOT NULL
                            AND last_operation_snapshot_sequence
                                BETWEEN 1 AND 1000000000
                            AND last_operation_begin_operation_id
                                IS NOT NULL
                            AND last_operation_complete_operation_id
                                IS NOT NULL
                            AND last_operation_begin_operation_id
                                <> last_operation_complete_operation_id
                            AND last_operation_begin_operation_id
                                <> last_operation_id
                            AND last_operation_complete_operation_id
                                <> last_operation_id
                            AND last_operation_manifest_digest
                                IS NOT NULL
                            AND octet_length(
                                last_operation_manifest_digest
                            ) = 32
                            AND last_operation_manifest_digest
                                <> '\x0000000000000000000000000000000000000000000000000000000000000000'::bytea
                            AND last_operation_restore_completed_at
                                IS NOT NULL
                            AND last_operation_restore_completed_at
                                <= last_operation_recorded_at
                            AND EXTRACT(EPOCH FROM
                                    last_operation_recorded_at)
                                - EXTRACT(EPOCH FROM
                                    last_operation_restore_completed_at)
                                < 2592000
                            AND last_operation_latest_complete_sequence
                                IS NOT NULL
                            AND last_operation_latest_complete_sequence
                                BETWEEN 1 AND 1000000000
                            AND last_operation_latest_complete_sequence
                                >= last_operation_snapshot_sequence
                            AND last_operation_writing_present IS FALSE
                            AND last_operation_newer_complete_all_unusable
                                IS NOT NULL
                            AND (
                                last_operation_snapshot_sequence
                                    = last_operation_latest_complete_sequence
                                OR last_operation_newer_complete_all_unusable
                                    IS TRUE
                            )
                        )
                    )
                )
            )
        )
    ) NOT VALID;

ALTER TABLE app.account_device_registries
    ADD CONSTRAINT ck_account_device_registries_last_operation_ids_0032
    CHECK (
        (last_operation_pending_id IS NULL
            OR last_operation_pending_id
                <> '00000000-0000-0000-0000-000000000000'::uuid)
        AND (last_operation_begin_operation_id IS NULL
            OR last_operation_begin_operation_id
                <> '00000000-0000-0000-0000-000000000000'::uuid)
        AND (last_operation_complete_operation_id IS NULL
            OR last_operation_complete_operation_id
                <> '00000000-0000-0000-0000-000000000000'::uuid)
    ) NOT VALID;

ALTER TABLE app.account_device_registries
    ADD CONSTRAINT
        ck_account_device_registries_last_operation_whole_seconds_0032
    CHECK (
        last_operation_restore_completed_at IS NULL
        OR EXTRACT(EPOCH FROM last_operation_restore_completed_at)
            = FLOOR(EXTRACT(EPOCH FROM
                last_operation_restore_completed_at))
    ) NOT VALID;

ALTER TABLE app.account_device_registries
    DROP CONSTRAINT ck_account_device_registries_last_operation_matrix;

ALTER TABLE app.account_device_registries
    VALIDATE CONSTRAINT ck_account_device_registries_last_operation_matrix_0032;

ALTER TABLE app.account_device_registries
    VALIDATE CONSTRAINT ck_account_device_registries_last_operation_ids_0032;

ALTER TABLE app.account_device_registries
    VALIDATE CONSTRAINT
        ck_account_device_registries_last_operation_whole_seconds_0032;

ALTER TABLE app.account_device_registries
    RENAME CONSTRAINT ck_account_device_registries_last_operation_matrix_0032
    TO ck_account_device_registries_last_operation_matrix;

ALTER TABLE app.account_device_registries
    RENAME CONSTRAINT ck_account_device_registries_last_operation_ids_0032
    TO ck_account_device_registries_last_operation_ids;

ALTER TABLE app.account_device_registries
    RENAME CONSTRAINT
        ck_account_device_registries_last_operation_whole_seconds_0032
    TO ck_account_device_registries_last_operation_whole_seconds;

-- ---------------------------------------------------------------------
-- Head guard, the slice 0026 body verbatim with the axes
-- hunk: genesis carries every axis null, a pending begin or
-- cancel keeps every axis exact beside the recorded
-- operation it does not touch, a recorded enrollment stores
-- the exact pending axes of the slot it consumes in the
-- same head write and a trusted approval actor is the
-- primary pointer before the transition, a backup-restore
-- promote stores a restore completion instant no earlier
-- than the source revocation (so a new backup-restore
-- promote can never take the grandfather shape), a
-- recorded write still records at the last event exact
-- while a begin or cancel keeps every recorded axis
-- exact and moves the last event to its pending instant,
-- and the previous bundle of a full-axis enrollment
-- already carries its begin reference under the axes
-- pending identifier, its trusted actor is the resulting
-- primary and its last event is exact as the later of
-- the recorded and pending event instants, while a valid
-- grandfather enrollment is accepted as the pre-axes
-- state it is. The entry and reference guards of
-- slice 0026 stand unchanged; no trigger is created,
-- dropped or retargeted here.
-- ---------------------------------------------------------------------
CREATE OR REPLACE FUNCTION app.guard_account_device_registries()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    target_status text;
    actor_status text;
    from_status text;
    from_revoked timestamptz;
    account_created timestamptz;
    prev_target_status text;
    prev_target_enrolled timestamptz;
    prev_target_revoked timestamptz;
    prev_actor_status text;
    prev_from_status text;
    prev_entry_count bigint;
    primary_status text;
    hour_count bigint;
    day_count bigint;
    is_begin boolean;
    is_cancel boolean;
    is_recorded boolean;
BEGIN
    IF TG_OP = 'DELETE' THEN
        PERFORM app.guard_fail();
    ELSIF TG_OP = 'INSERT' THEN
        -- Genesis head only, exactly as slice 0002, with the
        -- pending slot empty: a pending slot is born only by a
        -- begin transition on an existing head.
        IF NEW.generation <> 1
            OR NEW.last_operation_kind IS NOT NULL
            OR NEW.last_event_at <> NEW.created_at
            OR NEW.pending_status IS NOT NULL
            OR NEW.pending_id IS NOT NULL
            OR NEW.pending_candidate_device_id IS NOT NULL
            OR NEW.pending_fingerprint_digest IS NOT NULL
            OR NEW.pending_platform_digest IS NOT NULL
            OR NEW.pending_digest_version IS NOT NULL
            OR NEW.pending_created_at IS NOT NULL
            OR NEW.pending_expires_at IS NOT NULL
            OR NEW.pending_terminal_at IS NOT NULL
            OR NEW.pending_cancelled_by_device_id IS NOT NULL
            OR NEW.last_operation_pending_id IS NOT NULL
            OR NEW.last_operation_pending_fingerprint_digest IS NOT NULL
            OR NEW.last_operation_pending_platform_digest IS NOT NULL
            OR NEW.last_operation_pending_digest_version IS NOT NULL
            OR NEW.last_operation_snapshot_sequence IS NOT NULL
            OR NEW.last_operation_begin_operation_id IS NOT NULL
            OR NEW.last_operation_complete_operation_id IS NOT NULL
            OR NEW.last_operation_manifest_digest IS NOT NULL
            OR NEW.last_operation_restore_completed_at IS NOT NULL
            OR NEW.last_operation_latest_complete_sequence IS NOT NULL
            OR NEW.last_operation_writing_present IS NOT NULL
            OR NEW.last_operation_newer_complete_all_unusable IS NOT NULL
            OR NEW.created_at > clock_timestamp() + interval '60 seconds'
            OR NEW.created_at < clock_timestamp() - interval '300 seconds'
        THEN
            PERFORM app.guard_fail();
        END IF;
        SELECT created_at INTO account_created FROM app.accounts
            WHERE account_id = NEW.account_id;
        IF account_created IS DISTINCT FROM NEW.created_at THEN
            PERFORM app.guard_fail();
        END IF;
    ELSE
        -- Exactly one transition. A recorded operation changes
        -- the last-operation axes to a fresh operation; a begin
        -- or cancel keeps every last-operation axis exact. The
        -- three shapes are told apart by the slot movement, and
        -- a head write matching none of them fails.
        is_recorded := NEW.last_operation_id
            IS DISTINCT FROM OLD.last_operation_id;
        -- COALESCE to false: a null pending status on either
        -- side makes the shape test null, and a null shape
        -- must fail closed below, never slip past the
        -- exactly-one-transition test as a null condition.
        is_begin := COALESCE(NOT is_recorded
            AND NEW.pending_status = 'pending'
            AND NEW.pending_id IS DISTINCT FROM OLD.pending_id,
            false);
        is_cancel := COALESCE(NOT is_recorded
            AND OLD.pending_status = 'pending'
            AND NEW.pending_status = 'cancelled'
            AND NEW.pending_id IS NOT DISTINCT FROM OLD.pending_id,
            false);
        IF NEW.account_id <> OLD.account_id
            OR NEW.created_at <> OLD.created_at
            OR NEW.generation <> OLD.generation + 1
            OR NEW.last_event_at < OLD.last_event_at
            OR NEW.last_event_at
                > clock_timestamp() + interval '60 seconds'
            OR NEW.last_event_at
                < clock_timestamp() - interval '300 seconds'
            OR NOT (is_recorded OR is_begin OR is_cancel)
            OR (is_recorded AND (is_begin OR is_cancel))
        THEN
            PERFORM app.guard_fail();
        END IF;
        -- Previous-bundle completeness, as slice 0002 plus the
        -- pending axis: the operation already recorded on the
        -- head must be fully reflected in the entries with its
        -- ledger entry present, genesis must hold its single
        -- active primary entry before any first transition, a
        -- head with no recorded operation past genesis (begin
        -- and cancel only) must still hold exactly that entry,
        -- and a present slot must already carry its begin
        -- reference, so a begin whose reference write was
        -- skipped cannot be covered by the next transition.
        -- A recorded enrollment carrying the pending axes
        -- must already carry its begin reference under the
        -- axes pending identifier; a grandfather
        -- enrollment with every axis null is accepted as
        -- the pre-axes state it is only with a trusted
        -- actor the resulting primary, and the previous
        -- last event must be exact as the later of the
        -- recorded instant and the pending event instant
        -- (the terminal instant beside a consumed or
        -- cancelled slot, the begin instant beside a
        -- pending slot, no pending instant beside an empty
        -- slot), so a begin or cancel in a later second
        -- stands but an unexplained last event cannot be
        -- covered by the next transition.
        SELECT status, enrolled_at, revoked_at
            INTO prev_target_status, prev_target_enrolled,
                 prev_target_revoked
            FROM app.account_devices
            WHERE account_id = NEW.account_id
                AND device_id
                    = OLD.last_operation_target_device_id
            FOR SHARE;
        SELECT status INTO prev_actor_status
            FROM app.account_devices
            WHERE account_id = NEW.account_id
                AND device_id = OLD.last_operation_actor_device_id
            FOR SHARE;
        SELECT status INTO prev_from_status
            FROM app.account_devices
            WHERE account_id = NEW.account_id
                AND device_id = OLD.last_operation_from_device_id
            FOR SHARE;
        SELECT count(*) INTO prev_entry_count
            FROM app.account_devices
            WHERE account_id = NEW.account_id;
        IF (OLD.last_operation_kind IS NULL
                AND (prev_entry_count <> 1
                    OR NOT EXISTS (
                        SELECT 1 FROM app.account_devices
                        WHERE account_id = NEW.account_id
                            AND device_id = OLD.primary_device_id
                            AND status = 'active'
                            AND enrolled_at = OLD.created_at
                    )))
            OR (OLD.last_operation_kind = 'enroll'
                AND (prev_target_status IS DISTINCT FROM 'active'
                    OR prev_target_enrolled
                        IS DISTINCT FROM
                            OLD.last_operation_recorded_at
                    OR (OLD.last_operation_enrollment_method
                            = 'trusted_device_approval'
                        AND prev_actor_status
                            IS DISTINCT FROM 'active')))
            OR (OLD.last_operation_kind = 'revoke'
                AND (prev_target_status IS DISTINCT FROM 'revoked'
                    OR prev_target_revoked
                        IS DISTINCT FROM
                            OLD.last_operation_recorded_at
                    OR prev_actor_status
                        IS DISTINCT FROM 'active'))
            OR (OLD.last_operation_kind = 'promote'
                AND (OLD.last_operation_target_device_id
                        <> OLD.primary_device_id
                    OR prev_target_status
                        IS DISTINCT FROM 'active'
                    OR prev_from_status IS NULL
                    OR (OLD.last_operation_transfer_path
                            = 'backup_restore'
                        AND prev_from_status <> 'revoked')))
            OR (OLD.last_operation_kind = 'enroll'
                AND OLD.last_operation_enrollment_method
                    = 'trusted_device_approval'
                AND OLD.last_operation_actor_device_id
                    IS DISTINCT FROM
                        OLD.last_operation_resulting_primary_device_id)
            OR (OLD.last_operation_kind IS NOT NULL
                AND OLD.last_event_at IS DISTINCT FROM GREATEST(
                    OLD.last_operation_recorded_at,
                    COALESCE(OLD.pending_terminal_at,
                        OLD.pending_created_at)))
            OR (OLD.last_operation_kind = 'enroll'
                AND OLD.last_operation_pending_id IS NOT NULL
                AND NOT EXISTS (
                    SELECT 1
                    FROM app.account_pending_device_begin_refs
                    WHERE account_id = NEW.account_id
                        AND pending_id
                            = OLD.last_operation_pending_id
                ))
            OR (OLD.last_operation_kind IS NOT NULL
                AND NOT EXISTS (
                    SELECT 1
                    FROM app.account_operation_ledger_entries
                    WHERE account_id = NEW.account_id
                        AND operation_id = OLD.last_operation_id
                ))
            OR (OLD.pending_status IS NOT NULL
                AND NOT EXISTS (
                    SELECT 1
                    FROM app.account_pending_device_begin_refs
                    WHERE account_id = NEW.account_id
                        AND pending_id = OLD.pending_id
                        AND begun_at = OLD.pending_created_at
                        AND resulting_generation
                            <= OLD.generation
                ))
        THEN
            PERFORM app.guard_fail();
        END IF;
        IF is_begin OR is_cancel THEN
            -- Begin and cancel record no operation: every
            -- last-operation axis and the primary pointer stay
            -- exact, and the last event is the begin or cancel
            -- instant itself.
            IF NEW.primary_device_id <> OLD.primary_device_id
                OR NEW.last_operation_kind
                    IS DISTINCT FROM OLD.last_operation_kind
                OR NEW.last_operation_recorded_at
                    IS DISTINCT FROM OLD.last_operation_recorded_at
                OR NEW.last_operation_resulting_primary_device_id
                    IS DISTINCT FROM
                        OLD.last_operation_resulting_primary_device_id
                OR NEW.last_operation_target_device_id
                    IS DISTINCT FROM OLD.last_operation_target_device_id
                OR NEW.last_operation_from_device_id
                    IS DISTINCT FROM OLD.last_operation_from_device_id
                OR NEW.last_operation_actor_device_id
                    IS DISTINCT FROM OLD.last_operation_actor_device_id
                OR NEW.last_operation_enrollment_method
                    IS DISTINCT FROM OLD.last_operation_enrollment_method
                OR NEW.last_operation_reauth_method
                    IS DISTINCT FROM OLD.last_operation_reauth_method
                OR NEW.last_operation_transfer_path
                    IS DISTINCT FROM OLD.last_operation_transfer_path
                OR NEW.last_operation_was_primary
                    IS DISTINCT FROM OLD.last_operation_was_primary
                OR NEW.last_operation_vault_snapshot_id
                    IS DISTINCT FROM OLD.last_operation_vault_snapshot_id
                OR NEW.last_operation_pending_id
                    IS DISTINCT FROM OLD.last_operation_pending_id
                OR NEW.last_operation_pending_fingerprint_digest
                    IS DISTINCT FROM OLD.last_operation_pending_fingerprint_digest
                OR NEW.last_operation_pending_platform_digest
                    IS DISTINCT FROM OLD.last_operation_pending_platform_digest
                OR NEW.last_operation_pending_digest_version
                    IS DISTINCT FROM OLD.last_operation_pending_digest_version
                OR NEW.last_operation_snapshot_sequence
                    IS DISTINCT FROM OLD.last_operation_snapshot_sequence
                OR NEW.last_operation_begin_operation_id
                    IS DISTINCT FROM OLD.last_operation_begin_operation_id
                OR NEW.last_operation_complete_operation_id
                    IS DISTINCT FROM OLD.last_operation_complete_operation_id
                OR NEW.last_operation_manifest_digest
                    IS DISTINCT FROM OLD.last_operation_manifest_digest
                OR NEW.last_operation_restore_completed_at
                    IS DISTINCT FROM OLD.last_operation_restore_completed_at
                OR NEW.last_operation_latest_complete_sequence
                    IS DISTINCT FROM OLD.last_operation_latest_complete_sequence
                OR NEW.last_operation_writing_present
                    IS DISTINCT FROM OLD.last_operation_writing_present
                OR NEW.last_operation_newer_complete_all_unusable
                    IS DISTINCT FROM OLD.last_operation_newer_complete_all_unusable
            THEN
                PERFORM app.guard_fail();
            END IF;
        END IF;
        IF is_begin THEN
            -- Begin replaces an empty, terminal or expired slot
            -- only: a pending slot still inside its half-open
            -- window is never overwritten, an exact retry writes
            -- nothing, and the fresh slot is pending with no
            -- terminal axis at the begin instant.
            IF NEW.pending_terminal_at IS NOT NULL
                OR NEW.pending_cancelled_by_device_id IS NOT NULL
                OR NEW.pending_created_at <> NEW.last_event_at
                OR (OLD.pending_status = 'pending'
                    AND OLD.pending_expires_at
                        > NEW.pending_created_at)
                OR EXISTS (
                    SELECT 1
                    FROM app.account_pending_device_begin_refs
                    WHERE account_id = NEW.account_id
                        AND pending_id = NEW.pending_id
                )
                OR EXISTS (
                    SELECT 1 FROM app.account_devices
                    WHERE account_id = NEW.account_id
                        AND device_id
                            = NEW.pending_candidate_device_id
                )
                OR NEW.pending_candidate_device_id
                    = NEW.primary_device_id
            THEN
                PERFORM app.guard_fail();
            END IF;
            -- Begin rate ceiling over the permanent references:
            -- at most 5 successful begins in the half-open
            -- window (begin - 3600, begin] and 10 in
            -- (begin - 86400, begin], counting every candidate
            -- and digest. The counts here are pre-insert, so
            -- reaching the ceiling already rejects; the
            -- reference guard recounts at the reference write
            -- and the deferred validator recounts every window.
            SELECT count(*) INTO hour_count
                FROM app.account_pending_device_begin_refs
                WHERE account_id = NEW.account_id
                    AND begun_at
                        > NEW.pending_created_at
                            - interval '3600 seconds'
                    AND begun_at <= NEW.pending_created_at;
            SELECT count(*) INTO day_count
                FROM app.account_pending_device_begin_refs
                WHERE account_id = NEW.account_id
                    AND begun_at
                        > NEW.pending_created_at
                            - interval '86400 seconds'
                    AND begun_at <= NEW.pending_created_at;
            IF hour_count >= 5 OR day_count >= 10 THEN
                PERFORM app.guard_fail();
            END IF;
        ELSIF is_cancel THEN
            -- Cancel moves the pending slot to cancelled with
            -- every other slot axis exact, the terminal instant
            -- inside [created, expires) at the last event, by
            -- the candidate itself or by the current primary
            -- while it is active.
            SELECT status INTO primary_status
                FROM app.account_devices
                WHERE account_id = NEW.account_id
                    AND device_id = OLD.primary_device_id
                FOR SHARE;
            IF NEW.pending_candidate_device_id
                    IS DISTINCT FROM OLD.pending_candidate_device_id
                OR NEW.pending_fingerprint_digest
                    IS DISTINCT FROM OLD.pending_fingerprint_digest
                OR NEW.pending_platform_digest
                    IS DISTINCT FROM OLD.pending_platform_digest
                OR NEW.pending_digest_version
                    IS DISTINCT FROM OLD.pending_digest_version
                OR NEW.pending_created_at
                    IS DISTINCT FROM OLD.pending_created_at
                OR NEW.pending_expires_at
                    IS DISTINCT FROM OLD.pending_expires_at
                OR NEW.pending_terminal_at <> NEW.last_event_at
                OR NEW.pending_terminal_at
                    < OLD.pending_created_at
                OR NEW.pending_terminal_at
                    >= OLD.pending_expires_at
                OR (NEW.pending_cancelled_by_device_id
                        <> OLD.pending_candidate_device_id
                    AND NOT (
                        NEW.pending_cancelled_by_device_id
                            = OLD.primary_device_id
                        AND primary_status = 'active'))
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSE
            -- Recorded operation, the slice 0002 CAS: fresh
            -- operation identifier, recorded instant at the last
            -- event, resulting primary equal to the pointer,
            -- pointer movement only on promote.
            IF NEW.last_operation_kind IS NULL
                OR NEW.last_operation_recorded_at
                    <> NEW.last_event_at
                OR NEW.last_operation_resulting_primary_device_id
                    <> NEW.primary_device_id
                OR (NEW.last_operation_kind IN ('enroll', 'revoke')
                    AND NEW.primary_device_id
                        <> OLD.primary_device_id)
                OR (NEW.last_operation_kind = 'promote'
                    AND (OLD.primary_device_id
                            <> NEW.last_operation_from_device_id
                        OR NEW.primary_device_id
                            <> NEW.last_operation_target_device_id))
            THEN
                PERFORM app.guard_fail();
            END IF;
            -- Slot movement of a recorded operation: enroll
            -- consumes the exact pending slot of its target
            -- inside [created, expires) at the recorded instant
            -- in this same head write, every other slot axis
            -- exact; revoke and promote keep the whole slot
            -- exact, pending, terminal or empty alike.
            IF (NEW.last_operation_kind = 'enroll'
                    AND (OLD.pending_status IS DISTINCT FROM 'pending'
                        OR OLD.pending_candidate_device_id
                            IS DISTINCT FROM
                                NEW.last_operation_target_device_id
                        OR NEW.pending_status <> 'consumed'
                        OR NEW.pending_id
                            IS DISTINCT FROM OLD.pending_id
                        OR NEW.pending_candidate_device_id
                            IS DISTINCT FROM
                                OLD.pending_candidate_device_id
                        OR NEW.pending_fingerprint_digest
                            IS DISTINCT FROM
                                OLD.pending_fingerprint_digest
                        OR NEW.pending_platform_digest
                            IS DISTINCT FROM
                                OLD.pending_platform_digest
                        OR NEW.pending_digest_version
                            IS DISTINCT FROM
                                OLD.pending_digest_version
                        OR NEW.pending_created_at
                            IS DISTINCT FROM OLD.pending_created_at
                        OR NEW.pending_expires_at
                            IS DISTINCT FROM OLD.pending_expires_at
                        OR NEW.pending_terminal_at
                            <> NEW.last_operation_recorded_at
                        OR NEW.pending_terminal_at
                            < OLD.pending_created_at
                        OR NEW.pending_terminal_at
                            >= OLD.pending_expires_at
                        OR NEW.pending_cancelled_by_device_id
                            IS NOT NULL))
                OR (NEW.last_operation_kind IN ('revoke', 'promote')
                    AND (NEW.pending_status
                            IS DISTINCT FROM OLD.pending_status
                        OR NEW.pending_id
                            IS DISTINCT FROM OLD.pending_id
                        OR NEW.pending_candidate_device_id
                            IS DISTINCT FROM
                                OLD.pending_candidate_device_id
                        OR NEW.pending_fingerprint_digest
                            IS DISTINCT FROM
                                OLD.pending_fingerprint_digest
                        OR NEW.pending_platform_digest
                            IS DISTINCT FROM
                                OLD.pending_platform_digest
                        OR NEW.pending_digest_version
                            IS DISTINCT FROM
                                OLD.pending_digest_version
                        OR NEW.pending_created_at
                            IS DISTINCT FROM OLD.pending_created_at
                        OR NEW.pending_expires_at
                            IS DISTINCT FROM OLD.pending_expires_at
                        OR NEW.pending_terminal_at
                            IS DISTINCT FROM OLD.pending_terminal_at
                        OR NEW.pending_cancelled_by_device_id
                            IS DISTINCT FROM
                                OLD.pending_cancelled_by_device_id))
            THEN
                PERFORM app.guard_fail();
            END IF;
            -- Recorded enrollment axes: the pending axes
            -- recorded on the head are the exact slot axes
            -- this enrollment consumes, never a second copy
            -- that could drift from the slot, and a trusted
            -- approval actor is the primary pointer before
            -- the transition, never a secondary.
            IF (NEW.last_operation_kind = 'enroll'
                    AND (NEW.last_operation_pending_id
                            IS DISTINCT FROM OLD.pending_id
                        OR NEW.last_operation_pending_fingerprint_digest
                            IS DISTINCT FROM
                                OLD.pending_fingerprint_digest
                        OR NEW.last_operation_pending_platform_digest
                            IS DISTINCT FROM
                                OLD.pending_platform_digest
                        OR NEW.last_operation_pending_digest_version
                            IS DISTINCT FROM
                                OLD.pending_digest_version
                        OR (NEW.last_operation_enrollment_method
                                = 'trusted_device_approval'
                            AND NEW.last_operation_actor_device_id
                                IS DISTINCT FROM
                                    OLD.primary_device_id)))
            THEN
                PERFORM app.guard_fail();
            END IF;
            -- Pre-operation entry state under share lock, as
            -- slice 0002.
            SELECT status INTO target_status FROM app.account_devices
                WHERE account_id = NEW.account_id
                    AND device_id = NEW.last_operation_target_device_id
                FOR SHARE;
            SELECT status INTO actor_status FROM app.account_devices
                WHERE account_id = NEW.account_id
                    AND device_id = NEW.last_operation_actor_device_id
                FOR SHARE;
            SELECT status, revoked_at
                INTO from_status, from_revoked
                FROM app.account_devices
                WHERE account_id = NEW.account_id
                    AND device_id = NEW.last_operation_from_device_id
                FOR SHARE;
            IF (NEW.last_operation_kind = 'enroll'
                    AND target_status IS NOT NULL)
                OR (NEW.last_operation_kind IN ('revoke', 'promote')
                    AND target_status IS DISTINCT FROM 'active')
                OR (NEW.last_operation_kind IN ('enroll', 'revoke')
                    AND NEW.last_operation_actor_device_id IS NOT NULL
                    AND actor_status IS DISTINCT FROM 'active')
                OR (NEW.last_operation_kind = 'promote'
                    AND from_status IS NULL)
                OR (NEW.last_operation_kind = 'promote'
                    AND NEW.last_operation_transfer_path
                        = 'backup_restore'
                    AND from_status <> 'revoked')
                OR (NEW.last_operation_kind = 'promote'
                    AND NEW.last_operation_transfer_path
                        = 'backup_restore'
                    AND (NEW.last_operation_restore_completed_at
                            IS NULL
                        OR from_revoked IS NULL
                        OR from_revoked
                            > NEW.last_operation_restore_completed_at))
            THEN
                PERFORM app.guard_fail();
            END IF;
            -- Operation identifiers are never reused, as slice
            -- 0002: the ledger entry for the current operation
            -- is written last in its transaction, so a fresh
            -- identifier is never present here yet.
            IF EXISTS (
                SELECT 1 FROM app.account_operation_ledger_entries
                WHERE account_id = NEW.account_id
                    AND operation_id = NEW.last_operation_id
            ) THEN
                PERFORM app.guard_fail();
            END IF;
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

-- ---------------------------------------------------------------------
-- Deferred bundle validator, the slice 0031 body verbatim
-- with the axes hunk: the twelve axes, the first begin
-- instant and the candidate enrollment instant are read
-- with the head, a legacy-provable enrollment (no begin
-- reference, or the candidate enrolled before the first
-- begin) carries no axes and no reauth and a full axis set
-- there fails closed, a grandfather enrollment or
-- backup-restore promote is admitted as the committed
-- pre-axes state it is, a full-axis enrollment is judged
-- against its begin reference inside the half-open pending
-- window, the slot relation the domain judges, a trusted
-- actor the active primary pointer on the legacy,
-- grandfather and full-axis branches alike (with
-- vault-password or biometric reauth beside full axes)
-- or the recovery key with neither actor nor reauth, the
-- last event exact as the later of the recorded and
-- pending event instants on every recorded branch beside
-- a consumed, pending, cancelled or empty slot, a
-- full-axis backup-restore promote is judged
-- against the source revocation, the restore window and
-- the freshness axes exact, and direct promote, revoke and
-- the null kind carry no axes, so the deferred judgment
-- admits exactly the shapes the widened matrix admits and
-- no other committed state changes admissibility. The
-- constraint triggers of slices 0002 and 0026 stand; no
-- trigger is created, dropped or retargeted here.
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
    head_last_operation_pending_id uuid;
    head_last_operation_pending_fingerprint_digest bytea;
    head_last_operation_pending_platform_digest bytea;
    head_last_operation_pending_digest_version bigint;
    head_last_operation_snapshot_sequence bigint;
    head_last_operation_begin_operation_id uuid;
    head_last_operation_complete_operation_id uuid;
    head_last_operation_manifest_digest bytea;
    head_last_operation_restore_completed_at timestamptz;
    head_last_operation_latest_complete_sequence bigint;
    head_last_operation_writing_present boolean;
    head_last_operation_newer_complete_all_unusable boolean;
    head_pending_fingerprint_digest bytea;
    head_pending_platform_digest bytea;
    head_pending_digest_version bigint;
    first_begun_at timestamptz;
    candidate_enrolled timestamptz;
    from_revoked timestamptz;
    legacy_provable boolean;
    enroll_axes_full boolean;
    promote_axes_full boolean;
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
           last_operation_pending_id,
           last_operation_pending_fingerprint_digest,
           last_operation_pending_platform_digest,
           last_operation_pending_digest_version,
           last_operation_snapshot_sequence,
           last_operation_begin_operation_id,
           last_operation_complete_operation_id,
           last_operation_manifest_digest,
           last_operation_restore_completed_at,
           last_operation_latest_complete_sequence,
           last_operation_writing_present,
           last_operation_newer_complete_all_unusable,
           pending_id, pending_candidate_device_id,
           pending_status, pending_fingerprint_digest,
           pending_platform_digest, pending_digest_version,
           pending_created_at,
           pending_terminal_at, pending_cancelled_by_device_id
        INTO head_primary, head_generation, head_created,
             head_last_event, head_operation_id, head_kind,
             head_recorded,
             head_target, head_from, head_actor,
             head_enrollment_method, head_reauth_method,
             head_transfer_path,
             head_was_primary,
             head_last_operation_pending_id,
             head_last_operation_pending_fingerprint_digest,
             head_last_operation_pending_platform_digest,
             head_last_operation_pending_digest_version,
             head_last_operation_snapshot_sequence,
             head_last_operation_begin_operation_id,
             head_last_operation_complete_operation_id,
             head_last_operation_manifest_digest,
             head_last_operation_restore_completed_at,
             head_last_operation_latest_complete_sequence,
             head_last_operation_writing_present,
             head_last_operation_newer_complete_all_unusable,
             head_pending_id, head_pending_candidate,
             head_pending_status,
             head_pending_fingerprint_digest,
             head_pending_platform_digest,
             head_pending_digest_version,
             head_pending_created,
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
    SELECT min(begun_at) INTO first_begun_at
        FROM app.account_pending_device_begin_refs
        WHERE account_id = NEW.account_id;
    SELECT enrolled_at INTO candidate_enrolled
        FROM app.account_devices
        WHERE account_id = NEW.account_id
            AND device_id = head_target;
    SELECT revoked_at INTO from_revoked
        FROM app.account_devices
        WHERE account_id = NEW.account_id
            AND device_id = head_from;
    legacy_provable := head_kind = 'enroll'
        AND (ref_count = 0
            OR COALESCE(candidate_enrolled < first_begun_at,
                false));
    enroll_axes_full :=
        head_last_operation_pending_id IS NOT NULL
        AND head_last_operation_pending_fingerprint_digest
            IS NOT NULL
        AND head_last_operation_pending_platform_digest
            IS NOT NULL
        AND head_last_operation_pending_digest_version
            IS NOT NULL;
    promote_axes_full :=
        head_last_operation_snapshot_sequence IS NOT NULL
        AND head_last_operation_begin_operation_id IS NOT NULL
        AND head_last_operation_complete_operation_id IS NOT NULL
        AND head_last_operation_manifest_digest IS NOT NULL
        AND head_last_operation_restore_completed_at IS NOT NULL
        AND head_last_operation_latest_complete_sequence
            IS NOT NULL
        AND head_last_operation_writing_present IS NOT NULL
        AND head_last_operation_newer_complete_all_unusable
            IS NOT NULL;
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
        -- Every recorded branch: the last event is exact
        -- as the later of the recorded instant and the
        -- pending event instant (the terminal instant
        -- beside a consumed or cancelled slot, the begin
        -- instant beside a pending slot, no pending
        -- instant beside an empty slot), so a begin or
        -- cancel after the recorded operation in a later
        -- second stands and no other last event does.
        OR (head_kind IS NOT NULL
            AND head_last_event IS DISTINCT FROM GREATEST(
                head_recorded,
                COALESCE(head_pending_terminal,
                    head_pending_created)))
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
        IF head_last_operation_pending_id IS NOT NULL
            OR head_last_operation_pending_fingerprint_digest IS NOT NULL
            OR head_last_operation_pending_platform_digest IS NOT NULL
            OR head_last_operation_pending_digest_version IS NOT NULL
            OR head_last_operation_snapshot_sequence IS NOT NULL
            OR head_last_operation_begin_operation_id IS NOT NULL
            OR head_last_operation_complete_operation_id IS NOT NULL
            OR head_last_operation_manifest_digest IS NOT NULL
            OR head_last_operation_restore_completed_at IS NOT NULL
            OR head_last_operation_latest_complete_sequence IS NOT NULL
            OR head_last_operation_writing_present IS NOT NULL
            OR head_last_operation_newer_complete_all_unusable IS NOT NULL
        THEN
            PERFORM app.guard_fail();
        END IF;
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
            -- Promote axes beside an enrollment, or a partial
            -- pending axis set, is no grandfather shape.
            OR head_last_operation_snapshot_sequence IS NOT NULL
            OR head_last_operation_begin_operation_id IS NOT NULL
            OR head_last_operation_complete_operation_id IS NOT NULL
            OR head_last_operation_manifest_digest IS NOT NULL
            OR head_last_operation_restore_completed_at IS NOT NULL
            OR head_last_operation_latest_complete_sequence IS NOT NULL
            OR head_last_operation_writing_present IS NOT NULL
            OR head_last_operation_newer_complete_all_unusable IS NOT NULL
            OR NOT ((
                    head_last_operation_pending_id IS NULL
                    AND head_last_operation_pending_fingerprint_digest IS NULL
                    AND head_last_operation_pending_platform_digest IS NULL
                    AND head_last_operation_pending_digest_version IS NULL
                )
                OR enroll_axes_full)
            -- Legacy-provable enrollment (no begin reference,
            -- or the candidate enrolled before the first
            -- begin) carries no axes and no reauth; a full
            -- axis set there is an upgrade claim the bundle
            -- cannot prove.
            OR (legacy_provable
                AND (enroll_axes_full
                    OR head_reauth_method IS NOT NULL))
            -- Grandfather enrollment: every axis null and no
            -- reauth, exactly the pre-axes head.
            OR (NOT legacy_provable
                AND NOT enroll_axes_full
                AND head_reauth_method IS NOT NULL)
            OR (head_enrollment_method = 'trusted_device_approval'
                AND NOT EXISTS (
                    SELECT 1 FROM app.account_devices
                    WHERE account_id = NEW.account_id
                        AND device_id = head_actor
                        AND status = 'active'
                ))
            -- A trusted actor is the primary pointer on
            -- every enroll branch, legacy and grandfather
            -- included; only the reauth demand is
            -- full-axis alone.
            OR (head_enrollment_method
                    = 'trusted_device_approval'
                AND head_actor IS DISTINCT FROM head_primary)
            OR (enroll_axes_full
                AND head_enrollment_method
                    = 'trusted_device_approval'
                AND (head_reauth_method IS NULL
                    OR head_reauth_method NOT IN (
                        'vault_password', 'biometric_current_set'
                    )))
            OR (head_enrollment_method = 'recovery_key'
                AND head_actor IS NOT NULL)
            OR (enroll_axes_full
                AND head_enrollment_method = 'recovery_key'
                AND head_reauth_method IS NOT NULL)
            -- Full axes: the begin reference exists and the
            -- recorded instant lies in the half-open pending
            -- window after it.
            OR (enroll_axes_full
                AND NOT EXISTS (
                    SELECT 1
                    FROM app.account_pending_device_begin_refs
                    WHERE account_id = NEW.account_id
                        AND pending_id
                            = head_last_operation_pending_id
                        AND EXTRACT(EPOCH FROM head_recorded)
                            - EXTRACT(EPOCH FROM begun_at) >= 0
                        AND EXTRACT(EPOCH FROM head_recorded)
                            - EXTRACT(EPOCH FROM begun_at) < 900
                ))
            -- Slot relation of a full-axis enrollment, as
            -- the domain judges it: the slot is never empty;
            -- the consumed slot of this enrollment matches
            -- identifier, candidate, digests, version and
            -- recorded instant exact; any other slot is
            -- pending or cancelled begun no earlier than
            -- the recorded instant.
            OR (enroll_axes_full
                AND (head_pending_status IS NULL
                    OR (head_pending_id
                            = head_last_operation_pending_id
                        AND NOT (
                            head_pending_status = 'consumed'
                            AND head_pending_candidate = head_target
                            AND head_pending_fingerprint_digest
                                = head_last_operation_pending_fingerprint_digest
                            AND head_pending_platform_digest
                                = head_last_operation_pending_platform_digest
                            AND head_pending_digest_version
                                = head_last_operation_pending_digest_version
                            AND head_pending_terminal
                                = head_recorded
                        ))
                    OR (head_pending_id
                            <> head_last_operation_pending_id
                        AND NOT (
                            head_pending_status IN (
                                'pending', 'cancelled'
                            )
                            AND head_pending_created
                                >= head_recorded
                        ))))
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
            OR head_last_operation_pending_id IS NOT NULL
            OR head_last_operation_pending_fingerprint_digest IS NOT NULL
            OR head_last_operation_pending_platform_digest IS NOT NULL
            OR head_last_operation_pending_digest_version IS NOT NULL
            OR head_last_operation_snapshot_sequence IS NOT NULL
            OR head_last_operation_begin_operation_id IS NOT NULL
            OR head_last_operation_complete_operation_id IS NOT NULL
            OR head_last_operation_manifest_digest IS NOT NULL
            OR head_last_operation_restore_completed_at IS NOT NULL
            OR head_last_operation_latest_complete_sequence IS NOT NULL
            OR head_last_operation_writing_present IS NOT NULL
            OR head_last_operation_newer_complete_all_unusable IS NOT NULL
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
            OR head_last_operation_pending_id IS NOT NULL
            OR head_last_operation_pending_fingerprint_digest IS NOT NULL
            OR head_last_operation_pending_platform_digest IS NOT NULL
            OR head_last_operation_pending_digest_version IS NOT NULL
            OR (head_transfer_path = 'direct_transfer'
                AND (head_actor IS DISTINCT FROM head_from
                    OR head_reauth_method IS NULL
                    OR head_reauth_method NOT IN (
                        'vault_password', 'biometric_current_set'
                    )
                    OR head_last_operation_snapshot_sequence IS NOT NULL
                    OR head_last_operation_begin_operation_id IS NOT NULL
                    OR head_last_operation_complete_operation_id IS NOT NULL
                    OR head_last_operation_manifest_digest IS NOT NULL
                    OR head_last_operation_restore_completed_at IS NOT NULL
                    OR head_last_operation_latest_complete_sequence IS NOT NULL
                    OR head_last_operation_writing_present IS NOT NULL
                    OR head_last_operation_newer_complete_all_unusable IS NOT NULL))
            OR (head_transfer_path = 'backup_restore'
                AND (head_actor IS NOT NULL
                    OR NOT EXISTS (
                        SELECT 1 FROM app.account_devices
                        WHERE account_id = NEW.account_id
                            AND device_id = head_from
                            AND status = 'revoked'
                    )
                    OR NOT ((
                            head_last_operation_snapshot_sequence IS NULL
                            AND head_last_operation_begin_operation_id IS NULL
                            AND head_last_operation_complete_operation_id IS NULL
                            AND head_last_operation_manifest_digest IS NULL
                            AND head_last_operation_restore_completed_at IS NULL
                            AND head_last_operation_latest_complete_sequence IS NULL
                            AND head_last_operation_writing_present IS NULL
                            AND head_last_operation_newer_complete_all_unusable IS NULL
                            AND head_reauth_method
                                = 'recovery_key'
                        )
                        OR (
                            promote_axes_full
                            AND head_reauth_method IN (
                                'vault_password', 'recovery_key'
                            )
                            AND head_last_operation_snapshot_sequence
                                BETWEEN 1 AND 1000000000
                            AND head_last_operation_latest_complete_sequence
                                BETWEEN 1 AND 1000000000
                            AND head_last_operation_latest_complete_sequence
                                >= head_last_operation_snapshot_sequence
                            AND head_last_operation_writing_present
                                IS FALSE
                            AND (
                                head_last_operation_snapshot_sequence
                                    = head_last_operation_latest_complete_sequence
                                OR head_last_operation_newer_complete_all_unusable
                                    IS TRUE
                            )
                            AND octet_length(
                                head_last_operation_manifest_digest
                            ) = 32
                            AND head_last_operation_manifest_digest
                                <> '\x0000000000000000000000000000000000000000000000000000000000000000'::bytea
                            AND head_last_operation_begin_operation_id
                                <> head_last_operation_complete_operation_id
                            AND head_last_operation_begin_operation_id
                                <> head_operation_id
                            AND head_last_operation_complete_operation_id
                                <> head_operation_id
                            AND from_revoked IS NOT NULL
                            AND from_revoked
                                <= head_last_operation_restore_completed_at
                            AND head_last_operation_restore_completed_at
                                <= head_recorded
                            AND EXTRACT(EPOCH FROM head_recorded)
                                - EXTRACT(EPOCH FROM
                                    head_last_operation_restore_completed_at)
                                < 2592000
                        ))))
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
-- is granted again; PUBLIC is revoked again on both replaced
-- functions, so no auto-grant a drifted default-privilege
-- row could have applied at CREATE OR REPLACE time survives
-- on either. The worker role ends granted nothing.
REVOKE ALL ON FUNCTION app.guard_account_device_registries()
    FROM PUBLIC;
REVOKE ALL ON FUNCTION app.validate_account_device_registry()
    FROM PUBLIC;

COMMIT;
