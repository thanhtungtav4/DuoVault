-- DuetVault pending device enrollment schema, slice 0026.
-- DRAFT / NHAP: NOT APPLIED, NOT PARSER-VERIFIED.
-- Chua ap dung vao bat ky co so du lieu nao, chua duoc kiem chung
-- bang trinh phan tich cu phap cua PostgreSQL 17, va khong phai
-- bang chung cho bat ky cong kiem soat nao (khong tick gate, khong
-- nang AC, khong khoa crypto).
-- Target dialect: PostgreSQL 17, plain SQL only. This is the
-- seventh append-after-grants slice and the second ALTER slice
-- of the append-after-grants chain: it runs only after
-- bootstrap 0000 and migrations 0001..0025, applied only by
-- the future G1 migration executor in the same single pinned
-- session that ran the chain (connected as duetvault_migrator
-- with SET ROLE duetvault_owner already issued, search_path
-- pinned to '', advisory lock held, session_replication_role
-- at its 'origin' default, files sent byte-identical with the
-- runner equivalent of ON_ERROR_STOP). Slices 0002 and 0019
-- are immutable: this slice edits neither file, asserts
-- neither the 0019 inventory nor its grant matrix again, and
-- carries its own fail-closed preflight (the exact session
-- and roles, the exact 26 applied rows
-- 1:0001_foundation.sql through 26:0026_pending_device.sql
-- including this file's own row, which the executor inserts
-- in the same transaction before sending the file, the
-- owner-owned schema app with its exact ACL, the exact
-- pre-state catalog of its two target tables by definition,
-- not by name alone -- columns by name, namespace-qualified
-- type and nullability in position order with collation and
-- no column ACL or dropped column, every constraint by
-- validated, deferrable, inheritance, local and namespace
-- flags, its conkey and confkey column lists, confrelid
-- target and actions, its backing index, the
-- referenced constraint identity (contype, conkey and
-- conindid) for a foreign key, and for a check
-- constraint the md5 of the normalized pg_get_expr(conbin)
-- token stream plus the exact literal multiset, every index
-- by its flags, key count, access method, tablespace,
-- options, indkey columns, indclass operator classes,
-- indcollation collations, indoption ordering and the
-- normalized indpred predicate, every user trigger by
-- tgtype, tgdeferrable, tginitdeferred, enabled state,
-- tgqual IS NULL, tgattr empty, no arguments or transition
-- tables and its constraint binding, the internal RI
-- triggers of the four foreign keys touching the target
-- tables, no pg_rewrite rule, no row security and no policy,
-- the exact relacl of the two tables, guard_fail and the
-- three functions it replaces by owner, attributes, return
-- type, exact proacl and body digest, the exact
-- default-privilege rows slice 0019 left for the four roles
-- (so a planted auto-grant to the worker role or excess app
-- privileges cannot land on the new table or function at
-- CREATE time), and no pre-existing
-- pending device object -- so a planted or redefined column,
-- constraint, index, trigger, rule, ACL or function body on
-- a target table fails here instead of being adopted or
-- silently widened). Running the chain by hand (for example
-- in psql) is not a valid path: without executor-created
-- state this file fails its preflight on purpose.
-- This slice closes the persistence lag of the pending device
-- enrollment slot behind the domain: the registry head gains
-- the one pending slot (pending and candidate identifiers,
-- the opaque fingerprint and platform digests of exactly 32
-- bytes, digest version 1, status pending, consumed or
-- cancelled, creation, expiry exactly 900 seconds after
-- creation, terminal instant and cancelling device, the
-- closed null and present matrix per status), and one new
-- append-only table records every successful begin forever
-- for permanent pending-identifier deduplication and the
-- begin rate ceiling (at most 5 begins in any half-open hour
-- window and 10 in any half-open day window per account).
-- Every new column is nullable with no default, this
-- migration backfills nothing, and an existing head keeps the
-- empty slot, which the guards and validator treat as the
-- feasible legacy state beside devices enrolled before this
-- slice. Out of scope, recorded in the design note: pending
-- device audit and notification kinds, the H4 former
-- recipient lifecycle, and every endpoint, assertion and
-- fan-out obligation.
-- State guards (end of file) enforce, in the database itself:
-- PD-B1 the pending slot matrix (identifiers never nil, the
-- candidate never the primary pointer while pending or
-- cancelled and the primary only once consumed, when a later
-- promote of the enrolled candidate moves the pointer onto
-- it with the slot kept exact, both digests exactly
-- 32 bytes and never all zero, digest version exactly 1,
-- whole-second instants, expiry the exact 900 second epoch
-- difference, terminal instant in the half-open window
-- exactly in the terminal states, cancelling device exactly
-- in the cancelled state, a present slot only past genesis);
-- PD-B2 the head transition shape (exactly one of recorded
-- operation, pending begin or pending cancel per head write,
-- generation exactly one step, last event monotone inside
-- the clock window, the primary pointer moving only on
-- promote, begin and cancel keeping every last-operation
-- axis exact, previous-bundle completeness including the
-- begin reference of a present slot); PD-B3 begin (from an
-- empty, terminal or expired slot only, a pending slot
-- inside its window never overwritten, candidate never
-- enrolled for the account and never the primary, pending
-- identifier never begun before, the rate ceiling counted
-- over the permanent references in the head guard, the
-- reference guard and the deferred validator); PD-B4 cancel
-- (pending to cancelled only, every other slot axis exact,
-- terminal instant in the half-open window, by the candidate
-- itself or the current primary while active); PD-B5 the
-- recorded operations of slice 0002 with the slot axis
-- (enroll only over the exact pending slot of its target
-- inside its window, consumed in the same head write and
-- matched again at the entry insert, revoke and promote
-- keeping the whole slot exact, operation identifiers never
-- reused, the active-device and enrollment-rate ceilings
-- unchanged); PD-B6 the append-only begin references (insert
-- immediately after the head begin matching slot, begun
-- instant and resulting generation exact, update and delete
-- blocked, no candidate, digest, address or token axis);
-- PD-B7 the deferred validator mirroring the feasible part
-- of domain rehydrate over head, entries and references,
-- the legacy empty slot beside pre-slice devices included;
-- PD-B8 the ALTER protocol in this one transaction (nullable
-- columns with no default and no backfill, every new
-- constraint added NOT VALID under a _0026 name, validated
-- against the existing rows, then renamed to its canonical
-- name, no slice 0002 constraint dropped or widened) and
-- the append-after-grants ACL (the slice 0019 grants on the
-- head and entries standing unchanged, the exact slice 0019
-- default-privilege rows pinned in the preflight, PUBLIC,
-- worker and app privileges all revoked on the new table
-- before select and insert alone are granted back to the app
-- role, PUBLIC revoked on every replaced or new function,
-- the worker role granted nothing), checked statically by
-- inventory, hash, marker and mutation fixtures.
-- Whether a request or cancellation assertion is genuine,
-- digest computation, recipient pinning and fan-out, and
-- every endpoint effect are the caller's side; see design
-- note.

BEGIN;

-- ---------------------------------------------------------------------
-- Preflight, fail-closed, in the append-after-grants shape: the
-- exact executor session and roles of slice 0019, the exact 26
-- applied rows including this file's own row, schema app owned
-- by the owner with its exact ACL, the exact pre-state
-- catalog of the two target tables this ALTER touches or pins
-- (account_device_registries and account_devices) by
-- definition, not by name alone, no pre-existing pending
-- device object, guard_fail plus the three replaced
-- functions by owner, attributes, return type, exact proacl
-- and body digest, and the exact default-privilege rows
-- slice 0019 left for the four roles. Drift elsewhere in
-- the earlier inventory or grant matrix after those slices
-- ran is not re-asserted
-- here: it rests on the reviewed chain, the executor state
-- assert and operations, as recorded in the design note. The
-- one generic preflight error carries no detail.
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
        RAISE EXCEPTION 'duetvault pending device preflight failed';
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
        RAISE EXCEPTION 'duetvault pending device preflight failed';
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
        RAISE EXCEPTION 'duetvault pending device preflight failed';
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
        RAISE EXCEPTION 'duetvault pending device preflight failed';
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
        RAISE EXCEPTION 'duetvault pending device preflight failed';
    END IF;
    -- Schemas app and migration belong to the owner, the state
    -- table belongs to the owner, and the applied rows are
    -- exactly the 26 version and name pairs of the chain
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
            FROM migration.applied_migrations) <> 26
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
                '26:0026_pending_device.sql'] THEN
        RAISE EXCEPTION 'duetvault pending device preflight failed';
    END IF;
    -- The two target tables exist in schema app under the
    -- owner with the slice 0019 table attributes, guard_fail
    -- and the three functions this slice replaces exist with
    -- their exact frozen attributes and body digests and no
    -- PUBLIC privilege (their exact proacl and return types
    -- are pinned with the ACL block below), and no pending
    -- device object of this slice pre-exists: a planted or
    -- drifted guard or validator body, guard_fail included,
    -- fails here instead of being replaced over.
    IF (SELECT count(*) FROM pg_class
            WHERE relnamespace = app_schema_oid
                AND relkind = 'r'
                AND relname IN ('account_device_registries',
                    'account_devices')
                AND relowner = owner_oid
                AND NOT relrowsecurity
                AND NOT relforcerowsecurity
                AND relpersistence = 'p'
                AND relreplident = 'd'
                AND NOT relispartition
                AND NOT relhassubclass
                AND relacl IS NOT NULL
                AND NOT EXISTS (
                    SELECT 1
                    FROM aclexplode(
                        nullif(relacl, '{}'::aclitem[])) AS a
                    WHERE a.grantee = 0)) <> 2
        OR EXISTS (
            SELECT 1 FROM pg_policy AS p
            JOIN pg_class AS c ON c.oid = p.polrelid
            WHERE c.relnamespace = app_schema_oid
                AND c.relname IN ('account_device_registries',
                    'account_devices'))
        OR EXISTS (
            SELECT 1 FROM pg_class
            WHERE relnamespace = app_schema_oid
                AND relname IN (
                    'account_pending_device_begin_refs',
                    'pk_account_pending_device_begin_refs',
                    'uq_account_pending_device_begin_refs_generation',
                    'ix_account_pending_device_begin_refs_begun'))
        OR EXISTS (
            SELECT 1 FROM pg_proc
            WHERE pronamespace = app_schema_oid
                AND proname
                    = 'guard_account_pending_device_begin_refs')
        OR EXISTS (
            SELECT 1 FROM pg_trigger
            WHERE tgname IN (
                'trg_account_pending_device_begin_refs_guard',
                'trg_account_pending_device_begin_refs_valid'))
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
                AND md5(prosrc) = '7f57d336eb05a3cf0f0297c9cf59721d'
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
                AND md5(prosrc) = '26f0cb601810e8e658e4bbc6f1d074b8'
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
                AND md5(prosrc) = 'f24d1169524924101d4559950ea89f2e'
                AND proacl IS NOT NULL
                AND NOT EXISTS (
                    SELECT 1
                    FROM aclexplode(
                        nullif(proacl, '{}'::aclitem[])) AS a
                    WHERE a.grantee = 0)) THEN
        RAISE EXCEPTION 'duetvault pending device preflight failed';
    END IF;
    -- The exact pre-state catalog of the two target tables:
    -- columns by name, namespace-qualified type and
    -- nullability in position order (so no pending column of
    -- this slice pre-exists and no axis was added, dropped,
    -- retyped or reordered since slice 0002), no default,
    -- identity or generated axis on any target column,
    -- constraints by name, type and validated flag including
    -- the constraint-trigger rows (so no _0026 constraint
    -- pre-exists), indexes by name with every index valid,
    -- ready and live under the owner, and triggers by name
    -- and function with none disabled. The definition hashes,
    -- exact ACLs and rule assert below pin what these name
    -- arrays cannot: the definition behind each name.
    IF EXISTS (
            SELECT 1 FROM pg_attribute AS a
            JOIN pg_class AS c ON c.oid = a.attrelid
            WHERE c.relnamespace = app_schema_oid
                AND c.relname IN ('account_device_registries',
                    'account_devices')
                AND a.attnum > 0 AND NOT a.attisdropped
                AND (a.atthasdef OR a.attidentity <> ''
                    OR a.attgenerated <> ''))
        OR EXISTS (
            SELECT 1 FROM pg_index AS ix
            JOIN pg_class AS ic ON ic.oid = ix.indexrelid
            JOIN pg_class AS t ON t.oid = ix.indrelid
            WHERE t.relnamespace = app_schema_oid
                AND t.relname IN ('account_device_registries',
                    'account_devices')
                AND (ic.relowner <> owner_oid
                    OR NOT ix.indisvalid OR NOT ix.indisready
                    OR NOT ix.indislive))
        OR EXISTS (
            SELECT 1 FROM pg_trigger AS tg
            JOIN pg_class AS t ON t.oid = tg.tgrelid
            JOIN pg_proc AS p ON p.oid = tg.tgfoid
            WHERE t.relnamespace = app_schema_oid
                AND t.relname IN ('account_device_registries',
                    'account_devices')
                AND NOT tg.tgisinternal
                AND (tg.tgenabled <> 'O'
                    OR p.pronamespace <> app_schema_oid))
        OR (SELECT array_agg(
                a.attname::text || ':' || tn.nspname::text
                    || '.' || ty.typname::text
                    || ':' || a.attnotnull::text
                ORDER BY a.attnum)
            FROM pg_attribute AS a
            JOIN pg_class AS c ON c.oid = a.attrelid
            JOIN pg_type AS ty ON ty.oid = a.atttypid
            JOIN pg_namespace AS tn ON tn.oid = ty.typnamespace
            WHERE c.relnamespace = app_schema_oid
                AND c.relname = 'account_device_registries'
                AND a.attnum > 0 AND NOT a.attisdropped)
            IS DISTINCT FROM ARRAY[
                'account_id:pg_catalog.uuid:true',
                'primary_device_id:pg_catalog.uuid:true',
                'generation:pg_catalog.int8:true',
                'created_at:pg_catalog.timestamptz:true',
                'last_event_at:pg_catalog.timestamptz:true',
                'last_operation_id:pg_catalog.uuid:false',
                'last_operation_kind:pg_catalog.text:false',
                'last_operation_recorded_at:pg_catalog.timestamptz:false',
                'last_operation_resulting_primary_device_id:pg_catalog.uuid:false',
                'last_operation_target_device_id:pg_catalog.uuid:false',
                'last_operation_from_device_id:pg_catalog.uuid:false',
                'last_operation_actor_device_id:pg_catalog.uuid:false',
                'last_operation_enrollment_method:pg_catalog.text:false',
                'last_operation_reauth_method:pg_catalog.text:false',
                'last_operation_transfer_path:pg_catalog.text:false',
                'last_operation_was_primary:pg_catalog.bool:false',
                'last_operation_vault_snapshot_id:pg_catalog.uuid:false']
        OR (SELECT array_agg(
                con.conname::text || ':' || con.contype::text
                    || ':' || con.convalidated::text
                ORDER BY con.conname COLLATE "C")
            FROM pg_constraint AS con
            JOIN pg_class AS c ON c.oid = con.conrelid
            WHERE c.relnamespace = app_schema_oid
                AND c.relname = 'account_device_registries')
            IS DISTINCT FROM ARRAY[
                'ck_account_device_registries_enrollment_method:c:true',
                'ck_account_device_registries_generation:c:true',
                'ck_account_device_registries_ids_not_nil:c:true',
                'ck_account_device_registries_last_event_after_created:c:true',
                'ck_account_device_registries_last_operation_kind:c:true',
                'ck_account_device_registries_last_operation_matrix:c:true',
                'ck_account_device_registries_reauth_method:c:true',
                'ck_account_device_registries_transfer_path:c:true',
                'fk_account_device_registries_account:f:true',
                'pk_account_device_registries:p:true',
                'trg_account_device_registries_valid:t:true']
        OR (SELECT array_agg(ic.relname::text
                ORDER BY ic.relname COLLATE "C")
            FROM pg_index AS ix
            JOIN pg_class AS ic ON ic.oid = ix.indexrelid
            JOIN pg_class AS t ON t.oid = ix.indrelid
            WHERE t.relnamespace = app_schema_oid
                AND t.relname = 'account_device_registries')
            IS DISTINCT FROM ARRAY[
                'pk_account_device_registries']
        OR (SELECT array_agg(
                tg.tgname::text || ':' || p.proname::text
                ORDER BY tg.tgname COLLATE "C")
            FROM pg_trigger AS tg
            JOIN pg_class AS t ON t.oid = tg.tgrelid
            JOIN pg_proc AS p ON p.oid = tg.tgfoid
            WHERE t.relnamespace = app_schema_oid
                AND t.relname = 'account_device_registries'
                AND NOT tg.tgisinternal)
            IS DISTINCT FROM ARRAY[
                'trg_account_device_registries_guard:guard_account_device_registries',
                'trg_account_device_registries_valid:validate_account_device_registry']
        OR (SELECT array_agg(
                a.attname::text || ':' || tn.nspname::text
                    || '.' || ty.typname::text
                    || ':' || a.attnotnull::text
                ORDER BY a.attnum)
            FROM pg_attribute AS a
            JOIN pg_class AS c ON c.oid = a.attrelid
            JOIN pg_type AS ty ON ty.oid = a.atttypid
            JOIN pg_namespace AS tn ON tn.oid = ty.typnamespace
            WHERE c.relnamespace = app_schema_oid
                AND c.relname = 'account_devices'
                AND a.attnum > 0 AND NOT a.attisdropped)
            IS DISTINCT FROM ARRAY[
                'account_id:pg_catalog.uuid:true',
                'device_id:pg_catalog.uuid:true',
                'status:pg_catalog.text:true',
                'enrolled_at:pg_catalog.timestamptz:true',
                'revoked_at:pg_catalog.timestamptz:false']
        OR (SELECT array_agg(
                con.conname::text || ':' || con.contype::text
                    || ':' || con.convalidated::text
                ORDER BY con.conname COLLATE "C")
            FROM pg_constraint AS con
            JOIN pg_class AS c ON c.oid = con.conrelid
            WHERE c.relnamespace = app_schema_oid
                AND c.relname = 'account_devices')
            IS DISTINCT FROM ARRAY[
                'ck_account_devices_ids_not_nil:c:true',
                'ck_account_devices_revoked_at:c:true',
                'ck_account_devices_status:c:true',
                'fk_account_devices_registry:f:true',
                'pk_account_devices:p:true',
                'trg_account_devices_valid:t:true',
                'uq_account_devices_device_id:u:true']
        OR (SELECT array_agg(ic.relname::text
                ORDER BY ic.relname COLLATE "C")
            FROM pg_index AS ix
            JOIN pg_class AS ic ON ic.oid = ix.indexrelid
            JOIN pg_class AS t ON t.oid = ix.indrelid
            WHERE t.relnamespace = app_schema_oid
                AND t.relname = 'account_devices')
            IS DISTINCT FROM ARRAY[
                'ix_account_devices_active', 'ix_account_devices_enrolled',
                'pk_account_devices', 'uq_account_devices_device_id']
        OR (SELECT array_agg(
                tg.tgname::text || ':' || p.proname::text
                ORDER BY tg.tgname COLLATE "C")
            FROM pg_trigger AS tg
            JOIN pg_class AS t ON t.oid = tg.tgrelid
            JOIN pg_proc AS p ON p.oid = tg.tgfoid
            WHERE t.relnamespace = app_schema_oid
                AND t.relname = 'account_devices'
                AND NOT tg.tgisinternal)
            IS DISTINCT FROM ARRAY[
                'trg_account_devices_guard:guard_account_devices',
                'trg_account_devices_valid:validate_account_device_registry'] THEN
        RAISE EXCEPTION 'duetvault pending device preflight failed';
    END IF;
    -- Definition hashes, derived by the static checker from
    -- the frozen slice 0002 inventory and file text
    -- (never copied from this file), so a same-named object
    -- recreated with a different definition fails here instead
    -- of passing on name alone. Constraints: all 18 rows on
    -- the two target tables (11 check, 2 foreign key, 2
    -- primary key, 1 unique, 2 constraint trigger) by table,
    -- name, type, validated, deferrable, deferred, no-inherit,
    -- local and inheritance-count flags, constraint namespace,
    -- conkey and confkey column lists in key order, confrelid
    -- as schema-qualified target table, confdeltype,
    -- confupdtype and confmatchtype, backing index name,
    -- the referenced constraint identity (its contype,
    -- conkey and conindid, so a primary key on a table
    -- outside the targets swapped for a unique
    -- constraint over the same columns under the same
    -- pk_ name fails instead of passing on the
    -- unchanged conindid name alone), and
    -- for a check constraint the md5 of the normalized
    -- pg_get_expr(conbin) token stream plus the md5 of its
    -- exact literal multiset. The normalization chain below
    -- erases only deparse spelling: case (the literal multiset
    -- beside it keeps literal case exact), pg_catalog
    -- qualification, a cast immediately after a string
    -- literal (a cast on a column or expression is retained:
    -- generation::text >= '1' and
    -- created_at::date fail), EXTRACT against
    -- date_part('epoch', ...), IN against = ANY (ARRAY[...]),
    -- NOT IN against <> ALL (ARRAY[...]), a quoted integer
    -- constant only beside a bigint or numeric cast (beside
    -- a text cast its quotes and its literal-multiset entry
    -- stay), parentheses and brackets as spacing, and cast
    -- spacing; the checker expands each source BETWEEN to the
    -- >= / <= form PostgreSQL deparses, and its canonicalizer
    -- mirrors this chain token for token. Token order,
    -- operators, identifiers and literals stay pinned; a
    -- regrouping that preserves the exact token stream is the
    -- one form not distinguished.
    -- Indexes: all 5 by name, namespace, table, unique,
    -- primary, nulls-not-distinct, immediate, clustered,
    -- exclusion, replica-identity, valid, ready and live
    -- flags, attribute and key counts, access method,
    -- tablespace, options, indkey columns, indclass operator
    -- classes, indcollation collations as
    -- schema.name:provider:deterministic, indoption ordering,
    -- the normalized indpred predicate and indexprs IS NULL.
    -- User triggers: all 4 by name, table, schema-qualified
    -- function, tgtype, tgdeferrable, tginitdeferred, enabled
    -- state, tgqual IS NULL, tgattr empty, no arguments, no
    -- transition tables and constraint binding. Internal RI
    -- triggers of the four foreign keys touching the target
    -- tables: all 16 by constraint, table, schema-qualified
    -- function, tgtype, deferrable flags, enabled state and
    -- tgqual IS NULL, with no other internal trigger on a
    -- target table. Columns: all 22 by table, name,
    -- attcollation as schema.name:provider:deterministic (or
    -- none for a non-collatable type), attacl IS NULL and
    -- atttypmod, with no dropped column anywhere on the two
    -- tables.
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
                AND c.relname IN ('account_device_registries', 'account_devices')), ''),
            'UTF8')), 'hex')
            <> 'c63919f9153c2955cd4b7ea350ebabe529f665702d3b4c6211283832cef1a262'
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
                AND t.relname IN ('account_device_registries', 'account_devices')), ''),
            'UTF8')), 'hex')
            <> '6ed3a80838e45ed22e2fd6ec47040b29fe4cca0509cd997ab4844dc6bf3bc426'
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
                AND t.relname IN ('account_device_registries', 'account_devices')
                AND NOT tg.tgisinternal), ''), 'UTF8')), 'hex')
            <> '1bfc83480e1d1c12fc4b2e97b38e5f71cc18716801badb099e7d9610d636e956'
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
                            AND relname IN ('account_device_registries', 'account_devices'))
                    OR con.confrelid IN (
                        SELECT oid FROM pg_class
                        WHERE relnamespace = app_schema_oid
                            AND relname IN ('account_device_registries', 'account_devices')))),
            ''), 'UTF8')), 'hex')
            <> '6178f3b3458695c09382fb413fca449c780c7b43ef3007be31bc6f4988e84e74'
        OR EXISTS (
            SELECT 1 FROM pg_trigger AS tg
            JOIN pg_class AS t ON t.oid = tg.tgrelid
            WHERE t.relnamespace = app_schema_oid
                AND t.relname IN ('account_device_registries', 'account_devices')
                AND tg.tgisinternal
                AND NOT EXISTS (
                    SELECT 1 FROM pg_constraint AS con
                    WHERE con.oid = tg.tgconstraint
                        AND con.contype = 'f'
                        AND (con.conrelid IN (
                                SELECT oid FROM pg_class
                                WHERE relnamespace = app_schema_oid
                                    AND relname IN (
                                        'account_device_registries', 'account_devices'))
                            OR con.confrelid IN (
                                SELECT oid FROM pg_class
                                WHERE relnamespace = app_schema_oid
                                    AND relname IN (
                                        'account_device_registries', 'account_devices')))))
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
                AND c.relname IN ('account_device_registries', 'account_devices')
                AND a.attnum > 0 AND NOT a.attisdropped), ''),
            'UTF8')), 'hex')
            <> 'e59355c59d884d9e2d025e0d6e895f6eaf1006a5226444b214371b88cdb2172e'
        OR EXISTS (
            SELECT 1 FROM pg_attribute AS a
            JOIN pg_class AS c ON c.oid = a.attrelid
            WHERE c.relnamespace = app_schema_oid
                AND c.relname IN ('account_device_registries', 'account_devices')
                AND a.attnum > 0 AND a.attisdropped) THEN
        RAISE EXCEPTION 'duetvault pending device preflight failed';
    END IF;
    -- Exact ACLs, not merely no PUBLIC entry: the relacl of
    -- the two target tables (the owner entry for every table
    -- privilege plus exactly the slice 0019 app select,
    -- insert and update grants, every entry granted by the
    -- owner and none grantable, a PUBLIC or unknown grantee
    -- or grantor rendering as '-'), the nspacl of schema app
    -- (owner CREATE and USAGE, app and worker USAGE only),
    -- the proacl of guard_fail (owner, app and worker
    -- EXECUTE, the one direct-call helper slice 0019 grants)
    -- and of the three replaced functions (owner EXECUTE
    -- only), and the schema-qualified return type of all four
    -- functions, so a same-named function returning a type
    -- from another schema cannot stand in for a guard or
    -- validator.
    IF (SELECT array_agg(
                c.relname || ':' || coalesce(gr.rolname, '-')
                    || ':' || a.privilege_type
                    || ':' || a.is_grantable
                    || ':' || coalesce(gt.rolname, '-')
                ORDER BY c.relname COLLATE "C",
                    coalesce(gr.rolname, '-') COLLATE "C",
                    a.privilege_type COLLATE "C")
            FROM pg_class AS c
            CROSS JOIN LATERAL aclexplode(
                nullif(c.relacl, '{}'::aclitem[])) AS a
            LEFT JOIN pg_roles AS gr ON gr.oid = a.grantee
            LEFT JOIN pg_roles AS gt ON gt.oid = a.grantor
            WHERE c.relnamespace = app_schema_oid
                AND c.relname IN ('account_device_registries',
                    'account_devices'))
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
                'account_devices:duetvault_owner:UPDATE:false:duetvault_owner']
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
        RAISE EXCEPTION 'duetvault pending device preflight failed';
    END IF;
    -- The exact default-privilege rows slice 0019 left for
    -- the four roles: the owner revoke-PUBLIC set only --
    -- tables, sequences, functions and types in schemas app
    -- and migration, schemas globally (the global row renders
    -- its namespace as '-') -- every exploded entry the owner
    -- alone, granted by the owner and not grantable, and no
    -- row at all for the migrator, app or worker role. A
    -- planted ALTER DEFAULT PRIVILEGES grant to the worker
    -- role or excess app privileges in schema app would
    -- otherwise auto-apply to the begin references and the
    -- new guard function at CREATE time, past a final ACL
    -- that revoked PUBLIC alone; drift here fails closed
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
        RAISE EXCEPTION 'duetvault pending device preflight failed';
    END IF;
    -- No rewrite rule on a target table (a rule could rewrite
    -- or swallow the writes the guards expect to see), and the
    -- table storage shape the slices created: heap access
    -- method, no tablespace or storage options, indexes and
    -- triggers present, and the exact live column and check
    -- constraint counts.
    IF EXISTS (
            SELECT 1 FROM pg_rewrite AS rw
            JOIN pg_class AS c ON c.oid = rw.ev_class
            WHERE c.relnamespace = app_schema_oid
                AND c.relname IN ('account_device_registries', 'account_devices'))
        OR EXISTS (
            SELECT 1 FROM pg_class AS c
            WHERE c.relnamespace = app_schema_oid
                AND c.relname IN ('account_device_registries', 'account_devices')
                AND (c.relhasrules
                    OR c.reltablespace <> 0
                    OR c.reloptions IS NOT NULL
                    OR c.relam <> (SELECT oid FROM pg_am
                        WHERE amname = 'heap')
                    OR NOT c.relhasindex
                    OR NOT c.relhastriggers
                    OR c.relnatts <> CASE c.relname
                        WHEN 'account_device_registries' THEN 17
                        ELSE 5 END
                    OR c.relchecks <> CASE c.relname
                        WHEN 'account_device_registries' THEN 8
                        ELSE 3 END)) THEN
        RAISE EXCEPTION 'duetvault pending device preflight failed';
    END IF;
END
$$;


-- ---------------------------------------------------------------------
-- Pending slot columns on the registry head, nullable with no
-- default and no backfill: an existing head keeps every pending
-- axis null (the empty slot), which the pending matrix below
-- accepts exactly, so no existing row fails validation and no
-- row is rewritten. A head enrolled before this slice therefore
-- carries an empty slot beside its devices until its next
-- begin; the guards and validator below treat that legacy
-- empty slot as feasible and never demand a begin reference
-- for a pre-slice enrollment. The column additions take the
-- access exclusive lock on the head table and hold it to
-- commit, so no concurrent writer observes an intermediate
-- constraint state.
-- ---------------------------------------------------------------------
ALTER TABLE app.account_device_registries
    ADD COLUMN pending_id uuid,
    ADD COLUMN pending_candidate_device_id uuid,
    ADD COLUMN pending_fingerprint_digest bytea,
    ADD COLUMN pending_platform_digest bytea,
    ADD COLUMN pending_digest_version bigint,
    ADD COLUMN pending_status text,
    ADD COLUMN pending_created_at timestamptz,
    ADD COLUMN pending_expires_at timestamptz,
    ADD COLUMN pending_terminal_at timestamptz,
    ADD COLUMN pending_cancelled_by_device_id uuid;

-- New pending constraints only, added NOT VALID under a _0026
-- name, validated against the existing rows, then renamed to
-- the canonical name: no committed state ever carries an
-- unvalidated or doubly named constraint, and no slice 0002
-- constraint is dropped or widened. The matrix is two-way:
-- the empty slot is every axis null; a present slot carries
-- identifier, candidate, both digests and digest version,
-- status, creation and expiry in every state, the terminal
-- instant exactly in the terminal states and the cancelling
-- device exactly in the cancelled state. The candidate is
-- never the primary pointer while pending or cancelled; a
-- consumed slot may carry candidate equal to the primary,
-- because promoting the just-enrolled candidate moves the
-- pointer onto it while the consumed slot stays exact. Expiry
-- is the exact epoch difference of 900 seconds, never an
-- interval addition a timezone rule could shift, and the
-- terminal instant lies
-- in the half-open window [created, expires).
ALTER TABLE app.account_device_registries
    ADD CONSTRAINT ck_account_device_registries_pending_ids_0026
    CHECK (
        (pending_id IS NULL
            OR pending_id
                <> '00000000-0000-0000-0000-000000000000'::uuid)
        AND (pending_candidate_device_id IS NULL
            OR (pending_candidate_device_id
                    <> '00000000-0000-0000-0000-000000000000'::uuid
                AND (pending_candidate_device_id
                        <> primary_device_id
                    OR pending_status
                        IS NOT DISTINCT FROM 'consumed')))
        AND (pending_cancelled_by_device_id IS NULL
            OR pending_cancelled_by_device_id
                <> '00000000-0000-0000-0000-000000000000'::uuid)
    ) NOT VALID;
ALTER TABLE app.account_device_registries
    ADD CONSTRAINT ck_account_device_registries_pending_status_0026
    CHECK (
        pending_status IS NULL
        OR pending_status IN ('pending', 'consumed', 'cancelled')
    ) NOT VALID;
ALTER TABLE app.account_device_registries
    ADD CONSTRAINT ck_account_device_registries_pending_matrix_0026
    CHECK (
        (
            pending_status IS NULL
            AND pending_id IS NULL
            AND pending_candidate_device_id IS NULL
            AND pending_fingerprint_digest IS NULL
            AND pending_platform_digest IS NULL
            AND pending_digest_version IS NULL
            AND pending_created_at IS NULL
            AND pending_expires_at IS NULL
            AND pending_terminal_at IS NULL
            AND pending_cancelled_by_device_id IS NULL
        )
        OR (
            pending_status IS NOT NULL
            AND generation >= 2
            AND pending_id IS NOT NULL
            AND pending_candidate_device_id IS NOT NULL
            AND pending_fingerprint_digest IS NOT NULL
            AND octet_length(pending_fingerprint_digest) = 32
            AND pending_fingerprint_digest
                <> '\x0000000000000000000000000000000000000000000000000000000000000000'::bytea
            AND pending_platform_digest IS NOT NULL
            AND octet_length(pending_platform_digest) = 32
            AND pending_platform_digest
                <> '\x0000000000000000000000000000000000000000000000000000000000000000'::bytea
            AND pending_digest_version IS NOT NULL
            AND pending_digest_version = 1
            AND pending_created_at IS NOT NULL
            AND pending_created_at >= created_at
            AND pending_created_at <= last_event_at
            AND pending_expires_at IS NOT NULL
            AND EXTRACT(EPOCH FROM pending_expires_at)
                - EXTRACT(EPOCH FROM pending_created_at) = 900
            AND (
                (
                    pending_status = 'pending'
                    AND pending_terminal_at IS NULL
                    AND pending_cancelled_by_device_id IS NULL
                )
                OR (
                    pending_status = 'consumed'
                    AND pending_terminal_at IS NOT NULL
                    AND pending_terminal_at >= pending_created_at
                    AND pending_terminal_at < pending_expires_at
                    AND pending_terminal_at <= last_event_at
                    AND pending_cancelled_by_device_id IS NULL
                )
                OR (
                    pending_status = 'cancelled'
                    AND pending_terminal_at IS NOT NULL
                    AND pending_terminal_at >= pending_created_at
                    AND pending_terminal_at < pending_expires_at
                    AND pending_terminal_at <= last_event_at
                    AND pending_cancelled_by_device_id IS NOT NULL
                )
            )
        )
    ) NOT VALID;
ALTER TABLE app.account_device_registries
    ADD CONSTRAINT
        ck_account_device_registries_pending_whole_seconds_0026
    CHECK (
        (pending_created_at IS NULL
            OR EXTRACT(EPOCH FROM pending_created_at)
                = FLOOR(EXTRACT(EPOCH FROM pending_created_at)))
        AND (pending_expires_at IS NULL
            OR EXTRACT(EPOCH FROM pending_expires_at)
                = FLOOR(EXTRACT(EPOCH FROM pending_expires_at)))
        AND (pending_terminal_at IS NULL
            OR EXTRACT(EPOCH FROM pending_terminal_at)
                = FLOOR(EXTRACT(EPOCH FROM pending_terminal_at)))
    ) NOT VALID;
ALTER TABLE app.account_device_registries
    VALIDATE CONSTRAINT ck_account_device_registries_pending_ids_0026;
ALTER TABLE app.account_device_registries
    VALIDATE CONSTRAINT
        ck_account_device_registries_pending_status_0026;
ALTER TABLE app.account_device_registries
    VALIDATE CONSTRAINT
        ck_account_device_registries_pending_matrix_0026;
ALTER TABLE app.account_device_registries
    VALIDATE CONSTRAINT
        ck_account_device_registries_pending_whole_seconds_0026;
ALTER TABLE app.account_device_registries
    RENAME CONSTRAINT ck_account_device_registries_pending_ids_0026
    TO ck_account_device_registries_pending_ids;
ALTER TABLE app.account_device_registries
    RENAME CONSTRAINT
        ck_account_device_registries_pending_status_0026
    TO ck_account_device_registries_pending_status;
ALTER TABLE app.account_device_registries
    RENAME CONSTRAINT
        ck_account_device_registries_pending_matrix_0026
    TO ck_account_device_registries_pending_matrix;
ALTER TABLE app.account_device_registries
    RENAME CONSTRAINT
        ck_account_device_registries_pending_whole_seconds_0026
    TO ck_account_device_registries_pending_whole_seconds;

-- ---------------------------------------------------------------------
-- account_pending_device_begin_refs: one append-only reference
-- per successful pending begin, kept forever. The primary key
-- is the permanent pending-identifier deduplication (a pending
-- identifier is never reused for the account, consumed,
-- cancelled or expired), the begun instant is the rate
-- history (at most 5 begins in any half-open hour window and
-- 10 in any half-open day window, counted over every
-- candidate and digest so rotating axes cannot escape the
-- ceiling), and the resulting generation pins the reference
-- to the exact head transition that began the slot. No
-- candidate, digest, address or token axis is stored here:
-- the slot on the head carries the candidate and binding,
-- this table carries only that a begin happened, when, and
-- at which generation. References are never updated, deleted
-- or purged in this slice.
-- ---------------------------------------------------------------------
CREATE TABLE app.account_pending_device_begin_refs (
    account_id uuid NOT NULL,
    pending_id uuid NOT NULL,
    begun_at timestamptz NOT NULL,
    resulting_generation bigint NOT NULL,
    CONSTRAINT pk_account_pending_device_begin_refs
        PRIMARY KEY (account_id, pending_id),
    CONSTRAINT fk_account_pending_device_begin_refs_head
        FOREIGN KEY (account_id)
        REFERENCES app.account_device_registries (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT uq_account_pending_device_begin_refs_generation
        UNIQUE (account_id, resulting_generation),
    CONSTRAINT ck_account_pending_device_begin_refs_ids CHECK (
        account_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND pending_id
            <> '00000000-0000-0000-0000-000000000000'::uuid
    ),
    CONSTRAINT ck_account_pending_device_begin_refs_generation
        CHECK (resulting_generation BETWEEN 2 AND 1000000000),
    CONSTRAINT ck_account_pending_device_begin_refs_whole_seconds
        CHECK (
            EXTRACT(EPOCH FROM begun_at)
                = FLOOR(EXTRACT(EPOCH FROM begun_at))
        )
);

CREATE INDEX ix_account_pending_device_begin_refs_begun
    ON app.account_pending_device_begin_refs (account_id, begun_at);

-- ---------------------------------------------------------------------
-- State guards. The three slice 0002 functions are replaced
-- whole, each body derived from its frozen predecessor plus
-- the pending axis only, and one new guard covers the begin
-- references. Every guard raises the one generic message via
-- app.guard_fail. Supplied event instants (begin, cancel,
-- operation recording, enrollment, revocation) may not be
-- more than 60 seconds ahead of, or more than 300 seconds
-- behind, the database clock. Write protocol inside one
-- bundle transaction: head first, then the entry or the begin
-- reference (lock layer 4, see design note). A head update is
-- exactly one transition: a recorded operation (enroll,
-- revoke or promote, the slice 0002 CAS, with enroll consuming
-- the pending slot in the same head write and revoke and
-- promote keeping the slot exact), a pending begin (empty,
-- terminal or expired slot replaced by a fresh pending slot,
-- last recorded operation exact, begin reference written
-- immediately after), or a pending cancel (pending slot to
-- cancelled, every other slot axis exact, last recorded
-- operation exact). Generation steps by exactly one and the
-- primary pointer moves only on promote, in every transition.
-- DELETE is rejected on all three tables.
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
            SELECT status INTO from_status FROM app.account_devices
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

CREATE OR REPLACE FUNCTION app.guard_account_devices()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    head_primary uuid;
    head_created timestamptz;
    head_kind text;
    head_target uuid;
    head_recorded timestamptz;
    head_pending_status text;
    head_pending_candidate uuid;
    head_pending_terminal timestamptz;
    window_count bigint;
    active_count bigint;
BEGIN
    IF TG_OP = 'DELETE' THEN
        PERFORM app.guard_fail();
    ELSIF TG_OP = 'INSERT' THEN
        -- Entries are born active, as slice 0002.
        IF NEW.status <> 'active' OR NEW.revoked_at IS NOT NULL
            OR NEW.enrolled_at
                > clock_timestamp() + interval '60 seconds'
            OR NEW.enrolled_at
                < clock_timestamp() - interval '300 seconds'
        THEN
            PERFORM app.guard_fail();
        END IF;
        SELECT primary_device_id, created_at,
               last_operation_kind, last_operation_target_device_id,
               last_operation_recorded_at,
               pending_status, pending_candidate_device_id,
               pending_terminal_at
            INTO head_primary, head_created,
                 head_kind, head_target, head_recorded,
                 head_pending_status, head_pending_candidate,
                 head_pending_terminal
            FROM app.account_device_registries
            WHERE account_id = NEW.account_id FOR UPDATE;
        IF head_created IS NULL OR NEW.enrolled_at < head_created THEN
            PERFORM app.guard_fail();
        END IF;
        IF head_kind IS NULL THEN
            -- Genesis entry: the pointer device at creation,
            -- the only entry, and no pending slot beside it.
            IF NEW.device_id <> head_primary
                OR NEW.enrolled_at <> head_created
                OR head_pending_status IS NOT NULL
                OR EXISTS (
                    SELECT 1 FROM app.account_devices
                    WHERE account_id = NEW.account_id
                )
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSE
            -- Enroll entry: matches the head operation recorded
            -- just before it and the slot that operation
            -- consumed in the same head write, candidate and
            -- terminal instant exact, so an enrollment without
            -- its pending slot cannot be written at the entry
            -- either.
            IF head_kind <> 'enroll'
                OR head_target <> NEW.device_id
                OR head_recorded <> NEW.enrolled_at
                OR head_pending_status IS DISTINCT FROM 'consumed'
                OR head_pending_candidate <> NEW.device_id
                OR head_pending_terminal <> NEW.enrolled_at
            THEN
                PERFORM app.guard_fail();
            END IF;
            -- Active-device ceiling and enrollment rate
            -- ceiling, exactly as slice 0002.
            SELECT count(*) INTO active_count
                FROM app.account_devices
                WHERE account_id = NEW.account_id
                    AND status = 'active';
            IF active_count >= 10 THEN
                PERFORM app.guard_fail();
            END IF;
            SELECT count(*) INTO window_count
                FROM app.account_devices
                WHERE account_id = NEW.account_id
                    AND enrolled_at
                        > NEW.enrolled_at - interval '24 hours'
                    AND enrolled_at <= NEW.enrolled_at;
            IF head_created
                    > NEW.enrolled_at - interval '24 hours'
                AND head_created <= NEW.enrolled_at
                AND EXISTS (
                    SELECT 1 FROM app.account_devices
                    WHERE account_id = NEW.account_id
                        AND enrolled_at = head_created
                )
            THEN
                window_count := window_count - 1;
            END IF;
            IF window_count >= 3 THEN
                PERFORM app.guard_fail();
            END IF;
        END IF;
    ELSE
        -- The single active-to-revoked transition, as slice
        -- 0002: the revocation instant matches the head revoke
        -- operation recorded just before it, which kept the
        -- pending slot exact in that head write.
        IF OLD.status <> 'active' OR NEW.status <> 'revoked'
            OR NEW.account_id <> OLD.account_id
            OR NEW.device_id <> OLD.device_id
            OR NEW.enrolled_at <> OLD.enrolled_at
            OR NEW.revoked_at IS NULL
            OR NEW.revoked_at
                > clock_timestamp() + interval '60 seconds'
            OR NEW.revoked_at
                < clock_timestamp() - interval '300 seconds'
        THEN
            PERFORM app.guard_fail();
        END IF;
        SELECT last_operation_kind, last_operation_target_device_id,
               last_operation_recorded_at
            INTO head_kind, head_target, head_recorded
            FROM app.account_device_registries
            WHERE account_id = NEW.account_id FOR UPDATE;
        IF head_kind IS DISTINCT FROM 'revoke'
            OR head_target <> NEW.device_id
            OR head_recorded <> NEW.revoked_at
        THEN
            PERFORM app.guard_fail();
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE FUNCTION app.guard_account_pending_device_begin_refs()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    head_created timestamptz;
    head_generation bigint;
    head_pending_id uuid;
    head_pending_status text;
    head_pending_created timestamptz;
    hour_count bigint;
    day_count bigint;
BEGIN
    IF TG_OP <> 'INSERT' THEN
        -- Append-only forever: no update, no delete, no purge
        -- in this slice, so deduplication and the rate history
        -- cannot be rewritten.
        PERFORM app.guard_fail();
    END IF;
    IF NEW.begun_at > clock_timestamp() + interval '60 seconds'
        OR NEW.begun_at < clock_timestamp() - interval '300 seconds'
    THEN
        PERFORM app.guard_fail();
    END IF;
    -- The reference is written immediately after the head
    -- begin in protocol order, inside the same bundle: the
    -- head already carries this exact pending slot, begun at
    -- this instant, at this resulting generation. A reference
    -- beside a cancelled, consumed, replaced or absent slot,
    -- or at any other generation, is not a begin reference.
    SELECT created_at, generation, pending_id, pending_status,
           pending_created_at
        INTO head_created, head_generation, head_pending_id,
             head_pending_status, head_pending_created
        FROM app.account_device_registries
        WHERE account_id = NEW.account_id FOR SHARE;
    IF head_created IS NULL
        OR head_pending_status IS DISTINCT FROM 'pending'
        OR head_pending_id IS DISTINCT FROM NEW.pending_id
        OR head_pending_created IS DISTINCT FROM NEW.begun_at
        OR head_generation <> NEW.resulting_generation
        OR NEW.begun_at < head_created
    THEN
        PERFORM app.guard_fail();
    END IF;
    -- Begin rate ceiling recounted at the reference write over
    -- the permanent references, half-open windows ending at
    -- the begun instant: the pre-insert counts must stay
    -- below 5 in the hour and 10 in the day.
    SELECT count(*) INTO hour_count
        FROM app.account_pending_device_begin_refs
        WHERE account_id = NEW.account_id
            AND begun_at > NEW.begun_at - interval '3600 seconds'
            AND begun_at <= NEW.begun_at;
    SELECT count(*) INTO day_count
        FROM app.account_pending_device_begin_refs
        WHERE account_id = NEW.account_id
            AND begun_at > NEW.begun_at - interval '86400 seconds'
            AND begun_at <= NEW.begun_at;
    IF hour_count >= 5 OR day_count >= 10 THEN
        PERFORM app.guard_fail();
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_account_pending_device_begin_refs_guard
    BEFORE INSERT OR UPDATE OR DELETE
    ON app.account_pending_device_begin_refs
    FOR EACH ROW
    EXECUTE FUNCTION app.guard_account_pending_device_begin_refs();

-- Deferred bundle validator, the slice 0002 validator plus
-- the pending axis, queued on the head, the entries and the
-- begin references. It mirrors the feasible part of domain
-- rehydrate over the committed bundle: the slice 0002 entry,
-- pointer, ceiling, ledger and last-operation consistency,
-- the slot consistency (pending and cancelled candidates
-- never enrolled and never the pointer, a consumed candidate
-- enrolled exactly at the terminal instant and never the sole
-- genesis device, no device enrolled after the slot creation
-- except the consumed candidate of this slot, a cancelling
-- device other than the candidate enrolled by the cancel
-- instant and not revoked before it, and a cancel after the
-- recorded operation only by the current active primary), the
-- begin references (empty exactly beside an empty slot, the
-- latest reference by resulting generation is the current
-- slot begun at its creation, generations and begun instants
-- monotone inside the head lifetime, every half-open hour
-- window at most 5 and day window at most 10), and the
-- generation floor (generation minus entry count covers every
-- revoked entry, the minimum promotes, every begin reference
-- and a current cancel). A legacy head enrolled before this
-- slice keeps an empty slot and no references beside several
-- devices, which stays feasible here exactly; the exact
-- domain history accounting over pre-slice begins, which this
-- slice does not backfill, is not re-proven. The enrollment
-- rate span stays ensured by the enroll guard, as slice 0002.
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
            OR head_reauth_method NOT IN (
                'vault_password', 'biometric_current_set'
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

CREATE CONSTRAINT TRIGGER trg_account_pending_device_begin_refs_valid
    AFTER INSERT OR UPDATE ON app.account_pending_device_begin_refs
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION app.validate_account_device_registry();

-- ACL: the slice 0019 grants on the registry head and entries
-- stand unchanged and nothing is granted on them again. The
-- begin references are append-only for the app role (select
-- and insert, the privileges its guard already gates): every
-- privilege is first revoked from PUBLIC, the worker role
-- and the app role alike, so no auto-grant a drifted
-- default-privilege row could have applied at CREATE time
-- survives on the table, and select and insert alone are
-- then granted back to the app role. The worker role ends
-- granted nothing, and PUBLIC is revoked on every replaced
-- or new function.
REVOKE ALL ON TABLE app.account_pending_device_begin_refs
    FROM PUBLIC, duetvault_worker, duetvault_app;
GRANT SELECT, INSERT
    ON TABLE app.account_pending_device_begin_refs
    TO duetvault_app;
REVOKE ALL ON FUNCTION app.guard_account_device_registries()
    FROM PUBLIC;
REVOKE ALL ON FUNCTION app.guard_account_devices() FROM PUBLIC;
REVOKE ALL ON FUNCTION app.guard_account_pending_device_begin_refs()
    FROM PUBLIC;
REVOKE ALL ON FUNCTION app.validate_account_device_registry()
    FROM PUBLIC;

COMMIT;
