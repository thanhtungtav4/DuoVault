-- DuetVault audit and notification kinds schema, slice 0025.
-- DRAFT / NHAP: NOT APPLIED, NOT PARSER-VERIFIED.
-- Chua ap dung vao bat ky co so du lieu nao, chua duoc kiem chung
-- bang trinh phan tich cu phap cua PostgreSQL 17, va khong phai
-- bang chung cho bat ky cong kiem soat nao (khong tick gate, khong
-- nang AC, khong khoa crypto).
-- Target dialect: PostgreSQL 17, plain SQL only. This is the
-- sixth append-after-grants slice and the first ALTER slice of
-- the append-after-grants chain: it runs only after bootstrap
-- 0000 and migrations 0001..0024, applied only by the future G1
-- migration executor in the same single pinned session that ran
-- the chain (connected as duetvault_migrator with SET ROLE
-- duetvault_owner already issued, search_path pinned to '',
-- advisory lock held, session_replication_role at its 'origin'
-- default, files sent byte-identical with the runner equivalent
-- of ON_ERROR_STOP). Slices 0004, 0014 and 0019 are immutable:
-- this slice edits none of their files, asserts neither the
-- 0019 inventory nor its grant matrix again, and carries its
-- own fail-closed preflight (the exact session and roles, the
-- exact 25 applied rows 1:0001_foundation.sql through
-- 25:0025_audit_notification_kinds.sql including this file's
-- own row, which the executor inserts in the same transaction
-- before sending the file, the owner-owned schema app with its
-- exact ACL, and the exact pre-state catalog of its four
-- target tables by definition, not by name alone -- columns
-- by name, namespace-qualified type (pg_catalog.text, so a
-- domain app.text cannot stand in) and nullability in
-- position order with collation and no column ACL or
-- dropped column, every
-- constraint (check, foreign key, primary key, unique and
-- constraint trigger) by validated, deferrable, inheritance,
-- local and namespace flags, its conkey and confkey column
-- lists, confrelid target, confdeltype, confupdtype and
-- confmatchtype actions, its backing index, the
-- referenced constraint identity (contype, conkey and
-- conindid) for a foreign key, and for a check
-- constraint the md5 of the normalized pg_get_expr(conbin)
-- token stream plus the exact literal multiset (normalization
-- erases only deparse spelling -- case, a cast immediately
-- after a string literal, pg_catalog qualification, IN
-- against = ANY (ARRAY[...]), NOT IN against
-- <> ALL (ARRAY[...]), EXTRACT against
-- date_part('epoch', ...), a quoted integer constant only
-- beside a bigint or numeric cast, parentheses and brackets
-- as spacing and cast spacing, with the source BETWEEN
-- expanded to its >= / <= deparse form by the checker that
-- derives the hash -- so token order, operators, identifiers
-- and literals are pinned, a cast on a column or expression
-- (max_tracked_entries::text, last_occurred_at::date) and a
-- quoted integer beside a text cast are retained and fail,
-- and only a regrouping that keeps the exact token stream
-- is not distinguished), every index
-- by unique, primary, nulls-not-distinct, immediate,
-- clustered, exclusion, replica-identity, valid, ready and
-- live flags, key count, access method, tablespace, options,
-- indkey columns, indclass operator classes, indcollation
-- collations, indoption ordering, the normalized indpred
-- predicate and no indexprs expression, the dedupe index by
-- its exact old column list, every user trigger by tgtype,
-- tgdeferrable, tginitdeferred, enabled state, tgqual IS
-- NULL, tgattr empty, no arguments or transition tables and
-- its constraint binding, the internal RI triggers of the
-- eight foreign keys touching the target tables by
-- constraint, table, function, tgtype, deferrable flags,
-- enabled state and tgqual IS NULL, no pg_rewrite rule, no
-- row security and no policy, the exact relacl of the four
-- tables, guard_fail, the four functions it replaces and
-- the two slice 0014 notification functions it does not
-- replace (validate_notification_delivery and
-- guard_notification_delivery_undeleted_refs) by owner,
-- attributes, return type, exact proacl and body digest --
-- so a planted or redefined column, constraint,
-- index, trigger, rule, ACL or function body on a target
-- table fails here instead of being adopted or silently
-- widened). Running the chain by hand (for example
-- in psql) is not a valid path: without executor-created state
-- this file fails its preflight on purpose.
-- This slice closes the persistence lag of the account audit
-- log (slice 0004, 34 kinds) and the notification delivery
-- ledger (slice 0014) behind the domain: the audit union grows
-- 34 to 46 kinds -- restore_failed, the two vault transfer
-- promote kinds, the three recovery key kinds, the two OTP
-- kinds and the four account lock kinds -- over four new
-- sources (recovery_key_attempt, recovery_key_rotation,
-- otp_attempt, account_lock), and the notification ledger
-- gains the recovery key attempt lockout, OTP challenge burned
-- witness and account lock phase families plus the vault
-- transfer promote_initiated subkind. Out of scope, recorded
-- in the design note: pending device notification kinds, the
-- H4 former recipient lifecycle, the vault transfer failure
-- cause axis, and every endpoint and fan-out obligation.
-- Identifiers and instants keep the slice 0004 and 0014
-- conventions; every new column is nullable with no default,
-- this migration backfills nothing, and an existing row keeps
-- every new payload axis null, which the widened matrices
-- demand of every pre-existing kind and family exactly.
-- State guards (end of file) enforce, in the database itself:
-- AN-B1 the audit payload axes (eleven nullable columns on the
-- entry and eleven mirrored fingerprint columns on the head,
-- each present exactly on its kind of an append and absent on
-- every other kind and on purge, the closed purpose, reason
-- and authority sets reusing the slice 0020..0022 literals,
-- and the feasible bounds: recovery failures and previous
-- failures 1..4294967295, the rotated key version
-- 2..1000000000, OTP suppressed burns 0..4294967295 and OTP
-- previous failed attempts 1..4); AN-B2 the audit actor and
-- subject matrix exact against the domain entry-axes
-- validation (restore_failed an account snapshot kind, promote
-- initiated an account transfer kind and promote effectuated
-- a system transfer kind, recovery presentation an account
-- actor with or without a device and its expired form system
-- only, key rotation an account actor carrying the rotating
-- device over its own source, OTP presentation the account
-- actor without a device exactly and its expired burn system
-- only, account lock actor exact by authority class with
-- defensive pair unlock initiation impossible and effectuation
-- system only, restore_failed subject the snapshot,
-- promote kinds subject the transfer and every recovery, OTP
-- and account lock kind subject none); AN-B3 the
-- notification payload axes (the lockout consecutive failures
-- exactly 5 or 9, the OTP purpose and suppressed burn count,
-- the account lock phase of four values and never a lock
-- reason, each present exactly on its family and absent on
-- every other family, the three new families account context
-- with the recipient account pinned to the context account and
-- push or email recipients only, the promote_initiated
-- subkind inside the vault transfer family with its device
-- pair axes unchanged); AN-B4 the dedupe index dropped and
-- recreated with the four new payload axes inside the enqueue
-- key, nulls not distinct, so a replayed fan-out of a new
-- family collides on its exact payload and recipient axes even
-- after the tombstone purge; AN-B5 the ALTER protocol in this
-- one transaction (nullable columns with no default and no
-- backfill, every replacement or new constraint added NOT
-- VALID under a _0025 name, the old constraint dropped, the
-- new constraint validated against the existing rows, then
-- renamed to its canonical name, so no committed state ever
-- carries an unvalidated or doubly named constraint and the
-- access exclusive locks the column additions take are held
-- to commit); AN-B6 the four replaced functions (the three
-- slice 0004 guard and validator functions and the slice 0014
-- delivery guard, each body derived mechanically from its
-- frozen predecessor plus the payload axes only -- previous
-- bundle, entry match and validator fingerprint comparisons
-- over the eleven audit axes, genesis axis immutability over
-- the four notification axes -- with PUBLIC revoked again on
-- each and no new grant on any table or function, the slice
-- 0019 ACL standing unchanged); AN-B7 slice conventions and
-- the append-after-grants shape (closed text sets plus CHECK
-- constraints, generic guard errors, no defaults, no secret
-- or content columns, no lock reason in any notification
-- payload, checked statically by inventory, hash, marker and
-- mutation fixtures).
-- Whether a source outcome is genuine, assertion minting,
-- permanent deduplication, recipient pinning and fan-out,
-- eligibility of the real recipient at claim time and every
-- endpoint effect are the caller's side; see design note.

BEGIN;

-- ---------------------------------------------------------------------
-- Preflight, fail-closed, in the append-after-grants shape: the
-- exact executor session and roles of slice 0019, the exact 25
-- applied rows including this file's own row, schema app owned
-- by the owner with its exact ACL, and the exact pre-state
-- catalog of the four target tables this ALTER touches or pins
-- (account_audit_logs, account_audit_log_entries,
-- notification_deliveries and
-- notification_delivery_undeleted_refs) by definition, not by
-- name alone: columns by name, namespace-qualified type and
-- nullability in position order with no default, identity
-- or generated axis
-- anywhere, collation and no column ACL or dropped column,
-- constraints (including the four constraint-trigger rows)
-- by name, type and validated flag in the arrays below and by
-- full definition hash further down (flags, conkey, confkey,
-- confrelid, confdeltype, confupdtype, confmatchtype, backing
-- index, normalized conbin token stream and literal multiset
-- for checks), indexes and triggers by name in the arrays
-- below and by full definition hash further down (indkey,
-- indclass, indcollation, indoption, indpred, indexprs;
-- tgtype, tgdeferrable, tginitdeferred, tgqual, tgattr), the
-- dedupe index by its exact old column list and unique nulls
-- not distinct shape, no pg_rewrite rule, no row security and
-- no policy, the exact relacl of the four tables, and
-- guard_fail plus the four replaced functions and the two
-- pinned slice 0014 notification functions by owner,
-- attributes, return type, exact proacl and body digest.
-- Drift elsewhere in the earlier inventory or grant
-- matrix after those slices ran is not re-asserted here: it
-- rests on the reviewed chain, the executor state assert and
-- operations, as recorded in the design note. The one generic
-- preflight error carries no detail.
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
        RAISE EXCEPTION 'duetvault audit notification kinds preflight failed';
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
        RAISE EXCEPTION 'duetvault audit notification kinds preflight failed';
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
        RAISE EXCEPTION 'duetvault audit notification kinds preflight failed';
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
        RAISE EXCEPTION 'duetvault audit notification kinds preflight failed';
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
        RAISE EXCEPTION 'duetvault audit notification kinds preflight failed';
    END IF;
    -- Schemas app and migration belong to the owner, the state
    -- table belongs to the owner, and the applied rows are
    -- exactly the 25 version and name pairs of the chain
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
            FROM migration.applied_migrations) <> 25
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
                '25:0025_audit_notification_kinds.sql'] THEN
        RAISE EXCEPTION 'duetvault audit notification kinds preflight failed';
    END IF;
    -- The four target tables exist in schema app under the
    -- owner with the slice 0019 table attributes, and
    -- guard_fail, the four functions this slice replaces and
    -- the two slice 0014 notification functions it does not
    -- replace (validate_notification_delivery and
    -- guard_notification_delivery_undeleted_refs, whose
    -- triggers stand on the target tables) exist with their
    -- exact frozen attributes and body digests and no PUBLIC
    -- privilege (their exact proacl and return types are
    -- pinned with the ACL block below): a planted or drifted
    -- guard or validator body, guard_fail included, fails
    -- here instead of being replaced over or standing
    -- unexamined.
    IF (SELECT count(*) FROM pg_class
            WHERE relnamespace = app_schema_oid
                AND relkind = 'r'
                AND relname IN ('account_audit_logs',
                    'account_audit_log_entries',
                    'notification_deliveries',
                    'notification_delivery_undeleted_refs')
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
                    WHERE a.grantee = 0)) <> 4
        OR EXISTS (
            SELECT 1 FROM pg_policy AS p
            JOIN pg_class AS c ON c.oid = p.polrelid
            WHERE c.relnamespace = app_schema_oid
                AND c.relname IN ('account_audit_logs',
                    'account_audit_log_entries',
                    'notification_deliveries',
                    'notification_delivery_undeleted_refs'))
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
                AND proname = 'guard_account_audit_logs'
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
                AND md5(prosrc) = 'ddbc43dd17ce17aebd380989084768c0'
                AND proacl IS NOT NULL
                AND NOT EXISTS (
                    SELECT 1
                    FROM aclexplode(
                        nullif(proacl, '{}'::aclitem[])) AS a
                    WHERE a.grantee = 0))
        OR NOT EXISTS (
            SELECT 1 FROM pg_proc
            WHERE pronamespace = app_schema_oid
                AND proname = 'guard_account_audit_log_entries'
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
                AND md5(prosrc) = '7c54e779f609ada2642eab94b99abbfb'
                AND proacl IS NOT NULL
                AND NOT EXISTS (
                    SELECT 1
                    FROM aclexplode(
                        nullif(proacl, '{}'::aclitem[])) AS a
                    WHERE a.grantee = 0))
        OR NOT EXISTS (
            SELECT 1 FROM pg_proc
            WHERE pronamespace = app_schema_oid
                AND proname = 'validate_account_audit_log'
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
                AND md5(prosrc) = 'aaaab74dbf7a1264e0527672158dd1a7'
                AND proacl IS NOT NULL
                AND NOT EXISTS (
                    SELECT 1
                    FROM aclexplode(
                        nullif(proacl, '{}'::aclitem[])) AS a
                    WHERE a.grantee = 0))
        OR NOT EXISTS (
            SELECT 1 FROM pg_proc
            WHERE pronamespace = app_schema_oid
                AND proname = 'guard_notification_deliveries'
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
                AND md5(prosrc) = 'e60e8a9c3cbdebc61315a7ac108ffca1'
                AND proacl IS NOT NULL
                AND NOT EXISTS (
                    SELECT 1
                    FROM aclexplode(
                        nullif(proacl, '{}'::aclitem[])) AS a
                    WHERE a.grantee = 0))
        OR NOT EXISTS (
            SELECT 1 FROM pg_proc
            WHERE pronamespace = app_schema_oid
                AND proname = 'validate_notification_delivery'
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
                AND md5(prosrc) = 'e5c8843d52d5f974247326cae8b01909'
                AND proacl IS NOT NULL
                AND NOT EXISTS (
                    SELECT 1
                    FROM aclexplode(
                        nullif(proacl, '{}'::aclitem[])) AS a
                    WHERE a.grantee = 0))
        OR NOT EXISTS (
            SELECT 1 FROM pg_proc
            WHERE pronamespace = app_schema_oid
                AND proname = 'guard_notification_delivery_undeleted_refs'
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
                AND md5(prosrc) = '713ed97197de228828c0f0e779d3726f'
                AND proacl IS NOT NULL
                AND NOT EXISTS (
                    SELECT 1
                    FROM aclexplode(
                        nullif(proacl, '{}'::aclitem[])) AS a
                    WHERE a.grantee = 0)) THEN
        RAISE EXCEPTION 'duetvault audit notification kinds preflight failed';
    END IF;
    -- The exact pre-state catalog of the four target tables:
    -- columns by name, namespace-qualified type and
    -- nullability in position order
    -- (so no payload column of this slice pre-exists and no
    -- axis was added, dropped, retyped or reordered since
    -- slices 0004 and 0014), no default, identity or generated
    -- axis on any target column, constraints by name, type and
    -- validated flag including the constraint-trigger rows
    -- (so no _0025 constraint pre-exists and every constraint
    -- this slice drops is the validated original), indexes by
    -- name with every index valid, ready and live under the
    -- owner, triggers by name and function with none disabled,
    -- and the dedupe index by its exact old column list in its
    -- unique nulls not distinct shape with no predicate and no
    -- expression. The definition hashes, exact ACLs and rule
    -- assert below pin what these name arrays cannot: the
    -- definition behind each name.
    IF EXISTS (
            SELECT 1 FROM pg_attribute AS a
            JOIN pg_class AS c ON c.oid = a.attrelid
            WHERE c.relnamespace = app_schema_oid
                AND c.relname IN ('account_audit_logs',
                    'account_audit_log_entries',
                    'notification_deliveries',
                    'notification_delivery_undeleted_refs')
                AND a.attnum > 0 AND NOT a.attisdropped
                AND (a.atthasdef OR a.attidentity <> ''
                    OR a.attgenerated <> ''))
        OR EXISTS (
            SELECT 1 FROM pg_index AS ix
            JOIN pg_class AS ic ON ic.oid = ix.indexrelid
            JOIN pg_class AS t ON t.oid = ix.indrelid
            WHERE t.relnamespace = app_schema_oid
                AND t.relname IN ('account_audit_logs',
                    'account_audit_log_entries',
                    'notification_deliveries',
                    'notification_delivery_undeleted_refs')
                AND (ic.relowner <> owner_oid
                    OR NOT ix.indisvalid OR NOT ix.indisready
                    OR NOT ix.indislive))
        OR EXISTS (
            SELECT 1 FROM pg_trigger AS tg
            JOIN pg_class AS t ON t.oid = tg.tgrelid
            JOIN pg_proc AS p ON p.oid = tg.tgfoid
            WHERE t.relnamespace = app_schema_oid
                AND t.relname IN ('account_audit_logs',
                    'account_audit_log_entries',
                    'notification_deliveries',
                    'notification_delivery_undeleted_refs')
                AND NOT tg.tgisinternal
                AND (tg.tgenabled <> 'O'
                    OR p.pronamespace <> app_schema_oid))
        OR (SELECT array_agg(a.attname::text ORDER BY k.ord)
            FROM pg_index AS ix
            JOIN pg_class AS ic ON ic.oid = ix.indexrelid
            JOIN pg_class AS t ON t.oid = ix.indrelid
            CROSS JOIN LATERAL unnest(
                string_to_array(ix.indkey::text, ' ')
                    ::integer[])
                WITH ORDINALITY AS k(attnum, ord)
            JOIN pg_attribute AS a
                ON a.attrelid = t.oid AND a.attnum = k.attnum
            WHERE ic.relnamespace = app_schema_oid
                AND ic.relname = 'uq_notification_deliveries_dedupe'
                AND t.relname = 'notification_deliveries'
                AND ix.indisunique
                AND ix.indnullsnotdistinct
                AND ix.indpred IS NULL
                AND ix.indexprs IS NULL)
            IS DISTINCT FROM ARRAY[
                'source_kind', 'source_operation_id', 'notify_target',
                'variant_kind', 'subkind', 'kind_subject_device_id',
                'kind_from_device_id', 'kind_to_device_id',
                'kind_primary_device_id', 'kind_to_identity_id',
                'closure_outcome', 'recipient_kind',
                'recipient_account_id', 'recipient_device_id',
                'recipient_identity_id', 'recipient_closure_id']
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
                AND c.relname = 'account_audit_logs'
                AND a.attnum > 0 AND NOT a.attisdropped)
            IS DISTINCT FROM ARRAY[
                'account_id:pg_catalog.uuid:true', 'phase:pg_catalog.text:true',
                'max_tracked_entries:pg_catalog.int8:true',
                'retention_seconds:pg_catalog.int8:true', 'generation:pg_catalog.int8:true',
                'first_sequence:pg_catalog.int8:true', 'last_sequence:pg_catalog.int8:true',
                'purged_count:pg_catalog.int8:true', 'created_at:pg_catalog.timestamptz:true',
                'last_occurred_at:pg_catalog.timestamptz:true',
                'last_operation_kind:pg_catalog.text:true',
                'last_operation_id:pg_catalog.uuid:true',
                'last_operation_recorded_at:pg_catalog.timestamptz:true',
                'last_operation_source_kind:pg_catalog.text:false',
                'last_operation_entry_kind:pg_catalog.text:false',
                'last_operation_enrollment_method:pg_catalog.text:false',
                'last_operation_was_primary:pg_catalog.bool:false',
                'last_operation_transfer_path:pg_catalog.text:false',
                'last_operation_cancellation_channel:pg_catalog.text:false',
                'last_operation_transfer_channel:pg_catalog.text:false',
                'last_operation_failure_cause:pg_catalog.text:false',
                'last_operation_actor_kind:pg_catalog.text:false',
                'last_operation_actor_device_id:pg_catalog.uuid:false',
                'last_operation_subject_kind:pg_catalog.text:false',
                'last_operation_subject_id:pg_catalog.uuid:false',
                'last_operation_sequence:pg_catalog.int8:false',
                'last_operation_purged_count:pg_catalog.int8:false',
                'last_operation_through_sequence:pg_catalog.int8:false']
        OR (SELECT array_agg(
                con.conname::text || ':' || con.contype::text
                    || ':' || con.convalidated::text
                ORDER BY con.conname COLLATE "C")
            FROM pg_constraint AS con
            JOIN pg_class AS c ON c.oid = con.conrelid
            WHERE c.relnamespace = app_schema_oid
                AND c.relname = 'account_audit_logs')
            IS DISTINCT FROM ARRAY[
                'ck_account_audit_logs_generation:c:true',
                'ck_account_audit_logs_ids_not_nil:c:true',
                'ck_account_audit_logs_last_occurred:c:true',
                'ck_account_audit_logs_operation_actor_kind:c:true',
                'ck_account_audit_logs_operation_cancellation:c:true',
                'ck_account_audit_logs_operation_enrollment:c:true',
                'ck_account_audit_logs_operation_entry_kind:c:true',
                'ck_account_audit_logs_operation_failure_cause:c:true',
                'ck_account_audit_logs_operation_ids_distinct:c:true',
                'ck_account_audit_logs_operation_kind:c:true',
                'ck_account_audit_logs_operation_matrix:c:true',
                'ck_account_audit_logs_operation_source_kind:c:true',
                'ck_account_audit_logs_operation_sub_axes:c:true',
                'ck_account_audit_logs_operation_subject_kind:c:true',
                'ck_account_audit_logs_operation_transfer_channel:c:true',
                'ck_account_audit_logs_operation_transfer_path:c:true',
                'ck_account_audit_logs_phase:c:true',
                'ck_account_audit_logs_phase_emptiness:c:true',
                'ck_account_audit_logs_policy:c:true',
                'ck_account_audit_logs_sequences:c:true',
                'fk_account_audit_logs_account:f:true',
                'pk_account_audit_logs:p:true',
                'trg_account_audit_logs_valid:t:true']
        OR (SELECT array_agg(ic.relname::text
                ORDER BY ic.relname COLLATE "C")
            FROM pg_index AS ix
            JOIN pg_class AS ic ON ic.oid = ix.indexrelid
            JOIN pg_class AS t ON t.oid = ix.indrelid
            WHERE t.relnamespace = app_schema_oid
                AND t.relname = 'account_audit_logs')
            IS DISTINCT FROM ARRAY[
                'pk_account_audit_logs']
        OR (SELECT array_agg(
                tg.tgname::text || ':' || p.proname::text
                ORDER BY tg.tgname COLLATE "C")
            FROM pg_trigger AS tg
            JOIN pg_class AS t ON t.oid = tg.tgrelid
            JOIN pg_proc AS p ON p.oid = tg.tgfoid
            WHERE t.relnamespace = app_schema_oid
                AND t.relname = 'account_audit_logs'
                AND NOT tg.tgisinternal)
            IS DISTINCT FROM ARRAY[
                'trg_account_audit_logs_guard:guard_account_audit_logs',
                'trg_account_audit_logs_valid:validate_account_audit_log']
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
                AND c.relname = 'account_audit_log_entries'
                AND a.attnum > 0 AND NOT a.attisdropped)
            IS DISTINCT FROM ARRAY[
                'account_id:pg_catalog.uuid:true', 'sequence:pg_catalog.int8:true',
                'source_kind:pg_catalog.text:true', 'source_operation_id:pg_catalog.uuid:true',
                'kind:pg_catalog.text:true', 'enrollment_method:pg_catalog.text:false',
                'was_primary:pg_catalog.bool:false', 'transfer_path:pg_catalog.text:false',
                'cancellation_channel:pg_catalog.text:false',
                'transfer_channel:pg_catalog.text:false', 'failure_cause:pg_catalog.text:false',
                'actor_kind:pg_catalog.text:true', 'actor_device_id:pg_catalog.uuid:false',
                'subject_kind:pg_catalog.text:true', 'subject_id:pg_catalog.uuid:false',
                'occurred_at:pg_catalog.timestamptz:true']
        OR (SELECT array_agg(
                con.conname::text || ':' || con.contype::text
                    || ':' || con.convalidated::text
                ORDER BY con.conname COLLATE "C")
            FROM pg_constraint AS con
            JOIN pg_class AS c ON c.oid = con.conrelid
            WHERE c.relnamespace = app_schema_oid
                AND c.relname = 'account_audit_log_entries')
            IS DISTINCT FROM ARRAY[
                'ck_account_audit_log_entries_actor_kind:c:true',
                'ck_account_audit_log_entries_axes_matrix:c:true',
                'ck_account_audit_log_entries_cancellation:c:true',
                'ck_account_audit_log_entries_enrollment:c:true',
                'ck_account_audit_log_entries_failure_cause:c:true',
                'ck_account_audit_log_entries_genesis_sequence:c:true',
                'ck_account_audit_log_entries_ids_distinct:c:true',
                'ck_account_audit_log_entries_ids_not_nil:c:true',
                'ck_account_audit_log_entries_kind:c:true',
                'ck_account_audit_log_entries_sequence:c:true',
                'ck_account_audit_log_entries_source_kind:c:true',
                'ck_account_audit_log_entries_sub_axes:c:true',
                'ck_account_audit_log_entries_subject_id:c:true',
                'ck_account_audit_log_entries_subject_kind:c:true',
                'ck_account_audit_log_entries_transfer_channel:c:true',
                'ck_account_audit_log_entries_transfer_path:c:true',
                'fk_account_audit_log_entries_actor_device:f:true',
                'fk_account_audit_log_entries_log:f:true',
                'pk_account_audit_log_entries:p:true',
                'trg_account_audit_log_entries_valid:t:true',
                'uq_account_audit_log_entries_source_operation:u:true']
        OR (SELECT array_agg(ic.relname::text
                ORDER BY ic.relname COLLATE "C")
            FROM pg_index AS ix
            JOIN pg_class AS ic ON ic.oid = ix.indexrelid
            JOIN pg_class AS t ON t.oid = ix.indrelid
            WHERE t.relnamespace = app_schema_oid
                AND t.relname = 'account_audit_log_entries')
            IS DISTINCT FROM ARRAY[
                'ix_account_audit_log_entries_actor_device',
                'ix_account_audit_log_entries_subject_device',
                'pk_account_audit_log_entries',
                'uq_account_audit_log_entries_account_closed',
                'uq_account_audit_log_entries_deletion_finished',
                'uq_account_audit_log_entries_source_operation']
        OR (SELECT array_agg(
                tg.tgname::text || ':' || p.proname::text
                ORDER BY tg.tgname COLLATE "C")
            FROM pg_trigger AS tg
            JOIN pg_class AS t ON t.oid = tg.tgrelid
            JOIN pg_proc AS p ON p.oid = tg.tgfoid
            WHERE t.relnamespace = app_schema_oid
                AND t.relname = 'account_audit_log_entries'
                AND NOT tg.tgisinternal)
            IS DISTINCT FROM ARRAY[
                'trg_account_audit_log_entries_guard:guard_account_audit_log_entries',
                'trg_account_audit_log_entries_valid:validate_account_audit_log']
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
                AND c.relname = 'notification_deliveries'
                AND a.attnum > 0 AND NOT a.attisdropped)
            IS DISTINCT FROM ARRAY[
                'delivery_id:pg_catalog.uuid:true', 'source_kind:pg_catalog.text:true',
                'source_operation_id:pg_catalog.uuid:true',
                'notify_target:pg_catalog.text:false', 'variant_kind:pg_catalog.text:false',
                'subkind:pg_catalog.text:false', 'kind_subject_device_id:pg_catalog.uuid:false',
                'kind_from_device_id:pg_catalog.uuid:false',
                'kind_to_device_id:pg_catalog.uuid:false',
                'kind_primary_device_id:pg_catalog.uuid:false',
                'kind_to_identity_id:pg_catalog.uuid:false',
                'closure_outcome:pg_catalog.text:false', 'recipient_kind:pg_catalog.text:true',
                'recipient_account_id:pg_catalog.uuid:true',
                'recipient_device_id:pg_catalog.uuid:false',
                'recipient_identity_id:pg_catalog.uuid:false',
                'recipient_closure_id:pg_catalog.uuid:false',
                'context_kind:pg_catalog.text:true', 'context_space_id:pg_catalog.uuid:false',
                'context_account_id:pg_catalog.uuid:false',
                'policy_max_attempts:pg_catalog.int8:true',
                'policy_initial_backoff_seconds:pg_catalog.int8:true',
                'policy_max_backoff_seconds:pg_catalog.int8:true',
                'policy_jitter_percent:pg_catalog.int8:true',
                'policy_claim_ttl_seconds:pg_catalog.int8:true',
                'policy_max_delivery_age_seconds:pg_catalog.int8:true',
                'policy_terminal_retention_seconds:pg_catalog.int8:true',
                'occurred_at:pg_catalog.timestamptz:true',
                'created_at:pg_catalog.timestamptz:true', 'state_kind:pg_catalog.text:true',
                'attempt_count:pg_catalog.int8:true',
                'next_attempt_at:pg_catalog.timestamptz:false', 'claim_id:pg_catalog.uuid:false',
                'claimed_at:pg_catalog.timestamptz:false',
                'claim_expires_at:pg_catalog.timestamptz:false',
                'failure_kind:pg_catalog.text:false',
                'failure_retry_after_seconds:pg_catalog.int8:false',
                'suppression_reason:pg_catalog.text:false',
                'terminal_at:pg_catalog.timestamptz:false',
                'terminal_kind:pg_catalog.text:false', 'generation:pg_catalog.int8:true',
                'last_operation_id:pg_catalog.uuid:false',
                'last_operation_kind:pg_catalog.text:false',
                'last_operation_at:pg_catalog.timestamptz:false',
                'last_claim_id:pg_catalog.uuid:false',
                'last_eligibility_class:pg_catalog.text:false',
                'last_observed_at:pg_catalog.timestamptz:false',
                'last_attempt:pg_catalog.int8:false',
                'last_claim_expires_at:pg_catalog.timestamptz:false',
                'last_reclaimed_attempt:pg_catalog.int8:false',
                'last_outcome_kind:pg_catalog.text:false',
                'last_failure_kind:pg_catalog.text:false',
                'last_failure_retry_after_seconds:pg_catalog.int8:false',
                'last_jitter_seconds:pg_catalog.int8:false',
                'last_applied_backoff_seconds:pg_catalog.int8:false',
                'last_next_attempt_at:pg_catalog.timestamptz:false',
                'last_reason:pg_catalog.text:false', 'last_attempts_done:pg_catalog.int8:false',
                'resulting_generation:pg_catalog.int8:false']
        OR (SELECT array_agg(
                con.conname::text || ':' || con.contype::text
                    || ':' || con.convalidated::text
                ORDER BY con.conname COLLATE "C")
            FROM pg_constraint AS con
            JOIN pg_class AS c ON c.oid = con.conrelid
            WHERE c.relnamespace = app_schema_oid
                AND c.relname = 'notification_deliveries')
            IS DISTINCT FROM ARRAY[
                'ck_notification_deliveries_closed_sets:c:true',
                'ck_notification_deliveries_feasible_generation:c:true',
                'ck_notification_deliveries_ids_not_nil:c:true',
                'ck_notification_deliveries_instant_order:c:true',
                'ck_notification_deliveries_kind_matrix:c:true',
                'ck_notification_deliveries_operation_matrix:c:true',
                'ck_notification_deliveries_policy:c:true',
                'ck_notification_deliveries_state_matrix:c:true',
                'ck_notification_deliveries_whole_seconds:c:true',
                'fk_notification_deliveries_context_account:f:true',
                'fk_notification_deliveries_context_space:f:true',
                'fk_notification_deliveries_recipient_account:f:true',
                'pk_notification_deliveries:p:true',
                'trg_notification_deliveries_valid:t:true']
        OR (SELECT array_agg(ic.relname::text
                ORDER BY ic.relname COLLATE "C")
            FROM pg_index AS ix
            JOIN pg_class AS ic ON ic.oid = ix.indexrelid
            JOIN pg_class AS t ON t.oid = ix.indrelid
            WHERE t.relnamespace = app_schema_oid
                AND t.relname = 'notification_deliveries')
            IS DISTINCT FROM ARRAY[
                'ix_notification_deliveries_claim_expiry',
                'ix_notification_deliveries_due',
                'ix_notification_deliveries_terminal_purge',
                'pk_notification_deliveries',
                'uq_notification_deliveries_dedupe']
        OR (SELECT array_agg(
                tg.tgname::text || ':' || p.proname::text
                ORDER BY tg.tgname COLLATE "C")
            FROM pg_trigger AS tg
            JOIN pg_class AS t ON t.oid = tg.tgrelid
            JOIN pg_proc AS p ON p.oid = tg.tgfoid
            WHERE t.relnamespace = app_schema_oid
                AND t.relname = 'notification_deliveries'
                AND NOT tg.tgisinternal)
            IS DISTINCT FROM ARRAY[
                'trg_notification_deliveries_guard:guard_notification_deliveries',
                'trg_notification_deliveries_valid:validate_notification_delivery']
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
                AND c.relname = 'notification_delivery_undeleted_refs'
                AND a.attnum > 0 AND NOT a.attisdropped)
            IS DISTINCT FROM ARRAY[
                'delivery_id:pg_catalog.uuid:true', 'ref_kind:pg_catalog.text:true',
                'ref_space_id:pg_catalog.uuid:false']
        OR (SELECT array_agg(
                con.conname::text || ':' || con.contype::text
                    || ':' || con.convalidated::text
                ORDER BY con.conname COLLATE "C")
            FROM pg_constraint AS con
            JOIN pg_class AS c ON c.oid = con.conrelid
            WHERE c.relnamespace = app_schema_oid
                AND c.relname = 'notification_delivery_undeleted_refs')
            IS DISTINCT FROM ARRAY[
                'ck_notification_delivery_undeleted_refs_ids:c:true',
                'ck_notification_delivery_undeleted_refs_matrix:c:true',
                'fk_notification_delivery_undeleted_refs_delivery:f:true',
                'fk_notification_delivery_undeleted_refs_space:f:true',
                'trg_notification_delivery_undeleted_refs_valid:t:true',
                'uq_notification_delivery_undeleted_refs_key:u:true']
        OR (SELECT array_agg(ic.relname::text
                ORDER BY ic.relname COLLATE "C")
            FROM pg_index AS ix
            JOIN pg_class AS ic ON ic.oid = ix.indexrelid
            JOIN pg_class AS t ON t.oid = ix.indrelid
            WHERE t.relnamespace = app_schema_oid
                AND t.relname = 'notification_delivery_undeleted_refs')
            IS DISTINCT FROM ARRAY[
                'uq_notification_delivery_undeleted_refs_key']
        OR (SELECT array_agg(
                tg.tgname::text || ':' || p.proname::text
                ORDER BY tg.tgname COLLATE "C")
            FROM pg_trigger AS tg
            JOIN pg_class AS t ON t.oid = tg.tgrelid
            JOIN pg_proc AS p ON p.oid = tg.tgfoid
            WHERE t.relnamespace = app_schema_oid
                AND t.relname = 'notification_delivery_undeleted_refs'
                AND NOT tg.tgisinternal)
            IS DISTINCT FROM ARRAY[
                'trg_notification_delivery_undeleted_refs_guard:guard_notification_delivery_undeleted_refs',
                'trg_notification_delivery_undeleted_refs_valid:validate_notification_delivery'] THEN
        RAISE EXCEPTION 'duetvault audit notification kinds preflight failed';
    END IF;
    -- Definition hashes, derived by the static checker from
    -- the frozen slice 0004 and 0014 inventories and file text
    -- (never copied from this file), so a same-named object
    -- recreated with a different definition fails here instead
    -- of passing on name alone. Constraints: all 64 rows on
    -- the four target tables (47 check, 8 foreign key, 3
    -- primary key, 2 unique, 4 constraint trigger) by table,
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
    -- max_tracked_entries::text >= '1' and
    -- last_occurred_at::date fail), EXTRACT against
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
    -- Indexes: all 13 by name, namespace, table, unique,
    -- primary, nulls-not-distinct, immediate, clustered,
    -- exclusion, replica-identity, valid, ready and live
    -- flags, attribute and key counts, access method,
    -- tablespace, options, indkey columns, indclass operator
    -- classes, indcollation collations as
    -- schema.name:provider:deterministic, indoption ordering,
    -- the normalized indpred predicate and indexprs IS NULL.
    -- User triggers: all 8 by name, table, schema-qualified
    -- function, tgtype, tgdeferrable, tginitdeferred, enabled
    -- state, tgqual IS NULL, tgattr empty, no arguments, no
    -- transition tables and constraint binding. Internal RI
    -- triggers of the eight foreign keys touching the target
    -- tables: all 32 by constraint, table, schema-qualified
    -- function, tgtype, deferrable flags, enabled state and
    -- tgqual IS NULL, with no other internal trigger on a
    -- target table. Columns: all 106 by table, name,
    -- attcollation as schema.name:provider:deterministic (or
    -- none for a non-collatable type), attacl IS NULL and
    -- atttypmod, with no dropped column anywhere on the four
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
                AND c.relname IN ('account_audit_logs',
                    'account_audit_log_entries',
                    'notification_deliveries',
                    'notification_delivery_undeleted_refs')), ''),
            'UTF8')), 'hex')
            <> '481ee8de384e32f5a379bd3f7e3ea02c0e19b9b1643257bb836418c5c7f2c944'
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
                AND t.relname IN ('account_audit_logs',
                    'account_audit_log_entries',
                    'notification_deliveries',
                    'notification_delivery_undeleted_refs')), ''),
            'UTF8')), 'hex')
            <> '58c029d8aa33c937323b3b13d03dc58a8046a01771c5f52dec7a489f4fbf334b'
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
                AND t.relname IN ('account_audit_logs',
                    'account_audit_log_entries',
                    'notification_deliveries',
                    'notification_delivery_undeleted_refs')
                AND NOT tg.tgisinternal), ''), 'UTF8')), 'hex')
            <> '80a84cb446863e2ea6174210b73272351e1f69fd1f5814ccddaffb8d79f4d227'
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
                            AND relname IN ('account_audit_logs',
                                'account_audit_log_entries',
                                'notification_deliveries',
                                'notification_delivery_undeleted_refs'))
                    OR con.confrelid IN (
                        SELECT oid FROM pg_class
                        WHERE relnamespace = app_schema_oid
                            AND relname IN ('account_audit_logs',
                                'account_audit_log_entries',
                                'notification_deliveries',
                                'notification_delivery_undeleted_refs')))),
            ''), 'UTF8')), 'hex')
            <> 'c077cc36dcbebb22c5102c62f3659b590f66af42d20a8e73b95fab64d173a2e8'
        OR EXISTS (
            SELECT 1 FROM pg_trigger AS tg
            JOIN pg_class AS t ON t.oid = tg.tgrelid
            WHERE t.relnamespace = app_schema_oid
                AND t.relname IN ('account_audit_logs',
                    'account_audit_log_entries',
                    'notification_deliveries',
                    'notification_delivery_undeleted_refs')
                AND tg.tgisinternal
                AND NOT EXISTS (
                    SELECT 1 FROM pg_constraint AS con
                    WHERE con.oid = tg.tgconstraint
                        AND con.contype = 'f'
                        AND (con.conrelid IN (
                                SELECT oid FROM pg_class
                                WHERE relnamespace = app_schema_oid
                                    AND relname IN (
                                        'account_audit_logs',
                                        'account_audit_log_entries',
                                        'notification_deliveries',
                                        'notification_delivery_undeleted_refs'))
                            OR con.confrelid IN (
                                SELECT oid FROM pg_class
                                WHERE relnamespace = app_schema_oid
                                    AND relname IN (
                                        'account_audit_logs',
                                        'account_audit_log_entries',
                                        'notification_deliveries',
                                        'notification_delivery_undeleted_refs')))))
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
                AND c.relname IN ('account_audit_logs',
                    'account_audit_log_entries',
                    'notification_deliveries',
                    'notification_delivery_undeleted_refs')
                AND a.attnum > 0 AND NOT a.attisdropped), ''),
            'UTF8')), 'hex')
            <> 'f3281882287c37fce811692080e81d0eefb10b8d0c80d5fbd4efc2bcc1f38aad'
        OR EXISTS (
            SELECT 1 FROM pg_attribute AS a
            JOIN pg_class AS c ON c.oid = a.attrelid
            WHERE c.relnamespace = app_schema_oid
                AND c.relname IN ('account_audit_logs',
                    'account_audit_log_entries',
                    'notification_deliveries',
                    'notification_delivery_undeleted_refs')
                AND a.attnum > 0 AND a.attisdropped) THEN
        RAISE EXCEPTION 'duetvault audit notification kinds preflight failed';
    END IF;
    -- Exact ACLs, not merely no PUBLIC entry: the relacl of
    -- the four target tables (the owner entry for every table
    -- privilege plus exactly the slice 0019 app and worker
    -- grants on these tables, every entry granted by the owner
    -- and none grantable, a PUBLIC or unknown grantee or
    -- grantor rendering as '-'), the nspacl of schema app
    -- (owner CREATE and USAGE, app and worker USAGE only),
    -- the proacl of guard_fail (owner, app and worker EXECUTE,
    -- the one direct-call helper slice 0019 grants) and of the
    -- four replaced functions and the two pinned slice 0014
    -- notification functions (owner EXECUTE only), and the
    -- schema-qualified return type of all seven functions, so
    -- a same-named function returning a type from another
    -- schema cannot stand in for a guard or validator.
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
                AND c.relname IN ('account_audit_logs',
                    'account_audit_log_entries',
                    'notification_deliveries',
                    'notification_delivery_undeleted_refs'))
            IS DISTINCT FROM ARRAY[
                'account_audit_log_entries:duetvault_app:DELETE:false:duetvault_owner',
                'account_audit_log_entries:duetvault_app:INSERT:false:duetvault_owner',
                'account_audit_log_entries:duetvault_app:SELECT:false:duetvault_owner',
                'account_audit_log_entries:duetvault_owner:DELETE:false:duetvault_owner',
                'account_audit_log_entries:duetvault_owner:INSERT:false:duetvault_owner',
                'account_audit_log_entries:duetvault_owner:MAINTAIN:false:duetvault_owner',
                'account_audit_log_entries:duetvault_owner:REFERENCES:false:duetvault_owner',
                'account_audit_log_entries:duetvault_owner:SELECT:false:duetvault_owner',
                'account_audit_log_entries:duetvault_owner:TRIGGER:false:duetvault_owner',
                'account_audit_log_entries:duetvault_owner:TRUNCATE:false:duetvault_owner',
                'account_audit_log_entries:duetvault_owner:UPDATE:false:duetvault_owner',
                'account_audit_logs:duetvault_app:INSERT:false:duetvault_owner',
                'account_audit_logs:duetvault_app:SELECT:false:duetvault_owner',
                'account_audit_logs:duetvault_app:UPDATE:false:duetvault_owner',
                'account_audit_logs:duetvault_owner:DELETE:false:duetvault_owner',
                'account_audit_logs:duetvault_owner:INSERT:false:duetvault_owner',
                'account_audit_logs:duetvault_owner:MAINTAIN:false:duetvault_owner',
                'account_audit_logs:duetvault_owner:REFERENCES:false:duetvault_owner',
                'account_audit_logs:duetvault_owner:SELECT:false:duetvault_owner',
                'account_audit_logs:duetvault_owner:TRIGGER:false:duetvault_owner',
                'account_audit_logs:duetvault_owner:TRUNCATE:false:duetvault_owner',
                'account_audit_logs:duetvault_owner:UPDATE:false:duetvault_owner',
                'notification_deliveries:duetvault_app:INSERT:false:duetvault_owner',
                'notification_deliveries:duetvault_app:SELECT:false:duetvault_owner',
                'notification_deliveries:duetvault_owner:DELETE:false:duetvault_owner',
                'notification_deliveries:duetvault_owner:INSERT:false:duetvault_owner',
                'notification_deliveries:duetvault_owner:MAINTAIN:false:duetvault_owner',
                'notification_deliveries:duetvault_owner:REFERENCES:false:duetvault_owner',
                'notification_deliveries:duetvault_owner:SELECT:false:duetvault_owner',
                'notification_deliveries:duetvault_owner:TRIGGER:false:duetvault_owner',
                'notification_deliveries:duetvault_owner:TRUNCATE:false:duetvault_owner',
                'notification_deliveries:duetvault_owner:UPDATE:false:duetvault_owner',
                'notification_deliveries:duetvault_worker:SELECT:false:duetvault_owner',
                'notification_deliveries:duetvault_worker:UPDATE:false:duetvault_owner',
                'notification_delivery_undeleted_refs:duetvault_app:INSERT:false:duetvault_owner',
                'notification_delivery_undeleted_refs:duetvault_app:SELECT:false:duetvault_owner',
                'notification_delivery_undeleted_refs:duetvault_owner:DELETE:false:duetvault_owner',
                'notification_delivery_undeleted_refs:duetvault_owner:INSERT:false:duetvault_owner',
                'notification_delivery_undeleted_refs:duetvault_owner:MAINTAIN:false:duetvault_owner',
                'notification_delivery_undeleted_refs:duetvault_owner:REFERENCES:false:duetvault_owner',
                'notification_delivery_undeleted_refs:duetvault_owner:SELECT:false:duetvault_owner',
                'notification_delivery_undeleted_refs:duetvault_owner:TRIGGER:false:duetvault_owner',
                'notification_delivery_undeleted_refs:duetvault_owner:TRUNCATE:false:duetvault_owner',
                'notification_delivery_undeleted_refs:duetvault_owner:UPDATE:false:duetvault_owner',
                'notification_delivery_undeleted_refs:duetvault_worker:SELECT:false:duetvault_owner']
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
                    'guard_account_audit_logs',
                    'guard_account_audit_log_entries',
                    'validate_account_audit_log',
                    'guard_notification_deliveries',
                    'validate_notification_delivery',
                    'guard_notification_delivery_undeleted_refs'))
            IS DISTINCT FROM ARRAY[
                'guard_account_audit_log_entries:duetvault_owner:EXECUTE:false:duetvault_owner',
                'guard_account_audit_logs:duetvault_owner:EXECUTE:false:duetvault_owner',
                'guard_fail:duetvault_app:EXECUTE:false:duetvault_owner',
                'guard_fail:duetvault_owner:EXECUTE:false:duetvault_owner',
                'guard_fail:duetvault_worker:EXECUTE:false:duetvault_owner',
                'guard_notification_deliveries:duetvault_owner:EXECUTE:false:duetvault_owner',
                'guard_notification_delivery_undeleted_refs:duetvault_owner:EXECUTE:false:duetvault_owner',
                'validate_account_audit_log:duetvault_owner:EXECUTE:false:duetvault_owner',
                'validate_notification_delivery:duetvault_owner:EXECUTE:false:duetvault_owner']
        OR (SELECT array_agg(
                p.proname || ':' || tn.nspname || '.' || t.typname
                ORDER BY p.proname COLLATE "C")
            FROM pg_proc AS p
            JOIN pg_type AS t ON t.oid = p.prorettype
            JOIN pg_namespace AS tn ON tn.oid = t.typnamespace
            WHERE p.pronamespace = app_schema_oid
                AND p.proname IN ('guard_fail',
                    'guard_account_audit_logs',
                    'guard_account_audit_log_entries',
                    'validate_account_audit_log',
                    'guard_notification_deliveries',
                    'validate_notification_delivery',
                    'guard_notification_delivery_undeleted_refs'))
            IS DISTINCT FROM ARRAY[
                'guard_account_audit_log_entries:pg_catalog.trigger',
                'guard_account_audit_logs:pg_catalog.trigger',
                'guard_fail:pg_catalog.void',
                'guard_notification_deliveries:pg_catalog.trigger',
                'guard_notification_delivery_undeleted_refs:pg_catalog.trigger',
                'validate_account_audit_log:pg_catalog.trigger',
                'validate_notification_delivery:pg_catalog.trigger'] THEN
        RAISE EXCEPTION 'duetvault audit notification kinds preflight failed';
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
                AND c.relname IN ('account_audit_logs',
                    'account_audit_log_entries',
                    'notification_deliveries',
                    'notification_delivery_undeleted_refs'))
        OR EXISTS (
            SELECT 1 FROM pg_class AS c
            WHERE c.relnamespace = app_schema_oid
                AND c.relname IN ('account_audit_logs',
                    'account_audit_log_entries',
                    'notification_deliveries',
                    'notification_delivery_undeleted_refs')
                AND (c.relhasrules
                    OR c.reltablespace <> 0
                    OR c.reloptions IS NOT NULL
                    OR c.relam <> (SELECT oid FROM pg_am
                        WHERE amname = 'heap')
                    OR NOT c.relhasindex
                    OR NOT c.relhastriggers
                    OR c.relnatts <> CASE c.relname
                        WHEN 'account_audit_logs' THEN 28
                        WHEN 'account_audit_log_entries' THEN 16
                        WHEN 'notification_deliveries' THEN 59
                        ELSE 3 END
                    OR c.relchecks <> CASE c.relname
                        WHEN 'account_audit_logs' THEN 20
                        WHEN 'account_audit_log_entries' THEN 16
                        WHEN 'notification_deliveries' THEN 9
                        ELSE 2 END)) THEN
        RAISE EXCEPTION 'duetvault audit notification kinds preflight failed';
    END IF;
END
$$;

-- ---------------------------------------------------------------------
-- Payload columns, nullable with no default and no backfill:
-- the eleven audit axes on the entry, the eleven mirrored
-- fingerprint axes on the head and the four notification axes
-- on the delivery. An existing row keeps every new axis null,
-- which is exactly what the widened matrices below demand of
-- every pre-existing kind and family, so no existing row can
-- fail validation and no row is rewritten by this slice. The
-- column additions take the access exclusive lock on each
-- target table and hold it to commit, so no concurrent writer
-- observes an intermediate constraint state.
-- ---------------------------------------------------------------------
ALTER TABLE app.account_audit_log_entries
    ADD COLUMN recovery_purpose text,
    ADD COLUMN recovery_consecutive_failures bigint,
    ADD COLUMN recovery_attempt_expired boolean,
    ADD COLUMN recovery_previous_consecutive_failures bigint,
    ADD COLUMN recovery_key_version bigint,
    ADD COLUMN otp_purpose text,
    ADD COLUMN otp_suppressed_burns bigint,
    ADD COLUMN otp_attempt_expired boolean,
    ADD COLUMN otp_previous_failed_attempts bigint,
    ADD COLUMN account_lock_reason text,
    ADD COLUMN account_lock_authority text;

ALTER TABLE app.account_audit_logs
    ADD COLUMN last_operation_recovery_purpose text,
    ADD COLUMN last_operation_recovery_consecutive_failures bigint,
    ADD COLUMN last_operation_recovery_attempt_expired boolean,
    ADD COLUMN last_operation_recovery_previous_consecutive_failures bigint,
    ADD COLUMN last_operation_recovery_key_version bigint,
    ADD COLUMN last_operation_otp_purpose text,
    ADD COLUMN last_operation_otp_suppressed_burns bigint,
    ADD COLUMN last_operation_otp_attempt_expired boolean,
    ADD COLUMN last_operation_otp_previous_failed_attempts bigint,
    ADD COLUMN last_operation_account_lock_reason text,
    ADD COLUMN last_operation_account_lock_authority text;

ALTER TABLE app.notification_deliveries
    ADD COLUMN kind_recovery_consecutive_failures bigint,
    ADD COLUMN kind_otp_purpose text,
    ADD COLUMN kind_otp_suppressed_burns bigint,
    ADD COLUMN kind_account_lock_phase text;

-- ---------------------------------------------------------------------
-- Replacement and new constraints, added NOT VALID under
-- _0025 names while the originals still stand: a NOT VALID
-- check constraint is still enforced for every new write, and
-- the access exclusive locks above already exclude concurrent
-- writers, so the intersection state is never observable. The
-- widened source, kind and closed sets, the sub-axis iff
-- matrices, the actor and subject matrix, the head operation
-- matrix device exceptions and the notification kind matrix
-- are the frozen slice 0004 and 0014 texts with only the new
-- kinds, sources, families and payload axes inserted; the
-- payload set and bound constraints are new. The head
-- operation matrix stays the coarse device axis pin it was --
-- the full source, kind, actor and subject matrix is proven
-- on the entry row the fingerprint must match exactly -- with
-- its device absent exception list widened to exactly the new
-- account actor forms that carry no device and its device
-- present branch excluding the new forms that forbid one.
-- ---------------------------------------------------------------------
ALTER TABLE app.account_audit_log_entries
    ADD CONSTRAINT ck_account_audit_log_entries_source_kind_0025 CHECK (
        source_kind IN (
            'genesis', 'device', 'email_change',
            'cloud_connection', 'vault_backup',
            'vault_transfer', 'account_closure',
            'recovery_key_attempt',
            'recovery_key_rotation', 'otp_attempt',
            'account_lock'
        )
    ) NOT VALID;

ALTER TABLE app.account_audit_log_entries
    ADD CONSTRAINT ck_account_audit_log_entries_kind_0025 CHECK (
        kind IN (
            'account_created',
            'device_enrolled', 'device_revoked',
            'primary_transferred',
            'changed_with_old_email_access',
            'pending_change_initiated_without_old_email_access',
            'pending_change_cancelled',
            'pending_change_completed',
            'cloud_refresh_failing', 'cloud_recovered',
            'cloud_authorization_lost',
            'cloud_disconnected_by_owner', 'cloud_reconnected',
            'backup_configured', 'backup_disabled',
            'snapshot_started', 'snapshot_completed',
            'snapshot_failed', 'backup_cleanup_confirmed',
            'restore_started', 'restore_completed',
            'restore_aborted', 'restore_pin_expired',
            'transfer_initiated', 'transfer_stored_on_relay',
            'transfer_receipt_verified', 'transfer_completed',
            'transfer_cancelled', 'transfer_expired',
            'transfer_invalidated_destination_revoked',
            'transfer_failed',
            'transfer_relay_cleanup_confirmed',
            'restore_failed',
            'transfer_promote_initiated',
            'transfer_promote_effectuated',
            'recovery_attempt_failed',
            'recovery_attempt_succeeded_after_failures',
            'recovery_key_rotated',
            'otp_challenge_burned',
            'otp_verified_after_failures',
            'account_locked', 'account_unlock_initiated',
            'account_unlock_cancelled',
            'account_unlock_effectuated',
            'account_closed', 'deletion_task_finished'
        )
    ) NOT VALID;

ALTER TABLE app.account_audit_log_entries
    ADD CONSTRAINT ck_account_audit_log_entries_sub_axes_0025 CHECK (
        (enrollment_method IS NOT NULL)
            = (kind = 'device_enrolled')
        AND (was_primary IS NOT NULL)
            = (kind = 'device_revoked')
        AND (transfer_path IS NOT NULL)
            = (kind = 'primary_transferred')
        AND (cancellation_channel IS NOT NULL)
            = (kind = 'pending_change_cancelled')
        AND (transfer_channel IS NOT NULL)
            = (kind = 'transfer_initiated')
        AND (failure_cause IS NOT NULL)
            = (kind = 'transfer_failed')
        AND (recovery_purpose IS NOT NULL)
            = (kind IN ('recovery_attempt_failed',
                'recovery_attempt_succeeded_after_failures'))
        AND (recovery_consecutive_failures IS NOT NULL)
            = (kind = 'recovery_attempt_failed')
        AND (recovery_attempt_expired IS NOT NULL)
            = (kind = 'recovery_attempt_failed')
        AND (recovery_previous_consecutive_failures IS NOT NULL)
            = (kind = 'recovery_attempt_succeeded_after_failures')
        AND (recovery_key_version IS NOT NULL)
            = (kind = 'recovery_key_rotated')
        AND (otp_purpose IS NOT NULL)
            = (kind IN ('otp_challenge_burned',
                'otp_verified_after_failures'))
        AND (otp_suppressed_burns IS NOT NULL)
            = (kind = 'otp_challenge_burned')
        AND (otp_attempt_expired IS NOT NULL)
            = (kind = 'otp_challenge_burned')
        AND (otp_previous_failed_attempts IS NOT NULL)
            = (kind = 'otp_verified_after_failures')
        AND (account_lock_reason IS NOT NULL)
            = (kind = 'account_locked')
        AND (account_lock_authority IS NOT NULL)
            = (kind IN ('account_locked',
                'account_unlock_initiated',
                'account_unlock_cancelled'))
    ) NOT VALID;

ALTER TABLE app.account_audit_log_entries
    ADD CONSTRAINT ck_account_audit_log_entries_axes_matrix_0025 CHECK (
            (source_kind = 'genesis'
                AND kind = 'account_created'
                AND actor_kind = 'account'
                    AND actor_device_id IS NOT NULL
                AND subject_kind = 'device' AND subject_id IS NOT NULL
                AND actor_device_id = subject_id)
            OR (source_kind = 'device'
                AND kind IN (
                    'device_enrolled', 'device_revoked',
                    'primary_transferred')
                AND actor_kind = 'account'
                    AND actor_device_id IS NOT NULL
                AND subject_kind = 'device' AND subject_id IS NOT NULL)
            OR (source_kind = 'email_change'
                AND subject_kind = 'none' AND subject_id IS NULL
                AND ((kind IN (
                            'changed_with_old_email_access',
                            'pending_change_initiated_without_old_email_access')
                        AND actor_kind = 'account'
                            AND actor_device_id IS NOT NULL)
                    OR (kind = 'pending_change_cancelled'
                        AND cancellation_channel = 'trusted_device'
                        AND actor_kind = 'account'
                            AND actor_device_id IS NOT NULL)
                    OR (kind = 'pending_change_cancelled'
                        AND cancellation_channel = 'old_email_otp'
                        AND actor_kind = 'account' AND actor_device_id IS NULL)
                    OR (kind = 'pending_change_completed'
                        AND actor_kind = 'system' AND actor_device_id IS NULL)))
            OR (source_kind = 'cloud_connection'
                AND subject_kind = 'cloud_connection' AND subject_id IS NOT NULL
                AND ((kind IN (
                            'cloud_refresh_failing', 'cloud_recovered',
                            'cloud_authorization_lost')
                        AND actor_kind = 'system' AND actor_device_id IS NULL)
                    OR (kind IN (
                            'cloud_disconnected_by_owner',
                            'cloud_reconnected')
                        AND actor_kind = 'account'
                            AND actor_device_id IS NOT NULL)))
            OR (source_kind = 'vault_backup'
                AND ((kind IN ('backup_configured', 'backup_disabled')
                        AND actor_kind = 'account'
                            AND actor_device_id IS NOT NULL
                        AND subject_kind = 'none' AND subject_id IS NULL)
                    OR (kind IN (
                            'snapshot_started', 'snapshot_completed',
                            'snapshot_failed', 'restore_started',
                            'restore_completed', 'restore_failed',
                            'restore_aborted')
                        AND actor_kind = 'account'
                            AND actor_device_id IS NOT NULL
                        AND subject_kind = 'vault_snapshot'
                        AND subject_id IS NOT NULL)
                    OR (kind IN (
                            'backup_cleanup_confirmed',
                            'restore_pin_expired')
                        AND actor_kind = 'system' AND actor_device_id IS NULL
                        AND subject_kind = 'vault_snapshot'
                        AND subject_id IS NOT NULL)))
            OR (source_kind = 'vault_transfer'
                AND subject_kind = 'vault_transfer' AND subject_id IS NOT NULL
                AND ((kind IN (
                            'transfer_initiated',
                            'transfer_stored_on_relay',
                            'transfer_receipt_verified',
                            'transfer_promote_initiated',
                            'transfer_completed', 'transfer_cancelled')
                        AND actor_kind = 'account'
                            AND actor_device_id IS NOT NULL)
                    OR (kind IN (
                            'transfer_promote_effectuated',
                            'transfer_expired',
                            'transfer_invalidated_destination_revoked',
                            'transfer_failed',
                            'transfer_relay_cleanup_confirmed')
                        AND actor_kind = 'system' AND actor_device_id IS NULL)))
            OR (source_kind = 'recovery_key_attempt'
                AND subject_kind = 'none' AND subject_id IS NULL
                AND ((kind = 'recovery_attempt_failed'
                        AND recovery_attempt_expired IS TRUE
                        AND actor_kind = 'system'
                        AND actor_device_id IS NULL)
                    OR (kind = 'recovery_attempt_failed'
                        AND recovery_attempt_expired IS FALSE
                        AND actor_kind = 'account')
                    OR (kind
                            = 'recovery_attempt_succeeded_after_failures'
                        AND actor_kind = 'account')))
            OR (source_kind = 'recovery_key_rotation'
                AND kind = 'recovery_key_rotated'
                AND actor_kind = 'account'
                    AND actor_device_id IS NOT NULL
                AND subject_kind = 'none' AND subject_id IS NULL)
            OR (source_kind = 'otp_attempt'
                AND subject_kind = 'none' AND subject_id IS NULL
                AND ((kind = 'otp_challenge_burned'
                        AND otp_attempt_expired IS TRUE
                        AND actor_kind = 'system'
                        AND actor_device_id IS NULL)
                    OR (kind = 'otp_challenge_burned'
                        AND otp_attempt_expired IS FALSE
                        AND actor_kind = 'account'
                        AND actor_device_id IS NULL)
                    OR (kind = 'otp_verified_after_failures'
                        AND actor_kind = 'account'
                        AND actor_device_id IS NULL)))
            OR (source_kind = 'account_lock'
                AND subject_kind = 'none' AND subject_id IS NULL
                AND ((kind IN (
                            'account_locked',
                            'account_unlock_cancelled')
                        AND account_lock_authority
                            = 'trusted_device'
                        AND actor_kind = 'account'
                            AND actor_device_id IS NOT NULL)
                    OR (kind IN (
                            'account_locked',
                            'account_unlock_cancelled')
                        AND account_lock_authority IN (
                            'defensive_pair', 'recovery_key')
                        AND actor_kind = 'account'
                        AND actor_device_id IS NULL)
                    OR (kind = 'account_unlock_initiated'
                        AND account_lock_authority
                            = 'trusted_device'
                        AND actor_kind = 'account'
                            AND actor_device_id IS NOT NULL)
                    OR (kind = 'account_unlock_initiated'
                        AND account_lock_authority
                            = 'recovery_key'
                        AND actor_kind = 'account'
                        AND actor_device_id IS NULL)
                    OR (kind = 'account_unlock_effectuated'
                        AND actor_kind = 'system'
                        AND actor_device_id IS NULL)))
            OR (source_kind = 'account_closure'
                AND subject_kind = 'account_closure' AND subject_id IS NOT NULL
                AND ((kind = 'account_closed' AND actor_kind = 'account'
                    AND actor_device_id IS NOT NULL)
                    OR (kind = 'deletion_task_finished'
                        AND actor_kind = 'system' AND actor_device_id IS NULL)))
    ) NOT VALID;

ALTER TABLE app.account_audit_log_entries
    ADD CONSTRAINT ck_account_audit_log_entries_value_sets_0025 CHECK (
        (recovery_purpose IS NULL
            OR recovery_purpose IN (
                'enroll_device', 'promote_primary',
                'reauthentication', 'email_change_lost_old',
                'rotate_recovery_key', 'verify_check'
            ))
        AND (otp_purpose IS NULL
            OR otp_purpose IN (
                'sign_in', 'account_creation',
                'old_email_for_change', 'new_email_for_change',
                'defensive_old_email'
            ))
        AND (account_lock_reason IS NULL
            OR account_lock_reason IN (
                'suspected_compromise', 'lost_or_stolen_device',
                'precautionary'
            ))
        AND (account_lock_authority IS NULL
            OR account_lock_authority IN (
                'trusted_device', 'defensive_pair', 'recovery_key'
            ))
    ) NOT VALID;

ALTER TABLE app.account_audit_log_entries
    ADD CONSTRAINT ck_account_audit_log_entries_value_bounds_0025 CHECK (
        (recovery_consecutive_failures IS NULL
            OR recovery_consecutive_failures
                BETWEEN 1 AND 4294967295)
        AND (recovery_previous_consecutive_failures IS NULL
            OR recovery_previous_consecutive_failures
                BETWEEN 1 AND 4294967295)
        AND (recovery_key_version IS NULL
            OR recovery_key_version
                BETWEEN 2 AND 1000000000)
        AND (otp_suppressed_burns IS NULL
            OR otp_suppressed_burns
                BETWEEN 0 AND 4294967295)
        AND (otp_previous_failed_attempts IS NULL
            OR otp_previous_failed_attempts BETWEEN 1 AND 4)
    ) NOT VALID;

ALTER TABLE app.account_audit_logs
    ADD CONSTRAINT ck_account_audit_logs_operation_source_kind_0025 CHECK (
        last_operation_source_kind IS NULL
        OR last_operation_source_kind IN (
            'genesis', 'device', 'email_change',
            'cloud_connection', 'vault_backup',
            'vault_transfer', 'account_closure',
            'recovery_key_attempt',
            'recovery_key_rotation', 'otp_attempt',
            'account_lock'
        )
    ) NOT VALID;

ALTER TABLE app.account_audit_logs
    ADD CONSTRAINT ck_account_audit_logs_operation_entry_kind_0025 CHECK (
        last_operation_entry_kind IS NULL
        OR last_operation_entry_kind IN (
            'account_created',
            'device_enrolled', 'device_revoked',
            'primary_transferred',
            'changed_with_old_email_access',
            'pending_change_initiated_without_old_email_access',
            'pending_change_cancelled',
            'pending_change_completed',
            'cloud_refresh_failing', 'cloud_recovered',
            'cloud_authorization_lost',
            'cloud_disconnected_by_owner', 'cloud_reconnected',
            'backup_configured', 'backup_disabled',
            'snapshot_started', 'snapshot_completed',
            'snapshot_failed', 'backup_cleanup_confirmed',
            'restore_started', 'restore_completed',
            'restore_aborted', 'restore_pin_expired',
            'transfer_initiated', 'transfer_stored_on_relay',
            'transfer_receipt_verified', 'transfer_completed',
            'transfer_cancelled', 'transfer_expired',
            'transfer_invalidated_destination_revoked',
            'transfer_failed',
            'transfer_relay_cleanup_confirmed',
            'restore_failed',
            'transfer_promote_initiated',
            'transfer_promote_effectuated',
            'recovery_attempt_failed',
            'recovery_attempt_succeeded_after_failures',
            'recovery_key_rotated',
            'otp_challenge_burned',
            'otp_verified_after_failures',
            'account_locked', 'account_unlock_initiated',
            'account_unlock_cancelled',
            'account_unlock_effectuated',
            'account_closed', 'deletion_task_finished'
        )
    ) NOT VALID;

ALTER TABLE app.account_audit_logs
    ADD CONSTRAINT ck_account_audit_logs_operation_sub_axes_0025 CHECK (
        (last_operation_enrollment_method IS NOT NULL)
            = (last_operation_kind = 'append'
                AND last_operation_entry_kind = 'device_enrolled')
        AND (last_operation_was_primary IS NOT NULL)
            = (last_operation_kind = 'append'
                AND last_operation_entry_kind = 'device_revoked')
        AND (last_operation_transfer_path IS NOT NULL)
            = (last_operation_kind = 'append'
                AND last_operation_entry_kind
                    = 'primary_transferred')
        AND (last_operation_cancellation_channel IS NOT NULL)
            = (last_operation_kind = 'append'
                AND last_operation_entry_kind
                    = 'pending_change_cancelled')
        AND (last_operation_transfer_channel IS NOT NULL)
            = (last_operation_kind = 'append'
                AND last_operation_entry_kind
                    = 'transfer_initiated')
        AND (last_operation_failure_cause IS NOT NULL)
            = (last_operation_kind = 'append'
                AND last_operation_entry_kind = 'transfer_failed')
        AND (last_operation_recovery_purpose IS NOT NULL)
            = (last_operation_kind = 'append'
                AND last_operation_entry_kind IN ('recovery_attempt_failed',
                    'recovery_attempt_succeeded_after_failures'))
        AND (last_operation_recovery_consecutive_failures IS NOT NULL)
            = (last_operation_kind = 'append'
                AND last_operation_entry_kind = 'recovery_attempt_failed')
        AND (last_operation_recovery_attempt_expired IS NOT NULL)
            = (last_operation_kind = 'append'
                AND last_operation_entry_kind = 'recovery_attempt_failed')
        AND (last_operation_recovery_previous_consecutive_failures
                IS NOT NULL)
            = (last_operation_kind = 'append'
                AND last_operation_entry_kind = 'recovery_attempt_succeeded_after_failures')
        AND (last_operation_recovery_key_version IS NOT NULL)
            = (last_operation_kind = 'append'
                AND last_operation_entry_kind = 'recovery_key_rotated')
        AND (last_operation_otp_purpose IS NOT NULL)
            = (last_operation_kind = 'append'
                AND last_operation_entry_kind IN ('otp_challenge_burned',
                    'otp_verified_after_failures'))
        AND (last_operation_otp_suppressed_burns IS NOT NULL)
            = (last_operation_kind = 'append'
                AND last_operation_entry_kind = 'otp_challenge_burned')
        AND (last_operation_otp_attempt_expired IS NOT NULL)
            = (last_operation_kind = 'append'
                AND last_operation_entry_kind = 'otp_challenge_burned')
        AND (last_operation_otp_previous_failed_attempts IS NOT NULL)
            = (last_operation_kind = 'append'
                AND last_operation_entry_kind = 'otp_verified_after_failures')
        AND (last_operation_account_lock_reason IS NOT NULL)
            = (last_operation_kind = 'append'
                AND last_operation_entry_kind = 'account_locked')
        AND (last_operation_account_lock_authority IS NOT NULL)
            = (last_operation_kind = 'append'
                AND last_operation_entry_kind IN ('account_locked',
                    'account_unlock_initiated',
                    'account_unlock_cancelled'))
    ) NOT VALID;

ALTER TABLE app.account_audit_logs
    ADD CONSTRAINT ck_account_audit_logs_operation_matrix_0025 CHECK (
        (
            last_operation_kind = 'append'
            AND last_operation_source_kind IS NOT NULL
            AND last_operation_entry_kind IS NOT NULL
            AND last_operation_actor_kind IS NOT NULL
            AND last_operation_subject_kind IS NOT NULL
            AND last_operation_sequence IS NOT NULL
            AND last_operation_sequence = last_sequence
            AND last_operation_recorded_at = last_occurred_at
            AND last_operation_purged_count IS NULL
            AND last_operation_through_sequence IS NULL
            AND (
                (
                    last_operation_entry_kind = 'account_closed'
                    AND phase = 'closed'
                )
                OR (
                    last_operation_entry_kind
                        = 'deletion_task_finished'
                    AND phase = 'finished'
                )
                OR (
                    last_operation_entry_kind NOT IN (
                        'account_closed',
                        'deletion_task_finished'
                    )
                    AND phase = 'open'
                )
            )
            AND (
                (
                    last_operation_actor_kind = 'system'
                    AND last_operation_actor_device_id IS NULL
                )
                OR (
                    last_operation_actor_kind = 'account'
                    AND last_operation_actor_device_id IS NOT NULL
                    AND NOT (
                        last_operation_entry_kind
                            = 'pending_change_cancelled'
                        AND last_operation_cancellation_channel
                            = 'old_email_otp'
                    )
                    AND last_operation_entry_kind NOT IN (
                        'otp_challenge_burned',
                        'otp_verified_after_failures'
                    )
                    AND NOT (
                        last_operation_entry_kind IN (
                            'account_locked',
                            'account_unlock_initiated',
                            'account_unlock_cancelled'
                        )
                        AND last_operation_account_lock_authority
                            IN ('defensive_pair', 'recovery_key')
                    )
                )
                OR (
                    last_operation_actor_kind = 'account'
                    AND last_operation_actor_device_id IS NULL
                    AND (
                        (
                            last_operation_entry_kind
                                = 'pending_change_cancelled'
                            AND last_operation_cancellation_channel
                                = 'old_email_otp'
                        )
                        OR (
                            last_operation_entry_kind
                                = 'recovery_attempt_failed'
                            AND last_operation_recovery_attempt_expired
                                IS FALSE
                        )
                        OR last_operation_entry_kind
                            = 'recovery_attempt_succeeded_after_failures'
                        OR (
                            last_operation_entry_kind
                                = 'otp_challenge_burned'
                            AND last_operation_otp_attempt_expired
                                IS FALSE
                        )
                        OR last_operation_entry_kind
                            = 'otp_verified_after_failures'
                        OR (
                            last_operation_entry_kind IN (
                                'account_locked',
                                'account_unlock_initiated',
                                'account_unlock_cancelled'
                            )
                            AND last_operation_account_lock_authority
                                IN ('defensive_pair',
                                    'recovery_key')
                        )
                    )
                )
            )
            AND (
                (last_operation_subject_kind = 'none')
                    = (last_operation_subject_id IS NULL)
            )
        )
        OR (
            last_operation_kind = 'purge'
            AND last_operation_source_kind IS NULL
            AND last_operation_entry_kind IS NULL
            AND last_operation_actor_kind IS NULL
            AND last_operation_actor_device_id IS NULL
            AND last_operation_subject_kind IS NULL
            AND last_operation_subject_id IS NULL
            AND last_operation_sequence IS NULL
            AND last_operation_purged_count IS NOT NULL
            AND last_operation_purged_count >= 1
            AND last_operation_purged_count <= purged_count
            AND last_operation_through_sequence IS NOT NULL
            AND last_operation_through_sequence = purged_count
            AND last_operation_recorded_at >= last_occurred_at
        )
    ) NOT VALID;

ALTER TABLE app.account_audit_logs
    ADD CONSTRAINT ck_account_audit_logs_operation_value_sets_0025 CHECK (
        (last_operation_recovery_purpose IS NULL
            OR last_operation_recovery_purpose IN (
                'enroll_device', 'promote_primary',
                'reauthentication', 'email_change_lost_old',
                'rotate_recovery_key', 'verify_check'
            ))
        AND (last_operation_otp_purpose IS NULL
            OR last_operation_otp_purpose IN (
                'sign_in', 'account_creation',
                'old_email_for_change', 'new_email_for_change',
                'defensive_old_email'
            ))
        AND (last_operation_account_lock_reason IS NULL
            OR last_operation_account_lock_reason IN (
                'suspected_compromise', 'lost_or_stolen_device',
                'precautionary'
            ))
        AND (last_operation_account_lock_authority IS NULL
            OR last_operation_account_lock_authority IN (
                'trusted_device', 'defensive_pair', 'recovery_key'
            ))
    ) NOT VALID;

ALTER TABLE app.account_audit_logs
    ADD CONSTRAINT ck_account_audit_logs_operation_value_bounds_0025 CHECK (
        (last_operation_recovery_consecutive_failures IS NULL
            OR last_operation_recovery_consecutive_failures
                BETWEEN 1 AND 4294967295)
        AND (last_operation_recovery_previous_consecutive_failures IS NULL
            OR last_operation_recovery_previous_consecutive_failures
                BETWEEN 1 AND 4294967295)
        AND (last_operation_recovery_key_version IS NULL
            OR last_operation_recovery_key_version
                BETWEEN 2 AND 1000000000)
        AND (last_operation_otp_suppressed_burns IS NULL
            OR last_operation_otp_suppressed_burns
                BETWEEN 0 AND 4294967295)
        AND (last_operation_otp_previous_failed_attempts IS NULL
            OR last_operation_otp_previous_failed_attempts BETWEEN 1 AND 4)
    ) NOT VALID;

ALTER TABLE app.notification_deliveries
    ADD CONSTRAINT ck_notification_deliveries_closed_sets_0025 CHECK (
        source_kind IN (
            'lifecycle', 'item_deletion', 'upload', 'email_change',
            'device_registry', 'cloud_connection', 'vault_backup',
            'vault_transfer', 'space_cloud_migration', 'account_closure',
            'recovery_key_attempt', 'otp_attempt', 'account_lock'
        )
        AND (notify_target IS NULL OR notify_target IN (
            'owner', 'member', 'former_owner',
            'former_owner_email', 'former_member'
        ))
        AND (variant_kind IS NULL OR variant_kind IN (
            'old_address', 'new_address', 'all_trusted_devices',
            'space_counterparts_display_changed', 'enrolled',
            'revoked', 'primary_transferred',
            'enrollment_rate_limit_warning', 'owner',
            'owner_security_event'
        ))
        AND (subkind IS NULL OR subkind IN (
            'aborted', 'account_closed_deleting_space',
            'account_closure_transfer_started', 'backup_completed',
            'backup_disabled', 'backup_failed', 'begun', 'cancelled',
            'change_completed', 'cloud_lock_cleared', 'cloud_lock_set',
            'committed', 'completed', 'connection_lost',
            'connection_restored', 'delete_mode_changed',
            'delete_requested', 'deletion_requested',
            'disconnected_by_owner', 'expired', 'failed', 'initiated',
            'invalidated_destination_revoked', 'item_added',
            'member_departed', 'member_joined', 'over_limit_overdue',
            'over_limit_resolved', 'over_limit_started',
            'pending_change_cancelled', 'pending_change_initiated',
            'promote_initiated',
            'provider_deletion_failed', 'provider_deletion_progress',
            'provider_deletion_started', 'receipt_verified',
            'reconnect_advised', 'restored', 'security_lock_cleared',
            'security_lock_set', 'source_deletion_confirmed',
            'source_deletion_failed', 'space_deleted',
            'space_expired_access_ceased', 'space_extended',
            'space_recovered', 'stored_on_relay', 'transfer_cancelled',
            'transfer_committed', 'transfer_copy_started',
            'transfer_requested', 'transfer_timed_out'
        ))
        AND (closure_outcome IS NULL OR closure_outcome IN (
            'all_obligations_completed',
            'some_objects_undeleted'
        ))
        AND recipient_kind IN (
            'push_device', 'email_identity', 'former_owner_email',
            'retained_closure_contact'
        )
        AND context_kind IN ('space', 'account')
        AND state_kind IN (
            'pending', 'claimed', 'retry_scheduled', 'delivered',
            'dead_letter', 'suppressed', 'expired', 'deleted'
        )
        AND (failure_kind IS NULL OR failure_kind IN (
            'transient_provider', 'rate_limited', 'permanent_provider',
            'recipient_unreachable', 'unknown_outcome',
            'claim_expired_unknown_outcome'
        ))
        AND (suppression_reason IS NULL
            OR suppression_reason IN (
                'account_closed', 'device_revoked_or_logged_out',
                'email_identity_superseded', 'no_longer_space_member',
                'push_token_missing', 'recipient_unreachable'
            ))
        AND (terminal_kind IS NULL OR terminal_kind IN (
            'delivered', 'dead_letter', 'suppressed', 'expired'
        ))
        AND (last_operation_kind IS NULL
            OR last_operation_kind IN (
                'claim', 'record_outcome', 'suppress',
                'observe_time', 'purge_terminal'
            ))
        AND (last_eligibility_class IS NULL
            OR last_eligibility_class IN (
                'recipient_still_eligible',
                'former_recipient_notice'
            ))
        AND (last_outcome_kind IS NULL OR last_outcome_kind IN (
            'delivered', 'failed'
        ))
        AND (last_failure_kind IS NULL OR last_failure_kind IN (
            'transient_provider', 'rate_limited', 'permanent_provider',
            'recipient_unreachable', 'unknown_outcome',
            'claim_expired_unknown_outcome'
        ))
        AND (last_reason IS NULL OR last_reason IN (
            'account_closed', 'device_revoked_or_logged_out',
            'email_identity_superseded', 'no_longer_space_member',
            'push_token_missing', 'recipient_unreachable'
        ))
    ) NOT VALID;

ALTER TABLE app.notification_deliveries
    ADD CONSTRAINT ck_notification_deliveries_kind_matrix_0025 CHECK ((
        (
            (recipient_kind = 'push_device'
                AND recipient_device_id IS NOT NULL
                AND num_nonnulls(recipient_identity_id,
                    recipient_closure_id) = 0)
            OR (recipient_kind = 'email_identity'
                AND recipient_identity_id IS NOT NULL
                AND num_nonnulls(recipient_device_id,
                    recipient_closure_id) = 0)
            OR (recipient_kind = 'former_owner_email'
                AND num_nonnulls(recipient_device_id,
                    recipient_identity_id,
                    recipient_closure_id) = 0)
            OR (recipient_kind = 'retained_closure_contact'
                AND recipient_closure_id IS NOT NULL
                AND num_nonnulls(recipient_device_id,
                    recipient_identity_id) = 0)
        )
        AND (
            (context_kind = 'space'
                AND context_space_id IS NOT NULL
                AND context_account_id IS NULL)
            OR (context_kind = 'account'
                AND context_account_id IS NOT NULL
                AND context_space_id IS NULL)
        )
        AND (
            (source_kind = 'recovery_key_attempt'
                AND kind_recovery_consecutive_failures IS NOT NULL
                AND num_nonnulls(kind_otp_purpose,
                    kind_otp_suppressed_burns,
                    kind_account_lock_phase) = 0)
            OR (source_kind = 'otp_attempt'
                AND kind_otp_purpose IS NOT NULL
                AND kind_otp_suppressed_burns IS NOT NULL
                AND num_nonnulls(
                    kind_recovery_consecutive_failures,
                    kind_account_lock_phase) = 0)
            OR (source_kind = 'account_lock'
                AND kind_account_lock_phase IS NOT NULL
                AND num_nonnulls(
                    kind_recovery_consecutive_failures,
                    kind_otp_purpose, kind_otp_suppressed_burns) = 0)
            OR (source_kind NOT IN (
                    'recovery_key_attempt', 'otp_attempt',
                    'account_lock')
                AND num_nonnulls(
                    kind_recovery_consecutive_failures,
                    kind_otp_purpose, kind_otp_suppressed_burns,
                    kind_account_lock_phase) = 0)
        )
        AND (
            (source_kind = 'lifecycle'
            AND notify_target IS NOT NULL
            AND variant_kind IS NULL
            AND subkind IN ('delete_requested', 'space_recovered',
                'provider_deletion_started', 'provider_deletion_progress',
                'provider_deletion_failed', 'space_deleted',
                'transfer_requested', 'transfer_cancelled',
                'transfer_copy_started', 'transfer_committed',
                'transfer_timed_out', 'source_deletion_confirmed',
                'source_deletion_failed',
                'account_closure_transfer_started',
                'account_closed_deleting_space',
                'space_expired_access_ceased', 'space_extended',
                'over_limit_started', 'over_limit_resolved',
                'over_limit_overdue', 'security_lock_set',
                'security_lock_cleared', 'cloud_lock_set',
                'cloud_lock_cleared', 'member_joined', 'member_departed',
                'delete_mode_changed')
            AND num_nonnulls(kind_subject_device_id, kind_from_device_id,
                kind_to_device_id, kind_primary_device_id,
                kind_to_identity_id) = 0
            AND closure_outcome IS NULL
            AND context_kind = 'space'
            AND ((notify_target IN ('owner', 'member', 'former_owner',
                'former_member') AND recipient_kind IN ('push_device',
                'email_identity')) OR (notify_target = 'former_owner_email'
                AND recipient_kind = 'former_owner_email')))
            OR (source_kind = 'item_deletion'
            AND notify_target IN ('owner', 'member')
            AND variant_kind IS NULL
            AND subkind IN ('deletion_requested', 'restored',
                'provider_deletion_failed')
            AND num_nonnulls(kind_subject_device_id, kind_from_device_id,
                kind_to_device_id, kind_primary_device_id,
                kind_to_identity_id) = 0
            AND closure_outcome IS NULL
            AND context_kind = 'space'
            AND recipient_kind IN ('push_device', 'email_identity'))
            OR (source_kind = 'upload'
            AND notify_target IN ('owner', 'member')
            AND variant_kind IS NULL
            AND subkind = 'item_added'
            AND num_nonnulls(kind_subject_device_id, kind_from_device_id,
                kind_to_device_id, kind_primary_device_id,
                kind_to_identity_id) = 0
            AND closure_outcome IS NULL
            AND context_kind = 'space'
            AND recipient_kind IN ('push_device', 'email_identity'))
            OR (source_kind = 'email_change'
            AND notify_target IS NULL
            AND closure_outcome IS NULL
            AND context_kind = 'account'
            AND num_nonnulls(kind_subject_device_id, kind_from_device_id,
                kind_to_device_id, kind_primary_device_id) = 0
            AND ((variant_kind = 'old_address' AND subkind IN
                ('pending_change_initiated', 'pending_change_cancelled',
                'change_completed') AND kind_to_identity_id IS NULL AND
                recipient_kind = 'email_identity' AND context_account_id =
                recipient_account_id) OR (variant_kind = 'new_address' AND
                subkind IN ('pending_change_cancelled', 'change_completed')
                AND kind_to_identity_id IS NULL AND recipient_kind =
                'email_identity' AND context_account_id =
                recipient_account_id) OR (variant_kind =
                'all_trusted_devices' AND subkind IN
                ('pending_change_initiated', 'pending_change_cancelled',
                'change_completed') AND kind_to_identity_id IS NULL AND
                recipient_kind = 'push_device' AND context_account_id =
                recipient_account_id) OR (variant_kind =
                'space_counterparts_display_changed' AND subkind IS NULL AND
                kind_to_identity_id IS NOT NULL AND recipient_kind IN
                ('push_device', 'email_identity') AND context_account_id <>
                recipient_account_id AND recipient_identity_id IS DISTINCT
                FROM kind_to_identity_id)))
            OR (source_kind = 'device_registry'
            AND notify_target IS NULL
            AND subkind IS NULL
            AND closure_outcome IS NULL
            AND kind_to_identity_id IS NULL
            AND context_kind = 'account'
            AND context_account_id = recipient_account_id
            AND recipient_kind IN ('push_device', 'email_identity')
            AND ((variant_kind IN ('enrolled', 'revoked') AND
                kind_subject_device_id IS NOT NULL AND
                num_nonnulls(kind_from_device_id, kind_to_device_id,
                kind_primary_device_id) = 0) OR (variant_kind =
                'primary_transferred' AND kind_subject_device_id IS NULL AND
                kind_from_device_id IS NOT NULL AND kind_to_device_id IS NOT
                NULL AND kind_primary_device_id IS NULL AND
                kind_from_device_id <> kind_to_device_id) OR (variant_kind =
                'enrollment_rate_limit_warning' AND kind_subject_device_id
                IS NOT NULL AND kind_primary_device_id IS NOT NULL AND
                num_nonnulls(kind_from_device_id, kind_to_device_id) = 0 AND
                kind_subject_device_id <> kind_primary_device_id AND
                (recipient_kind = 'email_identity' OR recipient_device_id =
                kind_primary_device_id))))
            OR (source_kind = 'cloud_connection'
            AND notify_target IS NULL
            AND num_nonnulls(kind_subject_device_id, kind_from_device_id,
                kind_to_device_id, kind_primary_device_id,
                kind_to_identity_id) = 0
            AND closure_outcome IS NULL
            AND context_kind = 'account'
            AND context_account_id = recipient_account_id
            AND recipient_kind IN ('push_device', 'email_identity')
            AND ((variant_kind = 'owner' AND subkind IN
                ('reconnect_advised', 'connection_lost',
                'connection_restored')) OR (variant_kind =
                'owner_security_event' AND subkind =
                'disconnected_by_owner')))
            OR (source_kind = 'vault_backup'
            AND notify_target IS NULL
            AND num_nonnulls(kind_subject_device_id, kind_from_device_id,
                kind_to_device_id, kind_primary_device_id,
                kind_to_identity_id) = 0
            AND closure_outcome IS NULL
            AND context_kind = 'account'
            AND context_account_id = recipient_account_id
            AND recipient_kind IN ('push_device', 'email_identity')
            AND ((variant_kind = 'owner' AND subkind IN ('backup_completed',
                'backup_failed')) OR (variant_kind = 'owner_security_event'
                AND subkind = 'backup_disabled')))
            OR (source_kind = 'vault_transfer'
            AND notify_target IS NULL
            AND variant_kind IS NULL
            AND subkind IN ('initiated', 'stored_on_relay',
                'receipt_verified', 'promote_initiated', 'completed',
                'cancelled', 'expired',
                'invalidated_destination_revoked', 'failed')
            AND closure_outcome IS NULL
            AND kind_subject_device_id IS NULL
            AND kind_primary_device_id IS NULL
            AND kind_to_identity_id IS NULL
            AND kind_from_device_id IS NOT NULL
            AND kind_to_device_id IS NOT NULL
            AND kind_from_device_id <> kind_to_device_id
            AND context_kind = 'account'
            AND context_account_id = recipient_account_id
            AND recipient_kind IN ('push_device', 'email_identity'))
            OR (source_kind = 'space_cloud_migration'
            AND notify_target IS NULL
            AND variant_kind IS NULL
            AND subkind IN ('begun', 'failed', 'aborted', 'committed',
                'completed')
            AND num_nonnulls(kind_subject_device_id, kind_from_device_id,
                kind_to_device_id, kind_primary_device_id,
                kind_to_identity_id) = 0
            AND closure_outcome IS NULL
            AND context_kind = 'space'
            AND recipient_kind IN ('push_device', 'email_identity'))
            OR (source_kind = 'account_closure'
            AND notify_target IS NULL
            AND variant_kind IS NULL
            AND subkind IS NULL
            AND num_nonnulls(kind_subject_device_id, kind_from_device_id,
                kind_to_device_id, kind_primary_device_id,
                kind_to_identity_id) = 0
            AND closure_outcome IS NOT NULL
            AND context_kind = 'account'
            AND context_account_id = recipient_account_id
            AND recipient_kind = 'retained_closure_contact')
            OR (source_kind = 'recovery_key_attempt'
            AND notify_target IS NULL
            AND variant_kind IS NULL
            AND subkind IS NULL
            AND num_nonnulls(kind_subject_device_id, kind_from_device_id,
                kind_to_device_id, kind_primary_device_id,
                kind_to_identity_id) = 0
            AND closure_outcome IS NULL
            AND context_kind = 'account'
            AND context_account_id = recipient_account_id
            AND recipient_kind IN ('push_device', 'email_identity'))
            OR (source_kind = 'otp_attempt'
            AND notify_target IS NULL
            AND variant_kind IS NULL
            AND subkind IS NULL
            AND num_nonnulls(kind_subject_device_id, kind_from_device_id,
                kind_to_device_id, kind_primary_device_id,
                kind_to_identity_id) = 0
            AND closure_outcome IS NULL
            AND context_kind = 'account'
            AND context_account_id = recipient_account_id
            AND recipient_kind IN ('push_device', 'email_identity'))
            OR (source_kind = 'account_lock'
            AND notify_target IS NULL
            AND variant_kind IS NULL
            AND subkind IS NULL
            AND num_nonnulls(kind_subject_device_id, kind_from_device_id,
                kind_to_device_id, kind_primary_device_id,
                kind_to_identity_id) = 0
            AND closure_outcome IS NULL
            AND context_kind = 'account'
            AND context_account_id = recipient_account_id
            AND recipient_kind IN ('push_device', 'email_identity'))
        )
    ) IS TRUE) NOT VALID;

ALTER TABLE app.notification_deliveries
    ADD CONSTRAINT ck_notification_deliveries_kind_values_0025 CHECK (
        (kind_recovery_consecutive_failures IS NULL
            OR kind_recovery_consecutive_failures IN (5, 9))
        AND (kind_otp_purpose IS NULL
            OR kind_otp_purpose IN (
                'sign_in', 'account_creation',
                'old_email_for_change', 'new_email_for_change',
                'defensive_old_email'
            ))
        AND (kind_otp_suppressed_burns IS NULL
            OR kind_otp_suppressed_burns
                BETWEEN 0 AND 4294967295)
        AND (kind_account_lock_phase IS NULL
            OR kind_account_lock_phase IN (
                'locked', 'unlock_initiated', 'unlock_cancelled',
                'unlock_effectuated'
            ))
    ) NOT VALID;


-- ---------------------------------------------------------------------
-- The original constraints drop only after their replacements
-- stand NOT VALID beside them; the brand-new payload
-- constraints have no original to drop.
-- ---------------------------------------------------------------------
ALTER TABLE app.account_audit_log_entries
    DROP CONSTRAINT ck_account_audit_log_entries_source_kind;
ALTER TABLE app.account_audit_log_entries
    DROP CONSTRAINT ck_account_audit_log_entries_kind;
ALTER TABLE app.account_audit_log_entries
    DROP CONSTRAINT ck_account_audit_log_entries_sub_axes;
ALTER TABLE app.account_audit_log_entries
    DROP CONSTRAINT ck_account_audit_log_entries_axes_matrix;
ALTER TABLE app.account_audit_logs
    DROP CONSTRAINT ck_account_audit_logs_operation_source_kind;
ALTER TABLE app.account_audit_logs
    DROP CONSTRAINT ck_account_audit_logs_operation_entry_kind;
ALTER TABLE app.account_audit_logs
    DROP CONSTRAINT ck_account_audit_logs_operation_sub_axes;
ALTER TABLE app.account_audit_logs
    DROP CONSTRAINT ck_account_audit_logs_operation_matrix;
ALTER TABLE app.notification_deliveries
    DROP CONSTRAINT ck_notification_deliveries_closed_sets;
ALTER TABLE app.notification_deliveries
    DROP CONSTRAINT ck_notification_deliveries_kind_matrix;

-- ---------------------------------------------------------------------
-- Validation scans the existing rows against every new
-- constraint: pre-existing rows carry null payload axes under
-- pre-existing kinds and families, which the widened matrices
-- admit exactly, so validation is the proof that no existing
-- row was left outside the new closed sets.
-- ---------------------------------------------------------------------
ALTER TABLE app.account_audit_log_entries
    VALIDATE CONSTRAINT ck_account_audit_log_entries_source_kind_0025;
ALTER TABLE app.account_audit_log_entries
    VALIDATE CONSTRAINT ck_account_audit_log_entries_kind_0025;
ALTER TABLE app.account_audit_log_entries
    VALIDATE CONSTRAINT ck_account_audit_log_entries_sub_axes_0025;
ALTER TABLE app.account_audit_log_entries
    VALIDATE CONSTRAINT ck_account_audit_log_entries_axes_matrix_0025;
ALTER TABLE app.account_audit_log_entries
    VALIDATE CONSTRAINT ck_account_audit_log_entries_value_sets_0025;
ALTER TABLE app.account_audit_log_entries
    VALIDATE CONSTRAINT ck_account_audit_log_entries_value_bounds_0025;
ALTER TABLE app.account_audit_logs
    VALIDATE CONSTRAINT ck_account_audit_logs_operation_source_kind_0025;
ALTER TABLE app.account_audit_logs
    VALIDATE CONSTRAINT ck_account_audit_logs_operation_entry_kind_0025;
ALTER TABLE app.account_audit_logs
    VALIDATE CONSTRAINT ck_account_audit_logs_operation_sub_axes_0025;
ALTER TABLE app.account_audit_logs
    VALIDATE CONSTRAINT ck_account_audit_logs_operation_matrix_0025;
ALTER TABLE app.account_audit_logs
    VALIDATE CONSTRAINT ck_account_audit_logs_operation_value_sets_0025;
ALTER TABLE app.account_audit_logs
    VALIDATE CONSTRAINT ck_account_audit_logs_operation_value_bounds_0025;
ALTER TABLE app.notification_deliveries
    VALIDATE CONSTRAINT ck_notification_deliveries_closed_sets_0025;
ALTER TABLE app.notification_deliveries
    VALIDATE CONSTRAINT ck_notification_deliveries_kind_matrix_0025;
ALTER TABLE app.notification_deliveries
    VALIDATE CONSTRAINT ck_notification_deliveries_kind_values_0025;

-- ---------------------------------------------------------------------
-- Canonical names restored: no committed state carries a _0025
-- constraint name, and the constraint inventory of the four
-- target tables differs from the pre-state only by the five
-- brand-new value constraints.
-- ---------------------------------------------------------------------
ALTER TABLE app.account_audit_log_entries
    RENAME CONSTRAINT ck_account_audit_log_entries_source_kind_0025
    TO ck_account_audit_log_entries_source_kind;
ALTER TABLE app.account_audit_log_entries
    RENAME CONSTRAINT ck_account_audit_log_entries_kind_0025
    TO ck_account_audit_log_entries_kind;
ALTER TABLE app.account_audit_log_entries
    RENAME CONSTRAINT ck_account_audit_log_entries_sub_axes_0025
    TO ck_account_audit_log_entries_sub_axes;
ALTER TABLE app.account_audit_log_entries
    RENAME CONSTRAINT ck_account_audit_log_entries_axes_matrix_0025
    TO ck_account_audit_log_entries_axes_matrix;
ALTER TABLE app.account_audit_log_entries
    RENAME CONSTRAINT ck_account_audit_log_entries_value_sets_0025
    TO ck_account_audit_log_entries_value_sets;
ALTER TABLE app.account_audit_log_entries
    RENAME CONSTRAINT ck_account_audit_log_entries_value_bounds_0025
    TO ck_account_audit_log_entries_value_bounds;
ALTER TABLE app.account_audit_logs
    RENAME CONSTRAINT ck_account_audit_logs_operation_source_kind_0025
    TO ck_account_audit_logs_operation_source_kind;
ALTER TABLE app.account_audit_logs
    RENAME CONSTRAINT ck_account_audit_logs_operation_entry_kind_0025
    TO ck_account_audit_logs_operation_entry_kind;
ALTER TABLE app.account_audit_logs
    RENAME CONSTRAINT ck_account_audit_logs_operation_sub_axes_0025
    TO ck_account_audit_logs_operation_sub_axes;
ALTER TABLE app.account_audit_logs
    RENAME CONSTRAINT ck_account_audit_logs_operation_matrix_0025
    TO ck_account_audit_logs_operation_matrix;
ALTER TABLE app.account_audit_logs
    RENAME CONSTRAINT ck_account_audit_logs_operation_value_sets_0025
    TO ck_account_audit_logs_operation_value_sets;
ALTER TABLE app.account_audit_logs
    RENAME CONSTRAINT ck_account_audit_logs_operation_value_bounds_0025
    TO ck_account_audit_logs_operation_value_bounds;
ALTER TABLE app.notification_deliveries
    RENAME CONSTRAINT ck_notification_deliveries_closed_sets_0025
    TO ck_notification_deliveries_closed_sets;
ALTER TABLE app.notification_deliveries
    RENAME CONSTRAINT ck_notification_deliveries_kind_matrix_0025
    TO ck_notification_deliveries_kind_matrix;
ALTER TABLE app.notification_deliveries
    RENAME CONSTRAINT ck_notification_deliveries_kind_values_0025
    TO ck_notification_deliveries_kind_values;

-- ---------------------------------------------------------------------
-- The enqueue dedupe key with the four new payload axes inside
-- it, dropped and recreated in this transaction under the
-- access exclusive lock the column addition already holds:
-- one row per source operation, exact kind axes including the
-- new payload axes and exact recipient axes, nulls not
-- distinct so a replayed fan-out collides through the null
-- axes even after the tombstone purge. The context axes stay
-- outside the key. No upsert anywhere: a conflict is a
-- distinct PostgreSQL error the caller rolls back and
-- reclassifies in a fresh transaction.
-- ---------------------------------------------------------------------
DROP INDEX app.uq_notification_deliveries_dedupe;

CREATE UNIQUE INDEX uq_notification_deliveries_dedupe
    ON app.notification_deliveries (
        source_kind, source_operation_id, notify_target,
        variant_kind, subkind, kind_subject_device_id,
        kind_from_device_id, kind_to_device_id,
        kind_primary_device_id, kind_to_identity_id,
        closure_outcome, kind_recovery_consecutive_failures,
        kind_otp_purpose, kind_otp_suppressed_burns,
        kind_account_lock_phase, recipient_kind,
        recipient_account_id, recipient_device_id,
        recipient_identity_id, recipient_closure_id
    ) NULLS NOT DISTINCT;

-- ---------------------------------------------------------------------
-- The four replaced functions. Each body is its frozen slice
-- 0004 or 0014 predecessor with only the payload axes
-- inserted: the head guard previous-bundle match, the entry
-- guard head match and the deferred validator fingerprint
-- match each compare the eleven audit payload axes exactly,
-- and the delivery guard genesis axis immutability covers the
-- four notification payload axes. Every other line, clock
-- window, lock, transition and generic guard error is the
-- predecessor text unchanged, so no guard is loosened and no
-- new table is read. The triggers of slices 0004 and 0014
-- stand unchanged and now run these bodies; the child guard
-- and the notification validator are not replaced, because
-- the undeleted obligation set is untouched by the new
-- families. PUBLIC is revoked again on each replaced function
-- below; CREATE OR REPLACE preserves the slice 0019 ACL, the
-- revoke restates it, and this slice grants nothing new on
-- any table or function.
-- ---------------------------------------------------------------------
CREATE OR REPLACE FUNCTION app.guard_account_audit_logs()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    account_created timestamptz;
    entry_total bigint;
    min_sequence bigint;
    max_sequence bigint;
    eligible_total bigint;
    tracked_before bigint;
BEGIN
    IF TG_OP = 'DELETE' THEN
        PERFORM app.guard_fail();
    ELSIF TG_OP = 'INSERT' THEN
        -- Genesis head only, already in its post-append state:
        -- generation 2, open phase, first and last sequence 1,
        -- nothing purged, creation equal to last occurrence and
        -- to the recorded instant, and the append fingerprint
        -- of the account_created entry with actor and subject
        -- the same first device. The creation instant must equal
        -- the account creation instant (one genesis instant in
        -- the domain bundle), so a late genesis for an account
        -- created outside the clock window cannot be backdated
        -- or freshly dated into existence; a later backfill
        -- slice must replace this guard explicitly, never
        -- bypass it ad hoc.
        IF NEW.generation <> 2
            OR NEW.phase <> 'open'
            OR NEW.first_sequence <> 1
            OR NEW.last_sequence <> 1
            OR NEW.purged_count <> 0
            OR NEW.last_occurred_at <> NEW.created_at
            OR NEW.last_operation_kind <> 'append'
            OR NEW.last_operation_recorded_at <> NEW.created_at
            OR NEW.last_operation_source_kind <> 'genesis'
            OR NEW.last_operation_entry_kind <> 'account_created'
            OR NEW.last_operation_sequence <> 1
            OR NEW.last_operation_actor_kind <> 'account'
            OR NEW.last_operation_actor_device_id IS NULL
            OR NEW.last_operation_subject_kind <> 'device'
            OR NEW.last_operation_subject_id IS NULL
            OR NEW.last_operation_subject_id
                <> NEW.last_operation_actor_device_id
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
        -- CAS head: identity, policy and creation immutable,
        -- generation exactly one step, and the counter and
        -- phase deltas exact per operation kind. An ordinary
        -- append stays open, account_closed moves open to
        -- closed, deletion_task_finished moves closed to
        -- finished, and no append leaves finished or deleted.
        -- A purge keeps the sequence and last occurrence, adds
        -- exactly its recorded count to the purged total, and
        -- moves an emptied closed or finished log to the
        -- deleted tombstone while an emptied open log stays
        -- open. The no-write outcomes never reach this update.
        IF NEW.account_id <> OLD.account_id
            OR NEW.max_tracked_entries <> OLD.max_tracked_entries
            OR NEW.retention_seconds <> OLD.retention_seconds
            OR NEW.created_at <> OLD.created_at
            OR NEW.generation <> OLD.generation + 1
            OR (NEW.last_operation_kind = 'append'
                AND (NEW.last_sequence <> OLD.last_sequence + 1
                    OR NEW.purged_count <> OLD.purged_count
                    OR NEW.first_sequence <> OLD.first_sequence
                    OR NEW.last_occurred_at
                        <> NEW.last_operation_recorded_at
                    OR NEW.last_occurred_at < OLD.last_occurred_at
                    OR NEW.last_operation_entry_kind
                        = 'account_created'
                    OR NOT (
                        (OLD.phase = 'open'
                            AND NEW.phase = 'open'
                            AND NEW.last_operation_entry_kind NOT IN (
                                'account_closed',
                                'deletion_task_finished'
                            ))
                        OR (OLD.phase = 'open'
                            AND NEW.phase = 'closed'
                            AND NEW.last_operation_entry_kind
                                = 'account_closed')
                        OR (OLD.phase = 'closed'
                            AND NEW.phase = 'finished'
                            AND NEW.last_operation_entry_kind
                                = 'deletion_task_finished')
                    )))
            OR (NEW.last_operation_kind = 'purge'
                AND (NEW.last_sequence <> OLD.last_sequence
                    OR NEW.last_occurred_at <> OLD.last_occurred_at
                    OR NEW.last_operation_purged_count IS NULL
                    OR NEW.purged_count <> OLD.purged_count
                        + NEW.last_operation_purged_count
                    OR NEW.last_operation_recorded_at
                        > clock_timestamp() + interval '60 seconds'
                    OR NEW.last_operation_recorded_at
                        < clock_timestamp() - interval '300 seconds'
                    OR NOT (
                        (NEW.purged_count < NEW.last_sequence
                            AND NEW.phase = OLD.phase
                            AND OLD.phase <> 'deleted')
                        OR (NEW.purged_count = NEW.last_sequence
                            AND OLD.phase = 'open'
                            AND NEW.phase = 'open')
                        OR (NEW.purged_count = NEW.last_sequence
                            AND OLD.phase IN ('closed', 'finished')
                            AND NEW.phase = 'deleted')
                    )))
        THEN
            PERFORM app.guard_fail();
        END IF;
        -- Previous-bundle completeness: the operation already
        -- recorded on the head must be fully reflected in the
        -- entries before the next operation is recorded. The
        -- deferred validator only sees the final recorded
        -- operation, so without this check a multi-operation
        -- transaction could record an operation on the head,
        -- skip its entry writes, record a further operation
        -- whose bundle is complete, and commit with the earlier
        -- operation phantom while its source effects stand.
        -- The count equation plus the exact sequence window
        -- covers every kind (a missing recorded entry or a
        -- missing or extra purge deletion breaks it, and the
        -- primary key makes the window continuous); the
        -- per-kind checks pin the reflection itself: a previous
        -- append is the entry at the last sequence matching
        -- every fingerprint axis, a previous purge left no
        -- entry at or below its through sequence and no expired
        -- first remaining entry at its recorded instant.
        -- Genesis is the append case at sequence 1.
        SELECT count(*), min(sequence), max(sequence)
            INTO entry_total, min_sequence, max_sequence
            FROM app.account_audit_log_entries
            WHERE account_id = NEW.account_id;
        IF entry_total + OLD.purged_count <> OLD.last_sequence
            OR (entry_total > 0
                AND (min_sequence <> OLD.first_sequence
                    OR max_sequence <> OLD.last_sequence))
            OR (OLD.last_operation_kind = 'append'
                AND NOT EXISTS (
                    SELECT 1
                    FROM app.account_audit_log_entries
                    WHERE account_id = NEW.account_id
                        AND sequence = OLD.last_sequence
                        AND source_kind
                            = OLD.last_operation_source_kind
                        AND source_operation_id
                            = OLD.last_operation_id
                        AND kind = OLD.last_operation_entry_kind
                        AND enrollment_method IS NOT DISTINCT FROM
                            OLD.last_operation_enrollment_method
                        AND was_primary IS NOT DISTINCT FROM
                            OLD.last_operation_was_primary
                        AND transfer_path IS NOT DISTINCT FROM
                            OLD.last_operation_transfer_path
                        AND cancellation_channel
                            IS NOT DISTINCT FROM
                            OLD.last_operation_cancellation_channel
                        AND transfer_channel IS NOT DISTINCT FROM
                            OLD.last_operation_transfer_channel
                        AND failure_cause IS NOT DISTINCT FROM
                            OLD.last_operation_failure_cause
                        AND recovery_purpose IS NOT DISTINCT FROM
                            OLD.last_operation_recovery_purpose
                        AND recovery_consecutive_failures IS NOT DISTINCT FROM
                            OLD.last_operation_recovery_consecutive_failures
                        AND recovery_attempt_expired IS NOT DISTINCT FROM
                            OLD.last_operation_recovery_attempt_expired
                        AND recovery_previous_consecutive_failures IS NOT DISTINCT FROM
                            OLD.last_operation_recovery_previous_consecutive_failures
                        AND recovery_key_version IS NOT DISTINCT FROM
                            OLD.last_operation_recovery_key_version
                        AND otp_purpose IS NOT DISTINCT FROM
                            OLD.last_operation_otp_purpose
                        AND otp_suppressed_burns IS NOT DISTINCT FROM
                            OLD.last_operation_otp_suppressed_burns
                        AND otp_attempt_expired IS NOT DISTINCT FROM
                            OLD.last_operation_otp_attempt_expired
                        AND otp_previous_failed_attempts IS NOT DISTINCT FROM
                            OLD.last_operation_otp_previous_failed_attempts
                        AND account_lock_reason IS NOT DISTINCT FROM
                            OLD.last_operation_account_lock_reason
                        AND account_lock_authority IS NOT DISTINCT FROM
                            OLD.last_operation_account_lock_authority
                        AND actor_kind
                            = OLD.last_operation_actor_kind
                        AND actor_device_id IS NOT DISTINCT FROM
                            OLD.last_operation_actor_device_id
                        AND subject_kind
                            = OLD.last_operation_subject_kind
                        AND subject_id IS NOT DISTINCT FROM
                            OLD.last_operation_subject_id
                        AND occurred_at
                            = OLD.last_operation_recorded_at
                ))
            OR (OLD.last_operation_kind = 'purge'
                AND (EXISTS (
                        SELECT 1
                        FROM app.account_audit_log_entries
                        WHERE account_id = NEW.account_id
                            AND sequence
                                <= OLD.last_operation_through_sequence
                    )
                    OR EXISTS (
                        SELECT 1
                        FROM app.account_audit_log_entries
                        WHERE account_id = NEW.account_id
                            AND sequence = OLD.first_sequence
                            AND EXTRACT(EPOCH FROM (
                                    OLD.last_operation_recorded_at
                                    - occurred_at
                                )) >= OLD.retention_seconds
                    )))
        THEN
            PERFORM app.guard_fail();
        END IF;
        -- Pre-operation entry state for the operation being
        -- recorded, read before any entry write of this bundle
        -- while the head row lock serialises writers of this
        -- account. The operation identifier never reuses the
        -- previous fingerprint or a tracked source identifier:
        -- an exact retry is a no-write outcome at the caller
        -- and must never reach this update, and reuse after the
        -- entry is purged is the caller permanent ledger's
        -- obligation. The tracked-entry ceiling is checked at
        -- record time, not only in the deferred validator:
        -- otherwise one transaction could append past the
        -- ceiling, issue the source effects, purge back under
        -- it, and commit with the over-ceiling append standing.
        -- An ordinary kind at or past the ceiling is rejected;
        -- the two closing kinds are exempt unconditionally,
        -- mirroring the domain may_exceed_cap(), so even a log
        -- already past a narrowed ceiling can never wedge
        -- account closure or the deletion task. Each closing
        -- kind still occurs at most once (partial unique
        -- indexes); exceeding the ceiling by at most two
        -- entries is only the consequence when the log had not
        -- already exceeded it before them, not a cap. Purge
        -- requires exactly its recorded count of expired
        -- entries at the recorded instant (none expired is the
        -- no-write NoChange
        -- outcome). Eligibility compares epoch seconds so the
        -- retention addition cannot overflow an interval.
        tracked_before := OLD.last_sequence - OLD.purged_count;
        IF NEW.last_operation_id = OLD.last_operation_id
            OR EXISTS (
                SELECT 1
                FROM app.account_audit_log_entries
                WHERE account_id = NEW.account_id
                    AND source_operation_id = NEW.last_operation_id
            )
            OR (NEW.last_operation_kind = 'append'
                AND NEW.last_operation_entry_kind NOT IN (
                        'account_closed',
                        'deletion_task_finished'
                    )
                AND tracked_before >= OLD.max_tracked_entries)
        THEN
            PERFORM app.guard_fail();
        END IF;
        IF NEW.last_operation_kind = 'purge' THEN
            SELECT count(*) INTO eligible_total
                FROM app.account_audit_log_entries
                WHERE account_id = NEW.account_id
                    AND EXTRACT(EPOCH FROM (
                            NEW.last_operation_recorded_at
                            - occurred_at
                        )) >= NEW.retention_seconds;
            IF eligible_total
                    IS DISTINCT FROM NEW.last_operation_purged_count
            THEN
                PERFORM app.guard_fail();
            END IF;
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION app.guard_account_audit_log_entries()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    head_max_tracked bigint;
    head_retention bigint;
    head_last_sequence bigint;
    head_kind text;
    head_recorded timestamptz;
    head_source_kind text;
    head_operation_id uuid;
    head_entry_kind text;
    head_enrollment_method text;
    head_was_primary boolean;
    head_transfer_path text;
    head_cancellation_channel text;
    head_transfer_channel text;
    head_failure_cause text;
    head_recovery_purpose text;
    head_recovery_consecutive_failures bigint;
    head_recovery_attempt_expired boolean;
    head_recovery_previous_consecutive_failures bigint;
    head_recovery_key_version bigint;
    head_otp_purpose text;
    head_otp_suppressed_burns bigint;
    head_otp_attempt_expired boolean;
    head_otp_previous_failed_attempts bigint;
    head_account_lock_reason text;
    head_account_lock_authority text;
    head_actor_kind text;
    head_actor_device_id uuid;
    head_subject_kind text;
    head_subject_id uuid;
    head_through_sequence bigint;
    tracked_total bigint;
BEGIN
    IF TG_OP = 'DELETE' THEN
        -- The only lawful deletion: an entry of the expired
        -- prefix under a purge operation recorded on the head
        -- just before it in protocol order, at or below the
        -- through sequence and past retention at the recorded
        -- purge instant. Entries inside retention stay, and no
        -- other operation deletes.
        SELECT retention_seconds, last_operation_kind,
               last_operation_recorded_at,
               last_operation_through_sequence
            INTO head_retention, head_kind, head_recorded,
                 head_through_sequence
            FROM app.account_audit_logs
            WHERE account_id = OLD.account_id FOR UPDATE;
        IF head_kind IS DISTINCT FROM 'purge'
            OR OLD.sequence > head_through_sequence
            OR EXTRACT(EPOCH FROM (head_recorded - OLD.occurred_at))
                < head_retention
        THEN
            PERFORM app.guard_fail();
        END IF;
        RETURN OLD;
    ELSIF TG_OP = 'UPDATE' THEN
        -- Entries are immutable: no axis of a recorded audit
        -- event ever changes, in any phase.
        PERFORM app.guard_fail();
    ELSE
        IF NEW.occurred_at > clock_timestamp() + interval '60 seconds'
            OR NEW.occurred_at
                < clock_timestamp() - interval '300 seconds'
        THEN
            PERFORM app.guard_fail();
        END IF;
        -- Lock the head first (protocol order) so concurrent
        -- appends for one account serialise on the head row
        -- before either counts the ceiling or matches axes.
        SELECT max_tracked_entries, last_sequence,
               last_operation_kind, last_operation_recorded_at,
               last_operation_source_kind, last_operation_id,
               last_operation_entry_kind,
               last_operation_enrollment_method,
               last_operation_was_primary,
               last_operation_transfer_path,
               last_operation_cancellation_channel,
               last_operation_transfer_channel,
               last_operation_failure_cause,
               last_operation_recovery_purpose,
               last_operation_recovery_consecutive_failures,
               last_operation_recovery_attempt_expired,
               last_operation_recovery_previous_consecutive_failures,
               last_operation_recovery_key_version,
               last_operation_otp_purpose,
               last_operation_otp_suppressed_burns,
               last_operation_otp_attempt_expired,
               last_operation_otp_previous_failed_attempts,
               last_operation_account_lock_reason,
               last_operation_account_lock_authority,
               last_operation_actor_kind,
               last_operation_actor_device_id,
               last_operation_subject_kind,
               last_operation_subject_id
            INTO head_max_tracked, head_last_sequence,
                 head_kind, head_recorded,
                 head_source_kind, head_operation_id,
                 head_entry_kind,
                 head_enrollment_method,
                 head_was_primary,
                 head_transfer_path,
                 head_cancellation_channel,
                 head_transfer_channel,
                 head_failure_cause,
                 head_recovery_purpose,
                 head_recovery_consecutive_failures,
                 head_recovery_attempt_expired,
                 head_recovery_previous_consecutive_failures,
                 head_recovery_key_version,
                 head_otp_purpose,
                 head_otp_suppressed_burns,
                 head_otp_attempt_expired,
                 head_otp_previous_failed_attempts,
                 head_account_lock_reason,
                 head_account_lock_authority,
                 head_actor_kind,
                 head_actor_device_id,
                 head_subject_kind,
                 head_subject_id
            FROM app.account_audit_logs
            WHERE account_id = NEW.account_id FOR UPDATE;
        -- The entry must match the append operation recorded on
        -- the head just before it on every axis: sequence the
        -- head just issued, source, kind, sub-axes, actor,
        -- subject and occurrence instant equal to the recorded
        -- instant.
        IF head_kind IS DISTINCT FROM 'append'
            OR head_last_sequence <> NEW.sequence
            OR head_source_kind <> NEW.source_kind
            OR head_operation_id <> NEW.source_operation_id
            OR head_entry_kind <> NEW.kind
            OR head_enrollment_method
                IS DISTINCT FROM NEW.enrollment_method
            OR head_was_primary IS DISTINCT FROM NEW.was_primary
            OR head_transfer_path
                IS DISTINCT FROM NEW.transfer_path
            OR head_cancellation_channel
                IS DISTINCT FROM NEW.cancellation_channel
            OR head_transfer_channel
                IS DISTINCT FROM NEW.transfer_channel
            OR head_failure_cause
                IS DISTINCT FROM NEW.failure_cause
            OR head_recovery_purpose
                IS DISTINCT FROM NEW.recovery_purpose
            OR head_recovery_consecutive_failures
                IS DISTINCT FROM NEW.recovery_consecutive_failures
            OR head_recovery_attempt_expired
                IS DISTINCT FROM NEW.recovery_attempt_expired
            OR head_recovery_previous_consecutive_failures
                IS DISTINCT FROM NEW.recovery_previous_consecutive_failures
            OR head_recovery_key_version
                IS DISTINCT FROM NEW.recovery_key_version
            OR head_otp_purpose
                IS DISTINCT FROM NEW.otp_purpose
            OR head_otp_suppressed_burns
                IS DISTINCT FROM NEW.otp_suppressed_burns
            OR head_otp_attempt_expired
                IS DISTINCT FROM NEW.otp_attempt_expired
            OR head_otp_previous_failed_attempts
                IS DISTINCT FROM NEW.otp_previous_failed_attempts
            OR head_account_lock_reason
                IS DISTINCT FROM NEW.account_lock_reason
            OR head_account_lock_authority
                IS DISTINCT FROM NEW.account_lock_authority
            OR head_actor_kind <> NEW.actor_kind
            OR head_actor_device_id
                IS DISTINCT FROM NEW.actor_device_id
            OR head_subject_kind <> NEW.subject_kind
            OR head_subject_id IS DISTINCT FROM NEW.subject_id
            OR head_recorded <> NEW.occurred_at
        THEN
            PERFORM app.guard_fail();
        END IF;
        -- A device subject must exist in the device registry of
        -- this account (the shared subject column carries no
        -- declared foreign key). Existence only: a revoked
        -- device remains a lawful subject of its own history.
        IF NEW.subject_kind = 'device'
            AND NOT EXISTS (
                SELECT 1 FROM app.account_devices
                WHERE account_id = NEW.account_id
                    AND device_id = NEW.subject_id
            )
        THEN
            PERFORM app.guard_fail();
        END IF;
        -- Tracked-entry ceiling at insert time, under the head
        -- lock taken above, mirroring the head precondition: an
        -- ordinary kind at or past the ceiling is rejected here
        -- as well; the two closing kinds are exempt
        -- unconditionally, with no max-plus-two cap, even when
        -- a narrowed policy left the log already past it.
        SELECT count(*) INTO tracked_total
            FROM app.account_audit_log_entries
            WHERE account_id = NEW.account_id;
        IF (NEW.kind NOT IN (
                    'account_closed', 'deletion_task_finished'
                )
                AND tracked_total >= head_max_tracked)
        THEN
            PERFORM app.guard_fail();
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION app.validate_account_audit_log()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    account_key uuid;
    head_phase text;
    head_retention bigint;
    head_generation bigint;
    head_first_sequence bigint;
    head_last_sequence bigint;
    head_purged_count bigint;
    head_created timestamptz;
    head_last_occurred timestamptz;
    head_kind text;
    head_operation_id uuid;
    head_recorded timestamptz;
    head_source_kind text;
    head_entry_kind text;
    head_enrollment_method text;
    head_was_primary boolean;
    head_transfer_path text;
    head_cancellation_channel text;
    head_transfer_channel text;
    head_failure_cause text;
    head_recovery_purpose text;
    head_recovery_consecutive_failures bigint;
    head_recovery_attempt_expired boolean;
    head_recovery_previous_consecutive_failures bigint;
    head_recovery_key_version bigint;
    head_otp_purpose text;
    head_otp_suppressed_burns bigint;
    head_otp_attempt_expired boolean;
    head_otp_previous_failed_attempts bigint;
    head_account_lock_reason text;
    head_account_lock_authority text;
    head_actor_kind text;
    head_actor_device_id uuid;
    head_subject_kind text;
    head_subject_id uuid;
    head_purged_axis bigint;
    head_through_sequence bigint;
    entry_total bigint;
    min_sequence bigint;
    max_sequence bigint;
    purge_writes bigint;
BEGIN
    IF TG_OP = 'DELETE' THEN
        account_key := OLD.account_id;
    ELSE
        account_key := NEW.account_id;
    END IF;
    SELECT phase, retention_seconds,
           generation, first_sequence, last_sequence,
           purged_count, created_at, last_occurred_at,
           last_operation_kind, last_operation_id,
           last_operation_recorded_at, last_operation_source_kind,
           last_operation_entry_kind,
           last_operation_enrollment_method,
           last_operation_was_primary,
           last_operation_transfer_path,
           last_operation_cancellation_channel,
           last_operation_transfer_channel,
           last_operation_failure_cause,
           last_operation_recovery_purpose,
           last_operation_recovery_consecutive_failures,
           last_operation_recovery_attempt_expired,
           last_operation_recovery_previous_consecutive_failures,
           last_operation_recovery_key_version,
           last_operation_otp_purpose,
           last_operation_otp_suppressed_burns,
           last_operation_otp_attempt_expired,
           last_operation_otp_previous_failed_attempts,
           last_operation_account_lock_reason,
           last_operation_account_lock_authority,
           last_operation_actor_kind,
           last_operation_actor_device_id,
           last_operation_subject_kind,
           last_operation_subject_id,
           last_operation_purged_count,
           last_operation_through_sequence
        INTO head_phase, head_retention,
             head_generation, head_first_sequence,
             head_last_sequence, head_purged_count, head_created,
             head_last_occurred, head_kind, head_operation_id,
             head_recorded, head_source_kind, head_entry_kind,
             head_enrollment_method, head_was_primary,
             head_transfer_path, head_cancellation_channel,
             head_transfer_channel, head_failure_cause,
             head_recovery_purpose,
             head_recovery_consecutive_failures,
             head_recovery_attempt_expired,
             head_recovery_previous_consecutive_failures,
             head_recovery_key_version,
             head_otp_purpose,
             head_otp_suppressed_burns,
             head_otp_attempt_expired,
             head_otp_previous_failed_attempts,
             head_account_lock_reason,
             head_account_lock_authority,
             head_actor_kind, head_actor_device_id,
             head_subject_kind, head_subject_id, head_purged_axis,
             head_through_sequence
        FROM app.account_audit_logs
        WHERE account_id = account_key;
    SELECT count(*), min(sequence), max(sequence)
        INTO entry_total, min_sequence, max_sequence
        FROM app.account_audit_log_entries
        WHERE account_id = account_key;
    IF head_created IS NULL
        OR entry_total + head_purged_count <> head_last_sequence
        OR (entry_total > 0
            AND (min_sequence <> head_first_sequence
                OR max_sequence <> head_last_sequence))
        OR (entry_total = 0
            AND head_purged_count <> head_last_sequence)
        OR head_generation < head_last_sequence + 1
        OR head_generation
            > head_last_sequence + 1 + head_purged_count
        OR (head_phase = 'deleted'
            AND (entry_total <> 0 OR head_kind <> 'purge'))
        OR EXISTS (
            SELECT 1
            FROM app.account_audit_log_entries
            WHERE account_id = account_key
                AND (occurred_at < head_created
                    OR occurred_at > head_last_occurred
                    OR (sequence = head_last_sequence
                        AND occurred_at <> head_last_occurred))
        )
        OR EXISTS (
            SELECT 1
            FROM app.account_audit_log_entries AS earlier
            JOIN app.account_audit_log_entries AS later
                ON later.account_id = earlier.account_id
                AND later.sequence = earlier.sequence + 1
            WHERE earlier.account_id = account_key
                AND later.occurred_at < earlier.occurred_at
        )
        OR EXISTS (
            SELECT 1
            FROM app.account_audit_log_entries
            WHERE account_id = account_key
                AND ((head_phase = 'open'
                        AND kind IN (
                            'account_closed',
                            'deletion_task_finished'
                        ))
                    OR (head_phase = 'closed'
                        AND kind = 'deletion_task_finished')
                    OR (kind = 'account_closed'
                        AND sequence <> head_last_sequence
                        AND NOT (
                            sequence = head_last_sequence - 1
                            AND EXISTS (
                                SELECT 1
                                FROM app.account_audit_log_entries
                                WHERE account_id = account_key
                                    AND sequence
                                        = head_last_sequence
                                    AND kind
                                        = 'deletion_task_finished'
                            )
                        ))
                    OR (kind = 'deletion_task_finished'
                        AND (sequence <> head_last_sequence
                            OR (head_purged_count < 2
                                AND NOT EXISTS (
                                    SELECT 1
                                    FROM app.account_audit_log_entries
                                    WHERE account_id = account_key
                                        AND sequence
                                            = head_last_sequence - 1
                                        AND kind
                                            = 'account_closed'
                                )))))
        )
    THEN
        PERFORM app.guard_fail();
    END IF;
    IF head_kind = 'append' THEN
        IF NOT (EXISTS (
            SELECT 1
            FROM app.account_audit_log_entries
            WHERE account_id = account_key
                AND sequence = head_last_sequence
                AND source_kind = head_source_kind
                AND source_operation_id = head_operation_id
                AND kind = head_entry_kind
                AND enrollment_method
                    IS NOT DISTINCT FROM head_enrollment_method
                AND was_primary
                    IS NOT DISTINCT FROM head_was_primary
                AND transfer_path
                    IS NOT DISTINCT FROM head_transfer_path
                AND cancellation_channel
                    IS NOT DISTINCT FROM head_cancellation_channel
                AND transfer_channel
                    IS NOT DISTINCT FROM head_transfer_channel
                AND failure_cause
                    IS NOT DISTINCT FROM head_failure_cause
                AND recovery_purpose
                    IS NOT DISTINCT FROM head_recovery_purpose
                AND recovery_consecutive_failures
                    IS NOT DISTINCT FROM head_recovery_consecutive_failures
                AND recovery_attempt_expired
                    IS NOT DISTINCT FROM head_recovery_attempt_expired
                AND recovery_previous_consecutive_failures
                    IS NOT DISTINCT FROM head_recovery_previous_consecutive_failures
                AND recovery_key_version
                    IS NOT DISTINCT FROM head_recovery_key_version
                AND otp_purpose
                    IS NOT DISTINCT FROM head_otp_purpose
                AND otp_suppressed_burns
                    IS NOT DISTINCT FROM head_otp_suppressed_burns
                AND otp_attempt_expired
                    IS NOT DISTINCT FROM head_otp_attempt_expired
                AND otp_previous_failed_attempts
                    IS NOT DISTINCT FROM head_otp_previous_failed_attempts
                AND account_lock_reason
                    IS NOT DISTINCT FROM head_account_lock_reason
                AND account_lock_authority
                    IS NOT DISTINCT FROM head_account_lock_authority
                AND actor_kind = head_actor_kind
                AND actor_device_id
                    IS NOT DISTINCT FROM head_actor_device_id
                AND subject_kind = head_subject_kind
                AND subject_id
                    IS NOT DISTINCT FROM head_subject_id
                AND occurred_at = head_recorded
        )) THEN
            PERFORM app.guard_fail();
        END IF;
    ELSE
        -- Purge fingerprint feasible at its recorded instant
        -- under the stored retention: the boundary instant (the
        -- last occurrence when the log emptied, creation while
        -- entries remain) plus retention does not pass the
        -- purge instant, the first remaining entry was not yet
        -- expired then, the purge identifier reuses no tracked
        -- source identifier, and the recorded count is exact
        -- against the purge writes the generation implies (each
        -- purge write removed at least one entry, and a single
        -- purge write removed the whole purged total).
        purge_writes := head_generation - 1 - head_last_sequence;
        IF purge_writes < 1
            OR head_purged_axis > head_purged_count
                - (purge_writes - 1)
            OR (purge_writes = 1
                AND head_purged_axis <> head_purged_count)
            OR EXISTS (
                SELECT 1
                FROM app.account_audit_log_entries
                WHERE account_id = account_key
                    AND source_operation_id = head_operation_id
            )
            OR EXISTS (
                SELECT 1
                FROM app.account_audit_log_entries
                WHERE account_id = account_key
                    AND sequence = head_first_sequence
                    AND EXTRACT(EPOCH FROM (
                            head_recorded - occurred_at
                        )) >= head_retention
            )
            OR (entry_total = 0
                AND EXTRACT(EPOCH FROM (
                        head_recorded - head_last_occurred
                    )) < head_retention)
            OR (entry_total > 0
                AND EXTRACT(EPOCH FROM (
                        head_recorded - head_created
                    )) < head_retention)
        THEN
            PERFORM app.guard_fail();
        END IF;
    END IF;
    RETURN NULL;
END;
$$;

CREATE OR REPLACE FUNCTION app.guard_notification_deliveries()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        PERFORM app.guard_fail();
    ELSIF TG_OP = 'INSERT' THEN
        -- Genesis row only: pending at generation 1 with no
        -- attempt spent, the next attempt at the occurred
        -- instant, no last operation and the created instant
        -- inside the database clock window, so a late genesis
        -- cannot be backdated or freshly dated into existence;
        -- a later backfill slice must replace this guard
        -- explicitly, never bypass it ad hoc. This guard alone
        -- does not prove the enqueue authority, the pinned
        -- recipient or the rest of the bundle: those are the
        -- caller's transaction, and the deferred validator
        -- still demands the undeleted child set of a closure
        -- result.
        IF NEW.state_kind <> 'pending'
            OR NEW.generation <> 1
            OR NEW.attempt_count <> 0
            OR NEW.next_attempt_at IS DISTINCT FROM
                NEW.occurred_at
            OR NEW.last_operation_id IS NOT NULL
            OR NEW.created_at
                > clock_timestamp() + interval '60 seconds'
            OR NEW.created_at
                < clock_timestamp() - interval '300 seconds'
        THEN
            PERFORM app.guard_fail();
        END IF;
    ELSE
        -- CAS step common to every transition: the generation
        -- advances exactly one step, the operation identifier
        -- is fresh against the recorded one, the source, the
        -- delivery, the claim in flight and the recorded claim,
        -- and every genesis axis -- source, kind,
        -- recipient, context, policy snapshot and the occurred
        -- and created instants -- is immutable, so a no-write
        -- exact retry or no-change outcome never reaches this
        -- update and a replayed write fails on the generation
        -- alone. The operation instant never moves backwards
        -- from the previous event and stays inside the database
        -- clock window; keeping the same instant as the
        -- previous event is allowed on every transition, as in
        -- the domain monotonic clock.
        IF NEW.generation <> OLD.generation + 1
            OR NEW.last_operation_id IS NULL
            OR NEW.last_operation_id
                IS NOT DISTINCT FROM OLD.last_operation_id
            OR NEW.last_operation_id
                IS NOT DISTINCT FROM NEW.source_operation_id
            OR NEW.last_operation_id
                IS NOT DISTINCT FROM NEW.delivery_id
            OR NEW.last_operation_id
                IS NOT DISTINCT FROM OLD.claim_id
            OR NEW.last_operation_id
                IS NOT DISTINCT FROM OLD.last_claim_id
            OR NEW.delivery_id IS DISTINCT FROM OLD.delivery_id
            OR NEW.source_kind IS DISTINCT FROM OLD.source_kind
            OR NEW.source_operation_id IS DISTINCT FROM
                OLD.source_operation_id
            OR NEW.notify_target IS DISTINCT FROM OLD.notify_target
            OR NEW.variant_kind IS DISTINCT FROM OLD.variant_kind
            OR NEW.subkind IS DISTINCT FROM OLD.subkind
            OR NEW.kind_subject_device_id IS DISTINCT FROM
                OLD.kind_subject_device_id
            OR NEW.kind_from_device_id IS DISTINCT FROM
                OLD.kind_from_device_id
            OR NEW.kind_to_device_id IS DISTINCT FROM OLD.kind_to_device_id
            OR NEW.kind_primary_device_id IS DISTINCT FROM
                OLD.kind_primary_device_id
            OR NEW.kind_to_identity_id IS DISTINCT FROM
                OLD.kind_to_identity_id
            OR NEW.closure_outcome IS DISTINCT FROM OLD.closure_outcome
            OR NEW.kind_recovery_consecutive_failures IS DISTINCT FROM OLD.kind_recovery_consecutive_failures
            OR NEW.kind_otp_purpose IS DISTINCT FROM OLD.kind_otp_purpose
            OR NEW.kind_otp_suppressed_burns IS DISTINCT FROM OLD.kind_otp_suppressed_burns
            OR NEW.kind_account_lock_phase IS DISTINCT FROM OLD.kind_account_lock_phase
            OR NEW.recipient_kind IS DISTINCT FROM OLD.recipient_kind
            OR NEW.recipient_account_id IS DISTINCT FROM
                OLD.recipient_account_id
            OR NEW.recipient_device_id IS DISTINCT FROM
                OLD.recipient_device_id
            OR NEW.recipient_identity_id IS DISTINCT FROM
                OLD.recipient_identity_id
            OR NEW.recipient_closure_id IS DISTINCT FROM
                OLD.recipient_closure_id
            OR NEW.context_kind IS DISTINCT FROM OLD.context_kind
            OR NEW.context_space_id IS DISTINCT FROM OLD.context_space_id
            OR NEW.context_account_id IS DISTINCT FROM
                OLD.context_account_id
            OR NEW.policy_max_attempts IS DISTINCT FROM
                OLD.policy_max_attempts
            OR NEW.policy_initial_backoff_seconds IS DISTINCT FROM
                OLD.policy_initial_backoff_seconds
            OR NEW.policy_max_backoff_seconds IS DISTINCT FROM
                OLD.policy_max_backoff_seconds
            OR NEW.policy_jitter_percent IS DISTINCT FROM
                OLD.policy_jitter_percent
            OR NEW.policy_claim_ttl_seconds IS DISTINCT FROM
                OLD.policy_claim_ttl_seconds
            OR NEW.policy_max_delivery_age_seconds IS DISTINCT FROM
                OLD.policy_max_delivery_age_seconds
            OR NEW.policy_terminal_retention_seconds IS DISTINCT FROM
                OLD.policy_terminal_retention_seconds
            OR NEW.occurred_at IS DISTINCT FROM OLD.occurred_at
            OR NEW.created_at IS DISTINCT FROM OLD.created_at
            OR NEW.last_operation_at IS NULL
            OR NEW.last_operation_at
                < COALESCE(OLD.last_operation_at, OLD.created_at)
            OR NEW.last_operation_at
                > clock_timestamp() + interval '60 seconds'
            OR NEW.last_operation_at
                < clock_timestamp() - interval '300 seconds'
        THEN
            PERFORM app.guard_fail();
        END IF;
        -- Exactly one of five closed transitions, keyed by the
        -- recorded kind. The CHECK matrices pin the fingerprint
        -- exact against the produced state; each branch here
        -- pins the produced row against the previous row, so no
        -- transition can rewrite the attempt it claims to
        -- continue.
        IF NEW.last_operation_kind = 'claim' THEN
            IF NEW.last_eligibility_class
                    IS DISTINCT FROM (CASE WHEN (NEW.source_kind =
                        'lifecycle' AND NEW.notify_target IN
                        ('former_owner', 'former_member',
                        'former_owner_email')) OR (NEW.source_kind =
                        'email_change' AND NEW.variant_kind = 'old_address')
                        OR NEW.source_kind = 'account_closure' THEN
                        'former_recipient_notice' ELSE
                        'recipient_still_eligible' END)
                OR NEW.last_observed_at IS NULL
                OR NEW.last_observed_at IS DISTINCT FROM NEW.last_operation_at
                OR NEW.last_claim_id IS NULL
                OR NEW.last_claim_id
                    IS NOT DISTINCT FROM OLD.claim_id
                OR NEW.last_claim_id
                    IS NOT DISTINCT FROM OLD.last_claim_id
                OR NEW.last_claim_id
                    IS NOT DISTINCT FROM NEW.source_operation_id
                OR NEW.last_claim_id
                    IS NOT DISTINCT FROM NEW.delivery_id
                OR NEW.last_claim_id
                    IS NOT DISTINCT FROM NEW.last_operation_id
                OR NOT ((
                    (OLD.state_kind IN ('pending', 'retry_scheduled')
                        AND NEW.state_kind = 'claimed'
                        AND NEW.attempt_count = OLD.attempt_count + 1
                        AND NEW.last_reclaimed_attempt IS NULL
                        AND OLD.next_attempt_at
                            <= NEW.last_operation_at
                        AND EXTRACT(EPOCH FROM NEW.last_operation_at)
                            <= EXTRACT(EPOCH FROM NEW.occurred_at)
                                + NEW.policy_max_delivery_age_seconds)
                    OR (OLD.state_kind = 'claimed'
                        AND NEW.last_operation_at
                            > OLD.claim_expires_at
                        AND ((OLD.attempt_count
                                < OLD.policy_max_attempts
                                AND NEW.state_kind = 'claimed'
                                AND NEW.attempt_count
                                    = OLD.attempt_count + 1
                                AND NEW.last_reclaimed_attempt
                                    = OLD.attempt_count
                                AND EXTRACT(EPOCH FROM
                                        NEW.last_operation_at)
                                    <= EXTRACT(EPOCH FROM
                                        NEW.occurred_at)
                                        +
                                            NEW.policy_max_delivery_age_seconds)
                            OR (OLD.attempt_count
                                    = OLD.policy_max_attempts
                                AND NEW.state_kind = 'dead_letter'
                                AND NEW.attempt_count
                                    = OLD.attempt_count
                                AND NEW.last_reclaimed_attempt
                                    = OLD.attempt_count)))
                ) IS TRUE)
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSIF NEW.last_operation_kind = 'record_outcome' THEN
            IF OLD.state_kind <> 'claimed'
                OR NEW.last_claim_id IS NULL
                OR NEW.last_claim_id IS DISTINCT FROM OLD.claim_id
                OR NEW.last_attempt IS DISTINCT FROM
                    OLD.attempt_count
                OR NEW.attempt_count <> OLD.attempt_count
                OR NEW.state_kind NOT IN (
                    'delivered', 'retry_scheduled', 'dead_letter',
                    'suppressed', 'expired'
                )
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSIF NEW.last_operation_kind = 'suppress' THEN
            IF OLD.state_kind NOT IN (
                    'pending', 'retry_scheduled', 'claimed'
                )
                OR NEW.state_kind <> 'suppressed'
                OR NEW.attempt_count <> OLD.attempt_count
                OR NEW.last_reason IS NULL
                OR NEW.last_reason
                    IS NOT DISTINCT FROM 'recipient_unreachable'
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSIF NEW.last_operation_kind = 'observe_time' THEN
            IF NEW.attempt_count <> OLD.attempt_count
                OR NOT ((
                    (OLD.state_kind IN ('pending', 'retry_scheduled')
                        AND NEW.state_kind = 'expired'
                        AND EXTRACT(EPOCH FROM NEW.last_operation_at)
                            > EXTRACT(EPOCH FROM NEW.occurred_at)
                                + NEW.policy_max_delivery_age_seconds)
                    OR (OLD.state_kind = 'claimed'
                        AND NEW.last_operation_at
                            > OLD.claim_expires_at
                        AND ((OLD.attempt_count
                                = OLD.policy_max_attempts
                                AND NEW.state_kind = 'dead_letter')
                            OR (OLD.attempt_count
                                    < OLD.policy_max_attempts
                                AND NEW.state_kind = 'expired'
                                AND EXTRACT(EPOCH FROM
                                        NEW.last_operation_at)
                                    > EXTRACT(EPOCH FROM
                                        NEW.occurred_at)
                                        +
                                            NEW.policy_max_delivery_age_seconds)))
                ) IS TRUE)
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSIF NEW.last_operation_kind = 'purge_terminal' THEN
            IF OLD.state_kind NOT IN (
                    'delivered', 'dead_letter', 'suppressed',
                    'expired'
                )
                OR NEW.state_kind <> 'deleted'
                OR NEW.terminal_kind IS DISTINCT FROM
                    OLD.state_kind
                OR NEW.attempt_count <> OLD.attempt_count
                OR NEW.terminal_at IS DISTINCT FROM OLD.terminal_at
                OR NEW.failure_kind IS DISTINCT FROM OLD.failure_kind
                OR NEW.failure_retry_after_seconds
                    IS DISTINCT FROM OLD.failure_retry_after_seconds
                OR NEW.suppression_reason
                    IS DISTINCT FROM OLD.suppression_reason
                OR OLD.terminal_at IS NULL
                OR EXTRACT(EPOCH FROM OLD.terminal_at)
                    + OLD.policy_terminal_retention_seconds
                    > EXTRACT(EPOCH FROM NEW.last_operation_at)
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSE
            PERFORM app.guard_fail();
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION app.guard_account_audit_logs() FROM PUBLIC;
REVOKE ALL ON FUNCTION app.guard_account_audit_log_entries() FROM PUBLIC;
REVOKE ALL ON FUNCTION app.validate_account_audit_log() FROM PUBLIC;
REVOKE ALL ON FUNCTION app.guard_notification_deliveries() FROM PUBLIC;

COMMIT;
