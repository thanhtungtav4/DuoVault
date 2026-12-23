-- DuetVault former recipient and pending notification schema,
-- slice 0027.
-- DRAFT / NHAP: NOT APPLIED, NOT PARSER-VERIFIED.
-- Chua ap dung vao bat ky co so du lieu nao, chua duoc kiem chung
-- bang trinh phan tich cu phap cua PostgreSQL 17, va khong phai
-- bang chung cho bat ky cong kiem soat nao (khong tick gate, khong
-- nang AC, khong khoa crypto).
-- Target dialect: PostgreSQL 17, plain SQL only. This is the
-- eighth append-after-grants slice and the third ALTER slice
-- of the append-after-grants chain: it runs only after
-- bootstrap 0000 and migrations 0001..0026, applied only by
-- the future G1 migration executor in the same single pinned
-- session that ran the chain (connected as duetvault_migrator
-- with SET ROLE duetvault_owner already issued, search_path
-- pinned to '', advisory lock held, session_replication_role
-- at its 'origin' default, files sent byte-identical with the
-- runner equivalent of ON_ERROR_STOP). Slices 0014, 0019,
-- 0025 and 0026 are immutable: this slice edits none of their
-- files, asserts neither the 0019 inventory nor its grant
-- matrix again, and carries its own fail-closed preflight
-- (the exact session and roles, the exact 27 applied rows
-- 1:0001_foundation.sql through
-- 27:0027_former_recipient_notification.sql including this
-- file's own row, which the executor inserts in the same
-- transaction before sending the file, the owner-owned schema
-- app with its exact ACL, the exact pre-state catalog of its
-- one target table app.notification_deliveries by definition,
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
-- table, no pg_rewrite rule, no row security and no policy,
-- the exact relacl of the table, guard_fail, the guard this
-- slice replaces by its slice 0025 body digest and the two
-- slice 0014 notification functions it does not replace
-- (validate_notification_delivery and
-- guard_notification_delivery_undeleted_refs) by owner,
-- attributes, return type, exact proacl and body digest,
-- and the exact default-privilege rows slice 0019 left for
-- the four roles, pinned as slice 0026 pinned them -- so a
-- planted or redefined column, constraint, index, trigger,
-- rule, ACL or function body on the target table fails here
-- instead of being adopted or silently widened). The
-- pre-state catalog hash is derived by the static checker
-- from the frozen slice 0014 and 0025 text: the slice 0014
-- table with the four slice 0025 payload columns, its three
-- replaced or new notification constraints and its recreated
-- dedupe index. Running the chain by hand (for example in
-- psql) is not a valid path: without executor-created state
-- this file fails its preflight on purpose.
-- This slice closes the notification persistence lag of the
-- pending device kinds and the H4 former recipient lifecycle
-- behind the domain, on app.notification_deliveries alone.
-- The pending source carries the pending identifier in
-- source_operation_id and the candidate device in
-- kind_subject_device_id; the one new column
-- kind_pending_cancelled_by is nullable with no default,
-- this migration backfills nothing, and an existing row
-- keeps it null, which the widened kind values constraint
-- demands of every pre-existing kind exactly. The H4 and
-- subject-push tightening below is not grandfathered: a
-- pre-existing row outside the tightened matrix fails
-- validation and this migration with it, exactly as the
-- domain rejects the same record at enqueue and rehydrate.
-- Out of scope, recorded in the design note: pending device
-- audit kinds, the SendFormerMemberNotice consumer, every
-- endpoint and fan-out obligation, and any change to the
-- state, operation or feasible generation matrices.
-- State guards (end of file) enforce, in the database itself:
-- FN-B1 the pending notification branch (source pending_device
-- with variant pending_begun or pending_cancelled, notify
-- target, subkind and closure outcome null, the candidate
-- subject present, the from, to, primary and to-identity axes
-- and the four slice 0025 payload axes null, account context
-- pinned to the recipient account, push or email recipient
-- only, and a push recipient never the candidate subject);
-- FN-B2 the canceller axis (kind_pending_cancelled_by present
-- exactly on pending_cancelled, with the closed values
-- candidate and primary, absent on every other kind, the
-- whole kind values check wrapped IS TRUE so a null axis
-- combination -- pending_cancelled with no canceller, or a
-- canceller on a null variant -- fails closed instead of
-- passing a bare CHECK as a null result);
-- FN-B3 the H4 lifecycle matrix tightened to the domain
-- table (owner and member targets over all 27 lifecycle
-- subkinds to push or email, former_owner over exactly
-- transfer_committed, source_deletion_confirmed and
-- source_deletion_failed to push or email, former_owner_email
-- over exactly the nine account closure, transfer and space
-- deletion subkinds to the former_owner_email recipient, and
-- former_member over no subkind at all, its literal kept in
-- the closed set only, with no grandfathering); FN-B4 the
-- subject push exclusion completed for the device registry
-- family (an enrolled or revoked subject never receives its
-- own push, and neither side of a primary transfer receives
-- the transfer push, email recipients unaffected); FN-B5 the
-- dedupe index dropped and recreated with the canceller axis
-- inside the enqueue key, nulls not distinct; FN-B6 the
-- ALTER protocol in this one transaction (one nullable
-- column with no default and no backfill, the three
-- replacement constraints closed_sets, kind_matrix and
-- kind_values added NOT VALID under a _0027 name, the three
-- originals dropped, the replacements validated against the
-- existing rows, then renamed to their canonical names, no
-- state, operation or feasible generation constraint
-- touched); FN-B7 the append-after-grants shape (the
-- delivery guard CREATE OR REPLACE as its slice 0025 body
-- plus the canceller axis in genesis immutability alone,
-- PUBLIC revoked again on it, no new table, function or
-- grant, the worker role granted nothing, the slice 0019
-- ACL standing unchanged), checked statically by inventory,
-- hash, marker and mutation fixtures.
-- Whether a pending begin or cancellation or a lifecycle
-- outcome is genuine, recipient pinning and fan-out,
-- eligibility of the real recipient at claim time and every
-- endpoint effect are the caller's side; see design note.

BEGIN;

-- ---------------------------------------------------------------------
-- Preflight, fail-closed, in the append-after-grants shape: the
-- exact executor session and roles of slice 0019, the exact 27
-- applied rows including this file's own row, schema app owned
-- by the owner with its exact ACL, the exact pre-state
-- catalog of the one target table this ALTER touches
-- (notification_deliveries, as slices 0014 and 0025 left it)
-- by definition, not by name alone: columns by name,
-- namespace-qualified type and nullability in position order
-- with no default, identity or generated axis anywhere,
-- collation and no column ACL or dropped column, constraints
-- (including the constraint-trigger row) by name, type and
-- validated flag in the arrays below and by full definition
-- hash further down (flags, conkey, confkey, confrelid,
-- confdeltype, confupdtype, confmatchtype, backing index,
-- referenced constraint contype/conkey/conindid,
-- normalized conbin token stream and literal multiset for
-- checks), indexes and triggers by name in the arrays below
-- and by full definition hash further down (indkey,
-- indclass, indcollation, indoption, indpred, indexprs;
-- tgtype, tgdeferrable, tginitdeferred, tgqual, tgattr), the
-- dedupe index by its exact slice 0025 column list and unique
-- nulls not distinct shape, no pg_rewrite rule, no row
-- security and no policy, the exact relacl of the table,
-- guard_fail, the replaced guard by its slice 0025 body
-- digest and the two pinned slice 0014 notification
-- functions by owner, attributes, return type, exact proacl
-- and body digest, and the exact default-privilege rows
-- slice 0019 left for the four roles. Drift elsewhere in
-- the earlier inventory or grant matrix after those slices
-- ran is not re-asserted here: it rests on the reviewed
-- chain, the executor state assert and operations, as
-- recorded in the design note. The one generic preflight
-- error carries no detail.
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
        RAISE EXCEPTION 'duetvault former recipient notification preflight failed';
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
        RAISE EXCEPTION 'duetvault former recipient notification preflight failed';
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
        RAISE EXCEPTION 'duetvault former recipient notification preflight failed';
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
        RAISE EXCEPTION 'duetvault former recipient notification preflight failed';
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
        RAISE EXCEPTION 'duetvault former recipient notification preflight failed';
    END IF;
    -- Schemas app and migration belong to the owner, the state
    -- table belongs to the owner, and the applied rows are
    -- exactly the 27 version and name pairs of the chain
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
            FROM migration.applied_migrations) <> 27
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
                '27:0027_former_recipient_notification.sql'] THEN
        RAISE EXCEPTION 'duetvault former recipient notification preflight failed';
    END IF;
    -- The one target table exists in schema app under the
    -- owner with the slice 0019 table attributes, and
    -- guard_fail, the guard this slice replaces (pinned by
    -- its slice 0025 body digest) and the two slice 0014
    -- notification functions it does not replace
    -- (validate_notification_delivery and
    -- guard_notification_delivery_undeleted_refs, whose
    -- triggers stand on the target table and its undeleted
    -- child) exist with their exact frozen attributes and
    -- body digests and no PUBLIC privilege (their exact
    -- proacl and return types are pinned with the ACL block
    -- below): a planted or drifted guard or validator body,
    -- guard_fail included, fails here instead of being
    -- replaced over or standing unexamined.
    IF (SELECT count(*) FROM pg_class
            WHERE relnamespace = app_schema_oid
                AND relkind = 'r'
                AND relname = 'notification_deliveries'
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
                    WHERE a.grantee = 0)) <> 1
        OR EXISTS (
            SELECT 1 FROM pg_policy AS p
            JOIN pg_class AS c ON c.oid = p.polrelid
            WHERE c.relnamespace = app_schema_oid
                AND c.relname = 'notification_deliveries')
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
                AND md5(prosrc) = 'a3a8188de8b92a688ed81af10cae3bc3'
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
        RAISE EXCEPTION 'duetvault former recipient notification preflight failed';
    END IF;
    -- The exact pre-state catalog of the one target table:
    -- columns by name, namespace-qualified type and
    -- nullability in position order (the slice 0014 columns
    -- with the four slice 0025 payload columns last, so the
    -- canceller column of this slice does not pre-exist and
    -- no axis was added, dropped, retyped or reordered since
    -- slices 0014 and 0025), no default, identity or
    -- generated axis on any target column, constraints by
    -- name, type and validated flag including the
    -- constraint-trigger row (so no _0027 constraint
    -- pre-exists and every constraint this slice drops is
    -- the validated slice 0025 original), indexes by name
    -- with every index valid, ready and live under the
    -- owner, triggers by name and function with none
    -- disabled, and the dedupe index by its exact slice 0025
    -- column list in its unique nulls not distinct shape
    -- with no predicate and no expression. The definition
    -- hashes, exact ACLs and rule assert below pin what
    -- these name arrays cannot: the definition behind each
    -- name.
    IF EXISTS (
            SELECT 1 FROM pg_attribute AS a
            JOIN pg_class AS c ON c.oid = a.attrelid
            WHERE c.relnamespace = app_schema_oid
                AND c.relname = 'notification_deliveries'
                AND a.attnum > 0 AND NOT a.attisdropped
                AND (a.atthasdef OR a.attidentity <> ''
                    OR a.attgenerated <> ''))
        OR EXISTS (
            SELECT 1 FROM pg_index AS ix
            JOIN pg_class AS ic ON ic.oid = ix.indexrelid
            JOIN pg_class AS t ON t.oid = ix.indrelid
            WHERE t.relnamespace = app_schema_oid
                AND t.relname = 'notification_deliveries'
                AND (ic.relowner <> owner_oid
                    OR NOT ix.indisvalid OR NOT ix.indisready
                    OR NOT ix.indislive))
        OR EXISTS (
            SELECT 1 FROM pg_trigger AS tg
            JOIN pg_class AS t ON t.oid = tg.tgrelid
            JOIN pg_proc AS p ON p.oid = tg.tgfoid
            WHERE t.relnamespace = app_schema_oid
                AND t.relname = 'notification_deliveries'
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
                'closure_outcome', 'kind_recovery_consecutive_failures',
                'kind_otp_purpose', 'kind_otp_suppressed_burns',
                'kind_account_lock_phase', 'recipient_kind',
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
                'resulting_generation:pg_catalog.int8:false',
                'kind_recovery_consecutive_failures:pg_catalog.int8:false',
                'kind_otp_purpose:pg_catalog.text:false',
                'kind_otp_suppressed_burns:pg_catalog.int8:false',
                'kind_account_lock_phase:pg_catalog.text:false']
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
                'ck_notification_deliveries_kind_values:c:true',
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
                'trg_notification_deliveries_valid:validate_notification_delivery'] THEN
        RAISE EXCEPTION 'duetvault former recipient notification preflight failed';
    END IF;
    -- Definition hashes, derived by the static checker from
    -- the frozen slice 0014 and 0025 inventories and file
    -- text (never copied from this file), so a same-named
    -- object recreated with a different definition fails
    -- here instead of passing on name alone. Constraints:
    -- all 15 rows on the target table (10 check, 3 foreign
    -- key, 1 primary key, 1 constraint trigger; the three
    -- notification constraints slice 0025 replaced or added
    -- by their slice 0025 definitions) by table, name, type,
    -- validated, deferrable, deferred, no-inherit, local and
    -- inheritance-count flags, constraint namespace, conkey
    -- and confkey column lists in key order, confrelid as
    -- schema-qualified target table, confdeltype,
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
    -- erases only deparse spelling: case (the literal
    -- multiset beside it keeps literal case exact),
    -- pg_catalog qualification, a cast immediately after a
    -- string literal (a cast on a column or expression is
    -- retained), EXTRACT against date_part('epoch', ...), IN
    -- against = ANY (ARRAY[...]), NOT IN against
    -- <> ALL (ARRAY[...]), a quoted integer constant only
    -- beside a bigint or numeric cast (beside a text cast
    -- its quotes and its literal-multiset entry stay),
    -- parentheses and brackets as spacing, and cast spacing;
    -- the checker expands each source BETWEEN to the >= / <=
    -- form PostgreSQL deparses, and its canonicalizer
    -- mirrors this chain token for token. Token order,
    -- operators, identifiers and literals stay pinned; a
    -- regrouping that preserves the exact token stream is
    -- the one form not distinguished.
    -- Indexes: all 5 by name, namespace, table, unique,
    -- primary, nulls-not-distinct, immediate, clustered,
    -- exclusion, replica-identity, valid, ready and live
    -- flags, attribute and key counts, access method,
    -- tablespace, options, indkey columns, indclass operator
    -- classes, indcollation collations as
    -- schema.name:provider:deterministic, indoption ordering,
    -- the normalized indpred predicate and indexprs IS NULL;
    -- the dedupe index by its slice 0025 column list.
    -- User triggers: both by name, table, schema-qualified
    -- function, tgtype, tgdeferrable, tginitdeferred, enabled
    -- state, tgqual IS NULL, tgattr empty, no arguments, no
    -- transition tables and constraint binding. Internal RI
    -- triggers of the four foreign keys touching the target
    -- table (its three foreign keys and the undeleted child
    -- foreign key into it): all 16 by constraint, table,
    -- schema-qualified function, tgtype, deferrable flags,
    -- enabled state and tgqual IS NULL, with no other
    -- internal trigger on the target table. Columns: all 63
    -- by table, name, attcollation as
    -- schema.name:provider:deterministic (or none for a
    -- non-collatable type), attacl IS NULL and atttypmod,
    -- with no dropped column on the table.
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
                AND c.relname = 'notification_deliveries'), ''),
            'UTF8')), 'hex')
            <> '01be7dca86c708f5bb0b389d916e0b055366ffd26e4ca4536e4c83cbf89eeb63'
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
                AND t.relname = 'notification_deliveries'), ''),
            'UTF8')), 'hex')
            <> '9304a121cba6f4b31eade07999858a9cb5c784a8537fe02fea5684e95d619bd5'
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
                AND t.relname = 'notification_deliveries'
                AND NOT tg.tgisinternal), ''), 'UTF8')), 'hex')
            <> '8495a7147eb721741a9b2893e7d36daf4154a9ff95c79e54f59a168d09d41d88'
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
                            AND relname = 'notification_deliveries')
                    OR con.confrelid IN (
                        SELECT oid FROM pg_class
                        WHERE relnamespace = app_schema_oid
                            AND relname = 'notification_deliveries'))),
            ''), 'UTF8')), 'hex')
            <> 'e8b3f152a1cf4a72885604e74e821fce65d99d94e246b6ff2ae713264f28bde9'
        OR EXISTS (
            SELECT 1 FROM pg_trigger AS tg
            JOIN pg_class AS t ON t.oid = tg.tgrelid
            WHERE t.relnamespace = app_schema_oid
                AND t.relname = 'notification_deliveries'
                AND tg.tgisinternal
                AND NOT EXISTS (
                    SELECT 1 FROM pg_constraint AS con
                    WHERE con.oid = tg.tgconstraint
                        AND con.contype = 'f'
                        AND (con.conrelid IN (
                                SELECT oid FROM pg_class
                                WHERE relnamespace = app_schema_oid
                                    AND relname = 'notification_deliveries')
                            OR con.confrelid IN (
                                SELECT oid FROM pg_class
                                WHERE relnamespace = app_schema_oid
                                    AND relname = 'notification_deliveries'))))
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
                AND c.relname = 'notification_deliveries'
                AND a.attnum > 0 AND NOT a.attisdropped), ''),
            'UTF8')), 'hex')
            <> 'f2165e7b267e9d89e52f59fc8b4fed880d680c8998b81b54ff24567ac0fa7625'
        OR EXISTS (
            SELECT 1 FROM pg_attribute AS a
            JOIN pg_class AS c ON c.oid = a.attrelid
            WHERE c.relnamespace = app_schema_oid
                AND c.relname = 'notification_deliveries'
                AND a.attnum > 0 AND a.attisdropped) THEN
        RAISE EXCEPTION 'duetvault former recipient notification preflight failed';
    END IF;
    -- Exact ACLs, not merely no PUBLIC entry: the relacl of
    -- the target table (the owner entry for every table
    -- privilege plus exactly the slice 0019 app and worker
    -- grants on this table, every entry granted by the owner
    -- and none grantable, a PUBLIC or unknown grantee or
    -- grantor rendering as '-'), the nspacl of schema app
    -- (owner CREATE and USAGE, app and worker USAGE only),
    -- the proacl of guard_fail (owner, app and worker
    -- EXECUTE, the one direct-call helper slice 0019 grants)
    -- and of the replaced guard and the two pinned slice
    -- 0014 notification functions (owner EXECUTE only), and
    -- the schema-qualified return type of all four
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
                AND c.relname = 'notification_deliveries')
            IS DISTINCT FROM ARRAY[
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
                'notification_deliveries:duetvault_worker:UPDATE:false:duetvault_owner']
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
                    'guard_notification_deliveries',
                    'validate_notification_delivery',
                    'guard_notification_delivery_undeleted_refs'))
            IS DISTINCT FROM ARRAY[
                'guard_fail:duetvault_app:EXECUTE:false:duetvault_owner',
                'guard_fail:duetvault_owner:EXECUTE:false:duetvault_owner',
                'guard_fail:duetvault_worker:EXECUTE:false:duetvault_owner',
                'guard_notification_deliveries:duetvault_owner:EXECUTE:false:duetvault_owner',
                'guard_notification_delivery_undeleted_refs:duetvault_owner:EXECUTE:false:duetvault_owner',
                'validate_notification_delivery:duetvault_owner:EXECUTE:false:duetvault_owner']
        OR (SELECT array_agg(
                p.proname || ':' || tn.nspname || '.' || t.typname
                ORDER BY p.proname COLLATE "C")
            FROM pg_proc AS p
            JOIN pg_type AS t ON t.oid = p.prorettype
            JOIN pg_namespace AS tn ON tn.oid = t.typnamespace
            WHERE p.pronamespace = app_schema_oid
                AND p.proname IN ('guard_fail',
                    'guard_notification_deliveries',
                    'validate_notification_delivery',
                    'guard_notification_delivery_undeleted_refs'))
            IS DISTINCT FROM ARRAY[
                'guard_fail:pg_catalog.void',
                'guard_notification_deliveries:pg_catalog.trigger',
                'guard_notification_delivery_undeleted_refs:pg_catalog.trigger',
                'validate_notification_delivery:pg_catalog.trigger'] THEN
        RAISE EXCEPTION 'duetvault former recipient notification preflight failed';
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
    -- guard; drift here fails closed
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
        RAISE EXCEPTION 'duetvault former recipient notification preflight failed';
    END IF;
    -- No rewrite rule on the target table (a rule could
    -- rewrite or swallow the writes the guards expect to
    -- see), and the table storage shape the slices created:
    -- heap access method, no tablespace or storage options,
    -- indexes and triggers present, and the exact live
    -- column and check constraint counts (63 columns, the
    -- slice 0014 columns with the four slice 0025 payload
    -- columns, and 10 check constraints).
    IF EXISTS (
            SELECT 1 FROM pg_rewrite AS rw
            JOIN pg_class AS c ON c.oid = rw.ev_class
            WHERE c.relnamespace = app_schema_oid
                AND c.relname = 'notification_deliveries')
        OR EXISTS (
            SELECT 1 FROM pg_class AS c
            WHERE c.relnamespace = app_schema_oid
                AND c.relname = 'notification_deliveries'
                AND (c.relhasrules
                    OR c.reltablespace <> 0
                    OR c.reloptions IS NOT NULL
                    OR c.relam <> (SELECT oid FROM pg_am
                        WHERE amname = 'heap')
                    OR NOT c.relhasindex
                    OR NOT c.relhastriggers
                    OR c.relnatts <> 63
                    OR c.relchecks <> 10)) THEN
        RAISE EXCEPTION 'duetvault former recipient notification preflight failed';
    END IF;
END
$$;

-- ---------------------------------------------------------------------
-- The canceller column, nullable with no default and no
-- backfill: an existing row keeps it null, which is exactly
-- what the widened kind values constraint below demands of
-- every pre-existing kind, so no existing row is rewritten
-- by this slice. The column addition takes the access
-- exclusive lock on the target table and holds it to commit,
-- so no concurrent writer observes an intermediate
-- constraint state. The pending identifier itself needs no
-- column: source_operation_id carries it, and the candidate
-- device is kind_subject_device_id, as the domain kind
-- carries both.
-- ---------------------------------------------------------------------
ALTER TABLE app.notification_deliveries
    ADD COLUMN kind_pending_cancelled_by text;

-- ---------------------------------------------------------------------
-- The three replacement constraints, added NOT VALID under
-- _0027 names while the slice 0025 originals still stand: a
-- NOT VALID check constraint is still enforced for every new
-- write, and the access exclusive lock above already
-- excludes concurrent writers, so the intersection state is
-- never observable. Closed sets gains the pending_device
-- source and the pending_begun and pending_cancelled
-- variants, the former_member literal staying in the notify
-- target set. The kind matrix is the slice 0025 text with
-- the pending branch inserted, the lifecycle recipient
-- condition tightened to the H4 table (owner and member over
-- all 27 subkinds, former_owner over its three subkinds,
-- former_owner_email over its nine subkinds to the
-- former_owner_email recipient, former_member over none),
-- and the device registry subject push exclusion completed
-- (enrolled, revoked and both primary transfer sides). Kind
-- values gains the canceller axis: present exactly on
-- pending_cancelled with values candidate and primary,
-- absent on every other kind. The whole kind values check
-- is wrapped IS TRUE, as the kind matrix is: the canceller
-- disjunction alone is null for pending_cancelled with a
-- null canceller (the IN test is null, the distinct-from
-- arm false) and for a null variant carrying a canceller
-- (the equality arm null, the is-null arm false), and a
-- bare CHECK admits a null result, so without the wrap
-- both shapes would persist and the dedupe key would carry
-- a third, unattributed canceller row beside candidate and
-- primary. The state, operation and feasible generation
-- constraints are not touched.
-- ---------------------------------------------------------------------
ALTER TABLE app.notification_deliveries
    ADD CONSTRAINT ck_notification_deliveries_closed_sets_0027 CHECK (
        source_kind IN (
            'lifecycle', 'item_deletion', 'upload', 'email_change',
            'device_registry', 'pending_device',
            'cloud_connection', 'vault_backup',
            'vault_transfer', 'space_cloud_migration', 'account_closure',
            'recovery_key_attempt', 'otp_attempt', 'account_lock'
        )
        AND (notify_target IS NULL OR notify_target IN (
            'owner', 'member', 'former_owner',
            'former_owner_email', 'former_member'
        ))
        AND (variant_kind IS NULL OR variant_kind IN (
            'old_address', 'new_address', 'all_trusted_devices',
            'space_counterparts_display_changed', 'pending_begun',
            'pending_cancelled', 'enrolled',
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
    ADD CONSTRAINT ck_notification_deliveries_kind_matrix_0027 CHECK ((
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
            AND ((notify_target IN ('owner', 'member')
                AND recipient_kind IN ('push_device',
                    'email_identity'))
                OR (notify_target = 'former_owner'
                    AND subkind IN ('transfer_committed',
                        'source_deletion_confirmed',
                        'source_deletion_failed')
                    AND recipient_kind IN ('push_device',
                        'email_identity'))
                OR (notify_target = 'former_owner_email'
                    AND subkind IN ('account_closed_deleting_space',
                        'account_closure_transfer_started',
                        'transfer_copy_started', 'transfer_committed',
                        'transfer_timed_out',
                        'source_deletion_confirmed',
                        'source_deletion_failed',
                        'provider_deletion_failed', 'space_deleted')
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
                kind_primary_device_id) = 0 AND
                recipient_device_id IS DISTINCT FROM
                kind_subject_device_id) OR (variant_kind =
                'primary_transferred' AND kind_subject_device_id IS NULL AND
                kind_from_device_id IS NOT NULL AND kind_to_device_id IS NOT
                NULL AND kind_primary_device_id IS NULL AND
                kind_from_device_id <> kind_to_device_id AND
                recipient_device_id IS DISTINCT FROM
                kind_from_device_id AND recipient_device_id IS
                DISTINCT FROM kind_to_device_id) OR (variant_kind =
                'enrollment_rate_limit_warning' AND kind_subject_device_id
                IS NOT NULL AND kind_primary_device_id IS NOT NULL AND
                num_nonnulls(kind_from_device_id, kind_to_device_id) = 0 AND
                kind_subject_device_id <> kind_primary_device_id AND
                (recipient_kind = 'email_identity' OR recipient_device_id =
                kind_primary_device_id))))
            OR (source_kind = 'pending_device'
            AND notify_target IS NULL
            AND variant_kind IN ('pending_begun', 'pending_cancelled')
            AND subkind IS NULL
            AND closure_outcome IS NULL
            AND kind_subject_device_id IS NOT NULL
            AND num_nonnulls(kind_from_device_id, kind_to_device_id,
                kind_primary_device_id, kind_to_identity_id) = 0
            AND num_nonnulls(kind_recovery_consecutive_failures,
                kind_otp_purpose, kind_otp_suppressed_burns,
                kind_account_lock_phase) = 0
            AND context_kind = 'account'
            AND context_account_id = recipient_account_id
            AND recipient_kind IN ('push_device', 'email_identity')
            AND recipient_device_id IS DISTINCT FROM
                kind_subject_device_id)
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
    ADD CONSTRAINT ck_notification_deliveries_kind_values_0027 CHECK ((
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
        AND ((variant_kind = 'pending_cancelled'
                AND kind_pending_cancelled_by IN
                    ('candidate', 'primary'))
            OR (variant_kind IS DISTINCT FROM 'pending_cancelled'
                AND kind_pending_cancelled_by IS NULL))
    ) IS TRUE) NOT VALID;


-- ---------------------------------------------------------------------
-- The three slice 0025 originals drop only after their
-- replacements stand NOT VALID beside them.
-- ---------------------------------------------------------------------
ALTER TABLE app.notification_deliveries
    DROP CONSTRAINT ck_notification_deliveries_closed_sets;
ALTER TABLE app.notification_deliveries
    DROP CONSTRAINT ck_notification_deliveries_kind_matrix;
ALTER TABLE app.notification_deliveries
    DROP CONSTRAINT ck_notification_deliveries_kind_values;

-- ---------------------------------------------------------------------
-- Validation scans the existing rows against every
-- replacement constraint. The canceller axis is null on
-- every pre-existing row, as kind values demands outside
-- pending_cancelled, but the H4 and subject-push tightening
-- is not grandfathered: a pre-existing lifecycle row for a
-- former_member, a former_owner or former_owner_email row
-- outside its closed subkind table, or a device registry
-- row pushed to its own subject fails validation here and
-- the migration with it, exactly as the domain rejects the
-- same record at rehydrate.
-- ---------------------------------------------------------------------
ALTER TABLE app.notification_deliveries
    VALIDATE CONSTRAINT ck_notification_deliveries_closed_sets_0027;
ALTER TABLE app.notification_deliveries
    VALIDATE CONSTRAINT ck_notification_deliveries_kind_matrix_0027;
ALTER TABLE app.notification_deliveries
    VALIDATE CONSTRAINT ck_notification_deliveries_kind_values_0027;

-- ---------------------------------------------------------------------
-- Canonical names restored: no committed state carries a
-- _0027 constraint name, and the constraint inventory of
-- the target table is the pre-state inventory unchanged.
-- ---------------------------------------------------------------------
ALTER TABLE app.notification_deliveries
    RENAME CONSTRAINT ck_notification_deliveries_closed_sets_0027
    TO ck_notification_deliveries_closed_sets;
ALTER TABLE app.notification_deliveries
    RENAME CONSTRAINT ck_notification_deliveries_kind_matrix_0027
    TO ck_notification_deliveries_kind_matrix;
ALTER TABLE app.notification_deliveries
    RENAME CONSTRAINT ck_notification_deliveries_kind_values_0027
    TO ck_notification_deliveries_kind_values;

-- ---------------------------------------------------------------------
-- The enqueue dedupe key with the canceller axis inside it,
-- dropped and recreated in this transaction under the access
-- exclusive lock the column addition already holds: one row
-- per source operation, exact kind axes including who
-- cancelled a pending enrollment and exact recipient axes,
-- nulls not distinct so a replayed fan-out collides through
-- the null axes even after the tombstone purge. The context
-- axes stay outside the key. No upsert anywhere: a conflict
-- is a distinct PostgreSQL error the caller rolls back and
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
        kind_account_lock_phase, kind_pending_cancelled_by,
        recipient_kind, recipient_account_id,
        recipient_device_id, recipient_identity_id,
        recipient_closure_id
    ) NULLS NOT DISTINCT;

-- ---------------------------------------------------------------------
-- The one replaced function. Its body is the frozen slice
-- 0025 delivery guard with only the canceller axis inserted
-- into genesis immutability. Every other line, clock window,
-- lock, transition, eligibility derivation and generic guard
-- error is the predecessor text unchanged, so no guard is
-- loosened and no new table is read; the former_member
-- eligibility arm stands as written and is unreachable
-- through the tightened kind matrix. The slice 0014 triggers
-- stand unchanged and now run this body; the validator and
-- the undeleted child guard are not replaced, because the
-- undeleted obligation set is untouched by the pending and
-- former recipient families. PUBLIC is revoked again below;
-- CREATE OR REPLACE preserves the slice 0019 ACL, the revoke
-- restates it, and this slice grants nothing new on any
-- table or function, the worker role included.
-- ---------------------------------------------------------------------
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
            OR NEW.kind_pending_cancelled_by IS DISTINCT FROM OLD.kind_pending_cancelled_by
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

REVOKE ALL ON FUNCTION app.guard_notification_deliveries() FROM PUBLIC;

COMMIT;
