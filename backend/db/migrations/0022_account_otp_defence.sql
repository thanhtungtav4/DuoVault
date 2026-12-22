-- DuetVault account OTP defence schema, slice 0022.
-- DRAFT / NHAP: NOT APPLIED, NOT PARSER-VERIFIED.
-- Chua ap dung vao bat ky co so du lieu nao, chua duoc kiem chung
-- bang trinh phan tich cu phap cua PostgreSQL 17, va khong phai
-- bang chung cho bat ky cong kiem soat nao (khong tick gate, khong
-- nang AC, khong khoa crypto).
-- Target dialect: PostgreSQL 17, plain SQL only. This is the
-- third append-after-grants slice: it runs only after bootstrap
-- 0000 and migrations 0001..0021, applied only by the future G1
-- migration executor in the same single pinned session that ran
-- the chain (connected as duetvault_migrator with SET ROLE
-- duetvault_owner already issued, search_path pinned to '',
-- advisory lock held, session_replication_role at its 'origin'
-- default, files sent byte-identical with the runner equivalent
-- of ON_ERROR_STOP). Slice 0019 is immutable: its preflight
-- asserted the inventory and the applied rows at its own point
-- in the chain and granted nothing on objects that did not exist
-- yet, so this slice carries its own fail-closed preflight (the
-- exact session and roles, the exact 22 applied rows
-- 1:0001_foundation.sql through
-- 22:0022_account_otp_defence.sql including this file's own row,
-- which the executor inserts in the same transaction before
-- sending the file, the owner-owned schema app and the accounts
-- and guard_fail prerequisites, and no pre-existing OTP defence
-- object) and its own ACL block for its own tables and
-- functions at the end of the file. It asserts neither the 0019
-- inventory nor its grant matrix again. Running the chain by
-- hand (for example in psql) is not a valid path: without
-- executor-created state this file fails its preflight on
-- purpose. No ALTER: this slice only adds its two tables, three
-- guard and validator functions and their triggers, then
-- revokes PUBLIC and grants the app role exactly the privileges
-- its guards already gate. It touches no passkey table and
-- connects no endpoint, audit or notification schema: effects
-- stay the caller's obligation, recorded in the design note.
-- Identifiers are application-generated uuid values supplied
-- explicitly by the caller; every value is supplied, none
-- implied and no column carries a default. All instants are
-- timestamptz at whole seconds. Closed value sets are text plus
-- CHECK constraints, and no Unknown value of any domain enum
-- has a literal. This slice stores one head row per account
-- flattening the domain AccountOtpDefenceRecord: five fixed
-- purpose slots in domain purpose order (sign_in,
-- account_creation, old_email_for_change, new_email_for_change,
-- defensive_old_email), each slot all-or-none with its
-- challenge identifier, opaque email identity identifier (no
-- foreign key), issued and expiry instants, failed attempt
-- count and in-flight attempt axes; five compact issue slots
-- sorted by issued instant, purpose order and email identity,
-- carrying the resend cooldown and hourly issue cap history;
-- the last terminal challenge, the last recorded attempt with
-- its challenge and outcome, the last burn witness instant and
-- suppressed burn count, the last event instant and the
-- generation; plus two database-only last mutation axes that
-- name the merged domain transition which produced the row.
-- One append-only reference row per issued challenge and per
-- admitted verification attempt shares a single raw identifier
-- namespace per account. It stores no created_at, no
-- updated_at and never a code, a keyed tag of a code, a pepper,
-- an email address, a passkey axis, an address of a device or
-- network, a session or any payload: the email identity
-- identifier is opaque. Genesis is lazy and fail-closed: the
-- head row is created empty at the account's first OTP
-- presentation. An account with no head row is unknown, never
-- a zero defence state: this migration backfills nothing, no
-- default and no trigger creates a head row, and a missing row
-- must be treated as restricted until the lazy genesis bundle
-- creates it. The account_creation purpose has no pre-account
-- aggregate here: this head exists only for an account row
-- that already exists, and any pre-account flow is residual.
-- State guards (end of file) enforce, in the database itself:
-- OD-B1 lazy genesis insert only (generation 1, every slot,
-- issue, terminal, last attempt, witness and last mutation
-- axis null, suppressed burns zero, the last event instant
-- inside the database clock window, the accounts row read
-- under a share lock for presence only with no created instant
-- comparison, no backfill and no operation ledger entry
-- demanded, so an account that predates this slice gains its
-- aggregate at its first presentation and a missing aggregate
-- stays unknown); OD-B2 CAS update exactly one generation
-- step, the account immutable, the event instant never moving
-- backwards inside the database clock window (a time_observed
-- update that keeps the last event instant is exempt from the
-- window lower bound only, so a caller clock going backwards observed
-- at the known last event still records its fail-closed
-- mutation), in exactly one closed merged transition mirroring
-- one domain call at the new event instant -- time observation
-- first in purpose order (a stale admission, at or after the
-- challenge expiry or thirty seconds after it began, counts
-- one failure fail-closed and burns the challenge at the fifth
-- failure, an expired challenge is removed, the last attempt
-- and terminal axes overwritten in purpose order), then the
-- branch the last mutation kind names: time_observed alone,
-- which must mutate; challenge_issued after the sixty second
-- same-purpose cooldown and the shared five-per-hour cap
-- judged on the issue history before pruning, superseding the
-- old challenge of the purpose into the terminal axis, the new
-- slot fresh, the issue history pruned to the half-open hour
-- and kept compact sorted; verification_begun admitting one
-- attempt on the exact slot; outcome_verified consuming the
-- in-flight challenge into the terminal axis;
-- outcome_failed counting one failure, burning at the fifth --
-- with the burn witness window of 86400 seconds judged over
-- every burn of the call in purpose order (the first burn due
-- a witness resets the suppressed count, later burns in the
-- window only add to it saturating, success never resets), and
-- DELETE blocked on the head and every no-write exact retry
-- and rejected call that does not mutate never reaching an
-- update, so a replayed write fails on the generation or the
-- transition; OD-B3 the append-only reference namespace
-- (primary key account plus raw identifier across both
-- challenge and attempt kinds, so an A-B-A replay of an older
-- identifier, including across the two kinds, collides
-- forever; a reference row is insertable only exact against
-- the head last mutation it records, read under a share lock,
-- head first and reference immediately after each mutation,
-- and is never updatable, deletable or purged); OD-B4 the
-- CHECK matrices mirroring domain rehydrate null-safe (nil
-- uuid rejected on every identifier axis including the email
-- identity, whole seconds, slot and issue all-or-none, the
-- 600 second challenge life with the event instant inside it,
-- failed attempts below the burn cap, in-flight axes inside
-- the challenge life with the admission expiry the earlier of
-- thirty seconds after it began and the challenge expiry,
-- derived and never stored, the issue history compact sorted
-- with the same-purpose sixty second spacing and an exact
-- issue row for every active challenge, the witness and
-- suppressed axes demanding a terminal challenge and a last
-- attempt, raw identifier distinctness across active,
-- in-flight, terminal and last attempt axes with the one
-- last-attempt-challenge exception, the last mutation matrix
-- two-way by kind with generation 1 exactly the genesis
-- shape, the exact generation floor of the burns, active
-- slots and closing call, and the generation and suppressed
-- ceilings); OD-B5 the write protocol and lock order the
-- guards rely on (ledger heads of the prior layers locked
-- before the layer 5 source aggregates; within layer 5, first
-- every account lock head in ascending account identifier
-- order, each immediately followed by its operation and
-- history rows, then every recovery key attempts head in
-- ascending account identifier order, each immediately
-- followed by its reference row, and only then every OTP
-- defence head in ascending account identifier order, each
-- immediately followed by its reference row -- the three head
-- phases are never interleaved per account -- then the email
-- change, cloud connection and space rows and the remaining
-- layer 5 aggregates in their established order, and audit,
-- outbox and operation-ledger entries only after that; see
-- design note); OD-B6 the deferred commit validator on both
-- tables (the exact reference row present for every queued
-- head snapshot that issued a challenge or began a
-- verification, a matching reference present for the active
-- challenges, in-flight attempts and last recorded attempt of
-- every queued non-genesis snapshot, genesis skipped, and a
-- queued reference never ahead of the current head in
-- generation or recorded instant, so a reference dropped from
-- the namespace cannot commit behind a later mutation; no
-- operation ledger entry is demanded of this slice); OD-B7
-- slice conventions and the append-after-grants ACL (uuid,
-- clock window at the genesis and update points, generic
-- guard errors, no defaults, no secret or content columns,
-- PUBLIC revoked on the new tables and functions, the app
-- role granted select, insert and update on the head and
-- select and insert on the references, the worker role
-- granted nothing, no grant option, checked statically by
-- inventory, hash, marker and grant matrix).
-- Whether a presented code is correct, the admission
-- discipline of one code check per attempt, assertion minting,
-- audit and notification effects and recipients are the
-- caller's side; see design note.

BEGIN;

-- ---------------------------------------------------------------------
-- Preflight, fail-closed, in the append-after-grants shape: the
-- exact executor session and roles of slice 0019, the exact 22
-- applied rows including this file's own row, schema app owned
-- by the owner, the two prerequisites this slice references
-- present and owner-owned, and no pre-existing OTP defence
-- table or function a planted object could hide behind. Drift
-- in the earlier inventory or grant matrix after those slices
-- ran is not re-asserted here: it rests on the reviewed chain,
-- the executor state assert and operations, as recorded in the
-- design note. The one generic preflight error carries no
-- detail.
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
        RAISE EXCEPTION 'duetvault account otp defence preflight failed';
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
        RAISE EXCEPTION 'duetvault account otp defence preflight failed';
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
        RAISE EXCEPTION 'duetvault account otp defence preflight failed';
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
        RAISE EXCEPTION 'duetvault account otp defence preflight failed';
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
        RAISE EXCEPTION 'duetvault account otp defence preflight failed';
    END IF;
    -- Schemas app and migration belong to the owner, the state
    -- table belongs to the owner, and the applied rows are
    -- exactly the 22 version and name pairs of the chain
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
            FROM migration.applied_migrations) <> 22
        OR (SELECT array_agg(version || ':' || name
                ORDER BY version)
            FROM migration.applied_migrations)
            IS DISTINCT FROM
                ARRAY['1:0001_foundation.sql',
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
                    '22:0022_account_otp_defence.sql'] THEN
        RAISE EXCEPTION 'duetvault account otp defence preflight failed';
    END IF;
    -- The prerequisites this slice references exist in schema
    -- app under the owner, and no OTP defence table or function
    -- pre-exists: a planted object with the slice names fails
    -- here instead of being adopted by the creates below.
    IF (SELECT count(*) FROM pg_class
            WHERE relnamespace = app_schema_oid
                AND relkind = 'r'
                AND relname IN ('accounts')
                AND relowner = owner_oid) <> 1
        OR NOT EXISTS (
            SELECT 1 FROM pg_proc
            WHERE pronamespace = app_schema_oid
                AND proname = 'guard_fail'
                AND proowner = owner_oid
                AND NOT prosecdef)
        OR EXISTS (
            SELECT 1 FROM pg_class
            WHERE relnamespace = app_schema_oid
                AND relname IN (
                    'account_otp_defences',
                    'account_otp_defence_refs'))
        OR EXISTS (
            SELECT 1 FROM pg_proc
            WHERE pronamespace = app_schema_oid
                AND proname IN (
                    'guard_account_otp_defences',
                    'guard_account_otp_defence_refs',
                    'validate_account_otp_defences')) THEN
        RAISE EXCEPTION 'duetvault account otp defence preflight failed';
    END IF;
END
$$;

-- ---------------------------------------------------------------------
-- account_otp_defences: one row per account, flattening the
-- domain record in record order (five fixed purpose slots in
-- domain purpose order, five compact issue slots, the terminal
-- and last attempt axes, the burn witness axes, the last event
-- instant and the generation), then the two database-only last
-- mutation axes. The account identifier is the primary key and
-- a foreign key; the email identity identifiers are opaque and
-- carry no foreign key. Each purpose slot is all-or-none: an
-- active challenge lives exactly 600 seconds, the last event
-- instant sits inside its half-open life, its failed attempts
-- stay below the burn cap of five, and its in-flight attempt
-- axes are all-or-none inside the challenge life, the
-- admission expiry the earlier of thirty seconds after the
-- attempt began and the challenge expiry, derived exact and
-- never stored. The issue slots are compact (a null slot is
-- followed only by null slots) and sorted by issued instant,
-- purpose order and email identity, every issue no later than
-- the last event, the same purpose spaced at least sixty
-- seconds, and every active challenge carrying its exact issue
-- row, so the cooldown and hourly cap history cannot be
-- dropped silently; five slots bound every hour window to the
-- cap of five by construction. The last attempt axes are
-- all-or-none; a suppressed count demands a witness no later
-- than the last event, and a witness or suppressed count
-- demands the terminal challenge and last attempt a real burn
-- leaves behind. Raw identifiers are distinct across the
-- active, in-flight, terminal and last attempt axes, with the
-- one exception that the last attempt challenge may be the
-- active challenge it failed on or the terminal challenge it
-- consumed or burned. The last mutation matrix is two-way by
-- kind: no mutation is exactly the empty genesis shape at
-- generation 1; an issued mutation names a fresh active
-- challenge issued at the event instant; a begun mutation
-- names the in-flight attempt begun at the event instant; an
-- outcome mutation names the last recorded attempt with its
-- outcome, a verified outcome having consumed its challenge
-- into the terminal axis and a failed outcome leaving its
-- challenge active or burned into the terminal axis; a
-- time_observed mutation names no identifier. Every
-- non-genesis shape sits above generation 1. The generation
-- floor mirrors domain rehydrate exact: one plus six mutating
-- calls per real burn (the witness burn plus the suppressed
-- burns after it, the saturated suppressed count still a lower
-- bound), plus one issue call, one admission call per failed
-- attempt and one for an in-flight attempt per active
-- challenge, plus one closing call when a burn or a failed
-- active challenge exists and every active challenge has
-- failed with nothing in flight (or none is active), because
-- the last burn or failure then closed in a call outside the
-- counted issue and admission calls. All matrix checks are
-- null-safe: the whole conjunction must be true, never merely
-- not false.
-- ---------------------------------------------------------------------
CREATE TABLE app.account_otp_defences (
    account_id uuid NOT NULL,
    sign_in_challenge_id uuid,
    sign_in_email_identity_id uuid,
    sign_in_issued_at timestamptz,
    sign_in_expires_at timestamptz,
    sign_in_failed_attempts bigint,
    sign_in_in_flight_attempt_id uuid,
    sign_in_in_flight_begun_at timestamptz,
    account_creation_challenge_id uuid,
    account_creation_email_identity_id uuid,
    account_creation_issued_at timestamptz,
    account_creation_expires_at timestamptz,
    account_creation_failed_attempts bigint,
    account_creation_in_flight_attempt_id uuid,
    account_creation_in_flight_begun_at timestamptz,
    old_email_for_change_challenge_id uuid,
    old_email_for_change_email_identity_id uuid,
    old_email_for_change_issued_at timestamptz,
    old_email_for_change_expires_at timestamptz,
    old_email_for_change_failed_attempts bigint,
    old_email_for_change_in_flight_attempt_id uuid,
    old_email_for_change_in_flight_begun_at timestamptz,
    new_email_for_change_challenge_id uuid,
    new_email_for_change_email_identity_id uuid,
    new_email_for_change_issued_at timestamptz,
    new_email_for_change_expires_at timestamptz,
    new_email_for_change_failed_attempts bigint,
    new_email_for_change_in_flight_attempt_id uuid,
    new_email_for_change_in_flight_begun_at timestamptz,
    defensive_old_email_challenge_id uuid,
    defensive_old_email_email_identity_id uuid,
    defensive_old_email_issued_at timestamptz,
    defensive_old_email_expires_at timestamptz,
    defensive_old_email_failed_attempts bigint,
    defensive_old_email_in_flight_attempt_id uuid,
    defensive_old_email_in_flight_begun_at timestamptz,
    issue_1_purpose text,
    issue_1_email_identity_id uuid,
    issue_1_issued_at timestamptz,
    issue_2_purpose text,
    issue_2_email_identity_id uuid,
    issue_2_issued_at timestamptz,
    issue_3_purpose text,
    issue_3_email_identity_id uuid,
    issue_3_issued_at timestamptz,
    issue_4_purpose text,
    issue_4_email_identity_id uuid,
    issue_4_issued_at timestamptz,
    issue_5_purpose text,
    issue_5_email_identity_id uuid,
    issue_5_issued_at timestamptz,
    last_terminal_challenge_id uuid,
    last_attempt_id uuid,
    last_attempt_challenge_id uuid,
    last_attempt_outcome text,
    last_burn_witness_at timestamptz,
    suppressed_burns bigint NOT NULL,
    last_event_at timestamptz NOT NULL,
    generation bigint NOT NULL,
    last_mutation_kind text,
    last_mutation_id uuid,
    CONSTRAINT pk_account_otp_defences
        PRIMARY KEY (account_id),
    CONSTRAINT fk_account_otp_defences_account
        FOREIGN KEY (account_id)
        REFERENCES app.accounts (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT ck_account_otp_defences_ids_not_nil
        CHECK (
        account_id
            <> '00000000-0000-0000-0000-000000000000'::uuid
        AND sign_in_challenge_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND sign_in_email_identity_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND sign_in_in_flight_attempt_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND account_creation_challenge_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND account_creation_email_identity_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND account_creation_in_flight_attempt_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND old_email_for_change_challenge_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND old_email_for_change_email_identity_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND old_email_for_change_in_flight_attempt_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND new_email_for_change_challenge_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND new_email_for_change_email_identity_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND new_email_for_change_in_flight_attempt_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND defensive_old_email_challenge_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND defensive_old_email_email_identity_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND defensive_old_email_in_flight_attempt_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND issue_1_email_identity_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND issue_2_email_identity_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND issue_3_email_identity_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND issue_4_email_identity_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND issue_5_email_identity_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND last_terminal_challenge_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND last_attempt_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND last_attempt_challenge_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND last_mutation_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
    ),
    CONSTRAINT ck_account_otp_defences_generation CHECK (
        generation BETWEEN 1 AND 1000000000
    ),
    CONSTRAINT ck_account_otp_defences_suppressed CHECK (
        suppressed_burns BETWEEN 0 AND 4294967295
    ),
    CONSTRAINT ck_account_otp_defences_issue_purpose CHECK (
        (issue_1_purpose IS NULL
            OR issue_1_purpose IN (
                'sign_in', 'account_creation',
                'old_email_for_change',
                'new_email_for_change',
                'defensive_old_email'
            ))
        AND         (issue_2_purpose IS NULL
            OR issue_2_purpose IN (
                'sign_in', 'account_creation',
                'old_email_for_change',
                'new_email_for_change',
                'defensive_old_email'
            ))
        AND         (issue_3_purpose IS NULL
            OR issue_3_purpose IN (
                'sign_in', 'account_creation',
                'old_email_for_change',
                'new_email_for_change',
                'defensive_old_email'
            ))
        AND         (issue_4_purpose IS NULL
            OR issue_4_purpose IN (
                'sign_in', 'account_creation',
                'old_email_for_change',
                'new_email_for_change',
                'defensive_old_email'
            ))
        AND         (issue_5_purpose IS NULL
            OR issue_5_purpose IN (
                'sign_in', 'account_creation',
                'old_email_for_change',
                'new_email_for_change',
                'defensive_old_email'
            ))
    ),
    CONSTRAINT ck_account_otp_defences_outcome CHECK (
        last_attempt_outcome IS NULL
        OR last_attempt_outcome IN ('verified', 'failed')
    ),
    CONSTRAINT ck_account_otp_defences_mutation_kind CHECK (
        last_mutation_kind IS NULL
        OR last_mutation_kind IN (
            'challenge_issued', 'verification_begun',
            'outcome_verified', 'outcome_failed', 'time_observed'
        )
    ),
    CONSTRAINT ck_account_otp_defences_whole_seconds
        CHECK (
        EXTRACT(EPOCH FROM last_event_at)
            = FLOOR(EXTRACT(EPOCH FROM last_event_at))
        AND (sign_in_issued_at IS NULL
            OR EXTRACT(EPOCH FROM sign_in_issued_at)
                = FLOOR(EXTRACT(EPOCH FROM sign_in_issued_at)))
        AND (sign_in_expires_at IS NULL
            OR EXTRACT(EPOCH FROM sign_in_expires_at)
                = FLOOR(EXTRACT(EPOCH FROM sign_in_expires_at)))
        AND (sign_in_in_flight_begun_at IS NULL
            OR EXTRACT(EPOCH FROM sign_in_in_flight_begun_at)
                = FLOOR(EXTRACT(EPOCH FROM sign_in_in_flight_begun_at)))
        AND (account_creation_issued_at IS NULL
            OR EXTRACT(EPOCH FROM account_creation_issued_at)
                = FLOOR(EXTRACT(EPOCH FROM account_creation_issued_at)))
        AND (account_creation_expires_at IS NULL
            OR EXTRACT(EPOCH FROM account_creation_expires_at)
                = FLOOR(EXTRACT(EPOCH FROM account_creation_expires_at)))
        AND (account_creation_in_flight_begun_at IS NULL
            OR EXTRACT(EPOCH FROM account_creation_in_flight_begun_at)
                = FLOOR(EXTRACT(EPOCH FROM account_creation_in_flight_begun_at)))
        AND (old_email_for_change_issued_at IS NULL
            OR EXTRACT(EPOCH FROM old_email_for_change_issued_at)
                = FLOOR(EXTRACT(EPOCH FROM old_email_for_change_issued_at)))
        AND (old_email_for_change_expires_at IS NULL
            OR EXTRACT(EPOCH FROM old_email_for_change_expires_at)
                = FLOOR(EXTRACT(EPOCH FROM old_email_for_change_expires_at)))
        AND (old_email_for_change_in_flight_begun_at IS NULL
            OR EXTRACT(EPOCH FROM old_email_for_change_in_flight_begun_at)
                = FLOOR(EXTRACT(EPOCH FROM old_email_for_change_in_flight_begun_at)))
        AND (new_email_for_change_issued_at IS NULL
            OR EXTRACT(EPOCH FROM new_email_for_change_issued_at)
                = FLOOR(EXTRACT(EPOCH FROM new_email_for_change_issued_at)))
        AND (new_email_for_change_expires_at IS NULL
            OR EXTRACT(EPOCH FROM new_email_for_change_expires_at)
                = FLOOR(EXTRACT(EPOCH FROM new_email_for_change_expires_at)))
        AND (new_email_for_change_in_flight_begun_at IS NULL
            OR EXTRACT(EPOCH FROM new_email_for_change_in_flight_begun_at)
                = FLOOR(EXTRACT(EPOCH FROM new_email_for_change_in_flight_begun_at)))
        AND (defensive_old_email_issued_at IS NULL
            OR EXTRACT(EPOCH FROM defensive_old_email_issued_at)
                = FLOOR(EXTRACT(EPOCH FROM defensive_old_email_issued_at)))
        AND (defensive_old_email_expires_at IS NULL
            OR EXTRACT(EPOCH FROM defensive_old_email_expires_at)
                = FLOOR(EXTRACT(EPOCH FROM defensive_old_email_expires_at)))
        AND (defensive_old_email_in_flight_begun_at IS NULL
            OR EXTRACT(EPOCH FROM defensive_old_email_in_flight_begun_at)
                = FLOOR(EXTRACT(EPOCH FROM defensive_old_email_in_flight_begun_at)))
        AND (issue_1_issued_at IS NULL
            OR EXTRACT(EPOCH FROM issue_1_issued_at)
                = FLOOR(EXTRACT(EPOCH FROM issue_1_issued_at)))
        AND (issue_2_issued_at IS NULL
            OR EXTRACT(EPOCH FROM issue_2_issued_at)
                = FLOOR(EXTRACT(EPOCH FROM issue_2_issued_at)))
        AND (issue_3_issued_at IS NULL
            OR EXTRACT(EPOCH FROM issue_3_issued_at)
                = FLOOR(EXTRACT(EPOCH FROM issue_3_issued_at)))
        AND (issue_4_issued_at IS NULL
            OR EXTRACT(EPOCH FROM issue_4_issued_at)
                = FLOOR(EXTRACT(EPOCH FROM issue_4_issued_at)))
        AND (issue_5_issued_at IS NULL
            OR EXTRACT(EPOCH FROM issue_5_issued_at)
                = FLOOR(EXTRACT(EPOCH FROM issue_5_issued_at)))
        AND (last_burn_witness_at IS NULL
            OR EXTRACT(EPOCH FROM last_burn_witness_at)
                = FLOOR(EXTRACT(EPOCH FROM last_burn_witness_at)))
    ),
    CONSTRAINT ck_account_otp_defences_slots CHECK (
        ((
(
            (
                sign_in_challenge_id IS NULL AND sign_in_email_identity_id IS NULL AND sign_in_issued_at IS NULL AND sign_in_expires_at IS NULL AND sign_in_failed_attempts IS NULL AND sign_in_in_flight_attempt_id IS NULL AND sign_in_in_flight_begun_at IS NULL
            )
            OR (
                sign_in_challenge_id IS NOT NULL
                AND sign_in_email_identity_id IS NOT NULL
                AND sign_in_issued_at IS NOT NULL
                AND sign_in_expires_at IS NOT NULL
                AND sign_in_failed_attempts IS NOT NULL
                AND EXTRACT(EPOCH FROM sign_in_expires_at)
                    - EXTRACT(EPOCH FROM sign_in_issued_at) = 600
                AND sign_in_issued_at <= last_event_at
                AND last_event_at < sign_in_expires_at
                AND sign_in_failed_attempts BETWEEN 0 AND 4
                AND (
                    (
                        sign_in_in_flight_attempt_id IS NULL
                        AND sign_in_in_flight_begun_at IS NULL
                    )
                    OR (
                        sign_in_in_flight_attempt_id IS NOT NULL
                        AND sign_in_in_flight_begun_at IS NOT NULL
                        AND sign_in_issued_at
                            <= sign_in_in_flight_begun_at
                        AND sign_in_in_flight_begun_at
                            < sign_in_expires_at
                        AND sign_in_in_flight_begun_at
                            <= last_event_at
                    )
                )
            )
        )
        AND (
            (
                account_creation_challenge_id IS NULL AND account_creation_email_identity_id IS NULL AND account_creation_issued_at IS NULL AND account_creation_expires_at IS NULL AND account_creation_failed_attempts IS NULL AND account_creation_in_flight_attempt_id IS NULL AND account_creation_in_flight_begun_at IS NULL
            )
            OR (
                account_creation_challenge_id IS NOT NULL
                AND account_creation_email_identity_id IS NOT NULL
                AND account_creation_issued_at IS NOT NULL
                AND account_creation_expires_at IS NOT NULL
                AND account_creation_failed_attempts IS NOT NULL
                AND EXTRACT(EPOCH FROM account_creation_expires_at)
                    - EXTRACT(EPOCH FROM account_creation_issued_at) = 600
                AND account_creation_issued_at <= last_event_at
                AND last_event_at < account_creation_expires_at
                AND account_creation_failed_attempts BETWEEN 0 AND 4
                AND (
                    (
                        account_creation_in_flight_attempt_id IS NULL
                        AND account_creation_in_flight_begun_at IS NULL
                    )
                    OR (
                        account_creation_in_flight_attempt_id IS NOT NULL
                        AND account_creation_in_flight_begun_at IS NOT NULL
                        AND account_creation_issued_at
                            <= account_creation_in_flight_begun_at
                        AND account_creation_in_flight_begun_at
                            < account_creation_expires_at
                        AND account_creation_in_flight_begun_at
                            <= last_event_at
                    )
                )
            )
        )
        AND (
            (
                old_email_for_change_challenge_id IS NULL AND old_email_for_change_email_identity_id IS NULL AND old_email_for_change_issued_at IS NULL AND old_email_for_change_expires_at IS NULL AND old_email_for_change_failed_attempts IS NULL AND old_email_for_change_in_flight_attempt_id IS NULL AND old_email_for_change_in_flight_begun_at IS NULL
            )
            OR (
                old_email_for_change_challenge_id IS NOT NULL
                AND old_email_for_change_email_identity_id IS NOT NULL
                AND old_email_for_change_issued_at IS NOT NULL
                AND old_email_for_change_expires_at IS NOT NULL
                AND old_email_for_change_failed_attempts IS NOT NULL
                AND EXTRACT(EPOCH FROM old_email_for_change_expires_at)
                    - EXTRACT(EPOCH FROM old_email_for_change_issued_at) = 600
                AND old_email_for_change_issued_at <= last_event_at
                AND last_event_at < old_email_for_change_expires_at
                AND old_email_for_change_failed_attempts BETWEEN 0 AND 4
                AND (
                    (
                        old_email_for_change_in_flight_attempt_id IS NULL
                        AND old_email_for_change_in_flight_begun_at IS NULL
                    )
                    OR (
                        old_email_for_change_in_flight_attempt_id IS NOT NULL
                        AND old_email_for_change_in_flight_begun_at IS NOT NULL
                        AND old_email_for_change_issued_at
                            <= old_email_for_change_in_flight_begun_at
                        AND old_email_for_change_in_flight_begun_at
                            < old_email_for_change_expires_at
                        AND old_email_for_change_in_flight_begun_at
                            <= last_event_at
                    )
                )
            )
        )
        AND (
            (
                new_email_for_change_challenge_id IS NULL AND new_email_for_change_email_identity_id IS NULL AND new_email_for_change_issued_at IS NULL AND new_email_for_change_expires_at IS NULL AND new_email_for_change_failed_attempts IS NULL AND new_email_for_change_in_flight_attempt_id IS NULL AND new_email_for_change_in_flight_begun_at IS NULL
            )
            OR (
                new_email_for_change_challenge_id IS NOT NULL
                AND new_email_for_change_email_identity_id IS NOT NULL
                AND new_email_for_change_issued_at IS NOT NULL
                AND new_email_for_change_expires_at IS NOT NULL
                AND new_email_for_change_failed_attempts IS NOT NULL
                AND EXTRACT(EPOCH FROM new_email_for_change_expires_at)
                    - EXTRACT(EPOCH FROM new_email_for_change_issued_at) = 600
                AND new_email_for_change_issued_at <= last_event_at
                AND last_event_at < new_email_for_change_expires_at
                AND new_email_for_change_failed_attempts BETWEEN 0 AND 4
                AND (
                    (
                        new_email_for_change_in_flight_attempt_id IS NULL
                        AND new_email_for_change_in_flight_begun_at IS NULL
                    )
                    OR (
                        new_email_for_change_in_flight_attempt_id IS NOT NULL
                        AND new_email_for_change_in_flight_begun_at IS NOT NULL
                        AND new_email_for_change_issued_at
                            <= new_email_for_change_in_flight_begun_at
                        AND new_email_for_change_in_flight_begun_at
                            < new_email_for_change_expires_at
                        AND new_email_for_change_in_flight_begun_at
                            <= last_event_at
                    )
                )
            )
        )
        AND (
            (
                defensive_old_email_challenge_id IS NULL AND defensive_old_email_email_identity_id IS NULL AND defensive_old_email_issued_at IS NULL AND defensive_old_email_expires_at IS NULL AND defensive_old_email_failed_attempts IS NULL AND defensive_old_email_in_flight_attempt_id IS NULL AND defensive_old_email_in_flight_begun_at IS NULL
            )
            OR (
                defensive_old_email_challenge_id IS NOT NULL
                AND defensive_old_email_email_identity_id IS NOT NULL
                AND defensive_old_email_issued_at IS NOT NULL
                AND defensive_old_email_expires_at IS NOT NULL
                AND defensive_old_email_failed_attempts IS NOT NULL
                AND EXTRACT(EPOCH FROM defensive_old_email_expires_at)
                    - EXTRACT(EPOCH FROM defensive_old_email_issued_at) = 600
                AND defensive_old_email_issued_at <= last_event_at
                AND last_event_at < defensive_old_email_expires_at
                AND defensive_old_email_failed_attempts BETWEEN 0 AND 4
                AND (
                    (
                        defensive_old_email_in_flight_attempt_id IS NULL
                        AND defensive_old_email_in_flight_begun_at IS NULL
                    )
                    OR (
                        defensive_old_email_in_flight_attempt_id IS NOT NULL
                        AND defensive_old_email_in_flight_begun_at IS NOT NULL
                        AND defensive_old_email_issued_at
                            <= defensive_old_email_in_flight_begun_at
                        AND defensive_old_email_in_flight_begun_at
                            < defensive_old_email_expires_at
                        AND defensive_old_email_in_flight_begun_at
                            <= last_event_at
                    )
                )
            )
        )
        ) IS TRUE)
    ),
    CONSTRAINT ck_account_otp_defences_issues CHECK (
        ((
(
            (
                issue_1_purpose IS NULL
                AND issue_1_email_identity_id IS NULL
                AND issue_1_issued_at IS NULL
            )
            OR (
                issue_1_purpose IS NOT NULL
                AND issue_1_email_identity_id IS NOT NULL
                AND issue_1_issued_at IS NOT NULL
                AND issue_1_issued_at <= last_event_at
            )
        )
        AND (
            (
                issue_2_purpose IS NULL
                AND issue_2_email_identity_id IS NULL
                AND issue_2_issued_at IS NULL
            )
            OR (
                issue_2_purpose IS NOT NULL
                AND issue_2_email_identity_id IS NOT NULL
                AND issue_2_issued_at IS NOT NULL
                AND issue_2_issued_at <= last_event_at
            )
        )
        AND (
            (
                issue_3_purpose IS NULL
                AND issue_3_email_identity_id IS NULL
                AND issue_3_issued_at IS NULL
            )
            OR (
                issue_3_purpose IS NOT NULL
                AND issue_3_email_identity_id IS NOT NULL
                AND issue_3_issued_at IS NOT NULL
                AND issue_3_issued_at <= last_event_at
            )
        )
        AND (
            (
                issue_4_purpose IS NULL
                AND issue_4_email_identity_id IS NULL
                AND issue_4_issued_at IS NULL
            )
            OR (
                issue_4_purpose IS NOT NULL
                AND issue_4_email_identity_id IS NOT NULL
                AND issue_4_issued_at IS NOT NULL
                AND issue_4_issued_at <= last_event_at
            )
        )
        AND (
            (
                issue_5_purpose IS NULL
                AND issue_5_email_identity_id IS NULL
                AND issue_5_issued_at IS NULL
            )
            OR (
                issue_5_purpose IS NOT NULL
                AND issue_5_email_identity_id IS NOT NULL
                AND issue_5_issued_at IS NOT NULL
                AND issue_5_issued_at <= last_event_at
            )
        )
        AND (issue_1_purpose IS NOT NULL
            OR issue_2_purpose IS NULL)
        AND (issue_2_purpose IS NOT NULL
            OR issue_3_purpose IS NULL)
        AND (issue_3_purpose IS NOT NULL
            OR issue_4_purpose IS NULL)
        AND (issue_4_purpose IS NOT NULL
            OR issue_5_purpose IS NULL)
        AND (
            issue_2_purpose IS NULL
            OR EXTRACT(EPOCH FROM issue_1_issued_at)
                < EXTRACT(EPOCH FROM issue_2_issued_at)
            OR (
                EXTRACT(EPOCH FROM issue_1_issued_at)
                    = EXTRACT(EPOCH FROM issue_2_issued_at)
                AND (
                    (CASE issue_1_purpose WHEN 'sign_in' THEN 1 WHEN 'account_creation' THEN 2 WHEN 'old_email_for_change' THEN 3 WHEN 'new_email_for_change' THEN 4 WHEN 'defensive_old_email' THEN 5 END) < (CASE issue_2_purpose WHEN 'sign_in' THEN 1 WHEN 'account_creation' THEN 2 WHEN 'old_email_for_change' THEN 3 WHEN 'new_email_for_change' THEN 4 WHEN 'defensive_old_email' THEN 5 END)
                    OR (
                        (CASE issue_1_purpose WHEN 'sign_in' THEN 1 WHEN 'account_creation' THEN 2 WHEN 'old_email_for_change' THEN 3 WHEN 'new_email_for_change' THEN 4 WHEN 'defensive_old_email' THEN 5 END) = (CASE issue_2_purpose WHEN 'sign_in' THEN 1 WHEN 'account_creation' THEN 2 WHEN 'old_email_for_change' THEN 3 WHEN 'new_email_for_change' THEN 4 WHEN 'defensive_old_email' THEN 5 END)
                        AND issue_1_email_identity_id
                            < issue_2_email_identity_id
                    )
                )
            )
        )
        AND (
            issue_2_purpose IS NULL
            OR issue_1_purpose <> issue_2_purpose
            OR EXTRACT(EPOCH FROM issue_2_issued_at)
                - EXTRACT(EPOCH FROM issue_1_issued_at) >= 60
        )
        AND (
            issue_3_purpose IS NULL
            OR EXTRACT(EPOCH FROM issue_1_issued_at)
                < EXTRACT(EPOCH FROM issue_3_issued_at)
            OR (
                EXTRACT(EPOCH FROM issue_1_issued_at)
                    = EXTRACT(EPOCH FROM issue_3_issued_at)
                AND (
                    (CASE issue_1_purpose WHEN 'sign_in' THEN 1 WHEN 'account_creation' THEN 2 WHEN 'old_email_for_change' THEN 3 WHEN 'new_email_for_change' THEN 4 WHEN 'defensive_old_email' THEN 5 END) < (CASE issue_3_purpose WHEN 'sign_in' THEN 1 WHEN 'account_creation' THEN 2 WHEN 'old_email_for_change' THEN 3 WHEN 'new_email_for_change' THEN 4 WHEN 'defensive_old_email' THEN 5 END)
                    OR (
                        (CASE issue_1_purpose WHEN 'sign_in' THEN 1 WHEN 'account_creation' THEN 2 WHEN 'old_email_for_change' THEN 3 WHEN 'new_email_for_change' THEN 4 WHEN 'defensive_old_email' THEN 5 END) = (CASE issue_3_purpose WHEN 'sign_in' THEN 1 WHEN 'account_creation' THEN 2 WHEN 'old_email_for_change' THEN 3 WHEN 'new_email_for_change' THEN 4 WHEN 'defensive_old_email' THEN 5 END)
                        AND issue_1_email_identity_id
                            < issue_3_email_identity_id
                    )
                )
            )
        )
        AND (
            issue_3_purpose IS NULL
            OR issue_1_purpose <> issue_3_purpose
            OR EXTRACT(EPOCH FROM issue_3_issued_at)
                - EXTRACT(EPOCH FROM issue_1_issued_at) >= 60
        )
        AND (
            issue_4_purpose IS NULL
            OR EXTRACT(EPOCH FROM issue_1_issued_at)
                < EXTRACT(EPOCH FROM issue_4_issued_at)
            OR (
                EXTRACT(EPOCH FROM issue_1_issued_at)
                    = EXTRACT(EPOCH FROM issue_4_issued_at)
                AND (
                    (CASE issue_1_purpose WHEN 'sign_in' THEN 1 WHEN 'account_creation' THEN 2 WHEN 'old_email_for_change' THEN 3 WHEN 'new_email_for_change' THEN 4 WHEN 'defensive_old_email' THEN 5 END) < (CASE issue_4_purpose WHEN 'sign_in' THEN 1 WHEN 'account_creation' THEN 2 WHEN 'old_email_for_change' THEN 3 WHEN 'new_email_for_change' THEN 4 WHEN 'defensive_old_email' THEN 5 END)
                    OR (
                        (CASE issue_1_purpose WHEN 'sign_in' THEN 1 WHEN 'account_creation' THEN 2 WHEN 'old_email_for_change' THEN 3 WHEN 'new_email_for_change' THEN 4 WHEN 'defensive_old_email' THEN 5 END) = (CASE issue_4_purpose WHEN 'sign_in' THEN 1 WHEN 'account_creation' THEN 2 WHEN 'old_email_for_change' THEN 3 WHEN 'new_email_for_change' THEN 4 WHEN 'defensive_old_email' THEN 5 END)
                        AND issue_1_email_identity_id
                            < issue_4_email_identity_id
                    )
                )
            )
        )
        AND (
            issue_4_purpose IS NULL
            OR issue_1_purpose <> issue_4_purpose
            OR EXTRACT(EPOCH FROM issue_4_issued_at)
                - EXTRACT(EPOCH FROM issue_1_issued_at) >= 60
        )
        AND (
            issue_5_purpose IS NULL
            OR EXTRACT(EPOCH FROM issue_1_issued_at)
                < EXTRACT(EPOCH FROM issue_5_issued_at)
            OR (
                EXTRACT(EPOCH FROM issue_1_issued_at)
                    = EXTRACT(EPOCH FROM issue_5_issued_at)
                AND (
                    (CASE issue_1_purpose WHEN 'sign_in' THEN 1 WHEN 'account_creation' THEN 2 WHEN 'old_email_for_change' THEN 3 WHEN 'new_email_for_change' THEN 4 WHEN 'defensive_old_email' THEN 5 END) < (CASE issue_5_purpose WHEN 'sign_in' THEN 1 WHEN 'account_creation' THEN 2 WHEN 'old_email_for_change' THEN 3 WHEN 'new_email_for_change' THEN 4 WHEN 'defensive_old_email' THEN 5 END)
                    OR (
                        (CASE issue_1_purpose WHEN 'sign_in' THEN 1 WHEN 'account_creation' THEN 2 WHEN 'old_email_for_change' THEN 3 WHEN 'new_email_for_change' THEN 4 WHEN 'defensive_old_email' THEN 5 END) = (CASE issue_5_purpose WHEN 'sign_in' THEN 1 WHEN 'account_creation' THEN 2 WHEN 'old_email_for_change' THEN 3 WHEN 'new_email_for_change' THEN 4 WHEN 'defensive_old_email' THEN 5 END)
                        AND issue_1_email_identity_id
                            < issue_5_email_identity_id
                    )
                )
            )
        )
        AND (
            issue_5_purpose IS NULL
            OR issue_1_purpose <> issue_5_purpose
            OR EXTRACT(EPOCH FROM issue_5_issued_at)
                - EXTRACT(EPOCH FROM issue_1_issued_at) >= 60
        )
        AND (
            issue_3_purpose IS NULL
            OR EXTRACT(EPOCH FROM issue_2_issued_at)
                < EXTRACT(EPOCH FROM issue_3_issued_at)
            OR (
                EXTRACT(EPOCH FROM issue_2_issued_at)
                    = EXTRACT(EPOCH FROM issue_3_issued_at)
                AND (
                    (CASE issue_2_purpose WHEN 'sign_in' THEN 1 WHEN 'account_creation' THEN 2 WHEN 'old_email_for_change' THEN 3 WHEN 'new_email_for_change' THEN 4 WHEN 'defensive_old_email' THEN 5 END) < (CASE issue_3_purpose WHEN 'sign_in' THEN 1 WHEN 'account_creation' THEN 2 WHEN 'old_email_for_change' THEN 3 WHEN 'new_email_for_change' THEN 4 WHEN 'defensive_old_email' THEN 5 END)
                    OR (
                        (CASE issue_2_purpose WHEN 'sign_in' THEN 1 WHEN 'account_creation' THEN 2 WHEN 'old_email_for_change' THEN 3 WHEN 'new_email_for_change' THEN 4 WHEN 'defensive_old_email' THEN 5 END) = (CASE issue_3_purpose WHEN 'sign_in' THEN 1 WHEN 'account_creation' THEN 2 WHEN 'old_email_for_change' THEN 3 WHEN 'new_email_for_change' THEN 4 WHEN 'defensive_old_email' THEN 5 END)
                        AND issue_2_email_identity_id
                            < issue_3_email_identity_id
                    )
                )
            )
        )
        AND (
            issue_3_purpose IS NULL
            OR issue_2_purpose <> issue_3_purpose
            OR EXTRACT(EPOCH FROM issue_3_issued_at)
                - EXTRACT(EPOCH FROM issue_2_issued_at) >= 60
        )
        AND (
            issue_4_purpose IS NULL
            OR EXTRACT(EPOCH FROM issue_2_issued_at)
                < EXTRACT(EPOCH FROM issue_4_issued_at)
            OR (
                EXTRACT(EPOCH FROM issue_2_issued_at)
                    = EXTRACT(EPOCH FROM issue_4_issued_at)
                AND (
                    (CASE issue_2_purpose WHEN 'sign_in' THEN 1 WHEN 'account_creation' THEN 2 WHEN 'old_email_for_change' THEN 3 WHEN 'new_email_for_change' THEN 4 WHEN 'defensive_old_email' THEN 5 END) < (CASE issue_4_purpose WHEN 'sign_in' THEN 1 WHEN 'account_creation' THEN 2 WHEN 'old_email_for_change' THEN 3 WHEN 'new_email_for_change' THEN 4 WHEN 'defensive_old_email' THEN 5 END)
                    OR (
                        (CASE issue_2_purpose WHEN 'sign_in' THEN 1 WHEN 'account_creation' THEN 2 WHEN 'old_email_for_change' THEN 3 WHEN 'new_email_for_change' THEN 4 WHEN 'defensive_old_email' THEN 5 END) = (CASE issue_4_purpose WHEN 'sign_in' THEN 1 WHEN 'account_creation' THEN 2 WHEN 'old_email_for_change' THEN 3 WHEN 'new_email_for_change' THEN 4 WHEN 'defensive_old_email' THEN 5 END)
                        AND issue_2_email_identity_id
                            < issue_4_email_identity_id
                    )
                )
            )
        )
        AND (
            issue_4_purpose IS NULL
            OR issue_2_purpose <> issue_4_purpose
            OR EXTRACT(EPOCH FROM issue_4_issued_at)
                - EXTRACT(EPOCH FROM issue_2_issued_at) >= 60
        )
        AND (
            issue_5_purpose IS NULL
            OR EXTRACT(EPOCH FROM issue_2_issued_at)
                < EXTRACT(EPOCH FROM issue_5_issued_at)
            OR (
                EXTRACT(EPOCH FROM issue_2_issued_at)
                    = EXTRACT(EPOCH FROM issue_5_issued_at)
                AND (
                    (CASE issue_2_purpose WHEN 'sign_in' THEN 1 WHEN 'account_creation' THEN 2 WHEN 'old_email_for_change' THEN 3 WHEN 'new_email_for_change' THEN 4 WHEN 'defensive_old_email' THEN 5 END) < (CASE issue_5_purpose WHEN 'sign_in' THEN 1 WHEN 'account_creation' THEN 2 WHEN 'old_email_for_change' THEN 3 WHEN 'new_email_for_change' THEN 4 WHEN 'defensive_old_email' THEN 5 END)
                    OR (
                        (CASE issue_2_purpose WHEN 'sign_in' THEN 1 WHEN 'account_creation' THEN 2 WHEN 'old_email_for_change' THEN 3 WHEN 'new_email_for_change' THEN 4 WHEN 'defensive_old_email' THEN 5 END) = (CASE issue_5_purpose WHEN 'sign_in' THEN 1 WHEN 'account_creation' THEN 2 WHEN 'old_email_for_change' THEN 3 WHEN 'new_email_for_change' THEN 4 WHEN 'defensive_old_email' THEN 5 END)
                        AND issue_2_email_identity_id
                            < issue_5_email_identity_id
                    )
                )
            )
        )
        AND (
            issue_5_purpose IS NULL
            OR issue_2_purpose <> issue_5_purpose
            OR EXTRACT(EPOCH FROM issue_5_issued_at)
                - EXTRACT(EPOCH FROM issue_2_issued_at) >= 60
        )
        AND (
            issue_4_purpose IS NULL
            OR EXTRACT(EPOCH FROM issue_3_issued_at)
                < EXTRACT(EPOCH FROM issue_4_issued_at)
            OR (
                EXTRACT(EPOCH FROM issue_3_issued_at)
                    = EXTRACT(EPOCH FROM issue_4_issued_at)
                AND (
                    (CASE issue_3_purpose WHEN 'sign_in' THEN 1 WHEN 'account_creation' THEN 2 WHEN 'old_email_for_change' THEN 3 WHEN 'new_email_for_change' THEN 4 WHEN 'defensive_old_email' THEN 5 END) < (CASE issue_4_purpose WHEN 'sign_in' THEN 1 WHEN 'account_creation' THEN 2 WHEN 'old_email_for_change' THEN 3 WHEN 'new_email_for_change' THEN 4 WHEN 'defensive_old_email' THEN 5 END)
                    OR (
                        (CASE issue_3_purpose WHEN 'sign_in' THEN 1 WHEN 'account_creation' THEN 2 WHEN 'old_email_for_change' THEN 3 WHEN 'new_email_for_change' THEN 4 WHEN 'defensive_old_email' THEN 5 END) = (CASE issue_4_purpose WHEN 'sign_in' THEN 1 WHEN 'account_creation' THEN 2 WHEN 'old_email_for_change' THEN 3 WHEN 'new_email_for_change' THEN 4 WHEN 'defensive_old_email' THEN 5 END)
                        AND issue_3_email_identity_id
                            < issue_4_email_identity_id
                    )
                )
            )
        )
        AND (
            issue_4_purpose IS NULL
            OR issue_3_purpose <> issue_4_purpose
            OR EXTRACT(EPOCH FROM issue_4_issued_at)
                - EXTRACT(EPOCH FROM issue_3_issued_at) >= 60
        )
        AND (
            issue_5_purpose IS NULL
            OR EXTRACT(EPOCH FROM issue_3_issued_at)
                < EXTRACT(EPOCH FROM issue_5_issued_at)
            OR (
                EXTRACT(EPOCH FROM issue_3_issued_at)
                    = EXTRACT(EPOCH FROM issue_5_issued_at)
                AND (
                    (CASE issue_3_purpose WHEN 'sign_in' THEN 1 WHEN 'account_creation' THEN 2 WHEN 'old_email_for_change' THEN 3 WHEN 'new_email_for_change' THEN 4 WHEN 'defensive_old_email' THEN 5 END) < (CASE issue_5_purpose WHEN 'sign_in' THEN 1 WHEN 'account_creation' THEN 2 WHEN 'old_email_for_change' THEN 3 WHEN 'new_email_for_change' THEN 4 WHEN 'defensive_old_email' THEN 5 END)
                    OR (
                        (CASE issue_3_purpose WHEN 'sign_in' THEN 1 WHEN 'account_creation' THEN 2 WHEN 'old_email_for_change' THEN 3 WHEN 'new_email_for_change' THEN 4 WHEN 'defensive_old_email' THEN 5 END) = (CASE issue_5_purpose WHEN 'sign_in' THEN 1 WHEN 'account_creation' THEN 2 WHEN 'old_email_for_change' THEN 3 WHEN 'new_email_for_change' THEN 4 WHEN 'defensive_old_email' THEN 5 END)
                        AND issue_3_email_identity_id
                            < issue_5_email_identity_id
                    )
                )
            )
        )
        AND (
            issue_5_purpose IS NULL
            OR issue_3_purpose <> issue_5_purpose
            OR EXTRACT(EPOCH FROM issue_5_issued_at)
                - EXTRACT(EPOCH FROM issue_3_issued_at) >= 60
        )
        AND (
            issue_5_purpose IS NULL
            OR EXTRACT(EPOCH FROM issue_4_issued_at)
                < EXTRACT(EPOCH FROM issue_5_issued_at)
            OR (
                EXTRACT(EPOCH FROM issue_4_issued_at)
                    = EXTRACT(EPOCH FROM issue_5_issued_at)
                AND (
                    (CASE issue_4_purpose WHEN 'sign_in' THEN 1 WHEN 'account_creation' THEN 2 WHEN 'old_email_for_change' THEN 3 WHEN 'new_email_for_change' THEN 4 WHEN 'defensive_old_email' THEN 5 END) < (CASE issue_5_purpose WHEN 'sign_in' THEN 1 WHEN 'account_creation' THEN 2 WHEN 'old_email_for_change' THEN 3 WHEN 'new_email_for_change' THEN 4 WHEN 'defensive_old_email' THEN 5 END)
                    OR (
                        (CASE issue_4_purpose WHEN 'sign_in' THEN 1 WHEN 'account_creation' THEN 2 WHEN 'old_email_for_change' THEN 3 WHEN 'new_email_for_change' THEN 4 WHEN 'defensive_old_email' THEN 5 END) = (CASE issue_5_purpose WHEN 'sign_in' THEN 1 WHEN 'account_creation' THEN 2 WHEN 'old_email_for_change' THEN 3 WHEN 'new_email_for_change' THEN 4 WHEN 'defensive_old_email' THEN 5 END)
                        AND issue_4_email_identity_id
                            < issue_5_email_identity_id
                    )
                )
            )
        )
        AND (
            issue_5_purpose IS NULL
            OR issue_4_purpose <> issue_5_purpose
            OR EXTRACT(EPOCH FROM issue_5_issued_at)
                - EXTRACT(EPOCH FROM issue_4_issued_at) >= 60
        )
        AND (
            sign_in_challenge_id IS NULL
            OR (issue_1_purpose = 'sign_in'
                    AND issue_1_email_identity_id
                        = sign_in_email_identity_id
                    AND issue_1_issued_at
                        = sign_in_issued_at)
                OR (issue_2_purpose = 'sign_in'
                    AND issue_2_email_identity_id
                        = sign_in_email_identity_id
                    AND issue_2_issued_at
                        = sign_in_issued_at)
                OR (issue_3_purpose = 'sign_in'
                    AND issue_3_email_identity_id
                        = sign_in_email_identity_id
                    AND issue_3_issued_at
                        = sign_in_issued_at)
                OR (issue_4_purpose = 'sign_in'
                    AND issue_4_email_identity_id
                        = sign_in_email_identity_id
                    AND issue_4_issued_at
                        = sign_in_issued_at)
                OR (issue_5_purpose = 'sign_in'
                    AND issue_5_email_identity_id
                        = sign_in_email_identity_id
                    AND issue_5_issued_at
                        = sign_in_issued_at)
        )
        AND (
            account_creation_challenge_id IS NULL
            OR (issue_1_purpose = 'account_creation'
                    AND issue_1_email_identity_id
                        = account_creation_email_identity_id
                    AND issue_1_issued_at
                        = account_creation_issued_at)
                OR (issue_2_purpose = 'account_creation'
                    AND issue_2_email_identity_id
                        = account_creation_email_identity_id
                    AND issue_2_issued_at
                        = account_creation_issued_at)
                OR (issue_3_purpose = 'account_creation'
                    AND issue_3_email_identity_id
                        = account_creation_email_identity_id
                    AND issue_3_issued_at
                        = account_creation_issued_at)
                OR (issue_4_purpose = 'account_creation'
                    AND issue_4_email_identity_id
                        = account_creation_email_identity_id
                    AND issue_4_issued_at
                        = account_creation_issued_at)
                OR (issue_5_purpose = 'account_creation'
                    AND issue_5_email_identity_id
                        = account_creation_email_identity_id
                    AND issue_5_issued_at
                        = account_creation_issued_at)
        )
        AND (
            old_email_for_change_challenge_id IS NULL
            OR (issue_1_purpose = 'old_email_for_change'
                    AND issue_1_email_identity_id
                        = old_email_for_change_email_identity_id
                    AND issue_1_issued_at
                        = old_email_for_change_issued_at)
                OR (issue_2_purpose = 'old_email_for_change'
                    AND issue_2_email_identity_id
                        = old_email_for_change_email_identity_id
                    AND issue_2_issued_at
                        = old_email_for_change_issued_at)
                OR (issue_3_purpose = 'old_email_for_change'
                    AND issue_3_email_identity_id
                        = old_email_for_change_email_identity_id
                    AND issue_3_issued_at
                        = old_email_for_change_issued_at)
                OR (issue_4_purpose = 'old_email_for_change'
                    AND issue_4_email_identity_id
                        = old_email_for_change_email_identity_id
                    AND issue_4_issued_at
                        = old_email_for_change_issued_at)
                OR (issue_5_purpose = 'old_email_for_change'
                    AND issue_5_email_identity_id
                        = old_email_for_change_email_identity_id
                    AND issue_5_issued_at
                        = old_email_for_change_issued_at)
        )
        AND (
            new_email_for_change_challenge_id IS NULL
            OR (issue_1_purpose = 'new_email_for_change'
                    AND issue_1_email_identity_id
                        = new_email_for_change_email_identity_id
                    AND issue_1_issued_at
                        = new_email_for_change_issued_at)
                OR (issue_2_purpose = 'new_email_for_change'
                    AND issue_2_email_identity_id
                        = new_email_for_change_email_identity_id
                    AND issue_2_issued_at
                        = new_email_for_change_issued_at)
                OR (issue_3_purpose = 'new_email_for_change'
                    AND issue_3_email_identity_id
                        = new_email_for_change_email_identity_id
                    AND issue_3_issued_at
                        = new_email_for_change_issued_at)
                OR (issue_4_purpose = 'new_email_for_change'
                    AND issue_4_email_identity_id
                        = new_email_for_change_email_identity_id
                    AND issue_4_issued_at
                        = new_email_for_change_issued_at)
                OR (issue_5_purpose = 'new_email_for_change'
                    AND issue_5_email_identity_id
                        = new_email_for_change_email_identity_id
                    AND issue_5_issued_at
                        = new_email_for_change_issued_at)
        )
        AND (
            defensive_old_email_challenge_id IS NULL
            OR (issue_1_purpose = 'defensive_old_email'
                    AND issue_1_email_identity_id
                        = defensive_old_email_email_identity_id
                    AND issue_1_issued_at
                        = defensive_old_email_issued_at)
                OR (issue_2_purpose = 'defensive_old_email'
                    AND issue_2_email_identity_id
                        = defensive_old_email_email_identity_id
                    AND issue_2_issued_at
                        = defensive_old_email_issued_at)
                OR (issue_3_purpose = 'defensive_old_email'
                    AND issue_3_email_identity_id
                        = defensive_old_email_email_identity_id
                    AND issue_3_issued_at
                        = defensive_old_email_issued_at)
                OR (issue_4_purpose = 'defensive_old_email'
                    AND issue_4_email_identity_id
                        = defensive_old_email_email_identity_id
                    AND issue_4_issued_at
                        = defensive_old_email_issued_at)
                OR (issue_5_purpose = 'defensive_old_email'
                    AND issue_5_email_identity_id
                        = defensive_old_email_email_identity_id
                    AND issue_5_issued_at
                        = defensive_old_email_issued_at)
        )
        ) IS TRUE)
    ),
    CONSTRAINT ck_account_otp_defences_last CHECK (
        ((
            (
                (
                    last_attempt_id IS NULL
                    AND last_attempt_challenge_id IS NULL
                    AND last_attempt_outcome IS NULL
                )
                OR (
                    last_attempt_id IS NOT NULL
                    AND last_attempt_challenge_id IS NOT NULL
                    AND last_attempt_outcome IS NOT NULL
                )
            )
            AND (
                last_burn_witness_at IS NULL
                OR last_burn_witness_at <= last_event_at
            )
            AND (
                suppressed_burns = 0
                OR last_burn_witness_at IS NOT NULL
            )
            AND (
                (
                    last_burn_witness_at IS NULL
                    AND suppressed_burns = 0
                )
                OR (
                    last_terminal_challenge_id IS NOT NULL
                    AND last_attempt_id IS NOT NULL
                )
            )
        ) IS TRUE)
    ),
    CONSTRAINT ck_account_otp_defences_distinct CHECK (
        ((
        (sign_in_challenge_id IS NULL
            OR account_creation_challenge_id IS NULL
            OR sign_in_challenge_id
                <> account_creation_challenge_id)
        AND         (sign_in_in_flight_attempt_id IS NULL
            OR account_creation_in_flight_attempt_id IS NULL
            OR sign_in_in_flight_attempt_id
                <> account_creation_in_flight_attempt_id)
        AND         (sign_in_in_flight_attempt_id IS NULL
            OR account_creation_challenge_id IS NULL
            OR sign_in_in_flight_attempt_id
                <> account_creation_challenge_id)
        AND         (account_creation_in_flight_attempt_id IS NULL
            OR sign_in_challenge_id IS NULL
            OR account_creation_in_flight_attempt_id
                <> sign_in_challenge_id)
        AND         (sign_in_challenge_id IS NULL
            OR old_email_for_change_challenge_id IS NULL
            OR sign_in_challenge_id
                <> old_email_for_change_challenge_id)
        AND         (sign_in_in_flight_attempt_id IS NULL
            OR old_email_for_change_in_flight_attempt_id IS NULL
            OR sign_in_in_flight_attempt_id
                <> old_email_for_change_in_flight_attempt_id)
        AND         (sign_in_in_flight_attempt_id IS NULL
            OR old_email_for_change_challenge_id IS NULL
            OR sign_in_in_flight_attempt_id
                <> old_email_for_change_challenge_id)
        AND         (old_email_for_change_in_flight_attempt_id IS NULL
            OR sign_in_challenge_id IS NULL
            OR old_email_for_change_in_flight_attempt_id
                <> sign_in_challenge_id)
        AND         (sign_in_challenge_id IS NULL
            OR new_email_for_change_challenge_id IS NULL
            OR sign_in_challenge_id
                <> new_email_for_change_challenge_id)
        AND         (sign_in_in_flight_attempt_id IS NULL
            OR new_email_for_change_in_flight_attempt_id IS NULL
            OR sign_in_in_flight_attempt_id
                <> new_email_for_change_in_flight_attempt_id)
        AND         (sign_in_in_flight_attempt_id IS NULL
            OR new_email_for_change_challenge_id IS NULL
            OR sign_in_in_flight_attempt_id
                <> new_email_for_change_challenge_id)
        AND         (new_email_for_change_in_flight_attempt_id IS NULL
            OR sign_in_challenge_id IS NULL
            OR new_email_for_change_in_flight_attempt_id
                <> sign_in_challenge_id)
        AND         (sign_in_challenge_id IS NULL
            OR defensive_old_email_challenge_id IS NULL
            OR sign_in_challenge_id
                <> defensive_old_email_challenge_id)
        AND         (sign_in_in_flight_attempt_id IS NULL
            OR defensive_old_email_in_flight_attempt_id IS NULL
            OR sign_in_in_flight_attempt_id
                <> defensive_old_email_in_flight_attempt_id)
        AND         (sign_in_in_flight_attempt_id IS NULL
            OR defensive_old_email_challenge_id IS NULL
            OR sign_in_in_flight_attempt_id
                <> defensive_old_email_challenge_id)
        AND         (defensive_old_email_in_flight_attempt_id IS NULL
            OR sign_in_challenge_id IS NULL
            OR defensive_old_email_in_flight_attempt_id
                <> sign_in_challenge_id)
        AND         (account_creation_challenge_id IS NULL
            OR old_email_for_change_challenge_id IS NULL
            OR account_creation_challenge_id
                <> old_email_for_change_challenge_id)
        AND         (account_creation_in_flight_attempt_id IS NULL
            OR old_email_for_change_in_flight_attempt_id IS NULL
            OR account_creation_in_flight_attempt_id
                <> old_email_for_change_in_flight_attempt_id)
        AND         (account_creation_in_flight_attempt_id IS NULL
            OR old_email_for_change_challenge_id IS NULL
            OR account_creation_in_flight_attempt_id
                <> old_email_for_change_challenge_id)
        AND         (old_email_for_change_in_flight_attempt_id IS NULL
            OR account_creation_challenge_id IS NULL
            OR old_email_for_change_in_flight_attempt_id
                <> account_creation_challenge_id)
        AND         (account_creation_challenge_id IS NULL
            OR new_email_for_change_challenge_id IS NULL
            OR account_creation_challenge_id
                <> new_email_for_change_challenge_id)
        AND         (account_creation_in_flight_attempt_id IS NULL
            OR new_email_for_change_in_flight_attempt_id IS NULL
            OR account_creation_in_flight_attempt_id
                <> new_email_for_change_in_flight_attempt_id)
        AND         (account_creation_in_flight_attempt_id IS NULL
            OR new_email_for_change_challenge_id IS NULL
            OR account_creation_in_flight_attempt_id
                <> new_email_for_change_challenge_id)
        AND         (new_email_for_change_in_flight_attempt_id IS NULL
            OR account_creation_challenge_id IS NULL
            OR new_email_for_change_in_flight_attempt_id
                <> account_creation_challenge_id)
        AND         (account_creation_challenge_id IS NULL
            OR defensive_old_email_challenge_id IS NULL
            OR account_creation_challenge_id
                <> defensive_old_email_challenge_id)
        AND         (account_creation_in_flight_attempt_id IS NULL
            OR defensive_old_email_in_flight_attempt_id IS NULL
            OR account_creation_in_flight_attempt_id
                <> defensive_old_email_in_flight_attempt_id)
        AND         (account_creation_in_flight_attempt_id IS NULL
            OR defensive_old_email_challenge_id IS NULL
            OR account_creation_in_flight_attempt_id
                <> defensive_old_email_challenge_id)
        AND         (defensive_old_email_in_flight_attempt_id IS NULL
            OR account_creation_challenge_id IS NULL
            OR defensive_old_email_in_flight_attempt_id
                <> account_creation_challenge_id)
        AND         (old_email_for_change_challenge_id IS NULL
            OR new_email_for_change_challenge_id IS NULL
            OR old_email_for_change_challenge_id
                <> new_email_for_change_challenge_id)
        AND         (old_email_for_change_in_flight_attempt_id IS NULL
            OR new_email_for_change_in_flight_attempt_id IS NULL
            OR old_email_for_change_in_flight_attempt_id
                <> new_email_for_change_in_flight_attempt_id)
        AND         (old_email_for_change_in_flight_attempt_id IS NULL
            OR new_email_for_change_challenge_id IS NULL
            OR old_email_for_change_in_flight_attempt_id
                <> new_email_for_change_challenge_id)
        AND         (new_email_for_change_in_flight_attempt_id IS NULL
            OR old_email_for_change_challenge_id IS NULL
            OR new_email_for_change_in_flight_attempt_id
                <> old_email_for_change_challenge_id)
        AND         (old_email_for_change_challenge_id IS NULL
            OR defensive_old_email_challenge_id IS NULL
            OR old_email_for_change_challenge_id
                <> defensive_old_email_challenge_id)
        AND         (old_email_for_change_in_flight_attempt_id IS NULL
            OR defensive_old_email_in_flight_attempt_id IS NULL
            OR old_email_for_change_in_flight_attempt_id
                <> defensive_old_email_in_flight_attempt_id)
        AND         (old_email_for_change_in_flight_attempt_id IS NULL
            OR defensive_old_email_challenge_id IS NULL
            OR old_email_for_change_in_flight_attempt_id
                <> defensive_old_email_challenge_id)
        AND         (defensive_old_email_in_flight_attempt_id IS NULL
            OR old_email_for_change_challenge_id IS NULL
            OR defensive_old_email_in_flight_attempt_id
                <> old_email_for_change_challenge_id)
        AND         (new_email_for_change_challenge_id IS NULL
            OR defensive_old_email_challenge_id IS NULL
            OR new_email_for_change_challenge_id
                <> defensive_old_email_challenge_id)
        AND         (new_email_for_change_in_flight_attempt_id IS NULL
            OR defensive_old_email_in_flight_attempt_id IS NULL
            OR new_email_for_change_in_flight_attempt_id
                <> defensive_old_email_in_flight_attempt_id)
        AND         (new_email_for_change_in_flight_attempt_id IS NULL
            OR defensive_old_email_challenge_id IS NULL
            OR new_email_for_change_in_flight_attempt_id
                <> defensive_old_email_challenge_id)
        AND         (defensive_old_email_in_flight_attempt_id IS NULL
            OR new_email_for_change_challenge_id IS NULL
            OR defensive_old_email_in_flight_attempt_id
                <> new_email_for_change_challenge_id)
        AND         (sign_in_in_flight_attempt_id IS NULL
            OR sign_in_challenge_id IS NULL
            OR sign_in_in_flight_attempt_id
                <> sign_in_challenge_id)
        AND         (sign_in_challenge_id IS NULL
            OR last_terminal_challenge_id IS NULL
            OR sign_in_challenge_id
                <> last_terminal_challenge_id)
        AND         (sign_in_challenge_id IS NULL
            OR last_attempt_id IS NULL
            OR sign_in_challenge_id <> last_attempt_id)
        AND         (sign_in_in_flight_attempt_id IS NULL
            OR last_attempt_id IS NULL
            OR sign_in_in_flight_attempt_id
                <> last_attempt_id)
        AND         (sign_in_in_flight_attempt_id IS NULL
            OR last_terminal_challenge_id IS NULL
            OR sign_in_in_flight_attempt_id
                <> last_terminal_challenge_id)
        AND         (sign_in_in_flight_attempt_id IS NULL
            OR last_attempt_challenge_id IS NULL
            OR sign_in_in_flight_attempt_id
                <> last_attempt_challenge_id)
        AND         (sign_in_challenge_id IS NULL
            OR last_attempt_challenge_id IS NULL
            OR sign_in_challenge_id
                <> last_attempt_challenge_id
            OR (
                last_attempt_outcome = 'failed'
                AND sign_in_failed_attempts > 0
            ))
        AND         (account_creation_in_flight_attempt_id IS NULL
            OR account_creation_challenge_id IS NULL
            OR account_creation_in_flight_attempt_id
                <> account_creation_challenge_id)
        AND         (account_creation_challenge_id IS NULL
            OR last_terminal_challenge_id IS NULL
            OR account_creation_challenge_id
                <> last_terminal_challenge_id)
        AND         (account_creation_challenge_id IS NULL
            OR last_attempt_id IS NULL
            OR account_creation_challenge_id <> last_attempt_id)
        AND         (account_creation_in_flight_attempt_id IS NULL
            OR last_attempt_id IS NULL
            OR account_creation_in_flight_attempt_id
                <> last_attempt_id)
        AND         (account_creation_in_flight_attempt_id IS NULL
            OR last_terminal_challenge_id IS NULL
            OR account_creation_in_flight_attempt_id
                <> last_terminal_challenge_id)
        AND         (account_creation_in_flight_attempt_id IS NULL
            OR last_attempt_challenge_id IS NULL
            OR account_creation_in_flight_attempt_id
                <> last_attempt_challenge_id)
        AND         (account_creation_challenge_id IS NULL
            OR last_attempt_challenge_id IS NULL
            OR account_creation_challenge_id
                <> last_attempt_challenge_id
            OR (
                last_attempt_outcome = 'failed'
                AND account_creation_failed_attempts > 0
            ))
        AND         (old_email_for_change_in_flight_attempt_id IS NULL
            OR old_email_for_change_challenge_id IS NULL
            OR old_email_for_change_in_flight_attempt_id
                <> old_email_for_change_challenge_id)
        AND         (old_email_for_change_challenge_id IS NULL
            OR last_terminal_challenge_id IS NULL
            OR old_email_for_change_challenge_id
                <> last_terminal_challenge_id)
        AND         (old_email_for_change_challenge_id IS NULL
            OR last_attempt_id IS NULL
            OR old_email_for_change_challenge_id <> last_attempt_id)
        AND         (old_email_for_change_in_flight_attempt_id IS NULL
            OR last_attempt_id IS NULL
            OR old_email_for_change_in_flight_attempt_id
                <> last_attempt_id)
        AND         (old_email_for_change_in_flight_attempt_id IS NULL
            OR last_terminal_challenge_id IS NULL
            OR old_email_for_change_in_flight_attempt_id
                <> last_terminal_challenge_id)
        AND         (old_email_for_change_in_flight_attempt_id IS NULL
            OR last_attempt_challenge_id IS NULL
            OR old_email_for_change_in_flight_attempt_id
                <> last_attempt_challenge_id)
        AND         (old_email_for_change_challenge_id IS NULL
            OR last_attempt_challenge_id IS NULL
            OR old_email_for_change_challenge_id
                <> last_attempt_challenge_id
            OR (
                last_attempt_outcome = 'failed'
                AND old_email_for_change_failed_attempts > 0
            ))
        AND         (new_email_for_change_in_flight_attempt_id IS NULL
            OR new_email_for_change_challenge_id IS NULL
            OR new_email_for_change_in_flight_attempt_id
                <> new_email_for_change_challenge_id)
        AND         (new_email_for_change_challenge_id IS NULL
            OR last_terminal_challenge_id IS NULL
            OR new_email_for_change_challenge_id
                <> last_terminal_challenge_id)
        AND         (new_email_for_change_challenge_id IS NULL
            OR last_attempt_id IS NULL
            OR new_email_for_change_challenge_id <> last_attempt_id)
        AND         (new_email_for_change_in_flight_attempt_id IS NULL
            OR last_attempt_id IS NULL
            OR new_email_for_change_in_flight_attempt_id
                <> last_attempt_id)
        AND         (new_email_for_change_in_flight_attempt_id IS NULL
            OR last_terminal_challenge_id IS NULL
            OR new_email_for_change_in_flight_attempt_id
                <> last_terminal_challenge_id)
        AND         (new_email_for_change_in_flight_attempt_id IS NULL
            OR last_attempt_challenge_id IS NULL
            OR new_email_for_change_in_flight_attempt_id
                <> last_attempt_challenge_id)
        AND         (new_email_for_change_challenge_id IS NULL
            OR last_attempt_challenge_id IS NULL
            OR new_email_for_change_challenge_id
                <> last_attempt_challenge_id
            OR (
                last_attempt_outcome = 'failed'
                AND new_email_for_change_failed_attempts > 0
            ))
        AND         (defensive_old_email_in_flight_attempt_id IS NULL
            OR defensive_old_email_challenge_id IS NULL
            OR defensive_old_email_in_flight_attempt_id
                <> defensive_old_email_challenge_id)
        AND         (defensive_old_email_challenge_id IS NULL
            OR last_terminal_challenge_id IS NULL
            OR defensive_old_email_challenge_id
                <> last_terminal_challenge_id)
        AND         (defensive_old_email_challenge_id IS NULL
            OR last_attempt_id IS NULL
            OR defensive_old_email_challenge_id <> last_attempt_id)
        AND         (defensive_old_email_in_flight_attempt_id IS NULL
            OR last_attempt_id IS NULL
            OR defensive_old_email_in_flight_attempt_id
                <> last_attempt_id)
        AND         (defensive_old_email_in_flight_attempt_id IS NULL
            OR last_terminal_challenge_id IS NULL
            OR defensive_old_email_in_flight_attempt_id
                <> last_terminal_challenge_id)
        AND         (defensive_old_email_in_flight_attempt_id IS NULL
            OR last_attempt_challenge_id IS NULL
            OR defensive_old_email_in_flight_attempt_id
                <> last_attempt_challenge_id)
        AND         (defensive_old_email_challenge_id IS NULL
            OR last_attempt_challenge_id IS NULL
            OR defensive_old_email_challenge_id
                <> last_attempt_challenge_id
            OR (
                last_attempt_outcome = 'failed'
                AND defensive_old_email_failed_attempts > 0
            ))
        AND         (last_attempt_id IS NULL
            OR last_attempt_challenge_id IS NULL
            OR last_attempt_id
                <> last_attempt_challenge_id)
        AND         (last_terminal_challenge_id IS NULL
            OR last_attempt_id IS NULL
            OR last_terminal_challenge_id
                <> last_attempt_id)
        ) IS TRUE)
    ),
    CONSTRAINT ck_account_otp_defences_mutation CHECK (
        ((
            (
                last_mutation_kind IS NULL
                AND last_mutation_id IS NULL
                AND generation = 1
                AND suppressed_burns = 0
                AND sign_in_challenge_id IS NULL
                AND sign_in_email_identity_id IS NULL
                AND sign_in_issued_at IS NULL
                AND sign_in_expires_at IS NULL
                AND sign_in_failed_attempts IS NULL
                AND sign_in_in_flight_attempt_id IS NULL
                AND sign_in_in_flight_begun_at IS NULL
                AND account_creation_challenge_id IS NULL
                AND account_creation_email_identity_id IS NULL
                AND account_creation_issued_at IS NULL
                AND account_creation_expires_at IS NULL
                AND account_creation_failed_attempts IS NULL
                AND account_creation_in_flight_attempt_id IS NULL
                AND account_creation_in_flight_begun_at IS NULL
                AND old_email_for_change_challenge_id IS NULL
                AND old_email_for_change_email_identity_id IS NULL
                AND old_email_for_change_issued_at IS NULL
                AND old_email_for_change_expires_at IS NULL
                AND old_email_for_change_failed_attempts IS NULL
                AND old_email_for_change_in_flight_attempt_id IS NULL
                AND old_email_for_change_in_flight_begun_at IS NULL
                AND new_email_for_change_challenge_id IS NULL
                AND new_email_for_change_email_identity_id IS NULL
                AND new_email_for_change_issued_at IS NULL
                AND new_email_for_change_expires_at IS NULL
                AND new_email_for_change_failed_attempts IS NULL
                AND new_email_for_change_in_flight_attempt_id IS NULL
                AND new_email_for_change_in_flight_begun_at IS NULL
                AND defensive_old_email_challenge_id IS NULL
                AND defensive_old_email_email_identity_id IS NULL
                AND defensive_old_email_issued_at IS NULL
                AND defensive_old_email_expires_at IS NULL
                AND defensive_old_email_failed_attempts IS NULL
                AND defensive_old_email_in_flight_attempt_id IS NULL
                AND defensive_old_email_in_flight_begun_at IS NULL
                AND issue_1_purpose IS NULL
                AND issue_1_email_identity_id IS NULL
                AND issue_1_issued_at IS NULL
                AND issue_2_purpose IS NULL
                AND issue_2_email_identity_id IS NULL
                AND issue_2_issued_at IS NULL
                AND issue_3_purpose IS NULL
                AND issue_3_email_identity_id IS NULL
                AND issue_3_issued_at IS NULL
                AND issue_4_purpose IS NULL
                AND issue_4_email_identity_id IS NULL
                AND issue_4_issued_at IS NULL
                AND issue_5_purpose IS NULL
                AND issue_5_email_identity_id IS NULL
                AND issue_5_issued_at IS NULL
                AND last_terminal_challenge_id IS NULL
                AND last_attempt_id IS NULL
                AND last_attempt_challenge_id IS NULL
                AND last_attempt_outcome IS NULL
                AND last_burn_witness_at IS NULL
            )
            OR (
                last_mutation_kind = 'challenge_issued'
                AND generation > 1
                AND last_mutation_id IS NOT NULL
                AND (
                    (sign_in_challenge_id = last_mutation_id
                        AND sign_in_issued_at = last_event_at
                        AND sign_in_failed_attempts = 0
                        AND sign_in_in_flight_attempt_id IS NULL)
                    OR (account_creation_challenge_id = last_mutation_id
                        AND account_creation_issued_at = last_event_at
                        AND account_creation_failed_attempts = 0
                        AND account_creation_in_flight_attempt_id IS NULL)
                    OR (old_email_for_change_challenge_id = last_mutation_id
                        AND old_email_for_change_issued_at = last_event_at
                        AND old_email_for_change_failed_attempts = 0
                        AND old_email_for_change_in_flight_attempt_id IS NULL)
                    OR (new_email_for_change_challenge_id = last_mutation_id
                        AND new_email_for_change_issued_at = last_event_at
                        AND new_email_for_change_failed_attempts = 0
                        AND new_email_for_change_in_flight_attempt_id IS NULL)
                    OR (defensive_old_email_challenge_id = last_mutation_id
                        AND defensive_old_email_issued_at = last_event_at
                        AND defensive_old_email_failed_attempts = 0
                        AND defensive_old_email_in_flight_attempt_id IS NULL)
                )
            )
            OR (
                last_mutation_kind = 'verification_begun'
                AND generation > 1
                AND last_mutation_id IS NOT NULL
                AND (
                    (sign_in_in_flight_attempt_id = last_mutation_id
                        AND sign_in_in_flight_begun_at
                            = last_event_at)
                    OR (account_creation_in_flight_attempt_id = last_mutation_id
                        AND account_creation_in_flight_begun_at
                            = last_event_at)
                    OR (old_email_for_change_in_flight_attempt_id = last_mutation_id
                        AND old_email_for_change_in_flight_begun_at
                            = last_event_at)
                    OR (new_email_for_change_in_flight_attempt_id = last_mutation_id
                        AND new_email_for_change_in_flight_begun_at
                            = last_event_at)
                    OR (defensive_old_email_in_flight_attempt_id = last_mutation_id
                        AND defensive_old_email_in_flight_begun_at
                            = last_event_at)
                )
            )
            OR (
                last_mutation_kind = 'outcome_verified'
                AND generation > 1
                AND last_mutation_id = last_attempt_id
                AND last_attempt_outcome = 'verified'
                AND last_terminal_challenge_id
                    = last_attempt_challenge_id
            )
            OR (
                last_mutation_kind = 'outcome_failed'
                AND generation > 1
                AND last_mutation_id = last_attempt_id
                AND last_attempt_outcome = 'failed'
                AND (
                    last_terminal_challenge_id
                        = last_attempt_challenge_id
                    OR sign_in_challenge_id = last_attempt_challenge_id
                        OR account_creation_challenge_id = last_attempt_challenge_id
                        OR old_email_for_change_challenge_id = last_attempt_challenge_id
                        OR new_email_for_change_challenge_id = last_attempt_challenge_id
                        OR defensive_old_email_challenge_id = last_attempt_challenge_id
                )
            )
            OR (
                last_mutation_kind = 'time_observed'
                AND generation > 1
                AND last_mutation_id IS NULL
            )
        ) IS TRUE)
    ),
    CONSTRAINT ck_account_otp_defences_floor CHECK (
        ((
            generation >= 1 + 6 * (CASE WHEN last_burn_witness_at IS NOT NULL
                    THEN suppressed_burns + 1
                    ELSE 0 END)
                + (CASE WHEN sign_in_challenge_id IS NOT NULL
                    THEN 1 + sign_in_failed_attempts
                        + (CASE WHEN
                            sign_in_in_flight_attempt_id
                                IS NOT NULL
                            THEN 1 ELSE 0 END)
                    ELSE 0 END)
                + (CASE WHEN account_creation_challenge_id IS NOT NULL
                    THEN 1 + account_creation_failed_attempts
                        + (CASE WHEN
                            account_creation_in_flight_attempt_id
                                IS NOT NULL
                            THEN 1 ELSE 0 END)
                    ELSE 0 END)
                + (CASE WHEN old_email_for_change_challenge_id IS NOT NULL
                    THEN 1 + old_email_for_change_failed_attempts
                        + (CASE WHEN
                            old_email_for_change_in_flight_attempt_id
                                IS NOT NULL
                            THEN 1 ELSE 0 END)
                    ELSE 0 END)
                + (CASE WHEN new_email_for_change_challenge_id IS NOT NULL
                    THEN 1 + new_email_for_change_failed_attempts
                        + (CASE WHEN
                            new_email_for_change_in_flight_attempt_id
                                IS NOT NULL
                            THEN 1 ELSE 0 END)
                    ELSE 0 END)
                + (CASE WHEN defensive_old_email_challenge_id IS NOT NULL
                    THEN 1 + defensive_old_email_failed_attempts
                        + (CASE WHEN
                            defensive_old_email_in_flight_attempt_id
                                IS NOT NULL
                            THEN 1 ELSE 0 END)
                    ELSE 0 END)
                + (CASE WHEN (
                    (CASE WHEN last_burn_witness_at IS NOT NULL
                    THEN suppressed_burns + 1
                    ELSE 0 END) > 0
                    OR (sign_in_challenge_id IS NOT NULL
                        AND sign_in_failed_attempts > 0) OR (account_creation_challenge_id IS NOT NULL
                        AND account_creation_failed_attempts > 0) OR (old_email_for_change_challenge_id IS NOT NULL
                        AND old_email_for_change_failed_attempts > 0) OR (new_email_for_change_challenge_id IS NOT NULL
                        AND new_email_for_change_failed_attempts > 0) OR (defensive_old_email_challenge_id IS NOT NULL
                        AND defensive_old_email_failed_attempts > 0)
                )
                AND (sign_in_challenge_id IS NULL
                        OR (
                            sign_in_failed_attempts > 0
                            AND sign_in_in_flight_attempt_id
                                IS NULL
                        )) AND (account_creation_challenge_id IS NULL
                        OR (
                            account_creation_failed_attempts > 0
                            AND account_creation_in_flight_attempt_id
                                IS NULL
                        )) AND (old_email_for_change_challenge_id IS NULL
                        OR (
                            old_email_for_change_failed_attempts > 0
                            AND old_email_for_change_in_flight_attempt_id
                                IS NULL
                        )) AND (new_email_for_change_challenge_id IS NULL
                        OR (
                            new_email_for_change_failed_attempts > 0
                            AND new_email_for_change_in_flight_attempt_id
                                IS NULL
                        )) AND (defensive_old_email_challenge_id IS NULL
                        OR (
                            defensive_old_email_failed_attempts > 0
                            AND defensive_old_email_in_flight_attempt_id
                                IS NULL
                        ))
                THEN 1 ELSE 0 END)
        ) IS TRUE)
    )
);

-- ---------------------------------------------------------------------
-- account_otp_defence_refs: one append-only row per issued
-- challenge and per admitted verification attempt, the
-- permanent deduplication namespace of the aggregate. The
-- primary key (account_id, identifier) is the single raw
-- identifier namespace across both kinds, so an A-B-A replay of
-- an older challenge or attempt identifier, including one
-- replayed across the two kinds, collides forever and the
-- caller classifies it against the stored row exact without
-- writing. A challenge reference carries its closed purpose,
-- the opaque email identity it was issued to, the generation
-- its issue produced and its issued instant, and no challenge
-- axis of its own; an attempt reference carries its closed
-- purpose, the email identity of its challenge, the challenge
-- identifier it was admitted on, the generation its admission
-- produced and its begun instant. Rows are never updated,
-- deleted or purged: the namespace is permanent.
-- ---------------------------------------------------------------------
CREATE TABLE app.account_otp_defence_refs (
    account_id uuid NOT NULL,
    identifier uuid NOT NULL,
    identifier_kind text NOT NULL,
    purpose text NOT NULL,
    email_identity_id uuid NOT NULL,
    challenge_id uuid,
    recorded_at timestamptz NOT NULL,
    resulting_generation bigint NOT NULL,
    CONSTRAINT pk_account_otp_defence_refs
        PRIMARY KEY (account_id, identifier),
    CONSTRAINT fk_account_otp_defence_refs_head
        FOREIGN KEY (account_id)
        REFERENCES app.account_otp_defences (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT ck_account_otp_defence_refs_ids_not_nil CHECK (
        account_id
            <> '00000000-0000-0000-0000-000000000000'::uuid
        AND identifier
            <> '00000000-0000-0000-0000-000000000000'::uuid
        AND email_identity_id
            <> '00000000-0000-0000-0000-000000000000'::uuid
        AND challenge_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
    ),
    CONSTRAINT ck_account_otp_defence_refs_kind CHECK (
        identifier_kind IN ('challenge', 'attempt')
    ),
    CONSTRAINT ck_account_otp_defence_refs_purpose CHECK (
        purpose IN (
            'sign_in', 'account_creation', 'old_email_for_change',
            'new_email_for_change', 'defensive_old_email'
        )
    ),
    CONSTRAINT ck_account_otp_defence_refs_generation CHECK (
        resulting_generation BETWEEN 2 AND 1000000000
    ),
    CONSTRAINT ck_account_otp_defence_refs_whole_seconds CHECK (
        EXTRACT(EPOCH FROM recorded_at)
            = FLOOR(EXTRACT(EPOCH FROM recorded_at))
    ),
    -- The challenge axis belongs to attempt references only,
    -- and an attempt never names itself as its challenge.
    CONSTRAINT ck_account_otp_defence_refs_matrix CHECK (
        ((
            (
                identifier_kind = 'challenge'
                AND challenge_id IS NULL
            )
            OR (
                identifier_kind = 'attempt'
                AND challenge_id IS NOT NULL
                AND challenge_id <> identifier
            )
        ) IS TRUE)
    )
);

-- ---------------------------------------------------------------------
-- Guards. Every guard rejection is the one generic
-- app.guard_fail of slice 0001: no detail, no identifier, no
-- distinction between a stale generation, a forbidden
-- transition and a missing reference row. Unique, foreign-key
-- and CHECK violations are distinct PostgreSQL errors, not
-- that generic guard error: the caller maps them to a generic
-- outward code and redacts constraint names, SQLSTATE, detail
-- and identifiers from API responses and logs.
-- Supplied instants are bounded against the database clock at
-- exactly two points: the event instant at genesis and the
-- event instant of every head update, each no more than 60
-- seconds ahead of, or 300 seconds behind, the database clock,
-- so a caller cannot future-date or backdate a genesis or a
-- transition; the database clock is the time truth. The one
-- exception is a time_observed update that keeps the last
-- event instant, exempt from the lower bound only: a caller
-- clock going backwards observes at the known last event, which may
-- sit far behind the database clock, and its fail-closed
-- mutation must still record. A transaction that waits longer
-- than the window must fail and retry with a fresh instant;
-- the no-write outcomes never write, so they are unaffected.
-- Write protocol inside one bundle transaction: ledger heads
-- and entries are distinct steps. The heads of the prior
-- layers that the bundle touches are locked and written in
-- layer order before the layer 5 source aggregates; within
-- layer 5 every account lock head comes first (several
-- accounts in ascending account_id order, each head
-- immediately followed by its operation and history rows),
-- then every recovery key attempts head (several accounts in
-- ascending account_id order, each head immediately followed
-- by its reference row), and only then every OTP defence head
-- (several accounts in ascending account_id order, each head
-- immediately followed by its reference row) -- the three head
-- phases are never interleaved per account -- then the email
-- change rows, the cloud connection rows in ascending
-- identifier order, the space row and the remaining layer 5
-- aggregates in their established order; audit entries, outbox
-- entries and operation-ledger entries are written only after
-- layer 5, never locking a ledger head for the first time at
-- that step. The OTP defence head sits directly after the
-- recovery key attempts head because an account lock decides
-- the restriction the rest of the bundle reads, a recovery
-- presentation is judged against it, and an OTP challenge or
-- admission is judged against both, while the email change,
-- cloud and space transitions behind it may consume a verified
-- OTP assertion the same bundle records: a bundle that locked
-- an email change or a space first and the OTP head second
-- would invert against a presentation bundle locking its head
-- first and its consuming rows second, and the two would
-- deadlock; several accounts in one bundle take ascending
-- account_id order for the same reason. The guards rely on
-- that order only for their own rows: the head guard reads
-- only the accounts row presence at genesis, the reference
-- guard reads only its own head row under a share lock, and no
-- guard reads account state, lock state, recovery state or any
-- code material, which stays the caller's side. Several
-- transitions in one transaction repeat the CAS step in effect
-- order, each with its reference row directly after its head
-- update. The primary keys are final under concurrency; no
-- upsert anywhere, and a unique conflict is a distinct
-- PostgreSQL error, not the generic guard error: the caller
-- rolls back, maps it to a generic outward code with
-- constraint detail redacted, and reclassifies in a fresh
-- transaction against the stored reference row.
-- ---------------------------------------------------------------------

CREATE FUNCTION app.guard_account_otp_defences()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    account_found uuid;
    t_epoch numeric;
    st_challenge uuid[];
    st_identity uuid[];
    st_issued timestamptz[];
    st_expires timestamptz[];
    st_failed bigint[];
    st_in_flight uuid[];
    st_begun timestamptz[];
    issue_purpose bigint[];
    issue_identity uuid[];
    issue_issued timestamptz[];
    issue_count bigint;
    st_terminal uuid;
    st_last_attempt uuid;
    st_last_challenge uuid;
    st_last_outcome text;
    st_witness timestamptz;
    st_suppressed bigint;
    burn_present boolean[];
    observed_mutated boolean;
    branch_ok boolean;
    branch_purpose bigint;
    branch_identity uuid;
    conflict_before boolean;
    conflict_after boolean;
    swap_purpose bigint;
    swap_identity uuid;
    swap_issued timestamptz;
    exact_ok boolean;
BEGIN
    IF TG_OP = 'DELETE' THEN
        PERFORM app.guard_fail();
    ELSIF TG_OP = 'INSERT' THEN
        -- Lazy genesis only: generation 1, every slot, issue,
        -- terminal, last attempt, witness and last mutation
        -- axis null, suppressed burns zero and the event
        -- instant inside the database clock window. The
        -- accounts row is read under a share lock and only its
        -- presence is demanded: no created instant equality, no
        -- account creation bundle and no operation ledger
        -- entry, so an account that predates this slice gains
        -- its aggregate at its first presentation, and the
        -- account_creation purpose gains no pre-account
        -- aggregate. This guard alone does not prove the
        -- authority to create the aggregate: that is the
        -- caller's side, and genesis demands no reference row.
        SELECT account_id INTO account_found
        FROM app.accounts
        WHERE account_id = NEW.account_id
        FOR SHARE;
        IF account_found IS NULL
            OR NEW.generation <> 1
            OR NEW.suppressed_burns <> 0
            OR num_nonnulls(
                NEW.sign_in_challenge_id,
                NEW.sign_in_email_identity_id,
                NEW.sign_in_issued_at,
                NEW.sign_in_expires_at,
                NEW.sign_in_failed_attempts,
                NEW.sign_in_in_flight_attempt_id,
                NEW.sign_in_in_flight_begun_at,
                NEW.account_creation_challenge_id,
                NEW.account_creation_email_identity_id,
                NEW.account_creation_issued_at,
                NEW.account_creation_expires_at,
                NEW.account_creation_failed_attempts,
                NEW.account_creation_in_flight_attempt_id,
                NEW.account_creation_in_flight_begun_at,
                NEW.old_email_for_change_challenge_id,
                NEW.old_email_for_change_email_identity_id,
                NEW.old_email_for_change_issued_at,
                NEW.old_email_for_change_expires_at,
                NEW.old_email_for_change_failed_attempts,
                NEW.old_email_for_change_in_flight_attempt_id,
                NEW.old_email_for_change_in_flight_begun_at,
                NEW.new_email_for_change_challenge_id,
                NEW.new_email_for_change_email_identity_id,
                NEW.new_email_for_change_issued_at,
                NEW.new_email_for_change_expires_at,
                NEW.new_email_for_change_failed_attempts,
                NEW.new_email_for_change_in_flight_attempt_id,
                NEW.new_email_for_change_in_flight_begun_at,
                NEW.defensive_old_email_challenge_id,
                NEW.defensive_old_email_email_identity_id,
                NEW.defensive_old_email_issued_at,
                NEW.defensive_old_email_expires_at,
                NEW.defensive_old_email_failed_attempts,
                NEW.defensive_old_email_in_flight_attempt_id,
                NEW.defensive_old_email_in_flight_begun_at,
                NEW.issue_1_purpose,
                NEW.issue_1_email_identity_id,
                NEW.issue_1_issued_at,
                NEW.issue_2_purpose,
                NEW.issue_2_email_identity_id,
                NEW.issue_2_issued_at,
                NEW.issue_3_purpose,
                NEW.issue_3_email_identity_id,
                NEW.issue_3_issued_at,
                NEW.issue_4_purpose,
                NEW.issue_4_email_identity_id,
                NEW.issue_4_issued_at,
                NEW.issue_5_purpose,
                NEW.issue_5_email_identity_id,
                NEW.issue_5_issued_at,
                NEW.last_terminal_challenge_id,
                NEW.last_attempt_id,
                NEW.last_attempt_challenge_id,
                NEW.last_attempt_outcome,
                NEW.last_burn_witness_at,
                NEW.last_mutation_kind,
                NEW.last_mutation_id
            ) <> 0
            OR NEW.last_event_at
                > clock_timestamp() + interval '60 seconds'
            OR NEW.last_event_at
                < clock_timestamp() - interval '300 seconds'
        THEN
            PERFORM app.guard_fail();
        END IF;
    ELSE
        -- CAS step common to every transition: the generation
        -- advances exactly one step, the account is immutable,
        -- and the event instant never moves backwards and stays
        -- inside the database clock window, keeping the same
        -- instant as the previous event allowed on every
        -- transition, as in the domain monotonic clock. A
        -- time_observed update that keeps the last event
        -- instant is exempt from the window lower bound only,
        -- so a caller clock going backwards observed at the known last
        -- event records its fail-closed mutation even far
        -- behind the database clock. A no-write exact retry or
        -- rejected call that does not mutate never reaches this
        -- update, so a replayed write fails on the generation
        -- or the transition below.
        IF NEW.generation <> OLD.generation + 1
            OR NEW.account_id <> OLD.account_id
            OR NEW.last_event_at < OLD.last_event_at
            OR NEW.last_event_at
                > clock_timestamp() + interval '60 seconds'
            OR (
                NEW.last_event_at
                    < clock_timestamp() - interval '300 seconds'
                AND NOT (
                    NEW.last_mutation_kind = 'time_observed'
                    AND NEW.last_event_at = OLD.last_event_at
                )
            )
        THEN
            PERFORM app.guard_fail();
        END IF;
        -- The expected state starts as the old row, flattened
        -- into purpose-ordered slot axes and issue axes, and is
        -- then carried through exactly one domain call at the
        -- new event instant: time observation in purpose order
        -- first, then the branch the last mutation kind names,
        -- then the burn witness window over every burn of the
        -- call in purpose order. The new row must match the
        -- expected state on every axis exact, so no axis can
        -- move outside the one merged transition.
        t_epoch := EXTRACT(EPOCH FROM NEW.last_event_at);
        st_challenge := ARRAY[OLD.sign_in_challenge_id, OLD.account_creation_challenge_id, OLD.old_email_for_change_challenge_id, OLD.new_email_for_change_challenge_id, OLD.defensive_old_email_challenge_id];
        st_identity := ARRAY[OLD.sign_in_email_identity_id, OLD.account_creation_email_identity_id, OLD.old_email_for_change_email_identity_id, OLD.new_email_for_change_email_identity_id, OLD.defensive_old_email_email_identity_id];
        st_issued := ARRAY[OLD.sign_in_issued_at, OLD.account_creation_issued_at, OLD.old_email_for_change_issued_at, OLD.new_email_for_change_issued_at, OLD.defensive_old_email_issued_at];
        st_expires := ARRAY[OLD.sign_in_expires_at, OLD.account_creation_expires_at, OLD.old_email_for_change_expires_at, OLD.new_email_for_change_expires_at, OLD.defensive_old_email_expires_at];
        st_failed := ARRAY[OLD.sign_in_failed_attempts, OLD.account_creation_failed_attempts, OLD.old_email_for_change_failed_attempts, OLD.new_email_for_change_failed_attempts, OLD.defensive_old_email_failed_attempts];
        st_in_flight := ARRAY[OLD.sign_in_in_flight_attempt_id, OLD.account_creation_in_flight_attempt_id, OLD.old_email_for_change_in_flight_attempt_id, OLD.new_email_for_change_in_flight_attempt_id, OLD.defensive_old_email_in_flight_attempt_id];
        st_begun := ARRAY[OLD.sign_in_in_flight_begun_at, OLD.account_creation_in_flight_begun_at, OLD.old_email_for_change_in_flight_begun_at, OLD.new_email_for_change_in_flight_begun_at, OLD.defensive_old_email_in_flight_begun_at];
        issue_purpose := ARRAY[(CASE OLD.issue_1_purpose WHEN 'sign_in' THEN 1 WHEN 'account_creation' THEN 2 WHEN 'old_email_for_change' THEN 3 WHEN 'new_email_for_change' THEN 4 WHEN 'defensive_old_email' THEN 5 END), (CASE OLD.issue_2_purpose WHEN 'sign_in' THEN 1 WHEN 'account_creation' THEN 2 WHEN 'old_email_for_change' THEN 3 WHEN 'new_email_for_change' THEN 4 WHEN 'defensive_old_email' THEN 5 END), (CASE OLD.issue_3_purpose WHEN 'sign_in' THEN 1 WHEN 'account_creation' THEN 2 WHEN 'old_email_for_change' THEN 3 WHEN 'new_email_for_change' THEN 4 WHEN 'defensive_old_email' THEN 5 END), (CASE OLD.issue_4_purpose WHEN 'sign_in' THEN 1 WHEN 'account_creation' THEN 2 WHEN 'old_email_for_change' THEN 3 WHEN 'new_email_for_change' THEN 4 WHEN 'defensive_old_email' THEN 5 END), (CASE OLD.issue_5_purpose WHEN 'sign_in' THEN 1 WHEN 'account_creation' THEN 2 WHEN 'old_email_for_change' THEN 3 WHEN 'new_email_for_change' THEN 4 WHEN 'defensive_old_email' THEN 5 END)];
        issue_identity := ARRAY[OLD.issue_1_email_identity_id, OLD.issue_2_email_identity_id, OLD.issue_3_email_identity_id, OLD.issue_4_email_identity_id, OLD.issue_5_email_identity_id];
        issue_issued := ARRAY[OLD.issue_1_issued_at, OLD.issue_2_issued_at, OLD.issue_3_issued_at, OLD.issue_4_issued_at, OLD.issue_5_issued_at];
        issue_count := (CASE WHEN OLD.issue_1_purpose IS NOT NULL THEN 1 ELSE 0 END) + (CASE WHEN OLD.issue_2_purpose IS NOT NULL THEN 1 ELSE 0 END) + (CASE WHEN OLD.issue_3_purpose IS NOT NULL THEN 1 ELSE 0 END) + (CASE WHEN OLD.issue_4_purpose IS NOT NULL THEN 1 ELSE 0 END) + (CASE WHEN OLD.issue_5_purpose IS NOT NULL THEN 1 ELSE 0 END);
        st_terminal := OLD.last_terminal_challenge_id;
        st_last_attempt := OLD.last_attempt_id;
        st_last_challenge := OLD.last_attempt_challenge_id;
        st_last_outcome := OLD.last_attempt_outcome;
        st_witness := OLD.last_burn_witness_at;
        st_suppressed := OLD.suppressed_burns;
        burn_present := ARRAY[FALSE, FALSE, FALSE, FALSE, FALSE];
        observed_mutated := FALSE;
        branch_ok := FALSE;
        branch_purpose := NULL;
        branch_identity := NULL;
        -- Time observation, purpose order: a stale admission
        -- (at or after the challenge expiry, or thirty seconds
        -- after it began, the admission expiry the earlier of
        -- the two) counts exactly one failure fail-closed,
        -- overwriting the last attempt axis, and burns the
        -- challenge at the fifth failure into the terminal
        -- axis; an expired challenge is removed into the
        -- terminal axis. Repeated observation never counts a
        -- failure twice, because the in-flight axes are gone.
        -- Observe the sign_in slot.
        IF st_challenge[1] IS NOT NULL THEN
            IF st_in_flight[1] IS NOT NULL
                AND (
                    t_epoch >= EXTRACT(EPOCH FROM
                        st_expires[1])
                    OR t_epoch - EXTRACT(EPOCH FROM
                        st_begun[1]) >= 30
                ) THEN
                observed_mutated := TRUE;
                st_last_attempt := st_in_flight[1];
                st_last_challenge := st_challenge[1];
                st_last_outcome := 'failed';
                st_in_flight[1] := NULL::uuid;
                st_begun[1] := NULL::timestamptz;
                st_failed[1] := st_failed[1] + 1;
                IF st_failed[1] >= 5 THEN
                    st_terminal := st_challenge[1];
                    burn_present[1] := TRUE;
                    st_challenge[1] := NULL::uuid;
                    st_identity[1] := NULL::uuid;
                    st_issued[1] := NULL::timestamptz;
                    st_expires[1] := NULL::timestamptz;
                    st_failed[1] := NULL::bigint;
                ELSIF t_epoch >= EXTRACT(EPOCH FROM
                        st_expires[1]) THEN
                    st_terminal := st_challenge[1];
                    st_challenge[1] := NULL::uuid;
                    st_identity[1] := NULL::uuid;
                    st_issued[1] := NULL::timestamptz;
                    st_expires[1] := NULL::timestamptz;
                    st_failed[1] := NULL::bigint;
                END IF;
            ELSIF t_epoch >= EXTRACT(EPOCH FROM
                    st_expires[1]) THEN
                observed_mutated := TRUE;
                st_terminal := st_challenge[1];
                st_challenge[1] := NULL::uuid;
                st_identity[1] := NULL::uuid;
                st_issued[1] := NULL::timestamptz;
                st_expires[1] := NULL::timestamptz;
                st_failed[1] := NULL::bigint;
            END IF;
        END IF;
        -- Observe the account_creation slot.
        IF st_challenge[2] IS NOT NULL THEN
            IF st_in_flight[2] IS NOT NULL
                AND (
                    t_epoch >= EXTRACT(EPOCH FROM
                        st_expires[2])
                    OR t_epoch - EXTRACT(EPOCH FROM
                        st_begun[2]) >= 30
                ) THEN
                observed_mutated := TRUE;
                st_last_attempt := st_in_flight[2];
                st_last_challenge := st_challenge[2];
                st_last_outcome := 'failed';
                st_in_flight[2] := NULL::uuid;
                st_begun[2] := NULL::timestamptz;
                st_failed[2] := st_failed[2] + 1;
                IF st_failed[2] >= 5 THEN
                    st_terminal := st_challenge[2];
                    burn_present[2] := TRUE;
                    st_challenge[2] := NULL::uuid;
                    st_identity[2] := NULL::uuid;
                    st_issued[2] := NULL::timestamptz;
                    st_expires[2] := NULL::timestamptz;
                    st_failed[2] := NULL::bigint;
                ELSIF t_epoch >= EXTRACT(EPOCH FROM
                        st_expires[2]) THEN
                    st_terminal := st_challenge[2];
                    st_challenge[2] := NULL::uuid;
                    st_identity[2] := NULL::uuid;
                    st_issued[2] := NULL::timestamptz;
                    st_expires[2] := NULL::timestamptz;
                    st_failed[2] := NULL::bigint;
                END IF;
            ELSIF t_epoch >= EXTRACT(EPOCH FROM
                    st_expires[2]) THEN
                observed_mutated := TRUE;
                st_terminal := st_challenge[2];
                st_challenge[2] := NULL::uuid;
                st_identity[2] := NULL::uuid;
                st_issued[2] := NULL::timestamptz;
                st_expires[2] := NULL::timestamptz;
                st_failed[2] := NULL::bigint;
            END IF;
        END IF;
        -- Observe the old_email_for_change slot.
        IF st_challenge[3] IS NOT NULL THEN
            IF st_in_flight[3] IS NOT NULL
                AND (
                    t_epoch >= EXTRACT(EPOCH FROM
                        st_expires[3])
                    OR t_epoch - EXTRACT(EPOCH FROM
                        st_begun[3]) >= 30
                ) THEN
                observed_mutated := TRUE;
                st_last_attempt := st_in_flight[3];
                st_last_challenge := st_challenge[3];
                st_last_outcome := 'failed';
                st_in_flight[3] := NULL::uuid;
                st_begun[3] := NULL::timestamptz;
                st_failed[3] := st_failed[3] + 1;
                IF st_failed[3] >= 5 THEN
                    st_terminal := st_challenge[3];
                    burn_present[3] := TRUE;
                    st_challenge[3] := NULL::uuid;
                    st_identity[3] := NULL::uuid;
                    st_issued[3] := NULL::timestamptz;
                    st_expires[3] := NULL::timestamptz;
                    st_failed[3] := NULL::bigint;
                ELSIF t_epoch >= EXTRACT(EPOCH FROM
                        st_expires[3]) THEN
                    st_terminal := st_challenge[3];
                    st_challenge[3] := NULL::uuid;
                    st_identity[3] := NULL::uuid;
                    st_issued[3] := NULL::timestamptz;
                    st_expires[3] := NULL::timestamptz;
                    st_failed[3] := NULL::bigint;
                END IF;
            ELSIF t_epoch >= EXTRACT(EPOCH FROM
                    st_expires[3]) THEN
                observed_mutated := TRUE;
                st_terminal := st_challenge[3];
                st_challenge[3] := NULL::uuid;
                st_identity[3] := NULL::uuid;
                st_issued[3] := NULL::timestamptz;
                st_expires[3] := NULL::timestamptz;
                st_failed[3] := NULL::bigint;
            END IF;
        END IF;
        -- Observe the new_email_for_change slot.
        IF st_challenge[4] IS NOT NULL THEN
            IF st_in_flight[4] IS NOT NULL
                AND (
                    t_epoch >= EXTRACT(EPOCH FROM
                        st_expires[4])
                    OR t_epoch - EXTRACT(EPOCH FROM
                        st_begun[4]) >= 30
                ) THEN
                observed_mutated := TRUE;
                st_last_attempt := st_in_flight[4];
                st_last_challenge := st_challenge[4];
                st_last_outcome := 'failed';
                st_in_flight[4] := NULL::uuid;
                st_begun[4] := NULL::timestamptz;
                st_failed[4] := st_failed[4] + 1;
                IF st_failed[4] >= 5 THEN
                    st_terminal := st_challenge[4];
                    burn_present[4] := TRUE;
                    st_challenge[4] := NULL::uuid;
                    st_identity[4] := NULL::uuid;
                    st_issued[4] := NULL::timestamptz;
                    st_expires[4] := NULL::timestamptz;
                    st_failed[4] := NULL::bigint;
                ELSIF t_epoch >= EXTRACT(EPOCH FROM
                        st_expires[4]) THEN
                    st_terminal := st_challenge[4];
                    st_challenge[4] := NULL::uuid;
                    st_identity[4] := NULL::uuid;
                    st_issued[4] := NULL::timestamptz;
                    st_expires[4] := NULL::timestamptz;
                    st_failed[4] := NULL::bigint;
                END IF;
            ELSIF t_epoch >= EXTRACT(EPOCH FROM
                    st_expires[4]) THEN
                observed_mutated := TRUE;
                st_terminal := st_challenge[4];
                st_challenge[4] := NULL::uuid;
                st_identity[4] := NULL::uuid;
                st_issued[4] := NULL::timestamptz;
                st_expires[4] := NULL::timestamptz;
                st_failed[4] := NULL::bigint;
            END IF;
        END IF;
        -- Observe the defensive_old_email slot.
        IF st_challenge[5] IS NOT NULL THEN
            IF st_in_flight[5] IS NOT NULL
                AND (
                    t_epoch >= EXTRACT(EPOCH FROM
                        st_expires[5])
                    OR t_epoch - EXTRACT(EPOCH FROM
                        st_begun[5]) >= 30
                ) THEN
                observed_mutated := TRUE;
                st_last_attempt := st_in_flight[5];
                st_last_challenge := st_challenge[5];
                st_last_outcome := 'failed';
                st_in_flight[5] := NULL::uuid;
                st_begun[5] := NULL::timestamptz;
                st_failed[5] := st_failed[5] + 1;
                IF st_failed[5] >= 5 THEN
                    st_terminal := st_challenge[5];
                    burn_present[5] := TRUE;
                    st_challenge[5] := NULL::uuid;
                    st_identity[5] := NULL::uuid;
                    st_issued[5] := NULL::timestamptz;
                    st_expires[5] := NULL::timestamptz;
                    st_failed[5] := NULL::bigint;
                ELSIF t_epoch >= EXTRACT(EPOCH FROM
                        st_expires[5]) THEN
                    st_terminal := st_challenge[5];
                    st_challenge[5] := NULL::uuid;
                    st_identity[5] := NULL::uuid;
                    st_issued[5] := NULL::timestamptz;
                    st_expires[5] := NULL::timestamptz;
                    st_failed[5] := NULL::bigint;
                END IF;
            ELSIF t_epoch >= EXTRACT(EPOCH FROM
                    st_expires[5]) THEN
                observed_mutated := TRUE;
                st_terminal := st_challenge[5];
                st_challenge[5] := NULL::uuid;
                st_identity[5] := NULL::uuid;
                st_issued[5] := NULL::timestamptz;
                st_expires[5] := NULL::timestamptz;
                st_failed[5] := NULL::bigint;
            END IF;
        END IF;
        IF NEW.last_mutation_kind = 'time_observed' THEN
            -- Observation alone: the shape of a rejected call,
            -- an exact retry, a caller clock going backwards observed
            -- at the last event, or a time overflow rejection,
            -- each carrying only the fail-closed observation
            -- mutation of its own call. It must mutate: a
            -- no-write outcome never reaches an update.
            branch_ok := NEW.last_mutation_id IS NULL
                AND observed_mutated;
        ELSIF NEW.last_mutation_kind = 'challenge_issued' THEN
            -- Issue after observation. The purpose and email
            -- identity are read from the fresh slot the new row
            -- names; the identifier must be free on every slot
            -- axis both before observation (an active challenge
            -- of any purpose, the terminal, an in-flight
            -- attempt, the last attempt or its challenge) and
            -- after it, so observation overwriting a slot in
            -- the same call never reopens an A-B-A reuse, and an
            -- exact retry of an active challenge is a no-write
            -- outcome, never this branch. The sixty second
            -- same-purpose cooldown holds whatever the email
            -- identity, and the shared cap of five issues in
            -- the half-open hour is judged on the issue history
            -- before pruning. The old challenge of the purpose,
            -- if still active after observation, is superseded
            -- into the terminal axis; the issue history is
            -- pruned to the half-open hour, the new issue
            -- pushed, and the history kept compact sorted by
            -- issued instant, purpose order and email identity.
            branch_purpose := CASE
                    WHEN NEW.sign_in_challenge_id = NEW.last_mutation_id THEN 1
                    WHEN NEW.account_creation_challenge_id = NEW.last_mutation_id THEN 2
                    WHEN NEW.old_email_for_change_challenge_id = NEW.last_mutation_id THEN 3
                    WHEN NEW.new_email_for_change_challenge_id = NEW.last_mutation_id THEN 4
                    WHEN NEW.defensive_old_email_challenge_id = NEW.last_mutation_id THEN 5
                    ELSE NULL END;
            branch_identity := CASE branch_purpose
                    WHEN 1 THEN NEW.sign_in_email_identity_id
                    WHEN 2 THEN NEW.account_creation_email_identity_id
                    WHEN 3 THEN NEW.old_email_for_change_email_identity_id
                    WHEN 4 THEN NEW.new_email_for_change_email_identity_id
                    WHEN 5 THEN NEW.defensive_old_email_email_identity_id
                    ELSE NULL END;
            conflict_before := COALESCE(
                    OLD.sign_in_in_flight_attempt_id = NEW.last_mutation_id
                    OR OLD.account_creation_in_flight_attempt_id = NEW.last_mutation_id
                    OR OLD.old_email_for_change_in_flight_attempt_id = NEW.last_mutation_id
                    OR OLD.new_email_for_change_in_flight_attempt_id = NEW.last_mutation_id
                    OR OLD.defensive_old_email_in_flight_attempt_id = NEW.last_mutation_id
                    OR OLD.last_terminal_challenge_id = NEW.last_mutation_id
                    OR OLD.last_attempt_id = NEW.last_mutation_id
                    OR OLD.last_attempt_challenge_id = NEW.last_mutation_id,
                FALSE);
            conflict_after := COALESCE(
                    st_in_flight[1] = NEW.last_mutation_id
                    OR st_in_flight[2] = NEW.last_mutation_id
                    OR st_in_flight[3] = NEW.last_mutation_id
                    OR st_in_flight[4] = NEW.last_mutation_id
                    OR st_in_flight[5] = NEW.last_mutation_id
                    OR st_terminal = NEW.last_mutation_id
                    OR st_last_attempt = NEW.last_mutation_id
                    OR st_last_challenge = NEW.last_mutation_id,
                FALSE);
            branch_ok := branch_purpose IS NOT NULL
                AND branch_identity IS NOT NULL
                AND NOT conflict_before
                AND NOT conflict_after
                AND NOT COALESCE((
                    OLD.sign_in_challenge_id = NEW.last_mutation_id
                    OR OLD.account_creation_challenge_id = NEW.last_mutation_id
                    OR OLD.old_email_for_change_challenge_id = NEW.last_mutation_id
                    OR OLD.new_email_for_change_challenge_id = NEW.last_mutation_id
                    OR OLD.defensive_old_email_challenge_id = NEW.last_mutation_id
                ), FALSE)
                AND NOT COALESCE((
                    st_challenge[1] = NEW.last_mutation_id
                    OR st_challenge[2] = NEW.last_mutation_id
                    OR st_challenge[3] = NEW.last_mutation_id
                    OR st_challenge[4] = NEW.last_mutation_id
                    OR st_challenge[5] = NEW.last_mutation_id
                ), FALSE)
                AND NOT COALESCE((
                    (OLD.issue_1_purpose IS NOT NULL
                        AND (CASE OLD.issue_1_purpose WHEN 'sign_in' THEN 1 WHEN 'account_creation' THEN 2 WHEN 'old_email_for_change' THEN 3 WHEN 'new_email_for_change' THEN 4 WHEN 'defensive_old_email' THEN 5 END)
                            = branch_purpose
                        AND t_epoch - EXTRACT(EPOCH FROM
                            OLD.issue_1_issued_at)
                            < 60)
                    OR (OLD.issue_2_purpose IS NOT NULL
                        AND (CASE OLD.issue_2_purpose WHEN 'sign_in' THEN 1 WHEN 'account_creation' THEN 2 WHEN 'old_email_for_change' THEN 3 WHEN 'new_email_for_change' THEN 4 WHEN 'defensive_old_email' THEN 5 END)
                            = branch_purpose
                        AND t_epoch - EXTRACT(EPOCH FROM
                            OLD.issue_2_issued_at)
                            < 60)
                    OR (OLD.issue_3_purpose IS NOT NULL
                        AND (CASE OLD.issue_3_purpose WHEN 'sign_in' THEN 1 WHEN 'account_creation' THEN 2 WHEN 'old_email_for_change' THEN 3 WHEN 'new_email_for_change' THEN 4 WHEN 'defensive_old_email' THEN 5 END)
                            = branch_purpose
                        AND t_epoch - EXTRACT(EPOCH FROM
                            OLD.issue_3_issued_at)
                            < 60)
                    OR (OLD.issue_4_purpose IS NOT NULL
                        AND (CASE OLD.issue_4_purpose WHEN 'sign_in' THEN 1 WHEN 'account_creation' THEN 2 WHEN 'old_email_for_change' THEN 3 WHEN 'new_email_for_change' THEN 4 WHEN 'defensive_old_email' THEN 5 END)
                            = branch_purpose
                        AND t_epoch - EXTRACT(EPOCH FROM
                            OLD.issue_4_issued_at)
                            < 60)
                    OR (OLD.issue_5_purpose IS NOT NULL
                        AND (CASE OLD.issue_5_purpose WHEN 'sign_in' THEN 1 WHEN 'account_creation' THEN 2 WHEN 'old_email_for_change' THEN 3 WHEN 'new_email_for_change' THEN 4 WHEN 'defensive_old_email' THEN 5 END)
                            = branch_purpose
                        AND t_epoch - EXTRACT(EPOCH FROM
                            OLD.issue_5_issued_at)
                            < 60)
                ), FALSE)
                AND (
                    (CASE WHEN OLD.issue_1_purpose IS NOT NULL
                        AND t_epoch - EXTRACT(EPOCH FROM
                            OLD.issue_1_issued_at)
                            < 3600
                    THEN 1 ELSE 0 END)
                    + (CASE WHEN OLD.issue_2_purpose IS NOT NULL
                        AND t_epoch - EXTRACT(EPOCH FROM
                            OLD.issue_2_issued_at)
                            < 3600
                    THEN 1 ELSE 0 END)
                    + (CASE WHEN OLD.issue_3_purpose IS NOT NULL
                        AND t_epoch - EXTRACT(EPOCH FROM
                            OLD.issue_3_issued_at)
                            < 3600
                    THEN 1 ELSE 0 END)
                    + (CASE WHEN OLD.issue_4_purpose IS NOT NULL
                        AND t_epoch - EXTRACT(EPOCH FROM
                            OLD.issue_4_issued_at)
                            < 3600
                    THEN 1 ELSE 0 END)
                    + (CASE WHEN OLD.issue_5_purpose IS NOT NULL
                        AND t_epoch - EXTRACT(EPOCH FROM
                            OLD.issue_5_issued_at)
                            < 3600
                    THEN 1 ELSE 0 END)
                ) < 5;
            IF branch_purpose = 1
                AND st_challenge[1] IS NOT NULL THEN
                st_terminal := st_challenge[1];
            END IF;
            IF branch_purpose = 2
                AND st_challenge[2] IS NOT NULL THEN
                st_terminal := st_challenge[2];
            END IF;
            IF branch_purpose = 3
                AND st_challenge[3] IS NOT NULL THEN
                st_terminal := st_challenge[3];
            END IF;
            IF branch_purpose = 4
                AND st_challenge[4] IS NOT NULL THEN
                st_terminal := st_challenge[4];
            END IF;
            IF branch_purpose = 5
                AND st_challenge[5] IS NOT NULL THEN
                st_terminal := st_challenge[5];
            END IF;
            IF branch_purpose = 1 THEN
                st_challenge[1] := NEW.last_mutation_id;
                st_identity[1] := branch_identity;
                st_issued[1] := NEW.last_event_at;
                st_expires[1] := NEW.last_event_at
                    + interval '600 seconds';
                st_failed[1] := 0;
                st_in_flight[1] := NULL::uuid;
                st_begun[1] := NULL::timestamptz;
            END IF;
            IF branch_purpose = 2 THEN
                st_challenge[2] := NEW.last_mutation_id;
                st_identity[2] := branch_identity;
                st_issued[2] := NEW.last_event_at;
                st_expires[2] := NEW.last_event_at
                    + interval '600 seconds';
                st_failed[2] := 0;
                st_in_flight[2] := NULL::uuid;
                st_begun[2] := NULL::timestamptz;
            END IF;
            IF branch_purpose = 3 THEN
                st_challenge[3] := NEW.last_mutation_id;
                st_identity[3] := branch_identity;
                st_issued[3] := NEW.last_event_at;
                st_expires[3] := NEW.last_event_at
                    + interval '600 seconds';
                st_failed[3] := 0;
                st_in_flight[3] := NULL::uuid;
                st_begun[3] := NULL::timestamptz;
            END IF;
            IF branch_purpose = 4 THEN
                st_challenge[4] := NEW.last_mutation_id;
                st_identity[4] := branch_identity;
                st_issued[4] := NEW.last_event_at;
                st_expires[4] := NEW.last_event_at
                    + interval '600 seconds';
                st_failed[4] := 0;
                st_in_flight[4] := NULL::uuid;
                st_begun[4] := NULL::timestamptz;
            END IF;
            IF branch_purpose = 5 THEN
                st_challenge[5] := NEW.last_mutation_id;
                st_identity[5] := branch_identity;
                st_issued[5] := NEW.last_event_at;
                st_expires[5] := NEW.last_event_at
                    + interval '600 seconds';
                st_failed[5] := 0;
                st_in_flight[5] := NULL::uuid;
                st_begun[5] := NULL::timestamptz;
            END IF;
            issue_count := 0;
            issue_purpose := ARRAY[NULL::bigint, NULL::bigint,
                NULL::bigint, NULL::bigint, NULL::bigint];
            issue_identity := ARRAY[NULL::uuid, NULL::uuid,
                NULL::uuid, NULL::uuid, NULL::uuid];
            issue_issued := ARRAY[NULL::timestamptz,
                NULL::timestamptz, NULL::timestamptz,
                NULL::timestamptz, NULL::timestamptz];
            IF OLD.issue_1_purpose IS NOT NULL
                AND t_epoch - EXTRACT(EPOCH FROM
                    OLD.issue_1_issued_at) < 3600 THEN
                issue_count := issue_count + 1;
                issue_purpose[issue_count] :=
                    (CASE OLD.issue_1_purpose WHEN 'sign_in' THEN 1 WHEN 'account_creation' THEN 2 WHEN 'old_email_for_change' THEN 3 WHEN 'new_email_for_change' THEN 4 WHEN 'defensive_old_email' THEN 5 END);
                issue_identity[issue_count] :=
                    OLD.issue_1_email_identity_id;
                issue_issued[issue_count] :=
                    OLD.issue_1_issued_at;
            END IF;
            IF OLD.issue_2_purpose IS NOT NULL
                AND t_epoch - EXTRACT(EPOCH FROM
                    OLD.issue_2_issued_at) < 3600 THEN
                issue_count := issue_count + 1;
                issue_purpose[issue_count] :=
                    (CASE OLD.issue_2_purpose WHEN 'sign_in' THEN 1 WHEN 'account_creation' THEN 2 WHEN 'old_email_for_change' THEN 3 WHEN 'new_email_for_change' THEN 4 WHEN 'defensive_old_email' THEN 5 END);
                issue_identity[issue_count] :=
                    OLD.issue_2_email_identity_id;
                issue_issued[issue_count] :=
                    OLD.issue_2_issued_at;
            END IF;
            IF OLD.issue_3_purpose IS NOT NULL
                AND t_epoch - EXTRACT(EPOCH FROM
                    OLD.issue_3_issued_at) < 3600 THEN
                issue_count := issue_count + 1;
                issue_purpose[issue_count] :=
                    (CASE OLD.issue_3_purpose WHEN 'sign_in' THEN 1 WHEN 'account_creation' THEN 2 WHEN 'old_email_for_change' THEN 3 WHEN 'new_email_for_change' THEN 4 WHEN 'defensive_old_email' THEN 5 END);
                issue_identity[issue_count] :=
                    OLD.issue_3_email_identity_id;
                issue_issued[issue_count] :=
                    OLD.issue_3_issued_at;
            END IF;
            IF OLD.issue_4_purpose IS NOT NULL
                AND t_epoch - EXTRACT(EPOCH FROM
                    OLD.issue_4_issued_at) < 3600 THEN
                issue_count := issue_count + 1;
                issue_purpose[issue_count] :=
                    (CASE OLD.issue_4_purpose WHEN 'sign_in' THEN 1 WHEN 'account_creation' THEN 2 WHEN 'old_email_for_change' THEN 3 WHEN 'new_email_for_change' THEN 4 WHEN 'defensive_old_email' THEN 5 END);
                issue_identity[issue_count] :=
                    OLD.issue_4_email_identity_id;
                issue_issued[issue_count] :=
                    OLD.issue_4_issued_at;
            END IF;
            IF OLD.issue_5_purpose IS NOT NULL
                AND t_epoch - EXTRACT(EPOCH FROM
                    OLD.issue_5_issued_at) < 3600 THEN
                issue_count := issue_count + 1;
                issue_purpose[issue_count] :=
                    (CASE OLD.issue_5_purpose WHEN 'sign_in' THEN 1 WHEN 'account_creation' THEN 2 WHEN 'old_email_for_change' THEN 3 WHEN 'new_email_for_change' THEN 4 WHEN 'defensive_old_email' THEN 5 END);
                issue_identity[issue_count] :=
                    OLD.issue_5_email_identity_id;
                issue_issued[issue_count] :=
                    OLD.issue_5_issued_at;
            END IF;
            issue_count := issue_count + 1;
            issue_purpose[issue_count] := branch_purpose;
            issue_identity[issue_count] := branch_identity;
            issue_issued[issue_count] := NEW.last_event_at;
            IF 2 <= issue_count
                AND (
                    EXTRACT(EPOCH FROM issue_issued[1])
                        > EXTRACT(EPOCH FROM issue_issued[2])
                    OR (
                        EXTRACT(EPOCH FROM issue_issued[1])
                            = EXTRACT(EPOCH FROM
                                issue_issued[2])
                        AND (
                            issue_purpose[1]
                                > issue_purpose[2]
                            OR (
                                issue_purpose[1]
                                    = issue_purpose[2]
                                AND issue_identity[1]
                                    > issue_identity[2]
                            )
                        )
                    )
                ) THEN
                swap_purpose := issue_purpose[1];
                issue_purpose[1] := issue_purpose[2];
                issue_purpose[2] := swap_purpose;
                swap_identity := issue_identity[1];
                issue_identity[1] := issue_identity[2];
                issue_identity[2] := swap_identity;
                swap_issued := issue_issued[1];
                issue_issued[1] := issue_issued[2];
                issue_issued[2] := swap_issued;
            END IF;
            IF 5 <= issue_count
                AND (
                    EXTRACT(EPOCH FROM issue_issued[4])
                        > EXTRACT(EPOCH FROM issue_issued[5])
                    OR (
                        EXTRACT(EPOCH FROM issue_issued[4])
                            = EXTRACT(EPOCH FROM
                                issue_issued[5])
                        AND (
                            issue_purpose[4]
                                > issue_purpose[5]
                            OR (
                                issue_purpose[4]
                                    = issue_purpose[5]
                                AND issue_identity[4]
                                    > issue_identity[5]
                            )
                        )
                    )
                ) THEN
                swap_purpose := issue_purpose[4];
                issue_purpose[4] := issue_purpose[5];
                issue_purpose[5] := swap_purpose;
                swap_identity := issue_identity[4];
                issue_identity[4] := issue_identity[5];
                issue_identity[5] := swap_identity;
                swap_issued := issue_issued[4];
                issue_issued[4] := issue_issued[5];
                issue_issued[5] := swap_issued;
            END IF;
            IF 5 <= issue_count
                AND (
                    EXTRACT(EPOCH FROM issue_issued[3])
                        > EXTRACT(EPOCH FROM issue_issued[5])
                    OR (
                        EXTRACT(EPOCH FROM issue_issued[3])
                            = EXTRACT(EPOCH FROM
                                issue_issued[5])
                        AND (
                            issue_purpose[3]
                                > issue_purpose[5]
                            OR (
                                issue_purpose[3]
                                    = issue_purpose[5]
                                AND issue_identity[3]
                                    > issue_identity[5]
                            )
                        )
                    )
                ) THEN
                swap_purpose := issue_purpose[3];
                issue_purpose[3] := issue_purpose[5];
                issue_purpose[5] := swap_purpose;
                swap_identity := issue_identity[3];
                issue_identity[3] := issue_identity[5];
                issue_identity[5] := swap_identity;
                swap_issued := issue_issued[3];
                issue_issued[3] := issue_issued[5];
                issue_issued[5] := swap_issued;
            END IF;
            IF 4 <= issue_count
                AND (
                    EXTRACT(EPOCH FROM issue_issued[3])
                        > EXTRACT(EPOCH FROM issue_issued[4])
                    OR (
                        EXTRACT(EPOCH FROM issue_issued[3])
                            = EXTRACT(EPOCH FROM
                                issue_issued[4])
                        AND (
                            issue_purpose[3]
                                > issue_purpose[4]
                            OR (
                                issue_purpose[3]
                                    = issue_purpose[4]
                                AND issue_identity[3]
                                    > issue_identity[4]
                            )
                        )
                    )
                ) THEN
                swap_purpose := issue_purpose[3];
                issue_purpose[3] := issue_purpose[4];
                issue_purpose[4] := swap_purpose;
                swap_identity := issue_identity[3];
                issue_identity[3] := issue_identity[4];
                issue_identity[4] := swap_identity;
                swap_issued := issue_issued[3];
                issue_issued[3] := issue_issued[4];
                issue_issued[4] := swap_issued;
            END IF;
            IF 5 <= issue_count
                AND (
                    EXTRACT(EPOCH FROM issue_issued[2])
                        > EXTRACT(EPOCH FROM issue_issued[5])
                    OR (
                        EXTRACT(EPOCH FROM issue_issued[2])
                            = EXTRACT(EPOCH FROM
                                issue_issued[5])
                        AND (
                            issue_purpose[2]
                                > issue_purpose[5]
                            OR (
                                issue_purpose[2]
                                    = issue_purpose[5]
                                AND issue_identity[2]
                                    > issue_identity[5]
                            )
                        )
                    )
                ) THEN
                swap_purpose := issue_purpose[2];
                issue_purpose[2] := issue_purpose[5];
                issue_purpose[5] := swap_purpose;
                swap_identity := issue_identity[2];
                issue_identity[2] := issue_identity[5];
                issue_identity[5] := swap_identity;
                swap_issued := issue_issued[2];
                issue_issued[2] := issue_issued[5];
                issue_issued[5] := swap_issued;
            END IF;
            IF 4 <= issue_count
                AND (
                    EXTRACT(EPOCH FROM issue_issued[1])
                        > EXTRACT(EPOCH FROM issue_issued[4])
                    OR (
                        EXTRACT(EPOCH FROM issue_issued[1])
                            = EXTRACT(EPOCH FROM
                                issue_issued[4])
                        AND (
                            issue_purpose[1]
                                > issue_purpose[4]
                            OR (
                                issue_purpose[1]
                                    = issue_purpose[4]
                                AND issue_identity[1]
                                    > issue_identity[4]
                            )
                        )
                    )
                ) THEN
                swap_purpose := issue_purpose[1];
                issue_purpose[1] := issue_purpose[4];
                issue_purpose[4] := swap_purpose;
                swap_identity := issue_identity[1];
                issue_identity[1] := issue_identity[4];
                issue_identity[4] := swap_identity;
                swap_issued := issue_issued[1];
                issue_issued[1] := issue_issued[4];
                issue_issued[4] := swap_issued;
            END IF;
            IF 3 <= issue_count
                AND (
                    EXTRACT(EPOCH FROM issue_issued[1])
                        > EXTRACT(EPOCH FROM issue_issued[3])
                    OR (
                        EXTRACT(EPOCH FROM issue_issued[1])
                            = EXTRACT(EPOCH FROM
                                issue_issued[3])
                        AND (
                            issue_purpose[1]
                                > issue_purpose[3]
                            OR (
                                issue_purpose[1]
                                    = issue_purpose[3]
                                AND issue_identity[1]
                                    > issue_identity[3]
                            )
                        )
                    )
                ) THEN
                swap_purpose := issue_purpose[1];
                issue_purpose[1] := issue_purpose[3];
                issue_purpose[3] := swap_purpose;
                swap_identity := issue_identity[1];
                issue_identity[1] := issue_identity[3];
                issue_identity[3] := swap_identity;
                swap_issued := issue_issued[1];
                issue_issued[1] := issue_issued[3];
                issue_issued[3] := swap_issued;
            END IF;
            IF 4 <= issue_count
                AND (
                    EXTRACT(EPOCH FROM issue_issued[2])
                        > EXTRACT(EPOCH FROM issue_issued[4])
                    OR (
                        EXTRACT(EPOCH FROM issue_issued[2])
                            = EXTRACT(EPOCH FROM
                                issue_issued[4])
                        AND (
                            issue_purpose[2]
                                > issue_purpose[4]
                            OR (
                                issue_purpose[2]
                                    = issue_purpose[4]
                                AND issue_identity[2]
                                    > issue_identity[4]
                            )
                        )
                    )
                ) THEN
                swap_purpose := issue_purpose[2];
                issue_purpose[2] := issue_purpose[4];
                issue_purpose[4] := swap_purpose;
                swap_identity := issue_identity[2];
                issue_identity[2] := issue_identity[4];
                issue_identity[4] := swap_identity;
                swap_issued := issue_issued[2];
                issue_issued[2] := issue_issued[4];
                issue_issued[4] := swap_issued;
            END IF;
            IF 3 <= issue_count
                AND (
                    EXTRACT(EPOCH FROM issue_issued[2])
                        > EXTRACT(EPOCH FROM issue_issued[3])
                    OR (
                        EXTRACT(EPOCH FROM issue_issued[2])
                            = EXTRACT(EPOCH FROM
                                issue_issued[3])
                        AND (
                            issue_purpose[2]
                                > issue_purpose[3]
                            OR (
                                issue_purpose[2]
                                    = issue_purpose[3]
                                AND issue_identity[2]
                                    > issue_identity[3]
                            )
                        )
                    )
                ) THEN
                swap_purpose := issue_purpose[2];
                issue_purpose[2] := issue_purpose[3];
                issue_purpose[3] := swap_purpose;
                swap_identity := issue_identity[2];
                issue_identity[2] := issue_identity[3];
                issue_identity[3] := swap_identity;
                swap_issued := issue_issued[2];
                issue_issued[2] := issue_issued[3];
                issue_issued[3] := swap_issued;
            END IF;
        ELSIF NEW.last_mutation_kind = 'verification_begun' THEN
            -- Admission after observation, on the exact slot
            -- the new row names, with nothing in flight on it
            -- after observation: an exact retry of the live
            -- admission and a second admission beside a live
            -- one are no-write outcomes, never this branch. The
            -- attempt identifier must be free on every slot
            -- axis both before and after observation, across
            -- the challenge and attempt namespaces alike.
            branch_purpose := CASE
                    WHEN NEW.sign_in_in_flight_attempt_id
                        = NEW.last_mutation_id THEN 1
                    WHEN NEW.account_creation_in_flight_attempt_id
                        = NEW.last_mutation_id THEN 2
                    WHEN NEW.old_email_for_change_in_flight_attempt_id
                        = NEW.last_mutation_id THEN 3
                    WHEN NEW.new_email_for_change_in_flight_attempt_id
                        = NEW.last_mutation_id THEN 4
                    WHEN NEW.defensive_old_email_in_flight_attempt_id
                        = NEW.last_mutation_id THEN 5
                    ELSE NULL END;
            conflict_before := COALESCE(
                    OLD.sign_in_in_flight_attempt_id = NEW.last_mutation_id
                    OR OLD.account_creation_in_flight_attempt_id = NEW.last_mutation_id
                    OR OLD.old_email_for_change_in_flight_attempt_id = NEW.last_mutation_id
                    OR OLD.new_email_for_change_in_flight_attempt_id = NEW.last_mutation_id
                    OR OLD.defensive_old_email_in_flight_attempt_id = NEW.last_mutation_id
                    OR OLD.last_terminal_challenge_id = NEW.last_mutation_id
                    OR OLD.last_attempt_id = NEW.last_mutation_id
                    OR OLD.last_attempt_challenge_id = NEW.last_mutation_id,
                FALSE);
            conflict_after := COALESCE(
                    st_in_flight[1] = NEW.last_mutation_id
                    OR st_in_flight[2] = NEW.last_mutation_id
                    OR st_in_flight[3] = NEW.last_mutation_id
                    OR st_in_flight[4] = NEW.last_mutation_id
                    OR st_in_flight[5] = NEW.last_mutation_id
                    OR st_terminal = NEW.last_mutation_id
                    OR st_last_attempt = NEW.last_mutation_id
                    OR st_last_challenge = NEW.last_mutation_id,
                FALSE);
            branch_ok := branch_purpose IS NOT NULL
                AND NOT conflict_before
                AND NOT conflict_after
                AND NOT COALESCE((
                    OLD.sign_in_challenge_id = NEW.last_mutation_id
                    OR OLD.account_creation_challenge_id = NEW.last_mutation_id
                    OR OLD.old_email_for_change_challenge_id = NEW.last_mutation_id
                    OR OLD.new_email_for_change_challenge_id = NEW.last_mutation_id
                    OR OLD.defensive_old_email_challenge_id = NEW.last_mutation_id
                ), FALSE)
                AND NOT COALESCE((
                    st_challenge[1] = NEW.last_mutation_id
                    OR st_challenge[2] = NEW.last_mutation_id
                    OR st_challenge[3] = NEW.last_mutation_id
                    OR st_challenge[4] = NEW.last_mutation_id
                    OR st_challenge[5] = NEW.last_mutation_id
                ), FALSE);
            IF branch_purpose = 1 THEN
                branch_ok := branch_ok
                    AND st_challenge[1] IS NOT NULL
                    AND st_in_flight[1] IS NULL;
                st_in_flight[1] := NEW.last_mutation_id;
                st_begun[1] := NEW.last_event_at;
            END IF;
            IF branch_purpose = 2 THEN
                branch_ok := branch_ok
                    AND st_challenge[2] IS NOT NULL
                    AND st_in_flight[2] IS NULL;
                st_in_flight[2] := NEW.last_mutation_id;
                st_begun[2] := NEW.last_event_at;
            END IF;
            IF branch_purpose = 3 THEN
                branch_ok := branch_ok
                    AND st_challenge[3] IS NOT NULL
                    AND st_in_flight[3] IS NULL;
                st_in_flight[3] := NEW.last_mutation_id;
                st_begun[3] := NEW.last_event_at;
            END IF;
            IF branch_purpose = 4 THEN
                branch_ok := branch_ok
                    AND st_challenge[4] IS NOT NULL
                    AND st_in_flight[4] IS NULL;
                st_in_flight[4] := NEW.last_mutation_id;
                st_begun[4] := NEW.last_event_at;
            END IF;
            IF branch_purpose = 5 THEN
                branch_ok := branch_ok
                    AND st_challenge[5] IS NOT NULL
                    AND st_in_flight[5] IS NULL;
                st_in_flight[5] := NEW.last_mutation_id;
                st_begun[5] := NEW.last_event_at;
            END IF;
            branch_ok := branch_ok AND branch_purpose IS NOT NULL;
        ELSIF NEW.last_mutation_kind = 'outcome_verified' THEN
            -- A correct code under the live admission consumes
            -- its challenge exactly once into the terminal axis.
            -- An admission already stale at the event instant
            -- was counted failed by observation, so no live
            -- in-flight axis names it here and this branch
            -- cannot rescue it.
            branch_purpose := CASE
                    WHEN st_in_flight[1] = NEW.last_mutation_id THEN 1
                    WHEN st_in_flight[2] = NEW.last_mutation_id THEN 2
                    WHEN st_in_flight[3] = NEW.last_mutation_id THEN 3
                    WHEN st_in_flight[4] = NEW.last_mutation_id THEN 4
                    WHEN st_in_flight[5] = NEW.last_mutation_id THEN 5
                    ELSE NULL END;
            branch_ok := branch_purpose IS NOT NULL;
            IF branch_purpose = 1 THEN
                st_terminal := st_challenge[1];
                st_last_attempt := NEW.last_mutation_id;
                st_last_challenge := st_challenge[1];
                st_last_outcome := 'verified';
                st_challenge[1] := NULL::uuid;
                st_identity[1] := NULL::uuid;
                st_issued[1] := NULL::timestamptz;
                st_expires[1] := NULL::timestamptz;
                st_failed[1] := NULL::bigint;
                st_in_flight[1] := NULL::uuid;
                st_begun[1] := NULL::timestamptz;
            END IF;
            IF branch_purpose = 2 THEN
                st_terminal := st_challenge[2];
                st_last_attempt := NEW.last_mutation_id;
                st_last_challenge := st_challenge[2];
                st_last_outcome := 'verified';
                st_challenge[2] := NULL::uuid;
                st_identity[2] := NULL::uuid;
                st_issued[2] := NULL::timestamptz;
                st_expires[2] := NULL::timestamptz;
                st_failed[2] := NULL::bigint;
                st_in_flight[2] := NULL::uuid;
                st_begun[2] := NULL::timestamptz;
            END IF;
            IF branch_purpose = 3 THEN
                st_terminal := st_challenge[3];
                st_last_attempt := NEW.last_mutation_id;
                st_last_challenge := st_challenge[3];
                st_last_outcome := 'verified';
                st_challenge[3] := NULL::uuid;
                st_identity[3] := NULL::uuid;
                st_issued[3] := NULL::timestamptz;
                st_expires[3] := NULL::timestamptz;
                st_failed[3] := NULL::bigint;
                st_in_flight[3] := NULL::uuid;
                st_begun[3] := NULL::timestamptz;
            END IF;
            IF branch_purpose = 4 THEN
                st_terminal := st_challenge[4];
                st_last_attempt := NEW.last_mutation_id;
                st_last_challenge := st_challenge[4];
                st_last_outcome := 'verified';
                st_challenge[4] := NULL::uuid;
                st_identity[4] := NULL::uuid;
                st_issued[4] := NULL::timestamptz;
                st_expires[4] := NULL::timestamptz;
                st_failed[4] := NULL::bigint;
                st_in_flight[4] := NULL::uuid;
                st_begun[4] := NULL::timestamptz;
            END IF;
            IF branch_purpose = 5 THEN
                st_terminal := st_challenge[5];
                st_last_attempt := NEW.last_mutation_id;
                st_last_challenge := st_challenge[5];
                st_last_outcome := 'verified';
                st_challenge[5] := NULL::uuid;
                st_identity[5] := NULL::uuid;
                st_issued[5] := NULL::timestamptz;
                st_expires[5] := NULL::timestamptz;
                st_failed[5] := NULL::bigint;
                st_in_flight[5] := NULL::uuid;
                st_begun[5] := NULL::timestamptz;
            END IF;
        ELSIF NEW.last_mutation_kind = 'outcome_failed' THEN
            -- A wrong code under the live admission counts one
            -- failure, burning the challenge at the fifth into
            -- the terminal axis; the burn joins the observation
            -- burns for the witness window below.
            branch_purpose := CASE
                    WHEN st_in_flight[1] = NEW.last_mutation_id THEN 1
                    WHEN st_in_flight[2] = NEW.last_mutation_id THEN 2
                    WHEN st_in_flight[3] = NEW.last_mutation_id THEN 3
                    WHEN st_in_flight[4] = NEW.last_mutation_id THEN 4
                    WHEN st_in_flight[5] = NEW.last_mutation_id THEN 5
                    ELSE NULL END;
            branch_ok := branch_purpose IS NOT NULL;
            IF branch_purpose = 1 THEN
                st_last_attempt := NEW.last_mutation_id;
                st_last_challenge := st_challenge[1];
                st_last_outcome := 'failed';
                st_in_flight[1] := NULL::uuid;
                st_begun[1] := NULL::timestamptz;
                st_failed[1] := st_failed[1] + 1;
                IF st_failed[1] >= 5 THEN
                    st_terminal := st_challenge[1];
                    burn_present[1] := TRUE;
                    st_challenge[1] := NULL::uuid;
                    st_identity[1] := NULL::uuid;
                    st_issued[1] := NULL::timestamptz;
                    st_expires[1] := NULL::timestamptz;
                    st_failed[1] := NULL::bigint;
                END IF;
            END IF;
            IF branch_purpose = 2 THEN
                st_last_attempt := NEW.last_mutation_id;
                st_last_challenge := st_challenge[2];
                st_last_outcome := 'failed';
                st_in_flight[2] := NULL::uuid;
                st_begun[2] := NULL::timestamptz;
                st_failed[2] := st_failed[2] + 1;
                IF st_failed[2] >= 5 THEN
                    st_terminal := st_challenge[2];
                    burn_present[2] := TRUE;
                    st_challenge[2] := NULL::uuid;
                    st_identity[2] := NULL::uuid;
                    st_issued[2] := NULL::timestamptz;
                    st_expires[2] := NULL::timestamptz;
                    st_failed[2] := NULL::bigint;
                END IF;
            END IF;
            IF branch_purpose = 3 THEN
                st_last_attempt := NEW.last_mutation_id;
                st_last_challenge := st_challenge[3];
                st_last_outcome := 'failed';
                st_in_flight[3] := NULL::uuid;
                st_begun[3] := NULL::timestamptz;
                st_failed[3] := st_failed[3] + 1;
                IF st_failed[3] >= 5 THEN
                    st_terminal := st_challenge[3];
                    burn_present[3] := TRUE;
                    st_challenge[3] := NULL::uuid;
                    st_identity[3] := NULL::uuid;
                    st_issued[3] := NULL::timestamptz;
                    st_expires[3] := NULL::timestamptz;
                    st_failed[3] := NULL::bigint;
                END IF;
            END IF;
            IF branch_purpose = 4 THEN
                st_last_attempt := NEW.last_mutation_id;
                st_last_challenge := st_challenge[4];
                st_last_outcome := 'failed';
                st_in_flight[4] := NULL::uuid;
                st_begun[4] := NULL::timestamptz;
                st_failed[4] := st_failed[4] + 1;
                IF st_failed[4] >= 5 THEN
                    st_terminal := st_challenge[4];
                    burn_present[4] := TRUE;
                    st_challenge[4] := NULL::uuid;
                    st_identity[4] := NULL::uuid;
                    st_issued[4] := NULL::timestamptz;
                    st_expires[4] := NULL::timestamptz;
                    st_failed[4] := NULL::bigint;
                END IF;
            END IF;
            IF branch_purpose = 5 THEN
                st_last_attempt := NEW.last_mutation_id;
                st_last_challenge := st_challenge[5];
                st_last_outcome := 'failed';
                st_in_flight[5] := NULL::uuid;
                st_begun[5] := NULL::timestamptz;
                st_failed[5] := st_failed[5] + 1;
                IF st_failed[5] >= 5 THEN
                    st_terminal := st_challenge[5];
                    burn_present[5] := TRUE;
                    st_challenge[5] := NULL::uuid;
                    st_identity[5] := NULL::uuid;
                    st_issued[5] := NULL::timestamptz;
                    st_expires[5] := NULL::timestamptz;
                    st_failed[5] := NULL::bigint;
                END IF;
            END IF;
        END IF;
        -- The burn witness window over every burn of the call,
        -- in purpose order: the first burn at or after the
        -- half-open 86400 second window from the previous
        -- witness (or with no previous witness) moves the
        -- witness to the event instant and resets the
        -- suppressed count; every later burn inside the window
        -- only adds to the suppressed count, saturating. A
        -- success never resets the window or the count.
        IF burn_present[1] THEN
            IF st_witness IS NULL
                OR t_epoch - EXTRACT(EPOCH FROM st_witness)
                    >= 86400 THEN
                st_witness := NEW.last_event_at;
                st_suppressed := 0;
            ELSE
                st_suppressed := LEAST(st_suppressed + 1,
                    4294967295);
            END IF;
        END IF;
        IF burn_present[2] THEN
            IF st_witness IS NULL
                OR t_epoch - EXTRACT(EPOCH FROM st_witness)
                    >= 86400 THEN
                st_witness := NEW.last_event_at;
                st_suppressed := 0;
            ELSE
                st_suppressed := LEAST(st_suppressed + 1,
                    4294967295);
            END IF;
        END IF;
        IF burn_present[3] THEN
            IF st_witness IS NULL
                OR t_epoch - EXTRACT(EPOCH FROM st_witness)
                    >= 86400 THEN
                st_witness := NEW.last_event_at;
                st_suppressed := 0;
            ELSE
                st_suppressed := LEAST(st_suppressed + 1,
                    4294967295);
            END IF;
        END IF;
        IF burn_present[4] THEN
            IF st_witness IS NULL
                OR t_epoch - EXTRACT(EPOCH FROM st_witness)
                    >= 86400 THEN
                st_witness := NEW.last_event_at;
                st_suppressed := 0;
            ELSE
                st_suppressed := LEAST(st_suppressed + 1,
                    4294967295);
            END IF;
        END IF;
        IF burn_present[5] THEN
            IF st_witness IS NULL
                OR t_epoch - EXTRACT(EPOCH FROM st_witness)
                    >= 86400 THEN
                st_witness := NEW.last_event_at;
                st_suppressed := 0;
            ELSE
                st_suppressed := LEAST(st_suppressed + 1,
                    4294967295);
            END IF;
        END IF;
        exact_ok := COALESCE((
            NEW.sign_in_challenge_id
                IS NOT DISTINCT FROM
                st_challenge[1]
            AND NEW.sign_in_email_identity_id
                IS NOT DISTINCT FROM
                st_identity[1]
            AND NEW.sign_in_issued_at
                IS NOT DISTINCT FROM
                st_issued[1]
            AND NEW.sign_in_expires_at
                IS NOT DISTINCT FROM
                st_expires[1]
            AND NEW.sign_in_failed_attempts
                IS NOT DISTINCT FROM
                st_failed[1]
            AND NEW.sign_in_in_flight_attempt_id
                IS NOT DISTINCT FROM
                st_in_flight[1]
            AND NEW.sign_in_in_flight_begun_at
                IS NOT DISTINCT FROM
                st_begun[1]
            AND NEW.account_creation_challenge_id
                IS NOT DISTINCT FROM
                st_challenge[2]
            AND NEW.account_creation_email_identity_id
                IS NOT DISTINCT FROM
                st_identity[2]
            AND NEW.account_creation_issued_at
                IS NOT DISTINCT FROM
                st_issued[2]
            AND NEW.account_creation_expires_at
                IS NOT DISTINCT FROM
                st_expires[2]
            AND NEW.account_creation_failed_attempts
                IS NOT DISTINCT FROM
                st_failed[2]
            AND NEW.account_creation_in_flight_attempt_id
                IS NOT DISTINCT FROM
                st_in_flight[2]
            AND NEW.account_creation_in_flight_begun_at
                IS NOT DISTINCT FROM
                st_begun[2]
            AND NEW.old_email_for_change_challenge_id
                IS NOT DISTINCT FROM
                st_challenge[3]
            AND NEW.old_email_for_change_email_identity_id
                IS NOT DISTINCT FROM
                st_identity[3]
            AND NEW.old_email_for_change_issued_at
                IS NOT DISTINCT FROM
                st_issued[3]
            AND NEW.old_email_for_change_expires_at
                IS NOT DISTINCT FROM
                st_expires[3]
            AND NEW.old_email_for_change_failed_attempts
                IS NOT DISTINCT FROM
                st_failed[3]
            AND NEW.old_email_for_change_in_flight_attempt_id
                IS NOT DISTINCT FROM
                st_in_flight[3]
            AND NEW.old_email_for_change_in_flight_begun_at
                IS NOT DISTINCT FROM
                st_begun[3]
            AND NEW.new_email_for_change_challenge_id
                IS NOT DISTINCT FROM
                st_challenge[4]
            AND NEW.new_email_for_change_email_identity_id
                IS NOT DISTINCT FROM
                st_identity[4]
            AND NEW.new_email_for_change_issued_at
                IS NOT DISTINCT FROM
                st_issued[4]
            AND NEW.new_email_for_change_expires_at
                IS NOT DISTINCT FROM
                st_expires[4]
            AND NEW.new_email_for_change_failed_attempts
                IS NOT DISTINCT FROM
                st_failed[4]
            AND NEW.new_email_for_change_in_flight_attempt_id
                IS NOT DISTINCT FROM
                st_in_flight[4]
            AND NEW.new_email_for_change_in_flight_begun_at
                IS NOT DISTINCT FROM
                st_begun[4]
            AND NEW.defensive_old_email_challenge_id
                IS NOT DISTINCT FROM
                st_challenge[5]
            AND NEW.defensive_old_email_email_identity_id
                IS NOT DISTINCT FROM
                st_identity[5]
            AND NEW.defensive_old_email_issued_at
                IS NOT DISTINCT FROM
                st_issued[5]
            AND NEW.defensive_old_email_expires_at
                IS NOT DISTINCT FROM
                st_expires[5]
            AND NEW.defensive_old_email_failed_attempts
                IS NOT DISTINCT FROM
                st_failed[5]
            AND NEW.defensive_old_email_in_flight_attempt_id
                IS NOT DISTINCT FROM
                st_in_flight[5]
            AND NEW.defensive_old_email_in_flight_begun_at
                IS NOT DISTINCT FROM
                st_begun[5]
            AND ((issue_count >= 1
                AND NEW.issue_1_purpose
                    = (CASE issue_purpose[1] WHEN 1 THEN 'sign_in' WHEN 2 THEN 'account_creation' WHEN 3 THEN 'old_email_for_change' WHEN 4 THEN 'new_email_for_change' WHEN 5 THEN 'defensive_old_email' END)
                AND NEW.issue_1_email_identity_id
                    = issue_identity[1]
                AND NEW.issue_1_issued_at
                    = issue_issued[1])
            OR (issue_count < 1
                AND NEW.issue_1_purpose IS NULL
                AND NEW.issue_1_email_identity_id
                    IS NULL
                AND NEW.issue_1_issued_at IS NULL))
            AND ((issue_count >= 2
                AND NEW.issue_2_purpose
                    = (CASE issue_purpose[2] WHEN 1 THEN 'sign_in' WHEN 2 THEN 'account_creation' WHEN 3 THEN 'old_email_for_change' WHEN 4 THEN 'new_email_for_change' WHEN 5 THEN 'defensive_old_email' END)
                AND NEW.issue_2_email_identity_id
                    = issue_identity[2]
                AND NEW.issue_2_issued_at
                    = issue_issued[2])
            OR (issue_count < 2
                AND NEW.issue_2_purpose IS NULL
                AND NEW.issue_2_email_identity_id
                    IS NULL
                AND NEW.issue_2_issued_at IS NULL))
            AND ((issue_count >= 3
                AND NEW.issue_3_purpose
                    = (CASE issue_purpose[3] WHEN 1 THEN 'sign_in' WHEN 2 THEN 'account_creation' WHEN 3 THEN 'old_email_for_change' WHEN 4 THEN 'new_email_for_change' WHEN 5 THEN 'defensive_old_email' END)
                AND NEW.issue_3_email_identity_id
                    = issue_identity[3]
                AND NEW.issue_3_issued_at
                    = issue_issued[3])
            OR (issue_count < 3
                AND NEW.issue_3_purpose IS NULL
                AND NEW.issue_3_email_identity_id
                    IS NULL
                AND NEW.issue_3_issued_at IS NULL))
            AND ((issue_count >= 4
                AND NEW.issue_4_purpose
                    = (CASE issue_purpose[4] WHEN 1 THEN 'sign_in' WHEN 2 THEN 'account_creation' WHEN 3 THEN 'old_email_for_change' WHEN 4 THEN 'new_email_for_change' WHEN 5 THEN 'defensive_old_email' END)
                AND NEW.issue_4_email_identity_id
                    = issue_identity[4]
                AND NEW.issue_4_issued_at
                    = issue_issued[4])
            OR (issue_count < 4
                AND NEW.issue_4_purpose IS NULL
                AND NEW.issue_4_email_identity_id
                    IS NULL
                AND NEW.issue_4_issued_at IS NULL))
            AND ((issue_count >= 5
                AND NEW.issue_5_purpose
                    = (CASE issue_purpose[5] WHEN 1 THEN 'sign_in' WHEN 2 THEN 'account_creation' WHEN 3 THEN 'old_email_for_change' WHEN 4 THEN 'new_email_for_change' WHEN 5 THEN 'defensive_old_email' END)
                AND NEW.issue_5_email_identity_id
                    = issue_identity[5]
                AND NEW.issue_5_issued_at
                    = issue_issued[5])
            OR (issue_count < 5
                AND NEW.issue_5_purpose IS NULL
                AND NEW.issue_5_email_identity_id
                    IS NULL
                AND NEW.issue_5_issued_at IS NULL))
            AND NEW.last_terminal_challenge_id
                IS NOT DISTINCT FROM st_terminal
            AND NEW.last_attempt_id
                IS NOT DISTINCT FROM
                st_last_attempt
            AND NEW.last_attempt_challenge_id
                IS NOT DISTINCT FROM
                st_last_challenge
            AND NEW.last_attempt_outcome
                IS NOT DISTINCT FROM
                st_last_outcome
            AND NEW.last_burn_witness_at
                IS NOT DISTINCT FROM st_witness
            AND NEW.suppressed_burns = st_suppressed
        ), FALSE);
        IF NOT branch_ok OR NOT exact_ok THEN
            PERFORM app.guard_fail();
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_account_otp_defences_guard
    BEFORE INSERT OR UPDATE OR DELETE
    ON app.account_otp_defences
    FOR EACH ROW
    EXECUTE FUNCTION app.guard_account_otp_defences();

-- The reference guard: insert only, exact against the head
-- last mutation the reference records, read under a share lock
-- so the head cannot move between the read and the commit of
-- this bundle. A challenge reference matches an issued head on
-- identifier, purpose slot, email identity, resulting
-- generation and issued instant; an attempt reference matches
-- a begun head on identifier, purpose slot, email identity,
-- challenge, resulting generation and begun instant. Update
-- and delete always fail: the namespace is append-only and
-- permanent.
CREATE FUNCTION app.guard_account_otp_defence_refs()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    result_row app.account_otp_defence_refs%ROWTYPE;
    head_row app.account_otp_defences%ROWTYPE;
BEGIN
    result_row := NEW;
    IF TG_OP = 'DELETE' THEN
        result_row := OLD;
        PERFORM app.guard_fail();
    ELSIF TG_OP = 'UPDATE' THEN
        PERFORM app.guard_fail();
    ELSE
        SELECT * INTO head_row
        FROM app.account_otp_defences
        WHERE account_id = NEW.account_id
        FOR SHARE;
        IF head_row.account_id IS NULL
            OR head_row.last_mutation_kind IS NULL
            OR NOT (
                (
                    NEW.identifier_kind = 'challenge'
                    AND head_row.last_mutation_kind
                        = 'challenge_issued'
                    AND head_row.last_mutation_id = NEW.identifier
                    AND (CASE NEW.purpose WHEN 'sign_in' THEN head_row.sign_in_challenge_id WHEN 'account_creation' THEN head_row.account_creation_challenge_id WHEN 'old_email_for_change' THEN head_row.old_email_for_change_challenge_id WHEN 'new_email_for_change' THEN head_row.new_email_for_change_challenge_id WHEN 'defensive_old_email' THEN head_row.defensive_old_email_challenge_id END) = NEW.identifier
                    AND (CASE NEW.purpose WHEN 'sign_in' THEN head_row.sign_in_email_identity_id WHEN 'account_creation' THEN head_row.account_creation_email_identity_id WHEN 'old_email_for_change' THEN head_row.old_email_for_change_email_identity_id WHEN 'new_email_for_change' THEN head_row.new_email_for_change_email_identity_id WHEN 'defensive_old_email' THEN head_row.defensive_old_email_email_identity_id END)
                        = NEW.email_identity_id
                    AND NEW.challenge_id IS NULL
                    AND head_row.generation
                        = NEW.resulting_generation
                    AND (CASE NEW.purpose WHEN 'sign_in' THEN head_row.sign_in_issued_at WHEN 'account_creation' THEN head_row.account_creation_issued_at WHEN 'old_email_for_change' THEN head_row.old_email_for_change_issued_at WHEN 'new_email_for_change' THEN head_row.new_email_for_change_issued_at WHEN 'defensive_old_email' THEN head_row.defensive_old_email_issued_at END) = NEW.recorded_at
                    AND head_row.last_event_at = NEW.recorded_at
                )
                OR (
                    NEW.identifier_kind = 'attempt'
                    AND head_row.last_mutation_kind
                        = 'verification_begun'
                    AND head_row.last_mutation_id = NEW.identifier
                    AND (CASE NEW.purpose WHEN 'sign_in' THEN head_row.sign_in_in_flight_attempt_id WHEN 'account_creation' THEN head_row.account_creation_in_flight_attempt_id WHEN 'old_email_for_change' THEN head_row.old_email_for_change_in_flight_attempt_id WHEN 'new_email_for_change' THEN head_row.new_email_for_change_in_flight_attempt_id WHEN 'defensive_old_email' THEN head_row.defensive_old_email_in_flight_attempt_id END) = NEW.identifier
                    AND (CASE NEW.purpose WHEN 'sign_in' THEN head_row.sign_in_email_identity_id WHEN 'account_creation' THEN head_row.account_creation_email_identity_id WHEN 'old_email_for_change' THEN head_row.old_email_for_change_email_identity_id WHEN 'new_email_for_change' THEN head_row.new_email_for_change_email_identity_id WHEN 'defensive_old_email' THEN head_row.defensive_old_email_email_identity_id END)
                        = NEW.email_identity_id
                    AND (CASE NEW.purpose WHEN 'sign_in' THEN head_row.sign_in_challenge_id WHEN 'account_creation' THEN head_row.account_creation_challenge_id WHEN 'old_email_for_change' THEN head_row.old_email_for_change_challenge_id WHEN 'new_email_for_change' THEN head_row.new_email_for_change_challenge_id WHEN 'defensive_old_email' THEN head_row.defensive_old_email_challenge_id END)
                        = NEW.challenge_id
                    AND head_row.generation
                        = NEW.resulting_generation
                    AND (CASE NEW.purpose WHEN 'sign_in' THEN head_row.sign_in_in_flight_begun_at WHEN 'account_creation' THEN head_row.account_creation_in_flight_begun_at WHEN 'old_email_for_change' THEN head_row.old_email_for_change_in_flight_begun_at WHEN 'new_email_for_change' THEN head_row.new_email_for_change_in_flight_begun_at WHEN 'defensive_old_email' THEN head_row.defensive_old_email_in_flight_begun_at END) = NEW.recorded_at
                    AND head_row.last_event_at = NEW.recorded_at
                )
            )
        THEN
            PERFORM app.guard_fail();
        END IF;
    END IF;
    RETURN result_row;
END;
$$;

CREATE TRIGGER trg_account_otp_defence_refs_guard
    BEFORE INSERT OR UPDATE OR DELETE
    ON app.account_otp_defence_refs
    FOR EACH ROW
    EXECUTE FUNCTION app.guard_account_otp_defence_refs();

-- The deferred commit validator runs at commit, after the
-- whole bundle, so the reference row may be written in bundle
-- order after the head. Per queued head snapshot that carries
-- a last mutation, it re-requires the reference trace of that
-- snapshot: the exact challenge reference of an issued
-- snapshot and the exact attempt reference of a begun snapshot,
-- each with resulting generation the snapshot generation, and
-- a matching reference for every active challenge, every
-- in-flight attempt and the last recorded attempt the snapshot
-- carries. A genesis snapshot carries no mutation and is
-- skipped. Judging every queued snapshot, not only the current
-- head, keeps an intermediate issue or admission whose
-- reference row was omitted from committing behind a later
-- mutation in the same transaction, and the exact resulting
-- generation keeps an older reference row under a replayed
-- identifier from satisfying a new snapshot. Per queued
-- reference row, it requires the reference never sit ahead of
-- the current head in resulting generation or recorded
-- instant. The caller must never force these constraint
-- triggers immediate (SET CONSTRAINTS) and then mutate the two
-- tables in the same transaction: the bundle is judged when
-- the trigger runs, and a later mutation in that transaction
-- is re-judged only at the next write to one of the two
-- tables. This validator alone is not the whole of domain
-- rehydrate: the transition history is ensured by the guards
-- at write time and is not rescanned here, so validator plus
-- guards plus the CHECK matrices together mirror the committed
-- state. The triggers sit on the two slice tables only, so an
-- account with no head row is invisible here: the lazy genesis
-- row is the caller's obligation, and its absence is unknown,
-- never a zero defence state.
CREATE FUNCTION app.validate_account_otp_defences()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    head_row app.account_otp_defences%ROWTYPE;
BEGIN
    IF TG_TABLE_NAME = 'account_otp_defences' THEN
        IF NEW.last_mutation_kind IS NOT NULL
            AND (
                (NEW.last_mutation_kind = 'challenge_issued'
                AND (
                    (NEW.sign_in_challenge_id = NEW.last_mutation_id
                    AND NOT EXISTS (
                            SELECT 1
                            FROM app.account_otp_defence_refs
                            WHERE account_id = NEW.account_id
                                AND identifier = NEW.last_mutation_id
                                AND identifier_kind = 'challenge'
                                AND purpose = 'sign_in'
                                AND email_identity_id = NEW.sign_in_email_identity_id
                                AND challenge_id IS NULL
                                AND resulting_generation = NEW.generation
                                AND recorded_at = NEW.sign_in_issued_at
                        ))
                    OR (NEW.account_creation_challenge_id = NEW.last_mutation_id
                    AND NOT EXISTS (
                            SELECT 1
                            FROM app.account_otp_defence_refs
                            WHERE account_id = NEW.account_id
                                AND identifier = NEW.last_mutation_id
                                AND identifier_kind = 'challenge'
                                AND purpose = 'account_creation'
                                AND email_identity_id = NEW.account_creation_email_identity_id
                                AND challenge_id IS NULL
                                AND resulting_generation = NEW.generation
                                AND recorded_at = NEW.account_creation_issued_at
                        ))
                    OR (NEW.old_email_for_change_challenge_id = NEW.last_mutation_id
                    AND NOT EXISTS (
                            SELECT 1
                            FROM app.account_otp_defence_refs
                            WHERE account_id = NEW.account_id
                                AND identifier = NEW.last_mutation_id
                                AND identifier_kind = 'challenge'
                                AND purpose = 'old_email_for_change'
                                AND email_identity_id = NEW.old_email_for_change_email_identity_id
                                AND challenge_id IS NULL
                                AND resulting_generation = NEW.generation
                                AND recorded_at = NEW.old_email_for_change_issued_at
                        ))
                    OR (NEW.new_email_for_change_challenge_id = NEW.last_mutation_id
                    AND NOT EXISTS (
                            SELECT 1
                            FROM app.account_otp_defence_refs
                            WHERE account_id = NEW.account_id
                                AND identifier = NEW.last_mutation_id
                                AND identifier_kind = 'challenge'
                                AND purpose = 'new_email_for_change'
                                AND email_identity_id = NEW.new_email_for_change_email_identity_id
                                AND challenge_id IS NULL
                                AND resulting_generation = NEW.generation
                                AND recorded_at = NEW.new_email_for_change_issued_at
                        ))
                    OR (NEW.defensive_old_email_challenge_id = NEW.last_mutation_id
                    AND NOT EXISTS (
                            SELECT 1
                            FROM app.account_otp_defence_refs
                            WHERE account_id = NEW.account_id
                                AND identifier = NEW.last_mutation_id
                                AND identifier_kind = 'challenge'
                                AND purpose = 'defensive_old_email'
                                AND email_identity_id = NEW.defensive_old_email_email_identity_id
                                AND challenge_id IS NULL
                                AND resulting_generation = NEW.generation
                                AND recorded_at = NEW.defensive_old_email_issued_at
                        ))
                ))
                OR (NEW.last_mutation_kind = 'verification_begun'
                AND (
                    (NEW.sign_in_in_flight_attempt_id = NEW.last_mutation_id
                    AND NOT EXISTS (
                            SELECT 1
                            FROM app.account_otp_defence_refs
                            WHERE account_id = NEW.account_id
                                AND identifier = NEW.last_mutation_id
                                AND identifier_kind = 'attempt'
                                AND purpose = 'sign_in'
                                AND email_identity_id = NEW.sign_in_email_identity_id
                                AND challenge_id = NEW.sign_in_challenge_id
                                AND resulting_generation = NEW.generation
                                AND recorded_at = NEW.sign_in_in_flight_begun_at
                        ))
                    OR (NEW.account_creation_in_flight_attempt_id = NEW.last_mutation_id
                    AND NOT EXISTS (
                            SELECT 1
                            FROM app.account_otp_defence_refs
                            WHERE account_id = NEW.account_id
                                AND identifier = NEW.last_mutation_id
                                AND identifier_kind = 'attempt'
                                AND purpose = 'account_creation'
                                AND email_identity_id = NEW.account_creation_email_identity_id
                                AND challenge_id = NEW.account_creation_challenge_id
                                AND resulting_generation = NEW.generation
                                AND recorded_at = NEW.account_creation_in_flight_begun_at
                        ))
                    OR (NEW.old_email_for_change_in_flight_attempt_id = NEW.last_mutation_id
                    AND NOT EXISTS (
                            SELECT 1
                            FROM app.account_otp_defence_refs
                            WHERE account_id = NEW.account_id
                                AND identifier = NEW.last_mutation_id
                                AND identifier_kind = 'attempt'
                                AND purpose = 'old_email_for_change'
                                AND email_identity_id = NEW.old_email_for_change_email_identity_id
                                AND challenge_id = NEW.old_email_for_change_challenge_id
                                AND resulting_generation = NEW.generation
                                AND recorded_at = NEW.old_email_for_change_in_flight_begun_at
                        ))
                    OR (NEW.new_email_for_change_in_flight_attempt_id = NEW.last_mutation_id
                    AND NOT EXISTS (
                            SELECT 1
                            FROM app.account_otp_defence_refs
                            WHERE account_id = NEW.account_id
                                AND identifier = NEW.last_mutation_id
                                AND identifier_kind = 'attempt'
                                AND purpose = 'new_email_for_change'
                                AND email_identity_id = NEW.new_email_for_change_email_identity_id
                                AND challenge_id = NEW.new_email_for_change_challenge_id
                                AND resulting_generation = NEW.generation
                                AND recorded_at = NEW.new_email_for_change_in_flight_begun_at
                        ))
                    OR (NEW.defensive_old_email_in_flight_attempt_id = NEW.last_mutation_id
                    AND NOT EXISTS (
                            SELECT 1
                            FROM app.account_otp_defence_refs
                            WHERE account_id = NEW.account_id
                                AND identifier = NEW.last_mutation_id
                                AND identifier_kind = 'attempt'
                                AND purpose = 'defensive_old_email'
                                AND email_identity_id = NEW.defensive_old_email_email_identity_id
                                AND challenge_id = NEW.defensive_old_email_challenge_id
                                AND resulting_generation = NEW.generation
                                AND recorded_at = NEW.defensive_old_email_in_flight_begun_at
                        ))
                ))
                OR (NEW.sign_in_challenge_id IS NOT NULL
                    AND NOT EXISTS (
                            SELECT 1
                            FROM app.account_otp_defence_refs
                            WHERE account_id = NEW.account_id
                                AND identifier = NEW.sign_in_challenge_id
                                AND identifier_kind = 'challenge'
                                AND purpose = 'sign_in'
                                AND email_identity_id = NEW.sign_in_email_identity_id
                                AND challenge_id IS NULL
                                AND recorded_at = NEW.sign_in_issued_at
                        ))
                OR (NEW.account_creation_challenge_id IS NOT NULL
                    AND NOT EXISTS (
                            SELECT 1
                            FROM app.account_otp_defence_refs
                            WHERE account_id = NEW.account_id
                                AND identifier = NEW.account_creation_challenge_id
                                AND identifier_kind = 'challenge'
                                AND purpose = 'account_creation'
                                AND email_identity_id = NEW.account_creation_email_identity_id
                                AND challenge_id IS NULL
                                AND recorded_at = NEW.account_creation_issued_at
                        ))
                OR (NEW.old_email_for_change_challenge_id IS NOT NULL
                    AND NOT EXISTS (
                            SELECT 1
                            FROM app.account_otp_defence_refs
                            WHERE account_id = NEW.account_id
                                AND identifier = NEW.old_email_for_change_challenge_id
                                AND identifier_kind = 'challenge'
                                AND purpose = 'old_email_for_change'
                                AND email_identity_id = NEW.old_email_for_change_email_identity_id
                                AND challenge_id IS NULL
                                AND recorded_at = NEW.old_email_for_change_issued_at
                        ))
                OR (NEW.new_email_for_change_challenge_id IS NOT NULL
                    AND NOT EXISTS (
                            SELECT 1
                            FROM app.account_otp_defence_refs
                            WHERE account_id = NEW.account_id
                                AND identifier = NEW.new_email_for_change_challenge_id
                                AND identifier_kind = 'challenge'
                                AND purpose = 'new_email_for_change'
                                AND email_identity_id = NEW.new_email_for_change_email_identity_id
                                AND challenge_id IS NULL
                                AND recorded_at = NEW.new_email_for_change_issued_at
                        ))
                OR (NEW.defensive_old_email_challenge_id IS NOT NULL
                    AND NOT EXISTS (
                            SELECT 1
                            FROM app.account_otp_defence_refs
                            WHERE account_id = NEW.account_id
                                AND identifier = NEW.defensive_old_email_challenge_id
                                AND identifier_kind = 'challenge'
                                AND purpose = 'defensive_old_email'
                                AND email_identity_id = NEW.defensive_old_email_email_identity_id
                                AND challenge_id IS NULL
                                AND recorded_at = NEW.defensive_old_email_issued_at
                        ))
                OR (NEW.sign_in_in_flight_attempt_id IS NOT NULL
                    AND NOT EXISTS (
                            SELECT 1
                            FROM app.account_otp_defence_refs
                            WHERE account_id = NEW.account_id
                                AND identifier = NEW.sign_in_in_flight_attempt_id
                                AND identifier_kind = 'attempt'
                                AND purpose = 'sign_in'
                                AND email_identity_id = NEW.sign_in_email_identity_id
                                AND challenge_id = NEW.sign_in_challenge_id
                                AND recorded_at = NEW.sign_in_in_flight_begun_at
                        ))
                OR (NEW.account_creation_in_flight_attempt_id IS NOT NULL
                    AND NOT EXISTS (
                            SELECT 1
                            FROM app.account_otp_defence_refs
                            WHERE account_id = NEW.account_id
                                AND identifier = NEW.account_creation_in_flight_attempt_id
                                AND identifier_kind = 'attempt'
                                AND purpose = 'account_creation'
                                AND email_identity_id = NEW.account_creation_email_identity_id
                                AND challenge_id = NEW.account_creation_challenge_id
                                AND recorded_at = NEW.account_creation_in_flight_begun_at
                        ))
                OR (NEW.old_email_for_change_in_flight_attempt_id IS NOT NULL
                    AND NOT EXISTS (
                            SELECT 1
                            FROM app.account_otp_defence_refs
                            WHERE account_id = NEW.account_id
                                AND identifier = NEW.old_email_for_change_in_flight_attempt_id
                                AND identifier_kind = 'attempt'
                                AND purpose = 'old_email_for_change'
                                AND email_identity_id = NEW.old_email_for_change_email_identity_id
                                AND challenge_id = NEW.old_email_for_change_challenge_id
                                AND recorded_at = NEW.old_email_for_change_in_flight_begun_at
                        ))
                OR (NEW.new_email_for_change_in_flight_attempt_id IS NOT NULL
                    AND NOT EXISTS (
                            SELECT 1
                            FROM app.account_otp_defence_refs
                            WHERE account_id = NEW.account_id
                                AND identifier = NEW.new_email_for_change_in_flight_attempt_id
                                AND identifier_kind = 'attempt'
                                AND purpose = 'new_email_for_change'
                                AND email_identity_id = NEW.new_email_for_change_email_identity_id
                                AND challenge_id = NEW.new_email_for_change_challenge_id
                                AND recorded_at = NEW.new_email_for_change_in_flight_begun_at
                        ))
                OR (NEW.defensive_old_email_in_flight_attempt_id IS NOT NULL
                    AND NOT EXISTS (
                            SELECT 1
                            FROM app.account_otp_defence_refs
                            WHERE account_id = NEW.account_id
                                AND identifier = NEW.defensive_old_email_in_flight_attempt_id
                                AND identifier_kind = 'attempt'
                                AND purpose = 'defensive_old_email'
                                AND email_identity_id = NEW.defensive_old_email_email_identity_id
                                AND challenge_id = NEW.defensive_old_email_challenge_id
                                AND recorded_at = NEW.defensive_old_email_in_flight_begun_at
                        ))
                OR (NEW.last_attempt_id IS NOT NULL
                    AND NOT EXISTS (
                            SELECT 1
                            FROM app.account_otp_defence_refs
                            WHERE account_id = NEW.account_id
                                AND identifier = NEW.last_attempt_id
                                AND identifier_kind = 'attempt'
                                AND challenge_id = NEW.last_attempt_challenge_id
                        ))
            )
        THEN
            PERFORM app.guard_fail();
        END IF;
    ELSE
        SELECT * INTO head_row
        FROM app.account_otp_defences
        WHERE account_id = NEW.account_id;
        IF head_row.account_id IS NULL
            OR NEW.resulting_generation > head_row.generation
            OR NEW.recorded_at > head_row.last_event_at
        THEN
            PERFORM app.guard_fail();
        END IF;
    END IF;
    RETURN NULL;
END;
$$;

CREATE CONSTRAINT TRIGGER trg_account_otp_defences_valid
    AFTER INSERT OR UPDATE ON app.account_otp_defences
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION app.validate_account_otp_defences();

CREATE CONSTRAINT TRIGGER trg_account_otp_defence_refs_valid
    AFTER INSERT ON app.account_otp_defence_refs
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION app.validate_account_otp_defences();

-- ---------------------------------------------------------------------
-- Append-after-grants ACL for this slice's own objects. Slice
-- 0019 granted nothing on objects that did not exist yet and
-- its default privileges already start owner-created tables
-- and functions in schema app with no PUBLIC access; the
-- revokes below restate that explicitly for the new objects,
-- then the app role receives exactly the privileges the guards
-- gate: select, insert and update on the head (delete is
-- guard-blocked and ungranted) and select and insert on the
-- append-only references. The worker role receives nothing on
-- either table: OTP defence state is account security metadata
-- it never reads. Guard and validator functions run as
-- triggers and need no EXECUTE grant for the invoking role;
-- PUBLIC EXECUTE is revoked and nothing is granted. No
-- TRUNCATE, REFERENCES, TRIGGER, MAINTAIN, CREATE or GRANT
-- OPTION anywhere in this block.
-- ---------------------------------------------------------------------
REVOKE ALL ON TABLE app.account_otp_defences FROM PUBLIC;
REVOKE ALL ON TABLE app.account_otp_defence_refs FROM PUBLIC;
REVOKE ALL ON FUNCTION app.guard_account_otp_defences()
    FROM PUBLIC;
REVOKE ALL ON FUNCTION app.guard_account_otp_defence_refs()
    FROM PUBLIC;
REVOKE ALL ON FUNCTION app.validate_account_otp_defences()
    FROM PUBLIC;

GRANT SELECT, INSERT, UPDATE
    ON app.account_otp_defences TO duetvault_app;
GRANT SELECT, INSERT
    ON app.account_otp_defence_refs TO duetvault_app;

COMMIT;

