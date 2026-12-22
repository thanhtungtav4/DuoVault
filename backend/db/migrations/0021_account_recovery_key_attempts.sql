-- DuetVault account recovery key attempts schema, slice 0021.
-- DRAFT / NHAP: NOT APPLIED, NOT PARSER-VERIFIED.
-- Chua ap dung vao bat ky co so du lieu nao, chua duoc kiem chung
-- bang trinh phan tich cu phap cua PostgreSQL 17, va khong phai
-- bang chung cho bat ky cong kiem soat nao (khong tick gate, khong
-- phai bang chung G0/G1).
-- Target dialect: PostgreSQL 17, plain SQL only. This is the
-- second append-after-grants slice: it runs only after bootstrap
-- 0000 and migrations 0001..0020, applied only by the future G1
-- migration executor in the same single pinned session that ran
-- the chain (connected as duetvault_migrator with SET ROLE
-- duetvault_owner already issued, search_path pinned to '',
-- advisory lock held, session_replication_role at its 'origin'
-- default, files sent byte-identical with the runner equivalent
-- of ON_ERROR_STOP). Slice 0019 is immutable: its preflight
-- asserted the inventory and the applied rows at its own point
-- in the chain and granted nothing on objects that did not exist
-- yet, so this slice carries its own fail-closed preflight (the
-- exact session and roles, the exact 21 applied rows
-- 1:0001_foundation.sql through
-- 21:0021_account_recovery_key_attempts.sql including this
-- file's own row, which the executor inserts in the same
-- transaction before sending the file, the owner-owned schema
-- app and the accounts and guard_fail prerequisites, and no
-- pre-existing recovery key attempts object) and its own ACL
-- block for its own tables and functions at the end of the
-- file. It asserts neither the 0019 inventory nor its grant
-- matrix again. Running the chain by hand (for example in psql)
-- is not a valid path: without executor-created state this file
-- fails its preflight on purpose. No ALTER: this slice only
-- adds its two tables, three guard and validator functions and
-- their triggers, then revokes PUBLIC and grants the app role
-- exactly the privileges its guards already gate.
-- Identifiers are application-generated uuid values supplied
-- explicitly by the caller; every value is supplied, none
-- implied and no column carries a default. All instants are
-- timestamptz at whole seconds. Closed value sets are text plus
-- CHECK constraints, and no Unknown value of any domain enum
-- has a literal. This slice stores one head row per account
-- flattening the twelve axes of the domain
-- AccountRecoveryKeyAttemptsRecord (the recovery key version,
-- the consecutive failure chain with its last failure and
-- cooldown instants, the in-flight attempt, the last recorded
-- attempt, the last event instant and the generation) plus two
-- database-only last mutation axes that name the merged domain
-- transition which produced the row, and one append-only
-- reference row per admitted attempt and per applied rotation
-- in a single raw identifier namespace per account. It stores
-- no created_at, no updated_at and never the recovery key
-- itself or any material derived from it, a credential, a
-- token, a session, a digest or any user-facing content.
-- Genesis is lazy and fail-closed: the head row is created at
-- the account's first recovery key presentation, in the exact
-- empty genesis shape at the then-current key version. An
-- account with no head row is unknown, never a zero failure
-- chain: this migration backfills nothing, no default and no
-- trigger creates a head row, and a missing row must be treated
-- as restricted until the lazy genesis bundle creates it.
-- State guards (end of file) enforce, in the database itself:
-- RK-B1 lazy genesis insert only (generation 1, failure chain
-- zero, in-flight, last attempt and last mutation axes all
-- null, the last event instant inside the database clock
-- window, the accounts row read under a share lock for
-- presence only with no created instant comparison, no
-- backfill and no operation ledger entry demanded, so an
-- account that predates this slice gains its aggregate at its
-- first presentation and a missing aggregate stays unknown);
-- RK-B2 CAS update exactly one generation step, the account
-- immutable, the key version immutable except the one rotation
-- step, the event instant never moving backwards inside the
-- database clock window, in exactly one of seven closed merged
-- transitions mirroring the domain calls that mutate -- a
-- fresh begin keeping the chain through its cooldown or
-- decaying it to zero at the thirty day mark, a begin after
-- the in-flight attempt expired counting that failure at the
-- expiry instant with decay judged there and again at the
-- observation instant before the new admission, a succeeded
-- outcome inside the attempt TTL resetting the chain, a failed
-- outcome inside the TTL decaying before it counts, an
-- expire-only observation counting the expired attempt as one
-- failure, a rotation with no attempt in flight stepping the
-- version and resetting the chain through any cooldown, and a
-- rotation after expiry stepping the version and resetting the
-- chain with the expired attempt recorded as the last failure
-- -- with DELETE blocked on the head and every no-write
-- rejection, idempotent begin and already-recorded outcome
-- never reaching an update; RK-B3 the append-only reference
-- namespace (primary key account plus raw identifier across
-- both attempt and rotation kinds, so an A-B-A replay of an
-- older identifier, including across the two kinds, collides
-- forever; a reference row is insertable only exact against
-- the head last mutation it records, read under a share lock,
-- and is never updatable, deletable or purged); RK-B4 the
-- CHECK matrices mirroring domain rehydrate null-safe (nil
-- uuid rejected on every identifier axis, whole seconds, the
-- failure chain zero exactly when its instants are null and
-- positive only on the exact cooldown schedule with the last
-- attempt failed, the in-flight and last attempt axes
-- all-or-none with the begun instant the event instant at or
-- after the last failure and cooldown instants and distinct
-- from the last attempt, the closed purpose, outcome and last
-- mutation sets, the last mutation matrix two-way by kind
-- with generation 1 exactly the genesis shape, the generation
-- floor of the failure chain and the attempt axes, and the
-- version, generation and failure ceilings); RK-B5 the write
-- protocol and lock order the guards rely on (ledger heads of
-- the prior layers locked before the layer 5 source
-- aggregates; within layer 5, first every account lock head
-- in ascending account identifier order, each immediately
-- followed by its operation and history rows, and only then
-- every recovery key attempts head in ascending account
-- identifier order, each immediately followed by its
-- reference row -- the two head phases are never interleaved
-- per account -- then the email change, cloud connection and
-- space rows and the
-- remaining layer 5 aggregates in their established order, and
-- audit, outbox and operation-ledger entries only after that;
-- see design note); RK-B6 the deferred commit validator on
-- both tables (the exact reference row present for every
-- queued head snapshot that carries an in-flight attempt or a
-- rotation, an attempt reference present for the last recorded
-- attempt of every queued non-genesis snapshot, genesis
-- skipped, and a queued reference never ahead of the current
-- head in generation, key version or recorded instant, so a
-- reference dropped from the namespace cannot commit behind a
-- later mutation; no operation ledger entry is demanded of
-- this slice); RK-B7 slice conventions and the
-- append-after-grants ACL (uuid, clock window at the genesis
-- and update points, generic guard errors, no defaults, no
-- secret or content columns, PUBLIC revoked on the new tables
-- and functions, the app role granted select, insert and
-- update on the head and select and insert on the references,
-- the worker role granted nothing, no grant option, checked
-- statically by inventory, hash, marker and grant matrix).
-- Whether a presented key is correct, the admission discipline
-- of one key check per attempt, assertion minting, audit and
-- notification recipients and every effect of a transition are
-- the caller's side; see design note.

BEGIN;

-- ---------------------------------------------------------------------
-- Preflight, fail-closed, in the append-after-grants shape: the
-- exact executor session and roles of slice 0019, the exact 21
-- applied rows including this file's own row, schema app owned
-- by the owner, the two prerequisites this slice references
-- present and owner-owned, and no pre-existing recovery key
-- attempts table or function a planted object could hide
-- behind. Drift in the earlier inventory or grant matrix after
-- those slices ran is not re-asserted here: it rests on the
-- reviewed chain, the executor state assert and operations, as
-- recorded in the design note. The one generic preflight error
-- carries no detail.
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
        RAISE EXCEPTION
            'duetvault recovery key attempts preflight failed';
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
        RAISE EXCEPTION
            'duetvault recovery key attempts preflight failed';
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
        RAISE EXCEPTION
            'duetvault recovery key attempts preflight failed';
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
        RAISE EXCEPTION
            'duetvault recovery key attempts preflight failed';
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
        RAISE EXCEPTION
            'duetvault recovery key attempts preflight failed';
    END IF;
    -- Schemas app and migration belong to the owner, the state
    -- table belongs to the owner, and the applied rows are
    -- exactly the 21 version and name pairs of the chain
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
            FROM migration.applied_migrations) <> 21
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
                    '21:0021_account_recovery_key_attempts.sql'] THEN
        RAISE EXCEPTION
            'duetvault recovery key attempts preflight failed';
    END IF;
    -- The prerequisites this slice references exist in schema
    -- app under the owner, and no recovery key attempts table
    -- or function pre-exists: a planted object with the slice
    -- names fails here instead of being adopted by the creates
    -- below.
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
                    'account_recovery_key_attempts',
                    'account_recovery_key_attempt_refs'))
        OR EXISTS (
            SELECT 1 FROM pg_proc
            WHERE pronamespace = app_schema_oid
                AND proname IN (
                    'guard_account_recovery_key_attempts',
                    'guard_account_recovery_key_attempt_refs',
                    'validate_account_recovery_key_attempts')) THEN
        RAISE EXCEPTION
            'duetvault recovery key attempts preflight failed';
    END IF;
END
$$;

-- ---------------------------------------------------------------------
-- account_recovery_key_attempts: one row per account,
-- flattening the twelve domain record axes in record order,
-- then the two database-only last mutation axes. The account
-- identifier is the primary key and a foreign key. The failure
-- chain matrix is two-way: a zero chain carries no last
-- failure or cooldown instant, and a positive chain carries
-- both with the cooldown instant exactly the last failure
-- instant plus the closed schedule (no wait through four
-- failures, then 900, 3600, 14400 and 43200 seconds, then the
-- 86400 second cap), the last failure no later than the last
-- event and the last recorded attempt failed. The in-flight
-- axes are all-or-none with the begun instant exactly the last
-- event instant, at or after the last failure and cooldown
-- instants, and the in-flight identifier distinct from the
-- last recorded one; the last attempt axes are all-or-none.
-- The last mutation matrix is two-way by kind: no mutation is
-- exactly the empty genesis shape at generation 1; a begun
-- mutation names the in-flight attempt; an expired or outcome
-- mutation names the last recorded attempt with its outcome,
-- a failed outcome carrying a positive chain whose last
-- failure is the event instant and a succeeded outcome a zero
-- chain; a rotation mutation names an identifier distinct
-- from the last recorded attempt on a zero chain with nothing
-- in flight. Every non-genesis shape sits above generation 1.
-- The generation floor mirrors domain rehydrate: a positive
-- chain of n failures needs generation at least n plus two, a
-- zero chain with an in-flight attempt and a last failed
-- attempt at least three (the merged begin-after-expire late
-- decay observation counts the expired failure, decays the
-- chain back to zero and admits the new attempt in one
-- mutation, so generation three is reachable and must not be
-- rejected), a zero chain with an in-flight attempt and a
-- last succeeded attempt at least four (that last success
-- needed its own admission and outcome mutations before the
-- current admission), only an in-flight attempt at least two,
-- only a last attempt at least three. All matrix checks are
-- null-safe: the whole disjunction must be true, never merely
-- not false.
-- ---------------------------------------------------------------------
CREATE TABLE app.account_recovery_key_attempts (
    account_id uuid NOT NULL,
    recovery_key_version bigint NOT NULL,
    consecutive_failures bigint NOT NULL,
    last_failure_at timestamptz,
    cooldown_until timestamptz,
    in_flight_attempt_id uuid,
    in_flight_purpose text,
    in_flight_begun_at timestamptz,
    last_attempt_id uuid,
    last_attempt_outcome text,
    last_event_at timestamptz NOT NULL,
    generation bigint NOT NULL,
    last_mutation_kind text,
    last_mutation_id uuid,
    CONSTRAINT pk_account_recovery_key_attempts
        PRIMARY KEY (account_id),
    CONSTRAINT fk_account_recovery_key_attempts_account
        FOREIGN KEY (account_id)
        REFERENCES app.accounts (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT ck_account_recovery_key_attempts_ids_not_nil
        CHECK (
        account_id
            <> '00000000-0000-0000-0000-000000000000'::uuid
        AND in_flight_attempt_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND last_attempt_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND last_mutation_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
    ),
    CONSTRAINT ck_account_recovery_key_attempts_version CHECK (
        recovery_key_version BETWEEN 1 AND 1000000000
    ),
    CONSTRAINT ck_account_recovery_key_attempts_failures CHECK (
        consecutive_failures BETWEEN 0 AND 4294967295
    ),
    CONSTRAINT ck_account_recovery_key_attempts_generation
        CHECK (
        generation BETWEEN 1 AND 1000000000
    ),
    -- The closed purpose set of the domain. Every purpose
    -- shares the one failure chain of the account.
    CONSTRAINT ck_account_recovery_key_attempts_purpose CHECK (
        in_flight_purpose IS NULL
        OR in_flight_purpose IN (
            'enroll_device', 'promote_primary',
            'reauthentication', 'email_change_lost_old',
            'rotate_recovery_key', 'verify_check'
        )
    ),
    CONSTRAINT ck_account_recovery_key_attempts_outcome CHECK (
        last_attempt_outcome IS NULL
        OR last_attempt_outcome IN ('succeeded', 'failed')
    ),
    CONSTRAINT ck_account_recovery_key_attempts_mutation_kind
        CHECK (
        last_mutation_kind IS NULL
        OR last_mutation_kind IN (
            'attempt_begun', 'attempt_expired',
            'outcome_succeeded', 'outcome_failed', 'key_rotated'
        )
    ),
    CONSTRAINT ck_account_recovery_key_attempts_whole_seconds
        CHECK (
        EXTRACT(EPOCH FROM last_event_at)
            = FLOOR(EXTRACT(EPOCH FROM last_event_at))
        AND (last_failure_at IS NULL
            OR EXTRACT(EPOCH FROM last_failure_at)
                = FLOOR(EXTRACT(EPOCH FROM last_failure_at)))
        AND (cooldown_until IS NULL
            OR EXTRACT(EPOCH FROM cooldown_until)
                = FLOOR(EXTRACT(EPOCH FROM cooldown_until)))
        AND (in_flight_begun_at IS NULL
            OR EXTRACT(EPOCH FROM in_flight_begun_at)
                = FLOOR(EXTRACT(EPOCH FROM
                    in_flight_begun_at)))
    ),
    -- The failure chain matrix, two-way, with the cooldown
    -- schedule exact as an epoch difference, never by adding
    -- an interval, so no timezone or daylight rule can shift
    -- it.
    CONSTRAINT ck_account_recovery_key_attempts_chain CHECK (
        ((
            (
                consecutive_failures = 0
                AND last_failure_at IS NULL
                AND cooldown_until IS NULL
            )
            OR (
                consecutive_failures > 0
                AND last_failure_at IS NOT NULL
                AND cooldown_until IS NOT NULL
                AND EXTRACT(EPOCH FROM cooldown_until)
                    - EXTRACT(EPOCH FROM last_failure_at)
                    = CASE
                        WHEN consecutive_failures <= 4 THEN 0
                        WHEN consecutive_failures = 5 THEN 900
                        WHEN consecutive_failures = 6 THEN 3600
                        WHEN consecutive_failures = 7 THEN 14400
                        WHEN consecutive_failures = 8 THEN 43200
                        ELSE 86400
                    END
                AND last_failure_at <= last_event_at
                AND last_attempt_outcome = 'failed'
            )
        ) IS TRUE)
    ),
    -- The in-flight matrix, all-or-none, with the begun
    -- instant the event instant (admission is the last
    -- mutation) and never inside the cooldown it was admitted
    -- after.
    CONSTRAINT ck_account_recovery_key_attempts_in_flight CHECK (
        ((
            (
                in_flight_attempt_id IS NULL
                AND in_flight_purpose IS NULL
                AND in_flight_begun_at IS NULL
            )
            OR (
                in_flight_attempt_id IS NOT NULL
                AND in_flight_purpose IS NOT NULL
                AND in_flight_begun_at IS NOT NULL
                AND in_flight_begun_at = last_event_at
                AND (last_failure_at IS NULL
                    OR in_flight_begun_at >= last_failure_at)
                AND (cooldown_until IS NULL
                    OR in_flight_begun_at >= cooldown_until)
                AND (last_attempt_id IS NULL
                    OR in_flight_attempt_id <> last_attempt_id)
            )
        ) IS TRUE)
    ),
    CONSTRAINT ck_account_recovery_key_attempts_last CHECK (
        ((
            (
                last_attempt_id IS NULL
                AND last_attempt_outcome IS NULL
            )
            OR (
                last_attempt_id IS NOT NULL
                AND last_attempt_outcome IS NOT NULL
            )
        ) IS TRUE)
    ),
    -- The last mutation matrix, two-way by kind, pinning the
    -- mutation axes exact against the shape the transition
    -- produced. Generation 1 is exactly the genesis shape;
    -- every recorded mutation sits above it.
    CONSTRAINT ck_account_recovery_key_attempts_mutation CHECK (
        ((
            (
                last_mutation_kind IS NULL
                AND last_mutation_id IS NULL
                AND generation = 1
                AND consecutive_failures = 0
                AND last_failure_at IS NULL
                AND cooldown_until IS NULL
                AND in_flight_attempt_id IS NULL
                AND in_flight_purpose IS NULL
                AND in_flight_begun_at IS NULL
                AND last_attempt_id IS NULL
                AND last_attempt_outcome IS NULL
            )
            OR (
                last_mutation_kind = 'attempt_begun'
                AND generation > 1
                AND last_mutation_id = in_flight_attempt_id
                AND (last_attempt_id IS NULL
                    OR last_mutation_id <> last_attempt_id)
            )
            OR (
                last_mutation_kind = 'attempt_expired'
                AND generation > 1
                AND last_mutation_id = last_attempt_id
                AND last_attempt_outcome = 'failed'
                AND in_flight_attempt_id IS NULL
                AND in_flight_purpose IS NULL
                AND in_flight_begun_at IS NULL
            )
            OR (
                last_mutation_kind = 'outcome_succeeded'
                AND generation > 1
                AND last_mutation_id = last_attempt_id
                AND last_attempt_outcome = 'succeeded'
                AND consecutive_failures = 0
                AND in_flight_attempt_id IS NULL
                AND in_flight_purpose IS NULL
                AND in_flight_begun_at IS NULL
            )
            OR (
                last_mutation_kind = 'outcome_failed'
                AND generation > 1
                AND last_mutation_id = last_attempt_id
                AND last_attempt_outcome = 'failed'
                AND consecutive_failures > 0
                AND last_failure_at = last_event_at
                AND in_flight_attempt_id IS NULL
                AND in_flight_purpose IS NULL
                AND in_flight_begun_at IS NULL
            )
            OR (
                last_mutation_kind = 'key_rotated'
                AND generation > 1
                AND last_mutation_id IS NOT NULL
                AND consecutive_failures = 0
                AND in_flight_attempt_id IS NULL
                AND in_flight_purpose IS NULL
                AND in_flight_begun_at IS NULL
                AND (last_attempt_id IS NULL
                    OR last_mutation_id <> last_attempt_id)
            )
        ) IS TRUE)
    ),
    -- The generation floor of domain rehydrate: a zero chain
    -- with an in-flight attempt and a last failed attempt
    -- floors at three (merged begin-after-expire late decay),
    -- with a last succeeded attempt at four.
    CONSTRAINT ck_account_recovery_key_attempts_floor CHECK (
        ((
            generation >= CASE
                WHEN consecutive_failures > 0
                    THEN consecutive_failures + 2
                WHEN in_flight_attempt_id IS NOT NULL
                    AND last_attempt_outcome = 'failed' THEN 3
                WHEN in_flight_attempt_id IS NOT NULL
                    AND last_attempt_id IS NOT NULL THEN 4
                WHEN in_flight_attempt_id IS NOT NULL THEN 2
                WHEN last_attempt_id IS NOT NULL THEN 3
                ELSE 1
            END
        ) IS TRUE)
    )
);

-- ---------------------------------------------------------------------
-- account_recovery_key_attempt_refs: one append-only row per
-- admitted attempt and per applied rotation, the permanent
-- deduplication namespace of the aggregate. The primary key
-- (account_id, identifier) is the single raw identifier
-- namespace across both kinds, so an A-B-A replay of an older
-- attempt or rotation identifier, including one replayed
-- across the two kinds, collides forever and the caller
-- classifies it against the stored row exact without writing.
-- An attempt reference carries its closed purpose, the key
-- version it was admitted at, the generation its admission
-- produced and its begun instant; a rotation reference carries
-- no purpose, the new key version, the generation the rotation
-- produced and the rotation instant. Rows are never updated,
-- deleted or purged: the namespace is permanent.
-- ---------------------------------------------------------------------
CREATE TABLE app.account_recovery_key_attempt_refs (
    account_id uuid NOT NULL,
    identifier uuid NOT NULL,
    identifier_kind text NOT NULL,
    purpose text,
    recovery_key_version bigint NOT NULL,
    resulting_generation bigint NOT NULL,
    recorded_at timestamptz NOT NULL,
    CONSTRAINT pk_account_recovery_key_attempt_refs
        PRIMARY KEY (account_id, identifier),
    CONSTRAINT fk_account_recovery_key_attempt_refs_head
        FOREIGN KEY (account_id)
        REFERENCES app.account_recovery_key_attempts (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT ck_account_recovery_key_attempt_refs_ids_not_nil
        CHECK (
        account_id
            <> '00000000-0000-0000-0000-000000000000'::uuid
        AND identifier
            <> '00000000-0000-0000-0000-000000000000'::uuid
    ),
    CONSTRAINT ck_account_recovery_key_attempt_refs_kind CHECK (
        identifier_kind IN ('attempt', 'rotation')
    ),
    CONSTRAINT ck_account_recovery_key_attempt_refs_purpose
        CHECK (
        purpose IS NULL
        OR purpose IN (
            'enroll_device', 'promote_primary',
            'reauthentication', 'email_change_lost_old',
            'rotate_recovery_key', 'verify_check'
        )
    ),
    CONSTRAINT ck_account_recovery_key_attempt_refs_version
        CHECK (
        recovery_key_version BETWEEN 1 AND 1000000000
    ),
    CONSTRAINT
        ck_account_recovery_key_attempt_refs_generation CHECK (
        resulting_generation BETWEEN 2 AND 1000000000
    ),
    CONSTRAINT
        ck_account_recovery_key_attempt_refs_whole_seconds CHECK (
        EXTRACT(EPOCH FROM recorded_at)
            = FLOOR(EXTRACT(EPOCH FROM recorded_at))
    ),
    -- The purpose axis belongs to attempt references only.
    CONSTRAINT ck_account_recovery_key_attempt_refs_matrix
        CHECK (
        ((
            (
                identifier_kind = 'attempt'
                AND purpose IS NOT NULL
            )
            OR (
                identifier_kind = 'rotation'
                AND purpose IS NULL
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
-- transition; the database clock is the time truth. A
-- transaction that waits longer than that window must fail and
-- retry with a fresh instant; the no-write outcomes never
-- write, so they are unaffected.
-- Write protocol inside one bundle transaction: ledger heads
-- and entries are distinct steps. The heads of the prior
-- layers that the bundle touches are locked and written in
-- layer order before the layer 5 source aggregates; within
-- layer 5 every account lock head comes first (several
-- accounts in ascending account_id order, each head
-- immediately followed by its operation and history rows),
-- and only then every recovery key attempts head (several
-- accounts in ascending account_id order), each head
-- immediately followed by its reference row -- the lock-head
-- phase and the recovery-head phase are never interleaved
-- per account -- then the email change rows, the cloud
-- connection rows in ascending identifier order, the space
-- row and the remaining layer 5 aggregates in their
-- established order; audit entries, outbox entries and
-- operation-ledger entries are written only after layer 5,
-- never locking a ledger head for the first time at that step.
-- The recovery head sits directly after the account lock head
-- because a lock decides the restriction the rest of the
-- bundle reads and a recovery presentation is judged against
-- it, while the email change, cloud and space transitions
-- behind it may consume a verified recovery assertion the
-- same bundle records: a bundle that locked an email change
-- or a space first and the recovery head second would invert
-- against a presentation bundle locking its head first and
-- its consuming rows second, and the two would deadlock;
-- several accounts in one bundle take ascending account_id
-- order for the same reason. The guards rely on that order
-- only for their own rows: the head guard reads only the
-- accounts row presence at genesis, the reference guard reads
-- only its own head row under a share lock, and no guard reads
-- account state, lock state or any key material, which stays
-- the caller's side. Several transitions in one transaction
-- repeat the CAS step in effect order, each with its
-- reference row directly after its head update. The primary
-- keys are final under concurrency; no upsert anywhere, and a
-- unique conflict is a distinct PostgreSQL error, not the
-- generic guard error: the caller rolls back, maps it to a
-- generic outward code with constraint detail redacted, and
-- reclassifies in a fresh transaction against the stored
-- reference row.
-- ---------------------------------------------------------------------
CREATE FUNCTION app.guard_account_recovery_key_attempts()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    account_found uuid;
    now_epoch numeric;
    fresh_failures bigint;
    fresh_chain_ok boolean;
    expire_epoch numeric;
    expire_pre_failures bigint;
    expire_failures bigint;
    expire_schedule bigint;
    expire_chain_ok boolean;
    failed_failures bigint;
    failed_schedule bigint;
    failed_chain_ok boolean;
    zero_chain_ok boolean;
    max_failures bigint := 4294967295;
    branch_begin_fresh boolean;
    branch_begin_after_expire boolean;
    branch_outcome_succeeded boolean;
    branch_outcome_failed boolean;
    branch_expire_only boolean;
    branch_rotation boolean;
    branch_rotation_after_expire boolean;
BEGIN
    IF TG_OP = 'DELETE' THEN
        PERFORM app.guard_fail();
    ELSIF TG_OP = 'INSERT' THEN
        -- Lazy genesis only: generation 1, the failure chain
        -- zero, every attempt and last mutation axis null and
        -- the event instant inside the database clock window.
        -- The accounts row is read under a share lock and only
        -- its presence is demanded: no created instant
        -- equality, no account creation bundle and no
        -- operation ledger entry, so an account that predates
        -- this slice gains its aggregate at its first
        -- presentation at the then-current key version. This
        -- guard alone does not prove the authority to create
        -- the aggregate or the current key version: those are
        -- the caller's side, and genesis demands no reference
        -- row.
        SELECT account_id INTO account_found
        FROM app.accounts
        WHERE account_id = NEW.account_id
        FOR SHARE;
        IF account_found IS NULL
            OR NEW.generation <> 1
            OR NEW.consecutive_failures <> 0
            OR num_nonnulls(
                NEW.last_failure_at, NEW.cooldown_until,
                NEW.in_flight_attempt_id, NEW.in_flight_purpose,
                NEW.in_flight_begun_at, NEW.last_attempt_id,
                NEW.last_attempt_outcome, NEW.last_mutation_kind,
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
        -- inside the database clock window; keeping the same
        -- instant as the previous event is allowed on every
        -- transition, as in the domain monotonic clock. The
        -- key version moves only on the two rotation branches
        -- below. A no-write rejection, idempotent begin or
        -- already-recorded outcome never reaches this update,
        -- so a replayed write fails on the generation alone.
        IF NEW.generation <> OLD.generation + 1
            OR NEW.account_id <> OLD.account_id
            OR NEW.last_event_at < OLD.last_event_at
            OR NEW.last_event_at
                > clock_timestamp() + interval '60 seconds'
            OR NEW.last_event_at
                < clock_timestamp() - interval '300 seconds'
        THEN
            PERFORM app.guard_fail();
        END IF;
        -- The chain arithmetic of the domain, judged exact as
        -- epoch differences. Decay resets a positive chain
        -- once the judging instant is at least thirty days
        -- after the last failure. A fresh begin and a failed
        -- outcome judge decay at the event instant; an expired
        -- attempt counts its failure at the expiry instant,
        -- begun plus the attempt TTL, with decay judged there
        -- before counting and again at the observation instant
        -- after counting, so a late observation can decay the
        -- just-counted chain straight back to zero.
        now_epoch := EXTRACT(EPOCH FROM NEW.last_event_at);
        fresh_failures := CASE
            WHEN OLD.consecutive_failures > 0
                AND now_epoch
                    - EXTRACT(EPOCH FROM OLD.last_failure_at)
                    >= 2592000
                THEN 0
            ELSE OLD.consecutive_failures
        END;
        fresh_chain_ok := NEW.consecutive_failures
                = fresh_failures
            AND (
                (
                    fresh_failures = 0
                    AND NEW.last_failure_at IS NULL
                    AND NEW.cooldown_until IS NULL
                )
                OR (
                    fresh_failures > 0
                    AND EXTRACT(EPOCH FROM NEW.last_failure_at)
                        = EXTRACT(EPOCH FROM
                            OLD.last_failure_at)
                    AND EXTRACT(EPOCH FROM NEW.cooldown_until)
                        = EXTRACT(EPOCH FROM OLD.cooldown_until)
                )
            );
        expire_epoch := EXTRACT(EPOCH FROM
            OLD.in_flight_begun_at) + 120;
        expire_pre_failures := CASE
            WHEN OLD.consecutive_failures > 0
                AND expire_epoch
                    - EXTRACT(EPOCH FROM OLD.last_failure_at)
                    >= 2592000
                THEN 0
            ELSE OLD.consecutive_failures
        END;
        expire_failures := CASE
            WHEN now_epoch - expire_epoch >= 2592000 THEN 0
            ELSE expire_pre_failures + 1
        END;
        expire_schedule := CASE
            WHEN expire_pre_failures + 1 <= 4 THEN 0
            WHEN expire_pre_failures + 1 = 5 THEN 900
            WHEN expire_pre_failures + 1 = 6 THEN 3600
            WHEN expire_pre_failures + 1 = 7 THEN 14400
            WHEN expire_pre_failures + 1 = 8 THEN 43200
            ELSE 86400
        END;
        expire_chain_ok := NEW.consecutive_failures
                = expire_failures
            AND (
                (
                    expire_failures = 0
                    AND NEW.last_failure_at IS NULL
                    AND NEW.cooldown_until IS NULL
                )
                OR (
                    expire_failures > 0
                    AND EXTRACT(EPOCH FROM NEW.last_failure_at)
                        = expire_epoch
                    AND EXTRACT(EPOCH FROM NEW.cooldown_until)
                        = expire_epoch + expire_schedule
                )
            );
        failed_failures := fresh_failures + 1;
        failed_schedule := CASE
            WHEN failed_failures <= 4 THEN 0
            WHEN failed_failures = 5 THEN 900
            WHEN failed_failures = 6 THEN 3600
            WHEN failed_failures = 7 THEN 14400
            WHEN failed_failures = 8 THEN 43200
            ELSE 86400
        END;
        failed_chain_ok := NEW.consecutive_failures
                = failed_failures
            AND EXTRACT(EPOCH FROM NEW.last_failure_at)
                = now_epoch
            AND EXTRACT(EPOCH FROM NEW.cooldown_until)
                = now_epoch + failed_schedule;
        zero_chain_ok := NEW.consecutive_failures = 0
            AND NEW.last_failure_at IS NULL
            AND NEW.cooldown_until IS NULL;
        -- Exactly one of seven closed merged transitions,
        -- mirroring the domain calls that mutate. A fresh
        -- begin admits a new attempt at the event instant
        -- with the chain kept exact through its cooldown or
        -- decayed to zero, never inside a live cooldown. A
        -- begin after expiry first counts the expired attempt
        -- as one failure and then admits the new attempt only
        -- once the resulting cooldown has passed or decayed
        -- away. A succeeded outcome inside the TTL resets the
        -- chain; a failed outcome inside the TTL decays
        -- before it counts at the event instant. An
        -- expire-only observation counts the expired attempt
        -- and admits nothing, whatever rejection followed it.
        -- A rotation steps the version once and resets the
        -- chain through any cooldown, with nothing in flight
        -- or after counting the expired attempt into the last
        -- recorded failure. Counting a failure at the chain
        -- ceiling is the domain overflow error and matches no
        -- counting branch; rotation alone may pass the
        -- ceiling, because it resets instead of counting. A
        -- begin or rotation identifier distinct from the last
        -- recorded attempt, the expired attempt and the
        -- recorded mutation is demanded here; older identifier
        -- reuse is closed by the reference namespace and the
        -- deferred validator.
        branch_begin_fresh := COALESCE((
            OLD.in_flight_attempt_id IS NULL
            AND NEW.last_mutation_kind = 'attempt_begun'
            AND NEW.in_flight_attempt_id IS NOT NULL
            AND NEW.in_flight_attempt_id
                IS DISTINCT FROM OLD.last_attempt_id
            AND NEW.in_flight_attempt_id
                IS DISTINCT FROM OLD.last_mutation_id
            AND NEW.last_mutation_id = NEW.in_flight_attempt_id
            AND NEW.in_flight_purpose IS NOT NULL
            AND NEW.in_flight_begun_at = NEW.last_event_at
            AND NEW.last_attempt_id
                IS NOT DISTINCT FROM OLD.last_attempt_id
            AND NEW.last_attempt_outcome
                IS NOT DISTINCT FROM OLD.last_attempt_outcome
            AND NEW.recovery_key_version
                = OLD.recovery_key_version
            AND fresh_chain_ok
            AND (
                fresh_failures = 0
                OR now_epoch
                    >= EXTRACT(EPOCH FROM OLD.cooldown_until)
            )
        ), FALSE);
        branch_begin_after_expire := COALESCE((
            OLD.in_flight_attempt_id IS NOT NULL
            AND now_epoch >= expire_epoch
            AND expire_pre_failures < max_failures
            AND NEW.last_mutation_kind = 'attempt_begun'
            AND NEW.in_flight_attempt_id IS NOT NULL
            AND NEW.in_flight_attempt_id
                IS DISTINCT FROM OLD.in_flight_attempt_id
            AND NEW.in_flight_attempt_id
                IS DISTINCT FROM OLD.last_attempt_id
            AND NEW.last_mutation_id = NEW.in_flight_attempt_id
            AND NEW.in_flight_purpose IS NOT NULL
            AND NEW.in_flight_begun_at = NEW.last_event_at
            AND NEW.last_attempt_id = OLD.in_flight_attempt_id
            AND NEW.last_attempt_outcome = 'failed'
            AND NEW.recovery_key_version
                = OLD.recovery_key_version
            AND expire_chain_ok
            AND (
                expire_failures = 0
                OR now_epoch >= expire_epoch + expire_schedule
            )
        ), FALSE);
        branch_outcome_succeeded := COALESCE((
            OLD.in_flight_attempt_id IS NOT NULL
            AND now_epoch < expire_epoch
            AND NEW.last_mutation_kind = 'outcome_succeeded'
            AND NEW.last_mutation_id = OLD.in_flight_attempt_id
            AND num_nonnulls(
                NEW.in_flight_attempt_id, NEW.in_flight_purpose,
                NEW.in_flight_begun_at
            ) = 0
            AND NEW.last_attempt_id = OLD.in_flight_attempt_id
            AND NEW.last_attempt_outcome = 'succeeded'
            AND NEW.recovery_key_version
                = OLD.recovery_key_version
            AND zero_chain_ok
        ), FALSE);
        branch_outcome_failed := COALESCE((
            OLD.in_flight_attempt_id IS NOT NULL
            AND now_epoch < expire_epoch
            AND fresh_failures < max_failures
            AND NEW.last_mutation_kind = 'outcome_failed'
            AND NEW.last_mutation_id = OLD.in_flight_attempt_id
            AND num_nonnulls(
                NEW.in_flight_attempt_id, NEW.in_flight_purpose,
                NEW.in_flight_begun_at
            ) = 0
            AND NEW.last_attempt_id = OLD.in_flight_attempt_id
            AND NEW.last_attempt_outcome = 'failed'
            AND NEW.recovery_key_version
                = OLD.recovery_key_version
            AND failed_chain_ok
        ), FALSE);
        branch_expire_only := COALESCE((
            OLD.in_flight_attempt_id IS NOT NULL
            AND now_epoch >= expire_epoch
            AND expire_pre_failures < max_failures
            AND NEW.last_mutation_kind = 'attempt_expired'
            AND NEW.last_mutation_id = OLD.in_flight_attempt_id
            AND num_nonnulls(
                NEW.in_flight_attempt_id, NEW.in_flight_purpose,
                NEW.in_flight_begun_at
            ) = 0
            AND NEW.last_attempt_id = OLD.in_flight_attempt_id
            AND NEW.last_attempt_outcome = 'failed'
            AND NEW.recovery_key_version
                = OLD.recovery_key_version
            AND expire_chain_ok
        ), FALSE);
        branch_rotation := COALESCE((
            OLD.in_flight_attempt_id IS NULL
            AND NEW.last_mutation_kind = 'key_rotated'
            AND NEW.last_mutation_id IS NOT NULL
            AND NEW.last_mutation_id
                IS DISTINCT FROM OLD.last_attempt_id
            AND NEW.last_mutation_id
                IS DISTINCT FROM OLD.last_mutation_id
            AND num_nonnulls(
                NEW.in_flight_attempt_id, NEW.in_flight_purpose,
                NEW.in_flight_begun_at
            ) = 0
            AND NEW.last_attempt_id
                IS NOT DISTINCT FROM OLD.last_attempt_id
            AND NEW.last_attempt_outcome
                IS NOT DISTINCT FROM OLD.last_attempt_outcome
            AND NEW.recovery_key_version
                = OLD.recovery_key_version + 1
            AND zero_chain_ok
        ), FALSE);
        branch_rotation_after_expire := COALESCE((
            OLD.in_flight_attempt_id IS NOT NULL
            AND now_epoch >= expire_epoch
            AND NEW.last_mutation_kind = 'key_rotated'
            AND NEW.last_mutation_id IS NOT NULL
            AND NEW.last_mutation_id
                IS DISTINCT FROM OLD.in_flight_attempt_id
            AND NEW.last_mutation_id
                IS DISTINCT FROM OLD.last_attempt_id
            AND num_nonnulls(
                NEW.in_flight_attempt_id, NEW.in_flight_purpose,
                NEW.in_flight_begun_at
            ) = 0
            AND NEW.last_attempt_id = OLD.in_flight_attempt_id
            AND NEW.last_attempt_outcome = 'failed'
            AND NEW.recovery_key_version
                = OLD.recovery_key_version + 1
            AND zero_chain_ok
        ), FALSE);
        IF NOT (
            branch_begin_fresh
            OR branch_begin_after_expire
            OR branch_outcome_succeeded
            OR branch_outcome_failed
            OR branch_expire_only
            OR branch_rotation
            OR branch_rotation_after_expire
        ) THEN
            PERFORM app.guard_fail();
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_account_recovery_key_attempts_guard
    BEFORE INSERT OR UPDATE OR DELETE
    ON app.account_recovery_key_attempts
    FOR EACH ROW
    EXECUTE FUNCTION app.guard_account_recovery_key_attempts();

-- The reference guard: insert only, exact against the head
-- last mutation the reference records, read under a share lock
-- so the head cannot move between the read and the commit of
-- this bundle. An attempt reference matches a begun head on
-- identifier, purpose, key version, resulting generation and
-- begun instant; a rotation reference matches a rotated head
-- on identifier, the new key version, resulting generation
-- and event instant, with a zero chain and nothing in flight.
-- Update and delete always fail: the namespace is append-only
-- and permanent.
CREATE FUNCTION app.guard_account_recovery_key_attempt_refs()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    result_row app.account_recovery_key_attempt_refs%ROWTYPE;
    head_row app.account_recovery_key_attempts%ROWTYPE;
BEGIN
    result_row := NEW;
    IF TG_OP = 'DELETE' THEN
        result_row := OLD;
        PERFORM app.guard_fail();
    ELSIF TG_OP = 'UPDATE' THEN
        PERFORM app.guard_fail();
    ELSE
        SELECT * INTO head_row
        FROM app.account_recovery_key_attempts
        WHERE account_id = NEW.account_id
        FOR SHARE;
        IF head_row.account_id IS NULL
            OR head_row.last_mutation_kind IS NULL
            OR NOT (
                (
                    NEW.identifier_kind = 'attempt'
                    AND head_row.last_mutation_kind
                        = 'attempt_begun'
                    AND head_row.last_mutation_id = NEW.identifier
                    AND head_row.in_flight_attempt_id
                        = NEW.identifier
                    AND head_row.in_flight_purpose = NEW.purpose
                    AND head_row.recovery_key_version
                        = NEW.recovery_key_version
                    AND head_row.generation
                        = NEW.resulting_generation
                    AND head_row.in_flight_begun_at
                        = NEW.recorded_at
                )
                OR (
                    NEW.identifier_kind = 'rotation'
                    AND head_row.last_mutation_kind = 'key_rotated'
                    AND head_row.last_mutation_id = NEW.identifier
                    AND NEW.purpose IS NULL
                    AND head_row.recovery_key_version
                        = NEW.recovery_key_version
                    AND head_row.generation
                        = NEW.resulting_generation
                    AND head_row.last_event_at = NEW.recorded_at
                    AND head_row.consecutive_failures = 0
                    AND head_row.in_flight_attempt_id IS NULL
                )
            )
        THEN
            PERFORM app.guard_fail();
        END IF;
    END IF;
    RETURN result_row;
END;
$$;

CREATE TRIGGER trg_account_recovery_key_attempt_refs_guard
    BEFORE INSERT OR UPDATE OR DELETE
    ON app.account_recovery_key_attempt_refs
    FOR EACH ROW
    EXECUTE FUNCTION
        app.guard_account_recovery_key_attempt_refs();

-- The deferred commit validator runs at commit, after the
-- whole bundle, so the reference row may be written in bundle
-- order after the head. Per queued head snapshot that carries
-- a last mutation, it re-requires the reference trace of that
-- snapshot: the exact attempt reference of an in-flight
-- attempt (identifier, purpose, key version, resulting
-- generation and begun instant), the exact rotation reference
-- of a rotation (identifier, new key version, resulting
-- generation and event instant), and an attempt reference for
-- the last recorded attempt, exact on key version and the
-- generation before the snapshot for an expired or outcome
-- snapshot whose attempt was the in-flight one. A genesis
-- snapshot carries no mutation and is skipped. Judging every
-- queued snapshot, not only the current head, keeps an
-- intermediate begin or rotation whose reference row was
-- omitted from committing behind a later mutation, and the
-- exact resulting generation keeps an older reference row
-- under a replayed identifier from satisfying a new snapshot.
-- Per queued reference row, it requires the reference never
-- sit ahead of the current head in resulting generation, key
-- version or recorded instant. The caller must never force
-- these constraint triggers immediate (SET CONSTRAINTS) and
-- then mutate the two tables in the same transaction: the
-- bundle is judged when the trigger runs, and a later mutation
-- in that transaction is re-judged only at the next write to
-- one of the two tables. This validator alone is not the
-- whole of domain rehydrate: the transition history is
-- ensured by the guards at write time and is not rescanned
-- here, so validator plus guards plus the CHECK matrices
-- together mirror the committed state. The triggers sit on
-- the two slice tables only, so an account with no head row is
-- invisible here: the lazy genesis row is the caller's
-- obligation, and its absence is unknown, never a zero chain.
CREATE FUNCTION app.validate_account_recovery_key_attempts()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    head_row app.account_recovery_key_attempts%ROWTYPE;
BEGIN
    IF TG_TABLE_NAME = 'account_recovery_key_attempts' THEN
        IF NEW.last_mutation_kind IS NOT NULL
            AND (
                (
                    NEW.in_flight_attempt_id IS NOT NULL
                    AND NOT EXISTS (
                        SELECT 1
                        FROM app.account_recovery_key_attempt_refs
                        WHERE account_id = NEW.account_id
                            AND identifier
                                = NEW.in_flight_attempt_id
                            AND identifier_kind = 'attempt'
                            AND purpose = NEW.in_flight_purpose
                            AND recovery_key_version
                                = NEW.recovery_key_version
                            AND resulting_generation
                                = NEW.generation
                            AND recorded_at
                                = NEW.in_flight_begun_at
                    )
                )
                OR (
                    NEW.last_mutation_kind = 'key_rotated'
                    AND NOT EXISTS (
                        SELECT 1
                        FROM app.account_recovery_key_attempt_refs
                        WHERE account_id = NEW.account_id
                            AND identifier = NEW.last_mutation_id
                            AND identifier_kind = 'rotation'
                            AND purpose IS NULL
                            AND recovery_key_version
                                = NEW.recovery_key_version
                            AND resulting_generation
                                = NEW.generation
                            AND recorded_at = NEW.last_event_at
                    )
                )
                OR (
                    NEW.last_mutation_kind IN (
                        'attempt_expired', 'outcome_succeeded',
                        'outcome_failed'
                    )
                    AND NOT EXISTS (
                        SELECT 1
                        FROM app.account_recovery_key_attempt_refs
                        WHERE account_id = NEW.account_id
                            AND identifier = NEW.last_attempt_id
                            AND identifier_kind = 'attempt'
                            AND recovery_key_version
                                = NEW.recovery_key_version
                            AND resulting_generation
                                = NEW.generation - 1
                    )
                )
                OR (
                    NEW.last_attempt_id IS NOT NULL
                    AND NOT EXISTS (
                        SELECT 1
                        FROM app.account_recovery_key_attempt_refs
                        WHERE account_id = NEW.account_id
                            AND identifier = NEW.last_attempt_id
                            AND identifier_kind = 'attempt'
                    )
                )
            )
        THEN
            PERFORM app.guard_fail();
        END IF;
    ELSE
        SELECT * INTO head_row
        FROM app.account_recovery_key_attempts
        WHERE account_id = NEW.account_id;
        IF head_row.account_id IS NULL
            OR NEW.resulting_generation > head_row.generation
            OR NEW.recovery_key_version
                > head_row.recovery_key_version
            OR NEW.recorded_at > head_row.last_event_at
        THEN
            PERFORM app.guard_fail();
        END IF;
    END IF;
    RETURN NULL;
END;
$$;

CREATE CONSTRAINT TRIGGER trg_account_recovery_key_attempts_valid
    AFTER INSERT OR UPDATE ON app.account_recovery_key_attempts
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION
        app.validate_account_recovery_key_attempts();

CREATE CONSTRAINT TRIGGER
    trg_account_recovery_key_attempt_refs_valid
    AFTER INSERT ON app.account_recovery_key_attempt_refs
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION
        app.validate_account_recovery_key_attempts();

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
-- either table: attempt state is account security metadata it
-- never reads. Guard and validator functions run as triggers
-- and need no EXECUTE grant for the invoking role; PUBLIC
-- EXECUTE is revoked and nothing is granted. No TRUNCATE,
-- REFERENCES, TRIGGER, MAINTAIN, CREATE or GRANT OPTION
-- anywhere in this block.
-- ---------------------------------------------------------------------
REVOKE ALL ON TABLE app.account_recovery_key_attempts
    FROM PUBLIC;
REVOKE ALL ON TABLE app.account_recovery_key_attempt_refs
    FROM PUBLIC;
REVOKE ALL ON FUNCTION
    app.guard_account_recovery_key_attempts() FROM PUBLIC;
REVOKE ALL ON FUNCTION
    app.guard_account_recovery_key_attempt_refs() FROM PUBLIC;
REVOKE ALL ON FUNCTION
    app.validate_account_recovery_key_attempts() FROM PUBLIC;

GRANT SELECT, INSERT, UPDATE
    ON app.account_recovery_key_attempts TO duetvault_app;
GRANT SELECT, INSERT
    ON app.account_recovery_key_attempt_refs TO duetvault_app;

COMMIT;
