-- DuetVault account relay admission schema, slice 0024.
-- DRAFT / NHAP: NOT APPLIED, NOT PARSER-VERIFIED.
-- Chua ap dung vao bat ky co so du lieu nao, chua duoc kiem chung
-- bang trinh phan tich cu phap cua PostgreSQL 17, va khong phai
-- bang chung cho bat ky cong kiem soat nao (khong tick gate, khong
-- nang AC, khong khoa crypto).
-- Target dialect: PostgreSQL 17, plain SQL only. This is the
-- fifth append-after-grants slice: it runs only after bootstrap
-- 0000 and migrations 0001..0023, applied only by the future G1
-- migration executor in the same single pinned session that ran
-- the chain (connected as duetvault_migrator with SET ROLE
-- duetvault_owner already issued, search_path pinned to '',
-- advisory lock held, session_replication_role at its 'origin'
-- default, files sent byte-identical with the runner equivalent
-- of ON_ERROR_STOP). Slice 0019 is immutable: its preflight
-- asserted the inventory and the applied rows at its own point
-- in the chain and granted nothing on objects that did not exist
-- yet, so this slice carries its own fail-closed preflight (the
-- exact session and roles, the exact 24 applied rows
-- 1:0001_foundation.sql through
-- 24:0024_account_relay_admission.sql including this file's own
-- row, which the executor inserts in the same transaction before
-- sending the file, the owner-owned schema app, the accounts and
-- account_vault_transfers prerequisites and guard_fail, and no
-- pre-existing relay admission object) and its own ACL block for
-- its own tables and functions at the end of the file. It
-- asserts neither the 0019 inventory nor its grant matrix again.
-- Running the chain by hand (for example in psql) is not a valid
-- path: without executor-created state this file fails its
-- preflight on purpose. No ALTER: this slice only adds its three
-- tables, one explicit index beside the two unique indexes of
-- its transfer uniqueness constraints, three guard functions,
-- one deferred validator function and their triggers, then
-- revokes PUBLIC and grants the app role exactly the privileges
-- its guards already gate. It connects no endpoint, audit or
-- notification schema and creates no relay role: grants,
-- assertions, effects and cross-aggregate freezes stay the
-- caller's obligation, recorded in the design note.
-- Identifiers are application-generated uuid values supplied
-- explicitly by the caller; every value is supplied, none
-- implied and no column carries a default. All instants are
-- timestamptz at whole seconds. This slice stores the relay
-- admission ledger of one account in three tables: the head row
-- (last observed instant, the store and forward transfer holding
-- the one active slot or null, generation), one append-only
-- admission record per admitted relay session (account,
-- transfer, admitted instant) and one byte meter per admitted
-- session (account, transfer, used wire bytes as exact integer
-- numeric holding the full u64 range, generation). The channel,
-- the declared vault size and the manifest digest are never
-- copied into these tables: they are derived from the vault
-- transfer row of slice 0023 by composite foreign key and join,
-- so a second copy cannot drift from the authoritative row, and
-- the session byte budget is never stored either, only computed
-- in the meter guard from the channel and declared size of that
-- row. It stores no updated_at and never a key, a pairing code,
-- a file name, an address of a device or network, a relay token
-- or path, an email address, a session or any payload. A
-- missing head row is unknown, never a zero admission state:
-- this migration backfills nothing, no default and no trigger
-- creates a head, record or meter row, and an admission without
-- a head fails closed in the record guard.
-- State guards (end of file) enforce, in the database itself:
-- RA-B1 head genesis insert only (generation 1, no slot holder,
-- no last observed instant, the accounts row read under a share
-- lock for presence only, so an account that predates this
-- slice gains its head at its first relay admission); RA-B2 the
-- append-only admission record (the transfer row read under a
-- share lock first and the head locked for update after it, the
-- channel never local, the phase paired or transferring, the
-- admitted instant at or after creation and before the pairing
-- deadline, inside the database clock window and never behind
-- the last observed instant nor behind the latest admitted
-- instant of any existing record of the account, of either
-- channel, so admitted instants are monotonic non-decreasing
-- in record order as in the domain ledger and records written
-- in one transaction before the head CAS cannot step backwards
-- to escape the window count that only looks behind the new
-- admitted instant, fewer than three admitted sessions
-- of the same channel in the half-open sliding window ending at
-- the admitted instant -- 86400 seconds for realtime relay,
-- 2592000 seconds for store and forward, counted separately per
-- channel through the transfer row and regardless of outcome --
-- and the store and forward slot free, update and delete blocked
-- hard, an exact retry colliding on the primary key and the
-- transfer uniqueness instead of writing again); RA-B3 the head
-- CAS update exactly one generation step in exactly one of three
-- transitions -- admit realtime keeping the slot holder and
-- advancing the last observed instant to the admitted instant of
-- the realtime record just written inside the database clock
-- window, admit store and forward taking the free slot for the
-- recorded transfer and advancing the last observed instant to
-- its admitted instant inside the same window, release clearing
-- the holder while keeping the last observed instant once the
-- holding transfer row, read under a share lock, sits in a
-- completed, cancelled, expired, invalidated or failed phase --
-- every other head update and every head delete blocked, so a
-- replayed admission or release write fails on the generation,
-- the slot or the transition; RA-B4 the byte meter (genesis
-- used zero at generation 1 only beside its admission record,
-- then CAS updates of exactly one generation step with used
-- bytes strictly increasing and never past the exact numeric
-- budget computed from the transfer row: the package cap of
-- declared plus floor of five percent plus 16777216, realtime
-- relay plus floor of ten percent of the cap for verified
-- retry, store and forward the cap alone, no phase gate on
-- accounting, delete blocked); RA-B5 the write protocol and
-- lock order the guards rely on (ledger heads of the prior
-- layers locked before the layer 5 source aggregates; within
-- layer 5 the account lock, recovery, OTP defence, closure,
-- email change, cloud connection, vault backup and vault
-- transfer phases first in their established order, then the
-- relay admission rows of the account, then the space rows and
-- the remaining layer 5 aggregates, and audit, outbox,
-- directive, notification and operation-ledger entries only
-- after that with the ledger entries last; the admit bundle
-- order is exact: lock the transfer row, genesis or lock the
-- admission head for update, write the admission record, write
-- the meter, cas the head, then audit and outbox; the release
-- bundle order is exact: cas the transfer to its terminal
-- phase, write its operation reference, then release the head;
-- a meter-only transaction accounting wire bytes is its own
-- bundle and locks no head; see design note); RA-B6 the deferred
-- commit validator on all three tables (every queued snapshot
-- judged against the commit state of its account: the head
-- generation exactly one plus the admission record count plus
-- the store and forward records whose transfer phase is
-- completed, cancelled, expired, invalidated or failed, the
-- last observed instant at or after the latest admitted
-- instant, the slot holder exactly the one open store and
-- forward record and the latest of its channel, meter count
-- equal to record count, a queued record demanding its meter
-- and a queued meter demanding its record, so omitting the head
-- CAS or the meter cannot commit once a snapshot of these
-- three tables is queued; ending the holding transfer alone
-- queues no snapshot here, so the release in the same
-- transaction as that terminal transition is the caller's
-- obligation, not a validator demand at that commit: a
-- forgotten release commits with the slot still held, and the
-- equation then judges the next write to one of these three
-- tables, the stuck slot blocking the next store and forward
-- admission until the release is written); RA-B7 slice
-- conventions and the append-after-grants ACL (uuid, clock
-- window at the admission and head admit points, generic
-- guard errors, no defaults, no secret or content columns,
-- PUBLIC revoked on the new tables and functions, the app
-- role granted select, insert and update on the head and
-- the meters and select and insert on
-- the append-only records, the worker role granted nothing and
-- no relay role created, no grant option, checked statically by
-- inventory, hash, marker and grant matrix).
-- Whether a grant or pairing assertion is genuine, the account,
-- restriction and trust snapshot, audit and notification
-- effects and recipients, and the relay data plane itself are
-- the caller's side; see design note.

BEGIN;

-- ---------------------------------------------------------------------
-- Preflight, fail-closed, in the append-after-grants shape: the
-- exact executor session and roles of slice 0019, the exact 24
-- applied rows including this file's own row, schema app owned
-- by the owner, the prerequisites this slice references present
-- and owner-owned, and no pre-existing relay admission table,
-- index or function a planted object could hide behind. Drift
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
        RAISE EXCEPTION 'duetvault account relay admission preflight failed';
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
        RAISE EXCEPTION 'duetvault account relay admission preflight failed';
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
        RAISE EXCEPTION 'duetvault account relay admission preflight failed';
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
        RAISE EXCEPTION 'duetvault account relay admission preflight failed';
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
        RAISE EXCEPTION 'duetvault account relay admission preflight failed';
    END IF;
    -- Schemas app and migration belong to the owner, the state
    -- table belongs to the owner, and the applied rows are
    -- exactly the 24 version and name pairs of the chain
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
            FROM migration.applied_migrations) <> 24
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
                    '22:0022_account_otp_defence.sql',
                    '23:0023_account_vault_transfers.sql',
                    '24:0024_account_relay_admission.sql'] THEN
        RAISE EXCEPTION 'duetvault account relay admission preflight failed';
    END IF;
    -- The prerequisites this slice references exist in schema
    -- app under the owner, and no relay admission table, index
    -- or function pre-exists: a planted object with the slice
    -- names fails here instead of being adopted by the creates
    -- below.
    IF (SELECT count(*) FROM pg_class
            WHERE relnamespace = app_schema_oid
                AND relkind = 'r'
                AND relname IN ('accounts',
                    'account_vault_transfers')
                AND relowner = owner_oid) <> 2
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
                    'account_relay_admission_ledgers',
                    'account_relay_admissions',
                    'account_relay_admission_meters',
                    'ix_account_relay_admissions_account_admitted',
                    'uq_account_relay_admissions_transfer',
                    'uq_account_relay_admission_meters_transfer'))
        OR EXISTS (
            SELECT 1 FROM pg_proc
            WHERE pronamespace = app_schema_oid
                AND proname IN (
                    'guard_account_relay_admission_ledgers',
                    'guard_account_relay_admissions',
                    'guard_account_relay_admission_meters',
                    'validate_account_relay_admissions')) THEN
        RAISE EXCEPTION 'duetvault account relay admission preflight failed';
    END IF;
END
$$;

-- ---------------------------------------------------------------------
-- account_relay_admissions: one append-only record per admitted
-- relay session, never updated, deleted or purged by this
-- slice. It is created before the head because the head slot
-- holder is a composite foreign key into this table and no
-- ALTER may add that key afterwards. The primary key is the
-- account and transfer pair and the transfer identifier is
-- unique on its own, so an exact retry rewriting the record
-- collides instead of counting the session twice; the composite
-- foreign key binds the record to a vault transfer row of the
-- same account, so a transfer identifier created for a different
-- account satisfies nothing here. No channel, declared size or
-- manifest digest column exists: those axes are derived from
-- the transfer row by join wherever a guard needs them.
-- ---------------------------------------------------------------------
CREATE TABLE app.account_relay_admissions (
    account_id uuid NOT NULL,
    transfer_id uuid NOT NULL,
    admitted_at timestamptz NOT NULL,
    CONSTRAINT pk_account_relay_admissions
        PRIMARY KEY (account_id, transfer_id),
    CONSTRAINT uq_account_relay_admissions_transfer
        UNIQUE (transfer_id),
    CONSTRAINT fk_account_relay_admissions_transfer
        FOREIGN KEY (account_id, transfer_id)
        REFERENCES app.account_vault_transfers (
            account_id, transfer_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT ck_account_relay_admissions_ids_not_nil CHECK (
        account_id
            <> '00000000-0000-0000-0000-000000000000'::uuid
        AND transfer_id
            <> '00000000-0000-0000-0000-000000000000'::uuid
    ),
    CONSTRAINT ck_account_relay_admissions_whole_seconds CHECK (
        EXTRACT(EPOCH FROM admitted_at)
            = FLOOR(EXTRACT(EPOCH FROM admitted_at))
    )
);

-- ---------------------------------------------------------------------
-- account_relay_admission_ledgers: the admission head, one row
-- per account that has used the relay, never deleted. The
-- account is the primary key and a foreign key; the nullable
-- slot holder is a composite foreign key to the admission
-- record of the same account, so the holder can only name an
-- admitted session of this account and a holder identifier
-- admitted for a different account satisfies nothing. The state
-- matrix mirrors the reachable head shapes null-safe: genesis
-- generation 1 carries neither a last observed instant nor a
-- holder, and every later generation carries the last observed
-- instant the admission that advanced it recorded. The
-- generation ceiling bounds the CAS count the validator
-- equation must be able to state exactly.
-- ---------------------------------------------------------------------
CREATE TABLE app.account_relay_admission_ledgers (
    account_id uuid NOT NULL,
    last_observed_at timestamptz,
    active_store_forward_transfer_id uuid,
    generation bigint NOT NULL,
    CONSTRAINT pk_account_relay_admission_ledgers
        PRIMARY KEY (account_id),
    CONSTRAINT fk_account_relay_admission_ledgers_account
        FOREIGN KEY (account_id)
        REFERENCES app.accounts (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_account_relay_admission_ledgers_holder
        FOREIGN KEY (account_id,
            active_store_forward_transfer_id)
        REFERENCES app.account_relay_admissions (
            account_id, transfer_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT ck_account_relay_admission_ledgers_ids_not_nil
        CHECK (
        account_id
            <> '00000000-0000-0000-0000-000000000000'::uuid
        AND active_store_forward_transfer_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
    ),
    CONSTRAINT ck_account_relay_admission_ledgers_generation
        CHECK (
        generation BETWEEN 1 AND 1000000000
    ),
    CONSTRAINT ck_account_relay_admission_ledgers_whole_seconds
        CHECK (
        last_observed_at IS NULL
        OR EXTRACT(EPOCH FROM last_observed_at)
            = FLOOR(EXTRACT(EPOCH FROM last_observed_at))
    ),
    CONSTRAINT ck_account_relay_admission_ledgers_state CHECK (
        ((
            (generation = 1
                AND last_observed_at IS NULL
                AND active_store_forward_transfer_id IS NULL)
            OR (generation > 1
                AND last_observed_at IS NOT NULL)
        ) IS TRUE)
    )
);

-- ---------------------------------------------------------------------
-- account_relay_admission_meters: one wire byte meter per
-- admitted session, never deleted. The primary key is the
-- account and transfer pair, the transfer identifier is unique
-- on its own and the composite foreign key binds the meter to
-- the admission record of the same account. Used bytes are an
-- exact integer numeric over the full u64 range; the session
-- budget is not a column, because a stored budget could be
-- edited to grant bytes, and is computed in the meter guard
-- from the channel and declared size of the transfer row.
-- ---------------------------------------------------------------------
CREATE TABLE app.account_relay_admission_meters (
    account_id uuid NOT NULL,
    transfer_id uuid NOT NULL,
    used_bytes numeric NOT NULL,
    generation bigint NOT NULL,
    CONSTRAINT pk_account_relay_admission_meters
        PRIMARY KEY (account_id, transfer_id),
    CONSTRAINT uq_account_relay_admission_meters_transfer
        UNIQUE (transfer_id),
    CONSTRAINT fk_account_relay_admission_meters_admission
        FOREIGN KEY (account_id, transfer_id)
        REFERENCES app.account_relay_admissions (
            account_id, transfer_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT ck_account_relay_admission_meters_ids_not_nil
        CHECK (
        account_id
            <> '00000000-0000-0000-0000-000000000000'::uuid
        AND transfer_id
            <> '00000000-0000-0000-0000-000000000000'::uuid
    ),
    CONSTRAINT ck_account_relay_admission_meters_used_bytes
        CHECK (
        ((
            used_bytes = trunc(used_bytes)
            AND used_bytes BETWEEN 0 AND 18446744073709551615
        ) IS TRUE)
    ),
    CONSTRAINT ck_account_relay_admission_meters_generation
        CHECK (
        generation BETWEEN 1 AND 1000000000
    )
);

-- The sliding session window count and the validator latest
-- admitted instant both read the records of one account in
-- admitted order.
CREATE INDEX ix_account_relay_admissions_account_admitted
    ON app.account_relay_admissions (account_id, admitted_at);

-- ---------------------------------------------------------------------
-- Guards. Every guard rejection is the one generic
-- app.guard_fail of slice 0001: no detail, no identifier, no
-- distinction between a stale generation, a full session window
-- and a missing head row. Unique, foreign-key and CHECK
-- violations are distinct PostgreSQL errors, not that generic
-- guard error: the caller maps them to a generic outward code
-- and redacts constraint names, SQLSTATE, detail and
-- identifiers from API responses and logs.
-- Supplied instants are bounded against the database clock at
-- exactly two points: the admitted instant of every record and
-- the last observed instant of every head admit transition,
-- each no more than 60 seconds ahead of, or 300 seconds behind,
-- the database clock, so a caller cannot future-date or
-- backdate an admission to escape the sliding window or the
-- clock reversal fence; the database clock is the time truth.
-- A transaction that waits longer than the window must fail and
-- retry with a fresh instant; the no-write outcomes (exact
-- retry, refused admission) never write, so they are
-- unaffected, and a refused admission records no observation
-- here.
-- Write protocol inside one bundle transaction: ledger heads
-- and entries are distinct steps. The heads of the prior layers
-- that the bundle touches are locked and written in layer order
-- before the layer 5 source aggregates; within layer 5 the
-- account lock, recovery, OTP defence, closure, email change,
-- cloud connection, vault backup and vault transfer phases come
-- first in their established order, then the relay admission
-- rows of the account, then the space rows and the remaining
-- layer 5 aggregates in their established order; audit entries,
-- outbox entries, directive entries, notification entries and
-- operation-ledger entries are written only after layer 5, the
-- ledger entries last, never locking a ledger head for the
-- first time at that step. The relay admission phase sits after
-- the vault transfer phase and before the space rows because
-- admission reads the transfer row the vault transfer phase has
-- just locked or written, and a space transition behind it must
-- never lock first against an admission bundle that locks its
-- head first. The admit bundle order is exact: lock the
-- transfer row, genesis or lock the admission head for update,
-- write the admission record, write the meter, cas the head,
-- then audit and outbox. The release bundle order is exact:
-- cas the transfer to its terminal phase, write its operation
-- reference, then release the head, in the same transaction as
-- the terminal transition of the holding transfer, never at
-- receipt confirmation and never waiting for relay cleanup.
-- That same-transaction release is the caller's obligation:
-- the deferred validator sits on the three tables of this
-- slice only, so a transaction that ends the holding transfer
-- without writing any of them queues no snapshot and commits
-- with the slot still held; the generation equation then
-- fails the next write to one of the three tables until the
-- release is written, and the stuck holder blocks the next
-- store and forward admission in the record guard meanwhile. A
-- meter-only transaction accounting wire bytes of an admitted
-- session locks only its meter row and reads the transfer row
-- under a share lock; it needs no head lock because accounting
-- moves no admission state. The guards rely on that order for
-- the rows they read under a share lock: the record guard reads
-- the transfer row first and locks the head for update after
-- it, serializing the window count and the slot check of one
-- account; the head guard re-reads the record the admit bundle
-- has just written, or the holding transfer row the release
-- bundle has just ended; the meter guard re-reads the transfer
-- row whose immutable channel and declared size state the
-- budget. No guard reads account state, restriction, trust,
-- grant or assertion material, which stays the caller's side.
-- The primary keys are final under concurrency; no upsert
-- anywhere, and a unique conflict is a distinct PostgreSQL
-- error, not the generic guard error: the caller rolls back,
-- maps it to a generic outward code with constraint detail
-- redacted, and reclassifies in a fresh transaction against the
-- stored record, so an exact retry is a read outcome and never
-- a second admission, a second meter or a reset budget.
-- ---------------------------------------------------------------------

CREATE FUNCTION app.guard_account_relay_admission_ledgers()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    account_found uuid;
    branch_ok boolean;
    release_phase text;
BEGIN
    IF TG_OP = 'DELETE' THEN
        PERFORM app.guard_fail();
    ELSIF TG_OP = 'INSERT' THEN
        -- Genesis only: generation 1, no slot holder and no
        -- last observed instant. The accounts row is read under
        -- a share lock and only its presence is demanded: no
        -- account creation bundle, so an account that predates
        -- this slice gains its head at its first relay
        -- admission, and a missing head stays unknown until
        -- then. This guard alone does not prove the grant or
        -- the pairing assertion of the admission the genesis
        -- precedes: that is the caller's side.
        SELECT account_id INTO account_found
        FROM app.accounts
        WHERE account_id = NEW.account_id
        FOR SHARE;
        IF account_found IS NULL
            OR NEW.generation <> 1
            OR NEW.active_store_forward_transfer_id IS NOT NULL
            OR NEW.last_observed_at IS NOT NULL
        THEN
            PERFORM app.guard_fail();
        END IF;
    ELSE
        -- CAS step common to the three transitions: the account
        -- is immutable and the generation advances exactly one
        -- step. An exact retry and a refused admission are
        -- no-write outcomes on the caller's side and never
        -- reach this update, so a replayed write fails here or
        -- on the transition below.
        IF NEW.account_id <> OLD.account_id
            OR NEW.generation <> OLD.generation + 1
        THEN
            PERFORM app.guard_fail();
        END IF;
        branch_ok := FALSE;
        -- The two admit transitions share their clock shape:
        -- the last observed instant advances, never backwards,
        -- to the admitted instant of the record just written,
        -- inside the database clock window. Admit realtime
        -- keeps the slot holder exact, held or free, beside a
        -- realtime record admitted at that instant; admit store
        -- and forward takes the free slot for the recorded
        -- store and forward transfer admitted at that instant.
        -- The record guard has already judged the session
        -- window, the phase and the slot under the head lock
        -- this update now completes.
        IF NEW.last_observed_at IS NOT NULL
            AND (OLD.last_observed_at IS NULL
                OR NEW.last_observed_at
                    >= OLD.last_observed_at)
            AND NEW.last_observed_at
                <= clock_timestamp() + interval '60 seconds'
            AND NEW.last_observed_at
                >= clock_timestamp() - interval '300 seconds'
        THEN
            IF NEW.active_store_forward_transfer_id
                IS NOT DISTINCT FROM
                    OLD.active_store_forward_transfer_id
            THEN
                branch_ok := EXISTS (
                    SELECT 1
                    FROM app.account_relay_admissions AS a
                    JOIN app.account_vault_transfers AS t
                        ON t.account_id = a.account_id
                        AND t.transfer_id = a.transfer_id
                    WHERE a.account_id = NEW.account_id
                        AND a.admitted_at
                            = NEW.last_observed_at
                        AND t.channel = 'realtime_relay');
            ELSIF OLD.active_store_forward_transfer_id IS NULL
                AND NEW.active_store_forward_transfer_id
                    IS NOT NULL
            THEN
                branch_ok := EXISTS (
                    SELECT 1
                    FROM app.account_relay_admissions AS a
                    JOIN app.account_vault_transfers AS t
                        ON t.account_id = a.account_id
                        AND t.transfer_id = a.transfer_id
                    WHERE a.account_id = NEW.account_id
                        AND a.transfer_id
                            = NEW.active_store_forward_transfer_id
                        AND a.admitted_at
                            = NEW.last_observed_at
                        AND t.channel = 'store_and_forward');
            END IF;
        END IF;
        -- Release: the holder clears, the last observed instant
        -- is kept exact and the holding transfer row, read
        -- under a share lock, already sits in a completed or
        -- terminal phase. Only the holder releases: clearing a
        -- free slot, or naming another transfer, is no branch
        -- of this guard. Writing this release in the same
        -- transaction that ends the holding transfer is the
        -- caller's obligation: no validator snapshot is queued
        -- by the terminal transition alone, so a forgotten
        -- release leaves the slot held and is only judged at
        -- the next write to one of the three slice tables.
        IF NOT branch_ok
            AND OLD.active_store_forward_transfer_id IS NOT NULL
            AND NEW.active_store_forward_transfer_id IS NULL
            AND NEW.last_observed_at
                IS NOT DISTINCT FROM OLD.last_observed_at
        THEN
            SELECT phase INTO release_phase
            FROM app.account_vault_transfers
            WHERE account_id = NEW.account_id
                AND transfer_id
                    = OLD.active_store_forward_transfer_id
            FOR SHARE;
            branch_ok := release_phase IN (
                'completed', 'cancelled', 'expired',
                'invalidated', 'failed');
        END IF;
        IF NOT COALESCE(branch_ok, FALSE) THEN
            PERFORM app.guard_fail();
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_account_relay_admission_ledgers_guard
    BEFORE INSERT OR UPDATE OR DELETE
    ON app.account_relay_admission_ledgers
    FOR EACH ROW
    EXECUTE FUNCTION app.guard_account_relay_admission_ledgers();

-- The admission record guard: insert only. The transfer row is
-- read under a share lock first and the head is locked for
-- update after it, in the bundle order, so the window count
-- and the slot check below are serialized per account and the
-- transfer channel, phase and deadlines cannot move between
-- the read and the commit of this bundle. Update and delete
-- always fail: an admitted session counts against its window
-- regardless of outcome, forever, and the record is the
-- evidence of that count.
CREATE FUNCTION app.guard_account_relay_admissions()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    result_row app.account_relay_admissions%ROWTYPE;
    transfer_channel text;
    transfer_phase text;
    transfer_created_at timestamptz;
    transfer_pairing_deadline timestamptz;
    head_found uuid;
    head_last_observed_at timestamptz;
    head_holder uuid;
    latest_recorded_admitted_at timestamptz;
    in_window bigint;
BEGIN
    result_row := NEW;
    IF TG_OP = 'DELETE' THEN
        result_row := OLD;
        PERFORM app.guard_fail();
    ELSIF TG_OP = 'UPDATE' THEN
        PERFORM app.guard_fail();
    ELSE
        -- The caller's bundle locks the transfer row in the
        -- vault transfer phase before this record; the share
        -- lock here pins the row the channel, phase and
        -- deadline axes are read from. The head lock after it
        -- is the serialization point of admission: a missing
        -- head fails closed, never a zero admission state the
        -- count could start from.
        SELECT channel, phase, created_at, pairing_deadline
            INTO transfer_channel, transfer_phase,
                transfer_created_at, transfer_pairing_deadline
        FROM app.account_vault_transfers
        WHERE account_id = NEW.account_id
            AND transfer_id = NEW.transfer_id
        FOR SHARE;
        SELECT account_id, last_observed_at,
                active_store_forward_transfer_id
            INTO head_found, head_last_observed_at, head_holder
        FROM app.account_relay_admission_ledgers
        WHERE account_id = NEW.account_id
        FOR UPDATE;
        -- The latest admitted instant of every existing record
        -- of the account, either channel, read under the head
        -- lock above so it also sees records this same
        -- transaction has already written before any head CAS
        -- advanced the last observed instant. The admitted
        -- instant may never step behind it: admitted instants
        -- stay monotonic non-decreasing in record order, as
        -- the domain ledger demands at rehydrate and its clock
        -- reversal fence demands at admit, so a bundle cannot
        -- insert records at decreasing instants and slip each
        -- one past the window count below, which only counts
        -- records at or behind the new admitted instant. The
        -- head last observed instant alone cannot fence this:
        -- it only advances at the head CAS, after the records.
        SELECT max(admitted_at)
            INTO latest_recorded_admitted_at
        FROM app.account_relay_admissions
        WHERE account_id = NEW.account_id;
        -- Sessions of the same channel already admitted in the
        -- half-open window ending at the admitted instant: a
        -- record at exactly the lower bound no longer counts,
        -- a record at the admitted instant does. The channel
        -- comes from each record transfer row, the two channels
        -- count separately, and no phase filter applies, so a
        -- cancelled or failed session still counts against the
        -- window it was admitted in.
        SELECT count(*) INTO in_window
        FROM app.account_relay_admissions AS a
        JOIN app.account_vault_transfers AS t
            ON t.account_id = a.account_id
            AND t.transfer_id = a.transfer_id
        WHERE a.account_id = NEW.account_id
            AND t.channel = transfer_channel
            AND a.admitted_at > NEW.admitted_at - CASE
                transfer_channel
                WHEN 'realtime_relay'
                    THEN interval '86400 seconds'
                ELSE interval '2592000 seconds'
                END
            AND a.admitted_at <= NEW.admitted_at;
        IF transfer_channel IS NULL
            OR head_found IS NULL
            OR transfer_channel = 'local'
            OR transfer_phase NOT IN ('paired', 'transferring')
            OR NEW.admitted_at >= transfer_pairing_deadline
            OR NEW.admitted_at < transfer_created_at
            OR NEW.admitted_at
                > clock_timestamp() + interval '60 seconds'
            OR NEW.admitted_at
                < clock_timestamp() - interval '300 seconds'
            OR (head_last_observed_at IS NOT NULL
                AND NEW.admitted_at < head_last_observed_at)
            OR (latest_recorded_admitted_at IS NOT NULL
                AND NEW.admitted_at
                    < latest_recorded_admitted_at)
            OR in_window >= 3
            OR (transfer_channel = 'store_and_forward'
                AND head_holder IS NOT NULL)
        THEN
            PERFORM app.guard_fail();
        END IF;
    END IF;
    RETURN result_row;
END;
$$;

CREATE TRIGGER trg_account_relay_admissions_guard
    BEFORE INSERT OR UPDATE OR DELETE
    ON app.account_relay_admissions
    FOR EACH ROW
    EXECUTE FUNCTION app.guard_account_relay_admissions();

-- The byte meter guard: genesis beside its record, then CAS
-- accounting. The budget is computed here, in exact numeric,
-- from the channel and declared size of the transfer row read
-- under a share lock through the record join, and is never
-- stored: the package cap is declared plus floor of five
-- percent of declared plus the fixed allowance, realtime relay
-- adds floor of ten percent of the cap for verified retry and
-- store and forward keeps the cap alone. No phase gate applies
-- to accounting: bytes already on the wire are accounted
-- whatever phase the transfer has since reached, and stopping
-- the session at the budget is the caller's side. Delete
-- always fails: a meter is the only evidence of the bytes its
-- session already spent, and minting a fresh one would reset
-- the budget.
CREATE FUNCTION app.guard_account_relay_admission_meters()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    record_found uuid;
    transfer_channel text;
    declared_bytes numeric;
    cap_bytes numeric;
    budget_bytes numeric;
BEGIN
    IF TG_OP = 'DELETE' THEN
        PERFORM app.guard_fail();
    ELSIF TG_OP = 'INSERT' THEN
        -- Genesis only: used zero at generation 1, and only
        -- beside the admission record of the same account and
        -- transfer the admit bundle has just written. A meter
        -- without its record, or born with bytes already spent
        -- or a generation already advanced, is no genesis. The
        -- record is read without a row lock: it is append-only
        -- and immutable, the app role holds no update privilege
        -- on it (PostgreSQL demands that privilege for a share
        -- lock, so locking here would refuse every admission
        -- under the app role), and its presence is pinned by
        -- the primary key lookup and the meter foreign key.
        SELECT transfer_id INTO record_found
        FROM app.account_relay_admissions
        WHERE account_id = NEW.account_id
            AND transfer_id = NEW.transfer_id;
        IF record_found IS NULL
            OR NEW.used_bytes <> 0
            OR NEW.generation <> 1
        THEN
            PERFORM app.guard_fail();
        END IF;
    ELSE
        -- CAS accounting: the account and transfer are
        -- immutable, the generation advances exactly one step
        -- and used bytes strictly increase, never past the
        -- budget computed from the transfer row. An equal
        -- accounting report is a no-write outcome on the
        -- caller's side and never reaches this update, so a
        -- replayed chunk fails here instead of spending twice
        -- in silence; whether a chunk is a replay at all is
        -- the caller's side, recorded in the design note.
        SELECT t.channel, t.declared_vault_ciphertext_bytes
            INTO transfer_channel, declared_bytes
        FROM app.account_relay_admissions AS a
        JOIN app.account_vault_transfers AS t
            ON t.account_id = a.account_id
            AND t.transfer_id = a.transfer_id
        WHERE a.account_id = NEW.account_id
            AND a.transfer_id = NEW.transfer_id
        FOR SHARE OF t;
        cap_bytes := declared_bytes
            + floor(declared_bytes * 5 / 100) + 16777216;
        budget_bytes := CASE
            WHEN transfer_channel = 'realtime_relay'
                THEN cap_bytes + floor(cap_bytes * 10 / 100)
            ELSE cap_bytes
            END;
        IF transfer_channel IS NULL
            OR transfer_channel = 'local'
            OR NEW.account_id <> OLD.account_id
            OR NEW.transfer_id <> OLD.transfer_id
            OR NEW.generation <> OLD.generation + 1
            OR NEW.used_bytes <= OLD.used_bytes
            OR NEW.used_bytes > budget_bytes
        THEN
            PERFORM app.guard_fail();
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_account_relay_admission_meters_guard
    BEFORE INSERT OR UPDATE OR DELETE
    ON app.account_relay_admission_meters
    FOR EACH ROW
    EXECUTE FUNCTION app.guard_account_relay_admission_meters();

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
-- of the three tables is queued. The release is different:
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
CREATE FUNCTION app.validate_account_relay_admissions()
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
        OR (TG_TABLE_NAME = 'account_relay_admissions'
            AND NOT EXISTS (
                SELECT 1
                FROM app.account_relay_admission_meters
                WHERE account_id = NEW.account_id
                    AND transfer_id = NEW.transfer_id))
        OR (TG_TABLE_NAME = 'account_relay_admission_meters'
            AND NOT EXISTS (
                SELECT 1
                FROM app.account_relay_admissions
                WHERE account_id = NEW.account_id
                    AND transfer_id = NEW.transfer_id))
    THEN
        PERFORM app.guard_fail();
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

CREATE CONSTRAINT TRIGGER trg_account_relay_admission_ledgers_valid
    AFTER INSERT OR UPDATE
    ON app.account_relay_admission_ledgers
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION app.validate_account_relay_admissions();

CREATE CONSTRAINT TRIGGER trg_account_relay_admissions_valid
    AFTER INSERT ON app.account_relay_admissions
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION app.validate_account_relay_admissions();

CREATE CONSTRAINT TRIGGER trg_account_relay_admission_meters_valid
    AFTER INSERT OR UPDATE
    ON app.account_relay_admission_meters
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION app.validate_account_relay_admissions();

-- ---------------------------------------------------------------------
-- Append-after-grants ACL for this slice's own objects. Slice
-- 0019 granted nothing on objects that did not exist yet and
-- its default privileges already start owner-created tables
-- and functions in schema app with no PUBLIC access; the
-- revokes below restate that explicitly for the new objects,
-- then the app role receives exactly the privileges the guards
-- gate: select, insert and update on the head and the meters
-- (delete is guard-blocked and ungranted) and select and insert
-- on the append-only admission records. Every row lock the
-- guards take sits on a table the invoking app role may
-- update (the accounts and transfer rows of slices 0019 and
-- 0023 and this slice's head), never on the records, so no
-- guard dies on the update privilege a share lock demands.
-- The worker role
-- receives nothing on any of the three tables: admission
-- history and byte accounting are account security metadata it
-- never reads, and no separate relay role is created by this
-- slice. Guard and validator functions run as triggers and
-- need no EXECUTE grant for the invoking role; PUBLIC EXECUTE
-- is revoked and nothing is granted. No TRUNCATE, REFERENCES,
-- TRIGGER, MAINTAIN, CREATE or GRANT OPTION anywhere in this
-- block.
-- ---------------------------------------------------------------------
REVOKE ALL ON TABLE app.account_relay_admissions FROM PUBLIC;
REVOKE ALL ON TABLE app.account_relay_admission_ledgers
    FROM PUBLIC;
REVOKE ALL ON TABLE app.account_relay_admission_meters
    FROM PUBLIC;
REVOKE ALL ON FUNCTION
    app.guard_account_relay_admission_ledgers() FROM PUBLIC;
REVOKE ALL ON FUNCTION app.guard_account_relay_admissions()
    FROM PUBLIC;
REVOKE ALL ON FUNCTION
    app.guard_account_relay_admission_meters() FROM PUBLIC;
REVOKE ALL ON FUNCTION app.validate_account_relay_admissions()
    FROM PUBLIC;

GRANT SELECT, INSERT, UPDATE
    ON app.account_relay_admission_ledgers TO duetvault_app;
GRANT SELECT, INSERT
    ON app.account_relay_admissions TO duetvault_app;
GRANT SELECT, INSERT, UPDATE
    ON app.account_relay_admission_meters TO duetvault_app;

COMMIT;
