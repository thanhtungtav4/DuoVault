-- DuetVault account lock schema, slice 0020.
-- DRAFT / NHAP: NOT APPLIED, NOT PARSER-VERIFIED.
-- Chua ap dung vao bat ky co so du lieu nao, chua duoc kiem chung
-- bang trinh phan tich cu phap cua PostgreSQL 17, va khong phai
-- bang chung cho bat ky cong kiem soat nao (khong tick gate, khong
-- phai bang chung G0/G1).
-- Target dialect: PostgreSQL 17, plain SQL only. This is the
-- first append-after-grants slice: it runs only after bootstrap
-- 0000 and migrations 0001..0019, applied only by the future G1
-- migration executor in the same single pinned session that ran
-- the chain (connected as duetvault_migrator with SET ROLE
-- duetvault_owner already issued, search_path pinned to '',
-- advisory lock held, session_replication_role at its 'origin'
-- default, files sent byte-identical with the runner equivalent
-- of ON_ERROR_STOP). Slice 0019 is immutable: its preflight
-- asserted the 46-table inventory and the 19 applied rows at its
-- own point in the chain and granted nothing on objects that did
-- not exist yet, so this slice carries its own fail-closed
-- preflight (the exact session and roles, the exact 20 applied
-- rows 1:0001_foundation.sql through 20:0020_account_lock.sql
-- including this file's own row, which the executor inserts in
-- the same transaction before sending the file, the owner-owned
-- schema app and the accounts, account_devices and guard_fail
-- prerequisites, and no pre-existing account lock object) and
-- its own ACL block for its own tables and functions at the end
-- of the file. Running the chain by hand (for example in psql)
-- is not a valid path: without executor-created state this file
-- fails its preflight on purpose. No ALTER: this slice only adds
-- its three tables, two indexes, four guard and validator
-- functions and their triggers, then revokes PUBLIC and grants
-- the app role exactly the privileges its guards already gate.
-- Identifiers are application-generated uuid values supplied
-- explicitly by the caller; every value is supplied, none implied
-- and no column carries a default. All instants are timestamptz
-- at whole seconds. Closed value sets are text plus CHECK
-- constraints, and no Unknown value of any domain enum has a
-- literal. This slice stores one head row per account flattening
-- the domain AccountAccountLockRecord (the three-state phase
-- with its episode and pending-unlock axes, lock_epoch,
-- generation, created and last event instants, and the flattened
-- last operation fingerprint), one append-only operation row per
-- applied transition in a single operation identifier namespace
-- per account, and one unlock-initiate history row per retained
-- initiate instant. It stores no updated_at and never an email
-- address, a credential, a token, a session, a digest or any
-- user-facing content: the lock reason is the closed domain
-- enum, kept for audit only.
-- Genesis is fail-closed: only the account creation bundle
-- creates the head row, in the exact Unlocked genesis shape with
-- the created instant equal to the accounts row created instant.
-- An account with no head row is unknown, never Unlocked: this
-- migration backfills nothing, no default and no trigger creates
-- a head row, and a pre-existing account without one must be
-- treated as restricted until an explicit reviewed backfill
-- slice says otherwise.
-- State guards (end of file) enforce, in the database itself:
-- AL-B1 genesis insert only (unlocked, lock_epoch 0, generation
-- 1, episode, pending and last operation axes all null, created
-- and event instants equal inside the database clock window and
-- equal to the accounts row created instant read under a share
-- lock; genesis demands no operation row, and backfill is out of
-- scope); AL-B2 CAS update exactly one generation step with a
-- fresh operation identifier distinct from the recorded one, the
-- account and created instant immutable, the event instant never
-- moving backwards inside the database clock window, in exactly
-- one of four closed transitions -- lock from unlocked (epoch
-- steps once, episode axes exact against the fingerprint),
-- initiate unlock from locked (episode unchanged, deadline
-- exactly the initiated instant plus 86400 seconds, initiator
-- exact against the fingerprint, never the defensive pair),
-- cancel unlock from pending before the deadline (episode
-- unchanged, pending axes cleared, epoch unchanged), and
-- effectuate from pending at or after the deadline (epoch steps
-- once, every episode axis cleared) -- with DELETE blocked on
-- the head and the no-write exact-retry and no-change outcomes
-- never reaching an update; AL-B3 the unlock-initiate history
-- cap and retention floor (a history row is insertable only for
-- the recorded initiate operation of the pending head, deletable
-- only inside a later initiate bundle once its instant is at
-- least 86400 seconds behind the new initiated instant, never
-- updatable, and the deferred validator keeps the retained set
-- at most three rows spanning less than 86400 seconds, so the
-- fourth initiate inside the half-open 24 hour window cannot
-- commit and a retained row cannot be pruned early to make
-- room; and every queued initiate head snapshot demands its
-- own exact history row at commit, unless a later initiate
-- operation at least 86400 seconds after it proves the row was
-- legitimately pruned, so an intermediate initiate whose
-- history row was omitted behind a cancel cannot refund the
-- cap); AL-B4 the append-only operation namespace (primary key
-- account plus operation identifier, so an A-B-A replay of an
-- older identifier collides forever; an operation row is
-- insertable only exact against the head last operation
-- fingerprint, event instant, resulting state, epoch and
-- generation read under a share lock, and is never updatable or
-- deletable); AL-B5 the write protocol and lock order the guards
-- rely on (ledger heads of layers 1, 2, 4, 4b, 4c and 4d locked
-- before the layer 5 source aggregates, the account lock head
-- first within layer 5 -- several accounts in ascending account
-- identifier order -- then its operation row and history rows,
-- then the remaining layer 5 aggregates in their established
-- order, and audit, outbox and operation-ledger entries only
-- after that; see design note); AL-B6 the deferred commit
-- validator on all three tables (the operation row present exact
-- for every queued head snapshot that carries a last operation,
-- genesis skipped, the exact history row present for every
-- queued initiate snapshot unless a later initiate operation at
-- least 86400 seconds after it proves a legitimate prune, and
-- the current head judged against the retained history
-- exactly as domain rehydrate: count, span,
-- bounds, the pending, locked and unlocked history rules, the
-- deadline rules of the last initiate, and the generation floor
-- including the retained history length; no operation ledger
-- entry is demanded of this slice); AL-B7 slice conventions and
-- the append-after-grants ACL (uuid, clock window at the genesis
-- and update points, generic guard errors, no defaults, no
-- secret or content columns, PUBLIC revoked on the new tables
-- and functions, the app role granted select, insert and update
-- on the head, select and insert on operations, select, insert
-- and delete on history, the worker role granted nothing, no
-- grant option, checked statically by inventory, hash, marker
-- and grant matrix).
-- Authority evidence (grants, defensive pair, recovery key
-- assertions), snapshot freshness, restriction composition with
-- the pending email change axis, notification recipients and
-- every effect of a transition (ticket marks, session
-- revocation, pending enrollment cancellation, email change
-- freeze, audit and outbox) are the caller's side; see design
-- note.

BEGIN;

-- ---------------------------------------------------------------------
-- Preflight, fail-closed, in the append-after-grants shape: the
-- exact executor session and roles of slice 0019, the exact 20
-- applied rows including this file's own row, schema app owned
-- by the owner, the three prerequisites this slice references
-- present and owner-owned, and no pre-existing account lock
-- table or function a planted object could hide behind. Drift
-- in the 0001..0018 inventory or the 0019 grant matrix after
-- that slice ran is not re-asserted here: it rests on the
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
        RAISE EXCEPTION 'duetvault account lock preflight failed';
    END IF;
    -- The runner connects as the migrator and SET ROLEs to the
    -- owner before this file; anything else is the wrong session.
    IF session_user <> 'duetvault_migrator'
        OR current_user <> 'duetvault_owner'
        OR current_database() IN ('template0', 'template1',
            'postgres')
        OR current_setting('server_encoding') <> 'UTF8'
        OR current_setting('session_replication_role')
            <> 'origin'
        OR current_setting('search_path')
            <> pg_catalog.quote_ident('') THEN
        RAISE EXCEPTION 'duetvault account lock preflight failed';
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
        RAISE EXCEPTION 'duetvault account lock preflight failed';
    END IF;
    -- Exactly one membership touches the four roles: migrator in
    -- owner, SET only, no inherit, no admin.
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
        RAISE EXCEPTION 'duetvault account lock preflight failed';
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
        RAISE EXCEPTION 'duetvault account lock preflight failed';
    END IF;
    -- Schemas app and migration belong to the owner, the state
    -- table belongs to the owner, and the applied rows are
    -- exactly the 20 version and name pairs of the chain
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
            FROM migration.applied_migrations) <> 20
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
                    '20:0020_account_lock.sql'] THEN
        RAISE EXCEPTION 'duetvault account lock preflight failed';
    END IF;
    -- The prerequisites this slice references exist in schema
    -- app under the owner, and no account lock table or function
    -- pre-exists: a planted object with the slice names fails
    -- here instead of being adopted by the creates below.
    IF (SELECT count(*) FROM pg_class
            WHERE relnamespace = app_schema_oid
                AND relkind = 'r'
                AND relname IN ('accounts', 'account_devices')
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
                AND relname IN ('account_locks',
                    'account_lock_operations',
                    'account_unlock_initiate_history'))
        OR EXISTS (
            SELECT 1 FROM pg_proc
            WHERE pronamespace = app_schema_oid
                AND proname IN ('guard_account_locks',
                    'guard_account_lock_operations',
                    'guard_account_unlock_initiate_history',
                    'validate_account_lock')) THEN
        RAISE EXCEPTION 'duetvault account lock preflight failed';
    END IF;
END
$$;

-- ---------------------------------------------------------------------
-- account_locks: one row per account, flattening the domain
-- AccountAccountLockRecord except the retained initiate history,
-- which is the child table below. The account identifier is the
-- primary key and a foreign key. The state matrix is two-way by
-- phase: unlocked carries no episode or pending axis and an even
-- lock_epoch; locked carries the episode identifier, locked
-- instant, closed reason, closed authority kind and actor device
-- exactly when the authority is the trusted device, no pending
-- axis and an odd lock_epoch; unlock_pending carries the same
-- episode axes plus the initiated instant (the last event
-- instant), the deadline exactly 86400 epoch seconds later, and
-- the initiator kind with its device exactly for the trusted
-- primary. Every actor device axis is a composite foreign key
-- (account_id, device_id) to account_devices, so an actor can
-- never name another account's device; the foreign key does not
-- demand the device still be active, because a since-revoked
-- actor stays recorded. The last-operation matrix is all-or-none
-- across its six axes and two-way by kind, pinning the
-- fingerprint exact against the state it produced: locked
-- against the episode axes with the locked instant as the event
-- instant, unlock_initiated against the initiator axes (never
-- the defensive pair), unlock_cancelled against the episode
-- identifier alone, unlock_effectuated with no reason, authority
-- or actor on an unlocked row of even epoch at least two, and no
-- operation only at the exact genesis shape. The generation
-- floor of the head alone is one plus the lock_epoch (each lock
-- and each effectuate steps the epoch once) plus one when the
-- last operation cancelled an unlock; the deferred validator
-- adds the retained history length to reach the exact domain
-- rehydrate floor.
-- ---------------------------------------------------------------------
CREATE TABLE app.account_locks (
    account_id uuid NOT NULL,
    state_kind text NOT NULL,
    lock_id uuid,
    locked_at timestamptz,
    lock_reason text,
    lock_authority text,
    lock_actor_device_id uuid,
    unlock_initiated_at timestamptz,
    unlock_deadline timestamptz,
    unlock_initiator_kind text,
    unlock_initiator_device_id uuid,
    lock_epoch bigint NOT NULL,
    generation bigint NOT NULL,
    created_at timestamptz NOT NULL,
    last_event_at timestamptz NOT NULL,
    last_operation_id uuid,
    last_operation_kind text,
    last_operation_lock_id uuid,
    last_operation_reason text,
    last_operation_authority text,
    last_operation_actor_device_id uuid,
    CONSTRAINT pk_account_locks
        PRIMARY KEY (account_id),
    CONSTRAINT fk_account_locks_account
        FOREIGN KEY (account_id)
        REFERENCES app.accounts (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_account_locks_lock_actor
        FOREIGN KEY (account_id, lock_actor_device_id)
        REFERENCES app.account_devices (account_id, device_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_account_locks_unlock_initiator
        FOREIGN KEY (account_id, unlock_initiator_device_id)
        REFERENCES app.account_devices (account_id, device_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_account_locks_last_operation_actor
        FOREIGN KEY (account_id, last_operation_actor_device_id)
        REFERENCES app.account_devices (account_id, device_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT ck_account_locks_ids_not_nil CHECK (
        account_id
            <> '00000000-0000-0000-0000-000000000000'::uuid
        AND lock_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND lock_actor_device_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND unlock_initiator_device_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND last_operation_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND last_operation_lock_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND last_operation_actor_device_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
    ),
    CONSTRAINT ck_account_locks_generation CHECK (
        generation BETWEEN 1 AND 1000000000
    ),
    CONSTRAINT ck_account_locks_lock_epoch CHECK (
        lock_epoch BETWEEN 0 AND 1000000000
    ),
    CONSTRAINT ck_account_locks_state_kind CHECK (
        state_kind IN ('unlocked', 'locked', 'unlock_pending')
    ),
    -- The closed lock reason set of the domain, audit only.
    CONSTRAINT ck_account_locks_lock_reason CHECK (
        lock_reason IS NULL
        OR lock_reason IN (
            'suspected_compromise', 'lost_or_stolen_device',
            'precautionary'
        )
    ),
    -- The closed authority kind set of the domain. The actor
    -- device is present exactly for the trusted device, pinned
    -- in the state matrix below.
    CONSTRAINT ck_account_locks_lock_authority CHECK (
        lock_authority IS NULL
        OR lock_authority IN (
            'trusted_device', 'defensive_pair', 'recovery_key'
        )
    ),
    CONSTRAINT ck_account_locks_unlock_initiator_kind CHECK (
        unlock_initiator_kind IS NULL
        OR unlock_initiator_kind IN (
            'trusted_primary', 'recovery_key'
        )
    ),
    CONSTRAINT ck_account_locks_operation_kind CHECK (
        last_operation_kind IS NULL
        OR last_operation_kind IN (
            'locked', 'unlock_initiated', 'unlock_cancelled',
            'unlock_effectuated'
        )
    ),
    CONSTRAINT ck_account_locks_operation_reason CHECK (
        last_operation_reason IS NULL
        OR last_operation_reason IN (
            'suspected_compromise', 'lost_or_stolen_device',
            'precautionary'
        )
    ),
    CONSTRAINT ck_account_locks_operation_authority CHECK (
        last_operation_authority IS NULL
        OR last_operation_authority IN (
            'trusted_device', 'defensive_pair', 'recovery_key'
        )
    ),
    CONSTRAINT ck_account_locks_whole_seconds CHECK (
        EXTRACT(EPOCH FROM created_at)
            = FLOOR(EXTRACT(EPOCH FROM created_at))
        AND EXTRACT(EPOCH FROM last_event_at)
            = FLOOR(EXTRACT(EPOCH FROM last_event_at))
        AND (locked_at IS NULL
            OR EXTRACT(EPOCH FROM locked_at)
                = FLOOR(EXTRACT(EPOCH FROM locked_at)))
        AND (unlock_initiated_at IS NULL
            OR EXTRACT(EPOCH FROM unlock_initiated_at)
                = FLOOR(EXTRACT(EPOCH FROM
                    unlock_initiated_at)))
        AND (unlock_deadline IS NULL
            OR EXTRACT(EPOCH FROM unlock_deadline)
                = FLOOR(EXTRACT(EPOCH FROM unlock_deadline)))
    ),
    CONSTRAINT ck_account_locks_instant_order CHECK (
        created_at <= last_event_at
        AND (locked_at IS NULL
            OR (locked_at >= created_at
                AND locked_at <= last_event_at))
    ),
    -- The state matrix, two-way, mirroring domain rehydrate.
    -- The deadline is the initiated instant plus the 86400
    -- second wait, checked as an exact epoch difference, never
    -- by adding an interval, so no timezone or daylight rule can
    -- shift it.
    CONSTRAINT ck_account_locks_state_matrix CHECK (
        (
            state_kind = 'unlocked'
            AND num_nonnulls(
                lock_id, locked_at, lock_reason, lock_authority,
                lock_actor_device_id, unlock_initiated_at,
                unlock_deadline, unlock_initiator_kind,
                unlock_initiator_device_id
            ) = 0
            AND lock_epoch % 2 = 0
        )
        OR (
            state_kind = 'locked'
            AND num_nonnulls(
                lock_id, locked_at, lock_reason, lock_authority
            ) = 4
            AND num_nonnulls(
                unlock_initiated_at, unlock_deadline,
                unlock_initiator_kind, unlock_initiator_device_id
            ) = 0
            AND lock_epoch % 2 = 1
            AND (
                (
                    lock_authority = 'trusted_device'
                    AND num_nonnulls(lock_actor_device_id) = 1
                )
                OR (
                    lock_authority IN (
                        'defensive_pair', 'recovery_key'
                    )
                    AND lock_actor_device_id IS NULL
                )
            )
        )
        OR (
            state_kind = 'unlock_pending'
            AND num_nonnulls(
                lock_id, locked_at, lock_reason, lock_authority,
                unlock_initiated_at, unlock_deadline,
                unlock_initiator_kind
            ) = 7
            AND lock_epoch % 2 = 1
            AND locked_at <= unlock_initiated_at
            AND unlock_initiated_at = last_event_at
            AND EXTRACT(EPOCH FROM unlock_deadline)
                - EXTRACT(EPOCH FROM unlock_initiated_at)
                = 86400
            AND (
                (
                    lock_authority = 'trusted_device'
                    AND num_nonnulls(lock_actor_device_id) = 1
                )
                OR (
                    lock_authority IN (
                        'defensive_pair', 'recovery_key'
                    )
                    AND lock_actor_device_id IS NULL
                )
            )
            AND (
                (
                    unlock_initiator_kind = 'trusted_primary'
                    AND num_nonnulls(
                        unlock_initiator_device_id
                    ) = 1
                )
                OR (
                    unlock_initiator_kind = 'recovery_key'
                    AND unlock_initiator_device_id IS NULL
                )
            )
        )
    ),
    -- The last-operation matrix, all-or-none across the six
    -- axes and two-way by kind, with the fingerprint pinned
    -- exact against the state it produced and the head-only
    -- generation floor of each shape. No operation is the exact
    -- genesis shape only; a locked fingerprint is the episode
    -- itself recorded at the event instant; an initiate
    -- fingerprint is the initiator, mapped trusted primary to
    -- trusted device, and never the defensive pair; a cancel
    -- fingerprint names the episode it kept; an effectuate
    -- fingerprint names the closed episode on an unlocked row
    -- whose even epoch is at least two.
    CONSTRAINT ck_account_locks_operation_matrix CHECK (
        (
            num_nonnulls(
                last_operation_id, last_operation_kind,
                last_operation_lock_id, last_operation_reason,
                last_operation_authority,
                last_operation_actor_device_id
            ) = 0
            AND state_kind = 'unlocked'
            AND lock_epoch = 0
            AND generation = 1
            AND last_event_at = created_at
        )
        OR (
            last_operation_kind = 'locked'
            AND state_kind = 'locked'
            AND num_nonnulls(
                last_operation_id, last_operation_kind,
                last_operation_lock_id, last_operation_reason,
                last_operation_authority
            ) = 5
            AND last_operation_lock_id = lock_id
            AND last_operation_reason = lock_reason
            AND last_operation_authority = lock_authority
            AND last_operation_actor_device_id
                IS NOT DISTINCT FROM lock_actor_device_id
            AND locked_at = last_event_at
            AND generation >= 1 + lock_epoch
        )
        OR (
            last_operation_kind = 'unlock_initiated'
            AND state_kind = 'unlock_pending'
            AND num_nonnulls(
                last_operation_id, last_operation_kind,
                last_operation_lock_id, last_operation_authority
            ) = 4
            AND last_operation_reason IS NULL
            AND last_operation_lock_id = lock_id
            AND last_operation_authority IN (
                'trusted_device', 'recovery_key'
            )
            AND (
                (
                    unlock_initiator_kind = 'trusted_primary'
                    AND last_operation_authority
                        = 'trusted_device'
                    AND last_operation_actor_device_id
                        = unlock_initiator_device_id
                )
                OR (
                    unlock_initiator_kind = 'recovery_key'
                    AND last_operation_authority = 'recovery_key'
                    AND last_operation_actor_device_id IS NULL
                )
            )
            AND generation >= 1 + lock_epoch
        )
        OR (
            last_operation_kind = 'unlock_cancelled'
            AND state_kind = 'locked'
            AND num_nonnulls(
                last_operation_id, last_operation_kind,
                last_operation_lock_id, last_operation_reason,
                last_operation_authority
            ) = 5
            AND last_operation_lock_id = lock_id
            AND (
                (
                    last_operation_authority = 'trusted_device'
                    AND num_nonnulls(
                        last_operation_actor_device_id
                    ) = 1
                )
                OR (
                    last_operation_authority IN (
                        'defensive_pair', 'recovery_key'
                    )
                    AND last_operation_actor_device_id IS NULL
                )
            )
            AND generation >= 2 + lock_epoch
        )
        OR (
            last_operation_kind = 'unlock_effectuated'
            AND state_kind = 'unlocked'
            AND num_nonnulls(
                last_operation_id, last_operation_kind,
                last_operation_lock_id
            ) = 3
            AND num_nonnulls(
                last_operation_reason,
                last_operation_authority,
                last_operation_actor_device_id
            ) = 0
            AND lock_epoch >= 2
            AND generation >= 1 + lock_epoch
        )
    )
);

-- The pending unlock deadline scan for the observation
-- scheduler, in deadline order.
CREATE INDEX ix_account_locks_unlock_deadline
    ON app.account_locks (unlock_deadline)
    WHERE state_kind = 'unlock_pending';

-- ---------------------------------------------------------------------
-- account_lock_operations: one append-only row per applied
-- transition, the permanent deduplication namespace of the
-- aggregate. The primary key (account_id, operation_id) is the
-- single namespace across all four transition kinds, so an
-- A-B-A replay of an older identifier collides forever and the
-- caller classifies it against the stored fingerprint exact
-- (same fingerprint is the already-applied outcome, a different
-- one is a conflict) without writing. The fingerprint axes are
-- the domain AccountLockOperationFingerprint flattened: kind,
-- episode identifier, reason only for locked and
-- unlock_cancelled, authority and actor exactly as on the head,
-- an initiate never by the defensive pair, an effectuate with
-- none of the three. The resulting state, epoch and generation
-- and the occurred instant pin the row to the head snapshot it
-- produced, judged exact by the insert guard and the deferred
-- validator. The actor device is a composite foreign key
-- (account_id, device_id) to account_devices. Rows are never
-- updated or deleted and carry no retention purge: the namespace
-- is permanent.
-- ---------------------------------------------------------------------
CREATE TABLE app.account_lock_operations (
    account_id uuid NOT NULL,
    operation_id uuid NOT NULL,
    operation_kind text NOT NULL,
    lock_id uuid NOT NULL,
    reason text,
    authority text,
    actor_device_id uuid,
    occurred_at timestamptz NOT NULL,
    resulting_state_kind text NOT NULL,
    resulting_lock_epoch bigint NOT NULL,
    resulting_generation bigint NOT NULL,
    CONSTRAINT pk_account_lock_operations
        PRIMARY KEY (account_id, operation_id),
    CONSTRAINT fk_account_lock_operations_head
        FOREIGN KEY (account_id)
        REFERENCES app.account_locks (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_account_lock_operations_actor
        FOREIGN KEY (account_id, actor_device_id)
        REFERENCES app.account_devices (account_id, device_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT ck_account_lock_operations_ids_not_nil CHECK (
        account_id
            <> '00000000-0000-0000-0000-000000000000'::uuid
        AND operation_id
            <> '00000000-0000-0000-0000-000000000000'::uuid
        AND lock_id
            <> '00000000-0000-0000-0000-000000000000'::uuid
        AND actor_device_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
    ),
    CONSTRAINT ck_account_lock_operations_kind CHECK (
        operation_kind IN (
            'locked', 'unlock_initiated', 'unlock_cancelled',
            'unlock_effectuated'
        )
    ),
    CONSTRAINT ck_account_lock_operations_reason CHECK (
        reason IS NULL
        OR reason IN (
            'suspected_compromise', 'lost_or_stolen_device',
            'precautionary'
        )
    ),
    CONSTRAINT ck_account_lock_operations_authority CHECK (
        authority IS NULL
        OR authority IN (
            'trusted_device', 'defensive_pair', 'recovery_key'
        )
    ),
    CONSTRAINT ck_account_lock_operations_resulting_state
        CHECK (
        resulting_state_kind IN (
            'unlocked', 'locked', 'unlock_pending'
        )
    ),
    CONSTRAINT ck_account_lock_operations_resulting_epoch
        CHECK (
        resulting_lock_epoch BETWEEN 1 AND 1000000000
    ),
    CONSTRAINT ck_account_lock_operations_resulting_generation
        CHECK (
        resulting_generation BETWEEN 2 AND 1000000000
    ),
    CONSTRAINT ck_account_lock_operations_whole_seconds CHECK (
        EXTRACT(EPOCH FROM occurred_at)
            = FLOOR(EXTRACT(EPOCH FROM occurred_at))
    ),
    -- The fingerprint and resulting-shape matrix, two-way by
    -- kind, mirroring the head last-operation matrix: locked
    -- and unlock_cancelled carry reason and authority with the
    -- actor exact for the trusted device and land locked on an
    -- odd epoch; unlock_initiated carries authority trusted
    -- device or recovery key only and lands pending on an odd
    -- epoch; unlock_effectuated carries none of the three and
    -- lands unlocked on an even epoch of at least two.
    CONSTRAINT ck_account_lock_operations_matrix CHECK (
        (
            operation_kind IN ('locked', 'unlock_cancelled')
            AND resulting_state_kind = 'locked'
            AND resulting_lock_epoch % 2 = 1
            AND num_nonnulls(reason, authority) = 2
            AND (
                (
                    authority = 'trusted_device'
                    AND num_nonnulls(actor_device_id) = 1
                )
                OR (
                    authority IN (
                        'defensive_pair', 'recovery_key'
                    )
                    AND actor_device_id IS NULL
                )
            )
        )
        OR (
            operation_kind = 'unlock_initiated'
            AND resulting_state_kind = 'unlock_pending'
            AND resulting_lock_epoch % 2 = 1
            AND reason IS NULL
            AND authority IN ('trusted_device', 'recovery_key')
            AND (
                (
                    authority = 'trusted_device'
                    AND num_nonnulls(actor_device_id) = 1
                )
                OR (
                    authority = 'recovery_key'
                    AND actor_device_id IS NULL
                )
            )
        )
        OR (
            operation_kind = 'unlock_effectuated'
            AND resulting_state_kind = 'unlocked'
            AND resulting_lock_epoch % 2 = 0
            AND resulting_lock_epoch >= 2
            AND num_nonnulls(reason, authority, actor_device_id)
                = 0
        )
    )
);

-- ---------------------------------------------------------------------
-- account_unlock_initiate_history: one row per retained
-- unlock-initiate instant of the domain history, keyed by the
-- initiate operation that recorded it, so duplicate instants
-- from distinct initiates stay distinct rows and the retained
-- set is exactly the rows present. The composite foreign key to
-- the operation row proves the instant belongs to a recorded
-- initiate of the same account. Retention is a floor, not a
-- purge schedule: a row leaves only inside a later initiate
-- bundle once it falls outside the half-open 24 hour window,
-- enforced by the delete guard, and the deferred validator
-- keeps at most three rows spanning less than 86400 seconds, so
-- cancelling an unlock never refunds the initiate cap and no
-- row can be pruned early to make room for a fourth initiate.
-- ---------------------------------------------------------------------
CREATE TABLE app.account_unlock_initiate_history (
    account_id uuid NOT NULL,
    operation_id uuid NOT NULL,
    initiated_at timestamptz NOT NULL,
    CONSTRAINT pk_account_unlock_initiate_history
        PRIMARY KEY (account_id, operation_id),
    CONSTRAINT fk_account_unlock_initiate_history_operation
        FOREIGN KEY (account_id, operation_id)
        REFERENCES app.account_lock_operations (
            account_id, operation_id
        )
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT ck_account_unlock_initiate_history_ids_not_nil
        CHECK (
        account_id
            <> '00000000-0000-0000-0000-000000000000'::uuid
        AND operation_id
            <> '00000000-0000-0000-0000-000000000000'::uuid
    ),
    CONSTRAINT ck_account_unlock_initiate_history_whole_seconds
        CHECK (
        EXTRACT(EPOCH FROM initiated_at)
            = FLOOR(EXTRACT(EPOCH FROM initiated_at))
    )
);

-- The retained-window scan of one account in initiated order.
CREATE INDEX ix_account_unlock_initiate_history_initiated
    ON app.account_unlock_initiate_history (
        account_id, initiated_at
    );

-- ---------------------------------------------------------------------
-- Guards. Every guard rejection is the one generic
-- app.guard_fail of slice 0001: no detail, no identifier, no
-- distinction between a stale generation, a forbidden transition
-- and a missing operation row. Unique, foreign-key and CHECK
-- violations are distinct PostgreSQL errors, not that generic
-- guard error: the caller maps them to a generic outward code
-- and redacts constraint names, SQLSTATE, detail and identifiers
-- from API responses and logs.
-- Supplied instants are bounded against the database clock at
-- exactly two points: the event instant at genesis and the event
-- instant of every head update, each no more than 60 seconds
-- ahead of, or 300 seconds behind, the database clock, so a
-- caller cannot future-date or backdate a genesis or a
-- transition; the database clock is the time truth. A
-- transaction that waits longer than that window must fail and
-- retry with a fresh instant; the no-write exact-retry outcome
-- never writes, so it is unaffected.
-- Write protocol inside one bundle transaction: ledger heads
-- and entries are distinct steps. The heads of layers 1
-- (account operation), 2 (space operation), 4 (device and
-- directive), 4b (account audit), 4c (space audit) and 4d
-- (quota) that the bundle touches are locked and written in
-- layer order before the layer 5 source aggregates; within
-- layer 5 the account lock heads come first (several accounts
-- in ascending account_id order), each head immediately
-- followed by its operation row and its history inserts and
-- prunes, then the email change rows, the cloud connection
-- rows in ascending identifier order, the space row, membership
-- row, configuration row, invite row, upload row and item
-- deletion row; audit entries, outbox entries and
-- operation-ledger entries are written only after layer 5,
-- never locking a ledger head for the first time at that step.
-- The account lock head heads layer 5 because its restriction
-- gates the defensive transitions of the aggregates behind it
-- and a lock, cancel or effectuate decides the restriction the
-- rest of the bundle reads: a bundle that locked an email
-- change or a space first and the lock head second would invert
-- against a lock bundle locking its head first and its spaces
-- second, and the two would deadlock; several accounts in one
-- bundle take ascending account_id order for the same reason.
-- The guards rely on that order only for their own rows: the
-- head guard reads only the accounts created instant at
-- genesis, the operation and history guards read only their own
-- head row under a share lock, and no guard reads device trust,
-- account state or any authority evidence, which stays the
-- caller's side. Several transitions in one transaction repeat
-- the CAS step in effect order, each with its operation row and
-- history rows directly after its head update. The primary keys
-- are final under concurrency; no upsert anywhere, and a unique
-- conflict is a distinct PostgreSQL error, not the generic
-- guard error: the caller rolls back, maps it to a generic
-- outward code with constraint detail redacted, and
-- reclassifies in a fresh transaction against the stored
-- operation fingerprint.
-- ---------------------------------------------------------------------
CREATE FUNCTION app.guard_account_locks()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    account_created_at timestamptz;
BEGIN
    IF TG_OP = 'DELETE' THEN
        PERFORM app.guard_fail();
    ELSIF TG_OP = 'INSERT' THEN
        -- Genesis row only, inside the account creation bundle:
        -- generation 1, unlocked at lock_epoch 0 with every
        -- episode, pending and last operation axis null, the
        -- created and event instants equal and the event instant
        -- inside the database clock window, and the created
        -- instant exactly the accounts row created instant, read
        -- under a share lock so the account genesis bundle is
        -- the one transaction that can write this row. A late
        -- genesis cannot be backdated or freshly dated into
        -- existence, and an account created before this slice
        -- has no head row and stays unknown, never unlocked; a
        -- later backfill slice must replace this guard
        -- explicitly, never bypass it ad hoc. This guard alone
        -- does not prove the account creation authority or the
        -- rest of the bundle: those are the caller's
        -- transaction, and genesis demands no operation row.
        SELECT created_at INTO account_created_at
        FROM app.accounts
        WHERE account_id = NEW.account_id
        FOR SHARE;
        IF NEW.generation <> 1
            OR NEW.state_kind <> 'unlocked'
            OR NEW.lock_epoch <> 0
            OR num_nonnulls(
                NEW.lock_id, NEW.locked_at, NEW.lock_reason,
                NEW.lock_authority, NEW.lock_actor_device_id,
                NEW.unlock_initiated_at, NEW.unlock_deadline,
                NEW.unlock_initiator_kind,
                NEW.unlock_initiator_device_id
            ) <> 0
            OR num_nonnulls(
                NEW.last_operation_id, NEW.last_operation_kind,
                NEW.last_operation_lock_id,
                NEW.last_operation_reason,
                NEW.last_operation_authority,
                NEW.last_operation_actor_device_id
            ) <> 0
            OR NEW.created_at <> NEW.last_event_at
            OR NEW.last_event_at
                > clock_timestamp() + interval '60 seconds'
            OR NEW.last_event_at
                < clock_timestamp() - interval '300 seconds'
            OR account_created_at IS NULL
            OR NEW.created_at <> account_created_at
        THEN
            PERFORM app.guard_fail();
        END IF;
    ELSE
        -- CAS step common to every transition: the generation
        -- advances exactly one step, the operation identifier is
        -- fresh against the recorded one (null-safe, so a
        -- genesis row still demands a recorded operation), and
        -- the account and created instant are immutable, so a
        -- no-write exact retry never reaches this update and a
        -- replayed write fails on the generation alone. The
        -- event instant never moves backwards and stays inside
        -- the database clock window; keeping the same instant
        -- as the previous event is allowed on every transition,
        -- as in the domain monotonic clock.
        IF NEW.generation <> OLD.generation + 1
            OR NEW.last_operation_id
                IS NOT DISTINCT FROM OLD.last_operation_id
            OR NEW.account_id <> OLD.account_id
            OR NEW.created_at <> OLD.created_at
            OR NEW.last_event_at < OLD.last_event_at
            OR NEW.last_event_at
                > clock_timestamp() + interval '60 seconds'
            OR NEW.last_event_at
                < clock_timestamp() - interval '300 seconds'
        THEN
            PERFORM app.guard_fail();
        END IF;
        -- Exactly one of four closed transitions. Lock leaves
        -- unlocked for locked, stepping the epoch once, with
        -- the episode axes exact against the fingerprint and
        -- the locked instant the event instant. Initiate leaves
        -- locked for unlock_pending with the episode unchanged,
        -- the epoch unchanged, the initiated instant the event
        -- instant and the initiator exact against the
        -- fingerprint; the defensive pair has no initiate
        -- branch. Cancel leaves unlock_pending for locked with
        -- the episode unchanged, the pending axes cleared, the
        -- epoch unchanged and the event instant strictly before
        -- the deadline: at or after the deadline only
        -- effectuate may write. Effectuate leaves
        -- unlock_pending for unlocked at or after the deadline,
        -- stepping the epoch once and clearing every episode
        -- and pending axis, the fingerprint naming the closed
        -- episode. Locking a locked row, initiating from
        -- unlocked or pending, and cancelling or effectuating
        -- outside pending match no branch, so no transition
        -- resets or extends a deadline.
        IF NOT (
            (
                OLD.state_kind = 'unlocked'
                AND NEW.state_kind = 'locked'
                AND NEW.last_operation_kind = 'locked'
                AND NEW.lock_epoch = OLD.lock_epoch + 1
                AND NEW.lock_id = NEW.last_operation_lock_id
                AND NEW.lock_reason
                    = NEW.last_operation_reason
                AND NEW.lock_authority
                    = NEW.last_operation_authority
                AND NEW.lock_actor_device_id
                    IS NOT DISTINCT FROM
                        NEW.last_operation_actor_device_id
                AND NEW.locked_at = NEW.last_event_at
            )
            OR (
                OLD.state_kind = 'locked'
                AND NEW.state_kind = 'unlock_pending'
                AND NEW.last_operation_kind
                    = 'unlock_initiated'
                AND NEW.lock_epoch = OLD.lock_epoch
                AND NEW.lock_id = OLD.lock_id
                AND NEW.lock_id = NEW.last_operation_lock_id
                AND NEW.locked_at = OLD.locked_at
                AND NEW.lock_reason = OLD.lock_reason
                AND NEW.lock_authority = OLD.lock_authority
                AND NEW.lock_actor_device_id
                    IS NOT DISTINCT FROM
                        OLD.lock_actor_device_id
                AND NEW.unlock_initiated_at
                    = NEW.last_event_at
                AND (
                    (
                        NEW.unlock_initiator_kind
                            = 'trusted_primary'
                        AND NEW.last_operation_authority
                            = 'trusted_device'
                        AND NEW.unlock_initiator_device_id
                            = NEW.last_operation_actor_device_id
                    )
                    OR (
                        NEW.unlock_initiator_kind
                            = 'recovery_key'
                        AND NEW.last_operation_authority
                            = 'recovery_key'
                        AND NEW.unlock_initiator_device_id
                            IS NULL
                        AND NEW.last_operation_actor_device_id
                            IS NULL
                    )
                )
            )
            OR (
                OLD.state_kind = 'unlock_pending'
                AND NEW.state_kind = 'locked'
                AND NEW.last_operation_kind
                    = 'unlock_cancelled'
                AND NEW.lock_epoch = OLD.lock_epoch
                AND NEW.lock_id = OLD.lock_id
                AND NEW.lock_id = NEW.last_operation_lock_id
                AND NEW.locked_at = OLD.locked_at
                AND NEW.lock_reason = OLD.lock_reason
                AND NEW.lock_authority = OLD.lock_authority
                AND NEW.lock_actor_device_id
                    IS NOT DISTINCT FROM
                        OLD.lock_actor_device_id
                AND NEW.last_event_at < OLD.unlock_deadline
            )
            OR (
                OLD.state_kind = 'unlock_pending'
                AND NEW.state_kind = 'unlocked'
                AND NEW.last_operation_kind
                    = 'unlock_effectuated'
                AND NEW.lock_epoch = OLD.lock_epoch + 1
                AND NEW.last_operation_lock_id = OLD.lock_id
                AND NEW.last_event_at >= OLD.unlock_deadline
            )
        ) THEN
            PERFORM app.guard_fail();
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_account_locks_guard
    BEFORE INSERT OR UPDATE OR DELETE
    ON app.account_locks
    FOR EACH ROW
    EXECUTE FUNCTION app.guard_account_locks();

-- The operation guard: insert only, exact against the head
-- snapshot the transition produced, read under a share lock so
-- the head cannot move between the read and the commit of this
-- bundle. Update and delete always fail: the namespace is
-- append-only and permanent.
CREATE FUNCTION app.guard_account_lock_operations()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    result_row app.account_lock_operations%ROWTYPE;
    head_row app.account_locks%ROWTYPE;
BEGIN
    result_row := NEW;
    IF TG_OP = 'DELETE' THEN
        result_row := OLD;
        PERFORM app.guard_fail();
    ELSIF TG_OP = 'UPDATE' THEN
        PERFORM app.guard_fail();
    ELSE
        SELECT * INTO head_row
        FROM app.account_locks
        WHERE account_id = NEW.account_id
        FOR SHARE;
        IF head_row.account_id IS NULL
            OR head_row.last_operation_id
                IS DISTINCT FROM NEW.operation_id
            OR head_row.last_operation_kind
                IS DISTINCT FROM NEW.operation_kind
            OR head_row.last_operation_lock_id
                IS DISTINCT FROM NEW.lock_id
            OR head_row.last_operation_reason
                IS DISTINCT FROM NEW.reason
            OR head_row.last_operation_authority
                IS DISTINCT FROM NEW.authority
            OR head_row.last_operation_actor_device_id
                IS DISTINCT FROM NEW.actor_device_id
            OR head_row.last_event_at <> NEW.occurred_at
            OR head_row.state_kind <> NEW.resulting_state_kind
            OR head_row.lock_epoch <> NEW.resulting_lock_epoch
            OR head_row.generation <> NEW.resulting_generation
        THEN
            PERFORM app.guard_fail();
        END IF;
    END IF;
    RETURN result_row;
END;
$$;

CREATE TRIGGER trg_account_lock_operations_guard
    BEFORE INSERT OR UPDATE OR DELETE
    ON app.account_lock_operations
    FOR EACH ROW
    EXECUTE FUNCTION app.guard_account_lock_operations();

-- The history guard: a row is insertable only for the recorded
-- initiate operation of the pending head, at the pending
-- initiated instant, and deletable only inside a later initiate
-- bundle once its instant is at least 86400 seconds behind the
-- new initiated instant, both judged against the head read
-- under a share lock. Update always fails. The retention floor
-- is the delete branch: no caller can prune a retained instant
-- early, whether to refund the cap or to erase the record, and
-- the deferred validator closes the other side by demanding no
-- stale row survive an initiate.
CREATE FUNCTION app.guard_account_unlock_initiate_history()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    result_row app.account_unlock_initiate_history%ROWTYPE;
    head_row app.account_locks%ROWTYPE;
BEGIN
    result_row := NEW;
    IF TG_OP = 'UPDATE' THEN
        PERFORM app.guard_fail();
    ELSIF TG_OP = 'INSERT' THEN
        SELECT * INTO head_row
        FROM app.account_locks
        WHERE account_id = NEW.account_id
        FOR SHARE;
        IF head_row.account_id IS NULL
            OR head_row.state_kind <> 'unlock_pending'
            OR head_row.last_operation_kind
                IS DISTINCT FROM 'unlock_initiated'
            OR head_row.last_operation_id
                IS DISTINCT FROM NEW.operation_id
            OR head_row.unlock_initiated_at
                IS DISTINCT FROM NEW.initiated_at
        THEN
            PERFORM app.guard_fail();
        END IF;
    ELSE
        result_row := OLD;
        SELECT * INTO head_row
        FROM app.account_locks
        WHERE account_id = OLD.account_id
        FOR SHARE;
        IF head_row.account_id IS NULL
            OR head_row.state_kind <> 'unlock_pending'
            OR head_row.last_operation_kind
                IS DISTINCT FROM 'unlock_initiated'
            OR EXTRACT(EPOCH FROM head_row.unlock_initiated_at)
                - EXTRACT(EPOCH FROM OLD.initiated_at)
                < 86400
        THEN
            PERFORM app.guard_fail();
        END IF;
    END IF;
    RETURN result_row;
END;
$$;

CREATE TRIGGER trg_account_unlock_initiate_history_guard
    BEFORE INSERT OR UPDATE OR DELETE
    ON app.account_unlock_initiate_history
    FOR EACH ROW
    EXECUTE FUNCTION app.guard_account_unlock_initiate_history();

-- The deferred commit validator runs at commit, after the
-- whole bundle, so the operation and history rows may be
-- written in bundle order around the head. Per queued head
-- snapshot that carries a last operation, it re-requires the
-- operation row of that operation under the account, exact on
-- kind, fingerprint, occurred instant and resulting state,
-- epoch and generation, so an intermediate operation dropped
-- from the namespace cannot commit behind a later one; a
-- genesis snapshot carries no operation and is skipped. Per
-- queued head snapshot whose last operation is an initiate, it
-- likewise re-requires that initiate's exact history row
-- (account, operation identifier, initiated instant the
-- snapshot event instant), so repeating initiate and cancel in
-- one transaction while omitting every intermediate history
-- row cannot commit behind a final head that is no longer
-- pending and refund the three-per-24-hour cap: judging only
-- the current head would demand a history row solely while it
-- stays pending. The one exception is a legitimate retention
-- prune inside the same transaction: a later initiate
-- operation of the account whose occurred instant is at least
-- 86400 seconds after the snapshot event instant proves the
-- row had left the half-open window and could be pruned under
-- the history guard, whose delete branch demands exactly that
-- distance behind the new pending initiate; that later
-- initiate snapshot in turn demands its own history row or a
-- still later prune proof, so the chain always ends in a
-- retained row. It then judges the current head row
-- against the retained history exactly as domain
-- rehydrate, whichever of the three tables
-- queued it. The subject account is OLD.account_id on a
-- history DELETE, where NEW is null, and NEW.account_id on
-- insert or update, and every lookup below uses that one
-- subject, so a retention prune is judged against its own
-- account instead of failing on a null subject: at most
-- three retained instants spanning less
-- than 86400 seconds inside the account lifetime, the pending
-- head retaining its own initiate row with no stale row beside
-- it, an unlocked head of epoch at least two retaining a
-- non-empty history whose last initiate deadline the event
-- instant has reached, a locked head of epoch at least three
-- retaining a non-empty history, a just-locked head retaining
-- only instants of earlier episodes (none at epoch one, the
-- last at least 86400 seconds behind the locked instant from
-- the second episode on), a just-cancelled head retaining the
-- initiate it cancelled inside its wait, and the generation
-- floor of one plus the epoch plus the retained count plus one
-- for a final cancel. Judging the current head, not each queued
-- snapshot, against the final history keeps several transitions
-- in one transaction valid while the per-snapshot operation
-- and initiate-history demands above still pin every
-- intermediate transition and its retained instant. The
-- caller must never force these constraint triggers immediate
-- (SET CONSTRAINTS) and then mutate the three tables in the
-- same transaction: the bundle is judged when the trigger runs,
-- and a later mutation in that transaction is re-judged only at
-- the next write to one of the three tables. This validator
-- alone is not the whole of domain rehydrate: the transition
-- history is ensured by the guards at write time and is not
-- rescanned here, so validator plus guards plus the CHECK
-- matrices together mirror the committed state. The triggers
-- sit on the three slice tables only, so an account with no
-- head row is invisible here: the genesis row in the account
-- creation bundle is the caller's obligation, and its absence
-- is unknown, never unlocked.
CREATE FUNCTION app.validate_account_lock()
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
    IF TG_TABLE_NAME = 'account_locks'
        AND NEW.last_operation_id IS NOT NULL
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
    IF TG_TABLE_NAME = 'account_locks'
        AND NEW.last_operation_kind = 'unlock_initiated'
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

CREATE CONSTRAINT TRIGGER trg_account_locks_valid
    AFTER INSERT OR UPDATE ON app.account_locks
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION app.validate_account_lock();

CREATE CONSTRAINT TRIGGER trg_account_lock_operations_valid
    AFTER INSERT ON app.account_lock_operations
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION app.validate_account_lock();

CREATE CONSTRAINT TRIGGER trg_account_unlock_initiate_history_valid
    AFTER INSERT OR DELETE
    ON app.account_unlock_initiate_history
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION app.validate_account_lock();

-- ---------------------------------------------------------------------
-- Append-after-grants ACL for this slice's own objects. Slice
-- 0019 granted nothing on objects that did not exist yet and its
-- default privileges already start owner-created tables and
-- functions in schema app with no PUBLIC access; the revokes
-- below restate that explicitly for the new objects, then the
-- app role receives exactly the privileges the guards gate:
-- select, insert and update on the head (delete is guard-blocked
-- and ungranted), select and insert on the append-only
-- operations, select, insert and delete on the history (the
-- delete is the retention-floored prune). The worker role
-- receives nothing on any of the three tables: lock state is
-- account security metadata it never reads. Guard and validator
-- functions run as triggers and need no EXECUTE grant for the
-- invoking role; PUBLIC EXECUTE is revoked and nothing is
-- granted. No TRUNCATE, REFERENCES, TRIGGER, MAINTAIN, CREATE or
-- GRANT OPTION anywhere in this block.
-- ---------------------------------------------------------------------
REVOKE ALL ON TABLE app.account_locks FROM PUBLIC;
REVOKE ALL ON TABLE app.account_lock_operations FROM PUBLIC;
REVOKE ALL ON TABLE app.account_unlock_initiate_history
    FROM PUBLIC;
REVOKE ALL ON FUNCTION app.guard_account_locks() FROM PUBLIC;
REVOKE ALL ON FUNCTION app.guard_account_lock_operations()
    FROM PUBLIC;
REVOKE ALL ON FUNCTION
    app.guard_account_unlock_initiate_history() FROM PUBLIC;
REVOKE ALL ON FUNCTION app.validate_account_lock() FROM PUBLIC;

GRANT SELECT, INSERT, UPDATE ON app.account_locks
    TO duetvault_app;
GRANT SELECT, INSERT ON app.account_lock_operations
    TO duetvault_app;
GRANT SELECT, INSERT, DELETE
    ON app.account_unlock_initiate_history TO duetvault_app;

COMMIT;
