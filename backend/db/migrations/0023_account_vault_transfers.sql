-- DuetVault account vault transfer schema, slice 0023.
-- DRAFT / NHAP: NOT APPLIED, NOT PARSER-VERIFIED.
-- Chua ap dung vao bat ky co so du lieu nao, chua duoc kiem chung
-- bang trinh phan tich cu phap cua PostgreSQL 17, va khong phai
-- bang chung cho bat ky cong kiem soat nao (khong tick gate, khong
-- nang AC, khong khoa crypto).
-- Target dialect: PostgreSQL 17, plain SQL only. This is the
-- fourth append-after-grants slice: it runs only after bootstrap
-- 0000 and migrations 0001..0022, applied only by the future G1
-- migration executor in the same single pinned session that ran
-- the chain (connected as duetvault_migrator with SET ROLE
-- duetvault_owner already issued, search_path pinned to '',
-- advisory lock held, session_replication_role at its 'origin'
-- default, files sent byte-identical with the runner equivalent
-- of ON_ERROR_STOP). Slice 0019 is immutable: its preflight
-- asserted the inventory and the applied rows at its own point
-- in the chain and granted nothing on objects that did not exist
-- yet, so this slice carries its own fail-closed preflight (the
-- exact session and roles, the exact 23 applied rows
-- 1:0001_foundation.sql through
-- 23:0023_account_vault_transfers.sql including this file's own
-- row, which the executor inserts in the same transaction before
-- sending the file, the owner-owned schema app, the accounts,
-- account_device_registries, account_devices and
-- account_operation_ledger_entries prerequisites and guard_fail,
-- and no pre-existing vault transfer object) and its own ACL
-- block for its own tables and functions at the end of the file.
-- It asserts neither the 0019 inventory nor its grant matrix
-- again. Running the chain by hand (for example in psql) is not
-- a valid path: without executor-created state this file fails
-- its preflight on purpose. No ALTER: this slice only adds its
-- two tables, five indexes, three guard and validator functions
-- and their triggers, then revokes PUBLIC and grants the app
-- role exactly the privileges its guards already gate. It
-- connects no endpoint, relay admission, audit or notification
-- schema: grants, assertions, effects and cross-aggregate
-- freezes stay the caller's obligation, recorded in the design
-- note, and relay admission is a later slice.
-- Identifiers are application-generated uuid values supplied
-- explicitly by the caller; every value is supplied, none
-- implied and no column carries a default. All instants are
-- timestamptz at whole seconds. Closed value sets are text plus
-- CHECK constraints, and no Unknown value of any domain enum
-- has a literal. This slice stores one row per vault transfer,
-- never deleted, flattening the domain VaultTransferRecord in
-- record order (account, transfer, source and destination
-- device, channel, snapshot, total and declared byte counts as
-- exact integer numeric holding the full u64 range, the opaque
-- 32 byte manifest digest, relay consent and cellular flags,
-- the create reauthentication method, the five applied TTL
-- axes, phase, relay cleanup, sent and received byte counts,
-- the created, pairing, relay, stored, retention, received,
-- received deadline and promote instants, generation and last
-- event instant), plus the last operation axes with every
-- derivable fingerprint axis removed (the recorded instant is
-- the last event instant, the resulting phase, cleanup and
-- progress are the row axes, the base generation is one below
-- the row generation, the create fingerprint is the immutable
-- row axes with the source as actor, the progress fingerprint
-- is the row progress, the cleanup fingerprint channel is the
-- row channel), leaving the operation identifier, the closed
-- kind, the nullable actor device, the method only an
-- initiate promotion carries, the reason only a cancel carries
-- and the cause only a fail carries. One append-only operation
-- reference row per recorded operation shares the permanent
-- per-account deduplication namespace with the shared account
-- operation ledger. It stores no updated_at and never a key, a
-- pairing code, a file name, an address of a device or network,
-- a relay token or path, an email address, a session or any
-- payload: the manifest digest is opaque, allowlisted by the
-- static checker as the single digest axis, granted to the app
-- role only with the worker role granted nothing, and must
-- never reach an API response or a log; it binds consistency
-- of one manifest only and proves nothing about the declared
-- size, whose verification stays a later gate residual. A
-- missing transfer row is unknown, never a zero transfer
-- state: this migration backfills nothing, no default and no
-- trigger creates a transfer row, and the absence of another
-- active transfer is only proven under the operation ledger
-- head lock of the caller's bundle, never from a bare read.
-- State guards (end of file) enforce, in the database itself:
-- VT-B1 genesis insert only (generation 1, paired, cleanup not
-- required, zero progress, every stored, received and promote
-- axis null, created equal to the last event instant inside
-- the database clock window, the create kind with the source
-- as actor and no method, reason or cause axis, the accounts
-- row read under a share lock for presence only with no
-- created instant comparison, the device registry head read
-- under a share lock before its entries demanding the source
-- as primary and both devices active, and the operation
-- identifier fresh against both the operation references and
-- the shared operation ledger, so a replayed create identifier
-- collides before any row exists); VT-B2 CAS update exactly
-- one generation step, every immutable axis exact, the event
-- instant never moving backwards inside the database clock
-- window, a fresh operation identifier unused in either
-- namespace, in exactly one of the thirteen closed transitions
-- mirroring one domain call at the new event instant with
-- every axis the transition does not name kept exact -- begin
-- transfer, report progress on the sending or receiving axis
-- strictly increasing before its governing deadline, mark
-- stored, begin receipt, confirm receipt (store and forward
-- entering relay cleanup pending at once), initiate promotion
-- inside the cancellation window, effectuate promotion inside
-- its window, complete promotion after effectuation with the
-- registry pointer already on the destination and the
-- destination active, cancel before effectuation with a third
-- device admitted only once the destination holds the verified
-- vault, fail from the four pre-received phases, invalidate on
-- a revoked destination, observe time into expiry on the exact
-- governing condition (a promote pending row not yet
-- effectuated expiring only after the received deadline, an
-- effectuated row never expiring), confirm relay cleanup from
-- pending in an ended or received phase with no deadline gate
-- -- the ending transitions sharing one cleanup rule (pending
-- only from not required on a relay channel that sent a byte
-- or stored, pending and confirmed kept exact), DELETE blocked
-- on the transfer row and every no-write outcome (exact retry,
-- equal progress, repeated cleanup confirmation, observation
-- before expiry) never reaching an update, so a replayed write
-- fails on the generation, the fresh identifier or the
-- transition; VT-B3 the append-only operation reference
-- namespace (primary key account plus operation identifier, so
-- an A-B-A replay of an older identifier collides forever
-- inside the transaction and against the shared ledger the
-- caller also writes, a reference row insertable only exact
-- against the transfer row last operation it records, read
-- under a share lock, transfer row first and reference
-- immediately after each write, and never updatable, deletable
-- or purged); VT-B4 the CHECK matrices mirroring domain
-- rehydrate null-safe (nil uuid rejected on every identifier
-- axis, source distinct from destination, whole seconds, byte
-- counts exact integers in the u64 range with the relay
-- declared ceiling and package cap, the manifest digest 32
-- bytes and nonzero on every channel, relay consent demanded
-- on relay channels, the five TTL ceilings and relations, the
-- deadline equations exact in epoch seconds, the stored,
-- received and promote field matrices by phase, progress by
-- phase, the governing clock by phase including the expiry
-- floor, the cleanup matrix by channel and phase with the
-- confirmed-not-last rule, the last operation kind feasibility
-- matrix, the exact generation floor of the phase, channel,
-- progress and cleanup, and the generation ceiling); VT-B5 the
-- write protocol and lock order the guards rely on (ledger
-- heads of the prior layers locked before the layer 5 source
-- aggregates; within layer 5 the account lock, recovery, OTP
-- defence, closure, email change, cloud connection and vault
-- backup phases first in their established order, then every
-- vault transfer row in ascending account and transfer
-- identifier order, each write immediately followed by its
-- operation reference row, then the space rows and the
-- remaining layer 5 aggregates, and audit, outbox, directive,
-- notification and operation-ledger entries only after that
-- with the ledger entries last; the promote bundle order is
-- exact: lock the registry head, effectuate the transfer,
-- write the effectuate operation reference immediately after
-- it, promote the registry pointer to the destination,
-- complete the transfer, write the complete operation
-- reference immediately after it, then audit and outbox, then
-- the two operation-ledger entries; see design note); VT-B6 the
-- deferred commit validator on both tables (the exact
-- operation reference and the shared operation ledger entry
-- present at commit for every queued transfer snapshot, the
-- ledger entry present for every queued reference, a queued
-- reference never ahead of the current transfer row in
-- generation or recorded instant, and a queued effectuate
-- snapshot demanding the current row completed or invalidated
-- so the completion token minted at effectuation cannot be
-- stranded by committing effectuation alone); VT-B7 slice
-- conventions and the append-after-grants ACL (uuid, clock
-- window at the genesis and update points, generic guard
-- errors, no defaults, no secret or content columns beyond the
-- one allowlisted opaque manifest digest, PUBLIC revoked on
-- the new tables and functions, the app role granted select,
-- insert and update on the transfers and select and insert on
-- the operation references, the worker role granted nothing,
-- no grant option, checked statically by inventory, hash,
-- marker and grant matrix).
-- Whether a grant, a pairing, stored, receipt or cleanup
-- assertion is genuine, the account, restriction and trust
-- snapshot, audit and notification effects and recipients, and
-- relay admission are the caller's side; see design note.

BEGIN;

-- ---------------------------------------------------------------------
-- Preflight, fail-closed, in the append-after-grants shape: the
-- exact executor session and roles of slice 0019, the exact 23
-- applied rows including this file's own row, schema app owned
-- by the owner, the prerequisites this slice references present
-- and owner-owned, and no pre-existing vault transfer table,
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
        RAISE EXCEPTION 'duetvault account vault transfer preflight failed';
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
        RAISE EXCEPTION 'duetvault account vault transfer preflight failed';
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
        RAISE EXCEPTION 'duetvault account vault transfer preflight failed';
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
        RAISE EXCEPTION 'duetvault account vault transfer preflight failed';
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
        RAISE EXCEPTION 'duetvault account vault transfer preflight failed';
    END IF;
    -- Schemas app and migration belong to the owner, the state
    -- table belongs to the owner, and the applied rows are
    -- exactly the 23 version and name pairs of the chain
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
            FROM migration.applied_migrations) <> 23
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
                    '23:0023_account_vault_transfers.sql'] THEN
        RAISE EXCEPTION 'duetvault account vault transfer preflight failed';
    END IF;
    -- The prerequisites this slice references exist in schema
    -- app under the owner, and no vault transfer table, index
    -- or function pre-exists: a planted object with the slice
    -- names fails here instead of being adopted by the creates
    -- below.
    IF (SELECT count(*) FROM pg_class
            WHERE relnamespace = app_schema_oid
                AND relkind = 'r'
                AND relname IN ('accounts',
                    'account_device_registries',
                    'account_devices',
                    'account_operation_ledger_entries')
                AND relowner = owner_oid) <> 4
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
                    'account_vault_transfers',
                    'account_vault_transfer_operations',
                    'uq_account_vault_transfers_one_active',
                    'ix_account_vault_transfers_pairing_deadline',
                    'ix_account_vault_transfers_relay_deadline',
                    'ix_account_vault_transfers_retention_deadline',
                    'ix_account_vault_transfers_received_deadline'))
        OR EXISTS (
            SELECT 1 FROM pg_proc
            WHERE pronamespace = app_schema_oid
                AND proname IN (
                    'guard_account_vault_transfers',
                    'guard_account_vault_transfer_operations',
                    'validate_account_vault_transfers')) THEN
        RAISE EXCEPTION 'duetvault account vault transfer preflight failed';
    END IF;
END
$$;

-- ---------------------------------------------------------------------
-- account_vault_transfers: one row per vault transfer, never
-- deleted, flattening the domain record in record order, then
-- the last operation axes with every derivable fingerprint axis
-- removed. The primary key is the account and transfer pair and
-- the transfer identifier is unique on its own; the account is
-- a foreign key, and the source, destination and nullable actor
-- devices are composite foreign keys to device entries of the
-- same account, so a device identifier enrolled for a different
-- account satisfies none of them. Byte counts are exact integer
-- numeric over the full u64 range: the total and the declared
-- vault size are positive on every channel, progress never
-- exceeds the total, and a relay channel additionally bounds
-- the declared size by the relay declared ceiling and the total
-- by the package cap of declared plus five percent floored plus
-- the fixed allowance, while the local channel carries no
-- declared or package cap. The manifest digest is 32 bytes and
-- nonzero on every channel. The five applied TTL axes keep the
-- policy ceilings and relations the domain validates. Every
-- matrix check is null-safe: the whole conjunction must be
-- true, never merely not false, mirroring domain rehydrate --
-- the deadline equations exact in epoch seconds (pairing from
-- creation on every channel, relay from creation only on the
-- realtime channel, retention from the stored instant, the
-- received deadline from the verified instant, the promote
-- effective instant from initiation), the stored pair only on
-- the store and forward channel and demanded exactly where the
-- phase or received progress proves storage, the received and
-- promote field matrices by phase with a cancelled or expired
-- row never carrying an effectuation, progress by phase, the
-- governing clock by phase (an active phase before its
-- governing deadline, a received or promote pending row whose
-- last operation confirmed relay cleanup allowed past the
-- received deadline, an expired row at or after its governing
-- deadline with a promote pending expiry strictly after it),
-- the cleanup matrix by channel and phase (local never, the
-- realtime channel only from an ending transition, store and
-- forward from the confirmed receipt on, a terminal relay row
-- pending or confirmed exactly when it sent a byte or stored,
-- and a confirmed cleanup whose last operation is not the
-- confirmation only where a store and forward receipt was
-- confirmed before the later transition), the last operation
-- kind feasibility matrix (the method axis present exactly on
-- initiate promotion, the reason exactly on cancel, the cause
-- exactly on fail, and each kind pinned to its resulting phase,
-- actor and recorded instant), and the exact generation floor:
-- the shortest valid write count to the phase, channel,
-- progress and cleanup of the row, one more when the cleanup
-- is confirmed.
-- ---------------------------------------------------------------------
CREATE TABLE app.account_vault_transfers (
    account_id uuid NOT NULL,
    transfer_id uuid NOT NULL,
    source_device_id uuid NOT NULL,
    destination_device_id uuid NOT NULL,
    channel text NOT NULL,
    vault_snapshot_id uuid NOT NULL,
    total_bytes numeric NOT NULL,
    declared_vault_ciphertext_bytes numeric NOT NULL,
    manifest_digest bytea NOT NULL,
    relay_consent boolean NOT NULL,
    cellular_allowed boolean NOT NULL,
    method text NOT NULL,
    pairing_ttl_secs bigint NOT NULL,
    relay_session_ttl_secs bigint NOT NULL,
    store_forward_retention_secs bigint NOT NULL,
    received_verified_ttl_secs bigint NOT NULL,
    promote_cancellation_window_secs bigint NOT NULL,
    phase text NOT NULL,
    relay_cleanup text NOT NULL,
    sent_bytes numeric NOT NULL,
    received_bytes numeric NOT NULL,
    created_at timestamptz NOT NULL,
    pairing_deadline timestamptz NOT NULL,
    relay_deadline timestamptz,
    stored_at timestamptz,
    retention_deadline timestamptz,
    received_verified_at timestamptz,
    received_deadline timestamptz,
    promote_initiated_at timestamptz,
    promote_effective_at timestamptz,
    promote_effectuated_at timestamptz,
    generation bigint NOT NULL,
    last_event_at timestamptz NOT NULL,
    last_operation_id uuid NOT NULL,
    last_operation_kind text NOT NULL,
    last_operation_actor_device_id uuid,
    last_operation_method text,
    last_operation_reason text,
    last_operation_cause text,
    CONSTRAINT pk_account_vault_transfers
        PRIMARY KEY (account_id, transfer_id),
    CONSTRAINT uq_account_vault_transfers_transfer
        UNIQUE (transfer_id),
    CONSTRAINT fk_account_vault_transfers_account
        FOREIGN KEY (account_id)
        REFERENCES app.accounts (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_account_vault_transfers_source_device
        FOREIGN KEY (account_id, source_device_id)
        REFERENCES app.account_devices (account_id, device_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_account_vault_transfers_destination_device
        FOREIGN KEY (account_id, destination_device_id)
        REFERENCES app.account_devices (account_id, device_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_account_vault_transfers_actor_device
        FOREIGN KEY (account_id, last_operation_actor_device_id)
        REFERENCES app.account_devices (account_id, device_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT ck_account_vault_transfers_ids_not_nil CHECK (
        account_id
            <> '00000000-0000-0000-0000-000000000000'::uuid
        AND transfer_id
            <> '00000000-0000-0000-0000-000000000000'::uuid
        AND source_device_id
            <> '00000000-0000-0000-0000-000000000000'::uuid
        AND destination_device_id
            <> '00000000-0000-0000-0000-000000000000'::uuid
        AND vault_snapshot_id
            <> '00000000-0000-0000-0000-000000000000'::uuid
        AND last_operation_id
            <> '00000000-0000-0000-0000-000000000000'::uuid
        AND last_operation_actor_device_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
    ),
    CONSTRAINT ck_account_vault_transfers_devices_distinct
        CHECK (source_device_id <> destination_device_id),
    CONSTRAINT ck_account_vault_transfers_channel CHECK (
        channel IN (
            'local', 'realtime_relay', 'store_and_forward'
        )
    ),
    CONSTRAINT ck_account_vault_transfers_phase CHECK (
        phase IN (
            'paired', 'transferring', 'stored_on_relay',
            'receiving', 'received_verified', 'promote_pending',
            'completed', 'cancelled', 'expired', 'invalidated',
            'failed'
        )
    ),
    CONSTRAINT ck_account_vault_transfers_cleanup CHECK (
        relay_cleanup IN (
            'not_required', 'pending', 'confirmed'
        )
    ),
    CONSTRAINT ck_account_vault_transfers_method CHECK (
        method IN ('vault_password', 'biometric_current_set')
        AND (last_operation_method IS NULL
            OR last_operation_method IN (
                'vault_password', 'biometric_current_set'
            ))
    ),
    CONSTRAINT ck_account_vault_transfers_last_operation_kind
        CHECK (
        last_operation_kind IN (
            'create', 'begin_transfer', 'report_progress',
            'mark_stored', 'begin_receipt', 'confirm_receipt',
            'initiate_promotion', 'effectuate_promotion',
            'complete_promotion', 'cancel', 'fail',
            'invalidate_destination_revoked', 'observe_time',
            'confirm_relay_cleanup'
        )
    ),
    CONSTRAINT ck_account_vault_transfers_reason_cause CHECK (
        (last_operation_reason IS NULL
            OR last_operation_reason = 'user_cancelled')
        AND (last_operation_cause IS NULL
            OR last_operation_cause IN (
                'integrity_mismatch',
                'destination_storage_insufficient',
                'channel_unavailable'
            ))
    ),
    CONSTRAINT ck_account_vault_transfers_generation CHECK (
        generation BETWEEN 1 AND 1000000000
    ),
    CONSTRAINT ck_account_vault_transfers_consent CHECK (
        ((channel = 'local' OR relay_consent) IS TRUE)
    ),
    CONSTRAINT ck_account_vault_transfers_bytes CHECK (
        ((
            total_bytes = trunc(total_bytes)
            AND declared_vault_ciphertext_bytes
                = trunc(declared_vault_ciphertext_bytes)
            AND sent_bytes = trunc(sent_bytes)
            AND received_bytes = trunc(received_bytes)
            AND total_bytes > 0
            AND total_bytes <= 18446744073709551615
            AND declared_vault_ciphertext_bytes > 0
            AND declared_vault_ciphertext_bytes
                <= 18446744073709551615
            AND sent_bytes BETWEEN 0 AND total_bytes
            AND received_bytes BETWEEN 0 AND total_bytes
            AND (channel = 'local'
                OR (declared_vault_ciphertext_bytes
                        <= 5368709120
                    AND total_bytes
                        <= declared_vault_ciphertext_bytes
                            + floor(
                                declared_vault_ciphertext_bytes
                                    * 5 / 100)
                            + 16777216))
        ) IS TRUE)
    ),
    CONSTRAINT ck_account_vault_transfers_manifest_digest
        CHECK (
        octet_length(manifest_digest) = 32
        AND manifest_digest
            <> '\x0000000000000000000000000000000000000000000000000000000000000000'::bytea
    ),
    CONSTRAINT ck_account_vault_transfers_ttl CHECK (
        ((
            pairing_ttl_secs BETWEEN 1 AND 900
            AND relay_session_ttl_secs BETWEEN 1 AND 86400
            AND relay_session_ttl_secs >= pairing_ttl_secs
            AND store_forward_retention_secs
                BETWEEN 1 AND 604800
            AND received_verified_ttl_secs
                BETWEEN 1 AND 604800
            AND promote_cancellation_window_secs
                BETWEEN 1 AND 86400
            AND promote_cancellation_window_secs
                < received_verified_ttl_secs
        ) IS TRUE)
    ),
    CONSTRAINT ck_account_vault_transfers_whole_seconds
        CHECK (
        EXTRACT(EPOCH FROM created_at)
            = FLOOR(EXTRACT(EPOCH FROM created_at))
        AND EXTRACT(EPOCH FROM pairing_deadline)
            = FLOOR(EXTRACT(EPOCH FROM pairing_deadline))
        AND (relay_deadline IS NULL
            OR EXTRACT(EPOCH FROM relay_deadline)
                = FLOOR(EXTRACT(EPOCH FROM relay_deadline)))
        AND (stored_at IS NULL
            OR EXTRACT(EPOCH FROM stored_at)
                = FLOOR(EXTRACT(EPOCH FROM stored_at)))
        AND (retention_deadline IS NULL
            OR EXTRACT(EPOCH FROM retention_deadline)
                = FLOOR(EXTRACT(EPOCH FROM retention_deadline)))
        AND (received_verified_at IS NULL
            OR EXTRACT(EPOCH FROM received_verified_at)
                = FLOOR(EXTRACT(EPOCH FROM received_verified_at)))
        AND (received_deadline IS NULL
            OR EXTRACT(EPOCH FROM received_deadline)
                = FLOOR(EXTRACT(EPOCH FROM received_deadline)))
        AND (promote_initiated_at IS NULL
            OR EXTRACT(EPOCH FROM promote_initiated_at)
                = FLOOR(EXTRACT(EPOCH FROM promote_initiated_at)))
        AND (promote_effective_at IS NULL
            OR EXTRACT(EPOCH FROM promote_effective_at)
                = FLOOR(EXTRACT(EPOCH FROM promote_effective_at)))
        AND (promote_effectuated_at IS NULL
            OR EXTRACT(EPOCH FROM promote_effectuated_at)
                = FLOOR(EXTRACT(EPOCH FROM promote_effectuated_at)))
        AND EXTRACT(EPOCH FROM last_event_at)
            = FLOOR(EXTRACT(EPOCH FROM last_event_at))
    ),
    CONSTRAINT ck_account_vault_transfers_deadlines CHECK (
        ((
            created_at <= last_event_at
            AND EXTRACT(EPOCH FROM pairing_deadline)
                - EXTRACT(EPOCH FROM created_at)
                = pairing_ttl_secs
            AND ((channel = 'realtime_relay'
                    AND relay_deadline IS NOT NULL
                    AND EXTRACT(EPOCH FROM relay_deadline)
                        - EXTRACT(EPOCH FROM created_at)
                        = relay_session_ttl_secs)
                OR (channel <> 'realtime_relay'
                    AND relay_deadline IS NULL))
            AND ((channel = 'store_and_forward'
                    AND ((stored_at IS NULL
                            AND retention_deadline IS NULL)
                        OR (stored_at IS NOT NULL
                            AND retention_deadline IS NOT NULL
                            AND stored_at >= created_at
                            AND stored_at <= last_event_at
                            AND stored_at < pairing_deadline
                            AND EXTRACT(
                                    EPOCH FROM retention_deadline)
                                - EXTRACT(EPOCH FROM stored_at)
                                = store_forward_retention_secs)))
                OR (channel <> 'store_and_forward'
                    AND stored_at IS NULL
                    AND retention_deadline IS NULL))
            AND (stored_at IS NOT NULL
                OR NOT (phase IN ('stored_on_relay', 'receiving')
                    OR (channel = 'store_and_forward'
                        AND phase IN (
                            'received_verified',
                            'promote_pending', 'completed'))
                    OR (channel = 'store_and_forward'
                        AND received_bytes > 0)))
            AND (phase NOT IN ('paired', 'transferring')
                OR stored_at IS NULL)
        ) IS TRUE)
    ),
    CONSTRAINT ck_account_vault_transfers_fields CHECK (
        ((
            ((received_verified_at IS NULL
                    AND received_deadline IS NULL)
                OR (received_verified_at IS NOT NULL
                    AND received_deadline IS NOT NULL
                    AND received_verified_at >= created_at
                    AND received_verified_at <= last_event_at
                    AND EXTRACT(EPOCH FROM received_deadline)
                        - EXTRACT(EPOCH FROM received_verified_at)
                        = received_verified_ttl_secs
                    AND ((channel = 'local'
                            AND received_verified_at
                                < pairing_deadline)
                        OR (channel = 'realtime_relay'
                            AND relay_deadline IS NOT NULL
                            AND received_verified_at
                                < relay_deadline)
                        OR (channel = 'store_and_forward'
                            AND retention_deadline IS NOT NULL
                            AND received_verified_at
                                < retention_deadline))))
            AND ((promote_initiated_at IS NULL
                    AND promote_effective_at IS NULL
                    AND promote_effectuated_at IS NULL)
                OR (promote_initiated_at IS NOT NULL
                    AND promote_effective_at IS NOT NULL
                    AND received_verified_at IS NOT NULL
                    AND promote_initiated_at
                        >= received_verified_at
                    AND promote_initiated_at <= last_event_at
                    AND EXTRACT(EPOCH FROM promote_effective_at)
                        - EXTRACT(EPOCH FROM promote_initiated_at)
                        = promote_cancellation_window_secs
                    AND received_deadline IS NOT NULL
                    AND promote_effective_at <= received_deadline
                    AND (promote_effectuated_at IS NULL
                        OR (promote_effectuated_at
                                >= promote_effective_at
                            AND promote_effectuated_at
                                <= received_deadline
                            AND promote_effectuated_at
                                <= last_event_at))))
            AND (CASE phase
                WHEN 'paired' THEN
                    received_verified_at IS NULL
                    AND promote_initiated_at IS NULL
                WHEN 'transferring' THEN
                    received_verified_at IS NULL
                    AND promote_initiated_at IS NULL
                WHEN 'stored_on_relay' THEN
                    received_verified_at IS NULL
                    AND promote_initiated_at IS NULL
                WHEN 'receiving' THEN
                    received_verified_at IS NULL
                    AND promote_initiated_at IS NULL
                WHEN 'failed' THEN
                    received_verified_at IS NULL
                    AND promote_initiated_at IS NULL
                WHEN 'received_verified' THEN
                    received_verified_at IS NOT NULL
                    AND promote_initiated_at IS NULL
                WHEN 'promote_pending' THEN
                    received_verified_at IS NOT NULL
                    AND promote_initiated_at IS NOT NULL
                WHEN 'completed' THEN
                    received_verified_at IS NOT NULL
                    AND promote_initiated_at IS NOT NULL
                    AND promote_effectuated_at IS NOT NULL
                WHEN 'cancelled' THEN
                    promote_effectuated_at IS NULL
                WHEN 'expired' THEN
                    promote_effectuated_at IS NULL
                ELSE phase = 'invalidated'
                END)
        ) IS TRUE)
    ),
    CONSTRAINT ck_account_vault_transfers_progress CHECK (
        ((
            CASE phase
            WHEN 'paired' THEN
                sent_bytes = 0 AND received_bytes = 0
            WHEN 'transferring' THEN received_bytes = 0
            WHEN 'stored_on_relay' THEN
                sent_bytes = total_bytes AND received_bytes = 0
            WHEN 'receiving' THEN sent_bytes = total_bytes
            WHEN 'received_verified' THEN
                sent_bytes = total_bytes
                AND received_bytes = total_bytes
            WHEN 'promote_pending' THEN
                sent_bytes = total_bytes
                AND received_bytes = total_bytes
            WHEN 'completed' THEN
                sent_bytes = total_bytes
                AND received_bytes = total_bytes
            ELSE
                (received_verified_at IS NOT NULL
                    AND sent_bytes = total_bytes
                    AND received_bytes = total_bytes)
                OR (received_verified_at IS NULL
                    AND (stored_at IS NULL
                        OR sent_bytes = total_bytes)
                    AND (received_bytes = 0
                        OR stored_at IS NOT NULL)
                    AND (channel = 'store_and_forward'
                        OR received_bytes < total_bytes))
            END
        ) IS TRUE)
    ),
    CONSTRAINT ck_account_vault_transfers_clock CHECK (
        ((
            CASE phase
            WHEN 'paired' THEN last_event_at < pairing_deadline
            WHEN 'transferring' THEN
                (channel = 'realtime_relay'
                    AND relay_deadline IS NOT NULL
                    AND last_event_at < relay_deadline)
                OR (channel <> 'realtime_relay'
                    AND last_event_at < pairing_deadline)
            WHEN 'stored_on_relay' THEN
                retention_deadline IS NOT NULL
                AND last_event_at < retention_deadline
            WHEN 'receiving' THEN
                retention_deadline IS NOT NULL
                AND last_event_at < retention_deadline
            WHEN 'received_verified' THEN
                (received_deadline IS NOT NULL
                    AND last_event_at < received_deadline)
                OR (relay_cleanup = 'confirmed'
                    AND last_operation_kind
                        = 'confirm_relay_cleanup')
            WHEN 'promote_pending' THEN
                (received_deadline IS NOT NULL
                    AND last_event_at <= received_deadline)
                OR (relay_cleanup = 'confirmed'
                    AND last_operation_kind
                        = 'confirm_relay_cleanup')
            WHEN 'expired' THEN
                (promote_initiated_at IS NOT NULL
                    AND received_deadline IS NOT NULL
                    AND last_event_at > received_deadline)
                OR (promote_initiated_at IS NULL
                    AND received_verified_at IS NOT NULL
                    AND received_deadline IS NOT NULL
                    AND last_event_at >= received_deadline)
                OR (received_verified_at IS NULL
                    AND stored_at IS NOT NULL
                    AND retention_deadline IS NOT NULL
                    AND last_event_at >= retention_deadline)
                OR (received_verified_at IS NULL
                    AND stored_at IS NULL
                    AND channel = 'realtime_relay'
                    AND (sent_bytes > 0 OR generation >= 3)
                    AND relay_deadline IS NOT NULL
                    AND last_event_at >= relay_deadline)
                OR (received_verified_at IS NULL
                    AND stored_at IS NULL
                    AND NOT (channel = 'realtime_relay'
                        AND (sent_bytes > 0 OR generation >= 3))
                    AND last_event_at >= pairing_deadline)
            ELSE phase IN (
                'completed', 'cancelled', 'invalidated', 'failed'
            )
            END
        ) IS TRUE)
    ),
    CONSTRAINT ck_account_vault_transfers_cleanup_matrix CHECK (
        ((
            (CASE channel
            WHEN 'local' THEN relay_cleanup = 'not_required'
            WHEN 'realtime_relay' THEN
                (phase IN (
                        'paired', 'transferring',
                        'stored_on_relay', 'receiving',
                        'received_verified', 'promote_pending')
                    AND relay_cleanup = 'not_required')
                OR (phase = 'completed'
                    AND relay_cleanup <> 'not_required')
                OR (phase IN (
                        'cancelled', 'expired', 'invalidated',
                        'failed')
                    AND ((sent_bytes > 0
                            AND relay_cleanup <> 'not_required')
                        OR (sent_bytes = 0
                            AND relay_cleanup = 'not_required')))
            ELSE
                (phase IN (
                        'paired', 'transferring',
                        'stored_on_relay', 'receiving')
                    AND relay_cleanup = 'not_required')
                OR (phase IN (
                        'received_verified', 'promote_pending',
                        'completed')
                    AND relay_cleanup <> 'not_required')
                OR (phase IN (
                        'cancelled', 'expired', 'invalidated',
                        'failed')
                    AND (((received_verified_at IS NOT NULL
                                OR sent_bytes > 0
                                OR stored_at IS NOT NULL)
                            AND relay_cleanup <> 'not_required')
                        OR (received_verified_at IS NULL
                            AND sent_bytes = 0
                            AND stored_at IS NULL
                            AND relay_cleanup = 'not_required')))
            END)
            AND (relay_cleanup <> 'confirmed'
                OR last_operation_kind = 'confirm_relay_cleanup'
                OR (channel = 'store_and_forward'
                    AND received_verified_at IS NOT NULL
                    AND last_operation_kind IN (
                        'initiate_promotion',
                        'effectuate_promotion',
                        'complete_promotion', 'cancel',
                        'invalidate_destination_revoked',
                        'observe_time')))
        ) IS TRUE)
    ),
    CONSTRAINT ck_account_vault_transfers_last_operation CHECK (
        ((
            (last_operation_method IS NOT NULL)
                = (last_operation_kind = 'initiate_promotion')
            AND (last_operation_reason IS NOT NULL)
                = (last_operation_kind = 'cancel')
            AND (last_operation_cause IS NOT NULL)
                = (last_operation_kind = 'fail')
            AND (CASE last_operation_kind
                WHEN 'create' THEN
                    phase = 'paired'
                    AND generation = 1
                    AND last_event_at = created_at
                    AND last_operation_actor_device_id
                        = source_device_id
                WHEN 'begin_transfer' THEN
                    phase = 'transferring'
                    AND sent_bytes = 0
                    AND last_operation_actor_device_id
                        = source_device_id
                    AND last_event_at < pairing_deadline
                WHEN 'report_progress' THEN
                    (phase = 'transferring'
                        AND last_operation_actor_device_id
                            = source_device_id
                        AND sent_bytes > 0)
                    OR (phase = 'receiving'
                        AND last_operation_actor_device_id
                            = destination_device_id
                        AND received_bytes > 0)
                WHEN 'mark_stored' THEN
                    phase = 'stored_on_relay'
                    AND last_operation_actor_device_id
                        = source_device_id
                    AND stored_at = last_event_at
                WHEN 'begin_receipt' THEN
                    phase = 'receiving'
                    AND received_bytes = 0
                    AND last_operation_actor_device_id
                        = destination_device_id
                    AND retention_deadline IS NOT NULL
                    AND last_event_at < retention_deadline
                WHEN 'confirm_receipt' THEN
                    phase = 'received_verified'
                    AND last_operation_actor_device_id
                        = destination_device_id
                    AND received_verified_at = last_event_at
                WHEN 'initiate_promotion' THEN
                    phase = 'promote_pending'
                    AND last_operation_actor_device_id
                        = destination_device_id
                    AND promote_initiated_at = last_event_at
                    AND promote_effectuated_at IS NULL
                WHEN 'effectuate_promotion' THEN
                    phase = 'promote_pending'
                    AND (last_operation_actor_device_id IS NULL
                        OR last_operation_actor_device_id
                            = destination_device_id)
                    AND promote_effectuated_at = last_event_at
                WHEN 'complete_promotion' THEN
                    phase = 'completed'
                    AND (last_operation_actor_device_id IS NULL
                        OR last_operation_actor_device_id
                            = destination_device_id)
                WHEN 'cancel' THEN
                    phase = 'cancelled'
                    AND last_operation_actor_device_id IS NOT NULL
                    AND (last_operation_actor_device_id
                            = source_device_id
                        OR last_operation_actor_device_id
                            = destination_device_id
                        OR received_verified_at IS NOT NULL)
                WHEN 'fail' THEN
                    phase = 'failed'
                    AND (last_operation_actor_device_id IS NULL
                        OR last_operation_actor_device_id
                            = source_device_id
                        OR last_operation_actor_device_id
                            = destination_device_id)
                WHEN 'invalidate_destination_revoked' THEN
                    phase = 'invalidated'
                    AND (last_operation_actor_device_id IS NULL
                        OR last_operation_actor_device_id
                            = source_device_id
                        OR last_operation_actor_device_id
                            = destination_device_id)
                WHEN 'observe_time' THEN
                    phase = 'expired'
                    AND (last_operation_actor_device_id IS NULL
                        OR last_operation_actor_device_id
                            = source_device_id
                        OR last_operation_actor_device_id
                            = destination_device_id)
                ELSE last_operation_kind
                        = 'confirm_relay_cleanup'
                    AND relay_cleanup = 'confirmed'
                    AND phase IN (
                        'received_verified', 'promote_pending',
                        'completed', 'cancelled', 'expired',
                        'invalidated', 'failed')
                    AND (last_operation_actor_device_id IS NULL
                        OR last_operation_actor_device_id
                            = source_device_id
                        OR last_operation_actor_device_id
                            = destination_device_id)
                END)
        ) IS TRUE)
    ),
    CONSTRAINT ck_account_vault_transfers_floor CHECK (
        ((
            generation >= (
                CASE phase
                WHEN 'paired' THEN 1
                WHEN 'transferring' THEN
                    CASE WHEN sent_bytes > 0 THEN 3 ELSE 2 END
                WHEN 'stored_on_relay' THEN 4
                WHEN 'receiving' THEN
                    CASE WHEN received_bytes > 0 THEN 6 ELSE 5 END
                WHEN 'received_verified' THEN
                    CASE WHEN channel = 'store_and_forward'
                        THEN 7 ELSE 4 END
                WHEN 'promote_pending' THEN
                    (CASE WHEN channel = 'store_and_forward'
                        THEN 7 ELSE 4 END)
                    + 1
                    + (CASE WHEN promote_effectuated_at
                            IS NOT NULL THEN 1 ELSE 0 END)
                WHEN 'completed' THEN
                    (CASE WHEN channel = 'store_and_forward'
                        THEN 7 ELSE 4 END) + 3
                ELSE
                    CASE
                    WHEN received_verified_at IS NOT NULL THEN
                        (CASE WHEN channel = 'store_and_forward'
                            THEN 7 ELSE 4 END)
                        + (CASE WHEN promote_initiated_at
                                IS NOT NULL THEN 1 ELSE 0 END)
                        + (CASE WHEN promote_effectuated_at
                                IS NOT NULL THEN 1 ELSE 0 END)
                        + 1
                    WHEN sent_bytes = total_bytes
                        AND received_bytes = total_bytes THEN
                        CASE WHEN channel = 'store_and_forward'
                            THEN 7 ELSE 5 END
                    WHEN stored_at IS NOT NULL THEN
                        CASE WHEN received_bytes > 0
                            THEN 7 ELSE 5 END
                    WHEN sent_bytes > 0 THEN 4
                    ELSE 2
                    END
                END)
                + (CASE WHEN relay_cleanup = 'confirmed'
                    THEN 1 ELSE 0 END)
        ) IS TRUE)
    )
);

-- ---------------------------------------------------------------------
-- account_vault_transfer_operations: one append-only reference
-- row per recorded operation, the permanent deduplication
-- namespace of the aggregate inside the database. The primary
-- key (account_id, operation_id) makes an A-B-A replay of an
-- older operation identifier collide forever; the shared
-- account operation ledger the caller also writes in the same
-- bundle is the second namespace, and the validator demands
-- both, so neither alone carries the deduplication. The
-- composite foreign key binds the reference to a transfer row
-- of the same account. Rows are never updated, deleted or
-- purged: the namespace is permanent.
-- ---------------------------------------------------------------------
CREATE TABLE app.account_vault_transfer_operations (
    account_id uuid NOT NULL,
    operation_id uuid NOT NULL,
    transfer_id uuid NOT NULL,
    kind text NOT NULL,
    resulting_generation bigint NOT NULL,
    recorded_at timestamptz NOT NULL,
    CONSTRAINT pk_account_vault_transfer_operations
        PRIMARY KEY (account_id, operation_id),
    CONSTRAINT fk_account_vault_transfer_operations_transfer
        FOREIGN KEY (account_id, transfer_id)
        REFERENCES app.account_vault_transfers (
            account_id, transfer_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT ck_account_vault_transfer_operations_ids_not_nil
        CHECK (
        account_id
            <> '00000000-0000-0000-0000-000000000000'::uuid
        AND operation_id
            <> '00000000-0000-0000-0000-000000000000'::uuid
        AND transfer_id
            <> '00000000-0000-0000-0000-000000000000'::uuid
    ),
    CONSTRAINT ck_account_vault_transfer_operations_kind CHECK (
        kind IN (
            'create', 'begin_transfer', 'report_progress',
            'mark_stored', 'begin_receipt', 'confirm_receipt',
            'initiate_promotion', 'effectuate_promotion',
            'complete_promotion', 'cancel', 'fail',
            'invalidate_destination_revoked', 'observe_time',
            'confirm_relay_cleanup'
        )
    ),
    CONSTRAINT ck_account_vault_transfer_operations_generation
        CHECK (
        resulting_generation BETWEEN 1 AND 1000000000
    ),
    CONSTRAINT ck_account_vault_transfer_operations_whole_seconds
        CHECK (
        EXTRACT(EPOCH FROM recorded_at)
            = FLOOR(EXTRACT(EPOCH FROM recorded_at))
    )
);

-- One active transfer per account: the six active phases, or a
-- pending relay cleanup in an ended or received phase, hold the
-- account slot; a confirmed or not required cleanup in an ended
-- phase frees it. The deadline indexes serve the expiry sweep
-- of each governing deadline in deadline, account and transfer
-- order, each partial to the phases that deadline governs.
CREATE UNIQUE INDEX uq_account_vault_transfers_one_active
    ON app.account_vault_transfers (account_id)
    WHERE phase IN (
        'paired', 'transferring', 'stored_on_relay', 'receiving',
        'received_verified', 'promote_pending'
    )
    OR relay_cleanup = 'pending';

CREATE INDEX ix_account_vault_transfers_pairing_deadline
    ON app.account_vault_transfers (
        pairing_deadline, account_id, transfer_id)
    WHERE phase = 'paired'
        OR (phase = 'transferring'
            AND channel IN ('local', 'store_and_forward'));

CREATE INDEX ix_account_vault_transfers_relay_deadline
    ON app.account_vault_transfers (
        relay_deadline, account_id, transfer_id)
    WHERE phase = 'transferring'
        AND channel = 'realtime_relay';

CREATE INDEX ix_account_vault_transfers_retention_deadline
    ON app.account_vault_transfers (
        retention_deadline, account_id, transfer_id)
    WHERE phase IN ('stored_on_relay', 'receiving');

CREATE INDEX ix_account_vault_transfers_received_deadline
    ON app.account_vault_transfers (
        received_deadline, account_id, transfer_id)
    WHERE phase IN ('received_verified', 'promote_pending')
        AND promote_effectuated_at IS NULL;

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
-- exactly two points: the created and last event instant at
-- genesis and the last event instant of every update, each no
-- more than 60 seconds ahead of, or 300 seconds behind, the
-- database clock, so a caller cannot future-date or backdate a
-- genesis or a transition; the database clock is the time
-- truth. A transaction that waits longer than the window must
-- fail and retry with a fresh instant; the no-write outcomes
-- never write, so they are unaffected.
-- Write protocol inside one bundle transaction: ledger heads
-- and entries are distinct steps. The heads of the prior
-- layers that the bundle touches are locked and written in
-- layer order before the layer 5 source aggregates; within
-- layer 5 the account lock, recovery, OTP defence, closure,
-- email change, cloud connection and vault backup phases come
-- first in their established order, then every vault transfer
-- row in ascending account and transfer identifier order, each
-- write immediately followed by its operation reference row,
-- then the space rows and the remaining layer 5 aggregates in
-- their established order; audit entries, outbox entries,
-- directive entries, notification entries and operation-ledger
-- entries are written only after layer 5, the ledger entries
-- last, never locking a ledger head for the first time at that
-- step. The vault transfer phase sits after the vault backup
-- phase and before the space rows because the account lock,
-- recovery and OTP phases decide the restriction and evidence
-- the bundle reads, the closure, email and cloud phases may
-- consume or freeze against the same account state, and a
-- space transition behind it must never lock first against a
-- transfer bundle that locks its row first. The guards rely on
-- that order for the rows they read under a share lock: the
-- genesis guard reads the accounts presence, then the device
-- registry head, then its device entries, which the caller has
-- already locked in the registry phase of the genesis bundle;
-- the complete guard re-reads the registry head and the
-- destination entry the promote bundle has just written; the
-- invalidate guard re-reads the destination entry the revoke
-- bundle has just written; no guard reads account state,
-- restriction, trust, grant or assertion material, which stays
-- the caller's side. The promote bundle order is exact: lock
-- the registry head, effectuate the transfer, write the
-- effectuate operation reference immediately after it,
-- promote the registry pointer to the destination, complete
-- the transfer, write the complete operation reference
-- immediately after it, then audit and outbox, then the two
-- operation-ledger entries, so the completion token
-- minted at effectuation is consumed inside the one bundle the
-- validator judges. Several transitions in one transaction
-- repeat the CAS step in effect order, each with its reference
-- row directly after its transfer write. The primary keys are
-- final under concurrency; no upsert anywhere, and a unique
-- conflict is a distinct PostgreSQL error, not the generic
-- guard error: the caller rolls back, maps it to a generic
-- outward code with constraint detail redacted, and
-- reclassifies in a fresh transaction against the stored
-- reference and ledger rows.
-- ---------------------------------------------------------------------

CREATE FUNCTION app.guard_account_vault_transfers()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    account_found uuid;
    registry_primary uuid;
    destination_status text;
    active_count bigint;
    cleanup_on_end text;
    cleanup_same boolean;
    progress_same boolean;
    stored_same boolean;
    received_same boolean;
    promote_same boolean;
    branch_ok boolean;
BEGIN
    IF TG_OP = 'DELETE' THEN
        PERFORM app.guard_fail();
    ELSIF TG_OP = 'INSERT' THEN
        -- Genesis only: generation 1, paired, cleanup not
        -- required, zero progress, every stored, received and
        -- promote axis null, created equal to the last event
        -- instant inside the database clock window, the create
        -- kind with the source as actor and no method, reason
        -- or cause axis. The accounts row is read under a share
        -- lock and only its presence is demanded: no created
        -- instant equality and no account creation bundle, so an
        -- account that predates this slice gains its first
        -- transfer at its first pairing, and a missing transfer
        -- row stays unknown. The registry head is read under a
        -- share lock before its entries: the source must be the
        -- current primary and both devices active. The
        -- operation identifier must be fresh against both the
        -- operation references and the shared operation ledger.
        -- This guard alone does not prove the grant, the
        -- pairing assertion or the absence of another active
        -- transfer beyond the partial unique index: that is the
        -- caller's side under the ledger head lock.
        SELECT account_id INTO account_found
        FROM app.accounts
        WHERE account_id = NEW.account_id
        FOR SHARE;
        SELECT primary_device_id INTO registry_primary
        FROM app.account_device_registries
        WHERE account_id = NEW.account_id
        FOR SHARE;
        PERFORM 1
        FROM app.account_devices
        WHERE account_id = NEW.account_id
            AND device_id IN (
                NEW.source_device_id, NEW.destination_device_id)
            AND status = 'active'
        ORDER BY device_id
        FOR SHARE;
        GET DIAGNOSTICS active_count = ROW_COUNT;
        IF account_found IS NULL
            OR registry_primary IS DISTINCT FROM
                NEW.source_device_id
            OR active_count <> 2
            OR NEW.generation <> 1
            OR NEW.phase <> 'paired'
            OR NEW.relay_cleanup <> 'not_required'
            OR NEW.sent_bytes <> 0
            OR NEW.received_bytes <> 0
            OR num_nonnulls(
                NEW.stored_at,
                NEW.retention_deadline,
                NEW.received_verified_at,
                NEW.received_deadline,
                NEW.promote_initiated_at,
                NEW.promote_effective_at,
                NEW.promote_effectuated_at,
                NEW.last_operation_method,
                NEW.last_operation_reason,
                NEW.last_operation_cause
            ) <> 0
            OR NEW.last_operation_kind <> 'create'
            OR NEW.last_operation_actor_device_id
                IS DISTINCT FROM NEW.source_device_id
            OR NEW.created_at <> NEW.last_event_at
            OR NEW.last_event_at
                > clock_timestamp() + interval '60 seconds'
            OR NEW.last_event_at
                < clock_timestamp() - interval '300 seconds'
            OR EXISTS (
                SELECT 1
                FROM app.account_vault_transfer_operations
                WHERE account_id = NEW.account_id
                    AND operation_id = NEW.last_operation_id)
            OR EXISTS (
                SELECT 1
                FROM app.account_operation_ledger_entries
                WHERE account_id = NEW.account_id
                    AND operation_id = NEW.last_operation_id)
        THEN
            PERFORM app.guard_fail();
        END IF;
    ELSE
        -- CAS step common to every transition: the generation
        -- advances exactly one step, every immutable axis is
        -- exact, the event instant never moves backwards and
        -- stays inside the database clock window, keeping the
        -- same instant as the previous event allowed on every
        -- transition, as in the domain monotonic clock, and the
        -- operation identifier is fresh against both namespaces
        -- and is never the create kind again. An exact retry, an
        -- equal progress report, a repeated cleanup confirmation
        -- and an observation before expiry are no-write outcomes
        -- on the caller's side and never reach this update, so a
        -- replayed write fails here or on the transition below.
        IF NEW.generation <> OLD.generation + 1
            OR NEW.account_id <> OLD.account_id
            OR NEW.transfer_id <> OLD.transfer_id
            OR NEW.source_device_id <> OLD.source_device_id
            OR NEW.destination_device_id
                <> OLD.destination_device_id
            OR NEW.channel <> OLD.channel
            OR NEW.vault_snapshot_id <> OLD.vault_snapshot_id
            OR NEW.total_bytes <> OLD.total_bytes
            OR NEW.declared_vault_ciphertext_bytes
                <> OLD.declared_vault_ciphertext_bytes
            OR NEW.manifest_digest <> OLD.manifest_digest
            OR NEW.relay_consent <> OLD.relay_consent
            OR NEW.cellular_allowed <> OLD.cellular_allowed
            OR NEW.method <> OLD.method
            OR NEW.pairing_ttl_secs <> OLD.pairing_ttl_secs
            OR NEW.relay_session_ttl_secs
                <> OLD.relay_session_ttl_secs
            OR NEW.store_forward_retention_secs
                <> OLD.store_forward_retention_secs
            OR NEW.received_verified_ttl_secs
                <> OLD.received_verified_ttl_secs
            OR NEW.promote_cancellation_window_secs
                <> OLD.promote_cancellation_window_secs
            OR NEW.created_at <> OLD.created_at
            OR NEW.pairing_deadline <> OLD.pairing_deadline
            OR NEW.relay_deadline IS DISTINCT FROM
                OLD.relay_deadline
            OR NEW.last_event_at < OLD.last_event_at
            OR NEW.last_event_at
                > clock_timestamp() + interval '60 seconds'
            OR NEW.last_event_at
                < clock_timestamp() - interval '300 seconds'
            OR NEW.last_operation_id = OLD.last_operation_id
            OR NEW.last_operation_kind = 'create'
            OR EXISTS (
                SELECT 1
                FROM app.account_vault_transfer_operations
                WHERE account_id = NEW.account_id
                    AND operation_id = NEW.last_operation_id)
            OR EXISTS (
                SELECT 1
                FROM app.account_operation_ledger_entries
                WHERE account_id = NEW.account_id
                    AND operation_id = NEW.last_operation_id)
        THEN
            PERFORM app.guard_fail();
        END IF;
        -- The registry and destination reads of the complete
        -- and invalidate transitions, under a share lock on the
        -- rows the same bundle has just written: complete
        -- demands the pointer already on the destination and
        -- the destination active, invalidate demands the
        -- destination entry revoked. Trust, restriction and
        -- assertion genuineness stay the caller's side.
        IF NEW.last_operation_kind = 'complete_promotion' THEN
            SELECT primary_device_id INTO registry_primary
            FROM app.account_device_registries
            WHERE account_id = NEW.account_id
            FOR SHARE;
            SELECT status INTO destination_status
            FROM app.account_devices
            WHERE account_id = NEW.account_id
                AND device_id = NEW.destination_device_id
            FOR SHARE;
            IF registry_primary IS DISTINCT FROM
                    NEW.destination_device_id
                OR destination_status IS DISTINCT FROM 'active'
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSIF NEW.last_operation_kind
                = 'invalidate_destination_revoked' THEN
            SELECT status INTO destination_status
            FROM app.account_devices
            WHERE account_id = NEW.account_id
                AND device_id = NEW.destination_device_id
            FOR SHARE;
            IF destination_status IS DISTINCT FROM 'revoked' THEN
                PERFORM app.guard_fail();
            END IF;
        END IF;
        -- The shared ending cleanup rule and the exact-keep
        -- axis groups every transition pins beside the axes it
        -- names.
        cleanup_on_end := CASE
            WHEN OLD.relay_cleanup = 'not_required'
                AND OLD.channel IN (
                    'realtime_relay', 'store_and_forward')
                AND (OLD.sent_bytes > 0
                    OR OLD.stored_at IS NOT NULL)
            THEN 'pending'
            ELSE OLD.relay_cleanup
            END;
        cleanup_same := NEW.relay_cleanup = OLD.relay_cleanup;
        progress_same := NEW.sent_bytes = OLD.sent_bytes
            AND NEW.received_bytes = OLD.received_bytes;
        stored_same := NEW.stored_at IS NOT DISTINCT FROM
                OLD.stored_at
            AND NEW.retention_deadline IS NOT DISTINCT FROM
                OLD.retention_deadline;
        received_same := NEW.received_verified_at
                IS NOT DISTINCT FROM OLD.received_verified_at
            AND NEW.received_deadline IS NOT DISTINCT FROM
                OLD.received_deadline;
        promote_same := NEW.promote_initiated_at
                IS NOT DISTINCT FROM OLD.promote_initiated_at
            AND NEW.promote_effective_at IS NOT DISTINCT FROM
                OLD.promote_effective_at
            AND NEW.promote_effectuated_at IS NOT DISTINCT FROM
                OLD.promote_effectuated_at;
        branch_ok := CASE NEW.last_operation_kind
            WHEN 'begin_transfer' THEN
                OLD.phase = 'paired'
                AND NEW.phase = 'transferring'
                AND NEW.last_operation_actor_device_id
                    = NEW.source_device_id
                AND NEW.last_event_at < NEW.pairing_deadline
                AND cleanup_same AND progress_same
                AND stored_same AND received_same AND promote_same
            WHEN 'report_progress' THEN
                ((OLD.phase = 'transferring'
                        AND NEW.phase = 'transferring'
                        AND NEW.last_operation_actor_device_id
                            = NEW.source_device_id
                        AND NEW.sent_bytes > OLD.sent_bytes
                        AND NEW.received_bytes = OLD.received_bytes
                        AND ((NEW.channel = 'realtime_relay'
                                AND NEW.last_event_at
                                    < NEW.relay_deadline)
                            OR (NEW.channel <> 'realtime_relay'
                                AND NEW.last_event_at
                                    < NEW.pairing_deadline)))
                    OR (OLD.phase = 'receiving'
                        AND NEW.phase = 'receiving'
                        AND NEW.last_operation_actor_device_id
                            = NEW.destination_device_id
                        AND NEW.received_bytes > OLD.received_bytes
                        AND NEW.sent_bytes = OLD.sent_bytes
                        AND NEW.last_event_at
                            < OLD.retention_deadline))
                AND cleanup_same AND stored_same
                AND received_same AND promote_same
            WHEN 'mark_stored' THEN
                NEW.channel = 'store_and_forward'
                AND OLD.phase = 'transferring'
                AND NEW.phase = 'stored_on_relay'
                AND NEW.last_operation_actor_device_id
                    = NEW.source_device_id
                AND OLD.sent_bytes = OLD.total_bytes
                AND NEW.last_event_at < NEW.pairing_deadline
                AND NEW.stored_at = NEW.last_event_at
                AND EXTRACT(EPOCH FROM NEW.retention_deadline)
                    - EXTRACT(EPOCH FROM NEW.stored_at)
                    = NEW.store_forward_retention_secs
                AND cleanup_same AND progress_same
                AND received_same AND promote_same
            WHEN 'begin_receipt' THEN
                OLD.phase = 'stored_on_relay'
                AND NEW.phase = 'receiving'
                AND NEW.last_operation_actor_device_id
                    = NEW.destination_device_id
                AND NEW.received_bytes = 0
                AND NEW.sent_bytes = OLD.sent_bytes
                AND NEW.last_event_at < OLD.retention_deadline
                AND cleanup_same AND stored_same
                AND received_same AND promote_same
            WHEN 'confirm_receipt' THEN
                NEW.last_operation_actor_device_id
                    = NEW.destination_device_id
                AND NEW.phase = 'received_verified'
                AND NEW.received_bytes = NEW.total_bytes
                AND NEW.sent_bytes = OLD.sent_bytes
                AND NEW.received_verified_at = NEW.last_event_at
                AND EXTRACT(EPOCH FROM NEW.received_deadline)
                    - EXTRACT(EPOCH FROM NEW.received_verified_at)
                    = NEW.received_verified_ttl_secs
                AND ((NEW.channel IN ('local', 'realtime_relay')
                        AND OLD.phase = 'transferring'
                        AND OLD.sent_bytes = OLD.total_bytes
                        AND ((NEW.channel = 'local'
                                AND NEW.last_event_at
                                    < NEW.pairing_deadline)
                            OR (NEW.channel = 'realtime_relay'
                                AND NEW.last_event_at
                                    < NEW.relay_deadline))
                        AND cleanup_same)
                    OR (NEW.channel = 'store_and_forward'
                        AND OLD.phase = 'receiving'
                        AND OLD.received_bytes = OLD.total_bytes
                        AND NEW.last_event_at
                            < OLD.retention_deadline
                        AND NEW.relay_cleanup = 'pending'))
                AND stored_same AND promote_same
            WHEN 'initiate_promotion' THEN
                OLD.phase = 'received_verified'
                AND NEW.phase = 'promote_pending'
                AND NEW.last_operation_actor_device_id
                    = NEW.destination_device_id
                AND NEW.promote_initiated_at = NEW.last_event_at
                AND NEW.promote_effective_at
                    <= OLD.received_deadline
                AND EXTRACT(EPOCH FROM NEW.promote_effective_at)
                    - EXTRACT(EPOCH FROM NEW.promote_initiated_at)
                    = NEW.promote_cancellation_window_secs
                AND NEW.promote_effectuated_at IS NULL
                AND cleanup_same AND progress_same
                AND stored_same AND received_same
            WHEN 'effectuate_promotion' THEN
                OLD.phase = 'promote_pending'
                AND NEW.phase = 'promote_pending'
                AND (NEW.last_operation_actor_device_id IS NULL
                    OR NEW.last_operation_actor_device_id
                        = NEW.destination_device_id)
                AND OLD.promote_effectuated_at IS NULL
                AND NEW.promote_effectuated_at = NEW.last_event_at
                AND OLD.promote_effective_at <= NEW.last_event_at
                AND NEW.last_event_at <= OLD.received_deadline
                AND NEW.promote_initiated_at
                    IS NOT DISTINCT FROM OLD.promote_initiated_at
                AND NEW.promote_effective_at
                    IS NOT DISTINCT FROM OLD.promote_effective_at
                AND cleanup_same AND progress_same
                AND stored_same AND received_same
            WHEN 'complete_promotion' THEN
                OLD.phase = 'promote_pending'
                AND OLD.promote_effectuated_at IS NOT NULL
                AND NEW.phase = 'completed'
                AND (NEW.last_operation_actor_device_id IS NULL
                    OR NEW.last_operation_actor_device_id
                        = NEW.destination_device_id)
                AND ((NEW.channel = 'realtime_relay'
                        AND NEW.relay_cleanup = 'pending')
                    OR (NEW.channel <> 'realtime_relay'
                        AND cleanup_same))
                AND progress_same AND stored_same
                AND received_same AND promote_same
            WHEN 'cancel' THEN
                OLD.phase IN (
                    'paired', 'transferring', 'stored_on_relay',
                    'receiving', 'received_verified',
                    'promote_pending')
                AND OLD.promote_effectuated_at IS NULL
                AND NEW.phase = 'cancelled'
                AND NEW.last_operation_actor_device_id IS NOT NULL
                AND (NEW.last_operation_actor_device_id
                        = NEW.source_device_id
                    OR NEW.last_operation_actor_device_id
                        = NEW.destination_device_id
                    OR OLD.received_verified_at IS NOT NULL)
                AND NEW.relay_cleanup = cleanup_on_end
                AND progress_same AND stored_same
                AND received_same AND promote_same
            WHEN 'fail' THEN
                OLD.phase IN (
                    'paired', 'transferring', 'stored_on_relay',
                    'receiving')
                AND NEW.phase = 'failed'
                AND (NEW.last_operation_actor_device_id IS NULL
                    OR NEW.last_operation_actor_device_id
                        = NEW.source_device_id
                    OR NEW.last_operation_actor_device_id
                        = NEW.destination_device_id)
                AND NEW.relay_cleanup = cleanup_on_end
                AND progress_same AND stored_same
                AND received_same AND promote_same
            WHEN 'invalidate_destination_revoked' THEN
                OLD.phase IN (
                    'paired', 'transferring', 'stored_on_relay',
                    'receiving', 'received_verified',
                    'promote_pending')
                AND NEW.phase = 'invalidated'
                AND (NEW.last_operation_actor_device_id IS NULL
                    OR NEW.last_operation_actor_device_id
                        = NEW.source_device_id
                    OR NEW.last_operation_actor_device_id
                        = NEW.destination_device_id)
                AND NEW.relay_cleanup = cleanup_on_end
                AND progress_same AND stored_same
                AND received_same AND promote_same
            WHEN 'observe_time' THEN
                NEW.phase = 'expired'
                AND (NEW.last_operation_actor_device_id IS NULL
                    OR NEW.last_operation_actor_device_id
                        = NEW.source_device_id
                    OR NEW.last_operation_actor_device_id
                        = NEW.destination_device_id)
                AND ((OLD.phase = 'paired'
                        AND NEW.last_event_at
                            >= OLD.pairing_deadline)
                    OR (OLD.phase = 'transferring'
                        AND ((OLD.channel = 'realtime_relay'
                                AND NEW.last_event_at
                                    >= OLD.relay_deadline)
                            OR (OLD.channel <> 'realtime_relay'
                                AND NEW.last_event_at
                                    >= OLD.pairing_deadline)))
                    OR (OLD.phase IN (
                            'stored_on_relay', 'receiving')
                        AND NEW.last_event_at
                            >= OLD.retention_deadline)
                    OR (OLD.phase = 'received_verified'
                        AND NEW.last_event_at
                            >= OLD.received_deadline)
                    OR (OLD.phase = 'promote_pending'
                        AND OLD.promote_effectuated_at IS NULL
                        AND NEW.last_event_at
                            > OLD.received_deadline))
                AND NEW.relay_cleanup = cleanup_on_end
                AND progress_same AND stored_same
                AND received_same AND promote_same
            ELSE NEW.last_operation_kind
                    = 'confirm_relay_cleanup'
                AND NEW.phase = OLD.phase
                AND OLD.phase IN (
                    'received_verified', 'promote_pending',
                    'completed', 'cancelled', 'expired',
                    'invalidated', 'failed')
                AND OLD.relay_cleanup = 'pending'
                AND NEW.relay_cleanup = 'confirmed'
                AND (NEW.last_operation_actor_device_id IS NULL
                    OR NEW.last_operation_actor_device_id
                        = NEW.source_device_id
                    OR NEW.last_operation_actor_device_id
                        = NEW.destination_device_id)
                AND progress_same AND stored_same
                AND received_same AND promote_same
            END;
        IF NOT COALESCE(branch_ok, FALSE) THEN
            PERFORM app.guard_fail();
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_account_vault_transfers_guard
    BEFORE INSERT OR UPDATE OR DELETE
    ON app.account_vault_transfers
    FOR EACH ROW
    EXECUTE FUNCTION app.guard_account_vault_transfers();

-- The operation reference guard: insert only, exact against
-- the transfer row last operation the reference records, read
-- under a share lock so the row cannot move between the read
-- and the commit of this bundle. The reference matches the row
-- on account, operation identifier, transfer, kind, resulting
-- generation and recorded instant. Update and delete always
-- fail: the namespace is append-only and permanent.
CREATE FUNCTION app.guard_account_vault_transfer_operations()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    result_row app.account_vault_transfer_operations%ROWTYPE;
    head_row app.account_vault_transfers%ROWTYPE;
BEGIN
    result_row := NEW;
    IF TG_OP = 'DELETE' THEN
        result_row := OLD;
        PERFORM app.guard_fail();
    ELSIF TG_OP = 'UPDATE' THEN
        PERFORM app.guard_fail();
    ELSE
        -- The caller's bundle writes the transfer row first and
        -- this reference immediately after it; a reference
        -- naming any other last operation is not the record of
        -- a write this bundle made.
        SELECT * INTO head_row
        FROM app.account_vault_transfers
        WHERE account_id = NEW.account_id
            AND transfer_id = NEW.transfer_id
        FOR SHARE;
        IF head_row.account_id IS NULL
            OR head_row.last_operation_id <> NEW.operation_id
            OR head_row.last_operation_kind <> NEW.kind
            OR head_row.generation <> NEW.resulting_generation
            OR head_row.last_event_at <> NEW.recorded_at
        THEN
            PERFORM app.guard_fail();
        END IF;
    END IF;
    RETURN result_row;
END;
$$;

CREATE TRIGGER trg_account_vault_transfer_operations_guard
    BEFORE INSERT OR UPDATE OR DELETE
    ON app.account_vault_transfer_operations
    FOR EACH ROW
    EXECUTE FUNCTION app.guard_account_vault_transfer_operations();

-- The deferred commit validator runs at commit, after the
-- whole bundle, so the shared ledger entry may be written in
-- bundle order after the transfer row; the reference row may
-- not wait: its guard demands the current transfer row exact,
-- so each reference is written immediately after its write.
-- Per queued transfer snapshot it demands the exact operation
-- reference of that snapshot and the shared operation ledger
-- entry of its last operation, so an intermediate transition
-- whose reference or ledger entry was omitted cannot commit
-- behind a later transition in the same transaction, and the
-- exact resulting generation keeps an older reference row
-- under a replayed identifier from satisfying a new snapshot.
-- Per queued reference row it demands the shared ledger entry
-- of the reference operation and that the reference never sit
-- ahead of the current transfer row in resulting generation or
-- recorded instant. A queued effectuate snapshot, on either
-- table, additionally demands the current row completed or
-- invalidated: effectuation mints the completion token inside
-- the bundle, and committing effectuation alone would strand
-- the token with no recorded consumer, while a destination
-- revoked after effectuation still invalidates the row. The
-- caller must never force these constraint triggers immediate
-- (SET CONSTRAINTS) and then mutate the two tables in the same
-- transaction: the bundle is judged when the trigger runs, and
-- a later mutation in that transaction is re-judged only at
-- the next write to one of the two tables. This validator
-- alone is not the whole of domain rehydrate: the transition
-- history is ensured by the guards at write time and is not
-- rescanned here, so validator plus guards plus the CHECK
-- matrices together mirror the committed state. The triggers
-- sit on the two slice tables only, so an account with no
-- transfer row is invisible here: the genesis row is the
-- caller's obligation, and its absence is unknown, never a
-- zero transfer state.
CREATE FUNCTION app.validate_account_vault_transfers()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    head_row app.account_vault_transfers%ROWTYPE;
BEGIN
    IF TG_TABLE_NAME = 'account_vault_transfers' THEN
        IF NOT EXISTS (
                SELECT 1
                FROM app.account_vault_transfer_operations
                WHERE account_id = NEW.account_id
                    AND operation_id = NEW.last_operation_id
                    AND transfer_id = NEW.transfer_id
                    AND kind = NEW.last_operation_kind
                    AND resulting_generation = NEW.generation
                    AND recorded_at = NEW.last_event_at)
            OR NOT EXISTS (
                SELECT 1
                FROM app.account_operation_ledger_entries
                WHERE account_id = NEW.account_id
                    AND operation_id = NEW.last_operation_id)
            OR (NEW.last_operation_kind = 'effectuate_promotion'
                AND NOT EXISTS (
                    SELECT 1
                    FROM app.account_vault_transfers
                    WHERE account_id = NEW.account_id
                        AND transfer_id = NEW.transfer_id
                        AND phase IN ('completed', 'invalidated')))
        THEN
            PERFORM app.guard_fail();
        END IF;
    ELSE
        SELECT * INTO head_row
        FROM app.account_vault_transfers
        WHERE account_id = NEW.account_id
            AND transfer_id = NEW.transfer_id;
        IF head_row.account_id IS NULL
            OR NEW.resulting_generation > head_row.generation
            OR NEW.recorded_at > head_row.last_event_at
            OR NOT EXISTS (
                SELECT 1
                FROM app.account_operation_ledger_entries
                WHERE account_id = NEW.account_id
                    AND operation_id = NEW.operation_id)
            OR (NEW.kind = 'effectuate_promotion'
                AND head_row.phase NOT IN (
                    'completed', 'invalidated'))
        THEN
            PERFORM app.guard_fail();
        END IF;
    END IF;
    RETURN NULL;
END;
$$;

CREATE CONSTRAINT TRIGGER trg_account_vault_transfers_valid
    AFTER INSERT OR UPDATE ON app.account_vault_transfers
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION app.validate_account_vault_transfers();

CREATE CONSTRAINT TRIGGER trg_account_vault_transfer_operations_valid
    AFTER INSERT ON app.account_vault_transfer_operations
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION app.validate_account_vault_transfers();

-- ---------------------------------------------------------------------
-- Append-after-grants ACL for this slice's own objects. Slice
-- 0019 granted nothing on objects that did not exist yet and
-- its default privileges already start owner-created tables
-- and functions in schema app with no PUBLIC access; the
-- revokes below restate that explicitly for the new objects,
-- then the app role receives exactly the privileges the guards
-- gate: select, insert and update on the transfers (delete is
-- guard-blocked and ungranted) and select and insert on the
-- append-only operation references. The worker role receives
-- nothing on either table: vault transfer state, the manifest
-- digest included, is account security metadata it never
-- reads. Guard and validator functions run as triggers and
-- need no EXECUTE grant for the invoking role; PUBLIC EXECUTE
-- is revoked and nothing is granted. No TRUNCATE, REFERENCES,
-- TRIGGER, MAINTAIN, CREATE or GRANT OPTION anywhere in this
-- block.
-- ---------------------------------------------------------------------
REVOKE ALL ON TABLE app.account_vault_transfers FROM PUBLIC;
REVOKE ALL ON TABLE app.account_vault_transfer_operations
    FROM PUBLIC;
REVOKE ALL ON FUNCTION app.guard_account_vault_transfers()
    FROM PUBLIC;
REVOKE ALL ON FUNCTION
    app.guard_account_vault_transfer_operations() FROM PUBLIC;
REVOKE ALL ON FUNCTION app.validate_account_vault_transfers()
    FROM PUBLIC;

GRANT SELECT, INSERT, UPDATE
    ON app.account_vault_transfers TO duetvault_app;
GRANT SELECT, INSERT
    ON app.account_vault_transfer_operations TO duetvault_app;

COMMIT;
