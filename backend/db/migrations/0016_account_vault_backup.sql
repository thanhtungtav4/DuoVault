-- DuetVault account vault backup schema, slice 0016.
-- DRAFT / NHAP: NOT APPLIED, NOT PARSER-VERIFIED.
-- Chua ap dung vao bat ky co so du lieu nao, chua duoc kiem chung
-- bang trinh phan tich cu phap cua PostgreSQL 17, va khong phai
-- bang chung cho bat ky cong kiem soat nao (khong tick gate, khong
-- phai bang chung G0/G1).
-- Target dialect: PostgreSQL 17, plain SQL only. Applies only
-- after slice 0001 (schema app, accounts,
-- account_operation_ledger_entries and app.guard_fail must
-- exist). No ALTER: this slice only adds its three tables, one
-- unique index, guard and validator functions and their
-- triggers, and touches no row of an earlier slice.
-- No roles, no grants, no migration runner, no dependencies here:
-- those belong to a later slice with a real database.
-- Identifiers are application-generated uuid values supplied
-- explicitly by the caller; every value is supplied, none implied.
-- All instants are timestamptz at whole seconds. Closed value
-- sets are text plus CHECK constraints, and no Unknown value of
-- any domain enum has a literal. This slice stores one vault
-- backup head row per account, flattening the domain
-- AccountVaultBackup record and its last operation fingerprint,
-- one row per tracked snapshot and one insert-only row per
-- snapshot ever marked for pruning. The recorded instant of the
-- last operation is the head last event instant, its resulting
-- generation, state, settings, next sequence and watermark are
-- the head axes and its base generation is the head generation
-- minus one, so none of those derived axes is a column; the
-- configure fingerprint settings are the head settings and the
-- complete fingerprint pruned set is the mark rows carrying that
-- operation identifier. A snapshot row carries no state kind
-- column: the writing, complete, failed and prune-pending
-- states are the four exact null patterns of its device,
-- completion, failure and mark axes. It stores no updated_at
-- and no policy snapshot (the retention floor, tracked ceiling,
-- pin TTL and assertion window stay the caller's side, bounded
-- only by the ratified CTO ceilings the guards and validator
-- name), and never a secret, a plaintext, a token, an address,
-- a provider account name, a file name, a path, a manifest, a
-- digest or any vault content: the destination, device and
-- snapshot axes are opaque uuid values with no foreign key, and
-- the ciphertext axis is a byte size only.
-- State guards (end of file) enforce, in the database itself:
-- VB-B1 genesis insert only (not configured, generation 1,
-- created and last event instants equal to the accounts row
-- created instant read under a share lock, inside the database
-- clock window, no operation ledger entry demanded);
-- VB-B2 CAS update exactly one generation step to the
-- 1000000000 ceiling with a fresh operation identifier, the
-- account and created instant immutable, the event instant
-- never moving backwards inside the database clock window, in
-- exactly one of eleven closed transitions -- configure,
-- disable, start, complete, fail, abort, confirm cleanup,
-- begin restore, complete restore, abort restore and observe
-- time -- with the destination immutable once the first
-- snapshot was issued, the next sequence advancing only at
-- start, the watermark advancing only at a prune confirm
-- cleanup to the exact contiguous prefix, the restore pin born
-- only at begin restore and cleared only at a restore finish
-- or an observe time, the target pre-state of every transition
-- read under share locks in snapshot then mark sequence order
-- (so a phantom transition whose target already sits in the
-- recorded result, with no child write, never commits), and
-- before any head update the child trace of the previous
-- operation read under the same share locks in the exact
-- recorded-floor feasibility shape of its kind (so consecutive
-- head steps with no child write between them cannot inflate
-- the generation or overwrite the fingerprint to mask a
-- phantom intermediate operation; the final operation trace is
-- the validator's) -- with the no-write exact-retry and
-- no-change outcomes never reaching an update;
-- VB-B3 child rows written only in the exact shape the head
-- last operation fingerprint names (a snapshot row inserted
-- writing only at start, updated only to complete or
-- prune-pending at complete, to failed at disable, fail or
-- abort, and deleted only at confirm cleanup; a mark row
-- inserted only at complete against its prune-pending snapshot
-- and never updated or deleted), DELETE blocked on the head
-- and mark tables;
-- VB-B4 the write protocol and lock order the guards rely on
-- (ledger heads of the prior layers locked before the layer 5
-- source aggregates, and within layer 5 every bundle that
-- touches the vault backup rows together with the closure,
-- email change, cloud connection or space storage rows follows
-- this slice order: the closure head, its obligations and its
-- connections, the email change row, the cloud connection
-- rows, then the vault backup head, its snapshot rows in
-- ascending sequence order and its mark rows in ascending
-- sequence order, then the space row, and after the space row
-- the slice 0013 order of storage, membership, configuration,
-- invite, upload and item deletion rows, with audit, outbox
-- and operation-ledger entries only after layer 5; see design
-- note);
-- VB-B5 the deferred commit validator on all three tables
-- (the domain rehydrate and recorded-floor mirror exact:
-- entry sequence, instant, ordering, writing, pin, retention
-- and format invariants, the mark set consistent against the
-- prune-pending set and the last complete operation, last
-- operation feasibility per kind, the integer generation floor
-- formula, and an account operation ledger entry present at
-- commit for the last operation of every queued head snapshot
-- whose kind is not create, with the entry fingerprint, family,
-- kind and outcome not compared);
-- VB-B6 slice conventions (uuid, clock window at the genesis,
-- head update, snapshot insert, snapshot update, snapshot
-- delete and mark insert points, generic guard errors, no
-- defaults, no secret or content columns, checked statically
-- by inventory, hash and marker).
-- Authority, evidence windows, the current policy values,
-- every effect of a transition and the result message are the
-- caller's side; see design note.

BEGIN;

-- ---------------------------------------------------------------------
-- account_vault_backups: one row per account, flattening the
-- domain AccountVaultBackupRecord. The account identifier is
-- the primary key and a foreign key. The state matrix is
-- two-way: not configured carries no state instant, settings,
-- pin, snapshot sequence or watermark at generation 1 with the
-- last event at the created instant; enabled and disabled
-- carry the state instant and the full settings axes, the
-- destination kind one of the three supported kinds. The pin
-- matrix is all-or-none, the pin operation identifier equal to
-- the last operation exactly on a begin restore. The operation
-- matrix is two-way by kind over the twelve fingerprint kinds:
-- create carries only the device at generation 1, configure
-- only the device with the settings on the head axes and the
-- only no-change outcome, disable the device and the closed
-- method, start the device, snapshot, sequence and observed
-- network, complete the device, snapshot, sequence, ciphertext
-- size and format version, fail the snapshot, sequence and
-- cause, abort the device, snapshot and sequence, confirm
-- cleanup the snapshot, sequence and cleanup kind, begin
-- restore the device, snapshot, sequence, key kind and
-- application format ceiling with the pin exact against it,
-- complete and abort restore the device, snapshot and
-- sequence with no pin, and observe time only the expired pin
-- snapshot and sequence with no pin. The destination, device
-- and snapshot axes are opaque uuid values with no foreign
-- key: no table in this schema owns them.
-- ---------------------------------------------------------------------
CREATE TABLE app.account_vault_backups (
    account_id uuid NOT NULL,
    generation bigint NOT NULL,
    created_at timestamptz NOT NULL,
    last_event_at timestamptz NOT NULL,
    state_kind text NOT NULL,
    state_since timestamptz,
    settings_mode text,
    settings_network text,
    destination_id uuid,
    destination_kind text,
    next_sequence bigint NOT NULL,
    pruned_through_sequence bigint NOT NULL,
    pin_snapshot_id uuid,
    pin_sequence bigint,
    pin_device_id uuid,
    pin_operation_id uuid,
    pin_started_at timestamptz,
    last_operation_id uuid NOT NULL,
    last_operation_kind text NOT NULL,
    last_operation_outcome text NOT NULL,
    last_operation_device_id uuid,
    last_operation_method text,
    last_operation_snapshot_id uuid,
    last_operation_sequence bigint,
    last_operation_network text,
    last_operation_ciphertext_bytes bigint,
    last_operation_format_version bigint,
    last_operation_failure_cause text,
    last_operation_cleanup_kind text,
    last_operation_key_kind text,
    last_operation_app_max_format_version bigint,
    CONSTRAINT pk_account_vault_backups
        PRIMARY KEY (account_id),
    CONSTRAINT fk_account_vault_backups_account
        FOREIGN KEY (account_id)
        REFERENCES app.accounts (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT ck_account_vault_backups_ids_not_nil CHECK (
        account_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND destination_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND pin_snapshot_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND pin_device_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND pin_operation_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND last_operation_id
            <> '00000000-0000-0000-0000-000000000000'::uuid
        AND last_operation_device_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND last_operation_snapshot_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
    ),
    CONSTRAINT ck_account_vault_backups_generation CHECK (
        generation BETWEEN 1 AND 1000000000
    ),
    CONSTRAINT ck_account_vault_backups_sequence_bounds CHECK (
        next_sequence BETWEEN 1 AND 1000000001
        AND pruned_through_sequence >= 0
        AND pruned_through_sequence < next_sequence
        AND (pin_sequence IS NULL
            OR pin_sequence BETWEEN 1 AND next_sequence - 1)
        AND (last_operation_sequence IS NULL
            OR last_operation_sequence >= 1)
        AND (last_operation_ciphertext_bytes IS NULL
            OR last_operation_ciphertext_bytes > 0)
        AND (last_operation_format_version IS NULL
            OR last_operation_format_version
                BETWEEN 1 AND 4294967295)
        AND (last_operation_app_max_format_version IS NULL
            OR last_operation_app_max_format_version
                BETWEEN 1 AND 4294967295)
    ),
    CONSTRAINT ck_account_vault_backups_closed_sets CHECK (
        state_kind IN ('not_configured', 'disabled', 'enabled')
        AND (settings_mode IS NULL
            OR settings_mode IN ('manual', 'automatic'))
        AND (settings_network IS NULL
            OR settings_network IN (
                'wifi_only', 'cellular_allowed'
            ))
        AND (destination_kind IS NULL
            OR destination_kind IN (
                'google_drive', 'onedrive',
                'icloud_device_only'
            ))
        AND last_operation_kind IN (
            'create', 'configure', 'disable', 'start',
            'complete', 'fail', 'abort', 'confirm_cleanup',
            'begin_restore', 'complete_restore',
            'abort_restore', 'observe_time'
        )
        AND last_operation_outcome IN ('applied', 'no_change')
        AND (last_operation_method IS NULL
            OR last_operation_method IN (
                'vault_password', 'biometric_current_set'
            ))
        AND (last_operation_network IS NULL
            OR last_operation_network IN ('wifi', 'cellular'))
        AND (last_operation_failure_cause IS NULL
            OR last_operation_failure_cause IN (
                'upload_interrupted', 'provider_unavailable'
            ))
        AND (last_operation_cleanup_kind IS NULL
            OR last_operation_cleanup_kind IN (
                'incomplete_cleanup', 'pruned_snapshot_deletion'
            ))
        AND (last_operation_key_kind IS NULL
            OR last_operation_key_kind IN (
                'vault_password', 'recovery_key'
            ))
    ),
    CONSTRAINT ck_account_vault_backups_whole_seconds CHECK (
        EXTRACT(EPOCH FROM created_at)
            = FLOOR(EXTRACT(EPOCH FROM created_at))
        AND EXTRACT(EPOCH FROM last_event_at)
            = FLOOR(EXTRACT(EPOCH FROM last_event_at))
        AND (state_since IS NULL
            OR EXTRACT(EPOCH FROM state_since)
                = FLOOR(EXTRACT(EPOCH FROM state_since)))
        AND (pin_started_at IS NULL
            OR EXTRACT(EPOCH FROM pin_started_at)
                = FLOOR(EXTRACT(EPOCH FROM pin_started_at)))
    ),
    CONSTRAINT ck_account_vault_backups_state_matrix CHECK ((
        created_at <= last_event_at
        AND ((state_kind = 'not_configured'
                AND generation = 1
                AND next_sequence = 1
                AND pruned_through_sequence = 0
                AND last_event_at = created_at
                AND num_nonnulls(
                    state_since, settings_mode, settings_network,
                    destination_id, destination_kind,
                    pin_snapshot_id, pin_sequence, pin_device_id,
                    pin_operation_id, pin_started_at
                ) = 0)
            OR (state_kind IN ('disabled', 'enabled')
                AND num_nonnulls(
                    state_since, settings_mode, settings_network,
                    destination_id, destination_kind
                ) = 5
                AND state_since >= created_at
                AND state_since <= last_event_at))
    ) IS TRUE),
    CONSTRAINT ck_account_vault_backups_pin_matrix CHECK ((
        (num_nonnulls(
                pin_snapshot_id, pin_sequence, pin_device_id,
                pin_operation_id, pin_started_at
            ) = 0
            AND last_operation_kind <> 'begin_restore')
        OR (num_nonnulls(
                pin_snapshot_id, pin_sequence, pin_device_id,
                pin_operation_id, pin_started_at
            ) = 5
            AND state_kind IN ('disabled', 'enabled')
            AND pin_started_at >= created_at
            AND pin_started_at <= last_event_at
            AND ((last_operation_kind = 'begin_restore'
                    AND pin_snapshot_id
                        = last_operation_snapshot_id
                    AND pin_sequence = last_operation_sequence
                    AND pin_device_id
                        = last_operation_device_id
                    AND pin_operation_id = last_operation_id
                    AND pin_started_at = last_event_at)
                OR (last_operation_kind <> 'begin_restore'
                    AND pin_operation_id <> last_operation_id)))
    ) IS TRUE),
    CONSTRAINT ck_account_vault_backups_operation_matrix
        CHECK ((
        (last_operation_outcome = 'applied'
            OR last_operation_kind = 'configure')
        AND ((last_operation_kind = 'create'
                AND state_kind = 'not_configured'
                AND generation = 1
                AND last_operation_device_id IS NOT NULL
                AND num_nonnulls(
                    last_operation_method,
                    last_operation_snapshot_id,
                    last_operation_sequence,
                    last_operation_network,
                    last_operation_ciphertext_bytes,
                    last_operation_format_version,
                    last_operation_failure_cause,
                    last_operation_cleanup_kind,
                    last_operation_key_kind,
                    last_operation_app_max_format_version
                ) = 0)
            OR (last_operation_kind = 'configure'
                AND state_kind = 'enabled'
                AND generation >= 2
                AND last_operation_device_id IS NOT NULL
                AND num_nonnulls(
                    last_operation_method,
                    last_operation_snapshot_id,
                    last_operation_sequence,
                    last_operation_network,
                    last_operation_ciphertext_bytes,
                    last_operation_format_version,
                    last_operation_failure_cause,
                    last_operation_cleanup_kind,
                    last_operation_key_kind,
                    last_operation_app_max_format_version
                ) = 0)
            OR (last_operation_kind = 'disable'
                AND state_kind = 'disabled'
                AND state_since = last_event_at
                AND generation >= 3
                AND num_nonnulls(
                    last_operation_device_id,
                    last_operation_method
                ) = 2
                AND num_nonnulls(
                    last_operation_snapshot_id,
                    last_operation_sequence,
                    last_operation_network,
                    last_operation_ciphertext_bytes,
                    last_operation_format_version,
                    last_operation_failure_cause,
                    last_operation_cleanup_kind,
                    last_operation_key_kind,
                    last_operation_app_max_format_version
                ) = 0)
            OR (last_operation_kind = 'start'
                AND state_kind = 'enabled'
                AND generation >= 3
                AND last_operation_sequence
                    = next_sequence - 1
                AND num_nonnulls(
                    last_operation_device_id,
                    last_operation_snapshot_id,
                    last_operation_sequence,
                    last_operation_network
                ) = 4
                AND num_nonnulls(
                    last_operation_method,
                    last_operation_ciphertext_bytes,
                    last_operation_format_version,
                    last_operation_failure_cause,
                    last_operation_cleanup_kind,
                    last_operation_key_kind,
                    last_operation_app_max_format_version
                ) = 0)
            OR (last_operation_kind = 'complete'
                AND state_kind = 'enabled'
                AND generation >= 4
                AND last_operation_sequence < next_sequence
                AND num_nonnulls(
                    last_operation_device_id,
                    last_operation_snapshot_id,
                    last_operation_sequence,
                    last_operation_ciphertext_bytes,
                    last_operation_format_version
                ) = 5
                AND num_nonnulls(
                    last_operation_method,
                    last_operation_network,
                    last_operation_failure_cause,
                    last_operation_cleanup_kind,
                    last_operation_key_kind,
                    last_operation_app_max_format_version
                ) = 0)
            OR (last_operation_kind = 'fail'
                AND state_kind = 'enabled'
                AND generation >= 4
                AND last_operation_sequence < next_sequence
                AND num_nonnulls(
                    last_operation_snapshot_id,
                    last_operation_sequence,
                    last_operation_failure_cause
                ) = 3
                AND num_nonnulls(
                    last_operation_device_id,
                    last_operation_method,
                    last_operation_network,
                    last_operation_ciphertext_bytes,
                    last_operation_format_version,
                    last_operation_cleanup_kind,
                    last_operation_key_kind,
                    last_operation_app_max_format_version
                ) = 0)
            OR (last_operation_kind = 'abort'
                AND state_kind = 'enabled'
                AND generation >= 4
                AND last_operation_sequence < next_sequence
                AND num_nonnulls(
                    last_operation_device_id,
                    last_operation_snapshot_id,
                    last_operation_sequence
                ) = 3
                AND num_nonnulls(
                    last_operation_method,
                    last_operation_network,
                    last_operation_ciphertext_bytes,
                    last_operation_format_version,
                    last_operation_failure_cause,
                    last_operation_cleanup_kind,
                    last_operation_key_kind,
                    last_operation_app_max_format_version
                ) = 0)
            OR (last_operation_kind = 'confirm_cleanup'
                AND state_kind IN ('disabled', 'enabled')
                AND generation >= 5
                AND last_operation_sequence < next_sequence
                AND num_nonnulls(
                    last_operation_snapshot_id,
                    last_operation_sequence,
                    last_operation_cleanup_kind
                ) = 3
                AND num_nonnulls(
                    last_operation_device_id,
                    last_operation_method,
                    last_operation_network,
                    last_operation_ciphertext_bytes,
                    last_operation_format_version,
                    last_operation_failure_cause,
                    last_operation_key_kind,
                    last_operation_app_max_format_version
                ) = 0)
            OR (last_operation_kind = 'begin_restore'
                AND state_kind IN ('disabled', 'enabled')
                AND generation >= 5
                AND last_operation_sequence < next_sequence
                AND num_nonnulls(
                    last_operation_device_id,
                    last_operation_snapshot_id,
                    last_operation_sequence,
                    last_operation_key_kind,
                    last_operation_app_max_format_version
                ) = 5
                AND num_nonnulls(
                    last_operation_method,
                    last_operation_network,
                    last_operation_ciphertext_bytes,
                    last_operation_format_version,
                    last_operation_failure_cause,
                    last_operation_cleanup_kind
                ) = 0)
            OR (last_operation_kind IN (
                    'complete_restore', 'abort_restore'
                )
                AND state_kind IN ('disabled', 'enabled')
                AND generation >= 6
                AND last_operation_sequence < next_sequence
                AND pin_snapshot_id IS NULL
                AND num_nonnulls(
                    last_operation_device_id,
                    last_operation_snapshot_id,
                    last_operation_sequence
                ) = 3
                AND num_nonnulls(
                    last_operation_method,
                    last_operation_network,
                    last_operation_ciphertext_bytes,
                    last_operation_format_version,
                    last_operation_failure_cause,
                    last_operation_cleanup_kind,
                    last_operation_key_kind,
                    last_operation_app_max_format_version
                ) = 0)
            OR (last_operation_kind = 'observe_time'
                AND state_kind IN ('disabled', 'enabled')
                AND generation >= 6
                AND last_operation_sequence < next_sequence
                AND pin_snapshot_id IS NULL
                AND num_nonnulls(
                    last_operation_snapshot_id,
                    last_operation_sequence
                ) = 2
                AND num_nonnulls(
                    last_operation_device_id,
                    last_operation_method,
                    last_operation_network,
                    last_operation_ciphertext_bytes,
                    last_operation_format_version,
                    last_operation_failure_cause,
                    last_operation_cleanup_kind,
                    last_operation_key_kind,
                    last_operation_app_max_format_version
                ) = 0))
    ) IS TRUE)
);

-- ---------------------------------------------------------------------
-- account_vault_backup_snapshots: one row per tracked snapshot.
-- The primary key is the account and sequence pair and the one
-- unique index holds one row per snapshot identifier per
-- account. The state matrix is the four exact null patterns of
-- the domain record entry: writing carries only the writing
-- device, complete the completion instant, ciphertext size and
-- format version, prune-pending those plus the mark instant,
-- and failed the failure instant and one of the four closed
-- causes; every terminal instant is at or after the start
-- instant and the mark instant at or after the completion
-- instant. The snapshot and device axes are opaque uuid values
-- with no foreign key.
-- ---------------------------------------------------------------------
CREATE TABLE app.account_vault_backup_snapshots (
    account_id uuid NOT NULL,
    snapshot_id uuid NOT NULL,
    sequence bigint NOT NULL,
    started_at timestamptz NOT NULL,
    device_id uuid,
    completed_at timestamptz,
    ciphertext_bytes bigint,
    format_version bigint,
    failed_at timestamptz,
    failure_cause text,
    marked_at timestamptz,
    CONSTRAINT pk_account_vault_backup_snapshots
        PRIMARY KEY (account_id, sequence),
    CONSTRAINT fk_account_vault_backup_snapshots_head
        FOREIGN KEY (account_id)
        REFERENCES app.account_vault_backups (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT ck_account_vault_backup_snapshots_ids_not_nil
        CHECK (
        account_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND snapshot_id
            <> '00000000-0000-0000-0000-000000000000'::uuid
        AND device_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
    ),
    CONSTRAINT ck_account_vault_backup_snapshots_bounds CHECK (
        sequence >= 1
        AND (ciphertext_bytes IS NULL OR ciphertext_bytes > 0)
        AND (format_version IS NULL
            OR format_version BETWEEN 1 AND 4294967295)
    ),
    CONSTRAINT ck_account_vault_backup_snapshots_closed_sets
        CHECK (
        failure_cause IS NULL OR failure_cause IN (
            'upload_interrupted', 'provider_unavailable',
            'cancelled_by_disable', 'aborted_by_owner'
        )
    ),
    CONSTRAINT ck_account_vault_backup_snapshots_whole_seconds
        CHECK (
        EXTRACT(EPOCH FROM started_at)
            = FLOOR(EXTRACT(EPOCH FROM started_at))
        AND (completed_at IS NULL
            OR EXTRACT(EPOCH FROM completed_at)
                = FLOOR(EXTRACT(EPOCH FROM completed_at)))
        AND (failed_at IS NULL
            OR EXTRACT(EPOCH FROM failed_at)
                = FLOOR(EXTRACT(EPOCH FROM failed_at)))
        AND (marked_at IS NULL
            OR EXTRACT(EPOCH FROM marked_at)
                = FLOOR(EXTRACT(EPOCH FROM marked_at)))
    ),
    CONSTRAINT ck_account_vault_backup_snapshots_state_matrix
        CHECK ((
        (device_id IS NOT NULL
            AND num_nonnulls(
                completed_at, ciphertext_bytes, format_version,
                failed_at, failure_cause, marked_at
            ) = 0)
        OR (device_id IS NULL
            AND num_nonnulls(
                completed_at, ciphertext_bytes, format_version
            ) = 3
            AND num_nonnulls(failed_at, failure_cause) = 0
            AND completed_at >= started_at
            AND (marked_at IS NULL
                OR marked_at >= completed_at))
        OR (num_nonnulls(failed_at, failure_cause) = 2
            AND num_nonnulls(
                device_id, completed_at, ciphertext_bytes,
                format_version, marked_at
            ) = 0
            AND failed_at >= started_at)
    ) IS TRUE)
);

-- ---------------------------------------------------------------------
-- account_vault_backup_pruned_marks: one insert-only row per
-- snapshot ever marked for pruning, carrying the marking
-- instant and the complete operation that marked it, so the
-- pruned set of the last complete fingerprint and the history
-- of a snapshot already deleted at confirm cleanup stay exact
-- after the snapshot row leaves the tracked set. The primary
-- key is the account and sequence pair; the snapshot
-- identifier is not unique here, because the domain may reuse
-- an identifier after its snapshot left the tracked set and an
-- intervening operation recorded. The snapshot and operation
-- axes are opaque uuid values with no foreign key.
-- ---------------------------------------------------------------------
CREATE TABLE app.account_vault_backup_pruned_marks (
    account_id uuid NOT NULL,
    snapshot_id uuid NOT NULL,
    sequence bigint NOT NULL,
    marked_at timestamptz NOT NULL,
    operation_id uuid NOT NULL,
    CONSTRAINT pk_account_vault_backup_pruned_marks
        PRIMARY KEY (account_id, sequence),
    CONSTRAINT fk_account_vault_backup_pruned_marks_head
        FOREIGN KEY (account_id)
        REFERENCES app.account_vault_backups (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT ck_account_vault_backup_pruned_marks_ids_not_nil
        CHECK (
        account_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND snapshot_id
            <> '00000000-0000-0000-0000-000000000000'::uuid
        AND operation_id
            <> '00000000-0000-0000-0000-000000000000'::uuid
    ),
    CONSTRAINT ck_account_vault_backup_pruned_marks_bounds
        CHECK (sequence >= 1),
    CONSTRAINT ck_account_vault_backup_pruned_marks_whole_seconds
        CHECK (
        EXTRACT(EPOCH FROM marked_at)
            = FLOOR(EXTRACT(EPOCH FROM marked_at))
    )
);

-- One tracked snapshot row per snapshot identifier per account.
CREATE UNIQUE INDEX uq_account_vault_backup_snapshots_snapshot
    ON app.account_vault_backup_snapshots
        (account_id, snapshot_id);

-- ---------------------------------------------------------------------
-- Guards. Every guard rejection is the one generic
-- app.guard_fail of slice 0001: no detail, no identifier, no
-- distinction between a stale generation, a forbidden
-- transition and a missing child row. Unique, foreign-key and
-- CHECK violations are distinct PostgreSQL errors, not that
-- generic guard error: the caller maps them to a generic
-- outward code and redacts constraint names, SQLSTATE, detail
-- and identifiers from API responses and logs.
-- Supplied instants are bounded against the database clock at
-- the genesis insert, at every head update, and at the
-- snapshot insert, snapshot update, snapshot delete and mark
-- insert (against the head event instant), each no more than
-- 60 seconds ahead of, or 300 seconds behind, the database
-- clock, so a caller cannot future-date or backdate a
-- genesis or a transition;
-- the database clock is the time truth. A transaction that
-- waits longer than that window must fail and retry with a
-- fresh instant; the no-write exact-retry and no-change
-- outcomes never write, so they are unaffected.
-- Write protocol inside one bundle transaction: the ledger
-- heads of the prior layers that the bundle touches are locked
-- and written in layer order before the layer 5 source
-- aggregates; within layer 5 every bundle that touches the
-- vault backup rows together with the closure, email change,
-- cloud connection or space storage rows follows this slice
-- order: the closure head row, its obligation rows and its
-- connection rows, the email change row, the cloud connection
-- rows, then the vault backup head row, its snapshot rows in
-- ascending sequence order and its mark rows in ascending
-- sequence order, then the space row, and after the space row
-- the slice 0013 order of storage, membership, configuration,
-- invite, upload and item deletion rows; audit entries, outbox
-- entries and operation-ledger entries are written only after
-- that, never locking a ledger head for the first time at that
-- step. The child guards read the head row under a share lock,
-- so the head write of the bundle must precede every child
-- write it carries, and the head guard share-locks every
-- snapshot row in ascending sequence order and then every mark
-- row in ascending sequence order after the head row lock the
-- update itself holds, before it reads the previous operation
-- trace and the target pre-state, so the child write that
-- follows upgrades a share lock this transaction already
-- holds. Several transitions in one transaction repeat the CAS
-- step in effect order, each with its child writes directly
-- after its head write, so the next head step reads the child
-- state the previous step wrote. No upsert anywhere, and a
-- unique conflict is a distinct PostgreSQL error, not the
-- generic guard error: the caller rolls back, maps it to a
-- generic outward code with constraint detail redacted, and
-- reclassifies in a fresh transaction.
-- ---------------------------------------------------------------------
CREATE FUNCTION app.guard_account_vault_backups()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    account_created_at timestamptz;
    present_total bigint;
    writing_total bigint;
    complete_total bigint;
    prune_pending_total bigint;
    mark_total bigint;
    trace_target_id uuid;
    trace_target_device uuid;
    trace_target_started timestamptz;
    trace_target_completed timestamptz;
    trace_target_bytes bigint;
    trace_target_format bigint;
    trace_target_failed timestamptz;
    trace_target_cause text;
    trace_target_marked timestamptz;
    trace_mark_total bigint;
    trace_bad_total bigint;
    trace_max_marked_sequence bigint;
    trace_ok boolean;
    target_id uuid;
    target_device uuid;
    target_completed timestamptz;
    target_format bigint;
    target_failed timestamptz;
    target_marked timestamptz;
    oldest_prune_pending_sequence bigint;
    highest_format bigint;
    expected_watermark bigint;
    pre_state_ok boolean;
BEGIN
    IF TG_OP = 'DELETE' THEN
        PERFORM app.guard_fail();
    ELSIF TG_OP = 'INSERT' THEN
        -- Genesis row only: not configured at generation 1 with
        -- every settings, pin and fingerprint axis beyond the
        -- create device null, the next sequence 1 and the
        -- watermark 0, the created and event instants equal to
        -- each other and to the accounts row created instant
        -- read under a share lock, inside the database clock
        -- window, so a late genesis cannot be backdated or
        -- freshly dated into existence and the account genesis
        -- bundle is the one transaction that can write this
        -- row; a later backfill slice must replace this guard
        -- explicitly, never bypass it ad hoc. This guard alone
        -- does not prove the account creation authority or the
        -- rest of the bundle: those are the caller's
        -- transaction, and genesis demands no operation ledger
        -- entry.
        SELECT created_at INTO account_created_at
        FROM app.accounts
        WHERE account_id = NEW.account_id
        FOR SHARE;
        IF NEW.state_kind <> 'not_configured'
            OR NEW.generation <> 1
            OR NEW.next_sequence <> 1
            OR NEW.pruned_through_sequence <> 0
            OR NEW.last_operation_kind <> 'create'
            OR NEW.last_operation_outcome <> 'applied'
            OR NEW.last_operation_device_id IS NULL
            OR num_nonnulls(
                NEW.state_since, NEW.settings_mode,
                NEW.settings_network, NEW.destination_id,
                NEW.destination_kind, NEW.pin_snapshot_id,
                NEW.pin_sequence, NEW.pin_device_id,
                NEW.pin_operation_id, NEW.pin_started_at,
                NEW.last_operation_method,
                NEW.last_operation_snapshot_id,
                NEW.last_operation_sequence,
                NEW.last_operation_network,
                NEW.last_operation_ciphertext_bytes,
                NEW.last_operation_format_version,
                NEW.last_operation_failure_cause,
                NEW.last_operation_cleanup_kind,
                NEW.last_operation_key_kind,
                NEW.last_operation_app_max_format_version
            ) <> 0
            OR NEW.created_at <> NEW.last_event_at
            OR NEW.created_at
                > clock_timestamp() + interval '60 seconds'
            OR NEW.created_at
                < clock_timestamp() - interval '300 seconds'
            OR account_created_at IS NULL
            OR NEW.created_at <> account_created_at
        THEN
            PERFORM app.guard_fail();
        END IF;
    ELSE
        -- CAS step common to every transition: the generation
        -- advances exactly one step, a fresh operation
        -- identifier distinct from the recorded one, the
        -- account and created instant immutable, and the event
        -- instant never moving backwards and staying inside
        -- the database clock window; keeping the same instant
        -- as the previous event is allowed on every transition,
        -- as in the domain monotonic clock. The CHECK matrices
        -- pin the fingerprint exact against the produced state;
        -- the previous operation trace check below and each
        -- branch pin the produced row against the previous row
        -- and its child rows, so no transition can rewrite the
        -- phase it claims to continue and a no-write exact
        -- retry or no-change outcome never reaches this update.
        IF NEW.generation <> OLD.generation + 1
            OR NEW.account_id IS DISTINCT FROM OLD.account_id
            OR NEW.created_at IS DISTINCT FROM OLD.created_at
            OR NEW.last_operation_id
                IS NOT DISTINCT FROM OLD.last_operation_id
            OR NEW.last_event_at < OLD.last_event_at
            OR NEW.last_event_at
                > clock_timestamp() + interval '60 seconds'
            OR NEW.last_event_at
                < clock_timestamp() - interval '300 seconds'
        THEN
            PERFORM app.guard_fail();
        END IF;
        -- Share-lock every child row in bundle order before
        -- reading the previous operation trace and the target
        -- pre-state: snapshot rows in ascending sequence
        -- order, then mark rows in ascending sequence order,
        -- after the head row lock this update holds.
        PERFORM 1
        FROM app.account_vault_backup_snapshots
        WHERE account_id = OLD.account_id
        ORDER BY sequence
        FOR SHARE;
        PERFORM 1
        FROM app.account_vault_backup_pruned_marks
        WHERE account_id = OLD.account_id
        ORDER BY sequence
        FOR SHARE;
        SELECT count(*),
            count(*) FILTER (WHERE device_id IS NOT NULL),
            count(*) FILTER (
                WHERE completed_at IS NOT NULL
                    AND marked_at IS NULL
            ),
            count(*) FILTER (WHERE marked_at IS NOT NULL),
            max(format_version)
            INTO present_total, writing_total, complete_total,
                prune_pending_total, highest_format
        FROM app.account_vault_backup_snapshots
        WHERE account_id = OLD.account_id;
        SELECT count(*) INTO mark_total
        FROM app.account_vault_backup_pruned_marks
        WHERE account_id = OLD.account_id;
        -- Previous operation trace: before this head update
        -- overwrites the recorded fingerprint, the child trace
        -- of the previous operation must already exist in the
        -- exact recorded-floor feasibility shape of its kind.
        -- The validator judges only the final operation of a
        -- transaction, so without this check two head steps in
        -- a row with no child write between them and one child
        -- mutation at the end would commit, inflating the
        -- generation and masking the phantom intermediate
        -- operation behind the overwritten fingerprint.
        -- Several transitions in one transaction stay valid
        -- under the write protocol: each head step follows the
        -- child writes of the previous step, so it reads the
        -- trace that step produced.
        SELECT snapshot_id, device_id, started_at,
                completed_at, ciphertext_bytes, format_version,
                failed_at, failure_cause, marked_at
            INTO trace_target_id, trace_target_device,
                trace_target_started, trace_target_completed,
                trace_target_bytes, trace_target_format,
                trace_target_failed, trace_target_cause,
                trace_target_marked
        FROM app.account_vault_backup_snapshots
        WHERE account_id = OLD.account_id
            AND sequence = OLD.last_operation_sequence
        FOR SHARE;
        IF OLD.last_operation_kind = 'create' THEN
            trace_ok := present_total = 0 AND mark_total = 0;
        ELSIF OLD.last_operation_kind = 'configure' THEN
            trace_ok := OLD.state_kind = 'enabled';
        ELSIF OLD.last_operation_kind = 'disable' THEN
            trace_ok := writing_total = 0;
        ELSIF OLD.last_operation_kind = 'start' THEN
            trace_ok := ((
                trace_target_id
                    = OLD.last_operation_snapshot_id
                AND trace_target_device
                    = OLD.last_operation_device_id
                AND trace_target_started = OLD.last_event_at
                AND trace_target_completed IS NULL
                AND trace_target_failed IS NULL
                AND trace_target_marked IS NULL
            ) IS TRUE);
        ELSIF OLD.last_operation_kind = 'complete' THEN
            SELECT count(*),
                max(sequence)
                INTO trace_mark_total,
                    trace_max_marked_sequence
            FROM app.account_vault_backup_pruned_marks
            WHERE account_id = OLD.account_id
                AND operation_id = OLD.last_operation_id;
            SELECT count(*) INTO trace_bad_total
            FROM app.account_vault_backup_pruned_marks AS m
            WHERE m.account_id = OLD.account_id
                AND m.operation_id = OLD.last_operation_id
                AND NOT EXISTS (
                    SELECT 1
                    FROM app.account_vault_backup_snapshots AS s
                    WHERE s.account_id = m.account_id
                        AND s.sequence = m.sequence
                        AND s.snapshot_id = m.snapshot_id
                        AND s.marked_at = m.marked_at
                        AND s.marked_at = OLD.last_event_at
                        AND s.sequence
                            < OLD.last_operation_sequence
                );
            trace_ok := ((
                trace_target_id
                    = OLD.last_operation_snapshot_id
                AND trace_target_completed = OLD.last_event_at
                AND trace_target_bytes
                    = OLD.last_operation_ciphertext_bytes
                AND trace_target_format
                    = OLD.last_operation_format_version
                AND trace_target_marked IS NULL
                AND trace_bad_total = 0
                AND complete_total <= 5
                AND (trace_mark_total = 0
                    OR complete_total BETWEEN 2 AND 5)
                AND NOT EXISTS (
                    SELECT 1
                    FROM app.account_vault_backup_snapshots AS s
                    WHERE s.account_id = OLD.account_id
                        AND s.completed_at IS NOT NULL
                        AND s.marked_at IS NULL
                        AND s.sequence
                            < trace_max_marked_sequence
                        AND s.sequence
                            IS DISTINCT FROM OLD.pin_sequence
                )
                AND NOT EXISTS (
                    SELECT 1
                    FROM app.account_vault_backup_snapshots AS s
                    WHERE s.account_id = OLD.account_id
                        AND s.marked_at IS NOT NULL
                        AND NOT EXISTS (
                            SELECT 1
                            FROM app.account_vault_backup_pruned_marks
                                AS m
                            WHERE m.account_id = s.account_id
                                AND m.sequence = s.sequence
                                AND m.snapshot_id = s.snapshot_id
                                AND m.marked_at = s.marked_at
                        )
                )
            ) IS TRUE);
        ELSIF OLD.last_operation_kind = 'fail' THEN
            trace_ok := ((
                trace_target_id
                    = OLD.last_operation_snapshot_id
                AND trace_target_failed = OLD.last_event_at
                AND trace_target_cause
                    = OLD.last_operation_failure_cause
            ) IS TRUE);
        ELSIF OLD.last_operation_kind = 'abort' THEN
            trace_ok := ((
                trace_target_id
                    = OLD.last_operation_snapshot_id
                AND trace_target_failed = OLD.last_event_at
                AND trace_target_cause = 'aborted_by_owner'
            ) IS TRUE);
        ELSIF OLD.last_operation_kind = 'confirm_cleanup' THEN
            trace_ok := trace_target_id IS NULL
                AND NOT EXISTS (
                    SELECT 1
                    FROM app.account_vault_backup_snapshots
                    WHERE account_id = OLD.account_id
                        AND snapshot_id
                            = OLD.last_operation_snapshot_id
                )
                AND ((OLD.last_operation_cleanup_kind
                            = 'incomplete_cleanup'
                        AND OLD.pruned_through_sequence
                            < OLD.last_operation_sequence
                        AND NOT EXISTS (
                            SELECT 1
                            FROM app.account_vault_backup_pruned_marks
                            WHERE account_id = OLD.account_id
                                AND sequence
                                    = OLD.last_operation_sequence
                        ))
                    OR (OLD.last_operation_cleanup_kind
                            = 'pruned_snapshot_deletion'
                        AND EXISTS (
                            SELECT 1
                            FROM app.account_vault_backup_pruned_marks
                            WHERE account_id = OLD.account_id
                                AND sequence
                                    = OLD.last_operation_sequence
                                AND snapshot_id
                                    = OLD.last_operation_snapshot_id
                        )
                        AND (OLD.pruned_through_sequence
                                >= OLD.last_operation_sequence
                            OR EXISTS (
                                SELECT 1
                                FROM app.account_vault_backup_snapshots
                                WHERE account_id
                                        = OLD.account_id
                                    AND sequence
                                        > OLD.pruned_through_sequence
                                    AND sequence
                                        < OLD.last_operation_sequence
                            ))
                        AND NOT EXISTS (
                            SELECT 1
                            FROM app.account_vault_backup_snapshots
                            WHERE account_id = OLD.account_id
                                AND marked_at IS NOT NULL
                                AND sequence
                                    <= OLD.last_operation_sequence
                        )));
        ELSIF OLD.last_operation_kind IN (
            'begin_restore', 'complete_restore',
            'abort_restore', 'observe_time'
        ) THEN
            trace_ok := ((
                trace_target_id
                    = OLD.last_operation_snapshot_id
                AND trace_target_completed IS NOT NULL
                AND trace_target_marked IS NULL
            ) IS TRUE);
        ELSE
            trace_ok := FALSE;
        END IF;
        IF NOT trace_ok THEN
            PERFORM app.guard_fail();
        END IF;
        -- Target pre-state of the new transition, read under
        -- the share locks taken above.
        SELECT snapshot_id, device_id, completed_at,
                format_version, failed_at, marked_at
            INTO target_id, target_device, target_completed,
                target_format, target_failed, target_marked
        FROM app.account_vault_backup_snapshots
        WHERE account_id = NEW.account_id
            AND sequence = NEW.last_operation_sequence
        FOR SHARE;
        SELECT min(sequence)
            INTO oldest_prune_pending_sequence
        FROM app.account_vault_backup_snapshots
        WHERE account_id = NEW.account_id
            AND marked_at IS NOT NULL;
        IF NEW.last_operation_kind = 'configure' THEN
            -- Configure: into enabled from not configured or
            -- disabled with the state instant at the event
            -- instant, or within enabled keeping the state
            -- instant; identical settings within enabled is
            -- the recorded no-change outcome and any other
            -- configure the applied outcome. The destination
            -- is immutable once the first snapshot was issued.
            -- The next sequence, watermark and pin never move.
            IF NEW.state_kind <> 'enabled'
                OR NEW.next_sequence <> OLD.next_sequence
                OR NEW.pruned_through_sequence
                    <> OLD.pruned_through_sequence
                OR (NEW.pin_snapshot_id, NEW.pin_sequence,
                        NEW.pin_device_id, NEW.pin_operation_id,
                        NEW.pin_started_at)
                    IS DISTINCT FROM (OLD.pin_snapshot_id,
                        OLD.pin_sequence, OLD.pin_device_id,
                        OLD.pin_operation_id, OLD.pin_started_at)
                OR (OLD.next_sequence > 1
                    AND (NEW.destination_id
                            IS DISTINCT FROM OLD.destination_id
                        OR NEW.destination_kind
                            IS DISTINCT FROM OLD.destination_kind))
                OR (OLD.state_kind = 'enabled'
                    AND NEW.state_since
                        IS DISTINCT FROM OLD.state_since)
                OR (OLD.state_kind <> 'enabled'
                    AND NEW.state_since
                        IS DISTINCT FROM NEW.last_event_at)
                OR ((OLD.state_kind = 'enabled'
                        AND (NEW.settings_mode,
                                NEW.settings_network,
                                NEW.destination_id,
                                NEW.destination_kind)
                            IS NOT DISTINCT FROM
                                (OLD.settings_mode,
                                OLD.settings_network,
                                OLD.destination_id,
                                OLD.destination_kind))
                    <> (NEW.last_operation_outcome
                        = 'no_change'))
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSIF NEW.last_operation_kind = 'disable' THEN
            -- Disable: enabled to disabled at the event
            -- instant, settings, next sequence, watermark and
            -- pin untouched; a writing snapshot is failed by
            -- the child write that follows, and the validator
            -- and the next trace check demand no writing row
            -- remains.
            IF OLD.state_kind <> 'enabled'
                OR NEW.state_kind <> 'disabled'
                OR NEW.state_since
                    IS DISTINCT FROM NEW.last_event_at
                OR NEW.last_operation_outcome <> 'applied'
                OR (NEW.settings_mode, NEW.settings_network,
                        NEW.destination_id, NEW.destination_kind)
                    IS DISTINCT FROM (OLD.settings_mode,
                        OLD.settings_network, OLD.destination_id,
                        OLD.destination_kind)
                OR NEW.next_sequence <> OLD.next_sequence
                OR NEW.pruned_through_sequence
                    <> OLD.pruned_through_sequence
                OR (NEW.pin_snapshot_id, NEW.pin_sequence,
                        NEW.pin_device_id, NEW.pin_operation_id,
                        NEW.pin_started_at)
                    IS DISTINCT FROM (OLD.pin_snapshot_id,
                        OLD.pin_sequence, OLD.pin_device_id,
                        OLD.pin_operation_id, OLD.pin_started_at)
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSIF NEW.last_operation_kind = 'start' THEN
            -- Start: enabled only, no writing row, the tracked
            -- set below the ratified ceiling of six or in the
            -- bounded lowered-ceiling escape shape (every
            -- tracked row complete, at least three complete so
            -- a retention floor above the complete count is
            -- impossible), the observed network allowed by the
            -- configured network policy, the snapshot
            -- identifier unused in the tracked set and distinct
            -- from the previous fingerprint snapshot, and the
            -- next sequence advancing exactly one step to the
            -- issued sequence plus one. State, settings,
            -- watermark and pin never move.
            pre_state_ok := writing_total = 0
                AND (present_total < 6
                    OR (complete_total = present_total
                        AND complete_total >= 3))
                AND NOT EXISTS (
                    SELECT 1
                    FROM app.account_vault_backup_snapshots
                    WHERE account_id = NEW.account_id
                        AND snapshot_id
                            = NEW.last_operation_snapshot_id
                )
                AND NEW.last_operation_snapshot_id
                    IS DISTINCT FROM
                        OLD.last_operation_snapshot_id;
            IF OLD.state_kind <> 'enabled'
                OR NEW.state_kind <> 'enabled'
                OR NEW.state_since
                    IS DISTINCT FROM OLD.state_since
                OR NEW.last_operation_outcome <> 'applied'
                OR (NEW.settings_mode, NEW.settings_network,
                        NEW.destination_id, NEW.destination_kind)
                    IS DISTINCT FROM (OLD.settings_mode,
                        OLD.settings_network, OLD.destination_id,
                        OLD.destination_kind)
                OR NEW.next_sequence <> OLD.next_sequence + 1
                OR NEW.last_operation_sequence
                    <> OLD.next_sequence
                OR NEW.pruned_through_sequence
                    <> OLD.pruned_through_sequence
                OR (NEW.pin_snapshot_id, NEW.pin_sequence,
                        NEW.pin_device_id, NEW.pin_operation_id,
                        NEW.pin_started_at)
                    IS DISTINCT FROM (OLD.pin_snapshot_id,
                        OLD.pin_sequence, OLD.pin_device_id,
                        OLD.pin_operation_id, OLD.pin_started_at)
                OR NOT ((
                    (OLD.settings_network = 'wifi_only'
                        AND NEW.last_operation_network = 'wifi')
                    OR (OLD.settings_network = 'cellular_allowed'
                        AND NEW.last_operation_network
                            IN ('wifi', 'cellular'))
                ) IS TRUE)
                OR NOT pre_state_ok
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSIF NEW.last_operation_kind IN (
            'complete', 'fail', 'abort'
        ) THEN
            -- Complete, fail and abort finish the writing row
            -- the fingerprint names, in enabled only, with
            -- state, settings, next sequence, watermark and
            -- pin untouched. Complete also demands the writing
            -- device exact and the format version at or above
            -- every retained complete or prune-pending format.
            pre_state_ok := ((
                target_id = NEW.last_operation_snapshot_id
                AND target_device IS NOT NULL
                AND target_completed IS NULL
                AND target_failed IS NULL
                AND target_marked IS NULL
                AND (NEW.last_operation_kind <> 'complete'
                    OR (target_device
                            = NEW.last_operation_device_id
                        AND (highest_format IS NULL
                            OR NEW.last_operation_format_version
                                >= highest_format)))
            ) IS TRUE);
            IF OLD.state_kind <> 'enabled'
                OR NEW.state_kind <> 'enabled'
                OR NEW.state_since
                    IS DISTINCT FROM OLD.state_since
                OR NEW.last_operation_outcome <> 'applied'
                OR (NEW.settings_mode, NEW.settings_network,
                        NEW.destination_id, NEW.destination_kind)
                    IS DISTINCT FROM (OLD.settings_mode,
                        OLD.settings_network, OLD.destination_id,
                        OLD.destination_kind)
                OR NEW.next_sequence <> OLD.next_sequence
                OR NEW.pruned_through_sequence
                    <> OLD.pruned_through_sequence
                OR (NEW.pin_snapshot_id, NEW.pin_sequence,
                        NEW.pin_device_id, NEW.pin_operation_id,
                        NEW.pin_started_at)
                    IS DISTINCT FROM (OLD.pin_snapshot_id,
                        OLD.pin_sequence, OLD.pin_device_id,
                        OLD.pin_operation_id, OLD.pin_started_at)
                OR NOT pre_state_ok
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSIF NEW.last_operation_kind = 'confirm_cleanup' THEN
            -- Confirm cleanup: the named row present in the
            -- exact source phase of its cleanup kind, a failed
            -- row for incomplete cleanup and the oldest
            -- prune-pending row for pruned snapshot deletion,
            -- in either configured state, with state, settings,
            -- next sequence and pin untouched. The watermark
            -- never moves at incomplete cleanup and advances
            -- at pruned snapshot deletion to the exact
            -- contiguous prefix left empty by the deletion:
            -- one below the smallest retained sequence above
            -- the old watermark, or the next sequence minus
            -- one when no retained row remains above it.
            SELECT COALESCE(min(sequence), NEW.next_sequence)
                    - 1
                INTO expected_watermark
            FROM app.account_vault_backup_snapshots
            WHERE account_id = NEW.account_id
                AND sequence > OLD.pruned_through_sequence
                AND sequence <> NEW.last_operation_sequence;
            pre_state_ok := ((
                target_id = NEW.last_operation_snapshot_id
                AND ((NEW.last_operation_cleanup_kind
                            = 'incomplete_cleanup'
                        AND target_failed IS NOT NULL)
                    OR (NEW.last_operation_cleanup_kind
                            = 'pruned_snapshot_deletion'
                        AND target_marked IS NOT NULL
                        AND oldest_prune_pending_sequence
                            = NEW.last_operation_sequence))
            ) IS TRUE);
            IF OLD.state_kind = 'not_configured'
                OR NEW.state_kind
                    IS DISTINCT FROM OLD.state_kind
                OR NEW.state_since
                    IS DISTINCT FROM OLD.state_since
                OR NEW.last_operation_outcome <> 'applied'
                OR (NEW.settings_mode, NEW.settings_network,
                        NEW.destination_id, NEW.destination_kind)
                    IS DISTINCT FROM (OLD.settings_mode,
                        OLD.settings_network, OLD.destination_id,
                        OLD.destination_kind)
                OR NEW.next_sequence <> OLD.next_sequence
                OR (NEW.pin_snapshot_id, NEW.pin_sequence,
                        NEW.pin_device_id, NEW.pin_operation_id,
                        NEW.pin_started_at)
                    IS DISTINCT FROM (OLD.pin_snapshot_id,
                        OLD.pin_sequence, OLD.pin_device_id,
                        OLD.pin_operation_id, OLD.pin_started_at)
                OR (NEW.last_operation_cleanup_kind
                        = 'incomplete_cleanup'
                    AND NEW.pruned_through_sequence
                        <> OLD.pruned_through_sequence)
                OR (NEW.last_operation_cleanup_kind
                        = 'pruned_snapshot_deletion'
                    AND NEW.pruned_through_sequence
                        IS DISTINCT FROM expected_watermark)
                OR NOT pre_state_ok
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSIF NEW.last_operation_kind = 'begin_restore' THEN
            -- Begin restore: no pin held, the named row
            -- complete with its format at or below the
            -- application ceiling, in either configured state,
            -- and the pin born exact against the fingerprint,
            -- the operation and the event instant. State,
            -- settings, next sequence and watermark never move.
            pre_state_ok := ((
                target_id = NEW.last_operation_snapshot_id
                AND target_completed IS NOT NULL
                AND target_marked IS NULL
                AND target_format
                    <= NEW.last_operation_app_max_format_version
            ) IS TRUE);
            IF OLD.state_kind = 'not_configured'
                OR OLD.pin_snapshot_id IS NOT NULL
                OR NEW.state_kind
                    IS DISTINCT FROM OLD.state_kind
                OR NEW.state_since
                    IS DISTINCT FROM OLD.state_since
                OR NEW.last_operation_outcome <> 'applied'
                OR (NEW.settings_mode, NEW.settings_network,
                        NEW.destination_id, NEW.destination_kind)
                    IS DISTINCT FROM (OLD.settings_mode,
                        OLD.settings_network, OLD.destination_id,
                        OLD.destination_kind)
                OR NEW.next_sequence <> OLD.next_sequence
                OR NEW.pruned_through_sequence
                    <> OLD.pruned_through_sequence
                OR NEW.pin_snapshot_id
                    IS DISTINCT FROM
                        NEW.last_operation_snapshot_id
                OR NEW.pin_sequence
                    IS DISTINCT FROM NEW.last_operation_sequence
                OR NEW.pin_device_id
                    IS DISTINCT FROM NEW.last_operation_device_id
                OR NEW.pin_operation_id
                    IS DISTINCT FROM NEW.last_operation_id
                OR NEW.pin_started_at
                    IS DISTINCT FROM NEW.last_event_at
                OR NOT pre_state_ok
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSIF NEW.last_operation_kind IN (
            'complete_restore', 'abort_restore'
        ) THEN
            -- Restore finish: the held pin exact against the
            -- fingerprint snapshot, sequence and device, the
            -- named row still complete, the pin cleared, and
            -- the elapsed time below the ratified pin ceiling
            -- of 2592000 seconds, so an expired pin under
            -- every valid policy is cleared by observe time
            -- first. State, settings, next sequence and
            -- watermark never move.
            pre_state_ok := ((
                target_id = NEW.last_operation_snapshot_id
                AND target_completed IS NOT NULL
                AND target_marked IS NULL
            ) IS TRUE);
            IF OLD.state_kind = 'not_configured'
                OR OLD.pin_snapshot_id IS NULL
                OR OLD.pin_snapshot_id
                    IS DISTINCT FROM
                        NEW.last_operation_snapshot_id
                OR OLD.pin_sequence
                    IS DISTINCT FROM NEW.last_operation_sequence
                OR OLD.pin_device_id
                    IS DISTINCT FROM NEW.last_operation_device_id
                OR NEW.pin_snapshot_id IS NOT NULL
                OR EXTRACT(EPOCH FROM NEW.last_event_at)
                    - EXTRACT(EPOCH FROM OLD.pin_started_at)
                    >= 2592000
                OR NEW.state_kind
                    IS DISTINCT FROM OLD.state_kind
                OR NEW.state_since
                    IS DISTINCT FROM OLD.state_since
                OR NEW.last_operation_outcome <> 'applied'
                OR (NEW.settings_mode, NEW.settings_network,
                        NEW.destination_id, NEW.destination_kind)
                    IS DISTINCT FROM (OLD.settings_mode,
                        OLD.settings_network, OLD.destination_id,
                        OLD.destination_kind)
                OR NEW.next_sequence <> OLD.next_sequence
                OR NEW.pruned_through_sequence
                    <> OLD.pruned_through_sequence
                OR NOT pre_state_ok
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSIF NEW.last_operation_kind = 'observe_time' THEN
            -- Observe time: the held pin exact against the
            -- fingerprint snapshot and sequence, the named row
            -- still complete, the pin cleared, and at least
            -- one second elapsed since the pin started, so a
            -- pin no valid policy could have expired yet is
            -- never cleared here. An observe time with no pin
            -- or an unexpired pin is the no-write no-change
            -- outcome and never reaches this update. State,
            -- settings, next sequence and watermark never move.
            pre_state_ok := ((
                target_id = NEW.last_operation_snapshot_id
                AND target_completed IS NOT NULL
                AND target_marked IS NULL
            ) IS TRUE);
            IF OLD.state_kind = 'not_configured'
                OR OLD.pin_snapshot_id IS NULL
                OR OLD.pin_snapshot_id
                    IS DISTINCT FROM
                        NEW.last_operation_snapshot_id
                OR OLD.pin_sequence
                    IS DISTINCT FROM NEW.last_operation_sequence
                OR NEW.pin_snapshot_id IS NOT NULL
                OR EXTRACT(EPOCH FROM NEW.last_event_at)
                    - EXTRACT(EPOCH FROM OLD.pin_started_at)
                    < 1
                OR NEW.state_kind
                    IS DISTINCT FROM OLD.state_kind
                OR NEW.state_since
                    IS DISTINCT FROM OLD.state_since
                OR NEW.last_operation_outcome <> 'applied'
                OR (NEW.settings_mode, NEW.settings_network,
                        NEW.destination_id, NEW.destination_kind)
                    IS DISTINCT FROM (OLD.settings_mode,
                        OLD.settings_network, OLD.destination_id,
                        OLD.destination_kind)
                OR NEW.next_sequence <> OLD.next_sequence
                OR NEW.pruned_through_sequence
                    <> OLD.pruned_through_sequence
                OR NOT pre_state_ok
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

CREATE TRIGGER trg_account_vault_backups_guard
    BEFORE INSERT OR UPDATE OR DELETE
    ON app.account_vault_backups
    FOR EACH ROW
    EXECUTE FUNCTION app.guard_account_vault_backups();

-- Snapshot rows insert only writing at the head start
-- operation inside the clock window, update only inside the
-- clock window in the exact transition the head last
-- operation names (complete to complete or prune-pending at
-- complete, writing to failed at disable, fail or abort),
-- and delete only at the head confirm cleanup operation
-- inside the clock window. The account, snapshot, sequence
-- and start axes never move. The child
-- conditions cannot distinguish the bundle itself from a
-- separate child transaction inside the window after the
-- head commits: after a complete commits, a separate
-- transaction inside the window can still update the next
-- oldest complete snapshot to prune-pending and insert its
-- mark carrying the head operation identifier, expanding
-- the pruned set after commit down to the complete floor of
-- two with no generation step and no ledger, effect or audit
-- record: the prune-pending snapshot loses restorability and
-- a destination-deletion obligation arises unaudited. This is
-- an explicit residual, as with slice 0015: the validator
-- keeps the expanded set internally consistent
-- only, and the caller must never present child writes
-- outside the original bundle.
CREATE FUNCTION app.guard_account_vault_backup_snapshots()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    head_kind text;
    head_outcome text;
    head_event_at timestamptz;
    head_snapshot_id uuid;
    head_sequence bigint;
    head_device_id uuid;
    head_bytes bigint;
    head_format bigint;
    head_cause text;
    head_cleanup_kind text;
    head_pin_sequence bigint;
BEGIN
    IF TG_OP = 'DELETE' THEN
        SELECT last_operation_kind, last_event_at,
                last_operation_snapshot_id,
                last_operation_sequence,
                last_operation_cleanup_kind
            INTO head_kind, head_event_at, head_snapshot_id,
                head_sequence, head_cleanup_kind
        FROM app.account_vault_backups
        WHERE account_id = OLD.account_id
        FOR SHARE;
        IF head_kind IS DISTINCT FROM 'confirm_cleanup'
            OR head_snapshot_id IS DISTINCT FROM OLD.snapshot_id
            OR head_sequence IS DISTINCT FROM OLD.sequence
            OR head_event_at IS NULL
            OR head_event_at
                > clock_timestamp() + interval '60 seconds'
            OR head_event_at
                < clock_timestamp() - interval '300 seconds'
            OR NOT ((
                (head_cleanup_kind = 'incomplete_cleanup'
                    AND OLD.failed_at IS NOT NULL)
                OR (head_cleanup_kind
                        = 'pruned_snapshot_deletion'
                    AND OLD.marked_at IS NOT NULL)
            ) IS TRUE)
        THEN
            PERFORM app.guard_fail();
        END IF;
        RETURN OLD;
    END IF;
    SELECT last_operation_kind, last_operation_outcome,
            last_event_at, last_operation_snapshot_id,
            last_operation_sequence, last_operation_device_id,
            last_operation_ciphertext_bytes,
            last_operation_format_version,
            last_operation_failure_cause, pin_sequence
        INTO head_kind, head_outcome, head_event_at,
            head_snapshot_id, head_sequence, head_device_id,
            head_bytes, head_format, head_cause,
            head_pin_sequence
    FROM app.account_vault_backups
    WHERE account_id = NEW.account_id
    FOR SHARE;
    IF TG_OP = 'INSERT' THEN
        IF head_kind IS DISTINCT FROM 'start'
            OR head_outcome IS DISTINCT FROM 'applied'
            OR head_snapshot_id IS DISTINCT FROM NEW.snapshot_id
            OR head_sequence IS DISTINCT FROM NEW.sequence
            OR head_device_id IS DISTINCT FROM NEW.device_id
            OR NEW.started_at IS DISTINCT FROM head_event_at
            OR NEW.device_id IS NULL
            OR num_nonnulls(
                NEW.completed_at, NEW.ciphertext_bytes,
                NEW.format_version, NEW.failed_at,
                NEW.failure_cause, NEW.marked_at
            ) <> 0
            OR head_event_at IS NULL
            OR head_event_at
                > clock_timestamp() + interval '60 seconds'
            OR head_event_at
                < clock_timestamp() - interval '300 seconds'
        THEN
            PERFORM app.guard_fail();
        END IF;
    ELSE
        IF NEW.account_id IS DISTINCT FROM OLD.account_id
            OR NEW.snapshot_id IS DISTINCT FROM OLD.snapshot_id
            OR NEW.sequence IS DISTINCT FROM OLD.sequence
            OR NEW.started_at IS DISTINCT FROM OLD.started_at
            OR head_event_at IS NULL
            OR head_event_at
                > clock_timestamp() + interval '60 seconds'
            OR head_event_at
                < clock_timestamp() - interval '300 seconds'
            OR NOT ((
                (head_kind = 'complete'
                    AND OLD.sequence = head_sequence
                    AND OLD.snapshot_id = head_snapshot_id
                    AND OLD.device_id IS NOT NULL
                    AND OLD.device_id = head_device_id
                    AND NEW.device_id IS NULL
                    AND NEW.completed_at = head_event_at
                    AND NEW.ciphertext_bytes = head_bytes
                    AND NEW.format_version = head_format
                    AND num_nonnulls(
                        NEW.failed_at, NEW.failure_cause,
                        NEW.marked_at
                    ) = 0)
                OR (head_kind = 'complete'
                    AND OLD.sequence < head_sequence
                    AND OLD.sequence
                        IS DISTINCT FROM head_pin_sequence
                    AND OLD.device_id IS NULL
                    AND OLD.completed_at IS NOT NULL
                    AND OLD.marked_at IS NULL
                    AND NEW.device_id IS NULL
                    AND NEW.completed_at
                        IS NOT DISTINCT FROM OLD.completed_at
                    AND NEW.ciphertext_bytes
                        IS NOT DISTINCT FROM OLD.ciphertext_bytes
                    AND NEW.format_version
                        IS NOT DISTINCT FROM OLD.format_version
                    AND NEW.marked_at = head_event_at
                    AND num_nonnulls(
                        NEW.failed_at, NEW.failure_cause
                    ) = 0)
                OR (head_kind = 'disable'
                    AND OLD.device_id IS NOT NULL
                    AND NEW.device_id IS NULL
                    AND NEW.failed_at = head_event_at
                    AND NEW.failure_cause
                        = 'cancelled_by_disable'
                    AND num_nonnulls(
                        NEW.completed_at, NEW.ciphertext_bytes,
                        NEW.format_version, NEW.marked_at
                    ) = 0)
                OR (head_kind = 'fail'
                    AND OLD.sequence = head_sequence
                    AND OLD.snapshot_id = head_snapshot_id
                    AND OLD.device_id IS NOT NULL
                    AND NEW.device_id IS NULL
                    AND NEW.failed_at = head_event_at
                    AND NEW.failure_cause = head_cause
                    AND num_nonnulls(
                        NEW.completed_at, NEW.ciphertext_bytes,
                        NEW.format_version, NEW.marked_at
                    ) = 0)
                OR (head_kind = 'abort'
                    AND OLD.sequence = head_sequence
                    AND OLD.snapshot_id = head_snapshot_id
                    AND OLD.device_id IS NOT NULL
                    AND NEW.device_id IS NULL
                    AND NEW.failed_at = head_event_at
                    AND NEW.failure_cause = 'aborted_by_owner'
                    AND num_nonnulls(
                        NEW.completed_at, NEW.ciphertext_bytes,
                        NEW.format_version, NEW.marked_at
                    ) = 0)
            ) IS TRUE)
        THEN
            PERFORM app.guard_fail();
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_account_vault_backup_snapshots_guard
    BEFORE INSERT OR UPDATE OR DELETE
    ON app.account_vault_backup_snapshots
    FOR EACH ROW
    EXECUTE FUNCTION app.guard_account_vault_backup_snapshots();

-- Mark rows insert only at the head complete operation inside
-- the clock window, against the prune-pending snapshot row of
-- the same sequence, snapshot and mark instant read under a
-- share lock after the head share lock, in bundle order; the
-- mark operation is the head last operation and the marked
-- sequence is below the completed sequence. Mark rows are
-- insert-only: update and delete are blocked.
CREATE FUNCTION app.guard_account_vault_backup_pruned_marks()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    head_kind text;
    head_operation_id uuid;
    head_event_at timestamptz;
    head_sequence bigint;
    snapshot_row_id uuid;
    snapshot_marked_at timestamptz;
BEGIN
    IF TG_OP <> 'INSERT' THEN
        PERFORM app.guard_fail();
    END IF;
    SELECT last_operation_kind, last_operation_id,
            last_event_at, last_operation_sequence
        INTO head_kind, head_operation_id, head_event_at,
            head_sequence
    FROM app.account_vault_backups
    WHERE account_id = NEW.account_id
    FOR SHARE;
    SELECT snapshot_id, marked_at
        INTO snapshot_row_id, snapshot_marked_at
    FROM app.account_vault_backup_snapshots
    WHERE account_id = NEW.account_id
        AND sequence = NEW.sequence
    FOR SHARE;
    IF head_kind IS DISTINCT FROM 'complete'
        OR head_operation_id IS DISTINCT FROM NEW.operation_id
        OR head_event_at IS DISTINCT FROM NEW.marked_at
        OR head_sequence IS NULL
        OR NEW.sequence >= head_sequence
        OR snapshot_row_id IS DISTINCT FROM NEW.snapshot_id
        OR snapshot_marked_at IS DISTINCT FROM NEW.marked_at
        OR head_event_at IS NULL
        OR head_event_at
            > clock_timestamp() + interval '60 seconds'
        OR head_event_at
            < clock_timestamp() - interval '300 seconds'
    THEN
        PERFORM app.guard_fail();
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_account_vault_backup_pruned_marks_guard
    BEFORE INSERT OR UPDATE OR DELETE
    ON app.account_vault_backup_pruned_marks
    FOR EACH ROW
    EXECUTE FUNCTION app.guard_account_vault_backup_pruned_marks();

-- The deferred commit validator runs at commit, after the
-- whole bundle, so the child rows may be written in bundle
-- order around the head row. Per queued snapshot of any of the
-- three tables it re-requires the committed set exact against
-- the domain rehydrate and recorded-floor mirror: entry
-- sequences above the watermark and below the next sequence,
-- entry instants inside the head lifetime with starts
-- non-decreasing by sequence and each terminal instant at or
-- before the next start, at most one writing row as the
-- highest issued sequence in enabled only, no writing row and
-- no later start in disabled, the pin on a retained complete
-- row, retention of at least two complete rows once pruning
-- has ever marked and the newest retained completion never
-- prune-pending, format versions non-decreasing by sequence,
-- the ratified ceilings of five complete and six tracked
-- rows, every prune-pending row carrying its exact mark and
-- every mark matching its retained row or its deleted
-- history, the last complete pruned set exact as the oldest
-- complete rows beyond the retention floor with the pinned row
-- the only complete row that may remain below a marked
-- sequence, last operation feasibility per kind, and the
-- integer generation floor of the recorded evidence. A queued
-- head snapshot additionally demands its account operation
-- ledger entry, the create genesis excepted, matching account
-- and operation identifier only. This is the final operation
-- trace check, while every intermediate operation trace is
-- judged by the next head update in the head guard before its
-- fingerprint is overwritten. The caller must never force
-- these constraint triggers immediate and then mutate the
-- child rows in the same transaction: each snapshot is judged
-- when the trigger runs, and a later mutation in that
-- transaction is re-judged only at the next head or child
-- write. This validator alone is not the whole of domain
-- rehydrate: the transition history is ensured by the guards
-- at write time and is not rescanned here, so validator plus
-- guards plus the CHECK matrices together mirror the
-- committed state.
CREATE FUNCTION app.validate_account_vault_backup()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    acct uuid;
    h record;
    present_total bigint;
    writing_total bigint;
    complete_total bigint;
    prune_pending_total bigint;
    cancelled_total bigint;
    cancelled_at_recorded_total bigint;
    mark_total bigint;
    target_id uuid;
    target_device uuid;
    target_started timestamptz;
    target_completed timestamptz;
    target_bytes bigint;
    target_format bigint;
    target_failed timestamptz;
    target_cause text;
    target_marked timestamptz;
    complete_mark_total bigint;
    complete_max_marked_sequence bigint;
    confirm_prune_sequence bigint;
    finish_snapshot_id uuid;
    prune_threshold bigint;
    skipped_total bigint;
    skipped_snapshot_id uuid;
    issued_total bigint;
    missing_total bigint;
    floor_total bigint;
BEGIN
    IF TG_OP = 'DELETE' THEN
        acct := OLD.account_id;
    ELSE
        acct := NEW.account_id;
    END IF;
    IF TG_TABLE_NAME = 'account_vault_backups' THEN
        IF NEW.last_operation_kind <> 'create'
            AND NOT EXISTS (
                SELECT 1
                FROM app.account_operation_ledger_entries
                WHERE account_id = NEW.account_id
                    AND operation_id = NEW.last_operation_id
            )
        THEN
            PERFORM app.guard_fail();
        END IF;
    END IF;
    SELECT * INTO h
    FROM app.account_vault_backups
    WHERE account_id = acct;
    IF h.account_id IS NULL THEN
        PERFORM app.guard_fail();
    END IF;
    SELECT count(*),
        count(*) FILTER (WHERE device_id IS NOT NULL),
        count(*) FILTER (
            WHERE completed_at IS NOT NULL AND marked_at IS NULL
        ),
        count(*) FILTER (WHERE marked_at IS NOT NULL),
        count(*) FILTER (
            WHERE failure_cause = 'cancelled_by_disable'
        ),
        count(*) FILTER (
            WHERE failure_cause = 'cancelled_by_disable'
                AND failed_at = h.last_event_at
        )
        INTO present_total, writing_total, complete_total,
            prune_pending_total, cancelled_total,
            cancelled_at_recorded_total
    FROM app.account_vault_backup_snapshots
    WHERE account_id = acct;
    SELECT count(*) INTO mark_total
    FROM app.account_vault_backup_pruned_marks
    WHERE account_id = acct;
    SELECT snapshot_id, device_id, started_at, completed_at,
            ciphertext_bytes, format_version, failed_at,
            failure_cause, marked_at
        INTO target_id, target_device, target_started,
            target_completed, target_bytes, target_format,
            target_failed, target_cause, target_marked
    FROM app.account_vault_backup_snapshots
    WHERE account_id = acct
        AND sequence = h.last_operation_sequence;
    -- Entry invariants of rehydrate, plus the ratified
    -- ceilings every valid policy history obeys: at most five
    -- complete rows (the configured copies ceiling, reached
    -- only through a complete that prunes to its retention
    -- floor) and at most six tracked rows (that ceiling plus
    -- the one writing row).
    IF (h.state_kind = 'not_configured'
            AND (present_total > 0 OR mark_total > 0))
        OR present_total > 6
        OR complete_total > 5
        OR writing_total > 1
        OR EXISTS (
            SELECT 1
            FROM app.account_vault_backup_snapshots AS s
            WHERE s.account_id = acct
                AND (s.sequence <= h.pruned_through_sequence
                    OR s.sequence >= h.next_sequence
                    OR s.started_at < h.created_at
                    OR s.started_at > h.last_event_at
                    OR (s.completed_at IS NOT NULL
                        AND s.completed_at > h.last_event_at)
                    OR (s.failed_at IS NOT NULL
                        AND s.failed_at > h.last_event_at)
                    OR (s.marked_at IS NOT NULL
                        AND s.marked_at > h.last_event_at)
                    OR (s.device_id IS NOT NULL
                        AND (s.sequence <> h.next_sequence - 1
                            OR h.state_kind <> 'enabled'
                            OR h.state_since > s.started_at))
                    OR (h.state_kind = 'disabled'
                        AND s.started_at > h.state_since))
        )
        OR EXISTS (
            SELECT 1
            FROM app.account_vault_backup_snapshots AS a
            JOIN app.account_vault_backup_snapshots AS b
                ON b.account_id = a.account_id
                AND b.sequence > a.sequence
            WHERE a.account_id = acct
                AND (a.started_at > b.started_at
                    OR (a.completed_at IS NOT NULL
                        AND a.completed_at > b.started_at)
                    OR (a.failed_at IS NOT NULL
                        AND a.failed_at > b.started_at)
                    OR (a.format_version IS NOT NULL
                        AND b.format_version IS NOT NULL
                        AND a.format_version > b.format_version))
        )
        OR (prune_pending_total > 0
            AND EXISTS (
                SELECT 1
                FROM app.account_vault_backup_snapshots AS s
                WHERE s.account_id = acct
                    AND s.completed_at IS NOT NULL
                    AND s.marked_at IS NOT NULL
                    AND s.sequence = (
                        SELECT max(t.sequence)
                        FROM app.account_vault_backup_snapshots
                            AS t
                        WHERE t.account_id = acct
                            AND t.completed_at IS NOT NULL
                    )
            ))
    THEN
        PERFORM app.guard_fail();
    END IF;
    -- Pin exact against a retained complete row.
    IF h.pin_snapshot_id IS NOT NULL
        AND NOT EXISTS (
            SELECT 1
            FROM app.account_vault_backup_snapshots AS s
            WHERE s.account_id = acct
                AND s.sequence = h.pin_sequence
                AND s.snapshot_id = h.pin_snapshot_id
                AND s.completed_at IS NOT NULL
                AND s.marked_at IS NULL
                AND h.pin_started_at >= s.completed_at
        )
    THEN
        PERFORM app.guard_fail();
    END IF;
    -- Mark set consistent: every mark below the next sequence
    -- inside the head lifetime, matching its retained
    -- prune-pending row exact when that row is still tracked,
    -- and every prune-pending row carrying its exact mark.
    IF EXISTS (
            SELECT 1
            FROM app.account_vault_backup_pruned_marks AS m
            WHERE m.account_id = acct
                AND (m.sequence >= h.next_sequence
                    OR m.marked_at < h.created_at
                    OR m.marked_at > h.last_event_at
                    OR (m.operation_id = h.last_operation_id
                        AND h.last_operation_kind <> 'complete')
                    OR EXISTS (
                        SELECT 1
                        FROM app.account_vault_backup_snapshots
                            AS s
                        WHERE s.account_id = m.account_id
                            AND s.sequence = m.sequence
                            AND (s.snapshot_id <> m.snapshot_id
                                OR s.marked_at IS NULL
                                OR s.marked_at <> m.marked_at)
                    ))
        )
        OR EXISTS (
            SELECT 1
            FROM app.account_vault_backup_snapshots AS s
            WHERE s.account_id = acct
                AND s.marked_at IS NOT NULL
                AND NOT EXISTS (
                    SELECT 1
                    FROM app.account_vault_backup_pruned_marks
                        AS m
                    WHERE m.account_id = s.account_id
                        AND m.sequence = s.sequence
                        AND m.snapshot_id = s.snapshot_id
                        AND m.marked_at = s.marked_at
                )
        )
        OR EXISTS (
            SELECT 1
            FROM app.account_vault_backup_pruned_marks AS a
            JOIN app.account_vault_backup_pruned_marks AS b
                ON b.account_id = a.account_id
                AND b.operation_id = a.operation_id
                AND b.marked_at <> a.marked_at
            WHERE a.account_id = acct
        )
    THEN
        PERFORM app.guard_fail();
    END IF;
    -- Last operation feasibility per kind, the recorded-floor
    -- shape of the final operation.
    SELECT count(*), max(sequence)
        INTO complete_mark_total,
            complete_max_marked_sequence
    FROM app.account_vault_backup_pruned_marks
    WHERE account_id = acct
        AND operation_id = h.last_operation_id;
    confirm_prune_sequence := NULL;
    finish_snapshot_id := NULL;
    IF h.last_operation_kind = 'create' THEN
        IF present_total > 0 OR mark_total > 0 THEN
            PERFORM app.guard_fail();
        END IF;
    ELSIF h.last_operation_kind = 'configure' THEN
        IF h.state_kind <> 'enabled' THEN
            PERFORM app.guard_fail();
        END IF;
    ELSIF h.last_operation_kind = 'disable' THEN
        IF h.state_kind <> 'disabled' OR writing_total > 0
        THEN
            PERFORM app.guard_fail();
        END IF;
    ELSIF h.last_operation_kind = 'start' THEN
        IF NOT ((
            target_id = h.last_operation_snapshot_id
            AND target_device = h.last_operation_device_id
            AND target_started = h.last_event_at
            AND target_completed IS NULL
            AND target_failed IS NULL
            AND target_marked IS NULL
            AND ((h.settings_network = 'wifi_only'
                    AND h.last_operation_network = 'wifi')
                OR (h.settings_network = 'cellular_allowed'
                    AND h.last_operation_network
                        IN ('wifi', 'cellular')))
        ) IS TRUE)
        THEN
            PERFORM app.guard_fail();
        END IF;
    ELSIF h.last_operation_kind = 'complete' THEN
        IF NOT ((
            target_id = h.last_operation_snapshot_id
            AND target_completed = h.last_event_at
            AND target_bytes
                = h.last_operation_ciphertext_bytes
            AND target_format
                = h.last_operation_format_version
            AND target_marked IS NULL
            AND (complete_mark_total = 0
                OR complete_total BETWEEN 2 AND 5)
        ) IS TRUE)
            OR EXISTS (
                SELECT 1
                FROM app.account_vault_backup_pruned_marks AS m
                WHERE m.account_id = acct
                    AND m.operation_id = h.last_operation_id
                    AND NOT EXISTS (
                        SELECT 1
                        FROM app.account_vault_backup_snapshots
                            AS s
                        WHERE s.account_id = m.account_id
                            AND s.sequence = m.sequence
                            AND s.snapshot_id = m.snapshot_id
                            AND s.marked_at = m.marked_at
                            AND s.marked_at = h.last_event_at
                            AND s.sequence
                                < h.last_operation_sequence
                    )
            )
            OR EXISTS (
                SELECT 1
                FROM app.account_vault_backup_snapshots AS s
                WHERE s.account_id = acct
                    AND s.completed_at IS NOT NULL
                    AND s.marked_at IS NULL
                    AND s.sequence
                        < complete_max_marked_sequence
                    AND s.sequence
                        IS DISTINCT FROM h.pin_sequence
            )
        THEN
            PERFORM app.guard_fail();
        END IF;
    ELSIF h.last_operation_kind = 'fail' THEN
        IF NOT ((
            target_id = h.last_operation_snapshot_id
            AND target_failed = h.last_event_at
            AND target_cause = h.last_operation_failure_cause
        ) IS TRUE)
        THEN
            PERFORM app.guard_fail();
        END IF;
    ELSIF h.last_operation_kind = 'abort' THEN
        IF NOT ((
            target_id = h.last_operation_snapshot_id
            AND target_failed = h.last_event_at
            AND target_cause = 'aborted_by_owner'
        ) IS TRUE)
        THEN
            PERFORM app.guard_fail();
        END IF;
    ELSIF h.last_operation_kind = 'confirm_cleanup' THEN
        IF h.last_operation_cleanup_kind
                = 'pruned_snapshot_deletion'
        THEN
            confirm_prune_sequence
                := h.last_operation_sequence;
        END IF;
        IF target_id IS NOT NULL
            OR EXISTS (
                SELECT 1
                FROM app.account_vault_backup_snapshots
                WHERE account_id = acct
                    AND snapshot_id
                        = h.last_operation_snapshot_id
            )
            OR ((h.last_operation_cleanup_kind
                        = 'incomplete_cleanup'
                    AND (h.pruned_through_sequence
                            >= h.last_operation_sequence
                        OR EXISTS (
                            SELECT 1
                            FROM app.account_vault_backup_pruned_marks
                            WHERE account_id = acct
                                AND sequence
                                    = h.last_operation_sequence
                        )))
                OR (h.last_operation_cleanup_kind
                        = 'pruned_snapshot_deletion'
                    AND (NOT EXISTS (
                            SELECT 1
                            FROM app.account_vault_backup_pruned_marks
                            WHERE account_id = acct
                                AND sequence
                                    = h.last_operation_sequence
                                AND snapshot_id
                                    = h.last_operation_snapshot_id
                        )
                        OR (h.pruned_through_sequence
                                < h.last_operation_sequence
                            AND NOT EXISTS (
                                SELECT 1
                                FROM app.account_vault_backup_snapshots
                                WHERE account_id = acct
                                    AND sequence
                                        > h.pruned_through_sequence
                                    AND sequence
                                        < h.last_operation_sequence
                            ))
                        OR EXISTS (
                            SELECT 1
                            FROM app.account_vault_backup_snapshots
                            WHERE account_id = acct
                                AND marked_at IS NOT NULL
                                AND sequence
                                    <= h.last_operation_sequence
                        ))))
        THEN
            PERFORM app.guard_fail();
        END IF;
    ELSIF h.last_operation_kind = 'begin_restore' THEN
        IF NOT ((
            target_id = h.last_operation_snapshot_id
            AND target_completed IS NOT NULL
            AND target_marked IS NULL
            AND target_format
                <= h.last_operation_app_max_format_version
            AND h.pin_snapshot_id
                = h.last_operation_snapshot_id
            AND h.pin_sequence = h.last_operation_sequence
            AND h.pin_device_id = h.last_operation_device_id
            AND h.pin_operation_id = h.last_operation_id
            AND h.pin_started_at = h.last_event_at
        ) IS TRUE)
        THEN
            PERFORM app.guard_fail();
        END IF;
    ELSIF h.last_operation_kind IN (
        'complete_restore', 'abort_restore', 'observe_time'
    ) THEN
        finish_snapshot_id := h.last_operation_snapshot_id;
        IF NOT ((
            target_id = h.last_operation_snapshot_id
            AND target_completed IS NOT NULL
            AND target_marked IS NULL
            AND h.pin_snapshot_id IS NULL
        ) IS TRUE)
        THEN
            PERFORM app.guard_fail();
        END IF;
    ELSE
        PERFORM app.guard_fail();
    END IF;
    -- Retention floor once pruning has ever marked, and at
    -- most one complete row below the prune threshold: the
    -- pinned row the prune loop skipped.
    IF (prune_pending_total > 0
            OR h.pruned_through_sequence > 0
            OR confirm_prune_sequence IS NOT NULL)
        AND complete_total < 2
    THEN
        PERFORM app.guard_fail();
    END IF;
    SELECT GREATEST(
            COALESCE(max(sequence), 0),
            COALESCE(confirm_prune_sequence, 0)
        )
        INTO prune_threshold
    FROM app.account_vault_backup_snapshots
    WHERE account_id = acct
        AND marked_at IS NOT NULL;
    SELECT count(*), min(snapshot_id::text)::uuid
        INTO skipped_total, skipped_snapshot_id
    FROM app.account_vault_backup_snapshots
    WHERE account_id = acct
        AND completed_at IS NOT NULL
        AND marked_at IS NULL
        AND sequence < prune_threshold;
    IF skipped_total > 1 THEN
        PERFORM app.guard_fail();
    END IF;
    -- Integer generation floor of the recorded evidence,
    -- exact against the domain formula: genesis, the first
    -- configure, one start per issued sequence, one finish
    -- per retained terminal row, a finish and a cleanup
    -- confirm per missing sequence, the disable and
    -- re-enable cycles the cancelled rows and the state
    -- prove, one extra write for a recorded configure
    -- no-change, and the restore cycle the pin, the skipped
    -- complete row and a restore finish prove.
    issued_total := h.next_sequence - 1;
    missing_total := issued_total - present_total;
    IF missing_total < 0 THEN
        PERFORM app.guard_fail();
    END IF;
    floor_total := 1
        + (CASE WHEN h.settings_mode IS NOT NULL
                THEN 1 ELSE 0 END)
        + issued_total
        + (present_total - writing_total)
        + 2 * missing_total;
    IF h.state_kind = 'disabled' THEN
        IF cancelled_total > 0 THEN
            floor_total := floor_total + cancelled_total - 1;
        ELSIF missing_total = 0 THEN
            floor_total := floor_total + 1;
        END IF;
    ELSIF h.state_kind = 'enabled' THEN
        floor_total := floor_total + cancelled_total;
    END IF;
    IF h.last_operation_kind = 'disable'
        AND cancelled_at_recorded_total = 0
        AND NOT (cancelled_total = 0 AND missing_total = 0)
    THEN
        floor_total := floor_total + 1;
    END IF;
    IF h.last_operation_kind = 'configure'
        AND h.last_operation_outcome = 'no_change'
    THEN
        floor_total := floor_total + 1;
    END IF;
    floor_total := floor_total + (CASE
        WHEN h.pin_snapshot_id IS NOT NULL
            AND skipped_snapshot_id IS NOT NULL
            AND skipped_snapshot_id <> h.pin_snapshot_id
            THEN 3
        WHEN h.pin_snapshot_id IS NOT NULL THEN 1
        WHEN skipped_snapshot_id IS NOT NULL
            AND finish_snapshot_id IS NOT NULL
            AND skipped_snapshot_id <> finish_snapshot_id
            THEN 4
        WHEN skipped_snapshot_id IS NOT NULL
            OR finish_snapshot_id IS NOT NULL THEN 2
        ELSE 0
    END);
    IF h.generation < floor_total THEN
        PERFORM app.guard_fail();
    END IF;
    RETURN NULL;
END;
$$;

CREATE CONSTRAINT TRIGGER trg_account_vault_backups_valid
    AFTER INSERT OR UPDATE ON app.account_vault_backups
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION app.validate_account_vault_backup();

CREATE CONSTRAINT TRIGGER trg_account_vault_backup_snapshots_valid
    AFTER INSERT OR UPDATE OR DELETE
    ON app.account_vault_backup_snapshots
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION app.validate_account_vault_backup();

CREATE CONSTRAINT TRIGGER trg_account_vault_backup_pruned_marks_valid
    AFTER INSERT ON app.account_vault_backup_pruned_marks
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION app.validate_account_vault_backup();

COMMIT;
