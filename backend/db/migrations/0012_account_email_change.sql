-- DuetVault account email change schema, slice 0012.
-- DRAFT / NHAP: NOT APPLIED, NOT PARSER-VERIFIED.
-- Chua ap dung vao bat ky co so du lieu nao, chua duoc kiem chung
-- bang trinh phan tich cu phap cua PostgreSQL 17, va khong phai
-- bang chung cho bat ky cong kiem soat nao (khong tick gate, khong
-- phai bang chung G0/G1).
-- Target dialect: PostgreSQL 17, plain SQL only. Applies only
-- after slice 0001 (schema app, accounts,
-- account_operation_ledger_entries and app.guard_fail must
-- exist). No ALTER: this slice only adds its one table, two
-- indexes, guard functions and triggers; no foreign key is
-- deferred.
-- No roles, no grants, no migration runner, no dependencies here:
-- those belong to a later slice with a real database.
-- Identifiers are application-generated uuid values supplied
-- explicitly by the caller; every value is supplied, none implied.
-- All instants are timestamptz at whole seconds. Closed value
-- sets are text plus CHECK constraints. This slice stores one
-- row per account, flattening the domain AccountEmailChange
-- record: the current email identity identifier, the closed
-- state (idle, or one pending safety wait with its change
-- identifier, target identity identifier, effective instant,
-- safety wait seconds, initiating device and initiation
-- method), and the flattened last operation (identifier, kind,
-- outcome, recorded instant, device, method, change
-- identifier, cancellation channel, and the from and to
-- identity identifiers). Every domain axis is stored exactly
-- once: the pending from identity is the current identity
-- while pending, the pending initiated instant is the last
-- event and recorded instant while pending, the initiate
-- fingerprint effective instant is the pending effective
-- instant, and the resulting current identity of the last
-- operation is the current identity, so none of those derived
-- axes is a column; there is no base or resulting generation
-- axis in the domain record and none is invented here. It
-- stores no updated_at (last_event_at is the last recorded
-- event instant) and never an email address or other
-- user-facing content, credential or vault material.
-- State guards (end of file) enforce, in the database itself:
-- EC-B1 genesis insert only (generation 1, idle, pending and
-- last operation axes all null, created and event instants
-- equal inside the database clock window and equal to the
-- accounts row created instant read under a share lock;
-- genesis demands no operation ledger entry, and backfill is
-- out of scope); EC-B2 CAS update exactly one generation step
-- with a fresh operation identifier, the account and created
-- instant immutable, the event instant never moving backwards
-- inside the database clock window, in exactly one of four
-- closed transitions -- apply with old email access from idle
-- to idle, initiate without old email access from idle to the
-- pending safety wait, cancel the pending change back to idle
-- with no deadline condition, and complete the pending change
-- to idle at or after its effective instant -- with DELETE
-- blocked in every state and the no-write exact retry never
-- reaching an update; EC-B3 the guard reads no other row than
-- the accounts created instant at genesis (no account state,
-- device trust or identity registry row is read): authority
-- is the caller's side; EC-B4 the write protocol and lock
-- order the guards rely on (ledger heads of the earlier
-- layers locked before the layer 5 source aggregates, and
-- within layer 5 the email change rows first -- several
-- accounts in ascending account identifier order -- then the
-- cloud connection rows in ascending identifier order, the
-- space row, membership row, configuration row, invite row,
-- upload row and item deletion row, with audit, outbox and
-- operation-ledger entries written only after layer 5, one
-- transaction per bundle; see design note); EC-B5 the
-- deferred commit validator (an account operation ledger
-- entry present at commit for the last operation of every
-- queued snapshot that carries one, genesis skipped, matching
-- account and operation identifier, with the entry
-- fingerprint, family, kind, outcome, resulting generation
-- and recorded instant not compared); EC-B6 slice conventions
-- (uuid, clock window at exactly two points, generic guard
-- errors, no defaults, no secret or address columns, checked
-- statically by inventory, hash and marker).
-- Snapshot authority, reauthentication and one-time-code
-- assertions, identity availability and reservation, and
-- every effect of a transition are the caller's side; see
-- design note.

BEGIN;

-- ---------------------------------------------------------------------
-- account_email_changes: one row per account, flattening the
-- domain AccountEmailChange record. The account identifier is
-- the primary key and a foreign key, and the current identity
-- identifier is unique on its own. The pending target identity
-- identifier carries a partial unique index while pending, and
-- the pending effective instant a partial index while pending
-- for the completion scan. Those identifier-level uniques do
-- not prove uniqueness of a normalized address, do not block
-- an identity across the current and pending roles of
-- different rows, and release nothing when an account closes:
-- the identity registry, its cross-role arbitration and its
-- release on closure belong to later slices. The state matrix
-- is two-way: idle carries no pending axis; the pending
-- safety wait carries change, target, effective instant,
-- safety wait seconds and initiation method, the target
-- differs from the current identity, the wait is at least
-- 259200 seconds with no invented ceiling, the effective
-- instant is exactly the last event instant plus the wait in
-- epoch seconds, a vault password initiation carries its
-- device, a recovery key initiation may or may not, and no
-- biometric initiation exists. The last-operation matrix is
-- all-or-none across its ten axes, two-way by kind: no
-- operation at genesis; apply carries device and a vault
-- password or biometric method with no change or channel;
-- initiate carries the change and the pending method and
-- device shape with no channel; cancel carries the change
-- and channel with no method, a device exactly on the trusted
-- device channel and none on the old email one-time-code
-- channel; complete carries the change alone. The recorded
-- floor carries the exact generation floor and state of the
-- domain rehydrate for each shape. Device and identity axes
-- are opaque uuid values with no foreign key: no table in
-- this schema owns them.
-- ---------------------------------------------------------------------
CREATE TABLE app.account_email_changes (
    account_id uuid NOT NULL,
    current_identity_id uuid NOT NULL,
    generation bigint NOT NULL,
    created_at timestamptz NOT NULL,
    last_event_at timestamptz NOT NULL,
    state_kind text NOT NULL,
    pending_change_id uuid,
    pending_to_identity_id uuid,
    pending_effective_at timestamptz,
    pending_safety_wait_secs bigint,
    pending_initiated_by_device_id uuid,
    pending_initiation_method text,
    last_operation_id uuid,
    last_operation_kind text,
    last_operation_outcome text,
    last_operation_recorded_at timestamptz,
    last_operation_device_id uuid,
    last_operation_method text,
    last_operation_change_id uuid,
    last_operation_cancellation_channel text,
    last_operation_from_identity_id uuid,
    last_operation_to_identity_id uuid,
    CONSTRAINT pk_account_email_changes
        PRIMARY KEY (account_id),
    CONSTRAINT fk_account_email_changes_account
        FOREIGN KEY (account_id)
        REFERENCES app.accounts (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT uq_account_email_changes_current
        UNIQUE (current_identity_id),
    CONSTRAINT ck_account_email_changes_ids_not_nil CHECK (
        account_id
            <> '00000000-0000-0000-0000-000000000000'::uuid
        AND current_identity_id
            <> '00000000-0000-0000-0000-000000000000'::uuid
        AND pending_change_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND pending_to_identity_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND pending_initiated_by_device_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND last_operation_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND last_operation_device_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND last_operation_change_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND last_operation_from_identity_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND last_operation_to_identity_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
    ),
    CONSTRAINT ck_account_email_changes_generation CHECK (
        generation BETWEEN 1 AND 1000000000
    ),
    CONSTRAINT ck_account_email_changes_state_kind CHECK (
        state_kind IN ('idle', 'pending_safety_wait')
    ),
    -- The closed initiation method set of the domain: the
    -- vault password or the recovery key, never biometrics on
    -- the without-old-email-access variant. The state matrix
    -- below confines a non-null method to the pending state.
    CONSTRAINT ck_account_email_changes_pending_method CHECK (
        pending_initiation_method IS NULL
        OR pending_initiation_method IN (
            'vault_password', 'recovery_key'
        )
    ),
    CONSTRAINT ck_account_email_changes_operation_kind CHECK (
        last_operation_kind IS NULL
        OR last_operation_kind IN (
            'apply_with_old_email_access',
            'initiate_without_old_email_access',
            'cancel_pending', 'complete_pending'
        )
    ),
    CONSTRAINT ck_account_email_changes_operation_outcome
        CHECK (
        last_operation_outcome IS NULL
        OR last_operation_outcome IN (
            'applied', 'pending_initiated',
            'pending_cancelled', 'pending_completed'
        )
    ),
    CONSTRAINT ck_account_email_changes_operation_method
        CHECK (
        last_operation_method IS NULL
        OR last_operation_method IN (
            'vault_password', 'biometric_current_set',
            'recovery_key'
        )
    ),
    CONSTRAINT ck_account_email_changes_cancellation_channel
        CHECK (
        last_operation_cancellation_channel IS NULL
        OR last_operation_cancellation_channel IN (
            'old_email_otp', 'trusted_device'
        )
    ),
    CONSTRAINT ck_account_email_changes_whole_seconds CHECK (
        EXTRACT(EPOCH FROM created_at)
            = FLOOR(EXTRACT(EPOCH FROM created_at))
        AND EXTRACT(EPOCH FROM last_event_at)
            = FLOOR(EXTRACT(EPOCH FROM last_event_at))
        AND (pending_effective_at IS NULL
            OR EXTRACT(EPOCH FROM pending_effective_at)
                = FLOOR(EXTRACT(EPOCH FROM
                    pending_effective_at)))
        AND (last_operation_recorded_at IS NULL
            OR EXTRACT(EPOCH FROM last_operation_recorded_at)
                = FLOOR(EXTRACT(EPOCH FROM
                    last_operation_recorded_at)))
    ),
    CONSTRAINT ck_account_email_changes_instant_order CHECK (
        created_at <= last_event_at
        AND (last_operation_recorded_at IS NULL
            OR (last_operation_recorded_at = last_event_at
                AND last_operation_recorded_at >= created_at))
    ),
    -- The state matrix, two-way, mirroring domain rehydrate.
    -- The effective instant is the initiated instant plus the
    -- safety wait, checked as an exact epoch difference, never
    -- by adding an interval.
    CONSTRAINT ck_account_email_changes_state_matrix CHECK (
        (
            state_kind = 'idle'
            AND num_nonnulls(
                pending_change_id, pending_to_identity_id,
                pending_effective_at,
                pending_safety_wait_secs,
                pending_initiated_by_device_id,
                pending_initiation_method
            ) = 0
        )
        OR (
            state_kind = 'pending_safety_wait'
            AND num_nonnulls(
                pending_change_id, pending_to_identity_id,
                pending_effective_at,
                pending_safety_wait_secs,
                pending_initiation_method
            ) = 5
            AND pending_to_identity_id <> current_identity_id
            AND pending_safety_wait_secs >= 259200
            AND EXTRACT(EPOCH FROM pending_effective_at)
                - EXTRACT(EPOCH FROM last_event_at)
                = pending_safety_wait_secs
            AND (
                (
                    pending_initiation_method
                        = 'vault_password'
                    AND num_nonnulls(
                        pending_initiated_by_device_id
                    ) = 1
                )
                OR pending_initiation_method = 'recovery_key'
            )
        )
    ),
    -- The last-operation matrix, all-or-none across the ten
    -- axes and two-way by kind. The from and to identities are
    -- present exactly when an operation is recorded and always
    -- differ.
    CONSTRAINT ck_account_email_changes_operation_matrix
        CHECK (
        (
            num_nonnulls(
                last_operation_id, last_operation_kind,
                last_operation_outcome,
                last_operation_recorded_at,
                last_operation_device_id,
                last_operation_method,
                last_operation_change_id,
                last_operation_cancellation_channel,
                last_operation_from_identity_id,
                last_operation_to_identity_id
            ) = 0
        )
        OR (
            last_operation_kind
                = 'apply_with_old_email_access'
            AND num_nonnulls(
                last_operation_id, last_operation_kind,
                last_operation_outcome,
                last_operation_recorded_at,
                last_operation_device_id,
                last_operation_method,
                last_operation_from_identity_id,
                last_operation_to_identity_id
            ) = 8
            AND num_nonnulls(
                last_operation_change_id,
                last_operation_cancellation_channel
            ) = 0
            AND last_operation_method IN (
                'vault_password', 'biometric_current_set'
            )
            AND last_operation_from_identity_id
                <> last_operation_to_identity_id
        )
        OR (
            last_operation_kind
                = 'initiate_without_old_email_access'
            AND num_nonnulls(
                last_operation_id, last_operation_kind,
                last_operation_outcome,
                last_operation_recorded_at,
                last_operation_method,
                last_operation_change_id,
                last_operation_from_identity_id,
                last_operation_to_identity_id
            ) = 8
            AND last_operation_cancellation_channel IS NULL
            AND (
                (
                    last_operation_method = 'vault_password'
                    AND num_nonnulls(
                        last_operation_device_id
                    ) = 1
                )
                OR last_operation_method = 'recovery_key'
            )
            AND last_operation_from_identity_id
                <> last_operation_to_identity_id
        )
        OR (
            last_operation_kind = 'cancel_pending'
            AND num_nonnulls(
                last_operation_id, last_operation_kind,
                last_operation_outcome,
                last_operation_recorded_at,
                last_operation_change_id,
                last_operation_cancellation_channel,
                last_operation_from_identity_id,
                last_operation_to_identity_id
            ) = 8
            AND last_operation_method IS NULL
            AND (
                (
                    last_operation_cancellation_channel
                        = 'old_email_otp'
                    AND last_operation_device_id IS NULL
                )
                OR (
                    last_operation_cancellation_channel
                        = 'trusted_device'
                    AND num_nonnulls(
                        last_operation_device_id
                    ) = 1
                )
            )
            AND last_operation_from_identity_id
                <> last_operation_to_identity_id
        )
        OR (
            last_operation_kind = 'complete_pending'
            AND num_nonnulls(
                last_operation_id, last_operation_kind,
                last_operation_outcome,
                last_operation_recorded_at,
                last_operation_change_id,
                last_operation_from_identity_id,
                last_operation_to_identity_id
            ) = 7
            AND num_nonnulls(
                last_operation_device_id,
                last_operation_method,
                last_operation_cancellation_channel
            ) = 0
            AND last_operation_from_identity_id
                <> last_operation_to_identity_id
        )
    ),
    -- Kind and outcome match one to one, both null exactly at
    -- genesis.
    CONSTRAINT ck_account_email_changes_kind_outcome CHECK (
        (
            last_operation_kind IS NULL
            AND last_operation_outcome IS NULL
        )
        OR (
            last_operation_kind
                = 'apply_with_old_email_access'
            AND last_operation_outcome = 'applied'
        )
        OR (
            last_operation_kind
                = 'initiate_without_old_email_access'
            AND last_operation_outcome = 'pending_initiated'
        )
        OR (
            last_operation_kind = 'cancel_pending'
            AND last_operation_outcome = 'pending_cancelled'
        )
        OR (
            last_operation_kind = 'complete_pending'
            AND last_operation_outcome = 'pending_completed'
        )
    ),
    -- Feasibility and the generation floor of each shape, exact
    -- as domain rehydrate: no operation only at genesis idle
    -- generation 1 with the event instant equal to the created
    -- instant; apply idle at 2 with the to identity current;
    -- initiate pending at 2 with the from identity current and
    -- the pending axes exact against the fingerprint axes;
    -- cancel idle at 3 with the from identity current;
    -- complete idle at 3 recorded after the created instant
    -- with the to identity current. An idle row whose last
    -- operation initiated a wait, and a pending row whose last
    -- operation is anything else, match no branch.
    CONSTRAINT ck_account_email_changes_recorded_floor CHECK (
        (
            last_operation_id IS NULL
            AND state_kind = 'idle'
            AND generation = 1
            AND last_event_at = created_at
        )
        OR (
            last_operation_kind
                = 'apply_with_old_email_access'
            AND state_kind = 'idle'
            AND generation >= 2
            AND last_operation_to_identity_id
                = current_identity_id
        )
        OR (
            last_operation_kind
                = 'initiate_without_old_email_access'
            AND state_kind = 'pending_safety_wait'
            AND generation >= 2
            AND last_operation_from_identity_id
                = current_identity_id
            AND pending_change_id = last_operation_change_id
            AND pending_to_identity_id
                = last_operation_to_identity_id
            AND pending_initiation_method
                = last_operation_method
            AND pending_initiated_by_device_id
                IS NOT DISTINCT FROM
                    last_operation_device_id
        )
        OR (
            last_operation_kind = 'cancel_pending'
            AND state_kind = 'idle'
            AND generation >= 3
            AND last_operation_from_identity_id
                = current_identity_id
        )
        OR (
            last_operation_kind = 'complete_pending'
            AND state_kind = 'idle'
            AND generation >= 3
            AND last_operation_recorded_at > created_at
            AND last_operation_to_identity_id
                = current_identity_id
        )
    )
);

-- At most one pending safety wait reserves a given target
-- identity identifier. The reservation releases when the wait
-- cancels or completes and the row returns to idle.
CREATE UNIQUE INDEX uq_account_email_changes_pending_to
    ON app.account_email_changes (pending_to_identity_id)
    WHERE state_kind = 'pending_safety_wait';

-- The pending completion scan in effective instant order.
CREATE INDEX ix_account_email_changes_pending_effective
    ON app.account_email_changes (pending_effective_at)
    WHERE state_kind = 'pending_safety_wait';

-- ---------------------------------------------------------------------
-- Guards. Every guard rejection is the one generic
-- app.guard_fail of slice 0001: no detail, no identifier, no
-- distinction between a stale generation, a forbidden
-- transition and a missing ledger entry. Unique, foreign-key
-- and CHECK violations are distinct PostgreSQL errors, not
-- that generic guard error: the caller maps them to a generic
-- outward code and redacts constraint names, SQLSTATE, detail
-- and identifiers from API responses and logs.
-- Supplied instants are bounded against the database clock at
-- exactly two points: the event instant at genesis and the
-- event instant of every update, each no more than 60 seconds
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
-- layer 5 the email change rows come first (several accounts
-- in ascending account_id order), then the cloud connection
-- rows in ascending identifier order, the space row,
-- membership row, configuration row, invite row, upload row
-- and item deletion row; audit entries, outbox entries and
-- operation-ledger entries are written only after layer 5,
-- never locking a ledger head for the first time at that
-- step. The email change rows head layer 5 because the
-- pending-change restriction gates later layer 5 work of the
-- same bundle (adding a device, creating or reconnecting a
-- cloud connection) and because a completion or cancellation
-- decides the current identity that the rest of the bundle
-- reads: a bundle that locked a cloud connection or a space
-- first and the email change row second would invert against
-- an email change bundle locking its row first and its spaces
-- second, and the two would deadlock; several accounts in one
-- bundle take ascending account_id order for the same reason.
-- The guards rely on that order only for their own row; they
-- lock nothing else on the caller's behalf and read no live
-- fence beyond the genesis accounts created instant. Several
-- transitions in one transaction repeat the CAS step in
-- effect order. The primary key, the current identity unique
-- and the partial pending target unique are final under
-- concurrency; no upsert anywhere, and a unique conflict is a
-- distinct PostgreSQL error, not the generic guard error: the
-- caller rolls back, maps it to a generic outward code with
-- constraint detail redacted, and reclassifies in a fresh
-- transaction.
-- ---------------------------------------------------------------------
CREATE FUNCTION app.guard_account_email_changes()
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
        -- Genesis row only: generation 1, idle with every
        -- pending axis null, no last operation on any of its
        -- ten axes, the created and event instants equal and
        -- the event instant inside the database clock window,
        -- and the created instant exactly the accounts row
        -- created instant, read under a share lock so the
        -- account genesis bundle is the one transaction that
        -- can write this row. A late genesis cannot be
        -- backdated or freshly dated into existence; a later
        -- backfill slice must replace this guard explicitly,
        -- never bypass it ad hoc. This guard alone does not
        -- prove the account creation authority, the first
        -- identity reservation or the rest of the bundle:
        -- those are the caller's transaction, and genesis
        -- demands no operation ledger entry.
        SELECT created_at INTO account_created_at
        FROM app.accounts
        WHERE account_id = NEW.account_id
        FOR SHARE;
        IF NEW.generation <> 1
            OR NEW.state_kind <> 'idle'
            OR num_nonnulls(
                NEW.pending_change_id,
                NEW.pending_to_identity_id,
                NEW.pending_effective_at,
                NEW.pending_safety_wait_secs,
                NEW.pending_initiated_by_device_id,
                NEW.pending_initiation_method
            ) <> 0
            OR num_nonnulls(
                NEW.last_operation_id,
                NEW.last_operation_kind,
                NEW.last_operation_outcome,
                NEW.last_operation_recorded_at,
                NEW.last_operation_device_id,
                NEW.last_operation_method,
                NEW.last_operation_change_id,
                NEW.last_operation_cancellation_channel,
                NEW.last_operation_from_identity_id,
                NEW.last_operation_to_identity_id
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
        -- advances exactly one step, the operation identifier
        -- is fresh against the recorded one (null-safe, so a
        -- genesis row still demands a recorded operation), and
        -- the account and created instant are immutable, so a
        -- no-write exact retry never reaches this update and a
        -- replayed write fails on the generation alone. The
        -- event instant never moves backwards and stays inside
        -- the database clock window; keeping the same instant
        -- as the previous event is allowed on every
        -- transition, as in the domain monotonic clock.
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
        -- Exactly one of four closed transitions. Apply leaves
        -- idle for idle with the current identity becoming the
        -- recorded to identity from the old current identity.
        -- Initiate leaves idle for the pending safety wait with
        -- the current identity unchanged as the recorded from
        -- identity and the pending axes exact against the
        -- fingerprint axes. Cancel leaves the pending wait for
        -- idle with the current identity unchanged, the
        -- recorded to identity and change identifier exactly
        -- the pending ones, and no deadline condition: a
        -- cancel at or after the effective instant is allowed
        -- while the wait is still pending. Complete leaves
        -- the pending wait for idle with the current identity
        -- becoming the pending target, the recorded from
        -- identity the old current identity and the change
        -- identifier exactly the pending one, only at or after
        -- the pending effective instant. Applying or initiating
        -- from a pending row, and cancelling or completing an
        -- idle row, match no branch.
        IF NOT (
            (
                OLD.state_kind = 'idle'
                AND NEW.state_kind = 'idle'
                AND NEW.last_operation_kind
                    = 'apply_with_old_email_access'
                AND NEW.current_identity_id
                    = NEW.last_operation_to_identity_id
                AND NEW.last_operation_from_identity_id
                    = OLD.current_identity_id
                AND num_nonnulls(
                    NEW.pending_change_id,
                    NEW.pending_to_identity_id,
                    NEW.pending_effective_at,
                    NEW.pending_safety_wait_secs,
                    NEW.pending_initiated_by_device_id,
                    NEW.pending_initiation_method
                ) = 0
            )
            OR (
                OLD.state_kind = 'idle'
                AND NEW.state_kind = 'pending_safety_wait'
                AND NEW.last_operation_kind
                    = 'initiate_without_old_email_access'
                AND NEW.current_identity_id
                    = OLD.current_identity_id
                AND NEW.current_identity_id
                    = NEW.last_operation_from_identity_id
                AND NEW.pending_change_id
                    = NEW.last_operation_change_id
                AND NEW.pending_to_identity_id
                    = NEW.last_operation_to_identity_id
                AND NEW.pending_initiation_method
                    = NEW.last_operation_method
                AND NEW.pending_initiated_by_device_id
                    IS NOT DISTINCT FROM
                        NEW.last_operation_device_id
            )
            OR (
                OLD.state_kind = 'pending_safety_wait'
                AND NEW.state_kind = 'idle'
                AND NEW.last_operation_kind = 'cancel_pending'
                AND NEW.current_identity_id
                    = OLD.current_identity_id
                AND NEW.current_identity_id
                    = NEW.last_operation_from_identity_id
                AND NEW.last_operation_to_identity_id
                    = OLD.pending_to_identity_id
                AND NEW.last_operation_change_id
                    = OLD.pending_change_id
                AND num_nonnulls(
                    NEW.pending_change_id,
                    NEW.pending_to_identity_id,
                    NEW.pending_effective_at,
                    NEW.pending_safety_wait_secs,
                    NEW.pending_initiated_by_device_id,
                    NEW.pending_initiation_method
                ) = 0
            )
            OR (
                OLD.state_kind = 'pending_safety_wait'
                AND NEW.state_kind = 'idle'
                AND NEW.last_operation_kind
                    = 'complete_pending'
                AND NEW.current_identity_id
                    = OLD.pending_to_identity_id
                AND NEW.current_identity_id
                    = NEW.last_operation_to_identity_id
                AND NEW.last_operation_from_identity_id
                    = OLD.current_identity_id
                AND NEW.last_operation_change_id
                    = OLD.pending_change_id
                AND num_nonnulls(
                    NEW.pending_change_id,
                    NEW.pending_to_identity_id,
                    NEW.pending_effective_at,
                    NEW.pending_safety_wait_secs,
                    NEW.pending_initiated_by_device_id,
                    NEW.pending_initiation_method
                ) = 0
                AND NEW.last_event_at
                    >= OLD.pending_effective_at
            )
        ) THEN
            PERFORM app.guard_fail();
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_account_email_changes_guard
    BEFORE INSERT OR UPDATE OR DELETE
    ON app.account_email_changes
    FOR EACH ROW
    EXECUTE FUNCTION app.guard_account_email_changes();

-- The deferred commit validator runs at commit, after the
-- whole bundle, so the ledger entry may be written in bundle
-- order around this row. Per queued snapshot that carries a
-- last operation, it re-requires the account operation ledger
-- entry of that operation under the account, so an
-- intermediate operation dropped from the ledger cannot commit
-- behind a later one; a genesis snapshot carries no operation
-- and is skipped. The entry fingerprint, family, kind,
-- outcome, resulting generation and recorded instant are not
-- compared: slice 0001 closes none of those text axes for
-- this family, only their pattern, so no string taxonomy is
-- invented and permanent deduplication stays the caller ledger
-- protocol. The caller must never force this constraint
-- trigger immediate (SET CONSTRAINTS) and then mutate the
-- ledger entries in the same transaction: the entry is judged
-- when the trigger runs, and a later mutation in that
-- transaction is re-judged only at the next email change
-- write. This validator alone is not the whole of domain
-- rehydrate: the transition history is ensured by the guard
-- at write time and is not rescanned here, so validator plus
-- guard plus the CHECK matrices together mirror the committed
-- state. The trigger sits on the email change table only, so
-- an account with no email change row is invisible here: the
-- genesis row in the account creation bundle is the caller's
-- obligation, but a bundle that wrote this row with a
-- recorded operation and without its ledger entry cannot
-- commit.
CREATE FUNCTION app.validate_account_email_change()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
BEGIN
    IF NEW.last_operation_id IS NOT NULL
        AND (NOT EXISTS (
            SELECT 1
            FROM app.account_operation_ledger_entries
            WHERE account_id = NEW.account_id
                AND operation_id = NEW.last_operation_id
        ))
    THEN
        PERFORM app.guard_fail();
    END IF;
    RETURN NULL;
END;
$$;

CREATE CONSTRAINT TRIGGER trg_account_email_changes_valid
    AFTER INSERT OR UPDATE ON app.account_email_changes
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION app.validate_account_email_change();

COMMIT;
