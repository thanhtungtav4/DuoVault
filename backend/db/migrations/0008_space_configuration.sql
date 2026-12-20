-- DuetVault space configuration schema, slice 0008.
-- DRAFT / NHAP: NOT APPLIED, NOT PARSER-VERIFIED.
-- Chua ap dung vao bat ky co so du lieu nao, chua duoc kiem chung
-- bang trinh phan tich cu phap cua PostgreSQL 17, va khong phai
-- bang chung cho bat ky cong kiem soat nao (khong tick gate, khong
-- phai bang chung G0/G1).
-- Target dialect: PostgreSQL 17, plain SQL only. Applies only
-- after slice 0001 (schema app, accounts, spaces,
-- space_operation_ledger_entries and app.guard_fail must exist)
-- and slice 0007 (space_memberships, read for the current member
-- join instant in the expiry gates). No ALTER: this slice only
-- adds its one table, guard functions and triggers; the only
-- unique is the primary key, no secondary index.
-- No roles, no grants, no migration runner, no dependencies here:
-- those belong to a later slice with a real database.
-- Identifiers are application-generated uuid values supplied
-- explicitly by the caller; every value is supplied, none implied.
-- All instants are timestamptz at whole seconds. Closed value
-- sets are text plus CHECK constraints. This slice stores the
-- current configuration axes of one space and the flattened last
-- configuration operation only: member permissions, access mode,
-- optional expiry, watermark, member cache and unknown-device
-- policy, never user-facing content and never credential or
-- vault material. The delete mode lives on the lifecycle, the
-- current policy version lives on the spaces row, and neither is
-- duplicated here; there is no updated_at (last_event_at is that
-- axis and also the recorded instant of the last operation), no
-- changed-fields axis and no evidence axis. The proposed
-- configuration of the last operation is not stored either: both
-- outcomes end at the stored axes, so it is derived, and its
-- recorded instant is last_event_at.
-- State guards (end of file) enforce, in the database itself:
-- SC-B1 genesis insert only (generation 1, no last operation,
-- created and last event instants equal to the space creation
-- instant, owner matching the space row under a share lock,
-- inside the database clock window); SC-B2 CAS update exactly
-- one generation step in exactly one of two transitions -- a
-- configuration change (owner and creation instant immutable,
-- fresh operation identifier, event instant never moving
-- backwards inside the clock window, actor the current owner,
-- applied exactly when the axes differ and no_change exactly
-- when they are the same, resulting policy version monotone,
-- strictly rising on applied, and pinned to the live spaces
-- policy version read under the share lock: equal on no_change,
-- equal or one past it on applied, so the bundle advance may
-- land before or after this row) or a pure ownership transfer
-- (only the owner axis moves, following the spaces row, axes,
-- last operation and event instant exact) -- space identity
-- immutable, every other update and DELETE blocked; SC-B3 the
-- fail-closed expiry gates of the domain (the membership row
-- read under a share lock after the spaces row, in protocol
-- order; a computable proposed
-- deadline must lie after the new event instant, the expiry
-- triple cannot change once the current deadline has arrived,
-- and beside a joined member the counting start cannot change
-- and a newly added expiry counts only from join, all computed
-- overflow-safe on numeric epochs); SC-B4 the write protocol
-- and lock order the guards rely on (ledger heads of layers 1,
-- 2, 4, 4b, 4c and 4d locked before the layer 5 source
-- aggregates -- space row first, membership row second,
-- configuration row third, invite row fourth -- the cache
-- directive ledger head of layer 4 among the heads locked
-- first, and audit, outbox and operation-ledger entries written
-- only after layer 5, one transaction per bundle, exact retry
-- writes nothing; see design note); SC-B5 the deferred commit
-- validator (owner matching the spaces row, resulting policy
-- version not past the live spaces policy version, generation
-- floor per shape, and a space operation ledger entry present
-- for the last operation of every queued snapshot, not only
-- the final row, so an intermediate operation dropped from the
-- ledger cannot commit behind a later one; its fingerprint
-- not compared and the actor never compared with the current
-- owner); SC-B6 slice
-- conventions (uuid, clock window at genesis and at every
-- recorded configuration change, generic guard errors, no
-- defaults, no secret or identity columns, checked statically
-- by inventory, hash and marker).
-- Lifecycle phase gating, authorization and reauthentication
-- evidence, account and device state, the policy-version
-- advance and every effect of a change are the caller's side;
-- see design note.

BEGIN;

-- ---------------------------------------------------------------------
-- space_configurations: one row per space, flattening the domain
-- SpaceConfigurationRecord. The row holds the owner account (a
-- composite foreign key to the spaces row, deferred so an
-- ownership-transfer bundle may move the spaces owner and this
-- owner in either statement order inside one transaction; the
-- guard still requires the spaces row first), the CAS generation
-- starting at 1 for the genesis, the creation and last event
-- instants, the four member permission axes, the closed access
-- mode (free, the three co-online requirements, time-limited),
-- the optional expiry triple (duration, counting start, expiry
-- behaviour, all-or-none; a time-limited space always carries
-- it), the watermark and member-cache axes, the closed
-- unknown-device policy, and the last operation flattened into
-- identifier, actor account, opaque device identifier with no
-- foreign key (the device registry belongs to another slice and
-- a foreign key would not prove the device primary or active),
-- closed outcome and resulting policy version. The duration
-- ceiling is a draft bound, not ratified; see design note.
-- ---------------------------------------------------------------------
CREATE TABLE app.space_configurations (
    space_id uuid NOT NULL,
    owner_account_id uuid NOT NULL,
    generation bigint NOT NULL,
    created_at timestamptz NOT NULL,
    last_event_at timestamptz NOT NULL,
    member_can_view boolean NOT NULL,
    member_can_add boolean NOT NULL,
    member_can_delete_own_items boolean NOT NULL,
    member_can_delete_space boolean NOT NULL,
    access_mode text NOT NULL,
    expiry_duration_secs bigint,
    expiry_start text,
    expiry_behavior text,
    watermark_enabled boolean NOT NULL,
    cache_enabled boolean NOT NULL,
    unknown_device_policy text NOT NULL,
    last_operation_id uuid,
    last_operation_actor_account_id uuid,
    last_operation_device_id uuid,
    last_operation_outcome text,
    last_operation_resulting_policy_version bigint,
    CONSTRAINT pk_space_configurations
        PRIMARY KEY (space_id),
    CONSTRAINT fk_space_configurations_space
        FOREIGN KEY (space_id)
        REFERENCES app.spaces (space_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_space_configurations_owner
        FOREIGN KEY (space_id, owner_account_id)
        REFERENCES app.spaces (space_id, owner_account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION
        DEFERRABLE INITIALLY DEFERRED,
    CONSTRAINT fk_space_configurations_last_operation_actor
        FOREIGN KEY (last_operation_actor_account_id)
        REFERENCES app.accounts (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT ck_space_configurations_ids_not_nil CHECK (
        space_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND owner_account_id
            <> '00000000-0000-0000-0000-000000000000'::uuid
        AND last_operation_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND last_operation_actor_account_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND last_operation_device_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
    ),
    CONSTRAINT ck_space_configurations_generation
        CHECK (generation BETWEEN 1 AND 1000000000),
    CONSTRAINT ck_space_configurations_whole_seconds CHECK (
        EXTRACT(EPOCH FROM created_at)
            = FLOOR(EXTRACT(EPOCH FROM created_at))
        AND EXTRACT(EPOCH FROM last_event_at)
            = FLOOR(EXTRACT(EPOCH FROM last_event_at))
    ),
    CONSTRAINT ck_space_configurations_instants
        CHECK (created_at <= last_event_at),
    CONSTRAINT ck_space_configurations_access_mode CHECK (
        access_mode IN (
            'free', 'co_online_both_apps_online',
            'co_online_both_in_space',
            'co_online_owner_approved_session', 'time_limited'
        )
    ),
    -- The expiry triple is all-or-none, and a time-limited
    -- space always carries it; an expiry beside any other
    -- access mode stays lawful, as in the domain.
    CONSTRAINT ck_space_configurations_expiry_matrix CHECK (
        num_nonnulls(
            expiry_duration_secs, expiry_start, expiry_behavior
        ) IN (0, 3)
        AND (
            access_mode <> 'time_limited'
            OR num_nonnulls(
                expiry_duration_secs, expiry_start,
                expiry_behavior
            ) = 3
        )
    ),
    CONSTRAINT ck_space_configurations_expiry_duration CHECK (
        expiry_duration_secs IS NULL
        OR expiry_duration_secs BETWEEN 1 AND 315360000
    ),
    CONSTRAINT ck_space_configurations_expiry_start CHECK (
        expiry_start IS NULL
        OR expiry_start IN ('from_join', 'from_creation')
    ),
    CONSTRAINT ck_space_configurations_expiry_behavior CHECK (
        expiry_behavior IS NULL
        OR expiry_behavior IN ('cease_access', 'delete_space')
    ),
    CONSTRAINT ck_space_configurations_unknown_device CHECK (
        unknown_device_policy IN ('block', 'warn_and_allow')
    ),
    -- The last operation is all-or-none: genesis and a row that
    -- has only moved through ownership transfers carry none of
    -- it, every recorded change carries all of it.
    CONSTRAINT ck_space_configurations_operation_matrix CHECK (
        num_nonnulls(
            last_operation_id,
            last_operation_actor_account_id,
            last_operation_device_id,
            last_operation_outcome,
            last_operation_resulting_policy_version
        ) IN (0, 5)
    ),
    CONSTRAINT ck_space_configurations_operation_outcome CHECK (
        last_operation_outcome IS NULL
        OR last_operation_outcome IN ('applied', 'no_change')
    ),
    -- The resulting policy version stays in the generation
    -- domain, and an applied change advanced it from at least
    -- 1, so it is at least 2; a no_change records the live
    -- version, at least 1. This is the recorded outcome of the
    -- last operation, never the current policy version, which
    -- the spaces row owns.
    CONSTRAINT ck_space_configurations_resulting_policy CHECK (
        last_operation_resulting_policy_version IS NULL
        OR (
            last_operation_resulting_policy_version
                BETWEEN 1 AND 1000000000
            AND (
                last_operation_outcome = 'no_change'
                OR last_operation_resulting_policy_version >= 2
            )
        )
    ),
    -- The generation floor per shape: with no recorded
    -- operation the event instant is still the creation
    -- instant, however many pure ownership transfers raised
    -- the generation; with a recorded operation at least one
    -- change write happened, so the generation is at least 2.
    CONSTRAINT ck_space_configurations_shape CHECK (
        (
            last_operation_id IS NULL
            AND last_event_at = created_at
        )
        OR (
            last_operation_id IS NOT NULL
            AND generation >= 2
        )
    )
);

-- ---------------------------------------------------------------------
-- Guards. Every guard rejection is the one generic
-- app.guard_fail of slice 0001: no detail, no identifier, no
-- distinction between a missing space, a wrong tuple and a
-- forbidden transition. Unique, foreign-key and CHECK
-- violations are distinct PostgreSQL errors, not that generic
-- guard error: the caller maps them to a generic outward code
-- and redacts constraint names, SQLSTATE, detail and
-- identifiers from API responses and logs.
-- Supplied instants are bounded against the database clock at
-- exactly two points: the genesis instant and every recorded
-- configuration change instant, each no more than 60 seconds
-- ahead of, or 300 seconds behind, the database clock, so a
-- caller cannot future-date or backdate a change; the database
-- clock is the time truth. A pure ownership transfer records
-- no new instant and is not clock-bounded. A transaction that
-- waits longer than that window must fail and retry with a
-- fresh instant; the no-write exact-retry outcome never writes,
-- so it is unaffected.
-- Write protocol inside one bundle transaction: ledger heads
-- and entries are distinct steps. The heads of layers 1
-- (account operation), 2 (space operation), 4 (device and
-- directive, including the member cache directive ledger a
-- cache-off change writes), 4b (account audit), 4c (space
-- audit) and 4d (quota) that the bundle touches are locked and
-- written in layer order before the layer 5 source aggregates;
-- within layer 5 the space row comes first (lifecycle
-- transition, policy-version advance and any owner transfer
-- applied and share-locked), the membership row second, the
-- configuration row third, the invite row fourth (a pending
-- invite invalidated by a change with no member yet); audit
-- entries, outbox entries and operation-ledger entries are
-- written only after layer 5, never locking a ledger head for
-- the first time at that step. The guards rely on that order:
-- the configuration guard reads the live owner and policy
-- version under the share lock on the spaces row first,
-- requires a configuration change to be recorded by that
-- owner with its resulting policy version pinned to that live
-- version and a pure transfer to follow an owner already moved
-- on the spaces row, and then reads the current join instant
-- from the membership row under its own share lock, second in
-- that order, the row the caller locked before this row.
-- Several transitions in one transaction repeat the CAS step
-- in effect order. The primary key is the final arbiter under
-- concurrency; no upsert anywhere, and a unique conflict is a
-- distinct PostgreSQL error, not the generic guard error: the
-- caller rolls back, maps it to a generic outward code with
-- constraint detail redacted, and reclassifies in a fresh
-- transaction.
-- ---------------------------------------------------------------------
CREATE FUNCTION app.guard_space_configurations()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    space_owner uuid;
    space_created timestamptz;
    space_policy bigint;
    member_joined timestamptz;
    axes_changed boolean;
    expiry_changed boolean;
    old_deadline numeric;
    new_deadline numeric;
    event_epoch numeric;
BEGIN
    IF TG_OP = 'DELETE' THEN
        PERFORM app.guard_fail();
    ELSIF TG_OP = 'INSERT' THEN
        -- Genesis row only: generation 1, no recorded
        -- operation, the creation and event instants equal and
        -- inside the database clock window. Both must equal
        -- the space creation instant and the owner must match
        -- the space row, read under a share lock so a
        -- concurrent owner transfer serialises, so a late
        -- genesis for a space created outside the clock window
        -- cannot be backdated or freshly dated into existence;
        -- a later backfill slice must replace this guard
        -- explicitly, never bypass it ad hoc. The genesis
        -- bundle creates the space, its lifecycle, invite
        -- slot, membership row and this row in one transaction;
        -- this guard alone does not prove the rest of the
        -- bundle. Residual, explicit: inside that same clock
        -- window this guard cannot tell a true creation bundle
        -- from a genesis inserted after an ownership transfer
        -- (owner matching the new live owner, axes chosen then,
        -- creation instant still the space creation instant),
        -- nor from a born-expired genesis whose from_creation
        -- deadline, duration at least one second past the
        -- creation instant as the domain requires, has already
        -- passed against the database clock at insert; the
        -- domain creation check compares the deadline with the
        -- creation instant, not the insert clock, so no clock
        -- comparison is added here. The caller bundle and the
        -- lifecycle expiry path own both; see design note.
        IF NEW.generation <> 1
            OR num_nonnulls(
                NEW.last_operation_id,
                NEW.last_operation_actor_account_id,
                NEW.last_operation_device_id,
                NEW.last_operation_outcome,
                NEW.last_operation_resulting_policy_version
            ) <> 0
            OR NEW.created_at <> NEW.last_event_at
            OR NEW.created_at
                > clock_timestamp() + interval '60 seconds'
            OR NEW.created_at
                < clock_timestamp() - interval '300 seconds'
        THEN
            PERFORM app.guard_fail();
        END IF;
        SELECT owner_account_id, created_at
            INTO space_owner, space_created
            FROM app.spaces
            WHERE space_id = NEW.space_id FOR SHARE;
        IF space_owner IS NULL
            OR space_owner <> NEW.owner_account_id
            OR space_created IS DISTINCT FROM NEW.created_at
        THEN
            PERFORM app.guard_fail();
        END IF;
    ELSE
        -- CAS step common to both transitions: the space
        -- identity and the creation instant are immutable and
        -- the generation advances exactly one step, so a
        -- no-write exact retry never reaches this update and a
        -- replayed write fails on the generation alone.
        IF NEW.space_id <> OLD.space_id
            OR NEW.generation <> OLD.generation + 1
            OR NEW.created_at <> OLD.created_at
        THEN
            PERFORM app.guard_fail();
        END IF;
        SELECT owner_account_id, policy_version
            INTO space_owner, space_policy
            FROM app.spaces
            WHERE space_id = NEW.space_id FOR SHARE;
        IF space_owner IS NULL OR space_policy IS NULL THEN
            PERFORM app.guard_fail();
        END IF;
        axes_changed := NOT (
            NEW.member_can_view = OLD.member_can_view
            AND NEW.member_can_add = OLD.member_can_add
            AND NEW.member_can_delete_own_items
                = OLD.member_can_delete_own_items
            AND NEW.member_can_delete_space
                = OLD.member_can_delete_space
            AND NEW.access_mode = OLD.access_mode
            AND NEW.expiry_duration_secs
                IS NOT DISTINCT FROM OLD.expiry_duration_secs
            AND NEW.expiry_start
                IS NOT DISTINCT FROM OLD.expiry_start
            AND NEW.expiry_behavior
                IS NOT DISTINCT FROM OLD.expiry_behavior
            AND NEW.watermark_enabled = OLD.watermark_enabled
            AND NEW.cache_enabled = OLD.cache_enabled
            AND NEW.unknown_device_policy
                = OLD.unknown_device_policy
        );
        IF NEW.owner_account_id <> OLD.owner_account_id THEN
            -- Pure ownership transfer: only the owner axis
            -- moves, and it moves to the owner already recorded
            -- on the spaces row, so the bundle applies the
            -- transfer there first. The axes, the whole last
            -- operation and the event instant stay exact: a
            -- transfer is not a configuration change, records
            -- no operation and advances no instant, and the
            -- last operation may still belong to the previous
            -- owner.
            IF NEW.owner_account_id <> space_owner
                OR axes_changed
                OR NEW.last_event_at <> OLD.last_event_at
                OR NEW.last_operation_id
                    IS DISTINCT FROM OLD.last_operation_id
                OR NEW.last_operation_actor_account_id
                    IS DISTINCT FROM
                        OLD.last_operation_actor_account_id
                OR NEW.last_operation_device_id
                    IS DISTINCT FROM OLD.last_operation_device_id
                OR NEW.last_operation_outcome
                    IS DISTINCT FROM OLD.last_operation_outcome
                OR NEW.last_operation_resulting_policy_version
                    IS DISTINCT FROM
                        OLD.last_operation_resulting_policy_version
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSE
            -- Configuration change: the owner axis already
            -- matches the live owner, the event instant never
            -- moves backwards and stays inside the database
            -- clock window, an operation is always recorded
            -- with a fresh identifier against the previously
            -- recorded one, and its actor is the current owner.
            -- Applied exactly when the axes differ, no_change
            -- exactly when they are the same; the resulting
            -- policy version never moves backwards against the
            -- previously recorded outcome, rises strictly on
            -- an applied change, and is pinned to the live
            -- spaces policy version read under the share lock
            -- above: a no_change records exactly that live
            -- version, an applied change records that version
            -- (the bundle advance already landed on the spaces
            -- row, first in layer 5) or one past it (the bundle
            -- advance lands after this row, still inside the
            -- transaction), never a stale snapshot below the
            -- live version and never a jump past the one
            -- advance. Two applied changes in one transaction
            -- therefore need the advance between them. Whether
            -- the advance beside an applied change was exactly
            -- the bundle one, from exactly the snapshot, stays
            -- the caller bundle: an advance that landed before
            -- this row is indistinguishable here from a live
            -- version already raised by an earlier effect, and
            -- the deferred validator only bounds the recorded
            -- outcome against the final live version, so a
            -- further advance later in the transaction, after
            -- this row, never breaks it.
            IF NEW.owner_account_id <> space_owner
                OR NEW.last_event_at < OLD.last_event_at
                OR NEW.last_event_at
                    > clock_timestamp() + interval '60 seconds'
                OR NEW.last_event_at
                    < clock_timestamp() - interval '300 seconds'
                OR num_nonnulls(
                    NEW.last_operation_id,
                    NEW.last_operation_actor_account_id,
                    NEW.last_operation_device_id,
                    NEW.last_operation_outcome,
                    NEW.last_operation_resulting_policy_version
                ) <> 5
                OR NEW.last_operation_id
                    IS NOT DISTINCT FROM OLD.last_operation_id
                OR NEW.last_operation_actor_account_id
                    <> space_owner
                OR axes_changed
                    <> (NEW.last_operation_outcome = 'applied')
                OR (
                    NEW.last_operation_outcome = 'no_change'
                    AND NEW.last_operation_resulting_policy_version
                        <> space_policy
                )
                OR (
                    NEW.last_operation_outcome = 'applied'
                    AND NEW.last_operation_resulting_policy_version
                        NOT IN (space_policy, space_policy + 1)
                )
                OR (
                    OLD.last_operation_resulting_policy_version
                        IS NOT NULL
                    AND (
                        NEW.last_operation_resulting_policy_version
                            < OLD.last_operation_resulting_policy_version
                        OR (
                            NEW.last_operation_outcome = 'applied'
                            AND NEW.last_operation_resulting_policy_version
                                <= OLD.last_operation_resulting_policy_version
                        )
                    )
                )
            THEN
                PERFORM app.guard_fail();
            END IF;
            -- Expiry gates, fail-closed, mirroring the domain.
            -- The current join instant comes from the
            -- membership row of slice 0007, read under a share
            -- lock after the spaces share lock above, spaces
            -- first and membership second in protocol order,
            -- the row the write protocol locks before this row,
            -- so a concurrent join or departure cannot move the
            -- join instant under the gates; a space with no
            -- membership row cannot change configuration here.
            -- Deadlines are numeric epochs, base plus duration,
            -- never interval arithmetic on timestamptz, so no
            -- addition can overflow the instant domain; a
            -- from_join expiry with nobody joined has no
            -- computable deadline yet, which is not the same
            -- as no expiry. The event instant stands in for the
            -- domain now, bounded by the clock window above.
            SELECT current_joined_at INTO member_joined
                FROM app.space_memberships
                WHERE space_id = NEW.space_id FOR SHARE;
            IF NOT FOUND THEN
                PERFORM app.guard_fail();
            END IF;
            old_deadline := CASE OLD.expiry_start
                WHEN 'from_creation' THEN
                    EXTRACT(EPOCH FROM OLD.created_at)
                        + OLD.expiry_duration_secs
                WHEN 'from_join' THEN
                    EXTRACT(EPOCH FROM member_joined)
                        + OLD.expiry_duration_secs
            END;
            new_deadline := CASE NEW.expiry_start
                WHEN 'from_creation' THEN
                    EXTRACT(EPOCH FROM NEW.created_at)
                        + NEW.expiry_duration_secs
                WHEN 'from_join' THEN
                    EXTRACT(EPOCH FROM member_joined)
                        + NEW.expiry_duration_secs
            END;
            event_epoch := EXTRACT(EPOCH FROM NEW.last_event_at);
            expiry_changed :=
                NEW.expiry_duration_secs
                    IS DISTINCT FROM OLD.expiry_duration_secs
                OR NEW.expiry_start
                    IS DISTINCT FROM OLD.expiry_start
                OR NEW.expiry_behavior
                    IS DISTINCT FROM OLD.expiry_behavior;
            -- A time-limited proposal whose computable deadline
            -- has arrived is refused even when the expiry
            -- itself is unchanged, including a no_change
            -- recording; changing other axes beside an arrived
            -- deadline stays lawful only outside time-limited
            -- mode with the expiry untouched.
            IF NEW.access_mode = 'time_limited'
                AND new_deadline IS NOT NULL
                AND new_deadline <= event_epoch
            THEN
                PERFORM app.guard_fail();
            END IF;
            IF expiry_changed THEN
                -- No expiry edit after the current deadline has
                -- arrived: extending, shortening, removing or
                -- re-behaving it cannot revive the space here;
                -- renewal belongs to the lifecycle. Beside a
                -- joined member the counting start cannot change
                -- in either direction, and a newly added expiry,
                -- including remove-then-add in two steps, counts
                -- only from join. A proposed computable deadline
                -- at or before the event instant is refused, so
                -- expiring on the spot never bypasses the
                -- lifecycle expiry path.
                IF (old_deadline IS NOT NULL
                        AND old_deadline <= event_epoch)
                    OR (
                        member_joined IS NOT NULL
                        AND NEW.expiry_start IS NOT NULL
                        AND (
                            (
                                OLD.expiry_start IS NOT NULL
                                AND OLD.expiry_start
                                    <> NEW.expiry_start
                            )
                            OR (
                                OLD.expiry_start IS NULL
                                AND NEW.expiry_start
                                    = 'from_creation'
                            )
                        )
                    )
                    OR (new_deadline IS NOT NULL
                        AND new_deadline <= event_epoch)
                THEN
                    PERFORM app.guard_fail();
                END IF;
            END IF;
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_space_configurations_guard
    BEFORE INSERT OR UPDATE OR DELETE ON app.space_configurations
    FOR EACH ROW EXECUTE FUNCTION app.guard_space_configurations();

-- The deferred commit validator re-reads the committed shape:
-- the owner matches the spaces row, the recorded resulting
-- policy version is not past the live spaces policy version
-- (a further advance later in the transaction only raises
-- that live version, so it cannot break this bound), and the
-- generation floor per shape holds. Beside that final shape,
-- every queued snapshot is checked for its own last
-- operation: the constraint trigger queues one invocation per
-- inserted or updated row version, and each invocation
-- requires a space operation ledger entry for exactly its
-- snapshot operation identifier, a null snapshot operation
-- (genesis, or a transfer before any change) skipped, so an
-- intermediate change whose ledger entry was dropped cannot
-- commit behind a later change, and a pure transfer snapshot
-- re-requires the entry of the operation it carries exact.
-- The owner and resulting checks stay on the final row only:
-- an intermediate snapshot may lawfully belong to the owner
-- before a transfer later in the transaction, and its
-- resulting version is bounded through the monotone guard
-- chain to the final recorded outcome. The ledger
-- fingerprint, family, kind, outcome, resulting generation
-- and recorded instant are not compared here: slice 0001
-- closes none of those text axes for this family, only their
-- pattern, so no string taxonomy is invented, a transfer
-- snapshot generation is not the generation its carried
-- operation recorded, and permanent deduplication stays the
-- caller ledger protocol. The actor is never compared with
-- the current owner: after a pure ownership transfer the last
-- operation lawfully belongs to the previous owner. It runs at
-- commit, after the whole bundle, so the policy-version
-- advance and the ledger entry may be written in bundle order
-- around this row. This validator alone is not the whole of
-- domain rehydrate: the transition history is ensured by the
-- guard at write time and is not rescanned here, so validator
-- plus guard plus the CHECK matrices together mirror the
-- committed state. The trigger sits on the configuration table
-- only, so a space with no configuration row at all, and a
-- space-row owner transfer with no configuration write, are
-- invisible here: space implies configuration and the transfer
-- bundle are the caller's transaction, not proven by this
-- slice.
CREATE FUNCTION app.validate_space_configuration()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    space_key uuid;
    c_owner uuid;
    c_generation bigint;
    c_created timestamptz;
    c_last_event timestamptz;
    c_operation_id uuid;
    c_resulting_policy bigint;
    space_owner uuid;
    space_policy bigint;
BEGIN
    space_key := NEW.space_id;
    SELECT owner_account_id, generation, created_at,
           last_event_at, last_operation_id,
           last_operation_resulting_policy_version
        INTO c_owner, c_generation, c_created, c_last_event,
             c_operation_id, c_resulting_policy
        FROM app.space_configurations
        WHERE space_id = space_key;
    SELECT owner_account_id, policy_version
        INTO space_owner, space_policy
        FROM app.spaces
        WHERE space_id = space_key;
    IF c_generation IS NULL
        OR space_owner IS NULL
        OR c_owner <> space_owner
        OR (c_operation_id IS NULL
            AND c_last_event IS DISTINCT FROM c_created)
        OR (c_operation_id IS NOT NULL
            AND (c_generation < 2
                OR c_resulting_policy IS NULL
                OR c_resulting_policy > space_policy))
        OR (NEW.last_operation_id IS NOT NULL
            AND NOT EXISTS (
                SELECT 1
                FROM app.space_operation_ledger_entries
                WHERE space_id = space_key
                    AND operation_id = NEW.last_operation_id
            ))
    THEN
        PERFORM app.guard_fail();
    END IF;
    RETURN NULL;
END;
$$;

CREATE CONSTRAINT TRIGGER trg_space_configurations_valid
    AFTER INSERT OR UPDATE ON app.space_configurations
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION app.validate_space_configuration();

COMMIT;
