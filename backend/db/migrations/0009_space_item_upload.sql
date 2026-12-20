-- DuetVault space item upload schema, slice 0009.
-- DRAFT / NHAP: NOT APPLIED, NOT PARSER-VERIFIED.
-- Chua ap dung vao bat ky co so du lieu nao, chua duoc kiem chung
-- bang trinh phan tich cu phap cua PostgreSQL 17, va khong phai
-- bang chung cho bat ky cong kiem soat nao (khong tick gate, khong
-- phai bang chung G0/G1).
-- Target dialect: PostgreSQL 17, plain SQL only. Applies only
-- after slice 0001 (schema app, accounts, spaces,
-- space_operation_ledger_entries and app.guard_fail must exist)
-- and slice 0006 (account_quota_ledger_entries, read by the
-- deferred validator for the exact reserve binding and the quota
-- state correspondence). No ALTER: this slice only adds its one
-- table, two indexes, guard functions and triggers; no foreign
-- key is deferred.
-- No roles, no grants, no migration runner, no dependencies here:
-- those belong to a later slice with a real database.
-- Identifiers are application-generated uuid values supplied
-- explicitly by the caller; every value is supplied, none implied.
-- All instants are timestamptz at whole seconds. Closed value
-- sets are text plus CHECK constraints. This slice stores one
-- upload reservation of one item into one space, flattening the
-- domain SpaceItemUploadRecord: the closed bundle axes, the quota
-- total, the reserve fence snapshot, the state machine and the
-- flattened last operation. It stores no commit parameters (the
-- verified bundle equals the declared bundle by domain rule, so
-- the summary is derived), no verification or integrity axis, no
-- reservation TTL axis (only the deadline-minus-reserve bound),
-- no updated_at (last_event_at is the state-entry instant) and
-- never user-facing content, credential or vault material, or a
-- provider object reference.
-- State guards (end of file) enforce, in the database itself:
-- UP-B1 genesis insert only (reserved, generation 0, no state or
-- last-operation axes, last event instant equal to the reserve
-- instant, inside the database clock window, owner, epoch and
-- policy version snapshot matching the live spaces row read under
-- a share lock; backfill is out of scope); UP-B2 CAS update
-- exactly one generation step in exactly one closed transition --
-- reserved to committed, reserved to cleanup_pending under any
-- of the four cleanup causes, cleanup_pending to closed keeping
-- cause, cleanup instant and last operation exact -- with every
-- reserve, bundle, fence and identity axis immutable, committed
-- and closed terminal, DELETE blocked in every state, and the
-- no-write exact retry never reaching an update; UP-B3 the live
-- fence is demanded again only on the commit transition (owner,
-- epoch and policy version still equal to the reserve snapshot
-- under the share lock), never on cancel, abort, expiry or
-- close, the event instant of every update inside the clock
-- window and the deadline relations of the state matrix; UP-B4
-- the write protocol and lock order the guards rely on (ledger
-- heads of layers 1, 2, 4, 4b, 4c and 4d locked before the
-- layer 5 source aggregates -- space row first, membership row
-- second, configuration row third, invite row fourth, upload
-- row fifth -- audit, outbox and operation-ledger entries
-- written only after layer 5, one transaction per bundle,
-- several transitions in one transaction repeating the CAS step
-- in effect order; see design note); UP-B5 the deferred commit
-- validator (a space operation ledger entry present for the
-- reserve operation and the non-null last operation of every
-- queued snapshot, the quota binding entry of slice 0006
-- matching the reserve binding axis for axis, the live fence
-- re-demanded for a committed snapshot so a fence move later
-- in the same transaction cannot publish under the old fence,
-- and the quota state correspondence judged on the final row
-- only, when the re-read generation equals the snapshot
-- generation); UP-B6
-- slice conventions (uuid, clock window at exactly two points,
-- generic guard errors, no defaults, no secret or identity
-- columns, checked statically by inventory, hash and marker).
-- Lifecycle phase gating, authorization, account and device
-- state, bundle verification, quota admission, provider capacity
-- and every effect of a transition are the caller's side; see
-- design note.

BEGIN;

-- ---------------------------------------------------------------------
-- space_item_uploads: one row per upload, flattening the domain
-- SpaceItemUploadRecord. Identity: the upload identifier is the
-- primary key, the space is a foreign key, the item identifier
-- is opaque with no foreign key (no item table exists yet and
-- the committed partial unique below is the arbiter that one
-- item is published at most once per space), and the reserve
-- operation identifier is unique per space so a reserve retry
-- collides instead of double-reserving. Actor and the owner at
-- reserve are account foreign keys; the device and the
-- destination connection are opaque uuid values with no foreign
-- key (the device registry and the cloud connection belong to
-- other slices and a foreign key would not prove the device
-- primary or active, or the destination still serving). The
-- epoch and policy version are the reserve fence snapshot, not
-- the live fence. The bundle axes are numeric byte counts in
-- the u64 domain, at least original or optimized present, their
-- sum exactly the quota total; the reservation window is
-- bounded, never stored as a TTL. Generation is exact per state
-- -- reserved 0, committed and cleanup_pending 1, closed 2 --
-- deliberately breaking the generation-from-1 convention of the
-- earlier slices, with no plus-one shift, because the domain
-- record carries exactly those values. The last operation is
-- flattened into identifier, closed kind, actor account and
-- abort cause; commit parameters are not stored (derived, see
-- header). The only secondary index is the partial deadline
-- index over reserved rows, for the expiry scan.
-- ---------------------------------------------------------------------
CREATE TABLE app.space_item_uploads (
    upload_id uuid NOT NULL,
    space_id uuid NOT NULL,
    item_id uuid NOT NULL,
    reserve_operation_id uuid NOT NULL,
    actor_account_id uuid NOT NULL,
    device_id uuid NOT NULL,
    owner_at_reserve_account_id uuid NOT NULL,
    destination_connection_id uuid NOT NULL,
    epoch bigint NOT NULL,
    policy_version bigint NOT NULL,
    bundle_original_bytes numeric,
    bundle_optimized_bytes numeric,
    bundle_preview_bytes numeric,
    quota_bytes numeric NOT NULL,
    provider_reserved boolean NOT NULL,
    reserved_at timestamptz NOT NULL,
    deadline_at timestamptz NOT NULL,
    max_evidence_window_secs bigint NOT NULL,
    state text NOT NULL,
    generation bigint NOT NULL,
    committed_at timestamptz,
    cleanup_cause text,
    cleanup_since_at timestamptz,
    closed_at timestamptz,
    last_event_at timestamptz NOT NULL,
    last_operation_id uuid,
    last_operation_kind text,
    last_operation_actor_account_id uuid,
    last_operation_abort_cause text,
    CONSTRAINT pk_space_item_uploads
        PRIMARY KEY (upload_id),
    CONSTRAINT uq_space_item_uploads_space_reserve_operation
        UNIQUE (space_id, reserve_operation_id),
    CONSTRAINT fk_space_item_uploads_space
        FOREIGN KEY (space_id)
        REFERENCES app.spaces (space_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_space_item_uploads_actor
        FOREIGN KEY (actor_account_id)
        REFERENCES app.accounts (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_space_item_uploads_owner_at_reserve
        FOREIGN KEY (owner_at_reserve_account_id)
        REFERENCES app.accounts (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_space_item_uploads_last_operation_actor
        FOREIGN KEY (last_operation_actor_account_id)
        REFERENCES app.accounts (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT ck_space_item_uploads_ids_not_nil CHECK (
        upload_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND space_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND item_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND reserve_operation_id
            <> '00000000-0000-0000-0000-000000000000'::uuid
        AND actor_account_id
            <> '00000000-0000-0000-0000-000000000000'::uuid
        AND device_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND owner_at_reserve_account_id
            <> '00000000-0000-0000-0000-000000000000'::uuid
        AND destination_connection_id
            <> '00000000-0000-0000-0000-000000000000'::uuid
        AND last_operation_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND last_operation_actor_account_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
    ),
    CONSTRAINT ck_space_item_uploads_epoch
        CHECK (epoch BETWEEN 1 AND 4294967295),
    CONSTRAINT ck_space_item_uploads_policy_version
        CHECK (policy_version BETWEEN 1 AND 1000000000),
    CONSTRAINT ck_space_item_uploads_generation
        CHECK (generation BETWEEN 0 AND 2),
    -- The bundle: at least original or optimized present, every
    -- present axis a positive u64 byte count, and the quota
    -- total exactly their sum, itself positive and inside the
    -- u64 domain the record carries. The integer check mirrors
    -- slice 0006: trunc equality plus the Infinity bound rejects
    -- fractions, NaN and both infinities on every axis.
    CONSTRAINT ck_space_item_uploads_bundle CHECK (
        (bundle_original_bytes IS NOT NULL
            OR bundle_optimized_bytes IS NOT NULL)
        AND (bundle_original_bytes IS NULL
            OR bundle_original_bytes
                BETWEEN 1 AND 18446744073709551615)
        AND (bundle_optimized_bytes IS NULL
            OR bundle_optimized_bytes
                BETWEEN 1 AND 18446744073709551615)
        AND (bundle_preview_bytes IS NULL
            OR bundle_preview_bytes
                BETWEEN 1 AND 18446744073709551615)
        AND quota_bytes BETWEEN 1 AND 18446744073709551615
        AND COALESCE(bundle_original_bytes, 0)
            + COALESCE(bundle_optimized_bytes, 0)
            + COALESCE(bundle_preview_bytes, 0) = quota_bytes
    ),
    CONSTRAINT ck_space_item_uploads_bundle_integer CHECK (
        quota_bytes = trunc(quota_bytes)
        AND quota_bytes < 'Infinity'::numeric
        AND (bundle_original_bytes IS NULL
            OR (bundle_original_bytes
                    = trunc(bundle_original_bytes)
                AND bundle_original_bytes < 'Infinity'::numeric))
        AND (bundle_optimized_bytes IS NULL
            OR (bundle_optimized_bytes
                    = trunc(bundle_optimized_bytes)
                AND bundle_optimized_bytes < 'Infinity'::numeric))
        AND (bundle_preview_bytes IS NULL
            OR (bundle_preview_bytes
                    = trunc(bundle_preview_bytes)
                AND bundle_preview_bytes < 'Infinity'::numeric))
    ),
    CONSTRAINT ck_space_item_uploads_whole_seconds CHECK (
        EXTRACT(EPOCH FROM reserved_at)
            = FLOOR(EXTRACT(EPOCH FROM reserved_at))
        AND EXTRACT(EPOCH FROM deadline_at)
            = FLOOR(EXTRACT(EPOCH FROM deadline_at))
        AND EXTRACT(EPOCH FROM last_event_at)
            = FLOOR(EXTRACT(EPOCH FROM last_event_at))
        AND (committed_at IS NULL
            OR EXTRACT(EPOCH FROM committed_at)
                = FLOOR(EXTRACT(EPOCH FROM committed_at)))
        AND (cleanup_since_at IS NULL
            OR EXTRACT(EPOCH FROM cleanup_since_at)
                = FLOOR(EXTRACT(EPOCH FROM cleanup_since_at)))
        AND (closed_at IS NULL
            OR EXTRACT(EPOCH FROM closed_at)
                = FLOOR(EXTRACT(EPOCH FROM closed_at)))
    ),
    -- The reservation window bound on numeric epochs, never
    -- interval arithmetic on timestamptz, so no subtraction can
    -- overflow the instant domain. No TTL axis is stored.
    CONSTRAINT ck_space_item_uploads_reservation_window CHECK (
        EXTRACT(EPOCH FROM deadline_at)
            - EXTRACT(EPOCH FROM reserved_at)
            BETWEEN 1 AND 86400
    ),
    CONSTRAINT ck_space_item_uploads_max_evidence_window
        CHECK (max_evidence_window_secs BETWEEN 1 AND 900),
    CONSTRAINT ck_space_item_uploads_state CHECK (
        state IN (
            'reserved', 'committed', 'cleanup_pending', 'closed'
        )
    ),
    CONSTRAINT ck_space_item_uploads_cleanup_cause CHECK (
        cleanup_cause IS NULL
        OR cleanup_cause IN (
            'cancelled_by_actor', 'fence_changed',
            'provider_definitive_failure', 'expired'
        )
    ),
    CONSTRAINT ck_space_item_uploads_last_operation_kind CHECK (
        last_operation_kind IS NULL
        OR last_operation_kind IN (
            'commit', 'cancel_by_actor', 'abort_by_system'
        )
    ),
    CONSTRAINT ck_space_item_uploads_last_operation_abort_cause
        CHECK (
            last_operation_abort_cause IS NULL
            OR last_operation_abort_cause IN (
                'fence_changed', 'provider_definitive_failure'
            )
        ),
    -- Generation exact per state, mirroring the domain record:
    -- reserved 0, committed and cleanup_pending 1, closed 2.
    CONSTRAINT ck_space_item_uploads_generation_state CHECK (
        (state = 'reserved' AND generation = 0)
        OR (state IN ('committed', 'cleanup_pending')
            AND generation = 1)
        OR (state = 'closed' AND generation = 2)
    ),
    -- The state matrix, two-way, mirroring domain rehydrate:
    -- reserved carries no state axis and its event instant is
    -- the reserve instant; committed carries only the commit
    -- instant, inside the reservation window, as its event
    -- instant; cleanup_pending carries cause and cleanup
    -- instant as its event instant; closed adds the close
    -- instant, never before the cleanup instant, as its event
    -- instant.
    CONSTRAINT ck_space_item_uploads_state_matrix CHECK (
        (
            state = 'reserved'
            AND num_nonnulls(
                committed_at, cleanup_cause, cleanup_since_at,
                closed_at
            ) = 0
            AND last_event_at = reserved_at
        )
        OR (
            state = 'committed'
            AND committed_at IS NOT NULL
            AND num_nonnulls(
                cleanup_cause, cleanup_since_at, closed_at
            ) = 0
            AND committed_at >= reserved_at
            AND committed_at < deadline_at
            AND last_event_at = committed_at
        )
        OR (
            state = 'cleanup_pending'
            AND committed_at IS NULL
            AND closed_at IS NULL
            AND num_nonnulls(cleanup_cause, cleanup_since_at) = 2
            AND last_event_at = cleanup_since_at
        )
        OR (
            state = 'closed'
            AND committed_at IS NULL
            AND num_nonnulls(
                cleanup_cause, cleanup_since_at, closed_at
            ) = 3
            AND closed_at >= cleanup_since_at
            AND last_event_at = closed_at
        )
    ),
    -- The cleanup instant window per cause: cancel and the two
    -- system aborts land inside the reservation window, expiry
    -- lands at or after the deadline. Cause and instant are
    -- present exactly together.
    CONSTRAINT ck_space_item_uploads_cleanup_window CHECK (
        (cleanup_cause IS NULL AND cleanup_since_at IS NULL)
        OR (
            cleanup_since_at IS NOT NULL
            AND (
                (
                    cleanup_cause IN (
                        'cancelled_by_actor', 'fence_changed',
                        'provider_definitive_failure'
                    )
                    AND cleanup_since_at >= reserved_at
                    AND cleanup_since_at < deadline_at
                )
                OR (
                    cleanup_cause = 'expired'
                    AND cleanup_since_at >= deadline_at
                )
            )
        )
    ),
    -- The last-operation matrix, two-way, mirroring domain
    -- rehydrate: reserved and expired rows carry no last
    -- operation; committed carries the commit by the actor with
    -- no abort cause; a cancel carries the cancel by the actor;
    -- a system abort carries no actor and an abort cause equal
    -- to the cleanup cause. The last operation identifier never
    -- reuses the reserve operation identifier, in any state.
    CONSTRAINT ck_space_item_uploads_last_operation_matrix CHECK (
        (
            (
                state = 'reserved'
                AND num_nonnulls(
                    last_operation_id, last_operation_kind,
                    last_operation_actor_account_id,
                    last_operation_abort_cause
                ) = 0
            )
            OR (
                state = 'committed'
                AND num_nonnulls(
                    last_operation_id, last_operation_kind,
                    last_operation_actor_account_id
                ) = 3
                AND last_operation_abort_cause IS NULL
                AND last_operation_kind = 'commit'
                AND last_operation_actor_account_id
                    = actor_account_id
            )
            OR (
                state IN ('cleanup_pending', 'closed')
                AND cleanup_cause = 'cancelled_by_actor'
                AND num_nonnulls(
                    last_operation_id, last_operation_kind,
                    last_operation_actor_account_id
                ) = 3
                AND last_operation_abort_cause IS NULL
                AND last_operation_kind = 'cancel_by_actor'
                AND last_operation_actor_account_id
                    = actor_account_id
            )
            OR (
                state IN ('cleanup_pending', 'closed')
                AND cleanup_cause IN (
                    'fence_changed', 'provider_definitive_failure'
                )
                AND num_nonnulls(
                    last_operation_id, last_operation_kind,
                    last_operation_abort_cause
                ) = 3
                AND last_operation_actor_account_id IS NULL
                AND last_operation_kind = 'abort_by_system'
                AND last_operation_abort_cause = cleanup_cause
            )
            OR (
                state IN ('cleanup_pending', 'closed')
                AND cleanup_cause = 'expired'
                AND num_nonnulls(
                    last_operation_id, last_operation_kind,
                    last_operation_actor_account_id,
                    last_operation_abort_cause
                ) = 0
            )
        )
        AND (
            last_operation_id IS NULL
            OR last_operation_id <> reserve_operation_id
        )
    )
);

-- One item is published at most once per space: a second upload
-- of the same item can reserve and clean up, but can never also
-- commit beside the first.
CREATE UNIQUE INDEX uq_space_item_uploads_committed_item
    ON app.space_item_uploads (space_id, item_id)
    WHERE state = 'committed';

-- The expiry scan over still-reserved rows by deadline.
CREATE INDEX ix_space_item_uploads_reserved_deadline
    ON app.space_item_uploads (deadline_at)
    WHERE state = 'reserved';

-- ---------------------------------------------------------------------
-- Guards. Every guard rejection is the one generic
-- app.guard_fail of slice 0001: no detail, no identifier, no
-- distinction between a missing space, a stale fence and a
-- forbidden transition. Unique, foreign-key and CHECK
-- violations are distinct PostgreSQL errors, not that generic
-- guard error: the caller maps them to a generic outward code
-- and redacts constraint names, SQLSTATE, detail and
-- identifiers from API responses and logs.
-- Supplied instants are bounded against the database clock at
-- exactly two points: the reserve instant at genesis and the
-- event instant of every update, each no more than 60 seconds
-- ahead of, or 300 seconds behind, the database clock, so a
-- caller cannot future-date or backdate a reservation or a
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
-- layer 5 the space row comes first, the membership row
-- second, the configuration row third, the invite row fourth
-- and the upload row fifth; audit entries, outbox entries and
-- operation-ledger entries are written only after layer 5,
-- never locking a ledger head for the first time at that step.
-- The guards rely on that order only for the spaces share lock
-- they take themselves; they lock nothing else on the caller's
-- behalf. Several transitions in one transaction repeat the
-- CAS step in effect order. The primary key and the two unique
-- arbiters are final under concurrency; no upsert anywhere,
-- and a unique conflict is a distinct PostgreSQL error, not the
-- generic guard error: the caller rolls back, maps it to a
-- generic outward code with constraint detail redacted, and
-- reclassifies in a fresh transaction.
-- ---------------------------------------------------------------------
CREATE FUNCTION app.guard_space_item_uploads()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    space_owner uuid;
    space_epoch bigint;
    space_policy bigint;
BEGIN
    IF TG_OP = 'DELETE' THEN
        PERFORM app.guard_fail();
    ELSIF TG_OP = 'INSERT' THEN
        -- Genesis row only: reserved at generation 0, no state
        -- axis and no last operation, the event instant equal
        -- to the reserve instant inside the database clock
        -- window. The fence snapshot must match the live
        -- spaces row, read under a share lock so a concurrent
        -- owner transfer or fence advance serialises: the owner
        -- at reserve is the live owner, the epoch and policy
        -- version are the live fence. A late genesis for a
        -- reserve decided outside the clock window cannot be
        -- backdated or freshly dated into existence; a later
        -- backfill slice must replace this guard explicitly,
        -- never bypass it ad hoc. This guard alone does not
        -- prove the rest of the reserve bundle: quota
        -- admission, authorization and the quota and ledger
        -- entries are the caller's transaction, the entries
        -- re-required at commit by the deferred validator.
        IF NEW.state <> 'reserved'
            OR NEW.generation <> 0
            OR num_nonnulls(
                NEW.committed_at, NEW.cleanup_cause,
                NEW.cleanup_since_at, NEW.closed_at,
                NEW.last_operation_id, NEW.last_operation_kind,
                NEW.last_operation_actor_account_id,
                NEW.last_operation_abort_cause
            ) <> 0
            OR NEW.last_event_at <> NEW.reserved_at
            OR NEW.reserved_at
                > clock_timestamp() + interval '60 seconds'
            OR NEW.reserved_at
                < clock_timestamp() - interval '300 seconds'
        THEN
            PERFORM app.guard_fail();
        END IF;
        SELECT owner_account_id, epoch, policy_version
            INTO space_owner, space_epoch, space_policy
            FROM app.spaces
            WHERE space_id = NEW.space_id FOR SHARE;
        IF space_owner IS NULL
            OR space_owner <> NEW.owner_at_reserve_account_id
            OR space_epoch <> NEW.epoch
            OR space_policy <> NEW.policy_version
        THEN
            PERFORM app.guard_fail();
        END IF;
    ELSE
        -- CAS step common to every transition: the generation
        -- advances exactly one step and every identity, actor,
        -- destination, fence snapshot, bundle, quota, reserve
        -- instant, deadline and window axis is immutable, so a
        -- no-write exact retry never reaches this update and a
        -- replayed write fails on the generation alone. The
        -- event instant never moves backwards and stays inside
        -- the database clock window.
        IF NEW.generation <> OLD.generation + 1
            OR NEW.upload_id <> OLD.upload_id
            OR NEW.space_id <> OLD.space_id
            OR NEW.item_id <> OLD.item_id
            OR NEW.reserve_operation_id
                <> OLD.reserve_operation_id
            OR NEW.actor_account_id <> OLD.actor_account_id
            OR NEW.device_id <> OLD.device_id
            OR NEW.owner_at_reserve_account_id
                <> OLD.owner_at_reserve_account_id
            OR NEW.destination_connection_id
                <> OLD.destination_connection_id
            OR NEW.epoch <> OLD.epoch
            OR NEW.policy_version <> OLD.policy_version
            OR NEW.bundle_original_bytes
                IS DISTINCT FROM OLD.bundle_original_bytes
            OR NEW.bundle_optimized_bytes
                IS DISTINCT FROM OLD.bundle_optimized_bytes
            OR NEW.bundle_preview_bytes
                IS DISTINCT FROM OLD.bundle_preview_bytes
            OR NEW.quota_bytes <> OLD.quota_bytes
            OR NEW.provider_reserved <> OLD.provider_reserved
            OR NEW.reserved_at <> OLD.reserved_at
            OR NEW.deadline_at <> OLD.deadline_at
            OR NEW.max_evidence_window_secs
                <> OLD.max_evidence_window_secs
            OR NEW.last_event_at < OLD.last_event_at
            OR NEW.last_event_at
                > clock_timestamp() + interval '60 seconds'
            OR NEW.last_event_at
                < clock_timestamp() - interval '300 seconds'
        THEN
            PERFORM app.guard_fail();
        END IF;
        -- Exactly one closed transition: reserved to committed,
        -- reserved to cleanup_pending under any of the four
        -- causes (the CHECK matrices pin the cause, instant and
        -- last operation shapes), or cleanup_pending to closed
        -- keeping the cause, the cleanup instant and the whole
        -- last operation exact, because closing records no new
        -- operation. Committed and closed are terminal: no
        -- transition leaves them, and reserved never jumps
        -- straight to closed.
        IF NOT (
            (OLD.state = 'reserved' AND NEW.state = 'committed')
            OR (OLD.state = 'reserved'
                AND NEW.state = 'cleanup_pending')
            OR (
                OLD.state = 'cleanup_pending'
                AND NEW.state = 'closed'
                AND NEW.cleanup_cause = OLD.cleanup_cause
                AND NEW.cleanup_since_at = OLD.cleanup_since_at
                AND NEW.last_operation_id
                    IS NOT DISTINCT FROM OLD.last_operation_id
                AND NEW.last_operation_kind
                    IS NOT DISTINCT FROM OLD.last_operation_kind
                AND NEW.last_operation_actor_account_id
                    IS NOT DISTINCT FROM
                        OLD.last_operation_actor_account_id
                AND NEW.last_operation_abort_cause
                    IS NOT DISTINCT FROM
                        OLD.last_operation_abort_cause
            )
        ) THEN
            PERFORM app.guard_fail();
        END IF;
        -- The live fence is demanded again only on commit: the
        -- live owner, epoch and policy version, read under the
        -- share lock, must still equal the reserve snapshot, so
        -- an upload reserved under a fence that has since moved
        -- can never publish. Cancel, abort, expiry and close
        -- demand no live fence: they are the cleanup direction
        -- and stay lawful after a transfer or fence advance,
        -- exactly as the domain rehydrates against the
        -- historical binding for those paths.
        IF NEW.state = 'committed' THEN
            SELECT owner_account_id, epoch, policy_version
                INTO space_owner, space_epoch, space_policy
                FROM app.spaces
                WHERE space_id = NEW.space_id FOR SHARE;
            IF space_owner IS NULL
                OR space_owner <> NEW.owner_at_reserve_account_id
                OR space_epoch <> NEW.epoch
                OR space_policy <> NEW.policy_version
            THEN
                PERFORM app.guard_fail();
            END IF;
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_space_item_uploads_guard
    BEFORE INSERT OR UPDATE OR DELETE ON app.space_item_uploads
    FOR EACH ROW EXECUTE FUNCTION app.guard_space_item_uploads();

-- The deferred commit validator runs at commit, after the whole
-- bundle, so the quota entry, the ledger entries and the quota
-- state move may be written in bundle order around this row.
-- Per queued snapshot it re-requires the space operation ledger
-- entry of the reserve operation and of the snapshot last
-- operation when present, so an intermediate operation dropped
-- from the ledger cannot commit behind a later one, and the
-- quota binding entry of slice 0006 matching the reserve
-- binding axis for axis: the ledger account is the owner at
-- reserve, the entry is the item entry of this item in this
-- space, and upload, reserve operation, actor, device, owner,
-- destination, epoch, policy version, bundle axes, quota
-- total, provider flag, reserve instant, deadline and window
-- ceiling all equal this row. The ledger fingerprint, family,
-- kind, outcome, resulting generation and recorded instant are
-- not compared: slice 0001 closes none of those text axes for
-- this family, only their pattern, so no string taxonomy is
-- invented and permanent deduplication stays the caller ledger
-- protocol. The quota state correspondence is judged on the
-- final row only: the row is re-read by primary key and the
-- correspondence applies only when the re-read generation
-- equals the snapshot generation, so an intermediate snapshot
-- of a multi-transition bundle is never judged against the
-- final quota state. Reserved and cleanup_pending keep the
-- quota entry reserved, committed has it used or released
-- after conversion, closed has it released by upload close;
-- the converted and released instants are not compared with
-- the upload instants. A committed snapshot additionally
-- re-demands the live fence at commit: the guard demanded it
-- at the commit update, but the same transaction could move
-- the fence afterwards (owner transfer or policy advance
-- bundled after the commit update), so the validator reads
-- the spaces row under a share lock again and requires owner,
-- epoch and policy version still equal to the reserve
-- snapshot; a combined commit-plus-transfer or
-- commit-plus-policy bundle is rejected, while reserved,
-- cleanup_pending and closed snapshots demand no live fence.
-- The caller must never force this constraint trigger
-- immediate (SET CONSTRAINTS) and then mutate the quota
-- entry, the ledger entries or the spaces row in the same
-- transaction: the correspondence is judged when the trigger
-- runs, and a later mutation in that transaction, or in a
-- later quota-only transaction, is re-judged only at the
-- next upload write (never for a terminal row). This
-- validator alone is not the whole
-- of domain rehydrate: the transition history is ensured by
-- the guard at write time and is not rescanned here, so
-- validator plus guard plus the CHECK matrices together mirror
-- the committed state. The trigger sits on the upload table
-- only, so a space with no upload row is invisible here: no
-- genesis upload row is mandatory, but a reserve that wrote
-- this row without its quota entry or ledger entries cannot
-- commit.
CREATE FUNCTION app.validate_space_item_upload()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    upload_key uuid;
    c_generation bigint;
    c_state text;
    space_owner uuid;
    space_epoch bigint;
    space_policy bigint;
BEGIN
    upload_key := NEW.upload_id;
    IF (NOT EXISTS (
            SELECT 1
            FROM app.space_operation_ledger_entries
            WHERE space_id = NEW.space_id
                AND operation_id = NEW.reserve_operation_id
        ))
        OR (
            NEW.last_operation_id IS NOT NULL
            AND NOT EXISTS (
                SELECT 1
                FROM app.space_operation_ledger_entries
                WHERE space_id = NEW.space_id
                    AND operation_id = NEW.last_operation_id
            )
        )
    THEN
        PERFORM app.guard_fail();
    END IF;
    IF (NOT EXISTS (
        SELECT 1
        FROM app.account_quota_ledger_entries
        WHERE account_id = NEW.owner_at_reserve_account_id
            AND entry_kind = 'item'
            AND entry_id = NEW.item_id
            AND space_id = NEW.space_id
            AND bytes = NEW.quota_bytes
            AND upload_id = NEW.upload_id
            AND reserve_operation_id = NEW.reserve_operation_id
            AND actor_account_id = NEW.actor_account_id
            AND device_id = NEW.device_id
            AND owner_at_reserve_account_id
                = NEW.owner_at_reserve_account_id
            AND destination_connection_id
                = NEW.destination_connection_id
            AND epoch = NEW.epoch
            AND policy_version = NEW.policy_version
            AND bundle_original_bytes
                IS NOT DISTINCT FROM NEW.bundle_original_bytes
            AND bundle_optimized_bytes
                IS NOT DISTINCT FROM NEW.bundle_optimized_bytes
            AND bundle_preview_bytes
                IS NOT DISTINCT FROM NEW.bundle_preview_bytes
            AND provider_reserved = NEW.provider_reserved
            AND reserved_at = NEW.reserved_at
            AND deadline_at = NEW.deadline_at
            AND max_evidence_window_secs
                = NEW.max_evidence_window_secs
    )) THEN
        PERFORM app.guard_fail();
    END IF;
    IF NEW.state = 'committed' THEN
        SELECT owner_account_id, epoch, policy_version
            INTO space_owner, space_epoch, space_policy
            FROM app.spaces
            WHERE space_id = NEW.space_id FOR SHARE;
        IF space_owner IS NULL
            OR space_owner <> NEW.owner_at_reserve_account_id
            OR space_epoch <> NEW.epoch
            OR space_policy <> NEW.policy_version
        THEN
            PERFORM app.guard_fail();
        END IF;
    END IF;
    SELECT generation, state INTO c_generation, c_state
        FROM app.space_item_uploads
        WHERE upload_id = upload_key;
    IF c_generation IS NULL
        OR (
            c_generation = NEW.generation
            AND NOT EXISTS (
                SELECT 1
                FROM app.account_quota_ledger_entries
                WHERE account_id
                        = NEW.owner_at_reserve_account_id
                    AND entry_id = NEW.item_id
                    AND (
                        (
                            c_state IN (
                                'reserved', 'cleanup_pending'
                            )
                            AND state = 'reserved'
                        )
                        OR (
                            c_state = 'committed'
                            AND (
                                state = 'used'
                                OR (
                                    state = 'released'
                                    AND converted_at IS NOT NULL
                                )
                            )
                        )
                        OR (
                            c_state = 'closed'
                            AND state = 'released'
                            AND release_cause = 'upload_closed'
                        )
                    )
            )
        )
    THEN
        PERFORM app.guard_fail();
    END IF;
    RETURN NULL;
END;
$$;

CREATE CONSTRAINT TRIGGER trg_space_item_uploads_valid
    AFTER INSERT OR UPDATE ON app.space_item_uploads
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION app.validate_space_item_upload();

COMMIT;
