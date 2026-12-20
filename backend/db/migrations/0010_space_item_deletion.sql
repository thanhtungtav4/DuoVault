-- DuetVault space item deletion schema, slice 0010.
-- DRAFT / NHAP: NOT APPLIED, NOT PARSER-VERIFIED.
-- Chua ap dung vao bat ky co so du lieu nao, chua duoc kiem chung
-- bang trinh phan tich cu phap cua PostgreSQL 17, va khong phai
-- bang chung cho bat ky cong kiem soat nao (khong tick gate, khong
-- phai bang chung G0/G1).
-- Target dialect: PostgreSQL 17, plain SQL only. Applies only
-- after slice 0001 (schema app, accounts, spaces,
-- space_operation_ledger_entries and app.guard_fail must exist),
-- slice 0006 (account_quota_ledger_entries, read by the deferred
-- validator for the quota state correspondence) and slice 0009
-- (space_item_uploads, whose committed row is the genesis and
-- validator binding). No ALTER: this slice only adds its one
-- table, two indexes, guard functions and triggers; no foreign
-- key is deferred.
-- No roles, no grants, no migration runner, no dependencies here:
-- those belong to a later slice with a real database.
-- Identifiers are application-generated uuid values supplied
-- explicitly by the caller; every value is supplied, none implied.
-- All instants are timestamptz at whole seconds. Closed value
-- sets are text plus CHECK constraints. This slice stores the
-- deletion state of one item in one space, flattening the domain
-- ItemDeletionRecord: who added the item, its quota total, the
-- state machine (present, recovery hold, pending provider
-- deletion, deleted), the flattened request axes, the provider
-- progress and failure axes and the flattened last operation.
-- The provider total is not stored: domain evidence must carry a
-- total exactly equal to quota_bytes, so the total is derived.
-- It stores no updated_at (last_event_at is the last recorded
-- event or observation instant), no fence snapshot, no evidence
-- axis and never user-facing content, credential or vault
-- material, or a provider object reference.
-- State guards (end of file) enforce, in the database itself:
-- DEL-B1 genesis insert only (present, generation 0, every
-- auxiliary axis null, the event instant inside the database
-- clock window, and a committed upload row of slice 0009 for the
-- exact space, item, adding actor and quota total whose commit
-- instant equals the event instant, read under a share lock;
-- backfill is out of scope); DEL-B2 CAS update exactly one
-- generation step in exactly one of seven closed transitions --
-- present to recovery hold with delete_mode null, present to
-- pending provider under the immediate mode, recovery hold
-- back to present by restore, recovery hold to pending
-- provider at or after the deadline setting delete_mode to
-- the recovery mode,
-- pending provider progress or failure write, pending provider
-- to deleted, and the observation self-loop keeping every axis
-- exact at a strictly later event instant -- with space, item,
-- adding actor and quota immutable, DELETE blocked in every
-- state, and the no-write exact retry and same-instant NoChange
-- outcomes never reaching an update; DEL-B3 the restore
-- transition alone demands the last-operation actor be the
-- current space owner read under a share lock, and no owner,
-- epoch or policy version is demanded on any other transition;
-- DEL-B4 the write protocol and lock order the guards rely on
-- (ledger heads of the earlier layers locked before the layer 5
-- source aggregates -- space row first, membership row second,
-- configuration row third, invite row fourth, upload row fifth,
-- item deletion row sixth -- audit, outbox and operation-ledger
-- entries written only after layer 5, one transaction per
-- bundle, several transitions in one transaction repeating the
-- CAS step in effect order; see design note); DEL-B5 the
-- deferred commit validator (a space operation ledger entry
-- present for the non-null last operation of every queued
-- snapshot, the committed upload binding of slice 0009 exact
-- for every snapshot with its commit instant no later than the
-- snapshot event instant, and the quota state correspondence
-- judged on the final row only, when the re-read generation
-- equals the snapshot generation: exactly one quota entry
-- bound to that committed upload on every binding axis, in
-- the state the final row demands, its ledger account axis
-- unpinned because transfer moves it); DEL-B6 slice
-- conventions (uuid, clock window at exactly two points,
-- generic guard errors, no defaults, no secret or identity
-- columns, checked
-- statically by inventory, hash and marker).
-- Lifecycle phase gating, authorization, sensitive and provider
-- evidence, account and device state and every effect of a
-- transition are the caller's side; see design note.

BEGIN;

-- ---------------------------------------------------------------------
-- space_item_deletions: one row per item in one space,
-- flattening the domain ItemDeletionRecord. The space and item
-- pair is the primary key; the space and every account axis are
-- foreign keys. The quota total is a numeric byte count in the
-- positive u64 domain. The state matrix is two-way: present
-- carries no request, provider or deletion axis; recovery hold
-- carries the request axes with delete_mode null, the deadline
-- exactly 86400 seconds after the request and the event
-- instant before that deadline; pending provider carries the
-- request axes including delete_mode (immediate set on the
-- direct request, the recovery mode set at hold expiry), the
-- deadline exactly when the recovery mode passed through the
-- hold, and the provider progress and failure axes; deleted
-- carries the request axes and the deletion instant with
-- progress, failure and deadline cleared.
-- The provider deleted count is bounded by the quota total and
-- a failure always accompanies recorded progress. Generation
-- carries the exact floor of the domain rehydrate for each
-- shape. The last operation is flattened into identifier,
-- closed kind, cause and actor: present carries none or a
-- restore, every other state carries the deletion request with
-- cause and actor exact. The two secondary indexes are partial:
-- hold rows by deadline for the expiry scan, pending rows by
-- event instant for the provider retry scan.
-- ---------------------------------------------------------------------
CREATE TABLE app.space_item_deletions (
    space_id uuid NOT NULL,
    item_id uuid NOT NULL,
    added_by_account_id uuid NOT NULL,
    quota_bytes numeric NOT NULL,
    state text NOT NULL,
    generation bigint NOT NULL,
    last_event_at timestamptz NOT NULL,
    requested_by_account_id uuid,
    deletion_cause text,
    delete_mode text,
    requested_at timestamptz,
    recovery_deadline_at timestamptz,
    provider_deleted_bytes numeric,
    provider_failure text,
    deleted_at timestamptz,
    last_operation_id uuid,
    last_operation_kind text,
    last_operation_cause text,
    last_operation_actor_account_id uuid,
    CONSTRAINT pk_space_item_deletions
        PRIMARY KEY (space_id, item_id),
    CONSTRAINT fk_space_item_deletions_space
        FOREIGN KEY (space_id)
        REFERENCES app.spaces (space_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_space_item_deletions_added_by
        FOREIGN KEY (added_by_account_id)
        REFERENCES app.accounts (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_space_item_deletions_requested_by
        FOREIGN KEY (requested_by_account_id)
        REFERENCES app.accounts (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_space_item_deletions_last_operation_actor
        FOREIGN KEY (last_operation_actor_account_id)
        REFERENCES app.accounts (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT ck_space_item_deletions_ids_not_nil CHECK (
        space_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND item_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND added_by_account_id
            <> '00000000-0000-0000-0000-000000000000'::uuid
        AND requested_by_account_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND last_operation_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND last_operation_actor_account_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
    ),
    CONSTRAINT ck_space_item_deletions_generation
        CHECK (generation BETWEEN 0 AND 1000000000),
    -- The quota total is a positive u64 byte count and the
    -- provider deleted count, when recorded, lies between zero
    -- and that total. The integer check mirrors slice 0006:
    -- trunc equality plus the Infinity bound rejects fractions,
    -- NaN and both infinities on either axis.
    CONSTRAINT ck_space_item_deletions_quota_bytes CHECK (
        quota_bytes BETWEEN 1 AND 18446744073709551615
        AND quota_bytes = trunc(quota_bytes)
        AND quota_bytes < 'Infinity'::numeric
    ),
    CONSTRAINT ck_space_item_deletions_provider_bytes CHECK (
        provider_deleted_bytes IS NULL
        OR (
            provider_deleted_bytes BETWEEN 0 AND quota_bytes
            AND provider_deleted_bytes
                = trunc(provider_deleted_bytes)
            AND provider_deleted_bytes < 'Infinity'::numeric
        )
    ),
    CONSTRAINT ck_space_item_deletions_whole_seconds CHECK (
        EXTRACT(EPOCH FROM last_event_at)
            = FLOOR(EXTRACT(EPOCH FROM last_event_at))
        AND (requested_at IS NULL
            OR EXTRACT(EPOCH FROM requested_at)
                = FLOOR(EXTRACT(EPOCH FROM requested_at)))
        AND (recovery_deadline_at IS NULL
            OR EXTRACT(EPOCH FROM recovery_deadline_at)
                = FLOOR(EXTRACT(EPOCH FROM recovery_deadline_at)))
        AND (deleted_at IS NULL
            OR EXTRACT(EPOCH FROM deleted_at)
                = FLOOR(EXTRACT(EPOCH FROM deleted_at)))
    ),
    CONSTRAINT ck_space_item_deletions_state CHECK (
        state IN (
            'present', 'recovery_hold',
            'delete_pending_provider', 'deleted'
        )
    ),
    CONSTRAINT ck_space_item_deletions_deletion_cause CHECK (
        deletion_cause IS NULL
        OR deletion_cause IN ('ordinary', 'withdraw_on_leave')
    ),
    CONSTRAINT ck_space_item_deletions_delete_mode CHECK (
        delete_mode IS NULL
        OR delete_mode IN ('immediate', 'recovery_24h')
    ),
    CONSTRAINT ck_space_item_deletions_provider_failure CHECK (
        provider_failure IS NULL
        OR provider_failure IN (
            'temporary_failure', 'definitive_failure'
        )
    ),
    CONSTRAINT ck_space_item_deletions_last_operation_kind CHECK (
        last_operation_kind IS NULL
        OR last_operation_kind IN ('request_deletion', 'restore')
    ),
    CONSTRAINT ck_space_item_deletions_last_operation_cause CHECK (
        last_operation_cause IS NULL
        OR last_operation_cause IN (
            'ordinary', 'withdraw_on_leave'
        )
    ),
    -- The state matrix, two-way, mirroring domain rehydrate.
    -- Deadline relations are computed on numeric epochs, never
    -- interval arithmetic on timestamptz, so no subtraction can
    -- overflow the instant domain: the hold deadline is exactly
    -- the request instant plus 86400 seconds, a pending row
    -- under the recovery mode keeps that deadline and its event
    -- instant is at or after it, and a deleted row under the
    -- recovery mode was deleted at or after it.
    CONSTRAINT ck_space_item_deletions_state_matrix CHECK (
        (
            state = 'present'
            AND num_nonnulls(
                requested_by_account_id, deletion_cause,
                delete_mode, requested_at, recovery_deadline_at,
                provider_deleted_bytes, provider_failure,
                deleted_at
            ) = 0
        )
        OR (
            state = 'recovery_hold'
            AND num_nonnulls(
                requested_by_account_id, deletion_cause,
                requested_at, recovery_deadline_at
            ) = 4
            AND num_nonnulls(
                provider_deleted_bytes, provider_failure,
                deleted_at
            ) = 0
            AND delete_mode IS NULL
            AND EXTRACT(EPOCH FROM recovery_deadline_at)
                - EXTRACT(EPOCH FROM requested_at) = 86400
            AND requested_at <= last_event_at
            AND last_event_at < recovery_deadline_at
        )
        OR (
            state = 'delete_pending_provider'
            AND num_nonnulls(
                requested_by_account_id, deletion_cause,
                delete_mode, requested_at
            ) = 4
            AND deleted_at IS NULL
            AND (
                (
                    delete_mode = 'immediate'
                    AND recovery_deadline_at IS NULL
                    AND requested_at <= last_event_at
                )
                OR (
                    delete_mode = 'recovery_24h'
                    AND recovery_deadline_at IS NOT NULL
                    AND EXTRACT(EPOCH FROM recovery_deadline_at)
                        - EXTRACT(EPOCH FROM requested_at)
                        = 86400
                    AND last_event_at >= recovery_deadline_at
                )
            )
        )
        OR (
            state = 'deleted'
            AND num_nonnulls(
                requested_by_account_id, deletion_cause,
                delete_mode, requested_at, deleted_at
            ) = 5
            AND num_nonnulls(
                recovery_deadline_at, provider_deleted_bytes,
                provider_failure
            ) = 0
            AND requested_at <= deleted_at
            AND deleted_at <= last_event_at
            AND (
                delete_mode = 'immediate'
                OR EXTRACT(EPOCH FROM deleted_at)
                    - EXTRACT(EPOCH FROM requested_at) >= 86400
            )
        )
    ),
    -- A provider failure is recorded only together with the
    -- progress of the same provider write, and only while
    -- deletion is pending: failure without progress, or outside
    -- the pending state, is a forged record.
    CONSTRAINT ck_space_item_deletions_failure_progress CHECK (
        provider_failure IS NULL
        OR (
            state = 'delete_pending_provider'
            AND provider_deleted_bytes IS NOT NULL
        )
    ),
    -- Withdrawing an item on leave is always requested by the
    -- account that added it.
    CONSTRAINT ck_space_item_deletions_withdraw_actor CHECK (
        deletion_cause IS DISTINCT FROM 'withdraw_on_leave'
        OR requested_by_account_id = added_by_account_id
    ),
    -- The generation floor of each shape, exact as domain
    -- rehydrate: present after a restore needs the request and
    -- the restore; a hold needs the request, plus one when the
    -- event instant moved past the request; pending under the
    -- immediate mode needs the request, plus one when progress
    -- is recorded or the event instant moved past the request
    -- (one provider write does both, so still one); pending
    -- under the recovery mode needs request and hold expiry,
    -- plus one for recorded progress (a later event instant
    -- alone adds nothing, the expiry observation itself may be
    -- late); deleted adds the provider completion, plus one
    -- when the event instant moved past the deletion instant.
    CONSTRAINT ck_space_item_deletions_generation_floor CHECK (
        generation >= CASE
            WHEN state = 'present'
                AND last_operation_kind = 'restore' THEN 2
            WHEN state = 'present' THEN 0
            WHEN state = 'recovery_hold' THEN
                1 + CASE
                    WHEN last_event_at > requested_at THEN 1
                    ELSE 0
                END
            WHEN state = 'delete_pending_provider'
                AND delete_mode = 'immediate' THEN
                1 + CASE
                    WHEN provider_deleted_bytes IS NOT NULL
                        OR last_event_at > requested_at THEN 1
                    ELSE 0
                END
            WHEN state = 'delete_pending_provider' THEN
                2 + CASE
                    WHEN provider_deleted_bytes IS NOT NULL THEN 1
                    ELSE 0
                END
            WHEN delete_mode = 'immediate' THEN
                2 + CASE
                    WHEN last_event_at > deleted_at THEN 1
                    ELSE 0
                END
            ELSE
                3 + CASE
                    WHEN last_event_at > deleted_at THEN 1
                    ELSE 0
                END
        END
    ),
    -- The last-operation matrix, two-way, mirroring domain
    -- rehydrate: present carries no last operation (never
    -- requested, or only observed) or a restore with no cause;
    -- every other state carries the deletion request that led
    -- there, with cause and actor exact against the request
    -- axes, because observation and provider writes never
    -- overwrite it.
    CONSTRAINT ck_space_item_deletions_last_operation_matrix CHECK (
        (
            state = 'present'
            AND (
                num_nonnulls(
                    last_operation_id, last_operation_kind,
                    last_operation_cause,
                    last_operation_actor_account_id
                ) = 0
                OR (
                    num_nonnulls(
                        last_operation_id, last_operation_kind,
                        last_operation_actor_account_id
                    ) = 3
                    AND last_operation_cause IS NULL
                    AND last_operation_kind = 'restore'
                )
            )
        )
        OR (
            state <> 'present'
            AND num_nonnulls(
                last_operation_id, last_operation_kind,
                last_operation_cause,
                last_operation_actor_account_id
            ) = 4
            AND last_operation_kind = 'request_deletion'
            AND last_operation_cause = deletion_cause
            AND last_operation_actor_account_id
                = requested_by_account_id
        )
    )
);

-- The expiry scan over rows still in the recovery hold, by
-- deadline.
CREATE INDEX ix_space_item_deletions_hold_deadline
    ON app.space_item_deletions (recovery_deadline_at)
    WHERE state = 'recovery_hold';

-- The provider retry scan over rows still pending provider
-- deletion, by last recorded event instant.
CREATE INDEX ix_space_item_deletions_pending_event
    ON app.space_item_deletions (last_event_at)
    WHERE state = 'delete_pending_provider';

-- ---------------------------------------------------------------------
-- Guards. Every guard rejection is the one generic
-- app.guard_fail of slice 0001: no detail, no identifier, no
-- distinction between a missing upload, a stale generation and
-- a forbidden transition. Unique, foreign-key and CHECK
-- violations are distinct PostgreSQL errors, not that generic
-- guard error: the caller maps them to a generic outward code
-- and redacts constraint names, SQLSTATE, detail and
-- identifiers from API responses and logs.
-- Supplied instants are bounded against the database clock at
-- exactly two points: the event instant at genesis and the
-- event instant of every update, each no more than 60 seconds
-- ahead of, or 300 seconds behind, the database clock, so a
-- caller cannot future-date or backdate a genesis or a
-- transition; the database clock is the time truth. A
-- transaction that waits longer than that window must fail and
-- retry with a fresh instant; the no-write exact-retry and
-- same-instant NoChange outcomes never write, so they are
-- unaffected.
-- Write protocol inside one bundle transaction: ledger heads
-- and entries are distinct steps. The heads of layers 1
-- (account operation), 2 (space operation), 4 (device and
-- directive), 4b (account audit), 4c (space audit) and 4d
-- (quota) that the bundle touches are locked and written in
-- layer order before the layer 5 source aggregates; within
-- layer 5 the space row comes first, the membership row
-- second, the configuration row third, the invite row fourth,
-- the upload row fifth and the item deletion row sixth; audit
-- entries, outbox entries and operation-ledger entries are
-- written only after layer 5, never locking a ledger head for
-- the first time at that step. The guards rely on that order
-- only for the share locks they take themselves; they lock
-- nothing else on the caller's behalf. Several transitions in
-- one transaction repeat the CAS step in effect order. The
-- primary key is final under concurrency; no upsert anywhere,
-- and a unique conflict is a distinct PostgreSQL error, not the
-- generic guard error: the caller rolls back, maps it to a
-- generic outward code with constraint detail redacted, and
-- reclassifies in a fresh transaction.
-- ---------------------------------------------------------------------
CREATE FUNCTION app.guard_space_item_deletions()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    upload_found integer;
    space_owner uuid;
BEGIN
    IF TG_OP = 'DELETE' THEN
        PERFORM app.guard_fail();
    ELSIF TG_OP = 'INSERT' THEN
        -- Genesis row only: present at generation 0 with every
        -- auxiliary axis null and the event instant inside the
        -- database clock window. The committed upload row of
        -- slice 0009 must bind the exact space, item, adding
        -- actor and quota total, with its commit instant equal
        -- to the event instant, read under a share lock so a
        -- concurrent upload transition serialises. A late
        -- genesis for an item committed outside the clock
        -- window cannot be backdated or freshly dated into
        -- existence; a later backfill slice must replace this
        -- guard explicitly, never bypass it ad hoc. This guard
        -- alone does not prove the rest of the commit bundle:
        -- the quota conversion and ledger entries are the
        -- caller's transaction, re-required at commit by the
        -- deferred validator.
        IF NEW.state <> 'present'
            OR NEW.generation <> 0
            OR num_nonnulls(
                NEW.requested_by_account_id, NEW.deletion_cause,
                NEW.delete_mode, NEW.requested_at,
                NEW.recovery_deadline_at,
                NEW.provider_deleted_bytes, NEW.provider_failure,
                NEW.deleted_at, NEW.last_operation_id,
                NEW.last_operation_kind, NEW.last_operation_cause,
                NEW.last_operation_actor_account_id
            ) <> 0
            OR NEW.last_event_at
                > clock_timestamp() + interval '60 seconds'
            OR NEW.last_event_at
                < clock_timestamp() - interval '300 seconds'
        THEN
            PERFORM app.guard_fail();
        END IF;
        SELECT 1 INTO upload_found
            FROM app.space_item_uploads
            WHERE space_id = NEW.space_id
                AND item_id = NEW.item_id
                AND state = 'committed'
                AND actor_account_id = NEW.added_by_account_id
                AND quota_bytes = NEW.quota_bytes
                AND committed_at = NEW.last_event_at
            FOR SHARE;
        IF upload_found IS NULL THEN
            PERFORM app.guard_fail();
        END IF;
    ELSE
        -- CAS step common to every transition: the generation
        -- advances exactly one step and the space, item, adding
        -- actor and quota total are immutable, so a no-write
        -- exact retry never reaches this update and a replayed
        -- write fails on the generation alone. The event
        -- instant never moves backwards and stays inside the
        -- database clock window.
        IF NEW.generation <> OLD.generation + 1
            OR NEW.space_id <> OLD.space_id
            OR NEW.item_id <> OLD.item_id
            OR NEW.added_by_account_id
                <> OLD.added_by_account_id
            OR NEW.quota_bytes <> OLD.quota_bytes
            OR NEW.last_event_at < OLD.last_event_at
            OR NEW.last_event_at
                > clock_timestamp() + interval '60 seconds'
            OR NEW.last_event_at
                < clock_timestamp() - interval '300 seconds'
        THEN
            PERFORM app.guard_fail();
        END IF;
        -- Exactly one of seven closed transitions. A deletion
        -- request leaves present with the request instant equal
        -- to the event instant, no provider progress and a fresh
        -- operation identifier: into the hold with delete_mode
        -- null, or straight to pending under the immediate
        -- mode. A restore leaves the hold before its deadline
        -- carrying the restore kind explicitly (the present
        -- matrix alone also allows no last operation, which
        -- must never pass as a restore) with a fresh operation
        -- identifier; the current-owner demand is checked
        -- separately below. Hold expiry
        -- enters pending at or after the deadline setting
        -- delete_mode to the recovery mode, keeping the other
        -- request axes, deadline and last operation exact and
        -- recording no progress yet. A provider write stays pending
        -- keeping the request axes, deadline and last operation
        -- exact, records progress for the first time (zero
        -- included) or a non-decreasing deleted count, and
        -- either advances the deleted count, records it first,
        -- or changes the failure: repeating the same deleted
        -- count with the same failure is the no-change outcome
        -- and belongs to the observation self-loop, a temporary
        -- failure never downgrades a definitive one, and the
        -- same deleted count never clears a recorded failure.
        -- Completion enters deleted at the event instant
        -- clearing progress, failure and deadline. The
        -- observation self-loop keeps every axis exact at a
        -- strictly later event instant; in the hold the state
        -- matrix keeps that instant before the deadline.
        IF NOT (
            (
                OLD.state = 'present'
                AND NEW.state = 'recovery_hold'
                AND NEW.delete_mode IS NULL
                AND NEW.requested_at = NEW.last_event_at
                AND NEW.provider_deleted_bytes IS NULL
                AND NEW.provider_failure IS NULL
                AND NEW.last_operation_id
                    IS DISTINCT FROM OLD.last_operation_id
            )
            OR (
                OLD.state = 'present'
                AND NEW.state = 'delete_pending_provider'
                AND NEW.delete_mode = 'immediate'
                AND NEW.requested_at = NEW.last_event_at
                AND NEW.provider_deleted_bytes IS NULL
                AND NEW.provider_failure IS NULL
                AND NEW.last_operation_id
                    IS DISTINCT FROM OLD.last_operation_id
            )
            OR (
                OLD.state = 'recovery_hold'
                AND NEW.state = 'present'
                AND NEW.last_event_at < OLD.recovery_deadline_at
                AND NEW.last_operation_kind = 'restore'
                AND NEW.last_operation_id
                    IS DISTINCT FROM OLD.last_operation_id
            )
            OR (
                OLD.state = 'recovery_hold'
                AND NEW.state = 'delete_pending_provider'
                AND NEW.last_event_at >= OLD.recovery_deadline_at
                AND NEW.requested_by_account_id
                    = OLD.requested_by_account_id
                AND NEW.deletion_cause = OLD.deletion_cause
                AND NEW.delete_mode = 'recovery_24h'
                AND NEW.requested_at = OLD.requested_at
                AND NEW.recovery_deadline_at
                    = OLD.recovery_deadline_at
                AND NEW.provider_deleted_bytes IS NULL
                AND NEW.provider_failure IS NULL
                AND NEW.last_operation_id = OLD.last_operation_id
                AND NEW.last_operation_kind
                    = OLD.last_operation_kind
                AND NEW.last_operation_cause
                    = OLD.last_operation_cause
                AND NEW.last_operation_actor_account_id
                    = OLD.last_operation_actor_account_id
            )
            OR (
                OLD.state = 'delete_pending_provider'
                AND NEW.state = 'delete_pending_provider'
                AND NEW.requested_by_account_id
                    = OLD.requested_by_account_id
                AND NEW.deletion_cause = OLD.deletion_cause
                AND NEW.delete_mode = OLD.delete_mode
                AND NEW.requested_at = OLD.requested_at
                AND NEW.recovery_deadline_at
                    IS NOT DISTINCT FROM OLD.recovery_deadline_at
                AND NEW.last_operation_id = OLD.last_operation_id
                AND NEW.last_operation_kind
                    = OLD.last_operation_kind
                AND NEW.last_operation_cause
                    = OLD.last_operation_cause
                AND NEW.last_operation_actor_account_id
                    = OLD.last_operation_actor_account_id
                AND NEW.provider_deleted_bytes IS NOT NULL
                AND (
                    OLD.provider_deleted_bytes IS NULL
                    OR NEW.provider_deleted_bytes
                        >= OLD.provider_deleted_bytes
                )
                AND (
                    OLD.provider_deleted_bytes IS NULL
                    OR NEW.provider_deleted_bytes
                        > OLD.provider_deleted_bytes
                    OR NEW.provider_failure
                        IS DISTINCT FROM OLD.provider_failure
                )
                AND NOT (
                    OLD.provider_failure = 'definitive_failure'
                    AND NEW.provider_failure = 'temporary_failure'
                )
                AND NOT (
                    OLD.provider_deleted_bytes IS NOT NULL
                    AND NEW.provider_deleted_bytes
                        = OLD.provider_deleted_bytes
                    AND OLD.provider_failure IS NOT NULL
                    AND NEW.provider_failure IS NULL
                )
            )
            OR (
                OLD.state = 'delete_pending_provider'
                AND NEW.state = 'deleted'
                AND NEW.deleted_at = NEW.last_event_at
                AND NEW.requested_by_account_id
                    = OLD.requested_by_account_id
                AND NEW.deletion_cause = OLD.deletion_cause
                AND NEW.delete_mode = OLD.delete_mode
                AND NEW.requested_at = OLD.requested_at
                AND NEW.recovery_deadline_at IS NULL
                AND NEW.provider_deleted_bytes IS NULL
                AND NEW.provider_failure IS NULL
                AND NEW.last_operation_id = OLD.last_operation_id
                AND NEW.last_operation_kind
                    = OLD.last_operation_kind
                AND NEW.last_operation_cause
                    = OLD.last_operation_cause
                AND NEW.last_operation_actor_account_id
                    = OLD.last_operation_actor_account_id
            )
            OR (
                NEW.state = OLD.state
                AND NEW.last_event_at > OLD.last_event_at
                AND NEW.requested_by_account_id
                    IS NOT DISTINCT FROM
                        OLD.requested_by_account_id
                AND NEW.deletion_cause
                    IS NOT DISTINCT FROM OLD.deletion_cause
                AND NEW.delete_mode
                    IS NOT DISTINCT FROM OLD.delete_mode
                AND NEW.requested_at
                    IS NOT DISTINCT FROM OLD.requested_at
                AND NEW.recovery_deadline_at
                    IS NOT DISTINCT FROM OLD.recovery_deadline_at
                AND NEW.provider_deleted_bytes
                    IS NOT DISTINCT FROM
                        OLD.provider_deleted_bytes
                AND NEW.provider_failure
                    IS NOT DISTINCT FROM OLD.provider_failure
                AND NEW.deleted_at
                    IS NOT DISTINCT FROM OLD.deleted_at
                AND NEW.last_operation_id
                    IS NOT DISTINCT FROM OLD.last_operation_id
                AND NEW.last_operation_kind
                    IS NOT DISTINCT FROM OLD.last_operation_kind
                AND NEW.last_operation_cause
                    IS NOT DISTINCT FROM OLD.last_operation_cause
                AND NEW.last_operation_actor_account_id
                    IS NOT DISTINCT FROM
                        OLD.last_operation_actor_account_id
            )
        ) THEN
            PERFORM app.guard_fail();
        END IF;
        -- Restore is owner-only in the database itself: the
        -- last-operation actor of a hold-to-present transition
        -- must be the current space owner, read under a share
        -- lock so a concurrent owner transfer serialises. No
        -- other transition demands the current owner, the epoch
        -- or the policy version: request, expiry, provider
        -- writes, completion and observation stay lawful across
        -- a transfer or fence advance, exactly as the domain
        -- rehydrates against the historical binding for those
        -- paths, and their authorization is the caller's side.
        IF OLD.state = 'recovery_hold'
            AND NEW.state = 'present'
        THEN
            SELECT owner_account_id INTO space_owner
                FROM app.spaces
                WHERE space_id = NEW.space_id FOR SHARE;
            IF space_owner IS NULL
                OR space_owner IS DISTINCT FROM
                    NEW.last_operation_actor_account_id
            THEN
                PERFORM app.guard_fail();
            END IF;
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_space_item_deletions_guard
    BEFORE INSERT OR UPDATE OR DELETE ON app.space_item_deletions
    FOR EACH ROW EXECUTE FUNCTION app.guard_space_item_deletions();

-- The deferred commit validator runs at commit, after the whole
-- bundle, so the ledger entry, the quota state move and the
-- upload commit may be written in bundle order around this row.
-- Per queued snapshot it re-requires the space operation ledger
-- entry of the snapshot last operation when present, so an
-- intermediate operation dropped from the ledger cannot commit
-- behind a later one, and the committed upload row of slice
-- 0009 binding the exact space, item, adding actor and quota
-- total with its commit instant no later than the snapshot
-- event instant. The ledger fingerprint, family, kind, outcome,
-- resulting generation and recorded instant are not compared:
-- slice 0001 closes none of those text axes for this family,
-- only their pattern, so no string taxonomy is invented and
-- permanent deduplication stays the caller ledger protocol. The
-- quota state correspondence is judged on the final row only:
-- the row is re-read by primary key and the correspondence
-- applies only when the re-read generation equals the snapshot
-- generation, so an intermediate snapshot of a multi-transition
-- bundle is never judged against the final quota state. The
-- quota entry is bound to the one committed upload row of
-- slice 0009 (the exact space, item, adding actor and quota
-- total, commit instant no later than the snapshot event
-- instant): the item entry of this item in this space with
-- bytes exactly the quota total whose upload identifier,
-- reserve operation, actor and owner-at-reserve axes equal
-- that upload row on every axis. Exactly one entry may carry
-- that full binding, across every ledger, and that one entry
-- must be in the state the final row demands -- used while
-- the item is present, in the hold or pending provider, and
-- released under the item-deleted cause once deleted -- so a
-- duplicate entry in another ledger, bound or in the demanded
-- state alone, can never stand in for the real entry or hide
-- beside it. The ledger account axis is deliberately not
-- pinned: a transfer of slice 0006 moves the entry to the new
-- owner's ledger while keeping every binding axis above
-- exact, and this row keeps the historical binding. The
-- converted and released instants are not compared with the
-- deletion instants. The caller must never force this
-- constraint trigger immediate (SET CONSTRAINTS) and then
-- mutate the quota entry, the ledger entries or the upload row
-- in the same transaction: the correspondence is judged when
-- the trigger runs, and a later mutation in that transaction,
-- or in a later quota-only transaction, is re-judged only at
-- the next deletion write (never once the row stops moving).
-- This validator alone is not the whole of domain rehydrate:
-- the transition history is ensured by the guard at write time
-- and is not rescanned here, so validator plus guard plus the
-- CHECK matrices together mirror the committed state. The
-- trigger sits on the deletion table only, so a committed item
-- with no deletion row is invisible here: no genesis deletion
-- row is mandatory, but a commit bundle that wrote this row
-- without its ledger entry or quota correspondence cannot
-- commit.
CREATE FUNCTION app.validate_space_item_deletion()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    c_generation bigint;
    c_state text;
    quota_bound_count bigint;
    quota_state_count bigint;
BEGIN
    IF NEW.last_operation_id IS NOT NULL
        AND NOT EXISTS (
            SELECT 1
            FROM app.space_operation_ledger_entries
            WHERE space_id = NEW.space_id
                AND operation_id = NEW.last_operation_id
        )
    THEN
        PERFORM app.guard_fail();
    END IF;
    IF (NOT EXISTS (
        SELECT 1
        FROM app.space_item_uploads
        WHERE space_id = NEW.space_id
            AND item_id = NEW.item_id
            AND state = 'committed'
            AND actor_account_id = NEW.added_by_account_id
            AND quota_bytes = NEW.quota_bytes
            AND committed_at <= NEW.last_event_at
    )) THEN
        PERFORM app.guard_fail();
    END IF;
    SELECT generation, state INTO c_generation, c_state
        FROM app.space_item_deletions
        WHERE space_id = NEW.space_id
            AND item_id = NEW.item_id;
    SELECT count(*),
           count(*) FILTER (
               WHERE (
                   (
                       c_state IN (
                           'present', 'recovery_hold',
                           'delete_pending_provider'
                       )
                       AND quota_entry.state = 'used'
                   )
                   OR (
                       c_state = 'deleted'
                       AND quota_entry.state = 'released'
                       AND quota_entry.release_cause
                           = 'item_deleted'
                   )
               )
           )
        INTO quota_bound_count, quota_state_count
        FROM app.account_quota_ledger_entries AS quota_entry
        JOIN app.space_item_uploads AS committed_upload
            ON committed_upload.space_id = NEW.space_id
            AND committed_upload.item_id = NEW.item_id
            AND committed_upload.state = 'committed'
            AND committed_upload.actor_account_id
                = NEW.added_by_account_id
            AND committed_upload.quota_bytes = NEW.quota_bytes
            AND committed_upload.committed_at
                <= NEW.last_event_at
            AND quota_entry.upload_id
                = committed_upload.upload_id
            AND quota_entry.reserve_operation_id
                = committed_upload.reserve_operation_id
            AND quota_entry.actor_account_id
                = committed_upload.actor_account_id
            AND quota_entry.owner_at_reserve_account_id
                = committed_upload.owner_at_reserve_account_id
        WHERE quota_entry.entry_kind = 'item'
            AND quota_entry.entry_id = NEW.item_id
            AND quota_entry.space_id = NEW.space_id
            AND quota_entry.bytes = NEW.quota_bytes;
    IF c_generation IS NULL
        OR (
            c_generation = NEW.generation
            AND (
                quota_bound_count <> 1
                OR quota_state_count <> 1
            )
        )
    THEN
        PERFORM app.guard_fail();
    END IF;
    RETURN NULL;
END;
$$;

CREATE CONSTRAINT TRIGGER trg_space_item_deletions_valid
    AFTER INSERT OR UPDATE ON app.space_item_deletions
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION app.validate_space_item_deletion();

COMMIT;
