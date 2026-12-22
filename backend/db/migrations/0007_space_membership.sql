-- DuetVault space membership schema, slice 0007.
-- DRAFT / NHAP: NOT APPLIED, NOT PARSER-VERIFIED.
-- Chua ap dung vao bat ky co so du lieu nao, chua duoc kiem chung
-- bang trinh phan tich cu phap cua PostgreSQL 17, va khong phai
-- bang chung cho bat ky cong kiem soat nao (khong tick gate, khong
-- phai bang chung G0/G1).
-- Target dialect: PostgreSQL 17, plain SQL only. Applies only
-- after slice 0001 (schema app, accounts, spaces, space_invites
-- and app.guard_fail must exist). No ALTER: this slice only adds
-- its one table, indexes, guard functions and triggers.
-- No roles, no grants, no migration runner, no dependencies here:
-- those belong to a later slice with a real database.
-- Identifiers are application-generated uuid values supplied
-- explicitly by the caller; every value is supplied, none implied.
-- All instants are timestamptz at whole seconds. Closed value
-- sets are text plus CHECK constraints. This slice stores
-- identifiers, closed kinds and causes, fence counters and
-- instants only: who the one non-owner member of a space is, how
-- they joined, and how the most recent departure happened, never
-- user-facing content and never credential or vault material.
-- One membership row per space, flattening the domain
-- SpaceMembershipRecord: the current member tuple, the last
-- departure tuple and the last operation fingerprint (join,
-- revoke, leave or system departure) with its base and expected
-- epoch and policy-version fence. The space owner, lifecycle
-- phase and the live fence counters stay on the spaces row of
-- slice 0001 and are cross-checked, never duplicated here; there
-- is no joined-space count and no cap in this table. Device,
-- invite, join-attempt and watermark-alias identifiers are
-- opaque uuid values with no foreign key: the invite tuple is
-- rechecked against space_invites by the guards instead, and the
-- device and alias registries belong to other slices. There is
-- no updated_at: last_event_at is that axis, and it is also the
-- recorded instant of the last operation.
-- State guards (end of file) enforce, in the database itself:
-- M-B1 genesis insert only (generation 1, empty tuples, event
-- instant equal to the space creation instant under a share
-- lock, inside the database clock window), CAS update exactly
-- one generation step with a fresh operation identifier, the
-- event instant never moving backwards and inside the clock
-- window, exactly one of the four closed transitions (join from
-- no current member keeping the departure tuple, or a departure
-- clearing the exact current tuple into the new departure
-- tuple), outer axes immutable, no no-change write and no
-- DELETE; M-B2 update preconditions under a share lock on the
-- space row (owner continuity with the single ownership-transfer
-- exception, live fence at or past the expected fence, and the
-- recorded invite tuple present for this space, member and join
-- attempt with a pending or accepted outcome at write time);
-- M-B3 the write protocol and lock order the guards rely on
-- (ledger heads of layers 1, 2, 4, 4b, 4c and 4d locked before
-- the layer 5 source aggregates -- space row first, membership
-- row second, invite row third -- and audit, outbox and
-- operation-ledger entries written only after layer 5, one
-- transaction per bundle, exact retry writes nothing; see
-- design note); M-B4 the
-- closed CHECK matrices (all-or-none current, departure and
-- last-operation tuples, kind-bound method, choice and system
-- cause axes, fence relations, generation floors per shape, and
-- the exact state-to-last-operation tuple reflection); M-B5 the
-- deferred commit validator (owner continuity, fence at or past
-- expected, current member never the owner, current and
-- departure invites accepted exactly, last operation reflected);
-- M-B6 slice conventions (uuid, clock window at genesis and at
-- every recorded transition, generic guard errors, no defaults).
-- Lifecycle phase gating, key-provision assertion minting,
-- joined-slot quota, watermark alias issuance, permanent
-- deduplication and the audit and notification effects are the
-- caller's side; see design note.

BEGIN;

-- ---------------------------------------------------------------------
-- space_memberships: one row per space. The row holds the CAS
-- generation starting at 1 for the empty genesis, the last event
-- instant, the current member tuple (account, joined instant,
-- opaque watermark alias, invite and join attempt), the last
-- departure tuple (account, alias, invite, attempt, closed cause
-- and departed instant) and the last operation fingerprint
-- flattened into kind, identifier, owner and member accounts,
-- the acting device (the owner's on join and revoke, the
-- member's on leave and system departure), invite, attempt and
-- alias axes, the reauthentication method axis that only a
-- revoke carries, the leave choice axis that only a leave or a
-- system departure carries, the system cause axis that only a
-- system departure carries, and the base and expected fence.
-- Only the most recent departure is kept; the full history
-- belongs to the audit log and the caller ledgers. A departure
-- whose cause is the deleted-space system cause is terminal for
-- joins: no current member may ever sit beside it.
-- ---------------------------------------------------------------------
CREATE TABLE app.space_memberships (
    space_id uuid NOT NULL,
    generation bigint NOT NULL,
    last_event_at timestamptz NOT NULL,
    current_account_id uuid,
    current_joined_at timestamptz,
    current_watermark_alias_id uuid,
    current_invite_id uuid,
    current_join_attempt_id uuid,
    last_departure_account_id uuid,
    last_departure_watermark_alias_id uuid,
    last_departure_invite_id uuid,
    last_departure_join_attempt_id uuid,
    last_departure_cause text,
    last_departure_at timestamptz,
    last_operation_kind text,
    last_operation_id uuid,
    last_operation_owner_account_id uuid,
    last_operation_member_account_id uuid,
    last_operation_device_id uuid,
    last_operation_invite_id uuid,
    last_operation_join_attempt_id uuid,
    last_operation_watermark_alias_id uuid,
    last_operation_reauth_method text,
    last_operation_leave_choice text,
    last_operation_system_cause text,
    last_operation_base_epoch bigint,
    last_operation_base_policy_version bigint,
    last_operation_expected_epoch bigint,
    last_operation_expected_policy_version bigint,
    CONSTRAINT pk_space_memberships
        PRIMARY KEY (space_id),
    CONSTRAINT fk_space_memberships_space
        FOREIGN KEY (space_id)
        REFERENCES app.spaces (space_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_space_memberships_current_account
        FOREIGN KEY (current_account_id)
        REFERENCES app.accounts (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_space_memberships_last_departure_account
        FOREIGN KEY (last_departure_account_id)
        REFERENCES app.accounts (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_space_memberships_last_operation_owner_account
        FOREIGN KEY (last_operation_owner_account_id)
        REFERENCES app.accounts (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_space_memberships_last_operation_member_account
        FOREIGN KEY (last_operation_member_account_id)
        REFERENCES app.accounts (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT ck_space_memberships_ids_not_nil CHECK (
        space_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND current_account_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND current_watermark_alias_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND current_invite_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND current_join_attempt_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND last_departure_account_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND last_departure_watermark_alias_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND last_departure_invite_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND last_departure_join_attempt_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND last_operation_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND last_operation_owner_account_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND last_operation_member_account_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND last_operation_device_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND last_operation_invite_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND last_operation_join_attempt_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND last_operation_watermark_alias_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
    ),
    CONSTRAINT ck_space_memberships_generation
        CHECK (generation BETWEEN 1 AND 1000000000),
    CONSTRAINT ck_space_memberships_whole_seconds CHECK (
        EXTRACT(EPOCH FROM last_event_at)
            = FLOOR(EXTRACT(EPOCH FROM last_event_at))
        AND (current_joined_at IS NULL
            OR EXTRACT(EPOCH FROM current_joined_at)
                = FLOOR(EXTRACT(EPOCH FROM current_joined_at)))
        AND (last_departure_at IS NULL
            OR EXTRACT(EPOCH FROM last_departure_at)
                = FLOOR(EXTRACT(EPOCH FROM last_departure_at)))
    ),
    CONSTRAINT ck_space_memberships_current_matrix CHECK (
        num_nonnulls(
            current_account_id, current_joined_at,
            current_watermark_alias_id, current_invite_id,
            current_join_attempt_id
        ) IN (0, 5)
    ),
    CONSTRAINT ck_space_memberships_departure_matrix CHECK (
        num_nonnulls(
            last_departure_account_id,
            last_departure_watermark_alias_id,
            last_departure_invite_id,
            last_departure_join_attempt_id,
            last_departure_cause, last_departure_at
        ) IN (0, 6)
    ),
    CONSTRAINT ck_space_memberships_departure_cause CHECK (
        last_departure_cause IS NULL
        OR last_departure_cause IN (
            'revoked', 'left_keep_items',
            'left_withdraw_own_items',
            'system_space_recovered_after_deletion',
            'system_ownership_transfer_committed',
            'system_member_account_closed',
            'system_space_deleted'
        )
    ),
    CONSTRAINT ck_space_memberships_operation_kind CHECK (
        last_operation_kind IS NULL
        OR last_operation_kind IN (
            'join', 'revoke', 'leave', 'system_departure'
        )
    ),
    -- The last-operation core axes are all-or-none with the
    -- kind: genesis carries no operation axis at all, and every
    -- recorded operation carries its identifier, both parties,
    -- the acting device, the invite, attempt and alias axes and
    -- the whole base and expected fence.
    CONSTRAINT ck_space_memberships_operation_matrix CHECK (
        (
            last_operation_kind IS NULL
            AND num_nonnulls(
                last_operation_id,
                last_operation_owner_account_id,
                last_operation_member_account_id,
                last_operation_device_id,
                last_operation_invite_id,
                last_operation_join_attempt_id,
                last_operation_watermark_alias_id,
                last_operation_reauth_method,
                last_operation_leave_choice,
                last_operation_system_cause,
                last_operation_base_epoch,
                last_operation_base_policy_version,
                last_operation_expected_epoch,
                last_operation_expected_policy_version
            ) = 0
        )
        OR (
            last_operation_kind IS NOT NULL
            AND num_nonnulls(
                last_operation_id,
                last_operation_owner_account_id,
                last_operation_member_account_id,
                last_operation_device_id,
                last_operation_invite_id,
                last_operation_join_attempt_id,
                last_operation_watermark_alias_id,
                last_operation_base_epoch,
                last_operation_base_policy_version,
                last_operation_expected_epoch,
                last_operation_expected_policy_version
            ) = 11
        )
    ),
    -- The kind-bound axes, both directions: the reauthentication
    -- method exists exactly on a revoke, the leave choice
    -- exactly on a leave or a system departure, and the system
    -- cause exactly on a system departure. Withdrawing own items
    -- on a system departure belongs only to the closed member
    -- account; every other system cause keeps the items.
    CONSTRAINT ck_space_memberships_operation_axes CHECK (
        (
            last_operation_kind = 'join'
            AND num_nonnulls(
                last_operation_reauth_method,
                last_operation_leave_choice,
                last_operation_system_cause
            ) = 0
        )
        OR (
            last_operation_kind = 'revoke'
            AND num_nonnulls(last_operation_reauth_method) = 1
            AND num_nonnulls(
                last_operation_leave_choice,
                last_operation_system_cause
            ) = 0
            AND last_operation_reauth_method IN (
                'vault_password', 'biometric_current_set'
            )
        )
        OR (
            last_operation_kind = 'leave'
            AND num_nonnulls(last_operation_leave_choice) = 1
            AND num_nonnulls(
                last_operation_reauth_method,
                last_operation_system_cause
            ) = 0
            AND last_operation_leave_choice IN (
                'keep_items', 'withdraw_own_items'
            )
        )
        OR (
            last_operation_kind = 'system_departure'
            AND num_nonnulls(
                last_operation_leave_choice,
                last_operation_system_cause
            ) = 2
            AND num_nonnulls(last_operation_reauth_method) = 0
            AND last_operation_leave_choice IN (
                'keep_items', 'withdraw_own_items'
            )
            AND last_operation_system_cause IN (
                'space_recovered_after_deletion',
                'ownership_transfer_committed',
                'member_account_closed',
                'space_deleted'
            )
            AND (
                last_operation_leave_choice = 'keep_items'
                OR last_operation_system_cause
                    = 'member_account_closed'
            )
        )
        OR (
            last_operation_kind IS NULL
            AND num_nonnulls(
                last_operation_reauth_method,
                last_operation_leave_choice,
                last_operation_system_cause
            ) = 0
        )
    ),
    -- The fingerprint fence: the owner is never the member, the
    -- epoch axes stay in the u32 domain and the policy axes in
    -- the generation domain, a join keeps the epoch and advances
    -- the policy version by one, and every departure advances
    -- both by one.
    CONSTRAINT ck_space_memberships_operation_fence CHECK (
        (
            last_operation_kind IS NULL
            AND num_nonnulls(
                last_operation_base_epoch,
                last_operation_base_policy_version,
                last_operation_expected_epoch,
                last_operation_expected_policy_version
            ) = 0
        )
        OR (
            last_operation_kind IS NOT NULL
            AND num_nonnulls(
                last_operation_base_epoch,
                last_operation_base_policy_version,
                last_operation_expected_epoch,
                last_operation_expected_policy_version,
                last_operation_owner_account_id,
                last_operation_member_account_id
            ) = 6
            AND last_operation_owner_account_id
                <> last_operation_member_account_id
            AND last_operation_base_epoch
                BETWEEN 1 AND 4294967295
            AND last_operation_expected_epoch
                BETWEEN 1 AND 4294967295
            AND last_operation_base_policy_version
                BETWEEN 1 AND 1000000000
            AND last_operation_expected_policy_version
                BETWEEN 1 AND 1000000000
            AND (
                (
                    last_operation_kind = 'join'
                    AND last_operation_expected_epoch
                        = last_operation_base_epoch
                    AND last_operation_expected_policy_version
                        = last_operation_base_policy_version + 1
                )
                OR (
                    last_operation_kind IN (
                        'revoke', 'leave', 'system_departure'
                    )
                    AND last_operation_expected_epoch
                        = last_operation_base_epoch + 1
                    AND last_operation_expected_policy_version
                        = last_operation_base_policy_version + 1
                )
            )
        )
    ),
    -- The generation floor per shape: the empty genesis is
    -- exactly generation 1 with no operation, a first join at
    -- least 2, a departure with nobody current at least 3, and
    -- a rejoin beside a recorded departure at least 4. No other
    -- combination of current, departure and operation presence
    -- is a lawful record.
    CONSTRAINT ck_space_memberships_shape CHECK (
        (
            current_account_id IS NULL
            AND last_departure_account_id IS NULL
            AND last_operation_kind IS NULL
            AND generation = 1
        )
        OR (
            current_account_id IS NOT NULL
            AND last_departure_account_id IS NULL
            AND last_operation_kind IS NOT NULL
            AND generation >= 2
        )
        OR (
            current_account_id IS NULL
            AND last_departure_account_id IS NOT NULL
            AND last_operation_kind IS NOT NULL
            AND generation >= 3
        )
        OR (
            current_account_id IS NOT NULL
            AND last_departure_account_id IS NOT NULL
            AND last_operation_kind IS NOT NULL
            AND generation >= 4
        )
    ),
    -- The state reflects the last operation exactly: a join is
    -- the current tuple joined at the event instant, and every
    -- departure kind is the departure tuple with the cause its
    -- kind, choice or system cause dictates, departed at the
    -- event instant, with nobody current.
    CONSTRAINT ck_space_memberships_state_operation CHECK (
        (
            last_operation_kind IS NULL
            AND current_account_id IS NULL
            AND last_departure_account_id IS NULL
        )
        OR (
            last_operation_kind = 'join'
            AND current_account_id IS NOT NULL
            AND current_account_id
                IS NOT DISTINCT FROM
                    last_operation_member_account_id
            AND current_watermark_alias_id
                IS NOT DISTINCT FROM
                    last_operation_watermark_alias_id
            AND current_invite_id
                IS NOT DISTINCT FROM last_operation_invite_id
            AND current_join_attempt_id
                IS NOT DISTINCT FROM
                    last_operation_join_attempt_id
            AND current_joined_at = last_event_at
        )
        OR (
            last_operation_kind = 'revoke'
            AND current_account_id IS NULL
            AND last_departure_account_id IS NOT NULL
            AND last_departure_account_id
                IS NOT DISTINCT FROM
                    last_operation_member_account_id
            AND last_departure_watermark_alias_id
                IS NOT DISTINCT FROM
                    last_operation_watermark_alias_id
            AND last_departure_invite_id
                IS NOT DISTINCT FROM last_operation_invite_id
            AND last_departure_join_attempt_id
                IS NOT DISTINCT FROM
                    last_operation_join_attempt_id
            AND last_departure_cause = 'revoked'
            AND last_departure_at = last_event_at
        )
        OR (
            last_operation_kind = 'leave'
            AND current_account_id IS NULL
            AND last_departure_account_id IS NOT NULL
            AND last_departure_account_id
                IS NOT DISTINCT FROM
                    last_operation_member_account_id
            AND last_departure_watermark_alias_id
                IS NOT DISTINCT FROM
                    last_operation_watermark_alias_id
            AND last_departure_invite_id
                IS NOT DISTINCT FROM last_operation_invite_id
            AND last_departure_join_attempt_id
                IS NOT DISTINCT FROM
                    last_operation_join_attempt_id
            AND (
                (
                    last_operation_leave_choice = 'keep_items'
                    AND last_departure_cause = 'left_keep_items'
                )
                OR (
                    last_operation_leave_choice
                        = 'withdraw_own_items'
                    AND last_departure_cause
                        = 'left_withdraw_own_items'
                )
            )
            AND last_departure_at = last_event_at
        )
        OR (
            last_operation_kind = 'system_departure'
            AND current_account_id IS NULL
            AND last_departure_account_id IS NOT NULL
            AND last_departure_account_id
                IS NOT DISTINCT FROM
                    last_operation_member_account_id
            AND last_departure_watermark_alias_id
                IS NOT DISTINCT FROM
                    last_operation_watermark_alias_id
            AND last_departure_invite_id
                IS NOT DISTINCT FROM last_operation_invite_id
            AND last_departure_join_attempt_id
                IS NOT DISTINCT FROM
                    last_operation_join_attempt_id
            AND (
                (
                    last_operation_system_cause
                        = 'space_recovered_after_deletion'
                    AND last_departure_cause
                        = 'system_space_recovered_after_deletion'
                )
                OR (
                    last_operation_system_cause
                        = 'ownership_transfer_committed'
                    AND last_departure_cause
                        = 'system_ownership_transfer_committed'
                )
                OR (
                    last_operation_system_cause
                        = 'member_account_closed'
                    AND last_departure_cause
                        = 'system_member_account_closed'
                )
                OR (
                    last_operation_system_cause = 'space_deleted'
                    AND last_departure_cause
                        = 'system_space_deleted'
                )
            )
            AND last_departure_at = last_event_at
        )
    ),
    -- A current join beside a recorded departure reuses none of
    -- its watermark alias, invite or join attempt, whoever the
    -- new member is; the departure never postdates the join; a
    -- deleted space admits no current member at all; and the
    -- same account is never current again after its account
    -- closed or after it left by becoming the owner.
    CONSTRAINT ck_space_memberships_current_departure CHECK (
        current_account_id IS NULL
        OR last_departure_account_id IS NULL
        OR (
            num_nonnulls(
                current_watermark_alias_id, current_invite_id,
                current_join_attempt_id, current_joined_at,
                last_departure_watermark_alias_id,
                last_departure_invite_id,
                last_departure_join_attempt_id,
                last_departure_cause, last_departure_at
            ) = 9
            AND current_watermark_alias_id
                <> last_departure_watermark_alias_id
            AND current_invite_id <> last_departure_invite_id
            AND current_join_attempt_id
                <> last_departure_join_attempt_id
            AND last_departure_at <= current_joined_at
            AND last_departure_cause <> 'system_space_deleted'
            AND (
                current_account_id <> last_departure_account_id
                OR last_departure_cause NOT IN (
                    'system_member_account_closed',
                    'system_ownership_transfer_committed'
                )
            )
        )
    ),
    CONSTRAINT ck_space_memberships_instants CHECK (
        (current_joined_at IS NULL
            OR current_joined_at <= last_event_at)
        AND (last_departure_at IS NULL
            OR last_departure_at <= last_event_at)
    )
);

-- One invite is the current join of at most one space, and the
-- last departure of at most one space: the invite tuple checks
-- in the guards bind an invite to its space, and these partial
-- uniques are the concurrency arbiter across spaces. The alias,
-- attempt and operation axes carry no unique: alias and attempt
-- reuse against the recorded departure is a CHECK above, and
-- permanent operation deduplication belongs to the caller
-- ledgers.
CREATE UNIQUE INDEX uq_space_memberships_current_invite
    ON app.space_memberships (current_invite_id)
    WHERE current_invite_id IS NOT NULL;

CREATE UNIQUE INDEX uq_space_memberships_last_departure_invite
    ON app.space_memberships (last_departure_invite_id)
    WHERE last_departure_invite_id IS NOT NULL;

CREATE INDEX ix_space_memberships_current_account
    ON app.space_memberships (current_account_id, space_id)
    WHERE current_account_id IS NOT NULL;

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
-- exactly two points: the genesis event instant and every
-- recorded transition instant, each no more than 60 seconds
-- ahead of, or 300 seconds behind, the database clock, so a
-- caller cannot future-date or backdate a join or a departure;
-- the database clock is the time truth. A transaction that
-- waits longer than that window must fail and retry with a
-- fresh instant; the no-write exact-retry outcome never writes,
-- so it is unaffected.
-- Write protocol inside one bundle transaction: ledger heads
-- and entries are distinct steps. The heads of layers 1
-- (account operation), 2 (space operation), 4 (device and
-- directive), 4b (account audit), 4c (space audit) and 4d
-- (quota) that the bundle touches are locked and written in
-- layer order before the layer 5 source aggregates; within
-- layer 5 the space row comes first (lifecycle transition,
-- fence and any owner transfer applied and share-locked), the
-- membership row second, the invite row third (the accepted
-- outcome recorded after a join); audit entries, outbox
-- entries and operation-ledger entries are written only after
-- layer 5, never locking a ledger head for the first time at
-- that step. The guards rely on that order: the membership
-- guard reads the live owner and fence under the share lock,
-- blocks only a fence that has not reached the expected fence
-- (reaching it does not by itself prove the bundle lifecycle
-- transition happened), and admits a still-pending invite
-- outcome on a join, and the deferred validator rechecks the
-- accepted outcome at commit. Several transitions in one
-- transaction repeat the CAS pair in effect order. Unique
-- indexes are the final arbiter under concurrency; no upsert
-- anywhere, and a unique conflict is a distinct PostgreSQL
-- error, not the generic guard error: the caller rolls back,
-- maps it to a generic outward code with constraint detail
-- redacted, and reclassifies in a fresh transaction.
-- ---------------------------------------------------------------------
CREATE FUNCTION app.guard_space_memberships()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    space_owner uuid;
    space_epoch bigint;
    space_policy bigint;
    space_created timestamptz;
BEGIN
    IF TG_OP = 'DELETE' THEN
        PERFORM app.guard_fail();
    ELSIF TG_OP = 'INSERT' THEN
        -- Genesis row only: generation 1, no current member, no
        -- departure and no recorded operation, with the event
        -- instant inside the database clock window. The event
        -- instant must equal the space creation instant, read
        -- under a share lock so a concurrent owner transfer
        -- serialises, so a late genesis for a space created
        -- outside the clock window cannot be backdated or
        -- freshly dated into existence; a later backfill slice
        -- must replace this guard explicitly, never bypass it
        -- ad hoc. The genesis bundle creates the space, its
        -- lifecycle, invite slot, configuration and this row in
        -- one transaction; this guard alone does not prove the
        -- rest of the bundle.
        IF NEW.generation <> 1
            OR num_nonnulls(
                NEW.current_account_id, NEW.current_joined_at,
                NEW.current_watermark_alias_id,
                NEW.current_invite_id,
                NEW.current_join_attempt_id,
                NEW.last_departure_account_id,
                NEW.last_departure_watermark_alias_id,
                NEW.last_departure_invite_id,
                NEW.last_departure_join_attempt_id,
                NEW.last_departure_cause, NEW.last_departure_at,
                NEW.last_operation_kind, NEW.last_operation_id,
                NEW.last_operation_owner_account_id,
                NEW.last_operation_member_account_id,
                NEW.last_operation_device_id,
                NEW.last_operation_invite_id,
                NEW.last_operation_join_attempt_id,
                NEW.last_operation_watermark_alias_id,
                NEW.last_operation_reauth_method,
                NEW.last_operation_leave_choice,
                NEW.last_operation_system_cause,
                NEW.last_operation_base_epoch,
                NEW.last_operation_base_policy_version,
                NEW.last_operation_expected_epoch,
                NEW.last_operation_expected_policy_version
            ) <> 0
            OR NEW.last_event_at
                > clock_timestamp() + interval '60 seconds'
            OR NEW.last_event_at
                < clock_timestamp() - interval '300 seconds'
        THEN
            PERFORM app.guard_fail();
        END IF;
        SELECT created_at INTO space_created
            FROM app.spaces
            WHERE space_id = NEW.space_id FOR SHARE;
        IF space_created IS DISTINCT FROM NEW.last_event_at THEN
            PERFORM app.guard_fail();
        END IF;
    ELSE
        -- CAS transition: the space identity is immutable, the
        -- generation advances exactly one step, the event
        -- instant never moves backwards and stays inside the
        -- database clock window, an operation is always
        -- recorded, and its identifier is fresh against the
        -- previously recorded operation, so a no-change write
        -- and a replay of the last operation both fail here;
        -- the exact retry is a no-write outcome and never
        -- reaches this update.
        IF NEW.space_id <> OLD.space_id
            OR NEW.generation <> OLD.generation + 1
            OR NEW.last_event_at < OLD.last_event_at
            OR NEW.last_event_at
                > clock_timestamp() + interval '60 seconds'
            OR NEW.last_event_at
                < clock_timestamp() - interval '300 seconds'
            OR NEW.last_operation_kind IS NULL
            OR NEW.last_operation_id
                IS NOT DISTINCT FROM OLD.last_operation_id
        THEN
            PERFORM app.guard_fail();
        END IF;
        -- Exactly one of the four closed transitions. A join
        -- starts from nobody current, installs the current
        -- tuple the CHECK matrix ties to the recorded operation
        -- and keeps the departure tuple axis for axis, so the
        -- recorded departure keeps blocking reuse of its alias,
        -- invite and attempt and, after a deleted space, every
        -- join at all. A departure starts from the exact
        -- current tuple, clears it and records that same tuple
        -- as the new departure at the event instant; the cause
        -- is the one the CHECK matrix derives from the kind,
        -- choice or system cause, never a free axis. No other
        -- shape change, and no axis outside the transition,
        -- moves.
        IF NOT (
            (
                NEW.last_operation_kind = 'join'
                AND OLD.current_account_id IS NULL
                AND NEW.current_account_id IS NOT NULL
                AND NEW.last_departure_account_id
                    IS NOT DISTINCT FROM
                        OLD.last_departure_account_id
                AND NEW.last_departure_watermark_alias_id
                    IS NOT DISTINCT FROM
                        OLD.last_departure_watermark_alias_id
                AND NEW.last_departure_invite_id
                    IS NOT DISTINCT FROM
                        OLD.last_departure_invite_id
                AND NEW.last_departure_join_attempt_id
                    IS NOT DISTINCT FROM
                        OLD.last_departure_join_attempt_id
                AND NEW.last_departure_cause
                    IS NOT DISTINCT FROM OLD.last_departure_cause
                AND NEW.last_departure_at
                    IS NOT DISTINCT FROM OLD.last_departure_at
            )
            OR (
                NEW.last_operation_kind IN (
                    'revoke', 'leave', 'system_departure'
                )
                AND OLD.current_account_id IS NOT NULL
                AND NEW.current_account_id IS NULL
                AND NEW.last_departure_account_id
                    = OLD.current_account_id
                AND NEW.last_departure_watermark_alias_id
                    = OLD.current_watermark_alias_id
                AND NEW.last_departure_invite_id
                    = OLD.current_invite_id
                AND NEW.last_departure_join_attempt_id
                    = OLD.current_join_attempt_id
                AND NEW.last_departure_at = NEW.last_event_at
            )
        ) THEN
            PERFORM app.guard_fail();
        END IF;
        -- Preconditions against the space row, read under a
        -- share lock so a concurrent lifecycle transition or
        -- owner transfer serialises against this write: the
        -- live owner is the recorded owner, with the single
        -- exception of a committed ownership transfer, where
        -- the live owner is the departing member and the
        -- recorded owner is the previous owner; the live fence
        -- has reached at least the expected fence of the
        -- recorded operation -- this proves only the negative,
        -- that a fence short of expected cannot write or
        -- commit, never that the bundle lifecycle transition
        -- itself happened, which stays the caller's protocol
        -- obligation; and
        -- the recorded invite exists for exactly this space,
        -- member and join attempt with a pending or accepted
        -- outcome at write time, pending only while the join
        -- bundle has yet to record the accepted outcome on the
        -- invite row, which the deferred validator then proves
        -- at commit.
        SELECT owner_account_id, epoch, policy_version
            INTO space_owner, space_epoch, space_policy
            FROM app.spaces
            WHERE space_id = NEW.space_id FOR SHARE;
        IF space_owner IS NULL
            OR NEW.last_operation_owner_account_id IS NULL
            OR NEW.last_operation_member_account_id IS NULL
            OR space_epoch
                < NEW.last_operation_expected_epoch
            OR space_policy
                < NEW.last_operation_expected_policy_version
            OR space_owner <> (CASE
                WHEN NEW.last_operation_kind
                        = 'system_departure'
                    AND NEW.last_operation_system_cause
                        = 'ownership_transfer_committed'
                THEN NEW.last_operation_member_account_id
                ELSE NEW.last_operation_owner_account_id
            END)
            OR NOT EXISTS (
                SELECT 1
                FROM app.space_invites
                WHERE invite_id = NEW.last_operation_invite_id
                    AND space_id = NEW.space_id
                    AND consumed_by_account_id
                        = NEW.last_operation_member_account_id
                    AND join_attempt_id
                        = NEW.last_operation_join_attempt_id
                    AND join_outcome IN ('pending', 'accepted')
            )
        THEN
            PERFORM app.guard_fail();
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_space_memberships_guard
    BEFORE INSERT OR UPDATE OR DELETE ON app.space_memberships
    FOR EACH ROW EXECUTE FUNCTION app.guard_space_memberships();

-- The deferred commit validator re-reads the committed shape:
-- the live owner is continuous with the recorded operation
-- (the departing member after a committed ownership transfer),
-- the live fence is at or past the expected fence, the current
-- member is never the owner, the current and departure invites
-- are both accepted for exactly this space, account and join
-- attempt, and the state reflects the last operation exactly.
-- It runs at commit, after the whole bundle, so a join whose
-- invite outcome was never recorded accepted, or a live fence
-- still short of the expected fence at commit, cannot commit;
-- a fence at or past expected does not by itself prove the
-- bundle lifecycle transition happened. This validator alone
-- is not the whole of domain rehydrate: the history behind
-- the recorded departure is
-- ensured by the transition guard at write time and is not
-- rescanned here, so validator plus guard plus the CHECK
-- matrices together mirror the committed state. The trigger
-- sits on the membership table only, so a space with no
-- membership row at all, and a space-row owner transfer with
-- no membership write, are invisible here: space implies
-- membership and the transfer bundle are the caller's
-- transaction, not proven by this slice.
CREATE FUNCTION app.validate_space_membership()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    space_key uuid;
    m_generation bigint;
    m_last_event timestamptz;
    m_current_account uuid;
    m_current_joined timestamptz;
    m_current_alias uuid;
    m_current_invite uuid;
    m_current_attempt uuid;
    m_departure_account uuid;
    m_departure_alias uuid;
    m_departure_invite uuid;
    m_departure_attempt uuid;
    m_departure_cause text;
    m_departure_at timestamptz;
    m_kind text;
    m_owner uuid;
    m_member uuid;
    m_invite uuid;
    m_attempt uuid;
    m_alias uuid;
    m_choice text;
    m_system_cause text;
    m_expected_epoch bigint;
    m_expected_policy bigint;
    space_owner uuid;
    space_epoch bigint;
    space_policy bigint;
BEGIN
    space_key := NEW.space_id;
    SELECT generation, last_event_at,
           current_account_id, current_joined_at,
           current_watermark_alias_id, current_invite_id,
           current_join_attempt_id,
           last_departure_account_id,
           last_departure_watermark_alias_id,
           last_departure_invite_id,
           last_departure_join_attempt_id,
           last_departure_cause, last_departure_at,
           last_operation_kind,
           last_operation_owner_account_id,
           last_operation_member_account_id,
           last_operation_invite_id,
           last_operation_join_attempt_id,
           last_operation_watermark_alias_id,
           last_operation_leave_choice,
           last_operation_system_cause,
           last_operation_expected_epoch,
           last_operation_expected_policy_version
        INTO m_generation, m_last_event,
             m_current_account, m_current_joined,
             m_current_alias, m_current_invite, m_current_attempt,
             m_departure_account, m_departure_alias,
             m_departure_invite, m_departure_attempt,
             m_departure_cause, m_departure_at,
             m_kind, m_owner, m_member,
             m_invite, m_attempt, m_alias,
             m_choice, m_system_cause,
             m_expected_epoch, m_expected_policy
        FROM app.space_memberships
        WHERE space_id = space_key;
    SELECT owner_account_id, epoch, policy_version
        INTO space_owner, space_epoch, space_policy
        FROM app.spaces
        WHERE space_id = space_key;
    IF m_generation IS NULL
        OR space_owner IS NULL
        OR (m_current_account IS NOT NULL
            AND m_current_account = space_owner)
        OR (m_kind IS NULL
            AND (m_generation <> 1
                OR m_current_account IS NOT NULL
                OR m_departure_account IS NOT NULL))
        OR (m_kind IS NOT NULL
            AND (space_epoch < m_expected_epoch
                OR space_policy < m_expected_policy
                OR space_owner <> (CASE
                    WHEN m_kind = 'system_departure'
                        AND m_system_cause
                            = 'ownership_transfer_committed'
                    THEN m_member
                    ELSE m_owner
                END)))
        OR (m_current_invite IS NOT NULL
            AND NOT EXISTS (
                SELECT 1
                FROM app.space_invites
                WHERE invite_id = m_current_invite
                    AND space_id = space_key
                    AND consumed_by_account_id
                        = m_current_account
                    AND join_attempt_id = m_current_attempt
                    AND join_outcome = 'accepted'
            ))
        OR (m_departure_invite IS NOT NULL
            AND NOT EXISTS (
                SELECT 1
                FROM app.space_invites
                WHERE invite_id = m_departure_invite
                    AND space_id = space_key
                    AND consumed_by_account_id
                        = m_departure_account
                    AND join_attempt_id = m_departure_attempt
                    AND join_outcome = 'accepted'
            ))
        OR (m_kind = 'join'
            AND (m_current_account IS NULL
                OR m_current_account
                    IS DISTINCT FROM m_member
                OR m_current_alias IS DISTINCT FROM m_alias
                OR m_current_invite IS DISTINCT FROM m_invite
                OR m_current_attempt IS DISTINCT FROM m_attempt
                OR m_current_joined IS DISTINCT FROM m_last_event))
        OR (m_kind IN ('revoke', 'leave', 'system_departure')
            AND (m_current_account IS NOT NULL
                OR m_departure_account IS NULL
                OR m_departure_account
                    IS DISTINCT FROM m_member
                OR m_departure_alias IS DISTINCT FROM m_alias
                OR m_departure_invite IS DISTINCT FROM m_invite
                OR m_departure_attempt IS DISTINCT FROM m_attempt
                OR m_departure_at IS DISTINCT FROM m_last_event
                OR (m_kind = 'revoke'
                    AND m_departure_cause
                        IS DISTINCT FROM 'revoked')
                OR (m_kind = 'leave'
                    AND (m_choice IS NULL
                        OR m_departure_cause IS NULL
                        OR NOT (
                        (m_choice = 'keep_items'
                            AND m_departure_cause
                                = 'left_keep_items')
                        OR (m_choice = 'withdraw_own_items'
                            AND m_departure_cause
                                = 'left_withdraw_own_items')
                    )))
                OR (m_kind = 'system_departure'
                    AND (m_system_cause IS NULL
                        OR m_departure_cause IS NULL
                        OR NOT (
                        (m_system_cause
                                = 'space_recovered_after_deletion'
                            AND m_departure_cause
                                = 'system_space_recovered_after_deletion')
                        OR (m_system_cause
                                = 'ownership_transfer_committed'
                            AND m_departure_cause
                                = 'system_ownership_transfer_committed')
                        OR (m_system_cause
                                = 'member_account_closed'
                            AND m_departure_cause
                                = 'system_member_account_closed')
                        OR (m_system_cause = 'space_deleted'
                            AND m_departure_cause
                                = 'system_space_deleted')
                    )))))
    THEN
        PERFORM app.guard_fail();
    END IF;
    RETURN NULL;
END;
$$;

CREATE CONSTRAINT TRIGGER trg_space_memberships_valid
    AFTER INSERT OR UPDATE ON app.space_memberships
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION app.validate_space_membership();

COMMIT;
