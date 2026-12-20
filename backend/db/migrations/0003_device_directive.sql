-- DuetVault device-directive ledger schema, slice 0003.
-- DRAFT / NHAP: NOT APPLIED, NOT PARSER-VERIFIED.
-- Chua ap dung vao bat ky co so du lieu nao, chua duoc kiem chung
-- bang trinh phan tich cu phap cua PostgreSQL 17, va khong phai
-- bang chung cho bat ky cong kiem soat nao (khong tick gate, khong
-- phai bang chung G1).
-- Target dialect: PostgreSQL 17, plain SQL only. Applies only
-- after slice 0001 and after slice 0002 (schema app, accounts,
-- spaces, account_devices and app.guard_fail must exist).
-- No roles, no grants, no migration runner, no dependencies here:
-- those belong to a later slice with a real database.
-- Identifiers are application-generated uuid values supplied
-- explicitly by the caller; every value is supplied, none implied.
-- All instants are timestamptz. Closed value sets are text plus
-- CHECK constraints. This slice stores identifiers, closed kind,
-- source and cause codes, delivery state and instants only: a
-- machine-executed directive ledger, never user-facing content
-- and never credential or vault material of any kind.
-- One ledger head per account and one entry per recorded
-- directive for one target device. The head last-operation axes
-- and the per-entry last-delivered generation stamp are a
-- database-only bundle-matching device: they are not part of
-- the domain records and must never surface in any API.
-- State guards (end of file) enforce, in the database itself:
-- DD-B1 head genesis, CAS, per-kind sequence and purge deltas,
-- previous-bundle completeness (including the exact delivered
-- total and per-entry generation stamps of a previous
-- delivery) and no head DELETE; DD-B2 entry
-- insert only as pending matching the recorded head operation,
-- identifier non-reuse, item-under-space coalescing and the
-- immediate non-wipe ceiling; DD-B3 entry delivery and
-- acknowledgement transitions matching the head operation;
-- DD-B4 entry DELETE only for acknowledged entries past
-- retention under a recorded purge; DD-B5 deferred commit
-- validator (including the exact delivered total and per-entry
-- generation stamps of the last delivery); DD-B6 slice
-- conventions (uuid, clock window,
-- generic guard errors). Source-aggregate effects, verified
-- connection and acknowledgement assertions and the caller
-- transaction protocol are the caller's side; see design note.

BEGIN;

-- ---------------------------------------------------------------------
-- account_device_directive_ledgers: one head row per account.
-- The head holds the immutable policy (tracked-entry ceiling for
-- non-wipe entries, terminal retention, assertion-window
-- ceiling), the CAS generation, creation and last-event
-- instants, the last issued sequence, the total purged count,
-- and the last recorded operation flattened into database-only
-- axes used to match the entry writes of the same bundle. For
-- a delivery the axes also carry the exact total delivered
-- count of the device unacknowledged entries after the bundle.
-- That total alone is compensable -- updating one entry twice
-- while skipping another on a same-second redelivery leaves it
-- unchanged -- so it is kept exact but never relied on alone:
-- the per-entry generation stamp on the entries table is the
-- non-compensating half of the delivery proof. There
-- is no updated_at: the last-event instant is that axis. The
-- ledger never closes: directives stay deliverable after device
-- revocation and account closure, and delivery grants no
-- session or content.
-- ---------------------------------------------------------------------
CREATE TABLE app.account_device_directive_ledgers (
    account_id uuid NOT NULL,
    max_tracked_entries bigint NOT NULL,
    terminal_retention_seconds bigint NOT NULL,
    max_assertion_window_seconds bigint NOT NULL,
    generation bigint NOT NULL,
    created_at timestamptz NOT NULL,
    last_event_at timestamptz NOT NULL,
    last_sequence bigint NOT NULL,
    purged_count bigint NOT NULL,
    last_operation_kind text,
    last_operation_recorded_at timestamptz,
    last_operation_device_id uuid,
    last_operation_directive_id uuid,
    last_operation_purged_count bigint,
    last_operation_delivered_total bigint,
    CONSTRAINT pk_account_device_directive_ledgers
        PRIMARY KEY (account_id),
    CONSTRAINT fk_account_device_directive_ledgers_account
        FOREIGN KEY (account_id)
        REFERENCES app.accounts (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT ck_account_device_directive_ledgers_ids_not_nil CHECK (
        account_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND (
            last_operation_device_id IS NULL
            OR last_operation_device_id
                <> '00000000-0000-0000-0000-000000000000'::uuid
        )
        AND (
            last_operation_directive_id IS NULL
            OR last_operation_directive_id
                <> '00000000-0000-0000-0000-000000000000'::uuid
        )
    ),
    CONSTRAINT ck_account_device_directive_ledgers_policy CHECK (
        max_tracked_entries BETWEEN 1 AND 50000
        AND terminal_retention_seconds > 0
        AND max_assertion_window_seconds BETWEEN 1 AND 900
    ),
    CONSTRAINT ck_account_device_directive_ledgers_generation
        CHECK (generation BETWEEN 1 AND 1000000000),
    CONSTRAINT ck_account_device_directive_ledgers_last_event
        CHECK (last_event_at >= created_at),
    CONSTRAINT ck_account_device_directive_ledgers_sequences CHECK (
        last_sequence BETWEEN 0 AND 1000000000
        AND purged_count BETWEEN 0 AND last_sequence
    ),
    CONSTRAINT ck_account_device_directive_ledgers_operation_kind
        CHECK (
            last_operation_kind IS NULL
            OR last_operation_kind IN (
                'record', 'deliver', 'acknowledge', 'purge'
            )
        ),
    -- Closed nullability matrix for the database-only
    -- last-operation axes, one branch per kind. Every axis a
    -- branch requires carries an explicit IS NOT NULL: a bare
    -- comparison on a NULL axis yields NULL, and a CHECK passes
    -- on NULL, so the comparison alone would let a missing axis
    -- through. Genesis (no recorded operation) is generation 1
    -- with zero sequence and purged counts, every axis null and
    -- the last event at creation. A recorded operation pins the
    -- recorded instant to last_event_at in every branch. The
    -- purge branch deliberately carries no directive axis: a
    -- purge overwrites the directive axis with null, so no
    -- stale directive identifier survives a purge. The
    -- delivered-total axis is present only on the deliver
    -- branch, at least one there, and null on genesis, record,
    -- acknowledge and purge: only a delivery bundle has a
    -- delivered total to lock.
    CONSTRAINT ck_account_device_directive_ledgers_operation_matrix
        CHECK (
            (
                last_operation_kind IS NULL
                AND generation = 1
                AND last_sequence = 0
                AND purged_count = 0
                AND last_event_at = created_at
                AND last_operation_recorded_at IS NULL
                AND last_operation_device_id IS NULL
                AND last_operation_directive_id IS NULL
                AND last_operation_purged_count IS NULL
                AND last_operation_delivered_total IS NULL
            )
            OR (
                last_operation_kind IS NOT NULL
                AND generation >= 2
                AND last_operation_recorded_at IS NOT NULL
                AND last_operation_recorded_at = last_event_at
                AND (
                    (
                        last_operation_kind = 'record'
                        AND last_sequence >= 1
                        AND last_operation_device_id IS NOT NULL
                        AND last_operation_directive_id IS NOT NULL
                        AND last_operation_purged_count IS NULL
                        AND last_operation_delivered_total IS NULL
                    )
                    OR (
                        last_operation_kind = 'deliver'
                        AND last_sequence >= 1
                        AND last_operation_device_id IS NOT NULL
                        AND last_operation_directive_id IS NULL
                        AND last_operation_purged_count IS NULL
                        AND last_operation_delivered_total IS NOT NULL
                        AND last_operation_delivered_total >= 1
                    )
                    OR (
                        last_operation_kind = 'acknowledge'
                        AND last_sequence >= 1
                        AND last_operation_device_id IS NOT NULL
                        AND last_operation_directive_id IS NOT NULL
                        AND last_operation_purged_count IS NULL
                        AND last_operation_delivered_total IS NULL
                    )
                    OR (
                        last_operation_kind = 'purge'
                        AND last_sequence >= 1
                        AND last_operation_device_id IS NULL
                        AND last_operation_directive_id IS NULL
                        AND last_operation_purged_count IS NOT NULL
                        AND last_operation_purged_count >= 1
                        AND purged_count
                            >= last_operation_purged_count
                        AND last_operation_delivered_total IS NULL
                    )
                )
            )
        )
);

-- ---------------------------------------------------------------------
-- account_device_directive_entries: one entry per recorded
-- directive for exactly one target device of the account,
-- fixed at event time. Scope is the space and item axes
-- themselves (both null for a vault directive, space only for
-- a space-cache directive, both present for an item-cache
-- directive); there is no separate scope axis. The device
-- reference is composite so a device of another account can
-- never satisfy it, and it does not require the device entry
-- to still be active: revoked devices are exactly the targets
-- that must still receive directives. The item axis has no
-- foreign key yet because no item table exists in the approved
-- slices. Acknowledged entries are purged after retention;
-- pending and delivered entries never expire. The
-- last-delivered generation stamp is database-only, like the
-- head last-operation axes: null while pending, the head
-- generation of the delivery bundle that last delivered the
-- entry once delivered or acknowledged. It is not part of the
-- domain entry record and must never surface in any API; it
-- exists so a delivery bundle cannot compensate a skipped
-- entry with a second update of another entry.
-- ---------------------------------------------------------------------
CREATE TABLE app.account_device_directive_entries (
    account_id uuid NOT NULL,
    sequence bigint NOT NULL,
    directive_id uuid NOT NULL,
    device_id uuid NOT NULL,
    kind text NOT NULL,
    space_id uuid,
    item_id uuid,
    source text NOT NULL,
    source_operation_uuid uuid NOT NULL,
    cause_code text NOT NULL,
    enqueued_at timestamptz NOT NULL,
    state text NOT NULL,
    delivered_count bigint NOT NULL,
    last_delivered_at timestamptz,
    last_delivered_generation bigint,
    acknowledged_at timestamptz,
    CONSTRAINT pk_account_device_directive_entries
        PRIMARY KEY (account_id, sequence),
    CONSTRAINT uq_account_device_directive_entries_directive
        UNIQUE (account_id, directive_id),
    CONSTRAINT fk_account_device_directive_entries_ledger
        FOREIGN KEY (account_id)
        REFERENCES app.account_device_directive_ledgers (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_account_device_directive_entries_device
        FOREIGN KEY (account_id, device_id)
        REFERENCES app.account_devices (account_id, device_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_account_device_directive_entries_space
        FOREIGN KEY (space_id)
        REFERENCES app.spaces (space_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT ck_account_device_directive_entries_ids_not_nil CHECK (
        account_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND directive_id
            <> '00000000-0000-0000-0000-000000000000'::uuid
        AND device_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND source_operation_uuid
            <> '00000000-0000-0000-0000-000000000000'::uuid
        AND (
            space_id IS NULL
            OR space_id
                <> '00000000-0000-0000-0000-000000000000'::uuid
        )
        AND (
            item_id IS NULL
            OR item_id
                <> '00000000-0000-0000-0000-000000000000'::uuid
        )
    ),
    CONSTRAINT ck_account_device_directive_entries_sequence
        CHECK (sequence BETWEEN 1 AND 1000000000),
    CONSTRAINT ck_account_device_directive_entries_kind CHECK (
        kind IN ('wipe_vault', 'clear_space_cache', 'clear_item_cache')
    ),
    CONSTRAINT ck_account_device_directive_entries_scope CHECK (
        (
            kind = 'wipe_vault'
            AND space_id IS NULL
            AND item_id IS NULL
        )
        OR (
            kind = 'clear_space_cache'
            AND space_id IS NOT NULL
            AND item_id IS NULL
        )
        OR (
            kind = 'clear_item_cache'
            AND space_id IS NOT NULL
            AND item_id IS NOT NULL
        )
    ),
    CONSTRAINT ck_account_device_directive_entries_source CHECK (
        source IN (
            'device_registry', 'vault_transfer', 'lifecycle',
            'space_config', 'item_deletion'
        )
    ),
    -- Closed kind, scope, source and cause matrix, mirroring
    -- the domain axes matrix exactly: only the source effects
    -- that really emit a directive may be recorded, every
    -- other combination is rejected here and in the domain.
    CONSTRAINT ck_account_device_directive_entries_axes_matrix CHECK (
        (
            kind = 'wipe_vault'
            AND space_id IS NULL
            AND item_id IS NULL
            AND source = 'device_registry'
            AND cause_code IN (
                'primary_revoked', 'former_primary_demoted'
            )
        )
        OR (
            kind = 'wipe_vault'
            AND space_id IS NULL
            AND item_id IS NULL
            AND source = 'vault_transfer'
            AND cause_code = 'received_vault_destination_revoked'
        )
        OR (
            kind = 'clear_space_cache'
            AND space_id IS NOT NULL
            AND item_id IS NULL
            AND source = 'space_config'
            AND cause_code = 'cache_disabled'
        )
        OR (
            kind = 'clear_space_cache'
            AND space_id IS NOT NULL
            AND item_id IS NULL
            AND source = 'lifecycle'
            AND cause_code IN (
                'lifecycle_delete_requested',
                'lifecycle_account_closed_deleting_space',
                'lifecycle_space_recovered',
                'lifecycle_provider_deletion_started',
                'lifecycle_transfer_timed_out',
                'lifecycle_space_deleted',
                'lifecycle_transfer_committed',
                'lifecycle_account_closure_transfer_started',
                'lifecycle_space_expired_access_ceased',
                'lifecycle_security_lock_set',
                'lifecycle_cloud_lock_set',
                'lifecycle_member_departed'
            )
        )
        OR (
            kind = 'clear_item_cache'
            AND space_id IS NOT NULL
            AND item_id IS NOT NULL
            AND source = 'item_deletion'
            AND cause_code = 'deletion_requested'
        )
    ),
    -- One uuid is never reused across the identifier spaces of
    -- the same event: the directive and source operation
    -- identifiers differ from each other and from every event
    -- identifier (account, device, space, item).
    CONSTRAINT ck_account_device_directive_entries_ids_distinct CHECK (
        source_operation_uuid <> directive_id
        AND source_operation_uuid <> account_id
        AND source_operation_uuid <> device_id
        AND (
            space_id IS NULL
            OR source_operation_uuid <> space_id
        )
        AND (
            item_id IS NULL
            OR source_operation_uuid <> item_id
        )
        AND directive_id <> account_id
        AND directive_id <> device_id
        AND (space_id IS NULL OR directive_id <> space_id)
        AND (item_id IS NULL OR directive_id <> item_id)
    ),
    CONSTRAINT ck_account_device_directive_entries_state CHECK (
        state IN ('pending', 'delivered', 'acknowledged')
    ),
    -- Closed state, count, instant and stamp matrix: pending
    -- has never been delivered (count zero, no delivered
    -- instant, no generation stamp, no acknowledgement);
    -- delivered and acknowledged carry at least one delivery,
    -- its instant and the database-only stamp of the head
    -- generation that delivered it (a delivery bundle is never
    -- the genesis generation, so the stamp starts at 2);
    -- acknowledgement adds its instant at or after delivery
    -- and keeps the stamp. Every required axis carries an
    -- explicit IS NOT NULL: a bare comparison on a NULL axis
    -- yields NULL, and a CHECK passes on NULL.
    CONSTRAINT ck_account_device_directive_entries_delivery CHECK (
        delivered_count BETWEEN 0 AND 1000000000
        AND (
            (
                state = 'pending'
                AND delivered_count = 0
                AND last_delivered_at IS NULL
                AND last_delivered_generation IS NULL
                AND acknowledged_at IS NULL
            )
            OR (
                state = 'delivered'
                AND delivered_count >= 1
                AND last_delivered_at IS NOT NULL
                AND last_delivered_at >= enqueued_at
                AND last_delivered_generation IS NOT NULL
                AND last_delivered_generation
                    BETWEEN 2 AND 1000000000
                AND acknowledged_at IS NULL
            )
            OR (
                state = 'acknowledged'
                AND delivered_count >= 1
                AND last_delivered_at IS NOT NULL
                AND last_delivered_at >= enqueued_at
                AND last_delivered_generation IS NOT NULL
                AND last_delivered_generation
                    BETWEEN 2 AND 1000000000
                AND acknowledged_at IS NOT NULL
                AND acknowledged_at >= last_delivered_at
            )
        )
    )
);

-- A consumed source effect is recorded at most once per target
-- axis: replaying the same source operation for the same
-- device, kind and scope is rejected even after delivery or
-- acknowledgement. NULLS NOT DISTINCT makes the null scope
-- axes of a vault directive compare equal, so the tuple cannot
-- be replayed through the nulls.
CREATE UNIQUE INDEX uq_account_device_directive_entries_source_tuple
    ON app.account_device_directive_entries (
        account_id, source, source_operation_uuid, device_id,
        kind, space_id, item_id
    ) NULLS NOT DISTINCT;

-- At most one pending entry per coalescing axis: recording a
-- duplicate while the earlier entry is still pending is the
-- domain AlreadyPending outcome and writes nothing; this index
-- is the final arbiter against two concurrent recordings.
CREATE UNIQUE INDEX uq_account_device_directive_entries_pending_axis
    ON app.account_device_directive_entries (
        account_id, device_id, kind, space_id, item_id
    ) NULLS NOT DISTINCT
    WHERE state = 'pending';

-- Delivery scan: every unacknowledged entry of one device in
-- sequence order (the caller presents vault directives first,
-- then sequence order, from this set).
CREATE INDEX ix_account_device_directive_entries_delivery
    ON app.account_device_directive_entries (
        account_id, device_id, sequence
    )
    WHERE state <> 'acknowledged';

-- Purge scan: acknowledged entries of one account by
-- acknowledgement instant, oldest first.
CREATE INDEX ix_account_device_directive_entries_purge
    ON app.account_device_directive_entries (
        account_id, acknowledged_at
    )
    WHERE state = 'acknowledged';

-- Foreign-key support for the space reference; vault entries
-- carry no space and stay out of the index.
CREATE INDEX ix_account_device_directive_entries_space
    ON app.account_device_directive_entries (space_id)
    WHERE space_id IS NOT NULL;

-- Foreign-key support for the composite device reference over
-- every entry state, including acknowledged history.
CREATE INDEX ix_account_device_directive_entries_device
    ON app.account_device_directive_entries (account_id, device_id);

-- ---------------------------------------------------------------------
-- State guards. Every guard raises the one generic message via
-- app.guard_fail from slice 0001 (no row values, no DETAIL):
-- callers map it to a generic public code and logs must still
-- redact identifiers and constraint names. Supplied event
-- instants (head creation, operation recording, enqueue,
-- delivery, acknowledgement) may not be more than 60 seconds
-- ahead of, or more than 300 seconds behind, the database
-- clock, so a caller cannot future-date or backdate its way
-- past retention or the recorded-operation axes; the database
-- clock is the time truth. A transaction that waits longer
-- than that window must fail and retry with a fresh instant;
-- the no-write outcomes (AlreadyPending, AlreadyApplied,
-- NoChange) never write, so they are unaffected.
-- Write protocol inside one operation transaction: head first,
-- entries second (see design note for the lock order). The
-- guards rely on that order: the head guard checks the
-- previous bundle and the pre-operation entry state, the entry
-- guard then matches each entry write against the head last
-- operation recorded just before it. Unique indexes are the
-- final arbiter under concurrency; no upsert anywhere, a
-- conflict is a generic rejection and the caller reclassifies
-- in a fresh transaction.
-- ---------------------------------------------------------------------
CREATE FUNCTION app.guard_account_device_directive_ledgers()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    account_created timestamptz;
    entry_total bigint;
    eligible_total bigint;
    expected_delivered_total numeric;
BEGIN
    IF TG_OP = 'DELETE' THEN
        PERFORM app.guard_fail();
    ELSIF TG_OP = 'INSERT' THEN
        -- Genesis head only: generation 1, no recorded
        -- operation, zero sequence and purged counts, last
        -- event at creation. The creation instant must equal
        -- the account creation instant (one genesis instant in
        -- the domain bundle), so a late genesis for an account
        -- created outside the clock window cannot be backdated
        -- or freshly dated into existence; a later backfill
        -- slice must replace this guard explicitly, never
        -- bypass it ad hoc.
        IF NEW.generation <> 1
            OR NEW.last_sequence <> 0
            OR NEW.purged_count <> 0
            OR NEW.last_operation_kind IS NOT NULL
            OR NEW.last_operation_recorded_at IS NOT NULL
            OR NEW.last_operation_device_id IS NOT NULL
            OR NEW.last_operation_directive_id IS NOT NULL
            OR NEW.last_operation_purged_count IS NOT NULL
            OR NEW.last_operation_delivered_total IS NOT NULL
            OR NEW.last_event_at <> NEW.created_at
            OR NEW.created_at > clock_timestamp() + interval '60 seconds'
            OR NEW.created_at < clock_timestamp() - interval '300 seconds'
        THEN
            PERFORM app.guard_fail();
        END IF;
        SELECT created_at INTO account_created FROM app.accounts
            WHERE account_id = NEW.account_id;
        IF account_created IS DISTINCT FROM NEW.created_at THEN
            PERFORM app.guard_fail();
        END IF;
    ELSE
        -- CAS head: identity, policy and creation immutable,
        -- generation exactly one step, last event monotone and
        -- equal to the recorded instant, and the sequence and
        -- purged deltas exact per kind: record issues exactly
        -- one new sequence, deliver and acknowledge issue none
        -- and purge none, purge adds exactly its recorded
        -- purged count to the total. The no-write outcomes
        -- never reach this update at all.
        IF NEW.account_id <> OLD.account_id
            OR NEW.max_tracked_entries <> OLD.max_tracked_entries
            OR NEW.terminal_retention_seconds
                <> OLD.terminal_retention_seconds
            OR NEW.max_assertion_window_seconds
                <> OLD.max_assertion_window_seconds
            OR NEW.created_at <> OLD.created_at
            OR NEW.generation <> OLD.generation + 1
            OR NEW.last_operation_kind IS NULL
            OR NEW.last_event_at < OLD.last_event_at
            OR NEW.last_operation_recorded_at <> NEW.last_event_at
            OR NEW.last_operation_recorded_at
                > clock_timestamp() + interval '60 seconds'
            OR NEW.last_operation_recorded_at
                < clock_timestamp() - interval '300 seconds'
            OR (NEW.last_operation_kind = 'record'
                AND (NEW.last_sequence <> OLD.last_sequence + 1
                    OR NEW.purged_count <> OLD.purged_count))
            OR (NEW.last_operation_kind IN ('deliver', 'acknowledge')
                AND (NEW.last_sequence <> OLD.last_sequence
                    OR NEW.purged_count <> OLD.purged_count))
            OR (NEW.last_operation_kind = 'purge'
                AND (NEW.last_sequence <> OLD.last_sequence
                    OR NEW.last_operation_purged_count IS NULL
                    OR NEW.purged_count <> OLD.purged_count
                        + NEW.last_operation_purged_count))
        THEN
            PERFORM app.guard_fail();
        END IF;
        -- Previous-bundle completeness: the operation already
        -- recorded on the head must be fully reflected in the
        -- entries before the next operation is recorded. The
        -- deferred validator only sees the final recorded
        -- operation, so without this check a multi-operation
        -- transaction could record an operation on the head,
        -- skip its entry writes, record a further operation
        -- whose bundle is complete, and commit with the earlier
        -- operation phantom while its source effects stand.
        -- The count equation covers every kind (a missing
        -- recorded entry or a missing or extra purge deletion
        -- breaks it); the per-kind checks pin the reflection
        -- itself. A previous delivery must also leave every
        -- unacknowledged entry of the device carrying the
        -- generation stamp of that delivery bundle (the head
        -- generation before this update) and the sum of
        -- delivered_count over those entries exactly at its
        -- recorded delivered total. State and instant checks
        -- alone cannot tell a same-second redelivery that
        -- skipped an entry from a lawful bundle, and the total
        -- alone cannot either: a second update of another
        -- entry compensates the skipped one in the sum. The
        -- stamp cannot be compensated -- the skipped entry
        -- still carries its older stamp (or none), however the
        -- counts of its siblings moved. The sum is numeric so
        -- it cannot overflow however large the counts grow.
        -- Genesis likewise requires the empty entry set before
        -- any first operation.
        SELECT count(*) INTO entry_total
            FROM app.account_device_directive_entries
            WHERE account_id = NEW.account_id;
        IF entry_total + OLD.purged_count <> OLD.last_sequence
            OR (OLD.last_operation_kind IS NULL
                AND (OLD.last_sequence <> 0 OR entry_total <> 0))
            OR (OLD.last_operation_kind = 'record'
                AND NOT EXISTS (
                    SELECT 1
                    FROM app.account_device_directive_entries
                    WHERE account_id = NEW.account_id
                        AND directive_id
                            = OLD.last_operation_directive_id
                        AND device_id
                            = OLD.last_operation_device_id
                        AND sequence = OLD.last_sequence
                        AND state = 'pending'
                        AND enqueued_at
                            = OLD.last_operation_recorded_at
                ))
            OR (OLD.last_operation_kind = 'deliver'
                AND (NOT EXISTS (
                        SELECT 1
                        FROM app.account_device_directive_entries
                        WHERE account_id = NEW.account_id
                            AND device_id
                                = OLD.last_operation_device_id
                            AND state <> 'acknowledged'
                            AND last_delivered_at
                                = OLD.last_operation_recorded_at
                    )
                    OR EXISTS (
                        SELECT 1
                        FROM app.account_device_directive_entries
                        WHERE account_id = NEW.account_id
                            AND device_id
                                = OLD.last_operation_device_id
                            AND state <> 'acknowledged'
                            AND (state = 'pending'
                                OR last_delivered_at IS DISTINCT FROM
                                    OLD.last_operation_recorded_at
                                OR last_delivered_generation
                                    IS DISTINCT FROM OLD.generation)
                    )
                    OR (
                        SELECT COALESCE(
                            sum(delivered_count::numeric), 0)
                        FROM app.account_device_directive_entries
                        WHERE account_id = NEW.account_id
                            AND device_id
                                = OLD.last_operation_device_id
                            AND state <> 'acknowledged'
                    ) IS DISTINCT FROM
                        OLD.last_operation_delivered_total::numeric
                    ))
            OR (OLD.last_operation_kind = 'acknowledge'
                AND NOT EXISTS (
                    SELECT 1
                    FROM app.account_device_directive_entries
                    WHERE account_id = NEW.account_id
                        AND directive_id
                            = OLD.last_operation_directive_id
                        AND device_id
                            = OLD.last_operation_device_id
                        AND state = 'acknowledged'
                        AND acknowledged_at
                            = OLD.last_operation_recorded_at
                ))
            OR (OLD.last_operation_kind = 'purge'
                AND EXISTS (
                    SELECT 1
                    FROM app.account_device_directive_entries
                    WHERE account_id = NEW.account_id
                        AND state = 'acknowledged'
                        AND EXTRACT(EPOCH FROM (
                                OLD.last_operation_recorded_at
                                - acknowledged_at
                            )) >= OLD.terminal_retention_seconds
                ))
        THEN
            PERFORM app.guard_fail();
        END IF;
        -- Pre-operation entry state for the operation being
        -- recorded, read before any entry write of this bundle
        -- while the head row lock serialises writers of this
        -- account: delivery requires at least one
        -- unacknowledged entry for the device (an empty
        -- delivery is the no-write NoChange outcome) and its
        -- recorded delivered total must equal the exact total
        -- the bundle will leave behind, namely the current sum
        -- of delivered_count over the device unacknowledged
        -- entries plus one per such entry, computed in numeric
        -- so the expectation cannot overflow; the total is
        -- locked exact here, while the per-entry stamp guard
        -- and the stamp checks at bundle end are what stop a
        -- double update compensating a skipped same-second
        -- redelivery inside that total,
        -- acknowledgement requires the exact entry delivered
        -- for the exact device (a pending entry was never seen
        -- and cannot be acknowledged; an exact repeat is the
        -- no-write AlreadyApplied outcome), and purge requires
        -- exactly its recorded count of eligible acknowledged
        -- entries at the recorded instant (none eligible is
        -- the no-write NoChange outcome). Eligibility compares
        -- epoch seconds so a huge retention cannot overflow an
        -- interval addition; overflow stays not eligible.
        IF (NEW.last_operation_kind = 'deliver'
                AND NOT EXISTS (
                    SELECT 1
                    FROM app.account_device_directive_entries
                    WHERE account_id = NEW.account_id
                        AND device_id
                            = NEW.last_operation_device_id
                        AND state <> 'acknowledged'
                ))
            OR (NEW.last_operation_kind = 'acknowledge'
                AND NOT EXISTS (
                    SELECT 1
                    FROM app.account_device_directive_entries
                    WHERE account_id = NEW.account_id
                        AND directive_id
                            = NEW.last_operation_directive_id
                        AND device_id
                            = NEW.last_operation_device_id
                        AND state = 'delivered'
                ))
        THEN
            PERFORM app.guard_fail();
        END IF;
        IF NEW.last_operation_kind = 'deliver' THEN
            SELECT COALESCE(sum(delivered_count::numeric), 0)
                    + count(*)
                INTO expected_delivered_total
                FROM app.account_device_directive_entries
                WHERE account_id = NEW.account_id
                    AND device_id
                        = NEW.last_operation_device_id
                    AND state <> 'acknowledged';
            IF expected_delivered_total < 1
                OR NEW.last_operation_delivered_total::numeric
                    IS DISTINCT FROM expected_delivered_total
            THEN
                PERFORM app.guard_fail();
            END IF;
        END IF;
        IF NEW.last_operation_kind = 'purge' THEN
            SELECT count(*) INTO eligible_total
                FROM app.account_device_directive_entries
                WHERE account_id = NEW.account_id
                    AND state = 'acknowledged'
                    AND EXTRACT(EPOCH FROM (
                            NEW.last_operation_recorded_at
                            - acknowledged_at
                        )) >= NEW.terminal_retention_seconds;
            IF eligible_total
                    IS DISTINCT FROM NEW.last_operation_purged_count
            THEN
                PERFORM app.guard_fail();
            END IF;
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_account_device_directive_ledgers_guard
    BEFORE INSERT OR UPDATE OR DELETE
    ON app.account_device_directive_ledgers
    FOR EACH ROW
    EXECUTE FUNCTION app.guard_account_device_directive_ledgers();

CREATE FUNCTION app.guard_account_device_directive_entries()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    head_max_tracked bigint;
    head_retention bigint;
    head_last_sequence bigint;
    head_kind text;
    head_recorded timestamptz;
    head_device uuid;
    head_directive uuid;
    head_generation bigint;
    non_wipe_total bigint;
BEGIN
    IF TG_OP = 'DELETE' THEN
        -- The only lawful deletion: an acknowledged entry past
        -- retention at the recorded instant of a purge
        -- operation recorded on the head just before it in
        -- protocol order. Pending and delivered entries never
        -- purge at any age, and acknowledged entries inside
        -- retention stay.
        SELECT terminal_retention_seconds, last_operation_kind,
               last_operation_recorded_at
            INTO head_retention, head_kind, head_recorded
            FROM app.account_device_directive_ledgers
            WHERE account_id = OLD.account_id FOR UPDATE;
        IF head_kind IS DISTINCT FROM 'purge'
            OR OLD.state <> 'acknowledged'
            OR EXTRACT(EPOCH FROM (head_recorded - OLD.acknowledged_at))
                < head_retention
        THEN
            PERFORM app.guard_fail();
        END IF;
        RETURN OLD;
    ELSIF TG_OP = 'INSERT' THEN
        -- Entries are born pending, never delivered or
        -- acknowledged at record time, and carry no delivery
        -- generation stamp until a delivery bundle stamps
        -- them; genesis likewise has no entries to stamp.
        IF NEW.state <> 'pending'
            OR NEW.delivered_count <> 0
            OR NEW.last_delivered_at IS NOT NULL
            OR NEW.last_delivered_generation IS NOT NULL
            OR NEW.acknowledged_at IS NOT NULL
            OR NEW.enqueued_at
                > clock_timestamp() + interval '60 seconds'
            OR NEW.enqueued_at
                < clock_timestamp() - interval '300 seconds'
        THEN
            PERFORM app.guard_fail();
        END IF;
        -- Lock the head first (protocol order) so concurrent
        -- recordings for one account serialise on the head row
        -- before either counts the ceiling or checks reuse.
        SELECT max_tracked_entries, last_sequence,
               last_operation_kind, last_operation_recorded_at,
               last_operation_device_id,
               last_operation_directive_id
            INTO head_max_tracked, head_last_sequence,
                 head_kind, head_recorded,
                 head_device, head_directive
            FROM app.account_device_directive_ledgers
            WHERE account_id = NEW.account_id FOR UPDATE;
        -- The entry must match the record operation recorded
        -- on the head just before it: exact device and
        -- directive, enqueue instant equal to the recorded
        -- instant, and the sequence the head just issued.
        IF head_kind IS DISTINCT FROM 'record'
            OR head_device <> NEW.device_id
            OR head_directive <> NEW.directive_id
            OR head_recorded <> NEW.enqueued_at
            OR head_last_sequence <> NEW.sequence
        THEN
            PERFORM app.guard_fail();
        END IF;
        -- Identifier non-reuse across the tracked entries: a
        -- directive identifier never repeats, never equals a
        -- tracked source operation identifier, and a source
        -- operation identifier never equals a tracked
        -- directive identifier. The pending coalescing axis
        -- and the consumed source tuple are checked here for a
        -- generic rejection and again by their unique indexes
        -- as the final arbiter under concurrency. A duplicate
        -- pending axis is the no-write AlreadyPending outcome
        -- at the caller and must never reach this insert.
        IF EXISTS (
                SELECT 1
                FROM app.account_device_directive_entries
                WHERE account_id = NEW.account_id
                    AND (directive_id = NEW.directive_id
                        OR directive_id = NEW.source_operation_uuid
                        OR source_operation_uuid = NEW.directive_id
                        OR (source = NEW.source
                            AND source_operation_uuid
                                = NEW.source_operation_uuid
                            AND device_id = NEW.device_id
                            AND kind = NEW.kind
                            AND space_id
                                IS NOT DISTINCT FROM NEW.space_id
                            AND item_id
                                IS NOT DISTINCT FROM NEW.item_id)
                        OR (state = 'pending'
                            AND device_id = NEW.device_id
                            AND kind = NEW.kind
                            AND space_id
                                IS NOT DISTINCT FROM NEW.space_id
                            AND item_id
                                IS NOT DISTINCT FROM NEW.item_id))
            )
            -- A pending space-cache directive already covers
            -- every item of that space for the device, so an
            -- item-cache recording under it is AlreadyPending
            -- and writes nothing; the reverse order records a
            -- new entry and the item entry keeps its own
            -- acknowledgement.
            OR (NEW.kind = 'clear_item_cache'
                AND EXISTS (
                    SELECT 1
                    FROM app.account_device_directive_entries
                    WHERE account_id = NEW.account_id
                        AND device_id = NEW.device_id
                        AND kind = 'clear_space_cache'
                        AND space_id = NEW.space_id
                        AND state = 'pending'
                ))
        THEN
            PERFORM app.guard_fail();
        END IF;
        -- Tracked-entry ceiling at insert time, under the head
        -- lock taken above, not only in the deferred
        -- validator: otherwise one transaction could record
        -- past the ceiling, issue the source effects, purge or
        -- acknowledge its way back under it, and commit with
        -- the over-ceiling recording standing. Vault wipe
        -- directives are exempt and never counted: a safety
        -- directive must not queue behind cache-directive
        -- spam, and coalescing already bounds pending wipes to
        -- one per device.
        IF NEW.kind <> 'wipe_vault' THEN
            SELECT count(*) INTO non_wipe_total
                FROM app.account_device_directive_entries
                WHERE account_id = NEW.account_id
                    AND kind <> 'wipe_vault';
            IF non_wipe_total >= head_max_tracked THEN
                PERFORM app.guard_fail();
            END IF;
        END IF;
    ELSE
        -- Entry axes are immutable; the only updates are the
        -- delivery and acknowledgement transitions below,
        -- each matching the head operation recorded just
        -- before it in protocol order. Acknowledged is
        -- terminal: no branch accepts it as the old state.
        IF NEW.account_id <> OLD.account_id
            OR NEW.sequence <> OLD.sequence
            OR NEW.directive_id <> OLD.directive_id
            OR NEW.device_id <> OLD.device_id
            OR NEW.kind <> OLD.kind
            OR NEW.space_id IS DISTINCT FROM OLD.space_id
            OR NEW.item_id IS DISTINCT FROM OLD.item_id
            OR NEW.source <> OLD.source
            OR NEW.source_operation_uuid
                <> OLD.source_operation_uuid
            OR NEW.cause_code <> OLD.cause_code
            OR NEW.enqueued_at <> OLD.enqueued_at
        THEN
            PERFORM app.guard_fail();
        END IF;
        SELECT last_operation_kind, last_operation_recorded_at,
               last_operation_device_id,
               last_operation_directive_id, generation
            INTO head_kind, head_recorded, head_device,
                 head_directive, head_generation
            FROM app.account_device_directive_ledgers
            WHERE account_id = NEW.account_id FOR UPDATE;
        IF head_kind = 'deliver' THEN
            -- Delivery on connect: pending or delivered entries
            -- of the exact device move to delivered, count up
            -- exactly one, last-delivered instant equal to the
            -- recorded instant, and the database-only stamp
            -- moves to the head generation of this bundle. The
            -- old stamp must differ from that generation: after
            -- a first update in this bundle the stamp already
            -- equals it, so a second update of the same entry
            -- is rejected here, per row, and can never
            -- compensate a skipped sibling in the delivered
            -- total. Redelivery of a delivered entry is
            -- at-least-once by design and restamps it to the
            -- new bundle generation. Completeness (every
            -- unacknowledged entry of the device delivered in
            -- this bundle) is proven at bundle end by the
            -- deferred validator and the previous-bundle check:
            -- every such entry must carry this bundle stamp,
            -- so a skipped same-second redelivery keeps its
            -- older stamp and is rejected however the total
            -- was made to balance, alongside the exact total.
            IF head_device <> NEW.device_id
                OR OLD.state NOT IN ('pending', 'delivered')
                OR NEW.state <> 'delivered'
                OR NEW.delivered_count <> OLD.delivered_count + 1
                OR NEW.last_delivered_at IS DISTINCT FROM head_recorded
                OR OLD.last_delivered_generation
                    IS NOT DISTINCT FROM head_generation
                OR NEW.last_delivered_generation
                    IS DISTINCT FROM head_generation
                OR NEW.acknowledged_at IS NOT NULL
                OR NEW.last_delivered_at
                    > clock_timestamp() + interval '60 seconds'
                OR NEW.last_delivered_at
                    < clock_timestamp() - interval '300 seconds'
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSIF head_kind = 'acknowledge' THEN
            -- Acknowledgement: only the exact delivered entry
            -- of the exact device moves to acknowledged, count,
            -- last-delivered instant and generation stamp
            -- unchanged. A pending
            -- entry was never seen and cannot be acknowledged;
            -- an exact repeat on an acknowledged entry is the
            -- no-write AlreadyApplied outcome and never reaches
            -- this update.
            IF head_directive <> NEW.directive_id
                OR head_device <> NEW.device_id
                OR OLD.state <> 'delivered'
                OR NEW.state <> 'acknowledged'
                OR NEW.delivered_count <> OLD.delivered_count
                OR NEW.last_delivered_at
                    IS DISTINCT FROM OLD.last_delivered_at
                OR NEW.last_delivered_generation
                    IS DISTINCT FROM OLD.last_delivered_generation
                OR NEW.acknowledged_at IS DISTINCT FROM head_recorded
                OR NEW.acknowledged_at
                    > clock_timestamp() + interval '60 seconds'
                OR NEW.acknowledged_at
                    < clock_timestamp() - interval '300 seconds'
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

CREATE TRIGGER trg_account_device_directive_entries_guard
    BEFORE INSERT OR UPDATE OR DELETE
    ON app.account_device_directive_entries
    FOR EACH ROW
    EXECUTE FUNCTION app.guard_account_device_directive_entries();

-- Deferred bundle validator. Runs at commit so each operation
-- bundle may write head and entries in protocol order inside
-- one transaction, but no committed state may violate it: the
-- tracked count plus the purged total equals the last issued
-- sequence (sequence gaps are exactly the purged entries), no
-- sequence exceeds the last issued one, non-wipe entries stay
-- within the policy ceiling while wipe entries sit outside it,
-- no two pending entries share a coalescing axis, no item
-- entry sits after a pending space entry for the same device
-- and space, every entry instant lies inside the head
-- creation-to-last-event window, the generation covers at
-- least one write per issued sequence plus genesis, and the
-- last recorded operation is fully reflected (a recorded entry
-- pending at its sequence, every unacknowledged entry of a
-- delivered device delivered at the recorded instant and
-- stamped with the head generation of the delivery bundle,
-- with at least one such entry and the sum of
-- delivered_count over those entries exactly at the recorded
-- delivered total, an acknowledged entry at the recorded
-- instant, or no eligible acknowledged entry surviving a
-- purge). The stamp equality is the non-compensating half:
-- the delivered total alone balances when one entry is
-- updated twice and another is skipped on a same-second
-- redelivery, and state and instant checks see neither, but
-- the skipped entry keeps its older stamp and the entry
-- guard rejects the second update outright; the sum stays
-- exact alongside it and is numeric so it cannot overflow.
-- No entry stamp may sit ahead of the head generation
-- either: a stamp names a past or current delivery bundle.
-- This
-- validator alone is not the whole of domain
-- rehydrate: delivery-history impossibilities across devices
-- and the generation floor beyond the sequence count are
-- ensured by the transition guards at write time and are not
-- rescanned here, so validator plus guards plus the CHECK
-- matrices together mirror the committed state. The triggers
-- sit on the ledger tables only, so an account with no ledger
-- head at all is invisible here: account implies ledger is
-- the caller's transaction, not proven by this slice.
CREATE FUNCTION app.validate_account_device_directive_ledger()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    account_key uuid;
    head_max_tracked bigint;
    head_retention bigint;
    head_generation bigint;
    head_created timestamptz;
    head_last_event timestamptz;
    head_last_sequence bigint;
    head_purged_count bigint;
    head_kind text;
    head_recorded timestamptz;
    head_device uuid;
    head_directive uuid;
    head_delivered_total bigint;
    entry_total bigint;
    non_wipe_total bigint;
BEGIN
    IF TG_OP = 'DELETE' THEN
        account_key := OLD.account_id;
    ELSE
        account_key := NEW.account_id;
    END IF;
    SELECT max_tracked_entries, terminal_retention_seconds,
           generation, created_at, last_event_at, last_sequence,
           purged_count, last_operation_kind,
           last_operation_recorded_at, last_operation_device_id,
           last_operation_directive_id,
           last_operation_delivered_total
        INTO head_max_tracked, head_retention,
             head_generation, head_created, head_last_event,
             head_last_sequence, head_purged_count, head_kind,
             head_recorded, head_device, head_directive,
             head_delivered_total
        FROM app.account_device_directive_ledgers
        WHERE account_id = account_key;
    SELECT count(*),
           count(*) FILTER (WHERE kind <> 'wipe_vault')
        INTO entry_total, non_wipe_total
        FROM app.account_device_directive_entries
        WHERE account_id = account_key;
    IF head_created IS NULL
        OR entry_total + head_purged_count <> head_last_sequence
        OR non_wipe_total > head_max_tracked
        OR head_generation < head_last_sequence + 1
        OR EXISTS (
            SELECT 1
            FROM app.account_device_directive_entries
            WHERE account_id = account_key
                AND (sequence > head_last_sequence
                    OR enqueued_at < head_created
                    OR enqueued_at > head_last_event
                    OR last_delivered_at < head_created
                    OR last_delivered_at > head_last_event
                    OR acknowledged_at < head_created
                    OR acknowledged_at > head_last_event
                    OR last_delivered_generation
                        > head_generation)
        )
        OR EXISTS (
            SELECT 1
            FROM app.account_device_directive_entries AS pending_a
            JOIN app.account_device_directive_entries AS pending_b
                ON pending_b.account_id = pending_a.account_id
                AND pending_b.device_id = pending_a.device_id
                AND pending_b.kind = pending_a.kind
                AND pending_b.space_id
                    IS NOT DISTINCT FROM pending_a.space_id
                AND pending_b.item_id
                    IS NOT DISTINCT FROM pending_a.item_id
                AND pending_b.sequence > pending_a.sequence
            WHERE pending_a.account_id = account_key
                AND pending_a.state = 'pending'
                AND pending_b.state = 'pending'
        )
        OR EXISTS (
            SELECT 1
            FROM app.account_device_directive_entries AS item_entry
            JOIN app.account_device_directive_entries AS space_entry
                ON space_entry.account_id = item_entry.account_id
                AND space_entry.device_id = item_entry.device_id
                AND space_entry.kind = 'clear_space_cache'
                AND space_entry.space_id = item_entry.space_id
                AND space_entry.state = 'pending'
                AND item_entry.sequence > space_entry.sequence
            WHERE item_entry.account_id = account_key
                AND item_entry.kind = 'clear_item_cache'
        )
    THEN
        PERFORM app.guard_fail();
    END IF;
    IF head_kind IS NULL THEN
        -- Genesis committed state: empty entry set, generation
        -- 1, last event still at creation.
        IF head_generation <> 1
            OR head_last_sequence <> 0
            OR head_purged_count <> 0
            OR entry_total <> 0
            OR head_last_event <> head_created
        THEN
            PERFORM app.guard_fail();
        END IF;
    ELSIF head_kind = 'record' THEN
        IF NOT (EXISTS (
            SELECT 1
            FROM app.account_device_directive_entries
            WHERE account_id = account_key
                AND directive_id = head_directive
                AND device_id = head_device
                AND sequence = head_last_sequence
                AND state = 'pending'
                AND enqueued_at = head_recorded
        )) THEN
            PERFORM app.guard_fail();
        END IF;
    ELSIF head_kind = 'deliver' THEN
        IF NOT (EXISTS (
                SELECT 1
                FROM app.account_device_directive_entries
                WHERE account_id = account_key
                    AND device_id = head_device
                    AND state <> 'acknowledged'
                    AND last_delivered_at = head_recorded
            ))
            OR EXISTS (
                SELECT 1
                FROM app.account_device_directive_entries
                WHERE account_id = account_key
                    AND device_id = head_device
                    AND state <> 'acknowledged'
                    AND (state = 'pending'
                        OR last_delivered_at
                            IS DISTINCT FROM head_recorded
                        OR last_delivered_generation
                            IS DISTINCT FROM head_generation)
            )
            OR (
                SELECT COALESCE(sum(delivered_count::numeric), 0)
                FROM app.account_device_directive_entries
                WHERE account_id = account_key
                    AND device_id = head_device
                    AND state <> 'acknowledged'
            ) IS DISTINCT FROM head_delivered_total::numeric
        THEN
            PERFORM app.guard_fail();
        END IF;
    ELSIF head_kind = 'acknowledge' THEN
        IF NOT (EXISTS (
            SELECT 1
            FROM app.account_device_directive_entries
            WHERE account_id = account_key
                AND directive_id = head_directive
                AND device_id = head_device
                AND state = 'acknowledged'
                AND acknowledged_at = head_recorded
        )) THEN
            PERFORM app.guard_fail();
        END IF;
    ELSE
        -- Purge: no acknowledged entry eligible at the
        -- recorded instant may survive the bundle.
        IF EXISTS (
            SELECT 1
            FROM app.account_device_directive_entries
            WHERE account_id = account_key
                AND state = 'acknowledged'
                AND EXTRACT(EPOCH FROM (
                        head_recorded - acknowledged_at
                    )) >= head_retention
        ) THEN
            PERFORM app.guard_fail();
        END IF;
    END IF;
    RETURN NULL;
END;
$$;

CREATE CONSTRAINT TRIGGER trg_account_device_directive_ledgers_valid
    AFTER INSERT OR UPDATE ON app.account_device_directive_ledgers
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION app.validate_account_device_directive_ledger();

CREATE CONSTRAINT TRIGGER trg_account_device_directive_entries_valid
    AFTER INSERT OR UPDATE OR DELETE
    ON app.account_device_directive_entries
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION app.validate_account_device_directive_ledger();

COMMIT;
