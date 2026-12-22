-- DuetVault account quota ledger schema, slice 0006.
-- DRAFT / NHAP: NOT APPLIED, NOT PARSER-VERIFIED.
-- Chua ap dung vao bat ky co so du lieu nao, chua duoc kiem chung
-- bang trinh phan tich cu phap cua PostgreSQL 17, va khong phai
-- bang chung cho bat ky cong kiem soat nao (khong tick gate, khong
-- phai bang chung G0/G1).
-- Target dialect: PostgreSQL 17, plain SQL only. Applies only
-- after slice 0001 (schema app, accounts, spaces and
-- app.guard_fail must exist). No ALTER: this slice only adds its
-- three tables, indexes, guard functions and triggers.
-- No roles, no grants, no migration runner, no dependencies here:
-- those belong to a later slice with a real database.
-- Identifiers are application-generated uuid values supplied
-- explicitly by the caller; every value is supplied, none implied.
-- All instants are timestamptz at whole seconds. Closed value
-- sets are text plus CHECK constraints. Byte counts are numeric
-- and integer-valued (fractional, NaN and infinite values
-- are rejected):
-- one entry, one limit and one provider snapshot are each in
-- 0..18446744073709551615 (the u64 domain), while aggregate byte
-- axes on markers and on the release-space and transfer
-- fingerprints are u128 sums and carry no u64 ceiling. This
-- slice stores identifiers, closed kinds, byte counts, counters
-- and instants only: the server-side storage accounting of the
-- spaces one account owns, never user-facing content and never
-- credential or vault material.
-- One ledger head per account, one entry per tracked item or
-- migration copy, and one marker per released or transferred
-- space. The head is inserted directly in its empty genesis
-- state (generation 1, no last operation), unlike the audit
-- slices whose genesis is an append. The head last-operation
-- axes flatten the domain operation fingerprint (ten kinds:
-- reserve, convert, release_item, hold_migration,
-- release_migration, release_space, transfer, purge, close,
-- delete) so each entry and marker write of a bundle can be
-- matched against the operation recorded just before it. Two
-- axes are database-only and never part of the domain record or
-- fingerprint: the admission limit recorded on reserve and
-- hold, and the provider snapshot recorded on reserve, so the
-- guards can recheck admission exactly in numeric arithmetic.
-- The policy ceilings below (tracked entries 1..200000,
-- terminal retention 1..315360000 seconds) are draft database
-- bounds only: the domain requires both values positive and
-- neither value nor ceiling is ratified yet.
-- State guards (end of file) enforce, in the database itself:
-- Q-B1 head genesis, CAS, phase transitions, exact counter
-- deltas, previous-bundle completeness, new-operation
-- preconditions (tracked-entry ceiling, exact numeric
-- admission, migration start rate, space fence under share
-- lock, two-head transfer in ascending account order),
-- immutable policy and no head DELETE; Q-B2 entry writes only
-- as the recorded bundle (insert on reserve or hold, state
-- step on convert or release, account step on transfer,
-- delete only under a recorded purge); Q-B3 marker writes only
-- as the recorded bundle and delete only under a recorded
-- purge; Q-B4 the closed CHECK matrices (phase, entry kind,
-- state and release cause, fingerprint axes, marker kind);
-- Q-B5 the deferred commit validator on all three tables
-- including entry and marker DELETE; Q-B6 slice conventions
-- (uuid, clock window at genesis and at every recorded
-- operation occurrence and write instant, generic guard
-- errors). Source-aggregate
-- outcomes, assertion minting, permanent deduplication, the
-- current limit and provider snapshot derivation, and the
-- purge schedule are the caller's side; see design note.

BEGIN;

-- ---------------------------------------------------------------------
-- account_quota_ledgers: one head row per account. The head
-- holds the closed phase (open, closed, deleted tombstone),
-- the immutable policy (tracked-entry ceiling and terminal
-- retention, no defaults: the caller supplies both explicitly),
-- the CAS generation starting at 1 for the empty genesis, the
-- fifteen cumulative counters of the domain record, creation,
-- close, last-occurrence and last-operation instants, and the
-- last recorded operation flattened into fingerprint axes plus
-- the two database-only admission axes. There is no updated_at:
-- last_occurred_at and last_operation_at are those axes. The
-- deleted phase is a terminal tombstone: entries and markers
-- are empty and only counters, instants and the delete
-- fingerprint remain, so an exact retry cannot resurrect it.
-- ---------------------------------------------------------------------
CREATE TABLE app.account_quota_ledgers (
    account_id uuid NOT NULL,
    phase text NOT NULL,
    max_tracked_entries bigint NOT NULL,
    terminal_retention_seconds bigint NOT NULL,
    generation bigint NOT NULL,
    entries_created bigint NOT NULL,
    entries_purged bigint NOT NULL,
    entries_transferred_in bigint NOT NULL,
    entries_transferred_out bigint NOT NULL,
    markers_purged bigint NOT NULL,
    reserve_writes bigint NOT NULL,
    convert_writes bigint NOT NULL,
    release_writes bigint NOT NULL,
    hold_writes bigint NOT NULL,
    migration_release_writes bigint NOT NULL,
    space_release_writes bigint NOT NULL,
    transfer_writes bigint NOT NULL,
    purge_writes bigint NOT NULL,
    close_writes bigint NOT NULL,
    delete_writes bigint NOT NULL,
    created_at timestamptz NOT NULL,
    closed_at timestamptz,
    last_occurred_at timestamptz,
    last_operation_at timestamptz NOT NULL,
    last_operation_kind text,
    last_operation_id uuid,
    last_operation_occurred_at timestamptz,
    last_operation_space_id uuid,
    last_operation_item_id uuid,
    last_operation_migration_id uuid,
    last_operation_owner_account_id uuid,
    last_operation_added_by_account_id uuid,
    last_operation_release_cause text,
    last_operation_bytes numeric,
    last_operation_entry_count bigint,
    last_operation_purged_count bigint,
    last_operation_entries_purged bigint,
    last_operation_markers_purged bigint,
    last_operation_from_owner_account_id uuid,
    last_operation_to_owner_account_id uuid,
    last_operation_transfer_id uuid,
    last_operation_from_connection_id uuid,
    last_operation_to_connection_id uuid,
    last_operation_upload_id uuid,
    last_operation_reserve_operation_id uuid,
    last_operation_actor_account_id uuid,
    last_operation_device_id uuid,
    last_operation_owner_at_reserve_account_id uuid,
    last_operation_destination_connection_id uuid,
    last_operation_epoch bigint,
    last_operation_policy_version bigint,
    last_operation_bundle_original_bytes numeric,
    last_operation_bundle_optimized_bytes numeric,
    last_operation_bundle_preview_bytes numeric,
    last_operation_provider_reserved boolean,
    last_operation_deadline_at timestamptz,
    last_operation_max_evidence_window_secs bigint,
    last_operation_limit_bytes numeric,
    last_operation_provider_available_bytes numeric,
    CONSTRAINT pk_account_quota_ledgers
        PRIMARY KEY (account_id),
    CONSTRAINT fk_account_quota_ledgers_account
        FOREIGN KEY (account_id)
        REFERENCES app.accounts (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_account_quota_ledgers_space
        FOREIGN KEY (last_operation_space_id)
        REFERENCES app.spaces (space_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_account_quota_ledgers_owner_account
        FOREIGN KEY (last_operation_owner_account_id)
        REFERENCES app.accounts (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_account_quota_ledgers_added_by_account
        FOREIGN KEY (last_operation_added_by_account_id)
        REFERENCES app.accounts (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_account_quota_ledgers_from_owner_account
        FOREIGN KEY (last_operation_from_owner_account_id)
        REFERENCES app.accounts (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_account_quota_ledgers_to_owner_account
        FOREIGN KEY (last_operation_to_owner_account_id)
        REFERENCES app.accounts (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_account_quota_ledgers_actor_account
        FOREIGN KEY (last_operation_actor_account_id)
        REFERENCES app.accounts (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_account_quota_ledgers_reserve_owner_account
        FOREIGN KEY (last_operation_owner_at_reserve_account_id)
        REFERENCES app.accounts (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT ck_account_quota_ledgers_ids_not_nil CHECK (
        account_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND last_operation_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND last_operation_space_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND last_operation_item_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND last_operation_migration_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND last_operation_owner_account_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND last_operation_added_by_account_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND last_operation_from_owner_account_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND last_operation_to_owner_account_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND last_operation_transfer_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND last_operation_from_connection_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND last_operation_to_connection_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND last_operation_upload_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND last_operation_reserve_operation_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND last_operation_actor_account_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND last_operation_device_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND last_operation_owner_at_reserve_account_id
            IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND last_operation_destination_connection_id
            IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
    ),
    CONSTRAINT ck_account_quota_ledgers_phase CHECK (
        phase IN ('open', 'closed', 'deleted')
    ),
    CONSTRAINT ck_account_quota_ledgers_policy CHECK (
        max_tracked_entries BETWEEN 1 AND 200000
        AND terminal_retention_seconds BETWEEN 1 AND 315360000
    ),
    CONSTRAINT ck_account_quota_ledgers_generation
        CHECK (generation BETWEEN 1 AND 1000000000),
    CONSTRAINT ck_account_quota_ledgers_counters CHECK (
        entries_created >= 0
        AND entries_purged >= 0
        AND entries_transferred_in >= 0
        AND entries_transferred_out >= 0
        AND markers_purged >= 0
        AND reserve_writes >= 0
        AND convert_writes >= 0
        AND release_writes >= 0
        AND hold_writes >= 0
        AND migration_release_writes >= 0
        AND space_release_writes >= 0
        AND transfer_writes >= 0
        AND purge_writes >= 0
        AND close_writes >= 0
        AND delete_writes >= 0
    ),
    CONSTRAINT ck_account_quota_ledgers_bytes_integer CHECK (
        (last_operation_bytes IS NULL
            OR (last_operation_bytes
                    = trunc(last_operation_bytes)
                AND last_operation_bytes < 'Infinity'::numeric))
        AND (last_operation_bundle_original_bytes IS NULL
            OR (last_operation_bundle_original_bytes
                    = trunc(
                        last_operation_bundle_original_bytes
                    )
                AND last_operation_bundle_original_bytes
                    < 'Infinity'::numeric))
        AND (last_operation_bundle_optimized_bytes IS NULL
            OR (last_operation_bundle_optimized_bytes
                    = trunc(
                        last_operation_bundle_optimized_bytes
                    )
                AND last_operation_bundle_optimized_bytes
                    < 'Infinity'::numeric))
        AND (last_operation_bundle_preview_bytes IS NULL
            OR (last_operation_bundle_preview_bytes
                    = trunc(
                        last_operation_bundle_preview_bytes
                    )
                AND last_operation_bundle_preview_bytes
                    < 'Infinity'::numeric))
        AND (last_operation_limit_bytes IS NULL
            OR (last_operation_limit_bytes
                    = trunc(last_operation_limit_bytes)
                AND last_operation_limit_bytes < 'Infinity'::numeric))
        AND (last_operation_provider_available_bytes IS NULL
            OR (last_operation_provider_available_bytes
                    = trunc(
                        last_operation_provider_available_bytes
                    )
                AND last_operation_provider_available_bytes
                    < 'Infinity'::numeric))
    ),
    CONSTRAINT ck_account_quota_ledgers_instants CHECK (
        last_operation_at >= created_at
        AND (closed_at IS NULL) = (phase = 'open')
        AND (closed_at IS NULL OR closed_at >= created_at)
        AND (last_occurred_at IS NULL)
            = (last_operation_kind IS NULL)
        AND (last_occurred_at IS NULL
            OR (last_occurred_at >= created_at
                AND last_occurred_at <= last_operation_at))
        AND (last_operation_occurred_at IS NULL
            OR (last_operation_occurred_at >= created_at
                AND last_operation_occurred_at
                    <= last_operation_at))
    ),
    CONSTRAINT ck_account_quota_ledgers_whole_seconds CHECK (
        EXTRACT(EPOCH FROM created_at)
            = FLOOR(EXTRACT(EPOCH FROM created_at))
        AND EXTRACT(EPOCH FROM last_operation_at)
            = FLOOR(EXTRACT(EPOCH FROM last_operation_at))
        AND (closed_at IS NULL
            OR EXTRACT(EPOCH FROM closed_at)
                = FLOOR(EXTRACT(EPOCH FROM closed_at)))
        AND (last_occurred_at IS NULL
            OR EXTRACT(EPOCH FROM last_occurred_at)
                = FLOOR(EXTRACT(EPOCH FROM last_occurred_at)))
        AND (last_operation_occurred_at IS NULL
            OR EXTRACT(EPOCH FROM last_operation_occurred_at)
                = FLOOR(EXTRACT(
                    EPOCH FROM last_operation_occurred_at
                )))
        AND (last_operation_deadline_at IS NULL
            OR EXTRACT(EPOCH FROM last_operation_deadline_at)
                = FLOOR(EXTRACT(
                    EPOCH FROM last_operation_deadline_at
                )))
    ),
    CONSTRAINT ck_account_quota_ledgers_operation_kind CHECK (
        (last_operation_kind IS NULL) = (generation = 1)
        AND (last_operation_kind IS NULL
            OR last_operation_kind IN (
                'reserve', 'convert', 'release_item',
                'hold_migration', 'release_migration',
                'release_space', 'transfer', 'purge', 'close',
                'delete'
            ))
    ),
    -- The fingerprint matrix: each of the ten kinds carries
    -- exactly its domain axes, the database-only limit rides
    -- only on reserve and hold, and the database-only provider
    -- snapshot rides only on reserve, present exactly when the
    -- reserve fingerprint says provider space was reserved.
    -- Genesis carries no operation axis at all.
    CONSTRAINT ck_account_quota_ledgers_operation_matrix CHECK (
        (
            last_operation_kind IS NULL
            AND num_nonnulls(
                last_operation_id, last_operation_occurred_at,
                last_operation_space_id, last_operation_item_id,
                last_operation_migration_id,
                last_operation_owner_account_id,
                last_operation_added_by_account_id,
                last_operation_release_cause, last_operation_bytes,
                last_operation_entry_count,
                last_operation_purged_count,
                last_operation_entries_purged,
                last_operation_markers_purged,
                last_operation_from_owner_account_id,
                last_operation_to_owner_account_id,
                last_operation_transfer_id,
                last_operation_from_connection_id,
                last_operation_to_connection_id,
                last_operation_upload_id,
                last_operation_reserve_operation_id,
                last_operation_actor_account_id,
                last_operation_device_id,
                last_operation_owner_at_reserve_account_id,
                last_operation_destination_connection_id,
                last_operation_epoch, last_operation_policy_version,
                last_operation_bundle_original_bytes,
                last_operation_bundle_optimized_bytes,
                last_operation_bundle_preview_bytes,
                last_operation_provider_reserved,
                last_operation_deadline_at,
                last_operation_max_evidence_window_secs,
                last_operation_limit_bytes,
                last_operation_provider_available_bytes
            ) = 0
        )
        OR (
            last_operation_kind = 'reserve'
            AND num_nonnulls(
                last_operation_id, last_operation_occurred_at,
                last_operation_space_id, last_operation_item_id,
                last_operation_bytes, last_operation_upload_id,
                last_operation_reserve_operation_id,
                last_operation_actor_account_id,
                last_operation_device_id,
                last_operation_owner_at_reserve_account_id,
                last_operation_destination_connection_id,
                last_operation_epoch, last_operation_policy_version,
                last_operation_provider_reserved,
                last_operation_deadline_at,
                last_operation_max_evidence_window_secs,
                last_operation_limit_bytes
            ) = 17
            AND num_nonnulls(
                last_operation_migration_id,
                last_operation_owner_account_id,
                last_operation_added_by_account_id,
                last_operation_release_cause,
                last_operation_entry_count,
                last_operation_purged_count,
                last_operation_entries_purged,
                last_operation_markers_purged,
                last_operation_from_owner_account_id,
                last_operation_to_owner_account_id,
                last_operation_transfer_id,
                last_operation_from_connection_id,
                last_operation_to_connection_id
            ) = 0
            AND last_operation_owner_at_reserve_account_id
                = account_id
            AND last_operation_bytes
                BETWEEN 0 AND 18446744073709551615
            AND last_operation_limit_bytes
                BETWEEN 0 AND 18446744073709551615
            AND (last_operation_provider_available_bytes IS NULL)
                = (NOT last_operation_provider_reserved)
            AND (last_operation_provider_available_bytes IS NULL
                OR last_operation_provider_available_bytes
                    BETWEEN 0 AND 18446744073709551615)
            AND last_operation_epoch BETWEEN 1 AND 4294967295
            AND last_operation_policy_version
                BETWEEN 1 AND 1000000000
            AND last_operation_max_evidence_window_secs
                BETWEEN 1 AND 900
            AND last_operation_deadline_at
                > last_operation_occurred_at
            AND (last_operation_bundle_original_bytes IS NOT NULL
                OR last_operation_bundle_optimized_bytes
                    IS NOT NULL)
            AND (last_operation_bundle_original_bytes IS NULL
                OR last_operation_bundle_original_bytes
                    BETWEEN 1 AND 18446744073709551615)
            AND (last_operation_bundle_optimized_bytes IS NULL
                OR last_operation_bundle_optimized_bytes
                    BETWEEN 1 AND 18446744073709551615)
            AND (last_operation_bundle_preview_bytes IS NULL
                OR last_operation_bundle_preview_bytes
                    BETWEEN 1 AND 18446744073709551615)
            AND COALESCE(last_operation_bundle_original_bytes, 0)
                + COALESCE(last_operation_bundle_optimized_bytes, 0)
                + COALESCE(last_operation_bundle_preview_bytes, 0)
                = last_operation_bytes
        )
        OR (
            last_operation_kind = 'convert'
            AND num_nonnulls(
                last_operation_id, last_operation_occurred_at,
                last_operation_space_id, last_operation_item_id,
                last_operation_owner_account_id,
                last_operation_bytes
            ) = 6
            AND num_nonnulls(
                last_operation_migration_id,
                last_operation_added_by_account_id,
                last_operation_release_cause,
                last_operation_entry_count,
                last_operation_purged_count,
                last_operation_entries_purged,
                last_operation_markers_purged,
                last_operation_from_owner_account_id,
                last_operation_to_owner_account_id,
                last_operation_transfer_id,
                last_operation_from_connection_id,
                last_operation_to_connection_id,
                last_operation_upload_id,
                last_operation_reserve_operation_id,
                last_operation_actor_account_id,
                last_operation_device_id,
                last_operation_owner_at_reserve_account_id,
                last_operation_destination_connection_id,
                last_operation_epoch, last_operation_policy_version,
                last_operation_bundle_original_bytes,
                last_operation_bundle_optimized_bytes,
                last_operation_bundle_preview_bytes,
                last_operation_provider_reserved,
                last_operation_deadline_at,
                last_operation_max_evidence_window_secs,
                last_operation_limit_bytes,
                last_operation_provider_available_bytes
            ) = 0
            AND last_operation_bytes
                BETWEEN 0 AND 18446744073709551615
        )
        OR (
            last_operation_kind = 'release_item'
            AND num_nonnulls(
                last_operation_id, last_operation_occurred_at,
                last_operation_item_id,
                last_operation_owner_account_id,
                last_operation_release_cause, last_operation_bytes
            ) = 6
            AND num_nonnulls(
                last_operation_migration_id,
                last_operation_entry_count,
                last_operation_purged_count,
                last_operation_entries_purged,
                last_operation_markers_purged,
                last_operation_from_owner_account_id,
                last_operation_to_owner_account_id,
                last_operation_transfer_id,
                last_operation_from_connection_id,
                last_operation_to_connection_id,
                last_operation_upload_id,
                last_operation_reserve_operation_id,
                last_operation_actor_account_id,
                last_operation_device_id,
                last_operation_owner_at_reserve_account_id,
                last_operation_destination_connection_id,
                last_operation_epoch, last_operation_policy_version,
                last_operation_bundle_original_bytes,
                last_operation_bundle_optimized_bytes,
                last_operation_bundle_preview_bytes,
                last_operation_provider_reserved,
                last_operation_deadline_at,
                last_operation_max_evidence_window_secs,
                last_operation_limit_bytes,
                last_operation_provider_available_bytes
            ) = 0
            AND last_operation_bytes
                BETWEEN 0 AND 18446744073709551615
            AND (
                (
                    last_operation_release_cause = 'upload_closed'
                    AND last_operation_space_id IS NULL
                    AND last_operation_added_by_account_id IS NULL
                )
                OR (
                    last_operation_release_cause = 'item_deleted'
                    AND last_operation_space_id IS NOT NULL
                    AND last_operation_added_by_account_id
                        IS NOT NULL
                )
            )
        )
        OR (
            last_operation_kind = 'hold_migration'
            AND num_nonnulls(
                last_operation_id, last_operation_occurred_at,
                last_operation_space_id,
                last_operation_migration_id,
                last_operation_owner_account_id,
                last_operation_bytes,
                last_operation_from_connection_id,
                last_operation_to_connection_id,
                last_operation_limit_bytes
            ) = 9
            AND num_nonnulls(
                last_operation_item_id,
                last_operation_added_by_account_id,
                last_operation_release_cause,
                last_operation_entry_count,
                last_operation_purged_count,
                last_operation_entries_purged,
                last_operation_markers_purged,
                last_operation_from_owner_account_id,
                last_operation_to_owner_account_id,
                last_operation_transfer_id,
                last_operation_upload_id,
                last_operation_reserve_operation_id,
                last_operation_actor_account_id,
                last_operation_device_id,
                last_operation_owner_at_reserve_account_id,
                last_operation_destination_connection_id,
                last_operation_epoch, last_operation_policy_version,
                last_operation_bundle_original_bytes,
                last_operation_bundle_optimized_bytes,
                last_operation_bundle_preview_bytes,
                last_operation_provider_reserved,
                last_operation_deadline_at,
                last_operation_max_evidence_window_secs,
                last_operation_provider_available_bytes
            ) = 0
            AND last_operation_owner_account_id = account_id
            AND last_operation_from_connection_id
                <> last_operation_to_connection_id
            AND last_operation_bytes
                BETWEEN 0 AND 18446744073709551615
            AND last_operation_limit_bytes
                BETWEEN 0 AND 18446744073709551615
        )
        OR (
            last_operation_kind = 'release_migration'
            AND num_nonnulls(
                last_operation_id, last_operation_occurred_at,
                last_operation_space_id,
                last_operation_migration_id,
                last_operation_owner_account_id,
                last_operation_bytes
            ) = 6
            AND num_nonnulls(
                last_operation_item_id,
                last_operation_added_by_account_id,
                last_operation_release_cause,
                last_operation_entry_count,
                last_operation_purged_count,
                last_operation_entries_purged,
                last_operation_markers_purged,
                last_operation_from_owner_account_id,
                last_operation_to_owner_account_id,
                last_operation_transfer_id,
                last_operation_from_connection_id,
                last_operation_to_connection_id,
                last_operation_upload_id,
                last_operation_reserve_operation_id,
                last_operation_actor_account_id,
                last_operation_device_id,
                last_operation_owner_at_reserve_account_id,
                last_operation_destination_connection_id,
                last_operation_epoch, last_operation_policy_version,
                last_operation_bundle_original_bytes,
                last_operation_bundle_optimized_bytes,
                last_operation_bundle_preview_bytes,
                last_operation_provider_reserved,
                last_operation_deadline_at,
                last_operation_max_evidence_window_secs,
                last_operation_limit_bytes,
                last_operation_provider_available_bytes
            ) = 0
            AND last_operation_bytes
                BETWEEN 0 AND 18446744073709551615
        )
        OR (
            last_operation_kind = 'release_space'
            AND num_nonnulls(
                last_operation_id, last_operation_occurred_at,
                last_operation_space_id,
                last_operation_owner_account_id,
                last_operation_bytes, last_operation_entry_count
            ) = 6
            AND num_nonnulls(
                last_operation_item_id, last_operation_migration_id,
                last_operation_added_by_account_id,
                last_operation_release_cause,
                last_operation_purged_count,
                last_operation_entries_purged,
                last_operation_markers_purged,
                last_operation_from_owner_account_id,
                last_operation_to_owner_account_id,
                last_operation_transfer_id,
                last_operation_from_connection_id,
                last_operation_to_connection_id,
                last_operation_upload_id,
                last_operation_reserve_operation_id,
                last_operation_actor_account_id,
                last_operation_device_id,
                last_operation_owner_at_reserve_account_id,
                last_operation_destination_connection_id,
                last_operation_epoch, last_operation_policy_version,
                last_operation_bundle_original_bytes,
                last_operation_bundle_optimized_bytes,
                last_operation_bundle_preview_bytes,
                last_operation_provider_reserved,
                last_operation_deadline_at,
                last_operation_max_evidence_window_secs,
                last_operation_limit_bytes,
                last_operation_provider_available_bytes
            ) = 0
            AND last_operation_bytes >= 0
            AND last_operation_entry_count >= 0
        )
        OR (
            last_operation_kind = 'transfer'
            AND num_nonnulls(
                last_operation_id, last_operation_occurred_at,
                last_operation_space_id, last_operation_bytes,
                last_operation_entry_count,
                last_operation_from_owner_account_id,
                last_operation_to_owner_account_id,
                last_operation_transfer_id
            ) = 8
            AND num_nonnulls(
                last_operation_item_id, last_operation_migration_id,
                last_operation_owner_account_id,
                last_operation_added_by_account_id,
                last_operation_release_cause,
                last_operation_purged_count,
                last_operation_entries_purged,
                last_operation_markers_purged,
                last_operation_from_connection_id,
                last_operation_to_connection_id,
                last_operation_upload_id,
                last_operation_reserve_operation_id,
                last_operation_actor_account_id,
                last_operation_device_id,
                last_operation_owner_at_reserve_account_id,
                last_operation_destination_connection_id,
                last_operation_epoch, last_operation_policy_version,
                last_operation_bundle_original_bytes,
                last_operation_bundle_optimized_bytes,
                last_operation_bundle_preview_bytes,
                last_operation_provider_reserved,
                last_operation_deadline_at,
                last_operation_max_evidence_window_secs,
                last_operation_limit_bytes,
                last_operation_provider_available_bytes
            ) = 0
            AND last_operation_from_owner_account_id
                <> last_operation_to_owner_account_id
            AND account_id IN (
                last_operation_from_owner_account_id,
                last_operation_to_owner_account_id
            )
            AND last_operation_bytes >= 0
            AND last_operation_entry_count >= 0
        )
        OR (
            last_operation_kind = 'purge'
            AND num_nonnulls(
                last_operation_id, last_operation_occurred_at,
                last_operation_purged_count,
                last_operation_entries_purged,
                last_operation_markers_purged
            ) = 5
            AND num_nonnulls(
                last_operation_space_id, last_operation_item_id,
                last_operation_migration_id,
                last_operation_owner_account_id,
                last_operation_added_by_account_id,
                last_operation_release_cause, last_operation_bytes,
                last_operation_entry_count,
                last_operation_from_owner_account_id,
                last_operation_to_owner_account_id,
                last_operation_transfer_id,
                last_operation_from_connection_id,
                last_operation_to_connection_id,
                last_operation_upload_id,
                last_operation_reserve_operation_id,
                last_operation_actor_account_id,
                last_operation_device_id,
                last_operation_owner_at_reserve_account_id,
                last_operation_destination_connection_id,
                last_operation_epoch, last_operation_policy_version,
                last_operation_bundle_original_bytes,
                last_operation_bundle_optimized_bytes,
                last_operation_bundle_preview_bytes,
                last_operation_provider_reserved,
                last_operation_deadline_at,
                last_operation_max_evidence_window_secs,
                last_operation_limit_bytes,
                last_operation_provider_available_bytes
            ) = 0
            AND last_operation_entries_purged >= 0
            AND last_operation_markers_purged >= 0
            AND last_operation_purged_count
                = last_operation_entries_purged
                + last_operation_markers_purged
            AND last_operation_purged_count >= 1
        )
        OR (
            last_operation_kind = 'close'
            AND num_nonnulls(
                last_operation_id, last_operation_occurred_at,
                last_operation_owner_account_id
            ) = 3
            AND num_nonnulls(
                last_operation_space_id, last_operation_item_id,
                last_operation_migration_id,
                last_operation_added_by_account_id,
                last_operation_release_cause, last_operation_bytes,
                last_operation_entry_count,
                last_operation_purged_count,
                last_operation_entries_purged,
                last_operation_markers_purged,
                last_operation_from_owner_account_id,
                last_operation_to_owner_account_id,
                last_operation_transfer_id,
                last_operation_from_connection_id,
                last_operation_to_connection_id,
                last_operation_upload_id,
                last_operation_reserve_operation_id,
                last_operation_actor_account_id,
                last_operation_device_id,
                last_operation_owner_at_reserve_account_id,
                last_operation_destination_connection_id,
                last_operation_epoch, last_operation_policy_version,
                last_operation_bundle_original_bytes,
                last_operation_bundle_optimized_bytes,
                last_operation_bundle_preview_bytes,
                last_operation_provider_reserved,
                last_operation_deadline_at,
                last_operation_max_evidence_window_secs,
                last_operation_limit_bytes,
                last_operation_provider_available_bytes
            ) = 0
            AND last_operation_owner_account_id = account_id
        )
        OR (
            last_operation_kind = 'delete'
            AND num_nonnulls(
                last_operation_id, last_operation_occurred_at
            ) = 2
            AND num_nonnulls(
                last_operation_space_id, last_operation_item_id,
                last_operation_migration_id,
                last_operation_owner_account_id,
                last_operation_added_by_account_id,
                last_operation_release_cause, last_operation_bytes,
                last_operation_entry_count,
                last_operation_purged_count,
                last_operation_entries_purged,
                last_operation_markers_purged,
                last_operation_from_owner_account_id,
                last_operation_to_owner_account_id,
                last_operation_transfer_id,
                last_operation_from_connection_id,
                last_operation_to_connection_id,
                last_operation_upload_id,
                last_operation_reserve_operation_id,
                last_operation_actor_account_id,
                last_operation_device_id,
                last_operation_owner_at_reserve_account_id,
                last_operation_destination_connection_id,
                last_operation_epoch, last_operation_policy_version,
                last_operation_bundle_original_bytes,
                last_operation_bundle_optimized_bytes,
                last_operation_bundle_preview_bytes,
                last_operation_provider_reserved,
                last_operation_deadline_at,
                last_operation_max_evidence_window_secs,
                last_operation_limit_bytes,
                last_operation_provider_available_bytes
            ) = 0
        )
    )
);

-- ---------------------------------------------------------------------
-- account_quota_ledger_entries: one row per tracked entry.
-- Item entries flatten the full historical upload binding the
-- domain stores (space, upload, reserve operation, actor,
-- device, owner at reserve, destination, epoch, policy
-- version, bundle split, provider flag, reserved and deadline
-- instants, evidence window ceiling) so a rebuilt upload can
-- derive its historical fence from this row alone. Migration
-- copy entries carry space, both connection identifiers, byte
-- count and held instant. The entry identifier is the item or
-- migration identifier in one shared uuid space, so a key
-- collision across kinds is a primary-key conflict. The device
-- and connection identifiers are opaque here: no foreign key
-- reaches the device registry slice or a connection table.
-- ---------------------------------------------------------------------
CREATE TABLE app.account_quota_ledger_entries (
    account_id uuid NOT NULL,
    entry_kind text NOT NULL,
    entry_id uuid NOT NULL,
    space_id uuid NOT NULL,
    state text NOT NULL,
    release_cause text,
    bytes numeric NOT NULL,
    converted_at timestamptz,
    released_at timestamptz,
    upload_id uuid,
    reserve_operation_id uuid,
    actor_account_id uuid,
    device_id uuid,
    owner_at_reserve_account_id uuid,
    destination_connection_id uuid,
    epoch bigint,
    policy_version bigint,
    bundle_original_bytes numeric,
    bundle_optimized_bytes numeric,
    bundle_preview_bytes numeric,
    provider_reserved boolean,
    reserved_at timestamptz,
    deadline_at timestamptz,
    max_evidence_window_secs bigint,
    from_connection_id uuid,
    to_connection_id uuid,
    held_at timestamptz,
    CONSTRAINT pk_account_quota_ledger_entries
        PRIMARY KEY (account_id, entry_id),
    CONSTRAINT fk_account_quota_ledger_entries_ledger
        FOREIGN KEY (account_id)
        REFERENCES app.account_quota_ledgers (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_account_quota_ledger_entries_space
        FOREIGN KEY (space_id)
        REFERENCES app.spaces (space_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_account_quota_ledger_entries_actor_account
        FOREIGN KEY (actor_account_id)
        REFERENCES app.accounts (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_account_quota_ledger_entries_reserve_owner
        FOREIGN KEY (owner_at_reserve_account_id)
        REFERENCES app.accounts (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT ck_account_quota_ledger_entries_ids_not_nil CHECK (
        account_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND entry_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND space_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND upload_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND reserve_operation_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND actor_account_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND device_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND owner_at_reserve_account_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND destination_connection_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND from_connection_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND to_connection_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
    ),
    CONSTRAINT ck_account_quota_ledger_entries_kind CHECK (
        entry_kind IN ('item', 'migration_copy')
    ),
    CONSTRAINT ck_account_quota_ledger_entries_bytes CHECK (
        bytes BETWEEN 0 AND 18446744073709551615
    ),
    CONSTRAINT ck_account_quota_ledger_entries_bytes_integer CHECK (
        bytes = trunc(bytes)
        AND bytes < 'Infinity'::numeric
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
    CONSTRAINT ck_account_quota_ledger_entries_whole_seconds CHECK (
        (converted_at IS NULL
            OR EXTRACT(EPOCH FROM converted_at)
                = FLOOR(EXTRACT(EPOCH FROM converted_at)))
        AND (released_at IS NULL
            OR EXTRACT(EPOCH FROM released_at)
                = FLOOR(EXTRACT(EPOCH FROM released_at)))
        AND (reserved_at IS NULL
            OR EXTRACT(EPOCH FROM reserved_at)
                = FLOOR(EXTRACT(EPOCH FROM reserved_at)))
        AND (deadline_at IS NULL
            OR EXTRACT(EPOCH FROM deadline_at)
                = FLOOR(EXTRACT(EPOCH FROM deadline_at)))
        AND (held_at IS NULL
            OR EXTRACT(EPOCH FROM held_at)
                = FLOOR(EXTRACT(EPOCH FROM held_at)))
    ),
    -- The state and cause matrix: item reserved, used, then
    -- released by upload close (never converted) or by item or
    -- space deletion (converted first); migration copy held,
    -- then released only at migration terminal. Item axes are
    -- present exactly on item entries and migration axes
    -- exactly on migration copies.
    CONSTRAINT ck_account_quota_ledger_entries_matrix CHECK (
        (
            entry_kind = 'item'
            AND num_nonnulls(
                upload_id, reserve_operation_id, actor_account_id,
                device_id, owner_at_reserve_account_id,
                destination_connection_id, epoch, policy_version,
                provider_reserved, reserved_at, deadline_at,
                max_evidence_window_secs
            ) = 12
            AND num_nonnulls(
                from_connection_id, to_connection_id, held_at
            ) = 0
            AND epoch BETWEEN 1 AND 4294967295
            AND policy_version BETWEEN 1 AND 1000000000
            AND max_evidence_window_secs BETWEEN 1 AND 900
            AND deadline_at > reserved_at
            AND (bundle_original_bytes IS NOT NULL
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
            AND COALESCE(bundle_original_bytes, 0)
                + COALESCE(bundle_optimized_bytes, 0)
                + COALESCE(bundle_preview_bytes, 0) = bytes
            AND (converted_at IS NULL
                OR converted_at >= reserved_at)
            AND (released_at IS NULL
                OR released_at >= reserved_at)
            AND (converted_at IS NULL OR released_at IS NULL
                OR released_at >= converted_at)
            AND (
                (
                    state = 'reserved'
                    AND release_cause IS NULL
                    AND converted_at IS NULL
                    AND released_at IS NULL
                )
                OR (
                    state = 'used'
                    AND release_cause IS NULL
                    AND converted_at IS NOT NULL
                    AND released_at IS NULL
                )
                OR (
                    state = 'released'
                    AND release_cause = 'upload_closed'
                    AND converted_at IS NULL
                    AND released_at IS NOT NULL
                )
                OR (
                    state = 'released'
                    AND release_cause IN (
                        'item_deleted', 'space_deleted'
                    )
                    AND converted_at IS NOT NULL
                    AND released_at IS NOT NULL
                )
            )
        )
        OR (
            entry_kind = 'migration_copy'
            AND num_nonnulls(
                from_connection_id, to_connection_id, held_at
            ) = 3
            AND num_nonnulls(
                upload_id, reserve_operation_id, actor_account_id,
                device_id, owner_at_reserve_account_id,
                destination_connection_id, epoch, policy_version,
                bundle_original_bytes, bundle_optimized_bytes,
                bundle_preview_bytes, provider_reserved,
                reserved_at, deadline_at,
                max_evidence_window_secs, converted_at
            ) = 0
            AND from_connection_id <> to_connection_id
            AND (released_at IS NULL OR released_at >= held_at)
            AND (
                (
                    state = 'held'
                    AND release_cause IS NULL
                    AND released_at IS NULL
                )
                OR (
                    state = 'released'
                    AND release_cause = 'migration_terminal'
                    AND released_at IS NOT NULL
                )
            )
        )
    )
);

-- One upload and one reserve operation account at most one
-- tracked item per ledger; migration copies stay out.
CREATE UNIQUE INDEX uq_account_quota_ledger_entries_upload
    ON app.account_quota_ledger_entries (account_id, upload_id)
    WHERE upload_id IS NOT NULL;

CREATE UNIQUE INDEX uq_account_quota_ledger_entries_reserve_op
    ON app.account_quota_ledger_entries
        (account_id, reserve_operation_id)
    WHERE reserve_operation_id IS NOT NULL;

-- At most one held migration copy per space per ledger, even
-- past its exemption window, until it is released.
CREATE UNIQUE INDEX uq_account_quota_ledger_entries_held_space
    ON app.account_quota_ledger_entries (account_id, space_id)
    WHERE entry_kind = 'migration_copy' AND state = 'held';

-- Space scans for release, transfer and admission by state.
CREATE INDEX ix_account_quota_ledger_entries_space_state
    ON app.account_quota_ledger_entries
        (account_id, space_id, state);

-- Purge scans over released entries by release instant.
CREATE INDEX ix_account_quota_ledger_entries_released
    ON app.account_quota_ledger_entries (account_id, released_at)
    WHERE state = 'released';

-- ---------------------------------------------------------------------
-- account_quota_ledger_markers: one row per released or
-- transferred space per ledger. A space_release marker records
-- the count and bytes its release freed, even when both are
-- zero, and blocks resurrection of accounting for that space
-- on this ledger. Transfer markers are written on both
-- ledgers in the transfer transaction, out on the source and
-- in on the destination, each naming the other owner and the
-- transfer. Markers count toward the tracked-entry ceiling
-- and purge by retention like released entries.
-- ---------------------------------------------------------------------
CREATE TABLE app.account_quota_ledger_markers (
    account_id uuid NOT NULL,
    space_id uuid NOT NULL,
    marker_kind text NOT NULL,
    other_owner_account_id uuid,
    transfer_id uuid,
    entry_count bigint NOT NULL,
    bytes numeric NOT NULL,
    at timestamptz NOT NULL,
    CONSTRAINT pk_account_quota_ledger_markers
        PRIMARY KEY (account_id, space_id, marker_kind),
    CONSTRAINT fk_account_quota_ledger_markers_ledger
        FOREIGN KEY (account_id)
        REFERENCES app.account_quota_ledgers (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_account_quota_ledger_markers_space
        FOREIGN KEY (space_id)
        REFERENCES app.spaces (space_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_account_quota_ledger_markers_other_owner
        FOREIGN KEY (other_owner_account_id)
        REFERENCES app.accounts (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT ck_account_quota_ledger_markers_ids_not_nil CHECK (
        account_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND space_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND other_owner_account_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND transfer_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
    ),
    CONSTRAINT ck_account_quota_ledger_markers_kind CHECK (
        marker_kind IN (
            'space_release', 'transfer_in', 'transfer_out'
        )
    ),
    CONSTRAINT ck_account_quota_ledger_markers_counts CHECK (
        entry_count >= 0 AND bytes >= 0
    ),
    CONSTRAINT ck_account_quota_ledger_markers_bytes_integer CHECK (
        bytes = trunc(bytes)
        AND bytes < 'Infinity'::numeric
    ),
    CONSTRAINT ck_account_quota_ledger_markers_whole_seconds CHECK (
        EXTRACT(EPOCH FROM at) = FLOOR(EXTRACT(EPOCH FROM at))
    ),
    CONSTRAINT ck_account_quota_ledger_markers_matrix CHECK (
        (
            marker_kind = 'space_release'
            AND other_owner_account_id IS NULL
            AND transfer_id IS NULL
        )
        OR (
            marker_kind IN ('transfer_in', 'transfer_out')
            AND other_owner_account_id IS NOT NULL
            AND other_owner_account_id <> account_id
            AND transfer_id IS NOT NULL
        )
    )
);

-- One transfer identifier marks at most one space per ledger.
CREATE UNIQUE INDEX uq_account_quota_ledger_markers_transfer
    ON app.account_quota_ledger_markers (account_id, transfer_id)
    WHERE transfer_id IS NOT NULL;

-- Space scans across ledgers for transfer and release checks.
CREATE INDEX ix_account_quota_ledger_markers_space
    ON app.account_quota_ledger_markers (space_id, account_id);

-- ---------------------------------------------------------------------
-- State guards. Every guard raises the one generic message via
-- app.guard_fail from slice 0001 (no row values, no DETAIL):
-- callers map it to a generic public code and logs must still
-- redact identifiers and constraint names. Supplied instants
-- are bounded against the database clock at genesis creation
-- and at every recorded operation occurrence instant and
-- write instant (last_operation_at, the server now of the
-- write), each no more than 60 seconds ahead of, or 300
-- seconds behind, the database clock, so a caller cannot
-- future-date or backdate its way past admission windows,
-- the migration start rate, retention or the
-- recorded-operation axes; purge and delete record their
-- occurrence exactly at the write instant, as the domain
-- sets both from the same now; the
-- database clock is the time truth. A transaction that waits
-- longer than that window must fail and retry with a fresh
-- instant; the no-write outcomes (exact retry, NoChange purge)
-- never write, so they are unaffected. Retention and window
-- expiry compare epoch seconds so additions cannot overflow an
-- interval. Admission sums are numeric end to end, exact past
-- the u64 domain, never clamped.
-- Write protocol inside one operation transaction: head first,
-- entries and markers second (see design note for the lock
-- order). A transfer records both heads in ascending account
-- order before any entry moves or marker lands. The guards
-- rely on that order: the head guard checks the previous
-- bundle and the pre-operation entry and marker state, the
-- entry and marker guards then match each write against the
-- head operation recorded just before it. Several operations
-- in one transaction repeat the CAS-plus-bundle pair in effect
-- order; a delete goes last because no operation is admitted
-- after it. Unique indexes are the final arbiter under
-- concurrency; no upsert anywhere, a conflict is a generic
-- rejection and the caller reclassifies in a fresh transaction.
-- ---------------------------------------------------------------------
CREATE FUNCTION app.guard_account_quota_ledgers()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    account_created timestamptz;
    space_owner uuid;
    tracked_total bigint;
    used_total numeric;
    reserved_total numeric;
    held_expired_total numeric;
    provider_reserved_total numeric;
    eligible_entries bigint;
    eligible_markers bigint;
    moving_count bigint;
    moving_bytes numeric;
    other_account uuid;
    other_phase text;
    other_kind text;
    other_operation_id uuid;
    other_space_id uuid;
    other_from_owner uuid;
    other_to_owner uuid;
    other_transfer_id uuid;
    other_occurred timestamptz;
    other_entry_count bigint;
    other_bytes numeric;
BEGIN
    IF TG_OP = 'DELETE' THEN
        PERFORM app.guard_fail();
    ELSIF TG_OP = 'INSERT' THEN
        -- Genesis head only, empty and open at generation 1:
        -- every counter zero, no close or occurrence or
        -- operation axis, creation equal to the last operation
        -- instant and to the account creation instant (one
        -- genesis instant in the account creation bundle), so a
        -- late genesis for an account created outside the clock
        -- window cannot be backdated or freshly dated into
        -- existence; a later backfill slice must replace this
        -- guard explicitly, never bypass it ad hoc.
        IF NEW.generation <> 1
            OR NEW.phase <> 'open'
            OR NEW.closed_at IS NOT NULL
            OR NEW.last_occurred_at IS NOT NULL
            OR NEW.last_operation_at <> NEW.created_at
            OR NEW.last_operation_kind IS NOT NULL
            OR NEW.entries_created <> 0
            OR NEW.entries_purged <> 0
            OR NEW.entries_transferred_in <> 0
            OR NEW.entries_transferred_out <> 0
            OR NEW.markers_purged <> 0
            OR NEW.reserve_writes <> 0
            OR NEW.convert_writes <> 0
            OR NEW.release_writes <> 0
            OR NEW.hold_writes <> 0
            OR NEW.migration_release_writes <> 0
            OR NEW.space_release_writes <> 0
            OR NEW.transfer_writes <> 0
            OR NEW.purge_writes <> 0
            OR NEW.close_writes <> 0
            OR NEW.delete_writes <> 0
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
        -- generation exactly one step, phase and counter deltas
        -- exact per operation kind, instants monotone. Source
        -- operations (every kind except purge and delete) set
        -- the last occurrence to their occurrence; purge and
        -- delete keep it. Close stamps the close instant from
        -- its occurrence and no later write moves it. The
        -- no-write outcomes never reach this update.
        IF NEW.account_id <> OLD.account_id
            OR NEW.max_tracked_entries <> OLD.max_tracked_entries
            OR NEW.terminal_retention_seconds
                <> OLD.terminal_retention_seconds
            OR NEW.created_at <> OLD.created_at
            OR NEW.generation <> OLD.generation + 1
            OR NEW.last_operation_id IS NULL
            OR NEW.last_operation_id = OLD.last_operation_id
            OR NEW.last_operation_at < OLD.last_operation_at
            OR NEW.last_operation_at
                > clock_timestamp() + interval '60 seconds'
            OR NEW.last_operation_at
                < clock_timestamp() - interval '300 seconds'
            OR NEW.last_operation_occurred_at IS NULL
            OR NEW.last_operation_occurred_at
                > clock_timestamp() + interval '60 seconds'
            OR NEW.last_operation_occurred_at
                < clock_timestamp() - interval '300 seconds'
            OR (NEW.last_operation_kind IN ('purge', 'delete')
                AND NEW.last_operation_occurred_at
                    IS DISTINCT FROM NEW.last_operation_at)
            OR (OLD.last_occurred_at IS NOT NULL
                AND NEW.last_operation_occurred_at
                    < OLD.last_occurred_at)
            OR (NEW.last_operation_kind IN (
                    'reserve', 'convert', 'release_item',
                    'hold_migration', 'release_migration',
                    'release_space', 'transfer', 'close'
                )
                AND NEW.last_occurred_at
                    IS DISTINCT FROM
                    NEW.last_operation_occurred_at)
            OR (NEW.last_operation_kind IN ('purge', 'delete')
                AND NEW.last_occurred_at
                    IS DISTINCT FROM OLD.last_occurred_at)
            OR NOT (
                (OLD.phase = 'open' AND NEW.phase = 'open'
                    AND NEW.last_operation_kind IN (
                        'reserve', 'convert', 'release_item',
                        'hold_migration', 'release_migration',
                        'release_space', 'transfer', 'purge'
                    )
                    AND NEW.closed_at IS NULL)
                OR (OLD.phase = 'open' AND NEW.phase = 'closed'
                    AND NEW.last_operation_kind = 'close'
                    AND NEW.closed_at
                        = NEW.last_operation_occurred_at)
                OR (OLD.phase = 'closed' AND NEW.phase = 'closed'
                    AND NEW.last_operation_kind = 'purge'
                    AND NEW.closed_at = OLD.closed_at)
                OR (OLD.phase = 'closed' AND NEW.phase = 'deleted'
                    AND NEW.last_operation_kind = 'delete'
                    AND NEW.closed_at = OLD.closed_at)
            )
            OR NEW.entries_created <> OLD.entries_created
                + (CASE WHEN NEW.last_operation_kind IN (
                        'reserve', 'hold_migration'
                    ) THEN 1 ELSE 0 END)
            OR NEW.entries_purged <> OLD.entries_purged
                + (CASE WHEN NEW.last_operation_kind = 'purge'
                    THEN NEW.last_operation_entries_purged
                    ELSE 0 END)
            OR NEW.entries_transferred_in
                <> OLD.entries_transferred_in
                + (CASE WHEN NEW.last_operation_kind = 'transfer'
                        AND NEW.account_id
                            = NEW.last_operation_to_owner_account_id
                    THEN NEW.last_operation_entry_count
                    ELSE 0 END)
            OR NEW.entries_transferred_out
                <> OLD.entries_transferred_out
                + (CASE WHEN NEW.last_operation_kind = 'transfer'
                        AND NEW.account_id
                            = NEW.last_operation_from_owner_account_id
                    THEN NEW.last_operation_entry_count
                    ELSE 0 END)
            OR NEW.markers_purged <> OLD.markers_purged
                + (CASE WHEN NEW.last_operation_kind = 'purge'
                    THEN NEW.last_operation_markers_purged
                    ELSE 0 END)
            OR NEW.reserve_writes <> OLD.reserve_writes
                + (CASE WHEN NEW.last_operation_kind = 'reserve'
                    THEN 1 ELSE 0 END)
            OR NEW.convert_writes <> OLD.convert_writes
                + (CASE WHEN NEW.last_operation_kind = 'convert'
                    THEN 1 ELSE 0 END)
            OR NEW.release_writes <> OLD.release_writes
                + (CASE WHEN NEW.last_operation_kind
                        = 'release_item'
                    THEN 1 ELSE 0 END)
            OR NEW.hold_writes <> OLD.hold_writes
                + (CASE WHEN NEW.last_operation_kind
                        = 'hold_migration'
                    THEN 1 ELSE 0 END)
            OR NEW.migration_release_writes
                <> OLD.migration_release_writes
                + (CASE WHEN NEW.last_operation_kind
                        = 'release_migration'
                    THEN 1 ELSE 0 END)
            OR NEW.space_release_writes
                <> OLD.space_release_writes
                + (CASE WHEN NEW.last_operation_kind
                        = 'release_space'
                    THEN 1 ELSE 0 END)
            OR NEW.transfer_writes <> OLD.transfer_writes
                + (CASE WHEN NEW.last_operation_kind = 'transfer'
                    THEN 1 ELSE 0 END)
            OR NEW.purge_writes <> OLD.purge_writes
                + (CASE WHEN NEW.last_operation_kind = 'purge'
                    THEN 1 ELSE 0 END)
            OR NEW.close_writes <> OLD.close_writes
                + (CASE WHEN NEW.last_operation_kind = 'close'
                    THEN 1 ELSE 0 END)
            OR NEW.delete_writes <> OLD.delete_writes
                + (CASE WHEN NEW.last_operation_kind = 'delete'
                    THEN 1 ELSE 0 END)
        THEN
            PERFORM app.guard_fail();
        END IF;
        -- Previous-bundle completeness: the operation already
        -- recorded on the head must be fully reflected in the
        -- entries and markers before the next operation is
        -- recorded. The deferred validator only sees the final
        -- recorded operation, so without this check a
        -- multi-operation transaction could record an operation
        -- on the head, skip its entry or marker writes, record
        -- a further operation whose bundle is complete, and
        -- commit with the earlier operation phantom while its
        -- source effects stand. Genesis reflects as emptiness.
        -- Each other kind pins its reflection exactly: the
        -- entry or marker it wrote, in the state it left, with
        -- every fingerprint axis matching; a previous purge
        -- left nothing eligible at its recorded instant; a
        -- previous close left no active entry; a previous
        -- transfer left its marker and the used set of the
        -- space on the side the fingerprint names.
        IF (OLD.last_operation_kind IS NULL
                AND (EXISTS (
                        SELECT 1
                        FROM app.account_quota_ledger_entries
                        WHERE account_id = NEW.account_id
                    )
                    OR EXISTS (
                        SELECT 1
                        FROM app.account_quota_ledger_markers
                        WHERE account_id = NEW.account_id
                    )))
            OR (OLD.last_operation_kind = 'reserve'
                AND NOT EXISTS (
                    SELECT 1
                    FROM app.account_quota_ledger_entries
                    WHERE account_id = NEW.account_id
                        AND entry_kind = 'item'
                        AND entry_id = OLD.last_operation_item_id
                        AND space_id = OLD.last_operation_space_id
                        AND state = 'reserved'
                        AND bytes = OLD.last_operation_bytes
                        AND upload_id = OLD.last_operation_upload_id
                        AND reserve_operation_id
                            = OLD.last_operation_reserve_operation_id
                        AND actor_account_id
                            = OLD.last_operation_actor_account_id
                        AND device_id = OLD.last_operation_device_id
                        AND owner_at_reserve_account_id
                            = OLD.last_operation_owner_at_reserve_account_id
                        AND destination_connection_id
                            = OLD.last_operation_destination_connection_id
                        AND epoch = OLD.last_operation_epoch
                        AND policy_version
                            = OLD.last_operation_policy_version
                        AND bundle_original_bytes IS NOT DISTINCT FROM
                            OLD.last_operation_bundle_original_bytes
                        AND bundle_optimized_bytes
                            IS NOT DISTINCT FROM
                            OLD.last_operation_bundle_optimized_bytes
                        AND bundle_preview_bytes IS NOT DISTINCT FROM
                            OLD.last_operation_bundle_preview_bytes
                        AND provider_reserved
                            = OLD.last_operation_provider_reserved
                        AND reserved_at
                            = OLD.last_operation_occurred_at
                        AND deadline_at
                            = OLD.last_operation_deadline_at
                        AND max_evidence_window_secs
                            = OLD.last_operation_max_evidence_window_secs
                ))
            OR (OLD.last_operation_kind = 'convert'
                AND NOT EXISTS (
                    SELECT 1
                    FROM app.account_quota_ledger_entries
                    WHERE account_id = NEW.account_id
                        AND entry_kind = 'item'
                        AND entry_id = OLD.last_operation_item_id
                        AND space_id = OLD.last_operation_space_id
                        AND state = 'used'
                        AND bytes = OLD.last_operation_bytes
                        AND converted_at
                            = OLD.last_operation_occurred_at
                ))
            OR (OLD.last_operation_kind = 'release_item'
                AND NOT EXISTS (
                    SELECT 1
                    FROM app.account_quota_ledger_entries
                    WHERE account_id = NEW.account_id
                        AND entry_kind = 'item'
                        AND entry_id = OLD.last_operation_item_id
                        AND state = 'released'
                        AND release_cause
                            = OLD.last_operation_release_cause
                        AND bytes = OLD.last_operation_bytes
                        AND released_at
                            = OLD.last_operation_occurred_at
                        AND (OLD.last_operation_release_cause
                                <> 'item_deleted'
                            OR (space_id
                                    = OLD.last_operation_space_id
                                AND actor_account_id
                                    = OLD.last_operation_added_by_account_id))
                ))
            OR (OLD.last_operation_kind = 'hold_migration'
                AND NOT EXISTS (
                    SELECT 1
                    FROM app.account_quota_ledger_entries
                    WHERE account_id = NEW.account_id
                        AND entry_kind = 'migration_copy'
                        AND entry_id
                            = OLD.last_operation_migration_id
                        AND space_id = OLD.last_operation_space_id
                        AND state = 'held'
                        AND bytes = OLD.last_operation_bytes
                        AND from_connection_id
                            = OLD.last_operation_from_connection_id
                        AND to_connection_id
                            = OLD.last_operation_to_connection_id
                        AND held_at
                            = OLD.last_operation_occurred_at
                ))
            OR (OLD.last_operation_kind = 'release_migration'
                AND NOT EXISTS (
                    SELECT 1
                    FROM app.account_quota_ledger_entries
                    WHERE account_id = NEW.account_id
                        AND entry_kind = 'migration_copy'
                        AND entry_id
                            = OLD.last_operation_migration_id
                        AND space_id = OLD.last_operation_space_id
                        AND state = 'released'
                        AND release_cause = 'migration_terminal'
                        AND bytes = OLD.last_operation_bytes
                        AND released_at
                            = OLD.last_operation_occurred_at
                ))
            OR (OLD.last_operation_kind = 'release_space'
                AND (NOT EXISTS (
                        SELECT 1
                        FROM app.account_quota_ledger_markers
                        WHERE account_id = NEW.account_id
                            AND space_id
                                = OLD.last_operation_space_id
                            AND marker_kind = 'space_release'
                            AND entry_count
                                = OLD.last_operation_entry_count
                            AND bytes = OLD.last_operation_bytes
                            AND at = OLD.last_operation_occurred_at
                    )
                    OR EXISTS (
                        SELECT 1
                        FROM app.account_quota_ledger_entries
                        WHERE account_id = NEW.account_id
                            AND space_id
                                = OLD.last_operation_space_id
                            AND entry_kind = 'item'
                            AND state = 'used'
                    )))
            OR (OLD.last_operation_kind = 'transfer'
                AND (NOT EXISTS (
                        SELECT 1
                        FROM app.account_quota_ledger_markers
                        WHERE account_id = NEW.account_id
                            AND space_id
                                = OLD.last_operation_space_id
                            AND marker_kind = CASE
                                WHEN NEW.account_id
                                    = OLD.last_operation_from_owner_account_id
                                THEN 'transfer_out'
                                ELSE 'transfer_in'
                            END
                            AND other_owner_account_id = CASE
                                WHEN NEW.account_id
                                    = OLD.last_operation_from_owner_account_id
                                THEN OLD.last_operation_to_owner_account_id
                                ELSE OLD.last_operation_from_owner_account_id
                            END
                            AND transfer_id
                                = OLD.last_operation_transfer_id
                            AND entry_count
                                = OLD.last_operation_entry_count
                            AND bytes = OLD.last_operation_bytes
                            AND at = OLD.last_operation_occurred_at
                    )
                    OR (NEW.account_id
                            = OLD.last_operation_from_owner_account_id
                        AND EXISTS (
                            SELECT 1
                            FROM app.account_quota_ledger_entries
                            WHERE account_id = NEW.account_id
                                AND space_id
                                    = OLD.last_operation_space_id
                                AND entry_kind = 'item'
                                AND state = 'used'
                        ))
                    OR (NEW.account_id
                            = OLD.last_operation_to_owner_account_id
                        AND (SELECT count(*)
                                FROM app.account_quota_ledger_entries
                                WHERE account_id = NEW.account_id
                                    AND space_id
                                        = OLD.last_operation_space_id
                                    AND entry_kind = 'item'
                                    AND state = 'used')
                            IS DISTINCT FROM
                            OLD.last_operation_entry_count)))
            OR (OLD.last_operation_kind = 'purge'
                AND (EXISTS (
                        SELECT 1
                        FROM app.account_quota_ledger_entries
                        WHERE account_id = NEW.account_id
                            AND state = 'released'
                            AND EXTRACT(EPOCH FROM (
                                    OLD.last_operation_occurred_at
                                    - released_at
                                )) >= OLD.terminal_retention_seconds
                            AND (entry_kind = 'item'
                                OR EXTRACT(EPOCH FROM (
                                        OLD.last_operation_occurred_at
                                        - held_at
                                    )) >= 2592000)
                    )
                    OR EXISTS (
                        SELECT 1
                        FROM app.account_quota_ledger_markers
                        WHERE account_id = NEW.account_id
                            AND EXTRACT(EPOCH FROM (
                                    OLD.last_operation_occurred_at
                                    - at
                                )) >= OLD.terminal_retention_seconds
                    )))
            OR (OLD.last_operation_kind = 'close'
                AND EXISTS (
                    SELECT 1
                    FROM app.account_quota_ledger_entries
                    WHERE account_id = NEW.account_id
                        AND state IN ('reserved', 'used', 'held')
                ))
            OR OLD.last_operation_kind = 'delete'
        THEN
            PERFORM app.guard_fail();
        END IF;
        -- Space fence: the space named by the operation is
        -- share-locked and its current owner must be this
        -- ledger account, or one side of a transfer, so a
        -- concurrent ownership change cannot slip accounting
        -- into the wrong ledger. The caller takes the same
        -- share lock before the head lock in protocol order;
        -- this guard rechecks under it.
        IF NEW.last_operation_space_id IS NOT NULL THEN
            SELECT owner_account_id INTO space_owner
                FROM app.spaces
                WHERE space_id = NEW.last_operation_space_id
                FOR SHARE;
            IF space_owner IS NULL
                OR (NEW.last_operation_kind = 'transfer'
                    AND space_owner NOT IN (
                        NEW.last_operation_from_owner_account_id,
                        NEW.last_operation_to_owner_account_id
                    ))
                OR (NEW.last_operation_kind <> 'transfer'
                    AND space_owner <> NEW.account_id)
            THEN
                PERFORM app.guard_fail();
            END IF;
        END IF;
        -- Pre-operation state for the operation being recorded,
        -- read before any entry or marker write of this bundle
        -- while the head row lock serialises writers of this
        -- account. Admission and the tracked-entry ceiling are
        -- checked at record time, not only in the deferred
        -- validator: otherwise one transaction could reserve
        -- past the limit, issue the source effects, release
        -- back under it, and commit with the over-limit reserve
        -- standing.
        IF NEW.last_operation_kind IN ('reserve', 'hold_migration')
        THEN
            SELECT
                (SELECT count(*)
                    FROM app.account_quota_ledger_entries
                    WHERE account_id = NEW.account_id)
                + (SELECT count(*)
                    FROM app.account_quota_ledger_markers
                    WHERE account_id = NEW.account_id),
                COALESCE(sum(bytes) FILTER (
                    WHERE entry_kind = 'item' AND state = 'used'
                ), 0),
                COALESCE(sum(bytes) FILTER (
                    WHERE entry_kind = 'item'
                        AND state = 'reserved'
                ), 0),
                COALESCE(sum(bytes) FILTER (
                    WHERE entry_kind = 'migration_copy'
                        AND state = 'held'
                        AND EXTRACT(EPOCH FROM (
                                NEW.last_operation_at - held_at
                            )) >= 604800
                ), 0)
                INTO tracked_total, used_total, reserved_total,
                     held_expired_total
                FROM app.account_quota_ledger_entries
                WHERE account_id = NEW.account_id;
            IF tracked_total >= OLD.max_tracked_entries THEN
                PERFORM app.guard_fail();
            END IF;
        END IF;
        IF NEW.last_operation_kind = 'reserve' THEN
            SELECT COALESCE(sum(bytes), 0)
                INTO provider_reserved_total
                FROM app.account_quota_ledger_entries
                WHERE account_id = NEW.account_id
                    AND entry_kind = 'item'
                    AND state = 'reserved'
                    AND provider_reserved
                    AND destination_connection_id
                        = NEW.last_operation_destination_connection_id;
            IF EXISTS (
                    SELECT 1
                    FROM app.account_quota_ledger_entries
                    WHERE account_id = NEW.account_id
                        AND (entry_id = NEW.last_operation_item_id
                            OR upload_id
                                = NEW.last_operation_upload_id
                            OR reserve_operation_id
                                = NEW.last_operation_reserve_operation_id)
                )
                OR EXISTS (
                    SELECT 1
                    FROM app.account_quota_ledger_markers
                    WHERE account_id = NEW.account_id
                        AND space_id = NEW.last_operation_space_id
                        AND marker_kind IN (
                            'space_release', 'transfer_out'
                        )
                )
                OR used_total + reserved_total + held_expired_total
                    + NEW.last_operation_bytes
                    > NEW.last_operation_limit_bytes
                OR (NEW.last_operation_provider_available_bytes
                        IS NOT NULL
                    AND provider_reserved_total
                        + NEW.last_operation_bytes
                        > NEW.last_operation_provider_available_bytes)
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSIF NEW.last_operation_kind = 'hold_migration' THEN
            IF EXISTS (
                    SELECT 1
                    FROM app.account_quota_ledger_entries
                    WHERE account_id = NEW.account_id
                        AND (entry_id
                                = NEW.last_operation_migration_id
                            OR (entry_kind = 'migration_copy'
                                AND state = 'held'
                                AND space_id
                                    = NEW.last_operation_space_id))
                )
                OR EXISTS (
                    SELECT 1
                    FROM app.account_quota_ledger_markers
                    WHERE account_id = NEW.account_id
                        AND space_id = NEW.last_operation_space_id
                        AND marker_kind IN (
                            'space_release', 'transfer_out'
                        )
                )
                OR (SELECT count(*)
                        FROM app.account_quota_ledger_entries
                        WHERE account_id = NEW.account_id
                            AND entry_kind = 'migration_copy'
                            AND held_at
                                > NEW.last_operation_occurred_at
                                    - interval '2592000 seconds'
                            AND held_at
                                <= NEW.last_operation_occurred_at)
                    >= 3
                OR used_total + reserved_total + held_expired_total
                    > NEW.last_operation_limit_bytes
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSIF NEW.last_operation_kind = 'convert' THEN
            IF NEW.last_operation_owner_account_id
                    <> NEW.account_id
                OR NOT EXISTS (
                    SELECT 1
                    FROM app.account_quota_ledger_entries
                    WHERE account_id = NEW.account_id
                        AND entry_kind = 'item'
                        AND entry_id = NEW.last_operation_item_id
                        AND space_id = NEW.last_operation_space_id
                        AND state = 'reserved'
                        AND bytes = NEW.last_operation_bytes
                )
                OR EXISTS (
                    SELECT 1
                    FROM app.account_quota_ledger_markers
                    WHERE account_id = NEW.account_id
                        AND space_id = NEW.last_operation_space_id
                        AND marker_kind IN (
                            'space_release', 'transfer_out'
                        )
                )
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSIF NEW.last_operation_kind = 'release_item' THEN
            -- The upload-closed fingerprint carries no space
            -- axis, so its fence locks the entry space row.
            SELECT owner_account_id INTO space_owner
                FROM app.spaces
                WHERE space_id = (
                    SELECT space_id
                    FROM app.account_quota_ledger_entries
                    WHERE account_id = NEW.account_id
                        AND entry_id = NEW.last_operation_item_id
                )
                FOR SHARE;
            IF space_owner IS DISTINCT FROM NEW.account_id
                OR NEW.last_operation_owner_account_id
                    <> NEW.account_id
                OR NOT EXISTS (
                    SELECT 1
                    FROM app.account_quota_ledger_entries
                    WHERE account_id = NEW.account_id
                        AND entry_kind = 'item'
                        AND entry_id = NEW.last_operation_item_id
                        AND bytes = NEW.last_operation_bytes
                        AND (
                            (NEW.last_operation_release_cause
                                    = 'upload_closed'
                                AND state = 'reserved')
                            OR (NEW.last_operation_release_cause
                                    = 'item_deleted'
                                AND state = 'used'
                                AND space_id
                                    = NEW.last_operation_space_id
                                AND actor_account_id
                                    = NEW.last_operation_added_by_account_id)
                        )
                )
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSIF NEW.last_operation_kind = 'release_migration' THEN
            IF NEW.last_operation_owner_account_id
                    <> NEW.account_id
                OR NOT EXISTS (
                    SELECT 1
                    FROM app.account_quota_ledger_entries
                    WHERE account_id = NEW.account_id
                        AND entry_kind = 'migration_copy'
                        AND entry_id
                            = NEW.last_operation_migration_id
                        AND space_id = NEW.last_operation_space_id
                        AND state = 'held'
                        AND bytes = NEW.last_operation_bytes
                )
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSIF NEW.last_operation_kind = 'release_space' THEN
            SELECT count(*), COALESCE(sum(bytes), 0)
                INTO moving_count, moving_bytes
                FROM app.account_quota_ledger_entries
                WHERE account_id = NEW.account_id
                    AND space_id = NEW.last_operation_space_id
                    AND entry_kind = 'item'
                    AND state = 'used';
            IF NEW.last_operation_owner_account_id
                    <> NEW.account_id
                OR moving_count
                    IS DISTINCT FROM NEW.last_operation_entry_count
                OR moving_bytes
                    IS DISTINCT FROM NEW.last_operation_bytes
                OR EXISTS (
                    SELECT 1
                    FROM app.account_quota_ledger_markers
                    WHERE account_id = NEW.account_id
                        AND space_id = NEW.last_operation_space_id
                        AND marker_kind IN (
                            'space_release', 'transfer_out'
                        )
                )
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSIF NEW.last_operation_kind = 'transfer' THEN
            -- Two-head transfer: the other ledger is locked and
            -- the lower account records first, so concurrent
            -- transfers between the same pair serialise in one
            -- order. Entries have not moved yet at either head
            -- record, so both records check the same
            -- pre-operation state: the source used set of the
            -- space is the moving set, the source carries no
            -- space-release or transfer-out marker of the space
            -- (a released or already transferred space cannot be
            -- transferred again), no reserved or held entry
            -- of the space blocks it, the destination tracks
            -- nothing of the space and no moving key collides
            -- there in the unified item, upload and reserve
            -- operation key space, and the transfer identifier
            -- is unused on both ledgers.
            other_account := CASE
                WHEN NEW.account_id
                    = NEW.last_operation_from_owner_account_id
                THEN NEW.last_operation_to_owner_account_id
                ELSE NEW.last_operation_from_owner_account_id
            END;
            SELECT phase, last_operation_kind, last_operation_id,
                   last_operation_space_id,
                   last_operation_from_owner_account_id,
                   last_operation_to_owner_account_id,
                   last_operation_transfer_id,
                   last_operation_occurred_at,
                   last_operation_entry_count, last_operation_bytes
                INTO other_phase, other_kind, other_operation_id,
                     other_space_id, other_from_owner,
                     other_to_owner, other_transfer_id,
                     other_occurred, other_entry_count, other_bytes
                FROM app.account_quota_ledgers
                WHERE account_id = other_account
                FOR UPDATE;
            SELECT count(*), COALESCE(sum(bytes), 0)
                INTO moving_count, moving_bytes
                FROM app.account_quota_ledger_entries
                WHERE account_id
                        = NEW.last_operation_from_owner_account_id
                    AND space_id = NEW.last_operation_space_id
                    AND entry_kind = 'item'
                    AND state = 'used';
            IF other_phase IS DISTINCT FROM 'open'
                OR (NEW.account_id < other_account
                    AND other_kind = 'transfer'
                    AND other_operation_id
                        = NEW.last_operation_id)
                OR (NEW.account_id > other_account
                    AND (other_kind IS DISTINCT FROM 'transfer'
                        OR other_operation_id
                            IS DISTINCT FROM NEW.last_operation_id
                        OR other_space_id
                            IS DISTINCT FROM
                            NEW.last_operation_space_id
                        OR other_from_owner IS DISTINCT FROM
                            NEW.last_operation_from_owner_account_id
                        OR other_to_owner IS DISTINCT FROM
                            NEW.last_operation_to_owner_account_id
                        OR other_transfer_id IS DISTINCT FROM
                            NEW.last_operation_transfer_id
                        OR other_occurred IS DISTINCT FROM
                            NEW.last_operation_occurred_at
                        OR other_entry_count IS DISTINCT FROM
                            NEW.last_operation_entry_count
                        OR other_bytes IS DISTINCT FROM
                            NEW.last_operation_bytes))
                OR moving_count
                    IS DISTINCT FROM NEW.last_operation_entry_count
                OR moving_bytes
                    IS DISTINCT FROM NEW.last_operation_bytes
                OR EXISTS (
                    SELECT 1
                    FROM app.account_quota_ledger_markers
                    WHERE account_id
                            = NEW.last_operation_from_owner_account_id
                        AND space_id = NEW.last_operation_space_id
                        AND marker_kind IN (
                            'space_release', 'transfer_out'
                        )
                )
                OR EXISTS (
                    SELECT 1
                    FROM app.account_quota_ledger_entries
                    WHERE account_id
                            = NEW.last_operation_from_owner_account_id
                        AND space_id = NEW.last_operation_space_id
                        AND ((entry_kind = 'item'
                                AND state = 'reserved')
                            OR (entry_kind = 'migration_copy'
                                AND state = 'held'))
                )
                OR EXISTS (
                    SELECT 1
                    FROM app.account_quota_ledger_entries
                    WHERE account_id
                            = NEW.last_operation_to_owner_account_id
                        AND space_id = NEW.last_operation_space_id
                )
                OR EXISTS (
                    SELECT 1
                    FROM app.account_quota_ledger_markers
                    WHERE account_id
                            = NEW.last_operation_to_owner_account_id
                        AND space_id = NEW.last_operation_space_id
                )
                OR EXISTS (
                    SELECT 1
                    FROM app.account_quota_ledger_entries AS moving
                    JOIN app.account_quota_ledger_entries AS held
                        ON held.account_id
                            = NEW.last_operation_to_owner_account_id
                        AND (held.entry_id IN (
                                moving.entry_id, moving.upload_id,
                                moving.reserve_operation_id
                            )
                            OR held.upload_id IN (
                                moving.entry_id, moving.upload_id,
                                moving.reserve_operation_id
                            )
                            OR held.reserve_operation_id IN (
                                moving.entry_id, moving.upload_id,
                                moving.reserve_operation_id
                            ))
                    WHERE moving.account_id
                            = NEW.last_operation_from_owner_account_id
                        AND moving.space_id
                            = NEW.last_operation_space_id
                        AND moving.entry_kind = 'item'
                        AND moving.state = 'used'
                )
                OR EXISTS (
                    SELECT 1
                    FROM app.account_quota_ledger_markers
                    WHERE account_id IN (
                            NEW.last_operation_from_owner_account_id,
                            NEW.last_operation_to_owner_account_id
                        )
                        AND transfer_id
                            = NEW.last_operation_transfer_id
                )
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSIF NEW.last_operation_kind = 'purge' THEN
            -- Exactly the eligible set: released entries past
            -- retention at the recorded instant, migration
            -- copies also past the 2592000 second start-history
            -- floor from held_at so purge cannot erase the rate
            -- window, and markers past retention. None eligible
            -- is the no-write NoChange outcome and never reaches
            -- this update.
            SELECT count(*) INTO eligible_entries
                FROM app.account_quota_ledger_entries
                WHERE account_id = NEW.account_id
                    AND state = 'released'
                    AND EXTRACT(EPOCH FROM (
                            NEW.last_operation_occurred_at
                            - released_at
                        )) >= NEW.terminal_retention_seconds
                    AND (entry_kind = 'item'
                        OR EXTRACT(EPOCH FROM (
                                NEW.last_operation_occurred_at
                                - held_at
                            )) >= 2592000);
            SELECT count(*) INTO eligible_markers
                FROM app.account_quota_ledger_markers
                WHERE account_id = NEW.account_id
                    AND EXTRACT(EPOCH FROM (
                            NEW.last_operation_occurred_at - at
                        )) >= NEW.terminal_retention_seconds;
            IF eligible_entries
                    IS DISTINCT FROM
                    NEW.last_operation_entries_purged
                OR eligible_markers
                    IS DISTINCT FROM
                    NEW.last_operation_markers_purged
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSIF NEW.last_operation_kind = 'close' THEN
            IF EXISTS (
                SELECT 1
                FROM app.account_quota_ledger_entries
                WHERE account_id = NEW.account_id
                    AND state IN ('reserved', 'used', 'held')
            ) THEN
                PERFORM app.guard_fail();
            END IF;
        ELSIF NEW.last_operation_kind = 'delete' THEN
            IF EXISTS (
                    SELECT 1
                    FROM app.account_quota_ledger_entries
                    WHERE account_id = NEW.account_id
                )
                OR EXISTS (
                    SELECT 1
                    FROM app.account_quota_ledger_markers
                    WHERE account_id = NEW.account_id
                )
            THEN
                PERFORM app.guard_fail();
            END IF;
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_account_quota_ledgers_guard
    BEFORE INSERT OR UPDATE OR DELETE
    ON app.account_quota_ledgers
    FOR EACH ROW
    EXECUTE FUNCTION app.guard_account_quota_ledgers();

CREATE FUNCTION app.guard_account_quota_ledger_entries()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    head_retention bigint;
    head_kind text;
    head_operation_id uuid;
    head_occurred timestamptz;
    head_space_id uuid;
    head_item_id uuid;
    head_migration_id uuid;
    head_owner uuid;
    head_added_by uuid;
    head_cause text;
    head_bytes numeric;
    head_from_owner uuid;
    head_to_owner uuid;
    head_transfer_id uuid;
    head_from_connection uuid;
    head_to_connection uuid;
    head_upload_id uuid;
    head_reserve_operation_id uuid;
    head_actor uuid;
    head_device uuid;
    head_owner_at_reserve uuid;
    head_destination uuid;
    head_epoch bigint;
    head_policy_version bigint;
    head_bundle_original numeric;
    head_bundle_optimized numeric;
    head_bundle_preview numeric;
    head_provider_reserved boolean;
    head_deadline timestamptz;
    head_max_evidence bigint;
    dest_kind text;
    dest_operation_id uuid;
    dest_space_id uuid;
    dest_from_owner uuid;
    dest_to_owner uuid;
    dest_transfer_id uuid;
    result_row app.account_quota_ledger_entries%ROWTYPE;
BEGIN
    IF TG_OP = 'DELETE' THEN
        -- The only lawful deletion: a released entry of the
        -- eligible set under a purge recorded on the head just
        -- before it in protocol order, past retention at the
        -- recorded instant and, for a migration copy, past the
        -- start-history floor from held_at. Entries inside
        -- retention stay, and no other operation deletes.
        SELECT terminal_retention_seconds, last_operation_kind,
               last_operation_occurred_at
            INTO head_retention, head_kind, head_occurred
            FROM app.account_quota_ledgers
            WHERE account_id = OLD.account_id FOR UPDATE;
        IF head_kind IS DISTINCT FROM 'purge'
            OR OLD.state <> 'released'
            OR EXTRACT(EPOCH FROM (head_occurred - OLD.released_at))
                < head_retention
            OR (OLD.entry_kind = 'migration_copy'
                AND EXTRACT(EPOCH FROM (head_occurred - OLD.held_at))
                    < 2592000)
        THEN
            PERFORM app.guard_fail();
        END IF;
        result_row := OLD;
    ELSE
    -- Lock the head first (protocol order) so concurrent
    -- bundles for one account serialise on the head row before
    -- either matches axes. A transfer locks both heads in
    -- ascending account order.
    IF TG_OP = 'UPDATE' AND NEW.account_id <> OLD.account_id THEN
        PERFORM 1 FROM app.account_quota_ledgers
            WHERE account_id IN (OLD.account_id, NEW.account_id)
            ORDER BY account_id
            FOR UPDATE;
    END IF;
    SELECT last_operation_kind, last_operation_id,
           last_operation_occurred_at, last_operation_space_id,
           last_operation_item_id, last_operation_migration_id,
           last_operation_owner_account_id,
           last_operation_added_by_account_id,
           last_operation_release_cause, last_operation_bytes,
           last_operation_from_owner_account_id,
           last_operation_to_owner_account_id,
           last_operation_transfer_id,
           last_operation_from_connection_id,
           last_operation_to_connection_id,
           last_operation_upload_id,
           last_operation_reserve_operation_id,
           last_operation_actor_account_id,
           last_operation_device_id,
           last_operation_owner_at_reserve_account_id,
           last_operation_destination_connection_id,
           last_operation_epoch, last_operation_policy_version,
           last_operation_bundle_original_bytes,
           last_operation_bundle_optimized_bytes,
           last_operation_bundle_preview_bytes,
           last_operation_provider_reserved,
           last_operation_deadline_at,
           last_operation_max_evidence_window_secs
        INTO head_kind, head_operation_id, head_occurred,
             head_space_id, head_item_id, head_migration_id,
             head_owner, head_added_by, head_cause, head_bytes,
             head_from_owner, head_to_owner, head_transfer_id,
             head_from_connection, head_to_connection,
             head_upload_id, head_reserve_operation_id,
             head_actor, head_device, head_owner_at_reserve,
             head_destination, head_epoch, head_policy_version,
             head_bundle_original, head_bundle_optimized,
             head_bundle_preview, head_provider_reserved,
             head_deadline, head_max_evidence
        FROM app.account_quota_ledgers
        WHERE account_id = CASE WHEN TG_OP = 'INSERT'
            THEN NEW.account_id ELSE OLD.account_id END
        FOR UPDATE;
    IF TG_OP = 'INSERT' THEN
        -- Insert only as the entry a recorded reserve or hold
        -- wrote, every axis exact against the fingerprint.
        IF NOT (
            (head_kind = 'reserve'
                AND NEW.entry_kind = 'item'
                AND NEW.entry_id = head_item_id
                AND NEW.space_id = head_space_id
                AND NEW.state = 'reserved'
                AND NEW.release_cause IS NULL
                AND NEW.bytes = head_bytes
                AND NEW.converted_at IS NULL
                AND NEW.released_at IS NULL
                AND NEW.upload_id = head_upload_id
                AND NEW.reserve_operation_id
                    = head_reserve_operation_id
                AND NEW.actor_account_id = head_actor
                AND NEW.device_id = head_device
                AND NEW.owner_at_reserve_account_id
                    = head_owner_at_reserve
                AND NEW.destination_connection_id = head_destination
                AND NEW.epoch = head_epoch
                AND NEW.policy_version = head_policy_version
                AND NEW.bundle_original_bytes
                    IS NOT DISTINCT FROM head_bundle_original
                AND NEW.bundle_optimized_bytes
                    IS NOT DISTINCT FROM head_bundle_optimized
                AND NEW.bundle_preview_bytes
                    IS NOT DISTINCT FROM head_bundle_preview
                AND NEW.provider_reserved = head_provider_reserved
                AND NEW.reserved_at = head_occurred
                AND NEW.deadline_at = head_deadline
                AND NEW.max_evidence_window_secs = head_max_evidence)
            OR (head_kind = 'hold_migration'
                AND NEW.entry_kind = 'migration_copy'
                AND NEW.entry_id = head_migration_id
                AND NEW.space_id = head_space_id
                AND NEW.state = 'held'
                AND NEW.release_cause IS NULL
                AND NEW.bytes = head_bytes
                AND NEW.converted_at IS NULL
                AND NEW.released_at IS NULL
                AND NEW.from_connection_id = head_from_connection
                AND NEW.to_connection_id = head_to_connection
                AND NEW.held_at = head_occurred)
        ) THEN
            PERFORM app.guard_fail();
        END IF;
        result_row := NEW;
    ELSIF NEW.account_id <> OLD.account_id THEN
    -- Update only as the account step of a transfer: every
    -- other axis is immutable, compared as one tuple so no
    -- axis can drift under a lawful-looking transition.
        SELECT last_operation_kind, last_operation_id,
               last_operation_space_id,
               last_operation_from_owner_account_id,
               last_operation_to_owner_account_id,
               last_operation_transfer_id
            INTO dest_kind, dest_operation_id, dest_space_id,
                 dest_from_owner, dest_to_owner, dest_transfer_id
            FROM app.account_quota_ledgers
            WHERE account_id = NEW.account_id;
        IF head_kind IS DISTINCT FROM 'transfer'
            OR dest_kind IS DISTINCT FROM 'transfer'
            OR dest_operation_id IS DISTINCT FROM head_operation_id
            OR head_from_owner IS DISTINCT FROM OLD.account_id
            OR head_to_owner IS DISTINCT FROM NEW.account_id
            OR dest_from_owner IS DISTINCT FROM OLD.account_id
            OR dest_to_owner IS DISTINCT FROM NEW.account_id
            OR dest_space_id IS DISTINCT FROM OLD.space_id
            OR head_space_id IS DISTINCT FROM OLD.space_id
            OR dest_transfer_id IS DISTINCT FROM head_transfer_id
            OR OLD.entry_kind <> 'item'
            OR OLD.state <> 'used'
            OR (NEW.entry_kind, NEW.entry_id, NEW.space_id,
                NEW.state, NEW.release_cause, NEW.bytes,
                NEW.converted_at, NEW.released_at, NEW.upload_id,
                NEW.reserve_operation_id, NEW.actor_account_id,
                NEW.device_id, NEW.owner_at_reserve_account_id,
                NEW.destination_connection_id, NEW.epoch,
                NEW.policy_version, NEW.bundle_original_bytes,
                NEW.bundle_optimized_bytes,
                NEW.bundle_preview_bytes, NEW.provider_reserved,
                NEW.reserved_at, NEW.deadline_at,
                NEW.max_evidence_window_secs,
                NEW.from_connection_id, NEW.to_connection_id,
                NEW.held_at)
                IS DISTINCT FROM
               (OLD.entry_kind, OLD.entry_id, OLD.space_id,
                OLD.state, OLD.release_cause, OLD.bytes,
                OLD.converted_at, OLD.released_at, OLD.upload_id,
                OLD.reserve_operation_id, OLD.actor_account_id,
                OLD.device_id, OLD.owner_at_reserve_account_id,
                OLD.destination_connection_id, OLD.epoch,
                OLD.policy_version, OLD.bundle_original_bytes,
                OLD.bundle_optimized_bytes,
                OLD.bundle_preview_bytes, OLD.provider_reserved,
                OLD.reserved_at, OLD.deadline_at,
                OLD.max_evidence_window_secs,
                OLD.from_connection_id, OLD.to_connection_id,
                OLD.held_at)
        THEN
            PERFORM app.guard_fail();
        END IF;
        result_row := NEW;
    ELSE
    IF (NEW.entry_kind, NEW.entry_id, NEW.space_id, NEW.bytes,
        NEW.upload_id, NEW.reserve_operation_id,
        NEW.actor_account_id, NEW.device_id,
        NEW.owner_at_reserve_account_id,
        NEW.destination_connection_id, NEW.epoch,
        NEW.policy_version, NEW.bundle_original_bytes,
        NEW.bundle_optimized_bytes, NEW.bundle_preview_bytes,
        NEW.provider_reserved, NEW.reserved_at, NEW.deadline_at,
        NEW.max_evidence_window_secs, NEW.from_connection_id,
        NEW.to_connection_id, NEW.held_at)
        IS DISTINCT FROM
       (OLD.entry_kind, OLD.entry_id, OLD.space_id, OLD.bytes,
        OLD.upload_id, OLD.reserve_operation_id,
        OLD.actor_account_id, OLD.device_id,
        OLD.owner_at_reserve_account_id,
        OLD.destination_connection_id, OLD.epoch,
        OLD.policy_version, OLD.bundle_original_bytes,
        OLD.bundle_optimized_bytes, OLD.bundle_preview_bytes,
        OLD.provider_reserved, OLD.reserved_at, OLD.deadline_at,
        OLD.max_evidence_window_secs, OLD.from_connection_id,
        OLD.to_connection_id, OLD.held_at)
        OR NOT (
            (head_kind = 'convert'
                AND OLD.entry_kind = 'item'
                AND OLD.entry_id = head_item_id
                AND OLD.space_id = head_space_id
                AND OLD.bytes = head_bytes
                AND head_owner = OLD.account_id
                AND OLD.state = 'reserved'
                AND NEW.state = 'used'
                AND NEW.release_cause IS NULL
                AND NEW.converted_at = head_occurred
                AND NEW.released_at IS NULL)
            OR (head_kind = 'release_item'
                AND OLD.entry_kind = 'item'
                AND OLD.entry_id = head_item_id
                AND OLD.bytes = head_bytes
                AND head_owner = OLD.account_id
                AND NEW.state = 'released'
                AND NEW.release_cause = head_cause
                AND NEW.released_at = head_occurred
                AND ((head_cause = 'upload_closed'
                        AND OLD.state = 'reserved'
                        AND NEW.converted_at IS NULL)
                    OR (head_cause = 'item_deleted'
                        AND OLD.state = 'used'
                        AND OLD.space_id = head_space_id
                        AND OLD.actor_account_id = head_added_by
                        AND NEW.converted_at = OLD.converted_at)))
            OR (head_kind = 'release_migration'
                AND OLD.entry_kind = 'migration_copy'
                AND OLD.entry_id = head_migration_id
                AND OLD.space_id = head_space_id
                AND OLD.bytes = head_bytes
                AND head_owner = OLD.account_id
                AND OLD.state = 'held'
                AND NEW.state = 'released'
                AND NEW.release_cause = 'migration_terminal'
                AND NEW.converted_at IS NULL
                AND NEW.released_at = head_occurred)
            OR (head_kind = 'release_space'
                AND OLD.entry_kind = 'item'
                AND OLD.space_id = head_space_id
                AND head_owner = OLD.account_id
                AND OLD.state = 'used'
                AND NEW.state = 'released'
                AND NEW.release_cause = 'space_deleted'
                AND NEW.converted_at = OLD.converted_at
                AND NEW.released_at = head_occurred)
        )
    THEN
        PERFORM app.guard_fail();
    END IF;
    result_row := NEW;
    END IF;
    END IF;
    RETURN result_row;
END;
$$;

CREATE TRIGGER trg_account_quota_ledger_entries_guard
    BEFORE INSERT OR UPDATE OR DELETE
    ON app.account_quota_ledger_entries
    FOR EACH ROW
    EXECUTE FUNCTION app.guard_account_quota_ledger_entries();

CREATE FUNCTION app.guard_account_quota_ledger_markers()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    head_retention bigint;
    head_kind text;
    head_operation_id uuid;
    head_occurred timestamptz;
    head_space_id uuid;
    head_owner uuid;
    head_bytes numeric;
    head_entry_count bigint;
    head_from_owner uuid;
    head_to_owner uuid;
    head_transfer_id uuid;
    other_kind text;
    other_operation_id uuid;
    other_space_id uuid;
    other_from_owner uuid;
    other_to_owner uuid;
    other_transfer_id uuid;
    other_occurred timestamptz;
    other_entry_count bigint;
    other_bytes numeric;
    result_row app.account_quota_ledger_markers%ROWTYPE;
BEGIN
    IF TG_OP = 'DELETE' THEN
        -- The only lawful deletion: a marker past retention
        -- under a purge recorded on the head just before it.
        SELECT terminal_retention_seconds, last_operation_kind,
               last_operation_occurred_at
            INTO head_retention, head_kind, head_occurred
            FROM app.account_quota_ledgers
            WHERE account_id = OLD.account_id FOR UPDATE;
        IF head_kind IS DISTINCT FROM 'purge'
            OR EXTRACT(EPOCH FROM (head_occurred - OLD.at))
                < head_retention
        THEN
            PERFORM app.guard_fail();
        END IF;
        result_row := OLD;
    ELSIF TG_OP = 'UPDATE' THEN
        -- Markers are immutable: no axis of a recorded release
        -- or transfer ever changes, in any phase.
        PERFORM app.guard_fail();
    ELSE
    IF NEW.marker_kind IN ('transfer_in', 'transfer_out') THEN
        PERFORM 1 FROM app.account_quota_ledgers
            WHERE account_id IN (
                NEW.account_id, NEW.other_owner_account_id
            )
            ORDER BY account_id
            FOR UPDATE;
    END IF;
    SELECT last_operation_kind, last_operation_id,
           last_operation_occurred_at, last_operation_space_id,
           last_operation_owner_account_id, last_operation_bytes,
           last_operation_entry_count,
           last_operation_from_owner_account_id,
           last_operation_to_owner_account_id,
           last_operation_transfer_id
        INTO head_kind, head_operation_id, head_occurred,
             head_space_id, head_owner, head_bytes,
             head_entry_count, head_from_owner, head_to_owner,
             head_transfer_id
        FROM app.account_quota_ledgers
        WHERE account_id = NEW.account_id FOR UPDATE;
    IF NEW.marker_kind IN ('transfer_in', 'transfer_out') THEN
        SELECT last_operation_kind, last_operation_id,
               last_operation_space_id,
               last_operation_from_owner_account_id,
               last_operation_to_owner_account_id,
               last_operation_transfer_id,
               last_operation_occurred_at,
               last_operation_entry_count, last_operation_bytes
            INTO other_kind, other_operation_id, other_space_id,
                 other_from_owner, other_to_owner,
                 other_transfer_id, other_occurred,
                 other_entry_count, other_bytes
            FROM app.account_quota_ledgers
            WHERE account_id = NEW.other_owner_account_id;
    END IF;
    -- Insert only as the marker a recorded release-space or
    -- two-head transfer wrote, every axis exact. A transfer
    -- marker needs the same transfer recorded on both heads.
    IF NOT (
        (head_kind = 'release_space'
            AND NEW.marker_kind = 'space_release'
            AND NEW.space_id = head_space_id
            AND head_owner = NEW.account_id
            AND NEW.other_owner_account_id IS NULL
            AND NEW.transfer_id IS NULL
            AND NEW.entry_count = head_entry_count
            AND NEW.bytes = head_bytes
            AND NEW.at = head_occurred)
        OR (head_kind = 'transfer'
            AND other_kind = 'transfer'
            AND other_operation_id = head_operation_id
            AND NEW.space_id = head_space_id
            AND other_space_id = head_space_id
            AND NEW.transfer_id = head_transfer_id
            AND other_transfer_id = head_transfer_id
            AND NEW.entry_count = head_entry_count
            AND other_entry_count = head_entry_count
            AND NEW.bytes = head_bytes
            AND other_bytes = head_bytes
            AND NEW.at = head_occurred
            AND other_occurred = head_occurred
            AND ((NEW.marker_kind = 'transfer_out'
                    AND NEW.account_id = head_from_owner
                    AND NEW.other_owner_account_id = head_to_owner
                    AND other_from_owner = head_from_owner
                    AND other_to_owner = head_to_owner)
                OR (NEW.marker_kind = 'transfer_in'
                    AND NEW.account_id = head_to_owner
                    AND NEW.other_owner_account_id = head_from_owner
                    AND other_from_owner = head_from_owner
                    AND other_to_owner = head_to_owner)))
    ) THEN
        PERFORM app.guard_fail();
    END IF;
    result_row := NEW;
    END IF;
    RETURN result_row;
END;
$$;

CREATE TRIGGER trg_account_quota_ledger_markers_guard
    BEFORE INSERT OR UPDATE OR DELETE
    ON app.account_quota_ledger_markers
    FOR EACH ROW
    EXECUTE FUNCTION app.guard_account_quota_ledger_markers();

-- ---------------------------------------------------------------------
-- Deferred commit validator. The immediate guards match each
-- write against the operation recorded just before it; this
-- validator rechecks the whole ledger at commit: the counter
-- equations of the domain record, phase against active and
-- tracked sets, the reflection of the final recorded
-- operation, marker count and byte feasibility, and the
-- migration start-rate window over tracked history. It
-- deliberately does not recheck admission or the tracked
-- ceiling at commit: totals past the limit are a lawful state
-- (downgrade, transfer in, exemption expiry) and the ceiling
-- blocks only a new reserve or hold, both checked instantly
-- at record time so an over-limit bundle cannot commit and
-- unwind inside one transaction.
-- ---------------------------------------------------------------------
CREATE FUNCTION app.validate_account_quota_ledger()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    account_key uuid;
    h record;
    entry_total bigint;
    marker_total bigint;
    active_total bigint;
    transfer_in_marker_entries numeric;
    transfer_out_marker_entries numeric;
BEGIN
    IF TG_OP = 'DELETE' THEN
        account_key := OLD.account_id;
    ELSE
        account_key := NEW.account_id;
    END IF;
    SELECT * INTO h FROM app.account_quota_ledgers
        WHERE account_id = account_key;
    SELECT count(*),
           count(*) FILTER (
               WHERE state IN ('reserved', 'used', 'held')
           )
        INTO entry_total, active_total
        FROM app.account_quota_ledger_entries
        WHERE account_id = account_key;
    SELECT count(*) INTO marker_total
        FROM app.account_quota_ledger_markers
        WHERE account_id = account_key;
    SELECT COALESCE(sum(entry_count), 0)
        INTO transfer_in_marker_entries
        FROM app.account_quota_ledger_markers
        WHERE account_id = account_key
            AND marker_kind = 'transfer_in';
    SELECT COALESCE(sum(entry_count), 0)
        INTO transfer_out_marker_entries
        FROM app.account_quota_ledger_markers
        WHERE account_id = account_key
            AND marker_kind = 'transfer_out';
    IF h.account_id IS NULL
        OR h.generation <> 1 + h.reserve_writes + h.convert_writes
            + h.release_writes + h.hold_writes
            + h.migration_release_writes + h.space_release_writes
            + h.transfer_writes + h.purge_writes + h.close_writes
            + h.delete_writes
        OR entry_total <> h.entries_created
            + h.entries_transferred_in
            - h.entries_transferred_out - h.entries_purged
        OR marker_total <> h.space_release_writes
            + h.transfer_writes - h.markers_purged
        OR h.entries_created <> h.reserve_writes + h.hold_writes
        OR h.convert_writes > h.reserve_writes
        OR h.migration_release_writes > h.hold_writes
        OR (h.phase = 'open'
            AND (h.close_writes <> 0 OR h.delete_writes <> 0))
        OR (h.phase = 'closed'
            AND (h.close_writes <> 1 OR h.delete_writes <> 0
                OR active_total <> 0))
        OR (h.phase = 'deleted'
            AND (h.close_writes <> 1 OR h.delete_writes <> 1
                OR entry_total <> 0 OR marker_total <> 0))
        OR transfer_in_marker_entries > h.entries_transferred_in
        OR transfer_out_marker_entries > h.entries_transferred_out
        OR EXISTS (
            SELECT 1
            FROM app.account_quota_ledger_entries AS first_start
            WHERE first_start.account_id = account_key
                AND first_start.entry_kind = 'migration_copy'
                AND (SELECT count(*)
                        FROM app.account_quota_ledger_entries
                            AS later_start
                        WHERE later_start.account_id = account_key
                            AND later_start.entry_kind
                                = 'migration_copy'
                            AND later_start.held_at
                                >= first_start.held_at
                            AND later_start.held_at
                                < first_start.held_at
                                    + interval '2592000 seconds')
                    >= 4
        )
        OR EXISTS (
            SELECT 1
            FROM app.account_quota_ledger_markers AS marker
            WHERE marker.account_id = account_key
                AND marker.marker_kind = 'space_release'
                AND (marker.entry_count IS DISTINCT FROM (
                        SELECT count(*)
                        FROM app.account_quota_ledger_entries
                        WHERE account_id = account_key
                            AND space_id = marker.space_id
                            AND entry_kind = 'item'
                            AND state = 'released'
                            AND release_cause = 'space_deleted'
                    )
                    OR marker.bytes IS DISTINCT FROM (
                        SELECT COALESCE(sum(bytes), 0)
                        FROM app.account_quota_ledger_entries
                        WHERE account_id = account_key
                            AND space_id = marker.space_id
                            AND entry_kind = 'item'
                            AND state = 'released'
                            AND release_cause = 'space_deleted'
                    )
                    OR EXISTS (
                        SELECT 1
                        FROM app.account_quota_ledger_entries
                        WHERE account_id = account_key
                            AND space_id = marker.space_id
                            AND entry_kind = 'item'
                            AND state = 'used'
                    ))
        )
        OR (h.last_operation_kind IS NULL
            AND (entry_total <> 0 OR marker_total <> 0))
        OR (h.last_operation_kind = 'reserve'
            AND NOT EXISTS (
                SELECT 1
                FROM app.account_quota_ledger_entries
                WHERE account_id = account_key
                    AND entry_kind = 'item'
                    AND entry_id = h.last_operation_item_id
                    AND space_id = h.last_operation_space_id
                    AND state = 'reserved'
                    AND bytes = h.last_operation_bytes
                    AND upload_id = h.last_operation_upload_id
                    AND reserve_operation_id
                        = h.last_operation_reserve_operation_id
                    AND reserved_at = h.last_operation_occurred_at
            ))
        OR (h.last_operation_kind = 'convert'
            AND NOT EXISTS (
                SELECT 1
                FROM app.account_quota_ledger_entries
                WHERE account_id = account_key
                    AND entry_kind = 'item'
                    AND entry_id = h.last_operation_item_id
                    AND space_id = h.last_operation_space_id
                    AND state = 'used'
                    AND bytes = h.last_operation_bytes
                    AND converted_at = h.last_operation_occurred_at
            ))
        OR (h.last_operation_kind = 'release_item'
            AND NOT EXISTS (
                SELECT 1
                FROM app.account_quota_ledger_entries
                WHERE account_id = account_key
                    AND entry_kind = 'item'
                    AND entry_id = h.last_operation_item_id
                    AND state = 'released'
                    AND release_cause
                        = h.last_operation_release_cause
                    AND bytes = h.last_operation_bytes
                    AND released_at = h.last_operation_occurred_at
            ))
        OR (h.last_operation_kind = 'hold_migration'
            AND NOT EXISTS (
                SELECT 1
                FROM app.account_quota_ledger_entries
                WHERE account_id = account_key
                    AND entry_kind = 'migration_copy'
                    AND entry_id = h.last_operation_migration_id
                    AND space_id = h.last_operation_space_id
                    AND state = 'held'
                    AND bytes = h.last_operation_bytes
                    AND held_at = h.last_operation_occurred_at
            ))
        OR (h.last_operation_kind = 'release_migration'
            AND NOT EXISTS (
                SELECT 1
                FROM app.account_quota_ledger_entries
                WHERE account_id = account_key
                    AND entry_kind = 'migration_copy'
                    AND entry_id = h.last_operation_migration_id
                    AND space_id = h.last_operation_space_id
                    AND state = 'released'
                    AND release_cause = 'migration_terminal'
                    AND bytes = h.last_operation_bytes
                    AND released_at = h.last_operation_occurred_at
            ))
        OR (h.last_operation_kind = 'release_space'
            AND NOT EXISTS (
                SELECT 1
                FROM app.account_quota_ledger_markers
                WHERE account_id = account_key
                    AND space_id = h.last_operation_space_id
                    AND marker_kind = 'space_release'
                    AND entry_count = h.last_operation_entry_count
                    AND bytes = h.last_operation_bytes
                    AND at = h.last_operation_occurred_at
            ))
        OR (h.last_operation_kind = 'transfer'
            AND (NOT EXISTS (
                    SELECT 1
                    FROM app.account_quota_ledger_markers
                    WHERE account_id = account_key
                        AND space_id = h.last_operation_space_id
                        AND marker_kind = CASE
                            WHEN account_key
                                = h.last_operation_from_owner_account_id
                            THEN 'transfer_out'
                            ELSE 'transfer_in'
                        END
                        AND transfer_id
                            = h.last_operation_transfer_id
                        AND entry_count
                            = h.last_operation_entry_count
                        AND bytes = h.last_operation_bytes
                        AND at = h.last_operation_occurred_at
                )
                OR (account_key
                        = h.last_operation_from_owner_account_id
                    AND EXISTS (
                        SELECT 1
                        FROM app.account_quota_ledger_entries
                        WHERE account_id = account_key
                            AND space_id
                                = h.last_operation_space_id
                            AND entry_kind = 'item'
                            AND state = 'used'
                    ))
                OR (account_key
                        = h.last_operation_to_owner_account_id
                    AND (SELECT count(*)
                            FROM app.account_quota_ledger_entries
                            WHERE account_id = account_key
                                AND space_id
                                    = h.last_operation_space_id
                                AND entry_kind = 'item'
                                AND state = 'used')
                        IS DISTINCT FROM
                        h.last_operation_entry_count)
                OR NOT EXISTS (
                    SELECT 1
                    FROM app.account_quota_ledger_markers
                    WHERE account_id = CASE
                            WHEN account_key
                                = h.last_operation_from_owner_account_id
                            THEN h.last_operation_to_owner_account_id
                            ELSE h.last_operation_from_owner_account_id
                        END
                        AND space_id = h.last_operation_space_id
                        AND marker_kind = CASE
                            WHEN account_key
                                = h.last_operation_from_owner_account_id
                            THEN 'transfer_in'
                            ELSE 'transfer_out'
                        END
                        AND transfer_id
                            = h.last_operation_transfer_id
                        AND entry_count
                            = h.last_operation_entry_count
                        AND bytes = h.last_operation_bytes
                        AND at = h.last_operation_occurred_at
                )))
        OR (h.last_operation_kind = 'purge'
            AND (h.last_operation_entries_purged
                    > h.entries_purged
                OR h.last_operation_markers_purged
                    > h.markers_purged
                OR EXISTS (
                    SELECT 1
                    FROM app.account_quota_ledger_entries
                    WHERE account_id = account_key
                        AND state = 'released'
                        AND EXTRACT(EPOCH FROM (
                                h.last_operation_occurred_at
                                - released_at
                            )) >= h.terminal_retention_seconds
                        AND (entry_kind = 'item'
                            OR EXTRACT(EPOCH FROM (
                                    h.last_operation_occurred_at
                                    - held_at
                                )) >= 2592000)
                )
                OR EXISTS (
                    SELECT 1
                    FROM app.account_quota_ledger_markers
                    WHERE account_id = account_key
                        AND EXTRACT(EPOCH FROM (
                                h.last_operation_occurred_at - at
                            )) >= h.terminal_retention_seconds
                )))
        OR (h.last_operation_kind = 'close'
            AND (h.phase <> 'closed'
                OR h.closed_at
                    IS DISTINCT FROM h.last_operation_occurred_at
                OR active_total <> 0))
        OR (h.last_operation_kind = 'delete'
            AND (h.phase <> 'deleted'
                OR entry_total <> 0 OR marker_total <> 0))
    THEN
        PERFORM app.guard_fail();
    END IF;
    RETURN NULL;
END;
$$;

CREATE CONSTRAINT TRIGGER trg_account_quota_ledgers_valid
    AFTER INSERT OR UPDATE ON app.account_quota_ledgers
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION app.validate_account_quota_ledger();

CREATE CONSTRAINT TRIGGER trg_account_quota_ledger_entries_valid
    AFTER INSERT OR UPDATE OR DELETE
    ON app.account_quota_ledger_entries
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION app.validate_account_quota_ledger();

CREATE CONSTRAINT TRIGGER trg_account_quota_ledger_markers_valid
    AFTER INSERT OR UPDATE OR DELETE
    ON app.account_quota_ledger_markers
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION app.validate_account_quota_ledger();

COMMIT;
