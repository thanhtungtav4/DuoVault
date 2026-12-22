-- DuetVault space audit log schema, slice 0005.
-- DRAFT / NHAP: NOT APPLIED, NOT PARSER-VERIFIED.
-- Chua ap dung vao bat ky co so du lieu nao, chua duoc kiem chung
-- bang trinh phan tich cu phap cua PostgreSQL 17, va khong phai
-- bang chung cho bat ky cong kiem soat nao (khong tick gate, khong
-- phai bang chung G0/G1).
-- Target dialect: PostgreSQL 17, plain SQL only. Applies only
-- after slice 0001 (schema app, accounts, spaces and
-- app.guard_fail must exist). No ALTER: this slice only adds its
-- two tables, indexes, guard functions and triggers.
-- No roles, no grants, no migration runner, no dependencies here:
-- those belong to a later slice with a real database.
-- Identifiers are application-generated uuid values supplied
-- explicitly by the caller; every value is supplied, none implied.
-- All instants are timestamptz at whole seconds. Closed value
-- sets are text plus CHECK constraints. This slice stores
-- identifiers, closed source, kind, actor and auxiliary codes,
-- counters and instants only: the server-side audit log of one
-- space, never user-facing content and never credential or
-- vault material.
-- One log head per space and one entry per recorded audit event.
-- The head is inserted directly in its post-genesis-append state
-- (generation 2, entry sequence 1 recorded); the empty domain
-- genesis is never a persisted row. The head last-operation axes
-- flatten the domain operation fingerprint (append, purge or
-- close axes) so each entry write of a bundle can be matched
-- against the operation recorded just before it. Retention is
-- the fixed 7776000 second (90 day) constant of the domain: it
-- is not a column and cannot be tuned per row.
-- State guards (end of file) enforce, in the database itself:
-- SA-B1 head genesis, CAS, phase transitions, previous-bundle
-- completeness, new-operation preconditions (including the
-- three two-entry audit pairs sharing one source operation
-- identifier), immutable policy and no head DELETE; SA-B2 entry
-- insert matching the recorded head append and the instantaneous
-- tracked-entry ceiling; SA-B3 entry immutability and DELETE
-- only as the expired prefix of a recorded purge or the whole
-- entry set of a recorded close; SA-B4 the closed CHECK
-- matrices (44 kinds in the union, 43 entry kinds because
-- space_deleted is never an entry row, source, actor and
-- auxiliary axes); SA-B5 the deferred commit validator on both
-- tables including entry DELETE; SA-B6 slice conventions (uuid,
-- clock window at head creation, append occurrence, purge and
-- close instants, generic guard errors). Source-aggregate
-- outcomes, assertion minting, permanent deduplication, view
-- permission, lifecycle phase gating of purge and the purge
-- schedule are the caller's side; see design note.

BEGIN;

-- ---------------------------------------------------------------------
-- space_audit_logs: one head row per space. The head holds the
-- closed phase (open, deleted tombstone), the immutable policy
-- (tracked-entry ceiling, no default: the caller supplies the
-- CTO value explicitly; retention is the fixed domain constant,
-- not a column), the CAS generation starting at 2 because
-- genesis is persisted only after the space_created append, the
-- sequence window, creation and last-occurrence instants, and
-- the last recorded operation flattened into append axes
-- (source, kind, auxiliary axes, actor, item, recovery
-- deadline, sequence), purge axes (count, through sequence) or
-- close axes (the space_deleted fingerprint with its entry
-- count). There is no updated_at: last_occurred_at and the
-- recorded instant are those axes. The deleted phase is a
-- terminal tombstone: the entry set is empty and only the
-- counters, instants and close fingerprint remain, so an exact
-- retry cannot resurrect it. No epoch or policy-version fence
-- column is stored: viewing authority is derived by the caller
-- from the lifecycle aggregate, never from this head.
-- ---------------------------------------------------------------------
CREATE TABLE app.space_audit_logs (
    space_id uuid NOT NULL,
    phase text NOT NULL,
    max_tracked_entries bigint NOT NULL,
    generation bigint NOT NULL,
    first_sequence bigint NOT NULL,
    last_sequence bigint NOT NULL,
    purged_count bigint NOT NULL,
    created_at timestamptz NOT NULL,
    last_occurred_at timestamptz NOT NULL,
    last_operation_kind text NOT NULL,
    last_operation_id uuid NOT NULL,
    last_operation_recorded_at timestamptz NOT NULL,
    last_operation_source_kind text,
    last_operation_entry_kind text,
    last_operation_changed_fields_bits bigint,
    last_operation_migration_mode text,
    last_operation_failure_cause text,
    last_operation_authorization_lost_side text,
    last_operation_aborter text,
    last_operation_cleanup_kind text,
    last_operation_actor_kind text,
    last_operation_actor_account_id uuid,
    last_operation_item_id uuid,
    last_operation_recovery_deadline timestamptz,
    last_operation_sequence bigint,
    last_operation_purged_count bigint,
    last_operation_through_sequence bigint,
    last_operation_entry_count bigint,
    CONSTRAINT pk_space_audit_logs
        PRIMARY KEY (space_id),
    CONSTRAINT fk_space_audit_logs_space
        FOREIGN KEY (space_id)
        REFERENCES app.spaces (space_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_space_audit_logs_actor_account
        FOREIGN KEY (last_operation_actor_account_id)
        REFERENCES app.accounts (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT ck_space_audit_logs_ids_not_nil CHECK (
        space_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND last_operation_id
            <> '00000000-0000-0000-0000-000000000000'::uuid
        AND (
            last_operation_actor_account_id IS NULL
            OR last_operation_actor_account_id
                <> '00000000-0000-0000-0000-000000000000'::uuid
        )
        AND (
            last_operation_item_id IS NULL
            OR last_operation_item_id
                <> '00000000-0000-0000-0000-000000000000'::uuid
        )
    ),
    CONSTRAINT ck_space_audit_logs_phase CHECK (
        phase IN ('open', 'deleted')
    ),
    CONSTRAINT ck_space_audit_logs_policy CHECK (
        max_tracked_entries BETWEEN 1 AND 50000
    ),
    CONSTRAINT ck_space_audit_logs_generation
        CHECK (generation BETWEEN 2 AND 1000000000),
    CONSTRAINT ck_space_audit_logs_sequences CHECK (
        last_sequence BETWEEN 1 AND 1000000000
        AND purged_count BETWEEN 0 AND last_sequence
        AND first_sequence BETWEEN 1 AND 1000000001
    ),
    CONSTRAINT ck_space_audit_logs_last_occurred
        CHECK (last_occurred_at >= created_at),
    CONSTRAINT ck_space_audit_logs_whole_seconds CHECK (
        EXTRACT(EPOCH FROM created_at)
            = FLOOR(EXTRACT(EPOCH FROM created_at))
        AND EXTRACT(EPOCH FROM last_occurred_at)
            = FLOOR(EXTRACT(EPOCH FROM last_occurred_at))
        AND EXTRACT(EPOCH FROM last_operation_recorded_at)
            = FLOOR(EXTRACT(EPOCH FROM last_operation_recorded_at))
        AND (
            last_operation_recovery_deadline IS NULL
            OR EXTRACT(EPOCH FROM last_operation_recovery_deadline)
                = FLOOR(EXTRACT(
                    EPOCH FROM last_operation_recovery_deadline
                ))
        )
    ),
    -- Phase against the sequence window, from the counters
    -- alone: an open log tracks the continuous window starting
    -- at the purged total plus one (an open log emptied by
    -- purge has purged_count = last_sequence and keeps
    -- appending at first_sequence); a deleted tombstone was
    -- emptied by the close write, which issued one final
    -- sequence past every tracked entry, so first_sequence is
    -- last_sequence plus one, purged_count stays below
    -- last_sequence (the close entry itself is never purged)
    -- and at least the genesis and close entries were recorded.
    CONSTRAINT ck_space_audit_logs_phase_emptiness CHECK (
        (
            phase = 'open'
            AND first_sequence = purged_count + 1
        )
        OR (
            phase = 'deleted'
            AND first_sequence = last_sequence + 1
            AND purged_count < last_sequence
            AND last_sequence >= 2
        )
    ),
    CONSTRAINT ck_space_audit_logs_operation_kind
        CHECK (last_operation_kind IN ('append', 'purge', 'close')),
    -- One uuid is never reused across the identifier spaces of
    -- the recorded operation: the operation identifier differs
    -- from the space and from the actor and item identifiers it
    -- carries, and the item differs from the actor account.
    CONSTRAINT ck_space_audit_logs_operation_ids_distinct CHECK (
        last_operation_id <> space_id
        AND (
            last_operation_actor_account_id IS NULL
            OR (
                last_operation_actor_account_id <> space_id
                AND last_operation_actor_account_id
                    <> last_operation_id
            )
        )
        AND (
            last_operation_item_id IS NULL
            OR (
                last_operation_item_id <> space_id
                AND last_operation_item_id <> last_operation_id
                AND (
                    last_operation_actor_account_id IS NULL
                    OR last_operation_item_id
                        <> last_operation_actor_account_id
                )
            )
        )
    ),
    CONSTRAINT ck_space_audit_logs_operation_source_kind CHECK (
        last_operation_source_kind IS NULL
        OR last_operation_source_kind IN (
            'lifecycle', 'item', 'upload', 'config', 'migration'
        )
    ),
    CONSTRAINT ck_space_audit_logs_operation_entry_kind CHECK (
        last_operation_entry_kind IS NULL
        OR last_operation_entry_kind IN (
            'delete_requested', 'space_recovered',
            'provider_deletion_started',
            'provider_deletion_progress',
            'provider_deletion_failed', 'space_deleted',
            'transfer_requested', 'transfer_cancelled',
            'transfer_copy_started', 'transfer_committed',
            'transfer_timed_out', 'source_deletion_confirmed',
            'source_deletion_failed',
            'account_closure_transfer_started',
            'account_closed_deleting_space',
            'space_expired_access_ceased', 'space_extended',
            'over_limit_started', 'over_limit_resolved',
            'over_limit_overdue', 'security_lock_set',
            'security_lock_cleared', 'cloud_lock_set',
            'cloud_lock_cleared', 'member_joined',
            'member_departed', 'delete_mode_changed',
            'item_deletion_requested', 'item_restored',
            'item_provider_deletion_started',
            'item_provider_deletion_progress',
            'item_provider_deletion_failed',
            'item_deletion_completed',
            'item_added',
            'space_created', 'configuration_changed',
            'migration_begun', 'migration_progress_recorded',
            'migration_verified', 'migration_failed',
            'migration_aborted', 'migration_committed',
            'migration_cleanup_authorization_lost',
            'migration_cleanup_confirmed'
        )
    ),
    CONSTRAINT ck_space_audit_logs_operation_changed_fields CHECK (
        last_operation_changed_fields_bits IS NULL
        OR last_operation_changed_fields_bits BETWEEN 1 AND 63
    ),
    CONSTRAINT ck_space_audit_logs_operation_migration_mode CHECK (
        last_operation_migration_mode IS NULL
        OR last_operation_migration_mode IN (
            'manual', 'automatic'
        )
    ),
    CONSTRAINT ck_space_audit_logs_operation_failure_cause CHECK (
        last_operation_failure_cause IS NULL
        OR last_operation_failure_cause IN (
            'verification_missing', 'verification_mismatch',
            'authorization_lost'
        )
    ),
    CONSTRAINT ck_space_audit_logs_operation_auth_lost_side CHECK (
        last_operation_authorization_lost_side IS NULL
        OR last_operation_authorization_lost_side IN (
            'source', 'destination', 'both'
        )
    ),
    CONSTRAINT ck_space_audit_logs_operation_aborter CHECK (
        last_operation_aborter IS NULL
        OR last_operation_aborter IN ('owner', 'system')
    ),
    CONSTRAINT ck_space_audit_logs_operation_cleanup_kind CHECK (
        last_operation_cleanup_kind IS NULL
        OR last_operation_cleanup_kind IN (
            'partial_destination_copy', 'source_copy'
        )
    ),
    CONSTRAINT ck_space_audit_logs_operation_actor_kind CHECK (
        last_operation_actor_kind IS NULL
        OR last_operation_actor_kind IN ('account', 'system')
    ),
    -- Each auxiliary axis is present exactly on its one kind of
    -- an append operation and absent on every other append, on
    -- purge and on close: a stale auxiliary axis from a
    -- previous operation can never survive into the next
    -- fingerprint. The authorization-lost side is present
    -- exactly when the failure cause is authorization_lost;
    -- that comparison is null-safe (IS NOT DISTINCT FROM), so
    -- a NULL cause yields FALSE rather than NULL and a stale
    -- side cannot pass the CHECK on a NULL result.
    CONSTRAINT ck_space_audit_logs_operation_sub_axes CHECK (
        (last_operation_changed_fields_bits IS NOT NULL)
            = (last_operation_kind = 'append'
                AND last_operation_entry_kind
                    = 'configuration_changed')
        AND (last_operation_migration_mode IS NOT NULL)
            = (last_operation_kind = 'append'
                AND last_operation_entry_kind = 'migration_begun')
        AND (last_operation_failure_cause IS NOT NULL)
            = (last_operation_kind = 'append'
                AND last_operation_entry_kind = 'migration_failed')
        AND (last_operation_authorization_lost_side IS NOT NULL)
            = (last_operation_failure_cause
                IS NOT DISTINCT FROM 'authorization_lost')
        AND (last_operation_aborter IS NOT NULL)
            = (last_operation_kind = 'append'
                AND last_operation_entry_kind = 'migration_aborted')
        AND (last_operation_cleanup_kind IS NOT NULL)
            = (last_operation_kind = 'append'
                AND last_operation_entry_kind IN (
                    'migration_cleanup_authorization_lost',
                    'migration_cleanup_confirmed'
                ))
    ),
    -- Closed nullability matrix for the flattened fingerprint,
    -- one branch per operation kind. Every axis a branch
    -- requires carries an explicit IS NOT NULL: a bare
    -- comparison on a NULL axis yields NULL, and a CHECK passes
    -- on NULL, so the comparison alone would let a missing axis
    -- through. The append branch pins the sequence axis to the
    -- last issued sequence, the recorded instant to the last
    -- occurrence instant, the phase to open, the source to the
    -- kind family, the item axis to the item and upload
    -- sources, the actor account to the account actor (config
    -- and upload appends are always account actors) and the
    -- recovery deadline to the item deletion request that
    -- carries one, exactly 86400 seconds after occurrence. The
    -- purge branch nulls every append and close axis and pins
    -- the through sequence to the purged total. The close
    -- branch is the space_deleted fingerprint of the deleted
    -- tombstone: source and entry kind explicitly NOT NULL
    -- (lifecycle and space_deleted), sequence the last issued,
    -- recorded instant the last occurrence, entry count every
    -- entry the close removed including the final one.
    CONSTRAINT ck_space_audit_logs_operation_matrix CHECK (
        (
            last_operation_kind = 'append'
            AND phase = 'open'
            AND last_operation_source_kind IS NOT NULL
            AND last_operation_entry_kind IS NOT NULL
            AND last_operation_entry_kind <> 'space_deleted'
            AND last_operation_actor_kind IS NOT NULL
            AND last_operation_sequence IS NOT NULL
            AND last_operation_sequence = last_sequence
            AND last_operation_recorded_at = last_occurred_at
            AND last_operation_purged_count IS NULL
            AND last_operation_through_sequence IS NULL
            AND last_operation_entry_count IS NULL
            AND (
                (
                    last_operation_source_kind = 'lifecycle'
                    AND last_operation_entry_kind IN (
                        'delete_requested', 'space_recovered',
                        'provider_deletion_started',
                        'provider_deletion_progress',
                        'provider_deletion_failed',
                        'transfer_requested',
                        'transfer_cancelled',
                        'transfer_copy_started',
                        'transfer_committed',
                        'transfer_timed_out',
                        'source_deletion_confirmed',
                        'source_deletion_failed',
                        'account_closure_transfer_started',
                        'account_closed_deleting_space',
                        'space_expired_access_ceased',
                        'space_extended', 'over_limit_started',
                        'over_limit_resolved',
                        'over_limit_overdue',
                        'security_lock_set',
                        'security_lock_cleared',
                        'cloud_lock_set', 'cloud_lock_cleared',
                        'member_joined', 'member_departed',
                        'delete_mode_changed'
                    )
                    AND last_operation_item_id IS NULL
                    AND last_operation_recovery_deadline IS NULL
                )
                OR (
                    last_operation_source_kind = 'item'
                    AND last_operation_entry_kind IN (
                        'item_deletion_requested',
                        'item_restored',
                        'item_provider_deletion_started',
                        'item_provider_deletion_progress',
                        'item_provider_deletion_failed',
                        'item_deletion_completed'
                    )
                    AND last_operation_item_id IS NOT NULL
                    AND (
                        (
                            last_operation_entry_kind
                                = 'item_deletion_requested'
                            AND (
                                last_operation_recovery_deadline
                                    IS NULL
                                OR last_operation_recovery_deadline
                                    = last_operation_recorded_at
                                        + interval '86400 seconds'
                            )
                        )
                        OR (
                            last_operation_entry_kind
                                <> 'item_deletion_requested'
                            AND last_operation_recovery_deadline
                                IS NULL
                        )
                    )
                )
                OR (
                    last_operation_source_kind = 'upload'
                    AND last_operation_entry_kind = 'item_added'
                    AND last_operation_item_id IS NOT NULL
                    AND last_operation_recovery_deadline IS NULL
                    AND last_operation_actor_kind = 'account'
                )
                OR (
                    last_operation_source_kind = 'config'
                    AND last_operation_entry_kind IN (
                        'space_created', 'configuration_changed'
                    )
                    AND last_operation_item_id IS NULL
                    AND last_operation_recovery_deadline IS NULL
                    AND last_operation_actor_kind = 'account'
                )
                OR (
                    last_operation_source_kind = 'migration'
                    AND last_operation_entry_kind IN (
                        'migration_begun',
                        'migration_progress_recorded',
                        'migration_verified', 'migration_failed',
                        'migration_aborted',
                        'migration_committed',
                        'migration_cleanup_authorization_lost',
                        'migration_cleanup_confirmed'
                    )
                    AND last_operation_item_id IS NULL
                    AND last_operation_recovery_deadline IS NULL
                )
            )
            AND (
                (
                    last_operation_actor_kind = 'system'
                    AND last_operation_actor_account_id IS NULL
                )
                OR (
                    last_operation_actor_kind = 'account'
                    AND last_operation_actor_account_id IS NOT NULL
                )
            )
        )
        OR (
            last_operation_kind = 'purge'
            AND phase = 'open'
            AND last_operation_source_kind IS NULL
            AND last_operation_entry_kind IS NULL
            AND last_operation_actor_kind IS NULL
            AND last_operation_actor_account_id IS NULL
            AND last_operation_item_id IS NULL
            AND last_operation_recovery_deadline IS NULL
            AND last_operation_sequence IS NULL
            AND last_operation_purged_count IS NOT NULL
            AND last_operation_purged_count >= 1
            AND last_operation_purged_count <= purged_count
            AND last_operation_through_sequence IS NOT NULL
            AND last_operation_through_sequence = purged_count
            AND last_operation_entry_count IS NULL
            AND last_operation_recorded_at >= last_occurred_at
        )
        OR (
            last_operation_kind = 'close'
            AND phase = 'deleted'
            AND last_operation_source_kind IS NOT NULL
            AND last_operation_source_kind = 'lifecycle'
            AND last_operation_entry_kind IS NOT NULL
            AND last_operation_entry_kind = 'space_deleted'
            AND last_operation_actor_kind IS NOT NULL
            AND last_operation_item_id IS NULL
            AND last_operation_recovery_deadline IS NULL
            AND last_operation_sequence IS NOT NULL
            AND last_operation_sequence = last_sequence
            AND last_operation_recorded_at = last_occurred_at
            AND last_operation_purged_count IS NULL
            AND last_operation_through_sequence IS NULL
            AND last_operation_entry_count IS NOT NULL
            AND last_operation_entry_count
                = last_sequence - purged_count
            AND (
                (
                    last_operation_actor_kind = 'system'
                    AND last_operation_actor_account_id IS NULL
                )
                OR (
                    last_operation_actor_kind = 'account'
                    AND last_operation_actor_account_id IS NOT NULL
                )
            )
        )
    )
);

-- ---------------------------------------------------------------------
-- space_audit_log_entries: one entry per recorded audit event
-- of exactly one space, immutable once written and removed only
-- by the retention purge prefix or by the close that deletes
-- the whole entry set. The payload is the closed minimum:
-- sequence, source kind and source operation identifier, one
-- of the 43 entry kinds with its auxiliary axes, actor, item
-- and occurrence instant. The union of the domain has 44
-- kinds; space_deleted is the 44th and is never an entry row,
-- it lives only in the close fingerprint of the head. The
-- actor account reference is a plain foreign key to accounts
-- and does not require the account to still hold any role in
-- the space: a departed member remains the actor of its own
-- history. The item identifier carries no foreign key (no item
-- table exists in the approved slices yet) and is present
-- exactly on the item and upload sources. One source operation
-- identifier may carry at most two entries, and only the three
-- lifecycle audit pairs the domain emits in one source
-- transaction; the unique constraint below is keyed by kind so
-- a pair can stand, and the guards and validator pin which
-- pairs, in which order, at consecutive sequences.
-- ---------------------------------------------------------------------
CREATE TABLE app.space_audit_log_entries (
    space_id uuid NOT NULL,
    sequence bigint NOT NULL,
    source_kind text NOT NULL,
    source_operation_id uuid NOT NULL,
    kind text NOT NULL,
    changed_fields_bits bigint,
    migration_mode text,
    failure_cause text,
    authorization_lost_side text,
    aborter text,
    cleanup_kind text,
    actor_kind text NOT NULL,
    actor_account_id uuid,
    item_id uuid,
    recovery_deadline timestamptz,
    occurred_at timestamptz NOT NULL,
    CONSTRAINT pk_space_audit_log_entries
        PRIMARY KEY (space_id, sequence),
    CONSTRAINT uq_space_audit_log_entries_source_operation
        UNIQUE (space_id, source_operation_id, kind),
    CONSTRAINT fk_space_audit_log_entries_log
        FOREIGN KEY (space_id)
        REFERENCES app.space_audit_logs (space_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_space_audit_log_entries_actor_account
        FOREIGN KEY (actor_account_id)
        REFERENCES app.accounts (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT ck_space_audit_log_entries_ids_not_nil CHECK (
        space_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND source_operation_id
            <> '00000000-0000-0000-0000-000000000000'::uuid
        AND (
            actor_account_id IS NULL
            OR actor_account_id
                <> '00000000-0000-0000-0000-000000000000'::uuid
        )
        AND (
            item_id IS NULL
            OR item_id
                <> '00000000-0000-0000-0000-000000000000'::uuid
        )
    ),
    CONSTRAINT ck_space_audit_log_entries_sequence
        CHECK (sequence BETWEEN 1 AND 1000000000),
    CONSTRAINT ck_space_audit_log_entries_source_kind CHECK (
        source_kind IN (
            'lifecycle', 'item', 'upload', 'config', 'migration'
        )
    ),
    CONSTRAINT ck_space_audit_log_entries_kind CHECK (
        kind IN (
            'delete_requested', 'space_recovered',
            'provider_deletion_started',
            'provider_deletion_progress',
            'provider_deletion_failed',
            'transfer_requested', 'transfer_cancelled',
            'transfer_copy_started', 'transfer_committed',
            'transfer_timed_out', 'source_deletion_confirmed',
            'source_deletion_failed',
            'account_closure_transfer_started',
            'account_closed_deleting_space',
            'space_expired_access_ceased', 'space_extended',
            'over_limit_started', 'over_limit_resolved',
            'over_limit_overdue', 'security_lock_set',
            'security_lock_cleared', 'cloud_lock_set',
            'cloud_lock_cleared', 'member_joined',
            'member_departed', 'delete_mode_changed',
            'item_deletion_requested', 'item_restored',
            'item_provider_deletion_started',
            'item_provider_deletion_progress',
            'item_provider_deletion_failed',
            'item_deletion_completed',
            'item_added',
            'space_created', 'configuration_changed',
            'migration_begun', 'migration_progress_recorded',
            'migration_verified', 'migration_failed',
            'migration_aborted', 'migration_committed',
            'migration_cleanup_authorization_lost',
            'migration_cleanup_confirmed'
        )
    ),
    CONSTRAINT ck_space_audit_log_entries_changed_fields CHECK (
        changed_fields_bits IS NULL
        OR changed_fields_bits BETWEEN 1 AND 63
    ),
    CONSTRAINT ck_space_audit_log_entries_migration_mode CHECK (
        migration_mode IS NULL
        OR migration_mode IN ('manual', 'automatic')
    ),
    CONSTRAINT ck_space_audit_log_entries_failure_cause CHECK (
        failure_cause IS NULL
        OR failure_cause IN (
            'verification_missing', 'verification_mismatch',
            'authorization_lost'
        )
    ),
    CONSTRAINT ck_space_audit_log_entries_auth_lost_side CHECK (
        authorization_lost_side IS NULL
        OR authorization_lost_side IN (
            'source', 'destination', 'both'
        )
    ),
    CONSTRAINT ck_space_audit_log_entries_aborter CHECK (
        aborter IS NULL OR aborter IN ('owner', 'system')
    ),
    CONSTRAINT ck_space_audit_log_entries_cleanup_kind CHECK (
        cleanup_kind IS NULL
        OR cleanup_kind IN (
            'partial_destination_copy', 'source_copy'
        )
    ),
    CONSTRAINT ck_space_audit_log_entries_actor_kind
        CHECK (actor_kind IN ('account', 'system')),
    CONSTRAINT ck_space_audit_log_entries_whole_seconds CHECK (
        EXTRACT(EPOCH FROM occurred_at)
            = FLOOR(EXTRACT(EPOCH FROM occurred_at))
        AND (
            recovery_deadline IS NULL
            OR EXTRACT(EPOCH FROM recovery_deadline)
                = FLOOR(EXTRACT(EPOCH FROM recovery_deadline))
        )
    ),
    -- Each auxiliary axis is present exactly on its one kind
    -- and absent on every other kind. The authorization-lost
    -- side is present exactly when the failure cause is
    -- authorization_lost; that comparison is null-safe (IS
    -- NOT DISTINCT FROM), so a NULL cause yields FALSE rather
    -- than NULL and a stale side cannot pass the CHECK on a
    -- NULL result.
    CONSTRAINT ck_space_audit_log_entries_sub_axes CHECK (
        (changed_fields_bits IS NOT NULL)
            = (kind = 'configuration_changed')
        AND (migration_mode IS NOT NULL)
            = (kind = 'migration_begun')
        AND (failure_cause IS NOT NULL)
            = (kind = 'migration_failed')
        AND (authorization_lost_side IS NOT NULL)
            = (failure_cause
                IS NOT DISTINCT FROM 'authorization_lost')
        AND (aborter IS NOT NULL)
            = (kind = 'migration_aborted')
        AND (cleanup_kind IS NOT NULL)
            = (kind IN (
                'migration_cleanup_authorization_lost',
                'migration_cleanup_confirmed'
            ))
    ),
    -- One uuid is never reused across the identifier spaces of
    -- an entry: the source operation identifier differs from
    -- the space and from the actor and item identifiers, and
    -- the item differs from the actor account.
    CONSTRAINT ck_space_audit_log_entries_ids_distinct CHECK (
        source_operation_id <> space_id
        AND (
            actor_account_id IS NULL
            OR (
                actor_account_id <> space_id
                AND actor_account_id <> source_operation_id
            )
        )
        AND (
            item_id IS NULL
            OR (
                item_id <> space_id
                AND item_id <> source_operation_id
                AND (
                    actor_account_id IS NULL
                    OR item_id <> actor_account_id
                )
            )
        )
    ),
    CONSTRAINT ck_space_audit_log_entries_genesis_sequence CHECK (
        (kind = 'space_created') = (sequence = 1)
    ),
    -- Closed source, kind, actor and item matrix, mirroring the
    -- domain entry-axes validation exactly: the source matches
    -- the kind family, the item identifier is present exactly
    -- on the item and upload sources, the recovery deadline is
    -- present only on an item deletion request and then
    -- exactly 86400 seconds after occurrence (a request in
    -- immediate mode carries none), config and upload entries
    -- always carry an account actor, and the actor account is
    -- present exactly for the account actor. Every required
    -- axis carries an explicit IS NOT NULL: a bare comparison
    -- on a NULL axis yields NULL, and a CHECK passes on NULL.
    CONSTRAINT ck_space_audit_log_entries_axes_matrix CHECK (
        (
            (
                source_kind = 'lifecycle'
                AND kind IN (
                    'delete_requested', 'space_recovered',
                    'provider_deletion_started',
                    'provider_deletion_progress',
                    'provider_deletion_failed',
                    'transfer_requested', 'transfer_cancelled',
                    'transfer_copy_started',
                    'transfer_committed', 'transfer_timed_out',
                    'source_deletion_confirmed',
                    'source_deletion_failed',
                    'account_closure_transfer_started',
                    'account_closed_deleting_space',
                    'space_expired_access_ceased',
                    'space_extended', 'over_limit_started',
                    'over_limit_resolved', 'over_limit_overdue',
                    'security_lock_set', 'security_lock_cleared',
                    'cloud_lock_set', 'cloud_lock_cleared',
                    'member_joined', 'member_departed',
                    'delete_mode_changed'
                )
                AND item_id IS NULL
                AND recovery_deadline IS NULL
            )
            OR (
                source_kind = 'item'
                AND kind IN (
                    'item_deletion_requested', 'item_restored',
                    'item_provider_deletion_started',
                    'item_provider_deletion_progress',
                    'item_provider_deletion_failed',
                    'item_deletion_completed'
                )
                AND item_id IS NOT NULL
                AND (
                    (
                        kind = 'item_deletion_requested'
                        AND (
                            recovery_deadline IS NULL
                            OR recovery_deadline
                                = occurred_at
                                    + interval '86400 seconds'
                        )
                    )
                    OR (
                        kind <> 'item_deletion_requested'
                        AND recovery_deadline IS NULL
                    )
                )
            )
            OR (
                source_kind = 'upload'
                AND kind = 'item_added'
                AND item_id IS NOT NULL
                AND recovery_deadline IS NULL
                AND actor_kind = 'account'
            )
            OR (
                source_kind = 'config'
                AND kind IN (
                    'space_created', 'configuration_changed'
                )
                AND item_id IS NULL
                AND recovery_deadline IS NULL
                AND actor_kind = 'account'
            )
            OR (
                source_kind = 'migration'
                AND kind IN (
                    'migration_begun',
                    'migration_progress_recorded',
                    'migration_verified', 'migration_failed',
                    'migration_aborted', 'migration_committed',
                    'migration_cleanup_authorization_lost',
                    'migration_cleanup_confirmed'
                )
                AND item_id IS NULL
                AND recovery_deadline IS NULL
            )
        )
        AND (
            (actor_kind = 'system' AND actor_account_id IS NULL)
            OR (
                actor_kind = 'account'
                AND actor_account_id IS NOT NULL
            )
        )
    )
);

-- Foreign-key support for the actor account reference; system
-- entries carry no actor account and stay out of the index.
CREATE INDEX ix_space_audit_log_entries_actor_account
    ON app.space_audit_log_entries (space_id, actor_account_id)
    WHERE actor_account_id IS NOT NULL;

-- Item history scan; entries without an item stay out.
CREATE INDEX ix_space_audit_log_entries_item
    ON app.space_audit_log_entries (space_id, item_id)
    WHERE item_id IS NOT NULL;

-- ---------------------------------------------------------------------
-- State guards. Every guard raises the one generic message via
-- app.guard_fail from slice 0001 (no row values, no DETAIL):
-- callers map it to a generic public code and logs must still
-- redact identifiers and constraint names. Supplied instants
-- are bounded against the database clock at exactly four
-- points: head creation, append occurrence, purge instant and
-- close instant, each no more than 60 seconds ahead of, or 300
-- seconds behind, the database clock, so a caller cannot
-- future-date or backdate its way past retention or the
-- recorded-operation axes; the database clock is the time
-- truth. A transaction that waits longer than that window must
-- fail and retry with a fresh instant; the no-write outcomes
-- (exact retry, NoChange purge) never write, so they are
-- unaffected. Retention expiry compares epoch seconds against
-- the fixed 7776000 second constant so the retention addition
-- cannot overflow an interval.
-- Write protocol inside one operation transaction: head first,
-- entries second (see design note for the lock order). The
-- guards rely on that order: the head guard checks the
-- previous bundle and the pre-operation entry state, the entry
-- guard then matches each entry write against the head last
-- operation recorded just before it. Several appends in one
-- transaction repeat the CAS-plus-insert pair; the two entries
-- of an audit pair are two such pairs in effect order under
-- one source operation identifier, and the close goes last
-- because no append or purge is admitted after it. Unique
-- indexes are the final arbiter under concurrency; no upsert
-- anywhere, a conflict is a generic rejection and the caller
-- reclassifies in a fresh transaction.
-- ---------------------------------------------------------------------
CREATE FUNCTION app.guard_space_audit_logs()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    space_owner uuid;
    space_created timestamptz;
    entry_total bigint;
    min_sequence bigint;
    max_sequence bigint;
    eligible_total bigint;
    tracked_before bigint;
    same_operation_total bigint;
BEGIN
    IF TG_OP = 'DELETE' THEN
        PERFORM app.guard_fail();
    ELSIF TG_OP = 'INSERT' THEN
        -- Genesis head only, already in its post-append state:
        -- generation 2, open phase, first and last sequence 1,
        -- nothing purged, creation equal to last occurrence and
        -- to the recorded instant, and the append fingerprint
        -- of the space_created entry from the config source
        -- with the space owner as account actor. The creation
        -- instant must equal the space creation instant and the
        -- actor the current space owner (one genesis instant
        -- and owner in the domain bundle, read under a share
        -- lock so a concurrent owner transfer serialises), so
        -- a late genesis for a space created outside the clock
        -- window cannot be backdated or freshly dated into
        -- existence; a later backfill slice must replace this
        -- guard explicitly, never bypass it ad hoc. The entry
        -- at sequence 1 matching this fingerprint exactly must
        -- be written in the same transaction; the deferred
        -- validator proves it at commit.
        IF NEW.generation <> 2
            OR NEW.phase <> 'open'
            OR NEW.first_sequence <> 1
            OR NEW.last_sequence <> 1
            OR NEW.purged_count <> 0
            OR NEW.last_occurred_at <> NEW.created_at
            OR NEW.last_operation_kind <> 'append'
            OR NEW.last_operation_recorded_at <> NEW.created_at
            OR NEW.last_operation_source_kind <> 'config'
            OR NEW.last_operation_entry_kind <> 'space_created'
            OR NEW.last_operation_sequence <> 1
            OR NEW.last_operation_actor_kind <> 'account'
            OR NEW.last_operation_actor_account_id IS NULL
            OR NEW.created_at > clock_timestamp() + interval '60 seconds'
            OR NEW.created_at < clock_timestamp() - interval '300 seconds'
        THEN
            PERFORM app.guard_fail();
        END IF;
        SELECT owner_account_id, created_at
            INTO space_owner, space_created
            FROM app.spaces
            WHERE space_id = NEW.space_id FOR SHARE;
        IF space_created IS DISTINCT FROM NEW.created_at
            OR space_owner IS DISTINCT FROM
                NEW.last_operation_actor_account_id
        THEN
            PERFORM app.guard_fail();
        END IF;
    ELSE
        -- CAS head: identity, policy and creation immutable,
        -- generation exactly one step, and the counter and
        -- phase deltas exact per operation kind. An append
        -- stays open, issues exactly one sequence, never
        -- re-records space_created or space_deleted and never
        -- moves the occurrence instant backwards. A purge
        -- stays open, keeps the sequence and last occurrence
        -- and adds exactly its recorded count to the purged
        -- total. A close moves open to the deleted tombstone,
        -- issues the final sequence, keeps the purged total
        -- and records the entry count of everything it
        -- removes; the tracked-entry ceiling never blocks it.
        -- No operation leaves the deleted phase. The no-write
        -- outcomes never reach this update.
        IF NEW.space_id <> OLD.space_id
            OR NEW.max_tracked_entries <> OLD.max_tracked_entries
            OR NEW.created_at <> OLD.created_at
            OR NEW.generation <> OLD.generation + 1
            OR OLD.phase <> 'open'
            OR (NEW.last_operation_kind = 'append'
                AND (NEW.phase <> 'open'
                    OR NEW.last_sequence <> OLD.last_sequence + 1
                    OR NEW.purged_count <> OLD.purged_count
                    OR NEW.first_sequence <> OLD.first_sequence
                    OR NEW.last_occurred_at
                        <> NEW.last_operation_recorded_at
                    OR NEW.last_occurred_at < OLD.last_occurred_at
                    OR NEW.last_operation_entry_kind
                        IN ('space_created', 'space_deleted')))
            OR (NEW.last_operation_kind = 'purge'
                AND (NEW.phase <> 'open'
                    OR NEW.last_sequence <> OLD.last_sequence
                    OR NEW.last_occurred_at <> OLD.last_occurred_at
                    OR NEW.last_operation_purged_count IS NULL
                    OR NEW.purged_count <> OLD.purged_count
                        + NEW.last_operation_purged_count
                    OR NEW.last_operation_recorded_at
                        > clock_timestamp() + interval '60 seconds'
                    OR NEW.last_operation_recorded_at
                        < clock_timestamp() - interval '300 seconds'))
            OR (NEW.last_operation_kind = 'close'
                AND (NEW.phase <> 'deleted'
                    OR NEW.last_sequence <> OLD.last_sequence + 1
                    OR NEW.purged_count <> OLD.purged_count
                    OR NEW.last_occurred_at
                        <> NEW.last_operation_recorded_at
                    OR NEW.last_occurred_at < OLD.last_occurred_at
                    OR NEW.last_operation_recorded_at
                        > clock_timestamp() + interval '60 seconds'
                    OR NEW.last_operation_recorded_at
                        < clock_timestamp() - interval '300 seconds'))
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
        -- The count equation plus the exact sequence window
        -- covers every kind (a missing recorded entry, a
        -- missing or extra purge deletion, or an entry set not
        -- fully deleted by a close breaks it, and the primary
        -- key makes the window continuous); the per-kind checks
        -- pin the reflection itself: a previous append is the
        -- entry at the last sequence matching every fingerprint
        -- axis, a previous purge left no entry at or below its
        -- through sequence and no expired first remaining entry
        -- at its recorded instant. Genesis is the append case
        -- at sequence 1. A previous close cannot be followed
        -- at all: the deleted phase check above already
        -- rejected every update out of the tombstone.
        SELECT count(*), min(sequence), max(sequence)
            INTO entry_total, min_sequence, max_sequence
            FROM app.space_audit_log_entries
            WHERE space_id = NEW.space_id;
        IF entry_total + OLD.purged_count <> OLD.last_sequence
            OR (entry_total > 0
                AND (min_sequence <> OLD.first_sequence
                    OR max_sequence <> OLD.last_sequence))
            OR (OLD.last_operation_kind = 'append'
                AND NOT EXISTS (
                    SELECT 1
                    FROM app.space_audit_log_entries
                    WHERE space_id = NEW.space_id
                        AND sequence = OLD.last_sequence
                        AND source_kind
                            = OLD.last_operation_source_kind
                        AND source_operation_id
                            = OLD.last_operation_id
                        AND kind = OLD.last_operation_entry_kind
                        AND changed_fields_bits
                            IS NOT DISTINCT FROM
                            OLD.last_operation_changed_fields_bits
                        AND migration_mode IS NOT DISTINCT FROM
                            OLD.last_operation_migration_mode
                        AND failure_cause IS NOT DISTINCT FROM
                            OLD.last_operation_failure_cause
                        AND authorization_lost_side
                            IS NOT DISTINCT FROM
                            OLD.last_operation_authorization_lost_side
                        AND aborter IS NOT DISTINCT FROM
                            OLD.last_operation_aborter
                        AND cleanup_kind IS NOT DISTINCT FROM
                            OLD.last_operation_cleanup_kind
                        AND actor_kind
                            = OLD.last_operation_actor_kind
                        AND actor_account_id IS NOT DISTINCT FROM
                            OLD.last_operation_actor_account_id
                        AND item_id IS NOT DISTINCT FROM
                            OLD.last_operation_item_id
                        AND recovery_deadline IS NOT DISTINCT FROM
                            OLD.last_operation_recovery_deadline
                        AND occurred_at
                            = OLD.last_operation_recorded_at
                ))
            OR (OLD.last_operation_kind = 'purge'
                AND (EXISTS (
                        SELECT 1
                        FROM app.space_audit_log_entries
                        WHERE space_id = NEW.space_id
                            AND sequence
                                <= OLD.last_operation_through_sequence
                    )
                    OR EXISTS (
                        SELECT 1
                        FROM app.space_audit_log_entries
                        WHERE space_id = NEW.space_id
                            AND sequence = OLD.first_sequence
                            AND EXTRACT(EPOCH FROM (
                                    OLD.last_operation_recorded_at
                                    - occurred_at
                                )) >= 7776000
                    )))
        THEN
            PERFORM app.guard_fail();
        END IF;
        -- Pre-operation entry state for the operation being
        -- recorded, read before any entry write of this bundle
        -- while the head row lock serialises writers of this
        -- space. The operation identifier never reuses a
        -- tracked source identifier or the previous fingerprint,
        -- with exactly one exception: the second entry of one
        -- of the three lifecycle audit pairs a single source
        -- transaction emits (transfer_committed then
        -- over_limit_started, provider_deletion_started then
        -- over_limit_overdue, transfer_timed_out then
        -- over_limit_overdue). The second append must reuse
        -- the previous fingerprint identifier, source and
        -- recorded instant, the first entry must be the only
        -- tracked entry under that identifier and, by the
        -- previous-bundle check, the last tracked entry
        -- matching the fingerprint append of it; the issued
        -- sequence is then consecutive by construction. A
        -- reversed pair, a third entry under one identifier,
        -- or a pair half recorded after any intervening
        -- operation all fail here. An exact retry is a
        -- no-write outcome at the caller and must never reach
        -- this update, and reuse after the entry is purged or
        -- closed over is the caller permanent ledger's
        -- obligation. The tracked-entry ceiling is checked at
        -- record time, not only in the deferred validator:
        -- otherwise one transaction could append past the
        -- ceiling, issue the source effects, purge back under
        -- it, and commit with the over-ceiling append standing.
        -- Every append kind at or past the ceiling is
        -- rejected; the close is exempt unconditionally, so a
        -- full log can always be deleted. Purge requires
        -- exactly its recorded count of expired entries at the
        -- recorded instant (none expired is the no-write
        -- NoChange outcome).
        tracked_before := OLD.last_sequence - OLD.purged_count;
        SELECT count(*) INTO same_operation_total
            FROM app.space_audit_log_entries
            WHERE space_id = NEW.space_id
                AND source_operation_id = NEW.last_operation_id;
        IF (NEW.last_operation_kind = 'append'
                AND NEW.last_operation_id = OLD.last_operation_id
                AND NOT (
                    OLD.last_operation_kind = 'append'
                    AND same_operation_total = 1
                    AND NEW.last_operation_source_kind
                        = OLD.last_operation_source_kind
                    AND NEW.last_operation_recorded_at
                        = OLD.last_operation_recorded_at
                    AND (
                        (
                            OLD.last_operation_entry_kind
                                = 'transfer_committed'
                            AND NEW.last_operation_entry_kind
                                = 'over_limit_started'
                        )
                        OR (
                            OLD.last_operation_entry_kind
                                = 'provider_deletion_started'
                            AND NEW.last_operation_entry_kind
                                = 'over_limit_overdue'
                        )
                        OR (
                            OLD.last_operation_entry_kind
                                = 'transfer_timed_out'
                            AND NEW.last_operation_entry_kind
                                = 'over_limit_overdue'
                        )
                    )
                ))
            OR (NEW.last_operation_id <> OLD.last_operation_id
                AND same_operation_total > 0)
            OR (NEW.last_operation_kind <> 'append'
                AND NEW.last_operation_id = OLD.last_operation_id)
            OR (NEW.last_operation_kind = 'append'
                AND tracked_before >= OLD.max_tracked_entries)
        THEN
            PERFORM app.guard_fail();
        END IF;
        IF NEW.last_operation_kind = 'purge' THEN
            SELECT count(*) INTO eligible_total
                FROM app.space_audit_log_entries
                WHERE space_id = NEW.space_id
                    AND EXTRACT(EPOCH FROM (
                            NEW.last_operation_recorded_at
                            - occurred_at
                        )) >= 7776000;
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

CREATE TRIGGER trg_space_audit_logs_guard
    BEFORE INSERT OR UPDATE OR DELETE
    ON app.space_audit_logs
    FOR EACH ROW
    EXECUTE FUNCTION app.guard_space_audit_logs();

CREATE FUNCTION app.guard_space_audit_log_entries()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    head_phase text;
    head_max_tracked bigint;
    head_last_sequence bigint;
    head_kind text;
    head_recorded timestamptz;
    head_source_kind text;
    head_operation_id uuid;
    head_entry_kind text;
    head_changed_fields_bits bigint;
    head_migration_mode text;
    head_failure_cause text;
    head_authorization_lost_side text;
    head_aborter text;
    head_cleanup_kind text;
    head_actor_kind text;
    head_actor_account_id uuid;
    head_item_id uuid;
    head_recovery_deadline timestamptz;
    head_through_sequence bigint;
    tracked_total bigint;
BEGIN
    IF TG_OP = 'DELETE' THEN
        -- The only lawful deletions: an entry of the expired
        -- prefix under a purge operation recorded on the head
        -- just before it in protocol order, at or below the
        -- through sequence and past the fixed retention at the
        -- recorded purge instant; or any entry of the space
        -- under a close recorded just before it, which must
        -- delete the whole entry set in the same transaction
        -- (the deferred validator proves none remain at
        -- commit). Entries inside retention stay under purge,
        -- and no other operation deletes. A stale purge
        -- fingerprint left on the head after its transaction
        -- committed admits nothing further: every entry it
        -- could lawfully delete is already gone, and the first
        -- remaining entry was not expired at its instant, so
        -- by occurrence monotonicity none is. A stale close
        -- fingerprint likewise faces an empty entry set.
        SELECT phase, last_operation_kind,
               last_operation_recorded_at,
               last_operation_through_sequence
            INTO head_phase, head_kind, head_recorded,
                 head_through_sequence
            FROM app.space_audit_logs
            WHERE space_id = OLD.space_id FOR UPDATE;
        IF head_kind IS NULL
            OR NOT (
            (
                head_kind = 'purge'
                AND OLD.sequence <= head_through_sequence
                AND EXTRACT(EPOCH FROM (head_recorded - OLD.occurred_at))
                    >= 7776000
            )
            OR (
                head_kind = 'close'
                AND head_phase = 'deleted'
            )
            )
        THEN
            PERFORM app.guard_fail();
        END IF;
        RETURN OLD;
    ELSIF TG_OP = 'UPDATE' THEN
        -- Entries are immutable: no axis of a recorded audit
        -- event ever changes, in any phase.
        PERFORM app.guard_fail();
    ELSE
        IF NEW.occurred_at > clock_timestamp() + interval '60 seconds'
            OR NEW.occurred_at
                < clock_timestamp() - interval '300 seconds'
        THEN
            PERFORM app.guard_fail();
        END IF;
        -- Lock the head first (protocol order) so concurrent
        -- appends for one space serialise on the head row
        -- before either counts the ceiling or matches axes.
        SELECT phase, max_tracked_entries, last_sequence,
               last_operation_kind, last_operation_recorded_at,
               last_operation_source_kind, last_operation_id,
               last_operation_entry_kind,
               last_operation_changed_fields_bits,
               last_operation_migration_mode,
               last_operation_failure_cause,
               last_operation_authorization_lost_side,
               last_operation_aborter,
               last_operation_cleanup_kind,
               last_operation_actor_kind,
               last_operation_actor_account_id,
               last_operation_item_id,
               last_operation_recovery_deadline
            INTO head_phase, head_max_tracked, head_last_sequence,
                 head_kind, head_recorded,
                 head_source_kind, head_operation_id,
                 head_entry_kind,
                 head_changed_fields_bits,
                 head_migration_mode,
                 head_failure_cause,
                 head_authorization_lost_side,
                 head_aborter,
                 head_cleanup_kind,
                 head_actor_kind,
                 head_actor_account_id,
                 head_item_id,
                 head_recovery_deadline
            FROM app.space_audit_logs
            WHERE space_id = NEW.space_id FOR UPDATE;
        -- The entry must match the append operation recorded on
        -- the head just before it on every axis: sequence the
        -- head just issued, source, kind, auxiliary axes,
        -- actor, item, recovery deadline and occurrence instant
        -- equal to the recorded instant. A purge or close
        -- fingerprint admits no entry insert, so no append can
        -- land after the tombstone.
        IF head_phase IS DISTINCT FROM 'open'
            OR head_kind IS DISTINCT FROM 'append'
            OR head_last_sequence <> NEW.sequence
            OR head_source_kind <> NEW.source_kind
            OR head_operation_id <> NEW.source_operation_id
            OR head_entry_kind <> NEW.kind
            OR head_changed_fields_bits
                IS DISTINCT FROM NEW.changed_fields_bits
            OR head_migration_mode
                IS DISTINCT FROM NEW.migration_mode
            OR head_failure_cause
                IS DISTINCT FROM NEW.failure_cause
            OR head_authorization_lost_side
                IS DISTINCT FROM NEW.authorization_lost_side
            OR head_aborter IS DISTINCT FROM NEW.aborter
            OR head_cleanup_kind
                IS DISTINCT FROM NEW.cleanup_kind
            OR head_actor_kind <> NEW.actor_kind
            OR head_actor_account_id
                IS DISTINCT FROM NEW.actor_account_id
            OR head_item_id IS DISTINCT FROM NEW.item_id
            OR head_recovery_deadline
                IS DISTINCT FROM NEW.recovery_deadline
            OR head_recorded <> NEW.occurred_at
        THEN
            PERFORM app.guard_fail();
        END IF;
        -- Tracked-entry ceiling at insert time, under the head
        -- lock taken above, mirroring the head precondition:
        -- an append at or past the ceiling is rejected here as
        -- well. The close writes no entry row, so its ceiling
        -- exemption needs no branch here.
        SELECT count(*) INTO tracked_total
            FROM app.space_audit_log_entries
            WHERE space_id = NEW.space_id;
        IF tracked_total >= head_max_tracked THEN
            PERFORM app.guard_fail();
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_space_audit_log_entries_guard
    BEFORE INSERT OR UPDATE OR DELETE
    ON app.space_audit_log_entries
    FOR EACH ROW
    EXECUTE FUNCTION app.guard_space_audit_log_entries();

-- Deferred bundle validator. Runs at commit so each operation
-- bundle may write head and entries in protocol order inside
-- one transaction, but no committed state may violate it: the
-- tracked count plus the purged total equals the last issued
-- sequence with the exact continuous sequence window (the
-- deleted tombstone tracks nothing), the tracked count never
-- passes the immutable ceiling, occurrence instants never
-- decrease and stay inside the creation to last-occurrence
-- window with the genesis entry at the creation instant, two
-- entries under one source operation identifier form exactly
-- one of the three lifecycle audit pairs at consecutive
-- sequences with one source and one occurrence instant, the
-- generation is feasible for the recorded appends, purges and
-- close, and the last recorded operation is fully reflected
-- (an append fingerprint matching the last entry on every
-- axis, a purge fingerprint feasible at its recorded instant
-- under the fixed retention with its count exact against the
-- purge writes the generation implies, or a close fingerprint
-- over an empty entry set). The ceiling is a committed-state
-- invariant here, unlike a narrowing policy migration: the
-- policy is immutable in this slice, so no committed state
-- above the ceiling is ever lawful, and the instantaneous
-- head and entry checks keep every intermediate write inside
-- it as well. This validator alone is not the whole of domain
-- rehydrate: the history behind purged entries is ensured by
-- the transition guards at write time and is not rescanned
-- here, so validator plus guards plus the CHECK matrices
-- together mirror the committed state. The triggers sit on
-- the log tables only, so a space with no log head at all is
-- invisible here: space implies log is the caller's
-- transaction, not proven by this slice.
CREATE FUNCTION app.validate_space_audit_log()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    space_key uuid;
    head_phase text;
    head_max_tracked bigint;
    head_generation bigint;
    head_first_sequence bigint;
    head_last_sequence bigint;
    head_purged_count bigint;
    head_created timestamptz;
    head_last_occurred timestamptz;
    head_kind text;
    head_operation_id uuid;
    head_recorded timestamptz;
    head_source_kind text;
    head_entry_kind text;
    head_changed_fields_bits bigint;
    head_migration_mode text;
    head_failure_cause text;
    head_authorization_lost_side text;
    head_aborter text;
    head_cleanup_kind text;
    head_actor_kind text;
    head_actor_account_id uuid;
    head_item_id uuid;
    head_recovery_deadline timestamptz;
    head_purged_axis bigint;
    head_through_sequence bigint;
    entry_total bigint;
    min_sequence bigint;
    max_sequence bigint;
    purge_writes bigint;
BEGIN
    IF TG_OP = 'DELETE' THEN
        space_key := OLD.space_id;
    ELSE
        space_key := NEW.space_id;
    END IF;
    SELECT phase, max_tracked_entries,
           generation, first_sequence, last_sequence,
           purged_count, created_at, last_occurred_at,
           last_operation_kind, last_operation_id,
           last_operation_recorded_at, last_operation_source_kind,
           last_operation_entry_kind,
           last_operation_changed_fields_bits,
           last_operation_migration_mode,
           last_operation_failure_cause,
           last_operation_authorization_lost_side,
           last_operation_aborter,
           last_operation_cleanup_kind,
           last_operation_actor_kind,
           last_operation_actor_account_id,
           last_operation_item_id,
           last_operation_recovery_deadline,
           last_operation_purged_count,
           last_operation_through_sequence
        INTO head_phase, head_max_tracked,
             head_generation, head_first_sequence,
             head_last_sequence, head_purged_count, head_created,
             head_last_occurred, head_kind, head_operation_id,
             head_recorded, head_source_kind, head_entry_kind,
             head_changed_fields_bits,
             head_migration_mode,
             head_failure_cause,
             head_authorization_lost_side,
             head_aborter,
             head_cleanup_kind,
             head_actor_kind,
             head_actor_account_id,
             head_item_id,
             head_recovery_deadline,
             head_purged_axis,
             head_through_sequence
        FROM app.space_audit_logs
        WHERE space_id = space_key;
    SELECT count(*), min(sequence), max(sequence)
        INTO entry_total, min_sequence, max_sequence
        FROM app.space_audit_log_entries
        WHERE space_id = space_key;
    IF head_created IS NULL
        OR entry_total + head_purged_count <> head_last_sequence
            AND head_phase = 'open'
        OR (head_phase = 'deleted' AND entry_total <> 0)
        OR entry_total > head_max_tracked
        OR (entry_total > 0
            AND (min_sequence <> head_first_sequence
                OR max_sequence <> head_last_sequence))
        OR (entry_total = 0
            AND head_phase = 'open'
            AND head_purged_count <> head_last_sequence)
        OR head_generation < 1 + head_last_sequence
            + (CASE WHEN head_purged_count > 0 THEN 1 ELSE 0 END)
        OR head_generation
            > 1 + head_last_sequence + head_purged_count
        OR (head_phase = 'deleted' AND head_kind <> 'close')
        OR (head_phase = 'open' AND head_kind = 'close')
        OR EXISTS (
            SELECT 1
            FROM app.space_audit_log_entries
            WHERE space_id = space_key
                AND (occurred_at < head_created
                    OR occurred_at > head_last_occurred
                    OR (sequence = 1
                        AND occurred_at <> head_created)
                    OR (sequence = head_last_sequence
                        AND occurred_at <> head_last_occurred))
        )
        OR EXISTS (
            SELECT 1
            FROM app.space_audit_log_entries AS earlier
            JOIN app.space_audit_log_entries AS later
                ON later.space_id = earlier.space_id
                AND later.sequence = earlier.sequence + 1
            WHERE earlier.space_id = space_key
                AND later.occurred_at < earlier.occurred_at
        )
        OR EXISTS (
            SELECT 1
            FROM app.space_audit_log_entries AS earlier
            JOIN app.space_audit_log_entries AS later
                ON later.space_id = earlier.space_id
                AND later.source_operation_id
                    = earlier.source_operation_id
                AND later.sequence > earlier.sequence
            WHERE earlier.space_id = space_key
                AND NOT (
                    later.sequence = earlier.sequence + 1
                    AND later.source_kind = earlier.source_kind
                    AND later.occurred_at = earlier.occurred_at
                    AND (
                        (
                            earlier.kind = 'transfer_committed'
                            AND later.kind = 'over_limit_started'
                        )
                        OR (
                            earlier.kind
                                = 'provider_deletion_started'
                            AND later.kind = 'over_limit_overdue'
                        )
                        OR (
                            earlier.kind = 'transfer_timed_out'
                            AND later.kind = 'over_limit_overdue'
                        )
                    )
                )
        )
    THEN
        PERFORM app.guard_fail();
    END IF;
    IF head_kind = 'append' THEN
        IF NOT (EXISTS (
            SELECT 1
            FROM app.space_audit_log_entries
            WHERE space_id = space_key
                AND sequence = head_last_sequence
                AND source_kind = head_source_kind
                AND source_operation_id = head_operation_id
                AND kind = head_entry_kind
                AND changed_fields_bits
                    IS NOT DISTINCT FROM head_changed_fields_bits
                AND migration_mode
                    IS NOT DISTINCT FROM head_migration_mode
                AND failure_cause
                    IS NOT DISTINCT FROM head_failure_cause
                AND authorization_lost_side
                    IS NOT DISTINCT FROM
                    head_authorization_lost_side
                AND aborter IS NOT DISTINCT FROM head_aborter
                AND cleanup_kind
                    IS NOT DISTINCT FROM head_cleanup_kind
                AND actor_kind = head_actor_kind
                AND actor_account_id
                    IS NOT DISTINCT FROM head_actor_account_id
                AND item_id IS NOT DISTINCT FROM head_item_id
                AND recovery_deadline
                    IS NOT DISTINCT FROM head_recovery_deadline
                AND occurred_at = head_recorded
        )) THEN
            PERFORM app.guard_fail();
        END IF;
    ELSIF head_kind = 'purge' THEN
        -- Purge fingerprint feasible at its recorded instant
        -- under the fixed retention: the boundary instant (the
        -- last occurrence when the log emptied, creation while
        -- entries remain) plus retention does not pass the
        -- purge instant, the first remaining entry was not yet
        -- expired then, the purge identifier reuses no tracked
        -- source identifier, and the recorded count is exact
        -- against the purge writes the generation implies (each
        -- purge write removed at least one entry, and a single
        -- purge write removed the whole purged total).
        purge_writes := head_generation - 1 - head_last_sequence;
        IF purge_writes < 1
            OR head_purged_axis > head_purged_count
                - (purge_writes - 1)
            OR (purge_writes = 1
                AND head_purged_axis <> head_purged_count)
            OR EXISTS (
                SELECT 1
                FROM app.space_audit_log_entries
                WHERE space_id = space_key
                    AND source_operation_id = head_operation_id
            )
            OR EXISTS (
                SELECT 1
                FROM app.space_audit_log_entries
                WHERE space_id = space_key
                    AND sequence = head_first_sequence
                    AND EXTRACT(EPOCH FROM (
                            head_recorded - occurred_at
                        )) >= 7776000
            )
            OR (entry_total = 0
                AND EXTRACT(EPOCH FROM (
                        head_recorded - head_last_occurred
                    )) < 7776000)
            OR (entry_total > 0
                AND EXTRACT(EPOCH FROM (
                        head_recorded - head_created
                    )) < 7776000)
        THEN
            PERFORM app.guard_fail();
        END IF;
    ELSE
        -- Close fingerprint over the deleted tombstone: the
        -- entry set is empty (checked above) and the close
        -- identifier reuses no tracked source identifier,
        -- which the empty set already proves; the entry count
        -- equation is a CHECK on the head. Nothing further can
        -- be rescanned once the entries are gone.
        IF head_phase <> 'deleted' OR entry_total <> 0 THEN
            PERFORM app.guard_fail();
        END IF;
    END IF;
    RETURN NULL;
END;
$$;

CREATE CONSTRAINT TRIGGER trg_space_audit_logs_valid
    AFTER INSERT OR UPDATE ON app.space_audit_logs
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION app.validate_space_audit_log();

CREATE CONSTRAINT TRIGGER trg_space_audit_log_entries_valid
    AFTER INSERT OR UPDATE OR DELETE
    ON app.space_audit_log_entries
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION app.validate_space_audit_log();

COMMIT;
