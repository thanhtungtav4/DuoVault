-- DuetVault account security audit log schema, slice 0004.
-- DRAFT / NHAP: NOT APPLIED, NOT PARSER-VERIFIED.
-- Chua ap dung vao bat ky co so du lieu nao, chua duoc kiem chung
-- bang trinh phan tich cu phap cua PostgreSQL 17, va khong phai
-- bang chung cho bat ky cong kiem soat nao (khong tick gate, khong
-- phai bang chung G0/G1).
-- Target dialect: PostgreSQL 17, plain SQL only. Applies only
-- after slice 0001 and after slice 0002 (schema app, accounts,
-- account_devices and app.guard_fail must exist).
-- No roles, no grants, no migration runner, no dependencies here:
-- those belong to a later slice with a real database.
-- Identifiers are application-generated uuid values supplied
-- explicitly by the caller; every value is supplied, none implied.
-- All instants are timestamptz. Closed value sets are text plus
-- CHECK constraints. This slice stores identifiers, closed
-- source, kind, actor and subject codes, counters and instants
-- only: the server-side security audit log of one account, never
-- user-facing content and never credential or vault material.
-- One log head per account and one entry per recorded audit
-- event. The head is inserted directly in its post-genesis-append
-- state (generation 2, entry sequence 1 recorded); the empty
-- domain genesis is never a persisted row. The head
-- last-operation axes flatten the domain operation fingerprint
-- (append axes or purge axes) so each entry write of a bundle
-- can be matched against the operation recorded just before it.
-- State guards (end of file) enforce, in the database itself:
-- AA-B1 head genesis, CAS, phase transitions, previous-bundle
-- completeness, new-operation preconditions, immutable policy
-- and no head DELETE; AA-B2 entry insert matching the recorded
-- head append, the instantaneous tracked-entry ceiling and
-- device-subject existence; AA-B3 entry immutability and DELETE
-- only as the expired prefix of a recorded purge; AA-B4 the
-- closed CHECK matrices (34 kinds, source, actor, subject and
-- sub-axes); AA-B5 the deferred commit validator on both tables
-- including entry DELETE; AA-B6 slice conventions (uuid, clock
-- window at head creation, append occurrence and purge instant,
-- generic guard errors). Source-aggregate outcomes, assertion
-- minting, permanent deduplication, view permission and the
-- purge schedule are the caller's side; see design note.

BEGIN;

-- ---------------------------------------------------------------------
-- account_audit_logs: one head row per account. The head holds
-- the closed phase (open, closed, finished, deleted tombstone),
-- the immutable policy (tracked-entry ceiling and retention, no
-- default on either axis: the caller supplies the CTO values
-- explicitly), the CAS generation starting at 2 because genesis
-- is persisted only after the account_created append, the
-- sequence window (first tracked sequence is always the purged
-- total plus one), creation and last-occurrence instants, and
-- the last recorded operation flattened into append-only axes
-- (source, kind, sub-axes, actor, subject, sequence) or
-- purge-only axes (count, through sequence). There is no
-- updated_at: last_occurred_at and the recorded instant are
-- those axes. The deleted phase is a terminal tombstone: the
-- entry set is empty and only the counters, instants and purge
-- fingerprint remain, so an exact retry cannot resurrect it.
-- ---------------------------------------------------------------------
CREATE TABLE app.account_audit_logs (
    account_id uuid NOT NULL,
    phase text NOT NULL,
    max_tracked_entries bigint NOT NULL,
    retention_seconds bigint NOT NULL,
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
    last_operation_enrollment_method text,
    last_operation_was_primary boolean,
    last_operation_transfer_path text,
    last_operation_cancellation_channel text,
    last_operation_transfer_channel text,
    last_operation_failure_cause text,
    last_operation_actor_kind text,
    last_operation_actor_device_id uuid,
    last_operation_subject_kind text,
    last_operation_subject_id uuid,
    last_operation_sequence bigint,
    last_operation_purged_count bigint,
    last_operation_through_sequence bigint,
    CONSTRAINT pk_account_audit_logs
        PRIMARY KEY (account_id),
    CONSTRAINT fk_account_audit_logs_account
        FOREIGN KEY (account_id)
        REFERENCES app.accounts (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT ck_account_audit_logs_ids_not_nil CHECK (
        account_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND last_operation_id
            <> '00000000-0000-0000-0000-000000000000'::uuid
        AND (
            last_operation_actor_device_id IS NULL
            OR last_operation_actor_device_id
                <> '00000000-0000-0000-0000-000000000000'::uuid
        )
        AND (
            last_operation_subject_id IS NULL
            OR last_operation_subject_id
                <> '00000000-0000-0000-0000-000000000000'::uuid
        )
    ),
    CONSTRAINT ck_account_audit_logs_phase CHECK (
        phase IN ('open', 'closed', 'finished', 'deleted')
    ),
    CONSTRAINT ck_account_audit_logs_policy CHECK (
        max_tracked_entries BETWEEN 1 AND 50000
        AND retention_seconds BETWEEN 1 AND 31536000
    ),
    CONSTRAINT ck_account_audit_logs_generation
        CHECK (generation BETWEEN 2 AND 1000000000),
    CONSTRAINT ck_account_audit_logs_sequences CHECK (
        last_sequence BETWEEN 1 AND 1000000000
        AND purged_count BETWEEN 0 AND last_sequence
        AND first_sequence = purged_count + 1
    ),
    CONSTRAINT ck_account_audit_logs_last_occurred
        CHECK (last_occurred_at >= created_at),
    -- Phase against entry emptiness, from the counters alone:
    -- deleted is the emptied tombstone (at least the genesis and
    -- account_closed entries were recorded, so last_sequence is
    -- at least 2); closed and finished always still track at
    -- least one entry because emptying either phase moves the
    -- log to deleted in the same purge write; open may be empty
    -- after a purge and keeps appending.
    CONSTRAINT ck_account_audit_logs_phase_emptiness CHECK (
        (
            phase = 'deleted'
            AND purged_count = last_sequence
            AND last_sequence >= 2
        )
        OR (
            phase IN ('closed', 'finished')
            AND purged_count < last_sequence
        )
        OR phase = 'open'
    ),
    CONSTRAINT ck_account_audit_logs_operation_kind
        CHECK (last_operation_kind IN ('append', 'purge')),
    -- One uuid is never reused across the identifier spaces of
    -- the recorded operation: the operation identifier differs
    -- from the account and from the actor and subject
    -- identifiers it carries.
    CONSTRAINT ck_account_audit_logs_operation_ids_distinct CHECK (
        last_operation_id <> account_id
        AND (
            last_operation_actor_device_id IS NULL
            OR (
                last_operation_actor_device_id <> account_id
                AND last_operation_actor_device_id
                    <> last_operation_id
            )
        )
        AND (
            last_operation_subject_id IS NULL
            OR (
                last_operation_subject_id <> account_id
                AND last_operation_subject_id <> last_operation_id
            )
        )
    ),
    CONSTRAINT ck_account_audit_logs_operation_source_kind CHECK (
        last_operation_source_kind IS NULL
        OR last_operation_source_kind IN (
            'genesis', 'device', 'email_change',
            'cloud_connection', 'vault_backup',
            'vault_transfer', 'account_closure'
        )
    ),
    CONSTRAINT ck_account_audit_logs_operation_entry_kind CHECK (
        last_operation_entry_kind IS NULL
        OR last_operation_entry_kind IN (
            'account_created',
            'device_enrolled', 'device_revoked',
            'primary_transferred',
            'changed_with_old_email_access',
            'pending_change_initiated_without_old_email_access',
            'pending_change_cancelled',
            'pending_change_completed',
            'cloud_refresh_failing', 'cloud_recovered',
            'cloud_authorization_lost',
            'cloud_disconnected_by_owner', 'cloud_reconnected',
            'backup_configured', 'backup_disabled',
            'snapshot_started', 'snapshot_completed',
            'snapshot_failed', 'backup_cleanup_confirmed',
            'restore_started', 'restore_completed',
            'restore_aborted', 'restore_pin_expired',
            'transfer_initiated', 'transfer_stored_on_relay',
            'transfer_receipt_verified', 'transfer_completed',
            'transfer_cancelled', 'transfer_expired',
            'transfer_invalidated_destination_revoked',
            'transfer_failed',
            'transfer_relay_cleanup_confirmed',
            'account_closed', 'deletion_task_finished'
        )
    ),
    CONSTRAINT ck_account_audit_logs_operation_enrollment CHECK (
        last_operation_enrollment_method IS NULL
        OR last_operation_enrollment_method IN (
            'trusted_device_approval', 'recovery_key'
        )
    ),
    CONSTRAINT ck_account_audit_logs_operation_transfer_path CHECK (
        last_operation_transfer_path IS NULL
        OR last_operation_transfer_path IN (
            'direct_transfer', 'backup_restore'
        )
    ),
    CONSTRAINT ck_account_audit_logs_operation_cancellation CHECK (
        last_operation_cancellation_channel IS NULL
        OR last_operation_cancellation_channel IN (
            'trusted_device', 'old_email_otp'
        )
    ),
    CONSTRAINT ck_account_audit_logs_operation_transfer_channel
        CHECK (
            last_operation_transfer_channel IS NULL
            OR last_operation_transfer_channel IN (
                'local', 'realtime_relay', 'store_and_forward'
            )
        ),
    CONSTRAINT ck_account_audit_logs_operation_failure_cause CHECK (
        last_operation_failure_cause IS NULL
        OR last_operation_failure_cause IN (
            'integrity_mismatch',
            'destination_storage_insufficient',
            'channel_unavailable'
        )
    ),
    CONSTRAINT ck_account_audit_logs_operation_actor_kind CHECK (
        last_operation_actor_kind IS NULL
        OR last_operation_actor_kind IN ('account', 'system')
    ),
    CONSTRAINT ck_account_audit_logs_operation_subject_kind CHECK (
        last_operation_subject_kind IS NULL
        OR last_operation_subject_kind IN (
            'none', 'device', 'cloud_connection',
            'vault_snapshot', 'vault_transfer', 'account_closure'
        )
    ),
    -- Each sub-axis is present exactly on its one kind of an
    -- append operation and absent on every other append and on
    -- purge: a stale sub-axis from a previous operation can
    -- never survive into the next fingerprint.
    CONSTRAINT ck_account_audit_logs_operation_sub_axes CHECK (
        (last_operation_enrollment_method IS NOT NULL)
            = (last_operation_kind = 'append'
                AND last_operation_entry_kind = 'device_enrolled')
        AND (last_operation_was_primary IS NOT NULL)
            = (last_operation_kind = 'append'
                AND last_operation_entry_kind = 'device_revoked')
        AND (last_operation_transfer_path IS NOT NULL)
            = (last_operation_kind = 'append'
                AND last_operation_entry_kind
                    = 'primary_transferred')
        AND (last_operation_cancellation_channel IS NOT NULL)
            = (last_operation_kind = 'append'
                AND last_operation_entry_kind
                    = 'pending_change_cancelled')
        AND (last_operation_transfer_channel IS NOT NULL)
            = (last_operation_kind = 'append'
                AND last_operation_entry_kind
                    = 'transfer_initiated')
        AND (last_operation_failure_cause IS NOT NULL)
            = (last_operation_kind = 'append'
                AND last_operation_entry_kind = 'transfer_failed')
    ),
    -- Closed nullability matrix for the flattened fingerprint,
    -- one branch per operation kind. Every axis a branch
    -- requires carries an explicit IS NOT NULL: a bare
    -- comparison on a NULL axis yields NULL, and a CHECK passes
    -- on NULL, so the comparison alone would let a missing axis
    -- through. The append branch pins the sequence axis to the
    -- last issued sequence, the recorded instant to the last
    -- occurrence instant and the phase to the phase after
    -- appending that kind; the full source, kind, actor and
    -- subject matrix is proven on the entry row this fingerprint
    -- must match exactly at commit. The purge branch nulls every
    -- append axis and pins the through sequence to the purged
    -- total.
    CONSTRAINT ck_account_audit_logs_operation_matrix CHECK (
        (
            last_operation_kind = 'append'
            AND last_operation_source_kind IS NOT NULL
            AND last_operation_entry_kind IS NOT NULL
            AND last_operation_actor_kind IS NOT NULL
            AND last_operation_subject_kind IS NOT NULL
            AND last_operation_sequence IS NOT NULL
            AND last_operation_sequence = last_sequence
            AND last_operation_recorded_at = last_occurred_at
            AND last_operation_purged_count IS NULL
            AND last_operation_through_sequence IS NULL
            AND (
                (
                    last_operation_entry_kind = 'account_closed'
                    AND phase = 'closed'
                )
                OR (
                    last_operation_entry_kind
                        = 'deletion_task_finished'
                    AND phase = 'finished'
                )
                OR (
                    last_operation_entry_kind NOT IN (
                        'account_closed',
                        'deletion_task_finished'
                    )
                    AND phase = 'open'
                )
            )
            AND (
                (
                    last_operation_actor_kind = 'system'
                    AND last_operation_actor_device_id IS NULL
                )
                OR (
                    last_operation_actor_kind = 'account'
                    AND last_operation_actor_device_id IS NOT NULL
                    AND NOT (
                        last_operation_entry_kind
                            = 'pending_change_cancelled'
                        AND last_operation_cancellation_channel
                            = 'old_email_otp'
                    )
                )
                OR (
                    last_operation_actor_kind = 'account'
                    AND last_operation_actor_device_id IS NULL
                    AND last_operation_entry_kind
                        = 'pending_change_cancelled'
                    AND last_operation_cancellation_channel
                        = 'old_email_otp'
                )
            )
            AND (
                (last_operation_subject_kind = 'none')
                    = (last_operation_subject_id IS NULL)
            )
        )
        OR (
            last_operation_kind = 'purge'
            AND last_operation_source_kind IS NULL
            AND last_operation_entry_kind IS NULL
            AND last_operation_actor_kind IS NULL
            AND last_operation_actor_device_id IS NULL
            AND last_operation_subject_kind IS NULL
            AND last_operation_subject_id IS NULL
            AND last_operation_sequence IS NULL
            AND last_operation_purged_count IS NOT NULL
            AND last_operation_purged_count >= 1
            AND last_operation_purged_count <= purged_count
            AND last_operation_through_sequence IS NOT NULL
            AND last_operation_through_sequence = purged_count
            AND last_operation_recorded_at >= last_occurred_at
        )
    )
);

-- ---------------------------------------------------------------------
-- account_audit_log_entries: one entry per recorded audit event
-- of exactly one account, immutable once written and removed
-- only by the retention purge prefix. The payload is the closed
-- minimum: sequence, source kind and source operation
-- identifier, one of the 34 closed kinds with its sub-axis,
-- actor, subject and occurrence instant. The actor device
-- reference is composite so a device of another account can
-- never satisfy it, and it does not require the device entry
-- to still be active: a revoked device remains the actor of
-- its own revocation history. A device subject has no declared
-- foreign key (the subject identifier column is shared across
-- subject families); the entry guard checks its existence in
-- the device registry instead. Other subject families have no
-- table in the approved slices yet and carry no foreign key.
-- ---------------------------------------------------------------------
CREATE TABLE app.account_audit_log_entries (
    account_id uuid NOT NULL,
    sequence bigint NOT NULL,
    source_kind text NOT NULL,
    source_operation_id uuid NOT NULL,
    kind text NOT NULL,
    enrollment_method text,
    was_primary boolean,
    transfer_path text,
    cancellation_channel text,
    transfer_channel text,
    failure_cause text,
    actor_kind text NOT NULL,
    actor_device_id uuid,
    subject_kind text NOT NULL,
    subject_id uuid,
    occurred_at timestamptz NOT NULL,
    CONSTRAINT pk_account_audit_log_entries
        PRIMARY KEY (account_id, sequence),
    CONSTRAINT uq_account_audit_log_entries_source_operation
        UNIQUE (account_id, source_operation_id),
    CONSTRAINT fk_account_audit_log_entries_log
        FOREIGN KEY (account_id)
        REFERENCES app.account_audit_logs (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_account_audit_log_entries_actor_device
        FOREIGN KEY (account_id, actor_device_id)
        REFERENCES app.account_devices (account_id, device_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT ck_account_audit_log_entries_ids_not_nil CHECK (
        account_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND source_operation_id
            <> '00000000-0000-0000-0000-000000000000'::uuid
        AND (
            actor_device_id IS NULL
            OR actor_device_id
                <> '00000000-0000-0000-0000-000000000000'::uuid
        )
        AND (
            subject_id IS NULL
            OR subject_id
                <> '00000000-0000-0000-0000-000000000000'::uuid
        )
    ),
    CONSTRAINT ck_account_audit_log_entries_sequence
        CHECK (sequence BETWEEN 1 AND 1000000000),
    CONSTRAINT ck_account_audit_log_entries_source_kind CHECK (
        source_kind IN (
            'genesis', 'device', 'email_change',
            'cloud_connection', 'vault_backup',
            'vault_transfer', 'account_closure'
        )
    ),
    CONSTRAINT ck_account_audit_log_entries_kind CHECK (
        kind IN (
            'account_created',
            'device_enrolled', 'device_revoked',
            'primary_transferred',
            'changed_with_old_email_access',
            'pending_change_initiated_without_old_email_access',
            'pending_change_cancelled',
            'pending_change_completed',
            'cloud_refresh_failing', 'cloud_recovered',
            'cloud_authorization_lost',
            'cloud_disconnected_by_owner', 'cloud_reconnected',
            'backup_configured', 'backup_disabled',
            'snapshot_started', 'snapshot_completed',
            'snapshot_failed', 'backup_cleanup_confirmed',
            'restore_started', 'restore_completed',
            'restore_aborted', 'restore_pin_expired',
            'transfer_initiated', 'transfer_stored_on_relay',
            'transfer_receipt_verified', 'transfer_completed',
            'transfer_cancelled', 'transfer_expired',
            'transfer_invalidated_destination_revoked',
            'transfer_failed',
            'transfer_relay_cleanup_confirmed',
            'account_closed', 'deletion_task_finished'
        )
    ),
    CONSTRAINT ck_account_audit_log_entries_enrollment CHECK (
        enrollment_method IS NULL
        OR enrollment_method IN (
            'trusted_device_approval', 'recovery_key'
        )
    ),
    CONSTRAINT ck_account_audit_log_entries_transfer_path CHECK (
        transfer_path IS NULL
        OR transfer_path IN (
            'direct_transfer', 'backup_restore'
        )
    ),
    CONSTRAINT ck_account_audit_log_entries_cancellation CHECK (
        cancellation_channel IS NULL
        OR cancellation_channel IN (
            'trusted_device', 'old_email_otp'
        )
    ),
    CONSTRAINT ck_account_audit_log_entries_transfer_channel CHECK (
        transfer_channel IS NULL
        OR transfer_channel IN (
            'local', 'realtime_relay', 'store_and_forward'
        )
    ),
    CONSTRAINT ck_account_audit_log_entries_failure_cause CHECK (
        failure_cause IS NULL
        OR failure_cause IN (
            'integrity_mismatch',
            'destination_storage_insufficient',
            'channel_unavailable'
        )
    ),
    CONSTRAINT ck_account_audit_log_entries_actor_kind
        CHECK (actor_kind IN ('account', 'system')),
    CONSTRAINT ck_account_audit_log_entries_subject_kind CHECK (
        subject_kind IN (
            'none', 'device', 'cloud_connection',
            'vault_snapshot', 'vault_transfer', 'account_closure'
        )
    ),
    -- Each sub-axis is present exactly on its one kind and
    -- absent on every other kind.
    CONSTRAINT ck_account_audit_log_entries_sub_axes CHECK (
        (enrollment_method IS NOT NULL)
            = (kind = 'device_enrolled')
        AND (was_primary IS NOT NULL)
            = (kind = 'device_revoked')
        AND (transfer_path IS NOT NULL)
            = (kind = 'primary_transferred')
        AND (cancellation_channel IS NOT NULL)
            = (kind = 'pending_change_cancelled')
        AND (transfer_channel IS NOT NULL)
            = (kind = 'transfer_initiated')
        AND (failure_cause IS NOT NULL)
            = (kind = 'transfer_failed')
    ),
    -- The subject identifier is present exactly when the
    -- subject family is not none, and it never reuses the
    -- account or source operation identifier.
    CONSTRAINT ck_account_audit_log_entries_subject_id CHECK (
        (subject_kind = 'none') = (subject_id IS NULL)
        AND (
            subject_id IS NULL
            OR (
                subject_id <> account_id
                AND subject_id <> source_operation_id
            )
        )
    ),
    CONSTRAINT ck_account_audit_log_entries_ids_distinct CHECK (
        source_operation_id <> account_id
        AND (
            actor_device_id IS NULL
            OR (
                actor_device_id <> account_id
                AND actor_device_id <> source_operation_id
            )
        )
    ),
    CONSTRAINT ck_account_audit_log_entries_genesis_sequence CHECK (
        (kind = 'account_created') = (sequence = 1)
    ),
    -- Closed source, kind, actor and subject matrix, mirroring
    -- the domain entry-axes validation exactly: the source
    -- matches the kind family, the subject matches the kind,
    -- system kinds carry no actor device, account kinds carry
    -- one except the old-mailbox-otp cancellation, and genesis
    -- actor and subject are the same first device. Every
    -- required axis carries an explicit IS NOT NULL: a bare
    -- comparison on a NULL axis yields NULL, and a CHECK passes
    -- on NULL.
    CONSTRAINT ck_account_audit_log_entries_axes_matrix CHECK (
            (source_kind = 'genesis'
                AND kind = 'account_created'
                AND actor_kind = 'account'
                    AND actor_device_id IS NOT NULL
                AND subject_kind = 'device' AND subject_id IS NOT NULL
                AND actor_device_id = subject_id)
            OR (source_kind = 'device'
                AND kind IN (
                    'device_enrolled', 'device_revoked',
                    'primary_transferred')
                AND actor_kind = 'account'
                    AND actor_device_id IS NOT NULL
                AND subject_kind = 'device' AND subject_id IS NOT NULL)
            OR (source_kind = 'email_change'
                AND subject_kind = 'none' AND subject_id IS NULL
                AND ((kind IN (
                            'changed_with_old_email_access',
                            'pending_change_initiated_without_old_email_access')
                        AND actor_kind = 'account'
                            AND actor_device_id IS NOT NULL)
                    OR (kind = 'pending_change_cancelled'
                        AND cancellation_channel = 'trusted_device'
                        AND actor_kind = 'account'
                            AND actor_device_id IS NOT NULL)
                    OR (kind = 'pending_change_cancelled'
                        AND cancellation_channel = 'old_email_otp'
                        AND actor_kind = 'account' AND actor_device_id IS NULL)
                    OR (kind = 'pending_change_completed'
                        AND actor_kind = 'system' AND actor_device_id IS NULL)))
            OR (source_kind = 'cloud_connection'
                AND subject_kind = 'cloud_connection' AND subject_id IS NOT NULL
                AND ((kind IN (
                            'cloud_refresh_failing', 'cloud_recovered',
                            'cloud_authorization_lost')
                        AND actor_kind = 'system' AND actor_device_id IS NULL)
                    OR (kind IN (
                            'cloud_disconnected_by_owner',
                            'cloud_reconnected')
                        AND actor_kind = 'account'
                            AND actor_device_id IS NOT NULL)))
            OR (source_kind = 'vault_backup'
                AND ((kind IN ('backup_configured', 'backup_disabled')
                        AND actor_kind = 'account'
                            AND actor_device_id IS NOT NULL
                        AND subject_kind = 'none' AND subject_id IS NULL)
                    OR (kind IN (
                            'snapshot_started', 'snapshot_completed',
                            'snapshot_failed', 'restore_started',
                            'restore_completed', 'restore_aborted')
                        AND actor_kind = 'account'
                            AND actor_device_id IS NOT NULL
                        AND subject_kind = 'vault_snapshot'
                        AND subject_id IS NOT NULL)
                    OR (kind IN (
                            'backup_cleanup_confirmed',
                            'restore_pin_expired')
                        AND actor_kind = 'system' AND actor_device_id IS NULL
                        AND subject_kind = 'vault_snapshot'
                        AND subject_id IS NOT NULL)))
            OR (source_kind = 'vault_transfer'
                AND subject_kind = 'vault_transfer' AND subject_id IS NOT NULL
                AND ((kind IN (
                            'transfer_initiated',
                            'transfer_stored_on_relay',
                            'transfer_receipt_verified',
                            'transfer_completed', 'transfer_cancelled')
                        AND actor_kind = 'account'
                            AND actor_device_id IS NOT NULL)
                    OR (kind IN (
                            'transfer_expired',
                            'transfer_invalidated_destination_revoked',
                            'transfer_failed',
                            'transfer_relay_cleanup_confirmed')
                        AND actor_kind = 'system' AND actor_device_id IS NULL)))
            OR (source_kind = 'account_closure'
                AND subject_kind = 'account_closure' AND subject_id IS NOT NULL
                AND ((kind = 'account_closed' AND actor_kind = 'account'
                    AND actor_device_id IS NOT NULL)
                    OR (kind = 'deletion_task_finished'
                        AND actor_kind = 'system' AND actor_device_id IS NULL)))
    )
);

-- Each closing kind is recorded at most once in the life of a
-- log, even across purges of earlier entries: these partial
-- unique indexes are the final arbiter under concurrency.
-- They do not cap how far past a narrowed ceiling a closing
-- kind may land; the closing kinds are exempt from the ceiling
-- unconditionally, and exceeding it by at most two entries is
-- only the consequence when the log had not already exceeded
-- the ceiling before them (no policy narrowing).
CREATE UNIQUE INDEX uq_account_audit_log_entries_account_closed
    ON app.account_audit_log_entries (account_id)
    WHERE kind = 'account_closed';

CREATE UNIQUE INDEX uq_account_audit_log_entries_deletion_finished
    ON app.account_audit_log_entries (account_id)
    WHERE kind = 'deletion_task_finished';

-- Foreign-key support for the composite actor device reference;
-- system entries and the otp cancellation carry no actor device
-- and stay out of the index.
CREATE INDEX ix_account_audit_log_entries_actor_device
    ON app.account_audit_log_entries (account_id, actor_device_id)
    WHERE actor_device_id IS NOT NULL;

-- Device-subject history scan; other subject families stay out.
CREATE INDEX ix_account_audit_log_entries_subject_device
    ON app.account_audit_log_entries (account_id, subject_id)
    WHERE subject_kind = 'device';

-- ---------------------------------------------------------------------
-- State guards. Every guard raises the one generic message via
-- app.guard_fail from slice 0001 (no row values, no DETAIL):
-- callers map it to a generic public code and logs must still
-- redact identifiers and constraint names. Supplied instants
-- are bounded against the database clock at exactly three
-- points: head creation, append occurrence and purge instant,
-- each no more than 60 seconds ahead of, or 300 seconds behind,
-- the database clock, so a caller cannot future-date or
-- backdate its way past retention or the recorded-operation
-- axes; the database clock is the time truth. A transaction
-- that waits longer than that window must fail and retry with
-- a fresh instant; the no-write outcomes (exact retry,
-- NoChange purge) never write, so they are unaffected.
-- Write protocol inside one operation transaction: head first,
-- entries second (see design note for the lock order; the
-- genesis and device-enrolled entries are the one exception,
-- written after the source device entry they reference, still
-- before the final outbox and ledger writes). The
-- guards rely on that order: the head guard checks the
-- previous bundle and the pre-operation entry state, the entry
-- guard then matches each entry write against the head last
-- operation recorded just before it. Several appends in one
-- transaction repeat the CAS-plus-insert pair; the closing
-- append goes last because the phase guard admits no ordinary
-- append after it. Unique indexes are the final arbiter under
-- concurrency; no upsert anywhere, a conflict is a generic
-- rejection and the caller reclassifies in a fresh transaction.
-- ---------------------------------------------------------------------
CREATE FUNCTION app.guard_account_audit_logs()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    account_created timestamptz;
    entry_total bigint;
    min_sequence bigint;
    max_sequence bigint;
    eligible_total bigint;
    tracked_before bigint;
BEGIN
    IF TG_OP = 'DELETE' THEN
        PERFORM app.guard_fail();
    ELSIF TG_OP = 'INSERT' THEN
        -- Genesis head only, already in its post-append state:
        -- generation 2, open phase, first and last sequence 1,
        -- nothing purged, creation equal to last occurrence and
        -- to the recorded instant, and the append fingerprint
        -- of the account_created entry with actor and subject
        -- the same first device. The creation instant must equal
        -- the account creation instant (one genesis instant in
        -- the domain bundle), so a late genesis for an account
        -- created outside the clock window cannot be backdated
        -- or freshly dated into existence; a later backfill
        -- slice must replace this guard explicitly, never
        -- bypass it ad hoc.
        IF NEW.generation <> 2
            OR NEW.phase <> 'open'
            OR NEW.first_sequence <> 1
            OR NEW.last_sequence <> 1
            OR NEW.purged_count <> 0
            OR NEW.last_occurred_at <> NEW.created_at
            OR NEW.last_operation_kind <> 'append'
            OR NEW.last_operation_recorded_at <> NEW.created_at
            OR NEW.last_operation_source_kind <> 'genesis'
            OR NEW.last_operation_entry_kind <> 'account_created'
            OR NEW.last_operation_sequence <> 1
            OR NEW.last_operation_actor_kind <> 'account'
            OR NEW.last_operation_actor_device_id IS NULL
            OR NEW.last_operation_subject_kind <> 'device'
            OR NEW.last_operation_subject_id IS NULL
            OR NEW.last_operation_subject_id
                <> NEW.last_operation_actor_device_id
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
        -- generation exactly one step, and the counter and
        -- phase deltas exact per operation kind. An ordinary
        -- append stays open, account_closed moves open to
        -- closed, deletion_task_finished moves closed to
        -- finished, and no append leaves finished or deleted.
        -- A purge keeps the sequence and last occurrence, adds
        -- exactly its recorded count to the purged total, and
        -- moves an emptied closed or finished log to the
        -- deleted tombstone while an emptied open log stays
        -- open. The no-write outcomes never reach this update.
        IF NEW.account_id <> OLD.account_id
            OR NEW.max_tracked_entries <> OLD.max_tracked_entries
            OR NEW.retention_seconds <> OLD.retention_seconds
            OR NEW.created_at <> OLD.created_at
            OR NEW.generation <> OLD.generation + 1
            OR (NEW.last_operation_kind = 'append'
                AND (NEW.last_sequence <> OLD.last_sequence + 1
                    OR NEW.purged_count <> OLD.purged_count
                    OR NEW.first_sequence <> OLD.first_sequence
                    OR NEW.last_occurred_at
                        <> NEW.last_operation_recorded_at
                    OR NEW.last_occurred_at < OLD.last_occurred_at
                    OR NEW.last_operation_entry_kind
                        = 'account_created'
                    OR NOT (
                        (OLD.phase = 'open'
                            AND NEW.phase = 'open'
                            AND NEW.last_operation_entry_kind NOT IN (
                                'account_closed',
                                'deletion_task_finished'
                            ))
                        OR (OLD.phase = 'open'
                            AND NEW.phase = 'closed'
                            AND NEW.last_operation_entry_kind
                                = 'account_closed')
                        OR (OLD.phase = 'closed'
                            AND NEW.phase = 'finished'
                            AND NEW.last_operation_entry_kind
                                = 'deletion_task_finished')
                    )))
            OR (NEW.last_operation_kind = 'purge'
                AND (NEW.last_sequence <> OLD.last_sequence
                    OR NEW.last_occurred_at <> OLD.last_occurred_at
                    OR NEW.last_operation_purged_count IS NULL
                    OR NEW.purged_count <> OLD.purged_count
                        + NEW.last_operation_purged_count
                    OR NEW.last_operation_recorded_at
                        > clock_timestamp() + interval '60 seconds'
                    OR NEW.last_operation_recorded_at
                        < clock_timestamp() - interval '300 seconds'
                    OR NOT (
                        (NEW.purged_count < NEW.last_sequence
                            AND NEW.phase = OLD.phase
                            AND OLD.phase <> 'deleted')
                        OR (NEW.purged_count = NEW.last_sequence
                            AND OLD.phase = 'open'
                            AND NEW.phase = 'open')
                        OR (NEW.purged_count = NEW.last_sequence
                            AND OLD.phase IN ('closed', 'finished')
                            AND NEW.phase = 'deleted')
                    )))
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
        -- covers every kind (a missing recorded entry or a
        -- missing or extra purge deletion breaks it, and the
        -- primary key makes the window continuous); the
        -- per-kind checks pin the reflection itself: a previous
        -- append is the entry at the last sequence matching
        -- every fingerprint axis, a previous purge left no
        -- entry at or below its through sequence and no expired
        -- first remaining entry at its recorded instant.
        -- Genesis is the append case at sequence 1.
        SELECT count(*), min(sequence), max(sequence)
            INTO entry_total, min_sequence, max_sequence
            FROM app.account_audit_log_entries
            WHERE account_id = NEW.account_id;
        IF entry_total + OLD.purged_count <> OLD.last_sequence
            OR (entry_total > 0
                AND (min_sequence <> OLD.first_sequence
                    OR max_sequence <> OLD.last_sequence))
            OR (OLD.last_operation_kind = 'append'
                AND NOT EXISTS (
                    SELECT 1
                    FROM app.account_audit_log_entries
                    WHERE account_id = NEW.account_id
                        AND sequence = OLD.last_sequence
                        AND source_kind
                            = OLD.last_operation_source_kind
                        AND source_operation_id
                            = OLD.last_operation_id
                        AND kind = OLD.last_operation_entry_kind
                        AND enrollment_method IS NOT DISTINCT FROM
                            OLD.last_operation_enrollment_method
                        AND was_primary IS NOT DISTINCT FROM
                            OLD.last_operation_was_primary
                        AND transfer_path IS NOT DISTINCT FROM
                            OLD.last_operation_transfer_path
                        AND cancellation_channel
                            IS NOT DISTINCT FROM
                            OLD.last_operation_cancellation_channel
                        AND transfer_channel IS NOT DISTINCT FROM
                            OLD.last_operation_transfer_channel
                        AND failure_cause IS NOT DISTINCT FROM
                            OLD.last_operation_failure_cause
                        AND actor_kind
                            = OLD.last_operation_actor_kind
                        AND actor_device_id IS NOT DISTINCT FROM
                            OLD.last_operation_actor_device_id
                        AND subject_kind
                            = OLD.last_operation_subject_kind
                        AND subject_id IS NOT DISTINCT FROM
                            OLD.last_operation_subject_id
                        AND occurred_at
                            = OLD.last_operation_recorded_at
                ))
            OR (OLD.last_operation_kind = 'purge'
                AND (EXISTS (
                        SELECT 1
                        FROM app.account_audit_log_entries
                        WHERE account_id = NEW.account_id
                            AND sequence
                                <= OLD.last_operation_through_sequence
                    )
                    OR EXISTS (
                        SELECT 1
                        FROM app.account_audit_log_entries
                        WHERE account_id = NEW.account_id
                            AND sequence = OLD.first_sequence
                            AND EXTRACT(EPOCH FROM (
                                    OLD.last_operation_recorded_at
                                    - occurred_at
                                )) >= OLD.retention_seconds
                    )))
        THEN
            PERFORM app.guard_fail();
        END IF;
        -- Pre-operation entry state for the operation being
        -- recorded, read before any entry write of this bundle
        -- while the head row lock serialises writers of this
        -- account. The operation identifier never reuses the
        -- previous fingerprint or a tracked source identifier:
        -- an exact retry is a no-write outcome at the caller
        -- and must never reach this update, and reuse after the
        -- entry is purged is the caller permanent ledger's
        -- obligation. The tracked-entry ceiling is checked at
        -- record time, not only in the deferred validator:
        -- otherwise one transaction could append past the
        -- ceiling, issue the source effects, purge back under
        -- it, and commit with the over-ceiling append standing.
        -- An ordinary kind at or past the ceiling is rejected;
        -- the two closing kinds are exempt unconditionally,
        -- mirroring the domain may_exceed_cap(), so even a log
        -- already past a narrowed ceiling can never wedge
        -- account closure or the deletion task. Each closing
        -- kind still occurs at most once (partial unique
        -- indexes); exceeding the ceiling by at most two
        -- entries is only the consequence when the log had not
        -- already exceeded it before them, not a cap. Purge
        -- requires exactly its recorded count of expired
        -- entries at the recorded instant (none expired is the
        -- no-write NoChange
        -- outcome). Eligibility compares epoch seconds so the
        -- retention addition cannot overflow an interval.
        tracked_before := OLD.last_sequence - OLD.purged_count;
        IF NEW.last_operation_id = OLD.last_operation_id
            OR EXISTS (
                SELECT 1
                FROM app.account_audit_log_entries
                WHERE account_id = NEW.account_id
                    AND source_operation_id = NEW.last_operation_id
            )
            OR (NEW.last_operation_kind = 'append'
                AND NEW.last_operation_entry_kind NOT IN (
                        'account_closed',
                        'deletion_task_finished'
                    )
                AND tracked_before >= OLD.max_tracked_entries)
        THEN
            PERFORM app.guard_fail();
        END IF;
        IF NEW.last_operation_kind = 'purge' THEN
            SELECT count(*) INTO eligible_total
                FROM app.account_audit_log_entries
                WHERE account_id = NEW.account_id
                    AND EXTRACT(EPOCH FROM (
                            NEW.last_operation_recorded_at
                            - occurred_at
                        )) >= NEW.retention_seconds;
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

CREATE TRIGGER trg_account_audit_logs_guard
    BEFORE INSERT OR UPDATE OR DELETE
    ON app.account_audit_logs
    FOR EACH ROW
    EXECUTE FUNCTION app.guard_account_audit_logs();

CREATE FUNCTION app.guard_account_audit_log_entries()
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
    head_source_kind text;
    head_operation_id uuid;
    head_entry_kind text;
    head_enrollment_method text;
    head_was_primary boolean;
    head_transfer_path text;
    head_cancellation_channel text;
    head_transfer_channel text;
    head_failure_cause text;
    head_actor_kind text;
    head_actor_device_id uuid;
    head_subject_kind text;
    head_subject_id uuid;
    head_through_sequence bigint;
    tracked_total bigint;
BEGIN
    IF TG_OP = 'DELETE' THEN
        -- The only lawful deletion: an entry of the expired
        -- prefix under a purge operation recorded on the head
        -- just before it in protocol order, at or below the
        -- through sequence and past retention at the recorded
        -- purge instant. Entries inside retention stay, and no
        -- other operation deletes.
        SELECT retention_seconds, last_operation_kind,
               last_operation_recorded_at,
               last_operation_through_sequence
            INTO head_retention, head_kind, head_recorded,
                 head_through_sequence
            FROM app.account_audit_logs
            WHERE account_id = OLD.account_id FOR UPDATE;
        IF head_kind IS DISTINCT FROM 'purge'
            OR OLD.sequence > head_through_sequence
            OR EXTRACT(EPOCH FROM (head_recorded - OLD.occurred_at))
                < head_retention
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
        -- appends for one account serialise on the head row
        -- before either counts the ceiling or matches axes.
        SELECT max_tracked_entries, last_sequence,
               last_operation_kind, last_operation_recorded_at,
               last_operation_source_kind, last_operation_id,
               last_operation_entry_kind,
               last_operation_enrollment_method,
               last_operation_was_primary,
               last_operation_transfer_path,
               last_operation_cancellation_channel,
               last_operation_transfer_channel,
               last_operation_failure_cause,
               last_operation_actor_kind,
               last_operation_actor_device_id,
               last_operation_subject_kind,
               last_operation_subject_id
            INTO head_max_tracked, head_last_sequence,
                 head_kind, head_recorded,
                 head_source_kind, head_operation_id,
                 head_entry_kind,
                 head_enrollment_method,
                 head_was_primary,
                 head_transfer_path,
                 head_cancellation_channel,
                 head_transfer_channel,
                 head_failure_cause,
                 head_actor_kind,
                 head_actor_device_id,
                 head_subject_kind,
                 head_subject_id
            FROM app.account_audit_logs
            WHERE account_id = NEW.account_id FOR UPDATE;
        -- The entry must match the append operation recorded on
        -- the head just before it on every axis: sequence the
        -- head just issued, source, kind, sub-axes, actor,
        -- subject and occurrence instant equal to the recorded
        -- instant.
        IF head_kind IS DISTINCT FROM 'append'
            OR head_last_sequence <> NEW.sequence
            OR head_source_kind <> NEW.source_kind
            OR head_operation_id <> NEW.source_operation_id
            OR head_entry_kind <> NEW.kind
            OR head_enrollment_method
                IS DISTINCT FROM NEW.enrollment_method
            OR head_was_primary IS DISTINCT FROM NEW.was_primary
            OR head_transfer_path
                IS DISTINCT FROM NEW.transfer_path
            OR head_cancellation_channel
                IS DISTINCT FROM NEW.cancellation_channel
            OR head_transfer_channel
                IS DISTINCT FROM NEW.transfer_channel
            OR head_failure_cause
                IS DISTINCT FROM NEW.failure_cause
            OR head_actor_kind <> NEW.actor_kind
            OR head_actor_device_id
                IS DISTINCT FROM NEW.actor_device_id
            OR head_subject_kind <> NEW.subject_kind
            OR head_subject_id IS DISTINCT FROM NEW.subject_id
            OR head_recorded <> NEW.occurred_at
        THEN
            PERFORM app.guard_fail();
        END IF;
        -- A device subject must exist in the device registry of
        -- this account (the shared subject column carries no
        -- declared foreign key). Existence only: a revoked
        -- device remains a lawful subject of its own history.
        IF NEW.subject_kind = 'device'
            AND NOT EXISTS (
                SELECT 1 FROM app.account_devices
                WHERE account_id = NEW.account_id
                    AND device_id = NEW.subject_id
            )
        THEN
            PERFORM app.guard_fail();
        END IF;
        -- Tracked-entry ceiling at insert time, under the head
        -- lock taken above, mirroring the head precondition: an
        -- ordinary kind at or past the ceiling is rejected here
        -- as well; the two closing kinds are exempt
        -- unconditionally, with no max-plus-two cap, even when
        -- a narrowed policy left the log already past it.
        SELECT count(*) INTO tracked_total
            FROM app.account_audit_log_entries
            WHERE account_id = NEW.account_id;
        IF (NEW.kind NOT IN (
                    'account_closed', 'deletion_task_finished'
                )
                AND tracked_total >= head_max_tracked)
        THEN
            PERFORM app.guard_fail();
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_account_audit_log_entries_guard
    BEFORE INSERT OR UPDATE OR DELETE
    ON app.account_audit_log_entries
    FOR EACH ROW
    EXECUTE FUNCTION app.guard_account_audit_log_entries();

-- Deferred bundle validator. Runs at commit so each operation
-- bundle may write head and entries in protocol order inside
-- one transaction, but no committed state may violate it: the
-- tracked count plus the purged total equals the last issued
-- sequence with the exact continuous sequence window, occurrence
-- instants never decrease and stay inside the creation to
-- last-occurrence window, a deleted log is empty with a purge
-- fingerprint, the closing kinds sit only where
-- the phase admits them, the generation is feasible for the
-- recorded appends and purges, and the last recorded operation
-- is fully reflected (an append fingerprint matching the last
-- entry on every axis, or a purge fingerprint feasible at its
-- recorded instant under the stored retention with its count
-- exact against the purge writes the generation implies). The
-- validator deliberately carries no phase ceiling: after an
-- explicit policy migration narrows the tracked-entry ceiling,
-- a log may temporarily track more entries than the new ceiling
-- (domain rehydrate admits that state) and must stay able to
-- purge gradually back under it, so a commit-time ceiling here
-- would brick every purge that does not cross the new ceiling
-- in one write. The ceiling is enforced only instantaneously at
-- append time, in the head precondition and the entry insert
-- guard, never as a committed-state invariant. This
-- validator alone is not the whole of domain rehydrate: the
-- generation floor when entries were purged and the full
-- history behind a purged closing entry are ensured by the
-- transition guards at write time and are not rescanned here,
-- so validator plus guards plus the CHECK matrices together
-- mirror the committed state. The triggers sit on the log
-- tables only, so an account with no log head at all is
-- invisible here: account implies log is the caller's
-- transaction, not proven by this slice.
CREATE FUNCTION app.validate_account_audit_log()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    account_key uuid;
    head_phase text;
    head_retention bigint;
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
    head_enrollment_method text;
    head_was_primary boolean;
    head_transfer_path text;
    head_cancellation_channel text;
    head_transfer_channel text;
    head_failure_cause text;
    head_actor_kind text;
    head_actor_device_id uuid;
    head_subject_kind text;
    head_subject_id uuid;
    head_purged_axis bigint;
    head_through_sequence bigint;
    entry_total bigint;
    min_sequence bigint;
    max_sequence bigint;
    purge_writes bigint;
BEGIN
    IF TG_OP = 'DELETE' THEN
        account_key := OLD.account_id;
    ELSE
        account_key := NEW.account_id;
    END IF;
    SELECT phase, retention_seconds,
           generation, first_sequence, last_sequence,
           purged_count, created_at, last_occurred_at,
           last_operation_kind, last_operation_id,
           last_operation_recorded_at, last_operation_source_kind,
           last_operation_entry_kind,
           last_operation_enrollment_method,
           last_operation_was_primary,
           last_operation_transfer_path,
           last_operation_cancellation_channel,
           last_operation_transfer_channel,
           last_operation_failure_cause,
           last_operation_actor_kind,
           last_operation_actor_device_id,
           last_operation_subject_kind,
           last_operation_subject_id,
           last_operation_purged_count,
           last_operation_through_sequence
        INTO head_phase, head_retention,
             head_generation, head_first_sequence,
             head_last_sequence, head_purged_count, head_created,
             head_last_occurred, head_kind, head_operation_id,
             head_recorded, head_source_kind, head_entry_kind,
             head_enrollment_method, head_was_primary,
             head_transfer_path, head_cancellation_channel,
             head_transfer_channel, head_failure_cause,
             head_actor_kind, head_actor_device_id,
             head_subject_kind, head_subject_id, head_purged_axis,
             head_through_sequence
        FROM app.account_audit_logs
        WHERE account_id = account_key;
    SELECT count(*), min(sequence), max(sequence)
        INTO entry_total, min_sequence, max_sequence
        FROM app.account_audit_log_entries
        WHERE account_id = account_key;
    IF head_created IS NULL
        OR entry_total + head_purged_count <> head_last_sequence
        OR (entry_total > 0
            AND (min_sequence <> head_first_sequence
                OR max_sequence <> head_last_sequence))
        OR (entry_total = 0
            AND head_purged_count <> head_last_sequence)
        OR head_generation < head_last_sequence + 1
        OR head_generation
            > head_last_sequence + 1 + head_purged_count
        OR (head_phase = 'deleted'
            AND (entry_total <> 0 OR head_kind <> 'purge'))
        OR EXISTS (
            SELECT 1
            FROM app.account_audit_log_entries
            WHERE account_id = account_key
                AND (occurred_at < head_created
                    OR occurred_at > head_last_occurred
                    OR (sequence = head_last_sequence
                        AND occurred_at <> head_last_occurred))
        )
        OR EXISTS (
            SELECT 1
            FROM app.account_audit_log_entries AS earlier
            JOIN app.account_audit_log_entries AS later
                ON later.account_id = earlier.account_id
                AND later.sequence = earlier.sequence + 1
            WHERE earlier.account_id = account_key
                AND later.occurred_at < earlier.occurred_at
        )
        OR EXISTS (
            SELECT 1
            FROM app.account_audit_log_entries
            WHERE account_id = account_key
                AND ((head_phase = 'open'
                        AND kind IN (
                            'account_closed',
                            'deletion_task_finished'
                        ))
                    OR (head_phase = 'closed'
                        AND kind = 'deletion_task_finished')
                    OR (kind = 'account_closed'
                        AND sequence <> head_last_sequence
                        AND NOT (
                            sequence = head_last_sequence - 1
                            AND EXISTS (
                                SELECT 1
                                FROM app.account_audit_log_entries
                                WHERE account_id = account_key
                                    AND sequence
                                        = head_last_sequence
                                    AND kind
                                        = 'deletion_task_finished'
                            )
                        ))
                    OR (kind = 'deletion_task_finished'
                        AND (sequence <> head_last_sequence
                            OR (head_purged_count < 2
                                AND NOT EXISTS (
                                    SELECT 1
                                    FROM app.account_audit_log_entries
                                    WHERE account_id = account_key
                                        AND sequence
                                            = head_last_sequence - 1
                                        AND kind
                                            = 'account_closed'
                                )))))
        )
    THEN
        PERFORM app.guard_fail();
    END IF;
    IF head_kind = 'append' THEN
        IF NOT (EXISTS (
            SELECT 1
            FROM app.account_audit_log_entries
            WHERE account_id = account_key
                AND sequence = head_last_sequence
                AND source_kind = head_source_kind
                AND source_operation_id = head_operation_id
                AND kind = head_entry_kind
                AND enrollment_method
                    IS NOT DISTINCT FROM head_enrollment_method
                AND was_primary
                    IS NOT DISTINCT FROM head_was_primary
                AND transfer_path
                    IS NOT DISTINCT FROM head_transfer_path
                AND cancellation_channel
                    IS NOT DISTINCT FROM head_cancellation_channel
                AND transfer_channel
                    IS NOT DISTINCT FROM head_transfer_channel
                AND failure_cause
                    IS NOT DISTINCT FROM head_failure_cause
                AND actor_kind = head_actor_kind
                AND actor_device_id
                    IS NOT DISTINCT FROM head_actor_device_id
                AND subject_kind = head_subject_kind
                AND subject_id
                    IS NOT DISTINCT FROM head_subject_id
                AND occurred_at = head_recorded
        )) THEN
            PERFORM app.guard_fail();
        END IF;
    ELSE
        -- Purge fingerprint feasible at its recorded instant
        -- under the stored retention: the boundary instant (the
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
                FROM app.account_audit_log_entries
                WHERE account_id = account_key
                    AND source_operation_id = head_operation_id
            )
            OR EXISTS (
                SELECT 1
                FROM app.account_audit_log_entries
                WHERE account_id = account_key
                    AND sequence = head_first_sequence
                    AND EXTRACT(EPOCH FROM (
                            head_recorded - occurred_at
                        )) >= head_retention
            )
            OR (entry_total = 0
                AND EXTRACT(EPOCH FROM (
                        head_recorded - head_last_occurred
                    )) < head_retention)
            OR (entry_total > 0
                AND EXTRACT(EPOCH FROM (
                        head_recorded - head_created
                    )) < head_retention)
        THEN
            PERFORM app.guard_fail();
        END IF;
    END IF;
    RETURN NULL;
END;
$$;

CREATE CONSTRAINT TRIGGER trg_account_audit_logs_valid
    AFTER INSERT OR UPDATE ON app.account_audit_logs
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION app.validate_account_audit_log();

CREATE CONSTRAINT TRIGGER trg_account_audit_log_entries_valid
    AFTER INSERT OR UPDATE OR DELETE
    ON app.account_audit_log_entries
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION app.validate_account_audit_log();

COMMIT;
