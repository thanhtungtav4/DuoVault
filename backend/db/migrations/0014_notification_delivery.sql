-- DuetVault notification delivery schema, slice 0014.
-- DRAFT / NHAP: NOT APPLIED, NOT PARSER-VERIFIED.
-- Chua ap dung vao bat ky co so du lieu nao, chua duoc kiem chung
-- bang trinh phan tich cu phap cua PostgreSQL 17, va khong phai
-- bang chung cho bat ky cong kiem soat nao (khong tick gate, khong
-- phai bang chung G0/G1).
-- Target dialect: PostgreSQL 17, plain SQL only. Applies only
-- after slice 0001 (schema app, accounts, spaces and
-- app.guard_fail must exist). No ALTER: this slice only adds its
-- two tables, four indexes, guard and validator functions and
-- their triggers, and touches no outbox row of slice 0001.
-- No roles, no grants, no migration runner, no dependencies here:
-- those belong to a later slice with a real database.
-- Identifiers are application-generated uuid values supplied
-- explicitly by the caller; every value is supplied, none implied.
-- All instants are timestamptz at whole seconds. Closed value
-- sets are text plus CHECK constraints, and no Unknown value of
-- any domain enum has a literal. This slice stores one delivery
-- row per (source effect, pinned recipient) pair, flattening the
-- domain NotificationDelivery record and its last operation
-- fingerprint, plus one child row per undeleted obligation of a
-- closure result. The channel, the priority and the eligibility
-- class are derived in closed form from the kind and recipient
-- axes and are never stored as independent columns (the claim
-- fingerprint records the eligibility class the caller asserted,
-- checked exact against the derived class). It stores no
-- updated_at and never an address, a credential, a provider
-- message, a template, a payload or any user-facing content:
-- dispatch resolves the address outside this schema.
-- State guards (end of file) enforce, in the database itself:
-- ND-B1 genesis insert only (pending, generation 1, attempt 0,
-- next attempt at the occurred instant, no last operation, the
-- created instant inside the database clock window); ND-B2 CAS
-- update exactly one generation step with a fresh operation
-- identifier distinct from the recorded one, the source and the
-- delivery, the genesis axes immutable, the operation instant
-- never moving backwards inside the database clock window, in
-- exactly one of five closed transitions -- claim from a due
-- pending or retry row or reclaiming an expired claim (the
-- reclaimed final attempt dead-letters instead; the recorded
-- eligibility observation instant equals the claim instant
-- exactly, zero tolerance, so a stale observation from enqueue
-- or a previous attempt can never dispatch to a recipient
-- revoked, departed or superseded since), record outcome
-- of the current claim only (delivered, retry with the exact
-- backoff, jitter bound and retry-after floor, dead letter,
-- suppression of an unreachable recipient, or expiry when the
-- computed schedule passes the delivery age), suppress a
-- non-terminal row under the closed reason matrix, observe time
-- (expiry past the delivery age, dead letter of an expired
-- final claim), and purge a terminal row past its retention
-- into a tombstone keeping the dedupe key, kind, recipient,
-- attempt count, terminal instant and terminal summary -- with
-- DELETE blocked on both tables, the child rows immutable and
-- insertable only inside the genesis bundle, and the no-write
-- exact-retry and no-change outcomes never reaching an update;
-- ND-B3 the delivery guard reads no other table (the child
-- guard reads only its parent row under a share lock to pin the
-- genesis bundle; authority is the caller's side); ND-B4 the
-- write protocol and lock order the guards rely on (ledger
-- heads of layers 1, 2, 4, 4b, 4c and 4d locked before the
-- layer 5 source aggregates, then the delivery rows in
-- ascending delivery identifier order with each undeleted child
-- row directly after its parent, and audit, outbox and
-- operation-ledger entries only after that; see design note);
-- ND-B5 the deferred commit validator on both tables (child
-- rows present exactly for a closure result with undeleted
-- obligations, absent for every other kind and for a completed
-- closure, judged on every queued snapshot; no operation
-- ledger entry is demanded of this slice); ND-B6 slice
-- conventions (uuid, clock window at the genesis and update
-- points, generic guard errors, no defaults, no secret or
-- content columns, checked statically by inventory, hash and
-- marker).
-- Enqueue authority, recipient pinning and fan-out, eligibility
-- of the real recipient at claim time, address resolution at
-- dispatch, provider behaviour and every effect of a transition
-- are the caller's side; see design note.

BEGIN;

-- ---------------------------------------------------------------------
-- notification_deliveries: one row per pinned recipient of one
-- source notification effect, flattening the domain
-- NotificationDelivery record. The delivery identifier is the
-- primary key; the source operation identifier is an opaque uuid
-- with no foreign key (ten source families own it, no table in
-- this schema does). The kind axes flatten the closed kind
-- union: the notify target only for the lifecycle, item deletion
-- and upload families, the variant only for the address-change,
-- device, cloud and backup families, the subkind closed per
-- source (null for device and closure, and for the counterparts
-- variant, which carries the destination identity axis instead),
-- the subject, from, to and primary device axes and the
-- destination identity axis opaque uuid values, and the closure
-- outcome only for the closure family. The recipient account and
-- the context space or account are foreign keys; the recipient
-- device, identity and closure axes are opaque. The policy
-- snapshot is stored with the row under the domain validate
-- ranges and the CTO ceilings. The state matrix is two-way by
-- state kind across the attempt count, schedule, claim, failure,
-- suppression and terminal axes, with the terminal summary kind
-- present only on the purged tombstone. The last-operation
-- matrix is two-way by kind across its nullable axes and pins
-- the fingerprint exact against the state it produced, including
-- the exact backoff, jitter bound and retry schedule of a
-- recorded failure; the feasible generation check carries the
-- exact floor and ceiling of the domain feasible write range
-- for each state, kind, attempt count and policy. The dedupe
-- unique index below is the enqueue key; three partial worker
-- indexes scan due, claim-expired and purgeable rows.
-- ---------------------------------------------------------------------
CREATE TABLE app.notification_deliveries (
    delivery_id uuid NOT NULL,
    source_kind text NOT NULL,
    source_operation_id uuid NOT NULL,
    notify_target text,
    variant_kind text,
    subkind text,
    kind_subject_device_id uuid,
    kind_from_device_id uuid,
    kind_to_device_id uuid,
    kind_primary_device_id uuid,
    kind_to_identity_id uuid,
    closure_outcome text,
    recipient_kind text NOT NULL,
    recipient_account_id uuid NOT NULL,
    recipient_device_id uuid,
    recipient_identity_id uuid,
    recipient_closure_id uuid,
    context_kind text NOT NULL,
    context_space_id uuid,
    context_account_id uuid,
    policy_max_attempts bigint NOT NULL,
    policy_initial_backoff_seconds bigint NOT NULL,
    policy_max_backoff_seconds bigint NOT NULL,
    policy_jitter_percent bigint NOT NULL,
    policy_claim_ttl_seconds bigint NOT NULL,
    policy_max_delivery_age_seconds bigint NOT NULL,
    policy_terminal_retention_seconds bigint NOT NULL,
    occurred_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL,
    state_kind text NOT NULL,
    attempt_count bigint NOT NULL,
    next_attempt_at timestamptz,
    claim_id uuid,
    claimed_at timestamptz,
    claim_expires_at timestamptz,
    failure_kind text,
    failure_retry_after_seconds bigint,
    suppression_reason text,
    terminal_at timestamptz,
    terminal_kind text,
    generation bigint NOT NULL,
    last_operation_id uuid,
    last_operation_kind text,
    last_operation_at timestamptz,
    last_claim_id uuid,
    last_eligibility_class text,
    last_observed_at timestamptz,
    last_attempt bigint,
    last_claim_expires_at timestamptz,
    last_reclaimed_attempt bigint,
    last_outcome_kind text,
    last_failure_kind text,
    last_failure_retry_after_seconds bigint,
    last_jitter_seconds bigint,
    last_applied_backoff_seconds bigint,
    last_next_attempt_at timestamptz,
    last_reason text,
    last_attempts_done bigint,
    resulting_generation bigint,
    CONSTRAINT pk_notification_deliveries
        PRIMARY KEY (delivery_id),
    CONSTRAINT fk_notification_deliveries_recipient_account
        FOREIGN KEY (recipient_account_id)
        REFERENCES app.accounts (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_notification_deliveries_context_space
        FOREIGN KEY (context_space_id)
        REFERENCES app.spaces (space_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_notification_deliveries_context_account
        FOREIGN KEY (context_account_id)
        REFERENCES app.accounts (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT ck_notification_deliveries_ids_not_nil CHECK (
        delivery_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND source_operation_id <>
            '00000000-0000-0000-0000-000000000000'::uuid
        AND kind_subject_device_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND kind_from_device_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND kind_to_device_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND kind_primary_device_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND kind_to_identity_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND recipient_account_id <>
            '00000000-0000-0000-0000-000000000000'::uuid
        AND recipient_device_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND recipient_identity_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND recipient_closure_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND context_space_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND context_account_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND claim_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND last_operation_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND last_claim_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND delivery_id <> source_operation_id
    ),
    -- The policy snapshot under the domain validate ranges and
    -- the CTO ceilings: at most eight attempts, the initial
    -- backoff inside a minute, the backoff ceiling at least the
    -- initial backoff and at most six hours, jitter at most a
    -- fifth of the backoff, a claim inside a minute, a delivery
    -- age inside three days and a terminal retention inside
    -- ninety days.
    CONSTRAINT ck_notification_deliveries_policy CHECK (
        policy_max_attempts BETWEEN 1 AND 8
        AND policy_initial_backoff_seconds BETWEEN 1 AND 60
        AND policy_max_backoff_seconds
            BETWEEN policy_initial_backoff_seconds AND 21600
        AND policy_jitter_percent BETWEEN 0 AND 20
        AND policy_claim_ttl_seconds BETWEEN 1 AND 60
        AND policy_max_delivery_age_seconds BETWEEN 1 AND 259200
        AND policy_terminal_retention_seconds
            BETWEEN 1 AND 7776000
    ),
    CONSTRAINT ck_notification_deliveries_closed_sets CHECK (
        source_kind IN (
            'lifecycle', 'item_deletion', 'upload', 'email_change',
            'device_registry', 'cloud_connection', 'vault_backup',
            'vault_transfer', 'space_cloud_migration', 'account_closure'
        )
        AND (notify_target IS NULL OR notify_target IN (
            'owner', 'member', 'former_owner',
            'former_owner_email', 'former_member'
        ))
        AND (variant_kind IS NULL OR variant_kind IN (
            'old_address', 'new_address', 'all_trusted_devices',
            'space_counterparts_display_changed', 'enrolled',
            'revoked', 'primary_transferred',
            'enrollment_rate_limit_warning', 'owner',
            'owner_security_event'
        ))
        AND (subkind IS NULL OR subkind IN (
            'aborted', 'account_closed_deleting_space',
            'account_closure_transfer_started', 'backup_completed',
            'backup_disabled', 'backup_failed', 'begun', 'cancelled',
            'change_completed', 'cloud_lock_cleared', 'cloud_lock_set',
            'committed', 'completed', 'connection_lost',
            'connection_restored', 'delete_mode_changed',
            'delete_requested', 'deletion_requested',
            'disconnected_by_owner', 'expired', 'failed', 'initiated',
            'invalidated_destination_revoked', 'item_added',
            'member_departed', 'member_joined', 'over_limit_overdue',
            'over_limit_resolved', 'over_limit_started',
            'pending_change_cancelled', 'pending_change_initiated',
            'provider_deletion_failed', 'provider_deletion_progress',
            'provider_deletion_started', 'receipt_verified',
            'reconnect_advised', 'restored', 'security_lock_cleared',
            'security_lock_set', 'source_deletion_confirmed',
            'source_deletion_failed', 'space_deleted',
            'space_expired_access_ceased', 'space_extended',
            'space_recovered', 'stored_on_relay', 'transfer_cancelled',
            'transfer_committed', 'transfer_copy_started',
            'transfer_requested', 'transfer_timed_out'
        ))
        AND (closure_outcome IS NULL OR closure_outcome IN (
            'all_obligations_completed',
            'some_objects_undeleted'
        ))
        AND recipient_kind IN (
            'push_device', 'email_identity', 'former_owner_email',
            'retained_closure_contact'
        )
        AND context_kind IN ('space', 'account')
        AND state_kind IN (
            'pending', 'claimed', 'retry_scheduled', 'delivered',
            'dead_letter', 'suppressed', 'expired', 'deleted'
        )
        AND (failure_kind IS NULL OR failure_kind IN (
            'transient_provider', 'rate_limited', 'permanent_provider',
            'recipient_unreachable', 'unknown_outcome',
            'claim_expired_unknown_outcome'
        ))
        AND (suppression_reason IS NULL
            OR suppression_reason IN (
                'account_closed', 'device_revoked_or_logged_out',
                'email_identity_superseded', 'no_longer_space_member',
                'push_token_missing', 'recipient_unreachable'
            ))
        AND (terminal_kind IS NULL OR terminal_kind IN (
            'delivered', 'dead_letter', 'suppressed', 'expired'
        ))
        AND (last_operation_kind IS NULL
            OR last_operation_kind IN (
                'claim', 'record_outcome', 'suppress',
                'observe_time', 'purge_terminal'
            ))
        AND (last_eligibility_class IS NULL
            OR last_eligibility_class IN (
                'recipient_still_eligible',
                'former_recipient_notice'
            ))
        AND (last_outcome_kind IS NULL OR last_outcome_kind IN (
            'delivered', 'failed'
        ))
        AND (last_failure_kind IS NULL OR last_failure_kind IN (
            'transient_provider', 'rate_limited', 'permanent_provider',
            'recipient_unreachable', 'unknown_outcome',
            'claim_expired_unknown_outcome'
        ))
        AND (last_reason IS NULL OR last_reason IN (
            'account_closed', 'device_revoked_or_logged_out',
            'email_identity_superseded', 'no_longer_space_member',
            'push_token_missing', 'recipient_unreachable'
        ))
    ),
    -- The source, kind, recipient and context matrix, two-way,
    -- mirroring the domain validate_matrix: each source family
    -- carries exactly its own kind axes, the recipient form and
    -- context the family allows, and the account-context rows
    -- pin the recipient account against the context account
    -- except the counterparts variant, whose recipient is the
    -- other side. The recipient axes and the context axes are
    -- pinned by form before the family disjunction. This and
    -- the state, operation and feasible matrices below are
    -- wrapped to demand an exactly true result: a branch
    -- comparison against a null axis (a missing subkind,
    -- variant, target or failure) makes the whole matrix
    -- null, and a bare CHECK would pass a null, so only an
    -- exactly true matrix commits.
    CONSTRAINT ck_notification_deliveries_kind_matrix CHECK ((
        (
            (recipient_kind = 'push_device'
                AND recipient_device_id IS NOT NULL
                AND num_nonnulls(recipient_identity_id,
                    recipient_closure_id) = 0)
            OR (recipient_kind = 'email_identity'
                AND recipient_identity_id IS NOT NULL
                AND num_nonnulls(recipient_device_id,
                    recipient_closure_id) = 0)
            OR (recipient_kind = 'former_owner_email'
                AND num_nonnulls(recipient_device_id,
                    recipient_identity_id,
                    recipient_closure_id) = 0)
            OR (recipient_kind = 'retained_closure_contact'
                AND recipient_closure_id IS NOT NULL
                AND num_nonnulls(recipient_device_id,
                    recipient_identity_id) = 0)
        )
        AND (
            (context_kind = 'space'
                AND context_space_id IS NOT NULL
                AND context_account_id IS NULL)
            OR (context_kind = 'account'
                AND context_account_id IS NOT NULL
                AND context_space_id IS NULL)
        )
        AND (
            (source_kind = 'lifecycle'
            AND notify_target IS NOT NULL
            AND variant_kind IS NULL
            AND subkind IN ('delete_requested', 'space_recovered',
                'provider_deletion_started', 'provider_deletion_progress',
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
                'cloud_lock_cleared', 'member_joined', 'member_departed',
                'delete_mode_changed')
            AND num_nonnulls(kind_subject_device_id, kind_from_device_id,
                kind_to_device_id, kind_primary_device_id,
                kind_to_identity_id) = 0
            AND closure_outcome IS NULL
            AND context_kind = 'space'
            AND ((notify_target IN ('owner', 'member', 'former_owner',
                'former_member') AND recipient_kind IN ('push_device',
                'email_identity')) OR (notify_target = 'former_owner_email'
                AND recipient_kind = 'former_owner_email')))
            OR (source_kind = 'item_deletion'
            AND notify_target IN ('owner', 'member')
            AND variant_kind IS NULL
            AND subkind IN ('deletion_requested', 'restored',
                'provider_deletion_failed')
            AND num_nonnulls(kind_subject_device_id, kind_from_device_id,
                kind_to_device_id, kind_primary_device_id,
                kind_to_identity_id) = 0
            AND closure_outcome IS NULL
            AND context_kind = 'space'
            AND recipient_kind IN ('push_device', 'email_identity'))
            OR (source_kind = 'upload'
            AND notify_target IN ('owner', 'member')
            AND variant_kind IS NULL
            AND subkind = 'item_added'
            AND num_nonnulls(kind_subject_device_id, kind_from_device_id,
                kind_to_device_id, kind_primary_device_id,
                kind_to_identity_id) = 0
            AND closure_outcome IS NULL
            AND context_kind = 'space'
            AND recipient_kind IN ('push_device', 'email_identity'))
            OR (source_kind = 'email_change'
            AND notify_target IS NULL
            AND closure_outcome IS NULL
            AND context_kind = 'account'
            AND num_nonnulls(kind_subject_device_id, kind_from_device_id,
                kind_to_device_id, kind_primary_device_id) = 0
            AND ((variant_kind = 'old_address' AND subkind IN
                ('pending_change_initiated', 'pending_change_cancelled',
                'change_completed') AND kind_to_identity_id IS NULL AND
                recipient_kind = 'email_identity' AND context_account_id =
                recipient_account_id) OR (variant_kind = 'new_address' AND
                subkind IN ('pending_change_cancelled', 'change_completed')
                AND kind_to_identity_id IS NULL AND recipient_kind =
                'email_identity' AND context_account_id =
                recipient_account_id) OR (variant_kind =
                'all_trusted_devices' AND subkind IN
                ('pending_change_initiated', 'pending_change_cancelled',
                'change_completed') AND kind_to_identity_id IS NULL AND
                recipient_kind = 'push_device' AND context_account_id =
                recipient_account_id) OR (variant_kind =
                'space_counterparts_display_changed' AND subkind IS NULL AND
                kind_to_identity_id IS NOT NULL AND recipient_kind IN
                ('push_device', 'email_identity') AND context_account_id <>
                recipient_account_id AND recipient_identity_id IS DISTINCT
                FROM kind_to_identity_id)))
            OR (source_kind = 'device_registry'
            AND notify_target IS NULL
            AND subkind IS NULL
            AND closure_outcome IS NULL
            AND kind_to_identity_id IS NULL
            AND context_kind = 'account'
            AND context_account_id = recipient_account_id
            AND recipient_kind IN ('push_device', 'email_identity')
            AND ((variant_kind IN ('enrolled', 'revoked') AND
                kind_subject_device_id IS NOT NULL AND
                num_nonnulls(kind_from_device_id, kind_to_device_id,
                kind_primary_device_id) = 0) OR (variant_kind =
                'primary_transferred' AND kind_subject_device_id IS NULL AND
                kind_from_device_id IS NOT NULL AND kind_to_device_id IS NOT
                NULL AND kind_primary_device_id IS NULL AND
                kind_from_device_id <> kind_to_device_id) OR (variant_kind =
                'enrollment_rate_limit_warning' AND kind_subject_device_id
                IS NOT NULL AND kind_primary_device_id IS NOT NULL AND
                num_nonnulls(kind_from_device_id, kind_to_device_id) = 0 AND
                kind_subject_device_id <> kind_primary_device_id AND
                (recipient_kind = 'email_identity' OR recipient_device_id =
                kind_primary_device_id))))
            OR (source_kind = 'cloud_connection'
            AND notify_target IS NULL
            AND num_nonnulls(kind_subject_device_id, kind_from_device_id,
                kind_to_device_id, kind_primary_device_id,
                kind_to_identity_id) = 0
            AND closure_outcome IS NULL
            AND context_kind = 'account'
            AND context_account_id = recipient_account_id
            AND recipient_kind IN ('push_device', 'email_identity')
            AND ((variant_kind = 'owner' AND subkind IN
                ('reconnect_advised', 'connection_lost',
                'connection_restored')) OR (variant_kind =
                'owner_security_event' AND subkind =
                'disconnected_by_owner')))
            OR (source_kind = 'vault_backup'
            AND notify_target IS NULL
            AND num_nonnulls(kind_subject_device_id, kind_from_device_id,
                kind_to_device_id, kind_primary_device_id,
                kind_to_identity_id) = 0
            AND closure_outcome IS NULL
            AND context_kind = 'account'
            AND context_account_id = recipient_account_id
            AND recipient_kind IN ('push_device', 'email_identity')
            AND ((variant_kind = 'owner' AND subkind IN ('backup_completed',
                'backup_failed')) OR (variant_kind = 'owner_security_event'
                AND subkind = 'backup_disabled')))
            OR (source_kind = 'vault_transfer'
            AND notify_target IS NULL
            AND variant_kind IS NULL
            AND subkind IN ('initiated', 'stored_on_relay',
                'receipt_verified', 'completed', 'cancelled', 'expired',
                'invalidated_destination_revoked', 'failed')
            AND closure_outcome IS NULL
            AND kind_subject_device_id IS NULL
            AND kind_primary_device_id IS NULL
            AND kind_to_identity_id IS NULL
            AND kind_from_device_id IS NOT NULL
            AND kind_to_device_id IS NOT NULL
            AND kind_from_device_id <> kind_to_device_id
            AND context_kind = 'account'
            AND context_account_id = recipient_account_id
            AND recipient_kind IN ('push_device', 'email_identity'))
            OR (source_kind = 'space_cloud_migration'
            AND notify_target IS NULL
            AND variant_kind IS NULL
            AND subkind IN ('begun', 'failed', 'aborted', 'committed',
                'completed')
            AND num_nonnulls(kind_subject_device_id, kind_from_device_id,
                kind_to_device_id, kind_primary_device_id,
                kind_to_identity_id) = 0
            AND closure_outcome IS NULL
            AND context_kind = 'space'
            AND recipient_kind IN ('push_device', 'email_identity'))
            OR (source_kind = 'account_closure'
            AND notify_target IS NULL
            AND variant_kind IS NULL
            AND subkind IS NULL
            AND num_nonnulls(kind_subject_device_id, kind_from_device_id,
                kind_to_device_id, kind_primary_device_id,
                kind_to_identity_id) = 0
            AND closure_outcome IS NOT NULL
            AND context_kind = 'account'
            AND context_account_id = recipient_account_id
            AND recipient_kind = 'retained_closure_contact')
        )
    ) IS TRUE),
    -- The state matrix, two-way by state kind: the attempt
    -- count, schedule, claim, failure, suppression and terminal
    -- axes each state carries, the dead-letter failure
    -- feasibility (exhaustion or an expired final claim at the
    -- final attempt, a permanent failure at any attempt, an
    -- unreachable recipient never), the suppression reason
    -- matrix against recipient form, kind level and the derived
    -- eligibility class, and the tombstone summary keeping
    -- exactly the failure or reason of the terminal state it
    -- purged. The retry-after floor rides only a rate-limited
    -- failure, on both the state and the fingerprint axis.
    CONSTRAINT ck_notification_deliveries_state_matrix CHECK ((
        (
            (failure_kind = 'rate_limited'
                AND (failure_retry_after_seconds IS NULL
                    OR failure_retry_after_seconds >= 1))
            OR (failure_kind IS DISTINCT FROM 'rate_limited'
                AND failure_retry_after_seconds IS NULL)
        )
        AND (
            (last_failure_kind = 'rate_limited'
                AND (last_failure_retry_after_seconds IS NULL
                    OR last_failure_retry_after_seconds >= 1))
            OR (last_failure_kind IS DISTINCT FROM 'rate_limited'
                AND last_failure_retry_after_seconds IS NULL)
        )
        AND (
            (state_kind = 'pending'
                AND attempt_count = 0
                AND next_attempt_at = occurred_at
                AND num_nonnulls(claim_id, claimed_at,
                    claim_expires_at, failure_kind,
                    suppression_reason, terminal_at,
                    terminal_kind) = 0)
            OR (state_kind = 'claimed'
                AND attempt_count BETWEEN 1 AND policy_max_attempts
                AND num_nonnulls(claim_id, claimed_at,
                    claim_expires_at) = 3
                AND num_nonnulls(next_attempt_at, failure_kind,
                    suppression_reason, terminal_at,
                    terminal_kind) = 0
                AND claim_expires_at > claimed_at
                AND EXTRACT(EPOCH FROM claimed_at)
                    <= (EXTRACT(EPOCH FROM occurred_at) +
                        policy_max_delivery_age_seconds))
            OR (state_kind = 'retry_scheduled'
                AND attempt_count >= 1
                AND attempt_count < policy_max_attempts
                AND next_attempt_at IS NOT NULL
                AND failure_kind IN ('transient_provider',
                    'rate_limited', 'unknown_outcome')
                AND num_nonnulls(claim_id, claimed_at,
                    claim_expires_at, suppression_reason,
                    terminal_at, terminal_kind) = 0
                AND EXTRACT(EPOCH FROM next_attempt_at)
                    <= (EXTRACT(EPOCH FROM occurred_at) +
                        policy_max_delivery_age_seconds))
            OR (state_kind = 'delivered'
                AND attempt_count BETWEEN 1 AND policy_max_attempts
                AND terminal_at IS NOT NULL
                AND num_nonnulls(next_attempt_at, claim_id,
                    claimed_at, claim_expires_at, failure_kind,
                    suppression_reason, terminal_kind) = 0)
            OR (state_kind = 'dead_letter'
                AND attempt_count BETWEEN 1 AND policy_max_attempts
                AND terminal_at IS NOT NULL
                AND (failure_kind = 'permanent_provider'
                    OR (failure_kind IN ('transient_provider',
                            'rate_limited', 'unknown_outcome',
                            'claim_expired_unknown_outcome')
                        AND attempt_count = policy_max_attempts))
                AND num_nonnulls(next_attempt_at, claim_id,
                    claimed_at, claim_expires_at,
                    suppression_reason, terminal_kind) = 0)
            OR (state_kind = 'suppressed'
                AND attempt_count BETWEEN 0 AND policy_max_attempts
                AND terminal_at IS NOT NULL
                AND suppression_reason IS NOT NULL
                AND ((suppression_reason = 'recipient_unreachable'
                        AND attempt_count >= 1)
                    OR ((suppression_reason = 'account_closed' AND (CASE
                        WHEN (source_kind = 'lifecycle' AND notify_target IN
                        ('former_owner', 'former_member',
                        'former_owner_email')) OR (source_kind =
                        'email_change' AND variant_kind = 'old_address') OR
                        source_kind = 'account_closure' THEN
                        'former_recipient_notice' ELSE
                        'recipient_still_eligible' END) =
                        'recipient_still_eligible') OR (suppression_reason
                        IN ('device_revoked_or_logged_out',
                        'push_token_missing') AND recipient_kind =
                        'push_device') OR (suppression_reason =
                        'email_identity_superseded' AND recipient_kind =
                        'email_identity' AND (CASE WHEN (source_kind =
                        'lifecycle' AND notify_target IN ('former_owner',
                        'former_member', 'former_owner_email')) OR
                        (source_kind = 'email_change' AND variant_kind =
                        'old_address') OR source_kind = 'account_closure'
                        THEN 'former_recipient_notice' ELSE
                        'recipient_still_eligible' END) =
                        'recipient_still_eligible') OR (suppression_reason =
                        'no_longer_space_member' AND source_kind IN
                        ('lifecycle', 'item_deletion', 'upload',
                        'space_cloud_migration') AND (CASE WHEN (source_kind
                        = 'lifecycle' AND notify_target IN ('former_owner',
                        'former_member', 'former_owner_email')) OR
                        (source_kind = 'email_change' AND variant_kind =
                        'old_address') OR source_kind = 'account_closure'
                        THEN 'former_recipient_notice' ELSE
                        'recipient_still_eligible' END) =
                        'recipient_still_eligible')))
                AND num_nonnulls(next_attempt_at, claim_id,
                    claimed_at, claim_expires_at, failure_kind,
                    terminal_kind) = 0)
            OR (state_kind = 'expired'
                AND attempt_count >= 0
                AND attempt_count < policy_max_attempts
                AND terminal_at IS NOT NULL
                AND (attempt_count >= 1
                    OR EXTRACT(EPOCH FROM terminal_at)
                        > (EXTRACT(EPOCH FROM occurred_at) +
                            policy_max_delivery_age_seconds))
                AND num_nonnulls(next_attempt_at, claim_id,
                    claimed_at, claim_expires_at, failure_kind,
                    suppression_reason, terminal_kind) = 0)
            OR (state_kind = 'deleted'
                AND terminal_at IS NOT NULL
                AND terminal_kind IS NOT NULL
                AND num_nonnulls(next_attempt_at, claim_id,
                    claimed_at, claim_expires_at) = 0
                AND ((terminal_kind = 'delivered'
                        AND attempt_count BETWEEN 1
                            AND policy_max_attempts
                        AND num_nonnulls(failure_kind,
                            suppression_reason) = 0)
                    OR (terminal_kind = 'dead_letter'
                        AND attempt_count BETWEEN 1
                            AND policy_max_attempts
                        AND suppression_reason IS NULL
                        AND (failure_kind = 'permanent_provider'
                            OR (failure_kind IN (
                                    'transient_provider',
                                    'rate_limited',
                                    'unknown_outcome',
                                    'claim_expired_unknown_outcome')
                                AND attempt_count
                                    = policy_max_attempts)))
                    OR (terminal_kind = 'suppressed'
                        AND attempt_count BETWEEN 0
                            AND policy_max_attempts
                        AND failure_kind IS NULL
                        AND suppression_reason IS NOT NULL
                        AND ((suppression_reason
                                = 'recipient_unreachable'
                                AND attempt_count >= 1)
                            OR ((suppression_reason = 'account_closed' AND
                                (CASE WHEN (source_kind = 'lifecycle' AND
                                notify_target IN ('former_owner',
                                'former_member', 'former_owner_email')) OR
                                (source_kind = 'email_change' AND
                                variant_kind = 'old_address') OR source_kind
                                = 'account_closure' THEN
                                'former_recipient_notice' ELSE
                                'recipient_still_eligible' END) =
                                'recipient_still_eligible') OR
                                (suppression_reason IN
                                ('device_revoked_or_logged_out',
                                'push_token_missing') AND recipient_kind =
                                'push_device') OR (suppression_reason =
                                'email_identity_superseded' AND
                                recipient_kind = 'email_identity' AND (CASE
                                WHEN (source_kind = 'lifecycle' AND
                                notify_target IN ('former_owner',
                                'former_member', 'former_owner_email')) OR
                                (source_kind = 'email_change' AND
                                variant_kind = 'old_address') OR source_kind
                                = 'account_closure' THEN
                                'former_recipient_notice' ELSE
                                'recipient_still_eligible' END) =
                                'recipient_still_eligible') OR
                                (suppression_reason =
                                'no_longer_space_member' AND source_kind IN
                                ('lifecycle', 'item_deletion', 'upload',
                                'space_cloud_migration') AND (CASE WHEN
                                (source_kind = 'lifecycle' AND notify_target
                                IN ('former_owner', 'former_member',
                                'former_owner_email')) OR (source_kind =
                                'email_change' AND variant_kind =
                                'old_address') OR source_kind =
                                'account_closure' THEN
                                'former_recipient_notice' ELSE
                                'recipient_still_eligible' END) =
                                'recipient_still_eligible'))))
                    OR (terminal_kind = 'expired'
                        AND attempt_count >= 0
                        AND attempt_count < policy_max_attempts
                        AND (attempt_count >= 1
                            OR EXTRACT(EPOCH FROM terminal_at)
                                > (EXTRACT(EPOCH FROM occurred_at) +
                                    policy_max_delivery_age_seconds))
                        AND num_nonnulls(failure_kind,
                            suppression_reason) = 0)))
        )
    ) IS TRUE),
    CONSTRAINT ck_notification_deliveries_whole_seconds CHECK (
        EXTRACT(EPOCH FROM occurred_at) = FLOOR(EXTRACT(EPOCH FROM
            occurred_at))
        AND EXTRACT(EPOCH FROM created_at) = FLOOR(EXTRACT(EPOCH FROM
            created_at))
        AND (next_attempt_at IS NULL OR EXTRACT(EPOCH FROM next_attempt_at)
            = FLOOR(EXTRACT(EPOCH FROM next_attempt_at)))
        AND (claimed_at IS NULL OR EXTRACT(EPOCH FROM claimed_at) =
            FLOOR(EXTRACT(EPOCH FROM claimed_at)))
        AND (claim_expires_at IS NULL OR EXTRACT(EPOCH FROM
            claim_expires_at) = FLOOR(EXTRACT(EPOCH FROM claim_expires_at)))
        AND (terminal_at IS NULL OR EXTRACT(EPOCH FROM terminal_at) =
            FLOOR(EXTRACT(EPOCH FROM terminal_at)))
        AND (last_operation_at IS NULL OR EXTRACT(EPOCH FROM
            last_operation_at) = FLOOR(EXTRACT(EPOCH FROM
            last_operation_at)))
        AND (last_observed_at IS NULL OR EXTRACT(EPOCH FROM
            last_observed_at) = FLOOR(EXTRACT(EPOCH FROM last_observed_at)))
        AND (last_claim_expires_at IS NULL OR EXTRACT(EPOCH FROM
            last_claim_expires_at) = FLOOR(EXTRACT(EPOCH FROM
            last_claim_expires_at)))
        AND (last_next_attempt_at IS NULL OR EXTRACT(EPOCH FROM
            last_next_attempt_at) = FLOOR(EXTRACT(EPOCH FROM
            last_next_attempt_at)))
    ),
    CONSTRAINT ck_notification_deliveries_instant_order CHECK (
        occurred_at <= created_at
        AND EXTRACT(EPOCH FROM created_at) <= (EXTRACT(EPOCH FROM
            occurred_at) + policy_max_delivery_age_seconds)
        AND (terminal_at IS NULL OR terminal_at >= created_at)
        AND (claimed_at IS NULL OR claimed_at >= created_at)
    ),
    -- The last-operation matrix, two-way by kind: the core axes
    -- are all-or-none (the genesis row carries none), the
    -- resulting generation is the row generation, and each kind
    -- carries exactly its fingerprint axes pinned against the
    -- state it produced -- a claim dispatch or the dead letter
    -- of a reclaimed final attempt, a recorded outcome with the
    -- exact backoff, jitter bound and retry schedule computed
    -- in epoch seconds so a retry-after floor past the delivery
    -- age or past the chosen schedule ceiling (epoch
    -- 253402300799, the end of year 9999, a slice choice and
    -- not the PostgreSQL 17 timestamptz ceiling) lands
    -- expired with the schedule kept or null past that
    -- chosen ceiling, a
    -- suppression under the reason matrix with the unreachable
    -- reason never presented directly, an observed expiry or
    -- final-claim dead letter, and a purge whose retention has
    -- elapsed by its operation instant.
    CONSTRAINT ck_notification_deliveries_operation_matrix CHECK ((
        num_nonnulls(last_operation_id, last_operation_kind,
            last_operation_at, resulting_generation) IN (0, 4)
        AND (last_operation_id IS NULL
            OR (resulting_generation = generation
                AND last_operation_id <> source_operation_id
                AND last_operation_id <> delivery_id
                AND last_operation_at >= created_at))
        AND (last_claim_id IS NULL
            OR (last_claim_id <> source_operation_id
                AND last_claim_id <> delivery_id
                AND last_claim_id IS DISTINCT FROM last_operation_id))
        AND (
            (last_operation_id IS NULL
                AND state_kind = 'pending' AND generation = 1
                AND num_nonnulls(last_claim_id, last_eligibility_class,
                    last_observed_at, last_attempt, last_claim_expires_at,
                    last_reclaimed_attempt, last_outcome_kind,
                    last_failure_kind, last_failure_retry_after_seconds,
                    last_jitter_seconds, last_applied_backoff_seconds,
                    last_next_attempt_at, last_reason, last_attempts_done) =
                    0)
            OR (last_operation_kind = 'claim'
                AND num_nonnulls(last_claim_id, last_eligibility_class,
                    last_observed_at, last_attempt) = 4
                AND num_nonnulls(last_outcome_kind, last_failure_kind,
                    last_failure_retry_after_seconds, last_jitter_seconds,
                    last_applied_backoff_seconds, last_next_attempt_at,
                    last_reason, last_attempts_done) = 0
                AND last_eligibility_class = (CASE WHEN (source_kind =
                    'lifecycle' AND notify_target IN ('former_owner',
                    'former_member', 'former_owner_email')) OR (source_kind
                    = 'email_change' AND variant_kind = 'old_address') OR
                    source_kind = 'account_closure' THEN
                    'former_recipient_notice' ELSE
                    'recipient_still_eligible' END)
                AND last_observed_at = last_operation_at
                AND ((state_kind = 'claimed'
                        AND last_attempt = attempt_count
                        AND last_claim_id = claim_id
                        AND claimed_at = last_operation_at
                        AND last_claim_expires_at = claim_expires_at
                        AND EXTRACT(EPOCH FROM claim_expires_at)
                            - EXTRACT(EPOCH FROM claimed_at)
                            = policy_claim_ttl_seconds
                        AND ((last_reclaimed_attempt IS NULL
                                AND (attempt_count = 1
                                    OR attempt_count >= 2))
                            OR (attempt_count >= 2
                                AND last_reclaimed_attempt
                                    = attempt_count - 1)))
                    OR (state_kind = 'dead_letter'
                        AND failure_kind
                            = 'claim_expired_unknown_outcome'
                        AND attempt_count = policy_max_attempts
                        AND last_attempt = attempt_count
                        AND last_reclaimed_attempt = attempt_count
                        AND last_claim_expires_at IS NULL
                        AND terminal_at = last_operation_at)))
            OR (last_operation_kind = 'record_outcome'
                AND num_nonnulls(last_claim_id, last_attempt,
                    last_outcome_kind, last_jitter_seconds) = 4
                AND num_nonnulls(last_eligibility_class, last_observed_at,
                    last_claim_expires_at, last_reclaimed_attempt,
                    last_reason, last_attempts_done) = 0
                AND last_attempt = attempt_count
                AND last_attempt BETWEEN 1 AND policy_max_attempts
                AND ((last_outcome_kind = 'delivered'
                        AND state_kind = 'delivered'
                        AND terminal_at = last_operation_at
                        AND last_jitter_seconds = 0
                        AND num_nonnulls(last_failure_kind,
                            last_failure_retry_after_seconds,
                            last_applied_backoff_seconds,
                            last_next_attempt_at) = 0)
                    OR (last_outcome_kind = 'failed'
                        AND last_failure_kind IS NOT NULL
                        AND last_failure_kind
                            <> 'claim_expired_unknown_outcome'
                        AND ((last_failure_kind
                                = 'recipient_unreachable'
                                AND state_kind = 'suppressed'
                                AND suppression_reason
                                    = 'recipient_unreachable'
                                AND terminal_at = last_operation_at
                                AND last_jitter_seconds = 0
                                AND
                                    num_nonnulls(last_applied_backoff_seconds,
                                    last_next_attempt_at) = 0)
                            OR ((last_failure_kind
                                    = 'permanent_provider'
                                    OR (last_failure_kind IN (
                                            'transient_provider',
                                            'rate_limited',
                                            'unknown_outcome')
                                        AND last_attempt
                                            = policy_max_attempts))
                                AND state_kind = 'dead_letter'
                                AND failure_kind = last_failure_kind
                                AND failure_retry_after_seconds
                                    IS NOT DISTINCT FROM
                                    last_failure_retry_after_seconds
                                AND terminal_at = last_operation_at
                                AND last_jitter_seconds = 0
                                AND
                                    num_nonnulls(last_applied_backoff_seconds,
                                    last_next_attempt_at) = 0)
                            OR (last_failure_kind IN (
                                    'transient_provider',
                                    'rate_limited', 'unknown_outcome')
                                AND last_attempt < policy_max_attempts
                                AND last_applied_backoff_seconds
                                    = LEAST(policy_max_backoff_seconds,
                                        policy_initial_backoff_seconds *
                                        (CASE last_attempt WHEN 1 THEN 1
                                        WHEN 2 THEN 2 WHEN 3 THEN 4 WHEN 4
                                        THEN 8 WHEN 5 THEN 16 WHEN 6 THEN 32
                                        WHEN 7 THEN 64 ELSE 128 END))
                                AND last_jitter_seconds BETWEEN
                                    -((LEAST(policy_max_backoff_seconds,
                                        policy_initial_backoff_seconds *
                                        (CASE last_attempt WHEN 1 THEN 1
                                        WHEN 2 THEN 2 WHEN 3 THEN 4 WHEN 4
                                        THEN 8 WHEN 5 THEN 16 WHEN 6 THEN 32
                                        WHEN 7 THEN 64 ELSE 128 END)))
                                        * policy_jitter_percent / 100)
                                    AND ((LEAST(policy_max_backoff_seconds,
                                        policy_initial_backoff_seconds *
                                        (CASE last_attempt WHEN 1 THEN 1
                                        WHEN 2 THEN 2 WHEN 3 THEN 4 WHEN 4
                                        THEN 8 WHEN 5 THEN 16 WHEN 6 THEN 32
                                        WHEN 7 THEN 64 ELSE 128 END)))
                                        * policy_jitter_percent / 100)
                                AND ((state_kind = 'retry_scheduled'
                                        AND failure_kind
                                            = last_failure_kind
                                        AND failure_retry_after_seconds
                                            IS NOT DISTINCT FROM
                                            last_failure_retry_after_seconds
                                        AND last_next_attempt_at
                                            = next_attempt_at
                                        AND EXTRACT(EPOCH FROM
                                                last_next_attempt_at)
                                            = (EXTRACT(EPOCH FROM
                                                last_operation_at) +
                                                GREATEST(COALESCE(last_failure_retry_after_seconds,
                                                0),
                                                last_applied_backoff_seconds
                                                + last_jitter_seconds))
                                        AND (EXTRACT(EPOCH FROM
                                            last_operation_at) +
                                            GREATEST(COALESCE(last_failure_retry_after_seconds,
                                            0), last_applied_backoff_seconds
                                            + last_jitter_seconds))
                                            <= (EXTRACT(EPOCH FROM
                                                occurred_at) +
                                                policy_max_delivery_age_seconds))
                                    OR (state_kind = 'expired'
                                        AND terminal_at
                                            = last_operation_at
                                        AND (EXTRACT(EPOCH FROM
                                            last_operation_at) +
                                            GREATEST(COALESCE(last_failure_retry_after_seconds,
                                            0), last_applied_backoff_seconds
                                            + last_jitter_seconds))
                                            > (EXTRACT(EPOCH FROM
                                                occurred_at) +
                                                policy_max_delivery_age_seconds)
                                        AND ((last_next_attempt_at
                                                IS NOT NULL
                                                AND EXTRACT(EPOCH FROM
                                                    last_next_attempt_at)
                                                    = (EXTRACT(EPOCH FROM
                                                        last_operation_at) +
                                                        GREATEST(COALESCE(last_failure_retry_after_seconds,
                                                        0),
                                                        last_applied_backoff_seconds
                                                        +
                                                        last_jitter_seconds)))
                                            OR (last_next_attempt_at
                                                    IS NULL
                                                AND (EXTRACT(EPOCH FROM
                                                    last_operation_at) +
                                                    GREATEST(COALESCE(last_failure_retry_after_seconds,
                                                    0),
                                                    last_applied_backoff_seconds
                                                    + last_jitter_seconds))
                                                    > 253402300799)))))))))
            OR (last_operation_kind = 'suppress'
                AND num_nonnulls(last_reason, last_attempts_done) = 2
                AND num_nonnulls(last_claim_id, last_eligibility_class,
                    last_observed_at, last_attempt, last_claim_expires_at,
                    last_reclaimed_attempt, last_outcome_kind,
                    last_failure_kind, last_failure_retry_after_seconds,
                    last_jitter_seconds, last_applied_backoff_seconds,
                    last_next_attempt_at) = 0
                AND state_kind = 'suppressed'
                AND suppression_reason = last_reason
                AND last_reason <> 'recipient_unreachable'
                AND ((last_reason = 'account_closed' AND (CASE WHEN
                    (source_kind = 'lifecycle' AND notify_target IN
                    ('former_owner', 'former_member', 'former_owner_email'))
                    OR (source_kind = 'email_change' AND variant_kind =
                    'old_address') OR source_kind = 'account_closure' THEN
                    'former_recipient_notice' ELSE
                    'recipient_still_eligible' END) =
                    'recipient_still_eligible') OR (last_reason IN
                    ('device_revoked_or_logged_out', 'push_token_missing')
                    AND recipient_kind = 'push_device') OR (last_reason =
                    'email_identity_superseded' AND recipient_kind =
                    'email_identity' AND (CASE WHEN (source_kind =
                    'lifecycle' AND notify_target IN ('former_owner',
                    'former_member', 'former_owner_email')) OR (source_kind
                    = 'email_change' AND variant_kind = 'old_address') OR
                    source_kind = 'account_closure' THEN
                    'former_recipient_notice' ELSE
                    'recipient_still_eligible' END) =
                    'recipient_still_eligible') OR (last_reason =
                    'no_longer_space_member' AND source_kind IN
                    ('lifecycle', 'item_deletion', 'upload',
                    'space_cloud_migration') AND (CASE WHEN (source_kind =
                    'lifecycle' AND notify_target IN ('former_owner',
                    'former_member', 'former_owner_email')) OR (source_kind
                    = 'email_change' AND variant_kind = 'old_address') OR
                    source_kind = 'account_closure' THEN
                    'former_recipient_notice' ELSE
                    'recipient_still_eligible' END) =
                    'recipient_still_eligible'))
                AND last_attempts_done = attempt_count
                AND terminal_at = last_operation_at)
            OR (last_operation_kind = 'observe_time'
                AND last_attempts_done IS NOT NULL
                AND num_nonnulls(last_claim_id, last_eligibility_class,
                    last_observed_at, last_attempt, last_claim_expires_at,
                    last_reclaimed_attempt, last_outcome_kind,
                    last_failure_kind, last_failure_retry_after_seconds,
                    last_jitter_seconds, last_applied_backoff_seconds,
                    last_next_attempt_at, last_reason) = 0
                AND last_attempts_done = attempt_count
                AND terminal_at = last_operation_at
                AND ((state_kind = 'expired'
                        AND EXTRACT(EPOCH FROM last_operation_at)
                            > (EXTRACT(EPOCH FROM occurred_at) +
                                policy_max_delivery_age_seconds))
                    OR (state_kind = 'dead_letter'
                        AND failure_kind
                            = 'claim_expired_unknown_outcome'
                        AND attempt_count = policy_max_attempts)))
            OR (last_operation_kind = 'purge_terminal'
                AND num_nonnulls(last_claim_id, last_eligibility_class,
                    last_observed_at, last_attempt, last_claim_expires_at,
                    last_reclaimed_attempt, last_outcome_kind,
                    last_failure_kind, last_failure_retry_after_seconds,
                    last_jitter_seconds, last_applied_backoff_seconds,
                    last_next_attempt_at, last_reason, last_attempts_done) =
                    0
                AND state_kind = 'deleted'
                AND EXTRACT(EPOCH FROM terminal_at)
                    + policy_terminal_retention_seconds
                    <= EXTRACT(EPOCH FROM last_operation_at))
        )
    ) IS TRUE),
    -- The feasible generation range, exact: the generation is
    -- one plus the number of applied writes, and each state,
    -- last-operation kind and attempt count admits only the
    -- floor and ceiling of the domain feasible write range --
    -- a claim reached by reclaiming the previous attempt, by a
    -- recorded retry, or first; an outcome path at claim plus
    -- outcome per attempt; a direct suppression or expiry; and
    -- a purge on top of either. With at most eight attempts no
    -- generation passes 19.
    CONSTRAINT ck_notification_deliveries_feasible_generation
        CHECK ((
        generation BETWEEN 1 AND 19
        AND (
            (last_operation_id IS NULL AND generation = 1)
            OR (state_kind = 'claimed'
                AND last_operation_kind = 'claim'
                AND ((last_reclaimed_attempt IS NOT NULL
                        AND attempt_count >= 2
                        AND generation - 1 BETWEEN attempt_count
                            AND 2 * attempt_count - 2)
                    OR (last_reclaimed_attempt IS NULL
                        AND attempt_count = 1
                        AND generation = 2)
                    OR (last_reclaimed_attempt IS NULL
                        AND attempt_count >= 2
                        AND generation - 1
                            BETWEEN attempt_count + 1
                            AND 2 * attempt_count - 1)))
            OR (state_kind = 'dead_letter'
                AND last_operation_kind IN ('claim', 'observe_time')
                AND attempt_count = policy_max_attempts
                AND generation - 1 BETWEEN attempt_count + 1
                    AND 2 * attempt_count)
            OR (state_kind IN ('retry_scheduled', 'expired')
                AND last_operation_kind = 'record_outcome'
                AND attempt_count >= 1
                AND attempt_count < policy_max_attempts
                AND generation - 1 BETWEEN attempt_count + 1
                    AND 2 * attempt_count)
            OR (state_kind IN ('delivered', 'dead_letter')
                AND last_operation_kind = 'record_outcome'
                AND attempt_count BETWEEN 1 AND policy_max_attempts
                AND generation - 1 BETWEEN attempt_count + 1
                    AND 2 * attempt_count)
            OR (state_kind = 'suppressed'
                AND last_operation_kind = 'record_outcome'
                AND suppression_reason = 'recipient_unreachable'
                AND attempt_count BETWEEN 1 AND policy_max_attempts
                AND generation - 1 BETWEEN attempt_count + 1
                    AND 2 * attempt_count)
            OR (state_kind = 'suppressed'
                AND last_operation_kind = 'suppress'
                AND ((attempt_count = 0 AND generation = 2)
                    OR (attempt_count >= 1
                        AND generation - 1
                            BETWEEN attempt_count + 1
                            AND 2 * attempt_count + 1)))
            OR (state_kind = 'expired'
                AND last_operation_kind = 'observe_time'
                AND attempt_count < policy_max_attempts
                AND ((attempt_count = 0 AND generation = 2)
                    OR (attempt_count >= 1
                        AND generation - 1
                            BETWEEN attempt_count + 1
                            AND 2 * attempt_count + 1)))
            OR (state_kind = 'deleted'
                AND last_operation_kind = 'purge_terminal'
                AND (((terminal_kind IN ('delivered', 'dead_letter')
                        OR (terminal_kind = 'suppressed'
                            AND suppression_reason
                                = 'recipient_unreachable'))
                    AND attempt_count BETWEEN 1
                        AND policy_max_attempts
                    AND generation - 1 BETWEEN attempt_count + 2
                        AND 2 * attempt_count + 1)
                    OR ((terminal_kind = 'expired'
                            OR (terminal_kind = 'suppressed'
                                AND suppression_reason
                                    <> 'recipient_unreachable'))
                        AND ((attempt_count = 0
                                AND generation - 1 = 2)
                            OR (attempt_count >= 1
                                AND attempt_count
                                    <= policy_max_attempts
                                AND generation - 1
                                    BETWEEN attempt_count + 2
                                    AND 2 * attempt_count + 2)))))
        )
    ) IS TRUE)
);

-- ---------------------------------------------------------------------
-- notification_delivery_undeleted_refs: one row per undeleted
-- obligation of a closure result, flattening the obligation
-- reference set. An owned space reference carries the space
-- foreign key; the backup reference carries no space, exactly
-- once per delivery. The key is the whole triple with nulls
-- not distinct, so a repeated space and a second backup row
-- both collide; there is no order column, no array and no
-- document column, and the set order of the domain list is not
-- stored. Rows are written only inside the genesis bundle and
-- never updated or deleted, so the tombstone keeps the set.
-- ---------------------------------------------------------------------
CREATE TABLE app.notification_delivery_undeleted_refs (
    delivery_id uuid NOT NULL,
    ref_kind text NOT NULL,
    ref_space_id uuid,
    CONSTRAINT uq_notification_delivery_undeleted_refs_key
        UNIQUE NULLS NOT DISTINCT
        (delivery_id, ref_kind, ref_space_id),
    CONSTRAINT fk_notification_delivery_undeleted_refs_delivery
        FOREIGN KEY (delivery_id)
        REFERENCES app.notification_deliveries (delivery_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_notification_delivery_undeleted_refs_space
        FOREIGN KEY (ref_space_id)
        REFERENCES app.spaces (space_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT ck_notification_delivery_undeleted_refs_ids
        CHECK (
        delivery_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND ref_space_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
    ),
    CONSTRAINT ck_notification_delivery_undeleted_refs_matrix
        CHECK (
        (ref_kind = 'owned_space' AND ref_space_id IS NOT NULL)
        OR (ref_kind = 'backup' AND ref_space_id IS NULL)
    )
);

-- The enqueue dedupe key: one row per source operation, exact
-- kind axes and exact recipient axes, nulls not distinct so a
-- replayed fan-out collides through the null axes even after
-- the tombstone purge. The context axes stay outside the key.
-- No upsert anywhere: a conflict is a distinct PostgreSQL error
-- the caller rolls back and reclassifies in a fresh transaction.
CREATE UNIQUE INDEX uq_notification_deliveries_dedupe
    ON app.notification_deliveries (
        source_kind, source_operation_id, notify_target,
        variant_kind, subkind, kind_subject_device_id,
        kind_from_device_id, kind_to_device_id,
        kind_primary_device_id, kind_to_identity_id,
        closure_outcome, recipient_kind, recipient_account_id,
        recipient_device_id, recipient_identity_id,
        recipient_closure_id
    ) NULLS NOT DISTINCT;

-- Worker due scan: pending and retry rows by next attempt.
CREATE INDEX ix_notification_deliveries_due
    ON app.notification_deliveries (next_attempt_at, delivery_id)
    WHERE state_kind IN ('pending', 'retry_scheduled');

-- Worker reclaim scan: live claims by claim expiry.
CREATE INDEX ix_notification_deliveries_claim_expiry
    ON app.notification_deliveries (claim_expires_at)
    WHERE state_kind = 'claimed';

-- Worker purge scan: terminal rows not yet purged, by the
-- terminal instant their retention runs from.
CREATE INDEX ix_notification_deliveries_terminal_purge
    ON app.notification_deliveries (terminal_at)
    WHERE state_kind IN (
        'delivered', 'dead_letter', 'suppressed', 'expired'
    );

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
-- exactly two points on the delivery row: the created instant
-- at genesis and the operation instant of every update, each no
-- more than 60 seconds ahead of, or 300 seconds behind, the
-- database clock, so a caller cannot future-date or backdate a
-- genesis or a transition; the child guard reuses the same
-- window on the parent created instant. The database clock is
-- the time truth. A transaction that waits longer than that
-- window must fail and retry with a fresh instant; the no-write
-- exact-retry and no-change outcomes never write, so they are
-- unaffected.
-- Write protocol inside one bundle transaction: the ledger
-- heads of layers 1 (account operation), 2 (space operation),
-- 4 (device and directive), 4b (account audit), 4c (space
-- audit) and 4d (quota) that the bundle touches are locked and
-- written in layer order before the layer 5 source aggregates;
-- the delivery rows of the bundle follow the source aggregate,
-- in ascending delivery identifier order, each undeleted child
-- row directly after its parent row; audit entries, outbox
-- entries and operation-ledger entries are written only after
-- that, never locking a ledger head for the first time at that
-- step. A worker bundle that claims or records several
-- deliveries takes them in the same ascending order, so two
-- workers cannot invert. The guards rely on that order only
-- for their own row; they lock nothing else on the caller's
-- behalf beyond the child guard share lock on its parent.
-- Several transitions in one transaction repeat the CAS step in
-- effect order. The primary key and the dedupe index are final
-- under concurrency; no upsert anywhere, and a unique conflict
-- is a distinct PostgreSQL error, not the generic guard error:
-- the caller rolls back, maps it to a generic outward code with
-- constraint detail redacted, and reclassifies in a fresh
-- transaction.
-- ---------------------------------------------------------------------
CREATE FUNCTION app.guard_notification_deliveries()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        PERFORM app.guard_fail();
    ELSIF TG_OP = 'INSERT' THEN
        -- Genesis row only: pending at generation 1 with no
        -- attempt spent, the next attempt at the occurred
        -- instant, no last operation and the created instant
        -- inside the database clock window, so a late genesis
        -- cannot be backdated or freshly dated into existence;
        -- a later backfill slice must replace this guard
        -- explicitly, never bypass it ad hoc. This guard alone
        -- does not prove the enqueue authority, the pinned
        -- recipient or the rest of the bundle: those are the
        -- caller's transaction, and the deferred validator
        -- still demands the undeleted child set of a closure
        -- result.
        IF NEW.state_kind <> 'pending'
            OR NEW.generation <> 1
            OR NEW.attempt_count <> 0
            OR NEW.next_attempt_at IS DISTINCT FROM
                NEW.occurred_at
            OR NEW.last_operation_id IS NOT NULL
            OR NEW.created_at
                > clock_timestamp() + interval '60 seconds'
            OR NEW.created_at
                < clock_timestamp() - interval '300 seconds'
        THEN
            PERFORM app.guard_fail();
        END IF;
    ELSE
        -- CAS step common to every transition: the generation
        -- advances exactly one step, the operation identifier
        -- is fresh against the recorded one, the source, the
        -- delivery, the claim in flight and the recorded claim,
        -- and every genesis axis -- source, kind,
        -- recipient, context, policy snapshot and the occurred
        -- and created instants -- is immutable, so a no-write
        -- exact retry or no-change outcome never reaches this
        -- update and a replayed write fails on the generation
        -- alone. The operation instant never moves backwards
        -- from the previous event and stays inside the database
        -- clock window; keeping the same instant as the
        -- previous event is allowed on every transition, as in
        -- the domain monotonic clock.
        IF NEW.generation <> OLD.generation + 1
            OR NEW.last_operation_id IS NULL
            OR NEW.last_operation_id
                IS NOT DISTINCT FROM OLD.last_operation_id
            OR NEW.last_operation_id
                IS NOT DISTINCT FROM NEW.source_operation_id
            OR NEW.last_operation_id
                IS NOT DISTINCT FROM NEW.delivery_id
            OR NEW.last_operation_id
                IS NOT DISTINCT FROM OLD.claim_id
            OR NEW.last_operation_id
                IS NOT DISTINCT FROM OLD.last_claim_id
            OR NEW.delivery_id IS DISTINCT FROM OLD.delivery_id
            OR NEW.source_kind IS DISTINCT FROM OLD.source_kind
            OR NEW.source_operation_id IS DISTINCT FROM
                OLD.source_operation_id
            OR NEW.notify_target IS DISTINCT FROM OLD.notify_target
            OR NEW.variant_kind IS DISTINCT FROM OLD.variant_kind
            OR NEW.subkind IS DISTINCT FROM OLD.subkind
            OR NEW.kind_subject_device_id IS DISTINCT FROM
                OLD.kind_subject_device_id
            OR NEW.kind_from_device_id IS DISTINCT FROM
                OLD.kind_from_device_id
            OR NEW.kind_to_device_id IS DISTINCT FROM OLD.kind_to_device_id
            OR NEW.kind_primary_device_id IS DISTINCT FROM
                OLD.kind_primary_device_id
            OR NEW.kind_to_identity_id IS DISTINCT FROM
                OLD.kind_to_identity_id
            OR NEW.closure_outcome IS DISTINCT FROM OLD.closure_outcome
            OR NEW.recipient_kind IS DISTINCT FROM OLD.recipient_kind
            OR NEW.recipient_account_id IS DISTINCT FROM
                OLD.recipient_account_id
            OR NEW.recipient_device_id IS DISTINCT FROM
                OLD.recipient_device_id
            OR NEW.recipient_identity_id IS DISTINCT FROM
                OLD.recipient_identity_id
            OR NEW.recipient_closure_id IS DISTINCT FROM
                OLD.recipient_closure_id
            OR NEW.context_kind IS DISTINCT FROM OLD.context_kind
            OR NEW.context_space_id IS DISTINCT FROM OLD.context_space_id
            OR NEW.context_account_id IS DISTINCT FROM
                OLD.context_account_id
            OR NEW.policy_max_attempts IS DISTINCT FROM
                OLD.policy_max_attempts
            OR NEW.policy_initial_backoff_seconds IS DISTINCT FROM
                OLD.policy_initial_backoff_seconds
            OR NEW.policy_max_backoff_seconds IS DISTINCT FROM
                OLD.policy_max_backoff_seconds
            OR NEW.policy_jitter_percent IS DISTINCT FROM
                OLD.policy_jitter_percent
            OR NEW.policy_claim_ttl_seconds IS DISTINCT FROM
                OLD.policy_claim_ttl_seconds
            OR NEW.policy_max_delivery_age_seconds IS DISTINCT FROM
                OLD.policy_max_delivery_age_seconds
            OR NEW.policy_terminal_retention_seconds IS DISTINCT FROM
                OLD.policy_terminal_retention_seconds
            OR NEW.occurred_at IS DISTINCT FROM OLD.occurred_at
            OR NEW.created_at IS DISTINCT FROM OLD.created_at
            OR NEW.last_operation_at IS NULL
            OR NEW.last_operation_at
                < COALESCE(OLD.last_operation_at, OLD.created_at)
            OR NEW.last_operation_at
                > clock_timestamp() + interval '60 seconds'
            OR NEW.last_operation_at
                < clock_timestamp() - interval '300 seconds'
        THEN
            PERFORM app.guard_fail();
        END IF;
        -- Exactly one of five closed transitions, keyed by the
        -- recorded kind. The CHECK matrices pin the fingerprint
        -- exact against the produced state; each branch here
        -- pins the produced row against the previous row, so no
        -- transition can rewrite the attempt it claims to
        -- continue.
        IF NEW.last_operation_kind = 'claim' THEN
            IF NEW.last_eligibility_class
                    IS DISTINCT FROM (CASE WHEN (NEW.source_kind =
                        'lifecycle' AND NEW.notify_target IN
                        ('former_owner', 'former_member',
                        'former_owner_email')) OR (NEW.source_kind =
                        'email_change' AND NEW.variant_kind = 'old_address')
                        OR NEW.source_kind = 'account_closure' THEN
                        'former_recipient_notice' ELSE
                        'recipient_still_eligible' END)
                OR NEW.last_observed_at IS NULL
                OR NEW.last_observed_at IS DISTINCT FROM NEW.last_operation_at
                OR NEW.last_claim_id IS NULL
                OR NEW.last_claim_id
                    IS NOT DISTINCT FROM OLD.claim_id
                OR NEW.last_claim_id
                    IS NOT DISTINCT FROM OLD.last_claim_id
                OR NEW.last_claim_id
                    IS NOT DISTINCT FROM NEW.source_operation_id
                OR NEW.last_claim_id
                    IS NOT DISTINCT FROM NEW.delivery_id
                OR NEW.last_claim_id
                    IS NOT DISTINCT FROM NEW.last_operation_id
                OR NOT ((
                    (OLD.state_kind IN ('pending', 'retry_scheduled')
                        AND NEW.state_kind = 'claimed'
                        AND NEW.attempt_count = OLD.attempt_count + 1
                        AND NEW.last_reclaimed_attempt IS NULL
                        AND OLD.next_attempt_at
                            <= NEW.last_operation_at
                        AND EXTRACT(EPOCH FROM NEW.last_operation_at)
                            <= EXTRACT(EPOCH FROM NEW.occurred_at)
                                + NEW.policy_max_delivery_age_seconds)
                    OR (OLD.state_kind = 'claimed'
                        AND NEW.last_operation_at
                            > OLD.claim_expires_at
                        AND ((OLD.attempt_count
                                < OLD.policy_max_attempts
                                AND NEW.state_kind = 'claimed'
                                AND NEW.attempt_count
                                    = OLD.attempt_count + 1
                                AND NEW.last_reclaimed_attempt
                                    = OLD.attempt_count
                                AND EXTRACT(EPOCH FROM
                                        NEW.last_operation_at)
                                    <= EXTRACT(EPOCH FROM
                                        NEW.occurred_at)
                                        +
                                            NEW.policy_max_delivery_age_seconds)
                            OR (OLD.attempt_count
                                    = OLD.policy_max_attempts
                                AND NEW.state_kind = 'dead_letter'
                                AND NEW.attempt_count
                                    = OLD.attempt_count
                                AND NEW.last_reclaimed_attempt
                                    = OLD.attempt_count)))
                ) IS TRUE)
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSIF NEW.last_operation_kind = 'record_outcome' THEN
            IF OLD.state_kind <> 'claimed'
                OR NEW.last_claim_id IS NULL
                OR NEW.last_claim_id IS DISTINCT FROM OLD.claim_id
                OR NEW.last_attempt IS DISTINCT FROM
                    OLD.attempt_count
                OR NEW.attempt_count <> OLD.attempt_count
                OR NEW.state_kind NOT IN (
                    'delivered', 'retry_scheduled', 'dead_letter',
                    'suppressed', 'expired'
                )
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSIF NEW.last_operation_kind = 'suppress' THEN
            IF OLD.state_kind NOT IN (
                    'pending', 'retry_scheduled', 'claimed'
                )
                OR NEW.state_kind <> 'suppressed'
                OR NEW.attempt_count <> OLD.attempt_count
                OR NEW.last_reason IS NULL
                OR NEW.last_reason
                    IS NOT DISTINCT FROM 'recipient_unreachable'
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSIF NEW.last_operation_kind = 'observe_time' THEN
            IF NEW.attempt_count <> OLD.attempt_count
                OR NOT ((
                    (OLD.state_kind IN ('pending', 'retry_scheduled')
                        AND NEW.state_kind = 'expired'
                        AND EXTRACT(EPOCH FROM NEW.last_operation_at)
                            > EXTRACT(EPOCH FROM NEW.occurred_at)
                                + NEW.policy_max_delivery_age_seconds)
                    OR (OLD.state_kind = 'claimed'
                        AND NEW.last_operation_at
                            > OLD.claim_expires_at
                        AND ((OLD.attempt_count
                                = OLD.policy_max_attempts
                                AND NEW.state_kind = 'dead_letter')
                            OR (OLD.attempt_count
                                    < OLD.policy_max_attempts
                                AND NEW.state_kind = 'expired'
                                AND EXTRACT(EPOCH FROM
                                        NEW.last_operation_at)
                                    > EXTRACT(EPOCH FROM
                                        NEW.occurred_at)
                                        +
                                            NEW.policy_max_delivery_age_seconds)))
                ) IS TRUE)
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSIF NEW.last_operation_kind = 'purge_terminal' THEN
            IF OLD.state_kind NOT IN (
                    'delivered', 'dead_letter', 'suppressed',
                    'expired'
                )
                OR NEW.state_kind <> 'deleted'
                OR NEW.terminal_kind IS DISTINCT FROM
                    OLD.state_kind
                OR NEW.attempt_count <> OLD.attempt_count
                OR NEW.terminal_at IS DISTINCT FROM OLD.terminal_at
                OR NEW.failure_kind IS DISTINCT FROM OLD.failure_kind
                OR NEW.failure_retry_after_seconds
                    IS DISTINCT FROM OLD.failure_retry_after_seconds
                OR NEW.suppression_reason
                    IS DISTINCT FROM OLD.suppression_reason
                OR OLD.terminal_at IS NULL
                OR EXTRACT(EPOCH FROM OLD.terminal_at)
                    + OLD.policy_terminal_retention_seconds
                    > EXTRACT(EPOCH FROM NEW.last_operation_at)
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

CREATE TRIGGER trg_notification_deliveries_guard
    BEFORE INSERT OR UPDATE OR DELETE
    ON app.notification_deliveries
    FOR EACH ROW
    EXECUTE FUNCTION app.guard_notification_deliveries();

-- The child rows are immutable and insertable only inside the
-- genesis bundle: the parent row, read under a share lock, is
-- still the pending generation 1 closure result inside the
-- database clock window, so no obligation can be added to a
-- delivery that has already moved and none can be removed from
-- the tombstone set.
CREATE FUNCTION app.guard_notification_delivery_undeleted_refs()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    parent_state text;
    parent_generation bigint;
    parent_source text;
    parent_outcome text;
    parent_created_at timestamptz;
BEGIN
    IF TG_OP = 'DELETE' OR TG_OP = 'UPDATE' THEN
        PERFORM app.guard_fail();
    ELSE
        SELECT state_kind, generation, source_kind,
                closure_outcome, created_at
            INTO parent_state, parent_generation, parent_source,
                parent_outcome, parent_created_at
        FROM app.notification_deliveries
        WHERE delivery_id = NEW.delivery_id
        FOR SHARE;
        IF parent_state IS NULL
            OR parent_state IS DISTINCT FROM 'pending'
            OR parent_generation IS DISTINCT FROM 1
            OR parent_source IS DISTINCT FROM 'account_closure'
            OR parent_outcome IS DISTINCT FROM
                'some_objects_undeleted'
            OR parent_created_at IS NULL
            OR parent_created_at
                > clock_timestamp() + interval '60 seconds'
            OR parent_created_at
                < clock_timestamp() - interval '300 seconds'
        THEN
            PERFORM app.guard_fail();
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_notification_delivery_undeleted_refs_guard
    BEFORE INSERT OR UPDATE OR DELETE
    ON app.notification_delivery_undeleted_refs
    FOR EACH ROW
    EXECUTE FUNCTION
        app.guard_notification_delivery_undeleted_refs();

-- The deferred commit validator runs at commit, after the
-- whole bundle, so the child rows may be written in bundle
-- order around the parent row. Per queued snapshot of either
-- table it re-requires the child set exact against the closure
-- outcome: at least one undeleted row exactly for a closure
-- result with undeleted obligations, and none for a completed
-- closure or any other kind, so an intermediate snapshot
-- cannot commit behind a later one. No operation ledger entry
-- is demanded: this slice records no ledger family of its own
-- and permanent deduplication of operation identifiers beyond
-- the last operation stays the caller ledger protocol. The
-- caller must never force these constraint triggers immediate
-- and then mutate the child rows in the same transaction: each
-- snapshot is judged when the trigger runs, and a later
-- mutation in that transaction is re-judged only at the next
-- delivery or child write. This validator alone is not the
-- whole of domain rehydrate: the transition history is ensured
-- by the guards at write time and is not rescanned here, so
-- validator plus guards plus the CHECK matrices together mirror
-- the committed state.
CREATE FUNCTION app.validate_notification_delivery()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    parent_outcome text;
    child_count bigint;
BEGIN
    SELECT closure_outcome INTO parent_outcome
    FROM app.notification_deliveries
    WHERE delivery_id = NEW.delivery_id;
    SELECT COUNT(*) INTO child_count
    FROM app.notification_delivery_undeleted_refs
    WHERE delivery_id = NEW.delivery_id;
    IF (child_count > 0)
            IS DISTINCT FROM
            COALESCE(parent_outcome = 'some_objects_undeleted',
                false)
    THEN
        PERFORM app.guard_fail();
    END IF;
    RETURN NULL;
END;
$$;

CREATE CONSTRAINT TRIGGER trg_notification_deliveries_valid
    AFTER INSERT OR UPDATE ON app.notification_deliveries
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION app.validate_notification_delivery();

CREATE CONSTRAINT TRIGGER
    trg_notification_delivery_undeleted_refs_valid
    AFTER INSERT ON app.notification_delivery_undeleted_refs
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION app.validate_notification_delivery();

COMMIT;
