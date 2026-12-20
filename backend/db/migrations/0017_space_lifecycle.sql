-- DuetVault space lifecycle schema, slice 0017.
-- DRAFT / NHAP: NOT APPLIED, NOT PARSER-VERIFIED.
-- Chua ap dung vao bat ky co so du lieu nao, chua duoc kiem chung
-- bang trinh phan tich cu phap cua PostgreSQL 17, va khong phai
-- bang chung cho bat ky cong kiem soat nao (khong tick gate, khong
-- phai bang chung G0/G1).
-- Target dialect: PostgreSQL 17, plain SQL only. Applies only
-- after slice 0001 (schema app, accounts, spaces,
-- space_operation_ledger_entries and app.guard_fail must exist).
-- No ALTER: this slice only adds its one table, its guard and
-- validator functions and their triggers, and touches no row of
-- an earlier slice. No secondary index: the primary key is the
-- only unique axis, and no worker index is invented here.
-- No roles, no grants, no migration runner, no dependencies here:
-- those belong to a later slice with a real database.
-- Identifiers are application-generated uuid values supplied
-- explicitly by the caller; every value is supplied, none implied.
-- All instants are timestamptz at whole seconds. Closed value
-- sets are text plus CHECK constraints, and no Unknown value of
-- any domain enum has a literal. This slice stores one lifecycle
-- row per space, flattening the domain SpaceLifecycleRecord: the
-- seven phases, the delete and transfer axes of the active phase,
-- the background conditions (two locks, the over-limit triple and
-- the expiry flag), the epoch, policy version, generation and
-- last event instant, the pending source deletion obligation and
-- the last confirmed source transfer, the three retained
-- obligations flattened one purpose per axis group, the last
-- operation and its eighteen fingerprint axes. The transfer
-- origin owner is the row owner and is not stored again; the
-- cloud policy fingerprint state is stored, so the recorded
-- fingerprint is exact and never derived from the lock axis. It
-- stores no updated_at, no created_at, no effective status and no
-- membership or manifest version, and never a secret, a
-- plaintext, an address, a file name, a digest, an assertion, a
-- manifest or any content: the retained axes name only the
-- obligation, its former owner and its retain-until instant, and
-- the provider axes name only progress sizes, the definitive flag
-- and the closed failure kind. Transfer and operation identifiers
-- are opaque uuid values with no foreign key and no global
-- uniqueness: no table in this schema owns them.
-- State guards (end of file) enforce, in the database itself:
-- LC-B1 genesis insert only (generation 0, open, no member, epoch
-- and policy version 1, explicit delete mode, every condition,
-- obligation and last operation axis empty, the owner, epoch and
-- policy version exact against the spaces row read under a share
-- lock, the last event instant equal to the spaces created
-- instant inside the database clock window, no operation ledger
-- entry demanded);
-- LC-B2 CAS operation update exactly one generation step to the
-- 1000000000 ceiling with a fresh operation identifier, the space
-- immutable, the event instant never moving backwards inside the
-- database clock window, the spaces row already carrying the new
-- owner, epoch and policy version under a share lock, in exactly
-- one of the eighteen closed operation kinds with the policy and
-- epoch deltas the domain records (policy plus one except request
-- transfer, cancel while waiting and every recorded no-change;
-- epoch plus one only at recover, commit transfer and member
-- departed), every axis the kind does not name exact against the
-- previous row, and the resulting policy version the new policy
-- version -- with the no-write exact-retry outcome never reaching
-- an update;
-- LC-B3 system update with no operation identifier of its own:
-- one generation step, the last operation and epoch exact, the
-- event instant never moving backwards, an observation advancing
-- the event instant strictly with every state axis exact, observe
-- time applying a due phase and a due over-limit note together
-- (policy plus one exactly when a phase fell due), provider
-- progress and failure monotone with the definitive flag clearing
-- only on a real deleted advance, provider completion landing
-- deleted with the background conditions cleared, and source
-- failure and completion moving only the pending source axes;
-- LC-B4 the database-only fence synchronisation (one generation
-- and policy step, every state, last operation and event axis
-- exact, the spaces row already at the new policy version with
-- its updated instant inside the clock window at or after the
-- last event instant, no ledger entry demanded for the step) and
-- the write protocol and lock order the guards rely on (ledger
-- heads of the prior layers locked before the layer 5 source
-- aggregates, and within layer 5 every bundle that touches the
-- lifecycle row follows this slice order: the closure head, its
-- obligations, its connections, the email change row, the cloud
-- connection rows, the vault backup head, its snapshot rows and
-- its mark rows, then the space row, this lifecycle row, the
-- space cloud storage row, the membership row, the configuration
-- row, the invite row, the upload row and the item deletion row,
-- with audit, outbox and operation-ledger entries only after
-- layer 5; several spaces lock their space rows then their
-- lifecycle rows in ascending space identifier order, and a
-- configuration bundle writes the space row, the lifecycle
-- fence synchronisation, then the configuration row; see design
-- note);
-- LC-B5 the deferred commit validator (a space operation ledger
-- entry present at commit for the recorded last operation of
-- every queued row snapshot that carries one, genesis and the
-- system-only rows demanding none, with the entry family, kind,
-- fingerprint, outcome and resulting generation not compared and
-- the final spaces snapshot not compared);
-- LC-B6 slice conventions (uuid, clock window at the genesis,
-- operation, system and fence synchronisation points, generic
-- guard errors with no detail, no defaults, no secret or content
-- columns, checked statically by inventory, hash and marker).
-- Authority, evidence windows, the current policy values, every
-- effect of a transition and the result message are the caller's
-- side; see design note.

BEGIN;

-- ---------------------------------------------------------------------
-- space_lifecycles: one row per space, flattening the domain
-- SpaceLifecycleRecord across sixty-seven columns. The space
-- identifier is the primary key and a foreign key; the composite
-- space and owner foreign key is deferrable initially deferred so
-- a transfer bundle may write the spaces owner and this row in
-- guard order inside one transaction, while the guard itself
-- reads the spaces row under a share lock and demands the new
-- owner, epoch and policy version already there. The member, the
-- transfer recipient, the three retained former owners, the
-- pending source former owner, the last operation actor and the
-- fingerprint member are account foreign keys; the transfer and
-- operation identifiers are opaque. The phase matrix is two-way
-- over the seven phases: open carries no delete or transfer axis;
-- recovery hold carries the requested or expiry cause with its
-- exact requester, the recovery mode, the requested instant, the
-- deadline exactly 86400 seconds later and the member-present
-- flag exact against the member axis; delete pending provider
-- carries any cause with its exact requester, the progress pair
-- all-or-none with deleted at or under total, the definitive flag
-- and the failure kind consistent with it; deleted carries only
-- the cause and the deleted instant with the locks, over-limit,
-- expiry flag, failure kind and retained copy and provider axes
-- cleared and a retained source obligation allowed to remain;
-- transfer waiting carries the transfer to the member with no
-- origin, start, closure deadline, required total, pending source
-- or retained axis; transfer copying carries the origin, start
-- and required total, voluntary with no closure deadline, the
-- member exact as recipient and no retained axis, account closure
-- with the closure deadline exactly 604800 seconds after the
-- request, the member absent or the recipient and the retained
-- copy obligation exact against the transfer; transfer pending
-- closure carries the closure deadline and the retained copy
-- obligation exact with no origin, start or required total. The
-- over-limit triple is all-or-none resolving exactly 604800
-- seconds after it began, noted overdue only at or after the
-- resolve instant, in the open, hold and pending phases only. The
-- pending source triple is all-or-none with a former owner other
-- than the owner, no member, a transfer other than the last
-- confirmed one, in the open, hold, pending and deleted phases
-- only. Each retained obligation is all-or-none, the source exact
-- against the pending source obligation, the provider obligation
-- only while pending on an account closure or timeout cause for
-- the owner, every retain-until at most the last event instant
-- plus its purpose bound and no floor. Generation 0 is the
-- genesis shape only; a row with no last operation is a genesis
-- row advanced only by system observation or fence
-- synchronisation; a recorded last operation carries the actor
-- and fingerprint matrix of its kind and stays feasible against
-- the current phase exactly as domain rehydrate checks it,
-- including the phase evolution system steps may have applied
-- without overwriting it.
-- ---------------------------------------------------------------------
CREATE TABLE app.space_lifecycles (
    space_id uuid NOT NULL,
    owner_account_id uuid NOT NULL,
    member_account_id uuid,
    delete_mode text NOT NULL,
    phase_kind text NOT NULL,
    delete_cause text,
    delete_requester text,
    recovery_requested_at timestamptz,
    recovery_deadline timestamptz,
    recovery_member_present boolean,
    provider_progress_total_bytes numeric,
    provider_progress_deleted_bytes numeric,
    provider_definitive_failure boolean,
    deleted_at timestamptz,
    transfer_id uuid,
    transfer_to_member_account_id uuid,
    transfer_requested_at timestamptz,
    transfer_origin text,
    copy_started_at timestamptz,
    closure_deadline timestamptz,
    required_copy_total_bytes numeric,
    security_lock boolean NOT NULL,
    cloud_quota_policy_lock boolean NOT NULL,
    over_limit_since timestamptz,
    over_limit_resolve_by timestamptz,
    over_limit_overdue_noted boolean,
    expired_awaiting_extension boolean NOT NULL,
    epoch bigint NOT NULL,
    policy_version bigint NOT NULL,
    generation bigint NOT NULL,
    last_event_at timestamptz NOT NULL,
    pending_source_transfer_id uuid,
    pending_source_former_owner_account_id uuid,
    pending_source_failure_noted boolean,
    last_source_deletion_confirmed_transfer_id uuid,
    provider_failure_kind text,
    retained_copy_transfer_id uuid,
    retained_copy_former_owner_account_id uuid,
    retained_copy_until timestamptz,
    retained_source_transfer_id uuid,
    retained_source_former_owner_account_id uuid,
    retained_source_until timestamptz,
    retained_provider_former_owner_account_id uuid,
    retained_provider_until timestamptz,
    last_operation_id uuid,
    last_operation_kind text,
    last_operation_actor_account_id uuid,
    last_operation_outcome text,
    last_operation_resulting_policy_version bigint,
    last_param_transfer_id uuid,
    last_param_member_account_id uuid,
    last_param_delete_mode text,
    last_param_new_deadline timestamptz,
    last_param_expiry_deadline timestamptz,
    last_param_expiry_behavior text,
    last_param_cloud_policy_state text,
    last_param_readiness_available_bytes numeric,
    last_param_readiness_required_bytes numeric,
    last_param_commit_total_bytes numeric,
    last_param_commit_used_after_bytes numeric,
    last_param_commit_limit_bytes numeric,
    last_param_commit_owned_spaces_before bigint,
    last_param_commit_max_owned_spaces bigint,
    last_param_within_owned_spaces bigint,
    last_param_within_max_owned_spaces bigint,
    last_param_within_used_bytes numeric,
    last_param_within_limit_bytes numeric,
    CONSTRAINT pk_space_lifecycles
        PRIMARY KEY (space_id),
    CONSTRAINT fk_space_lifecycles_space
        FOREIGN KEY (space_id)
        REFERENCES app.spaces (space_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_space_lifecycles_space_owner
        FOREIGN KEY (space_id, owner_account_id)
        REFERENCES app.spaces (space_id, owner_account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION
        DEFERRABLE INITIALLY DEFERRED,
    CONSTRAINT fk_space_lifecycles_member
        FOREIGN KEY (member_account_id)
        REFERENCES app.accounts (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_space_lifecycles_transfer_recipient
        FOREIGN KEY (transfer_to_member_account_id)
        REFERENCES app.accounts (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_space_lifecycles_pending_source_former
        FOREIGN KEY (pending_source_former_owner_account_id)
        REFERENCES app.accounts (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_space_lifecycles_retained_copy_former
        FOREIGN KEY (retained_copy_former_owner_account_id)
        REFERENCES app.accounts (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_space_lifecycles_retained_source_former
        FOREIGN KEY (retained_source_former_owner_account_id)
        REFERENCES app.accounts (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_space_lifecycles_retained_provider_former
        FOREIGN KEY (retained_provider_former_owner_account_id)
        REFERENCES app.accounts (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_space_lifecycles_last_actor
        FOREIGN KEY (last_operation_actor_account_id)
        REFERENCES app.accounts (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_space_lifecycles_last_param_member
        FOREIGN KEY (last_param_member_account_id)
        REFERENCES app.accounts (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT ck_space_lifecycles_ids_not_nil CHECK ((
        space_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND owner_account_id
            <> '00000000-0000-0000-0000-000000000000'::uuid
        AND member_account_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND transfer_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND transfer_to_member_account_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND pending_source_transfer_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND pending_source_former_owner_account_id
            IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND last_source_deletion_confirmed_transfer_id
            IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND retained_copy_transfer_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND retained_copy_former_owner_account_id
            IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND retained_source_transfer_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND retained_source_former_owner_account_id
            IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND retained_provider_former_owner_account_id
            IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND last_operation_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND last_operation_actor_account_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND last_param_transfer_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND last_param_member_account_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
    ) IS TRUE),
    CONSTRAINT ck_space_lifecycles_bounds CHECK ((
        epoch BETWEEN 1 AND 4294967295
        AND policy_version BETWEEN 1 AND 1000000000
        AND generation BETWEEN 0 AND 1000000000
        AND (last_operation_resulting_policy_version IS NULL
            OR last_operation_resulting_policy_version
                BETWEEN 1 AND 1000000000)
        AND (last_param_commit_owned_spaces_before IS NULL
            OR last_param_commit_owned_spaces_before
                BETWEEN 0 AND 4294967295)
        AND (last_param_commit_max_owned_spaces IS NULL
            OR last_param_commit_max_owned_spaces
                BETWEEN 0 AND 4294967295)
        AND (last_param_within_owned_spaces IS NULL
            OR last_param_within_owned_spaces
                BETWEEN 0 AND 4294967295)
        AND (last_param_within_max_owned_spaces IS NULL
            OR last_param_within_max_owned_spaces
                BETWEEN 0 AND 4294967295)
    ) IS TRUE),
    CONSTRAINT ck_space_lifecycles_numeric_u64 CHECK ((
        (provider_progress_total_bytes IS NULL
            OR (provider_progress_total_bytes
                    = trunc(provider_progress_total_bytes)
                AND provider_progress_total_bytes
                    < 'Infinity'::numeric
                AND provider_progress_total_bytes
                    BETWEEN 0 AND 18446744073709551615))
        AND (provider_progress_deleted_bytes IS NULL
            OR (provider_progress_deleted_bytes
                    = trunc(provider_progress_deleted_bytes)
                AND provider_progress_deleted_bytes
                    < 'Infinity'::numeric
                AND provider_progress_deleted_bytes
                    BETWEEN 0 AND 18446744073709551615))
        AND (required_copy_total_bytes IS NULL
            OR (required_copy_total_bytes
                    = trunc(required_copy_total_bytes)
                AND required_copy_total_bytes
                    < 'Infinity'::numeric
                AND required_copy_total_bytes
                    BETWEEN 0 AND 18446744073709551615))
        AND (last_param_readiness_available_bytes IS NULL
            OR (last_param_readiness_available_bytes
                    = trunc(last_param_readiness_available_bytes)
                AND last_param_readiness_available_bytes
                    < 'Infinity'::numeric
                AND last_param_readiness_available_bytes
                    BETWEEN 0 AND 18446744073709551615))
        AND (last_param_readiness_required_bytes IS NULL
            OR (last_param_readiness_required_bytes
                    = trunc(last_param_readiness_required_bytes)
                AND last_param_readiness_required_bytes
                    < 'Infinity'::numeric
                AND last_param_readiness_required_bytes
                    BETWEEN 0 AND 18446744073709551615))
        AND (last_param_commit_total_bytes IS NULL
            OR (last_param_commit_total_bytes
                    = trunc(last_param_commit_total_bytes)
                AND last_param_commit_total_bytes
                    < 'Infinity'::numeric
                AND last_param_commit_total_bytes
                    BETWEEN 0 AND 18446744073709551615))
        AND (last_param_commit_used_after_bytes IS NULL
            OR (last_param_commit_used_after_bytes
                    = trunc(last_param_commit_used_after_bytes)
                AND last_param_commit_used_after_bytes
                    < 'Infinity'::numeric
                AND last_param_commit_used_after_bytes
                    BETWEEN 0 AND 18446744073709551615))
        AND (last_param_commit_limit_bytes IS NULL
            OR (last_param_commit_limit_bytes
                    = trunc(last_param_commit_limit_bytes)
                AND last_param_commit_limit_bytes
                    < 'Infinity'::numeric
                AND last_param_commit_limit_bytes
                    BETWEEN 0 AND 18446744073709551615))
        AND (last_param_within_used_bytes IS NULL
            OR (last_param_within_used_bytes
                    = trunc(last_param_within_used_bytes)
                AND last_param_within_used_bytes
                    < 'Infinity'::numeric
                AND last_param_within_used_bytes
                    BETWEEN 0 AND 18446744073709551615))
        AND (last_param_within_limit_bytes IS NULL
            OR (last_param_within_limit_bytes
                    = trunc(last_param_within_limit_bytes)
                AND last_param_within_limit_bytes
                    < 'Infinity'::numeric
                AND last_param_within_limit_bytes
                    BETWEEN 0 AND 18446744073709551615))
    ) IS TRUE),
    CONSTRAINT ck_space_lifecycles_whole_seconds CHECK ((
        (recovery_requested_at IS NULL
            OR (recovery_requested_at
                    <> 'infinity'::timestamptz
                AND recovery_requested_at
                    <> '-infinity'::timestamptz
                AND EXTRACT(EPOCH FROM recovery_requested_at)
                    = FLOOR(EXTRACT(
                        EPOCH FROM recovery_requested_at))))
        AND (recovery_deadline IS NULL
            OR (recovery_deadline <> 'infinity'::timestamptz
                AND recovery_deadline
                    <> '-infinity'::timestamptz
                AND EXTRACT(EPOCH FROM recovery_deadline)
                    = FLOOR(EXTRACT(
                        EPOCH FROM recovery_deadline))))
        AND (deleted_at IS NULL
            OR (deleted_at <> 'infinity'::timestamptz
                AND deleted_at <> '-infinity'::timestamptz
                AND EXTRACT(EPOCH FROM deleted_at)
                    = FLOOR(EXTRACT(EPOCH FROM deleted_at))))
        AND (transfer_requested_at IS NULL
            OR (transfer_requested_at
                    <> 'infinity'::timestamptz
                AND transfer_requested_at
                    <> '-infinity'::timestamptz
                AND EXTRACT(EPOCH FROM transfer_requested_at)
                    = FLOOR(EXTRACT(
                        EPOCH FROM transfer_requested_at))))
        AND (copy_started_at IS NULL
            OR (copy_started_at <> 'infinity'::timestamptz
                AND copy_started_at <> '-infinity'::timestamptz
                AND EXTRACT(EPOCH FROM copy_started_at)
                    = FLOOR(EXTRACT(
                        EPOCH FROM copy_started_at))))
        AND (closure_deadline IS NULL
            OR (closure_deadline <> 'infinity'::timestamptz
                AND closure_deadline
                    <> '-infinity'::timestamptz
                AND EXTRACT(EPOCH FROM closure_deadline)
                    = FLOOR(EXTRACT(
                        EPOCH FROM closure_deadline))))
        AND (over_limit_since IS NULL
            OR (over_limit_since <> 'infinity'::timestamptz
                AND over_limit_since
                    <> '-infinity'::timestamptz
                AND EXTRACT(EPOCH FROM over_limit_since)
                    = FLOOR(EXTRACT(
                        EPOCH FROM over_limit_since))))
        AND (over_limit_resolve_by IS NULL
            OR (over_limit_resolve_by
                    <> 'infinity'::timestamptz
                AND over_limit_resolve_by
                    <> '-infinity'::timestamptz
                AND EXTRACT(EPOCH FROM over_limit_resolve_by)
                    = FLOOR(EXTRACT(
                        EPOCH FROM over_limit_resolve_by))))
        AND last_event_at <> 'infinity'::timestamptz
        AND last_event_at <> '-infinity'::timestamptz
        AND EXTRACT(EPOCH FROM last_event_at)
            = FLOOR(EXTRACT(EPOCH FROM last_event_at))
        AND (retained_copy_until IS NULL
            OR (retained_copy_until
                    <> 'infinity'::timestamptz
                AND retained_copy_until
                    <> '-infinity'::timestamptz
                AND EXTRACT(EPOCH FROM retained_copy_until)
                    = FLOOR(EXTRACT(
                        EPOCH FROM retained_copy_until))))
        AND (retained_source_until IS NULL
            OR (retained_source_until
                    <> 'infinity'::timestamptz
                AND retained_source_until
                    <> '-infinity'::timestamptz
                AND EXTRACT(EPOCH FROM retained_source_until)
                    = FLOOR(EXTRACT(
                        EPOCH FROM retained_source_until))))
        AND (retained_provider_until IS NULL
            OR (retained_provider_until
                    <> 'infinity'::timestamptz
                AND retained_provider_until
                    <> '-infinity'::timestamptz
                AND EXTRACT(EPOCH FROM retained_provider_until)
                    = FLOOR(EXTRACT(
                        EPOCH FROM retained_provider_until))))
        AND (last_param_new_deadline IS NULL
            OR (last_param_new_deadline
                    <> 'infinity'::timestamptz
                AND last_param_new_deadline
                    <> '-infinity'::timestamptz
                AND EXTRACT(EPOCH FROM last_param_new_deadline)
                    = FLOOR(EXTRACT(
                        EPOCH FROM last_param_new_deadline))))
        AND (last_param_expiry_deadline IS NULL
            OR (last_param_expiry_deadline
                    <> 'infinity'::timestamptz
                AND last_param_expiry_deadline
                    <> '-infinity'::timestamptz
                AND EXTRACT(
                        EPOCH FROM last_param_expiry_deadline)
                    = FLOOR(EXTRACT(
                        EPOCH FROM last_param_expiry_deadline))))
    ) IS TRUE),
    CONSTRAINT ck_space_lifecycles_closed_sets CHECK ((
        delete_mode IN ('immediate', 'recovery_24h')
        AND phase_kind IN (
            'open', 'recovery_hold', 'delete_pending_provider',
            'deleted', 'transfer_waiting', 'transfer_copying',
            'transfer_pending_closure'
        )
        AND (delete_cause IS NULL
            OR delete_cause IN (
                'requested', 'space_expiry',
                'account_closure_delete', 'transfer_timeout'
            ))
        AND (delete_requester IS NULL
            OR delete_requester IN ('owner', 'member', 'system'))
        AND (transfer_origin IS NULL
            OR transfer_origin IN ('voluntary', 'account_closure'))
        AND (provider_failure_kind IS NULL
            OR provider_failure_kind IN (
                'temporary_failure', 'definitive_failure'
            ))
        AND (last_operation_outcome IS NULL
            OR last_operation_outcome IN ('applied', 'no_change'))
        AND (last_operation_kind IS NULL
            OR last_operation_kind IN (
                'request_delete', 'recover', 'request_transfer',
                'cancel_transfer', 'begin_transfer_copy',
                'commit_transfer',
                'begin_account_closure_transfer',
                'close_account_delete_space',
                'observe_space_expiry', 'extend_space',
                'resolve_over_limit', 'set_security_lock',
                'clear_security_lock', 'set_cloud_lock',
                'clear_cloud_lock', 'member_joined',
                'member_departed', 'change_delete_mode'
            ))
        AND (last_param_delete_mode IS NULL
            OR last_param_delete_mode IN (
                'immediate', 'recovery_24h'
            ))
        AND (last_param_expiry_behavior IS NULL
            OR last_param_expiry_behavior IN (
                'cease_access', 'delete_space'
            ))
        AND (last_param_cloud_policy_state IS NULL
            OR last_param_cloud_policy_state IN (
                'locked', 'restored'
            ))
    ) IS TRUE),
    CONSTRAINT ck_space_lifecycles_phase_matrix CHECK ((
        (
            phase_kind = 'open'
            AND num_nonnulls(
                delete_cause, delete_requester,
                recovery_requested_at, recovery_deadline,
                recovery_member_present,
                provider_progress_total_bytes,
                provider_progress_deleted_bytes,
                provider_definitive_failure, deleted_at,
                transfer_id, transfer_to_member_account_id,
                transfer_requested_at, transfer_origin,
                copy_started_at, closure_deadline,
                required_copy_total_bytes, provider_failure_kind
            ) = 0
        )
        OR (
            phase_kind = 'recovery_hold'
            AND delete_mode = 'recovery_24h'
            AND (
                (delete_cause = 'requested'
                    AND delete_requester IN ('owner', 'member'))
                OR (delete_cause = 'space_expiry'
                    AND delete_requester = 'system')
            )
            AND num_nonnulls(
                recovery_requested_at, recovery_deadline,
                recovery_member_present
            ) = 3
            AND recovery_deadline
                = recovery_requested_at
                    + interval '86400 seconds'
            AND recovery_requested_at <= last_event_at
            AND recovery_member_present
                = (member_account_id IS NOT NULL)
            AND num_nonnulls(
                provider_progress_total_bytes,
                provider_progress_deleted_bytes,
                provider_definitive_failure, deleted_at,
                transfer_id, transfer_to_member_account_id,
                transfer_requested_at, transfer_origin,
                copy_started_at, closure_deadline,
                required_copy_total_bytes, provider_failure_kind
            ) = 0
        )
        OR (
            phase_kind = 'delete_pending_provider'
            AND (
                (delete_cause = 'requested'
                    AND delete_requester IN ('owner', 'member'))
                OR (delete_cause IN (
                        'space_expiry', 'transfer_timeout')
                    AND delete_requester = 'system')
                OR (delete_cause = 'account_closure_delete'
                    AND delete_requester = 'owner')
            )
            AND num_nonnulls(
                recovery_requested_at, recovery_deadline,
                recovery_member_present, deleted_at,
                transfer_id, transfer_to_member_account_id,
                transfer_requested_at, transfer_origin,
                copy_started_at, closure_deadline,
                required_copy_total_bytes
            ) = 0
            AND provider_definitive_failure IS NOT NULL
            AND num_nonnulls(
                provider_progress_total_bytes,
                provider_progress_deleted_bytes
            ) IN (0, 2)
            AND (provider_progress_total_bytes IS NULL
                OR provider_progress_deleted_bytes
                    <= provider_progress_total_bytes)
            AND (
                (provider_failure_kind IS NULL
                    AND provider_definitive_failure = false)
                OR (provider_failure_kind = 'temporary_failure'
                    AND provider_definitive_failure = false
                    AND provider_progress_total_bytes IS NOT NULL)
                OR (provider_failure_kind = 'definitive_failure'
                    AND provider_definitive_failure = true
                    AND provider_progress_total_bytes IS NOT NULL)
            )
        )
        OR (
            phase_kind = 'deleted'
            AND delete_cause IS NOT NULL
            AND deleted_at IS NOT NULL
            AND deleted_at <= last_event_at
            AND security_lock = false
            AND cloud_quota_policy_lock = false
            AND num_nonnulls(
                over_limit_since, over_limit_resolve_by,
                over_limit_overdue_noted
            ) = 0
            AND expired_awaiting_extension = false
            AND num_nonnulls(
                delete_requester, recovery_requested_at,
                recovery_deadline, recovery_member_present,
                provider_progress_total_bytes,
                provider_progress_deleted_bytes,
                provider_definitive_failure, transfer_id,
                transfer_to_member_account_id,
                transfer_requested_at, transfer_origin,
                copy_started_at, closure_deadline,
                required_copy_total_bytes, provider_failure_kind,
                retained_copy_transfer_id,
                retained_copy_former_owner_account_id,
                retained_copy_until,
                retained_provider_former_owner_account_id,
                retained_provider_until
            ) = 0
        )
        OR (
            phase_kind = 'transfer_waiting'
            AND num_nonnulls(
                transfer_id, transfer_to_member_account_id,
                transfer_requested_at
            ) = 3
            AND transfer_to_member_account_id
                IS NOT DISTINCT FROM member_account_id
            AND transfer_to_member_account_id
                <> owner_account_id
            AND transfer_requested_at <= last_event_at
            AND num_nonnulls(
                delete_cause, delete_requester,
                recovery_requested_at, recovery_deadline,
                recovery_member_present,
                provider_progress_total_bytes,
                provider_progress_deleted_bytes,
                provider_definitive_failure, deleted_at,
                transfer_origin, copy_started_at,
                closure_deadline, required_copy_total_bytes,
                provider_failure_kind,
                pending_source_transfer_id,
                pending_source_former_owner_account_id,
                pending_source_failure_noted,
                retained_copy_transfer_id,
                retained_copy_former_owner_account_id,
                retained_copy_until,
                retained_source_transfer_id,
                retained_source_former_owner_account_id,
                retained_source_until,
                retained_provider_former_owner_account_id,
                retained_provider_until
            ) = 0
        )
        OR (
            phase_kind = 'transfer_copying'
            AND num_nonnulls(
                transfer_id, transfer_to_member_account_id,
                transfer_requested_at, transfer_origin,
                copy_started_at, required_copy_total_bytes
            ) = 6
            AND transfer_to_member_account_id
                <> owner_account_id
            AND transfer_requested_at <= copy_started_at
            AND copy_started_at <= last_event_at
            AND num_nonnulls(
                delete_cause, delete_requester,
                recovery_requested_at, recovery_deadline,
                recovery_member_present,
                provider_progress_total_bytes,
                provider_progress_deleted_bytes,
                provider_definitive_failure, deleted_at,
                provider_failure_kind,
                pending_source_transfer_id,
                pending_source_former_owner_account_id,
                pending_source_failure_noted
            ) = 0
            AND (
                (
                    transfer_origin = 'voluntary'
                    AND closure_deadline IS NULL
                    AND member_account_id
                        IS NOT DISTINCT FROM
                        transfer_to_member_account_id
                    AND num_nonnulls(
                        retained_copy_transfer_id,
                        retained_copy_former_owner_account_id,
                        retained_copy_until,
                        retained_source_transfer_id,
                        retained_source_former_owner_account_id,
                        retained_source_until,
                        retained_provider_former_owner_account_id,
                        retained_provider_until
                    ) = 0
                )
                OR (
                    transfer_origin = 'account_closure'
                    AND closure_deadline
                        = transfer_requested_at
                            + interval '604800 seconds'
                    AND (member_account_id IS NULL
                        OR member_account_id
                            IS NOT DISTINCT FROM
                            transfer_to_member_account_id)
                    AND retained_copy_transfer_id
                        IS NOT DISTINCT FROM transfer_id
                    AND retained_copy_former_owner_account_id
                        IS NOT DISTINCT FROM owner_account_id
                    AND retained_copy_until
                        IS NOT DISTINCT FROM closure_deadline
                    AND num_nonnulls(
                        retained_source_transfer_id,
                        retained_source_former_owner_account_id,
                        retained_source_until,
                        retained_provider_former_owner_account_id,
                        retained_provider_until
                    ) = 0
                )
            )
        )
        OR (
            phase_kind = 'transfer_pending_closure'
            AND num_nonnulls(
                transfer_id, transfer_to_member_account_id,
                transfer_requested_at, closure_deadline
            ) = 4
            AND closure_deadline
                = transfer_requested_at
                    + interval '604800 seconds'
            AND transfer_to_member_account_id
                <> owner_account_id
            AND transfer_requested_at <= last_event_at
            AND (member_account_id IS NULL
                OR member_account_id IS NOT DISTINCT FROM
                    transfer_to_member_account_id)
            AND retained_copy_transfer_id
                IS NOT DISTINCT FROM transfer_id
            AND retained_copy_former_owner_account_id
                IS NOT DISTINCT FROM owner_account_id
            AND retained_copy_until
                IS NOT DISTINCT FROM closure_deadline
            AND num_nonnulls(
                delete_cause, delete_requester,
                recovery_requested_at, recovery_deadline,
                recovery_member_present,
                provider_progress_total_bytes,
                provider_progress_deleted_bytes,
                provider_definitive_failure, deleted_at,
                transfer_origin, copy_started_at,
                required_copy_total_bytes, provider_failure_kind,
                pending_source_transfer_id,
                pending_source_former_owner_account_id,
                pending_source_failure_noted,
                retained_source_transfer_id,
                retained_source_former_owner_account_id,
                retained_source_until,
                retained_provider_former_owner_account_id,
                retained_provider_until
            ) = 0
        )
    ) IS TRUE),
    CONSTRAINT ck_space_lifecycles_conditions CHECK ((
        (member_account_id IS NULL
            OR member_account_id <> owner_account_id)
        AND num_nonnulls(
            over_limit_since, over_limit_resolve_by,
            over_limit_overdue_noted
        ) IN (0, 3)
        AND (over_limit_since IS NULL
            OR (over_limit_resolve_by
                    = over_limit_since
                        + interval '604800 seconds'
                AND over_limit_since <= last_event_at
                AND (over_limit_overdue_noted = false
                    OR last_event_at >= over_limit_resolve_by)
                AND phase_kind IN (
                    'open', 'recovery_hold',
                    'delete_pending_provider'
                )))
        AND (expired_awaiting_extension = false
            OR phase_kind <> 'deleted')
        AND num_nonnulls(
            pending_source_transfer_id,
            pending_source_former_owner_account_id,
            pending_source_failure_noted
        ) IN (0, 3)
        AND (pending_source_transfer_id IS NULL
            OR (pending_source_former_owner_account_id
                    <> owner_account_id
                AND member_account_id IS NULL
                AND (last_source_deletion_confirmed_transfer_id
                        IS NULL
                    OR pending_source_transfer_id
                        <> last_source_deletion_confirmed_transfer_id)
                AND phase_kind IN (
                    'open', 'recovery_hold',
                    'delete_pending_provider', 'deleted'
                )))
        AND num_nonnulls(
            retained_copy_transfer_id,
            retained_copy_former_owner_account_id,
            retained_copy_until
        ) IN (0, 3)
        AND (retained_copy_transfer_id IS NULL
            OR (retained_copy_until
                    <= last_event_at
                        + interval '604800 seconds'
                AND (
                    (phase_kind = 'transfer_pending_closure'
                        AND retained_copy_transfer_id
                            IS NOT DISTINCT FROM transfer_id
                        AND retained_copy_former_owner_account_id
                            IS NOT DISTINCT FROM
                            owner_account_id
                        AND retained_copy_until
                            IS NOT DISTINCT FROM
                            closure_deadline)
                    OR (phase_kind = 'transfer_copying'
                        AND transfer_origin = 'account_closure'
                        AND retained_copy_transfer_id
                            IS NOT DISTINCT FROM transfer_id
                        AND retained_copy_former_owner_account_id
                            IS NOT DISTINCT FROM
                            owner_account_id
                        AND retained_copy_until
                            IS NOT DISTINCT FROM
                            closure_deadline)
                )))
        AND num_nonnulls(
            retained_source_transfer_id,
            retained_source_former_owner_account_id,
            retained_source_until
        ) IN (0, 3)
        AND (retained_source_transfer_id IS NULL
            OR (retained_source_until
                    <= last_event_at
                        + interval '604800 seconds'
                AND retained_source_transfer_id
                    IS NOT DISTINCT FROM
                    pending_source_transfer_id
                AND retained_source_former_owner_account_id
                    IS NOT DISTINCT FROM
                    pending_source_former_owner_account_id))
        AND num_nonnulls(
            retained_provider_former_owner_account_id,
            retained_provider_until
        ) IN (0, 2)
        AND (retained_provider_former_owner_account_id IS NULL
            OR (retained_provider_until
                    <= last_event_at
                        + interval '2592000 seconds'
                AND phase_kind = 'delete_pending_provider'
                AND delete_cause IN (
                    'account_closure_delete', 'transfer_timeout'
                )
                AND retained_provider_former_owner_account_id
                    IS NOT DISTINCT FROM owner_account_id))
    ) IS TRUE),
    CONSTRAINT ck_space_lifecycles_generation CHECK ((
        (generation <> 0
            OR (phase_kind = 'open'
                AND member_account_id IS NULL
                AND security_lock = false
                AND cloud_quota_policy_lock = false
                AND expired_awaiting_extension = false
                AND epoch = 1
                AND policy_version = 1
                AND num_nonnulls(
                    over_limit_since, over_limit_resolve_by,
                    over_limit_overdue_noted,
                    pending_source_transfer_id,
                    pending_source_former_owner_account_id,
                    pending_source_failure_noted,
                    last_source_deletion_confirmed_transfer_id,
                    provider_failure_kind,
                    retained_copy_transfer_id,
                    retained_copy_former_owner_account_id,
                    retained_copy_until,
                    retained_source_transfer_id,
                    retained_source_former_owner_account_id,
                    retained_source_until,
                    retained_provider_former_owner_account_id,
                    retained_provider_until, last_operation_id
                ) = 0))
        AND (last_operation_id IS NOT NULL
            OR (phase_kind = 'open'
                AND member_account_id IS NULL
                AND security_lock = false
                AND cloud_quota_policy_lock = false
                AND expired_awaiting_extension = false
                AND epoch = 1
                AND num_nonnulls(
                    over_limit_since, over_limit_resolve_by,
                    over_limit_overdue_noted,
                    pending_source_transfer_id,
                    pending_source_former_owner_account_id,
                    pending_source_failure_noted,
                    last_source_deletion_confirmed_transfer_id,
                    provider_failure_kind,
                    retained_copy_transfer_id,
                    retained_copy_former_owner_account_id,
                    retained_copy_until,
                    retained_source_transfer_id,
                    retained_source_former_owner_account_id,
                    retained_source_until,
                    retained_provider_former_owner_account_id,
                    retained_provider_until
                ) = 0))
        AND (last_operation_id IS NULL
            OR (generation >= 1
                AND last_operation_resulting_policy_version
                    <= policy_version))
    ) IS TRUE),
    CONSTRAINT ck_space_lifecycles_last_operation_matrix
        CHECK ((
        (
            num_nonnulls(
                last_operation_id, last_operation_kind,
                last_operation_outcome,
                last_operation_resulting_policy_version
            ) = 0
            AND last_operation_actor_account_id IS NULL
            AND num_nonnulls(
                last_param_transfer_id, last_param_member_account_id,
                last_param_delete_mode, last_param_new_deadline,
                last_param_expiry_deadline, last_param_expiry_behavior,
                last_param_cloud_policy_state,
                    last_param_readiness_available_bytes,
                last_param_readiness_required_bytes,
                    last_param_commit_total_bytes,
                last_param_commit_used_after_bytes,
                    last_param_commit_limit_bytes,
                last_param_commit_owned_spaces_before,
                    last_param_commit_max_owned_spaces,
                last_param_within_owned_spaces,
                    last_param_within_max_owned_spaces,
                last_param_within_used_bytes, last_param_within_limit_bytes
            ) = 0
        )
        OR
        (
            num_nonnulls(
                last_operation_id, last_operation_kind,
                last_operation_outcome,
                last_operation_resulting_policy_version
            ) = 4
            AND (
            (
                last_operation_kind IN (
                    'request_delete', 'recover',
                    'cancel_transfer',
                    'close_account_delete_space'
                )
                AND last_operation_actor_account_id IS NOT NULL
                AND num_nonnulls(
                        last_param_transfer_id,
                            last_param_member_account_id,
                        last_param_delete_mode, last_param_new_deadline,
                        last_param_expiry_deadline,
                            last_param_expiry_behavior,
                        last_param_cloud_policy_state,
                            last_param_readiness_available_bytes,
                        last_param_readiness_required_bytes,
                            last_param_commit_total_bytes,
                        last_param_commit_used_after_bytes,
                            last_param_commit_limit_bytes,
                        last_param_commit_owned_spaces_before,
                            last_param_commit_max_owned_spaces,
                        last_param_within_owned_spaces,
                            last_param_within_max_owned_spaces,
                        last_param_within_used_bytes,
                            last_param_within_limit_bytes
                    ) = 0
                AND last_operation_outcome = 'applied'
            )
            OR
            (
                last_operation_kind = 'set_security_lock'
                AND last_operation_actor_account_id IS NULL
                AND num_nonnulls(
                        last_param_transfer_id,
                            last_param_member_account_id,
                        last_param_delete_mode, last_param_new_deadline,
                        last_param_expiry_deadline,
                            last_param_expiry_behavior,
                        last_param_cloud_policy_state,
                            last_param_readiness_available_bytes,
                        last_param_readiness_required_bytes,
                            last_param_commit_total_bytes,
                        last_param_commit_used_after_bytes,
                            last_param_commit_limit_bytes,
                        last_param_commit_owned_spaces_before,
                            last_param_commit_max_owned_spaces,
                        last_param_within_owned_spaces,
                            last_param_within_max_owned_spaces,
                        last_param_within_used_bytes,
                            last_param_within_limit_bytes
                    ) = 0
            )
            OR
            (
                last_operation_kind = 'clear_security_lock'
                AND last_operation_actor_account_id IS NOT NULL
                AND num_nonnulls(
                        last_param_transfer_id,
                            last_param_member_account_id,
                        last_param_delete_mode, last_param_new_deadline,
                        last_param_expiry_deadline,
                            last_param_expiry_behavior,
                        last_param_cloud_policy_state,
                            last_param_readiness_available_bytes,
                        last_param_readiness_required_bytes,
                            last_param_commit_total_bytes,
                        last_param_commit_used_after_bytes,
                            last_param_commit_limit_bytes,
                        last_param_commit_owned_spaces_before,
                            last_param_commit_max_owned_spaces,
                        last_param_within_owned_spaces,
                            last_param_within_max_owned_spaces,
                        last_param_within_used_bytes,
                            last_param_within_limit_bytes
                    ) = 0
            )
            OR
            (
                last_operation_kind IN (
                    'request_transfer',
                    'begin_account_closure_transfer'
                )
                AND last_operation_actor_account_id IS NOT NULL
                AND num_nonnulls(
                        last_param_transfer_id
                    ) = 1
                AND num_nonnulls(
                        last_param_member_account_id,
                            last_param_delete_mode,
                        last_param_new_deadline, last_param_expiry_deadline,
                        last_param_expiry_behavior,
                            last_param_cloud_policy_state,
                        last_param_readiness_available_bytes,
                            last_param_readiness_required_bytes,
                        last_param_commit_total_bytes,
                            last_param_commit_used_after_bytes,
                        last_param_commit_limit_bytes,
                            last_param_commit_owned_spaces_before,
                        last_param_commit_max_owned_spaces,
                            last_param_within_owned_spaces,
                        last_param_within_max_owned_spaces,
                            last_param_within_used_bytes,
                        last_param_within_limit_bytes
                    ) = 0
                AND last_operation_outcome = 'applied'
            )
            OR
            (
                last_operation_kind = 'begin_transfer_copy'
                AND last_operation_actor_account_id IS NOT NULL
                AND num_nonnulls(
                        last_param_readiness_available_bytes,
                            last_param_readiness_required_bytes
                    ) = 2
                AND num_nonnulls(
                        last_param_transfer_id,
                            last_param_member_account_id,
                        last_param_delete_mode, last_param_new_deadline,
                        last_param_expiry_deadline,
                            last_param_expiry_behavior,
                        last_param_cloud_policy_state,
                            last_param_commit_total_bytes,
                        last_param_commit_used_after_bytes,
                            last_param_commit_limit_bytes,
                        last_param_commit_owned_spaces_before,
                            last_param_commit_max_owned_spaces,
                        last_param_within_owned_spaces,
                            last_param_within_max_owned_spaces,
                        last_param_within_used_bytes,
                            last_param_within_limit_bytes
                    ) = 0
                AND last_operation_outcome = 'applied'
            )
            OR
            (
                last_operation_kind = 'commit_transfer'
                AND last_operation_actor_account_id IS NOT NULL
                AND num_nonnulls(
                        last_param_transfer_id,
                            last_param_commit_total_bytes,
                        last_param_commit_used_after_bytes,
                            last_param_commit_limit_bytes,
                        last_param_commit_owned_spaces_before,
                            last_param_commit_max_owned_spaces
                    ) = 6
                AND num_nonnulls(
                        last_param_member_account_id,
                            last_param_delete_mode,
                        last_param_new_deadline, last_param_expiry_deadline,
                        last_param_expiry_behavior,
                            last_param_cloud_policy_state,
                        last_param_readiness_available_bytes,
                            last_param_readiness_required_bytes,
                        last_param_within_owned_spaces,
                            last_param_within_max_owned_spaces,
                        last_param_within_used_bytes,
                            last_param_within_limit_bytes
                    ) = 0
                AND last_operation_outcome = 'applied'
            )
            OR
            (
                last_operation_kind = 'observe_space_expiry'
                AND last_operation_actor_account_id IS NULL
                AND num_nonnulls(
                        last_param_expiry_deadline,
                            last_param_expiry_behavior
                    ) = 2
                AND num_nonnulls(
                        last_param_transfer_id,
                            last_param_member_account_id,
                        last_param_delete_mode, last_param_new_deadline,
                        last_param_cloud_policy_state,
                            last_param_readiness_available_bytes,
                        last_param_readiness_required_bytes,
                            last_param_commit_total_bytes,
                        last_param_commit_used_after_bytes,
                            last_param_commit_limit_bytes,
                        last_param_commit_owned_spaces_before,
                            last_param_commit_max_owned_spaces,
                        last_param_within_owned_spaces,
                            last_param_within_max_owned_spaces,
                        last_param_within_used_bytes,
                            last_param_within_limit_bytes
                    ) = 0
            )
            OR
            (
                last_operation_kind = 'extend_space'
                AND last_operation_actor_account_id IS NOT NULL
                AND num_nonnulls(
                        last_param_new_deadline
                    ) = 1
                AND num_nonnulls(
                        last_param_transfer_id,
                            last_param_member_account_id,
                        last_param_delete_mode, last_param_expiry_deadline,
                        last_param_expiry_behavior,
                            last_param_cloud_policy_state,
                        last_param_readiness_available_bytes,
                            last_param_readiness_required_bytes,
                        last_param_commit_total_bytes,
                            last_param_commit_used_after_bytes,
                        last_param_commit_limit_bytes,
                            last_param_commit_owned_spaces_before,
                        last_param_commit_max_owned_spaces,
                            last_param_within_owned_spaces,
                        last_param_within_max_owned_spaces,
                            last_param_within_used_bytes,
                        last_param_within_limit_bytes
                    ) = 0
                AND last_operation_outcome = 'applied'
            )
            OR
            (
                last_operation_kind = 'resolve_over_limit'
                AND last_operation_actor_account_id IS NOT NULL
                AND num_nonnulls(
                        last_param_within_owned_spaces,
                            last_param_within_max_owned_spaces,
                        last_param_within_used_bytes,
                            last_param_within_limit_bytes
                    ) = 4
                AND num_nonnulls(
                        last_param_transfer_id,
                            last_param_member_account_id,
                        last_param_delete_mode, last_param_new_deadline,
                        last_param_expiry_deadline,
                            last_param_expiry_behavior,
                        last_param_cloud_policy_state,
                            last_param_readiness_available_bytes,
                        last_param_readiness_required_bytes,
                            last_param_commit_total_bytes,
                        last_param_commit_used_after_bytes,
                            last_param_commit_limit_bytes,
                        last_param_commit_owned_spaces_before,
                            last_param_commit_max_owned_spaces
                    ) = 0
            )
            OR
            (
                last_operation_kind = 'set_cloud_lock'
                AND last_operation_actor_account_id IS NULL
                AND num_nonnulls(
                        last_param_cloud_policy_state
                    ) = 1
                AND num_nonnulls(
                        last_param_transfer_id,
                            last_param_member_account_id,
                        last_param_delete_mode, last_param_new_deadline,
                        last_param_expiry_deadline,
                            last_param_expiry_behavior,
                        last_param_readiness_available_bytes,
                            last_param_readiness_required_bytes,
                        last_param_commit_total_bytes,
                            last_param_commit_used_after_bytes,
                        last_param_commit_limit_bytes,
                            last_param_commit_owned_spaces_before,
                        last_param_commit_max_owned_spaces,
                            last_param_within_owned_spaces,
                        last_param_within_max_owned_spaces,
                            last_param_within_used_bytes,
                        last_param_within_limit_bytes
                    ) = 0
                AND last_param_cloud_policy_state = 'locked'
            )
            OR
            (
                last_operation_kind = 'clear_cloud_lock'
                AND num_nonnulls(
                        last_param_cloud_policy_state
                    ) = 1
                AND num_nonnulls(
                        last_param_transfer_id,
                            last_param_member_account_id,
                        last_param_delete_mode, last_param_new_deadline,
                        last_param_expiry_deadline,
                            last_param_expiry_behavior,
                        last_param_readiness_available_bytes,
                            last_param_readiness_required_bytes,
                        last_param_commit_total_bytes,
                            last_param_commit_used_after_bytes,
                        last_param_commit_limit_bytes,
                            last_param_commit_owned_spaces_before,
                        last_param_commit_max_owned_spaces,
                            last_param_within_owned_spaces,
                        last_param_within_max_owned_spaces,
                            last_param_within_used_bytes,
                        last_param_within_limit_bytes
                    ) = 0
                AND last_param_cloud_policy_state = 'restored'
            )
            OR
            (
                last_operation_kind IN (
                    'member_joined', 'member_departed'
                )
                AND last_operation_actor_account_id IS NULL
                AND num_nonnulls(
                        last_param_member_account_id
                    ) = 1
                AND num_nonnulls(
                        last_param_transfer_id, last_param_delete_mode,
                        last_param_new_deadline, last_param_expiry_deadline,
                        last_param_expiry_behavior,
                            last_param_cloud_policy_state,
                        last_param_readiness_available_bytes,
                            last_param_readiness_required_bytes,
                        last_param_commit_total_bytes,
                            last_param_commit_used_after_bytes,
                        last_param_commit_limit_bytes,
                            last_param_commit_owned_spaces_before,
                        last_param_commit_max_owned_spaces,
                            last_param_within_owned_spaces,
                        last_param_within_max_owned_spaces,
                            last_param_within_used_bytes,
                        last_param_within_limit_bytes
                    ) = 0
                AND last_operation_outcome = 'applied'
            )
            OR
            (
                last_operation_kind = 'change_delete_mode'
                AND last_operation_actor_account_id IS NOT NULL
                AND num_nonnulls(
                        last_param_delete_mode
                    ) = 1
                AND num_nonnulls(
                        last_param_transfer_id,
                            last_param_member_account_id,
                        last_param_new_deadline, last_param_expiry_deadline,
                        last_param_expiry_behavior,
                            last_param_cloud_policy_state,
                        last_param_readiness_available_bytes,
                            last_param_readiness_required_bytes,
                        last_param_commit_total_bytes,
                            last_param_commit_used_after_bytes,
                        last_param_commit_limit_bytes,
                            last_param_commit_owned_spaces_before,
                        last_param_commit_max_owned_spaces,
                            last_param_within_owned_spaces,
                        last_param_within_max_owned_spaces,
                            last_param_within_used_bytes,
                        last_param_within_limit_bytes
                    ) = 0
            )
            )
        )
    ) IS TRUE),
    CONSTRAINT ck_space_lifecycles_last_operation_feasible
        CHECK ((
        last_operation_id IS NULL
        OR (
            last_operation_kind = 'request_delete'
            AND last_operation_outcome = 'applied'
            AND phase_kind IN (
                'recovery_hold', 'delete_pending_provider',
                'deleted'
            )
            AND delete_cause = 'requested'
            AND (
                (phase_kind IN (
                        'recovery_hold',
                        'delete_pending_provider')
                    AND (
                        (last_operation_actor_account_id
                                IS NOT DISTINCT FROM
                                owner_account_id
                            AND delete_requester = 'owner')
                        OR (last_operation_actor_account_id
                                IS NOT NULL
                            AND last_operation_actor_account_id
                                IS NOT DISTINCT FROM
                                member_account_id
                            AND delete_requester = 'member')
                    ))
                OR (phase_kind = 'deleted'
                    AND (last_operation_actor_account_id
                            IS NOT DISTINCT FROM
                            owner_account_id
                        OR (last_operation_actor_account_id
                                IS NOT NULL
                            AND last_operation_actor_account_id
                                IS NOT DISTINCT FROM
                                member_account_id)))
            )
        )
        OR (
            last_operation_kind = 'recover'
            AND last_operation_outcome = 'applied'
            AND last_operation_actor_account_id
                IS NOT DISTINCT FROM owner_account_id
            AND phase_kind = 'open'
        )
        OR (
            last_operation_kind = 'request_transfer'
            AND last_operation_outcome = 'applied'
            AND last_operation_actor_account_id
                IS NOT DISTINCT FROM owner_account_id
            AND (last_source_deletion_confirmed_transfer_id
                    IS NULL
                OR last_source_deletion_confirmed_transfer_id
                    <> last_param_transfer_id)
            AND phase_kind = 'transfer_waiting'
            AND transfer_id IS NOT DISTINCT FROM
                last_param_transfer_id
        )
        OR (
            last_operation_kind = 'cancel_transfer'
            AND last_operation_outcome = 'applied'
            AND last_operation_actor_account_id
                IS NOT DISTINCT FROM owner_account_id
            AND phase_kind = 'open'
            AND member_account_id IS NOT NULL
            AND pending_source_transfer_id IS NULL
        )
        OR (
            last_operation_kind = 'begin_transfer_copy'
            AND last_operation_outcome = 'applied'
            AND last_operation_actor_account_id IS NOT NULL
            AND last_operation_actor_account_id
                IS NOT DISTINCT FROM member_account_id
            AND last_param_readiness_available_bytes
                >= last_param_readiness_required_bytes
            AND (
                (phase_kind = 'transfer_copying'
                    AND transfer_to_member_account_id
                        IS NOT DISTINCT FROM
                        last_operation_actor_account_id
                    AND last_param_readiness_required_bytes
                        IS NOT DISTINCT FROM
                        required_copy_total_bytes)
                OR (phase_kind IN (
                        'delete_pending_provider', 'deleted')
                    AND delete_cause = 'transfer_timeout')
            )
        )
        OR (
            last_operation_kind = 'commit_transfer'
            AND last_operation_outcome = 'applied'
            AND last_operation_actor_account_id
                IS NOT DISTINCT FROM owner_account_id
            AND phase_kind = 'open'
            AND member_account_id IS NULL
            AND security_lock = false
            AND cloud_quota_policy_lock = false
            AND expired_awaiting_extension = false
            AND (
                (num_nonnulls(
                        over_limit_since,
                        over_limit_resolve_by,
                        over_limit_overdue_noted) = 3
                    AND (last_param_commit_owned_spaces_before
                            >= last_param_commit_max_owned_spaces
                        OR last_param_commit_used_after_bytes
                            > last_param_commit_limit_bytes))
                OR (num_nonnulls(
                        over_limit_since,
                        over_limit_resolve_by,
                        over_limit_overdue_noted) = 0
                    AND last_param_commit_owned_spaces_before
                        < last_param_commit_max_owned_spaces
                    AND last_param_commit_used_after_bytes
                        <= last_param_commit_limit_bytes)
            )
            AND (
                (pending_source_transfer_id IS NOT NULL
                    AND pending_source_transfer_id
                        IS NOT DISTINCT FROM
                        last_param_transfer_id
                    AND (last_source_deletion_confirmed_transfer_id
                            IS NULL
                        OR last_source_deletion_confirmed_transfer_id
                            <> last_param_transfer_id))
                OR (pending_source_transfer_id IS NULL
                    AND last_source_deletion_confirmed_transfer_id
                        IS NOT DISTINCT FROM
                        last_param_transfer_id)
            )
        )
        OR (
            last_operation_kind
                = 'begin_account_closure_transfer'
            AND last_operation_outcome = 'applied'
            AND last_operation_actor_account_id
                IS NOT DISTINCT FROM owner_account_id
            AND (last_source_deletion_confirmed_transfer_id
                    IS NULL
                OR last_source_deletion_confirmed_transfer_id
                    <> last_param_transfer_id)
            AND (
                (phase_kind = 'transfer_pending_closure'
                    AND transfer_id IS NOT DISTINCT FROM
                        last_param_transfer_id
                    AND member_account_id IS NOT DISTINCT FROM
                        transfer_to_member_account_id)
                OR (phase_kind IN (
                        'delete_pending_provider', 'deleted')
                    AND delete_cause = 'transfer_timeout'
                    AND member_account_id IS NOT NULL)
            )
        )
        OR (
            last_operation_kind = 'close_account_delete_space'
            AND last_operation_outcome = 'applied'
            AND last_operation_actor_account_id
                IS NOT DISTINCT FROM owner_account_id
            AND phase_kind IN (
                'delete_pending_provider', 'deleted'
            )
            AND delete_cause = 'account_closure_delete'
        )
        OR (
            last_operation_kind = 'observe_space_expiry'
            AND last_param_expiry_deadline <= last_event_at
            AND (
                (last_param_expiry_behavior = 'cease_access'
                    AND last_operation_outcome = 'applied'
                    AND expired_awaiting_extension = true
                    AND (phase_kind IN (
                            'open', 'transfer_waiting')
                        OR (phase_kind = 'transfer_copying'
                            AND transfer_origin
                                = 'voluntary')))
                OR (last_param_expiry_behavior = 'cease_access'
                    AND last_operation_outcome = 'no_change'
                    AND (phase_kind = 'deleted'
                        OR expired_awaiting_extension = true))
                OR (last_param_expiry_behavior = 'delete_space'
                    AND phase_kind IN (
                        'recovery_hold',
                        'delete_pending_provider', 'deleted'
                    )
                    AND delete_cause = 'space_expiry')
            )
        )
        OR (
            last_operation_kind = 'extend_space'
            AND last_operation_outcome = 'applied'
            AND last_operation_actor_account_id
                IS NOT DISTINCT FROM owner_account_id
            AND expired_awaiting_extension = false
            AND (phase_kind IN ('open', 'transfer_waiting')
                OR (phase_kind = 'transfer_copying'
                    AND transfer_origin = 'voluntary'))
        )
        OR (
            last_operation_kind = 'resolve_over_limit'
            AND last_operation_actor_account_id
                IS NOT DISTINCT FROM owner_account_id
            AND last_param_within_owned_spaces
                <= last_param_within_max_owned_spaces
            AND last_param_within_used_bytes
                <= last_param_within_limit_bytes
            AND num_nonnulls(
                over_limit_since, over_limit_resolve_by,
                over_limit_overdue_noted
            ) = 0
            AND (
                (last_operation_outcome = 'applied'
                    AND member_account_id IS NULL
                    AND (phase_kind IN (
                            'open', 'recovery_hold')
                        OR (phase_kind IN (
                                'delete_pending_provider',
                                'deleted')
                            AND delete_cause IN (
                                'requested', 'space_expiry'))))
                OR (last_operation_outcome = 'no_change'
                    AND (phase_kind NOT IN (
                            'delete_pending_provider',
                            'deleted')
                        OR delete_cause
                            <> 'account_closure_delete'))
            )
        )
        OR (
            last_operation_kind = 'set_security_lock'
            AND (phase_kind = 'deleted'
                OR security_lock = true)
        )
        OR (
            last_operation_kind = 'clear_security_lock'
            AND last_operation_actor_account_id
                IS NOT DISTINCT FROM owner_account_id
            AND security_lock = false
        )
        OR (
            last_operation_kind = 'set_cloud_lock'
            AND last_param_cloud_policy_state = 'locked'
            AND (phase_kind = 'deleted'
                OR cloud_quota_policy_lock = true)
        )
        OR (
            last_operation_kind = 'clear_cloud_lock'
            AND (last_operation_actor_account_id IS NULL
                OR last_operation_actor_account_id
                    IS NOT DISTINCT FROM owner_account_id)
            AND last_param_cloud_policy_state = 'restored'
            AND cloud_quota_policy_lock = false
        )
        OR (
            last_operation_kind = 'member_joined'
            AND last_operation_outcome = 'applied'
            AND phase_kind = 'open'
            AND member_account_id IS NOT DISTINCT FROM
                last_param_member_account_id
            AND pending_source_transfer_id IS NULL
            AND security_lock = false
            AND cloud_quota_policy_lock = false
            AND num_nonnulls(
                over_limit_since, over_limit_resolve_by,
                over_limit_overdue_noted
            ) = 0
            AND expired_awaiting_extension = false
        )
        OR (
            last_operation_kind = 'member_departed'
            AND last_operation_outcome = 'applied'
            AND last_param_member_account_id
                <> owner_account_id
            AND member_account_id IS NULL
            AND pending_source_transfer_id IS NULL
            AND (
                phase_kind IN (
                    'open', 'recovery_hold',
                    'delete_pending_provider', 'deleted'
                )
                OR (phase_kind = 'transfer_pending_closure'
                    AND transfer_to_member_account_id
                        IS NOT DISTINCT FROM
                        last_param_member_account_id)
                OR (phase_kind = 'transfer_copying'
                    AND transfer_origin = 'account_closure'
                    AND transfer_to_member_account_id
                        IS NOT DISTINCT FROM
                        last_param_member_account_id)
            )
        )
        OR (
            last_operation_kind = 'change_delete_mode'
            AND last_operation_actor_account_id
                IS NOT DISTINCT FROM owner_account_id
            AND delete_mode IS NOT DISTINCT FROM
                last_param_delete_mode
            AND phase_kind IN ('open', 'transfer_waiting')
        )
    ) IS TRUE)
);

-- ---------------------------------------------------------------------
-- Guards. Every guard rejection is the one generic
-- app.guard_fail of slice 0001: no detail, no identifier, no
-- distinction between a stale generation, a forbidden transition
-- and a missing ledger entry. Unique, foreign-key and CHECK
-- violations are distinct PostgreSQL errors, not that generic
-- guard error: the caller maps them to the one generic outward
-- code for this aggregate and redacts constraint names, SQLSTATE,
-- detail and identifiers from API responses and logs, with rate
-- limiting on the mapped failure. Supplied event instants are
-- bounded against the database clock at the genesis, operation
-- and system points, each no more than 60 seconds ahead of, or
-- 300 seconds behind, the database clock, so a caller cannot
-- future-date or backdate a genesis or a transition; the fence
-- synchronisation point bounds the spaces updated instant the
-- same way instead, because it records no new event. A
-- transaction that waits longer than that window must fail and
-- retry with a fresh instant; the no-write exact-retry outcome
-- never writes, so it is unaffected. Write protocol inside one
-- bundle transaction: ledger heads and entries are distinct
-- steps. The heads of layers 1 (account operation), 2 (space
-- operation), 4 (device and directive), 4b (account audit), 4c
-- (space audit) and 4d (quota) that the bundle touches are locked
-- and written in layer order before the layer 5 source
-- aggregates; within layer 5 the closure head, its obligations
-- and its connections come first, then the email change row, the
-- cloud connection rows, the vault backup head, its snapshot rows
-- and its mark rows, then the space row, this lifecycle row, the
-- space cloud storage row, the membership row, the configuration
-- row, the invite row, the upload row and the item deletion row;
-- audit entries, outbox entries and operation-ledger entries are
-- written only after layer 5, never locking a ledger head for the
-- first time at that step. The lifecycle row sits directly after
-- the space row because every write reads the space owner, epoch
-- and policy version under a share lock and the phase it records
-- gates the storage, membership, configuration, invite, upload
-- and deletion work of the same bundle: a bundle that locked one
-- of those rows first and the lifecycle row second would invert
-- against a lifecycle bundle locking its lifecycle row first and
-- one of those rows second, and the two would deadlock. Several
-- spaces in one bundle lock their space rows and then their
-- lifecycle rows in ascending space identifier order; a
-- configuration bundle that advances the policy version writes
-- the space row, then the lifecycle fence synchronisation, then
-- the configuration row. The guards rely on that order only for
-- their own row; they lock nothing else on the caller's behalf
-- beyond the spaces share lock each write reads. Several
-- transitions in one transaction repeat the CAS step in effect
-- order. The primary key is final under concurrency; no upsert
-- anywhere, and a unique conflict is a distinct PostgreSQL error,
-- not the generic guard error: the caller rolls back, maps it to
-- the generic outward code with constraint detail redacted, and
-- reclassifies in a fresh transaction.
-- ---------------------------------------------------------------------
CREATE FUNCTION app.guard_space_lifecycles()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    space_owner uuid;
    space_epoch bigint;
    space_policy_version bigint;
    space_created_at timestamptz;
    space_updated_at timestamptz;
    delete_exact boolean;
    transfer_exact boolean;
    locks_exact boolean;
    over_exact boolean;
    expired_exact boolean;
    conditions_exact boolean;
    pending_exact boolean;
    retained_exact boolean;
    retained_copy_exact boolean;
    retained_source_exact boolean;
    retained_provider_exact boolean;
    obligations_exact boolean;
    state_exact boolean;
    last_operation_exact boolean;
BEGIN
    IF TG_OP = 'DELETE' THEN
        PERFORM app.guard_fail();
    ELSIF TG_OP = 'INSERT' THEN
        -- Genesis row only: generation 0 open with no member,
        -- epoch and policy version 1, an explicit delete mode and
        -- every delete, transfer, condition, obligation and last
        -- operation axis empty, the last event instant equal to
        -- the spaces created instant inside the database clock
        -- window, and the owner, epoch and policy version exactly
        -- the spaces row values, read under a share lock so the
        -- space creation bundle is the one transaction that can
        -- write this row. A late genesis cannot be backdated or
        -- freshly dated into existence; a later backfill slice
        -- must replace this guard explicitly, never bypass it ad
        -- hoc. This guard alone does not prove the space creation
        -- authority or the rest of the bundle: those are the
        -- caller's transaction, and no ledger entry is demanded
        -- for the genesis row.
        SELECT owner_account_id, epoch, policy_version,
                created_at, updated_at
            INTO space_owner, space_epoch,
                space_policy_version, space_created_at,
                space_updated_at
        FROM app.spaces
        WHERE space_id = NEW.space_id
        FOR SHARE;
        IF (NEW.generation = 0
            AND NEW.phase_kind = 'open'
            AND NEW.member_account_id IS NULL
            AND NEW.epoch = 1
            AND NEW.policy_version = 1
            AND NEW.security_lock = false
            AND NEW.cloud_quota_policy_lock = false
            AND NEW.expired_awaiting_extension = false
            AND num_nonnulls(
                NEW.delete_cause, NEW.delete_requester,
                NEW.recovery_requested_at,
                NEW.recovery_deadline,
                NEW.recovery_member_present,
                NEW.provider_progress_total_bytes,
                NEW.provider_progress_deleted_bytes,
                NEW.provider_definitive_failure,
                NEW.deleted_at, NEW.transfer_id,
                NEW.transfer_to_member_account_id,
                NEW.transfer_requested_at,
                NEW.transfer_origin, NEW.copy_started_at,
                NEW.closure_deadline,
                NEW.required_copy_total_bytes,
                NEW.over_limit_since,
                NEW.over_limit_resolve_by,
                NEW.over_limit_overdue_noted,
                NEW.pending_source_transfer_id,
                NEW.pending_source_former_owner_account_id,
                NEW.pending_source_failure_noted,
                NEW.last_source_deletion_confirmed_transfer_id,
                NEW.provider_failure_kind,
                NEW.retained_copy_transfer_id,
                NEW.retained_copy_former_owner_account_id,
                NEW.retained_copy_until,
                NEW.retained_source_transfer_id,
                NEW.retained_source_former_owner_account_id,
                NEW.retained_source_until,
                NEW.retained_provider_former_owner_account_id,
                NEW.retained_provider_until,
                NEW.last_operation_id, NEW.last_operation_kind,
                NEW.last_operation_actor_account_id,
                NEW.last_operation_outcome,
                NEW.last_operation_resulting_policy_version,
                NEW.last_param_transfer_id,
                NEW.last_param_member_account_id,
                NEW.last_param_delete_mode,
                NEW.last_param_new_deadline,
                NEW.last_param_expiry_deadline,
                NEW.last_param_expiry_behavior,
                NEW.last_param_cloud_policy_state,
                NEW.last_param_readiness_available_bytes,
                NEW.last_param_readiness_required_bytes,
                NEW.last_param_commit_total_bytes,
                NEW.last_param_commit_used_after_bytes,
                NEW.last_param_commit_limit_bytes,
                NEW.last_param_commit_owned_spaces_before,
                NEW.last_param_commit_max_owned_spaces,
                NEW.last_param_within_owned_spaces,
                NEW.last_param_within_max_owned_spaces,
                NEW.last_param_within_used_bytes,
                NEW.last_param_within_limit_bytes
            ) = 0
            AND NEW.last_event_at
                <= clock_timestamp() + interval '60 seconds'
            AND NEW.last_event_at
                >= clock_timestamp() - interval '300 seconds'
            AND space_created_at IS NOT NULL
            AND NEW.last_event_at = space_created_at
            AND NEW.owner_account_id = space_owner
            AND NEW.epoch = space_epoch
            AND NEW.policy_version = space_policy_version
        ) IS NOT TRUE THEN
            PERFORM app.guard_fail();
        END IF;
    ELSE
        -- Every update reads the spaces row under a share lock:
        -- the bundle writes the space owner, epoch and policy
        -- version first, then this row, so a concurrent fence or
        -- owner move serialises against the values read here.
        SELECT owner_account_id, epoch, policy_version,
                created_at, updated_at
            INTO space_owner, space_epoch,
                space_policy_version, space_created_at,
                space_updated_at
        FROM app.spaces
        WHERE space_id = NEW.space_id
        FOR SHARE;
        delete_exact :=
            NEW.delete_cause IS NOT DISTINCT FROM
                OLD.delete_cause
            AND NEW.delete_requester IS NOT DISTINCT FROM
                OLD.delete_requester
            AND NEW.recovery_requested_at IS NOT DISTINCT FROM
                OLD.recovery_requested_at
            AND NEW.recovery_deadline IS NOT DISTINCT FROM
                OLD.recovery_deadline
            AND NEW.recovery_member_present
                IS NOT DISTINCT FROM
                OLD.recovery_member_present
            AND NEW.provider_progress_total_bytes
                IS NOT DISTINCT FROM
                OLD.provider_progress_total_bytes
            AND NEW.provider_progress_deleted_bytes
                IS NOT DISTINCT FROM
                OLD.provider_progress_deleted_bytes
            AND NEW.provider_definitive_failure
                IS NOT DISTINCT FROM
                OLD.provider_definitive_failure
            AND NEW.deleted_at IS NOT DISTINCT FROM
                OLD.deleted_at
            AND NEW.provider_failure_kind
                IS NOT DISTINCT FROM OLD.provider_failure_kind;
        transfer_exact :=
            NEW.transfer_id IS NOT DISTINCT FROM OLD.transfer_id
            AND NEW.transfer_to_member_account_id
                IS NOT DISTINCT FROM
                OLD.transfer_to_member_account_id
            AND NEW.transfer_requested_at
                IS NOT DISTINCT FROM OLD.transfer_requested_at
            AND NEW.transfer_origin IS NOT DISTINCT FROM
                OLD.transfer_origin
            AND NEW.copy_started_at IS NOT DISTINCT FROM
                OLD.copy_started_at
            AND NEW.closure_deadline IS NOT DISTINCT FROM
                OLD.closure_deadline
            AND NEW.required_copy_total_bytes
                IS NOT DISTINCT FROM
                OLD.required_copy_total_bytes;
        locks_exact :=
            NEW.security_lock = OLD.security_lock
            AND NEW.cloud_quota_policy_lock
                = OLD.cloud_quota_policy_lock;
        over_exact :=
            NEW.over_limit_since IS NOT DISTINCT FROM
                OLD.over_limit_since
            AND NEW.over_limit_resolve_by
                IS NOT DISTINCT FROM OLD.over_limit_resolve_by
            AND NEW.over_limit_overdue_noted
                IS NOT DISTINCT FROM
                OLD.over_limit_overdue_noted;
        expired_exact :=
            NEW.expired_awaiting_extension
                = OLD.expired_awaiting_extension;
        conditions_exact :=
            locks_exact AND over_exact AND expired_exact;
        pending_exact :=
            NEW.pending_source_transfer_id
                IS NOT DISTINCT FROM
                OLD.pending_source_transfer_id
            AND NEW.pending_source_former_owner_account_id
                IS NOT DISTINCT FROM
                OLD.pending_source_former_owner_account_id
            AND NEW.pending_source_failure_noted
                IS NOT DISTINCT FROM
                OLD.pending_source_failure_noted
            AND NEW.last_source_deletion_confirmed_transfer_id
                IS NOT DISTINCT FROM
                OLD.last_source_deletion_confirmed_transfer_id;
        retained_copy_exact :=
            NEW.retained_copy_transfer_id
                IS NOT DISTINCT FROM
                OLD.retained_copy_transfer_id
            AND NEW.retained_copy_former_owner_account_id
                IS NOT DISTINCT FROM
                OLD.retained_copy_former_owner_account_id
            AND NEW.retained_copy_until IS NOT DISTINCT FROM
                OLD.retained_copy_until;
        retained_source_exact :=
            NEW.retained_source_transfer_id
                IS NOT DISTINCT FROM
                OLD.retained_source_transfer_id
            AND NEW.retained_source_former_owner_account_id
                IS NOT DISTINCT FROM
                OLD.retained_source_former_owner_account_id
            AND NEW.retained_source_until
                IS NOT DISTINCT FROM OLD.retained_source_until;
        retained_provider_exact :=
            NEW.retained_provider_former_owner_account_id
                IS NOT DISTINCT FROM
                OLD.retained_provider_former_owner_account_id
            AND NEW.retained_provider_until
                IS NOT DISTINCT FROM
                OLD.retained_provider_until;
        retained_exact :=
            retained_copy_exact AND retained_source_exact
            AND retained_provider_exact;
        obligations_exact :=
            pending_exact AND retained_exact;
        state_exact :=
            NEW.owner_account_id = OLD.owner_account_id
            AND NEW.member_account_id IS NOT DISTINCT FROM
                OLD.member_account_id
            AND NEW.delete_mode = OLD.delete_mode
            AND NEW.phase_kind = OLD.phase_kind
            AND delete_exact AND transfer_exact
            AND conditions_exact AND obligations_exact;
        last_operation_exact :=
            NEW.last_operation_id IS NOT DISTINCT FROM
                OLD.last_operation_id
            AND NEW.last_operation_kind IS NOT DISTINCT FROM
                OLD.last_operation_kind
            AND NEW.last_operation_actor_account_id
                IS NOT DISTINCT FROM
                OLD.last_operation_actor_account_id
            AND NEW.last_operation_outcome
                IS NOT DISTINCT FROM OLD.last_operation_outcome
            AND NEW.last_operation_resulting_policy_version
                IS NOT DISTINCT FROM
                OLD.last_operation_resulting_policy_version
            AND NEW.last_param_transfer_id
                IS NOT DISTINCT FROM OLD.last_param_transfer_id
            AND NEW.last_param_member_account_id
                IS NOT DISTINCT FROM
                OLD.last_param_member_account_id
            AND NEW.last_param_delete_mode
                IS NOT DISTINCT FROM OLD.last_param_delete_mode
            AND NEW.last_param_new_deadline
                IS NOT DISTINCT FROM OLD.last_param_new_deadline
            AND NEW.last_param_expiry_deadline
                IS NOT DISTINCT FROM
                OLD.last_param_expiry_deadline
            AND NEW.last_param_expiry_behavior
                IS NOT DISTINCT FROM
                OLD.last_param_expiry_behavior
            AND NEW.last_param_cloud_policy_state
                IS NOT DISTINCT FROM
                OLD.last_param_cloud_policy_state
            AND NEW.last_param_readiness_available_bytes
                IS NOT DISTINCT FROM
                OLD.last_param_readiness_available_bytes
            AND NEW.last_param_readiness_required_bytes
                IS NOT DISTINCT FROM
                OLD.last_param_readiness_required_bytes
            AND NEW.last_param_commit_total_bytes
                IS NOT DISTINCT FROM
                OLD.last_param_commit_total_bytes
            AND NEW.last_param_commit_used_after_bytes
                IS NOT DISTINCT FROM
                OLD.last_param_commit_used_after_bytes
            AND NEW.last_param_commit_limit_bytes
                IS NOT DISTINCT FROM
                OLD.last_param_commit_limit_bytes
            AND NEW.last_param_commit_owned_spaces_before
                IS NOT DISTINCT FROM
                OLD.last_param_commit_owned_spaces_before
            AND NEW.last_param_commit_max_owned_spaces
                IS NOT DISTINCT FROM
                OLD.last_param_commit_max_owned_spaces
            AND NEW.last_param_within_owned_spaces
                IS NOT DISTINCT FROM
                OLD.last_param_within_owned_spaces
            AND NEW.last_param_within_max_owned_spaces
                IS NOT DISTINCT FROM
                OLD.last_param_within_max_owned_spaces
            AND NEW.last_param_within_used_bytes
                IS NOT DISTINCT FROM
                OLD.last_param_within_used_bytes
            AND NEW.last_param_within_limit_bytes
                IS NOT DISTINCT FROM
                OLD.last_param_within_limit_bytes;
        -- Common to every update shape: exactly one generation
        -- step, the space immutable, and the spaces row already
        -- carrying the new owner, epoch and policy version.
        IF (NEW.space_id = OLD.space_id
            AND NEW.generation = OLD.generation + 1
            AND space_owner IS NOT NULL
            AND NEW.owner_account_id = space_owner
            AND NEW.epoch = space_epoch
            AND NEW.policy_version = space_policy_version
        ) IS NOT TRUE THEN
            PERFORM app.guard_fail();
        END IF;
        IF state_exact AND last_operation_exact
            AND NEW.epoch = OLD.epoch
            AND NEW.last_event_at = OLD.last_event_at
            AND NEW.policy_version = OLD.policy_version + 1
        THEN
            -- The database-only fence synchronisation: a bundle
            -- that advanced the spaces policy version for work
            -- outside this aggregate records that one policy step
            -- here and nothing else. It mints no operation, moves
            -- no state and demands no ledger entry; the spaces
            -- updated instant is the fresh instant of the step.
            IF (space_updated_at
                    <= clock_timestamp()
                        + interval '60 seconds'
                AND space_updated_at
                    >= clock_timestamp()
                        - interval '300 seconds'
                AND space_updated_at >= NEW.last_event_at
            ) IS NOT TRUE THEN
                PERFORM app.guard_fail();
            END IF;
        ELSIF NEW.last_operation_id IS NOT NULL
            AND NEW.last_operation_id IS DISTINCT FROM
                OLD.last_operation_id
        THEN
            -- CAS operation step: a fresh operation identifier,
            -- the event instant never backwards inside the clock
            -- window, and the resulting policy version the new
            -- policy version. Exactly one of the eighteen closed
            -- kinds below, keyed by the recorded kind; every axis
            -- a kind does not name stays exact, so no transition
            -- can rewrite the phase, conditions or obligations it
            -- claims to continue.
            IF (NEW.last_event_at >= OLD.last_event_at
                AND NEW.last_event_at
                    <= clock_timestamp()
                        + interval '60 seconds'
                AND NEW.last_event_at
                    >= clock_timestamp()
                        - interval '300 seconds'
                AND NEW.last_operation_resulting_policy_version
                    = NEW.policy_version
            ) IS NOT TRUE THEN
                PERFORM app.guard_fail();
            END IF;
            IF NEW.last_operation_kind = 'request_delete' THEN
                IF (NEW.last_operation_outcome = 'applied'
                    AND NEW.policy_version
                        = OLD.policy_version + 1
                    AND NEW.epoch = OLD.epoch
                    AND NEW.owner_account_id
                        = OLD.owner_account_id
                    AND NEW.member_account_id
                        IS NOT DISTINCT FROM
                        OLD.member_account_id
                    AND NEW.delete_mode = OLD.delete_mode
                    AND conditions_exact AND obligations_exact
                    AND (OLD.phase_kind IN (
                            'open', 'transfer_waiting')
                        OR (OLD.phase_kind = 'transfer_copying'
                            AND OLD.transfer_origin
                                = 'voluntary'))
                    AND NEW.delete_cause = 'requested'
                    AND (
                        (NEW.last_operation_actor_account_id
                                = OLD.owner_account_id
                            AND NEW.delete_requester = 'owner')
                        OR (OLD.member_account_id IS NOT NULL
                            AND NEW.last_operation_actor_account_id
                                IS NOT DISTINCT FROM
                                OLD.member_account_id
                            AND NEW.delete_requester = 'member')
                    )
                    AND num_nonnulls(
                        NEW.transfer_id,
                        NEW.transfer_to_member_account_id,
                        NEW.transfer_requested_at,
                        NEW.transfer_origin,
                        NEW.copy_started_at,
                        NEW.closure_deadline,
                        NEW.required_copy_total_bytes,
                        NEW.deleted_at, NEW.provider_failure_kind
                    ) = 0
                    AND (
                        (NEW.phase_kind = 'recovery_hold'
                            AND OLD.delete_mode
                                = 'recovery_24h'
                            AND NEW.recovery_requested_at
                                = NEW.last_event_at
                            AND NEW.recovery_deadline
                                = NEW.last_event_at
                                    + interval '86400 seconds'
                            AND NEW.recovery_member_present
                                = (NEW.member_account_id
                                    IS NOT NULL)
                            AND num_nonnulls(
                                NEW.provider_progress_total_bytes,
                                NEW.provider_progress_deleted_bytes,
                                NEW.provider_definitive_failure
                            ) = 0)
                        OR (NEW.phase_kind
                                = 'delete_pending_provider'
                            AND OLD.delete_mode = 'immediate'
                            AND num_nonnulls(
                                NEW.recovery_requested_at,
                                NEW.recovery_deadline,
                                NEW.recovery_member_present,
                                NEW.provider_progress_total_bytes,
                                NEW.provider_progress_deleted_bytes
                            ) = 0
                            AND NEW.provider_definitive_failure
                                = false)
                    )
                ) IS NOT TRUE THEN
                    PERFORM app.guard_fail();
                END IF;
            ELSIF NEW.last_operation_kind
                    = 'close_account_delete_space' THEN
                IF (NEW.last_operation_outcome = 'applied'
                    AND NEW.policy_version
                        = OLD.policy_version + 1
                    AND NEW.epoch = OLD.epoch
                    AND NEW.owner_account_id
                        = OLD.owner_account_id
                    AND NEW.last_operation_actor_account_id
                        = OLD.owner_account_id
                    AND NEW.member_account_id
                        IS NOT DISTINCT FROM
                        OLD.member_account_id
                    AND NEW.delete_mode = OLD.delete_mode
                    AND conditions_exact AND pending_exact
                    AND retained_copy_exact
                    AND retained_source_exact
                    AND OLD.retained_provider_former_owner_account_id
                        IS NULL
                    AND NEW.retained_provider_former_owner_account_id
                        IS NOT DISTINCT FROM
                        OLD.owner_account_id
                    AND NEW.retained_provider_until
                        = NEW.last_event_at
                            + interval '2592000 seconds'
                    AND NEW.phase_kind
                        = 'delete_pending_provider'
                    AND NEW.delete_cause
                        = 'account_closure_delete'
                    AND NEW.delete_requester = 'owner'
                    AND num_nonnulls(
                        NEW.transfer_id,
                        NEW.transfer_to_member_account_id,
                        NEW.transfer_requested_at,
                        NEW.transfer_origin,
                        NEW.copy_started_at,
                        NEW.closure_deadline,
                        NEW.required_copy_total_bytes,
                        NEW.recovery_requested_at,
                        NEW.recovery_deadline,
                        NEW.recovery_member_present,
                        NEW.deleted_at
                    ) = 0
                    AND (
                        (OLD.phase_kind
                                = 'delete_pending_provider'
                            AND NEW.provider_progress_total_bytes
                                IS NOT DISTINCT FROM
                                OLD.provider_progress_total_bytes
                            AND NEW.provider_progress_deleted_bytes
                                IS NOT DISTINCT FROM
                                OLD.provider_progress_deleted_bytes
                            AND NEW.provider_definitive_failure
                                IS NOT DISTINCT FROM
                                OLD.provider_definitive_failure
                            AND NEW.provider_failure_kind
                                IS NOT DISTINCT FROM
                                OLD.provider_failure_kind)
                        OR ((OLD.phase_kind IN (
                                'open', 'transfer_waiting',
                                'recovery_hold')
                            OR (OLD.phase_kind
                                    = 'transfer_copying'
                                AND OLD.transfer_origin
                                    = 'voluntary'))
                            AND num_nonnulls(
                                NEW.provider_progress_total_bytes,
                                NEW.provider_progress_deleted_bytes,
                                NEW.provider_failure_kind
                            ) = 0
                            AND NEW.provider_definitive_failure
                                = false)
                    )
                ) IS NOT TRUE THEN
                    PERFORM app.guard_fail();
                END IF;
            ELSIF NEW.last_operation_kind = 'recover' THEN
                IF (NEW.last_operation_outcome = 'applied'
                    AND NEW.policy_version
                        = OLD.policy_version + 1
                    AND NEW.epoch = OLD.epoch + 1
                    AND NEW.owner_account_id
                        = OLD.owner_account_id
                    AND NEW.last_operation_actor_account_id
                        = OLD.owner_account_id
                    AND NEW.delete_mode = OLD.delete_mode
                    AND conditions_exact AND obligations_exact
                    AND OLD.phase_kind = 'recovery_hold'
                    AND NEW.last_event_at < OLD.recovery_deadline
                    AND NEW.phase_kind = 'open'
                    AND num_nonnulls(
                        NEW.delete_cause, NEW.delete_requester,
                        NEW.recovery_requested_at,
                        NEW.recovery_deadline,
                        NEW.recovery_member_present,
                        NEW.provider_progress_total_bytes,
                        NEW.provider_progress_deleted_bytes,
                        NEW.provider_definitive_failure,
                        NEW.deleted_at, NEW.transfer_id,
                        NEW.transfer_to_member_account_id,
                        NEW.transfer_requested_at,
                        NEW.transfer_origin,
                        NEW.copy_started_at,
                        NEW.closure_deadline,
                        NEW.required_copy_total_bytes,
                        NEW.provider_failure_kind
                    ) = 0
                    AND (
                        (OLD.delete_requester = 'owner'
                            AND NEW.member_account_id
                                IS NOT DISTINCT FROM
                                OLD.member_account_id)
                        OR (OLD.delete_requester <> 'owner'
                            AND NEW.member_account_id IS NULL)
                    )
                ) IS NOT TRUE THEN
                    PERFORM app.guard_fail();
                END IF;
            ELSIF NEW.last_operation_kind
                    = 'request_transfer' THEN
                IF (NEW.last_operation_outcome = 'applied'
                    AND NEW.policy_version = OLD.policy_version
                    AND NEW.epoch = OLD.epoch
                    AND NEW.owner_account_id
                        = OLD.owner_account_id
                    AND NEW.last_operation_actor_account_id
                        = OLD.owner_account_id
                    AND NEW.member_account_id
                        IS NOT DISTINCT FROM
                        OLD.member_account_id
                    AND NEW.delete_mode = OLD.delete_mode
                    AND conditions_exact AND obligations_exact
                    AND OLD.phase_kind = 'open'
                    AND OLD.member_account_id IS NOT NULL
                    AND OLD.pending_source_transfer_id IS NULL
                    AND (OLD.last_source_deletion_confirmed_transfer_id
                            IS NULL
                        OR NEW.last_param_transfer_id
                            <> OLD.last_source_deletion_confirmed_transfer_id)
                    AND NEW.phase_kind = 'transfer_waiting'
                    AND NEW.transfer_id IS NOT DISTINCT FROM
                        NEW.last_param_transfer_id
                    AND NEW.transfer_to_member_account_id
                        IS NOT DISTINCT FROM
                        OLD.member_account_id
                    AND NEW.transfer_requested_at
                        = NEW.last_event_at
                    AND num_nonnulls(
                        NEW.delete_cause, NEW.delete_requester,
                        NEW.recovery_requested_at,
                        NEW.recovery_deadline,
                        NEW.recovery_member_present,
                        NEW.provider_progress_total_bytes,
                        NEW.provider_progress_deleted_bytes,
                        NEW.provider_definitive_failure,
                        NEW.deleted_at, NEW.transfer_origin,
                        NEW.copy_started_at,
                        NEW.closure_deadline,
                        NEW.required_copy_total_bytes,
                        NEW.provider_failure_kind
                    ) = 0
                ) IS NOT TRUE THEN
                    PERFORM app.guard_fail();
                END IF;
            ELSIF NEW.last_operation_kind
                    = 'cancel_transfer' THEN
                IF (NEW.last_operation_outcome = 'applied'
                    AND NEW.epoch = OLD.epoch
                    AND NEW.owner_account_id
                        = OLD.owner_account_id
                    AND NEW.last_operation_actor_account_id
                        = OLD.owner_account_id
                    AND NEW.member_account_id
                        IS NOT DISTINCT FROM
                        OLD.member_account_id
                    AND NEW.delete_mode = OLD.delete_mode
                    AND conditions_exact AND obligations_exact
                    AND NEW.phase_kind = 'open'
                    AND num_nonnulls(
                        NEW.delete_cause, NEW.delete_requester,
                        NEW.recovery_requested_at,
                        NEW.recovery_deadline,
                        NEW.recovery_member_present,
                        NEW.provider_progress_total_bytes,
                        NEW.provider_progress_deleted_bytes,
                        NEW.provider_definitive_failure,
                        NEW.deleted_at, NEW.transfer_id,
                        NEW.transfer_to_member_account_id,
                        NEW.transfer_requested_at,
                        NEW.transfer_origin,
                        NEW.copy_started_at,
                        NEW.closure_deadline,
                        NEW.required_copy_total_bytes,
                        NEW.provider_failure_kind
                    ) = 0
                    AND (
                        (OLD.phase_kind = 'transfer_waiting'
                            AND NEW.policy_version
                                = OLD.policy_version)
                        OR (OLD.phase_kind = 'transfer_copying'
                            AND OLD.transfer_origin
                                = 'voluntary'
                            AND NEW.policy_version
                                = OLD.policy_version + 1)
                    )
                ) IS NOT TRUE THEN
                    PERFORM app.guard_fail();
                END IF;
            ELSIF NEW.last_operation_kind
                    = 'begin_transfer_copy' THEN
                IF (NEW.last_operation_outcome = 'applied'
                    AND NEW.policy_version
                        = OLD.policy_version + 1
                    AND NEW.epoch = OLD.epoch
                    AND NEW.owner_account_id
                        = OLD.owner_account_id
                    AND NEW.member_account_id
                        IS NOT DISTINCT FROM
                        OLD.member_account_id
                    AND NEW.delete_mode = OLD.delete_mode
                    AND conditions_exact AND obligations_exact
                    AND OLD.security_lock = false
                    AND OLD.cloud_quota_policy_lock = false
                    AND OLD.member_account_id IS NOT NULL
                    AND OLD.member_account_id
                        IS NOT DISTINCT FROM
                        OLD.transfer_to_member_account_id
                    AND NEW.last_operation_actor_account_id
                        IS NOT DISTINCT FROM
                        OLD.transfer_to_member_account_id
                    AND NEW.phase_kind = 'transfer_copying'
                    AND NEW.transfer_id IS NOT DISTINCT FROM
                        OLD.transfer_id
                    AND NEW.transfer_to_member_account_id
                        IS NOT DISTINCT FROM
                        OLD.transfer_to_member_account_id
                    AND NEW.transfer_requested_at
                        IS NOT DISTINCT FROM
                        OLD.transfer_requested_at
                    AND NEW.copy_started_at = NEW.last_event_at
                    AND NEW.required_copy_total_bytes
                        IS NOT DISTINCT FROM
                        NEW.last_param_readiness_required_bytes
                    AND NEW.last_param_readiness_available_bytes
                        >= NEW.last_param_readiness_required_bytes
                    AND num_nonnulls(
                        NEW.delete_cause, NEW.delete_requester,
                        NEW.recovery_requested_at,
                        NEW.recovery_deadline,
                        NEW.recovery_member_present,
                        NEW.provider_progress_total_bytes,
                        NEW.provider_progress_deleted_bytes,
                        NEW.provider_definitive_failure,
                        NEW.deleted_at,
                        NEW.provider_failure_kind
                    ) = 0
                    AND (
                        (OLD.phase_kind = 'transfer_waiting'
                            AND NEW.transfer_origin
                                = 'voluntary'
                            AND NEW.closure_deadline IS NULL
                            AND OLD.expired_awaiting_extension
                                = false)
                        OR (OLD.phase_kind
                                = 'transfer_pending_closure'
                            AND NEW.last_event_at
                                < OLD.closure_deadline
                            AND NEW.transfer_origin
                                = 'account_closure'
                            AND NEW.closure_deadline
                                IS NOT DISTINCT FROM
                                OLD.closure_deadline)
                    )
                ) IS NOT TRUE THEN
                    PERFORM app.guard_fail();
                END IF;
            ELSIF NEW.last_operation_kind
                    = 'commit_transfer' THEN
                IF (NEW.last_operation_outcome = 'applied'
                    AND NEW.policy_version
                        = OLD.policy_version + 1
                    AND NEW.epoch = OLD.epoch + 1
                    AND OLD.phase_kind = 'transfer_copying'
                    AND OLD.member_account_id IS NOT NULL
                    AND OLD.member_account_id
                        IS NOT DISTINCT FROM
                        OLD.transfer_to_member_account_id
                    AND NEW.last_operation_actor_account_id
                        IS NOT DISTINCT FROM
                        OLD.transfer_to_member_account_id
                    AND NEW.owner_account_id
                        IS NOT DISTINCT FROM
                        OLD.transfer_to_member_account_id
                    AND NEW.member_account_id IS NULL
                    AND NEW.delete_mode = OLD.delete_mode
                    AND OLD.security_lock = false
                    AND NEW.security_lock = false
                    AND NEW.cloud_quota_policy_lock = false
                    AND NEW.expired_awaiting_extension = false
                    AND OLD.pending_source_transfer_id IS NULL
                    AND NEW.last_param_transfer_id
                        IS NOT DISTINCT FROM OLD.transfer_id
                    AND NEW.last_param_commit_total_bytes
                        IS NOT DISTINCT FROM
                        OLD.required_copy_total_bytes
                    AND (OLD.closure_deadline IS NULL
                        OR NEW.last_event_at
                            < OLD.closure_deadline)
                    AND (OLD.transfer_origin <> 'voluntary'
                        OR OLD.expired_awaiting_extension
                            = false)
                    AND NEW.phase_kind = 'open'
                    AND num_nonnulls(
                        NEW.delete_cause, NEW.delete_requester,
                        NEW.recovery_requested_at,
                        NEW.recovery_deadline,
                        NEW.recovery_member_present,
                        NEW.provider_progress_total_bytes,
                        NEW.provider_progress_deleted_bytes,
                        NEW.provider_definitive_failure,
                        NEW.deleted_at, NEW.transfer_id,
                        NEW.transfer_to_member_account_id,
                        NEW.transfer_requested_at,
                        NEW.transfer_origin,
                        NEW.copy_started_at,
                        NEW.closure_deadline,
                        NEW.required_copy_total_bytes,
                        NEW.provider_failure_kind
                    ) = 0
                    AND NEW.pending_source_transfer_id
                        IS NOT DISTINCT FROM OLD.transfer_id
                    AND NEW.pending_source_former_owner_account_id
                        IS NOT DISTINCT FROM
                        OLD.owner_account_id
                    AND NEW.pending_source_failure_noted
                        = false
                    AND NEW.last_source_deletion_confirmed_transfer_id
                        IS NOT DISTINCT FROM
                        OLD.last_source_deletion_confirmed_transfer_id
                    AND (
                        ((NEW.last_param_commit_owned_spaces_before
                                >= NEW.last_param_commit_max_owned_spaces
                            OR NEW.last_param_commit_used_after_bytes
                                > NEW.last_param_commit_limit_bytes)
                            AND NEW.over_limit_since
                                = NEW.last_event_at
                            AND NEW.over_limit_resolve_by
                                = NEW.last_event_at
                                    + interval '604800 seconds'
                            AND NEW.over_limit_overdue_noted
                                = false)
                        OR ((NEW.last_param_commit_owned_spaces_before
                                < NEW.last_param_commit_max_owned_spaces
                            AND NEW.last_param_commit_used_after_bytes
                                <= NEW.last_param_commit_limit_bytes)
                            AND num_nonnulls(
                                NEW.over_limit_since,
                                NEW.over_limit_resolve_by,
                                NEW.over_limit_overdue_noted
                            ) = 0)
                    )
                    AND (
                        (OLD.transfer_origin = 'account_closure'
                            AND num_nonnulls(
                                NEW.retained_copy_transfer_id,
                                NEW.retained_copy_former_owner_account_id,
                                NEW.retained_copy_until,
                                NEW.retained_provider_former_owner_account_id,
                                NEW.retained_provider_until
                            ) = 0
                            AND NEW.retained_source_transfer_id
                                IS NOT DISTINCT FROM
                                OLD.retained_copy_transfer_id
                            AND NEW.retained_source_former_owner_account_id
                                IS NOT DISTINCT FROM
                                OLD.retained_copy_former_owner_account_id
                            AND NEW.retained_source_until
                                IS NOT DISTINCT FROM
                                OLD.retained_copy_until)
                        OR (OLD.transfer_origin = 'voluntary'
                            AND num_nonnulls(
                                NEW.retained_copy_transfer_id,
                                NEW.retained_copy_former_owner_account_id,
                                NEW.retained_copy_until,
                                NEW.retained_source_transfer_id,
                                NEW.retained_source_former_owner_account_id,
                                NEW.retained_source_until,
                                NEW.retained_provider_former_owner_account_id,
                                NEW.retained_provider_until
                            ) = 0)
                    )
                ) IS NOT TRUE THEN
                    PERFORM app.guard_fail();
                END IF;
            ELSIF NEW.last_operation_kind
                    = 'begin_account_closure_transfer' THEN
                IF (NEW.last_operation_outcome = 'applied'
                    AND NEW.policy_version
                        = OLD.policy_version + 1
                    AND NEW.epoch = OLD.epoch
                    AND NEW.owner_account_id
                        = OLD.owner_account_id
                    AND NEW.last_operation_actor_account_id
                        = OLD.owner_account_id
                    AND NEW.member_account_id
                        IS NOT DISTINCT FROM
                        OLD.member_account_id
                    AND NEW.delete_mode = OLD.delete_mode
                    AND conditions_exact AND pending_exact
                    AND OLD.phase_kind = 'open'
                    AND OLD.member_account_id IS NOT NULL
                    AND OLD.pending_source_transfer_id IS NULL
                    AND (OLD.last_source_deletion_confirmed_transfer_id
                            IS NULL
                        OR NEW.last_param_transfer_id
                            <> OLD.last_source_deletion_confirmed_transfer_id)
                    AND NEW.phase_kind
                        = 'transfer_pending_closure'
                    AND NEW.transfer_id IS NOT DISTINCT FROM
                        NEW.last_param_transfer_id
                    AND NEW.transfer_to_member_account_id
                        IS NOT DISTINCT FROM
                        OLD.member_account_id
                    AND NEW.transfer_requested_at
                        = NEW.last_event_at
                    AND NEW.closure_deadline
                        = NEW.last_event_at
                            + interval '604800 seconds'
                    AND NEW.retained_copy_transfer_id
                        IS NOT DISTINCT FROM
                        NEW.last_param_transfer_id
                    AND NEW.retained_copy_former_owner_account_id
                        IS NOT DISTINCT FROM
                        OLD.owner_account_id
                    AND NEW.retained_copy_until
                        = NEW.closure_deadline
                    AND num_nonnulls(
                        NEW.delete_cause, NEW.delete_requester,
                        NEW.recovery_requested_at,
                        NEW.recovery_deadline,
                        NEW.recovery_member_present,
                        NEW.provider_progress_total_bytes,
                        NEW.provider_progress_deleted_bytes,
                        NEW.provider_definitive_failure,
                        NEW.deleted_at, NEW.transfer_origin,
                        NEW.copy_started_at,
                        NEW.required_copy_total_bytes,
                        NEW.provider_failure_kind,
                        NEW.retained_source_transfer_id,
                        NEW.retained_source_former_owner_account_id,
                        NEW.retained_source_until,
                        NEW.retained_provider_former_owner_account_id,
                        NEW.retained_provider_until
                    ) = 0
                ) IS NOT TRUE THEN
                    PERFORM app.guard_fail();
                END IF;
            ELSIF NEW.last_operation_kind
                    = 'observe_space_expiry' THEN
                IF (NEW.epoch = OLD.epoch
                    AND NEW.owner_account_id
                        = OLD.owner_account_id
                    AND NEW.member_account_id
                        IS NOT DISTINCT FROM
                        OLD.member_account_id
                    AND NEW.delete_mode = OLD.delete_mode
                    AND locks_exact AND over_exact
                    AND obligations_exact
                    AND NEW.last_operation_actor_account_id
                        IS NULL
                    AND NEW.last_param_expiry_deadline
                        <= NEW.last_event_at
                    AND (
                        (NEW.last_param_expiry_behavior
                                = 'cease_access'
                            AND NEW.last_operation_outcome
                                = 'applied'
                            AND NEW.policy_version
                                = OLD.policy_version + 1
                            AND OLD.expired_awaiting_extension
                                = false
                            AND NEW.expired_awaiting_extension
                                = true
                            AND NEW.phase_kind = OLD.phase_kind
                            AND delete_exact AND transfer_exact
                            AND (OLD.phase_kind IN (
                                    'open',
                                    'transfer_waiting')
                                OR (OLD.phase_kind
                                        = 'transfer_copying'
                                    AND OLD.transfer_origin
                                        = 'voluntary')))
                        OR (NEW.last_param_expiry_behavior
                                = 'cease_access'
                            AND NEW.last_operation_outcome
                                = 'no_change'
                            AND NEW.policy_version
                                = OLD.policy_version
                            AND OLD.expired_awaiting_extension
                                = true
                            AND expired_exact
                            AND NEW.phase_kind = OLD.phase_kind
                            AND delete_exact AND transfer_exact)
                        OR (NEW.last_param_expiry_behavior
                                = 'delete_space'
                            AND NEW.last_operation_outcome
                                = 'applied'
                            AND NEW.policy_version
                                = OLD.policy_version + 1
                            AND expired_exact
                            AND (OLD.phase_kind IN (
                                    'open',
                                    'transfer_waiting')
                                OR (OLD.phase_kind
                                        = 'transfer_copying'
                                    AND OLD.transfer_origin
                                        = 'voluntary'))
                            AND NEW.delete_cause
                                = 'space_expiry'
                            AND NEW.delete_requester = 'system'
                            AND num_nonnulls(
                                NEW.transfer_id,
                                NEW.transfer_to_member_account_id,
                                NEW.transfer_requested_at,
                                NEW.transfer_origin,
                                NEW.copy_started_at,
                                NEW.closure_deadline,
                                NEW.required_copy_total_bytes,
                                NEW.deleted_at,
                                NEW.provider_failure_kind
                            ) = 0
                            AND (
                                (NEW.phase_kind
                                        = 'recovery_hold'
                                    AND OLD.delete_mode
                                        = 'recovery_24h'
                                    AND NEW.recovery_requested_at
                                        = NEW.last_event_at
                                    AND NEW.recovery_deadline
                                        = NEW.last_event_at
                                            + interval
                                                '86400 seconds'
                                    AND NEW.recovery_member_present
                                        = (NEW.member_account_id
                                            IS NOT NULL)
                                    AND num_nonnulls(
                                        NEW.provider_progress_total_bytes,
                                        NEW.provider_progress_deleted_bytes,
                                        NEW.provider_definitive_failure
                                    ) = 0)
                                OR (NEW.phase_kind
                                        = 'delete_pending_provider'
                                    AND OLD.delete_mode
                                        = 'immediate'
                                    AND num_nonnulls(
                                        NEW.recovery_requested_at,
                                        NEW.recovery_deadline,
                                        NEW.recovery_member_present,
                                        NEW.provider_progress_total_bytes,
                                        NEW.provider_progress_deleted_bytes
                                    ) = 0
                                    AND NEW.provider_definitive_failure
                                        = false)
                            ))
                        OR (NEW.last_param_expiry_behavior
                                = 'delete_space'
                            AND NEW.last_operation_outcome
                                = 'no_change'
                            AND NEW.policy_version
                                = OLD.policy_version
                            AND expired_exact
                            AND OLD.phase_kind
                                = 'recovery_hold'
                            AND OLD.delete_cause
                                = 'space_expiry'
                            AND NEW.phase_kind = OLD.phase_kind
                            AND delete_exact AND transfer_exact)
                    )
                ) IS NOT TRUE THEN
                    PERFORM app.guard_fail();
                END IF;
            ELSIF NEW.last_operation_kind = 'extend_space' THEN
                IF (NEW.last_operation_outcome = 'applied'
                    AND NEW.policy_version
                        = OLD.policy_version + 1
                    AND NEW.epoch = OLD.epoch
                    AND NEW.owner_account_id
                        = OLD.owner_account_id
                    AND NEW.last_operation_actor_account_id
                        = OLD.owner_account_id
                    AND NEW.member_account_id
                        IS NOT DISTINCT FROM
                        OLD.member_account_id
                    AND NEW.delete_mode = OLD.delete_mode
                    AND locks_exact AND over_exact
                    AND obligations_exact
                    AND NEW.phase_kind = OLD.phase_kind
                    AND delete_exact AND transfer_exact
                    AND OLD.expired_awaiting_extension = true
                    AND NEW.expired_awaiting_extension = false
                    AND NEW.last_param_new_deadline
                        > NEW.last_event_at
                    AND (OLD.phase_kind IN (
                            'open', 'transfer_waiting')
                        OR (OLD.phase_kind
                                = 'transfer_copying'
                            AND OLD.transfer_origin
                                = 'voluntary'))
                ) IS NOT TRUE THEN
                    PERFORM app.guard_fail();
                END IF;
            ELSIF NEW.last_operation_kind
                    = 'resolve_over_limit' THEN
                IF (NEW.epoch = OLD.epoch
                    AND NEW.owner_account_id
                        = OLD.owner_account_id
                    AND NEW.last_operation_actor_account_id
                        = OLD.owner_account_id
                    AND NEW.member_account_id
                        IS NOT DISTINCT FROM
                        OLD.member_account_id
                    AND NEW.delete_mode = OLD.delete_mode
                    AND locks_exact AND expired_exact
                    AND obligations_exact
                    AND NEW.phase_kind = OLD.phase_kind
                    AND delete_exact AND transfer_exact
                    AND OLD.phase_kind NOT IN (
                        'deleted', 'delete_pending_provider'
                    )
                    AND NEW.last_param_within_owned_spaces
                        <= NEW.last_param_within_max_owned_spaces
                    AND NEW.last_param_within_used_bytes
                        <= NEW.last_param_within_limit_bytes
                    AND num_nonnulls(
                        NEW.over_limit_since,
                        NEW.over_limit_resolve_by,
                        NEW.over_limit_overdue_noted
                    ) = 0
                    AND (
                        (NEW.last_operation_outcome
                                = 'applied'
                            AND NEW.policy_version
                                = OLD.policy_version + 1
                            AND OLD.over_limit_since
                                IS NOT NULL)
                        OR (NEW.last_operation_outcome
                                = 'no_change'
                            AND NEW.policy_version
                                = OLD.policy_version
                            AND OLD.over_limit_since IS NULL)
                    )
                ) IS NOT TRUE THEN
                    PERFORM app.guard_fail();
                END IF;
            ELSIF NEW.last_operation_kind
                    = 'set_security_lock' THEN
                IF (NEW.epoch = OLD.epoch
                    AND NEW.owner_account_id
                        = OLD.owner_account_id
                    AND NEW.last_operation_actor_account_id
                        IS NULL
                    AND NEW.member_account_id
                        IS NOT DISTINCT FROM
                        OLD.member_account_id
                    AND NEW.delete_mode = OLD.delete_mode
                    AND NEW.cloud_quota_policy_lock
                        = OLD.cloud_quota_policy_lock
                    AND over_exact AND expired_exact
                    AND obligations_exact
                    AND NEW.phase_kind = OLD.phase_kind
                    AND delete_exact AND transfer_exact
                    AND OLD.phase_kind NOT IN (
                        'deleted', 'delete_pending_provider'
                    )
                    AND NEW.security_lock = true
                    AND (
                        (NEW.last_operation_outcome
                                = 'applied'
                            AND NEW.policy_version
                                = OLD.policy_version + 1
                            AND OLD.security_lock = false)
                        OR (NEW.last_operation_outcome
                                = 'no_change'
                            AND NEW.policy_version
                                = OLD.policy_version
                            AND OLD.security_lock = true)
                    )
                ) IS NOT TRUE THEN
                    PERFORM app.guard_fail();
                END IF;
            ELSIF NEW.last_operation_kind
                    = 'clear_security_lock' THEN
                IF (NEW.epoch = OLD.epoch
                    AND NEW.owner_account_id
                        = OLD.owner_account_id
                    AND NEW.last_operation_actor_account_id
                        = OLD.owner_account_id
                    AND NEW.member_account_id
                        IS NOT DISTINCT FROM
                        OLD.member_account_id
                    AND NEW.delete_mode = OLD.delete_mode
                    AND NEW.cloud_quota_policy_lock
                        = OLD.cloud_quota_policy_lock
                    AND over_exact AND expired_exact
                    AND obligations_exact
                    AND NEW.phase_kind = OLD.phase_kind
                    AND delete_exact AND transfer_exact
                    AND OLD.phase_kind NOT IN (
                        'deleted', 'delete_pending_provider'
                    )
                    AND NEW.security_lock = false
                    AND (
                        (NEW.last_operation_outcome
                                = 'applied'
                            AND NEW.policy_version
                                = OLD.policy_version + 1
                            AND OLD.security_lock = true)
                        OR (NEW.last_operation_outcome
                                = 'no_change'
                            AND NEW.policy_version
                                = OLD.policy_version
                            AND OLD.security_lock = false)
                    )
                ) IS NOT TRUE THEN
                    PERFORM app.guard_fail();
                END IF;
            ELSIF NEW.last_operation_kind
                    = 'set_cloud_lock' THEN
                IF (NEW.epoch = OLD.epoch
                    AND NEW.owner_account_id
                        = OLD.owner_account_id
                    AND NEW.last_operation_actor_account_id
                        IS NULL
                    AND NEW.last_param_cloud_policy_state
                        = 'locked'
                    AND NEW.member_account_id
                        IS NOT DISTINCT FROM
                        OLD.member_account_id
                    AND NEW.delete_mode = OLD.delete_mode
                    AND NEW.security_lock = OLD.security_lock
                    AND over_exact AND expired_exact
                    AND obligations_exact
                    AND NEW.phase_kind = OLD.phase_kind
                    AND delete_exact AND transfer_exact
                    AND OLD.phase_kind NOT IN (
                        'deleted', 'delete_pending_provider'
                    )
                    AND NEW.cloud_quota_policy_lock = true
                    AND (
                        (NEW.last_operation_outcome
                                = 'applied'
                            AND NEW.policy_version
                                = OLD.policy_version + 1
                            AND OLD.cloud_quota_policy_lock
                                = false)
                        OR (NEW.last_operation_outcome
                                = 'no_change'
                            AND NEW.policy_version
                                = OLD.policy_version
                            AND OLD.cloud_quota_policy_lock
                                = true)
                    )
                ) IS NOT TRUE THEN
                    PERFORM app.guard_fail();
                END IF;
            ELSIF NEW.last_operation_kind
                    = 'clear_cloud_lock' THEN
                IF (NEW.epoch = OLD.epoch
                    AND NEW.owner_account_id
                        = OLD.owner_account_id
                    AND (NEW.last_operation_actor_account_id
                            IS NULL
                        OR NEW.last_operation_actor_account_id
                            = OLD.owner_account_id)
                    AND NEW.last_param_cloud_policy_state
                        = 'restored'
                    AND NEW.member_account_id
                        IS NOT DISTINCT FROM
                        OLD.member_account_id
                    AND NEW.delete_mode = OLD.delete_mode
                    AND NEW.security_lock = OLD.security_lock
                    AND over_exact AND expired_exact
                    AND obligations_exact
                    AND NEW.phase_kind = OLD.phase_kind
                    AND delete_exact AND transfer_exact
                    AND OLD.phase_kind NOT IN (
                        'deleted', 'delete_pending_provider'
                    )
                    AND NEW.cloud_quota_policy_lock = false
                    AND (
                        (NEW.last_operation_outcome
                                = 'applied'
                            AND NEW.policy_version
                                = OLD.policy_version + 1
                            AND OLD.cloud_quota_policy_lock
                                = true)
                        OR (NEW.last_operation_outcome
                                = 'no_change'
                            AND NEW.policy_version
                                = OLD.policy_version
                            AND OLD.cloud_quota_policy_lock
                                = false)
                    )
                ) IS NOT TRUE THEN
                    PERFORM app.guard_fail();
                END IF;
            ELSIF NEW.last_operation_kind
                    = 'member_joined' THEN
                IF (NEW.last_operation_outcome = 'applied'
                    AND NEW.policy_version
                        = OLD.policy_version + 1
                    AND NEW.epoch = OLD.epoch
                    AND NEW.owner_account_id
                        = OLD.owner_account_id
                    AND NEW.last_operation_actor_account_id
                        IS NULL
                    AND NEW.delete_mode = OLD.delete_mode
                    AND conditions_exact AND obligations_exact
                    AND NEW.phase_kind = OLD.phase_kind
                    AND delete_exact AND transfer_exact
                    AND OLD.phase_kind = 'open'
                    AND OLD.member_account_id IS NULL
                    AND OLD.pending_source_transfer_id IS NULL
                    AND OLD.expired_awaiting_extension = false
                    AND OLD.security_lock = false
                    AND OLD.cloud_quota_policy_lock = false
                    AND OLD.over_limit_since IS NULL
                    AND NEW.last_param_member_account_id
                        <> OLD.owner_account_id
                    AND NEW.member_account_id
                        IS NOT DISTINCT FROM
                        NEW.last_param_member_account_id
                ) IS NOT TRUE THEN
                    PERFORM app.guard_fail();
                END IF;
            ELSIF NEW.last_operation_kind
                    = 'member_departed' THEN
                IF (NEW.last_operation_outcome = 'applied'
                    AND NEW.policy_version
                        = OLD.policy_version + 1
                    AND NEW.epoch = OLD.epoch + 1
                    AND NEW.owner_account_id
                        = OLD.owner_account_id
                    AND NEW.last_operation_actor_account_id
                        IS NULL
                    AND NEW.delete_mode = OLD.delete_mode
                    AND conditions_exact AND obligations_exact
                    AND OLD.phase_kind <> 'deleted'
                    AND OLD.member_account_id IS NOT NULL
                    AND NEW.last_param_member_account_id
                        IS NOT DISTINCT FROM
                        OLD.member_account_id
                    AND NEW.member_account_id IS NULL
                    AND (
                        (OLD.phase_kind IN (
                                'transfer_waiting')
                            AND NEW.phase_kind = 'open'
                            AND num_nonnulls(
                                NEW.delete_cause,
                                NEW.delete_requester,
                                NEW.recovery_requested_at,
                                NEW.recovery_deadline,
                                NEW.recovery_member_present,
                                NEW.provider_progress_total_bytes,
                                NEW.provider_progress_deleted_bytes,
                                NEW.provider_definitive_failure,
                                NEW.deleted_at,
                                NEW.transfer_id,
                                NEW.transfer_to_member_account_id,
                                NEW.transfer_requested_at,
                                NEW.transfer_origin,
                                NEW.copy_started_at,
                                NEW.closure_deadline,
                                NEW.required_copy_total_bytes,
                                NEW.provider_failure_kind
                            ) = 0)
                        OR (OLD.phase_kind
                                = 'transfer_copying'
                            AND OLD.transfer_origin
                                = 'voluntary'
                            AND NEW.phase_kind = 'open'
                            AND num_nonnulls(
                                NEW.delete_cause,
                                NEW.delete_requester,
                                NEW.recovery_requested_at,
                                NEW.recovery_deadline,
                                NEW.recovery_member_present,
                                NEW.provider_progress_total_bytes,
                                NEW.provider_progress_deleted_bytes,
                                NEW.provider_definitive_failure,
                                NEW.deleted_at,
                                NEW.transfer_id,
                                NEW.transfer_to_member_account_id,
                                NEW.transfer_requested_at,
                                NEW.transfer_origin,
                                NEW.copy_started_at,
                                NEW.closure_deadline,
                                NEW.required_copy_total_bytes,
                                NEW.provider_failure_kind
                            ) = 0)
                        OR (OLD.phase_kind = 'recovery_hold'
                            AND NEW.phase_kind
                                = 'recovery_hold'
                            AND NEW.delete_cause
                                IS NOT DISTINCT FROM
                                OLD.delete_cause
                            AND NEW.delete_requester
                                IS NOT DISTINCT FROM
                                OLD.delete_requester
                            AND NEW.recovery_requested_at
                                IS NOT DISTINCT FROM
                                OLD.recovery_requested_at
                            AND NEW.recovery_deadline
                                IS NOT DISTINCT FROM
                                OLD.recovery_deadline
                            AND NEW.recovery_member_present
                                = false
                            AND num_nonnulls(
                                NEW.provider_progress_total_bytes,
                                NEW.provider_progress_deleted_bytes,
                                NEW.provider_definitive_failure,
                                NEW.deleted_at,
                                NEW.transfer_id,
                                NEW.transfer_to_member_account_id,
                                NEW.transfer_requested_at,
                                NEW.transfer_origin,
                                NEW.copy_started_at,
                                NEW.closure_deadline,
                                NEW.required_copy_total_bytes,
                                NEW.provider_failure_kind
                            ) = 0)
                        OR (OLD.phase_kind IN (
                                'open',
                                'delete_pending_provider',
                                'transfer_pending_closure')
                            AND NEW.phase_kind
                                = OLD.phase_kind
                            AND delete_exact
                            AND transfer_exact)
                        OR (OLD.phase_kind
                                = 'transfer_copying'
                            AND OLD.transfer_origin
                                = 'account_closure'
                            AND NEW.phase_kind
                                = 'transfer_copying'
                            AND delete_exact
                            AND transfer_exact)
                    )
                ) IS NOT TRUE THEN
                    PERFORM app.guard_fail();
                END IF;
            ELSIF NEW.last_operation_kind
                    = 'change_delete_mode' THEN
                IF (NEW.epoch = OLD.epoch
                    AND NEW.owner_account_id
                        = OLD.owner_account_id
                    AND NEW.last_operation_actor_account_id
                        = OLD.owner_account_id
                    AND NEW.member_account_id
                        IS NOT DISTINCT FROM
                        OLD.member_account_id
                    AND conditions_exact AND obligations_exact
                    AND NEW.phase_kind = OLD.phase_kind
                    AND delete_exact AND transfer_exact
                    AND OLD.phase_kind IN (
                        'open', 'transfer_waiting'
                    )
                    AND NEW.delete_mode
                        IS NOT DISTINCT FROM
                        NEW.last_param_delete_mode
                    AND (
                        (NEW.last_operation_outcome
                                = 'applied'
                            AND NEW.policy_version
                                = OLD.policy_version + 1
                            AND OLD.delete_mode
                                <> NEW.last_param_delete_mode)
                        OR (NEW.last_operation_outcome
                                = 'no_change'
                            AND NEW.policy_version
                                = OLD.policy_version
                            AND OLD.delete_mode
                                = NEW.last_param_delete_mode)
                    )
                ) IS NOT TRUE THEN
                    PERFORM app.guard_fail();
                END IF;
            ELSE
                PERFORM app.guard_fail();
            END IF;
        ELSIF last_operation_exact THEN
            -- System step with no operation identifier of its own:
            -- the last operation, owner, delete mode and epoch
            -- exact, the event instant never backwards inside the
            -- clock window, and exactly one closed system shape
            -- below. An observation advances only the event
            -- instant, strictly; an applied shape moves only the
            -- axes its mechanism owns.
            IF (NEW.last_event_at >= OLD.last_event_at
                AND NEW.last_event_at
                    <= clock_timestamp()
                        + interval '60 seconds'
                AND NEW.last_event_at
                    >= clock_timestamp()
                        - interval '300 seconds'
                AND NEW.epoch = OLD.epoch
                AND NEW.owner_account_id = OLD.owner_account_id
                AND NEW.delete_mode = OLD.delete_mode
            ) IS NOT TRUE THEN
                PERFORM app.guard_fail();
            END IF;
            IF (
                (
                    -- Observation: every state axis exact, the
                    -- event instant strictly later, the policy
                    -- version exact, and a mechanism that records
                    -- no change at this instant: observe time with
                    -- nothing due unrecorded, a repeated provider
                    -- report against recorded progress or a
                    -- completed deletion, or a repeated source
                    -- report against a noted failure or a
                    -- confirmed transfer.
                    state_exact
                    AND NEW.last_event_at > OLD.last_event_at
                    AND NEW.policy_version = OLD.policy_version
                    AND (
                        (
                            NOT (
                                (OLD.phase_kind
                                        = 'recovery_hold'
                                    AND OLD.recovery_deadline
                                        <= NEW.last_event_at)
                                OR (OLD.phase_kind
                                        = 'transfer_pending_closure'
                                    AND OLD.closure_deadline
                                        <= NEW.last_event_at)
                                OR (OLD.phase_kind
                                        = 'transfer_copying'
                                    AND OLD.transfer_origin
                                        = 'account_closure'
                                    AND OLD.closure_deadline
                                        <= NEW.last_event_at)
                            )
                            AND NOT (
                                OLD.over_limit_since
                                    IS NOT NULL
                                AND OLD.over_limit_resolve_by
                                    <= NEW.last_event_at
                                AND OLD.over_limit_overdue_noted
                                    = false
                            )
                        )
                        OR OLD.phase_kind = 'deleted'
                        OR (OLD.phase_kind
                                = 'delete_pending_provider'
                            AND OLD.provider_progress_total_bytes
                                IS NOT NULL)
                        OR (OLD.pending_source_transfer_id
                                IS NOT NULL
                            AND OLD.pending_source_failure_noted
                                = true)
                        OR (OLD.pending_source_transfer_id
                                IS NULL
                            AND OLD.last_source_deletion_confirmed_transfer_id
                                IS NOT NULL)
                    )
                )
                OR (
                    -- Observe time applied: a due phase, a due
                    -- over-limit note, or both together. The
                    -- policy version advances exactly when a
                    -- phase fell due.
                    NEW.member_account_id
                        IS NOT DISTINCT FROM
                        OLD.member_account_id
                    AND locks_exact AND expired_exact
                    AND pending_exact
                    AND (
                        (
                            -- Hold due, with or without the
                            -- over-limit note.
                            OLD.phase_kind = 'recovery_hold'
                            AND OLD.recovery_deadline
                                <= NEW.last_event_at
                            AND NEW.policy_version
                                = OLD.policy_version + 1
                            AND NEW.phase_kind
                                = 'delete_pending_provider'
                            AND NEW.delete_cause
                                IS NOT DISTINCT FROM
                                OLD.delete_cause
                            AND NEW.delete_requester
                                IS NOT DISTINCT FROM
                                OLD.delete_requester
                            AND num_nonnulls(
                                NEW.recovery_requested_at,
                                NEW.recovery_deadline,
                                NEW.recovery_member_present,
                                NEW.provider_progress_total_bytes,
                                NEW.provider_progress_deleted_bytes,
                                NEW.deleted_at,
                                NEW.transfer_id,
                                NEW.transfer_to_member_account_id,
                                NEW.transfer_requested_at,
                                NEW.transfer_origin,
                                NEW.copy_started_at,
                                NEW.closure_deadline,
                                NEW.required_copy_total_bytes,
                                NEW.provider_failure_kind
                            ) = 0
                            AND NEW.provider_definitive_failure
                                = false
                            AND retained_exact
                            AND (
                                (over_exact
                                    AND NOT (
                                        OLD.over_limit_since
                                            IS NOT NULL
                                        AND OLD.over_limit_resolve_by
                                            <= NEW.last_event_at
                                        AND OLD.over_limit_overdue_noted
                                            = false
                                    ))
                                OR (OLD.over_limit_since
                                        IS NOT NULL
                                    AND OLD.over_limit_resolve_by
                                        <= NEW.last_event_at
                                    AND OLD.over_limit_overdue_noted
                                        = false
                                    AND NEW.over_limit_since
                                        IS NOT DISTINCT FROM
                                        OLD.over_limit_since
                                    AND NEW.over_limit_resolve_by
                                        IS NOT DISTINCT FROM
                                        OLD.over_limit_resolve_by
                                    AND NEW.over_limit_overdue_noted
                                        = true)
                            )
                        )
                        OR (
                            -- Closure transfer due, waiting or
                            -- copying, with or without the
                            -- over-limit note. The retained copy
                            -- obligation becomes the retained
                            -- provider obligation at the later of
                            -- its recorded instant and the
                            -- request plus 2592000 seconds.
                            (OLD.phase_kind
                                    = 'transfer_pending_closure'
                                OR (OLD.phase_kind
                                        = 'transfer_copying'
                                    AND OLD.transfer_origin
                                        = 'account_closure'))
                            AND OLD.closure_deadline
                                <= NEW.last_event_at
                            AND NEW.policy_version
                                = OLD.policy_version + 1
                            AND NEW.phase_kind
                                = 'delete_pending_provider'
                            AND NEW.delete_cause
                                = 'transfer_timeout'
                            AND NEW.delete_requester = 'system'
                            AND num_nonnulls(
                                NEW.recovery_requested_at,
                                NEW.recovery_deadline,
                                NEW.recovery_member_present,
                                NEW.provider_progress_total_bytes,
                                NEW.provider_progress_deleted_bytes,
                                NEW.deleted_at,
                                NEW.transfer_id,
                                NEW.transfer_to_member_account_id,
                                NEW.transfer_requested_at,
                                NEW.transfer_origin,
                                NEW.copy_started_at,
                                NEW.closure_deadline,
                                NEW.required_copy_total_bytes,
                                NEW.provider_failure_kind,
                                NEW.retained_copy_transfer_id,
                                NEW.retained_copy_former_owner_account_id,
                                NEW.retained_copy_until,
                                NEW.retained_source_transfer_id,
                                NEW.retained_source_former_owner_account_id,
                                NEW.retained_source_until
                            ) = 0
                            AND NEW.provider_definitive_failure
                                = false
                            AND NEW.retained_provider_former_owner_account_id
                                IS NOT DISTINCT FROM
                                OLD.retained_copy_former_owner_account_id
                            AND NEW.retained_provider_until
                                = GREATEST(
                                    OLD.retained_copy_until,
                                    OLD.transfer_requested_at
                                        + interval
                                            '2592000 seconds'
                                )
                            AND (
                                (over_exact
                                    AND NOT (
                                        OLD.over_limit_since
                                            IS NOT NULL
                                        AND OLD.over_limit_resolve_by
                                            <= NEW.last_event_at
                                        AND OLD.over_limit_overdue_noted
                                            = false
                                    ))
                                OR (OLD.over_limit_since
                                        IS NOT NULL
                                    AND OLD.over_limit_resolve_by
                                        <= NEW.last_event_at
                                    AND OLD.over_limit_overdue_noted
                                        = false
                                    AND NEW.over_limit_since
                                        IS NOT DISTINCT FROM
                                        OLD.over_limit_since
                                    AND NEW.over_limit_resolve_by
                                        IS NOT DISTINCT FROM
                                        OLD.over_limit_resolve_by
                                    AND NEW.over_limit_overdue_noted
                                        = true)
                            )
                        )
                        OR (
                            -- Over-limit note only: no phase due.
                            NEW.policy_version
                                = OLD.policy_version
                            AND NEW.phase_kind = OLD.phase_kind
                            AND delete_exact AND transfer_exact
                            AND retained_exact
                            AND NOT (
                                (OLD.phase_kind
                                        = 'recovery_hold'
                                    AND OLD.recovery_deadline
                                        <= NEW.last_event_at)
                                OR (OLD.phase_kind
                                        = 'transfer_pending_closure'
                                    AND OLD.closure_deadline
                                        <= NEW.last_event_at)
                                OR (OLD.phase_kind
                                        = 'transfer_copying'
                                    AND OLD.transfer_origin
                                        = 'account_closure'
                                    AND OLD.closure_deadline
                                        <= NEW.last_event_at)
                            )
                            AND OLD.over_limit_since IS NOT NULL
                            AND OLD.over_limit_resolve_by
                                <= NEW.last_event_at
                            AND OLD.over_limit_overdue_noted
                                = false
                            AND NEW.over_limit_since
                                IS NOT DISTINCT FROM
                                OLD.over_limit_since
                            AND NEW.over_limit_resolve_by
                                IS NOT DISTINCT FROM
                                OLD.over_limit_resolve_by
                            AND NEW.over_limit_overdue_noted
                                = true
                        )
                    )
                )
                OR (
                    -- Provider progress or failure: pending stays
                    -- pending, the pair is present and monotone,
                    -- and the definitive flag clears only when the
                    -- deleted size really advances. A report that
                    -- changes nothing recorded is an observation,
                    -- never this applied shape.
                    NEW.policy_version = OLD.policy_version
                    AND NEW.member_account_id
                        IS NOT DISTINCT FROM
                        OLD.member_account_id
                    AND conditions_exact AND obligations_exact
                    AND transfer_exact
                    AND OLD.phase_kind
                        = 'delete_pending_provider'
                    AND NEW.phase_kind
                        = 'delete_pending_provider'
                    AND NEW.delete_cause IS NOT DISTINCT FROM
                        OLD.delete_cause
                    AND NEW.delete_requester
                        IS NOT DISTINCT FROM
                        OLD.delete_requester
                    AND num_nonnulls(
                        NEW.recovery_requested_at,
                        NEW.recovery_deadline,
                        NEW.recovery_member_present,
                        NEW.deleted_at
                    ) = 0
                    AND NEW.provider_progress_total_bytes
                        IS NOT NULL
                    AND NEW.provider_progress_deleted_bytes
                        IS NOT NULL
                    AND NEW.provider_progress_deleted_bytes
                        <= NEW.provider_progress_total_bytes
                    AND (OLD.provider_progress_total_bytes
                            IS NULL
                        OR (NEW.provider_progress_total_bytes
                                >= OLD.provider_progress_total_bytes
                            AND NEW.provider_progress_deleted_bytes
                                >= OLD.provider_progress_deleted_bytes))
                    AND (
                        (
                            NEW.provider_failure_kind IS NULL
                            AND NEW.provider_definitive_failure
                                = false
                            AND (OLD.provider_progress_total_bytes
                                    IS NULL
                                OR NEW.provider_progress_total_bytes
                                    <> OLD.provider_progress_total_bytes
                                OR NEW.provider_progress_deleted_bytes
                                    <> OLD.provider_progress_deleted_bytes)
                            AND NOT (
                                OLD.provider_definitive_failure
                                    = true
                                AND OLD.provider_progress_deleted_bytes
                                    IS NOT NULL
                                AND NEW.provider_progress_deleted_bytes
                                    <= OLD.provider_progress_deleted_bytes
                            )
                        )
                        OR (
                            NEW.provider_failure_kind
                                = 'temporary_failure'
                            AND NEW.provider_definitive_failure
                                = false
                            AND NOT (
                                OLD.provider_definitive_failure
                                    = true
                                AND OLD.provider_progress_deleted_bytes
                                    IS NOT NULL
                                AND NEW.provider_progress_deleted_bytes
                                    <= OLD.provider_progress_deleted_bytes
                            )
                            AND NOT (
                                OLD.provider_progress_total_bytes
                                    IS NOT NULL
                                AND NEW.provider_progress_total_bytes
                                    = OLD.provider_progress_total_bytes
                                AND NEW.provider_progress_deleted_bytes
                                    = OLD.provider_progress_deleted_bytes
                                AND OLD.provider_failure_kind
                                    IS NOT NULL
                            )
                        )
                        OR (
                            NEW.provider_failure_kind
                                = 'definitive_failure'
                            AND NEW.provider_definitive_failure
                                = true
                            AND NOT (
                                OLD.provider_progress_total_bytes
                                    IS NOT NULL
                                AND NEW.provider_progress_total_bytes
                                    = OLD.provider_progress_total_bytes
                                AND NEW.provider_progress_deleted_bytes
                                    = OLD.provider_progress_deleted_bytes
                                AND OLD.provider_definitive_failure
                                    = true
                            )
                        )
                    )
                )
                OR (
                    -- Provider completion: pending lands deleted
                    -- with the cause exact, the background
                    -- conditions and the retained provider
                    -- obligation cleared, and the pending source
                    -- and retained source obligations exact.
                    NEW.policy_version
                        = OLD.policy_version + 1
                    AND NEW.member_account_id
                        IS NOT DISTINCT FROM
                        OLD.member_account_id
                    AND pending_exact
                    AND retained_source_exact
                    AND OLD.phase_kind
                        = 'delete_pending_provider'
                    AND NEW.phase_kind = 'deleted'
                    AND NEW.delete_cause IS NOT DISTINCT FROM
                        OLD.delete_cause
                    AND NEW.deleted_at = NEW.last_event_at
                    AND NEW.security_lock = false
                    AND NEW.cloud_quota_policy_lock = false
                    AND NEW.expired_awaiting_extension = false
                    AND num_nonnulls(
                        NEW.delete_requester,
                        NEW.recovery_requested_at,
                        NEW.recovery_deadline,
                        NEW.recovery_member_present,
                        NEW.provider_progress_total_bytes,
                        NEW.provider_progress_deleted_bytes,
                        NEW.provider_definitive_failure,
                        NEW.transfer_id,
                        NEW.transfer_to_member_account_id,
                        NEW.transfer_requested_at,
                        NEW.transfer_origin,
                        NEW.copy_started_at,
                        NEW.closure_deadline,
                        NEW.required_copy_total_bytes,
                        NEW.over_limit_since,
                        NEW.over_limit_resolve_by,
                        NEW.over_limit_overdue_noted,
                        NEW.provider_failure_kind,
                        NEW.retained_copy_transfer_id,
                        NEW.retained_copy_former_owner_account_id,
                        NEW.retained_copy_until,
                        NEW.retained_provider_former_owner_account_id,
                        NEW.retained_provider_until
                    ) = 0
                )
                OR (
                    -- Source failure noted: only the noted flag
                    -- moves.
                    NEW.policy_version = OLD.policy_version
                    AND NEW.member_account_id
                        IS NOT DISTINCT FROM
                        OLD.member_account_id
                    AND conditions_exact AND retained_exact
                    AND NEW.phase_kind = OLD.phase_kind
                    AND delete_exact AND transfer_exact
                    AND OLD.pending_source_transfer_id
                        IS NOT NULL
                    AND OLD.pending_source_failure_noted
                        = false
                    AND NEW.pending_source_transfer_id
                        IS NOT DISTINCT FROM
                        OLD.pending_source_transfer_id
                    AND NEW.pending_source_former_owner_account_id
                        IS NOT DISTINCT FROM
                        OLD.pending_source_former_owner_account_id
                    AND NEW.pending_source_failure_noted
                        = true
                    AND NEW.last_source_deletion_confirmed_transfer_id
                        IS NOT DISTINCT FROM
                        OLD.last_source_deletion_confirmed_transfer_id
                )
                OR (
                    -- Source completion: the pending obligation
                    -- clears into the confirmed axis and the
                    -- retained source obligation clears with it.
                    NEW.policy_version = OLD.policy_version
                    AND NEW.member_account_id
                        IS NOT DISTINCT FROM
                        OLD.member_account_id
                    AND conditions_exact
                    AND retained_copy_exact
                    AND retained_provider_exact
                    AND NEW.phase_kind = OLD.phase_kind
                    AND delete_exact AND transfer_exact
                    AND OLD.pending_source_transfer_id
                        IS NOT NULL
                    AND num_nonnulls(
                        NEW.pending_source_transfer_id,
                        NEW.pending_source_former_owner_account_id,
                        NEW.pending_source_failure_noted,
                        NEW.retained_source_transfer_id,
                        NEW.retained_source_former_owner_account_id,
                        NEW.retained_source_until
                    ) = 0
                    AND NEW.last_source_deletion_confirmed_transfer_id
                        IS NOT DISTINCT FROM
                        OLD.pending_source_transfer_id
                )
            ) IS NOT TRUE THEN
                PERFORM app.guard_fail();
            END IF;
        ELSE
            PERFORM app.guard_fail();
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_space_lifecycles_guard
    BEFORE INSERT OR UPDATE OR DELETE
    ON app.space_lifecycles
    FOR EACH ROW
    EXECUTE FUNCTION app.guard_space_lifecycles();

-- The deferred commit validator runs at commit, after the whole
-- bundle, so the ledger entry may be written in bundle order
-- around this row. Per queued row snapshot that carries a last
-- operation it re-requires the space operation ledger entry of
-- that operation under the space, so an intermediate operation
-- dropped from the ledger cannot commit behind a later one; a
-- genesis row and a row advanced only by system observation or
-- fence synchronisation carry no last operation and demand none.
-- The entry family, kind, fingerprint, outcome and resulting
-- generation are not compared: slice 0001 closes none of those
-- text axes for this family, only their pattern, so no string
-- taxonomy is invented and permanent deduplication stays the
-- caller ledger protocol. The final spaces snapshot is not
-- compared either: the guard demanded the spaces owner, epoch
-- and policy version at write time, and a later bundle step in
-- the same transaction may move the fence again through its own
-- guarded write. The caller must never force this constraint
-- trigger immediate and then mutate the ledger entries or the
-- spaces row in the same transaction: each snapshot is judged
-- when the trigger runs, and a later mutation in that transaction
-- is re-judged only at the next lifecycle write. This validator
-- alone is not the whole of domain rehydrate: the CHECK matrices
-- mirror the committed state and the guard ensures the
-- transition history at write time, neither rescanned here. The
-- trigger sits on the lifecycle table only, so a space with no
-- lifecycle row is invisible here: the genesis row in the space
-- creation bundle is the caller's obligation, but a bundle that
-- wrote this row with a last operation and without its ledger
-- entry cannot commit.
CREATE FUNCTION app.validate_space_lifecycle()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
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
    RETURN NULL;
END;
$$;

CREATE CONSTRAINT TRIGGER trg_space_lifecycles_valid
    AFTER INSERT OR UPDATE ON app.space_lifecycles
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION app.validate_space_lifecycle();

COMMIT;
