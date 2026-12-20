-- DuetVault account closure schema, slice 0015.
-- DRAFT / NHAP: NOT APPLIED, NOT PARSER-VERIFIED.
-- Chua ap dung vao bat ky co so du lieu nao, chua duoc kiem chung
-- bang trinh phan tich cu phap cua PostgreSQL 17, va khong phai
-- bang chung cho bat ky cong kiem soat nao (khong tick gate, khong
-- phai bang chung G0/G1).
-- Target dialect: PostgreSQL 17, plain SQL only. Applies only
-- after slice 0001 (schema app, accounts, spaces,
-- account_operation_ledger_entries and app.guard_fail must
-- exist) and slice 0011 (account_cloud_connections must exist).
-- No ALTER: this slice only adds its three tables, three unique
-- partial indexes, guard and validator functions and their
-- triggers, and touches no row of an earlier slice.
-- No roles, no grants, no migration runner, no dependencies here:
-- those belong to a later slice with a real database.
-- Identifiers are application-generated uuid values supplied
-- explicitly by the caller; every value is supplied, none implied.
-- All instants are timestamptz at whole seconds. Closed value
-- sets are text plus CHECK constraints, and no Unknown value of
-- any domain enum has a literal. This slice stores one closure
-- head row per account, flattening the domain AccountClosure
-- record and its last operation fingerprint, one obligation row
-- per closure plan item and one connection row per plan
-- connection with its retained flag. The recorded instant of the
-- last operation is the head last event instant, its resulting
-- generation is the head generation, its base generation is the
-- head generation minus one, its recorded outcome is always the
-- applied outcome and its fingerprint closure identifier is the
-- head closure identifier, so none of those derived axes is a
-- column; the plan and the connection list of the confirm
-- fingerprint are the child rows themselves. It stores no
-- updated_at, no policy snapshot (the plan size ceiling is not
-- ratified and stays the caller's side) and never an address, a
-- credential, a provider message or any user-facing content: the
-- retained contact is one opaque identity identifier only.
-- State guards (end of file) enforce, in the database itself:
-- ACL-B1 genesis insert only (active, generation 1, created and
-- last event instants equal to the accounts row created instant
-- read under a share lock, inside the database clock window);
-- ACL-B2 CAS update exactly one generation step to the
-- 1000000000 ceiling with a fresh operation identifier distinct
-- from the recorded one (the expiry transition clears it), the
-- account and created instant immutable, the closed axes
-- immutable once closed, the event instant never moving
-- backwards inside the database clock window, in exactly one of
-- four closed transitions -- confirm closure from active to
-- closed at generation 2 with the closed instant at the event
-- instant and the deletion task pending or not required,
-- observe one obligation outcome and observe one connection
-- authorization revoked, both from a pending task at generation
-- 3 or later to a pending or finished task before the deletion
-- deadline with the target pre-state read under a share lock in
-- its exact source phase (so an observe whose target already
-- sits in the recorded result, with no child update, never
-- commits), and observe time from a pending task to a finished
-- task at or after the deletion deadline clearing every last
-- operation axis, and before any head update that follows a
-- recorded confirm, observe or revoked operation the child
-- trace of that previous operation read under share locks in
-- obligation then connection order (a confirm needs its backup
-- obligation present with every existing obligation still at
-- its initial status, an observe its target in the exact
-- result phase, a revoked operation its plan connection with
-- at least one revoked mark and no pending obligation left on
-- it, so consecutive head observes with no child write between
-- them cannot inflate the generation or overwrite the
-- fingerprint to mask a phantom intermediate operation; the
-- final operation trace is the validator's) -- with
-- reclosure, leaving the closed state
-- and the no-write exact-retry and no-change outcomes never
-- reaching an update; ACL-B3 child rows insertable only while
-- the head read under a share lock is closed at generation 2
-- with a confirm last operation inside the database clock
-- window (that condition does not prove the same transaction:
-- a separate transaction inside the window after the confirm
-- commits can still insert initial-status child rows and so
-- expand the plan, a residual the validator only bounds to an
-- internally exact set; see design note), each obligation at
-- its exact initial status, each connection retained exactly
-- when an initial pending obligation references it, obligation
-- updates moving only the status axes in the closed transition
-- the head last
-- operation names, connection updates releasing the retained
-- flag from true to false only, and DELETE blocked on all three
-- tables; ACL-B4 the write protocol and lock order the guards
-- rely on (ledger heads of the prior layers locked before the
-- layer 5 source aggregates, and within layer 5 every bundle
-- that touches the closure rows together with the email change
-- or space storage rows follows this slice order: the closure
-- head first, then its obligations in ascending space order
-- with the backup obligation last, then its connections in
-- ascending identifier order, then the email change row, the
-- cloud connection rows, the space row, and after the space
-- row the slice 0013 order of storage, membership,
-- configuration, invite, upload and item deletion rows, with
-- audit, outbox and operation-ledger entries only after layer
-- 5; see design note); ACL-B5 the deferred commit validator on
-- all three tables (exactly one backup obligation, referenced
-- connections
-- inside the connection set, every plan connection owned by the
-- account, the retained set exact against pending obligations,
-- the task, contact, finished and outcome axes exact against
-- the pending and failed sets, the domain minimum generation,
-- no pending obligation on a connection with a revoked mark,
-- transfer deletion states only at or after the transfer
-- deadline, last operation feasibility per kind, and an account
-- operation ledger entry present at commit for the last
-- operation of every queued head snapshot, genesis and expiry
-- excepted, with the entry fingerprint, family, kind and
-- outcome not compared); ACL-B6 slice conventions (uuid, clock
-- window at the genesis, update and child insert points,
-- generic guard errors, no defaults, no secret or content
-- columns, checked statically by inventory, hash and marker).
-- Plan inventory completeness, closure authority, the plan size
-- ceiling, every effect of a transition and the result message
-- are the caller's side; see design note.

BEGIN;

-- ---------------------------------------------------------------------
-- account_closures: one row per account, flattening the domain
-- AccountClosureRecord. The account identifier is the primary
-- key and a foreign key. The state matrix is two-way: active
-- carries no closure, contact, task or fingerprint axis at
-- generation 1 with the last event at the created instant;
-- closed carries the closure identifier, the closed instant and
-- the deletion deadline exactly 2592000 seconds (the CTO thirty
-- days) after it, with the task pending only while a contact
-- identity is retained and the last event is before the
-- deadline, finished only with a finished instant and an
-- outcome and no retained contact, and not required with none
-- of those axes. The operation matrix is two-way by kind:
-- confirm carries only the device, method and contact identity
-- axes at generation 2 with the event at the closed instant,
-- observe outcome carries only the obligation kind and exactly
-- one target axis (a space, or the backup flag true), observe
-- authorization revoked carries only the connection axis, and
-- no last operation is genesis or the expiry finish. The device
-- and contact identity axes are opaque uuid values with no
-- foreign key: no table in this schema owns them.
-- ---------------------------------------------------------------------
CREATE TABLE app.account_closures (
    account_id uuid NOT NULL,
    generation bigint NOT NULL,
    created_at timestamptz NOT NULL,
    last_event_at timestamptz NOT NULL,
    state_kind text NOT NULL,
    closure_id uuid,
    closed_at timestamptz,
    deletion_deadline timestamptz,
    contact_identity_id uuid,
    task_kind text NOT NULL,
    finished_at timestamptz,
    task_outcome text,
    last_operation_id uuid,
    last_operation_kind text,
    last_operation_device_id uuid,
    last_operation_method text,
    last_operation_contact_identity_id uuid,
    last_operation_obligation_kind text,
    last_operation_target_space_id uuid,
    last_operation_target_backup boolean,
    last_operation_connection_id uuid,
    CONSTRAINT pk_account_closures
        PRIMARY KEY (account_id),
    CONSTRAINT fk_account_closures_account
        FOREIGN KEY (account_id)
        REFERENCES app.accounts (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT ck_account_closures_ids_not_nil CHECK (
        account_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND closure_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND contact_identity_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND last_operation_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND last_operation_device_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND last_operation_contact_identity_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND last_operation_target_space_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND last_operation_connection_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
    ),
    CONSTRAINT ck_account_closures_generation CHECK (
        generation BETWEEN 1 AND 1000000000
    ),
    CONSTRAINT ck_account_closures_closed_sets CHECK (
        state_kind IN ('active', 'closed')
        AND task_kind IN ('not_required', 'pending', 'finished')
        AND (task_outcome IS NULL OR task_outcome IN (
            'all_obligations_completed',
            'some_objects_undeleted'
        ))
        AND (last_operation_kind IS NULL
            OR last_operation_kind IN (
                'confirm_closure', 'observe_outcome',
                'observe_authorization_revoked'
            ))
        AND (last_operation_method IS NULL
            OR last_operation_method IN (
                'vault_password', 'biometric_current_set'
            ))
        AND (last_operation_obligation_kind IS NULL
            OR last_operation_obligation_kind IN (
                'provider_deletion_confirmed',
                'transfer_committed',
                'source_deletion_confirmed',
                'transfer_timed_out'
            ))
    ),
    CONSTRAINT ck_account_closures_whole_seconds CHECK (
        EXTRACT(EPOCH FROM created_at)
            = FLOOR(EXTRACT(EPOCH FROM created_at))
        AND EXTRACT(EPOCH FROM last_event_at)
            = FLOOR(EXTRACT(EPOCH FROM last_event_at))
        AND (closed_at IS NULL
            OR EXTRACT(EPOCH FROM closed_at)
                = FLOOR(EXTRACT(EPOCH FROM closed_at)))
        AND (deletion_deadline IS NULL
            OR EXTRACT(EPOCH FROM deletion_deadline)
                = FLOOR(EXTRACT(EPOCH FROM deletion_deadline)))
        AND (finished_at IS NULL
            OR EXTRACT(EPOCH FROM finished_at)
                = FLOOR(EXTRACT(EPOCH FROM finished_at)))
    ),
    CONSTRAINT ck_account_closures_state_matrix CHECK ((
        (state_kind = 'active'
            AND generation = 1
            AND task_kind = 'not_required'
            AND num_nonnulls(
                closure_id, closed_at, deletion_deadline,
                contact_identity_id, finished_at, task_outcome
            ) = 0
            AND last_event_at = created_at)
        OR (state_kind = 'closed'
            AND generation >= 2
            AND num_nonnulls(
                closure_id, closed_at, deletion_deadline
            ) = 3
            AND closed_at >= created_at
            AND last_event_at >= closed_at
            AND EXTRACT(EPOCH FROM deletion_deadline)
                = EXTRACT(EPOCH FROM closed_at) + 2592000
            AND ((task_kind = 'pending'
                    AND contact_identity_id IS NOT NULL
                    AND num_nonnulls(finished_at, task_outcome) = 0
                    AND last_event_at < deletion_deadline)
                OR (task_kind = 'finished'
                    AND contact_identity_id IS NULL
                    AND num_nonnulls(finished_at, task_outcome) = 2
                    AND finished_at >= closed_at
                    AND finished_at <= last_event_at)
                OR (task_kind = 'not_required'
                    AND num_nonnulls(
                        contact_identity_id, finished_at,
                        task_outcome
                    ) = 0)))
    ) IS TRUE),
    CONSTRAINT ck_account_closures_operation_matrix CHECK ((
        (last_operation_id IS NULL
            AND num_nonnulls(
                last_operation_kind, last_operation_device_id,
                last_operation_method,
                last_operation_contact_identity_id,
                last_operation_obligation_kind,
                last_operation_target_space_id,
                last_operation_target_backup,
                last_operation_connection_id
            ) = 0
            AND (state_kind = 'active'
                OR (state_kind = 'closed'
                    AND task_kind = 'finished'
                    AND generation >= 3
                    AND finished_at = last_event_at
                    AND finished_at >= deletion_deadline
                    AND task_outcome
                        = 'some_objects_undeleted')))
        OR (last_operation_id IS NOT NULL
            AND last_operation_kind = 'confirm_closure'
            AND state_kind = 'closed'
            AND generation = 2
            AND last_event_at = closed_at
            AND task_kind IN ('pending', 'not_required')
            AND num_nonnulls(
                last_operation_device_id, last_operation_method,
                last_operation_contact_identity_id
            ) = 3
            AND num_nonnulls(
                last_operation_obligation_kind,
                last_operation_target_space_id,
                last_operation_target_backup,
                last_operation_connection_id
            ) = 0
            AND (task_kind = 'not_required'
                OR contact_identity_id
                    = last_operation_contact_identity_id))
        OR (last_operation_id IS NOT NULL
            AND last_operation_kind = 'observe_outcome'
            AND state_kind = 'closed'
            AND generation >= 3
            AND task_kind IN ('pending', 'finished')
            AND last_operation_obligation_kind IS NOT NULL
            AND ((last_operation_target_space_id IS NOT NULL
                    AND last_operation_target_backup IS NULL)
                OR (last_operation_target_space_id IS NULL
                    AND last_operation_target_backup IS TRUE))
            AND num_nonnulls(
                last_operation_device_id, last_operation_method,
                last_operation_contact_identity_id,
                last_operation_connection_id
            ) = 0
            AND (task_kind = 'pending'
                OR (finished_at = last_event_at
                    AND finished_at < deletion_deadline)))
        OR (last_operation_id IS NOT NULL
            AND last_operation_kind
                = 'observe_authorization_revoked'
            AND state_kind = 'closed'
            AND generation >= 3
            AND task_kind IN ('pending', 'finished')
            AND last_operation_connection_id IS NOT NULL
            AND num_nonnulls(
                last_operation_device_id, last_operation_method,
                last_operation_contact_identity_id,
                last_operation_obligation_kind,
                last_operation_target_space_id,
                last_operation_target_backup
            ) = 0
            AND (task_kind = 'pending'
                OR (finished_at = last_event_at
                    AND finished_at < deletion_deadline)))
    ) IS TRUE)
);

-- ---------------------------------------------------------------------
-- account_closure_obligations: one row per closure plan item.
-- The item matrix is two-way by kind: an owned space delete
-- carries its space and connection, an owned space transfer
-- also its transfer identifier, a joined space departure its
-- space and leave choice, and the backup item its disposition
-- with a connection only for the server deletion disposition.
-- The status matrix carries the exact domain compatibility: a
-- joined departure only ever completed departed, each backup
-- disposition its one completed kind or the pending deletion
-- family for the server disposition, an owned delete the
-- pending deletion family, and a transfer every pending phase
-- plus completed deleted or transferred; the completed kind is
-- present exactly on a completed status and the failed kind
-- exactly on a failed status. There is no order column and no
-- deadline column: the transfer deadline is the head closed
-- instant plus 604800 seconds, derived wherever it is judged.
-- The three unique partial indexes below hold one row per space
-- across both roles, exactly one backup row per account and one
-- row per transfer identifier.
-- ---------------------------------------------------------------------
CREATE TABLE app.account_closure_obligations (
    account_id uuid NOT NULL,
    item_kind text NOT NULL,
    space_id uuid,
    connection_id uuid,
    transfer_id uuid,
    leave_choice text,
    backup_disposition text,
    status_kind text NOT NULL,
    completed_kind text,
    failed_kind text,
    CONSTRAINT fk_account_closure_obligations_head
        FOREIGN KEY (account_id)
        REFERENCES app.account_closures (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_account_closure_obligations_space
        FOREIGN KEY (space_id)
        REFERENCES app.spaces (space_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_account_closure_obligations_connection
        FOREIGN KEY (connection_id)
        REFERENCES app.account_cloud_connections
            (cloud_connection_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT ck_account_closure_obligations_ids_not_nil CHECK (
        account_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND space_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND connection_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND transfer_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
    ),
    CONSTRAINT ck_account_closure_obligations_closed_sets CHECK (
        item_kind IN (
            'owned_space_delete', 'owned_space_transfer',
            'joined_space_departure', 'backup'
        )
        AND status_kind IN (
            'pending_transfer', 'pending_deletion',
            'pending_source_deletion', 'completed',
            'failed_undeleted'
        )
        AND (leave_choice IS NULL OR leave_choice IN (
            'keep_items', 'withdraw_own_items'
        ))
        AND (backup_disposition IS NULL
            OR backup_disposition IN (
                'no_backup', 'keep', 'delete_via_server',
                'delete_on_device_only'
            ))
        AND (completed_kind IS NULL OR completed_kind IN (
            'deleted', 'transferred', 'departed', 'kept',
            'self_delete_required', 'no_backup'
        ))
        AND (failed_kind IS NULL OR failed_kind IN (
            'authorization_revoked', 'deadline_expired'
        ))
    ),
    CONSTRAINT ck_account_closure_obligations_item_matrix
        CHECK ((
        (item_kind = 'owned_space_delete'
            AND num_nonnulls(space_id, connection_id) = 2
            AND num_nonnulls(
                transfer_id, leave_choice, backup_disposition
            ) = 0)
        OR (item_kind = 'owned_space_transfer'
            AND num_nonnulls(space_id, connection_id, transfer_id)
                = 3
            AND num_nonnulls(leave_choice, backup_disposition) = 0)
        OR (item_kind = 'joined_space_departure'
            AND num_nonnulls(space_id, leave_choice) = 2
            AND num_nonnulls(
                connection_id, transfer_id, backup_disposition
            ) = 0)
        OR (item_kind = 'backup'
            AND backup_disposition IS NOT NULL
            AND num_nonnulls(space_id, transfer_id, leave_choice)
                = 0
            AND ((backup_disposition = 'delete_via_server'
                    AND connection_id IS NOT NULL)
                OR (backup_disposition <> 'delete_via_server'
                    AND connection_id IS NULL)))
    ) IS TRUE),
    CONSTRAINT ck_account_closure_obligations_status_matrix
        CHECK ((
        (completed_kind IS NOT NULL)
            = (status_kind = 'completed')
        AND (failed_kind IS NOT NULL)
            = (status_kind = 'failed_undeleted')
        AND ((item_kind = 'joined_space_departure'
                AND status_kind = 'completed'
                AND completed_kind = 'departed')
            OR (item_kind = 'backup'
                AND ((backup_disposition = 'no_backup'
                        AND status_kind = 'completed'
                        AND completed_kind = 'no_backup')
                    OR (backup_disposition = 'keep'
                        AND status_kind = 'completed'
                        AND completed_kind = 'kept')
                    OR (backup_disposition
                            = 'delete_on_device_only'
                        AND status_kind = 'completed'
                        AND completed_kind
                            = 'self_delete_required')
                    OR (backup_disposition = 'delete_via_server'
                        AND (status_kind = 'pending_deletion'
                            OR (status_kind = 'completed'
                                AND completed_kind = 'deleted')
                            OR status_kind
                                = 'failed_undeleted'))))
            OR (item_kind = 'owned_space_delete'
                AND (status_kind = 'pending_deletion'
                    OR (status_kind = 'completed'
                        AND completed_kind = 'deleted')
                    OR status_kind = 'failed_undeleted'))
            OR (item_kind = 'owned_space_transfer'
                AND (status_kind IN (
                        'pending_transfer', 'pending_deletion',
                        'pending_source_deletion',
                        'failed_undeleted'
                    )
                    OR (status_kind = 'completed'
                        AND completed_kind IN (
                            'deleted', 'transferred'
                        )))))
    ) IS TRUE)
);

-- ---------------------------------------------------------------------
-- account_closure_connections: one row per plan connection, the
-- retained flag exact against the pending obligations on that
-- connection (judged at insert while the confirm head is inside
-- the clock window and by the deferred validator at every
-- commit). The connection is a
-- foreign key to slice 0011; that its owner is this account is
-- judged by the validator, not by the key alone.
-- ---------------------------------------------------------------------
CREATE TABLE app.account_closure_connections (
    account_id uuid NOT NULL,
    connection_id uuid NOT NULL,
    retained boolean NOT NULL,
    CONSTRAINT pk_account_closure_connections
        PRIMARY KEY (account_id, connection_id),
    CONSTRAINT fk_account_closure_connections_head
        FOREIGN KEY (account_id)
        REFERENCES app.account_closures (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_account_closure_connections_connection
        FOREIGN KEY (connection_id)
        REFERENCES app.account_cloud_connections
            (cloud_connection_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT ck_account_closure_connections_ids_not_nil CHECK (
        account_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND connection_id
            <> '00000000-0000-0000-0000-000000000000'::uuid
    )
);

-- One obligation per space across both roles.
CREATE UNIQUE INDEX uq_account_closure_obligations_space
    ON app.account_closure_obligations (account_id, space_id)
    WHERE space_id IS NOT NULL;

-- Exactly one backup obligation per account.
CREATE UNIQUE INDEX uq_account_closure_obligations_backup
    ON app.account_closure_obligations (account_id)
    WHERE item_kind = 'backup';

-- One obligation per transfer identifier.
CREATE UNIQUE INDEX uq_account_closure_obligations_transfer
    ON app.account_closure_obligations (account_id, transfer_id)
    WHERE transfer_id IS NOT NULL;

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
-- the genesis insert, at every head update and at the child
-- inserts (against the head event instant), each no more than
-- 60 seconds ahead of, or 300 seconds behind, the database
-- clock, so a caller cannot future-date or backdate a genesis
-- or a transition, and a plan row can only be inserted while
-- the confirm head event is still inside that window -- which
-- bounds, but does not eliminate, a separate transaction
-- expanding the plan after the confirm commits (residual, see
-- design note); the database clock is the time truth. A
-- transaction that waits longer than that window must fail and
-- retry with a fresh instant; the no-write exact-retry and
-- no-change outcomes never write, so they are unaffected.
-- Write protocol inside one bundle transaction: the ledger
-- heads of the prior layers that the bundle touches are locked
-- and written in layer order before the layer 5 source
-- aggregates; within layer 5 every bundle that touches the
-- closure rows together with the email change or space storage
-- rows follows this slice order: the closure head row first,
-- then its obligation rows in ascending space order with the
-- backup obligation last, then its connection rows in
-- ascending identifier order, then the email change row, the
-- cloud connection rows, the space row, and after the space
-- row the slice 0013 order of storage, membership,
-- configuration, invite, upload and item deletion rows; audit
-- entries, outbox entries and operation-ledger entries are
-- written only after that, never locking a ledger head for the
-- first time at that step. The child guards read the head row
-- under a share lock, so the head write of the bundle must
-- precede every child write it carries, and the head guard
-- reads the previous operation child trace, then the observe
-- target, under share locks after the head row lock the update
-- itself holds, obligations in that same ascending space order
-- with the backup last before any connection row, so the child
-- update that follows upgrades a share lock this transaction
-- already holds. Several transitions in
-- one transaction repeat the CAS step in effect order, each
-- with its child writes directly after its head write, so the
-- next head step reads the child state the previous step
-- wrote. No
-- upsert anywhere, and a unique conflict is a distinct
-- PostgreSQL error, not the generic guard error: the caller
-- rolls back, maps it to a generic outward code with constraint
-- detail redacted, and reclassifies in a fresh transaction.
-- ---------------------------------------------------------------------
CREATE FUNCTION app.guard_account_closures()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    account_created_at timestamptz;
    target_item_kind text;
    target_status_kind text;
    revoked_pending_total bigint;
    plan_connection_id uuid;
    pre_state_ok boolean;
    trace_item_kind text;
    trace_status_kind text;
    trace_completed_kind text;
    trace_backup_total bigint;
    trace_noninitial_total bigint;
    trace_mark_total bigint;
    trace_pending_total bigint;
    trace_connection_id uuid;
    trace_ok boolean;
BEGIN
    IF TG_OP = 'DELETE' THEN
        PERFORM app.guard_fail();
    ELSIF TG_OP = 'INSERT' THEN
        -- Genesis row only: active at generation 1 with every
        -- closure, task and fingerprint axis null, the created
        -- and event instants equal to each other and to the
        -- accounts row created instant read under a share lock,
        -- inside the database clock window, so a late genesis
        -- cannot be backdated or freshly dated into existence
        -- and the account genesis bundle is the one transaction
        -- that can write this row; a later backfill slice must
        -- replace this guard explicitly, never bypass it ad
        -- hoc. This guard alone does not prove the account
        -- creation authority or the rest of the bundle: those
        -- are the caller's transaction, and genesis demands no
        -- operation ledger entry.
        SELECT created_at INTO account_created_at
        FROM app.accounts
        WHERE account_id = NEW.account_id
        FOR SHARE;
        IF NEW.state_kind <> 'active'
            OR NEW.generation <> 1
            OR NEW.task_kind <> 'not_required'
            OR num_nonnulls(
                NEW.closure_id, NEW.closed_at,
                NEW.deletion_deadline, NEW.contact_identity_id,
                NEW.finished_at, NEW.task_outcome,
                NEW.last_operation_id, NEW.last_operation_kind,
                NEW.last_operation_device_id,
                NEW.last_operation_method,
                NEW.last_operation_contact_identity_id,
                NEW.last_operation_obligation_kind,
                NEW.last_operation_target_space_id,
                NEW.last_operation_target_backup,
                NEW.last_operation_connection_id
            ) <> 0
            OR NEW.created_at <> NEW.last_event_at
            OR NEW.created_at
                > clock_timestamp() + interval '60 seconds'
            OR NEW.created_at
                < clock_timestamp() - interval '300 seconds'
            OR account_created_at IS NULL
            OR NEW.created_at <> account_created_at
        THEN
            PERFORM app.guard_fail();
        END IF;
    ELSE
        -- CAS step common to every transition: the generation
        -- advances exactly one step, the account and created
        -- instant are immutable, the closure axes are immutable
        -- once closed, and the event instant never moves
        -- backwards and stays inside the database clock window;
        -- keeping the same instant as the previous event is
        -- allowed on every transition, as in the domain
        -- monotonic clock. The CHECK matrices pin the
        -- fingerprint exact against the produced state; the
        -- previous operation trace check below and each branch
        -- pin the produced row against the previous row and its
        -- child rows, so no transition can rewrite the phase it
        -- claims to continue and a no-write exact retry or
        -- no-change outcome never reaches this update.
        IF NEW.generation <> OLD.generation + 1
            OR NEW.account_id IS DISTINCT FROM OLD.account_id
            OR NEW.created_at IS DISTINCT FROM OLD.created_at
            OR NEW.last_event_at < OLD.last_event_at
            OR NEW.last_event_at
                > clock_timestamp() + interval '60 seconds'
            OR NEW.last_event_at
                < clock_timestamp() - interval '300 seconds'
            OR (OLD.state_kind = 'closed'
                AND (NEW.closure_id IS DISTINCT FROM OLD.closure_id
                    OR NEW.closed_at
                        IS DISTINCT FROM OLD.closed_at
                    OR NEW.deletion_deadline
                        IS DISTINCT FROM OLD.deletion_deadline))
        THEN
            PERFORM app.guard_fail();
        END IF;
        -- Previous operation trace: before this head update
        -- overwrites the recorded fingerprint, the child trace
        -- of the previous operation must already exist, read
        -- under share locks taken on every obligation row in
        -- obligation order (ascending space, backup last) and
        -- then every connection row in identifier order, so
        -- this check and the target pre-state read below lock
        -- in the one bundle order. The
        -- validator judges only the final operation of a
        -- transaction, so without this check two head observes
        -- in a row with no child write between them and one
        -- child mutation at the end would commit, inflating
        -- the generation and masking the phantom intermediate
        -- operation behind the overwritten fingerprint. A
        -- confirm trace needs the backup obligation present
        -- and every existing obligation at its exact initial
        -- status, so an observe or expiry step cannot run
        -- before the plan rows are inserted (how complete the
        -- inserted plan is stays the caller's inventory
        -- obligation); an observe outcome trace is its target
        -- in the exact result phase; a revoked trace is its
        -- connection in the plan set with at least one revoked
        -- mark and no pending obligation left on it, so a
        -- partial or empty revoked child write cannot be
        -- masked by the next head step either. Several
        -- transitions in one transaction stay valid under the
        -- write protocol: each head step follows the child
        -- writes of the previous step, so it reads the trace
        -- that step produced. Genesis carries no previous
        -- operation and skips this check; the expiry finish
        -- clears the operation axes and has no next transition.
        IF OLD.last_operation_kind IS NOT NULL THEN
            PERFORM 1
            FROM app.account_closure_obligations
            WHERE account_id = OLD.account_id
            ORDER BY (item_kind = 'backup'), space_id
            FOR SHARE;
            PERFORM 1
            FROM app.account_closure_connections
            WHERE account_id = OLD.account_id
            ORDER BY connection_id
            FOR SHARE;
            IF OLD.last_operation_kind = 'confirm_closure' THEN
                SELECT count(*) FILTER (
                        WHERE item_kind = 'backup'
                    ),
                    count(*) FILTER (
                        WHERE NOT ((
                            (item_kind = 'owned_space_delete'
                                AND status_kind
                                    = 'pending_deletion')
                            OR (item_kind
                                    = 'owned_space_transfer'
                                AND status_kind
                                    = 'pending_transfer')
                            OR (item_kind
                                    = 'joined_space_departure'
                                AND status_kind = 'completed'
                                AND completed_kind = 'departed')
                            OR (item_kind = 'backup'
                                AND ((backup_disposition
                                            = 'no_backup'
                                        AND status_kind
                                            = 'completed'
                                        AND completed_kind
                                            = 'no_backup')
                                    OR (backup_disposition
                                            = 'keep'
                                        AND status_kind
                                            = 'completed'
                                        AND completed_kind
                                            = 'kept')
                                    OR (backup_disposition
                                            = 'delete_via_server'
                                        AND status_kind
                                            = 'pending_deletion')
                                    OR (backup_disposition
                                            = 'delete_on_device_only'
                                        AND status_kind
                                            = 'completed'
                                        AND completed_kind
                                            = 'self_delete_required')))
                        ) IS TRUE)
                    )
                    INTO trace_backup_total,
                        trace_noninitial_total
                FROM app.account_closure_obligations
                WHERE account_id = OLD.account_id;
                trace_ok := trace_backup_total >= 1
                    AND trace_noninitial_total = 0;
            ELSIF OLD.last_operation_kind = 'observe_outcome'
            THEN
                SELECT item_kind, status_kind, completed_kind
                    INTO trace_item_kind, trace_status_kind,
                        trace_completed_kind
                FROM app.account_closure_obligations
                WHERE account_id = OLD.account_id
                    AND ((OLD.last_operation_target_space_id
                                IS NOT NULL
                            AND space_id
                                = OLD.last_operation_target_space_id
                            AND item_kind IN (
                                'owned_space_delete',
                                'owned_space_transfer'
                            ))
                        OR (OLD.last_operation_target_backup
                                IS TRUE
                            AND item_kind = 'backup'))
                FOR SHARE;
                trace_ok := ((
                    (OLD.last_operation_obligation_kind
                            = 'provider_deletion_confirmed'
                        AND trace_status_kind = 'completed'
                        AND trace_completed_kind = 'deleted')
                    OR (OLD.last_operation_obligation_kind
                            = 'transfer_committed'
                        AND trace_item_kind
                            = 'owned_space_transfer'
                        AND trace_status_kind
                            = 'pending_source_deletion')
                    OR (OLD.last_operation_obligation_kind
                            = 'source_deletion_confirmed'
                        AND trace_item_kind
                            = 'owned_space_transfer'
                        AND trace_status_kind = 'completed'
                        AND trace_completed_kind
                            = 'transferred')
                    OR (OLD.last_operation_obligation_kind
                            = 'transfer_timed_out'
                        AND trace_item_kind
                            = 'owned_space_transfer'
                        AND trace_status_kind
                            = 'pending_deletion')
                ) IS TRUE);
            ELSIF OLD.last_operation_kind
                    = 'observe_authorization_revoked'
            THEN
                SELECT count(*) FILTER (
                        WHERE failed_kind
                            = 'authorization_revoked'
                    ),
                    count(*) FILTER (
                        WHERE status_kind IN (
                            'pending_transfer',
                            'pending_deletion',
                            'pending_source_deletion'
                        )
                    )
                    INTO trace_mark_total, trace_pending_total
                FROM app.account_closure_obligations
                WHERE account_id = OLD.account_id
                    AND connection_id
                        = OLD.last_operation_connection_id;
                SELECT connection_id INTO trace_connection_id
                FROM app.account_closure_connections
                WHERE account_id = OLD.account_id
                    AND connection_id
                        = OLD.last_operation_connection_id
                FOR SHARE;
                trace_ok := trace_connection_id IS NOT NULL
                    AND trace_mark_total >= 1
                    AND trace_pending_total = 0;
            ELSE
                trace_ok := FALSE;
            END IF;
            IF NOT trace_ok THEN
                PERFORM app.guard_fail();
            END IF;
        END IF;
        IF NEW.last_operation_kind = 'confirm_closure' THEN
            -- Confirm closure: active at generation 1 to closed
            -- at generation 2, the closed instant at the event
            -- instant, the task pending or not required, a
            -- fresh operation identifier. Reclosure from the
            -- closed state has no branch and fails here.
            IF OLD.state_kind <> 'active'
                OR OLD.generation <> 1
                OR NEW.state_kind <> 'closed'
                OR NEW.generation <> 2
                OR NEW.closed_at IS DISTINCT FROM NEW.last_event_at
                OR NEW.task_kind
                    NOT IN ('pending', 'not_required')
                OR NEW.last_operation_id IS NULL
                OR NEW.last_operation_id
                    IS NOT DISTINCT FROM OLD.last_operation_id
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSIF NEW.last_operation_kind IN (
            'observe_outcome', 'observe_authorization_revoked'
        ) THEN
            -- Observe one outcome or one revoked connection:
            -- from a pending task only, before the deletion
            -- deadline, to a pending task keeping the retained
            -- contact or a finished task ending exactly at the
            -- event instant with the contact cleared, a fresh
            -- operation identifier. A transfer commit is
            -- recorded only before the transfer deadline and a
            -- transfer timeout only at or after it. The target
            -- pre-state is then read under a share lock, after
            -- the head row lock this update holds and in the
            -- obligation order (ascending space, backup last),
            -- and must sit in the exact source phase of the
            -- recorded kind, so a phantom observe whose target
            -- already sits in the recorded result -- the domain
            -- no-change outcome, which never writes -- cannot
            -- commit behind a fresh operation identifier with
            -- no child update. The backup target is the backup
            -- obligation; a revoked connection must be in the
            -- plan connection set with at least one pending
            -- obligation on it, those pending rows share-locked
            -- in obligation order before the connection row.
            -- Several transitions in one transaction stay valid
            -- under the write protocol: each head step follows
            -- the child writes of the previous step, so it
            -- reads the state that step produced.
            IF OLD.state_kind <> 'closed'
                OR OLD.task_kind <> 'pending'
                OR NEW.state_kind <> 'closed'
                OR NEW.task_kind NOT IN ('pending', 'finished')
                OR NEW.last_event_at >= OLD.deletion_deadline
                OR NEW.last_operation_id IS NULL
                OR NEW.last_operation_id
                    IS NOT DISTINCT FROM OLD.last_operation_id
                OR (NEW.task_kind = 'pending'
                    AND NEW.contact_identity_id
                        IS DISTINCT FROM OLD.contact_identity_id)
                OR (NEW.task_kind = 'finished'
                    AND (NEW.finished_at
                            IS DISTINCT FROM NEW.last_event_at
                        OR NEW.contact_identity_id IS NOT NULL))
                OR (NEW.last_operation_obligation_kind
                        = 'transfer_committed'
                    AND EXTRACT(EPOCH FROM NEW.last_event_at)
                        >= EXTRACT(EPOCH FROM OLD.closed_at)
                            + 604800)
                OR (NEW.last_operation_obligation_kind
                        = 'transfer_timed_out'
                    AND EXTRACT(EPOCH FROM NEW.last_event_at)
                        < EXTRACT(EPOCH FROM OLD.closed_at)
                            + 604800)
            THEN
                PERFORM app.guard_fail();
            END IF;
            IF NEW.last_operation_kind = 'observe_outcome' THEN
                SELECT item_kind, status_kind
                    INTO target_item_kind, target_status_kind
                FROM app.account_closure_obligations
                WHERE account_id = NEW.account_id
                    AND ((NEW.last_operation_target_space_id
                                IS NOT NULL
                            AND space_id
                                = NEW.last_operation_target_space_id
                            AND item_kind IN (
                                'owned_space_delete',
                                'owned_space_transfer'
                            ))
                        OR (NEW.last_operation_target_backup
                                IS TRUE
                            AND item_kind = 'backup'))
                FOR SHARE;
                pre_state_ok := ((
                    (NEW.last_operation_obligation_kind
                            = 'provider_deletion_confirmed'
                        AND target_status_kind
                            = 'pending_deletion')
                    OR (NEW.last_operation_obligation_kind
                            = 'transfer_committed'
                        AND target_item_kind
                            = 'owned_space_transfer'
                        AND target_status_kind
                            = 'pending_transfer'
                        AND EXTRACT(EPOCH FROM NEW.last_event_at)
                            < EXTRACT(EPOCH FROM OLD.closed_at)
                                + 604800)
                    OR (NEW.last_operation_obligation_kind
                            = 'source_deletion_confirmed'
                        AND target_item_kind
                            = 'owned_space_transfer'
                        AND target_status_kind
                            = 'pending_source_deletion')
                    OR (NEW.last_operation_obligation_kind
                            = 'transfer_timed_out'
                        AND target_item_kind
                            = 'owned_space_transfer'
                        AND target_status_kind
                            = 'pending_transfer'
                        AND EXTRACT(EPOCH FROM NEW.last_event_at)
                            >= EXTRACT(EPOCH FROM OLD.closed_at)
                                + 604800)
                ) IS TRUE);
            ELSE
                PERFORM 1
                FROM app.account_closure_obligations
                WHERE account_id = NEW.account_id
                    AND connection_id
                        = NEW.last_operation_connection_id
                    AND status_kind IN (
                        'pending_transfer', 'pending_deletion',
                        'pending_source_deletion'
                    )
                ORDER BY (item_kind = 'backup'), space_id
                FOR SHARE;
                SELECT count(*) INTO revoked_pending_total
                FROM app.account_closure_obligations
                WHERE account_id = NEW.account_id
                    AND connection_id
                        = NEW.last_operation_connection_id
                    AND status_kind IN (
                        'pending_transfer', 'pending_deletion',
                        'pending_source_deletion'
                    );
                SELECT connection_id INTO plan_connection_id
                FROM app.account_closure_connections
                WHERE account_id = NEW.account_id
                    AND connection_id
                        = NEW.last_operation_connection_id
                FOR SHARE;
                pre_state_ok := revoked_pending_total >= 1
                    AND plan_connection_id IS NOT NULL;
            END IF;
            IF NOT pre_state_ok THEN
                PERFORM app.guard_fail();
            END IF;
        ELSIF NEW.last_operation_id IS NULL
            AND NEW.last_operation_kind IS NULL
        THEN
            -- Observe time at expiry: from a pending task only,
            -- at or after the deletion deadline, to a finished
            -- task ending exactly at the event instant with the
            -- some-undeleted outcome, the contact cleared and
            -- every last operation axis cleared with it. An
            -- early observe time is a no-change outcome and
            -- never reaches this update.
            IF OLD.state_kind <> 'closed'
                OR OLD.task_kind <> 'pending'
                OR NEW.state_kind <> 'closed'
                OR NEW.task_kind <> 'finished'
                OR NEW.finished_at
                    IS DISTINCT FROM NEW.last_event_at
                OR NEW.last_event_at < OLD.deletion_deadline
                OR NEW.task_outcome
                    IS DISTINCT FROM 'some_objects_undeleted'
                OR NEW.contact_identity_id IS NOT NULL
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

CREATE TRIGGER trg_account_closures_guard
    BEFORE INSERT OR UPDATE OR DELETE
    ON app.account_closures
    FOR EACH ROW
    EXECUTE FUNCTION app.guard_account_closures();

-- Obligation rows insert only while the head is the generation
-- 2 confirm row inside the clock window, at their exact
-- initial status; that condition cannot distinguish the
-- confirm bundle itself from a separate transaction inside the
-- window after the confirm commits, which can therefore expand
-- the plan (residual, see design note). Afterwards rows move
-- only their status axes in the closed transition the head
-- last operation names: the recorded outcome on its exact
-- target, every pending obligation of a revoked connection to
-- failed, and
-- every pending obligation to deadline-expired at the expiry
-- finish. The plan axes never move and no row is deleted.
CREATE FUNCTION app.guard_account_closure_obligations()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    head_state text;
    head_generation bigint;
    head_task text;
    head_kind text;
    head_obligation_kind text;
    head_target_space uuid;
    head_target_backup boolean;
    head_connection uuid;
    head_closed_at timestamptz;
    head_deadline timestamptz;
    head_finished_at timestamptz;
    head_last_event_at timestamptz;
BEGIN
    IF TG_OP = 'DELETE' THEN
        PERFORM app.guard_fail();
    ELSIF TG_OP = 'INSERT' THEN
        SELECT state_kind, generation, last_operation_kind,
                last_event_at
            INTO head_state, head_generation, head_kind,
                head_last_event_at
        FROM app.account_closures
        WHERE account_id = NEW.account_id
        FOR SHARE;
        IF head_state IS DISTINCT FROM 'closed'
            OR head_generation IS DISTINCT FROM 2
            OR head_kind IS DISTINCT FROM 'confirm_closure'
            OR head_last_event_at IS NULL
            OR head_last_event_at
                > clock_timestamp() + interval '60 seconds'
            OR head_last_event_at
                < clock_timestamp() - interval '300 seconds'
            OR NOT ((
                (NEW.item_kind = 'owned_space_delete'
                    AND NEW.status_kind = 'pending_deletion')
                OR (NEW.item_kind = 'owned_space_transfer'
                    AND NEW.status_kind = 'pending_transfer')
                OR (NEW.item_kind = 'joined_space_departure'
                    AND NEW.status_kind = 'completed'
                    AND NEW.completed_kind = 'departed')
                OR (NEW.item_kind = 'backup'
                    AND ((NEW.backup_disposition = 'no_backup'
                            AND NEW.status_kind = 'completed'
                            AND NEW.completed_kind = 'no_backup')
                        OR (NEW.backup_disposition = 'keep'
                            AND NEW.status_kind = 'completed'
                            AND NEW.completed_kind = 'kept')
                        OR (NEW.backup_disposition
                                = 'delete_via_server'
                            AND NEW.status_kind
                                = 'pending_deletion')
                        OR (NEW.backup_disposition
                                = 'delete_on_device_only'
                            AND NEW.status_kind = 'completed'
                            AND NEW.completed_kind
                                = 'self_delete_required')))
            ) IS TRUE)
        THEN
            PERFORM app.guard_fail();
        END IF;
    ELSE
        SELECT state_kind, generation, task_kind,
                last_operation_kind,
                last_operation_obligation_kind,
                last_operation_target_space_id,
                last_operation_target_backup,
                last_operation_connection_id, closed_at,
                deletion_deadline, finished_at, last_event_at
            INTO head_state, head_generation, head_task,
                head_kind, head_obligation_kind,
                head_target_space, head_target_backup,
                head_connection, head_closed_at, head_deadline,
                head_finished_at, head_last_event_at
        FROM app.account_closures
        WHERE account_id = NEW.account_id
        FOR SHARE;
        IF NEW.account_id IS DISTINCT FROM OLD.account_id
            OR NEW.item_kind IS DISTINCT FROM OLD.item_kind
            OR NEW.space_id IS DISTINCT FROM OLD.space_id
            OR NEW.connection_id IS DISTINCT FROM OLD.connection_id
            OR NEW.transfer_id IS DISTINCT FROM OLD.transfer_id
            OR NEW.leave_choice IS DISTINCT FROM OLD.leave_choice
            OR NEW.backup_disposition
                IS DISTINCT FROM OLD.backup_disposition
            OR (NEW.status_kind, NEW.completed_kind,
                    NEW.failed_kind)
                IS NOT DISTINCT FROM (OLD.status_kind,
                    OLD.completed_kind, OLD.failed_kind)
            OR head_state IS DISTINCT FROM 'closed'
            OR head_generation IS NULL
            OR head_generation < 3
            OR NOT ((
                (head_kind = 'observe_outcome'
                    AND ((head_target_space IS NOT NULL
                            AND OLD.space_id = head_target_space
                            AND OLD.item_kind IN (
                                'owned_space_delete',
                                'owned_space_transfer'
                            ))
                        OR (head_target_backup IS TRUE
                            AND OLD.item_kind = 'backup'))
                    AND ((head_obligation_kind
                                = 'provider_deletion_confirmed'
                            AND OLD.status_kind
                                = 'pending_deletion'
                            AND NEW.status_kind = 'completed'
                            AND NEW.completed_kind = 'deleted')
                        OR (head_obligation_kind
                                = 'transfer_committed'
                            AND OLD.item_kind
                                = 'owned_space_transfer'
                            AND OLD.status_kind
                                = 'pending_transfer'
                            AND NEW.status_kind
                                = 'pending_source_deletion'
                            AND EXTRACT(EPOCH FROM
                                    head_last_event_at)
                                < EXTRACT(EPOCH FROM
                                    head_closed_at) + 604800)
                        OR (head_obligation_kind
                                = 'source_deletion_confirmed'
                            AND OLD.item_kind
                                = 'owned_space_transfer'
                            AND OLD.status_kind
                                = 'pending_source_deletion'
                            AND NEW.status_kind = 'completed'
                            AND NEW.completed_kind
                                = 'transferred')
                        OR (head_obligation_kind
                                = 'transfer_timed_out'
                            AND OLD.item_kind
                                = 'owned_space_transfer'
                            AND OLD.status_kind
                                = 'pending_transfer'
                            AND NEW.status_kind
                                = 'pending_deletion'
                            AND EXTRACT(EPOCH FROM
                                    head_last_event_at)
                                >= EXTRACT(EPOCH FROM
                                    head_closed_at) + 604800)))
                OR (head_kind = 'observe_authorization_revoked'
                    AND OLD.connection_id IS NOT NULL
                    AND OLD.connection_id = head_connection
                    AND OLD.status_kind IN (
                        'pending_transfer', 'pending_deletion',
                        'pending_source_deletion'
                    )
                    AND NEW.status_kind = 'failed_undeleted'
                    AND NEW.failed_kind
                        = 'authorization_revoked')
                OR (head_kind IS NULL
                    AND head_task = 'finished'
                    AND head_finished_at >= head_deadline
                    AND OLD.status_kind IN (
                        'pending_transfer', 'pending_deletion',
                        'pending_source_deletion'
                    )
                    AND NEW.status_kind = 'failed_undeleted'
                    AND NEW.failed_kind = 'deadline_expired')
            ) IS TRUE)
        THEN
            PERFORM app.guard_fail();
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_account_closure_obligations_guard
    BEFORE INSERT OR UPDATE OR DELETE
    ON app.account_closure_obligations
    FOR EACH ROW
    EXECUTE FUNCTION app.guard_account_closure_obligations();

-- Connection rows insert only while the head is the generation
-- 2 confirm row inside the clock window, after the obligation
-- rows, retained exactly when an initial pending obligation
-- references the connection; as with obligations, a separate
-- transaction inside the window is not distinguished from the
-- confirm bundle (residual, see design note). Afterwards the
-- retained flag only ever releases from true to false and no
-- row is deleted.
CREATE FUNCTION app.guard_account_closure_connections()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    head_state text;
    head_generation bigint;
    head_kind text;
    head_last_event_at timestamptz;
BEGIN
    IF TG_OP = 'DELETE' THEN
        PERFORM app.guard_fail();
    ELSIF TG_OP = 'INSERT' THEN
        SELECT state_kind, generation, last_operation_kind,
                last_event_at
            INTO head_state, head_generation, head_kind,
                head_last_event_at
        FROM app.account_closures
        WHERE account_id = NEW.account_id
        FOR SHARE;
        IF head_state IS DISTINCT FROM 'closed'
            OR head_generation IS DISTINCT FROM 2
            OR head_kind IS DISTINCT FROM 'confirm_closure'
            OR head_last_event_at IS NULL
            OR head_last_event_at
                > clock_timestamp() + interval '60 seconds'
            OR head_last_event_at
                < clock_timestamp() - interval '300 seconds'
            OR NEW.retained IS DISTINCT FROM EXISTS (
                SELECT 1
                FROM app.account_closure_obligations
                WHERE account_id = NEW.account_id
                    AND connection_id = NEW.connection_id
                    AND status_kind IN (
                        'pending_transfer', 'pending_deletion',
                        'pending_source_deletion'
                    )
            )
        THEN
            PERFORM app.guard_fail();
        END IF;
    ELSE
        IF NEW.account_id IS DISTINCT FROM OLD.account_id
            OR NEW.connection_id IS DISTINCT FROM OLD.connection_id
            OR NEW.retained IS DISTINCT FROM FALSE
            OR OLD.retained IS DISTINCT FROM TRUE
        THEN
            PERFORM app.guard_fail();
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_account_closure_connections_guard
    BEFORE INSERT OR UPDATE OR DELETE
    ON app.account_closure_connections
    FOR EACH ROW
    EXECUTE FUNCTION app.guard_account_closure_connections();

-- The deferred commit validator runs at commit, after the
-- whole bundle, so the child rows may be written in bundle
-- order around the head row. Per queued snapshot of any of the
-- three tables it re-requires the committed set exact: an
-- active head with no child rows, or a closed head with exactly
-- one backup obligation, every referenced connection inside
-- the connection set and owned by the account, the retained
-- set exact against the pending obligations, the task exact
-- against the pending and failed sets, the domain minimum
-- generation, no pending obligation on a revoked connection,
-- transfer deletion states only at or after the transfer
-- deadline, and the last operation feasible for the state it
-- produced: this is the final operation trace check, while
-- every intermediate operation trace is judged by the next
-- head update in the head guard before its fingerprint is
-- overwritten. A queued head snapshot additionally demands its
-- account operation ledger entry, genesis and the expiry finish
-- excepted, matching account and operation identifier only.
-- The caller must never force these constraint triggers
-- immediate and then mutate the child rows in the same
-- transaction: each snapshot is judged when the trigger runs,
-- and a later mutation in that transaction is re-judged only
-- at the next head or child write. This validator alone is not
-- the whole of domain rehydrate: the transition history is
-- ensured by the guards at write time and is not rescanned
-- here, so validator plus guards plus the CHECK matrices
-- together mirror the committed state.
CREATE FUNCTION app.validate_account_closure()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    h record;
    backup_total bigint;
    pending_total bigint;
    failed_total bigint;
    deadline_mark_total bigint;
    minimum_generation bigint;
BEGIN
    IF TG_TABLE_NAME = 'account_closures' THEN
        IF NEW.last_operation_id IS NOT NULL
            AND NOT EXISTS (
                SELECT 1
                FROM app.account_operation_ledger_entries
                WHERE account_id = NEW.account_id
                    AND operation_id = NEW.last_operation_id
            )
        THEN
            PERFORM app.guard_fail();
        END IF;
    END IF;
    SELECT * INTO h
    FROM app.account_closures
    WHERE account_id = NEW.account_id;
    IF h.account_id IS NULL THEN
        PERFORM app.guard_fail();
    ELSIF h.state_kind = 'active' THEN
        IF EXISTS (
                SELECT 1
                FROM app.account_closure_obligations
                WHERE account_id = NEW.account_id
            )
            OR EXISTS (
                SELECT 1
                FROM app.account_closure_connections
                WHERE account_id = NEW.account_id
            )
        THEN
            PERFORM app.guard_fail();
        END IF;
    ELSE
        SELECT count(*) FILTER (
                WHERE item_kind = 'backup'
            ),
            count(*) FILTER (
                WHERE status_kind IN (
                    'pending_transfer', 'pending_deletion',
                    'pending_source_deletion'
                )
            ),
            count(*) FILTER (
                WHERE status_kind = 'failed_undeleted'
            ),
            count(*) FILTER (
                WHERE failed_kind = 'deadline_expired'
            ),
            2 + COALESCE(sum(CASE
                WHEN status_kind = 'completed'
                    AND completed_kind = 'deleted'
                    AND item_kind = 'owned_space_transfer'
                    THEN 2
                WHEN status_kind = 'completed'
                    AND completed_kind = 'deleted'
                    THEN 1
                WHEN status_kind = 'completed'
                    AND completed_kind = 'transferred'
                    THEN 2
                WHEN status_kind = 'pending_source_deletion'
                    THEN 1
                WHEN status_kind = 'pending_deletion'
                    AND item_kind = 'owned_space_transfer'
                    THEN 1
                ELSE 0
            END), 0)
        INTO backup_total, pending_total, failed_total,
            deadline_mark_total, minimum_generation
        FROM app.account_closure_obligations
        WHERE account_id = NEW.account_id;
        minimum_generation := minimum_generation
            + (SELECT count(DISTINCT connection_id)
                FROM app.account_closure_obligations
                WHERE account_id = NEW.account_id
                    AND failed_kind = 'authorization_revoked')
            + (CASE WHEN deadline_mark_total > 0 THEN 1 ELSE 0 END);
        IF backup_total <> 1
            OR EXISTS (
                SELECT 1
                FROM app.account_closure_obligations AS o
                WHERE o.account_id = NEW.account_id
                    AND o.connection_id IS NOT NULL
                    AND NOT EXISTS (
                        SELECT 1
                        FROM app.account_closure_connections AS c
                        WHERE c.account_id = NEW.account_id
                            AND c.connection_id = o.connection_id
                    )
            )
            OR EXISTS (
                SELECT 1
                FROM app.account_closure_connections AS c
                JOIN app.account_cloud_connections AS cc
                    ON cc.cloud_connection_id = c.connection_id
                WHERE c.account_id = NEW.account_id
                    AND cc.owner_account_id <> NEW.account_id
            )
            OR EXISTS (
                SELECT 1
                FROM app.account_closure_connections AS c
                WHERE c.account_id = NEW.account_id
                    AND c.retained IS DISTINCT FROM EXISTS (
                        SELECT 1
                        FROM app.account_closure_obligations AS o
                        WHERE o.account_id = NEW.account_id
                            AND o.connection_id = c.connection_id
                            AND o.status_kind IN (
                                'pending_transfer',
                                'pending_deletion',
                                'pending_source_deletion'
                            )
                    )
            )
            OR (h.task_kind = 'pending' AND pending_total = 0)
            OR (h.task_kind IN ('finished', 'not_required')
                AND pending_total > 0)
            OR (h.task_kind = 'not_required'
                AND (failed_total > 0
                    OR EXISTS (
                        SELECT 1
                        FROM app.account_closure_obligations
                        WHERE account_id = NEW.account_id
                            AND (status_kind <> 'completed'
                                OR completed_kind NOT IN (
                                    'departed', 'kept',
                                    'self_delete_required',
                                    'no_backup'
                                ))
                    )))
            OR (h.task_kind = 'finished'
                AND (h.task_outcome
                        = 'all_obligations_completed')
                    = (failed_total > 0))
            OR (deadline_mark_total > 0
                AND h.last_operation_id IS NOT NULL)
            OR h.generation < minimum_generation
            OR EXISTS (
                SELECT 1
                FROM app.account_closure_obligations AS marked
                JOIN app.account_closure_obligations AS waiting
                    ON waiting.account_id = marked.account_id
                    AND waiting.connection_id
                        = marked.connection_id
                WHERE marked.account_id = NEW.account_id
                    AND marked.failed_kind
                        = 'authorization_revoked'
                    AND waiting.status_kind IN (
                        'pending_transfer', 'pending_deletion',
                        'pending_source_deletion'
                    )
            )
            OR (EXISTS (
                    SELECT 1
                    FROM app.account_closure_obligations
                    WHERE account_id = NEW.account_id
                        AND item_kind = 'owned_space_transfer'
                        AND (status_kind = 'pending_deletion'
                            OR (status_kind = 'completed'
                                AND completed_kind = 'deleted'))
                )
                AND EXTRACT(EPOCH FROM h.last_event_at)
                    < EXTRACT(EPOCH FROM h.closed_at) + 604800)
            OR (h.last_operation_kind = 'confirm_closure'
                AND (h.generation <> 2
                    OR h.last_event_at <> h.closed_at
                    OR h.task_kind NOT IN (
                        'pending', 'not_required'
                    )
                    OR (h.task_kind = 'pending')
                        <> EXISTS (
                            SELECT 1
                            FROM app.account_closure_obligations
                            WHERE account_id = NEW.account_id
                                AND (item_kind IN (
                                        'owned_space_delete',
                                        'owned_space_transfer'
                                    )
                                    OR (item_kind = 'backup'
                                        AND backup_disposition
                                            = 'delete_via_server'))
                        )
                    OR EXISTS (
                        SELECT 1
                        FROM app.account_closure_obligations
                        WHERE account_id = NEW.account_id
                            AND NOT ((
                                (item_kind = 'owned_space_delete'
                                    AND status_kind
                                        = 'pending_deletion')
                                OR (item_kind
                                        = 'owned_space_transfer'
                                    AND status_kind
                                        = 'pending_transfer')
                                OR (item_kind
                                        = 'joined_space_departure'
                                    AND status_kind = 'completed'
                                    AND completed_kind
                                        = 'departed')
                                OR (item_kind = 'backup'
                                    AND ((backup_disposition
                                                = 'no_backup'
                                            AND status_kind
                                                = 'completed'
                                            AND completed_kind
                                                = 'no_backup')
                                        OR (backup_disposition
                                                = 'keep'
                                            AND status_kind
                                                = 'completed'
                                            AND completed_kind
                                                = 'kept')
                                        OR (backup_disposition
                                                = 'delete_via_server'
                                            AND status_kind
                                                = 'pending_deletion')
                                        OR (backup_disposition
                                                = 'delete_on_device_only'
                                            AND status_kind
                                                = 'completed'
                                            AND completed_kind
                                                = 'self_delete_required')))
                            ) IS TRUE)
                    )))
            OR (h.last_operation_kind = 'observe_outcome'
                AND (h.generation < 3
                    OR h.task_kind NOT IN ('pending', 'finished')
                    OR NOT EXISTS (
                        SELECT 1
                        FROM app.account_closure_obligations AS o
                        WHERE o.account_id = NEW.account_id
                            AND ((h.last_operation_target_space_id
                                        IS NOT NULL
                                    AND o.space_id
                                        = h.last_operation_target_space_id
                                    AND o.item_kind IN (
                                        'owned_space_delete',
                                        'owned_space_transfer'
                                    ))
                                OR (h.last_operation_target_backup
                                        IS TRUE
                                    AND o.item_kind = 'backup'))
                            AND ((h.last_operation_obligation_kind
                                        = 'provider_deletion_confirmed'
                                    AND o.status_kind
                                        = 'completed'
                                    AND o.completed_kind
                                        = 'deleted')
                                OR (h.last_operation_obligation_kind
                                        = 'transfer_committed'
                                    AND o.item_kind
                                        = 'owned_space_transfer'
                                    AND o.status_kind
                                        = 'pending_source_deletion'
                                    AND EXTRACT(EPOCH FROM
                                            h.last_event_at)
                                        < EXTRACT(EPOCH FROM
                                            h.closed_at) + 604800)
                                OR (h.last_operation_obligation_kind
                                        = 'source_deletion_confirmed'
                                    AND o.item_kind
                                        = 'owned_space_transfer'
                                    AND o.status_kind
                                        = 'completed'
                                    AND o.completed_kind
                                        = 'transferred')
                                OR (h.last_operation_obligation_kind
                                        = 'transfer_timed_out'
                                    AND o.item_kind
                                        = 'owned_space_transfer'
                                    AND o.status_kind
                                        = 'pending_deletion'
                                    AND EXTRACT(EPOCH FROM
                                            h.last_event_at)
                                        >= EXTRACT(EPOCH FROM
                                            h.closed_at) + 604800))
                    )))
            OR (h.last_operation_kind
                    = 'observe_authorization_revoked'
                AND (h.generation < 3
                    OR h.task_kind NOT IN ('pending', 'finished')
                    OR NOT EXISTS (
                        SELECT 1
                        FROM app.account_closure_connections
                        WHERE account_id = NEW.account_id
                            AND connection_id
                                = h.last_operation_connection_id
                    )
                    OR NOT EXISTS (
                        SELECT 1
                        FROM app.account_closure_obligations
                        WHERE account_id = NEW.account_id
                            AND connection_id
                                = h.last_operation_connection_id
                            AND failed_kind
                                = 'authorization_revoked'
                    )
                    OR EXISTS (
                        SELECT 1
                        FROM app.account_closure_obligations
                        WHERE account_id = NEW.account_id
                            AND connection_id
                                = h.last_operation_connection_id
                            AND status_kind IN (
                                'pending_transfer',
                                'pending_deletion',
                                'pending_source_deletion'
                            )
                    )))
            OR (h.last_operation_id IS NULL
                AND (h.task_kind <> 'finished'
                    OR h.generation < 3
                    OR h.finished_at <> h.last_event_at
                    OR h.finished_at < h.deletion_deadline
                    OR h.task_outcome
                        <> 'some_objects_undeleted'
                    OR deadline_mark_total = 0))
        THEN
            PERFORM app.guard_fail();
        END IF;
    END IF;
    RETURN NULL;
END;
$$;

CREATE CONSTRAINT TRIGGER trg_account_closures_valid
    AFTER INSERT OR UPDATE ON app.account_closures
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION app.validate_account_closure();

CREATE CONSTRAINT TRIGGER trg_account_closure_obligations_valid
    AFTER INSERT OR UPDATE ON app.account_closure_obligations
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION app.validate_account_closure();

CREATE CONSTRAINT TRIGGER trg_account_closure_connections_valid
    AFTER INSERT OR UPDATE ON app.account_closure_connections
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION app.validate_account_closure();

COMMIT;
