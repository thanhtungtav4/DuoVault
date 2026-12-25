-- DuetVault app row-lock privileges, slice 0034.
-- DRAFT / NHAP: disposable PostgreSQL 17 only; no gate or AC,
-- no crypto decision. Apply only through the migration executor.
-- Existing invoker guards lock rows of five append-only tables
-- although the app deliberately lacks UPDATE on them. All child
-- writes already take the mutable head's share lock; the head
-- update serializes the aggregate. Read immutable child rows
-- without taking redundant row locks (as in slice 0024).
-- The nine lock clauses alone are removed; the other function
-- text, call sites, privileges, owner and search_path stand.
-- Notification refs may only be appended in the top-level transaction
-- creating their mutable parent; no deferred recheck or added privilege.
-- See docs/design-notes/postgres-schema-app-lock-privileges.md.

BEGIN;

DO $$
DECLARE
    owner_oid oid := 'duetvault_owner'::regrole;
    app_oid oid := 'app'::regnamespace;
BEGIN
    IF (
        session_user = 'duetvault_migrator'
        AND current_user = 'duetvault_owner'
        AND current_setting('session_replication_role') = 'origin'
        AND current_setting('search_path') = pg_catalog.quote_ident('')
        AND EXISTS (SELECT 1 FROM pg_catalog.pg_locks
            WHERE pid = pg_backend_pid() AND locktype = 'advisory'
                AND classid = 529953579::oid AND objid = 3079774004::oid
                AND objsubid = 1 AND mode = 'ExclusiveLock' AND granted)
        AND (SELECT array_agg(name ORDER BY version)
            FROM migration.applied_migrations) = ARRAY[
                '0001_foundation.sql',
                '0002_device_registry.sql',
                '0003_device_directive.sql',
                '0004_account_audit_log.sql',
                '0005_space_audit_log.sql',
                '0006_account_quota_ledger.sql',
                '0007_space_membership.sql',
                '0008_space_configuration.sql',
                '0009_space_item_upload.sql',
                '0010_space_item_deletion.sql',
                '0011_account_cloud_connection.sql',
                '0012_account_email_change.sql',
                '0013_space_cloud_storage.sql',
                '0014_notification_delivery.sql',
                '0015_account_closure.sql',
                '0016_account_vault_backup.sql',
                '0017_space_lifecycle.sql',
                '0018_account_access_tickets.sql',
                '0019_grants.sql',
                '0020_account_lock.sql',
                '0021_account_recovery_key_attempts.sql',
                '0022_account_otp_defence.sql',
                '0023_account_vault_transfers.sql',
                '0024_account_relay_admission.sql',
                '0025_audit_notification_kinds.sql',
                '0026_pending_device.sql',
                '0027_former_recipient_notification.sql',
                '0028_append_acl_audit.sql',
                '0029_account_relay_admission_validator.sql',
                '0030_account_lock_validator.sql',
                '0031_device_registry_recovery_revoke.sql',
                '0032_device_registry_last_operation_axes.sql',
                '0033_email_otp_login.sql',
                '0034_app_lock_privileges.sql'
            ]::text[]
        AND (SELECT count(*) = 34 AND min(version) = 1
                AND max(version) = 34 FROM migration.applied_migrations)
        AND (SELECT nspowner = owner_oid FROM pg_namespace
            WHERE oid = app_oid)
        AND (SELECT count(*) = 1 FROM pg_proc
            WHERE pronamespace = app_oid AND proname = 'guard_fail'
                AND pronargs = 0 AND proowner = owner_oid
                AND prorettype = 'void'::regtype
                AND NOT prosecdef
                AND proconfig = ARRAY['search_path=""']::text[]
                AND md5(prosrc) = 'f0902d7f564eaaa87589650d26f73d6c'
                AND proacl::text =
                    '{duetvault_owner=X/duetvault_owner,duetvault_app=X/duetvault_owner,duetvault_worker=X/duetvault_owner}')
    ) IS NOT TRUE THEN
        RAISE EXCEPTION 'duetvault app row-lock preflight failed';
    END IF;

    -- Old body and full relevant profile, with a single enabled
    -- trigger on its original table; no overload or altered ACL.
    IF EXISTS (
        SELECT 1
        FROM (VALUES
        ('guard_account_access_tickets',
         'a6505defe452e5d035275ec8a5239885',
         'account_access_tickets', 'trg_account_access_tickets_guard'),
        ('guard_account_access_ticket_entries',
         '0d86dadcb596cde47f22ec61c9c5309a',
         'account_access_ticket_entries', 'trg_account_access_ticket_entries_guard'),
        ('guard_account_access_ticket_mark_served',
         'c62dfa318d6cd6fbe5f0034cc65d991d',
         'account_access_ticket_mark_served', 'trg_account_access_ticket_mark_served_guard'),
        ('guard_account_access_ticket_mark_charges',
         '7251f35b521fbd9c5dc59d8c2e522eae',
         'account_access_ticket_mark_charges', 'trg_account_access_ticket_mark_charges_guard'),
        ('guard_account_vault_backups',
         '0c04c17e2b4b3b0a3dc129cc293ba91f',
         'account_vault_backups', 'trg_account_vault_backups_guard'),
        ('guard_notification_delivery_undeleted_refs',
         '713ed97197de228828c0f0e779d3726f',
         'notification_delivery_undeleted_refs', 'trg_notification_delivery_undeleted_refs_guard')
        ) AS pin(function_name, body_digest, table_name, trigger_name)
        WHERE (SELECT count(*) FROM pg_proc
                WHERE pronamespace = app_oid
                    AND proname = pin.function_name) <> 1
            OR NOT EXISTS (
                SELECT 1 FROM pg_proc AS p
                JOIN pg_language AS lang ON lang.oid = p.prolang
                JOIN pg_trigger AS tg ON tg.tgfoid = p.oid
                JOIN pg_class AS c ON c.oid = tg.tgrelid
                WHERE p.pronamespace = app_oid
                    AND p.proname = pin.function_name
                    AND p.proowner = owner_oid
                    AND lang.lanname = 'plpgsql'
                    AND p.pronargs = 0 AND p.pronargdefaults = 0
                    AND p.prokind = 'f' AND p.prorettype = 'trigger'::regtype
                    AND NOT p.proretset AND NOT p.prosecdef
                    AND NOT p.proleakproof AND NOT p.proisstrict
                    AND p.provolatile = 'v' AND p.proparallel = 'u'
                    AND p.proconfig = ARRAY['search_path=""']::text[]
                    AND p.proacl::text = '{duetvault_owner=X/duetvault_owner}'
                    AND p.probin IS NULL AND p.prosqlbody IS NULL
                    AND p.procost = 100 AND p.prorows = 0
                    AND md5(p.prosrc) = pin.body_digest
                    AND c.relnamespace = app_oid AND c.relowner = owner_oid
                    AND c.relname = pin.table_name AND c.relkind = 'r'
                    AND tg.tgname = pin.trigger_name
                    AND NOT tg.tgisinternal AND tg.tgenabled = 'O'
                    AND tg.tgtype = 31 AND tg.tgconstraint = 0
                    AND NOT tg.tgdeferrable AND NOT tg.tginitdeferred
                    AND tg.tgqual IS NULL AND tg.tgnargs = 0
                    AND tg.tgoldtable IS NULL AND tg.tgnewtable IS NULL
                    AND (SELECT count(*) FROM pg_trigger
                        WHERE tgfoid = p.oid) = 1
            )
    ) THEN
        RAISE EXCEPTION 'duetvault app row-lock preflight failed';
    END IF;
END
$$;

CREATE OR REPLACE FUNCTION app.guard_account_access_tickets()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    account_found uuid;
    trace_ok boolean;
    prestate_ok boolean;
BEGIN
    IF TG_OP = 'DELETE' THEN
        PERFORM app.guard_fail();
    ELSIF TG_OP = 'INSERT' THEN
        -- Lazy genesis only: generation 1, next sequence 1,
        -- created and last event instants equal inside the
        -- clock window, no last mutation axis. The accounts
        -- row is read under a share lock and only its presence
        -- is demanded: no created instant equality, no account
        -- creation bundle and no operation ledger entry, so an
        -- account that predates this slice gains the aggregate
        -- at its first ticket or mark. This guard alone does
        -- not prove the authority to create the aggregate or
        -- the policy values beyond the ratified ceilings the
        -- CHECK matrix names: those are the caller's side.
        SELECT account_id INTO account_found
        FROM app.accounts
        WHERE account_id = NEW.account_id
        FOR SHARE;
        IF account_found IS NULL
            OR NEW.generation <> 1
            OR NEW.next_sequence <> 1
            OR NEW.created_at <> NEW.last_event_at
            OR NEW.last_mutation_kind IS NOT NULL
            OR NEW.created_at
                > clock_timestamp() + interval '60 seconds'
            OR NEW.created_at
                < clock_timestamp() - interval '300 seconds'
        THEN
            PERFORM app.guard_fail();
        END IF;
    ELSE
        -- CAS step common to every mutation: the generation
        -- advances exactly one step, the account, created
        -- instant and policy are immutable, the last event
        -- instant never moves backwards and stays inside the
        -- clock window, and the sequence axis moves exactly as
        -- the kind names. Keeping the same instant as the
        -- previous event is allowed on every mutation, as in
        -- the domain monotonic clock.
        IF NEW.generation <> OLD.generation + 1
            OR NEW.account_id IS DISTINCT FROM OLD.account_id
            OR NEW.created_at IS DISTINCT FROM OLD.created_at
            OR NEW.policy_ttl_secs
                IS DISTINCT FROM OLD.policy_ttl_secs
            OR NEW.policy_max_range_bytes
                IS DISTINCT FROM OLD.policy_max_range_bytes
            OR NEW.policy_max_outstanding_per_device_space
                IS DISTINCT FROM
                    OLD.policy_max_outstanding_per_device_space
            OR NEW.policy_max_outstanding_per_account
                IS DISTINCT FROM
                    OLD.policy_max_outstanding_per_account
            OR NEW.policy_max_issued_per_minute
                IS DISTINCT FROM
                    OLD.policy_max_issued_per_minute
            OR NEW.policy_post_revocation_max_bytes_per_device_space
                IS DISTINCT FROM
                    OLD.policy_post_revocation_max_bytes_per_device_space
            OR NEW.policy_post_revocation_max_bytes_per_account
                IS DISTINCT FROM
                    OLD.policy_post_revocation_max_bytes_per_account
            OR NEW.last_event_at < OLD.last_event_at
            OR NEW.last_event_at
                > clock_timestamp() + interval '60 seconds'
            OR NEW.last_event_at
                < clock_timestamp() - interval '300 seconds'
            OR NEW.last_mutation_kind IS NULL
            OR (NEW.last_mutation_kind IN (
                    'issue', 'consume', 'finish',
                    'mark_revocation'
                )
                AND (NEW.last_mutation_sequence
                        IS DISTINCT FROM OLD.next_sequence
                    OR NEW.next_sequence
                        <> OLD.next_sequence + 1
                    OR NEW.last_mutation_operation_id
                        IS NOT DISTINCT FROM
                            OLD.last_mutation_operation_id))
            OR (NEW.last_mutation_kind IN (
                    'observe_time', 'purge_terminal'
                )
                AND NEW.next_sequence <> OLD.next_sequence)
        THEN
            PERFORM app.guard_fail();
        END IF;
        -- Share-lock every child row in bundle order before
        -- reading the previous mutation trace and the target
        -- pre-state.
        PERFORM 1
        FROM app.account_access_ticket_entries
        WHERE account_id = OLD.account_id
        ORDER BY sequence
        FOR SHARE;
        PERFORM 1
        FROM app.account_access_ticket_revocation_marks
        WHERE account_id = OLD.account_id
        ORDER BY sequence;
        PERFORM 1
        FROM app.account_access_ticket_mark_served
        WHERE account_id = OLD.account_id
        ORDER BY mark_sequence, ticket_id;
        PERFORM 1
        FROM app.account_access_ticket_mark_charges
        WHERE account_id = OLD.account_id
        ORDER BY mark_sequence, ticket_id;
        PERFORM 1
        FROM app.account_access_ticket_refs
        WHERE account_id = OLD.account_id
        ORDER BY ticket_id, operation_id;
        -- Previous mutation trace: before this head update
        -- overwrites the recorded axes, the child trace of the
        -- previous mutation must already exist in the exact
        -- feasibility shape of its kind. The validator judges
        -- only the final mutation of a transaction, so without
        -- this check two head steps in a row with no child
        -- write between them and one child mutation at the end
        -- would commit, inflating the generation and masking
        -- the phantom intermediate mutation behind the
        -- overwritten axes. Several mutations in one
        -- transaction stay valid under the write protocol:
        -- each head step follows the child writes of the
        -- previous step, so it reads the trace that step
        -- produced. A purge trace is the absence of any entry
        -- that was already terminal and purgeable at the purge
        -- instant; an entry that became terminal only after
        -- that instant is not counted against it.
        IF OLD.last_mutation_kind IS NULL THEN
            trace_ok := NOT EXISTS (
                SELECT 1
                FROM app.account_access_ticket_entries
                WHERE account_id = OLD.account_id
            ) AND NOT EXISTS (
                SELECT 1
                FROM app.account_access_ticket_revocation_marks
                WHERE account_id = OLD.account_id
            ) AND NOT EXISTS (
                SELECT 1
                FROM app.account_access_ticket_mark_served
                WHERE account_id = OLD.account_id
            ) AND NOT EXISTS (
                SELECT 1
                FROM app.account_access_ticket_mark_charges
                WHERE account_id = OLD.account_id
            ) AND NOT EXISTS (
                SELECT 1
                FROM app.account_access_ticket_refs
                WHERE account_id = OLD.account_id
            );
        ELSIF OLD.last_mutation_kind = 'issue' THEN
            trace_ok := EXISTS (
                SELECT 1
                FROM app.account_access_ticket_entries
                WHERE account_id = OLD.account_id
                    AND sequence
                        = OLD.last_mutation_sequence
                    AND ticket_id
                        = OLD.last_mutation_ticket_id
                    AND issue_operation_id
                        = OLD.last_mutation_operation_id
            ) AND EXISTS (
                SELECT 1
                FROM app.account_access_ticket_refs
                WHERE account_id = OLD.account_id
                    AND ticket_id
                        = OLD.last_mutation_ticket_id
            ) AND EXISTS (
                SELECT 1
                FROM app.account_access_ticket_refs
                WHERE account_id = OLD.account_id
                    AND operation_id
                        = OLD.last_mutation_operation_id
            );
        ELSIF OLD.last_mutation_kind = 'consume' THEN
            trace_ok := EXISTS (
                SELECT 1
                FROM app.account_access_ticket_entries
                WHERE account_id = OLD.account_id
                    AND ticket_id
                        = OLD.last_mutation_ticket_id
                    AND consume_sequence
                        = OLD.last_mutation_sequence
                    AND consume_operation_id
                        = OLD.last_mutation_operation_id
                    AND consumed_at = OLD.last_event_at
            ) AND EXISTS (
                SELECT 1
                FROM app.account_access_ticket_refs
                WHERE account_id = OLD.account_id
                    AND operation_id
                        = OLD.last_mutation_operation_id
            );
        ELSIF OLD.last_mutation_kind = 'finish' THEN
            trace_ok := EXISTS (
                SELECT 1
                FROM app.account_access_ticket_entries
                WHERE account_id = OLD.account_id
                    AND ticket_id
                        = OLD.last_mutation_ticket_id
                    AND finish_sequence
                        = OLD.last_mutation_sequence
                    AND finish_operation_id
                        = OLD.last_mutation_operation_id
                    AND state_at = OLD.last_event_at
            ) AND EXISTS (
                SELECT 1
                FROM app.account_access_ticket_refs
                WHERE account_id = OLD.account_id
                    AND operation_id
                        = OLD.last_mutation_operation_id
            );
        ELSIF OLD.last_mutation_kind = 'mark_revocation' THEN
            trace_ok := EXISTS (
                SELECT 1
                FROM app.account_access_ticket_revocation_marks
                WHERE account_id = OLD.account_id
                    AND sequence
                        = OLD.last_mutation_sequence
                    AND operation_id
                        = OLD.last_mutation_operation_id
                    AND recorded_at = OLD.last_event_at
            ) AND EXISTS (
                SELECT 1
                FROM app.account_access_ticket_refs
                WHERE account_id = OLD.account_id
                    AND operation_id
                        = OLD.last_mutation_operation_id
            );
        ELSIF OLD.last_mutation_kind = 'observe_time' THEN
            trace_ok := EXISTS (
                SELECT 1
                FROM app.account_access_ticket_entries
                WHERE account_id = OLD.account_id
                    AND state_at = OLD.last_event_at
                    AND ((state_kind = 'expired')
                        OR (state_kind = 'aborted'
                            AND abort_cause = 'deadline'
                            AND finish_sequence IS NULL))
            ) AND NOT EXISTS (
                SELECT 1
                FROM app.account_access_ticket_entries
                WHERE account_id = OLD.account_id
                    AND state_kind IN ('issued', 'in_flight')
                    AND expires_at <= OLD.last_event_at
            );
        ELSE
            trace_ok := NOT EXISTS (
                SELECT 1
                FROM app.account_access_ticket_entries
                WHERE account_id = OLD.account_id
                    AND state_kind IN (
                        'completed', 'aborted', 'expired',
                        'revoked'
                    )
                    AND state_at <= OLD.last_event_at
                    AND expires_at <= OLD.last_event_at
                    AND issued_at + interval '60 seconds'
                        <= OLD.last_event_at
            );
        END IF;
        IF trace_ok IS NOT TRUE THEN
            PERFORM app.guard_fail();
        END IF;
        -- Target pre-state of the new kind, read under the
        -- same share locks: a phantom step whose target
        -- already sits in the recorded result, a no-change
        -- outcome and an exact retry under the recorded
        -- operation never commit. A mark is always a real
        -- mutation even when no entry matches it, so its only
        -- pre-state is a fresh operation identifier.
        IF NEW.last_mutation_kind = 'issue' THEN
            prestate_ok := NOT EXISTS (
                SELECT 1
                FROM app.account_access_ticket_refs
                WHERE account_id = OLD.account_id
                    AND (ticket_id
                            = NEW.last_mutation_ticket_id
                        OR operation_id
                            = NEW.last_mutation_operation_id)
            );
        ELSIF NEW.last_mutation_kind = 'consume' THEN
            prestate_ok := EXISTS (
                SELECT 1
                FROM app.account_access_ticket_entries
                WHERE account_id = OLD.account_id
                    AND ticket_id
                        = NEW.last_mutation_ticket_id
                    AND state_kind = 'issued'
                    AND expires_at > NEW.last_event_at
            ) AND NOT EXISTS (
                SELECT 1
                FROM app.account_access_ticket_refs
                WHERE account_id = OLD.account_id
                    AND operation_id
                        = NEW.last_mutation_operation_id
            );
        ELSIF NEW.last_mutation_kind = 'finish' THEN
            prestate_ok := EXISTS (
                SELECT 1
                FROM app.account_access_ticket_entries
                WHERE account_id = OLD.account_id
                    AND ticket_id
                        = NEW.last_mutation_ticket_id
                    AND state_kind = 'in_flight'
            ) AND NOT EXISTS (
                SELECT 1
                FROM app.account_access_ticket_refs
                WHERE account_id = OLD.account_id
                    AND operation_id
                        = NEW.last_mutation_operation_id
            );
        ELSIF NEW.last_mutation_kind = 'mark_revocation' THEN
            prestate_ok := NOT EXISTS (
                SELECT 1
                FROM app.account_access_ticket_refs
                WHERE account_id = OLD.account_id
                    AND operation_id
                        = NEW.last_mutation_operation_id
            );
        ELSIF NEW.last_mutation_kind = 'observe_time' THEN
            prestate_ok := EXISTS (
                SELECT 1
                FROM app.account_access_ticket_entries
                WHERE account_id = OLD.account_id
                    AND state_kind IN ('issued', 'in_flight')
                    AND expires_at <= NEW.last_event_at
            );
        ELSE
            prestate_ok := EXISTS (
                SELECT 1
                FROM app.account_access_ticket_entries
                WHERE account_id = OLD.account_id
                    AND state_kind IN (
                        'completed', 'aborted', 'expired',
                        'revoked'
                    )
                    AND expires_at <= NEW.last_event_at
                    AND issued_at + interval '60 seconds'
                        <= NEW.last_event_at
            );
        END IF;
        IF prestate_ok IS NOT TRUE THEN
            PERFORM app.guard_fail();
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION app.guard_account_access_ticket_entries()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    head_kind text;
    head_operation_id uuid;
    head_ticket_id uuid;
    head_sequence bigint;
    head_event_at timestamptz;
    head_ttl_secs bigint;
    head_max_range_bytes bigint;
    head_outstanding_device_space bigint;
    head_outstanding_account bigint;
    head_issued_per_minute bigint;
    head_charge_device_space bigint;
    head_charge_account bigint;
    space_epoch bigint;
    space_policy_version bigint;
    space_membership_version bigint;
    space_manifest_version bigint;
    lease_account_id uuid;
    lease_device_id uuid;
    lease_space_id uuid;
    lease_state text;
    lease_expires_at timestamptz;
    lease_epoch bigint;
    lease_policy_version bigint;
    device_status text;
    mark_scope_kind text;
    mark_scope_space_id uuid;
    mark_scope_device_id uuid;
    mark_recorded_at timestamptz;
    outstanding_device_space bigint;
    outstanding_account bigint;
    issued_in_window bigint;
    binding_exact boolean;
    transition_ok boolean;
BEGIN
    IF TG_OP = 'DELETE' THEN
        SELECT last_mutation_kind, last_event_at
            INTO head_kind, head_event_at
        FROM app.account_access_tickets
        WHERE account_id = OLD.account_id
        FOR SHARE;
        IF head_kind IS DISTINCT FROM 'purge_terminal'
            OR OLD.state_kind NOT IN (
                'completed', 'aborted', 'expired', 'revoked'
            )
            OR head_event_at IS NULL
            OR OLD.expires_at > head_event_at
            OR OLD.issued_at + interval '60 seconds'
                > head_event_at
            OR head_event_at
                > clock_timestamp() + interval '60 seconds'
            OR head_event_at
                < clock_timestamp() - interval '300 seconds'
        THEN
            PERFORM app.guard_fail();
        END IF;
        RETURN OLD;
    END IF;
    SELECT last_mutation_kind, last_mutation_operation_id,
            last_mutation_ticket_id, last_mutation_sequence,
            last_event_at, policy_ttl_secs,
            policy_max_range_bytes,
            policy_max_outstanding_per_device_space,
            policy_max_outstanding_per_account,
            policy_max_issued_per_minute,
            policy_post_revocation_max_bytes_per_device_space,
            policy_post_revocation_max_bytes_per_account
        INTO head_kind, head_operation_id, head_ticket_id,
            head_sequence, head_event_at, head_ttl_secs,
            head_max_range_bytes,
            head_outstanding_device_space,
            head_outstanding_account,
            head_issued_per_minute,
            head_charge_device_space, head_charge_account
    FROM app.account_access_tickets
    WHERE account_id = NEW.account_id
    FOR SHARE;
    IF head_event_at IS NULL
        OR head_event_at
            > clock_timestamp() + interval '60 seconds'
        OR head_event_at
            < clock_timestamp() - interval '300 seconds'
    THEN
        PERFORM app.guard_fail();
    END IF;
    IF TG_OP = 'INSERT' THEN
        SELECT epoch, policy_version, membership_version,
                manifest_version
            INTO space_epoch, space_policy_version,
                space_membership_version,
                space_manifest_version
        FROM app.spaces
        WHERE space_id = NEW.space_id
        FOR SHARE;
        SELECT account_id, device_id, space_id, state,
                expires_at, epoch, policy_version
            INTO lease_account_id, lease_device_id,
                lease_space_id, lease_state,
                lease_expires_at, lease_epoch,
                lease_policy_version
        FROM app.leases
        WHERE lease_id = NEW.lease_id
        FOR SHARE;
        SELECT status INTO device_status
        FROM app.account_devices
        WHERE account_id = NEW.account_id
            AND device_id = NEW.device_id
        FOR SHARE;
        SELECT count(*) FILTER (
                WHERE device_id = NEW.device_id
                    AND space_id = NEW.space_id
            ), count(*)
            INTO outstanding_device_space,
                outstanding_account
        FROM app.account_access_ticket_entries
        WHERE account_id = NEW.account_id
            AND state_kind IN ('issued', 'in_flight')
            AND expires_at > NEW.issued_at;
        SELECT count(*) INTO issued_in_window
        FROM app.account_access_ticket_entries
        WHERE account_id = NEW.account_id
            AND issued_at <= NEW.issued_at
            AND issued_at
                > NEW.issued_at - interval '60 seconds';
        IF head_kind IS DISTINCT FROM 'issue'
            OR head_ticket_id IS DISTINCT FROM NEW.ticket_id
            OR head_operation_id
                IS DISTINCT FROM NEW.issue_operation_id
            OR head_sequence IS DISTINCT FROM NEW.sequence
            OR NEW.issued_at IS DISTINCT FROM head_event_at
            OR NEW.state_kind <> 'issued'
            OR NEW.expires_at
                <> NEW.issued_at
                    + head_ttl_secs * interval '1 second'
            OR (NEW.range_len IS NOT NULL
                AND NEW.range_len > head_max_range_bytes)
            OR space_epoch IS DISTINCT FROM NEW.fence_epoch
            OR space_policy_version
                IS DISTINCT FROM NEW.fence_policy_version
            OR space_membership_version
                IS DISTINCT FROM NEW.fence_membership_version
            OR space_manifest_version
                IS DISTINCT FROM NEW.fence_manifest_version
            OR lease_account_id
                IS DISTINCT FROM NEW.account_id
            OR lease_device_id IS DISTINCT FROM NEW.device_id
            OR lease_space_id IS DISTINCT FROM NEW.space_id
            OR lease_state IS DISTINCT FROM 'active'
            OR lease_expires_at IS NULL
            OR lease_expires_at <= NEW.issued_at
            OR lease_epoch IS DISTINCT FROM NEW.fence_epoch
            OR lease_policy_version
                IS DISTINCT FROM NEW.fence_policy_version
            OR device_status IS DISTINCT FROM 'active'
            OR outstanding_device_space
                >= head_outstanding_device_space
            OR outstanding_account
                >= head_outstanding_account
            OR issued_in_window >= head_issued_per_minute
            OR EXISTS (
                SELECT 1
                FROM app.account_access_ticket_revocation_marks
                    AS mark_row
                WHERE mark_row.account_id = NEW.account_id
                    AND mark_row.sequence < NEW.sequence
                    AND ((mark_row.scope_kind = 'device'
                            AND mark_row.scope_device_id
                                = NEW.device_id)
                        OR (mark_row.scope_kind = 'member'
                            AND mark_row.scope_space_id
                                = NEW.space_id
                            AND NEW.fence_membership_version
                                <= mark_row
                                    .fence_membership_version
                            AND NEW.fence_epoch
                                <= mark_row.fence_epoch)
                        OR (mark_row.scope_kind = 'account'
                            AND NOT EXISTS (
                                SELECT 1
                                FROM app
                                    .account_access_ticket_revocation_marks
                                    AS unlock_row
                                WHERE unlock_row.account_id
                                        = NEW.account_id
                                    AND unlock_row.scope_kind
                                        = 'account_unlock'
                                    AND unlock_row.sequence
                                        > mark_row.sequence
                                    AND unlock_row.sequence
                                        < NEW.sequence
                            ))
                        OR (mark_row.scope_kind
                                = 'space_locked'
                            AND mark_row.scope_space_id
                                = NEW.space_id
                            AND NEW.fence_epoch
                                <= mark_row.fence_epoch
                            AND NEW.fence_state_version
                                <= mark_row
                                    .fence_state_version))
            )
        THEN
            PERFORM app.guard_fail();
        END IF;
    ELSE
    binding_exact :=
        NEW.account_id IS NOT DISTINCT FROM OLD.account_id
        AND NEW.sequence IS NOT DISTINCT FROM OLD.sequence
        AND NEW.ticket_id IS NOT DISTINCT FROM OLD.ticket_id
        AND NEW.device_id IS NOT DISTINCT FROM OLD.device_id
        AND NEW.lease_id IS NOT DISTINCT FROM OLD.lease_id
        AND NEW.space_id IS NOT DISTINCT FROM OLD.space_id
        AND NEW.item_id IS NOT DISTINCT FROM OLD.item_id
        AND NEW.object_kind
            IS NOT DISTINCT FROM OLD.object_kind
        AND NEW.object_version
            IS NOT DISTINCT FROM OLD.object_version
        AND NEW.ciphertext_digest
            IS NOT DISTINCT FROM OLD.ciphertext_digest
        AND NEW.object_ciphertext_size
            IS NOT DISTINCT FROM OLD.object_ciphertext_size
        AND NEW.operation_kind
            IS NOT DISTINCT FROM OLD.operation_kind
        AND NEW.purpose_kind
            IS NOT DISTINCT FROM OLD.purpose_kind
        AND NEW.range_start
            IS NOT DISTINCT FROM OLD.range_start
        AND NEW.range_len IS NOT DISTINCT FROM OLD.range_len
        AND NEW.audience_digest
            IS NOT DISTINCT FROM OLD.audience_digest
        AND NEW.fence_epoch
            IS NOT DISTINCT FROM OLD.fence_epoch
        AND NEW.fence_policy_version
            IS NOT DISTINCT FROM OLD.fence_policy_version
        AND NEW.fence_membership_version
            IS NOT DISTINCT FROM OLD.fence_membership_version
        AND NEW.fence_manifest_version
            IS NOT DISTINCT FROM OLD.fence_manifest_version
        AND NEW.fence_state_version
            IS NOT DISTINCT FROM OLD.fence_state_version
        AND NEW.issued_at IS NOT DISTINCT FROM OLD.issued_at
        AND NEW.expires_at
            IS NOT DISTINCT FROM OLD.expires_at
        AND NEW.issue_operation_id
            IS NOT DISTINCT FROM OLD.issue_operation_id;
    IF binding_exact IS NOT TRUE THEN
        PERFORM app.guard_fail();
    END IF;
    IF head_kind = 'consume' THEN
        -- Consume exactly once from issued before expiry. A
        -- grace mark recorded after issue that matches the
        -- ticket and carries no charge for it yet admits only
        -- a read, and only while the whole range still fits
        -- both post-revocation ceilings of that mark; the
        -- charge rows themselves follow in the bundle.
        transition_ok :=
            head_ticket_id IS NOT DISTINCT FROM NEW.ticket_id
            AND OLD.state_kind = 'issued'
            AND head_event_at < OLD.expires_at
            AND NEW.state_kind = 'in_flight'
            AND NEW.abort_cause IS NULL
            AND NEW.consume_sequence
                IS NOT DISTINCT FROM head_sequence
            AND NEW.consume_operation_id
                IS NOT DISTINCT FROM head_operation_id
            AND NEW.consumed_at
                IS NOT DISTINCT FROM head_event_at
            AND NEW.state_at
                IS NOT DISTINCT FROM head_event_at
            AND NEW.finish_sequence IS NULL
            AND NEW.consume_valid_until
                <= NEW.consume_observed_at
                    + head_ttl_secs * interval '1 second'
            AND (NEW.destructive_valid_until IS NULL
                OR NEW.destructive_valid_until
                    <= NEW.destructive_observed_at
                        + head_ttl_secs
                            * interval '1 second')
            AND NOT EXISTS (
                SELECT 1
                FROM app.account_access_ticket_revocation_marks
                    AS mark_row
                WHERE mark_row.account_id = NEW.account_id
                    AND mark_row.sequence > NEW.sequence
                    AND mark_row.scope_kind IN (
                        'member', 'device'
                    )
                    AND ((mark_row.scope_kind = 'member'
                            AND mark_row.scope_space_id
                                = NEW.space_id)
                        OR (mark_row.scope_kind = 'device'
                            AND mark_row.scope_device_id
                                = NEW.device_id))
                    AND NOT EXISTS (
                        SELECT 1
                        FROM app
                            .account_access_ticket_mark_charges
                            AS charge_row
                        WHERE charge_row.account_id
                                = NEW.account_id
                            AND charge_row.mark_sequence
                                = mark_row.sequence
                            AND charge_row.ticket_id
                                = NEW.ticket_id
                    )
                    AND (NEW.operation_kind <> 'read'
                        OR (SELECT COALESCE(
                                    sum(charge_row
                                        .charge_bytes), 0)
                            FROM app
                                .account_access_ticket_mark_charges
                                AS charge_row
                            WHERE charge_row.account_id
                                    = NEW.account_id
                                AND charge_row.mark_sequence
                                    = mark_row.sequence)
                            + COALESCE(NEW.range_len, 0)
                            > head_charge_account
                        OR (SELECT COALESCE(
                                    sum(charge_row
                                        .charge_bytes), 0)
                            FROM app
                                .account_access_ticket_mark_charges
                                AS charge_row
                            WHERE charge_row.account_id
                                    = NEW.account_id
                                AND charge_row.mark_sequence
                                    = mark_row.sequence
                                AND charge_row.device_id
                                    = NEW.device_id
                                AND charge_row.space_id
                                    = NEW.space_id
                                AND charge_row
                                        .membership_version
                                    = NEW
                                        .fence_membership_version
                                AND charge_row.epoch
                                    = NEW.fence_epoch)
                            + COALESCE(NEW.range_len, 0)
                            > head_charge_device_space)
            );
    ELSIF head_kind = 'finish' THEN
        transition_ok :=
            head_ticket_id IS NOT DISTINCT FROM NEW.ticket_id
            AND OLD.state_kind = 'in_flight'
            AND NEW.consume_sequence
                IS NOT DISTINCT FROM OLD.consume_sequence
            AND NEW.consume_operation_id
                IS NOT DISTINCT FROM OLD.consume_operation_id
            AND NEW.consume_body_digest
                IS NOT DISTINCT FROM OLD.consume_body_digest
            AND NEW.consume_challenge_digest
                IS NOT DISTINCT FROM
                    OLD.consume_challenge_digest
            AND NEW.consume_observed_at
                IS NOT DISTINCT FROM OLD.consume_observed_at
            AND NEW.consume_valid_until
                IS NOT DISTINCT FROM OLD.consume_valid_until
            AND NEW.consumed_at
                IS NOT DISTINCT FROM OLD.consumed_at
            AND NEW.destructive_kind
                IS NOT DISTINCT FROM OLD.destructive_kind
            AND NEW.destructive_membership_role
                IS NOT DISTINCT FROM
                    OLD.destructive_membership_role
            AND NEW.destructive_device_context
                IS NOT DISTINCT FROM
                    OLD.destructive_device_context
            AND NEW.destructive_observed_at
                IS NOT DISTINCT FROM
                    OLD.destructive_observed_at
            AND NEW.destructive_valid_until
                IS NOT DISTINCT FROM
                    OLD.destructive_valid_until
            AND NEW.finish_sequence
                IS NOT DISTINCT FROM head_sequence
            AND NEW.finish_operation_id
                IS NOT DISTINCT FROM head_operation_id
            AND NEW.state_at
                IS NOT DISTINCT FROM head_event_at
            AND ((head_event_at < OLD.expires_at
                    AND ((NEW.state_kind = 'completed'
                            AND NEW.abort_cause IS NULL
                            AND NEW.finish_end_kind
                                = 'completed')
                        OR (NEW.state_kind = 'aborted'
                            AND NEW.abort_cause = 'client'
                            AND NEW.finish_end_kind
                                = 'aborted_client')
                        OR (NEW.state_kind = 'aborted'
                            AND NEW.abort_cause = 'proxy'
                            AND NEW.finish_end_kind
                                = 'aborted_proxy')))
                OR (head_event_at >= OLD.expires_at
                    AND NEW.state_kind = 'aborted'
                    AND NEW.abort_cause = 'deadline'));
    ELSIF head_kind = 'mark_revocation' THEN
        SELECT scope_kind, scope_space_id, scope_device_id,
                recorded_at
            INTO mark_scope_kind, mark_scope_space_id,
                mark_scope_device_id, mark_recorded_at
        FROM app.account_access_ticket_revocation_marks
        WHERE account_id = NEW.account_id
            AND sequence = head_sequence;
        transition_ok :=
            mark_scope_kind IS NOT NULL
            AND mark_recorded_at
                IS NOT DISTINCT FROM head_event_at
            AND OLD.sequence < head_sequence
            AND NEW.consume_sequence
                IS NOT DISTINCT FROM OLD.consume_sequence
            AND NEW.consume_operation_id
                IS NOT DISTINCT FROM OLD.consume_operation_id
            AND NEW.consume_body_digest
                IS NOT DISTINCT FROM OLD.consume_body_digest
            AND NEW.consume_challenge_digest
                IS NOT DISTINCT FROM
                    OLD.consume_challenge_digest
            AND NEW.consume_observed_at
                IS NOT DISTINCT FROM OLD.consume_observed_at
            AND NEW.consume_valid_until
                IS NOT DISTINCT FROM OLD.consume_valid_until
            AND NEW.consumed_at
                IS NOT DISTINCT FROM OLD.consumed_at
            AND NEW.destructive_kind
                IS NOT DISTINCT FROM OLD.destructive_kind
            AND NEW.destructive_membership_role
                IS NOT DISTINCT FROM
                    OLD.destructive_membership_role
            AND NEW.destructive_device_context
                IS NOT DISTINCT FROM
                    OLD.destructive_device_context
            AND NEW.destructive_observed_at
                IS NOT DISTINCT FROM
                    OLD.destructive_observed_at
            AND NEW.destructive_valid_until
                IS NOT DISTINCT FROM
                    OLD.destructive_valid_until
            AND NEW.finish_sequence
                IS NOT DISTINCT FROM OLD.finish_sequence
            AND NEW.finish_operation_id
                IS NOT DISTINCT FROM OLD.finish_operation_id
            AND NEW.finish_end_kind
                IS NOT DISTINCT FROM OLD.finish_end_kind
            AND NEW.state_at
                IS NOT DISTINCT FROM head_event_at
            AND ((mark_scope_kind = 'account'
                    OR (mark_scope_kind IN (
                            'member', 'space_locked'
                        )
                        AND mark_scope_space_id
                            IS NOT DISTINCT FROM
                                NEW.space_id)
                    OR (mark_scope_kind = 'device'
                        AND mark_scope_device_id
                            IS NOT DISTINCT FROM
                                NEW.device_id)))
            AND ((mark_scope_kind IN (
                        'account', 'space_locked'
                    )
                    AND ((OLD.state_kind = 'issued'
                            AND NEW.state_kind = 'revoked'
                            AND NEW.abort_cause IS NULL)
                        OR (OLD.state_kind = 'in_flight'
                            AND NEW.state_kind = 'aborted'
                            AND NEW.abort_cause
                                = 'revoked_immediate')))
                OR (mark_scope_kind IN ('member', 'device')
                    AND OLD.state_kind = 'in_flight'
                    AND NEW.state_kind = 'aborted'
                    AND NEW.abort_cause
                        = 'revoked_immediate'
                    AND NOT EXISTS (
                        SELECT 1
                        FROM app
                            .account_access_ticket_mark_charges
                        WHERE account_id = NEW.account_id
                            AND mark_sequence
                                = head_sequence
                            AND ticket_id = NEW.ticket_id
                    )
                    AND ((SELECT COALESCE(
                                sum(charge_row.charge_bytes),
                                0)
                            FROM app
                                .account_access_ticket_mark_charges
                                AS charge_row
                            LEFT JOIN app
                                .account_access_ticket_entries
                                AS entry_row
                                ON entry_row.account_id
                                    = charge_row.account_id
                                AND entry_row.ticket_id
                                    = charge_row.ticket_id
                            WHERE charge_row.account_id
                                    = NEW.account_id
                                AND charge_row.mark_sequence
                                    = head_sequence
                                AND (entry_row.ticket_id
                                        IS NULL
                                    OR NOT (
                                        entry_row.sequence
                                            > NEW.sequence
                                        OR entry_row
                                                .consume_sequence
                                            > head_sequence)))
                            + COALESCE(NEW.range_len, 0)
                            - COALESCE((
                                SELECT served_bytes
                                FROM app
                                    .account_access_ticket_mark_served
                                WHERE account_id
                                        = NEW.account_id
                                    AND mark_sequence
                                        = head_sequence
                                    AND ticket_id
                                        = NEW.ticket_id
                            ), 0)
                            > head_charge_account
                        OR (SELECT COALESCE(
                                sum(charge_row.charge_bytes),
                                0)
                            FROM app
                                .account_access_ticket_mark_charges
                                AS charge_row
                            LEFT JOIN app
                                .account_access_ticket_entries
                                AS entry_row
                                ON entry_row.account_id
                                    = charge_row.account_id
                                AND entry_row.ticket_id
                                    = charge_row.ticket_id
                            WHERE charge_row.account_id
                                    = NEW.account_id
                                AND charge_row.mark_sequence
                                    = head_sequence
                                AND charge_row.device_id
                                    = NEW.device_id
                                AND charge_row.space_id
                                    = NEW.space_id
                                AND charge_row
                                        .membership_version
                                    = NEW
                                        .fence_membership_version
                                AND charge_row.epoch
                                    = NEW.fence_epoch
                                AND (entry_row.ticket_id
                                        IS NULL
                                    OR NOT (
                                        entry_row.sequence
                                            > NEW.sequence
                                        OR entry_row
                                                .consume_sequence
                                            > head_sequence)))
                            + COALESCE(NEW.range_len, 0)
                            - COALESCE((
                                SELECT served_bytes
                                FROM app
                                    .account_access_ticket_mark_served
                                WHERE account_id
                                        = NEW.account_id
                                    AND mark_sequence
                                        = head_sequence
                                    AND ticket_id
                                        = NEW.ticket_id
                            ), 0)
                            > head_charge_device_space)));
    ELSIF head_kind = 'observe_time' THEN
        transition_ok :=
            OLD.expires_at <= head_event_at
            AND NEW.consume_sequence
                IS NOT DISTINCT FROM OLD.consume_sequence
            AND NEW.consume_operation_id
                IS NOT DISTINCT FROM OLD.consume_operation_id
            AND NEW.consume_body_digest
                IS NOT DISTINCT FROM OLD.consume_body_digest
            AND NEW.consume_challenge_digest
                IS NOT DISTINCT FROM
                    OLD.consume_challenge_digest
            AND NEW.consume_observed_at
                IS NOT DISTINCT FROM OLD.consume_observed_at
            AND NEW.consume_valid_until
                IS NOT DISTINCT FROM OLD.consume_valid_until
            AND NEW.consumed_at
                IS NOT DISTINCT FROM OLD.consumed_at
            AND NEW.destructive_kind
                IS NOT DISTINCT FROM OLD.destructive_kind
            AND NEW.destructive_membership_role
                IS NOT DISTINCT FROM
                    OLD.destructive_membership_role
            AND NEW.destructive_device_context
                IS NOT DISTINCT FROM
                    OLD.destructive_device_context
            AND NEW.destructive_observed_at
                IS NOT DISTINCT FROM
                    OLD.destructive_observed_at
            AND NEW.destructive_valid_until
                IS NOT DISTINCT FROM
                    OLD.destructive_valid_until
            AND NEW.finish_sequence
                IS NOT DISTINCT FROM OLD.finish_sequence
            AND NEW.finish_operation_id
                IS NOT DISTINCT FROM OLD.finish_operation_id
            AND NEW.finish_end_kind
                IS NOT DISTINCT FROM OLD.finish_end_kind
            AND NEW.state_at
                IS NOT DISTINCT FROM head_event_at
            AND ((OLD.state_kind = 'issued'
                    AND NEW.state_kind = 'expired'
                    AND NEW.abort_cause IS NULL)
                OR (OLD.state_kind = 'in_flight'
                    AND NEW.state_kind = 'aborted'
                    AND NEW.abort_cause = 'deadline'));
    ELSE
        transition_ok := false;
    END IF;
    IF transition_ok IS NOT TRUE THEN
        PERFORM app.guard_fail();
    END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION app.guard_account_access_ticket_mark_served()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    head_kind text;
    head_sequence bigint;
    head_event_at timestamptz;
    mark_scope_kind text;
    mark_scope_space_id uuid;
    mark_scope_device_id uuid;
    entry_sequence bigint;
    entry_space_id uuid;
    entry_device_id uuid;
    entry_state_kind text;
    entry_range_len numeric;
BEGIN
    IF TG_OP <> 'INSERT' THEN
        PERFORM app.guard_fail();
    END IF;
    SELECT last_mutation_kind, last_mutation_sequence,
            last_event_at
        INTO head_kind, head_sequence, head_event_at
    FROM app.account_access_tickets
    WHERE account_id = NEW.account_id
    FOR SHARE;
    SELECT scope_kind, scope_space_id, scope_device_id
        INTO mark_scope_kind, mark_scope_space_id,
            mark_scope_device_id
    FROM app.account_access_ticket_revocation_marks
    WHERE account_id = NEW.account_id
        AND sequence = NEW.mark_sequence;
    SELECT sequence, space_id, device_id, state_kind,
            range_len
        INTO entry_sequence, entry_space_id, entry_device_id,
            entry_state_kind, entry_range_len
    FROM app.account_access_ticket_entries
    WHERE account_id = NEW.account_id
        AND ticket_id = NEW.ticket_id
    FOR SHARE;
    IF head_kind IS DISTINCT FROM 'mark_revocation'
        OR head_sequence IS DISTINCT FROM NEW.mark_sequence
        OR head_event_at IS NULL
        OR head_event_at
            > clock_timestamp() + interval '60 seconds'
        OR head_event_at
            < clock_timestamp() - interval '300 seconds'
        OR entry_sequence IS NULL
        OR entry_sequence >= NEW.mark_sequence
        OR entry_state_kind IS DISTINCT FROM 'in_flight'
        OR NEW.served_bytes > COALESCE(entry_range_len, 0)
        OR NOT (mark_scope_kind = 'account'
            OR (mark_scope_kind IN ('member', 'space_locked')
                AND mark_scope_space_id
                    IS NOT DISTINCT FROM entry_space_id)
            OR (mark_scope_kind = 'device'
                AND mark_scope_device_id
                    IS NOT DISTINCT FROM entry_device_id))
    THEN
        PERFORM app.guard_fail();
    END IF;
    RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION app.guard_account_access_ticket_mark_charges()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    head_kind text;
    head_ticket_id uuid;
    head_sequence bigint;
    head_event_at timestamptz;
    head_charge_device_space bigint;
    head_charge_account bigint;
    mark_scope_kind text;
    mark_scope_space_id uuid;
    mark_scope_device_id uuid;
    entry_sequence bigint;
    entry_space_id uuid;
    entry_device_id uuid;
    entry_operation_kind text;
    entry_state_kind text;
    entry_range_len numeric;
    entry_membership_version bigint;
    entry_epoch bigint;
    entry_consume_sequence bigint;
    entry_finish_sequence bigint;
    served_bytes_value numeric;
    mark_total numeric;
    key_total numeric;
    charge_ok boolean;
BEGIN
    IF TG_OP <> 'INSERT' THEN
        PERFORM app.guard_fail();
    END IF;
    SELECT last_mutation_kind, last_mutation_ticket_id,
            last_mutation_sequence, last_event_at,
            policy_post_revocation_max_bytes_per_device_space,
            policy_post_revocation_max_bytes_per_account
        INTO head_kind, head_ticket_id, head_sequence,
            head_event_at, head_charge_device_space,
            head_charge_account
    FROM app.account_access_tickets
    WHERE account_id = NEW.account_id
    FOR SHARE;
    SELECT scope_kind, scope_space_id, scope_device_id
        INTO mark_scope_kind, mark_scope_space_id,
            mark_scope_device_id
    FROM app.account_access_ticket_revocation_marks
    WHERE account_id = NEW.account_id
        AND sequence = NEW.mark_sequence;
    SELECT sequence, space_id, device_id, operation_kind,
            state_kind, range_len, fence_membership_version,
            fence_epoch, consume_sequence, finish_sequence
        INTO entry_sequence, entry_space_id, entry_device_id,
            entry_operation_kind, entry_state_kind,
            entry_range_len, entry_membership_version,
            entry_epoch, entry_consume_sequence,
            entry_finish_sequence
    FROM app.account_access_ticket_entries
    WHERE account_id = NEW.account_id
        AND ticket_id = NEW.ticket_id
    FOR SHARE;
    SELECT served_bytes INTO served_bytes_value
    FROM app.account_access_ticket_mark_served
    WHERE account_id = NEW.account_id
        AND mark_sequence = NEW.mark_sequence
        AND ticket_id = NEW.ticket_id;
    SELECT COALESCE(sum(charge_bytes), 0) INTO mark_total
    FROM app.account_access_ticket_mark_charges
    WHERE account_id = NEW.account_id
        AND mark_sequence = NEW.mark_sequence;
    SELECT COALESCE(sum(charge_bytes), 0) INTO key_total
    FROM app.account_access_ticket_mark_charges
    WHERE account_id = NEW.account_id
        AND mark_sequence = NEW.mark_sequence
        AND device_id = NEW.device_id
        AND space_id = NEW.space_id
        AND membership_version = NEW.membership_version
        AND epoch = NEW.epoch;
    charge_ok :=
        mark_scope_kind IN ('member', 'device')
        AND ((mark_scope_kind = 'member'
                AND mark_scope_space_id
                    IS NOT DISTINCT FROM entry_space_id)
            OR (mark_scope_kind = 'device'
                AND mark_scope_device_id
                    IS NOT DISTINCT FROM entry_device_id))
        AND entry_sequence IS NOT NULL
        AND entry_sequence < NEW.mark_sequence
        AND entry_consume_sequence IS NOT NULL
        AND NEW.device_id
            IS NOT DISTINCT FROM entry_device_id
        AND NEW.space_id IS NOT DISTINCT FROM entry_space_id
        AND NEW.membership_version
            IS NOT DISTINCT FROM entry_membership_version
        AND NEW.epoch IS NOT DISTINCT FROM entry_epoch
        AND mark_total + NEW.charge_bytes
            <= head_charge_account
        AND key_total + NEW.charge_bytes
            <= head_charge_device_space
        AND ((head_kind = 'mark_revocation'
                AND head_sequence
                    IS NOT DISTINCT FROM NEW.mark_sequence
                AND entry_consume_sequence
                    < NEW.mark_sequence
                AND entry_state_kind = 'in_flight'
                AND entry_finish_sequence IS NULL
                AND NEW.charge_bytes
                    = COALESCE(entry_range_len, 0)
                        - COALESCE(served_bytes_value, 0))
            OR (head_kind = 'consume'
                AND head_ticket_id
                    IS NOT DISTINCT FROM NEW.ticket_id
                AND entry_consume_sequence
                    IS NOT DISTINCT FROM head_sequence
                AND entry_consume_sequence
                    > NEW.mark_sequence
                AND entry_operation_kind = 'read'
                AND NEW.charge_bytes
                    = COALESCE(entry_range_len, 0)));
    IF head_event_at IS NULL
        OR head_event_at
            > clock_timestamp() + interval '60 seconds'
        OR head_event_at
            < clock_timestamp() - interval '300 seconds'
        OR charge_ok IS NOT TRUE
    THEN
        PERFORM app.guard_fail();
    END IF;
    RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION app.guard_account_vault_backups()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    account_created_at timestamptz;
    present_total bigint;
    writing_total bigint;
    complete_total bigint;
    prune_pending_total bigint;
    mark_total bigint;
    trace_target_id uuid;
    trace_target_device uuid;
    trace_target_started timestamptz;
    trace_target_completed timestamptz;
    trace_target_bytes bigint;
    trace_target_format bigint;
    trace_target_failed timestamptz;
    trace_target_cause text;
    trace_target_marked timestamptz;
    trace_mark_total bigint;
    trace_bad_total bigint;
    trace_max_marked_sequence bigint;
    trace_ok boolean;
    target_id uuid;
    target_device uuid;
    target_completed timestamptz;
    target_format bigint;
    target_failed timestamptz;
    target_marked timestamptz;
    oldest_prune_pending_sequence bigint;
    highest_format bigint;
    expected_watermark bigint;
    pre_state_ok boolean;
BEGIN
    IF TG_OP = 'DELETE' THEN
        PERFORM app.guard_fail();
    ELSIF TG_OP = 'INSERT' THEN
        -- Genesis row only: not configured at generation 1 with
        -- every settings, pin and fingerprint axis beyond the
        -- create device null, the next sequence 1 and the
        -- watermark 0, the created and event instants equal to
        -- each other and to the accounts row created instant
        -- read under a share lock, inside the database clock
        -- window, so a late genesis cannot be backdated or
        -- freshly dated into existence and the account genesis
        -- bundle is the one transaction that can write this
        -- row; a later backfill slice must replace this guard
        -- explicitly, never bypass it ad hoc. This guard alone
        -- does not prove the account creation authority or the
        -- rest of the bundle: those are the caller's
        -- transaction, and genesis demands no operation ledger
        -- entry.
        SELECT created_at INTO account_created_at
        FROM app.accounts
        WHERE account_id = NEW.account_id
        FOR SHARE;
        IF NEW.state_kind <> 'not_configured'
            OR NEW.generation <> 1
            OR NEW.next_sequence <> 1
            OR NEW.pruned_through_sequence <> 0
            OR NEW.last_operation_kind <> 'create'
            OR NEW.last_operation_outcome <> 'applied'
            OR NEW.last_operation_device_id IS NULL
            OR num_nonnulls(
                NEW.state_since, NEW.settings_mode,
                NEW.settings_network, NEW.destination_id,
                NEW.destination_kind, NEW.pin_snapshot_id,
                NEW.pin_sequence, NEW.pin_device_id,
                NEW.pin_operation_id, NEW.pin_started_at,
                NEW.last_operation_method,
                NEW.last_operation_snapshot_id,
                NEW.last_operation_sequence,
                NEW.last_operation_network,
                NEW.last_operation_ciphertext_bytes,
                NEW.last_operation_format_version,
                NEW.last_operation_failure_cause,
                NEW.last_operation_cleanup_kind,
                NEW.last_operation_key_kind,
                NEW.last_operation_app_max_format_version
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
        -- advances exactly one step, a fresh operation
        -- identifier distinct from the recorded one, the
        -- account and created instant immutable, and the event
        -- instant never moving backwards and staying inside
        -- the database clock window; keeping the same instant
        -- as the previous event is allowed on every transition,
        -- as in the domain monotonic clock. The CHECK matrices
        -- pin the fingerprint exact against the produced state;
        -- the previous operation trace check below and each
        -- branch pin the produced row against the previous row
        -- and its child rows, so no transition can rewrite the
        -- phase it claims to continue and a no-write exact
        -- retry or no-change outcome never reaches this update.
        IF NEW.generation <> OLD.generation + 1
            OR NEW.account_id IS DISTINCT FROM OLD.account_id
            OR NEW.created_at IS DISTINCT FROM OLD.created_at
            OR NEW.last_operation_id
                IS NOT DISTINCT FROM OLD.last_operation_id
            OR NEW.last_event_at < OLD.last_event_at
            OR NEW.last_event_at
                > clock_timestamp() + interval '60 seconds'
            OR NEW.last_event_at
                < clock_timestamp() - interval '300 seconds'
        THEN
            PERFORM app.guard_fail();
        END IF;
        -- Share-lock every child row in bundle order before
        -- reading the previous operation trace and the target
        -- pre-state: snapshot rows in ascending sequence
        -- order, then mark rows in ascending sequence order,
        -- after the head row lock this update holds.
        PERFORM 1
        FROM app.account_vault_backup_snapshots
        WHERE account_id = OLD.account_id
        ORDER BY sequence
        FOR SHARE;
        PERFORM 1
        FROM app.account_vault_backup_pruned_marks
        WHERE account_id = OLD.account_id
        ORDER BY sequence;
        SELECT count(*),
            count(*) FILTER (WHERE device_id IS NOT NULL),
            count(*) FILTER (
                WHERE completed_at IS NOT NULL
                    AND marked_at IS NULL
            ),
            count(*) FILTER (WHERE marked_at IS NOT NULL),
            max(format_version)
            INTO present_total, writing_total, complete_total,
                prune_pending_total, highest_format
        FROM app.account_vault_backup_snapshots
        WHERE account_id = OLD.account_id;
        SELECT count(*) INTO mark_total
        FROM app.account_vault_backup_pruned_marks
        WHERE account_id = OLD.account_id;
        -- Previous operation trace: before this head update
        -- overwrites the recorded fingerprint, the child trace
        -- of the previous operation must already exist in the
        -- exact recorded-floor feasibility shape of its kind.
        -- The validator judges only the final operation of a
        -- transaction, so without this check two head steps in
        -- a row with no child write between them and one child
        -- mutation at the end would commit, inflating the
        -- generation and masking the phantom intermediate
        -- operation behind the overwritten fingerprint.
        -- Several transitions in one transaction stay valid
        -- under the write protocol: each head step follows the
        -- child writes of the previous step, so it reads the
        -- trace that step produced.
        SELECT snapshot_id, device_id, started_at,
                completed_at, ciphertext_bytes, format_version,
                failed_at, failure_cause, marked_at
            INTO trace_target_id, trace_target_device,
                trace_target_started, trace_target_completed,
                trace_target_bytes, trace_target_format,
                trace_target_failed, trace_target_cause,
                trace_target_marked
        FROM app.account_vault_backup_snapshots
        WHERE account_id = OLD.account_id
            AND sequence = OLD.last_operation_sequence
        FOR SHARE;
        IF OLD.last_operation_kind = 'create' THEN
            trace_ok := present_total = 0 AND mark_total = 0;
        ELSIF OLD.last_operation_kind = 'configure' THEN
            trace_ok := OLD.state_kind = 'enabled';
        ELSIF OLD.last_operation_kind = 'disable' THEN
            trace_ok := writing_total = 0;
        ELSIF OLD.last_operation_kind = 'start' THEN
            trace_ok := ((
                trace_target_id
                    = OLD.last_operation_snapshot_id
                AND trace_target_device
                    = OLD.last_operation_device_id
                AND trace_target_started = OLD.last_event_at
                AND trace_target_completed IS NULL
                AND trace_target_failed IS NULL
                AND trace_target_marked IS NULL
            ) IS TRUE);
        ELSIF OLD.last_operation_kind = 'complete' THEN
            SELECT count(*),
                max(sequence)
                INTO trace_mark_total,
                    trace_max_marked_sequence
            FROM app.account_vault_backup_pruned_marks
            WHERE account_id = OLD.account_id
                AND operation_id = OLD.last_operation_id;
            SELECT count(*) INTO trace_bad_total
            FROM app.account_vault_backup_pruned_marks AS m
            WHERE m.account_id = OLD.account_id
                AND m.operation_id = OLD.last_operation_id
                AND NOT EXISTS (
                    SELECT 1
                    FROM app.account_vault_backup_snapshots AS s
                    WHERE s.account_id = m.account_id
                        AND s.sequence = m.sequence
                        AND s.snapshot_id = m.snapshot_id
                        AND s.marked_at = m.marked_at
                        AND s.marked_at = OLD.last_event_at
                        AND s.sequence
                            < OLD.last_operation_sequence
                );
            trace_ok := ((
                trace_target_id
                    = OLD.last_operation_snapshot_id
                AND trace_target_completed = OLD.last_event_at
                AND trace_target_bytes
                    = OLD.last_operation_ciphertext_bytes
                AND trace_target_format
                    = OLD.last_operation_format_version
                AND trace_target_marked IS NULL
                AND trace_bad_total = 0
                AND complete_total <= 5
                AND (trace_mark_total = 0
                    OR complete_total BETWEEN 2 AND 5)
                AND NOT EXISTS (
                    SELECT 1
                    FROM app.account_vault_backup_snapshots AS s
                    WHERE s.account_id = OLD.account_id
                        AND s.completed_at IS NOT NULL
                        AND s.marked_at IS NULL
                        AND s.sequence
                            < trace_max_marked_sequence
                        AND s.sequence
                            IS DISTINCT FROM OLD.pin_sequence
                )
                AND NOT EXISTS (
                    SELECT 1
                    FROM app.account_vault_backup_snapshots AS s
                    WHERE s.account_id = OLD.account_id
                        AND s.marked_at IS NOT NULL
                        AND NOT EXISTS (
                            SELECT 1
                            FROM app.account_vault_backup_pruned_marks
                                AS m
                            WHERE m.account_id = s.account_id
                                AND m.sequence = s.sequence
                                AND m.snapshot_id = s.snapshot_id
                                AND m.marked_at = s.marked_at
                        )
                )
            ) IS TRUE);
        ELSIF OLD.last_operation_kind = 'fail' THEN
            trace_ok := ((
                trace_target_id
                    = OLD.last_operation_snapshot_id
                AND trace_target_failed = OLD.last_event_at
                AND trace_target_cause
                    = OLD.last_operation_failure_cause
            ) IS TRUE);
        ELSIF OLD.last_operation_kind = 'abort' THEN
            trace_ok := ((
                trace_target_id
                    = OLD.last_operation_snapshot_id
                AND trace_target_failed = OLD.last_event_at
                AND trace_target_cause = 'aborted_by_owner'
            ) IS TRUE);
        ELSIF OLD.last_operation_kind = 'confirm_cleanup' THEN
            trace_ok := trace_target_id IS NULL
                AND NOT EXISTS (
                    SELECT 1
                    FROM app.account_vault_backup_snapshots
                    WHERE account_id = OLD.account_id
                        AND snapshot_id
                            = OLD.last_operation_snapshot_id
                )
                AND ((OLD.last_operation_cleanup_kind
                            = 'incomplete_cleanup'
                        AND OLD.pruned_through_sequence
                            < OLD.last_operation_sequence
                        AND NOT EXISTS (
                            SELECT 1
                            FROM app.account_vault_backup_pruned_marks
                            WHERE account_id = OLD.account_id
                                AND sequence
                                    = OLD.last_operation_sequence
                        ))
                    OR (OLD.last_operation_cleanup_kind
                            = 'pruned_snapshot_deletion'
                        AND EXISTS (
                            SELECT 1
                            FROM app.account_vault_backup_pruned_marks
                            WHERE account_id = OLD.account_id
                                AND sequence
                                    = OLD.last_operation_sequence
                                AND snapshot_id
                                    = OLD.last_operation_snapshot_id
                        )
                        AND (OLD.pruned_through_sequence
                                >= OLD.last_operation_sequence
                            OR EXISTS (
                                SELECT 1
                                FROM app.account_vault_backup_snapshots
                                WHERE account_id
                                        = OLD.account_id
                                    AND sequence
                                        > OLD.pruned_through_sequence
                                    AND sequence
                                        < OLD.last_operation_sequence
                            ))
                        AND NOT EXISTS (
                            SELECT 1
                            FROM app.account_vault_backup_snapshots
                            WHERE account_id = OLD.account_id
                                AND marked_at IS NOT NULL
                                AND sequence
                                    <= OLD.last_operation_sequence
                        )));
        ELSIF OLD.last_operation_kind IN (
            'begin_restore', 'complete_restore',
            'abort_restore', 'observe_time'
        ) THEN
            trace_ok := ((
                trace_target_id
                    = OLD.last_operation_snapshot_id
                AND trace_target_completed IS NOT NULL
                AND trace_target_marked IS NULL
            ) IS TRUE);
        ELSE
            trace_ok := FALSE;
        END IF;
        IF NOT trace_ok THEN
            PERFORM app.guard_fail();
        END IF;
        -- Target pre-state of the new transition, read under
        -- the share locks taken above.
        SELECT snapshot_id, device_id, completed_at,
                format_version, failed_at, marked_at
            INTO target_id, target_device, target_completed,
                target_format, target_failed, target_marked
        FROM app.account_vault_backup_snapshots
        WHERE account_id = NEW.account_id
            AND sequence = NEW.last_operation_sequence
        FOR SHARE;
        SELECT min(sequence)
            INTO oldest_prune_pending_sequence
        FROM app.account_vault_backup_snapshots
        WHERE account_id = NEW.account_id
            AND marked_at IS NOT NULL;
        IF NEW.last_operation_kind = 'configure' THEN
            -- Configure: into enabled from not configured or
            -- disabled with the state instant at the event
            -- instant, or within enabled keeping the state
            -- instant; identical settings within enabled is
            -- the recorded no-change outcome and any other
            -- configure the applied outcome. The destination
            -- is immutable once the first snapshot was issued.
            -- The next sequence, watermark and pin never move.
            IF NEW.state_kind <> 'enabled'
                OR NEW.next_sequence <> OLD.next_sequence
                OR NEW.pruned_through_sequence
                    <> OLD.pruned_through_sequence
                OR (NEW.pin_snapshot_id, NEW.pin_sequence,
                        NEW.pin_device_id, NEW.pin_operation_id,
                        NEW.pin_started_at)
                    IS DISTINCT FROM (OLD.pin_snapshot_id,
                        OLD.pin_sequence, OLD.pin_device_id,
                        OLD.pin_operation_id, OLD.pin_started_at)
                OR (OLD.next_sequence > 1
                    AND (NEW.destination_id
                            IS DISTINCT FROM OLD.destination_id
                        OR NEW.destination_kind
                            IS DISTINCT FROM OLD.destination_kind))
                OR (OLD.state_kind = 'enabled'
                    AND NEW.state_since
                        IS DISTINCT FROM OLD.state_since)
                OR (OLD.state_kind <> 'enabled'
                    AND NEW.state_since
                        IS DISTINCT FROM NEW.last_event_at)
                OR ((OLD.state_kind = 'enabled'
                        AND (NEW.settings_mode,
                                NEW.settings_network,
                                NEW.destination_id,
                                NEW.destination_kind)
                            IS NOT DISTINCT FROM
                                (OLD.settings_mode,
                                OLD.settings_network,
                                OLD.destination_id,
                                OLD.destination_kind))
                    <> (NEW.last_operation_outcome
                        = 'no_change'))
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSIF NEW.last_operation_kind = 'disable' THEN
            -- Disable: enabled to disabled at the event
            -- instant, settings, next sequence, watermark and
            -- pin untouched; a writing snapshot is failed by
            -- the child write that follows, and the validator
            -- and the next trace check demand no writing row
            -- remains.
            IF OLD.state_kind <> 'enabled'
                OR NEW.state_kind <> 'disabled'
                OR NEW.state_since
                    IS DISTINCT FROM NEW.last_event_at
                OR NEW.last_operation_outcome <> 'applied'
                OR (NEW.settings_mode, NEW.settings_network,
                        NEW.destination_id, NEW.destination_kind)
                    IS DISTINCT FROM (OLD.settings_mode,
                        OLD.settings_network, OLD.destination_id,
                        OLD.destination_kind)
                OR NEW.next_sequence <> OLD.next_sequence
                OR NEW.pruned_through_sequence
                    <> OLD.pruned_through_sequence
                OR (NEW.pin_snapshot_id, NEW.pin_sequence,
                        NEW.pin_device_id, NEW.pin_operation_id,
                        NEW.pin_started_at)
                    IS DISTINCT FROM (OLD.pin_snapshot_id,
                        OLD.pin_sequence, OLD.pin_device_id,
                        OLD.pin_operation_id, OLD.pin_started_at)
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSIF NEW.last_operation_kind = 'start' THEN
            -- Start: enabled only, no writing row, the tracked
            -- set below the ratified ceiling of six or in the
            -- bounded lowered-ceiling escape shape (every
            -- tracked row complete, at least three complete so
            -- a retention floor above the complete count is
            -- impossible), the observed network allowed by the
            -- configured network policy, the snapshot
            -- identifier unused in the tracked set and distinct
            -- from the previous fingerprint snapshot, and the
            -- next sequence advancing exactly one step to the
            -- issued sequence plus one. State, settings,
            -- watermark and pin never move.
            pre_state_ok := writing_total = 0
                AND (present_total < 6
                    OR (complete_total = present_total
                        AND complete_total >= 3))
                AND NOT EXISTS (
                    SELECT 1
                    FROM app.account_vault_backup_snapshots
                    WHERE account_id = NEW.account_id
                        AND snapshot_id
                            = NEW.last_operation_snapshot_id
                )
                AND NEW.last_operation_snapshot_id
                    IS DISTINCT FROM
                        OLD.last_operation_snapshot_id;
            IF OLD.state_kind <> 'enabled'
                OR NEW.state_kind <> 'enabled'
                OR NEW.state_since
                    IS DISTINCT FROM OLD.state_since
                OR NEW.last_operation_outcome <> 'applied'
                OR (NEW.settings_mode, NEW.settings_network,
                        NEW.destination_id, NEW.destination_kind)
                    IS DISTINCT FROM (OLD.settings_mode,
                        OLD.settings_network, OLD.destination_id,
                        OLD.destination_kind)
                OR NEW.next_sequence <> OLD.next_sequence + 1
                OR NEW.last_operation_sequence
                    <> OLD.next_sequence
                OR NEW.pruned_through_sequence
                    <> OLD.pruned_through_sequence
                OR (NEW.pin_snapshot_id, NEW.pin_sequence,
                        NEW.pin_device_id, NEW.pin_operation_id,
                        NEW.pin_started_at)
                    IS DISTINCT FROM (OLD.pin_snapshot_id,
                        OLD.pin_sequence, OLD.pin_device_id,
                        OLD.pin_operation_id, OLD.pin_started_at)
                OR NOT ((
                    (OLD.settings_network = 'wifi_only'
                        AND NEW.last_operation_network = 'wifi')
                    OR (OLD.settings_network = 'cellular_allowed'
                        AND NEW.last_operation_network
                            IN ('wifi', 'cellular'))
                ) IS TRUE)
                OR NOT pre_state_ok
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSIF NEW.last_operation_kind IN (
            'complete', 'fail', 'abort'
        ) THEN
            -- Complete, fail and abort finish the writing row
            -- the fingerprint names, in enabled only, with
            -- state, settings, next sequence, watermark and
            -- pin untouched. Complete also demands the writing
            -- device exact and the format version at or above
            -- every retained complete or prune-pending format.
            pre_state_ok := ((
                target_id = NEW.last_operation_snapshot_id
                AND target_device IS NOT NULL
                AND target_completed IS NULL
                AND target_failed IS NULL
                AND target_marked IS NULL
                AND (NEW.last_operation_kind <> 'complete'
                    OR (target_device
                            = NEW.last_operation_device_id
                        AND (highest_format IS NULL
                            OR NEW.last_operation_format_version
                                >= highest_format)))
            ) IS TRUE);
            IF OLD.state_kind <> 'enabled'
                OR NEW.state_kind <> 'enabled'
                OR NEW.state_since
                    IS DISTINCT FROM OLD.state_since
                OR NEW.last_operation_outcome <> 'applied'
                OR (NEW.settings_mode, NEW.settings_network,
                        NEW.destination_id, NEW.destination_kind)
                    IS DISTINCT FROM (OLD.settings_mode,
                        OLD.settings_network, OLD.destination_id,
                        OLD.destination_kind)
                OR NEW.next_sequence <> OLD.next_sequence
                OR NEW.pruned_through_sequence
                    <> OLD.pruned_through_sequence
                OR (NEW.pin_snapshot_id, NEW.pin_sequence,
                        NEW.pin_device_id, NEW.pin_operation_id,
                        NEW.pin_started_at)
                    IS DISTINCT FROM (OLD.pin_snapshot_id,
                        OLD.pin_sequence, OLD.pin_device_id,
                        OLD.pin_operation_id, OLD.pin_started_at)
                OR NOT pre_state_ok
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSIF NEW.last_operation_kind = 'confirm_cleanup' THEN
            -- Confirm cleanup: the named row present in the
            -- exact source phase of its cleanup kind, a failed
            -- row for incomplete cleanup and the oldest
            -- prune-pending row for pruned snapshot deletion,
            -- in either configured state, with state, settings,
            -- next sequence and pin untouched. The watermark
            -- never moves at incomplete cleanup and advances
            -- at pruned snapshot deletion to the exact
            -- contiguous prefix left empty by the deletion:
            -- one below the smallest retained sequence above
            -- the old watermark, or the next sequence minus
            -- one when no retained row remains above it.
            SELECT COALESCE(min(sequence), NEW.next_sequence)
                    - 1
                INTO expected_watermark
            FROM app.account_vault_backup_snapshots
            WHERE account_id = NEW.account_id
                AND sequence > OLD.pruned_through_sequence
                AND sequence <> NEW.last_operation_sequence;
            pre_state_ok := ((
                target_id = NEW.last_operation_snapshot_id
                AND ((NEW.last_operation_cleanup_kind
                            = 'incomplete_cleanup'
                        AND target_failed IS NOT NULL)
                    OR (NEW.last_operation_cleanup_kind
                            = 'pruned_snapshot_deletion'
                        AND target_marked IS NOT NULL
                        AND oldest_prune_pending_sequence
                            = NEW.last_operation_sequence))
            ) IS TRUE);
            IF OLD.state_kind = 'not_configured'
                OR NEW.state_kind
                    IS DISTINCT FROM OLD.state_kind
                OR NEW.state_since
                    IS DISTINCT FROM OLD.state_since
                OR NEW.last_operation_outcome <> 'applied'
                OR (NEW.settings_mode, NEW.settings_network,
                        NEW.destination_id, NEW.destination_kind)
                    IS DISTINCT FROM (OLD.settings_mode,
                        OLD.settings_network, OLD.destination_id,
                        OLD.destination_kind)
                OR NEW.next_sequence <> OLD.next_sequence
                OR (NEW.pin_snapshot_id, NEW.pin_sequence,
                        NEW.pin_device_id, NEW.pin_operation_id,
                        NEW.pin_started_at)
                    IS DISTINCT FROM (OLD.pin_snapshot_id,
                        OLD.pin_sequence, OLD.pin_device_id,
                        OLD.pin_operation_id, OLD.pin_started_at)
                OR (NEW.last_operation_cleanup_kind
                        = 'incomplete_cleanup'
                    AND NEW.pruned_through_sequence
                        <> OLD.pruned_through_sequence)
                OR (NEW.last_operation_cleanup_kind
                        = 'pruned_snapshot_deletion'
                    AND NEW.pruned_through_sequence
                        IS DISTINCT FROM expected_watermark)
                OR NOT pre_state_ok
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSIF NEW.last_operation_kind = 'begin_restore' THEN
            -- Begin restore: no pin held, the named row
            -- complete with its format at or below the
            -- application ceiling, in either configured state,
            -- and the pin born exact against the fingerprint,
            -- the operation and the event instant. State,
            -- settings, next sequence and watermark never move.
            pre_state_ok := ((
                target_id = NEW.last_operation_snapshot_id
                AND target_completed IS NOT NULL
                AND target_marked IS NULL
                AND target_format
                    <= NEW.last_operation_app_max_format_version
            ) IS TRUE);
            IF OLD.state_kind = 'not_configured'
                OR OLD.pin_snapshot_id IS NOT NULL
                OR NEW.state_kind
                    IS DISTINCT FROM OLD.state_kind
                OR NEW.state_since
                    IS DISTINCT FROM OLD.state_since
                OR NEW.last_operation_outcome <> 'applied'
                OR (NEW.settings_mode, NEW.settings_network,
                        NEW.destination_id, NEW.destination_kind)
                    IS DISTINCT FROM (OLD.settings_mode,
                        OLD.settings_network, OLD.destination_id,
                        OLD.destination_kind)
                OR NEW.next_sequence <> OLD.next_sequence
                OR NEW.pruned_through_sequence
                    <> OLD.pruned_through_sequence
                OR NEW.pin_snapshot_id
                    IS DISTINCT FROM
                        NEW.last_operation_snapshot_id
                OR NEW.pin_sequence
                    IS DISTINCT FROM NEW.last_operation_sequence
                OR NEW.pin_device_id
                    IS DISTINCT FROM NEW.last_operation_device_id
                OR NEW.pin_operation_id
                    IS DISTINCT FROM NEW.last_operation_id
                OR NEW.pin_started_at
                    IS DISTINCT FROM NEW.last_event_at
                OR NOT pre_state_ok
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSIF NEW.last_operation_kind IN (
            'complete_restore', 'abort_restore'
        ) THEN
            -- Restore finish: the held pin exact against the
            -- fingerprint snapshot, sequence and device, the
            -- named row still complete, the pin cleared, and
            -- the elapsed time below the ratified pin ceiling
            -- of 2592000 seconds, so an expired pin under
            -- every valid policy is cleared by observe time
            -- first. State, settings, next sequence and
            -- watermark never move.
            pre_state_ok := ((
                target_id = NEW.last_operation_snapshot_id
                AND target_completed IS NOT NULL
                AND target_marked IS NULL
            ) IS TRUE);
            IF OLD.state_kind = 'not_configured'
                OR OLD.pin_snapshot_id IS NULL
                OR OLD.pin_snapshot_id
                    IS DISTINCT FROM
                        NEW.last_operation_snapshot_id
                OR OLD.pin_sequence
                    IS DISTINCT FROM NEW.last_operation_sequence
                OR OLD.pin_device_id
                    IS DISTINCT FROM NEW.last_operation_device_id
                OR NEW.pin_snapshot_id IS NOT NULL
                OR EXTRACT(EPOCH FROM NEW.last_event_at)
                    - EXTRACT(EPOCH FROM OLD.pin_started_at)
                    >= 2592000
                OR NEW.state_kind
                    IS DISTINCT FROM OLD.state_kind
                OR NEW.state_since
                    IS DISTINCT FROM OLD.state_since
                OR NEW.last_operation_outcome <> 'applied'
                OR (NEW.settings_mode, NEW.settings_network,
                        NEW.destination_id, NEW.destination_kind)
                    IS DISTINCT FROM (OLD.settings_mode,
                        OLD.settings_network, OLD.destination_id,
                        OLD.destination_kind)
                OR NEW.next_sequence <> OLD.next_sequence
                OR NEW.pruned_through_sequence
                    <> OLD.pruned_through_sequence
                OR NOT pre_state_ok
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSIF NEW.last_operation_kind = 'observe_time' THEN
            -- Observe time: the held pin exact against the
            -- fingerprint snapshot and sequence, the named row
            -- still complete, the pin cleared, and at least
            -- one second elapsed since the pin started, so a
            -- pin no valid policy could have expired yet is
            -- never cleared here. An observe time with no pin
            -- or an unexpired pin is the no-write no-change
            -- outcome and never reaches this update. State,
            -- settings, next sequence and watermark never move.
            pre_state_ok := ((
                target_id = NEW.last_operation_snapshot_id
                AND target_completed IS NOT NULL
                AND target_marked IS NULL
            ) IS TRUE);
            IF OLD.state_kind = 'not_configured'
                OR OLD.pin_snapshot_id IS NULL
                OR OLD.pin_snapshot_id
                    IS DISTINCT FROM
                        NEW.last_operation_snapshot_id
                OR OLD.pin_sequence
                    IS DISTINCT FROM NEW.last_operation_sequence
                OR NEW.pin_snapshot_id IS NOT NULL
                OR EXTRACT(EPOCH FROM NEW.last_event_at)
                    - EXTRACT(EPOCH FROM OLD.pin_started_at)
                    < 1
                OR NEW.state_kind
                    IS DISTINCT FROM OLD.state_kind
                OR NEW.state_since
                    IS DISTINCT FROM OLD.state_since
                OR NEW.last_operation_outcome <> 'applied'
                OR (NEW.settings_mode, NEW.settings_network,
                        NEW.destination_id, NEW.destination_kind)
                    IS DISTINCT FROM (OLD.settings_mode,
                        OLD.settings_network, OLD.destination_id,
                        OLD.destination_kind)
                OR NEW.next_sequence <> OLD.next_sequence
                OR NEW.pruned_through_sequence
                    <> OLD.pruned_through_sequence
                OR NOT pre_state_ok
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

CREATE OR REPLACE FUNCTION app.guard_notification_delivery_undeleted_refs()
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
    parent_xmin pg_catalog.xid;
    current_xid pg_catalog.xid := pg_catalog.pg_current_xact_id()::pg_catalog.xid;
BEGIN
    IF TG_OP = 'DELETE' OR TG_OP = 'UPDATE' THEN
        PERFORM app.guard_fail();
    ELSE
        SELECT state_kind, generation, source_kind,
                closure_outcome, created_at, xmin
            INTO parent_state, parent_generation, parent_source,
                parent_outcome, parent_created_at, parent_xmin
        FROM app.notification_deliveries
        WHERE delivery_id = NEW.delivery_id;
        IF parent_xmin IS NULL OR current_xid IS NULL
            OR parent_xmin IS DISTINCT FROM current_xid
            OR parent_state IS NULL
            OR parent_state IS DISTINCT FROM 'pending'
            OR parent_generation IS DISTINCT FROM 1
            OR parent_source IS DISTINCT FROM 'account_closure'
            OR parent_outcome IS DISTINCT FROM
                'some_objects_undeleted'
            OR parent_created_at IS NULL
            OR parent_created_at
                > pg_catalog.clock_timestamp() + interval '60 seconds'
            OR parent_created_at
                < pg_catalog.clock_timestamp() - interval '300 seconds'
        THEN
            PERFORM app.guard_fail();
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

COMMIT;
