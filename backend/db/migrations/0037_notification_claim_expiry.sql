-- DuetVault notification half-open lease boundary, slice 0037.
-- DRAFT / NHAP; disposable PG17 only. No grants, provider dispatch or gate claim.
-- docs/design-notes/postgres-schema-notification-claim-expiry.md
BEGIN;

DO $preflight$
BEGIN
    IF (SELECT count(*) FROM pg_catalog.pg_proc p
        JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname = 'app'
          AND p.proname = 'guard_notification_deliveries'
          AND p.pronargs = 0 AND p.prokind = 'f'
          AND p.prorettype = 'pg_catalog.trigger'::regtype
          AND p.proowner = 'duetvault_owner'::regrole
          AND NOT p.prosecdef AND NOT p.proisstrict
          AND NOT p.proleakproof AND p.provolatile = 'v'
          AND p.proparallel = 'u' AND p.prosupport = '0'::oid
          AND p.prolang = (SELECT oid FROM pg_catalog.pg_language WHERE lanname = 'plpgsql')
          AND p.proconfig IS NOT DISTINCT FROM
              ARRAY['search_path=' || pg_catalog.quote_ident('')]
          AND pg_catalog.md5(p.prosrc) = '719f051590a59b6b37c848c37c66415e'
          AND p.proacl IS NOT NULL
          AND (SELECT pg_catalog.array_agg(
                     a.grantee::regrole::text || ':' || a.privilege_type || ':' ||
                     a.is_grantable::text || ':' || a.grantor::regrole::text
                     ORDER BY a.grantee, a.privilege_type)
               FROM pg_catalog.aclexplode(p.proacl) a)
              = ARRAY['duetvault_owner:EXECUTE:false:duetvault_owner']) <> 1
        OR (SELECT count(*) FROM pg_catalog.pg_trigger t
            WHERE t.tgrelid = 'app.notification_deliveries'::regclass
              AND t.tgname = 'trg_notification_deliveries_guard'
              AND t.tgfoid = 'app.guard_notification_deliveries()'::regprocedure
              AND t.tgtype = 31 AND t.tgenabled = 'O'
              AND NOT t.tgisinternal AND t.tgqual IS NULL
              AND t.tgnargs = 0) <> 1 THEN
        RAISE EXCEPTION 'duetvault notification claim expiry preflight failed';
    END IF;
END;
$preflight$;

CREATE OR REPLACE FUNCTION app.guard_notification_deliveries()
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
            OR NEW.kind_recovery_consecutive_failures IS DISTINCT FROM OLD.kind_recovery_consecutive_failures
            OR NEW.kind_otp_purpose IS DISTINCT FROM OLD.kind_otp_purpose
            OR NEW.kind_otp_suppressed_burns IS DISTINCT FROM OLD.kind_otp_suppressed_burns
            OR NEW.kind_account_lock_phase IS DISTINCT FROM OLD.kind_account_lock_phase
            OR NEW.kind_pending_cancelled_by IS DISTINCT FROM OLD.kind_pending_cancelled_by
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
                            >= OLD.claim_expires_at
                        AND pg_catalog.clock_timestamp()
                            >= OLD.claim_expires_at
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
                OR NEW.last_operation_at >= OLD.claim_expires_at
                OR pg_catalog.clock_timestamp() >= OLD.claim_expires_at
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
                            >= OLD.claim_expires_at
                        AND pg_catalog.clock_timestamp()
                            >= OLD.claim_expires_at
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

COMMIT;
