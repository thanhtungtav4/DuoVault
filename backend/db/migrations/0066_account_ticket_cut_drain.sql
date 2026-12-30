-- Bounded source-specific signed-ticket expiry drain.
BEGIN;

-- Exact prior catalog/ACL fingerprint; ignores ledger contents.
DO $preflight$
DECLARE observed text;
BEGIN
    SELECT actual INTO observed FROM (
WITH ns AS (
    SELECT oid FROM pg_catalog.pg_namespace WHERE nspname = 'app'
), user_ns AS (
    SELECT oid, nspname, nspowner, nspacl
        FROM pg_catalog.pg_namespace
        WHERE nspname !~ '^pg_' AND nspname <> 'information_schema'
), acl_objects (kind, identity, owner_oid, privileges) AS (
    SELECT 'database', pg_catalog.jsonb_build_array('database'), d.datdba,
            COALESCE(d.datacl, pg_catalog.acldefault('d', d.datdba))
        FROM pg_catalog.pg_database AS d
        WHERE d.datname = pg_catalog.current_database()
    UNION ALL
    SELECT 'schema', pg_catalog.jsonb_build_array(n.nspname), n.nspowner,
            COALESCE(n.nspacl, pg_catalog.acldefault('n', n.nspowner))
        FROM user_ns AS n
    UNION ALL
    SELECT 'relation', pg_catalog.jsonb_build_array(n.nspname, c.relname),
            c.relowner, COALESCE(c.relacl, CASE WHEN c.relkind = 'S'
                THEN pg_catalog.acldefault('s', c.relowner)
                ELSE pg_catalog.acldefault('r', c.relowner) END)
        FROM pg_catalog.pg_class AS c JOIN user_ns AS n ON n.oid = c.relnamespace
        WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S')
    UNION ALL
    SELECT 'column', pg_catalog.jsonb_build_array(n.nspname, c.relname, a.attname),
            c.relowner, a.attacl
        FROM pg_catalog.pg_attribute AS a
        JOIN pg_catalog.pg_class AS c ON c.oid = a.attrelid
        JOIN user_ns AS n ON n.oid = c.relnamespace
        WHERE a.attnum > 0 AND NOT a.attisdropped AND a.attacl IS NOT NULL
    UNION ALL
    SELECT 'function', pg_catalog.jsonb_build_array(n.nspname, p.proname,
            pg_catalog.pg_get_function_identity_arguments(p.oid)),
            p.proowner, COALESCE(p.proacl, pg_catalog.acldefault('f', p.proowner))
        FROM pg_catalog.pg_proc AS p JOIN user_ns AS n ON n.oid = p.pronamespace
    UNION ALL
    SELECT 'type', pg_catalog.jsonb_build_array(n.nspname, t.typname),
            t.typowner, COALESCE(t.typacl, pg_catalog.acldefault('T', t.typowner))
        FROM pg_catalog.pg_type AS t JOIN user_ns AS n ON n.oid = t.typnamespace
    UNION ALL
    SELECT 'default', pg_catalog.jsonb_build_array(n.nspname,
            pg_catalog.pg_get_userbyid(d.defaclrole), d.defaclobjtype),
            d.defaclrole, d.defaclacl
        FROM pg_catalog.pg_default_acl AS d
        LEFT JOIN user_ns AS n ON n.oid = d.defaclnamespace
        WHERE d.defaclnamespace = 0 OR n.oid IS NOT NULL
), facts (fact) AS (
    SELECT pg_catalog.concat_ws('|', 'rel', c.relname, c.relkind,
            c.relrowsecurity, c.relforcerowsecurity,
            CASE WHEN c.relkind IN ('i', 'I')
                THEN pg_catalog.pg_get_indexdef(c.oid) END)
        FROM pg_catalog.pg_class AS c
        WHERE c.relnamespace = (SELECT oid FROM ns)
    UNION ALL
    SELECT pg_catalog.concat_ws('|', 'col', c.relname, a.attnum, a.attname,
            pg_catalog.format_type(a.atttypid, a.atttypmod), a.attnotnull,
            pg_catalog.pg_get_expr(d.adbin, d.adrelid))
        FROM pg_catalog.pg_class AS c
        JOIN pg_catalog.pg_attribute AS a ON a.attrelid = c.oid
        LEFT JOIN pg_catalog.pg_attrdef AS d
            ON d.adrelid = a.attrelid AND d.adnum = a.attnum
        WHERE c.relnamespace = (SELECT oid FROM ns)
            AND c.relkind NOT IN ('i', 'I')
            AND a.attnum > 0 AND NOT a.attisdropped
    UNION ALL
    SELECT pg_catalog.concat_ws('|', 'con', k.conrelid::pg_catalog.regclass,
            k.conname, k.convalidated, pg_catalog.pg_get_constraintdef(k.oid))
        FROM pg_catalog.pg_constraint AS k
        WHERE k.connamespace = (SELECT oid FROM ns)
    UNION ALL
    SELECT pg_catalog.concat_ws('|', 'trg', c.relname, t.tgenabled,
            pg_catalog.pg_get_triggerdef(t.oid))
        FROM pg_catalog.pg_class AS c
        JOIN pg_catalog.pg_trigger AS t ON t.tgrelid = c.oid
        WHERE c.relnamespace = (SELECT oid FROM ns) AND NOT t.tgisinternal
    UNION ALL
    SELECT pg_catalog.concat_ws('|', 'fn', p.proname,
            pg_catalog.pg_get_function_identity_arguments(p.oid), p.prosecdef,
            p.proconfig, pg_catalog.md5(p.prosrc))
        FROM pg_catalog.pg_proc AS p
        WHERE p.pronamespace = (SELECT oid FROM ns)
    UNION ALL
    SELECT pg_catalog.jsonb_build_array('acl-owner', a.kind, a.identity,
            CASE WHEN a.kind = 'database' THEN pg_catalog.jsonb_build_array('database-owner')
                ELSE pg_catalog.jsonb_build_array('role', pg_catalog.pg_get_userbyid(a.owner_oid)) END)::text
        FROM acl_objects AS a WHERE a.kind <> 'column'
    UNION ALL
    SELECT pg_catalog.jsonb_build_array('acl', a.kind, a.identity,
            CASE WHEN a.kind = 'database' AND x.grantor = a.owner_oid
                THEN pg_catalog.jsonb_build_array('database-owner')
                ELSE pg_catalog.jsonb_build_array('role', pg_catalog.pg_get_userbyid(x.grantor)) END,
            CASE WHEN x.grantee = 0 THEN pg_catalog.jsonb_build_array('public')
                WHEN a.kind = 'database' AND x.grantee = a.owner_oid THEN pg_catalog.jsonb_build_array('database-owner')
                ELSE pg_catalog.jsonb_build_array('role', pg_catalog.pg_get_userbyid(x.grantee)) END,
            x.privilege_type, x.is_grantable)::text
        FROM acl_objects AS a CROSS JOIN LATERAL pg_catalog.aclexplode(a.privileges) AS x
    UNION ALL
    SELECT pg_catalog.jsonb_build_array('rls-policy', n.nspname, c.relname,
            p.polname, p.polcmd, p.polpermissive,
            ARRAY(SELECT role_name FROM (
                SELECT CASE WHEN role_oid = 0 THEN NULL
                    ELSE pg_catalog.pg_get_userbyid(role_oid)::text END AS role_name
                FROM pg_catalog.unnest(p.polroles) AS roles(role_oid)
            ) AS names ORDER BY role_name COLLATE "C" NULLS FIRST),
            pg_catalog.pg_get_expr(p.polqual, p.polrelid),
            pg_catalog.pg_get_expr(p.polwithcheck, p.polrelid))::text
        FROM pg_catalog.pg_policy AS p
        JOIN pg_catalog.pg_class AS c ON c.oid = p.polrelid
        JOIN user_ns AS n ON n.oid = c.relnamespace
)
SELECT pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(
        COALESCE(pg_catalog.string_agg(fact, E'\n' ORDER BY fact COLLATE "C"), ''),
        'UTF8')), 'hex')
FROM facts ) AS pinned(actual);
    IF observed IS DISTINCT FROM
        '5ff0bbd856c94b7f2d7bf26f63422497f6da29d637a52fe00b6f791bbc5d1eb2' THEN
        RAISE EXCEPTION 'duetvault account cut alert preflight failed';
    END IF;
END;
$preflight$;

ALTER TABLE app.account_access_tickets ADD CONSTRAINT ck_account_access_tickets_closed_sets_0066 CHECK ((
        last_mutation_kind IS NULL
        OR last_mutation_kind IN (
            'issue', 'consume', 'finish', 'mark_revocation',
            'observe_time', 'purge_terminal', 'observe_cut_batch'
        )
    ) IS TRUE) NOT VALID;
ALTER TABLE app.account_access_tickets VALIDATE CONSTRAINT ck_account_access_tickets_closed_sets_0066;
ALTER TABLE app.account_access_tickets DROP CONSTRAINT ck_account_access_tickets_closed_sets;
ALTER TABLE app.account_access_tickets RENAME CONSTRAINT ck_account_access_tickets_closed_sets_0066 TO ck_account_access_tickets_closed_sets;

ALTER TABLE app.account_access_tickets ADD CONSTRAINT ck_account_access_tickets_mutation_matrix_0066
        CHECK ((
        created_at <= last_event_at
        AND ((last_mutation_kind IS NULL
                AND generation = 1
                AND next_sequence = 1
                AND created_at = last_event_at
                AND num_nonnulls(
                    last_mutation_operation_id,
                    last_mutation_ticket_id,
                    last_mutation_sequence
                ) = 0)
            OR (last_mutation_kind IN (
                    'issue', 'consume', 'finish'
                )
                AND generation >= 2
                AND num_nonnulls(
                    last_mutation_operation_id,
                    last_mutation_ticket_id,
                    last_mutation_sequence
                ) = 3
                AND last_mutation_sequence
                    = next_sequence - 1)
            OR (last_mutation_kind = 'mark_revocation'
                AND generation >= 2
                AND num_nonnulls(
                    last_mutation_operation_id,
                    last_mutation_sequence
                ) = 2
                AND last_mutation_ticket_id IS NULL
                AND last_mutation_sequence
                    = next_sequence - 1)
            OR (last_mutation_kind IN (
                    'observe_time', 'purge_terminal', 'observe_cut_batch'
                )
                AND generation >= 2
                AND num_nonnulls(
                    last_mutation_operation_id,
                    last_mutation_ticket_id,
                    last_mutation_sequence
                ) = 0))
    ) IS TRUE) NOT VALID;
ALTER TABLE app.account_access_tickets VALIDATE CONSTRAINT ck_account_access_tickets_mutation_matrix_0066;
ALTER TABLE app.account_access_tickets DROP CONSTRAINT ck_account_access_tickets_mutation_matrix;
ALTER TABLE app.account_access_tickets RENAME CONSTRAINT ck_account_access_tickets_mutation_matrix_0066 TO ck_account_access_tickets_mutation_matrix;

-- Append-only exact source-specific batch. The DB chooses the due rows
-- and clock after the canonical locks; the caller cannot select a later ticket.
CREATE TABLE app.account_ticket_cut_drain_batches (
    account_id uuid NOT NULL,
    resulting_generation bigint NOT NULL CHECK(resulting_generation BETWEEN 2 AND 1000000000),
    source_kind text NOT NULL,
    source_operation_id uuid NOT NULL,
    observed_at timestamptz NOT NULL,
    ticket_ids uuid[] NOT NULL CHECK(cardinality(ticket_ids) BETWEEN 1 AND 64 AND array_position(ticket_ids,NULL::uuid) IS NULL),
    PRIMARY KEY(account_id,resulting_generation),
    FOREIGN KEY(account_id) REFERENCES app.account_access_tickets(account_id),
    FOREIGN KEY(account_id,source_kind,source_operation_id)
      REFERENCES app.account_ticket_cut_obligations(account_id,source_kind,source_operation_id)
);
CREATE FUNCTION app.guard_account_ticket_cut_drain_batch() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
DECLARE h record; o record; observed timestamptz;
BEGIN
 IF TG_OP<>'INSERT' THEN PERFORM app.guard_fail(); END IF;
 PERFORM 1 FROM app.account_device_registries WHERE account_id=NEW.account_id FOR UPDATE;
 IF NOT FOUND THEN PERFORM app.guard_fail(); END IF;
 PERFORM 1 FROM app.account_locks WHERE account_id=NEW.account_id FOR SHARE;
 IF NOT FOUND THEN PERFORM app.guard_fail(); END IF;
 PERFORM 1 FROM app.account_closures WHERE account_id=NEW.account_id FOR SHARE;
 IF NOT FOUND THEN PERFORM app.guard_fail(); END IF;
 SELECT * INTO h FROM app.account_access_tickets WHERE account_id=NEW.account_id FOR UPDATE;
 IF NOT FOUND OR NEW.resulting_generation<>h.generation+1 THEN PERFORM app.guard_fail(); END IF;
 SELECT * INTO o FROM app.account_ticket_cut_obligations
   WHERE (account_id,source_kind,source_operation_id)=(NEW.account_id,NEW.source_kind,NEW.source_operation_id);
 IF NOT FOUND OR EXISTS(SELECT 1 FROM app.account_ticket_cut_expiry_receipts r
    WHERE (r.account_id,r.source_kind,r.source_operation_id)=(NEW.account_id,NEW.source_kind,NEW.source_operation_id))
    OR EXISTS(SELECT 1 FROM app.account_ticket_cut_alerts a
    WHERE (a.account_id,a.source_kind,a.source_operation_id)=(NEW.account_id,NEW.source_kind,NEW.source_operation_id) AND a.disposition='quarantine')
 THEN PERFORM app.guard_fail(); END IF;
 observed:=date_trunc('second',clock_timestamp());
 IF observed<h.last_event_at OR observed<o.observed_at THEN PERFORM app.guard_fail(); END IF;
 NEW.observed_at:=observed;
 NEW.ticket_ids:=ARRAY(SELECT t.ticket_id FROM app.account_access_ticket_entries t
    WHERE t.account_id=NEW.account_id AND t.sequence<=o.cutoff_sequence
      AND t.state_kind IN ('issued','in_flight') AND t.expires_at<=observed
    ORDER BY t.sequence LIMIT 64);
 IF cardinality(NEW.ticket_ids)=0 THEN PERFORM app.guard_fail(); END IF;
 RETURN NEW;
END;
$$;
CREATE TRIGGER trg_account_ticket_cut_drain_batch_guard BEFORE INSERT OR UPDATE OR DELETE ON app.account_ticket_cut_drain_batches
 FOR EACH ROW EXECUTE FUNCTION app.guard_account_ticket_cut_drain_batch();

CREATE FUNCTION app.account_ticket_cut_batch_trace(p_account uuid,p_generation bigint,p_at timestamptz) RETURNS boolean
 LANGUAGE sql STABLE SET search_path='' AS $$
 SELECT EXISTS(SELECT 1 FROM app.account_ticket_cut_drain_batches b
 WHERE b.account_id=p_account AND b.resulting_generation=p_generation AND b.observed_at=p_at
   AND NOT EXISTS(SELECT 1 FROM unnest(b.ticket_ids) AS selected(ticket_id)
      WHERE NOT EXISTS(SELECT 1 FROM app.account_access_ticket_entries t
       WHERE t.account_id=b.account_id AND t.ticket_id=selected.ticket_id
        AND t.state_at=b.observed_at AND (t.state_kind='expired'
            OR (t.state_kind='aborted' AND t.abort_cause='deadline' AND t.finish_sequence IS NULL)))));
$$;
CREATE FUNCTION app.validate_account_ticket_cut_drain_batch() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM app.account_access_tickets h
    WHERE h.account_id=NEW.account_id AND h.generation=NEW.resulting_generation
      AND h.last_mutation_kind='observe_cut_batch' AND h.last_event_at=NEW.observed_at)
    OR NOT app.account_ticket_cut_batch_trace(NEW.account_id,NEW.resulting_generation,NEW.observed_at)
 THEN PERFORM app.guard_fail(); END IF;
 RETURN NULL;
END;
$$;
CREATE CONSTRAINT TRIGGER trg_account_ticket_cut_drain_batch_valid AFTER INSERT ON app.account_ticket_cut_drain_batches
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION app.validate_account_ticket_cut_drain_batch();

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
                    'observe_time', 'purge_terminal', 'observe_cut_batch'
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
        ELSIF OLD.last_mutation_kind = 'observe_cut_batch' THEN
            trace_ok := app.account_ticket_cut_batch_trace(OLD.account_id,OLD.generation,OLD.last_event_at);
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
        ELSIF NEW.last_mutation_kind = 'observe_cut_batch' THEN
            prestate_ok := EXISTS (SELECT 1 FROM app.account_ticket_cut_drain_batches b
                WHERE b.account_id=NEW.account_id AND b.resulting_generation=NEW.generation
                  AND b.observed_at=NEW.last_event_at AND b.xmin=pg_current_xact_id()::xid);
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
    ELSIF head_kind IN ('observe_time','observe_cut_batch') THEN
        transition_ok :=
            (head_kind='observe_time' OR EXISTS(
                SELECT 1 FROM app.account_ticket_cut_drain_batches b
                JOIN app.account_access_tickets h ON h.account_id=b.account_id AND h.generation=b.resulting_generation
                WHERE b.account_id=NEW.account_id AND b.observed_at=head_event_at
                  AND NEW.ticket_id=ANY(b.ticket_ids) AND b.xmin=pg_current_xact_id()::xid))
            AND OLD.expires_at <= head_event_at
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

CREATE OR REPLACE FUNCTION app.validate_account_access_tickets()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    acct uuid;
    h record;
    floor_total bigint;
BEGIN
    IF TG_OP = 'DELETE' THEN
        acct := OLD.account_id;
    ELSE
        acct := NEW.account_id;
    END IF;
    SELECT * INTO h
    FROM app.account_access_tickets
    WHERE account_id = acct;
    IF h.account_id IS NULL THEN
        PERFORM app.guard_fail();
    END IF;
    SELECT 1 + count(*)
        INTO floor_total
    FROM app.account_access_ticket_entries
    WHERE account_id = acct;
    SELECT floor_total + count(*) INTO floor_total
    FROM app.account_access_ticket_entries
    WHERE account_id = acct
        AND consume_sequence IS NOT NULL;
    SELECT floor_total + count(*) INTO floor_total
    FROM app.account_access_ticket_entries
    WHERE account_id = acct
        AND finish_sequence IS NOT NULL;
    SELECT floor_total + count(*) INTO floor_total
    FROM app.account_access_ticket_revocation_marks
    WHERE account_id = acct;
    IF h.generation < floor_total THEN
        PERFORM app.guard_fail();
    END IF;
    IF EXISTS (
        WITH sequenced AS (
            SELECT sequence AS seq, issued_at AS at
            FROM app.account_access_ticket_entries
            WHERE account_id = acct
            UNION ALL
            SELECT consume_sequence, consumed_at
            FROM app.account_access_ticket_entries
            WHERE account_id = acct
                AND consume_sequence IS NOT NULL
            UNION ALL
            SELECT finish_sequence, state_at
            FROM app.account_access_ticket_entries
            WHERE account_id = acct
                AND finish_sequence IS NOT NULL
            UNION ALL
            SELECT sequence, recorded_at
            FROM app.account_access_ticket_revocation_marks
            WHERE account_id = acct
        )
        SELECT 1
        FROM sequenced
        WHERE seq >= h.next_sequence
            OR at < h.created_at
            OR at > h.last_event_at
    ) OR EXISTS (
        WITH sequenced AS (
            SELECT sequence AS seq, issued_at AS at
            FROM app.account_access_ticket_entries
            WHERE account_id = acct
            UNION ALL
            SELECT consume_sequence, consumed_at
            FROM app.account_access_ticket_entries
            WHERE account_id = acct
                AND consume_sequence IS NOT NULL
            UNION ALL
            SELECT finish_sequence, state_at
            FROM app.account_access_ticket_entries
            WHERE account_id = acct
                AND finish_sequence IS NOT NULL
            UNION ALL
            SELECT sequence, recorded_at
            FROM app.account_access_ticket_revocation_marks
            WHERE account_id = acct
        )
        SELECT 1
        FROM sequenced AS earlier
        JOIN sequenced AS later
            ON later.seq > earlier.seq
            AND later.at < earlier.at
    ) OR (
        WITH sequenced AS (
            SELECT sequence AS seq
            FROM app.account_access_ticket_entries
            WHERE account_id = acct
            UNION ALL
            SELECT consume_sequence
            FROM app.account_access_ticket_entries
            WHERE account_id = acct
                AND consume_sequence IS NOT NULL
            UNION ALL
            SELECT finish_sequence
            FROM app.account_access_ticket_entries
            WHERE account_id = acct
                AND finish_sequence IS NOT NULL
            UNION ALL
            SELECT sequence
            FROM app.account_access_ticket_revocation_marks
            WHERE account_id = acct
        )
        SELECT count(*) <> count(DISTINCT seq)
        FROM sequenced
    ) THEN
        PERFORM app.guard_fail();
    END IF;
    IF EXISTS (
        SELECT 1
        FROM app.account_access_ticket_entries
        WHERE account_id = acct
            AND (issued_at < h.created_at
                OR issued_at > h.last_event_at
                OR expires_at
                    <> issued_at
                        + h.policy_ttl_secs
                            * interval '1 second'
                OR (range_len IS NOT NULL
                    AND range_len
                        > h.policy_max_range_bytes)
                OR (state_at IS NOT NULL
                    AND state_at > h.last_event_at)
                OR (consumed_at IS NOT NULL
                    AND consumed_at > h.last_event_at)
                OR (consume_valid_until IS NOT NULL
                    AND consume_valid_until
                        > consume_observed_at
                            + h.policy_ttl_secs
                                * interval '1 second')
                OR (destructive_valid_until IS NOT NULL
                    AND destructive_valid_until
                        > destructive_observed_at
                            + h.policy_ttl_secs
                                * interval '1 second'))
    ) THEN
        PERFORM app.guard_fail();
    END IF;
    IF EXISTS (
        SELECT 1
        FROM app.account_access_ticket_entries AS entry_row
        CROSS JOIN LATERAL (
            SELECT count(*) AS account_total,
                count(*) FILTER (
                    WHERE other_row.device_id
                            = entry_row.device_id
                        AND other_row.space_id
                            = entry_row.space_id
                ) AS device_space_total
            FROM app.account_access_ticket_entries
                AS other_row
            WHERE other_row.account_id = acct
                AND other_row.sequence
                    <= entry_row.sequence
                AND other_row.issued_at
                    <= entry_row.issued_at
                AND entry_row.issued_at
                    < other_row.expires_at
                        AND (other_row.state_kind IN (
                                'issued', 'in_flight',
                                'expired'
                            )
                            OR (other_row.state_kind
                                    IN ('completed', 'aborted')
                                AND other_row.abort_cause
                                    IS DISTINCT FROM
                                        'revoked_immediate'
                                AND other_row.abort_cause
                                    IS DISTINCT FROM
                                        'deadline'
                                AND other_row.finish_sequence
                                    > entry_row.sequence)
                            OR (other_row.state_kind
                                    = 'aborted'
                                AND other_row.abort_cause
                                    = 'deadline'
                                AND (other_row
                                        .finish_sequence
                                        IS NULL
                                    OR other_row
                                        .finish_sequence
                                        > entry_row
                                            .sequence))
                            OR (other_row.state_kind
                                    = 'aborted'
                                AND other_row.abort_cause
                                    = 'revoked_immediate'
                                AND EXISTS (
                                    SELECT 1
                                    FROM app
                                        .account_access_ticket_revocation_marks
                                        AS mark_row
                                    WHERE mark_row.account_id
                                            = acct
                                        AND mark_row.sequence
                                            > other_row
                                                .sequence
                                        AND mark_row.sequence
                                            > entry_row
                                                .sequence
                                        AND other_row
                                                .consume_sequence
                                            < mark_row.sequence
                                        AND mark_row.recorded_at
                                            = other_row
                                                .state_at
                                        AND (mark_row.scope_kind
                                                = 'account'
                                            OR (mark_row
                                                    .scope_kind
                                                    IN (
                                                        'member',
                                                        'space_locked'
                                                    )
                                                AND mark_row
                                                        .scope_space_id
                                                    = other_row
                                                        .space_id)
                                            OR (mark_row
                                                    .scope_kind
                                                    = 'device'
                                                AND mark_row
                                                        .scope_device_id
                                                    = other_row
                                                        .device_id))
                                        AND NOT EXISTS (
                                            SELECT 1
                                            FROM app
                                                .account_access_ticket_mark_charges
                                                AS charge_row
                                            WHERE charge_row
                                                    .account_id
                                                    = acct
                                                AND charge_row
                                                        .mark_sequence
                                                    = mark_row
                                                        .sequence
                                                AND charge_row
                                                        .ticket_id
                                                    = other_row
                                                        .ticket_id
                                        ))
                                AND NOT EXISTS (
                                    SELECT 1
                                    FROM app
                                        .account_access_ticket_revocation_marks
                                        AS mark_row
                                    WHERE mark_row.account_id
                                            = acct
                                        AND mark_row.sequence
                                            > other_row
                                                .sequence
                                        AND mark_row.sequence
                                            <= entry_row
                                                .sequence
                                        AND other_row
                                                .consume_sequence
                                            < mark_row.sequence
                                        AND mark_row.recorded_at
                                            = other_row
                                                .state_at
                                        AND (mark_row.scope_kind
                                                = 'account'
                                            OR (mark_row
                                                    .scope_kind
                                                    IN (
                                                        'member',
                                                        'space_locked'
                                                    )
                                                AND mark_row
                                                        .scope_space_id
                                                    = other_row
                                                        .space_id)
                                            OR (mark_row
                                                    .scope_kind
                                                    = 'device'
                                                AND mark_row
                                                        .scope_device_id
                                                    = other_row
                                                        .device_id))
                                        AND NOT EXISTS (
                                            SELECT 1
                                            FROM app
                                                .account_access_ticket_mark_charges
                                                AS charge_row
                                            WHERE charge_row
                                                    .account_id
                                                    = acct
                                                AND charge_row
                                                        .mark_sequence
                                                    = mark_row
                                                        .sequence
                                                AND charge_row
                                                        .ticket_id
                                                    = other_row
                                                        .ticket_id
                                        )))
                            OR (other_row.state_kind
                                    = 'revoked'
                                AND EXISTS (
                                    SELECT 1
                                    FROM app
                                        .account_access_ticket_revocation_marks
                                        AS mark_row
                                    WHERE mark_row.account_id
                                            = acct
                                        AND mark_row.sequence
                                            > other_row
                                                .sequence
                                        AND mark_row.sequence
                                            > entry_row
                                                .sequence
                                        AND mark_row.scope_kind
                                            IN (
                                                'account',
                                                'space_locked'
                                            )
                                        AND mark_row.recorded_at
                                            = other_row
                                                .state_at
                                        AND (mark_row.scope_kind
                                                = 'account'
                                            OR mark_row
                                                    .scope_space_id
                                                = other_row
                                                    .space_id))
                                AND NOT EXISTS (
                                    SELECT 1
                                    FROM app
                                        .account_access_ticket_revocation_marks
                                        AS mark_row
                                    WHERE mark_row.account_id
                                            = acct
                                        AND mark_row.sequence
                                            > other_row
                                                .sequence
                                        AND mark_row.sequence
                                            <= entry_row
                                                .sequence
                                        AND mark_row.scope_kind
                                            IN (
                                                'account',
                                                'space_locked'
                                            )
                                        AND mark_row.recorded_at
                                            = other_row
                                                .state_at
                                        AND (mark_row.scope_kind
                                                = 'account'
                                            OR mark_row
                                                    .scope_space_id
                                                = other_row
                                                    .space_id))))
        ) AS outstanding_row
        WHERE entry_row.account_id = acct
            AND (outstanding_row.account_total
                    > h.policy_max_outstanding_per_account
                OR outstanding_row.device_space_total
                    > h.policy_max_outstanding_per_device_space
                OR (SELECT count(*)
                    FROM app.account_access_ticket_entries
                        AS other_row
                    WHERE other_row.account_id = acct
                        AND other_row.issued_at
                            <= entry_row.issued_at
                        AND other_row.issued_at
                            > entry_row.issued_at
                                - interval '60 seconds')
                    > h.policy_max_issued_per_minute)
    ) THEN
        PERFORM app.guard_fail();
    END IF;
    IF EXISTS (
        SELECT 1
        FROM app.account_access_ticket_entries AS entry_row
        JOIN app.account_access_ticket_revocation_marks
            AS mark_row
            ON mark_row.account_id = entry_row.account_id
            AND mark_row.sequence < entry_row.sequence
        WHERE entry_row.account_id = acct
            AND ((mark_row.scope_kind = 'device'
                    AND mark_row.scope_device_id
                        = entry_row.device_id)
                OR (mark_row.scope_kind = 'member'
                    AND mark_row.scope_space_id
                        = entry_row.space_id
                    AND entry_row.fence_membership_version
                        <= mark_row.fence_membership_version
                    AND entry_row.fence_epoch
                        <= mark_row.fence_epoch)
                OR (mark_row.scope_kind = 'account'
                    AND NOT EXISTS (
                        SELECT 1
                        FROM app
                            .account_access_ticket_revocation_marks
                            AS unlock_row
                        WHERE unlock_row.account_id = acct
                            AND unlock_row.scope_kind
                                = 'account_unlock'
                            AND unlock_row.sequence
                                > mark_row.sequence
                            AND unlock_row.sequence
                                < entry_row.sequence
                    ))
                OR (mark_row.scope_kind = 'space_locked'
                    AND mark_row.scope_space_id
                        = entry_row.space_id
                    AND entry_row.fence_epoch
                        <= mark_row.fence_epoch
                    AND entry_row.fence_state_version
                        <= mark_row.fence_state_version))
    ) THEN
        PERFORM app.guard_fail();
    END IF;
    IF EXISTS (
        SELECT 1
        FROM app.account_access_ticket_entries AS entry_row
        JOIN app.account_access_ticket_revocation_marks
            AS mark_row
            ON mark_row.account_id = entry_row.account_id
            AND mark_row.sequence > entry_row.sequence
            AND mark_row.scope_kind IN (
                'account', 'space_locked'
            )
            AND (mark_row.scope_kind = 'account'
                OR mark_row.scope_space_id
                    = entry_row.space_id)
        WHERE entry_row.account_id = acct
            AND (entry_row.state_kind IN (
                    'issued', 'in_flight'
                )
                OR entry_row.consume_sequence
                    > mark_row.sequence
                OR entry_row.finish_sequence
                    > mark_row.sequence
                OR entry_row.state_at > mark_row.recorded_at)
    ) THEN
        PERFORM app.guard_fail();
    END IF;
    IF EXISTS (
        SELECT 1
        FROM app.account_access_ticket_entries AS entry_row
        WHERE entry_row.account_id = acct
            AND ((entry_row.state_kind = 'revoked'
                    AND NOT EXISTS (
                        SELECT 1
                        FROM app
                            .account_access_ticket_revocation_marks
                            AS mark_row
                        WHERE mark_row.account_id = acct
                            AND mark_row.sequence
                                > entry_row.sequence
                            AND mark_row.scope_kind IN (
                                'account', 'space_locked'
                            )
                            AND mark_row.recorded_at
                                = entry_row.state_at
                            AND (mark_row.scope_kind
                                    = 'account'
                                OR mark_row.scope_space_id
                                    = entry_row.space_id)
                    ))
                OR (entry_row.state_kind = 'aborted'
                    AND entry_row.abort_cause
                        = 'revoked_immediate'
                    AND NOT EXISTS (
                        SELECT 1
                        FROM app
                            .account_access_ticket_revocation_marks
                            AS mark_row
                        WHERE mark_row.account_id = acct
                            AND mark_row.sequence
                                > entry_row.sequence
                            AND entry_row.consume_sequence
                                < mark_row.sequence
                            AND mark_row.recorded_at
                                = entry_row.state_at
                            AND (mark_row.scope_kind
                                    = 'account'
                                OR (mark_row.scope_kind IN (
                                        'member',
                                        'space_locked'
                                    )
                                    AND mark_row
                                            .scope_space_id
                                        = entry_row.space_id)
                                OR (mark_row.scope_kind
                                        = 'device'
                                    AND mark_row
                                            .scope_device_id
                                        = entry_row
                                            .device_id))
                            AND NOT EXISTS (
                                SELECT 1
                                FROM app
                                    .account_access_ticket_mark_charges
                                    AS charge_row
                                WHERE charge_row.account_id
                                        = acct
                                    AND charge_row
                                            .mark_sequence
                                        = mark_row.sequence
                                    AND charge_row.ticket_id
                                        = entry_row.ticket_id
                            )
                    )))
    ) THEN
        PERFORM app.guard_fail();
    END IF;
    IF EXISTS (
        SELECT 1
        FROM app.account_access_ticket_revocation_marks
        WHERE account_id = acct
            AND (recorded_at < h.created_at
                OR recorded_at > h.last_event_at)
    ) OR EXISTS (
        SELECT 1
        FROM app.account_access_ticket_mark_served
            AS served_row
        JOIN app.account_access_ticket_revocation_marks
            AS mark_row
            ON mark_row.account_id = served_row.account_id
            AND mark_row.sequence = served_row.mark_sequence
        LEFT JOIN app.account_access_ticket_entries
            AS entry_row
            ON entry_row.account_id = served_row.account_id
            AND entry_row.ticket_id = served_row.ticket_id
        WHERE served_row.account_id = acct
            AND (mark_row.scope_kind = 'account_unlock'
                OR served_row.served_bytes
                    > h.policy_max_range_bytes
                OR (entry_row.ticket_id IS NOT NULL
                    AND (entry_row.sequence
                            >= mark_row.sequence
                        OR NOT (mark_row.scope_kind
                                = 'account'
                            OR (mark_row.scope_kind IN (
                                    'member',
                                    'space_locked'
                                )
                                AND mark_row.scope_space_id
                                    = entry_row.space_id)
                            OR (mark_row.scope_kind
                                    = 'device'
                                AND mark_row
                                        .scope_device_id
                                    = entry_row.device_id))
                        OR entry_row.consume_sequence IS NULL
                        OR entry_row.consume_sequence
                            >= mark_row.sequence
                        OR entry_row.finish_sequence
                            < mark_row.sequence
                        OR (entry_row.finish_sequence IS NULL
                            AND entry_row.state_kind IN (
                                'completed', 'aborted'
                            )
                            AND entry_row.state_at
                                < mark_row.recorded_at)
                        OR served_row.served_bytes
                            > COALESCE(
                                entry_row.range_len, 0))))
    ) OR EXISTS (
        SELECT 1
        FROM app.account_access_ticket_mark_charges
            AS charge_row
        JOIN app.account_access_ticket_revocation_marks
            AS mark_row
            ON mark_row.account_id = charge_row.account_id
            AND mark_row.sequence = charge_row.mark_sequence
        LEFT JOIN app.account_access_ticket_entries
            AS entry_row
            ON entry_row.account_id = charge_row.account_id
            AND entry_row.ticket_id = charge_row.ticket_id
        WHERE charge_row.account_id = acct
            AND (mark_row.scope_kind NOT IN (
                    'member', 'device'
                )
                OR charge_row.charge_bytes
                    > h.policy_max_range_bytes
                OR (entry_row.ticket_id IS NOT NULL
                    AND (entry_row.sequence
                            >= mark_row.sequence
                        OR NOT (
                            (mark_row.scope_kind = 'member'
                                AND mark_row.scope_space_id
                                    = entry_row.space_id)
                            OR (mark_row.scope_kind
                                    = 'device'
                                AND mark_row
                                        .scope_device_id
                                    = entry_row.device_id))
                        OR entry_row.consume_sequence IS NULL
                        OR charge_row.device_id
                            <> entry_row.device_id
                        OR charge_row.space_id
                            <> entry_row.space_id
                        OR charge_row.membership_version
                            <> entry_row
                                .fence_membership_version
                        OR charge_row.epoch
                            <> entry_row.fence_epoch
                        OR charge_row.charge_bytes
                            > COALESCE(
                                entry_row.range_len, 0))))
    ) OR EXISTS (
        SELECT 1
        FROM app.account_access_ticket_mark_charges
        WHERE account_id = acct
        GROUP BY mark_sequence
        HAVING sum(charge_bytes)
            > h.policy_post_revocation_max_bytes_per_account
    ) OR EXISTS (
        SELECT 1
        FROM app.account_access_ticket_mark_charges
        WHERE account_id = acct
        GROUP BY mark_sequence, device_id, space_id,
            membership_version, epoch
        HAVING sum(charge_bytes)
            > h.policy_post_revocation_max_bytes_per_device_space
    ) THEN
        PERFORM app.guard_fail();
    END IF;
    IF EXISTS (
        SELECT 1
        FROM app.account_access_ticket_entries AS entry_row
        JOIN app.account_access_ticket_revocation_marks
            AS mark_row
            ON mark_row.account_id = entry_row.account_id
            AND mark_row.sequence > entry_row.sequence
            AND mark_row.scope_kind IN ('member', 'device')
            AND ((mark_row.scope_kind = 'member'
                    AND mark_row.scope_space_id
                        = entry_row.space_id)
                OR (mark_row.scope_kind = 'device'
                    AND mark_row.scope_device_id
                        = entry_row.device_id))
        LEFT JOIN app.account_access_ticket_mark_charges
            AS charge_row
            ON charge_row.account_id = entry_row.account_id
            AND charge_row.mark_sequence = mark_row.sequence
            AND charge_row.ticket_id = entry_row.ticket_id
        LEFT JOIN app.account_access_ticket_mark_served
            AS served_row
            ON served_row.account_id = entry_row.account_id
            AND served_row.mark_sequence = mark_row.sequence
            AND served_row.ticket_id = entry_row.ticket_id
        WHERE entry_row.account_id = acct
            AND ((entry_row.consume_sequence IS NULL
                    AND charge_row.ticket_id IS NOT NULL)
                OR (entry_row.consume_sequence
                        > mark_row.sequence
                    AND (entry_row.operation_kind <> 'read'
                        OR charge_row.ticket_id IS NULL
                        OR charge_row.charge_bytes
                            <> COALESCE(
                                entry_row.range_len, 0)))
                OR (entry_row.consume_sequence
                        < mark_row.sequence
                    AND entry_row.finish_sequence
                        < mark_row.sequence
                    AND charge_row.ticket_id IS NOT NULL)
                OR (entry_row.consume_sequence
                        < mark_row.sequence
                    AND charge_row.ticket_id IS NOT NULL
                    AND entry_row.state_kind IN (
                        'completed', 'aborted'
                    )
                    AND entry_row.state_at
                        < mark_row.recorded_at)
                OR (entry_row.consume_sequence
                        < mark_row.sequence
                    AND (entry_row.finish_sequence IS NULL
                        OR entry_row.finish_sequence
                            >= mark_row.sequence)
                    AND charge_row.ticket_id IS NOT NULL
                    AND charge_row.charge_bytes
                        <> COALESCE(entry_row.range_len, 0)
                            - COALESCE(
                                served_row.served_bytes, 0)
                    AND (entry_row.finish_sequence
                            IS NOT NULL
                        OR entry_row.state_kind
                            = 'in_flight'
                        OR served_row.ticket_id IS NOT NULL
                        OR (entry_row.state_kind IN (
                                'completed', 'aborted'
                            )
                            AND entry_row.state_at
                                >= mark_row.recorded_at)))
                OR (entry_row.consume_sequence
                        < mark_row.sequence
                    AND (entry_row.finish_sequence IS NULL
                        OR entry_row.finish_sequence
                            >= mark_row.sequence)
                    AND charge_row.ticket_id IS NULL
                    AND NOT (entry_row.state_kind = 'aborted'
                        AND entry_row.abort_cause
                            = 'revoked_immediate'
                        AND entry_row.state_at
                            = mark_row.recorded_at)
                    AND (entry_row.finish_sequence
                            IS NOT NULL
                        OR entry_row.state_kind
                            = 'in_flight'
                        OR served_row.ticket_id IS NOT NULL
                        OR (entry_row.state_kind IN (
                                'completed', 'aborted'
                            )
                            AND entry_row.state_at
                                > mark_row.recorded_at))))
    ) THEN
        PERFORM app.guard_fail();
    END IF;
    IF EXISTS (
        SELECT 1
        FROM app.account_access_ticket_entries AS entry_row
        JOIN app.account_access_ticket_revocation_marks
            AS mark_row
            ON mark_row.account_id = entry_row.account_id
            AND mark_row.sequence > entry_row.sequence
            AND mark_row.scope_kind IN ('member', 'device')
            AND ((mark_row.scope_kind = 'member'
                    AND mark_row.scope_space_id
                        = entry_row.space_id)
                OR (mark_row.scope_kind = 'device'
                    AND mark_row.scope_device_id
                        = entry_row.device_id))
        WHERE entry_row.account_id = acct
            AND entry_row.consume_sequence < mark_row.sequence
            AND (entry_row.finish_sequence IS NULL
                OR entry_row.finish_sequence
                    >= mark_row.sequence)
            AND entry_row.state_kind = 'aborted'
            AND entry_row.abort_cause = 'revoked_immediate'
            AND entry_row.state_at = mark_row.recorded_at
            AND NOT EXISTS (
                SELECT 1
                FROM app.account_access_ticket_mark_charges
                    AS charge_row
                WHERE charge_row.account_id = acct
                    AND charge_row.mark_sequence
                        = mark_row.sequence
                    AND charge_row.ticket_id
                        = entry_row.ticket_id
            )
            AND NOT EXISTS (
                SELECT 1
                FROM app.account_access_ticket_revocation_marks
                    AS earlier_row
                WHERE earlier_row.account_id = acct
                    AND earlier_row.sequence
                        < mark_row.sequence
                    AND earlier_row.sequence
                        > entry_row.sequence
                    AND entry_row.consume_sequence
                        < earlier_row.sequence
                    AND earlier_row.recorded_at
                        = mark_row.recorded_at
                    AND (earlier_row.scope_kind = 'account'
                        OR (earlier_row.scope_kind IN (
                                'member', 'space_locked'
                            )
                            AND earlier_row.scope_space_id
                                = entry_row.space_id)
                        OR (earlier_row.scope_kind = 'device'
                            AND earlier_row.scope_device_id
                                = entry_row.device_id))
                    AND NOT EXISTS (
                        SELECT 1
                        FROM app
                            .account_access_ticket_mark_charges
                            AS charge_row
                        WHERE charge_row.account_id = acct
                            AND charge_row.mark_sequence
                                = earlier_row.sequence
                            AND charge_row.ticket_id
                                = entry_row.ticket_id
                    )
            )
            AND (SELECT COALESCE(
                        sum(charge_row.charge_bytes), 0)
                    FROM app
                        .account_access_ticket_mark_charges
                        AS charge_row
                    LEFT JOIN app
                        .account_access_ticket_entries
                        AS other_row
                        ON other_row.account_id
                            = charge_row.account_id
                        AND other_row.ticket_id
                            = charge_row.ticket_id
                    WHERE charge_row.account_id = acct
                        AND charge_row.mark_sequence
                            = mark_row.sequence
                        AND (other_row.ticket_id IS NULL
                            OR NOT (other_row.sequence
                                    > entry_row.sequence
                                OR other_row
                                        .consume_sequence
                                    > mark_row.sequence)))
                + COALESCE(entry_row.range_len, 0)
                - COALESCE((
                    SELECT served_bytes
                    FROM app
                        .account_access_ticket_mark_served
                    WHERE account_id = acct
                        AND mark_sequence
                            = mark_row.sequence
                        AND ticket_id = entry_row.ticket_id
                ), 0)
                <= h.policy_post_revocation_max_bytes_per_account
            AND (SELECT COALESCE(
                        sum(charge_row.charge_bytes), 0)
                    FROM app
                        .account_access_ticket_mark_charges
                        AS charge_row
                    LEFT JOIN app
                        .account_access_ticket_entries
                        AS other_row
                        ON other_row.account_id
                            = charge_row.account_id
                        AND other_row.ticket_id
                            = charge_row.ticket_id
                    WHERE charge_row.account_id = acct
                        AND charge_row.mark_sequence
                            = mark_row.sequence
                        AND charge_row.device_id
                            = entry_row.device_id
                        AND charge_row.space_id
                            = entry_row.space_id
                        AND charge_row.membership_version
                            = entry_row
                                .fence_membership_version
                        AND charge_row.epoch
                            = entry_row.fence_epoch
                        AND (other_row.ticket_id IS NULL
                            OR NOT (other_row.sequence
                                    > entry_row.sequence
                                OR other_row
                                        .consume_sequence
                                    > mark_row.sequence)))
                + COALESCE(entry_row.range_len, 0)
                - COALESCE((
                    SELECT served_bytes
                    FROM app
                        .account_access_ticket_mark_served
                    WHERE account_id = acct
                        AND mark_sequence
                            = mark_row.sequence
                        AND ticket_id = entry_row.ticket_id
                ), 0)
                <= h.policy_post_revocation_max_bytes_per_device_space
    ) THEN
        PERFORM app.guard_fail();
    END IF;
    IF EXISTS (
        SELECT 1
        FROM app.account_access_ticket_entries AS entry_row
        WHERE entry_row.account_id = acct
            AND (NOT EXISTS (
                    SELECT 1
                    FROM app.account_access_ticket_refs
                    WHERE account_id = acct
                        AND ticket_id = entry_row.ticket_id
                )
                OR NOT EXISTS (
                    SELECT 1
                    FROM app.account_access_ticket_refs
                    WHERE account_id = acct
                        AND operation_id
                            = entry_row.issue_operation_id
                )
                OR (entry_row.consume_operation_id IS NOT NULL
                    AND NOT EXISTS (
                        SELECT 1
                        FROM app.account_access_ticket_refs
                        WHERE account_id = acct
                            AND operation_id
                                = entry_row
                                    .consume_operation_id
                    ))
                OR (entry_row.finish_operation_id IS NOT NULL
                    AND NOT EXISTS (
                        SELECT 1
                        FROM app.account_access_ticket_refs
                        WHERE account_id = acct
                            AND operation_id
                                = entry_row
                                    .finish_operation_id
                    )))
    ) OR EXISTS (
        SELECT 1
        FROM app.account_access_ticket_revocation_marks
            AS mark_row
        WHERE mark_row.account_id = acct
            AND NOT EXISTS (
                SELECT 1
                FROM app.account_access_ticket_refs
                WHERE account_id = acct
                    AND operation_id = mark_row.operation_id
            )
    ) THEN
        PERFORM app.guard_fail();
    END IF;
    IF h.last_mutation_kind IS NULL THEN
        IF EXISTS (
            SELECT 1
            FROM app.account_access_ticket_entries
            WHERE account_id = acct
        ) OR EXISTS (
            SELECT 1
            FROM app.account_access_ticket_revocation_marks
            WHERE account_id = acct
        ) OR EXISTS (
            SELECT 1
            FROM app.account_access_ticket_mark_served
            WHERE account_id = acct
        ) OR EXISTS (
            SELECT 1
            FROM app.account_access_ticket_mark_charges
            WHERE account_id = acct
        ) OR EXISTS (
            SELECT 1
            FROM app.account_access_ticket_refs
            WHERE account_id = acct
        ) THEN
            PERFORM app.guard_fail();
        END IF;
    ELSIF h.last_mutation_kind = 'issue' THEN
        IF NOT (EXISTS (
            SELECT 1
            FROM app.account_access_ticket_entries
            WHERE account_id = acct
                AND sequence = h.last_mutation_sequence
                AND ticket_id = h.last_mutation_ticket_id
                AND issue_operation_id
                    = h.last_mutation_operation_id
                AND issued_at = h.last_event_at
                AND state_kind = 'issued'
        )) THEN
            PERFORM app.guard_fail();
        END IF;
    ELSIF h.last_mutation_kind = 'consume' THEN
        IF NOT (EXISTS (
            SELECT 1
            FROM app.account_access_ticket_entries
            WHERE account_id = acct
                AND ticket_id = h.last_mutation_ticket_id
                AND consume_sequence
                    = h.last_mutation_sequence
                AND consume_operation_id
                    = h.last_mutation_operation_id
                AND consumed_at = h.last_event_at
                AND state_kind = 'in_flight'
        )) THEN
            PERFORM app.guard_fail();
        END IF;
    ELSIF h.last_mutation_kind = 'finish' THEN
        IF NOT (EXISTS (
            SELECT 1
            FROM app.account_access_ticket_entries
            WHERE account_id = acct
                AND ticket_id = h.last_mutation_ticket_id
                AND finish_sequence
                    = h.last_mutation_sequence
                AND finish_operation_id
                    = h.last_mutation_operation_id
                AND state_at = h.last_event_at
                AND state_kind IN ('completed', 'aborted')
        )) THEN
            PERFORM app.guard_fail();
        END IF;
    ELSIF h.last_mutation_kind = 'mark_revocation' THEN
        IF NOT (EXISTS (
            SELECT 1
            FROM app.account_access_ticket_revocation_marks
            WHERE account_id = acct
                AND sequence = h.last_mutation_sequence
                AND operation_id
                    = h.last_mutation_operation_id
                AND recorded_at = h.last_event_at
        )) THEN
            PERFORM app.guard_fail();
        END IF;
    ELSIF h.last_mutation_kind = 'observe_cut_batch' THEN
        IF NOT app.account_ticket_cut_batch_trace(h.account_id,h.generation,h.last_event_at)
        THEN PERFORM app.guard_fail(); END IF;
    ELSIF h.last_mutation_kind = 'observe_time' THEN
        IF NOT (EXISTS (
            SELECT 1
            FROM app.account_access_ticket_entries
            WHERE account_id = acct
                AND state_at = h.last_event_at
                AND ((state_kind = 'expired')
                    OR (state_kind = 'aborted'
                        AND abort_cause = 'deadline'
                        AND finish_sequence IS NULL))
        )) OR EXISTS (
            SELECT 1
            FROM app.account_access_ticket_entries
            WHERE account_id = acct
                AND state_kind IN ('issued', 'in_flight')
                AND expires_at <= h.last_event_at
        ) THEN
            PERFORM app.guard_fail();
        END IF;
    ELSE
        IF EXISTS (
            SELECT 1
            FROM app.account_access_ticket_entries
            WHERE account_id = acct
                AND state_kind IN (
                    'completed', 'aborted', 'expired',
                    'revoked'
                )
                AND expires_at <= h.last_event_at
                AND issued_at + interval '60 seconds'
                    <= h.last_event_at
        ) THEN
            PERFORM app.guard_fail();
        END IF;
    END IF;
    RETURN NULL;
END;
$$;

REVOKE ALL ON app.account_ticket_cut_drain_batches FROM PUBLIC;
GRANT SELECT,INSERT ON app.account_ticket_cut_drain_batches TO duetvault_app;
REVOKE ALL ON FUNCTION app.guard_account_ticket_cut_drain_batch(),app.account_ticket_cut_batch_trace(uuid,bigint,timestamptz),app.validate_account_ticket_cut_drain_batch() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app.account_ticket_cut_batch_trace(uuid,bigint,timestamptz) TO duetvault_app;
COMMIT;
