-- DuetVault account cloud connection schema, slice 0011.
-- DRAFT / NHAP: NOT APPLIED, NOT PARSER-VERIFIED.
-- Chua ap dung vao bat ky co so du lieu nao, chua duoc kiem chung
-- bang trinh phan tich cu phap cua PostgreSQL 17, va khong phai
-- bang chung cho bat ky cong kiem soat nao (khong tick gate, khong
-- phai bang chung G0/G1).
-- Target dialect: PostgreSQL 17, plain SQL only. Applies only
-- after slice 0001 (schema app, accounts,
-- account_operation_ledger_entries and app.guard_fail must
-- exist). No ALTER: this slice only adds its one table, two
-- indexes, guard functions and triggers; no foreign key is
-- deferred.
-- No roles, no grants, no migration runner, no dependencies here:
-- those belong to a later slice with a real database.
-- Identifiers are application-generated uuid values supplied
-- explicitly by the caller; every value is supplied, none implied.
-- All instants are timestamptz at whole seconds. Closed value
-- sets are text plus CHECK constraints. This slice stores one
-- row per account cloud connection, flattening the domain
-- AccountCloudConnectionRecord: the immutable binding (owner,
-- the cloud and storage connection identifier pair, provider,
-- and the two opaque server-side references for the provider
-- account and the scope binding), the closed state with its
-- since instant and authorization-lost cause, and the flattened
-- last operation with its fingerprint axes (kind, outcome,
-- recorded instant, device, method, health conclusion, base
-- and resulting generation, resulting state). The binding axes
-- are stored once, on the row, never duplicated into the last
-- operation: the resulting state is checked exact against the
-- row state instead. It stores no updated_at (last_event_at is
-- the last recorded event instant) and never user-facing
-- content, credential or vault material, a provider account
-- name or a provider path.
-- State guards (end of file) enforce, in the database itself:
-- CC-B1 genesis insert only (generation 1, connected with no
-- since or cause, created, event and recorded instants equal
-- inside the database clock window, a create operation applied
-- from base generation 0 with a device and no method or health
-- conclusion, resulting state connected; backfill is out of
-- scope); CC-B2 CAS update exactly one generation step with a
-- fresh operation identifier, the event instant never moving
-- backwards inside the database clock window, the binding axes
-- and created instant immutable, in exactly one of six closed
-- transitions -- health connected to degraded on a failing
-- refresh, health degraded back to connected when healthy,
-- health connected or degraded to authorization lost with the
-- conclusion matching the cause, a health no-change self-loop
-- keeping the exact since and cause (the same event instant
-- allowed), owner disconnect from connected, degraded or
-- authorization lost carrying device and method, and reconnect
-- from degraded, authorization lost or disconnected back to
-- connected -- with health on a disconnected row, a cause
-- change, a create as an update and DELETE in every state all
-- blocked, and the no-write exact retry never reaching an
-- update; CC-B3 no live fence is demanded in the database (no
-- account state, device trust or space row is read by the
-- guard): authority is the caller's side; CC-B4 the write
-- protocol and lock order the guards rely on (ledger heads of
-- the earlier layers locked before the layer 5 source
-- aggregates, and within layer 5 the cloud connection rows
-- first -- several connections in ascending identifier order --
-- then the space row, membership row, configuration row,
-- invite row, upload row and item deletion row, with audit,
-- outbox and operation-ledger entries written only after layer
-- 5, one transaction per bundle, several transitions in one
-- transaction repeating the CAS step in effect order; see
-- design note); CC-B5 the deferred commit validator (an
-- account operation ledger entry present at commit for the
-- last operation of every queued snapshot, genesis included,
-- matching owner account and operation identifier, with the
-- entry fingerprint, family, kind and outcome not compared);
-- CC-B6 slice conventions (uuid, clock window at exactly two
-- points, generic guard errors, no defaults, no secret or
-- identity columns, checked statically by inventory, hash and
-- marker).
-- Broker assertions, health evidence, account and device state,
-- sensitive-action authority and every effect of a transition
-- are the caller's side; see design note.

BEGIN;

-- ---------------------------------------------------------------------
-- account_cloud_connections: one row per cloud connection,
-- flattening the domain AccountCloudConnectionRecord. The cloud
-- connection identifier is the primary key, the storage
-- connection identifier is unique on its own, so the identifier
-- pair is one-to-one forever and is never re-paired, and the
-- owner is a foreign key. The provider account reference and
-- the scope binding are opaque uuid values with no foreign key:
-- no table in this schema owns them. The state matrix is
-- two-way: connected carries no since or cause; degraded and
-- disconnected carry a since and no cause; authorization lost
-- carries both. The last-operation matrix is two-way by kind:
-- create, disconnect and reconnect carry a device, health
-- carries none; only disconnect carries a method, only health
-- carries a conclusion. The device axis is opaque, with no
-- foreign key. The resulting state of the last operation is
-- exact against the row state, and the feasibility matrix
-- carries the exact generation floor of the domain rehydrate
-- for each kind, outcome, state and conclusion or method
-- shape, with the since instant equal to the recorded instant
-- on entering a new state and no later than it on a health
-- no-change. The partial unique index holds at most one
-- effective connection per owner, provider and provider
-- account reference: every state except disconnected by owner
-- counts as effective, so a lost authorization still blocks a
-- second row for the same provider account until the owner
-- disconnects or reconnects the same row. The owner index
-- serves the per-account connection scan in identifier order.
-- ---------------------------------------------------------------------
CREATE TABLE app.account_cloud_connections (
    cloud_connection_id uuid NOT NULL,
    owner_account_id uuid NOT NULL,
    storage_connection_id uuid NOT NULL,
    provider text NOT NULL,
    provider_account_ref_id uuid NOT NULL,
    oauth_scope_binding_id uuid NOT NULL,
    state_kind text NOT NULL,
    state_since timestamptz,
    authorization_lost_cause text,
    created_at timestamptz NOT NULL,
    last_event_at timestamptz NOT NULL,
    generation bigint NOT NULL,
    last_operation_id uuid NOT NULL,
    last_operation_kind text NOT NULL,
    last_operation_outcome text NOT NULL,
    last_operation_recorded_at timestamptz NOT NULL,
    last_operation_device_id uuid,
    last_operation_method text,
    last_operation_health_conclusion text,
    last_operation_base_generation bigint NOT NULL,
    last_operation_resulting_generation bigint NOT NULL,
    last_operation_resulting_state_kind text NOT NULL,
    last_operation_resulting_state_since timestamptz,
    last_operation_resulting_authorization_lost_cause text,
    CONSTRAINT pk_account_cloud_connections
        PRIMARY KEY (cloud_connection_id),
    CONSTRAINT fk_account_cloud_connections_owner
        FOREIGN KEY (owner_account_id)
        REFERENCES app.accounts (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT uq_account_cloud_connections_storage
        UNIQUE (storage_connection_id),
    CONSTRAINT ck_account_cloud_connections_ids_not_nil CHECK (
        cloud_connection_id
            <> '00000000-0000-0000-0000-000000000000'::uuid
        AND owner_account_id
            <> '00000000-0000-0000-0000-000000000000'::uuid
        AND storage_connection_id
            <> '00000000-0000-0000-0000-000000000000'::uuid
        AND provider_account_ref_id
            <> '00000000-0000-0000-0000-000000000000'::uuid
        AND oauth_scope_binding_id
            <> '00000000-0000-0000-0000-000000000000'::uuid
        AND last_operation_id
            <> '00000000-0000-0000-0000-000000000000'::uuid
        AND last_operation_device_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
    ),
    -- The generation axes are one equality chain: the resulting
    -- generation is the base plus one and equals the row
    -- generation, so the last operation recorded is exactly the
    -- write that produced the current generation and the floor
    -- below judges that operation, never an inflated row.
    CONSTRAINT ck_account_cloud_connections_generation CHECK (
        generation BETWEEN 1 AND 1000000000
        AND last_operation_base_generation
            BETWEEN 0 AND 999999999
        AND last_operation_resulting_generation
            = last_operation_base_generation + 1
        AND last_operation_resulting_generation = generation
    ),
    CONSTRAINT ck_account_cloud_connections_provider CHECK (
        provider IN ('google_drive', 'one_drive')
    ),
    CONSTRAINT ck_account_cloud_connections_state_kind CHECK (
        state_kind IN (
            'connected', 'degraded', 'authorization_lost',
            'disconnected_by_owner'
        )
        AND last_operation_resulting_state_kind IN (
            'connected', 'degraded', 'authorization_lost',
            'disconnected_by_owner'
        )
    ),
    CONSTRAINT ck_account_cloud_connections_cause CHECK (
        (
            authorization_lost_cause IS NULL
            OR authorization_lost_cause IN (
                'revoked_at_provider', 'refresh_token_invalid'
            )
        )
        AND (
            last_operation_resulting_authorization_lost_cause
                IS NULL
            OR last_operation_resulting_authorization_lost_cause
                IN (
                    'revoked_at_provider',
                    'refresh_token_invalid'
                )
        )
    ),
    CONSTRAINT ck_account_cloud_connections_kind_outcome CHECK (
        last_operation_kind IN (
            'create', 'health', 'disconnect', 'reconnect'
        )
        AND last_operation_outcome IN ('applied', 'no_change')
    ),
    -- The closed disconnect method set of the domain: the vault
    -- password or the current biometric set, nothing else. The
    -- operation matrix below confines a non-null method to the
    -- disconnect kind, so this set is exactly the recorded
    -- disconnect methods the domain rehydrate accepts.
    CONSTRAINT ck_account_cloud_connections_method CHECK (
        last_operation_method IS NULL
        OR last_operation_method IN (
            'vault_password', 'biometric_current_set'
        )
    ),
    CONSTRAINT ck_account_cloud_connections_conclusion CHECK (
        last_operation_health_conclusion IS NULL
        OR last_operation_health_conclusion IN (
            'healthy', 'refresh_failing',
            'authorization_revoked', 'refresh_token_invalid'
        )
    ),
    CONSTRAINT ck_account_cloud_connections_whole_seconds CHECK (
        EXTRACT(EPOCH FROM created_at)
            = FLOOR(EXTRACT(EPOCH FROM created_at))
        AND EXTRACT(EPOCH FROM last_event_at)
            = FLOOR(EXTRACT(EPOCH FROM last_event_at))
        AND EXTRACT(EPOCH FROM last_operation_recorded_at)
            = FLOOR(EXTRACT(EPOCH FROM
                last_operation_recorded_at))
        AND (state_since IS NULL
            OR EXTRACT(EPOCH FROM state_since)
                = FLOOR(EXTRACT(EPOCH FROM state_since)))
        AND (last_operation_resulting_state_since IS NULL
            OR EXTRACT(EPOCH FROM
                    last_operation_resulting_state_since)
                = FLOOR(EXTRACT(EPOCH FROM
                    last_operation_resulting_state_since)))
    ),
    CONSTRAINT ck_account_cloud_connections_instant_order CHECK (
        created_at <= last_event_at
        AND last_operation_recorded_at = last_event_at
        AND (state_since IS NULL
            OR (state_since >= created_at
                AND state_since <= last_event_at))
    ),
    -- The state matrix, two-way, mirroring domain rehydrate.
    CONSTRAINT ck_account_cloud_connections_state_matrix CHECK (
        (
            state_kind = 'connected'
            AND num_nonnulls(
                state_since, authorization_lost_cause
            ) = 0
        )
        OR (
            state_kind = 'degraded'
            AND num_nonnulls(state_since) = 1
            AND authorization_lost_cause IS NULL
        )
        OR (
            state_kind = 'authorization_lost'
            AND num_nonnulls(
                state_since, authorization_lost_cause
            ) = 2
        )
        OR (
            state_kind = 'disconnected_by_owner'
            AND num_nonnulls(state_since) = 1
            AND authorization_lost_cause IS NULL
        )
    ),
    -- The last-operation matrix, two-way by kind: a device on
    -- create, disconnect and reconnect and never on health; a
    -- method only on disconnect; a health conclusion only on
    -- health.
    CONSTRAINT ck_account_cloud_connections_operation_matrix
        CHECK (
        (
            last_operation_kind IN ('create', 'reconnect')
            AND num_nonnulls(last_operation_device_id) = 1
            AND num_nonnulls(
                last_operation_method,
                last_operation_health_conclusion
            ) = 0
        )
        OR (
            last_operation_kind = 'health'
            AND num_nonnulls(
                last_operation_device_id, last_operation_method
            ) = 0
            AND num_nonnulls(
                last_operation_health_conclusion
            ) = 1
        )
        OR (
            last_operation_kind = 'disconnect'
            AND num_nonnulls(
                last_operation_device_id, last_operation_method
            ) = 2
            AND last_operation_health_conclusion IS NULL
        )
    ),
    -- The resulting state of the last operation is the row
    -- state, exact on every axis, null-safe so a missing since
    -- or cause can never slip past a three-valued comparison.
    CONSTRAINT ck_account_cloud_connections_resulting_state
        CHECK (
        last_operation_resulting_state_kind = state_kind
        AND last_operation_resulting_state_since
            IS NOT DISTINCT FROM state_since
        AND last_operation_resulting_authorization_lost_cause
            IS NOT DISTINCT FROM authorization_lost_cause
    ),
    -- Feasibility and the generation floor of each shape, exact
    -- as domain rehydrate: genesis create at generation 1 with
    -- the recorded instant equal to the created instant; a
    -- healthy no-change on connected at 2 and a healthy
    -- recovery into connected at 3; entering degraded or
    -- authorization lost at 2 with the since instant equal to
    -- the recorded instant, and the matching no-change inside
    -- either state at 3 with the since no later than the
    -- recorded instant; disconnect at 2; reconnect into
    -- connected at 3. Every other combination of kind,
    -- outcome, state and conclusion is unreachable. The
    -- conclusion-to-cause match is exact in both authorization
    -- lost branches, so a recorded cause can never be
    -- overwritten by a different conclusion.
    CONSTRAINT ck_account_cloud_connections_recorded_floor
        CHECK (
        (
            last_operation_kind = 'create'
            AND last_operation_outcome = 'applied'
            AND state_kind = 'connected'
            AND last_operation_base_generation = 0
            AND last_operation_resulting_generation = 1
            AND last_operation_recorded_at = created_at
            AND generation >= 1
        )
        OR (
            last_operation_kind = 'health'
            AND last_operation_health_conclusion = 'healthy'
            AND last_operation_outcome = 'no_change'
            AND state_kind = 'connected'
            AND generation >= 2
        )
        OR (
            last_operation_kind = 'health'
            AND last_operation_health_conclusion = 'healthy'
            AND last_operation_outcome = 'applied'
            AND state_kind = 'connected'
            AND generation >= 3
        )
        OR (
            last_operation_kind = 'health'
            AND last_operation_health_conclusion
                = 'refresh_failing'
            AND last_operation_outcome = 'applied'
            AND state_kind = 'degraded'
            AND state_since = last_operation_recorded_at
            AND generation >= 2
        )
        OR (
            last_operation_kind = 'health'
            AND last_operation_health_conclusion
                = 'refresh_failing'
            AND last_operation_outcome = 'no_change'
            AND state_kind = 'degraded'
            AND state_since <= last_operation_recorded_at
            AND generation >= 3
        )
        OR (
            last_operation_kind = 'health'
            AND last_operation_outcome = 'applied'
            AND state_kind = 'authorization_lost'
            AND state_since = last_operation_recorded_at
            AND (
                (
                    last_operation_health_conclusion
                        = 'authorization_revoked'
                    AND authorization_lost_cause
                        = 'revoked_at_provider'
                )
                OR (
                    last_operation_health_conclusion
                        = 'refresh_token_invalid'
                    AND authorization_lost_cause
                        = 'refresh_token_invalid'
                )
            )
            AND generation >= 2
        )
        OR (
            last_operation_kind = 'health'
            AND last_operation_outcome = 'no_change'
            AND state_kind = 'authorization_lost'
            AND state_since <= last_operation_recorded_at
            AND (
                (
                    last_operation_health_conclusion
                        = 'authorization_revoked'
                    AND authorization_lost_cause
                        = 'revoked_at_provider'
                )
                OR (
                    last_operation_health_conclusion
                        = 'refresh_token_invalid'
                    AND authorization_lost_cause
                        = 'refresh_token_invalid'
                )
            )
            AND generation >= 3
        )
        OR (
            last_operation_kind = 'disconnect'
            AND last_operation_outcome = 'applied'
            AND state_kind = 'disconnected_by_owner'
            AND state_since = last_operation_recorded_at
            AND generation >= 2
        )
        OR (
            last_operation_kind = 'reconnect'
            AND last_operation_outcome = 'applied'
            AND state_kind = 'connected'
            AND generation >= 3
        )
    )
);

-- At most one effective connection per owner, provider and
-- provider account reference. Disconnected by owner is the one
-- state that releases the slot, so the same provider account
-- may be connected again as a new row only after the owner
-- disconnected the old one; degraded and authorization lost
-- rows still hold the slot.
CREATE UNIQUE INDEX uq_account_cloud_connections_effective
    ON app.account_cloud_connections (
        owner_account_id, provider, provider_account_ref_id
    )
    WHERE state_kind <> 'disconnected_by_owner';

-- The per-account connection scan, in identifier order, which
-- is also the lock order for a bundle touching several
-- connections of one account.
CREATE INDEX ix_account_cloud_connections_owner
    ON app.account_cloud_connections (
        owner_account_id, cloud_connection_id
    );

-- ---------------------------------------------------------------------
-- Guards. Every guard rejection is the one generic
-- app.guard_fail of slice 0001: no detail, no identifier, no
-- distinction between a stale generation, a forbidden
-- transition and a missing ledger entry. Unique, foreign-key
-- and CHECK violations are distinct PostgreSQL errors, not
-- that generic guard error: the caller maps them to a generic
-- outward code and redacts constraint names, SQLSTATE, detail
-- and identifiers from API responses and logs.
-- Supplied instants are bounded against the database clock at
-- exactly two points: the event instant at genesis and the
-- event instant of every update, each no more than 60 seconds
-- ahead of, or 300 seconds behind, the database clock, so a
-- caller cannot future-date or backdate a genesis or a
-- transition; the database clock is the time truth. A
-- transaction that waits longer than that window must fail and
-- retry with a fresh instant; the no-write exact-retry outcome
-- never writes, so it is unaffected.
-- Write protocol inside one bundle transaction: ledger heads
-- and entries are distinct steps. The heads of layers 1
-- (account operation), 2 (space operation), 4 (device and
-- directive), 4b (account audit), 4c (space audit) and 4d
-- (quota) that the bundle touches are locked and written in
-- layer order before the layer 5 source aggregates; within
-- layer 5 the cloud connection rows come first (several
-- connections in ascending cloud_connection_id order), then
-- the space row, membership row, configuration row, invite
-- row, upload row and item deletion row; audit entries, outbox
-- entries and operation-ledger entries are written only after
-- layer 5, never locking a ledger head for the first time at
-- that step. The connection rows head layer 5 because the
-- lock and unlock effects of a connection transition enumerate
-- the spaces still bound to its identifier pair only after the
-- connection state is decided: a bundle that locked a space
-- first and the connection second would invert against a
-- disconnect or health bundle locking the connection first and
-- its spaces second, and the two would deadlock; several
-- connections in one bundle take ascending identifier order
-- for the same reason. The guards rely on that order only for
-- their own row; they lock nothing else on the caller's
-- behalf and read no live fence. Several transitions in one
-- transaction repeat the CAS step in effect order. The primary
-- key, the storage unique and the partial effective unique are
-- final under concurrency; no upsert anywhere, and a unique
-- conflict is a distinct PostgreSQL error, not the generic
-- guard error: the caller rolls back, maps it to a generic
-- outward code with constraint detail redacted, and
-- reclassifies in a fresh transaction.
-- ---------------------------------------------------------------------
CREATE FUNCTION app.guard_account_cloud_connections()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        PERFORM app.guard_fail();
    ELSIF TG_OP = 'INSERT' THEN
        -- Genesis row only: generation 1, connected with no
        -- since or cause, the created, event and recorded
        -- instants equal and the event instant inside the
        -- database clock window, a create operation applied
        -- from base generation 0 to resulting generation 1 with
        -- a device, no method and no health conclusion, and a
        -- resulting state of connected with no since or cause.
        -- A late genesis cannot be backdated or freshly dated
        -- into existence; a later backfill slice must replace
        -- this guard explicitly, never bypass it ad hoc. This
        -- guard alone does not prove the broker assertion, the
        -- account and device authority or the rest of the
        -- bundle: those are the caller's transaction, and the
        -- ledger entry is re-required at commit by the deferred
        -- validator.
        IF NEW.generation <> 1
            OR NEW.state_kind <> 'connected'
            OR NEW.state_since IS NOT NULL
            OR NEW.authorization_lost_cause IS NOT NULL
            OR NEW.created_at <> NEW.last_event_at
            OR NEW.last_operation_recorded_at
                <> NEW.last_event_at
            OR NEW.last_event_at
                > clock_timestamp() + interval '60 seconds'
            OR NEW.last_event_at
                < clock_timestamp() - interval '300 seconds'
            OR NEW.last_operation_kind <> 'create'
            OR NEW.last_operation_outcome <> 'applied'
            OR NEW.last_operation_base_generation <> 0
            OR NEW.last_operation_resulting_generation <> 1
            OR NEW.last_operation_device_id IS NULL
            OR NEW.last_operation_method IS NOT NULL
            OR NEW.last_operation_health_conclusion IS NOT NULL
            OR NEW.last_operation_resulting_state_kind
                <> 'connected'
            OR NEW.last_operation_resulting_state_since
                IS NOT NULL
            OR NEW.last_operation_resulting_authorization_lost_cause
                IS NOT NULL
        THEN
            PERFORM app.guard_fail();
        END IF;
    ELSE
        -- CAS step common to every transition: the generation
        -- advances exactly one step from the recorded base, the
        -- operation identifier is fresh, and the binding axes
        -- (owner, the identifier pair, provider, provider
        -- account reference, scope binding) and the created
        -- instant are immutable, so a no-write exact retry
        -- never reaches this update and a replayed write fails
        -- on the generation alone. The event instant never
        -- moves backwards and stays inside the database clock
        -- window; keeping the same instant as the previous
        -- event is allowed on every transition, as in the
        -- domain monotonic clock.
        IF NEW.generation <> OLD.generation + 1
            OR NEW.last_operation_base_generation
                <> OLD.generation
            OR NEW.last_operation_id = OLD.last_operation_id
            OR NEW.cloud_connection_id
                <> OLD.cloud_connection_id
            OR NEW.owner_account_id <> OLD.owner_account_id
            OR NEW.storage_connection_id
                <> OLD.storage_connection_id
            OR NEW.provider <> OLD.provider
            OR NEW.provider_account_ref_id
                <> OLD.provider_account_ref_id
            OR NEW.oauth_scope_binding_id
                <> OLD.oauth_scope_binding_id
            OR NEW.created_at <> OLD.created_at
            OR NEW.last_event_at < OLD.last_event_at
            OR NEW.last_event_at
                > clock_timestamp() + interval '60 seconds'
            OR NEW.last_event_at
                < clock_timestamp() - interval '300 seconds'
        THEN
            PERFORM app.guard_fail();
        END IF;
        -- Exactly one of six closed transitions. Health moves
        -- connected to degraded on a failing refresh and
        -- degraded back to connected when healthy, each applied
        -- with the since instant set or cleared at the event
        -- instant; health moves connected or degraded to
        -- authorization lost only with the conclusion matching
        -- the recorded cause; a health conclusion that matches
        -- the current state is a recorded no-change self-loop
        -- keeping the exact since and cause, the event instant
        -- equal to the previous one allowed. Healthy or failing
        -- conclusions on authorization lost, any health on a
        -- disconnected row and a different lost cause are stale
        -- evidence and match no branch. Disconnect leaves
        -- connected, degraded or authorization lost for
        -- disconnected by owner, applied, carrying the device
        -- and method of the sensitive action. Reconnect leaves
        -- degraded, authorization lost or disconnected by owner
        -- for connected, applied, carrying a device; reconnect
        -- from connected and disconnect from disconnected match
        -- no branch, and a create kind never appears as an
        -- update.
        IF NOT (
            (
                OLD.state_kind = 'connected'
                AND NEW.state_kind = 'degraded'
                AND NEW.last_operation_kind = 'health'
                AND NEW.last_operation_health_conclusion
                    = 'refresh_failing'
                AND NEW.last_operation_outcome = 'applied'
                AND NEW.state_since = NEW.last_event_at
                AND NEW.authorization_lost_cause IS NULL
            )
            OR (
                OLD.state_kind = 'degraded'
                AND NEW.state_kind = 'connected'
                AND NEW.last_operation_kind = 'health'
                AND NEW.last_operation_health_conclusion
                    = 'healthy'
                AND NEW.last_operation_outcome = 'applied'
                AND NEW.state_since IS NULL
                AND NEW.authorization_lost_cause IS NULL
            )
            OR (
                OLD.state_kind IN ('connected', 'degraded')
                AND NEW.state_kind = 'authorization_lost'
                AND NEW.last_operation_kind = 'health'
                AND NEW.last_operation_outcome = 'applied'
                AND NEW.state_since = NEW.last_event_at
                AND (
                    (
                        NEW.last_operation_health_conclusion
                            = 'authorization_revoked'
                        AND NEW.authorization_lost_cause
                            = 'revoked_at_provider'
                    )
                    OR (
                        NEW.last_operation_health_conclusion
                            = 'refresh_token_invalid'
                        AND NEW.authorization_lost_cause
                            = 'refresh_token_invalid'
                    )
                )
            )
            OR (
                NEW.last_operation_kind = 'health'
                AND NEW.last_operation_outcome = 'no_change'
                AND NEW.state_kind = OLD.state_kind
                AND NEW.state_since
                    IS NOT DISTINCT FROM OLD.state_since
                AND NEW.authorization_lost_cause
                    IS NOT DISTINCT FROM
                        OLD.authorization_lost_cause
                AND (
                    (
                        OLD.state_kind = 'connected'
                        AND NEW.last_operation_health_conclusion
                            = 'healthy'
                    )
                    OR (
                        OLD.state_kind = 'degraded'
                        AND NEW.last_operation_health_conclusion
                            = 'refresh_failing'
                    )
                    OR (
                        OLD.state_kind = 'authorization_lost'
                        AND (
                            (
                                NEW.last_operation_health_conclusion
                                    = 'authorization_revoked'
                                AND OLD.authorization_lost_cause
                                    = 'revoked_at_provider'
                            )
                            OR (
                                NEW.last_operation_health_conclusion
                                    = 'refresh_token_invalid'
                                AND OLD.authorization_lost_cause
                                    = 'refresh_token_invalid'
                            )
                        )
                    )
                )
            )
            OR (
                OLD.state_kind IN (
                    'connected', 'degraded', 'authorization_lost'
                )
                AND NEW.state_kind = 'disconnected_by_owner'
                AND NEW.last_operation_kind = 'disconnect'
                AND NEW.last_operation_outcome = 'applied'
                AND NEW.state_since = NEW.last_event_at
                AND NEW.authorization_lost_cause IS NULL
                AND NEW.last_operation_device_id IS NOT NULL
                AND NEW.last_operation_method IS NOT NULL
            )
            OR (
                OLD.state_kind IN (
                    'degraded', 'authorization_lost',
                    'disconnected_by_owner'
                )
                AND NEW.state_kind = 'connected'
                AND NEW.last_operation_kind = 'reconnect'
                AND NEW.last_operation_outcome = 'applied'
                AND NEW.state_since IS NULL
                AND NEW.authorization_lost_cause IS NULL
                AND NEW.last_operation_device_id IS NOT NULL
            )
        ) THEN
            PERFORM app.guard_fail();
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_account_cloud_connections_guard
    BEFORE INSERT OR UPDATE OR DELETE
    ON app.account_cloud_connections
    FOR EACH ROW
    EXECUTE FUNCTION app.guard_account_cloud_connections();

-- The deferred commit validator runs at commit, after the
-- whole bundle, so the ledger entry may be written in bundle
-- order around this row. Per queued snapshot, genesis
-- included, it re-requires the account operation ledger entry
-- of the snapshot last operation under the owner account, so
-- an intermediate operation dropped from the ledger cannot
-- commit behind a later one. The entry fingerprint, family,
-- kind, outcome, resulting generation and recorded instant are
-- not compared: slice 0001 closes none of those text axes for
-- this family, only their pattern, so no string taxonomy is
-- invented and permanent deduplication stays the caller ledger
-- protocol. The caller must never force this constraint
-- trigger immediate (SET CONSTRAINTS) and then mutate the
-- ledger entries in the same transaction: the entry is judged
-- when the trigger runs, and a later mutation in that
-- transaction is re-judged only at the next connection write.
-- This validator alone is not the whole of domain rehydrate:
-- the transition history is ensured by the guard at write time
-- and is not rescanned here, so validator plus guard plus the
-- CHECK matrices together mirror the committed state. The
-- trigger sits on the connection table only, so an account
-- with no connection row is invisible here: no genesis row is
-- mandatory, but a bundle that wrote this row without its
-- ledger entry cannot commit.
CREATE FUNCTION app.validate_account_cloud_connection()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
BEGIN
    IF (NOT EXISTS (
        SELECT 1
        FROM app.account_operation_ledger_entries
        WHERE account_id = NEW.owner_account_id
            AND operation_id = NEW.last_operation_id
    )) THEN
        PERFORM app.guard_fail();
    END IF;
    RETURN NULL;
END;
$$;

CREATE CONSTRAINT TRIGGER trg_account_cloud_connections_valid
    AFTER INSERT OR UPDATE ON app.account_cloud_connections
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION app.validate_account_cloud_connection();

COMMIT;
