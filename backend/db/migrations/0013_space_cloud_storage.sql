-- DuetVault space cloud storage schema, slice 0013.
-- DRAFT / NHAP: NOT APPLIED, NOT PARSER-VERIFIED.
-- Chua ap dung vao bat ky co so du lieu nao, chua duoc kiem chung
-- bang trinh phan tich cu phap cua PostgreSQL 17, va khong phai
-- bang chung cho bat ky cong kiem soat nao (khong tick gate, khong
-- phai bang chung G0/G1).
-- Target dialect: PostgreSQL 17, plain SQL only. Applies only
-- after slices 0001, 0011 and 0012 (schema app, accounts, spaces,
-- space_operation_ledger_entries, account_cloud_connections and
-- app.guard_fail must exist). No ALTER: this slice only adds its
-- one table, guard functions and triggers, and no index beyond
-- the primary key; the one composite foreign key to spaces is
-- deferrable so an ownership transfer bundle may write the space
-- row and this row in either order inside one transaction.
-- No roles, no grants, no migration runner, no dependencies here:
-- those belong to a later slice with a real database.
-- Identifiers are application-generated uuid values supplied
-- explicitly by the caller; every value is supplied, none implied.
-- All instants are timestamptz at whole seconds. Closed value
-- sets are text plus CHECK constraints. Byte and object counts
-- are numeric integers in the u64 domain. This slice stores one
-- row per space, flattening the domain SpaceCloudStorage record
-- and its last operation fingerprint: the owner, the current
-- destination connection pair, the closed phase, the active
-- migration route, totals, copied counts and fence, the last
-- migration identifier, and the flattened last operation (kind,
-- base and resulting generation, resulting phase, destination
-- pair and copied counts, operation epoch and policy version,
-- and the kind-specific axes). Every domain axis is stored
-- exactly once: the fence owner, the fingerprint owner axes and
-- the source and destination owner axes are the row owner; the
-- fingerprint migration identifier is the active migration
-- identifier, or the last migration identifier once a confirmed
-- cleanup has cleared the active axes; the fingerprint route is
-- the route pair columns, retained on the idle row exactly when
-- the last operation is that confirmed cleanup; the begin totals
-- are the total columns; the progress and verify copied counts
-- are the copied columns; the cleanup destination is derived
-- from the cleanup kind and the route; the recorded instant is
-- the last event instant; the genesis and ownership-transfer
-- provider axes ride the destination provider axes. It stores
-- no updated_at (last_event_at is the last recorded event
-- instant) and never user-facing content, credential or vault
-- material, a provider account name or a provider path.
-- State guards (end of file) enforce, in the database itself:
-- SCM-B1 genesis insert only (idle, generation 1, base 0, no
-- last migration, created and event instants equal inside the
-- database clock window and equal to the spaces row created
-- instant with the owner exact against the spaces row, read
-- under a share lock; backfill is out of scope); SCM-B2 CAS
-- update exactly one generation step with a fresh operation
-- identifier, the space and created instant immutable, the
-- event instant never moving backwards inside the database
-- clock window, in exactly one of eight closed transitions --
-- begin idle to copying with a migration identifier never
-- reusing the recorded last one and the fence exact against the
-- spaces row owner, epoch and policy version under a share
-- lock, progress copying to copying with both copied axes
-- monotone and the pair changed, verify copying to verified or
-- failed cleanup pending with the copied counts exact, abort
-- copying or verified to aborted cleanup pending, observe
-- authorization lost copying or verified to failed cleanup
-- pending, commit verified to source cleanup pending moving
-- the destination pointer from source to target, confirm
-- cleanup from a cleanup-pending phase with the operation
-- epoch and policy version exact against the previous fence
-- on both conclusions, either confirmed to idle clearing the
-- active axes and retaining the route and last migration
-- identifier or authorization lost as an exact self-loop, and
-- observe ownership transfer idle to idle with
-- the old owner exact against the previous row owner, the new
-- owner exact against the spaces row under a share lock, and
-- the last migration identifier and created instant exact --
-- with the active axes immutable outside the axes each
-- transition may move, DELETE blocked in every state and the
-- no-write exact-retry and no-change outcomes never reaching
-- an update; SCM-B3 the guard reads the spaces row under a
-- share lock at genesis, begin and observe ownership transfer
-- only, and no other row: authority is the caller's side;
-- SCM-B4 the write protocol and lock order the guards rely on
-- (ledger heads of the earlier layers locked before the layer
-- 5 source aggregates, and within layer 5 the email change
-- rows first, then the cloud connection rows in ascending
-- identifier order, the space row, this storage row, the
-- membership row, configuration row, invite row, upload row
-- and item deletion row, with audit, outbox and
-- operation-ledger entries written only after layer 5, one
-- transaction per bundle; see design note); SCM-B5 the deferred
-- commit validator (a space operation ledger entry present at
-- commit for the last operation of every queued snapshot,
-- genesis included, matching space and operation identifier,
-- with the entry family, kind and fingerprint not compared,
-- and every destination, from and to connection pair present
-- as one account cloud connection row owned by the row owner);
-- SCM-B6 slice conventions (uuid, clock window at exactly two
-- points, generic guard errors, no defaults, no secret or
-- content columns, checked statically by inventory, hash and
-- marker).
-- Snapshot authority, broker assertions, serving state,
-- lifecycle eligibility, restriction state, quota holds and
-- every effect of a transition are the caller's side; see
-- design note.

BEGIN;

-- ---------------------------------------------------------------------
-- space_cloud_storages: one row per space, flattening the domain
-- SpaceCloudStorage record. The space identifier is the primary
-- key and a foreign key; the composite foreign key pins the
-- owner against the spaces row at commit; each cloud and
-- storage connection axis is a foreign key to the slice 0011
-- primary key or unique respectively, while the pair and owner
-- consistency of each route end is the deferred validator. The
-- actor and old owner are foreign keys to accounts; the device
-- and the provider account reference and scope binding axes are
-- opaque uuid values with no foreign key: no table in this
-- schema owns them. The phase matrix is two-way: an active
-- phase carries the migration identifier, both route ends, the
-- totals, the copied counts and the fence, with copied never
-- above total on either axis, the route ends differing on both
-- identifier axes, the last migration identifier exact against
-- the active one, and the verified and source cleanup pending
-- phases copied full on both axes; idle carries none of those
-- axes, and the route ends only as the retained fingerprint
-- route of a confirmed cleanup. The destination pointer sits
-- at the route source before commit, at the route target in
-- source cleanup pending, and on an idle confirmed cleanup at
-- the end its cleanup kind names. The last-operation matrix is
-- two-way by kind across its nullable axes, and the recorded
-- floor carries the exact phase and generation floor of the
-- domain rehydrate for each kind, including the extra progress
-- write a non-zero copied pair demands. Only the primary key
-- is unique; there is no secondary index.
-- ---------------------------------------------------------------------
CREATE TABLE app.space_cloud_storages (
    space_id uuid NOT NULL,
    owner_account_id uuid NOT NULL,
    destination_cloud_connection_id uuid NOT NULL,
    destination_storage_connection_id uuid NOT NULL,
    phase text NOT NULL,
    migration_id uuid,
    from_cloud_connection_id uuid,
    from_storage_connection_id uuid,
    to_cloud_connection_id uuid,
    to_storage_connection_id uuid,
    total_objects numeric,
    total_bytes numeric,
    copied_objects numeric,
    copied_bytes numeric,
    fence_epoch bigint,
    fence_policy_version bigint,
    last_migration_id uuid,
    created_at timestamptz NOT NULL,
    generation bigint NOT NULL,
    last_event_at timestamptz NOT NULL,
    last_operation_id uuid NOT NULL,
    last_operation_kind text NOT NULL,
    base_generation bigint NOT NULL,
    resulting_generation bigint NOT NULL,
    resulting_phase text NOT NULL,
    resulting_destination_cloud_connection_id uuid NOT NULL,
    resulting_destination_storage_connection_id uuid NOT NULL,
    resulting_copied_objects numeric NOT NULL,
    resulting_copied_bytes numeric NOT NULL,
    operation_epoch bigint,
    operation_policy_version bigint,
    actor_account_id uuid,
    device_id uuid,
    method text,
    mode text,
    old_owner_account_id uuid,
    source_provider text,
    destination_provider text,
    source_provider_account_ref_id uuid,
    destination_provider_account_ref_id uuid,
    source_oauth_scope_binding_id uuid,
    destination_oauth_scope_binding_id uuid,
    source_serving text,
    destination_serving text,
    free_space_bytes numeric,
    quota_used_bytes numeric,
    quota_reserved_bytes numeric,
    quota_limit_bytes numeric,
    verify_conclusion text,
    aborter text,
    cleanup_kind text,
    cleanup_conclusion text,
    authorization_lost_side text,
    CONSTRAINT pk_space_cloud_storages
        PRIMARY KEY (space_id),
    CONSTRAINT fk_space_cloud_storages_space
        FOREIGN KEY (space_id)
        REFERENCES app.spaces (space_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_space_cloud_storages_space_owner
        FOREIGN KEY (space_id, owner_account_id)
        REFERENCES app.spaces (space_id, owner_account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION
        DEFERRABLE INITIALLY DEFERRED,
    CONSTRAINT fk_space_cloud_storages_destination_cloud
        FOREIGN KEY (destination_cloud_connection_id)
        REFERENCES app.account_cloud_connections
            (cloud_connection_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_space_cloud_storages_destination_storage
        FOREIGN KEY (destination_storage_connection_id)
        REFERENCES app.account_cloud_connections
            (storage_connection_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_space_cloud_storages_from_cloud
        FOREIGN KEY (from_cloud_connection_id)
        REFERENCES app.account_cloud_connections
            (cloud_connection_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_space_cloud_storages_from_storage
        FOREIGN KEY (from_storage_connection_id)
        REFERENCES app.account_cloud_connections
            (storage_connection_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_space_cloud_storages_to_cloud
        FOREIGN KEY (to_cloud_connection_id)
        REFERENCES app.account_cloud_connections
            (cloud_connection_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_space_cloud_storages_to_storage
        FOREIGN KEY (to_storage_connection_id)
        REFERENCES app.account_cloud_connections
            (storage_connection_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_space_cloud_storages_actor
        FOREIGN KEY (actor_account_id)
        REFERENCES app.accounts (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_space_cloud_storages_old_owner
        FOREIGN KEY (old_owner_account_id)
        REFERENCES app.accounts (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT ck_space_cloud_storages_ids_not_nil CHECK (
        space_id
            <> '00000000-0000-0000-0000-000000000000'::uuid
        AND owner_account_id
            <> '00000000-0000-0000-0000-000000000000'::uuid
        AND destination_cloud_connection_id
            <> '00000000-0000-0000-0000-000000000000'::uuid
        AND destination_storage_connection_id
            <> '00000000-0000-0000-0000-000000000000'::uuid
        AND migration_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND from_cloud_connection_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND from_storage_connection_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND to_cloud_connection_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND to_storage_connection_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND last_migration_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND last_operation_id
            <> '00000000-0000-0000-0000-000000000000'::uuid
        AND resulting_destination_cloud_connection_id
            <> '00000000-0000-0000-0000-000000000000'::uuid
        AND resulting_destination_storage_connection_id
            <> '00000000-0000-0000-0000-000000000000'::uuid
        AND actor_account_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND device_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND old_owner_account_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND source_provider_account_ref_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND destination_provider_account_ref_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND source_oauth_scope_binding_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND destination_oauth_scope_binding_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
    ),
    -- The generation axes are one equality chain: the resulting
    -- generation is the base plus one and equals the row
    -- generation, so the last operation recorded is exactly the
    -- write that produced the current generation and the floor
    -- below judges that operation, never an inflated row.
    CONSTRAINT ck_space_cloud_storages_generation CHECK (
        generation BETWEEN 1 AND 1000000000
        AND base_generation BETWEEN 0 AND 999999999
        AND resulting_generation = base_generation + 1
        AND resulting_generation = generation
    ),
    CONSTRAINT ck_space_cloud_storages_phase CHECK (
        phase IN (
            'idle', 'copying', 'verified',
            'failed_cleanup_pending',
            'aborted_cleanup_pending',
            'source_cleanup_pending'
        )
        AND resulting_phase IN (
            'idle', 'copying', 'verified',
            'failed_cleanup_pending',
            'aborted_cleanup_pending',
            'source_cleanup_pending'
        )
    ),
    CONSTRAINT ck_space_cloud_storages_operation_kind CHECK (
        last_operation_kind IN (
            'genesis', 'begin', 'progress', 'verify', 'abort',
            'commit', 'confirm_cleanup',
            'observe_authorization_lost',
            'observe_ownership_transfer'
        )
    ),
    -- The closed sets of the kind-specific axes. The operation
    -- matrix below confines each non-null axis to its kinds, so
    -- these sets are exactly the recorded values the domain
    -- rehydrate accepts: no unknown provider, serving,
    -- conclusion or method value is ever recorded.
    CONSTRAINT ck_space_cloud_storages_closed_sets CHECK (
        (method IS NULL OR method IN (
            'vault_password', 'biometric_current_set'
        ))
        AND (mode IS NULL OR mode IN ('manual', 'automatic'))
        AND (source_provider IS NULL OR source_provider IN (
            'google_drive', 'one_drive'
        ))
        AND (destination_provider IS NULL
            OR destination_provider IN (
                'google_drive', 'one_drive'
            ))
        AND (source_serving IS NULL OR source_serving IN (
            'usable', 'usable_degraded', 'locked_cloud'
        ))
        AND (destination_serving IS NULL
            OR destination_serving IN (
                'usable', 'usable_degraded', 'locked_cloud'
            ))
        AND (verify_conclusion IS NULL
            OR verify_conclusion IN (
                'verified', 'missing', 'mismatch'
            ))
        AND (aborter IS NULL
            OR aborter IN ('owner', 'system'))
        AND (cleanup_kind IS NULL OR cleanup_kind IN (
            'partial_destination_copy', 'source_copy'
        ))
        AND (cleanup_conclusion IS NULL
            OR cleanup_conclusion IN (
                'confirmed', 'authorization_lost'
            ))
        AND (authorization_lost_side IS NULL
            OR authorization_lost_side IN (
                'source', 'destination', 'both'
            ))
    ),
    -- Every count is a numeric integer inside the u64 domain:
    -- trunc equality rejects fractions, the infinity bound
    -- rejects the numeric infinity a range check alone would
    -- admit on the low side, and the range caps both ends.
    CONSTRAINT ck_space_cloud_storages_numeric_u64 CHECK (
        (total_objects IS NULL
            OR (total_objects = trunc(total_objects)
                AND total_objects < 'Infinity'::numeric
                AND total_objects
                    BETWEEN 0 AND 18446744073709551615))
        AND (total_bytes IS NULL
            OR (total_bytes = trunc(total_bytes)
                AND total_bytes < 'Infinity'::numeric
                AND total_bytes
                    BETWEEN 0 AND 18446744073709551615))
        AND (copied_objects IS NULL
            OR (copied_objects = trunc(copied_objects)
                AND copied_objects < 'Infinity'::numeric
                AND copied_objects
                    BETWEEN 0 AND 18446744073709551615))
        AND (copied_bytes IS NULL
            OR (copied_bytes = trunc(copied_bytes)
                AND copied_bytes < 'Infinity'::numeric
                AND copied_bytes
                    BETWEEN 0 AND 18446744073709551615))
        AND resulting_copied_objects
            = trunc(resulting_copied_objects)
        AND resulting_copied_objects < 'Infinity'::numeric
        AND resulting_copied_objects
            BETWEEN 0 AND 18446744073709551615
        AND resulting_copied_bytes
            = trunc(resulting_copied_bytes)
        AND resulting_copied_bytes < 'Infinity'::numeric
        AND resulting_copied_bytes
            BETWEEN 0 AND 18446744073709551615
        AND (free_space_bytes IS NULL
            OR (free_space_bytes = trunc(free_space_bytes)
                AND free_space_bytes < 'Infinity'::numeric
                AND free_space_bytes
                    BETWEEN 0 AND 18446744073709551615))
        AND (quota_used_bytes IS NULL
            OR (quota_used_bytes = trunc(quota_used_bytes)
                AND quota_used_bytes < 'Infinity'::numeric
                AND quota_used_bytes
                    BETWEEN 0 AND 18446744073709551615))
        AND (quota_reserved_bytes IS NULL
            OR (quota_reserved_bytes
                    = trunc(quota_reserved_bytes)
                AND quota_reserved_bytes < 'Infinity'::numeric
                AND quota_reserved_bytes
                    BETWEEN 0 AND 18446744073709551615))
        AND (quota_limit_bytes IS NULL
            OR (quota_limit_bytes = trunc(quota_limit_bytes)
                AND quota_limit_bytes < 'Infinity'::numeric
                AND quota_limit_bytes
                    BETWEEN 0 AND 18446744073709551615))
    ),
    CONSTRAINT ck_space_cloud_storages_fence_ranges CHECK (
        (fence_epoch IS NULL
            OR fence_epoch BETWEEN 1 AND 4294967295)
        AND (fence_policy_version IS NULL
            OR fence_policy_version BETWEEN 1 AND 1000000000)
        AND (operation_epoch IS NULL
            OR operation_epoch BETWEEN 1 AND 4294967295)
        AND (operation_policy_version IS NULL
            OR operation_policy_version
                BETWEEN 1 AND 1000000000)
    ),
    CONSTRAINT ck_space_cloud_storages_whole_seconds CHECK (
        EXTRACT(EPOCH FROM created_at)
            = FLOOR(EXTRACT(EPOCH FROM created_at))
        AND EXTRACT(EPOCH FROM last_event_at)
            = FLOOR(EXTRACT(EPOCH FROM last_event_at))
    ),
    CONSTRAINT ck_space_cloud_storages_instant_order CHECK (
        created_at <= last_event_at
    ),
    -- The phase matrix, two-way, mirroring domain rehydrate.
    -- Idle keeps the route ends only as the retained route of a
    -- confirmed cleanup, where they still differ on both axes;
    -- every other idle shape carries no route at all.
    CONSTRAINT ck_space_cloud_storages_phase_matrix CHECK (
        (
            phase = 'idle'
            AND num_nonnulls(
                migration_id, total_objects, total_bytes,
                copied_objects, copied_bytes, fence_epoch,
                fence_policy_version
            ) = 0
            AND (
                (
                    last_operation_kind = 'confirm_cleanup'
                    AND cleanup_conclusion = 'confirmed'
                    AND num_nonnulls(
                        from_cloud_connection_id,
                        from_storage_connection_id,
                        to_cloud_connection_id,
                        to_storage_connection_id
                    ) = 4
                    AND from_cloud_connection_id
                        <> to_cloud_connection_id
                    AND from_storage_connection_id
                        <> to_storage_connection_id
                )
                OR (
                    (
                        last_operation_kind
                            <> 'confirm_cleanup'
                        OR cleanup_conclusion
                            IS DISTINCT FROM 'confirmed'
                    )
                    AND num_nonnulls(
                        from_cloud_connection_id,
                        from_storage_connection_id,
                        to_cloud_connection_id,
                        to_storage_connection_id
                    ) = 0
                )
            )
        )
        OR (
            phase IN (
                'copying', 'verified',
                'failed_cleanup_pending',
                'aborted_cleanup_pending',
                'source_cleanup_pending'
            )
            AND num_nonnulls(
                migration_id, from_cloud_connection_id,
                from_storage_connection_id,
                to_cloud_connection_id,
                to_storage_connection_id, total_objects,
                total_bytes, copied_objects, copied_bytes,
                fence_epoch, fence_policy_version
            ) = 11
            AND from_cloud_connection_id
                <> to_cloud_connection_id
            AND from_storage_connection_id
                <> to_storage_connection_id
            AND copied_objects <= total_objects
            AND copied_bytes <= total_bytes
            AND last_migration_id = migration_id
            AND (
                phase NOT IN (
                    'verified', 'source_cleanup_pending'
                )
                OR (
                    copied_objects = total_objects
                    AND copied_bytes = total_bytes
                )
            )
        )
    ),
    -- The destination pointer by phase, and on idle by kind:
    -- the route source before commit, the route target after
    -- commit, and on a confirmed cleanup the end the cleanup
    -- kind leaves current.
    CONSTRAINT ck_space_cloud_storages_destination_pointer
        CHECK (
        (
            phase IN (
                'copying', 'verified',
                'failed_cleanup_pending',
                'aborted_cleanup_pending'
            )
            AND destination_cloud_connection_id
                = from_cloud_connection_id
            AND destination_storage_connection_id
                = from_storage_connection_id
        )
        OR (
            phase = 'source_cleanup_pending'
            AND destination_cloud_connection_id
                = to_cloud_connection_id
            AND destination_storage_connection_id
                = to_storage_connection_id
        )
        OR (
            phase = 'idle'
            AND last_operation_kind = 'confirm_cleanup'
            AND cleanup_conclusion = 'confirmed'
            AND (
                (
                    cleanup_kind = 'partial_destination_copy'
                    AND destination_cloud_connection_id
                        = from_cloud_connection_id
                    AND destination_storage_connection_id
                        = from_storage_connection_id
                )
                OR (
                    cleanup_kind = 'source_copy'
                    AND destination_cloud_connection_id
                        = to_cloud_connection_id
                    AND destination_storage_connection_id
                        = to_storage_connection_id
                )
            )
        )
        OR (
            phase = 'idle'
            AND (
                last_operation_kind <> 'confirm_cleanup'
                OR cleanup_conclusion
                    IS DISTINCT FROM 'confirmed'
            )
        )
    ),
    -- The resulting axes of the last operation are exact
    -- against the row: phase and destination pair always, the
    -- copied pair the active copied pair, and zero on idle.
    CONSTRAINT ck_space_cloud_storages_resulting_exact CHECK (
        resulting_phase = phase
        AND resulting_destination_cloud_connection_id
            = destination_cloud_connection_id
        AND resulting_destination_storage_connection_id
            = destination_storage_connection_id
        AND (
            (
                phase = 'idle'
                AND resulting_copied_objects = 0
                AND resulting_copied_bytes = 0
            )
            OR (
                phase <> 'idle'
                AND resulting_copied_objects = copied_objects
                AND resulting_copied_bytes = copied_bytes
            )
        )
    ),
    -- The last-operation matrix, two-way by kind across the
    -- twenty-four nullable operation axes. Mode rides begin
    -- only, method the manual begin only, actor and device the
    -- manual begin, the owner abort and optionally the commit,
    -- the source axes, free space and quota snapshot begin
    -- only, the destination provider axes genesis, begin,
    -- commit and observe ownership transfer only, and each
    -- conclusion, aborter, cleanup and side axis its own kind
    -- only. The operation epoch and policy version are null at
    -- genesis and present on every later kind.
    CONSTRAINT ck_space_cloud_storages_operation_matrix
        CHECK (
        (
            last_operation_kind = 'genesis'
            AND num_nonnulls(
                destination_provider,
                destination_provider_account_ref_id,
                destination_oauth_scope_binding_id,
                destination_serving
            ) = 4
            AND num_nonnulls(
                operation_epoch, operation_policy_version,
                actor_account_id, device_id, method, mode,
                old_owner_account_id, source_provider,
                source_provider_account_ref_id,
                source_oauth_scope_binding_id, source_serving,
                free_space_bytes, quota_used_bytes,
                quota_reserved_bytes, quota_limit_bytes,
                verify_conclusion, aborter, cleanup_kind,
                cleanup_conclusion, authorization_lost_side
            ) = 0
            AND destination_serving <> 'locked_cloud'
        )
        OR (
            last_operation_kind = 'begin'
            AND num_nonnulls(
                operation_epoch, operation_policy_version,
                mode, source_provider,
                source_provider_account_ref_id,
                source_oauth_scope_binding_id, source_serving,
                destination_provider,
                destination_provider_account_ref_id,
                destination_oauth_scope_binding_id,
                destination_serving, free_space_bytes,
                quota_used_bytes, quota_reserved_bytes,
                quota_limit_bytes
            ) = 15
            AND num_nonnulls(
                old_owner_account_id, verify_conclusion,
                aborter, cleanup_kind, cleanup_conclusion,
                authorization_lost_side
            ) = 0
            AND (
                (
                    mode = 'manual'
                    AND actor_account_id = owner_account_id
                    AND num_nonnulls(device_id, method) = 2
                )
                OR (
                    mode = 'automatic'
                    AND num_nonnulls(
                        actor_account_id, device_id, method
                    ) = 0
                    AND source_serving = 'usable_degraded'
                )
            )
            AND source_serving <> 'locked_cloud'
            AND destination_serving = 'usable'
            AND NOT (
                source_provider = destination_provider
                AND source_provider_account_ref_id
                    = destination_provider_account_ref_id
            )
            AND total_bytes IS NOT NULL
            AND free_space_bytes >= total_bytes
            AND quota_used_bytes + quota_reserved_bytes
                <= quota_limit_bytes
        )
        OR (
            last_operation_kind = 'progress'
            AND num_nonnulls(
                operation_epoch, operation_policy_version
            ) = 2
            AND num_nonnulls(
                actor_account_id, device_id, method, mode,
                old_owner_account_id, source_provider,
                destination_provider,
                source_provider_account_ref_id,
                destination_provider_account_ref_id,
                source_oauth_scope_binding_id,
                destination_oauth_scope_binding_id,
                source_serving, destination_serving,
                free_space_bytes, quota_used_bytes,
                quota_reserved_bytes, quota_limit_bytes,
                verify_conclusion, aborter, cleanup_kind,
                cleanup_conclusion, authorization_lost_side
            ) = 0
        )
        OR (
            last_operation_kind = 'verify'
            AND num_nonnulls(
                operation_epoch, operation_policy_version,
                verify_conclusion
            ) = 3
            AND num_nonnulls(
                actor_account_id, device_id, method, mode,
                old_owner_account_id, source_provider,
                destination_provider,
                source_provider_account_ref_id,
                destination_provider_account_ref_id,
                source_oauth_scope_binding_id,
                destination_oauth_scope_binding_id,
                source_serving, destination_serving,
                free_space_bytes, quota_used_bytes,
                quota_reserved_bytes, quota_limit_bytes,
                aborter, cleanup_kind, cleanup_conclusion,
                authorization_lost_side
            ) = 0
        )
        OR (
            last_operation_kind = 'abort'
            AND num_nonnulls(
                operation_epoch, operation_policy_version,
                aborter
            ) = 3
            AND num_nonnulls(
                method, mode, old_owner_account_id,
                source_provider, destination_provider,
                source_provider_account_ref_id,
                destination_provider_account_ref_id,
                source_oauth_scope_binding_id,
                destination_oauth_scope_binding_id,
                source_serving, destination_serving,
                free_space_bytes, quota_used_bytes,
                quota_reserved_bytes, quota_limit_bytes,
                verify_conclusion, cleanup_kind,
                cleanup_conclusion, authorization_lost_side
            ) = 0
            AND (
                (
                    aborter = 'owner'
                    AND actor_account_id = owner_account_id
                    AND num_nonnulls(device_id) = 1
                )
                OR (
                    aborter = 'system'
                    AND num_nonnulls(
                        actor_account_id, device_id
                    ) = 0
                )
            )
        )
        OR (
            last_operation_kind = 'commit'
            AND num_nonnulls(
                operation_epoch, operation_policy_version,
                destination_provider,
                destination_provider_account_ref_id,
                destination_oauth_scope_binding_id,
                destination_serving
            ) = 6
            AND num_nonnulls(
                method, mode, old_owner_account_id,
                source_provider,
                source_provider_account_ref_id,
                source_oauth_scope_binding_id, source_serving,
                free_space_bytes, quota_used_bytes,
                quota_reserved_bytes, quota_limit_bytes,
                verify_conclusion, aborter, cleanup_kind,
                cleanup_conclusion, authorization_lost_side
            ) = 0
            AND (
                num_nonnulls(actor_account_id, device_id) = 0
                OR (
                    actor_account_id = owner_account_id
                    AND num_nonnulls(device_id) = 1
                )
            )
            AND destination_serving = 'usable'
        )
        OR (
            last_operation_kind = 'confirm_cleanup'
            AND num_nonnulls(
                operation_epoch, operation_policy_version,
                cleanup_kind, cleanup_conclusion
            ) = 4
            AND num_nonnulls(
                actor_account_id, device_id, method, mode,
                old_owner_account_id, source_provider,
                destination_provider,
                source_provider_account_ref_id,
                destination_provider_account_ref_id,
                source_oauth_scope_binding_id,
                destination_oauth_scope_binding_id,
                source_serving, destination_serving,
                free_space_bytes, quota_used_bytes,
                quota_reserved_bytes, quota_limit_bytes,
                verify_conclusion, aborter,
                authorization_lost_side
            ) = 0
        )
        OR (
            last_operation_kind
                = 'observe_authorization_lost'
            AND num_nonnulls(
                operation_epoch, operation_policy_version,
                authorization_lost_side
            ) = 3
            AND num_nonnulls(
                actor_account_id, device_id, method, mode,
                old_owner_account_id, source_provider,
                destination_provider,
                source_provider_account_ref_id,
                destination_provider_account_ref_id,
                source_oauth_scope_binding_id,
                destination_oauth_scope_binding_id,
                source_serving, destination_serving,
                free_space_bytes, quota_used_bytes,
                quota_reserved_bytes, quota_limit_bytes,
                verify_conclusion, aborter, cleanup_kind,
                cleanup_conclusion
            ) = 0
        )
        OR (
            last_operation_kind
                = 'observe_ownership_transfer'
            AND num_nonnulls(
                operation_epoch, operation_policy_version,
                old_owner_account_id, destination_provider,
                destination_provider_account_ref_id,
                destination_oauth_scope_binding_id,
                destination_serving
            ) = 7
            AND num_nonnulls(
                actor_account_id, device_id, method, mode,
                source_provider,
                source_provider_account_ref_id,
                source_oauth_scope_binding_id, source_serving,
                free_space_bytes, quota_used_bytes,
                quota_reserved_bytes, quota_limit_bytes,
                verify_conclusion, aborter, cleanup_kind,
                cleanup_conclusion, authorization_lost_side
            ) = 0
            AND old_owner_account_id <> owner_account_id
            AND destination_serving <> 'locked_cloud'
        )
    ),
    -- The operation epoch and policy version equal the active
    -- fence on the kinds the domain binds to the fence: begin,
    -- progress, verify, commit and confirm cleanup while the
    -- fence is still on the row. A confirmed cleanup has
    -- cleared the fence, so its operation axes carry the fence
    -- values alone on the idle row; the guard binds the
    -- operation axes of both confirm conclusions exact against
    -- the previous fence at write time. Abort and the two
    -- observations record a free snapshot and are never
    -- compared to the fence.
    CONSTRAINT ck_space_cloud_storages_operation_fence CHECK (
        last_operation_kind NOT IN (
            'begin', 'progress', 'verify', 'commit',
            'confirm_cleanup'
        )
        OR fence_epoch IS NULL
        OR (
            operation_epoch = fence_epoch
            AND operation_policy_version
                = fence_policy_version
        )
    ),
    -- Feasibility and the generation floor of each shape, exact
    -- as domain rehydrate: genesis idle at 1 with no last
    -- migration and the event instant equal to the created
    -- instant; begin copying at 2 copied zero; progress copying
    -- at 3 copied non-zero; verify, abort and observe
    -- authorization lost at 3 plus one when a progress write
    -- must have preceded a non-zero copied pair; commit at 4
    -- plus that same progress write; a confirmed cleanup idle
    -- at 4 for the partial destination and 5 for the source,
    -- an authorization-lost cleanup keeping its phase at the
    -- same floors plus the progress write; observe ownership
    -- transfer idle at 2 with no earlier migration and 5 with
    -- the retained last migration identifier.
    CONSTRAINT ck_space_cloud_storages_recorded_floor CHECK (
        (
            last_operation_kind = 'genesis'
            AND phase = 'idle'
            AND generation = 1
            AND last_migration_id IS NULL
            AND last_event_at = created_at
        )
        OR (
            last_operation_kind = 'begin'
            AND phase = 'copying'
            AND generation >= 2
            AND copied_objects = 0
            AND copied_bytes = 0
        )
        OR (
            last_operation_kind = 'progress'
            AND phase = 'copying'
            AND generation >= 3
            AND (copied_objects <> 0 OR copied_bytes <> 0)
        )
        OR (
            last_operation_kind = 'verify'
            AND (
                (
                    verify_conclusion = 'verified'
                    AND phase = 'verified'
                    AND copied_objects = total_objects
                    AND copied_bytes = total_bytes
                )
                OR (
                    verify_conclusion IN (
                        'missing', 'mismatch'
                    )
                    AND phase = 'failed_cleanup_pending'
                )
            )
            AND generation >= 3 + CASE
                WHEN copied_objects <> 0
                    OR copied_bytes <> 0 THEN 1
                ELSE 0
            END
        )
        OR (
            last_operation_kind = 'abort'
            AND phase = 'aborted_cleanup_pending'
            AND generation >= 3 + CASE
                WHEN copied_objects <> 0
                    OR copied_bytes <> 0 THEN 1
                ELSE 0
            END
        )
        OR (
            last_operation_kind
                = 'observe_authorization_lost'
            AND phase = 'failed_cleanup_pending'
            AND generation >= 3 + CASE
                WHEN copied_objects <> 0
                    OR copied_bytes <> 0 THEN 1
                ELSE 0
            END
        )
        OR (
            last_operation_kind = 'commit'
            AND phase = 'source_cleanup_pending'
            AND generation >= 4 + CASE
                WHEN copied_objects <> 0
                    OR copied_bytes <> 0 THEN 1
                ELSE 0
            END
        )
        OR (
            last_operation_kind = 'confirm_cleanup'
            AND cleanup_conclusion = 'confirmed'
            AND phase = 'idle'
            AND last_migration_id IS NOT NULL
            AND generation >= CASE
                WHEN cleanup_kind = 'source_copy' THEN 5
                ELSE 4
            END
        )
        OR (
            last_operation_kind = 'confirm_cleanup'
            AND cleanup_conclusion = 'authorization_lost'
            AND (
                (
                    cleanup_kind = 'partial_destination_copy'
                    AND phase IN (
                        'failed_cleanup_pending',
                        'aborted_cleanup_pending'
                    )
                )
                OR (
                    cleanup_kind = 'source_copy'
                    AND phase = 'source_cleanup_pending'
                )
            )
            AND generation >= CASE
                WHEN cleanup_kind = 'source_copy' THEN 5
                ELSE 4
            END + CASE
                WHEN copied_objects <> 0
                    OR copied_bytes <> 0 THEN 1
                ELSE 0
            END
        )
        OR (
            last_operation_kind
                = 'observe_ownership_transfer'
            AND phase = 'idle'
            AND generation >= CASE
                WHEN last_migration_id IS NULL THEN 2
                ELSE 5
            END
        )
    )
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
-- retry with a fresh instant; the no-write exact-retry and
-- no-change outcomes never write, so they are unaffected.
-- Write protocol inside one bundle transaction: ledger heads
-- and entries are distinct steps. The heads of layers 1
-- (account operation), 2 (space operation), 4 (device and
-- directive), 4b (account audit), 4c (space audit) and 4d
-- (quota) that the bundle touches are locked and written in
-- layer order before the layer 5 source aggregates; within
-- layer 5 the email change rows come first (several accounts
-- in ascending account identifier order), then the cloud
-- connection rows in ascending identifier order, the space
-- row, this storage row, the membership row, the
-- configuration row, the invite row, the upload row and the
-- item deletion row; audit entries, outbox entries and
-- operation-ledger entries are written only after layer 5,
-- never locking a ledger head for the first time at that
-- step. The storage row sits directly after the space row
-- because a begin reads the space owner, epoch and policy
-- version under a share lock, an ownership observation reads
-- the space owner under a share lock (a commit reads no
-- spaces row), and the write freeze it records gates the
-- membership, configuration, invite, upload and deletion
-- work of the same bundle: a bundle that locked one of those
-- rows first and
-- the storage row second would invert against a migration
-- bundle locking its storage row first and its uploads second,
-- and the two would deadlock. The guards rely on that order
-- only for their own row; they lock nothing else on the
-- caller's behalf. Several transitions in one transaction
-- repeat the CAS step in effect order. The primary key is
-- final under concurrency; no upsert anywhere, and a unique
-- conflict is a distinct PostgreSQL error, not the generic
-- guard error: the caller rolls back, maps it to a generic
-- outward code with constraint detail redacted, and
-- reclassifies in a fresh transaction.
-- ---------------------------------------------------------------------
CREATE FUNCTION app.guard_space_cloud_storages()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    space_owner uuid;
    space_epoch bigint;
    space_policy_version bigint;
    space_created_at timestamptz;
BEGIN
    IF TG_OP = 'DELETE' THEN
        PERFORM app.guard_fail();
    ELSIF TG_OP = 'INSERT' THEN
        -- Genesis row only: idle at generation 1 from base 0
        -- with a genesis last operation and no last migration,
        -- the created and event instants equal and the event
        -- instant inside the database clock window, and the
        -- created instant and owner exactly the spaces row
        -- values, read under a share lock so the space creation
        -- bundle is the one transaction that can write this
        -- row. A late genesis cannot be backdated or freshly
        -- dated into existence; a later backfill slice must
        -- replace this guard explicitly, never bypass it ad
        -- hoc. This guard alone does not prove the space
        -- creation authority, the destination connection
        -- serving state or the rest of the bundle: those are
        -- the caller's transaction, and the deferred validator
        -- still demands the genesis operation ledger entry.
        SELECT owner_account_id, created_at
            INTO space_owner, space_created_at
        FROM app.spaces
        WHERE space_id = NEW.space_id
        FOR SHARE;
        IF NEW.phase <> 'idle'
            OR NEW.generation <> 1
            OR NEW.base_generation <> 0
            OR NEW.last_operation_kind <> 'genesis'
            OR NEW.last_migration_id IS NOT NULL
            OR NEW.created_at <> NEW.last_event_at
            OR NEW.last_event_at
                > clock_timestamp() + interval '60 seconds'
            OR NEW.last_event_at
                < clock_timestamp() - interval '300 seconds'
            OR space_created_at IS NULL
            OR NEW.created_at <> space_created_at
            OR NEW.owner_account_id <> space_owner
        THEN
            PERFORM app.guard_fail();
        END IF;
    ELSE
        -- CAS step common to every transition: the generation
        -- advances exactly one step, the operation identifier
        -- is fresh against the recorded one, and the space and
        -- created instant are immutable, so a no-write exact
        -- retry or no-change outcome never reaches this update
        -- and a replayed write fails on the generation alone.
        -- The event instant never moves backwards and stays
        -- inside the database clock window; keeping the same
        -- instant as the previous event is allowed on every
        -- transition, as in the domain monotonic clock.
        IF NEW.generation <> OLD.generation + 1
            OR NEW.last_operation_id = OLD.last_operation_id
            OR NEW.space_id <> OLD.space_id
            OR NEW.created_at <> OLD.created_at
            OR NEW.last_event_at < OLD.last_event_at
            OR NEW.last_event_at
                > clock_timestamp() + interval '60 seconds'
            OR NEW.last_event_at
                < clock_timestamp() - interval '300 seconds'
        THEN
            PERFORM app.guard_fail();
        END IF;
        -- Exactly one of eight closed transitions, keyed by
        -- the recorded kind. The owner, destination pointer,
        -- route, totals, fence and last migration identifier
        -- stay exact outside the axes each transition may
        -- move, so no transition can rewrite the active
        -- migration it claims to continue.
        IF NEW.last_operation_kind = 'begin' THEN
            SELECT owner_account_id, epoch, policy_version
                INTO space_owner, space_epoch,
                    space_policy_version
            FROM app.spaces
            WHERE space_id = NEW.space_id
            FOR SHARE;
            IF OLD.phase <> 'idle'
                OR NEW.phase <> 'copying'
                OR NEW.owner_account_id
                    <> OLD.owner_account_id
                OR NEW.owner_account_id <> space_owner
                OR NEW.fence_epoch IS DISTINCT FROM space_epoch
                OR NEW.fence_policy_version
                    IS DISTINCT FROM space_policy_version
                OR NEW.migration_id
                    IS NOT DISTINCT FROM OLD.last_migration_id
                OR NEW.destination_cloud_connection_id
                    <> OLD.destination_cloud_connection_id
                OR NEW.destination_storage_connection_id
                    <> OLD.destination_storage_connection_id
                OR NEW.from_cloud_connection_id
                    <> OLD.destination_cloud_connection_id
                OR NEW.from_storage_connection_id
                    <> OLD.destination_storage_connection_id
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSIF NEW.last_operation_kind = 'progress' THEN
            IF OLD.phase <> 'copying'
                OR NEW.phase <> 'copying'
                OR NEW.owner_account_id
                    <> OLD.owner_account_id
                OR NEW.destination_cloud_connection_id
                    <> OLD.destination_cloud_connection_id
                OR NEW.destination_storage_connection_id
                    <> OLD.destination_storage_connection_id
                OR NEW.migration_id
                    IS DISTINCT FROM OLD.migration_id
                OR NEW.from_cloud_connection_id
                    IS DISTINCT FROM OLD.from_cloud_connection_id
                OR NEW.from_storage_connection_id
                    IS DISTINCT FROM
                        OLD.from_storage_connection_id
                OR NEW.to_cloud_connection_id
                    IS DISTINCT FROM OLD.to_cloud_connection_id
                OR NEW.to_storage_connection_id
                    IS DISTINCT FROM OLD.to_storage_connection_id
                OR NEW.total_objects
                    IS DISTINCT FROM OLD.total_objects
                OR NEW.total_bytes
                    IS DISTINCT FROM OLD.total_bytes
                OR NEW.fence_epoch
                    IS DISTINCT FROM OLD.fence_epoch
                OR NEW.fence_policy_version
                    IS DISTINCT FROM OLD.fence_policy_version
                OR NEW.last_migration_id
                    IS DISTINCT FROM OLD.last_migration_id
                OR NEW.copied_objects < OLD.copied_objects
                OR NEW.copied_bytes < OLD.copied_bytes
                OR (
                    NEW.copied_objects = OLD.copied_objects
                    AND NEW.copied_bytes = OLD.copied_bytes
                )
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSIF NEW.last_operation_kind = 'verify' THEN
            IF OLD.phase <> 'copying'
                OR NEW.phase NOT IN (
                    'verified', 'failed_cleanup_pending'
                )
                OR NEW.owner_account_id
                    <> OLD.owner_account_id
                OR NEW.destination_cloud_connection_id
                    <> OLD.destination_cloud_connection_id
                OR NEW.destination_storage_connection_id
                    <> OLD.destination_storage_connection_id
                OR NEW.migration_id
                    IS DISTINCT FROM OLD.migration_id
                OR NEW.from_cloud_connection_id
                    IS DISTINCT FROM OLD.from_cloud_connection_id
                OR NEW.from_storage_connection_id
                    IS DISTINCT FROM
                        OLD.from_storage_connection_id
                OR NEW.to_cloud_connection_id
                    IS DISTINCT FROM OLD.to_cloud_connection_id
                OR NEW.to_storage_connection_id
                    IS DISTINCT FROM OLD.to_storage_connection_id
                OR NEW.total_objects
                    IS DISTINCT FROM OLD.total_objects
                OR NEW.total_bytes
                    IS DISTINCT FROM OLD.total_bytes
                OR NEW.copied_objects
                    IS DISTINCT FROM OLD.copied_objects
                OR NEW.copied_bytes
                    IS DISTINCT FROM OLD.copied_bytes
                OR NEW.fence_epoch
                    IS DISTINCT FROM OLD.fence_epoch
                OR NEW.fence_policy_version
                    IS DISTINCT FROM OLD.fence_policy_version
                OR NEW.last_migration_id
                    IS DISTINCT FROM OLD.last_migration_id
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSIF NEW.last_operation_kind = 'abort' THEN
            IF OLD.phase NOT IN ('copying', 'verified')
                OR NEW.phase <> 'aborted_cleanup_pending'
                OR NEW.owner_account_id
                    <> OLD.owner_account_id
                OR NEW.destination_cloud_connection_id
                    <> OLD.destination_cloud_connection_id
                OR NEW.destination_storage_connection_id
                    <> OLD.destination_storage_connection_id
                OR NEW.migration_id
                    IS DISTINCT FROM OLD.migration_id
                OR NEW.from_cloud_connection_id
                    IS DISTINCT FROM OLD.from_cloud_connection_id
                OR NEW.from_storage_connection_id
                    IS DISTINCT FROM
                        OLD.from_storage_connection_id
                OR NEW.to_cloud_connection_id
                    IS DISTINCT FROM OLD.to_cloud_connection_id
                OR NEW.to_storage_connection_id
                    IS DISTINCT FROM OLD.to_storage_connection_id
                OR NEW.total_objects
                    IS DISTINCT FROM OLD.total_objects
                OR NEW.total_bytes
                    IS DISTINCT FROM OLD.total_bytes
                OR NEW.copied_objects
                    IS DISTINCT FROM OLD.copied_objects
                OR NEW.copied_bytes
                    IS DISTINCT FROM OLD.copied_bytes
                OR NEW.fence_epoch
                    IS DISTINCT FROM OLD.fence_epoch
                OR NEW.fence_policy_version
                    IS DISTINCT FROM OLD.fence_policy_version
                OR NEW.last_migration_id
                    IS DISTINCT FROM OLD.last_migration_id
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSIF NEW.last_operation_kind
            = 'observe_authorization_lost' THEN
            IF OLD.phase NOT IN ('copying', 'verified')
                OR NEW.phase <> 'failed_cleanup_pending'
                OR NEW.owner_account_id
                    <> OLD.owner_account_id
                OR NEW.destination_cloud_connection_id
                    <> OLD.destination_cloud_connection_id
                OR NEW.destination_storage_connection_id
                    <> OLD.destination_storage_connection_id
                OR NEW.migration_id
                    IS DISTINCT FROM OLD.migration_id
                OR NEW.from_cloud_connection_id
                    IS DISTINCT FROM OLD.from_cloud_connection_id
                OR NEW.from_storage_connection_id
                    IS DISTINCT FROM
                        OLD.from_storage_connection_id
                OR NEW.to_cloud_connection_id
                    IS DISTINCT FROM OLD.to_cloud_connection_id
                OR NEW.to_storage_connection_id
                    IS DISTINCT FROM OLD.to_storage_connection_id
                OR NEW.total_objects
                    IS DISTINCT FROM OLD.total_objects
                OR NEW.total_bytes
                    IS DISTINCT FROM OLD.total_bytes
                OR NEW.copied_objects
                    IS DISTINCT FROM OLD.copied_objects
                OR NEW.copied_bytes
                    IS DISTINCT FROM OLD.copied_bytes
                OR NEW.fence_epoch
                    IS DISTINCT FROM OLD.fence_epoch
                OR NEW.fence_policy_version
                    IS DISTINCT FROM OLD.fence_policy_version
                OR NEW.last_migration_id
                    IS DISTINCT FROM OLD.last_migration_id
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSIF NEW.last_operation_kind = 'commit' THEN
            IF OLD.phase <> 'verified'
                OR NEW.phase <> 'source_cleanup_pending'
                OR NEW.owner_account_id
                    <> OLD.owner_account_id
                OR NEW.destination_cloud_connection_id
                    IS DISTINCT FROM OLD.to_cloud_connection_id
                OR NEW.destination_storage_connection_id
                    IS DISTINCT FROM OLD.to_storage_connection_id
                OR NEW.migration_id
                    IS DISTINCT FROM OLD.migration_id
                OR NEW.from_cloud_connection_id
                    IS DISTINCT FROM OLD.from_cloud_connection_id
                OR NEW.from_storage_connection_id
                    IS DISTINCT FROM
                        OLD.from_storage_connection_id
                OR NEW.to_cloud_connection_id
                    IS DISTINCT FROM OLD.to_cloud_connection_id
                OR NEW.to_storage_connection_id
                    IS DISTINCT FROM OLD.to_storage_connection_id
                OR NEW.total_objects
                    IS DISTINCT FROM OLD.total_objects
                OR NEW.total_bytes
                    IS DISTINCT FROM OLD.total_bytes
                OR NEW.copied_objects
                    IS DISTINCT FROM OLD.copied_objects
                OR NEW.copied_bytes
                    IS DISTINCT FROM OLD.copied_bytes
                OR NEW.fence_epoch
                    IS DISTINCT FROM OLD.fence_epoch
                OR NEW.fence_policy_version
                    IS DISTINCT FROM OLD.fence_policy_version
                OR NEW.last_migration_id
                    IS DISTINCT FROM OLD.last_migration_id
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSIF NEW.last_operation_kind = 'confirm_cleanup' THEN
            IF OLD.phase NOT IN (
                    'failed_cleanup_pending',
                    'aborted_cleanup_pending',
                    'source_cleanup_pending'
                )
                OR NEW.owner_account_id
                    <> OLD.owner_account_id
                OR NEW.destination_cloud_connection_id
                    <> OLD.destination_cloud_connection_id
                OR NEW.destination_storage_connection_id
                    <> OLD.destination_storage_connection_id
                OR NEW.from_cloud_connection_id
                    IS DISTINCT FROM OLD.from_cloud_connection_id
                OR NEW.from_storage_connection_id
                    IS DISTINCT FROM
                        OLD.from_storage_connection_id
                OR NEW.to_cloud_connection_id
                    IS DISTINCT FROM OLD.to_cloud_connection_id
                OR NEW.to_storage_connection_id
                    IS DISTINCT FROM OLD.to_storage_connection_id
                OR NEW.last_migration_id
                    IS DISTINCT FROM OLD.migration_id
                OR NEW.operation_epoch
                    IS DISTINCT FROM OLD.fence_epoch
                OR NEW.operation_policy_version
                    IS DISTINCT FROM OLD.fence_policy_version
                OR (
                    OLD.phase IN (
                        'failed_cleanup_pending',
                        'aborted_cleanup_pending'
                    )
                    AND NEW.cleanup_kind
                        <> 'partial_destination_copy'
                )
                OR (
                    OLD.phase = 'source_cleanup_pending'
                    AND NEW.cleanup_kind <> 'source_copy'
                )
                OR (
                    NEW.cleanup_conclusion = 'confirmed'
                    AND NEW.phase <> 'idle'
                )
                OR (
                    NEW.cleanup_conclusion
                        = 'authorization_lost'
                    AND (
                        NEW.phase <> OLD.phase
                        OR NEW.migration_id
                            IS DISTINCT FROM OLD.migration_id
                        OR NEW.total_objects
                            IS DISTINCT FROM OLD.total_objects
                        OR NEW.total_bytes
                            IS DISTINCT FROM OLD.total_bytes
                        OR NEW.copied_objects
                            IS DISTINCT FROM OLD.copied_objects
                        OR NEW.copied_bytes
                            IS DISTINCT FROM OLD.copied_bytes
                        OR NEW.fence_epoch
                            IS DISTINCT FROM OLD.fence_epoch
                        OR NEW.fence_policy_version
                            IS DISTINCT FROM
                                OLD.fence_policy_version
                    )
                )
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSIF NEW.last_operation_kind
            = 'observe_ownership_transfer' THEN
            SELECT owner_account_id INTO space_owner
            FROM app.spaces
            WHERE space_id = NEW.space_id
            FOR SHARE;
            IF OLD.phase <> 'idle'
                OR NEW.phase <> 'idle'
                OR NEW.old_owner_account_id
                    IS DISTINCT FROM OLD.owner_account_id
                OR NEW.owner_account_id <> space_owner
                OR NEW.last_migration_id
                    IS DISTINCT FROM OLD.last_migration_id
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

CREATE TRIGGER trg_space_cloud_storages_guard
    BEFORE INSERT OR UPDATE OR DELETE
    ON app.space_cloud_storages
    FOR EACH ROW
    EXECUTE FUNCTION app.guard_space_cloud_storages();

-- The deferred commit validator runs at commit, after the whole
-- bundle, so the ledger entry may be written in bundle order
-- around this row. Per queued snapshot it re-requires the
-- space operation ledger entry of the last operation under the
-- space, genesis included, so an intermediate operation dropped
-- from the ledger cannot commit behind a later one; and it
-- re-requires every destination, from and to pair as one
-- account cloud connection row owned by the row owner, so the
-- two identifier axes of a route end can never be re-paired
-- across connections or across owners. The entry family, kind
-- and fingerprint are not compared: slice 0001 closes none of
-- those text axes for this family, only their pattern, so no
-- string taxonomy is invented and permanent deduplication
-- stays the caller ledger protocol. The caller must never
-- force this constraint trigger immediate and then mutate the
-- ledger entries or connection rows in the same transaction:
-- each pair is judged when the trigger runs, and a later
-- mutation in that transaction is re-judged only at the next
-- storage write. This validator alone is not the whole of
-- domain rehydrate: the transition history is ensured by the
-- guard at write time and is not rescanned here, so validator
-- plus guard plus the CHECK matrices together mirror the
-- committed state. The trigger sits on the storage table only,
-- so a space with no storage row is invisible here: the
-- genesis row in the space creation bundle is the caller's
-- obligation, but a bundle that wrote this row without its
-- ledger entry or with a re-paired route end cannot commit.
CREATE FUNCTION app.validate_space_cloud_storage()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
BEGIN
    IF (NOT EXISTS (
            SELECT 1
            FROM app.space_operation_ledger_entries
            WHERE space_id = NEW.space_id
                AND operation_id = NEW.last_operation_id
        ))
        OR NOT EXISTS (
            SELECT 1
            FROM app.account_cloud_connections
            WHERE cloud_connection_id
                    = NEW.destination_cloud_connection_id
                AND storage_connection_id
                    = NEW.destination_storage_connection_id
                AND owner_account_id = NEW.owner_account_id
        )
        OR (
            NEW.from_cloud_connection_id IS NOT NULL
            AND NOT EXISTS (
                SELECT 1
                FROM app.account_cloud_connections
                WHERE cloud_connection_id
                        = NEW.from_cloud_connection_id
                    AND storage_connection_id
                        = NEW.from_storage_connection_id
                    AND owner_account_id
                        = NEW.owner_account_id
            )
        )
        OR (
            NEW.to_cloud_connection_id IS NOT NULL
            AND NOT EXISTS (
                SELECT 1
                FROM app.account_cloud_connections
                WHERE cloud_connection_id
                        = NEW.to_cloud_connection_id
                    AND storage_connection_id
                        = NEW.to_storage_connection_id
                    AND owner_account_id
                        = NEW.owner_account_id
            )
        )
    THEN
        PERFORM app.guard_fail();
    END IF;
    RETURN NULL;
END;
$$;

CREATE CONSTRAINT TRIGGER trg_space_cloud_storages_valid
    AFTER INSERT OR UPDATE ON app.space_cloud_storages
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION app.validate_space_cloud_storage();

COMMIT;
