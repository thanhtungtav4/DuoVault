-- DuetVault trusted-device registry schema, slice 0002.
-- DRAFT / NHAP: NOT APPLIED, NOT PARSER-VERIFIED.
-- Chua ap dung vao bat ky co so du lieu nao, chua duoc kiem chung
-- bang trinh phan tich cu phap cua PostgreSQL 17, va khong phai
-- bang chung cho bat ky cong kiem soat nao (khong tick gate, khong
-- phai bang chung G1).
-- Target dialect: PostgreSQL 17, plain SQL only. Applies only
-- after slice 0001 (schema app, accounts, leases,
-- owner_approval_consumptions and app.guard_fail must exist).
-- No roles, no grants, no migration runner, no dependencies here:
-- those belong to a later slice with a real database.
-- Identifiers are application-generated uuid values supplied
-- explicitly by the caller; every value is supplied, none implied.
-- All instants are timestamptz. Closed value sets are text plus
-- CHECK constraints. This slice stores identifiers, status and
-- instants only: no device profile, no credential material and
-- no vault content of any kind.
-- The registry head and its device entries reference each other
-- (entries belong to a head; the head pointer names one entry).
-- Both directions cannot be declared inline in one file without
-- a third ALTER, and this slice allows exactly the two composite
-- foreign keys added to leases and owner_approval_consumptions
-- below, so the entry-to-head direction is a declared foreign
-- key and the primary-pointer direction is enforced by the
-- deferred bundle validator at commit (D-B1). See design note.
-- State guards (end of file) enforce, in the database itself:
-- D-B1 genesis bundle deferred, D-B2 active-device ceiling
-- (immediate at enroll insert, deferred validator as final
-- check), D-B3 enrollment rate window, D-B4 head CAS,
-- primary-pointer movement, previous-bundle completeness and
-- operation-identifier non-reuse, D-B5 entry transitions and
-- no DELETE, D-B6 slice conventions (uuid, clock window,
-- generic guard errors). Cross-space revocation effects are
-- the caller's transaction, not this slice; see design note.

BEGIN;

-- ---------------------------------------------------------------------
-- account_device_registries: one head row per account. The head
-- holds the primary-device pointer, the CAS generation, the
-- creation and last-event instants, and the last recorded
-- operation flattened into columns (id, kind, recorded instant,
-- resulting primary, plus every fingerprint axis of the domain
-- DeviceOperationFingerprint). There is no updated_at: the
-- last-event instant is that axis. Role is derived, never
-- stored: active plus pointer is primary, other active entries
-- are trusted secondaries, revoked is terminal. Revoking the
-- primary keeps the pointer on the revoked entry; only a
-- promote operation moves it.
-- ---------------------------------------------------------------------
CREATE TABLE app.account_device_registries (
    account_id uuid NOT NULL,
    primary_device_id uuid NOT NULL,
    generation bigint NOT NULL,
    created_at timestamptz NOT NULL,
    last_event_at timestamptz NOT NULL,
    last_operation_id uuid,
    last_operation_kind text,
    last_operation_recorded_at timestamptz,
    last_operation_resulting_primary_device_id uuid,
    last_operation_target_device_id uuid,
    last_operation_from_device_id uuid,
    last_operation_actor_device_id uuid,
    last_operation_enrollment_method text,
    last_operation_reauth_method text,
    last_operation_transfer_path text,
    last_operation_was_primary boolean,
    last_operation_vault_snapshot_id uuid,
    CONSTRAINT pk_account_device_registries PRIMARY KEY (account_id),
    CONSTRAINT fk_account_device_registries_account
        FOREIGN KEY (account_id)
        REFERENCES app.accounts (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT ck_account_device_registries_ids_not_nil CHECK (
        account_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND primary_device_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND (
            last_operation_id IS NULL
            OR last_operation_id <> '00000000-0000-0000-0000-000000000000'::uuid
        )
        AND (
            last_operation_resulting_primary_device_id IS NULL
            OR last_operation_resulting_primary_device_id
                <> '00000000-0000-0000-0000-000000000000'::uuid
        )
        AND (
            last_operation_target_device_id IS NULL
            OR last_operation_target_device_id
                <> '00000000-0000-0000-0000-000000000000'::uuid
        )
        AND (
            last_operation_from_device_id IS NULL
            OR last_operation_from_device_id
                <> '00000000-0000-0000-0000-000000000000'::uuid
        )
        AND (
            last_operation_actor_device_id IS NULL
            OR last_operation_actor_device_id
                <> '00000000-0000-0000-0000-000000000000'::uuid
        )
        AND (
            last_operation_vault_snapshot_id IS NULL
            OR last_operation_vault_snapshot_id
                <> '00000000-0000-0000-0000-000000000000'::uuid
        )
    ),
    CONSTRAINT ck_account_device_registries_generation
        CHECK (generation BETWEEN 1 AND 1000000000),
    CONSTRAINT ck_account_device_registries_last_event_after_created
        CHECK (last_event_at >= created_at),
    CONSTRAINT ck_account_device_registries_last_operation_kind CHECK (
        last_operation_kind IS NULL
        OR last_operation_kind IN ('enroll', 'revoke', 'promote')
    ),
    CONSTRAINT ck_account_device_registries_enrollment_method CHECK (
        last_operation_enrollment_method IS NULL
        OR last_operation_enrollment_method
            IN ('trusted_device_approval', 'recovery_key')
    ),
    CONSTRAINT ck_account_device_registries_reauth_method CHECK (
        last_operation_reauth_method IS NULL
        OR last_operation_reauth_method IN (
            'vault_password', 'biometric_current_set', 'recovery_key'
        )
    ),
    CONSTRAINT ck_account_device_registries_transfer_path CHECK (
        last_operation_transfer_path IS NULL
        OR last_operation_transfer_path
            IN ('direct_transfer', 'backup_restore')
    ),
    -- Closed nullability matrix, one branch per kind, matching
    -- the domain fingerprint axes exactly. Every axis a branch
    -- requires carries an explicit IS NOT NULL: a bare IN or =
    -- test on a NULL axis yields NULL, and a CHECK passes on
    -- NULL, so the test alone would let a missing axis through
    -- (the reauth axis on revoke/promote is the case in point).
    -- Genesis (no recorded
    -- operation) is generation 1 with every last-operation axis
    -- null and last_event_at equal to created_at. A recorded
    -- operation pins recorded_at to last_event_at and the
    -- resulting primary to the current pointer in every branch.
    CONSTRAINT ck_account_device_registries_last_operation_matrix CHECK (
        (
            last_operation_kind IS NULL
            AND generation = 1
            AND last_event_at = created_at
            AND last_operation_id IS NULL
            AND last_operation_recorded_at IS NULL
            AND last_operation_resulting_primary_device_id IS NULL
            AND last_operation_target_device_id IS NULL
            AND last_operation_from_device_id IS NULL
            AND last_operation_actor_device_id IS NULL
            AND last_operation_enrollment_method IS NULL
            AND last_operation_reauth_method IS NULL
            AND last_operation_transfer_path IS NULL
            AND last_operation_was_primary IS NULL
            AND last_operation_vault_snapshot_id IS NULL
        )
        OR (
            last_operation_kind IS NOT NULL
            AND generation >= 2
            AND last_operation_id IS NOT NULL
            AND last_operation_recorded_at IS NOT NULL
            AND last_operation_recorded_at = last_event_at
            AND last_operation_resulting_primary_device_id IS NOT NULL
            AND last_operation_resulting_primary_device_id
                = primary_device_id
            AND last_operation_target_device_id IS NOT NULL
            AND (
                (
                    last_operation_kind = 'enroll'
                    AND last_operation_enrollment_method IS NOT NULL
                    AND last_operation_from_device_id IS NULL
                    AND last_operation_reauth_method IS NULL
                    AND last_operation_transfer_path IS NULL
                    AND last_operation_was_primary IS NULL
                    AND last_operation_vault_snapshot_id IS NULL
                    AND last_operation_target_device_id
                        <> last_operation_resulting_primary_device_id
                    AND (
                        (
                            last_operation_enrollment_method
                                = 'trusted_device_approval'
                            AND last_operation_actor_device_id IS NOT NULL
                            AND last_operation_actor_device_id
                                <> last_operation_target_device_id
                        )
                        OR (
                            last_operation_enrollment_method
                                = 'recovery_key'
                            AND last_operation_actor_device_id IS NULL
                        )
                    )
                )
                OR (
                    last_operation_kind = 'revoke'
                    AND last_operation_actor_device_id IS NOT NULL
                    AND last_operation_actor_device_id
                        <> last_operation_target_device_id
                    AND last_operation_reauth_method IS NOT NULL
                    AND last_operation_reauth_method IN (
                        'vault_password', 'biometric_current_set'
                    )
                    AND last_operation_was_primary IS NOT NULL
                    AND last_operation_was_primary = (
                        last_operation_target_device_id
                            = last_operation_resulting_primary_device_id
                    )
                    AND last_operation_from_device_id IS NULL
                    AND last_operation_enrollment_method IS NULL
                    AND last_operation_transfer_path IS NULL
                    AND last_operation_vault_snapshot_id IS NULL
                )
                OR (
                    last_operation_kind = 'promote'
                    AND last_operation_from_device_id IS NOT NULL
                    AND last_operation_from_device_id
                        <> last_operation_target_device_id
                    AND last_operation_target_device_id
                        = last_operation_resulting_primary_device_id
                    AND last_operation_transfer_path IS NOT NULL
                    AND last_operation_vault_snapshot_id IS NOT NULL
                    AND last_operation_enrollment_method IS NULL
                    AND last_operation_was_primary IS NULL
                    AND last_operation_reauth_method IS NOT NULL
                    AND (
                        (
                            last_operation_transfer_path
                                = 'direct_transfer'
                            AND last_operation_actor_device_id IS NOT NULL
                            AND last_operation_actor_device_id
                                = last_operation_from_device_id
                            AND last_operation_reauth_method IN (
                                'vault_password',
                                'biometric_current_set'
                            )
                        )
                        OR (
                            last_operation_transfer_path
                                = 'backup_restore'
                            AND last_operation_actor_device_id IS NULL
                            AND last_operation_reauth_method
                                = 'recovery_key'
                        )
                    )
                )
            )
        )
    )
);

-- ---------------------------------------------------------------------
-- account_devices: one entry per device ever enrolled for the
-- account, including revoked entries, which are never deleted
-- and whose identifiers are never reused. device_id is unique
-- across all accounts, so a device identifier belongs to at
-- most one account forever. No role or device profile columns:
-- role is derived from the head pointer and status.
-- ---------------------------------------------------------------------
CREATE TABLE app.account_devices (
    account_id uuid NOT NULL,
    device_id uuid NOT NULL,
    status text NOT NULL,
    enrolled_at timestamptz NOT NULL,
    revoked_at timestamptz,
    CONSTRAINT pk_account_devices PRIMARY KEY (account_id, device_id),
    CONSTRAINT uq_account_devices_device_id UNIQUE (device_id),
    CONSTRAINT fk_account_devices_registry
        FOREIGN KEY (account_id)
        REFERENCES app.account_device_registries (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT ck_account_devices_ids_not_nil CHECK (
        account_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND device_id <> '00000000-0000-0000-0000-000000000000'::uuid
    ),
    CONSTRAINT ck_account_devices_status
        CHECK (status IN ('active', 'revoked')),
    CONSTRAINT ck_account_devices_revoked_at CHECK (
        (status = 'active' AND revoked_at IS NULL)
        OR (
            status = 'revoked'
            AND revoked_at IS NOT NULL
            AND revoked_at >= enrolled_at
        )
    )
);

CREATE INDEX ix_account_devices_active
    ON app.account_devices (account_id, device_id)
    WHERE status = 'active';

CREATE INDEX ix_account_devices_enrolled
    ON app.account_devices (account_id, enrolled_at, device_id);

-- ---------------------------------------------------------------------
-- The only two ALTER statements in this slice: composite
-- foreign keys binding every lease and every owner-approval
-- consumption to a device entry of the same account. The
-- composite shape matters: a device identifier enrolled for a
-- different account cannot satisfy either reference. These
-- prove account ownership of the device identifier only; they
-- do not prove the entry is still active, which the caller
-- checks under lock in the issuing transaction (design note).
-- ---------------------------------------------------------------------
ALTER TABLE app.leases
    ADD CONSTRAINT fk_leases_account_device
    FOREIGN KEY (account_id, device_id)
    REFERENCES app.account_devices (account_id, device_id)
    ON DELETE RESTRICT ON UPDATE NO ACTION;

ALTER TABLE app.owner_approval_consumptions
    ADD CONSTRAINT fk_owner_approval_consumptions_account_device
    FOREIGN KEY (account_id, device_id)
    REFERENCES app.account_devices (account_id, device_id)
    ON DELETE RESTRICT ON UPDATE NO ACTION;

CREATE INDEX ix_leases_account_device
    ON app.leases (account_id, device_id);

CREATE INDEX ix_owner_approval_consumptions_account_device
    ON app.owner_approval_consumptions (account_id, device_id);

-- ---------------------------------------------------------------------
-- State guards. Every guard raises the one generic message via
-- app.guard_fail from slice 0001 (no row values, no DETAIL):
-- callers map it to a generic public code and logs must still
-- redact identifiers and constraint names. Supplied event
-- instants (head creation, operation recording, enrollment,
-- revocation) may not be more than 60 seconds ahead of, or
-- more than 300 seconds behind, the database clock, so a
-- caller cannot future-date or backdate its way past the
-- enrollment window or the recorded-operation axes; the
-- database clock is the time truth. A transaction that waits
-- longer than that window must fail and retry with a fresh
-- instant; exact-retry reads the operation ledger first and
-- never rewrites the head, so it is unaffected.
-- Write protocol inside one operation transaction: head first,
-- entry second (lock layer 4, see design note). The guards
-- rely on that order: the head guard checks the pre-operation
-- entry state, the entry guard then matches the entry write
-- against the head last operation recorded just before it.
-- DELETE is rejected on both tables in this slice: purge and
-- lawful erasure belong to a later reviewed slice that
-- replaces these guards, never an ad-hoc bypass.
-- ---------------------------------------------------------------------
CREATE FUNCTION app.guard_account_device_registries() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    target_status text;
    actor_status text;
    from_status text;
    account_created timestamptz;
    prev_target_status text;
    prev_target_enrolled timestamptz;
    prev_target_revoked timestamptz;
    prev_actor_status text;
    prev_from_status text;
    prev_entry_count bigint;
BEGIN
    IF TG_OP = 'DELETE' THEN
        PERFORM app.guard_fail();
    ELSIF TG_OP = 'INSERT' THEN
        -- Genesis head only: generation 1, no recorded
        -- operation, last event at creation. The genesis entry
        -- itself is proven by the deferred validator (D-B1),
        -- so head and entry may be written in protocol order
        -- inside the genesis bundle transaction. The creation
        -- instant must equal the account creation instant
        -- (one genesis instant in the domain bundle), so a
        -- late genesis for an account created outside the
        -- clock window cannot be backdated or freshly dated
        -- into existence; a later backfill slice must replace
        -- this guard explicitly, never bypass it ad hoc.
        IF NEW.generation <> 1
            OR NEW.last_operation_kind IS NOT NULL
            OR NEW.last_event_at <> NEW.created_at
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
        -- CAS head: identity and creation immutable, generation
        -- exactly one step, last event monotone and equal to
        -- the recorded instant, resulting primary equal to the
        -- current pointer, and a fresh operation identifier
        -- (exact-retry never rewrites the head; permanent
        -- deduplication is the account operation ledger).
        IF NEW.account_id <> OLD.account_id
            OR NEW.created_at <> OLD.created_at
            OR NEW.generation <> OLD.generation + 1
            OR NEW.last_operation_kind IS NULL
            OR NEW.last_operation_id
                IS NOT DISTINCT FROM OLD.last_operation_id
            OR NEW.last_event_at < OLD.last_event_at
            OR NEW.last_operation_recorded_at <> NEW.last_event_at
            OR NEW.last_operation_resulting_primary_device_id
                <> NEW.primary_device_id
            OR NEW.last_operation_recorded_at
                > clock_timestamp() + interval '60 seconds'
            OR NEW.last_operation_recorded_at
                < clock_timestamp() - interval '300 seconds'
            -- Pointer movement: enroll and revoke keep the
            -- pointer (revoking the primary leaves it on the
            -- revoked entry); only promote moves it, from the
            -- old pointer to the promote target.
            OR (NEW.last_operation_kind IN ('enroll', 'revoke')
                AND NEW.primary_device_id <> OLD.primary_device_id)
            OR (NEW.last_operation_kind = 'promote'
                AND (OLD.primary_device_id
                        <> NEW.last_operation_from_device_id
                    OR NEW.primary_device_id
                        <> NEW.last_operation_target_device_id))
        THEN
            PERFORM app.guard_fail();
        END IF;
        -- Pre-operation entry state, read under share lock so a
        -- concurrent entry transition serialises against this
        -- head write. Enroll target must not exist yet (the
        -- entry insert follows in protocol order, and a
        -- revoked identifier is never re-enrolled); revoke
        -- target and promote target must be active; enroll
        -- and revoke actors must be active, while a promote
        -- actor is the source itself and may already be
        -- revoked on the direct path; a backup-restore
        -- promote source must be revoked.
        SELECT status INTO target_status FROM app.account_devices
            WHERE account_id = NEW.account_id
                AND device_id = NEW.last_operation_target_device_id
            FOR SHARE;
        SELECT status INTO actor_status FROM app.account_devices
            WHERE account_id = NEW.account_id
                AND device_id = NEW.last_operation_actor_device_id
            FOR SHARE;
        SELECT status INTO from_status FROM app.account_devices
            WHERE account_id = NEW.account_id
                AND device_id = NEW.last_operation_from_device_id
            FOR SHARE;
        IF (NEW.last_operation_kind = 'enroll'
                AND target_status IS NOT NULL)
            OR (NEW.last_operation_kind IN ('revoke', 'promote')
                AND target_status IS DISTINCT FROM 'active')
            OR (NEW.last_operation_kind IN ('enroll', 'revoke')
                AND NEW.last_operation_actor_device_id IS NOT NULL
                AND actor_status IS DISTINCT FROM 'active')
            OR (NEW.last_operation_kind = 'promote'
                AND from_status IS NULL)
            OR (NEW.last_operation_kind = 'promote'
                AND NEW.last_operation_transfer_path
                    = 'backup_restore'
                AND from_status <> 'revoked')
        THEN
            PERFORM app.guard_fail();
        END IF;
        -- Previous-bundle completeness: the operation already
        -- recorded on the head must be fully reflected in the
        -- entries, and its account operation-ledger entry must
        -- already exist, before the next operation is recorded.
        -- The
        -- deferred validator only sees the final recorded
        -- operation, so without this check a multi-operation
        -- transaction could record an enroll or revoke on the
        -- head, skip its entry write, record a further
        -- operation whose bundle is complete, and commit with
        -- the earlier operation phantom (a revoked device
        -- still active, an enrolled device absent) while its
        -- ledger and effects stand. Genesis likewise requires
        -- its single active primary entry before any first
        -- operation, so a recovery enroll cannot precede the
        -- genesis entry inside the bundle.
        SELECT status, enrolled_at, revoked_at
            INTO prev_target_status, prev_target_enrolled,
                 prev_target_revoked
            FROM app.account_devices
            WHERE account_id = NEW.account_id
                AND device_id
                    = OLD.last_operation_target_device_id
            FOR SHARE;
        SELECT status INTO prev_actor_status
            FROM app.account_devices
            WHERE account_id = NEW.account_id
                AND device_id = OLD.last_operation_actor_device_id
            FOR SHARE;
        SELECT status INTO prev_from_status
            FROM app.account_devices
            WHERE account_id = NEW.account_id
                AND device_id = OLD.last_operation_from_device_id
            FOR SHARE;
        SELECT count(*) INTO prev_entry_count
            FROM app.account_devices
            WHERE account_id = NEW.account_id;
        IF (OLD.last_operation_kind IS NULL
                AND (prev_entry_count <> 1
                    OR NOT EXISTS (
                        SELECT 1 FROM app.account_devices
                        WHERE account_id = NEW.account_id
                            AND device_id = OLD.primary_device_id
                            AND status = 'active'
                            AND enrolled_at = OLD.created_at
                    )))
            OR (OLD.last_operation_kind = 'enroll'
                AND (prev_target_status IS DISTINCT FROM 'active'
                    OR prev_target_enrolled
                        IS DISTINCT FROM
                            OLD.last_operation_recorded_at
                    OR (OLD.last_operation_enrollment_method
                            = 'trusted_device_approval'
                        AND prev_actor_status
                            IS DISTINCT FROM 'active')))
            OR (OLD.last_operation_kind = 'revoke'
                AND (prev_target_status IS DISTINCT FROM 'revoked'
                    OR prev_target_revoked
                        IS DISTINCT FROM
                            OLD.last_operation_recorded_at
                    OR prev_actor_status
                        IS DISTINCT FROM 'active'))
            OR (OLD.last_operation_kind = 'promote'
                AND (OLD.last_operation_target_device_id
                        <> OLD.primary_device_id
                    OR prev_target_status
                        IS DISTINCT FROM 'active'
                    OR prev_from_status IS NULL
                    OR (OLD.last_operation_transfer_path
                            = 'backup_restore'
                        AND prev_from_status <> 'revoked')))
            OR (OLD.last_operation_kind IS NOT NULL
                AND NOT EXISTS (
                    SELECT 1
                    FROM app.account_operation_ledger_entries
                    WHERE account_id = NEW.account_id
                        AND operation_id = OLD.last_operation_id
                ))
        THEN
            PERFORM app.guard_fail();
        END IF;
        -- Operation identifiers are never reused for the
        -- account, not merely different from the immediately
        -- previous one: an identifier already recorded in the
        -- account operation ledger cannot record a further
        -- device operation, closing A-B-A reuse at the head
        -- write itself instead of only at the ledger primary
        -- key. Protocol dependency: the ledger entry for the
        -- current operation is written last in its
        -- transaction, after this head write, so a fresh
        -- identifier is never present here yet. The previous
        -- operation's ledger entry is required above and the
        -- deferred validator requires the last operation's at
        -- commit, so no recorded operation can commit without
        -- its ledger entry and slip its identifier past this
        -- check for a later A-B-A reuse.
        IF EXISTS (
            SELECT 1 FROM app.account_operation_ledger_entries
            WHERE account_id = NEW.account_id
                AND operation_id = NEW.last_operation_id
        ) THEN
            PERFORM app.guard_fail();
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_account_device_registries_guard
    BEFORE INSERT OR UPDATE OR DELETE
    ON app.account_device_registries
    FOR EACH ROW
    EXECUTE FUNCTION app.guard_account_device_registries();

CREATE FUNCTION app.guard_account_devices() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    head_primary uuid;
    head_created timestamptz;
    head_kind text;
    head_target uuid;
    head_recorded timestamptz;
    window_count bigint;
    active_count bigint;
BEGIN
    IF TG_OP = 'DELETE' THEN
        PERFORM app.guard_fail();
    ELSIF TG_OP = 'INSERT' THEN
        -- Entries are born active; revocation is the only
        -- transition and it happens exactly once below.
        IF NEW.status <> 'active' OR NEW.revoked_at IS NOT NULL
            OR NEW.enrolled_at
                > clock_timestamp() + interval '60 seconds'
            OR NEW.enrolled_at
                < clock_timestamp() - interval '300 seconds'
        THEN
            PERFORM app.guard_fail();
        END IF;
        -- Lock the head first (protocol order) so concurrent
        -- enrollments for one account serialise on the head
        -- row before either counts the rate window.
        SELECT primary_device_id, created_at,
               last_operation_kind, last_operation_target_device_id,
               last_operation_recorded_at
            INTO head_primary, head_created,
                 head_kind, head_target, head_recorded
            FROM app.account_device_registries
            WHERE account_id = NEW.account_id FOR UPDATE;
        IF head_created IS NULL OR NEW.enrolled_at < head_created THEN
            PERFORM app.guard_fail();
        END IF;
        IF head_kind IS NULL THEN
            -- Genesis entry: the pointer device, enrolled at
            -- creation, and the only entry of the registry.
            IF NEW.device_id <> head_primary
                OR NEW.enrolled_at <> head_created
                OR EXISTS (
                    SELECT 1 FROM app.account_devices
                    WHERE account_id = NEW.account_id
                )
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSE
            -- Enroll entry: matches the head operation recorded
            -- just before it in protocol order, target and
            -- recorded instant exact.
            IF head_kind <> 'enroll'
                OR head_target <> NEW.device_id
                OR head_recorded <> NEW.enrolled_at
            THEN
                PERFORM app.guard_fail();
            END IF;
            -- Active-device ceiling (CTO-DEVICE-01) at insert
            -- time, under the head lock taken above, not only
            -- in the deferred validator: otherwise one
            -- transaction could enroll an eleventh active
            -- device, issue it effects such as a lease, revoke
            -- another device, and commit at ten active with the
            -- over-ceiling enrollment and its effects standing.
            SELECT count(*) INTO active_count
                FROM app.account_devices
                WHERE account_id = NEW.account_id
                    AND status = 'active';
            IF active_count >= 10 THEN
                PERFORM app.guard_fail();
            END IF;
            -- Enrollment rate ceiling (CTO-DEVICE-01): at most
            -- 3 successful enrollments in the half-open sliding
            -- window (enrolled_at - 24 hours, enrolled_at] of
            -- server time, counting revoked entries, excluding
            -- exactly one genesis milestone at creation when it
            -- lies inside the window. The count here is the
            -- pre-insert count, so reaching 3 already rejects.
            SELECT count(*) INTO window_count
                FROM app.account_devices
                WHERE account_id = NEW.account_id
                    AND enrolled_at
                        > NEW.enrolled_at - interval '24 hours'
                    AND enrolled_at <= NEW.enrolled_at;
            IF head_created
                    > NEW.enrolled_at - interval '24 hours'
                AND head_created <= NEW.enrolled_at
                AND EXISTS (
                    SELECT 1 FROM app.account_devices
                    WHERE account_id = NEW.account_id
                        AND enrolled_at = head_created
                )
            THEN
                window_count := window_count - 1;
            END IF;
            IF window_count >= 3 THEN
                PERFORM app.guard_fail();
            END IF;
        END IF;
    ELSE
        -- The single active-to-revoked transition. Identity
        -- and enrollment instant are immutable; the revocation
        -- instant must match the head revoke operation recorded
        -- just before it in protocol order.
        IF OLD.status <> 'active' OR NEW.status <> 'revoked'
            OR NEW.account_id <> OLD.account_id
            OR NEW.device_id <> OLD.device_id
            OR NEW.enrolled_at <> OLD.enrolled_at
            OR NEW.revoked_at IS NULL
            OR NEW.revoked_at
                > clock_timestamp() + interval '60 seconds'
            OR NEW.revoked_at
                < clock_timestamp() - interval '300 seconds'
        THEN
            PERFORM app.guard_fail();
        END IF;
        SELECT last_operation_kind, last_operation_target_device_id,
               last_operation_recorded_at
            INTO head_kind, head_target, head_recorded
            FROM app.account_device_registries
            WHERE account_id = NEW.account_id FOR UPDATE;
        IF head_kind IS DISTINCT FROM 'revoke'
            OR head_target <> NEW.device_id
            OR head_recorded <> NEW.revoked_at
        THEN
            PERFORM app.guard_fail();
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_account_devices_guard
    BEFORE INSERT OR UPDATE OR DELETE ON app.account_devices
    FOR EACH ROW EXECUTE FUNCTION app.guard_account_devices();

-- Deferred bundle validator. Runs at commit so the genesis
-- bundle and each operation bundle may write head and entry in
-- protocol order inside one transaction, but no committed
-- state may violate it: head implies at least one entry, a
-- genesis entry enrolled at creation exists, the primary
-- pointer names an entry of the same account, at most 10
-- entries are active (CTO-DEVICE-01, primary included), the
-- generation arithmetic of the domain record holds, the last
-- recorded operation has its account operation-ledger entry
-- (written last in the operation transaction, so it must be
-- present by commit; without this a recorded operation could
-- commit with no ledger entry and its identifier be reused
-- later, A-B-A), and the last recorded operation (reauth
-- method included, checked per kind below as defence in depth
-- behind the CHECK matrix) is consistent with the final entry
-- states. This validator
-- alone is not the whole of domain rehydrate: the enrollment
-- rate span is ensured by the enroll guard (D-B3) at insert
-- time and is not rescanned here, so validator plus that
-- guard plus the CHECK matrix together mirror rehydrate.
-- The triggers sit on the registry tables only, so an account
-- with no registry row at all is invisible here: account
-- implies registry is the caller's transaction, not proven
-- by this slice.
CREATE FUNCTION app.validate_account_device_registry()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    head_primary uuid;
    head_generation bigint;
    head_created timestamptz;
    head_last_event timestamptz;
    head_operation_id uuid;
    head_kind text;
    head_recorded timestamptz;
    head_target uuid;
    head_from uuid;
    head_actor uuid;
    head_enrollment_method text;
    head_reauth_method text;
    head_transfer_path text;
    head_was_primary boolean;
    entry_count bigint;
    active_count bigint;
    revoked_count bigint;
    primary_enrolled timestamptz;
    min_promotes bigint;
BEGIN
    SELECT primary_device_id, generation, created_at,
           last_event_at, last_operation_id, last_operation_kind,
           last_operation_recorded_at,
           last_operation_target_device_id,
           last_operation_from_device_id,
           last_operation_actor_device_id,
           last_operation_enrollment_method,
           last_operation_reauth_method,
           last_operation_transfer_path,
           last_operation_was_primary
        INTO head_primary, head_generation, head_created,
             head_last_event, head_operation_id, head_kind,
             head_recorded,
             head_target, head_from, head_actor,
             head_enrollment_method, head_reauth_method,
             head_transfer_path,
             head_was_primary
        FROM app.account_device_registries
        WHERE account_id = NEW.account_id;
    SELECT count(*),
           count(*) FILTER (WHERE status = 'active'),
           count(*) FILTER (WHERE status = 'revoked')
        INTO entry_count, active_count, revoked_count
        FROM app.account_devices
        WHERE account_id = NEW.account_id;
    SELECT enrolled_at INTO primary_enrolled
        FROM app.account_devices
        WHERE account_id = NEW.account_id
            AND device_id = head_primary;
    IF head_created IS NULL
        OR entry_count < 1
        OR primary_enrolled IS NULL
        OR active_count < 1
        OR active_count > 10
        OR entry_count > head_generation
        OR NOT EXISTS (
            SELECT 1 FROM app.account_devices
            WHERE account_id = NEW.account_id
                AND enrolled_at = head_created
        )
        OR EXISTS (
            SELECT 1 FROM app.account_devices
            WHERE account_id = NEW.account_id
                AND (enrolled_at < head_created
                    OR enrolled_at > head_last_event
                    OR revoked_at > head_last_event)
        )
        OR (head_kind IS NOT NULL
            AND NOT EXISTS (
                SELECT 1
                FROM app.account_operation_ledger_entries
                WHERE account_id = NEW.account_id
                    AND operation_id = head_operation_id
            ))
    THEN
        PERFORM app.guard_fail();
    END IF;
    -- Generation arithmetic: generation minus entry count is
    -- the number of recorded non-enroll operations, which must
    -- cover every revoked entry plus at least one promote when
    -- the last operation is a promote or the pointer device
    -- enrolled after creation.
    min_promotes := 0;
    IF head_kind = 'promote' OR primary_enrolled > head_created THEN
        min_promotes := 1;
    END IF;
    IF head_generation - entry_count
            < revoked_count + min_promotes
    THEN
        PERFORM app.guard_fail();
    END IF;
    IF head_kind IS NULL THEN
        -- Genesis committed state: exactly one entry, the
        -- active primary, enrolled at creation, and the last
        -- event still at creation.
        IF head_generation <> 1
            OR head_reauth_method IS NOT NULL
            OR entry_count <> 1
            OR active_count <> 1
            OR head_last_event <> head_created
            OR primary_enrolled <> head_created
            OR NOT EXISTS (
                SELECT 1 FROM app.account_devices
                WHERE account_id = NEW.account_id
                    AND device_id = head_primary
                    AND status = 'active'
                    AND enrolled_at = head_created
            )
        THEN
            PERFORM app.guard_fail();
        END IF;
    ELSIF head_kind = 'enroll' THEN
        IF (NOT EXISTS (
                SELECT 1 FROM app.account_devices
                WHERE account_id = NEW.account_id
                    AND device_id = head_target
                    AND status = 'active'
                    AND enrolled_at = head_recorded
            ))
            OR head_target = head_primary
            OR head_reauth_method IS NOT NULL
            OR (head_enrollment_method = 'trusted_device_approval'
                AND NOT EXISTS (
                    SELECT 1 FROM app.account_devices
                    WHERE account_id = NEW.account_id
                        AND device_id = head_actor
                        AND status = 'active'
                ))
            OR (head_enrollment_method = 'recovery_key'
                AND head_actor IS NOT NULL)
        THEN
            PERFORM app.guard_fail();
        END IF;
    ELSIF head_kind = 'revoke' THEN
        IF (NOT EXISTS (
                SELECT 1 FROM app.account_devices
                WHERE account_id = NEW.account_id
                    AND device_id = head_target
                    AND status = 'revoked'
                    AND revoked_at = head_recorded
            ))
            OR NOT EXISTS (
                SELECT 1 FROM app.account_devices
                WHERE account_id = NEW.account_id
                    AND device_id = head_actor
                    AND status = 'active'
            )
            OR head_was_primary
                IS DISTINCT FROM (head_target = head_primary)
            OR head_reauth_method IS NULL
            OR head_reauth_method NOT IN (
                'vault_password', 'biometric_current_set'
            )
        THEN
            PERFORM app.guard_fail();
        END IF;
    ELSE
        -- Promote: target is the active pointer, source exists
        -- and differs, direct transfer actor is the source with
        -- vault/biometric reauth, backup restore has no actor,
        -- a revoked source and recovery-key reauth.
        IF head_target <> head_primary
            OR NOT EXISTS (
                SELECT 1 FROM app.account_devices
                WHERE account_id = NEW.account_id
                    AND device_id = head_target
                    AND status = 'active'
            )
            OR NOT EXISTS (
                SELECT 1 FROM app.account_devices
                WHERE account_id = NEW.account_id
                    AND device_id = head_from
            )
            OR (head_transfer_path = 'direct_transfer'
                AND (head_actor IS DISTINCT FROM head_from
                    OR head_reauth_method IS NULL
                    OR head_reauth_method NOT IN (
                        'vault_password', 'biometric_current_set'
                    )))
            OR (head_transfer_path = 'backup_restore'
                AND (head_actor IS NOT NULL
                    OR head_reauth_method
                        IS DISTINCT FROM 'recovery_key'
                    OR NOT EXISTS (
                        SELECT 1 FROM app.account_devices
                        WHERE account_id = NEW.account_id
                            AND device_id = head_from
                            AND status = 'revoked'
                    )))
        THEN
            PERFORM app.guard_fail();
        END IF;
    END IF;
    RETURN NULL;
END;
$$;

CREATE CONSTRAINT TRIGGER trg_account_device_registries_valid
    AFTER INSERT OR UPDATE ON app.account_device_registries
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION app.validate_account_device_registry();

CREATE CONSTRAINT TRIGGER trg_account_devices_valid
    AFTER INSERT OR UPDATE ON app.account_devices
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION app.validate_account_device_registry();

COMMIT;
