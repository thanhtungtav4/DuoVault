-- DuetVault foundation schema, slice 0001.
-- DRAFT / NHAP: NOT APPLIED, NOT PARSER-VERIFIED.
-- Chua ap dung vao bat ky co so du lieu nao, chua duoc kiem chung
-- bang trinh phan tich cu phap cua PostgreSQL 17, va khong phai
-- bang chung cho bat ky cong kiem soat nao (khong tick gate).
-- Target dialect: PostgreSQL 17, plain SQL only.
-- No roles, no grants, no migration runner, no dependencies here:
-- those belong to a later slice with a real database.
-- Identifiers are application-generated uuid values supplied
-- explicitly by the caller; every value is supplied, none implied.
-- All instants are timestamptz. Closed value sets are text plus
-- CHECK constraints. Digest columns are opaque bytea values.
-- Assumes an empty database where schema app does not exist yet:
-- CREATE SCHEMA fails closed if it already exists, so drift is not
-- masked. Every object is schema-qualified; the runner must still
-- pin search_path and time zone explicitly (see design note).
-- Domain instants are whole Unix seconds; the caller truncates to
-- whole seconds before writing (timestamptz itself stores micros).
-- State guards (end of file) enforce, in the database itself:
-- genesis generation/initial state, immutable identity/issuance,
-- generation exactly +1 per update with a 1000000000 ceiling,
-- monotone fences and updated_at, closed transition matrices with
-- no exit from terminal states, and no DELETE in this slice (a
-- future purge/erasure slice must replace the guards in review).
-- Supplied event instants must also lie within 300 seconds
-- before the database clock (see guard section): backdating an
-- event instant further than that is rejected, so expiry checks
-- against supplied updated_at cannot be defeated by an old
-- timestamp. The residual window is those 300 seconds.
-- Guard errors are one generic message with no row values; log
-- handling must still redact constraint names and identifiers.

BEGIN;

CREATE SCHEMA app;

-- ---------------------------------------------------------------------
-- accounts: identity anchor only in this slice. Account profile,
-- authentication material and lifecycle state belong to later slices.
-- ---------------------------------------------------------------------
CREATE TABLE app.accounts (
    account_id uuid NOT NULL,
    generation bigint NOT NULL,
    created_at timestamptz NOT NULL,
    CONSTRAINT pk_accounts PRIMARY KEY (account_id),
    CONSTRAINT ck_accounts_account_id_not_nil
        CHECK (account_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    CONSTRAINT ck_accounts_generation CHECK (generation BETWEEN 1 AND 1000000000)
);

-- ---------------------------------------------------------------------
-- spaces: fence counters only in this slice. Space status, access
-- mode, deadline and configuration belong to later slices.
-- ---------------------------------------------------------------------
CREATE TABLE app.spaces (
    space_id uuid NOT NULL,
    owner_account_id uuid NOT NULL,
    generation bigint NOT NULL,
    epoch bigint NOT NULL,
    policy_version bigint NOT NULL,
    membership_version bigint NOT NULL,
    manifest_version bigint NOT NULL,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    CONSTRAINT pk_spaces PRIMARY KEY (space_id),
    CONSTRAINT uq_spaces_space_owner UNIQUE (space_id, owner_account_id),
    CONSTRAINT fk_spaces_owner_account
        FOREIGN KEY (owner_account_id)
        REFERENCES app.accounts (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT ck_spaces_ids_not_nil CHECK (
        space_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND owner_account_id <> '00000000-0000-0000-0000-000000000000'::uuid
    ),
    CONSTRAINT ck_spaces_generation CHECK (generation BETWEEN 1 AND 1000000000),
    CONSTRAINT ck_spaces_epoch CHECK (epoch BETWEEN 1 AND 4294967295),
    CONSTRAINT ck_spaces_policy_version CHECK (policy_version BETWEEN 1 AND 1000000000),
    CONSTRAINT ck_spaces_membership_version CHECK (membership_version BETWEEN 1 AND 1000000000),
    CONSTRAINT ck_spaces_manifest_version CHECK (manifest_version BETWEEN 1 AND 1000000000),
    CONSTRAINT ck_spaces_updated_after_created CHECK (updated_at >= created_at)
);

CREATE INDEX ix_spaces_owner_account
    ON app.spaces (owner_account_id, space_id);

-- ---------------------------------------------------------------------
-- leases: one row per issued viewing lease. Presence evidence axes
-- are not persisted in this slice; see the design note residuals.
-- ---------------------------------------------------------------------
CREATE TABLE app.leases (
    lease_id uuid NOT NULL,
    session_id uuid NOT NULL,
    space_id uuid NOT NULL,
    account_id uuid NOT NULL,
    device_id uuid NOT NULL,
    generation bigint NOT NULL,
    state text NOT NULL,
    access_mode text NOT NULL,
    issued_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    renew_after timestamptz NOT NULL,
    absolute_deadline timestamptz NOT NULL,
    epoch bigint NOT NULL,
    policy_version bigint NOT NULL,
    space_deadline timestamptz,
    end_reason_code text,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    CONSTRAINT pk_leases PRIMARY KEY (lease_id),
    CONSTRAINT uq_leases_lease_session UNIQUE (lease_id, session_id),
    CONSTRAINT fk_leases_space
        FOREIGN KEY (space_id)
        REFERENCES app.spaces (space_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_leases_account
        FOREIGN KEY (account_id)
        REFERENCES app.accounts (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT ck_leases_ids_not_nil CHECK (
        lease_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND session_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND space_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND account_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND device_id <> '00000000-0000-0000-0000-000000000000'::uuid
    ),
    CONSTRAINT ck_leases_generation CHECK (generation BETWEEN 1 AND 1000000000),
    CONSTRAINT ck_leases_state CHECK (
        state IN ('active', 'superseded', 'revoked', 'ended', 'expired')
    ),
    CONSTRAINT ck_leases_access_mode CHECK (
        access_mode IN ('free', 'co_online', 'time_limited')
    ),
    CONSTRAINT ck_leases_epoch CHECK (epoch BETWEEN 1 AND 4294967295),
    CONSTRAINT ck_leases_policy_version CHECK (policy_version BETWEEN 1 AND 1000000000),
    CONSTRAINT ck_leases_expires_after_issued CHECK (expires_at > issued_at),
    CONSTRAINT ck_leases_ttl_cap CHECK (
        expires_at <= issued_at + interval '300 seconds'
    ),
    CONSTRAINT ck_leases_absolute_not_before_expires
        CHECK (absolute_deadline >= expires_at),
    CONSTRAINT ck_leases_renew_window CHECK (
        renew_after = GREATEST(
            issued_at, expires_at - interval '150 seconds'
        )
        AND renew_after < expires_at
    ),
    CONSTRAINT ck_leases_space_deadline CHECK (
        (access_mode <> 'time_limited' OR space_deadline IS NOT NULL)
        AND (space_deadline IS NULL OR expires_at <= space_deadline)
    ),
    CONSTRAINT ck_leases_end_reason_mapping CHECK (
        (
            state IN ('active', 'superseded', 'expired')
            AND end_reason_code IS NULL
        )
        OR (
            state = 'revoked'
            AND end_reason_code IN (
                'explicit',
                'account_unavailable',
                'membership_unavailable',
                'device_unavailable',
                'authorization_withdrawn'
            )
        )
        OR (
            state = 'ended'
            AND end_reason_code IN (
                'session_ended',
                'presence_unavailable',
                'space_deadline_unavailable',
                'owner_approval_expired',
                'session_deadline_reached'
            )
        )
    ),
    CONSTRAINT ck_leases_updated_after_created CHECK (updated_at >= created_at)
);

CREATE UNIQUE INDEX uq_leases_one_active_per_session
    ON app.leases (session_id)
    WHERE state = 'active';

CREATE INDEX ix_leases_active_by_space
    ON app.leases (space_id, account_id)
    WHERE state = 'active';

CREATE INDEX ix_leases_active_by_account
    ON app.leases (account_id, space_id)
    WHERE state = 'active';

CREATE INDEX ix_leases_active_by_device
    ON app.leases (device_id, account_id)
    WHERE state = 'active';

CREATE INDEX ix_leases_session_history
    ON app.leases (session_id, issued_at, lease_id);

CREATE INDEX ix_leases_space_history
    ON app.leases (space_id, issued_at, lease_id);

CREATE INDEX ix_leases_account_history
    ON app.leases (account_id, issued_at, lease_id);

-- ---------------------------------------------------------------------
-- lease_lineage: every lease id ever used in a session, in issue
-- order, so renewal can reject reuse of any predecessor id.
-- Append-only and permanent: update/delete are rejected below.
-- ---------------------------------------------------------------------
CREATE TABLE app.lease_lineage (
    session_id uuid NOT NULL,
    lease_id uuid NOT NULL,
    lineage_position bigint NOT NULL,
    created_at timestamptz NOT NULL,
    CONSTRAINT pk_lease_lineage PRIMARY KEY (session_id, lease_id),
    CONSTRAINT uq_lease_lineage_session_position
        UNIQUE (session_id, lineage_position),
    CONSTRAINT fk_lease_lineage_lease
        FOREIGN KEY (lease_id, session_id)
        REFERENCES app.leases (lease_id, session_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT ck_lease_lineage_ids_not_nil CHECK (
        session_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND lease_id <> '00000000-0000-0000-0000-000000000000'::uuid
    ),
    CONSTRAINT ck_lease_lineage_position CHECK (lineage_position BETWEEN 1 AND 1000000)
);

CREATE INDEX ix_lease_lineage_lease
    ON app.lease_lineage (lease_id, session_id);

-- ---------------------------------------------------------------------
-- owner_approval_consumptions: an owner approval is consumed by
-- exactly one session; renewal of that session reuses this row.
-- ---------------------------------------------------------------------
CREATE TABLE app.owner_approval_consumptions (
    approval_id uuid NOT NULL,
    session_id uuid NOT NULL,
    space_id uuid NOT NULL,
    account_id uuid NOT NULL,
    device_id uuid NOT NULL,
    approver_account_id uuid NOT NULL,
    first_lease_id uuid NOT NULL,
    observed_at timestamptz NOT NULL,
    valid_until timestamptz NOT NULL,
    consumed_at timestamptz NOT NULL,
    CONSTRAINT pk_owner_approval_consumptions PRIMARY KEY (approval_id),
    CONSTRAINT uq_owner_approval_consumptions_session UNIQUE (session_id),
    CONSTRAINT fk_owner_approval_consumptions_space
        FOREIGN KEY (space_id)
        REFERENCES app.spaces (space_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_owner_approval_consumptions_account
        FOREIGN KEY (account_id)
        REFERENCES app.accounts (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_owner_approval_consumptions_approver
        FOREIGN KEY (approver_account_id)
        REFERENCES app.accounts (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_owner_approval_consumptions_first_lease
        FOREIGN KEY (first_lease_id, session_id)
        REFERENCES app.leases (lease_id, session_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT ck_owner_approval_consumptions_ids_not_nil CHECK (
        approval_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND session_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND space_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND account_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND device_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND approver_account_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND first_lease_id <> '00000000-0000-0000-0000-000000000000'::uuid
    ),
    CONSTRAINT ck_owner_approval_consumptions_approver_differs
        CHECK (approver_account_id <> account_id),
    CONSTRAINT ck_owner_approval_consumptions_window CHECK (
        valid_until > observed_at
        AND consumed_at >= observed_at
        AND consumed_at < valid_until
    ),
    CONSTRAINT ck_owner_approval_consumptions_window_cap CHECK (
        valid_until <= observed_at + interval '24 hours'
    )
);

CREATE INDEX ix_owner_approval_consumptions_space
    ON app.owner_approval_consumptions (space_id, account_id);

CREATE INDEX ix_owner_approval_consumptions_account
    ON app.owner_approval_consumptions (account_id, space_id);

CREATE INDEX ix_owner_approval_consumptions_approver
    ON app.owner_approval_consumptions (approver_account_id, space_id);

CREATE INDEX ix_owner_approval_consumptions_first_lease
    ON app.owner_approval_consumptions (first_lease_id, session_id);

-- ---------------------------------------------------------------------
-- space_invites: one row per issued invite. Only an opaque digest
-- of the invite code is stored, 32..64 bytes, and only while the
-- invite is active: terminal rows must null it (offline-guessing
-- surface). The digest must be keyed and domain-separated by
-- space/invite purpose in the caller; the schema cannot prove
-- the construction, which is decided in a later security slice.
-- The invite lifetime is capped at 72 hours in the schema (domain
-- INVITE_TTL_SECS); a space deadline may shorten it further.
-- ---------------------------------------------------------------------
CREATE TABLE app.space_invites (
    invite_id uuid NOT NULL,
    space_id uuid NOT NULL,
    owner_account_id uuid NOT NULL,
    generation bigint NOT NULL,
    state text NOT NULL,
    code_digest bytea,
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    consumed_by_account_id uuid,
    join_attempt_id uuid,
    join_outcome text,
    updated_at timestamptz NOT NULL,
    CONSTRAINT pk_space_invites PRIMARY KEY (invite_id),
    CONSTRAINT uq_space_invites_invite_space_owner
        UNIQUE (invite_id, space_id, owner_account_id),
    CONSTRAINT fk_space_invites_space
        FOREIGN KEY (space_id)
        REFERENCES app.spaces (space_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_space_invites_owner_account
        FOREIGN KEY (owner_account_id)
        REFERENCES app.accounts (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_space_invites_consumed_by_account
        FOREIGN KEY (consumed_by_account_id)
        REFERENCES app.accounts (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT ck_space_invites_ids_not_nil CHECK (
        invite_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND space_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND owner_account_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND (
            consumed_by_account_id IS NULL
            OR consumed_by_account_id <> '00000000-0000-0000-0000-000000000000'::uuid
        )
        AND (
            join_attempt_id IS NULL
            OR join_attempt_id <> '00000000-0000-0000-0000-000000000000'::uuid
        )
    ),
    CONSTRAINT ck_space_invites_generation CHECK (generation BETWEEN 1 AND 1000000000),
    CONSTRAINT ck_space_invites_state CHECK (
        state IN ('active', 'consumed', 'cancelled', 'superseded', 'expired')
    ),
    CONSTRAINT ck_space_invites_code_digest CHECK (
        code_digest IS NULL
        OR (
            octet_length(code_digest) BETWEEN 32 AND 64
            AND encode(code_digest, 'hex') ~ '[^0]'
        )
    ),
    CONSTRAINT ck_space_invites_digest_state CHECK (
        (state = 'active' AND code_digest IS NOT NULL)
        OR (state <> 'active' AND code_digest IS NULL)
    ),
    CONSTRAINT ck_space_invites_expires_after_created
        CHECK (expires_at > created_at),
    CONSTRAINT ck_space_invites_ttl_cap CHECK (
        expires_at <= created_at + interval '72 hours'
    ),
    CONSTRAINT ck_space_invites_join_outcome CHECK (
        join_outcome IS NULL
        OR join_outcome IN (
            'pending', 'accepted', 'rejected', 'verification_failed'
        )
    ),
    CONSTRAINT ck_space_invites_consumed_triple CHECK (
        (
            state = 'consumed'
            AND consumed_by_account_id IS NOT NULL
            AND join_attempt_id IS NOT NULL
            AND join_outcome IS NOT NULL
            AND consumed_by_account_id <> owner_account_id
        )
        OR (
            state <> 'consumed'
            AND consumed_by_account_id IS NULL
            AND join_attempt_id IS NULL
            AND join_outcome IS NULL
        )
    ),
    CONSTRAINT ck_space_invites_updated_after_created
        CHECK (updated_at >= created_at)
);

CREATE UNIQUE INDEX uq_space_invites_one_active_per_space
    ON app.space_invites (space_id)
    WHERE state = 'active';

CREATE UNIQUE INDEX uq_space_invites_active_code_digest
    ON app.space_invites (code_digest)
    WHERE state = 'active' AND code_digest IS NOT NULL;

CREATE INDEX ix_space_invites_space_history
    ON app.space_invites (space_id, created_at, invite_id);

CREATE INDEX ix_space_invites_owner_account
    ON app.space_invites (owner_account_id, space_id, invite_id);

CREATE INDEX ix_space_invites_consumed_by
    ON app.space_invites (consumed_by_account_id, space_id, invite_id)
    WHERE consumed_by_account_id IS NOT NULL;

-- ---------------------------------------------------------------------
-- space_invite_slots: the single current invite slot per space.
-- current_invite_id is null while the slot is empty. The composite
-- reference keeps the current invite bound to this space and owner.
-- ---------------------------------------------------------------------
CREATE TABLE app.space_invite_slots (
    space_id uuid NOT NULL,
    owner_account_id uuid NOT NULL,
    current_invite_id uuid,
    generation bigint NOT NULL,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    CONSTRAINT pk_space_invite_slots PRIMARY KEY (space_id),
    CONSTRAINT uq_space_invite_slots_current_invite
        UNIQUE (current_invite_id),
    CONSTRAINT fk_space_invite_slots_space_owner
        FOREIGN KEY (space_id, owner_account_id)
        REFERENCES app.spaces (space_id, owner_account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION
        DEFERRABLE INITIALLY DEFERRED,
    CONSTRAINT fk_space_invite_slots_owner_account
        FOREIGN KEY (owner_account_id)
        REFERENCES app.accounts (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_space_invite_slots_current_invite
        FOREIGN KEY (current_invite_id, space_id, owner_account_id)
        REFERENCES app.space_invites (invite_id, space_id, owner_account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION
        DEFERRABLE INITIALLY DEFERRED,
    CONSTRAINT ck_space_invite_slots_ids_not_nil CHECK (
        space_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND owner_account_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND (
            current_invite_id IS NULL
            OR current_invite_id <> '00000000-0000-0000-0000-000000000000'::uuid
        )
    ),
    CONSTRAINT ck_space_invite_slots_generation CHECK (generation BETWEEN 1 AND 1000000000),
    CONSTRAINT ck_space_invite_slots_updated_after_created
        CHECK (updated_at >= created_at)
);

CREATE INDEX ix_space_invite_slots_owner_account
    ON app.space_invite_slots (owner_account_id, space_id);

-- ---------------------------------------------------------------------
-- Operation ledgers: one head row per account / per space plus
-- append-only entries. Heads are inserted directly at their
-- genesis values in the genesis bundle transaction (account:
-- generation 2, entry_count 1; space: generation 3, entry_count
-- 2); an empty head row is never a valid persisted state. Entries carry the exact-retry fingerprint;
-- family, kind and outcome are pattern-checked text in this slice,
-- the closed value matrix stays in the domain layer for now.
-- No retention or purge rule is defined in this slice.
-- ---------------------------------------------------------------------
CREATE TABLE app.account_operation_ledgers (
    account_id uuid NOT NULL,
    generation bigint NOT NULL,
    entry_count bigint NOT NULL,
    next_sequence bigint NOT NULL,
    max_tracked_entries bigint NOT NULL,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    CONSTRAINT pk_account_operation_ledgers PRIMARY KEY (account_id),
    CONSTRAINT fk_account_operation_ledgers_account
        FOREIGN KEY (account_id)
        REFERENCES app.accounts (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT ck_account_operation_ledgers_account_id_not_nil
        CHECK (account_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    CONSTRAINT ck_account_operation_ledgers_generation
        CHECK (generation BETWEEN 1 AND 1000000000),
    CONSTRAINT ck_account_operation_ledgers_entry_count
        CHECK (entry_count BETWEEN 1 AND 200000),
    CONSTRAINT ck_account_operation_ledgers_max_tracked_entries
        CHECK (max_tracked_entries BETWEEN 1 AND 200000),
    CONSTRAINT ck_account_operation_ledgers_entry_count_within_max
        CHECK (entry_count <= max_tracked_entries),
    CONSTRAINT ck_account_operation_ledgers_generation_entry_count
        CHECK (generation = entry_count + 1),
    CONSTRAINT ck_account_operation_ledgers_next_sequence
        CHECK (next_sequence >= 1),
    CONSTRAINT ck_account_operation_ledgers_sequence_count
        CHECK (next_sequence = entry_count + 1),
    CONSTRAINT ck_account_operation_ledgers_updated_after_created
        CHECK (updated_at >= created_at)
);

CREATE TABLE app.account_operation_ledger_entries (
    account_id uuid NOT NULL,
    operation_id uuid NOT NULL,
    sequence bigint NOT NULL,
    fingerprint bytea NOT NULL,
    family text NOT NULL,
    kind text NOT NULL,
    outcome text NOT NULL,
    resulting_generation bigint,
    recorded_at timestamptz NOT NULL,
    CONSTRAINT pk_account_operation_ledger_entries
        PRIMARY KEY (account_id, operation_id),
    CONSTRAINT uq_account_operation_ledger_entries_sequence
        UNIQUE (account_id, sequence),
    CONSTRAINT fk_account_operation_ledger_entries_ledger
        FOREIGN KEY (account_id)
        REFERENCES app.account_operation_ledgers (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT ck_account_operation_ledger_entries_ids_not_nil CHECK (
        account_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND operation_id <> '00000000-0000-0000-0000-000000000000'::uuid
    ),
    CONSTRAINT ck_account_operation_ledger_entries_sequence
        CHECK (sequence BETWEEN 1 AND 200000),
    CONSTRAINT ck_account_operation_ledger_entries_fingerprint_length
        CHECK (octet_length(fingerprint) = 32),
    CONSTRAINT ck_account_operation_ledger_entries_fingerprint_nonzero
        CHECK (fingerprint <> '\x0000000000000000000000000000000000000000000000000000000000000000'::bytea),
    CONSTRAINT ck_account_operation_ledger_entries_family
        CHECK (family ~ '^[a-z][a-z0-9_]{0,63}$'),
    CONSTRAINT ck_account_operation_ledger_entries_kind
        CHECK (kind ~ '^[a-z][a-z0-9_]{0,63}$'),
    CONSTRAINT ck_account_operation_ledger_entries_outcome
        CHECK (outcome ~ '^[a-z][a-z0-9_]{0,63}$'),
    CONSTRAINT ck_account_operation_ledger_entries_resulting_generation
        CHECK (resulting_generation IS NULL OR resulting_generation BETWEEN 1 AND 1000000000)
);

CREATE TABLE app.space_operation_ledgers (
    space_id uuid NOT NULL,
    generation bigint NOT NULL,
    entry_count bigint NOT NULL,
    next_sequence bigint NOT NULL,
    max_tracked_entries bigint NOT NULL,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    CONSTRAINT pk_space_operation_ledgers PRIMARY KEY (space_id),
    CONSTRAINT fk_space_operation_ledgers_space
        FOREIGN KEY (space_id)
        REFERENCES app.spaces (space_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT ck_space_operation_ledgers_space_id_not_nil
        CHECK (space_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    CONSTRAINT ck_space_operation_ledgers_generation
        CHECK (generation BETWEEN 1 AND 1000000000),
    CONSTRAINT ck_space_operation_ledgers_entry_count
        CHECK (entry_count BETWEEN 2 AND 200000),
    CONSTRAINT ck_space_operation_ledgers_max_tracked_entries
        CHECK (max_tracked_entries BETWEEN 2 AND 200000),
    CONSTRAINT ck_space_operation_ledgers_entry_count_within_max
        CHECK (entry_count <= max_tracked_entries),
    CONSTRAINT ck_space_operation_ledgers_generation_entry_count
        CHECK (generation = entry_count + 1),
    CONSTRAINT ck_space_operation_ledgers_next_sequence
        CHECK (next_sequence >= 1),
    CONSTRAINT ck_space_operation_ledgers_sequence_count
        CHECK (next_sequence = entry_count + 1),
    CONSTRAINT ck_space_operation_ledgers_updated_after_created
        CHECK (updated_at >= created_at)
);

CREATE TABLE app.space_operation_ledger_entries (
    space_id uuid NOT NULL,
    operation_id uuid NOT NULL,
    sequence bigint NOT NULL,
    fingerprint bytea NOT NULL,
    family text NOT NULL,
    kind text NOT NULL,
    outcome text NOT NULL,
    resulting_generation bigint NOT NULL,
    recorded_at timestamptz NOT NULL,
    CONSTRAINT pk_space_operation_ledger_entries
        PRIMARY KEY (space_id, operation_id),
    CONSTRAINT uq_space_operation_ledger_entries_sequence
        UNIQUE (space_id, sequence),
    CONSTRAINT fk_space_operation_ledger_entries_ledger
        FOREIGN KEY (space_id)
        REFERENCES app.space_operation_ledgers (space_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT ck_space_operation_ledger_entries_ids_not_nil CHECK (
        space_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND operation_id <> '00000000-0000-0000-0000-000000000000'::uuid
    ),
    CONSTRAINT ck_space_operation_ledger_entries_sequence
        CHECK (sequence BETWEEN 1 AND 200000),
    CONSTRAINT ck_space_operation_ledger_entries_fingerprint_length
        CHECK (octet_length(fingerprint) = 32),
    CONSTRAINT ck_space_operation_ledger_entries_fingerprint_nonzero
        CHECK (fingerprint <> '\x0000000000000000000000000000000000000000000000000000000000000000'::bytea),
    CONSTRAINT ck_space_operation_ledger_entries_family
        CHECK (family ~ '^[a-z][a-z0-9_]{0,63}$'),
    CONSTRAINT ck_space_operation_ledger_entries_kind
        CHECK (kind ~ '^[a-z][a-z0-9_]{0,63}$'),
    CONSTRAINT ck_space_operation_ledger_entries_outcome
        CHECK (outcome ~ '^[a-z][a-z0-9_]{0,63}$'),
    CONSTRAINT ck_space_operation_ledger_entries_resulting_generation
        CHECK (resulting_generation BETWEEN 0 AND 1000000000)
);

-- Ledger entries are append-only. This trigger is defence in depth;
-- privilege rules for application roles belong to a later slice.
CREATE FUNCTION app.reject_ledger_mutation() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
BEGIN
    RAISE EXCEPTION 'state guard violation'
        USING ERRCODE = '55000';
END;
$$;

CREATE TRIGGER trg_account_operation_ledger_entries_immutable
    BEFORE UPDATE OR DELETE ON app.account_operation_ledger_entries
    FOR EACH ROW EXECUTE FUNCTION app.reject_ledger_mutation();

CREATE TRIGGER trg_space_operation_ledger_entries_immutable
    BEFORE UPDATE OR DELETE ON app.space_operation_ledger_entries
    FOR EACH ROW EXECUTE FUNCTION app.reject_ledger_mutation();

-- ---------------------------------------------------------------------
-- outbox_events: effects written in the same transaction as the
-- state change and delivered after commit, at least once. A worker
-- generates a fresh high-entropy claim value and stores only its
-- opaque digest (claim_digest) plus an expiry, in one atomic
-- UPDATE ... WHERE event_id = (SELECT ... FOR UPDATE SKIP LOCKED);
-- only the holder of the value matching claim_digest may mark
-- the row delivered or dead. attempts counts failed deliveries.
-- Consumers must deduplicate on dedupe_key: delivery can repeat.
-- dedupe_key derivation is namespaced by construction:
-- aggregate_kind || ':' || event_kind || ':' || suffix, where the
-- suffix is at least 32 chars derived by the caller from the
-- operation/effect identity (keyed digest hex, never raw ids or
-- payload content), so one kind cannot squat another's keys.
-- aggregate_kind/event_kind/payload-key allowlists live in a
-- caller registry that must exist before real data (residual);
-- the schema only pattern-checks kinds in this slice.
-- payload is caller-controlled jsonb: the schema cannot yet prove
-- it holds no sensitive content (allowlist registry is residual).
-- ---------------------------------------------------------------------
CREATE TABLE app.outbox_events (
    event_id uuid NOT NULL,
    dedupe_key text NOT NULL,
    aggregate_kind text NOT NULL,
    aggregate_id uuid NOT NULL,
    event_kind text NOT NULL,
    recipient_account_id uuid,
    payload jsonb NOT NULL,
    available_at timestamptz NOT NULL,
    attempts integer NOT NULL,
    claim_digest bytea,
    claim_expires_at timestamptz,
    delivered_at timestamptz,
    dead_lettered_at timestamptz,
    last_error_code text,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    CONSTRAINT pk_outbox_events PRIMARY KEY (event_id),
    CONSTRAINT uq_outbox_events_dedupe_key UNIQUE (dedupe_key),
    CONSTRAINT fk_outbox_events_recipient_account
        FOREIGN KEY (recipient_account_id)
        REFERENCES app.accounts (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT ck_outbox_events_ids_not_nil CHECK (
        event_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND aggregate_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND (
            recipient_account_id IS NULL
            OR recipient_account_id <> '00000000-0000-0000-0000-000000000000'::uuid
        )
    ),
    CONSTRAINT ck_outbox_events_dedupe_key CHECK (
        dedupe_key ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{15,255}$'
    ),
    CONSTRAINT ck_outbox_events_dedupe_namespace CHECK (
        starts_with(
            dedupe_key, aggregate_kind || ':' || event_kind || ':'
        )
        AND char_length(dedupe_key)
            >= char_length(aggregate_kind) + char_length(event_kind) + 34
    ),
    CONSTRAINT ck_outbox_events_aggregate_kind
        CHECK (aggregate_kind ~ '^[a-z][a-z0-9_]{0,63}$'),
    CONSTRAINT ck_outbox_events_event_kind
        CHECK (event_kind ~ '^[a-z][a-z0-9_]{0,63}$'),
    CONSTRAINT ck_outbox_events_payload_object
        CHECK (jsonb_typeof(payload) = 'object'),
    CONSTRAINT ck_outbox_events_payload_size CHECK (
        octet_length(convert_to(payload::text, 'UTF8')) <= 4096
    ),
    CONSTRAINT ck_outbox_events_available_after_created
        CHECK (available_at >= created_at),
    CONSTRAINT ck_outbox_events_attempts CHECK (attempts BETWEEN 0 AND 1000),
    CONSTRAINT ck_outbox_events_claim_digest CHECK (
        claim_digest IS NULL
        OR (
            octet_length(claim_digest) BETWEEN 32 AND 64
            AND encode(claim_digest, 'hex') ~ '[^0]'
        )
    ),
    CONSTRAINT ck_outbox_events_claim_pair CHECK (
        (claim_digest IS NULL AND claim_expires_at IS NULL)
        OR (claim_digest IS NOT NULL AND claim_expires_at IS NOT NULL)
    ),
    CONSTRAINT ck_outbox_events_claim_expiry CHECK (
        claim_expires_at IS NULL OR claim_expires_at > created_at
    ),
    CONSTRAINT ck_outbox_events_terminal_exclusive CHECK (
        delivered_at IS NULL OR dead_lettered_at IS NULL
    ),
    CONSTRAINT ck_outbox_events_terminal_unclaimed CHECK (
        (delivered_at IS NULL AND dead_lettered_at IS NULL)
        OR claim_digest IS NULL
    ),
    CONSTRAINT ck_outbox_events_terminal_after_created CHECK (
        (delivered_at IS NULL OR delivered_at >= created_at)
        AND (dead_lettered_at IS NULL OR dead_lettered_at >= created_at)
    ),
    CONSTRAINT ck_outbox_events_last_error_code CHECK (
        last_error_code IS NULL
        OR last_error_code ~ '^[a-z][a-z0-9_.]{0,63}$'
    ),
    CONSTRAINT ck_outbox_events_error_needs_attempt CHECK (
        attempts > 0 OR last_error_code IS NULL
    ),
    CONSTRAINT ck_outbox_events_dead_letter_reason CHECK (
        dead_lettered_at IS NULL OR last_error_code IS NOT NULL
    ),
    CONSTRAINT ck_outbox_events_updated_after_created
        CHECK (updated_at >= created_at)
);

CREATE INDEX ix_outbox_events_pending
    ON app.outbox_events (available_at, created_at, event_id)
    WHERE delivered_at IS NULL AND dead_lettered_at IS NULL;

CREATE INDEX ix_outbox_events_recipient_pending
    ON app.outbox_events (recipient_account_id, available_at, event_id)
    WHERE delivered_at IS NULL
        AND dead_lettered_at IS NULL
        AND recipient_account_id IS NOT NULL;

CREATE INDEX ix_outbox_events_recipient_account
    ON app.outbox_events (recipient_account_id, created_at, event_id)
    WHERE recipient_account_id IS NOT NULL;

CREATE INDEX ix_outbox_events_aggregate
    ON app.outbox_events (aggregate_kind, aggregate_id, created_at, event_id);

-- ---------------------------------------------------------------------
-- tombstones: proof that a subject was deleted, kept by digest
-- only, for at least 4320 hours (180 days) after deletion.
-- subject_digest is 32..64 bytes and must be a keyed,
-- domain-separated digest over (scope_kind, subject_kind,
-- key_version, subject) in the caller; an unkeyed hash of a
-- guessable identifier would be reversible by dictionary.
-- key_version identifies the digest key generation so rotation
-- does not orphan older tombstones. No generation counter: a
-- tombstone is inserted once and never mutated in this slice.
-- The scope reference is intentionally not a foreign key: the
-- scope row itself may be gone while its tombstones must remain.
-- ---------------------------------------------------------------------
CREATE TABLE app.tombstones (
    scope_kind text NOT NULL,
    scope_id uuid NOT NULL,
    subject_kind text NOT NULL,
    subject_digest bytea NOT NULL,
    key_version bigint NOT NULL,
    reason_code text NOT NULL,
    deleted_at timestamptz NOT NULL,
    retain_until timestamptz NOT NULL,
    CONSTRAINT pk_tombstones
        PRIMARY KEY (scope_kind, scope_id, subject_kind, key_version, subject_digest),
    CONSTRAINT ck_tombstones_scope_kind
        CHECK (scope_kind IN ('account', 'space')),
    CONSTRAINT ck_tombstones_scope_id_not_nil
        CHECK (scope_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    CONSTRAINT ck_tombstones_subject_kind
        CHECK (subject_kind ~ '^[a-z][a-z0-9_]{0,63}$'),
    CONSTRAINT ck_tombstones_subject_digest_length
        CHECK (
            octet_length(subject_digest) BETWEEN 32 AND 64
            AND encode(subject_digest, 'hex') ~ '[^0]'
        ),
    CONSTRAINT ck_tombstones_key_version CHECK (key_version BETWEEN 1 AND 1000000000),
    CONSTRAINT ck_tombstones_reason_code
        CHECK (reason_code ~ '^[a-z][a-z0-9_]{0,63}$'),
    CONSTRAINT ck_tombstones_retention CHECK (
        retain_until >= deleted_at + interval '4320 hours'
    )
);

CREATE INDEX ix_tombstones_retain_until
    ON app.tombstones (retain_until, scope_kind, scope_id);

-- ---------------------------------------------------------------------
-- State guards. One BEFORE INSERT OR UPDATE OR DELETE guard per
-- table plus deferred constraint triggers for cross-row bundles.
-- Every guard raises the same generic message (no row values, no
-- DETAIL): callers map it to a generic public code and logs must
-- redact identifiers/constraint names. Timestamps supplied as
-- created/updated/issued/consumed/recorded/deleted may not be
-- more than 60 seconds ahead of, or more than 300 seconds
-- behind, the database clock, so a caller cannot future-date
-- or backdate its way past claim/approval/invite windows; the
-- database clock is the time truth (see design note residuals).
-- A transaction that waits longer than that window must fail
-- and retry with a fresh instant; exact-retry reads the ledger
-- first and never reinserts, so it is unaffected.
-- DELETE is rejected on every table in this slice, including
-- leases/invites/slots/outbox/tombstones/spaces/accounts: purge
-- and lawful erasure belong to a later reviewed slice that
-- replaces these guards, never an ad-hoc bypass.
-- ---------------------------------------------------------------------
CREATE FUNCTION app.guard_fail() RETURNS void
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
BEGIN
    RAISE EXCEPTION 'state guard violation' USING ERRCODE = '55000';
END;
$$;

CREATE FUNCTION app.guard_accounts() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        PERFORM app.guard_fail();
    ELSIF TG_OP = 'INSERT' THEN
        IF NEW.generation <> 1
            OR NEW.created_at > clock_timestamp() + interval '60 seconds'
            OR NEW.created_at < clock_timestamp() - interval '300 seconds'
        THEN
            PERFORM app.guard_fail();
        END IF;
    ELSE
        IF NEW.account_id <> OLD.account_id
            OR NEW.created_at <> OLD.created_at
            OR NEW.generation <> OLD.generation + 1
        THEN
            PERFORM app.guard_fail();
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_accounts_guard
    BEFORE INSERT OR UPDATE OR DELETE ON app.accounts
    FOR EACH ROW EXECUTE FUNCTION app.guard_accounts();

CREATE FUNCTION app.guard_spaces() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        PERFORM app.guard_fail();
    ELSIF TG_OP = 'INSERT' THEN
        IF NEW.generation <> 1 OR NEW.epoch <> 1
            OR NEW.policy_version <> 1
            OR NEW.membership_version <> 1
            OR NEW.manifest_version <> 1
            OR NEW.updated_at <> NEW.created_at
            OR NEW.created_at > clock_timestamp() + interval '60 seconds'
            OR NEW.created_at < clock_timestamp() - interval '300 seconds'
        THEN
            PERFORM app.guard_fail();
        END IF;
    ELSE
        -- owner_account_id may change only inside the transfer
        -- bundle validated by the deferred invite-slot trigger
        -- (active invite terminal, slot emptied and re-owned),
        -- and only with both fences strictly advancing, so every
        -- lease/invite issued under the old owner is fenced out.
        IF NEW.space_id <> OLD.space_id
            OR NEW.created_at <> OLD.created_at
            OR NEW.generation <> OLD.generation + 1
            OR NEW.epoch < OLD.epoch
            OR NEW.policy_version < OLD.policy_version
            OR NEW.membership_version < OLD.membership_version
            OR NEW.manifest_version < OLD.manifest_version
            OR NEW.updated_at < OLD.updated_at
            OR NEW.updated_at > clock_timestamp() + interval '60 seconds'
            OR NEW.updated_at < clock_timestamp() - interval '300 seconds'
            OR (NEW.owner_account_id <> OLD.owner_account_id
                AND (NEW.epoch <= OLD.epoch
                    OR NEW.policy_version <= OLD.policy_version))
        THEN
            PERFORM app.guard_fail();
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_spaces_guard
    BEFORE INSERT OR UPDATE OR DELETE ON app.spaces
    FOR EACH ROW EXECUTE FUNCTION app.guard_spaces();

CREATE FUNCTION app.guard_leases() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    space_epoch bigint;
    space_policy bigint;
    approval_valid_until timestamptz;
BEGIN
    IF TG_OP = 'DELETE' THEN
        PERFORM app.guard_fail();
    ELSIF TG_OP = 'INSERT' THEN
        IF NEW.generation <> 1 OR NEW.state <> 'active'
            OR NEW.end_reason_code IS NOT NULL
            OR NEW.created_at <> NEW.issued_at
            OR NEW.updated_at <> NEW.created_at
            OR NEW.issued_at > clock_timestamp() + interval '60 seconds'
            OR NEW.issued_at < clock_timestamp() - interval '300 seconds'
        THEN
            PERFORM app.guard_fail();
        END IF;
        -- Fence snapshot must equal the space fence at insert.
        -- FOR SHARE serialises against a concurrent fence/owner
        -- update of the space row (lock order: ledger heads,
        -- then space, then lease/invite inserts; see note).
        SELECT epoch, policy_version INTO space_epoch, space_policy
            FROM app.spaces WHERE space_id = NEW.space_id FOR SHARE;
        IF NOT FOUND OR space_epoch <> NEW.epoch
            OR space_policy <> NEW.policy_version
        THEN
            PERFORM app.guard_fail();
        END IF;
        -- Renewal reuses the session's owner approval: once a
        -- consumption row exists, no lease of the session may
        -- outlive its valid_until. The first lease precedes the
        -- consumption row and is capped by that row's guard.
        SELECT valid_until INTO approval_valid_until
            FROM app.owner_approval_consumptions
            WHERE session_id = NEW.session_id;
        IF approval_valid_until IS NOT NULL
            AND NEW.expires_at > approval_valid_until
        THEN
            PERFORM app.guard_fail();
        END IF;
    ELSE
        -- Issuance is immutable; the only update is the single
        -- active -> terminal transition. Terminal has no exit.
        IF NEW.lease_id <> OLD.lease_id
            OR NEW.session_id <> OLD.session_id
            OR NEW.space_id <> OLD.space_id
            OR NEW.account_id <> OLD.account_id
            OR NEW.device_id <> OLD.device_id
            OR NEW.access_mode <> OLD.access_mode
            OR NEW.issued_at <> OLD.issued_at
            OR NEW.expires_at <> OLD.expires_at
            OR NEW.renew_after <> OLD.renew_after
            OR NEW.absolute_deadline <> OLD.absolute_deadline
            OR NEW.epoch <> OLD.epoch
            OR NEW.policy_version <> OLD.policy_version
            OR NEW.space_deadline IS DISTINCT FROM OLD.space_deadline
            OR NEW.created_at <> OLD.created_at
            OR NEW.generation <> OLD.generation + 1
            OR OLD.state <> 'active'
            OR NEW.state NOT IN ('superseded', 'revoked', 'ended', 'expired')
            OR (NEW.state = 'expired' AND NEW.updated_at < OLD.expires_at)
            OR NEW.updated_at < OLD.updated_at
            OR NEW.updated_at > clock_timestamp() + interval '60 seconds'
            OR NEW.updated_at < clock_timestamp() - interval '300 seconds'
        THEN
            PERFORM app.guard_fail();
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_leases_guard
    BEFORE INSERT OR UPDATE OR DELETE ON app.leases
    FOR EACH ROW EXECUTE FUNCTION app.guard_leases();

CREATE FUNCTION app.guard_lease_lineage() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    lease_issued timestamptz;
    existing_count bigint;
BEGIN
    IF TG_OP <> 'INSERT' THEN
        PERFORM app.guard_fail();
    END IF;
    SELECT issued_at INTO lease_issued FROM app.leases
        WHERE lease_id = NEW.lease_id AND session_id = NEW.session_id;
    SELECT count(*) INTO existing_count FROM app.lease_lineage
        WHERE session_id = NEW.session_id;
    IF lease_issued IS NULL
        OR NEW.created_at < lease_issued
        OR NEW.created_at > clock_timestamp() + interval '60 seconds'
        OR NEW.created_at < clock_timestamp() - interval '300 seconds'
        OR NEW.lineage_position <> existing_count + 1
    THEN
        PERFORM app.guard_fail();
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_lease_lineage_guard
    BEFORE INSERT OR UPDATE OR DELETE ON app.lease_lineage
    FOR EACH ROW EXECUTE FUNCTION app.guard_lease_lineage();

CREATE FUNCTION app.guard_owner_approval_consumptions() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    current_owner uuid;
    first_space uuid;
    first_account uuid;
    first_device uuid;
    first_issued timestamptz;
    first_expires timestamptz;
BEGIN
    IF TG_OP <> 'INSERT' THEN
        PERFORM app.guard_fail();
    END IF;
    SELECT owner_account_id INTO current_owner FROM app.spaces
        WHERE space_id = NEW.space_id FOR SHARE;
    SELECT space_id, account_id, device_id, issued_at, expires_at
        INTO first_space, first_account, first_device,
             first_issued, first_expires
        FROM app.leases
        WHERE lease_id = NEW.first_lease_id
            AND session_id = NEW.session_id;
    IF current_owner IS NULL OR first_space IS NULL
        OR NEW.approver_account_id <> current_owner
        OR NEW.space_id <> first_space
        OR NEW.account_id <> first_account
        OR NEW.device_id <> first_device
        OR NEW.observed_at > NEW.consumed_at
        OR NEW.consumed_at > first_issued
        OR first_issued >= NEW.valid_until
        OR first_expires > NEW.valid_until
        OR NEW.consumed_at > clock_timestamp() + interval '60 seconds'
        OR NEW.consumed_at < clock_timestamp() - interval '300 seconds'
        OR EXISTS (
            SELECT 1 FROM app.leases
            WHERE session_id = NEW.session_id
                AND expires_at > NEW.valid_until
        )
    THEN
        PERFORM app.guard_fail();
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_owner_approval_consumptions_guard
    BEFORE INSERT OR UPDATE OR DELETE ON app.owner_approval_consumptions
    FOR EACH ROW EXECUTE FUNCTION app.guard_owner_approval_consumptions();

CREATE FUNCTION app.guard_space_invites() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    current_owner uuid;
BEGIN
    IF TG_OP = 'DELETE' THEN
        PERFORM app.guard_fail();
    ELSIF TG_OP = 'INSERT' THEN
        IF NEW.generation <> 1 OR NEW.state <> 'active'
            OR NEW.code_digest IS NULL
            OR NEW.consumed_by_account_id IS NOT NULL
            OR NEW.join_attempt_id IS NOT NULL
            OR NEW.join_outcome IS NOT NULL
            OR NEW.updated_at <> NEW.created_at
            OR NEW.created_at > clock_timestamp() + interval '60 seconds'
            OR NEW.created_at < clock_timestamp() - interval '300 seconds'
        THEN
            PERFORM app.guard_fail();
        END IF;
        -- An active invite's owner is the space's current owner.
        SELECT owner_account_id INTO current_owner FROM app.spaces
            WHERE space_id = NEW.space_id FOR SHARE;
        IF current_owner IS NULL OR NEW.owner_account_id <> current_owner THEN
            PERFORM app.guard_fail();
        END IF;
    ELSE
        IF NEW.invite_id <> OLD.invite_id
            OR NEW.space_id <> OLD.space_id
            OR NEW.owner_account_id <> OLD.owner_account_id
            OR NEW.created_at <> OLD.created_at
            OR NEW.expires_at <> OLD.expires_at
            OR NEW.generation <> OLD.generation + 1
            OR NEW.code_digest IS NOT NULL
            OR NEW.updated_at < OLD.updated_at
            OR NEW.updated_at > clock_timestamp() + interval '60 seconds'
            OR NEW.updated_at < clock_timestamp() - interval '300 seconds'
        THEN
            PERFORM app.guard_fail();
        END IF;
        IF OLD.state = 'active' THEN
            -- Consumption enters as pending; other terminals carry
            -- no consumed triple (also a CHECK). No active->active.
            IF NEW.state NOT IN ('consumed', 'cancelled', 'superseded', 'expired')
                OR (NEW.state = 'consumed' AND NEW.join_outcome <> 'pending')
                OR (NEW.state = 'consumed'
                    AND NEW.updated_at >= OLD.expires_at)
                OR (NEW.state = 'expired'
                    AND NEW.updated_at < OLD.expires_at)
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSIF OLD.state = 'consumed' AND OLD.join_outcome = 'pending' THEN
            -- The one post-terminal update: record the final join
            -- outcome once. Identity and consumed triple frozen.
            IF NEW.state <> 'consumed'
                OR NEW.consumed_by_account_id <> OLD.consumed_by_account_id
                OR NEW.join_attempt_id <> OLD.join_attempt_id
                OR NEW.join_outcome NOT IN
                    ('accepted', 'rejected', 'verification_failed')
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

CREATE TRIGGER trg_space_invites_guard
    BEFORE INSERT OR UPDATE OR DELETE ON app.space_invites
    FOR EACH ROW EXECUTE FUNCTION app.guard_space_invites();

CREATE FUNCTION app.guard_space_invite_slots() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        PERFORM app.guard_fail();
    ELSIF TG_OP = 'INSERT' THEN
        IF NEW.generation <> 1 OR NEW.current_invite_id IS NOT NULL
            OR NEW.updated_at <> NEW.created_at
            OR NEW.created_at > clock_timestamp() + interval '60 seconds'
            OR NEW.created_at < clock_timestamp() - interval '300 seconds'
        THEN
            PERFORM app.guard_fail();
        END IF;
    ELSE
        IF NEW.space_id <> OLD.space_id
            OR NEW.created_at <> OLD.created_at
            OR NEW.generation <> OLD.generation + 1
            OR NEW.updated_at < OLD.updated_at
            OR NEW.updated_at > clock_timestamp() + interval '60 seconds'
            OR NEW.updated_at < clock_timestamp() - interval '300 seconds'
        THEN
            PERFORM app.guard_fail();
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_space_invite_slots_guard
    BEFORE INSERT OR UPDATE OR DELETE ON app.space_invite_slots
    FOR EACH ROW EXECUTE FUNCTION app.guard_space_invite_slots();

-- Ledger heads: exact genesis, then +1/+1/+1 with the cap frozen.
-- Append protocol is entry first (sequence = head next_sequence,
-- head locked by the entry guard), head second; the head guard
-- requires the entry for the new entry_count to already exist.
CREATE FUNCTION app.guard_account_operation_ledgers() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        PERFORM app.guard_fail();
    ELSIF TG_OP = 'INSERT' THEN
        IF NEW.generation <> 2 OR NEW.entry_count <> 1
            OR NEW.next_sequence <> 2
            OR NEW.updated_at <> NEW.created_at
            OR NEW.created_at > clock_timestamp() + interval '60 seconds'
            OR NEW.created_at < clock_timestamp() - interval '300 seconds'
        THEN
            PERFORM app.guard_fail();
        END IF;
    ELSE
        IF NEW.account_id <> OLD.account_id
            OR NEW.created_at <> OLD.created_at
            OR NEW.max_tracked_entries <> OLD.max_tracked_entries
            OR NEW.generation <> OLD.generation + 1
            OR NEW.entry_count <> OLD.entry_count + 1
            OR NEW.next_sequence <> OLD.next_sequence + 1
            OR NEW.updated_at < OLD.updated_at
            OR NEW.updated_at > clock_timestamp() + interval '60 seconds'
            OR NEW.updated_at < clock_timestamp() - interval '300 seconds'
            OR NOT EXISTS (
                SELECT 1 FROM app.account_operation_ledger_entries
                WHERE account_id = NEW.account_id
                    AND sequence = NEW.entry_count
            )
        THEN
            PERFORM app.guard_fail();
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_account_operation_ledgers_guard
    BEFORE INSERT OR UPDATE OR DELETE ON app.account_operation_ledgers
    FOR EACH ROW EXECUTE FUNCTION app.guard_account_operation_ledgers();

CREATE FUNCTION app.guard_space_operation_ledgers() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        PERFORM app.guard_fail();
    ELSIF TG_OP = 'INSERT' THEN
        IF NEW.generation <> 3 OR NEW.entry_count <> 2
            OR NEW.next_sequence <> 3
            OR NEW.updated_at <> NEW.created_at
            OR NEW.created_at > clock_timestamp() + interval '60 seconds'
            OR NEW.created_at < clock_timestamp() - interval '300 seconds'
        THEN
            PERFORM app.guard_fail();
        END IF;
    ELSE
        IF NEW.space_id <> OLD.space_id
            OR NEW.created_at <> OLD.created_at
            OR NEW.max_tracked_entries <> OLD.max_tracked_entries
            OR NEW.generation <> OLD.generation + 1
            OR NEW.entry_count <> OLD.entry_count + 1
            OR NEW.next_sequence <> OLD.next_sequence + 1
            OR NEW.updated_at < OLD.updated_at
            OR NEW.updated_at > clock_timestamp() + interval '60 seconds'
            OR NEW.updated_at < clock_timestamp() - interval '300 seconds'
            OR NOT EXISTS (
                SELECT 1 FROM app.space_operation_ledger_entries
                WHERE space_id = NEW.space_id
                    AND sequence = NEW.entry_count
            )
        THEN
            PERFORM app.guard_fail();
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_space_operation_ledgers_guard
    BEFORE INSERT OR UPDATE OR DELETE ON app.space_operation_ledgers
    FOR EACH ROW EXECUTE FUNCTION app.guard_space_operation_ledgers();

-- Ledger entries: insert locks the head. A new append must take
-- exactly next_sequence; genesis entries (sequence <= the exact
-- genesis entry_count) are the only rows below next_sequence, and
-- the deferred validator proves count/max at commit, so a gap or
-- backfill cannot commit. Update/delete stay rejected above.
CREATE FUNCTION app.guard_account_operation_ledger_entries()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    head_next bigint;
    head_count bigint;
    head_created timestamptz;
    last_recorded timestamptz;
BEGIN
    SELECT next_sequence, entry_count, created_at
        INTO head_next, head_count, head_created
        FROM app.account_operation_ledgers
        WHERE account_id = NEW.account_id FOR UPDATE;
    SELECT max(recorded_at) INTO last_recorded
        FROM app.account_operation_ledger_entries
        WHERE account_id = NEW.account_id;
    IF head_next IS NULL
        OR NOT (NEW.sequence = head_next
            OR (NEW.sequence <= head_count AND head_count = 1))
        OR NEW.recorded_at < head_created
        OR (last_recorded IS NOT NULL AND NEW.recorded_at < last_recorded)
        OR NEW.recorded_at > clock_timestamp() + interval '60 seconds'
        OR NEW.recorded_at < clock_timestamp() - interval '300 seconds'
    THEN
        PERFORM app.guard_fail();
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_account_operation_ledger_entries_guard
    BEFORE INSERT ON app.account_operation_ledger_entries
    FOR EACH ROW
    EXECUTE FUNCTION app.guard_account_operation_ledger_entries();

CREATE FUNCTION app.guard_space_operation_ledger_entries()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    head_next bigint;
    head_count bigint;
    head_created timestamptz;
    last_recorded timestamptz;
BEGIN
    SELECT next_sequence, entry_count, created_at
        INTO head_next, head_count, head_created
        FROM app.space_operation_ledgers
        WHERE space_id = NEW.space_id FOR UPDATE;
    SELECT max(recorded_at) INTO last_recorded
        FROM app.space_operation_ledger_entries
        WHERE space_id = NEW.space_id;
    IF head_next IS NULL
        OR NOT (NEW.sequence = head_next
            OR (NEW.sequence <= head_count AND head_count = 2))
        OR NEW.recorded_at < head_created
        OR (last_recorded IS NOT NULL AND NEW.recorded_at < last_recorded)
        OR NEW.recorded_at > clock_timestamp() + interval '60 seconds'
        OR NEW.recorded_at < clock_timestamp() - interval '300 seconds'
    THEN
        PERFORM app.guard_fail();
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_space_operation_ledger_entries_guard
    BEFORE INSERT ON app.space_operation_ledger_entries
    FOR EACH ROW
    EXECUTE FUNCTION app.guard_space_operation_ledger_entries();

-- Outbox: effect fields immutable; the only updates are claim,
-- reclaim of an expired claim, failure release, delivered and
-- dead-letter. Each closed attempt (failure, reclaim, dead)
-- increments attempts by exactly one; a first claim and a
-- delivery do not. Claim lifetime is capped at 300 seconds from
-- the supplied updated_at (itself bounded by the database
-- clock), and a claim may only be taken when unclaimed or the
-- previous claim has expired. Terminal rows never update.
CREATE FUNCTION app.guard_outbox_events() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        PERFORM app.guard_fail();
    ELSIF TG_OP = 'INSERT' THEN
        IF NEW.attempts <> 0 OR NEW.claim_digest IS NOT NULL
            OR NEW.claim_expires_at IS NOT NULL
            OR NEW.delivered_at IS NOT NULL
            OR NEW.dead_lettered_at IS NOT NULL
            OR NEW.last_error_code IS NOT NULL
            OR NEW.updated_at <> NEW.created_at
            OR NEW.created_at > clock_timestamp() + interval '60 seconds'
            OR NEW.created_at < clock_timestamp() - interval '300 seconds'
        THEN
            PERFORM app.guard_fail();
        END IF;
    ELSE
        IF NEW.event_id <> OLD.event_id
            OR NEW.dedupe_key <> OLD.dedupe_key
            OR NEW.aggregate_kind <> OLD.aggregate_kind
            OR NEW.aggregate_id <> OLD.aggregate_id
            OR NEW.event_kind <> OLD.event_kind
            OR NEW.recipient_account_id IS DISTINCT FROM
                OLD.recipient_account_id
            OR NEW.payload <> OLD.payload
            OR NEW.created_at <> OLD.created_at
            OR OLD.delivered_at IS NOT NULL
            OR OLD.dead_lettered_at IS NOT NULL
            OR NEW.updated_at < OLD.updated_at
            OR NEW.updated_at > clock_timestamp() + interval '60 seconds'
            OR NEW.updated_at < clock_timestamp() - interval '300 seconds'
        THEN
            PERFORM app.guard_fail();
        END IF;
        IF NEW.claim_digest IS NOT NULL THEN
            -- Claim or reclaim.
            IF NEW.delivered_at IS NOT NULL
                OR NEW.dead_lettered_at IS NOT NULL
                OR NEW.available_at <> OLD.available_at
                OR NEW.available_at > NEW.updated_at
                OR NEW.last_error_code IS DISTINCT FROM OLD.last_error_code
                OR NEW.claim_expires_at <= NEW.updated_at
                OR NEW.claim_expires_at
                    > NEW.updated_at + interval '300 seconds'
                OR (OLD.claim_digest IS NULL
                    AND NEW.attempts <> OLD.attempts)
                OR (OLD.claim_digest IS NOT NULL AND (
                    OLD.claim_expires_at > NEW.updated_at
                    OR NEW.claim_digest = OLD.claim_digest
                    OR NEW.attempts <> OLD.attempts + 1
                ))
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSIF NEW.delivered_at IS NOT NULL THEN
            IF OLD.claim_digest IS NULL
                OR OLD.claim_expires_at <= NEW.updated_at
                OR NEW.delivered_at <> NEW.updated_at
                OR NEW.dead_lettered_at IS NOT NULL
                OR NEW.attempts <> OLD.attempts
                OR NEW.available_at <> OLD.available_at
                OR NEW.last_error_code IS DISTINCT FROM OLD.last_error_code
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSIF NEW.dead_lettered_at IS NOT NULL THEN
            IF OLD.claim_digest IS NULL
                OR OLD.claim_expires_at <= NEW.updated_at
                OR NEW.dead_lettered_at <> NEW.updated_at
                OR NEW.attempts <> OLD.attempts + 1
                OR NEW.available_at <> OLD.available_at
                OR NEW.last_error_code IS NULL
            THEN
                PERFORM app.guard_fail();
            END IF;
        ELSE
            -- Failure release with backoff.
            IF OLD.claim_digest IS NULL
                OR NEW.attempts <> OLD.attempts + 1
                OR NEW.last_error_code IS NULL
                OR NEW.available_at < OLD.available_at
                OR NEW.available_at < NEW.updated_at
            THEN
                PERFORM app.guard_fail();
            END IF;
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_outbox_events_guard
    BEFORE INSERT OR UPDATE OR DELETE ON app.outbox_events
    FOR EACH ROW EXECUTE FUNCTION app.guard_outbox_events();

CREATE FUNCTION app.guard_tombstones() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
BEGIN
    IF TG_OP <> 'INSERT' THEN
        PERFORM app.guard_fail();
    END IF;
    IF NEW.deleted_at > clock_timestamp() + interval '60 seconds'
        OR NEW.deleted_at < clock_timestamp() - interval '300 seconds'
    THEN
        PERFORM app.guard_fail();
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_tombstones_guard
    BEFORE INSERT OR UPDATE OR DELETE ON app.tombstones
    FOR EACH ROW EXECUTE FUNCTION app.guard_tombstones();

-- Deferred bundle validators. These run at commit so a genesis or
-- transfer bundle may write its rows in any order inside one
-- transaction, but no committed state may violate them.
CREATE FUNCTION app.validate_invite_slot() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    target_space uuid;
    space_owner uuid;
    slot_owner uuid;
    slot_current uuid;
    active_count bigint;
BEGIN
    target_space := NEW.space_id;
    SELECT owner_account_id INTO space_owner FROM app.spaces
        WHERE space_id = target_space;
    IF space_owner IS NULL THEN
        RETURN NULL;
    END IF;
    SELECT owner_account_id, current_invite_id
        INTO slot_owner, slot_current
        FROM app.space_invite_slots WHERE space_id = target_space;
    SELECT count(*) INTO active_count FROM app.space_invites
        WHERE space_id = target_space AND state = 'active';
    -- Slot exists, is owned by the current owner, and its current
    -- invite is exactly the sole active invite, or both are empty.
    -- Owner transfer therefore commits only as one bundle: old
    -- active invite terminal (digest nulled), slot emptied and
    -- re-owned, space owner changed, fences advanced by caller.
    IF slot_owner IS NULL OR slot_owner <> space_owner
        OR EXISTS (
            SELECT 1 FROM app.space_invites
            WHERE space_id = target_space AND state = 'active'
                AND owner_account_id <> space_owner
        )
        OR (slot_current IS NULL AND active_count <> 0)
        OR (slot_current IS NOT NULL AND (
            active_count <> 1
            OR NOT EXISTS (
                SELECT 1 FROM app.space_invites
                WHERE invite_id = slot_current
                    AND space_id = target_space
                    AND state = 'active'
            )
        ))
    THEN
        PERFORM app.guard_fail();
    END IF;
    RETURN NULL;
END;
$$;

CREATE CONSTRAINT TRIGGER trg_spaces_invite_slot_valid
    AFTER INSERT OR UPDATE ON app.spaces
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION app.validate_invite_slot();

CREATE CONSTRAINT TRIGGER trg_space_invites_slot_valid
    AFTER INSERT OR UPDATE ON app.space_invites
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION app.validate_invite_slot();

CREATE CONSTRAINT TRIGGER trg_space_invite_slots_valid
    AFTER INSERT OR UPDATE ON app.space_invite_slots
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION app.validate_invite_slot();

CREATE FUNCTION app.validate_account_ledger() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    target_account uuid;
    head_count bigint;
    head_max bigint;
    actual_count bigint;
    actual_max bigint;
BEGIN
    target_account := NEW.account_id;
    SELECT entry_count, max_tracked_entries INTO head_count, head_max
        FROM app.account_operation_ledgers
        WHERE account_id = target_account;
    SELECT count(*), COALESCE(max(sequence), 0)
        INTO actual_count, actual_max
        FROM app.account_operation_ledger_entries
        WHERE account_id = target_account;
    IF head_count IS NULL OR actual_count <> head_count
        OR actual_max <> head_count OR head_count > head_max
    THEN
        PERFORM app.guard_fail();
    END IF;
    RETURN NULL;
END;
$$;

CREATE CONSTRAINT TRIGGER trg_accounts_ledger_valid
    AFTER INSERT ON app.accounts
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION app.validate_account_ledger();

CREATE CONSTRAINT TRIGGER trg_account_operation_ledgers_valid
    AFTER INSERT OR UPDATE ON app.account_operation_ledgers
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION app.validate_account_ledger();

CREATE CONSTRAINT TRIGGER trg_account_operation_ledger_entries_valid
    AFTER INSERT ON app.account_operation_ledger_entries
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION app.validate_account_ledger();

CREATE FUNCTION app.validate_space_ledger() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    target_space uuid;
    head_count bigint;
    head_max bigint;
    actual_count bigint;
    actual_max bigint;
BEGIN
    target_space := NEW.space_id;
    SELECT entry_count, max_tracked_entries INTO head_count, head_max
        FROM app.space_operation_ledgers WHERE space_id = target_space;
    SELECT count(*), COALESCE(max(sequence), 0)
        INTO actual_count, actual_max
        FROM app.space_operation_ledger_entries
        WHERE space_id = target_space;
    IF head_count IS NULL OR actual_count <> head_count
        OR actual_max <> head_count OR head_count > head_max
    THEN
        PERFORM app.guard_fail();
    END IF;
    RETURN NULL;
END;
$$;

CREATE CONSTRAINT TRIGGER trg_spaces_ledger_valid
    AFTER INSERT ON app.spaces
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION app.validate_space_ledger();

CREATE CONSTRAINT TRIGGER trg_space_operation_ledgers_valid
    AFTER INSERT OR UPDATE ON app.space_operation_ledgers
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION app.validate_space_ledger();

CREATE CONSTRAINT TRIGGER trg_space_operation_ledger_entries_valid
    AFTER INSERT ON app.space_operation_ledger_entries
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION app.validate_space_ledger();

-- One session, one tuple: every lease of a session shares
-- (space, account, device, absolute_deadline), lineage covers
-- every lease exactly once at contiguous positions in issue
-- order, and only the latest position may be active. The
-- one-active partial unique index arbitrates concurrent first
-- inserts of a session; this validator closes the committed
-- state. A dedicated session anchor table remains an option if
-- G1 contention testing shows trigger checks are not enough.
CREATE FUNCTION app.validate_lease_session() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    target_session uuid;
    lease_count bigint;
    lineage_count bigint;
    max_position bigint;
BEGIN
    target_session := NEW.session_id;
    SELECT count(*) INTO lease_count FROM app.leases
        WHERE session_id = target_session;
    SELECT count(*), COALESCE(max(lineage_position), 0)
        INTO lineage_count, max_position
        FROM app.lease_lineage WHERE session_id = target_session;
    IF lease_count <> lineage_count OR max_position <> lease_count
        OR EXISTS (
            SELECT 1 FROM app.leases a
            JOIN app.leases b ON b.session_id = a.session_id
            WHERE a.session_id = target_session
                AND (a.space_id <> b.space_id
                    OR a.account_id <> b.account_id
                    OR a.device_id <> b.device_id
                    OR a.absolute_deadline <> b.absolute_deadline)
        )
        OR EXISTS (
            SELECT 1 FROM app.lease_lineage x
            JOIN app.leases lx ON lx.lease_id = x.lease_id
            JOIN app.lease_lineage y
                ON y.session_id = x.session_id
                AND y.lineage_position > x.lineage_position
            JOIN app.leases ly ON ly.lease_id = y.lease_id
            WHERE x.session_id = target_session
                AND lx.issued_at > ly.issued_at
        )
        OR EXISTS (
            SELECT 1 FROM app.leases l
            JOIN app.lease_lineage x ON x.lease_id = l.lease_id
            WHERE l.session_id = target_session
                AND l.state = 'active'
                AND x.lineage_position <> max_position
        )
    THEN
        PERFORM app.guard_fail();
    END IF;
    RETURN NULL;
END;
$$;

CREATE CONSTRAINT TRIGGER trg_leases_session_valid
    AFTER INSERT ON app.leases
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION app.validate_lease_session();

CREATE CONSTRAINT TRIGGER trg_lease_lineage_session_valid
    AFTER INSERT ON app.lease_lineage
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION app.validate_lease_session();

COMMIT;
