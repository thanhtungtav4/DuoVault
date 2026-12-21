-- DuetVault account access tickets schema, slice 0018.
-- DRAFT / NHAP: NOT APPLIED, NOT PARSER-VERIFIED.
-- Chua ap dung vao bat ky co so du lieu nao, chua duoc kiem chung
-- bang trinh phan tich cu phap cua PostgreSQL 17, va khong phai
-- bang chung cho bat ky cong kiem soat nao (khong tick gate, khong
-- phai bang chung G0/G1). Chi du lieu gia.
-- Target dialect: PostgreSQL 17, plain SQL only. Applies only
-- after slice 0001 (schema app, accounts, spaces, leases and
-- app.guard_fail must exist) and slice 0002 (account_devices).
-- No ALTER: this slice only adds its six tables, their unique
-- and secondary indexes, guard and validator functions and
-- their triggers, and touches no row of an earlier slice.
-- No roles, no grants, no migration runner, no dependencies
-- here: those belong to a later slice with a real database.
-- Identifiers are application-generated uuid values supplied
-- explicitly by the caller; every value is supplied, none
-- implied. All instants are timestamptz at whole seconds.
-- Closed value sets are text plus CHECK constraints, and no
-- Unknown value of any domain enum has a literal. This slice
-- stores one access ticket head row per account flattening the
-- domain AccountAccessTicketsRecord policy, generation, created
-- and last event instants and next sequence, plus four
-- database-only last mutation axes that are not part of the
-- domain record or any API; one row per retained ticket entry
-- flattening its binding, fence, issued and expiry instants,
-- state, issue operation, consume fingerprint, destructive
-- fingerprint and finish fingerprint; one insert-only row per
-- revocation or account unlock mark with its scope, fence and
-- recorded instant (the committed instant is the recorded
-- instant, so it is not stored again); the served rows and the
-- post-revocation charge rows of each mark; and permanent
-- ticket and operation reference rows against identifier reuse
-- after a terminal entry is purged. The ticket method is
-- derived from the operation, the presentation and proof axes
-- that repeat the binding are not stored again, the destructive
-- fence is the binding fence and its account, membership,
-- device and session states are the active states, so only the
-- destructive kind, membership role, device context and window
-- are columns. Digests are opaque 32 byte values whose version
-- is derived as 1 and never a column. It stores no updated_at
-- and never a secret, a plaintext, an address, a file name, an
-- assertion, a signature or any content: the lease and item
-- axes are opaque uuid values with no foreign key, because no
-- table in this schema owns the item and the lease binding is
-- read under a share lock at issue instead. Ticket operations
-- live in their own identifier space: no account operation
-- ledger entry is demanded for a ticket mutation, and the
-- permanent reference rows are the reuse barrier.
-- State guards (end of file) enforce, in the database itself:
-- AT-B1 lazy genesis insert only (generation 1, next sequence
-- 1, created and last event instants equal inside the database
-- clock window, the immutable policy inside every ratified
-- ceiling and relation, no last mutation axis, the accounts
-- row read under a share lock with no created instant, bundle
-- or operation ledger entry demanded, so an account that
-- predates this slice gains its aggregate at its first ticket
-- or mark and a missing aggregate stays fail-closed until
-- then);
-- AT-B2 CAS head update exactly one generation step to the
-- 1000000000 ceiling, the account, created instant and policy
-- immutable, the last event instant never moving backwards
-- inside the database clock window, in exactly one of the six
-- closed mutation kinds issue, consume, finish,
-- mark_revocation, observe_time and purge_terminal with the
-- two-way last mutation axis matrix (a sequence kind records
-- its operation, its ticket except at a mark, and the old next
-- sequence, then advances the next sequence by one; observe
-- and purge record no operation, ticket or sequence and leave
-- the next sequence exact), the child trace of the previous
-- mutation read complete under share locks in bundle order
-- before its axes are overwritten, and the target pre-state of
-- the new kind read under the same locks (a fresh ticket and
-- operation at issue, an issued unexpired entry at consume, an
-- in-flight entry at finish, a fresh operation at a mark, a
-- due entry at observe, a purgeable terminal entry at purge),
-- so a phantom step, a no-change outcome and an exact retry
-- never reach an update, and DELETE on the head is banned;
-- AT-B3 child rows written only in the exact shape the head
-- last mutation names (an entry inserted issued only at issue
-- with the spaces fence epoch, policy, membership and manifest
-- axes and the lease account, device, space, epoch and policy
-- axes exact under share locks, the lease and device active
-- and the lease unexpired, no earlier mark blocking the issue
-- under the closed reopening rules, and the outstanding and
-- issue rate ceilings at both scopes; an entry updated only to
-- in-flight at consume, to its finish end or deadline abort at
-- finish, to revoked or revoked-immediate abort at a mark, or
-- to expired or deadline abort at observe, with every binding
-- axis exact and the consume, destructive and finish windows
-- inside the policy ttl; an entry deleted only at purge once
-- terminal at or after its expiry and at or after sixty
-- seconds from issue; a mark inserted only at mark_revocation
-- with the spaces fence exact under a share lock for a member
-- or space locked scope and immutable after; served, charge
-- and reference rows inserted only on their named path and
-- immutable after, a charge exact against the binding, the
-- served bytes and both post-revocation ceilings, a zero
-- charge still recorded, and no served, charge, mark or
-- reference row ever purged);
-- AT-B4 the write protocol and lock order the guards rely on
-- (ledger heads of the prior layers locked before the layer 5
-- source aggregates, and within layer 5 the access ticket
-- rows last: the closure head, its obligations and its
-- connections, the email change row, the cloud connection
-- rows, the vault backup head, its snapshot rows and its mark
-- rows, then the space row, the lifecycle row, the space cloud
-- storage row, the membership row, the configuration row, the
-- invite row, the upload row and the item deletion row, then
-- the access ticket head, its entry rows in ascending sequence
-- order, its mark rows in ascending sequence order, its served
-- rows, its charge rows and its reference rows, with audit,
-- outbox and operation-ledger entries only after layer 5; a
-- fanout over several accounts locks the ticket heads in
-- ascending account identifier order and finishes one account
-- bundle before the next; the spaces, lease and device rows an
-- issue or a member or space locked mark reads are share
-- locked by the caller before the ticket head, and a mark
-- bundle writes the head, the mark row, its served rows, its
-- charge rows, its entry updates in ascending sequence order
-- and its reference row; see design note);
-- AT-B5 the deferred commit validator on all six tables (the
-- domain rehydrate mirror over the retained set only: the
-- generation floor, sequence uniqueness and order with event
-- instants non-decreasing by sequence, the exact expiry and
-- assertion windows, the state and fingerprint matrices, the
-- historical outstanding and issue rate ceilings at every
-- issue, no issue a prior mark still blocks, an immediate cut
-- mark exact against every matching entry, served and charge
-- rows exact against their mark and entry including the
-- prefix ceiling justification of a grace abort, the
-- permanent reference rows covering every retained ticket and
-- operation, and the final bundle exact per last mutation
-- kind, reading only the six tables of this slice, with the
-- two reconstruction limits of the domain kept and named in
-- the design note);
-- AT-B6 slice conventions (uuid, clock window at the genesis,
-- head update and every child write point, generic guard
-- errors with no detail, no defaults, no secret or content
-- columns, checked statically by inventory, hash and marker).
-- Authority, evidence windows, the current policy values, the
-- proof and destructive verification itself, every effect of a
-- transition and the result message are the caller's side; see
-- design note.

BEGIN;

-- ---------------------------------------------------------------------
-- account_access_tickets: one row per account, flattening the
-- domain AccountAccessTicketsRecord head across sixteen
-- columns. The account identifier is the primary key and a
-- foreign key. The seven policy axes are immutable after
-- genesis and bounded by the ratified ceilings: ttl 1..90
-- seconds, range 1..67108864 bytes, outstanding 1..4 per
-- device and space and 1..20 per account with the device and
-- space ceiling at or under the account ceiling, issued
-- 1..60 per minute, post-revocation bytes 1..268435456 per
-- charge key and 1..1342177280 per mark, each post-revocation
-- ceiling at or under its outstanding ceiling times the range
-- ceiling. Generation never falls below the next sequence:
-- genesis holds both at 1, a sequence mutation advances both,
-- and observe or purge advances generation alone. The last
-- mutation matrix is two-way over the genesis shape and the
-- six kinds.
-- ---------------------------------------------------------------------
CREATE TABLE app.account_access_tickets (
    account_id uuid NOT NULL,
    policy_ttl_secs bigint NOT NULL,
    policy_max_range_bytes bigint NOT NULL,
    policy_max_outstanding_per_device_space bigint NOT NULL,
    policy_max_outstanding_per_account bigint NOT NULL,
    policy_max_issued_per_minute bigint NOT NULL,
    policy_post_revocation_max_bytes_per_device_space
        bigint NOT NULL,
    policy_post_revocation_max_bytes_per_account
        bigint NOT NULL,
    generation bigint NOT NULL,
    created_at timestamptz NOT NULL,
    last_event_at timestamptz NOT NULL,
    next_sequence bigint NOT NULL,
    last_mutation_kind text,
    last_mutation_operation_id uuid,
    last_mutation_ticket_id uuid,
    last_mutation_sequence bigint,
    CONSTRAINT pk_account_access_tickets
        PRIMARY KEY (account_id),
    CONSTRAINT fk_account_access_tickets_account
        FOREIGN KEY (account_id)
        REFERENCES app.accounts (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT ck_account_access_tickets_ids_not_nil CHECK ((
        account_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND last_mutation_operation_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND last_mutation_ticket_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
    ) IS TRUE),
    CONSTRAINT ck_account_access_tickets_bounds CHECK ((
        generation BETWEEN 1 AND 1000000000
        AND next_sequence BETWEEN 1 AND 1000000001
        AND generation >= next_sequence
        AND (last_mutation_sequence IS NULL
            OR last_mutation_sequence
                BETWEEN 1 AND 1000000000)
    ) IS TRUE),
    CONSTRAINT ck_account_access_tickets_policy_bounds
        CHECK ((
        policy_ttl_secs BETWEEN 1 AND 90
        AND policy_max_range_bytes
            BETWEEN 1 AND 67108864
        AND policy_max_outstanding_per_device_space
            BETWEEN 1 AND 4
        AND policy_max_outstanding_per_account
            BETWEEN 1 AND 20
        AND policy_max_outstanding_per_device_space
            <= policy_max_outstanding_per_account
        AND policy_max_issued_per_minute
            BETWEEN 1 AND 60
        AND policy_post_revocation_max_bytes_per_device_space
            BETWEEN 1 AND 268435456
        AND policy_post_revocation_max_bytes_per_account
            BETWEEN 1 AND 1342177280
        AND policy_post_revocation_max_bytes_per_device_space
            <= policy_max_outstanding_per_device_space
                * policy_max_range_bytes
        AND policy_post_revocation_max_bytes_per_account
            <= policy_max_outstanding_per_account
                * policy_max_range_bytes
    ) IS TRUE),
    CONSTRAINT ck_account_access_tickets_closed_sets CHECK ((
        last_mutation_kind IS NULL
        OR last_mutation_kind IN (
            'issue', 'consume', 'finish', 'mark_revocation',
            'observe_time', 'purge_terminal'
        )
    ) IS TRUE),
    CONSTRAINT ck_account_access_tickets_whole_seconds
        CHECK ((
        created_at <> 'infinity'::timestamptz
        AND created_at <> '-infinity'::timestamptz
        AND EXTRACT(EPOCH FROM created_at)
            = FLOOR(EXTRACT(EPOCH FROM created_at))
        AND last_event_at <> 'infinity'::timestamptz
        AND last_event_at <> '-infinity'::timestamptz
        AND EXTRACT(EPOCH FROM last_event_at)
            = FLOOR(EXTRACT(EPOCH FROM last_event_at))
    ) IS TRUE),
    CONSTRAINT ck_account_access_tickets_mutation_matrix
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
                    'observe_time', 'purge_terminal'
                )
                AND generation >= 2
                AND num_nonnulls(
                    last_mutation_operation_id,
                    last_mutation_ticket_id,
                    last_mutation_sequence
                ) = 0))
    ) IS TRUE)
);

-- ---------------------------------------------------------------------
-- account_access_ticket_entries: one row per retained ticket,
-- flattening the domain entry record across forty-two columns.
-- The primary key is the account and sequence pair; the device
-- foreign key is composite with the account and the space
-- foreign key is plain, while the lease and item axes are
-- opaque. The binding matrix is two-way: delete carries no
-- range, every other operation carries a range of 1..67108864
-- bytes ending at or under the object ciphertext size, prefetch
-- is read only, the object size is positive and the expiry is
-- 1..90 seconds after issue (the exact policy ttl is the
-- guards and validator). The state matrix is two-way over the
-- six states and four abort causes, the consume group of seven
-- axes and the finish group of three axes are each all-or-none,
-- the destructive group of five axes is present exactly for a
-- destructive consume, and both assertion windows open at or
-- after issue, observe at or before the consume instant, stay
-- valid past it and span 1..90 seconds (the exact policy ttl
-- again the guards and validator). The state instant is the
-- consumed, finished, observed or revoked instant of the state
-- and is null only while issued; the finish instant is that
-- same axis, so it is not stored again.
-- ---------------------------------------------------------------------
CREATE TABLE app.account_access_ticket_entries (
    account_id uuid NOT NULL,
    sequence bigint NOT NULL,
    ticket_id uuid NOT NULL,
    device_id uuid NOT NULL,
    lease_id uuid NOT NULL,
    space_id uuid NOT NULL,
    item_id uuid NOT NULL,
    object_kind text NOT NULL,
    object_version bigint NOT NULL,
    ciphertext_digest bytea NOT NULL,
    object_ciphertext_size numeric NOT NULL,
    operation_kind text NOT NULL,
    purpose_kind text NOT NULL,
    range_start numeric,
    range_len numeric,
    audience_digest bytea NOT NULL,
    fence_epoch bigint NOT NULL,
    fence_policy_version bigint NOT NULL,
    fence_membership_version bigint NOT NULL,
    fence_manifest_version bigint NOT NULL,
    fence_state_version bigint NOT NULL,
    issued_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    state_kind text NOT NULL,
    abort_cause text,
    state_at timestamptz,
    issue_operation_id uuid NOT NULL,
    consume_sequence bigint,
    consume_operation_id uuid,
    consume_body_digest bytea,
    consume_challenge_digest bytea,
    consume_observed_at timestamptz,
    consume_valid_until timestamptz,
    consumed_at timestamptz,
    destructive_kind text,
    destructive_membership_role text,
    destructive_device_context text,
    destructive_observed_at timestamptz,
    destructive_valid_until timestamptz,
    finish_sequence bigint,
    finish_operation_id uuid,
    finish_end_kind text,
    CONSTRAINT pk_account_access_ticket_entries
        PRIMARY KEY (account_id, sequence),
    CONSTRAINT fk_account_access_ticket_entries_head
        FOREIGN KEY (account_id)
        REFERENCES app.account_access_tickets (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_account_access_ticket_entries_device
        FOREIGN KEY (account_id, device_id)
        REFERENCES app.account_devices (account_id, device_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_account_access_ticket_entries_space
        FOREIGN KEY (space_id)
        REFERENCES app.spaces (space_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT ck_account_access_ticket_entries_ids_not_nil
        CHECK ((
        account_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND ticket_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND device_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND lease_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND space_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND item_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND issue_operation_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND consume_operation_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND finish_operation_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
    ) IS TRUE),
    CONSTRAINT ck_account_access_ticket_entries_bounds
        CHECK ((
        sequence BETWEEN 1 AND 1000000000
        AND object_version BETWEEN 1 AND 1000000000
        AND fence_epoch BETWEEN 1 AND 4294967295
        AND fence_policy_version BETWEEN 1 AND 1000000000
        AND fence_membership_version
            BETWEEN 1 AND 1000000000
        AND fence_manifest_version
            BETWEEN 1 AND 1000000000
        AND fence_state_version BETWEEN 1 AND 1000000000
        AND (consume_sequence IS NULL
            OR consume_sequence BETWEEN 1 AND 1000000000)
        AND (finish_sequence IS NULL
            OR finish_sequence BETWEEN 1 AND 1000000000)
    ) IS TRUE),
    CONSTRAINT ck_account_access_ticket_entries_numeric_u64
        CHECK ((
        object_ciphertext_size
            = trunc(object_ciphertext_size)
        AND object_ciphertext_size < 'Infinity'::numeric
        AND object_ciphertext_size
            BETWEEN 0 AND 18446744073709551615
        AND (range_start IS NULL
                OR (range_start = trunc(range_start)
                    AND range_start < 'Infinity'::numeric
                    AND range_start
                        BETWEEN 0
                            AND 18446744073709551615))
        AND (range_len IS NULL
                OR (range_len = trunc(range_len)
                    AND range_len < 'Infinity'::numeric
                    AND range_len
                        BETWEEN 0
                            AND 18446744073709551615))
    ) IS TRUE),
    CONSTRAINT ck_account_access_ticket_entries_digest_shape
        CHECK ((
        octet_length(ciphertext_digest) = 32
        AND ciphertext_digest <> '\x0000000000000000000000000000000000000000000000000000000000000000'::bytea
        AND octet_length(audience_digest) = 32
        AND audience_digest <> '\x0000000000000000000000000000000000000000000000000000000000000000'::bytea
        AND (consume_body_digest IS NULL
            OR (octet_length(consume_body_digest) = 32
                AND consume_body_digest <> '\x0000000000000000000000000000000000000000000000000000000000000000'::bytea))
        AND (consume_challenge_digest IS NULL
            OR (octet_length(consume_challenge_digest) = 32
                AND consume_challenge_digest <> '\x0000000000000000000000000000000000000000000000000000000000000000'::bytea))
    ) IS TRUE),
    CONSTRAINT ck_account_access_ticket_entries_closed_sets
        CHECK ((
        object_kind IN ('original', 'optimized', 'preview')
        AND operation_kind IN (
            'read', 'write', 'overwrite', 'delete'
        )
        AND purpose_kind IN ('interactive', 'prefetch')
        AND state_kind IN (
            'issued', 'in_flight', 'completed', 'aborted',
            'expired', 'revoked'
        )
        AND (abort_cause IS NULL
            OR abort_cause IN (
                'client', 'proxy', 'deadline',
                'revoked_immediate'
            ))
        AND (destructive_kind IS NULL
            OR destructive_kind IN (
                'online_check', 'manifest_cas'
            ))
        AND (destructive_membership_role IS NULL
            OR destructive_membership_role IN (
                'owner', 'member'
            ))
        AND (destructive_device_context IS NULL
            OR destructive_device_context IN (
                'primary', 'secondary'
            ))
        AND (finish_end_kind IS NULL
            OR finish_end_kind IN (
                'completed', 'aborted_client',
                'aborted_proxy'
            ))
    ) IS TRUE),
    CONSTRAINT ck_account_access_ticket_entries_whole_seconds
        CHECK ((
        issued_at <> 'infinity'::timestamptz
            AND issued_at <> '-infinity'::timestamptz
            AND EXTRACT(EPOCH FROM issued_at)
                = FLOOR(EXTRACT(EPOCH FROM issued_at))
        AND expires_at <> 'infinity'::timestamptz
            AND expires_at <> '-infinity'::timestamptz
            AND EXTRACT(EPOCH FROM expires_at)
                = FLOOR(EXTRACT(EPOCH FROM expires_at))
        AND (state_at IS NULL
                OR (state_at <> 'infinity'::timestamptz
                AND state_at <> '-infinity'::timestamptz
                AND EXTRACT(EPOCH FROM state_at)
                    = FLOOR(EXTRACT(EPOCH FROM state_at))))
        AND (consume_observed_at IS NULL
                OR (consume_observed_at <> 'infinity'::timestamptz
                AND consume_observed_at <> '-infinity'::timestamptz
                AND EXTRACT(EPOCH FROM consume_observed_at)
                    = FLOOR(EXTRACT(EPOCH FROM consume_observed_at))))
        AND (consume_valid_until IS NULL
                OR (consume_valid_until <> 'infinity'::timestamptz
                AND consume_valid_until <> '-infinity'::timestamptz
                AND EXTRACT(EPOCH FROM consume_valid_until)
                    = FLOOR(EXTRACT(EPOCH FROM consume_valid_until))))
        AND (consumed_at IS NULL
                OR (consumed_at <> 'infinity'::timestamptz
                AND consumed_at <> '-infinity'::timestamptz
                AND EXTRACT(EPOCH FROM consumed_at)
                    = FLOOR(EXTRACT(EPOCH FROM consumed_at))))
        AND (destructive_observed_at IS NULL
                OR (destructive_observed_at <> 'infinity'::timestamptz
                AND destructive_observed_at <> '-infinity'::timestamptz
                AND EXTRACT(EPOCH FROM destructive_observed_at)
                    = FLOOR(EXTRACT(EPOCH FROM destructive_observed_at))))
        AND (destructive_valid_until IS NULL
                OR (destructive_valid_until <> 'infinity'::timestamptz
                AND destructive_valid_until <> '-infinity'::timestamptz
                AND EXTRACT(EPOCH FROM destructive_valid_until)
                    = FLOOR(EXTRACT(EPOCH FROM destructive_valid_until))))
    ) IS TRUE),
    CONSTRAINT ck_account_access_ticket_entries_binding_matrix
        CHECK ((
        object_ciphertext_size >= 1
        AND expires_at > issued_at
        AND expires_at
            <= issued_at + interval '90 seconds'
        AND (purpose_kind = 'interactive'
            OR operation_kind = 'read')
        AND ((operation_kind = 'delete'
                AND num_nonnulls(range_start, range_len) = 0)
            OR (operation_kind <> 'delete'
                AND num_nonnulls(range_start, range_len) = 2
                AND range_len BETWEEN 1 AND 67108864
                AND range_start + range_len
                    <= object_ciphertext_size))
    ) IS TRUE),
    CONSTRAINT ck_account_access_ticket_entries_consume_matrix
        CHECK ((
        (num_nonnulls(
                consume_sequence, consume_operation_id,
                consume_body_digest,
                consume_challenge_digest,
                consume_observed_at, consume_valid_until,
                consumed_at
            ) = 0
            AND num_nonnulls(
                destructive_kind,
                destructive_membership_role,
                destructive_device_context,
                destructive_observed_at,
                destructive_valid_until
            ) = 0)
        OR (num_nonnulls(
                consume_sequence, consume_operation_id,
                consume_body_digest,
                consume_challenge_digest,
                consume_observed_at, consume_valid_until,
                consumed_at
            ) = 7
            AND consume_sequence > sequence
            AND consumed_at >= issued_at
            AND consumed_at < expires_at
            AND consume_observed_at >= issued_at
            AND consume_observed_at <= consumed_at
            AND consumed_at < consume_valid_until
            AND consume_valid_until
                > consume_observed_at
            AND consume_valid_until
                <= consume_observed_at
                    + interval '90 seconds'
            AND ((operation_kind IN ('overwrite', 'delete')
                    AND num_nonnulls(
                        destructive_kind,
                        destructive_membership_role,
                        destructive_device_context,
                        destructive_observed_at,
                        destructive_valid_until
                    ) = 5
                    AND destructive_observed_at >= issued_at
                    AND destructive_observed_at
                        <= consumed_at
                    AND consumed_at
                        < destructive_valid_until
                    AND destructive_valid_until
                        > destructive_observed_at
                    AND destructive_valid_until
                        <= destructive_observed_at
                            + interval '90 seconds')
                OR (operation_kind IN ('read', 'write')
                    AND num_nonnulls(
                        destructive_kind,
                        destructive_membership_role,
                        destructive_device_context,
                        destructive_observed_at,
                        destructive_valid_until
                    ) = 0)))
    ) IS TRUE),
    CONSTRAINT ck_account_access_ticket_entries_state_matrix
        CHECK ((
        (state_kind = 'issued'
            AND abort_cause IS NULL
            AND state_at IS NULL
            AND consume_sequence IS NULL
            AND num_nonnulls(
                finish_sequence, finish_operation_id,
                finish_end_kind
            ) = 0)
        OR (state_kind = 'in_flight'
            AND abort_cause IS NULL
            AND state_at = consumed_at
            AND consume_sequence IS NOT NULL
            AND num_nonnulls(
                finish_sequence, finish_operation_id,
                finish_end_kind
            ) = 0)
        OR (state_kind = 'completed'
            AND abort_cause IS NULL
            AND consume_sequence IS NOT NULL
            AND state_at >= consumed_at
            AND state_at < expires_at
            AND num_nonnulls(
                finish_sequence, finish_operation_id,
                finish_end_kind
            ) = 3
            AND finish_sequence > consume_sequence
            AND finish_end_kind = 'completed')
        OR (state_kind = 'aborted'
            AND abort_cause IN ('client', 'proxy')
            AND consume_sequence IS NOT NULL
            AND state_at >= consumed_at
            AND state_at < expires_at
            AND num_nonnulls(
                finish_sequence, finish_operation_id,
                finish_end_kind
            ) = 3
            AND finish_sequence > consume_sequence
            AND finish_end_kind
                = 'aborted_' || abort_cause)
        OR (state_kind = 'aborted'
            AND abort_cause = 'deadline'
            AND consume_sequence IS NOT NULL
            AND state_at >= consumed_at
            AND state_at >= expires_at
            AND (num_nonnulls(
                    finish_sequence, finish_operation_id,
                    finish_end_kind
                ) = 0
                OR (num_nonnulls(
                        finish_sequence,
                        finish_operation_id,
                        finish_end_kind
                    ) = 3
                    AND finish_sequence
                        > consume_sequence)))
        OR (state_kind = 'aborted'
            AND abort_cause = 'revoked_immediate'
            AND consume_sequence IS NOT NULL
            AND state_at >= consumed_at
            AND num_nonnulls(
                finish_sequence, finish_operation_id,
                finish_end_kind
            ) = 0)
        OR (state_kind = 'expired'
            AND abort_cause IS NULL
            AND consume_sequence IS NULL
            AND state_at >= expires_at
            AND num_nonnulls(
                finish_sequence, finish_operation_id,
                finish_end_kind
            ) = 0)
        OR (state_kind = 'revoked'
            AND abort_cause IS NULL
            AND consume_sequence IS NULL
            AND state_at >= issued_at
            AND num_nonnulls(
                finish_sequence, finish_operation_id,
                finish_end_kind
            ) = 0)
    ) IS TRUE)
);

-- One retained entry per ticket and per issue operation of an
-- account; one consume and one finish operation each; one
-- consumed challenge per device while the entry is retained.
CREATE UNIQUE INDEX uq_account_access_ticket_entries_ticket
    ON app.account_access_ticket_entries
        (account_id, ticket_id);
CREATE UNIQUE INDEX
    uq_account_access_ticket_entries_issue_operation
    ON app.account_access_ticket_entries
        (account_id, issue_operation_id);
CREATE UNIQUE INDEX
    uq_account_access_ticket_entries_consume_operation
    ON app.account_access_ticket_entries
        (account_id, consume_operation_id)
    WHERE consume_operation_id IS NOT NULL;
CREATE UNIQUE INDEX
    uq_account_access_ticket_entries_finish_operation
    ON app.account_access_ticket_entries
        (account_id, finish_operation_id)
    WHERE finish_operation_id IS NOT NULL;
CREATE UNIQUE INDEX
    uq_account_access_ticket_entries_device_challenge
    ON app.account_access_ticket_entries
        (account_id, device_id, consume_challenge_digest)
    WHERE consume_challenge_digest IS NOT NULL;

-- Outstanding ceiling reads and issue rate window reads.
CREATE INDEX ix_account_access_ticket_entries_outstanding
    ON app.account_access_ticket_entries
        (account_id, device_id, space_id, expires_at)
    WHERE state_kind IN ('issued', 'in_flight');
CREATE INDEX ix_account_access_ticket_entries_issued_at
    ON app.account_access_ticket_entries
        (account_id, issued_at);

-- ---------------------------------------------------------------------
-- account_access_ticket_revocation_marks: one insert-only row
-- per revocation or account unlock mark, thirteen columns. The
-- primary key is the account and sequence pair and the mark
-- operation is unique per account. The scope matrix is two-way
-- over the five scopes: member and space locked carry the
-- space, space locked also its closed cause, device carries
-- the device, and account and account unlock carry neither.
-- The fence is the fence after the source transition; for an
-- account scope it is fingerprint only and the reopening axis
-- is the account unlock sequence, never a space counter.
-- ---------------------------------------------------------------------
CREATE TABLE app.account_access_ticket_revocation_marks (
    account_id uuid NOT NULL,
    sequence bigint NOT NULL,
    operation_id uuid NOT NULL,
    scope_kind text NOT NULL,
    scope_space_id uuid,
    scope_device_id uuid,
    scope_lock_cause text,
    fence_epoch bigint NOT NULL,
    fence_policy_version bigint NOT NULL,
    fence_membership_version bigint NOT NULL,
    fence_manifest_version bigint NOT NULL,
    fence_state_version bigint NOT NULL,
    recorded_at timestamptz NOT NULL,
    CONSTRAINT pk_account_access_ticket_revocation_marks
        PRIMARY KEY (account_id, sequence),
    CONSTRAINT fk_account_access_ticket_revocation_marks_head
        FOREIGN KEY (account_id)
        REFERENCES app.account_access_tickets (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_account_access_ticket_revocation_marks_space
        FOREIGN KEY (scope_space_id)
        REFERENCES app.spaces (space_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT
        fk_account_access_ticket_revocation_marks_device
        FOREIGN KEY (account_id, scope_device_id)
        REFERENCES app.account_devices (account_id, device_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT
        ck_account_access_ticket_revocation_marks_ids_not_nil
        CHECK ((
        account_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND operation_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND scope_space_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND scope_device_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
    ) IS TRUE),
    CONSTRAINT ck_account_access_ticket_revocation_marks_bounds
        CHECK ((
        sequence BETWEEN 1 AND 1000000000
        AND fence_epoch BETWEEN 1 AND 4294967295
        AND fence_policy_version BETWEEN 1 AND 1000000000
        AND fence_membership_version
            BETWEEN 1 AND 1000000000
        AND fence_manifest_version
            BETWEEN 1 AND 1000000000
        AND fence_state_version BETWEEN 1 AND 1000000000
    ) IS TRUE),
    CONSTRAINT
        ck_account_access_ticket_revocation_marks_closed_sets
        CHECK ((
        scope_kind IN (
            'member', 'device', 'account', 'account_unlock',
            'space_locked'
        )
        AND (scope_lock_cause IS NULL
            OR scope_lock_cause IN (
                'suspected_exposure', 'account_lock',
                'security_lock'
            ))
    ) IS TRUE),
    CONSTRAINT
        ck_account_access_ticket_revocation_marks_whole_seconds
        CHECK ((
        recorded_at <> 'infinity'::timestamptz
        AND recorded_at <> '-infinity'::timestamptz
        AND EXTRACT(EPOCH FROM recorded_at)
            = FLOOR(EXTRACT(EPOCH FROM recorded_at))
    ) IS TRUE),
    CONSTRAINT
        ck_account_access_ticket_revocation_marks_scope_matrix
        CHECK ((
        (scope_kind = 'member'
            AND scope_space_id IS NOT NULL
            AND scope_device_id IS NULL
            AND scope_lock_cause IS NULL)
        OR (scope_kind = 'device'
            AND scope_space_id IS NULL
            AND scope_device_id IS NOT NULL
            AND scope_lock_cause IS NULL)
        OR (scope_kind IN ('account', 'account_unlock')
            AND num_nonnulls(
                scope_space_id, scope_device_id,
                scope_lock_cause
            ) = 0)
        OR (scope_kind = 'space_locked'
            AND scope_space_id IS NOT NULL
            AND scope_device_id IS NULL
            AND scope_lock_cause IS NOT NULL)
    ) IS TRUE)
);

CREATE UNIQUE INDEX
    uq_account_access_ticket_revocation_marks_operation
    ON app.account_access_ticket_revocation_marks
        (account_id, operation_id);

-- ---------------------------------------------------------------------
-- account_access_ticket_mark_served: one insert-only row per
-- served axis of a mark, four columns. The ticket axis has no
-- foreign key, because the entry may later be purged while the
-- mark and its served rows are retained forever. Served bytes
-- are a whole u64 count at or under the range ceiling; the
-- exact bound against the ticket range is the guards and
-- validator while the entry is retained.
-- ---------------------------------------------------------------------
CREATE TABLE app.account_access_ticket_mark_served (
    account_id uuid NOT NULL,
    mark_sequence bigint NOT NULL,
    ticket_id uuid NOT NULL,
    served_bytes numeric NOT NULL,
    CONSTRAINT pk_account_access_ticket_mark_served
        PRIMARY KEY (account_id, mark_sequence, ticket_id),
    CONSTRAINT fk_account_access_ticket_mark_served_mark
        FOREIGN KEY (account_id, mark_sequence)
        REFERENCES
            app.account_access_ticket_revocation_marks
                (account_id, sequence)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT ck_account_access_ticket_mark_served_ids_not_nil
        CHECK ((
        account_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND ticket_id <> '00000000-0000-0000-0000-000000000000'::uuid
    ) IS TRUE),
    CONSTRAINT ck_account_access_ticket_mark_served_bounds
        CHECK ((
        mark_sequence BETWEEN 1 AND 1000000000
        AND served_bytes = trunc(served_bytes)
        AND served_bytes < 'Infinity'::numeric
        AND served_bytes BETWEEN 0 AND 67108864
    ) IS TRUE)
);

-- ---------------------------------------------------------------------
-- account_access_ticket_mark_charges: one insert-only row per
-- post-revocation charge of a grace mark, eight columns,
-- carrying the charge key axes of the charged ticket. The
-- ticket axis has no foreign key for the same purge reason as
-- the served rows; the device foreign key is composite with
-- the account and the space foreign key is plain. Charge bytes
-- are a whole u64 count at or under the range ceiling and a
-- zero charge is a real row. Charges are never refunded and
-- never purged.
-- ---------------------------------------------------------------------
CREATE TABLE app.account_access_ticket_mark_charges (
    account_id uuid NOT NULL,
    mark_sequence bigint NOT NULL,
    ticket_id uuid NOT NULL,
    device_id uuid NOT NULL,
    space_id uuid NOT NULL,
    membership_version bigint NOT NULL,
    epoch bigint NOT NULL,
    charge_bytes numeric NOT NULL,
    CONSTRAINT pk_account_access_ticket_mark_charges
        PRIMARY KEY (account_id, mark_sequence, ticket_id),
    CONSTRAINT fk_account_access_ticket_mark_charges_mark
        FOREIGN KEY (account_id, mark_sequence)
        REFERENCES
            app.account_access_ticket_revocation_marks
                (account_id, sequence)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_account_access_ticket_mark_charges_device
        FOREIGN KEY (account_id, device_id)
        REFERENCES app.account_devices (account_id, device_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_account_access_ticket_mark_charges_space
        FOREIGN KEY (space_id)
        REFERENCES app.spaces (space_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT ck_account_access_ticket_mark_charges_ids_not_nil
        CHECK ((
        account_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND ticket_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND device_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND space_id <> '00000000-0000-0000-0000-000000000000'::uuid
    ) IS TRUE),
    CONSTRAINT ck_account_access_ticket_mark_charges_bounds
        CHECK ((
        mark_sequence BETWEEN 1 AND 1000000000
        AND membership_version BETWEEN 1 AND 1000000000
        AND epoch BETWEEN 1 AND 4294967295
        AND charge_bytes = trunc(charge_bytes)
        AND charge_bytes < 'Infinity'::numeric
        AND charge_bytes BETWEEN 0 AND 67108864
    ) IS TRUE)
);

-- ---------------------------------------------------------------------
-- account_access_ticket_refs: permanent reference rows, three
-- columns, exactly one of the ticket and operation axes set on
-- each row. A ticket row is written at issue and an operation
-- row at every sequence mutation, so neither a ticket
-- identifier nor an operation identifier of the account can
-- ever be reused after the retained entry is purged. The rows
-- are insert-only and never purged; observe and purge carry no
-- operation and write no reference row.
-- ---------------------------------------------------------------------
CREATE TABLE app.account_access_ticket_refs (
    account_id uuid NOT NULL,
    ticket_id uuid,
    operation_id uuid,
    CONSTRAINT fk_account_access_ticket_refs_head
        FOREIGN KEY (account_id)
        REFERENCES app.account_access_tickets (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT ck_account_access_ticket_refs_ids_not_nil
        CHECK ((
        account_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND ticket_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
        AND operation_id IS DISTINCT FROM
            '00000000-0000-0000-0000-000000000000'::uuid
    ) IS TRUE),
    CONSTRAINT ck_account_access_ticket_refs_axis_matrix
        CHECK ((
        num_nonnulls(ticket_id, operation_id) = 1
    ) IS TRUE)
);

CREATE UNIQUE INDEX uq_account_access_ticket_refs_ticket
    ON app.account_access_ticket_refs (account_id, ticket_id)
    WHERE ticket_id IS NOT NULL;
CREATE UNIQUE INDEX uq_account_access_ticket_refs_operation
    ON app.account_access_ticket_refs
        (account_id, operation_id)
    WHERE operation_id IS NOT NULL;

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
-- the genesis insert, at every head update and at every child
-- write (against the head event instant), each no more than 60
-- seconds ahead of, or 300 seconds behind, the database clock,
-- so a caller cannot future-date or backdate a genesis or a
-- transition; the database clock is the time truth. A
-- transaction that waits longer than that window must fail and
-- retry with a fresh instant; the no-write exact-retry and
-- no-change outcomes never write, so they are unaffected.
-- Write protocol inside one bundle transaction: the ledger
-- heads of the prior layers that the bundle touches are locked
-- and written in layer order before the layer 5 source
-- aggregates; within layer 5 the access ticket rows are last,
-- after the closure, email change, cloud connection, vault
-- backup, space, lifecycle, space cloud storage, membership,
-- configuration, invite, upload and item deletion rows in the
-- order the header names, and audit entries, outbox entries
-- and operation-ledger entries are written only after that. A
-- fanout over several accounts locks the ticket heads in
-- ascending account identifier order. The spaces, lease and
-- device rows an issue or a member or space locked mark reads
-- are share locked by the caller before the ticket head. The
-- child guards read the head row under a share lock, so the
-- head write of the bundle must precede every child write it
-- carries, and the head guard share-locks every entry row in
-- ascending sequence order, then every mark row in ascending
-- sequence order, then the served, charge and reference rows,
-- after the head row lock the update itself holds, before it
-- reads the previous mutation trace and the target pre-state,
-- so a child write that follows upgrades a share lock this
-- transaction already holds. Bundle write order per kind:
-- issue writes the head, the entry row and the two reference
-- rows; consume writes the head, the entry update, any charge
-- rows in ascending mark sequence order and the reference row;
-- finish writes the head, the entry update and the reference
-- row; a mark writes the head, the mark row, its served rows,
-- its charge rows, its entry updates in ascending sequence
-- order and the reference row; observe writes the head then
-- its entry updates in ascending sequence order; purge writes
-- the head then its entry deletes in ascending sequence order.
-- Several mutations in one transaction repeat the CAS step in
-- effect order, each with its child writes directly after its
-- head write, so the next head step reads the child state the
-- previous step wrote. No upsert anywhere, and a unique
-- conflict is a distinct PostgreSQL error, not the generic
-- guard error: the caller rolls back, maps it to a generic
-- outward code with constraint detail redacted, and
-- reclassifies in a fresh transaction. The child guards cannot
-- distinguish the bundle itself from a separate child
-- transaction inside the clock window after the head commits
-- that still matches the recorded last mutation shape: the
-- validator keeps the resulting set internally consistent
-- only, and the caller must never present child writes outside
-- the original bundle (explicit residual, as with slices 0015
-- and 0016).
-- ---------------------------------------------------------------------
CREATE FUNCTION app.guard_account_access_tickets()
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
        ORDER BY sequence
        FOR SHARE;
        PERFORM 1
        FROM app.account_access_ticket_mark_served
        WHERE account_id = OLD.account_id
        ORDER BY mark_sequence, ticket_id
        FOR SHARE;
        PERFORM 1
        FROM app.account_access_ticket_mark_charges
        WHERE account_id = OLD.account_id
        ORDER BY mark_sequence, ticket_id
        FOR SHARE;
        PERFORM 1
        FROM app.account_access_ticket_refs
        WHERE account_id = OLD.account_id
        ORDER BY ticket_id, operation_id
        FOR SHARE;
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

CREATE TRIGGER trg_account_access_tickets_guard
    BEFORE INSERT OR UPDATE OR DELETE
    ON app.account_access_tickets
    FOR EACH ROW
    EXECUTE FUNCTION app.guard_account_access_tickets();

-- Entry rows insert issued only at the head issue mutation,
-- update only in the exact transition the head last mutation
-- names, and delete only at the head purge mutation, each
-- inside the clock window against the head event instant. The
-- binding axes never move. At issue the spaces fence, the
-- lease binding and the device status are read under share
-- locks after the head share lock; the caller share locked
-- those rows before the head under the bundle protocol, so
-- the reads here upgrade locks already held. The fence state
-- axis has no owning table in this schema and is not compared
-- against the spaces row: it is stored exact from the caller
-- snapshot and only the reopening rules below read it.
CREATE FUNCTION app.guard_account_access_ticket_entries()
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
            AND sequence = head_sequence
        FOR SHARE;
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

CREATE TRIGGER trg_account_access_ticket_entries_guard
    BEFORE INSERT OR UPDATE OR DELETE
    ON app.account_access_ticket_entries
    FOR EACH ROW
    EXECUTE FUNCTION app.guard_account_access_ticket_entries();

-- Mark rows insert only at the head mark mutation inside the
-- clock window and are immutable after. A member or space
-- locked mark reads the spaces fence under a share lock after
-- the head share lock and demands the epoch, policy,
-- membership and manifest axes exact; the fence state axis has
-- no owning table and is stored exact from the caller snapshot
-- after the source transition. A device, account or account
-- unlock mark compares no space counter.
CREATE FUNCTION
    app.guard_account_access_ticket_revocation_marks()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    head_kind text;
    head_operation_id uuid;
    head_sequence bigint;
    head_event_at timestamptz;
    space_epoch bigint;
    space_policy_version bigint;
    space_membership_version bigint;
    space_manifest_version bigint;
BEGIN
    IF TG_OP <> 'INSERT' THEN
        PERFORM app.guard_fail();
    END IF;
    SELECT last_mutation_kind, last_mutation_operation_id,
            last_mutation_sequence, last_event_at
        INTO head_kind, head_operation_id, head_sequence,
            head_event_at
    FROM app.account_access_tickets
    WHERE account_id = NEW.account_id
    FOR SHARE;
    IF NEW.scope_kind IN ('member', 'space_locked') THEN
        SELECT epoch, policy_version, membership_version,
                manifest_version
            INTO space_epoch, space_policy_version,
                space_membership_version,
                space_manifest_version
        FROM app.spaces
        WHERE space_id = NEW.scope_space_id
        FOR SHARE;
    END IF;
    IF head_kind IS DISTINCT FROM 'mark_revocation'
        OR head_operation_id IS DISTINCT FROM NEW.operation_id
        OR head_sequence IS DISTINCT FROM NEW.sequence
        OR head_event_at IS DISTINCT FROM NEW.recorded_at
        OR head_event_at IS NULL
        OR head_event_at
            > clock_timestamp() + interval '60 seconds'
        OR head_event_at
            < clock_timestamp() - interval '300 seconds'
        OR (NEW.scope_kind IN ('member', 'space_locked')
            AND (space_epoch IS DISTINCT FROM NEW.fence_epoch
                OR space_policy_version
                    IS DISTINCT FROM NEW.fence_policy_version
                OR space_membership_version
                    IS DISTINCT FROM
                        NEW.fence_membership_version
                OR space_manifest_version
                    IS DISTINCT FROM
                        NEW.fence_manifest_version))
    THEN
        PERFORM app.guard_fail();
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER
    trg_account_access_ticket_revocation_marks_guard
    BEFORE INSERT OR UPDATE OR DELETE
    ON app.account_access_ticket_revocation_marks
    FOR EACH ROW
    EXECUTE FUNCTION
        app.guard_account_access_ticket_revocation_marks();

-- Served rows insert only in the mark bundle, before the entry
-- updates of that bundle, against an entry still in flight at
-- the mark, matching the mark scope, with served bytes at or
-- under the ticket range. An account unlock mark matches no
-- entry, so it carries no served row. Served rows are
-- immutable and never purged.
CREATE FUNCTION app.guard_account_access_ticket_mark_served()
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
        AND sequence = NEW.mark_sequence
    FOR SHARE;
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

CREATE TRIGGER trg_account_access_ticket_mark_served_guard
    BEFORE INSERT OR UPDATE OR DELETE
    ON app.account_access_ticket_mark_served
    FOR EACH ROW
    EXECUTE FUNCTION
        app.guard_account_access_ticket_mark_served();

-- Charge rows insert only on one of two paths and are
-- immutable and never purged: in the mark bundle for a ticket
-- consumed before a grace mark and still in flight there, at
-- the range minus the served bytes; or in the consume bundle
-- of a read ticket consumed after a grace mark, at the whole
-- range. The charge key axes are exact against the binding and
-- both post-revocation ceilings of the mark hold with the new
-- row included. A zero charge is recorded like any other.
CREATE FUNCTION app.guard_account_access_ticket_mark_charges()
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
        AND sequence = NEW.mark_sequence
    FOR SHARE;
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
        AND ticket_id = NEW.ticket_id
    FOR SHARE;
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

CREATE TRIGGER trg_account_access_ticket_mark_charges_guard
    BEFORE INSERT OR UPDATE OR DELETE
    ON app.account_access_ticket_mark_charges
    FOR EACH ROW
    EXECUTE FUNCTION
        app.guard_account_access_ticket_mark_charges();

-- Reference rows insert only in the bundle they name: a ticket
-- row at issue for the head ticket, an operation row at a
-- sequence mutation for the head operation. They are immutable
-- and never purged, so a ticket or operation identifier can
-- never be reused after the retained entry leaves.
CREATE FUNCTION app.guard_account_access_ticket_refs()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
DECLARE
    head_kind text;
    head_operation_id uuid;
    head_ticket_id uuid;
    head_event_at timestamptz;
BEGIN
    IF TG_OP <> 'INSERT' THEN
        PERFORM app.guard_fail();
    END IF;
    SELECT last_mutation_kind, last_mutation_operation_id,
            last_mutation_ticket_id, last_event_at
        INTO head_kind, head_operation_id, head_ticket_id,
            head_event_at
    FROM app.account_access_tickets
    WHERE account_id = NEW.account_id
    FOR SHARE;
    IF head_event_at IS NULL
        OR head_event_at
            > clock_timestamp() + interval '60 seconds'
        OR head_event_at
            < clock_timestamp() - interval '300 seconds'
        OR NOT ((NEW.ticket_id IS NOT NULL
                AND head_kind = 'issue'
                AND NEW.ticket_id
                    IS NOT DISTINCT FROM head_ticket_id)
            OR (NEW.operation_id IS NOT NULL
                AND head_kind IN (
                    'issue', 'consume', 'finish',
                    'mark_revocation'
                )
                AND NEW.operation_id
                    IS NOT DISTINCT FROM head_operation_id))
    THEN
        PERFORM app.guard_fail();
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_account_access_ticket_refs_guard
    BEFORE INSERT OR UPDATE OR DELETE
    ON app.account_access_ticket_refs
    FOR EACH ROW
    EXECUTE FUNCTION app.guard_account_access_ticket_refs();

-- The deferred commit validator runs at commit, after the
-- whole bundle, so the child rows may be written in bundle
-- order around the head row. Per queued snapshot of any of the
-- six tables it re-requires the committed set exact against
-- the domain rehydrate mirror over the retained set: the
-- generation floor of genesis plus every retained issue,
-- consume, finish and mark; sequence uniqueness across entry,
-- consume, finish and mark axes, each below the next sequence,
-- with sequenced event instants non-decreasing by sequence;
-- entry issued and expiry instants exact against the policy
-- ttl inside the head lifetime, range at or under the policy
-- ceiling, consume and destructive windows exact against the
-- ttl, and every state instant at or before the last event;
-- the historical outstanding ceilings at both scopes and the
-- sixty second issue rate ceiling at every retained issue,
-- outstanding judged by sequence at the issue point; no
-- retained issue a prior mark still blocks under the closed
-- reopening rules; an immediate cut mark exact against every
-- matching retained entry issued before it; a revoked entry
-- and a revoked-immediate abort justified by a matching mark
-- at the state instant carrying no charge for the ticket;
-- served rows exact against their mark and retained entry,
-- with no served row on an account unlock mark and a served
-- row of a purged ticket bounded by the policy range ceiling;
-- charge rows only on a grace mark, exact against the binding
-- key of a retained entry, bounded per row, per key and per
-- mark by the policy ceilings; grace charge exactness per
-- entry and mark, including the prefix ceiling justification
-- of an abort with no charge; the permanent reference rows
-- covering every retained ticket and operation; and the final
-- bundle exact per last mutation kind, genesis demanding no
-- child or reference row at all. It reads only the six tables
-- of this slice and demands no operation ledger entry. Two
-- reconstruction limits of the domain are kept exactly: a
-- charge whose ticket was purged has no provable order, so it
-- still counts into the prefix upper bound of a grace abort
-- justification and an impossible abort can pass when that
-- bound crosses a ceiling the true prefix did not; and a
-- deadline abort observed in the same second as a grace mark
-- carries no sequence, so the exact charge and no charge are
-- both accepted there. The caller must never force these
-- constraint triggers immediate and then mutate the child rows
-- in the same transaction: each snapshot is judged when the
-- trigger runs, and a later mutation in that transaction is
-- re-judged only at the next head or child write. This
-- validator alone is not the whole of domain rehydrate: the
-- transition history is ensured by the guards at write time
-- and is not rescanned here, so validator plus guards plus the
-- CHECK matrices together mirror the committed state.
CREATE FUNCTION app.validate_account_access_tickets()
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

CREATE CONSTRAINT TRIGGER trg_account_access_tickets_valid
    AFTER INSERT OR UPDATE
    ON app.account_access_tickets
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION app.validate_account_access_tickets();

CREATE CONSTRAINT TRIGGER
    trg_account_access_ticket_entries_valid
    AFTER INSERT OR UPDATE OR DELETE
    ON app.account_access_ticket_entries
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION app.validate_account_access_tickets();

CREATE CONSTRAINT TRIGGER
    trg_account_access_ticket_revocation_marks_valid
    AFTER INSERT
    ON app.account_access_ticket_revocation_marks
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION app.validate_account_access_tickets();

CREATE CONSTRAINT TRIGGER
    trg_account_access_ticket_mark_served_valid
    AFTER INSERT
    ON app.account_access_ticket_mark_served
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION app.validate_account_access_tickets();

CREATE CONSTRAINT TRIGGER
    trg_account_access_ticket_mark_charges_valid
    AFTER INSERT
    ON app.account_access_ticket_mark_charges
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION app.validate_account_access_tickets();

CREATE CONSTRAINT TRIGGER trg_account_access_ticket_refs_valid
    AFTER INSERT
    ON app.account_access_ticket_refs
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION app.validate_account_access_tickets();

COMMIT;
