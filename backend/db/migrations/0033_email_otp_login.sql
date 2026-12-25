-- DuetVault email OTP login schema, slice 0033.
-- DRAFT / NHAP: applied only to disposable PostgreSQL 17 clusters
-- holding fake data. Not evidence for any gate, not a crypto
-- decision, no acceptance criterion raised.
-- Target dialect: PostgreSQL 17, plain SQL only, applied by
-- backend/db/migration_executor.py after 0001..0032 in one
-- transaction with its own state row. Reasons, lock order and the
-- statements the app is expected to run are in
-- docs/design-notes/postgres-schema-email-otp-login.md.
--
-- Lean style: integrity lives in types, NOT NULL, CHECK, FOREIGN
-- KEY, UNIQUE and column-level grants. One trigger function covers
-- what none of those can express.
--
-- Every *_tag is a 32-byte keyed digest made by the app, whose keys
-- never enter the database. No address, code, bearer value,
-- installation identifier or IP is stored anywhere in this file.

BEGIN;

-- Fail closed: the executor's own session, the exact chain position,
-- the prerequisites this file builds on, and no default privilege
-- that would hand the new tables to another role. A planted object
-- with one of the names below fails its plain CREATE.
DO $$
DECLARE
    owner_oid oid := (SELECT oid FROM pg_roles
        WHERE rolname = 'duetvault_owner');
    app_schema_oid oid := (SELECT oid FROM pg_namespace
        WHERE nspname = 'app');
BEGIN
    IF (
        session_user = 'duetvault_migrator'
        AND current_user = 'duetvault_owner'
        AND current_setting('session_replication_role') = 'origin'
        AND current_setting('search_path') = pg_catalog.quote_ident('')
        AND (SELECT count(*) = 33 AND min(version) = 1
                AND max(version) = 33
                AND max(name) = '0033_email_otp_login.sql'
            FROM migration.applied_migrations)
        AND (SELECT nspowner = owner_oid FROM pg_namespace
            WHERE oid = app_schema_oid)
        AND (SELECT count(*) = 3 FROM pg_class
            WHERE relnamespace = app_schema_oid
                AND relkind = 'r' AND relowner = owner_oid
                AND relname IN ('accounts', 'account_email_changes',
                    'account_otp_defence_refs'))
        AND (SELECT count(*) = 1 FROM pg_proc
            WHERE pronamespace = app_schema_oid
                AND proname = 'guard_fail' AND pronargs = 0
                AND proowner = owner_oid
                AND md5(prosrc) = 'f0902d7f564eaaa87589650d26f73d6c')
        AND (SELECT count(*) = 0
            FROM pg_default_acl AS d
            CROSS JOIN LATERAL aclexplode(d.defaclacl) AS a
            WHERE d.defaclrole = owner_oid
                AND d.defaclnamespace IN (0, app_schema_oid)
                AND a.grantee <> owner_oid)
    ) IS NOT TRUE THEN
        RAISE EXCEPTION 'duetvault email otp login preflight failed';
    END IF;
END
$$;

-- One row per email identity. There is no account_id on purpose:
-- account_email_changes.current_identity_id (0012, unique) is the one
-- place that says which identity an account signs in with, so an old
-- email stops working the moment that row changes.
-- The key version is pinned to 1: two versions of the key give the
-- same email two different tags, which no constraint could match up,
-- and one email could then open two identities. The migration that
-- introduces a second key must first decide how to prevent that.
CREATE TABLE app.email_identities (
    identity_id uuid NOT NULL,
    lookup_tag bytea NOT NULL,
    tag_key_version integer NOT NULL,
    created_at timestamptz NOT NULL,
    CONSTRAINT pk_email_identities PRIMARY KEY (identity_id),
    CONSTRAINT uq_email_identities_lookup
        UNIQUE (tag_key_version, lookup_tag),
    CONSTRAINT ck_email_identities_id_not_nil CHECK (
        identity_id <> '00000000-0000-0000-0000-000000000000'::uuid
    ),
    CONSTRAINT ck_email_identities_lookup_length CHECK (
        octet_length(lookup_tag) = 32
    ),
    CONSTRAINT ck_email_identities_key_version CHECK (
        tag_key_version = 1
    ),
    CONSTRAINT ck_email_identities_whole_seconds CHECK (
        EXTRACT(EPOCH FROM created_at)
            = FLOOR(EXTRACT(EPOCH FROM created_at))
    )
);

-- One immutable row per answered code request, real or decoy. The
-- three nullable columns are all null for an unknown email, whose
-- code_tag is random. Whether the challenge is still open, how often
-- it failed and whether it was used is read from account_otp_defences
-- (0022) alone; a second "consumed" flag here could disagree with it.
CREATE TABLE app.otp_login_requests (
    request_tag bytea NOT NULL,
    account_id uuid,
    challenge_id uuid,
    email_identity_id uuid,
    code_tag bytea NOT NULL,
    tag_key_version integer NOT NULL,
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    CONSTRAINT pk_otp_login_requests PRIMARY KEY (request_tag),
    CONSTRAINT uq_otp_login_requests_challenge UNIQUE (challenge_id),
    CONSTRAINT fk_otp_login_requests_challenge
        FOREIGN KEY (account_id, challenge_id)
        REFERENCES app.account_otp_defence_refs (account_id, identifier)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_otp_login_requests_identity
        FOREIGN KEY (email_identity_id)
        REFERENCES app.email_identities (identity_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT ck_otp_login_requests_all_or_none CHECK (
        num_nonnulls(account_id, challenge_id, email_identity_id)
            IN (0, 3)
    ),
    CONSTRAINT ck_otp_login_requests_tag_lengths CHECK (
        octet_length(request_tag) = 32 AND octet_length(code_tag) = 32
    ),
    CONSTRAINT ck_otp_login_requests_key_version CHECK (
        tag_key_version >= 1
    ),
    CONSTRAINT ck_otp_login_requests_lifetime CHECK (
        EXTRACT(EPOCH FROM created_at)
            = FLOOR(EXTRACT(EPOCH FROM created_at))
        AND EXTRACT(EPOCH FROM expires_at)
            - EXTRACT(EPOCH FROM created_at) = 600
    )
);

CREATE INDEX ix_otp_login_requests_expires_at
    ON app.otp_login_requests (expires_at);

-- One row per login. The five slots are the limit of five active
-- sessions: an unrevoked row holds its slot, and the partial unique
-- index below lets one row hold it, under any concurrency or
-- isolation level. The limit does not say what a sixth login does:
-- finding no free slot (refuse) and revoking the oldest session with
-- reason session_limit before inserting (replace) both work.
-- device_id is a fresh server-made value, not a trusted device, so it
-- has no foreign key to account_devices.
CREATE TABLE app.account_auth_sessions (
    session_id uuid NOT NULL,
    account_id uuid NOT NULL,
    slot smallint NOT NULL,
    device_id uuid NOT NULL,
    email_identity_id uuid NOT NULL,
    level text NOT NULL,
    token_tag bytea NOT NULL,
    tag_key_version integer NOT NULL,
    issued_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    revoke_reason text,
    CONSTRAINT pk_account_auth_sessions PRIMARY KEY (session_id),
    CONSTRAINT uq_account_auth_sessions_device UNIQUE (device_id),
    CONSTRAINT uq_account_auth_sessions_token UNIQUE (token_tag),
    CONSTRAINT fk_account_auth_sessions_account
        FOREIGN KEY (account_id)
        REFERENCES app.accounts (account_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT fk_account_auth_sessions_identity
        FOREIGN KEY (email_identity_id)
        REFERENCES app.email_identities (identity_id)
        ON DELETE RESTRICT ON UPDATE NO ACTION,
    CONSTRAINT ck_account_auth_sessions_ids_not_nil CHECK (
        session_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND device_id <> '00000000-0000-0000-0000-000000000000'::uuid
    ),
    CONSTRAINT ck_account_auth_sessions_slot CHECK (
        slot BETWEEN 1 AND 5
    ),
    CONSTRAINT ck_account_auth_sessions_level CHECK (
        level = 'otp_only'
    ),
    CONSTRAINT ck_account_auth_sessions_tag_length CHECK (
        octet_length(token_tag) = 32
    ),
    CONSTRAINT ck_account_auth_sessions_key_version CHECK (
        tag_key_version >= 1
    ),
    CONSTRAINT ck_account_auth_sessions_lifetime CHECK (
        EXTRACT(EPOCH FROM issued_at)
            = FLOOR(EXTRACT(EPOCH FROM issued_at))
        AND EXTRACT(EPOCH FROM expires_at)
            - EXTRACT(EPOCH FROM issued_at) = 604800
    ),
    CONSTRAINT ck_account_auth_sessions_revoke_reason CHECK (
        revoke_reason IN ('signed_out', 'session_limit', 'expired',
            'device_revoked', 'account_locked', 'account_closed',
            'email_changed')
    ),
    CONSTRAINT ck_account_auth_sessions_revocation CHECK (
        num_nonnulls(revoked_at, revoke_reason) IN (0, 2)
        AND (revoked_at IS NULL
            OR (EXTRACT(EPOCH FROM revoked_at)
                    = FLOOR(EXTRACT(EPOCH FROM revoked_at))
                AND revoked_at >= issued_at
                AND (revoke_reason <> 'expired'
                    OR revoked_at >= expires_at)))
    )
);

CREATE UNIQUE INDEX uq_account_auth_sessions_live_slot
    ON app.account_auth_sessions (account_id, slot)
    WHERE revoked_at IS NULL;

CREATE INDEX ix_account_auth_sessions_expires_at
    ON app.account_auth_sessions (expires_at);

-- One row per limited key: the admitted hits of the last hour. The
-- account axis of a code request is not here, account_otp_defences
-- already keeps it. last_hit_at repeats the final hit so that dead
-- rows can be found through an index.
CREATE TABLE app.auth_rate_limits (
    axis text NOT NULL,
    key_tag bytea NOT NULL,
    hits timestamptz[] NOT NULL,
    last_hit_at timestamptz NOT NULL,
    CONSTRAINT pk_auth_rate_limits PRIMARY KEY (axis, key_tag),
    CONSTRAINT ck_auth_rate_limits_tag_length CHECK (
        octet_length(key_tag) = 32
    ),
    CONSTRAINT ck_auth_rate_limits_axis_cap CHECK (
        CASE axis
            WHEN 'otp_request_email' THEN cardinality(hits) <= 5
            WHEN 'otp_request_device' THEN cardinality(hits) <= 5
            WHEN 'otp_request_ip' THEN cardinality(hits) <= 20
            WHEN 'otp_verify_device' THEN cardinality(hits) <= 20
            WHEN 'otp_verify_ip' THEN cardinality(hits) <= 60
            ELSE false
        END
    ),
    CONSTRAINT ck_auth_rate_limits_hits CHECK (
        (array_ndims(hits) = 1
            AND array_position(hits, NULL) IS NULL
            AND hits[cardinality(hits)] = last_hit_at) IS TRUE
    )
);

CREATE INDEX ix_auth_rate_limits_last_hit_at
    ON app.auth_rate_limits (last_hit_at);

-- What no constraint can say about a session:
-- insert: issued now by the database clock, so seven days really end
--   seven days from now, and only for the identity the account signs
--   in with at this moment. The share lock makes a login and an email
--   change wait for each other, so no session of the old email slips
--   in behind the change that revokes them.
-- update: a revoked session stays exactly as it was revoked.
-- delete: only after expiry, so neither a live session nor a recent
--   revocation can disappear.
-- The remaining columns are immutable because nobody is granted
-- UPDATE on them.
CREATE FUNCTION app.guard_account_auth_sessions() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = ''
AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.issued_at > clock_timestamp()
            OR NEW.issued_at < clock_timestamp() - interval '300 seconds'
        THEN
            PERFORM app.guard_fail();
        END IF;
        PERFORM 1 FROM app.account_email_changes
            WHERE account_id = NEW.account_id
                AND current_identity_id = NEW.email_identity_id
            FOR SHARE;
        IF NOT FOUND THEN
            PERFORM app.guard_fail();
        END IF;
    ELSIF TG_OP = 'UPDATE' THEN
        IF OLD.revoked_at IS NOT NULL THEN
            PERFORM app.guard_fail();
        END IF;
    ELSE
        IF OLD.expires_at > clock_timestamp() THEN
            PERFORM app.guard_fail();
        END IF;
        RETURN OLD;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_account_auth_sessions_guard
    BEFORE INSERT OR UPDATE OR DELETE ON app.account_auth_sessions
    FOR EACH ROW EXECUTE FUNCTION app.guard_account_auth_sessions();

REVOKE ALL ON TABLE app.email_identities FROM PUBLIC;
REVOKE ALL ON TABLE app.otp_login_requests FROM PUBLIC;
REVOKE ALL ON TABLE app.account_auth_sessions FROM PUBLIC;
REVOKE ALL ON TABLE app.auth_rate_limits FROM PUBLIC;
REVOKE ALL ON FUNCTION app.guard_account_auth_sessions() FROM PUBLIC;

GRANT SELECT, INSERT ON app.email_identities TO duetvault_app;
GRANT SELECT, INSERT, DELETE ON app.otp_login_requests TO duetvault_app;
GRANT SELECT, INSERT, DELETE ON app.account_auth_sessions TO duetvault_app;
GRANT UPDATE (revoked_at, revoke_reason)
    ON app.account_auth_sessions TO duetvault_app;
GRANT SELECT, INSERT, DELETE ON app.auth_rate_limits TO duetvault_app;
GRANT UPDATE (hits, last_hit_at)
    ON app.auth_rate_limits TO duetvault_app;

COMMIT;
