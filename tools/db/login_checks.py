"""Slice 0033 (email OTP login) against a real, disposable PostgreSQL 17.

Run by test_pg17.py, which owns the containers; not a script of its own.
Fake data only. Rows are written as duetvault_app, the role the app uses;
the owner role is borrowed only to age rows past their expiry.
"""

from concurrent.futures import ThreadPoolExecutor
import re
import subprocess
import uuid

APP, WORKER, MIGRATOR = "duetvault_app", "duetvault_worker", "duetvault_migrator"
NIL = "00000000-0000-0000-0000-000000000000"
NOW = "pg_catalog.date_trunc('second', pg_catalog.clock_timestamp())"
WEEK = "interval '604800 seconds'"

# One drift per pinned fact; each must be refused by the 0033 preflight.
PLANTS_0033 = [
    ("default table privilege for the worker in schema app",
     "ALTER DEFAULT PRIVILEGES FOR ROLE duetvault_owner IN SCHEMA app "
     "GRANT SELECT ON TABLES TO duetvault_worker;"),
    ("default table privilege for PUBLIC, database wide",
     "ALTER DEFAULT PRIVILEGES FOR ROLE duetvault_owner "
     "GRANT SELECT ON TABLES TO PUBLIC;"),
    ("guard_fail that no longer fails",
     "CREATE OR REPLACE FUNCTION app.guard_fail() RETURNS void "
     "LANGUAGE plpgsql SET search_path = '' AS $f$ BEGIN END; $f$;"),
    ("missing earlier state row",
     "DELETE FROM migration.applied_migrations WHERE version = 5;"),
    ("state row past this file",
     "INSERT INTO migration.applied_migrations (version, name, sha256) "
     "SELECT 34, '0034_planted.sql', sha256 "
     "FROM migration.applied_migrations WHERE version = 1;"),
    ("missing prerequisite table",
     "ALTER TABLE app.account_otp_defence_refs RENAME TO planted_refs;"),
    ("search_path not empty", "SET LOCAL search_path = app;"),
]


def require(ok, detail):
    if not ok:
        raise RuntimeError("login check failed: " + detail)


class Db:
    """One psql process per call; argv(user) comes from the fixture."""

    def __init__(self, argv):
        self.argv = argv

    def run(self, sql, user=APP):
        """(rows, SQLSTATE or None, constraint or None) of the first error."""
        if user == MIGRATOR:
            sql = "SET ROLE duetvault_owner;\n" + sql
        done = subprocess.run([*self.argv(user), "-v", "VERBOSITY=verbose"],
                              input=sql, capture_output=True, text=True)
        state = re.search(r"^ERROR:  ([0-9A-Z]{5}):", done.stderr, re.M)
        name = re.search(r"^CONSTRAINT NAME:  (\S+)", done.stderr, re.M)
        require(done.returncode == 0 or state, "psql: " + done.stderr)
        return (done.stdout.split("\n")[:-1], state and state[1],
                name and name[1])

    def ok(self, sql, user=APP):
        rows, state, name = self.run(sql, user)
        require(state is None, f"{state} {name} from: {sql}")
        return rows

    def refused(self, label, sql, state, name=None, user=APP):
        _rows, got, got_name = self.run(sql, user)
        require((got, got_name) == (state, name),
                f"{label}: want {state} {name}, got {got} {got_name}")

    def together(self, statements):
        with ThreadPoolExecutor(len(statements)) as pool:
            return list(pool.map(self.run, statements))


def tag():
    return f"'\\x{uuid.uuid4().hex * 2}'::bytea"


def insert(table, columns, **changed):
    row = {**columns, **changed}
    return (f"INSERT INTO app.{table} ({', '.join(row)}) "
            f"VALUES ({', '.join(str(v) for v in row.values())})")


def identity(**changed):
    return insert("email_identities", {
        "identity_id": f"'{uuid.uuid4()}'", "lookup_tag": tag(),
        "tag_key_version": 1, "created_at": NOW}, **changed)


def request(**changed):
    return insert("otp_login_requests", {
        "request_tag": tag(), "account_id": "NULL", "challenge_id": "NULL",
        "email_identity_id": "NULL", "code_tag": tag(), "tag_key_version": 1,
        "created_at": NOW, "expires_at": NOW + " + interval '600 seconds'"},
        **changed)


def session(account, email, **changed):
    return insert("account_auth_sessions", {
        "session_id": f"'{uuid.uuid4()}'", "account_id": f"'{account}'",
        "slot": 1, "device_id": f"'{uuid.uuid4()}'",
        "email_identity_id": f"'{email}'", "level": "'otp_only'",
        "token_tag": tag(), "tag_key_version": 1, "issued_at": NOW,
        "expires_at": f"{NOW} + {WEEK}"}, **changed)


def limit(**changed):
    return insert("auth_rate_limits", {
        "axis": "'otp_request_email'", "key_tag": tag(),
        "hits": f"ARRAY[{NOW}]", "last_hit_at": NOW}, **changed)


def login(account, email, replace):
    """The app's session step, as written in the design note."""
    live = f"account_id = '{account}' AND revoked_at IS NULL"
    evict = f"""
UPDATE app.account_auth_sessions
    SET revoked_at = {NOW}, revoke_reason = 'session_limit'
    WHERE session_id = (SELECT session_id FROM app.account_auth_sessions
            WHERE {live} ORDER BY issued_at, session_id LIMIT 1)
        AND (SELECT count(*) FROM app.account_auth_sessions
            WHERE {live}) >= 5;""" if replace else ""
    return f"""BEGIN;
SELECT FROM app.account_locks WHERE account_id = '{account}' FOR UPDATE;
UPDATE app.account_auth_sessions
    SET revoked_at = {NOW}, revoke_reason = 'expired'
    WHERE {live} AND expires_at <= pg_catalog.clock_timestamp();{evict}
INSERT INTO app.account_auth_sessions (session_id, account_id, slot,
        device_id, email_identity_id, level, token_tag, tag_key_version,
        issued_at, expires_at)
    SELECT '{uuid.uuid4()}', '{account}', free.slot, '{uuid.uuid4()}',
        '{email}', 'otp_only', {tag()}, 1, t.now, t.now + {WEEK}
    FROM (SELECT slot FROM pg_catalog.generate_series(1, 5) AS slot
            WHERE NOT EXISTS (SELECT FROM app.account_auth_sessions AS s
                WHERE s.account_id = '{account}' AND s.slot = slot.slot
                    AND s.revoked_at IS NULL)
            ORDER BY slot LIMIT 1) AS free,
        (SELECT {NOW} AS now) AS t
    RETURNING 'in slot ' || slot;
COMMIT;"""


def hit(axis, key, cap, *, sample_now=NOW):
    """One admitted hit, or no row at the cap; from the design note."""
    recent = ("pg_catalog.unnest(r.hits) AS h WHERE h > "
              "EXCLUDED.last_hit_at - interval '3600 seconds'")
    # One volatile database-clock evaluation per attempted hit. A second
    # sample could straddle a wall-clock second before the upsert runs.
    return f"""WITH sampled AS MATERIALIZED (SELECT {sample_now} AS observed_at)
    INSERT INTO app.auth_rate_limits AS r
        (axis, key_tag, hits, last_hit_at)
    SELECT '{axis}', {key}, ARRAY[observed_at], observed_at FROM sampled WHERE true
    ON CONFLICT (axis, key_tag) DO UPDATE SET
        hits = ARRAY(SELECT h FROM {recent} ORDER BY h)
            || GREATEST(EXCLUDED.last_hit_at, r.last_hit_at),
        last_hit_at = GREATEST(EXCLUDED.last_hit_at, r.last_hit_at)
        WHERE (SELECT count(*) FROM {recent}) < {cap}
    RETURNING 'admitted';"""


def seed_account(db, with_challenge=False):
    """A committed account with ledger, lock and email change heads."""
    account, email, challenge = (str(uuid.uuid4()) for _ in range(3))
    statements = [
        "BEGIN", identity(identity_id=f"'{email}'"),
        f"INSERT INTO app.accounts VALUES ('{account}', 1, {NOW})",
        "INSERT INTO app.account_operation_ledgers (account_id, generation, "
        "entry_count, next_sequence, max_tracked_entries, created_at, "
        f"updated_at) VALUES ('{account}', 2, 1, 2, 200000, {NOW}, {NOW})",
        "INSERT INTO app.account_operation_ledger_entries (account_id, "
        "operation_id, sequence, fingerprint, family, kind, outcome, "
        f"recorded_at) VALUES ('{account}', '{uuid.uuid4()}', 1, {tag()}, "
        f"'account_creation', 'create', 'created', {NOW})",
        "INSERT INTO app.account_locks (account_id, state_kind, lock_epoch, "
        "generation, created_at, last_event_at) VALUES "
        f"('{account}', 'unlocked', 0, 1, {NOW}, {NOW})",
        "INSERT INTO app.account_email_changes (account_id, "
        "current_identity_id, generation, created_at, last_event_at, "
        f"state_kind) VALUES ('{account}', '{email}', 1, {NOW}, {NOW}, "
        "'idle')"]
    if with_challenge:
        statements += [
            "INSERT INTO app.account_otp_defences (account_id, "
            "suppressed_burns, last_event_at, generation) "
            f"VALUES ('{account}', 0, {NOW}, 1)",
            f"""UPDATE app.account_otp_defences SET generation = 2,
                last_event_at = {NOW}, sign_in_challenge_id = '{challenge}',
                sign_in_email_identity_id = '{email}',
                sign_in_issued_at = {NOW},
                sign_in_expires_at = {NOW} + interval '600 seconds',
                sign_in_failed_attempts = 0, issue_1_purpose = 'sign_in',
                issue_1_email_identity_id = '{email}',
                issue_1_issued_at = {NOW},
                last_mutation_kind = 'challenge_issued',
                last_mutation_id = '{challenge}'
            WHERE account_id = '{account}'""",
            "INSERT INTO app.account_otp_defence_refs (account_id, "
            "identifier, identifier_kind, purpose, email_identity_id, "
            "recorded_at, resulting_generation) VALUES "
            f"('{account}', '{challenge}', 'challenge', 'sign_in', "
            f"'{email}', {NOW}, 2)"]
    # One instant for the bundle: guards compare the instants exactly.
    (now,) = db.ok(f"SELECT {NOW};")
    db.ok(";\n".join([*statements, "COMMIT;"]).replace(NOW, f"'{now}'::timestamptz"))
    return account, email, challenge


def check_constraints(db):
    account, email, challenge = seed_account(db, with_challenge=True)
    other, other_email, _ = seed_account(db)
    real = {"account_id": f"'{account}'", "challenge_id": f"'{challenge}'",
            "email_identity_id": f"'{email}'"}
    s = lambda **changed: session(account, email, **changed)  # noqa: E731
    fixed = tag()
    db.ok(identity(lookup_tag=fixed))
    db.ok(request(request_tag=fixed))
    db.ok(limit(key_tag=fixed))
    db.ok(limit(key_tag=fixed, axis="'otp_verify_ip'"))
    device = str(uuid.uuid4())
    db.ok(s(session_id=f"'{device}'", device_id=f"'{device}'", token_tag=fixed))

    def hits(count):
        return f"ARRAY(SELECT {NOW} FROM pg_catalog.generate_series(1, {count}))"

    short, half = "'\\x01'::bytea", NOW + " + interval '0.5 seconds'"
    cases = [
        ("23505", "pk_email_identities", identity(identity_id=f"'{email}'")),
        ("23505", "uq_email_identities_lookup", identity(lookup_tag=fixed)),
        ("23514", "ck_email_identities_id_not_nil",
         identity(identity_id=f"'{NIL}'")),
        ("23514", "ck_email_identities_lookup_length",
         identity(lookup_tag=short)),
        ("23514", "ck_email_identities_key_version",
         identity(tag_key_version=2)),
        ("23514", "ck_email_identities_whole_seconds",
         identity(created_at=half)),
        ("23505", "pk_otp_login_requests", request(request_tag=fixed)),
        ("23514", "ck_otp_login_requests_all_or_none",
         request(**{**real, "email_identity_id": "NULL"})),
        ("23514", "ck_otp_login_requests_all_or_none",
         request(email_identity_id=f"'{email}'")),
        ("23503", "fk_otp_login_requests_challenge",
         request(**{**real, "account_id": f"'{other}'"})),
        ("23503", "fk_otp_login_requests_identity",
         request(**{**real, "email_identity_id": f"'{uuid.uuid4()}'"})),
        ("23514", "ck_otp_login_requests_tag_lengths",
         request(request_tag=short)),
        ("23514", "ck_otp_login_requests_tag_lengths",
         request(code_tag=short)),
        ("23514", "ck_otp_login_requests_key_version",
         request(tag_key_version=0)),
        ("23514", "ck_otp_login_requests_lifetime",
         request(expires_at=NOW + " + interval '601 seconds'")),
        ("23514", "ck_otp_login_requests_lifetime",
         request(created_at=half, expires_at=half
                 + " + interval '600 seconds'")),
        ("23505", "pk_account_auth_sessions",
         s(session_id=f"'{device}'", slot=2)),
        ("23505", "uq_account_auth_sessions_device",
         s(device_id=f"'{device}'", slot=2)),
        ("23505", "uq_account_auth_sessions_token",
         s(token_tag=fixed, slot=2)),
        ("23505", "uq_account_auth_sessions_live_slot", s()),
        ("23514", "ck_account_auth_sessions_ids_not_nil",
         s(session_id=f"'{NIL}'", slot=2)),
        ("23514", "ck_account_auth_sessions_ids_not_nil",
         s(device_id=f"'{NIL}'", slot=2)),
        ("23514", "ck_account_auth_sessions_slot", s(slot=0)),
        ("23514", "ck_account_auth_sessions_slot", s(slot=6)),
        ("23514", "ck_account_auth_sessions_level",
         s(level="'trusted_device'", slot=2)),
        ("23514", "ck_account_auth_sessions_tag_length",
         s(token_tag=short, slot=2)),
        ("23514", "ck_account_auth_sessions_key_version",
         s(tag_key_version=0, slot=2)),
        ("23514", "ck_account_auth_sessions_lifetime",
         s(expires_at=f"{NOW} + interval '604801 seconds'", slot=2)),
        ("23514", "ck_account_auth_sessions_lifetime",
         s(expires_at=f"{NOW} + interval '3600 seconds'", slot=2)),
        ("23514", "ck_auth_rate_limits_tag_length", limit(key_tag=short)),
        ("23505", "pk_auth_rate_limits", limit(key_tag=fixed)),
        ("23514", "ck_auth_rate_limits_axis_cap", limit(axis="'login'")),
        ("23514", "ck_auth_rate_limits_hits",
         limit(last_hit_at=NOW + " + interval '1 second'")),
        ("23514", "ck_auth_rate_limits_hits",
         limit(hits="ARRAY[]::timestamptz[]")),
        ("23514", "ck_auth_rate_limits_hits",
         limit(hits=f"ARRAY[NULL, {NOW}]")),
        ("23514", "ck_auth_rate_limits_hits",
         limit(hits=f"ARRAY[ARRAY[{NOW}]]")),
    ]
    for axis, cap in (("request_email", 5), ("request_device", 5),
                      ("request_ip", 20), ("verify_device", 20),
                      ("verify_ip", 60)):
        db.ok("BEGIN;" + limit(axis=f"'otp_{axis}'", hits=hits(cap))
              + ";ROLLBACK;")
        cases.append(("23514", "ck_auth_rate_limits_axis_cap",
                      limit(axis=f"'otp_{axis}'", hits=hits(cap + 1))))
    for axis, cap in (("space_create_account", 10), ("space_invite_issue_account", 10),
                      ("space_invite_generation_account", 60), ("space_invite_present_device", 10),
                      ("space_invite_present_ip", 30)):
        db.ok("BEGIN;" + limit(axis=f"'{axis}'", hits=hits(cap)) + ";ROLLBACK;")
        cases.append(("23514", "ck_auth_rate_limits_axis_cap",
                      limit(axis=f"'{axis}'", hits=hits(cap + 1))))
    # Every column that must be present.
    for build, names in (
            (identity, "identity_id lookup_tag tag_key_version created_at"),
            (request, "request_tag code_tag tag_key_version created_at "
                      "expires_at"),
            (s, "session_id slot device_id level token_tag "
                "tag_key_version issued_at expires_at"),
            (limit, "axis key_tag hits last_hit_at")):
        cases += [("23502", None, build(**{name: "NULL"}))
                  for name in names.split()]
    for state, name, sql in cases:
        db.refused(f"{name}: {sql}", sql + ";", state, name)

    # A real request, once per challenge; a decoy is the all-null shape.
    db.ok(request(**real))
    db.refused("second request row for a challenge", request(**real),
               "23505", "uq_otp_login_requests_challenge")

    # The guard: clock, current identity, revocation is final, delete.
    for label, sql in (
            ("issued in the future", s(
                issued_at=NOW + " + interval '5 seconds'",
                expires_at=f"{NOW} + interval '604805 seconds'", slot=2)),
            ("issued long ago", s(
                issued_at=NOW + " - interval '600 seconds'",
                expires_at=f"{NOW} + interval '604200 seconds'", slot=2)),
            ("identity of another account", session(account, other_email)),
            ("identity the account never had", session(
                account, uuid.uuid4())),
            ("unknown account", session(uuid.uuid4(), email)),
            ("live session deleted",
             "DELETE FROM app.account_auth_sessions "
             f"WHERE session_id = '{device}'")):
        db.refused(label, sql, "55000")

    mine = f"WHERE session_id = '{device}'"
    revoke = "UPDATE app.account_auth_sessions SET "
    check = "ck_account_auth_sessions_"
    for name, values in (
            ("revocation", f"revoked_at = {NOW}"),
            ("revocation", "revoke_reason = 'signed_out'"),
            ("revocation", f"revoked_at = {NOW} - interval '1 day', "
                           "revoke_reason = 'signed_out'"),
            ("revocation", f"revoked_at = {half}, "
                           "revoke_reason = 'signed_out'"),
            ("revocation", f"revoked_at = {NOW}, revoke_reason = 'expired'"),
            ("revoke_reason", f"revoked_at = {NOW}, revoke_reason = 'x'")):
        db.refused(values, f"{revoke}{values} {mine}", "23514", check + name)
    for reason in ("session_limit", "device_revoked", "account_locked",
                   "account_closed", "email_changed"):
        db.ok(f"BEGIN; {revoke}revoked_at = {NOW}, "
              f"revoke_reason = '{reason}' {mine}; ROLLBACK;")
    sign_out = (f"{revoke}revoked_at = {NOW}, revoke_reason = 'signed_out' "
                f"{mine} AND revoked_at IS NULL RETURNING 'out';")
    require(db.ok(sign_out) == ["out"], "sign out")
    require(db.ok(sign_out) == [], "sign out is not repeatable")
    db.refused("revoked session brought back",
               f"{revoke}revoked_at = NULL, revoke_reason = NULL {mine}",
               "55000")
    db.refused("revocation rewritten",
               f"{revoke}revoke_reason = 'session_limit' {mine}", "55000")
    db.refused("recent revocation deleted",
               f"DELETE FROM app.account_auth_sessions {mine}", "55000")
    print(f"login checks: {len(cases)} constraint cases, session guard, "
          "sign-out", flush=True)
    return account, email, challenge


def check_privileges(db):
    tables = ("account_auth_sessions", "auth_rate_limits",
              "email_identities", "otp_login_requests")
    names = ", ".join(f"'app.{t}'::regclass" for t in tables)
    # Every grant that is not the owner's own, tables and columns alike.
    rows = db.ok(f"""WITH acl AS (
            SELECT relname, '' AS col, (aclexplode(relacl)).*
                FROM pg_class WHERE oid IN ({names})
            UNION ALL
            SELECT relname, attname, (aclexplode(attacl)).*
                FROM pg_attribute JOIN pg_class ON pg_class.oid = attrelid
                WHERE attrelid IN ({names}))
        SELECT relname, col, grantee::regrole, privilege_type, is_grantable
            FROM acl WHERE grantee <> 'duetvault_owner'::regrole
            ORDER BY 1, 2, 4;""", MIGRATOR)
    want = []
    for table, verbs, columns in (
            (tables[0], ("DELETE", "INSERT", "SELECT"),
             ("revoke_reason", "revoked_at")),
            (tables[1], ("DELETE", "INSERT", "SELECT"),
             ("hits", "last_hit_at")),
            (tables[2], ("INSERT", "SELECT"), ()),
            (tables[3], ("DELETE", "INSERT", "SELECT"), ())):
        want += [f"{table}||{APP}|{verb}|f" for verb in verbs]
        want += [f"{table}|{col}|{APP}|UPDATE|f" for col in columns]
    require(sorted(rows) == sorted(want), f"grants: {rows}")
    for table in tables:
        for verb in (f"SELECT FROM app.{table}", f"DELETE FROM app.{table}",
                     f"INSERT INTO app.{table} DEFAULT VALUES"):
            db.refused(f"worker: {verb}", verb, "42501", user=WORKER)
        db.refused(f"app: truncate {table}", f"TRUNCATE app.{table}", "42501")
        db.refused(f"app: disable triggers on {table}",
                   f"ALTER TABLE app.{table} DISABLE TRIGGER ALL", "42501")
    columns = db.ok(f"""SELECT relname, attname FROM pg_attribute
        JOIN pg_class ON pg_class.oid = attrelid
        WHERE attrelid IN ({names}) AND attnum > 0;""")
    allowed = {"account_auth_sessions|revoked_at",
               "account_auth_sessions|revoke_reason",
               "auth_rate_limits|hits", "auth_rate_limits|last_hit_at"}
    require(allowed < set(columns), "column inventory")
    for table, column in (c.split("|") for c in set(columns) - allowed):
        db.refused(f"app: update {table}.{column}",
                   f"UPDATE app.{table} SET {column} = {column}", "42501")
    db.refused("app: delete identity", "DELETE FROM app.email_identities",
               "42501")
    db.refused("app: call the guard",
               "SELECT app.guard_account_auth_sessions()", "42501")
    print("login checks: exact grants; the app role cannot update "
          f"{len(columns) - len(allowed)} columns; worker refused", flush=True)


def live(db, account):
    return db.ok("SELECT count(*) FROM app.account_auth_sessions WHERE "
                 f"account_id = '{account}' AND revoked_at IS NULL;")[0]


def as_owner_past_guard(db, sql):
    trigger = "TRIGGER trg_account_auth_sessions_guard"
    table = "ALTER TABLE app.account_auth_sessions"
    db.ok(f"BEGIN; {table} DISABLE {trigger}; {sql}; "
          f"{table} ENABLE {trigger}; COMMIT;", MIGRATOR)


def check_session_limit(db):
    # Both answers to a sixth login, one after another.
    account, email, _ = seed_account(db)
    for slot in range(1, 6):
        require(db.ok(login(account, email, False)) == [f"in slot {slot}"],
                f"login {slot}")
    require(db.ok(login(account, email, False)) == [], "sixth login refused")
    oldest = ("SELECT session_id FROM app.account_auth_sessions WHERE "
              f"account_id = '{account}' AND revoked_at IS NULL "
              "ORDER BY issued_at, session_id LIMIT 1;")
    (first,) = db.ok(oldest)
    require(len(db.ok(login(account, email, True))) == 1, "sixth replaces")
    require(db.ok("SELECT revoke_reason FROM app.account_auth_sessions "
                  f"WHERE session_id = '{first}';") == ["session_limit"]
            and live(db, account) == "5", "the oldest was not replaced")
    # Expired sessions hold no place, and either way of clearing works.
    as_owner_past_guard(
        db, "UPDATE app.account_auth_sessions SET "
        "issued_at = issued_at - interval '8 days', "
        "expires_at = expires_at - interval '8 days' "
        f"WHERE account_id = '{account}' AND revoked_at IS NULL")
    require(db.ok(login(account, email, False)) == ["in slot 1"]
            and live(db, account) == "1", "expired sessions still count")
    require(db.ok("DELETE FROM app.account_auth_sessions WHERE session_id IN "
                  "(SELECT session_id FROM app.account_auth_sessions WHERE "
                  "expires_at <= pg_catalog.clock_timestamp() "
                  "ORDER BY expires_at LIMIT 100 FOR UPDATE SKIP LOCKED) "
                  "RETURNING revoke_reason;") == ["expired"] * 5,
            "cleanup of expired sessions")

    # Racing logins, through the app's lock and with no lock at all.
    account, email, _ = seed_account(db)
    results = db.together([login(account, email, False) for _ in range(20)])
    require(all(state is None for _, state, _ in results)
            and sum(len(rows) for rows, _, _ in results) == 5
            and live(db, account) == "5", f"20 racing logins: {results}")
    results = db.together([login(account, email, True) for _ in range(12)])
    require(all(state is None and len(rows) == 1
                for rows, state, _ in results)
            and live(db, account) == "5", f"12 racing replacements: {results}")
    for level in ("READ COMMITTED", "REPEATABLE READ", "SERIALIZABLE"):
        account, email, _ = seed_account(db)
        results = db.together([
            f"BEGIN ISOLATION LEVEL {level}; "
            f"{session(account, email, slot=slot)}; "
            "SELECT pg_catalog.pg_sleep(0.05); COMMIT;"
            for slot in list(range(1, 6)) * 4])
        won = [r for r in results if r[1] is None]
        # At the stricter levels a loser may see 40001 instead of 23505.
        require(len(won) == 5 and live(db, account) == "5"
                and all(r[1] in (None, "40001") or r[1:] == (
                    "23505", "uq_account_auth_sessions_live_slot")
                    for r in results), f"{level} without a lock: {results}")

    # An email change in progress holds back a login with the old email.
    holder = subprocess.Popen(db.argv(APP), stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, text=True)
    account, email, _ = seed_account(db)
    try:
        holder.stdin.write(
            "BEGIN; SELECT 'held' FROM app.account_email_changes "
            f"WHERE account_id = '{account}' FOR UPDATE;\n")
        holder.stdin.flush()
        require(holder.stdout.readline() == "held\n", "holder")
        db.refused("login during an email change",
                   "SET lock_timeout = '200ms'; " + session(account, email),
                   "55P03")
    finally:
        holder.stdin.close()
        holder.wait(timeout=10)
    db.ok(session(account, email))
    print("login checks: five sessions at most, refusing or replacing, "
          "alone and in races", flush=True)


def check_rate_limits(db):
    # Deterministic boundary control: each evaluation waits >1 second.
    # Sampling twice makes hits[1] disagree with last_hit_at; a single
    # sampled DB timestamp must produce a valid admitted row.
    slow_now = "(SELECT pg_catalog.date_trunc('second', pg_catalog.clock_timestamp()) " \
               "FROM pg_catalog.pg_sleep(1.1))"
    require(db.ok(hit("otp_request_email", tag(), 5, sample_now=slow_now)) == ["admitted"],
            "rate-limit clock sampled inconsistently across the second boundary")
    for axis, cap in (("otp_request_email", 5), ("otp_verify_ip", 60)):
        key = tag()
        results = db.together([hit(axis, key, cap)] * 30)
        for _ in range(cap // 30):
            results += db.together([hit(axis, key, cap)] * 35)
        require(all(state is None for _, state, _ in results)
                and sum(len(rows) for rows, _, _ in results) == cap,
                f"{axis}: racing hits: {results}")
        # The window slides: an hour later the key admits hits again.
        db.ok("UPDATE app.auth_rate_limits SET hits = ARRAY(SELECT h - "
              "interval '3601 seconds' FROM unnest(hits) AS h ORDER BY h), "
              "last_hit_at = last_hit_at - interval '3601 seconds' "
              f"WHERE key_tag = {key};")
        require(db.ok(hit(axis, key, cap)) == ["admitted"]
                and db.ok("SELECT cardinality(hits) FROM app.auth_rate_limits "
                          f"WHERE key_tag = {key};") == ["1"], "window")
    # All three axes or none: a refused axis rolls the others back.
    email, full = tag(), tag()
    db.ok(limit(axis="'otp_request_ip'", key_tag=full,
                hits=f"ARRAY(SELECT {NOW} FROM generate_series(1, 20))"))
    rows = db.ok("BEGIN;" + hit("otp_request_email", email, 5)
                 + hit("otp_request_ip", full, 20) + "ROLLBACK;")
    require(rows == ["admitted"] and db.ok(
        f"SELECT FROM app.auth_rate_limits WHERE key_tag = {email};") == [],
        "a refused axis left a count on another")
    print("login checks: rate limits hold under races", flush=True)


def check_cleanup(db, challenge):
    """Rows made by unauthenticated callers can be cleared by the app."""
    old = "interval '2 hours'"
    db.ok(request(created_at=f"{NOW} - {old}",
                  expires_at=f"{NOW} - {old} + interval '600 seconds'"))
    db.ok(limit(hits=f"ARRAY[{NOW} - {old}]", last_hit_at=f"{NOW} - {old}"))
    for table, key, column, age, lock in (
            ("otp_login_requests", "request_tag", "expires_at", "0", ""),
            ("auth_rate_limits", "axis, key_tag", "last_hit_at", "3600",
             "FOR UPDATE SKIP LOCKED")):
        dead = (f"{column} <= pg_catalog.clock_timestamp() "
                f"- interval '{age} seconds'")
        rows = db.ok(f"BEGIN; DELETE FROM app.{table} WHERE ({key}) IN ("
                     f"SELECT {key} FROM app.{table} WHERE {dead} "
                     f"ORDER BY {column} LIMIT 100 {lock}) AND "
                     "pg_catalog.pg_try_advisory_xact_lock(33, 1) "
                     "RETURNING 'gone'; COMMIT;")
        require(len(rows) >= 1 and db.ok(
            f"SELECT count(*) FROM app.{table} WHERE {dead};") == ["0"],
            f"cleanup of {table}")
    require(db.ok("SELECT count(*) FROM app.otp_login_requests "
                  f"WHERE challenge_id = '{challenge}';") == ["1"],
            "cleanup took a live request")
    print("login checks: the app clears dead rows", flush=True)


def check(argv):
    db = Db(argv)
    _account, _email, challenge = check_constraints(db)
    check_privileges(db)
    check_session_limit(db)
    check_rate_limits(db)
    check_cleanup(db, challenge)
