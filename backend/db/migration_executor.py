#!/usr/bin/env python3
"""DuetVault migration executor: plan against, or apply to, a live database.

    migration_executor.py [plan|apply] --container ID --database NAME

``plan`` (the default) is read-only.  ``apply`` runs every pending
migration, one transaction each, and stops at the first failure.  The
contract is docs/design-notes/postgres-migration-runner.md; discovery,
planning, the SQL constants and the apply steps come from
migration_runner.py and are not restated here.

The only way in is ``psql`` over the local socket inside the postgres
container, as duetvault_migrator.  That login has no password, so there
is no credential to hold, and no network address or DSN is accepted.
There is no force, skip, baseline, repair or down.
"""

import argparse
import base64
import contextlib
import os
from pathlib import Path
import queue
import re
import subprocess
import sys
import threading
import uuid

import migration_runner as runner

MIGRATOR = "duetvault_migrator"
SOCKET_DIR = "/var/run/postgresql"
SERVER_MAJOR = 17
GRANDFATHER_VERSION = 32

# On top of the runner's exit codes.
EXIT_REFUSED = 6  # refused by the database or by a check on it
EXIT_INTERRUPTED = 7  # the connection was lost

# Everything else is dropped from the child environment: PG* variables could
# redirect psql, and compose passwords have no business in it.
CHILD_ENV = ("PATH", "HOME", "TMPDIR", "XDG_RUNTIME_DIR", "DOCKER_HOST",
             "DOCKER_CONTEXT", "DOCKER_CONFIG", "DOCKER_CERT_PATH",
             "DOCKER_TLS_VERIFY")

# lc_messages: psql prints the severity word translated, and the warning
# policy reads it.  client_min_messages: a higher level would hide warnings.
CHECK_SERVER_SQL = (
    "SELECT current_setting('server_version_num')::int / 10000,\n"
    "    current_setting('client_min_messages'),\n"
    "    current_setting('lc_messages') ~ '^(C|POSIX|en_)';")

# DDL queued behind a long transaction blocks every later query on that
# table, so give up instead; the transaction rolls back.
TIMEOUTS_SQL = ("SET lock_timeout TO '10s';\n"
                "SET idle_in_transaction_session_timeout TO '60s';")

# Read from the catalog itself: to_regclass() raises "permission denied" when
# a planted schema belongs to someone else, hiding what is really wrong.
FACTS_SQL = (
    "SELECT EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = 'migration'),\n"
    "    EXISTS (SELECT 1 FROM pg_class AS c\n"
    "        JOIN pg_namespace AS n ON n.oid = c.relnamespace\n"
    "        WHERE n.nspname = 'migration'\n"
    "            AND c.relname = 'applied_migrations'),\n"
    "    EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = 'app');")

NESTED_BEGIN = ("WARNING", "25001")
_MESSAGE_RE = re.compile(r"(DEBUG|LOG|INFO|NOTICE|WARNING|ERROR|FATAL|PANIC):"
                         r"  ([0-9A-Z]{5}): (.*)")
# Codes whose primary message carries identifiers or our own static RAISE
# text.  Others can quote row values, so only their code is shown.
_SHOWN_CODES = ("00000", "P0001", "42")


class ExecutorError(runner.MigrationRunnerError):
    code = "database_refused"


class ConnectError(ExecutorError):
    code = "cannot_connect"


class WrongServerError(ExecutorError):
    code = "wrong_server"


class StatementError(ExecutorError):
    """PostgreSQL reported an error, so the open transaction is gone."""

    code = "statement_failed"


class UnexpectedMessageError(ExecutorError):
    code = "unexpected_warning"


class ConnectionLostError(ExecutorError):
    """psql ended without an SQL error: the last outcome is unknown."""

    code = "connection_lost"


def log(text):
    print("migration-executor: " + text, flush=True)


def describe(message):
    severity, code, text = message
    if code.startswith(_SHOWN_CODES):
        text = "".join(c if c.isprintable() else "?" for c in text)
        return "%s %s: %s" % (severity, code, text[:300])
    return "%s %s (message withheld; see the server log)" % (severity, code)


def container_psql(container, database):
    """argv for psql inside the container.  Values are never echoed."""
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", container):
        raise runner.UsageError("--container must be a container ID or name")
    # psql would accept a whole conninfo string or DSN as -d.
    if not re.fullmatch(r"[a-z_][a-z0-9_]*", database):
        raise runner.UsageError("--database must be a plain database name")
    return ["docker", "exec", "-i", "--user", "postgres", container,
            "psql", "-XqAtw", "-v", "ON_ERROR_STOP=1",
            "-v", "VERBOSITY=verbose", "-v", "SHOW_CONTEXT=never",
            "-h", SOCKET_DIR, "-U", MIGRATOR, "-d", database]


class Session:
    """One psql process: one connection, so the lock and role persist."""

    def __init__(self, argv):
        env = {k: os.environ[k] for k in CHILD_ENV if k in os.environ}
        try:
            # Its own process group: Ctrl-C must reach this process, which
            # then re-reads the ledger, and not cancel psql behind its back.
            self.proc = subprocess.Popen(
                argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, encoding="utf-8", errors="replace",
                env=env, cwd="/", start_new_session=True)
        except OSError as exc:
            raise ConnectError("cannot start the psql client: %s"
                               % runner._os_error(exc))
        self.stderr = queue.SimpleQueue()
        threading.Thread(target=self._drain, daemon=True).start()

    def _drain(self):
        # A thread, so a long error cannot fill the pipe and block psql.
        with self.proc.stderr as stream:
            for line in stream:
                self.stderr.put(line)
        self.stderr.put(None)

    def _messages(self, marker):
        found = []
        for line in iter(self.stderr.get, None):
            if line.rstrip("\n") == marker:
                break
            match = _MESSAGE_RE.match(line)
            if match:
                found.append(match.groups())
        return found

    def exchange(self, text):
        """Send psql input; return (rows, server messages)."""
        marker = "executor_" + uuid.uuid4().hex
        with contextlib.suppress(BrokenPipeError):  # the reads below tell why
            self.proc.stdin.write("%s\n\\warn %s\n\\echo %s\n"
                                  % (text, marker, marker))
            self.proc.stdin.flush()
        rows = []
        for line in self.proc.stdout:
            if line.rstrip("\n") == marker:
                return rows, self._messages(marker)
            rows.append(line.rstrip("\n"))
        messages = self._messages(marker)
        # 3 is psql's ON_ERROR_STOP exit.  Anything else, even next to an
        # error line, does not prove what the server did.
        if self.proc.wait() == 3 and messages and messages[-1][0] == "ERROR":
            raise StatementError(describe(messages[-1])
                                 + "; stopped, open transaction rolled back")
        raise ConnectionLostError("the psql session ended unexpectedly")

    def send(self, sql):
        """Send SQL that must not produce a warning; return its rows."""
        rows, messages = self.exchange(sql)
        for message in messages:
            if message[0] == "WARNING":
                raise UnexpectedMessageError(describe(message))
        return rows

    def bind(self, step):
        # Validated by MigrationFile: an integer, NNNN_name.sql and 64 hex
        # characters, so nothing here needs psql quoting.
        return self.send("%s\n\\bind %s\n\\g" % (
            step.sql.removesuffix(";"), " ".join(map(str, step.parameters))))

    def send_file(self, data):
        """Send the bytes as one simple-query message; return messages.

        \\gexec sends the single decoded value unmodified; psql never
        splits it.
        """
        return self.exchange(
            "SELECT pg_catalog.convert_from(pg_catalog.decode('%s', 'base64'),"
            " 'UTF8')\n\\gexec" % base64.b64encode(data).decode("ascii"))[1]

    def close(self):
        with contextlib.suppress(OSError):
            self.proc.stdin.close()
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
        self.proc.stdout.close()


def pin_session(session, statements):
    for statement in statements:
        session.send(statement)
    session.send(TIMEOUTS_SQL)


@contextlib.contextmanager
def locked_session(argv, *, read_only):
    with contextlib.closing(Session(argv)) as session:
        try:
            server = session.send(CHECK_SERVER_SQL)
        except ConnectionLostError:
            raise ConnectError(
                "no session as %s: the server is not ready, bootstrap 0000 "
                "has not run on this database, or the login is disabled"
                % MIGRATOR)
        if server != ["%d|notice|t" % SERVER_MAJOR]:
            raise WrongServerError(
                "need PostgreSQL %d with client_min_messages=notice and "
                "English lc_messages" % SERVER_MAJOR)
        pin_session(session, runner.SESSION_SETUP_STATEMENTS)
        if read_only:
            session.send("SET default_transaction_read_only TO on;")
        yield session
        if session.send(runner.ADVISORY_UNLOCK_STATEMENT) != ["t"]:
            raise ExecutorError("the advisory lock was not held at the end")


@contextlib.contextmanager
def pinned_directory(path):
    """Resolve the directory once and make it the working directory.

    Every later listing and read goes through that open directory, so
    swapping a path component afterwards changes nothing.
    """
    path = Path(os.path.abspath(path))
    try:
        target = os.open(path.parent.resolve(strict=True) / path.name,
                         os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except (OSError, RuntimeError):
        raise runner.MigrationIOError(
            "migrations directory is missing, a symlink or not a directory")
    try:
        previous = os.open(".", os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fchdir(target)
            try:
                yield
            finally:
                os.fchdir(previous)
        finally:
            os.close(previous)
    finally:
        os.close(target)


def read_applied(session):
    session.send(runner.STATE_INVENTORY_ASSERT_SQL)
    applied = []
    for row in session.send(runner.STATE_READ_STATEMENT):
        fields = row.split("|")
        if len(fields) != 4 or not re.fullmatch(r"[0-9]{1,4}", fields[0]):
            raise runner.InconsistentStateError("unreadable ledger row")
        applied.append(runner.AppliedMigration(int(fields[0]), *fields[1:]))
    return applied


def live_plan(session, *, create_state=False):
    """Discover, read the ledger and plan, all under the lock."""
    files = runner.discover_migrations(".")
    facts = session.send(FACTS_SQL)
    if len(facts) != 1 or not re.fullmatch(r"[tf]\|[tf]\|[tf]", facts[0]):
        raise ExecutorError("unreadable catalog facts")
    schema, state, app = (value == "t" for value in facts[0].split("|"))
    applied = []
    if state:
        try:
            applied = read_applied(session)
        except StatementError as exc:
            raise runner.InconsistentStateError(str(exc))
    else:
        # Leaves only the truly empty database: all three facts false.
        runner.assert_no_baseline(state, app, 0,
                                  migration_schema_exists=schema)
        if create_state:
            session.send("BEGIN;\n" + runner.STATE_SCHEMA_DDL + "COMMIT;")
            log("created the migration ledger")
            return live_plan(session)
    plan = runner.plan_migrations(
        files, applied, state_table_exists=state, app_schema_exists=app,
        migration_schema_exists=schema)
    if len(plan.applied) >= GRANDFATHER_VERSION:
        check_grandfather(session)
    return plan


def check_grandfather(session):
    rows = session.send(runner.GRANDFATHER_PREFLIGHT_COUNT_SQL)
    if len(rows) != 1 or not re.fullmatch(r"[0-9]+\|[0-9]+", rows[0]):
        raise runner.GrandfatherPreflightInvalidCountError(
            "expected one row of two counts")
    runner.evaluate_grandfather_preflight_counts(
        *(int(value) for value in rows[0].split("|")))


def apply_one(session, migration):
    begin, insert, source, verify = runner.build_apply_steps(migration)
    # A previous file could have changed session state.  The lock, the last
    # setup statement, is still held.
    pin_session(session, runner.SESSION_SETUP_STATEMENTS[:-1])
    data = runner._read_regular_file(Path(source.source_name),
                                     source.source_name)
    if (runner.validate_file_bytes(source.source_name, data)
            != source.source_sha256):
        raise runner.ChecksumDriftError(
            "%s changed after it was planned" % source.source_name)
    log("applying " + migration.name)
    session.send(begin.sql)
    session.bind(insert)
    messages = session.send_file(data)
    if session.bind(verify) != ["%d|%s|%s" % (
            migration.version, migration.name, migration.sha256)]:
        raise runner.InconsistentStateError(
            "%s: ledger row missing or different after commit"
            % migration.name)
    warnings = []
    for message in messages:
        if message[0] == "WARNING":
            warnings.append(message)
        else:
            log("%s: %s" % (migration.name, describe(message)))
    # Exactly the warning for the file's own BEGIN.  Without it the file did
    # not run inside the transaction holding its ledger row.
    if [message[:2] for message in warnings] != [NESTED_BEGIN]:
        raise UnexpectedMessageError(
            "%s is committed, but its warnings differ from the expected one: "
            "%s; stopped for review" % (
                migration.name,
                "; ".join(describe(message) for message in warnings)
                or "none"))


def explain_interruption(argv):
    """After a lost connection: read the ledger once, never retry."""
    try:
        with locked_session(argv, read_only=True) as session:
            plan = live_plan(session)
    except runner.MigrationRunnerError as exc:
        return ("the outcome is UNKNOWN because the ledger could not be read "
                "back [%s]; the old session may still be committing. Run "
                "plan before anything else" % exc.code)
    return ("the ledger now has %d applied and %d pending. Nothing was "
            "retried; run apply again to continue"
            % (len(plan.applied), len(plan.pending)))


def execute(command, argv, migrations_dir):
    """Run ``plan`` or ``apply``; return the plan as it is afterwards."""
    with pinned_directory(migrations_dir):
        runner.discover_migrations(".")  # bad files never reach the database
        if command == "apply":
            try:
                with locked_session(argv, read_only=False) as session:
                    pending = live_plan(session, create_state=True).pending
                    for migration in pending:
                        apply_one(session, migration)
            except (ConnectError, WrongServerError):
                raise
            except (ConnectionLostError, KeyboardInterrupt):
                raise ConnectionLostError(explain_interruption(argv))
            log("applied now: %d" % len(pending))
        # After apply this is a new connection, so it sees committed state.
        with locked_session(argv, read_only=True) as session:
            plan = live_plan(session)
        if command == "apply" and plan.pending:
            raise runner.InconsistentStateError(
                "migrations are still pending after apply")
        return plan


class _Parser(runner._Parser):
    def error(self, message):
        if "invalid choice" in message:
            raise runner.UsageError(
                "invalid command; only plan and apply exist")
        if "required" in message:
            raise runner.UsageError("--container and --database are required")
        super().error(message)


def _build_parser():
    parser = _Parser(prog="migration_executor.py", allow_abbrev=False,
                     description="Plan (default, read-only) or apply DuetVault "
                                 "migrations through psql inside the postgres "
                                 "container.")
    parser.add_argument("command", nargs="?", choices=("plan", "apply"),
                        default="plan")
    parser.add_argument("--container", action=runner._OnceAction,
                        required=True, help="postgres container ID or name")
    parser.add_argument("--database", action=runner._OnceAction,
                        required=True, help="database name, not a DSN")
    parser.add_argument("--migrations-dir", action=runner._OnceAction,
                        default=str(Path(__file__).resolve().parent
                                    / "migrations"))
    return parser


def main(argv=None):
    def fail(kind, exc, code):
        sys.stderr.write("%s [%s]: %s\n" % (kind, exc.code, exc))
        return code

    try:
        args = _build_parser().parse_args(argv)
        plan = execute(args.command,
                       container_psql(args.container, args.database),
                       args.migrations_dir)
    except runner.UsageError as exc:
        return fail("usage error", exc, runner.EXIT_USAGE)
    except runner.DriftError as exc:
        return fail("drift", exc, runner.EXIT_DRIFT)
    except runner.MigrationIOError as exc:
        return fail("io error", exc, runner.EXIT_IO)
    except ConnectionLostError as exc:
        return fail("interrupted", exc, EXIT_INTERRUPTED)
    except (ExecutorError, runner.GrandfatherPreflightInvalidCountError,
            runner.GrandfatherPreflightNonemptyError) as exc:
        return fail("refused", exc, EXIT_REFUSED)
    except runner.MigrationRunnerError as exc:
        return fail("invalid", exc, runner.EXIT_INVALID)
    for migration in plan.pending:
        log("pending %s sha256=%s" % (migration.name, migration.sha256))
    log("applied=%d pending=%d" % (len(plan.applied), len(plan.pending)))
    return runner.EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
