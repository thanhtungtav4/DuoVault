"""migration_executor.py against a real, disposable PostgreSQL 17.

Run by test_pg17.py, which owns the containers; not a script of its own.
"""

import contextlib
import io
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

DB = Path(__file__).resolve().parents[2] / "backend" / "db"
sys.path.insert(0, str(DB))
import migration_executor as executor  # noqa: E402

MIGRATIONS = DB / "migrations"
FILES = sorted(path.name for path in MIGRATIONS.iterdir())
TOTAL = len(FILES)
# The server ends the connection itself (FATAL) once the timeout passes; the
# owner role may not call pg_terminate_backend on the migrator's session.
DISCONNECT = ("SET transaction_timeout TO '200ms';\n"
              "SELECT pg_catalog.pg_sleep(30);")


def require(ok, detail):
    if not ok:
        raise RuntimeError("executor check failed: " + detail)


class Checks:
    def __init__(self, cid, database, admin_argv, scratch):
        self.cid, self.database = cid, database
        self.admin_argv, self.scratch = admin_argv, scratch

    def admin(self, sql):
        return subprocess.run([*self.admin_argv, "-c", sql], check=True,
                              capture_output=True, text=True).stdout.strip()

    def expect(self, command, code, text, directory=MIGRATIONS):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            actual = executor.main([
                command, "--container", self.cid, "--database", self.database,
                "--migrations-dir", str(directory)])
        output = out.getvalue() + err.getvalue()
        require(actual == code and text in output,
                f"{command}: want exit {code} with {text!r}, "
                f"got {actual}:\n{output}")
        print(f"executor check: {command} -> exit {code}, {text}", flush=True)

    def files(self, label, count, **extra):
        """A migrations directory: the first count files plus extra ones."""
        directory = self.scratch / label
        directory.mkdir()
        for name in FILES[:count]:
            shutil.copyfile(MIGRATIONS / name, directory / name)
        for name, body in extra.items():
            (directory / f"{name[1:]}.sql").write_text(
                f"BEGIN;\n{body}\nCOMMIT;\n")
        return directory

    def ledger(self):
        return self.admin("SELECT version, sha256, applied_at FROM "
                          "migration.applied_migrations ORDER BY version")

    def schemas(self):
        return self.admin("SELECT count(*) FROM pg_namespace "
                          "WHERE nspname IN ('app', 'migration')")


def check_seeded(cid, database):
    """The fixture leaves one grandfather head: the count must refuse it."""
    Checks(cid, database, None, None).expect(
        "plan", executor.EXIT_REFUSED, "[grandfather_preflight_nonempty]")


def check(cid, database, admin_argv):
    with tempfile.TemporaryDirectory() as scratch:
        run(Checks(cid, database, admin_argv, Path(scratch).resolve()))


def run(c):
    refused, interrupted = executor.EXIT_REFUSED, executor.EXIT_INTERRUPTED
    drift = executor.runner.EXIT_DRIFT

    c.expect("plan", refused, "[cannot_connect]")
    subprocess.run([*c.admin_argv, "-f", "-"], check=True,
                   input=(DB / "bootstrap/0000_roles.sql").read_bytes())
    c.expect("plan", 0, f"applied=0 pending={TOTAL}")
    require(c.schemas() == "0", "plan created something")

    for schema, label in (("app", "baseline_forbidden"),
                          ("migration", "inconsistent_state")):
        c.admin(f"CREATE SCHEMA {schema}")
        c.expect("apply", drift, f"[{label}]")
        c.admin(f"DROP SCHEMA {schema}")

    argv = executor.container_psql(c.cid, c.database)
    with contextlib.closing(executor.Session(argv)) as holder:
        holder.send(executor.runner.SESSION_SETUP_STATEMENTS[-1])
        c.expect("apply", refused, "advisory lock is held")
        require(holder.send(executor.runner.ADVISORY_UNLOCK_STATEMENT)
                == ["t"], "lock holder lost the lock")
    require(c.schemas() == "0", "refused runs left something behind")

    five = c.files("five", 5)
    c.expect("apply", 0, "applied=5 pending=0", five)
    ledger = c.ledger()
    # One transaction per file: DDL and ledger row disappear together.
    c.expect("apply", refused, "ERROR 22012 (message withheld", c.files(
        "failing", 5,
        _0006_failing="CREATE TABLE app.leftover (id int);\nSELECT 1/0;"))
    c.expect("apply", interrupted, "5 applied and 1 pending", c.files(
        "killed", 5,
        _0006_killed="CREATE TABLE app.leftover (id int);\n" + DISCONNECT))
    require(c.ledger() == ledger
            and c.admin("SELECT to_regclass('app.leftover') IS NULL") == "t",
            "a failed migration left something behind")

    # The other half: the connection dies after the commit went through.
    send_file = executor.Session.send_file

    def commit_then_die(session, data):
        send_file(session, data)
        session.send(DISCONNECT)

    executor.Session.send_file = commit_then_die
    try:
        c.expect("apply", interrupted, f"6 applied and {TOTAL - 6} pending")
    finally:
        executor.Session.send_file = send_file

    c.expect("apply", drift, "[missing_applied_file]", five)
    edited = c.files("edited", TOTAL)
    with (edited / FILES[2]).open("r+") as file:
        text = file.read()
        file.seek(0)
        file.write("-- edited\n" + text)
    c.expect("apply", drift, "[checksum_drift]", edited)
    c.admin("CREATE TRIGGER planted BEFORE UPDATE ON "
            "migration.applied_migrations FOR EACH ROW "
            "EXECUTE FUNCTION suppress_redundant_updates_trigger()")
    c.expect("apply", drift, "[inconsistent_state]")
    c.admin("DROP TRIGGER planted ON migration.applied_migrations")

    c.expect("apply", 0, f"applied={TOTAL} pending=0")
    ledger = c.ledger()
    c.expect("apply", 0, "applied now: 0")
    c.expect("plan", 0, f"applied={TOTAL} pending=0")
    require(c.ledger() == ledger, "the rerun touched the ledger")
    require(c.admin(
        "SELECT (SELECT count(*) FROM pg_class WHERE relkind = 'r' AND "
        "relnamespace = 'app'::regnamespace), (SELECT count(*) FROM pg_proc "
        "WHERE pronamespace = 'app'::regnamespace), "
        "has_schema_privilege('duetvault_app', 'migration', 'USAGE'), "
        "has_database_privilege('duetvault_app', current_database(), "
        "'CREATE')") == "113|207|f|f", "final catalog or app privileges")

    # Last, because this one does commit.
    c.expect("apply", refused, "is committed, but its warnings differ", c.files(
        "warning", TOTAL, **{f"_{TOTAL + 1:04d}_warning":
                             "DO $$ BEGIN RAISE WARNING 'odd'; END $$;"}))
    c.expect("apply", drift, "[missing_applied_file]")
