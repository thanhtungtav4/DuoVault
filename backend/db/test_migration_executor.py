#!/usr/bin/env python3
"""Unit tests for migration_executor.py; no database, socket or credential.

FakeSession replaces only the psql exchange, so every statement the
executor sends goes through its real code.  SessionTests drive the real
psql plumbing against small stand-in programs.  The same paths run on a
real PostgreSQL 17 in tools/db/executor_checks.py.
"""

import base64
import contextlib
import io
import os
from pathlib import Path
import re
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import migration_executor as ex  # noqa: E402
import migration_runner as mr  # noqa: E402

FILE = "-- %s\nBEGIN;\nSELECT 1;\nCOMMIT;\n"
NESTED = ("WARNING", "25001", "there is already a transaction in progress")
SECRET = "postgres://admin:hunter2@db/x"


class Server:
    """In-memory database state plus the faults a test asks for."""

    def __init__(self):
        self.schema = self.table = self.app = False
        self.rows = []
        self.pending_row = None
        self.version = "17|notice|t"
        self.counts = ["0|0"]
        self.locked = False
        self.unlock = "t"
        self.inventory_ok = True
        self.connect = [True] * 9
        self.file_messages = [NESTED]
        self.fault = None  # (substring of the input, exception, commits)
        self.on_send = lambda text: None
        self.log = []


class FakeSession(ex.Session):
    server = None

    def __init__(self, argv):
        self.up = self.server.connect.pop(0)
        self.server.log.append("CONNECT")

    def close(self):
        self.server.log.append("CLOSE")

    def exchange(self, text):
        db = self.server
        if not self.up:
            raise ex.ConnectionLostError("down")
        db.log.append(text)
        db.on_send(text)
        fault = db.fault if db.fault and db.fault[0] in text else None
        if fault:
            db.fault = None
            if not fault[2]:
                raise fault[1]
        result = self.answer(db, text)
        if fault:
            raise fault[1]
        return result

    def answer(self, db, text):
        if text == ex.CHECK_SERVER_SQL:
            return [db.version], []
        if text == mr.SESSION_SETUP_STATEMENTS[-1] and db.locked:
            raise ex.StatementError(
                "ERROR P0001: migration runner: advisory lock is held")
        if text == ex.FACTS_SQL:
            return ["|".join("t" if fact else "f" for fact in
                             (db.schema, db.table, db.app))], []
        if mr.STATE_SCHEMA_DDL in text:
            db.schema = db.table = True
        elif text == mr.STATE_INVENTORY_ASSERT_SQL and not db.inventory_ok:
            raise ex.StatementError("ERROR P0001: inconsistent_state")
        elif text == mr.STATE_READ_STATEMENT:
            return ["%s|now" % row for row in db.rows], []
        elif text == mr.GRANDFATHER_PREFLIGHT_COUNT_SQL:
            return db.counts, []
        elif text == mr.ADVISORY_UNLOCK_STATEMENT:
            return [db.unlock], []
        elif text.startswith("INSERT INTO migration"):
            db.pending_row = re.search(
                r"\\bind (\S+) (\S+) (\S+)", text).expand(r"\1|\2|\3")
        elif "\\gexec" in text:
            db.rows.append(db.pending_row)
            db.app = True
            return [], db.file_messages
        elif text.startswith("SELECT version, name, sha256\n"):
            return [db.rows[-1]], []
        return [], []


class ExecutorTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.dir = Path(temporary.name).resolve() / "migrations"
        self.dir.mkdir()
        self.write(3)
        self.server = Server()
        for target, value in ((ex, {"Session": FakeSession}),
                              (FakeSession, {"server": self.server})):
            patch = mock.patch.multiple(target, **value)
            patch.start()
            self.addCleanup(patch.stop)

    def write(self, count):
        for version in range(1, count + 1):
            name = "%04d_step.sql" % version
            (self.dir / name).write_text(FILE % name)

    def seed(self, count):
        """The state an earlier run left behind."""
        self.server.schema = self.server.table = self.server.app = True
        self.server.rows = [
            "%d|%s|%s" % (m.version, m.name, m.sha256)
            for m in mr.discover_migrations(self.dir)[:count]]

    def run_main(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = ex.main([*args, "--container", "c1", "--database", "db1",
                            "--migrations-dir", str(self.dir)])
        return code, out.getvalue(), err.getvalue()

    def assert_refused(self, command, code, label):
        before = list(self.server.rows)
        actual, _out, err = self.run_main(command)
        self.assertEqual(actual, code, err)
        self.assertIn("[%s]" % label, err)
        self.assertEqual(self.server.rows, before)
        self.assertFalse([t for t in self.server.log if "\\gexec" in t])
        return err

    def versions(self):
        return [row.split("|")[0] for row in self.server.rows]

    def test_plan_is_the_default_and_changes_nothing(self):
        code, out, err = self.run_main()
        self.assertEqual((code, err), (0, ""))
        self.assertIn("applied=0 pending=3", out)
        self.assertFalse(self.server.schema)
        self.assertIn("SET default_transaction_read_only TO on;",
                      self.server.log)
        self.assertFalse([t for t in self.server.log
                          if t.startswith(("BEGIN", "INSERT"))])

    def test_apply_follows_the_contract_order(self):
        code, out, err = self.run_main("apply")
        self.assertEqual((code, err), (0, ""))
        self.assertIn("applied=3 pending=0", out)
        log = self.server.log
        setup = list(mr.SESSION_SETUP_STATEMENTS)
        self.assertEqual(log[:2], ["CONNECT", ex.CHECK_SERVER_SQL])
        self.assertEqual(log[2:9], setup)
        # Ledger creation, then the inventory assert before any row is read.
        rest = log[9:]
        self.assertEqual(rest[1], ex.FACTS_SQL)
        self.assertEqual(rest[2],
                         "BEGIN;\n" + mr.STATE_SCHEMA_DDL + "COMMIT;")
        self.assertEqual(rest[3:6], [ex.FACTS_SQL,
                                     mr.STATE_INVENTORY_ASSERT_SQL,
                                     mr.STATE_READ_STATEMENT])
        # Each file: pins without a second lock, then the four steps, with
        # the exact file bytes in one message.
        step = rest[6:]
        for version in (1, 2, 3):
            data = (self.dir / ("%04d_step.sql" % version)).read_bytes()
            self.assertEqual(step[:6], setup[:-1])
            self.assertEqual(step[7], "BEGIN;")
            self.assertTrue(step[8].startswith("INSERT INTO migration."))
            self.assertIn(base64.b64encode(data).decode(), step[9])
            self.assertTrue(step[9].endswith("\n\\gexec"))
            self.assertIn("\\bind %d\n\\g" % version, step[10])
            step = step[11:]
        # Unlock, then a second, read-only connection re-verifies.
        self.assertEqual(step[:3], [mr.ADVISORY_UNLOCK_STATEMENT, "CLOSE",
                                    "CONNECT"])
        self.assertIn(mr.STATE_INVENTORY_ASSERT_SQL, step)
        self.assertEqual(step[-2:], [mr.ADVISORY_UNLOCK_STATEMENT, "CLOSE"])

    def test_rerun_has_nothing_to_do(self):
        self.assertEqual(self.run_main("apply")[0], 0)
        self.server.log.clear()
        code, out, _err = self.run_main("apply")
        self.assertEqual(code, 0)
        self.assertIn("applied now: 0", out)
        self.assertFalse([t for t in self.server.log
                          if t.startswith(("BEGIN", "INSERT"))])

    def test_resume_applies_only_the_rest(self):
        self.seed(2)
        code, out, _err = self.run_main("apply")
        self.assertEqual((code, self.versions()), (0, ["1", "2", "3"]))
        self.assertNotIn("applying 0002", out)

    def test_drift_is_refused(self):
        def edit(row, value):
            self.server.rows[row] = value

        def rewrite():
            (self.dir / "0001_step.sql").write_text(FILE % "changed")

        def remove():
            (self.dir / "0003_step.sql").unlink()

        cases = [
            ("checksum_drift", rewrite),
            ("missing_applied_file", remove),
            ("applied_name_mismatch",
             lambda: edit(1, "2|0002_other.sql|" + "a" * 64)),
            ("applied_not_prefix", lambda: self.server.rows.pop(0)),
            ("duplicate_applied_migration",
             lambda: edit(1, self.server.rows[0])),
            ("inconsistent_state", lambda: edit(1, "2|x")),
            ("inconsistent_state", lambda: self.server.rows.clear()),
            ("inconsistent_state",
             lambda: setattr(self.server, "inventory_ok", False)),
            ("inconsistent_state",
             lambda: setattr(self.server, "table", False)),
            ("baseline_forbidden",
             lambda: (setattr(self.server, "table", False),
                      setattr(self.server, "schema", False))),
        ]
        for command in ("plan", "apply"):
            for number, (label, change) in enumerate(cases):
                with self.subTest(command=command, case=number, label=label):
                    self.write(3)
                    self.server.inventory_ok = True
                    self.seed(3)
                    self.server.connect = [True] * 9
                    change()
                    self.assert_refused(command, mr.EXIT_DRIFT, label)

    def test_inventory_is_asserted_before_rows_are_read(self):
        self.seed(3)
        self.server.inventory_ok = False
        self.assert_refused("apply", mr.EXIT_DRIFT, "inconsistent_state")
        self.assertNotIn(mr.STATE_READ_STATEMENT, self.server.log)

    def test_bad_files_never_reach_the_database(self):
        (self.dir / "0005_gap.sql").write_text(FILE % "gap")
        self.assert_refused("apply", mr.EXIT_INVALID, "version_gap")
        self.assertEqual(self.server.log, [])

    def test_wrong_server_is_refused_before_anything_else(self):
        for value in ("18|notice|t", "16|notice|t", "17|error|t",
                      "17|notice|f"):
            with self.subTest(value=value):
                self.server.version = value
                self.server.log.clear()
                self.assert_refused("apply", ex.EXIT_REFUSED, "wrong_server")
                self.assertEqual(self.server.log,
                                 ["CONNECT", ex.CHECK_SERVER_SQL, "CLOSE"])

    def test_held_lock_is_refused_without_waiting(self):
        self.server.locked = True
        self.assert_refused("apply", ex.EXIT_REFUSED, "statement_failed")
        self.assertFalse(self.server.schema)
        self.assertEqual(self.server.log.count("CONNECT"), 1)

    def test_unlock_must_report_true(self):
        self.server.unlock = "f"
        self.assert_refused("plan", ex.EXIT_REFUSED, "database_refused")

    def test_cannot_connect(self):
        self.server.connect = [False]
        self.assert_refused("apply", ex.EXIT_REFUSED, "cannot_connect")

    def test_first_failure_stops_the_run(self):
        self.seed(1)
        self.server.fault = ("\\gexec", ex.StatementError("ERROR 42601"),
                             False)
        code, out, err = self.run_main("apply")
        self.assertEqual(code, ex.EXIT_REFUSED, err)
        self.assertEqual(self.versions(), ["1"])
        self.assertNotIn("applying 0003", out)
        self.assertEqual(self.server.log.count("CONNECT"), 1)

    def test_lost_connection_reads_the_ledger_and_never_retries(self):
        for commits, applied in ((False, 1), (True, 2)):
            with self.subTest(commits=commits):
                self.seed(1)
                self.server.log.clear()
                self.server.connect = [True] * 9
                self.server.fault = (
                    "\\gexec", ex.ConnectionLostError("gone"), commits)
                code, _out, err = self.run_main("apply")
                self.assertEqual(code, ex.EXIT_INTERRUPTED)
                self.assertIn("%d applied and %d pending"
                              % (applied, 3 - applied), err)
                self.assertEqual(
                    len([t for t in self.server.log if "\\gexec" in t]), 1)
                # The re-read runs under a fresh setup, lock and assert.
                after = self.server.log[self.server.log.index("CLOSE"):]
                self.assertIn(mr.SESSION_SETUP_STATEMENTS[-1], after)
                self.assertLess(after.index(mr.STATE_INVENTORY_ASSERT_SQL),
                                after.index(mr.STATE_READ_STATEMENT))

    def test_lost_connection_with_the_lock_still_held_is_unknown(self):
        self.seed(1)
        self.server.fault = ("\\gexec", ex.ConnectionLostError("gone"), False)

        def lock(text):
            self.server.locked = self.server.locked or "\\gexec" in text

        self.server.on_send = lock
        code, _out, err = self.run_main("apply")
        self.assertEqual(code, ex.EXIT_INTERRUPTED)
        self.assertIn("UNKNOWN", err)

    def test_reconnect_failure_is_unknown(self):
        self.seed(1)
        self.server.connect = [True, False]
        self.server.fault = ("\\gexec", ex.ConnectionLostError("gone"), True)
        code, _out, err = self.run_main("apply")
        self.assertEqual(code, ex.EXIT_INTERRUPTED)
        self.assertIn("UNKNOWN", err)

    def test_ctrl_c_is_treated_as_a_lost_connection(self):
        self.seed(1)
        self.server.fault = ("\\gexec", KeyboardInterrupt(), True)
        code, _out, err = self.run_main("apply")
        self.assertEqual(code, ex.EXIT_INTERRUPTED)
        self.assertIn("2 applied and 1 pending", err)

    def test_warning_policy(self):
        extra = ("WARNING", "01000", "row value " + SECRET)
        for messages in ([], [NESTED, NESTED], [NESTED, extra], [extra]):
            with self.subTest(messages=messages):
                self.seed(1)
                self.server.connect = [True] * 9
                self.server.file_messages = messages
                code, _out, err = self.run_main("apply")
                self.assertEqual(code, ex.EXIT_REFUSED)
                self.assertIn("0002_step.sql is committed", err)
                self.assertNotIn("hunter2", err)
                self.assertEqual(self.versions(), ["1", "2"])
        self.seed(1)
        self.server.connect = [True] * 9
        self.server.file_messages = [NESTED, ("NOTICE", "00000", "hello")]
        code, out, _err = self.run_main("apply")
        self.assertEqual(code, 0)
        self.assertIn("0002_step.sql: NOTICE 00000: hello", out)

    def test_file_changed_after_planning_is_not_sent(self):
        def change(text):
            if text == mr.STATE_READ_STATEMENT:
                (self.dir / "0001_step.sql").write_text(FILE % "late")

        self.server.on_send = change
        self.assert_refused("apply", mr.EXIT_DRIFT, "checksum_drift")

    def test_directory_swapped_after_start_is_ignored(self):
        def swap(text):
            if text == mr.STATE_READ_STATEMENT and self.dir.exists():
                self.dir.rename(self.dir.with_name("old"))

        self.server.on_send = swap
        cwd = os.getcwd()
        code, _out, err = self.run_main("apply")
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(os.getcwd(), cwd)

    def test_symlinked_directory_is_refused(self):
        real = self.dir.rename(self.dir.with_name("real"))
        self.dir.symlink_to(real)
        self.assert_refused("apply", mr.EXIT_IO, "io_error")

    def test_grandfather_counts_after_0032(self):
        self.write(32)
        self.seed(31)
        self.assertEqual(self.run_main("plan")[0], 0)
        self.assertNotIn(mr.GRANDFATHER_PREFLIGHT_COUNT_SQL, self.server.log)
        code, _out, err = self.run_main("apply")
        self.assertEqual((code, err), (0, ""))
        self.assertIn(mr.GRANDFATHER_PREFLIGHT_COUNT_SQL, self.server.log)
        for counts, label in ((["1|0"], "grandfather_preflight_nonempty"),
                              (["0|2"], "grandfather_preflight_nonempty"),
                              ([], "grandfather_preflight_invalid_count"),
                              (["0|"], "grandfather_preflight_invalid_count"),
                              (["0|0"] * 2,
                               "grandfather_preflight_invalid_count")):
            with self.subTest(counts=counts):
                self.server.connect = [True] * 9
                self.server.counts = counts
                self.server.log.clear()
                self.assert_refused("apply", ex.EXIT_REFUSED, label)


class CliTests(unittest.TestCase):
    def assert_usage(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = ex.main(list(args))
        self.assertEqual(code, mr.EXIT_USAGE, args)
        self.assertNotIn("hunter2", out.getvalue() + err.getvalue())

    def test_bad_arguments_are_refused_without_echo(self):
        target = ["--container", "c", "--database", "d"]
        for args in (
                [], ["apply"], ["down", *target], ["verify", *target],
                *([option, *target] for option in (
                    "--force", "--skip", "--baseline", "--repair")),
                ["--password", SECRET, *target], ["--dsn=" + SECRET, *target],
                [*target, "--database", "e"],
                ["--container", "c", "--database", SECRET],
                ["--container", "c", "--database", "host=x password=hunter2"],
                ["--container", "-e hunter2", "--database", "d"],
                ["--container=--privileged", "--database", "d"],
                ["--container", "", "--database", "d"]):
            with self.subTest(args=args):
                self.assert_usage(*args)

    def test_connects_as_the_migrator_over_the_container_socket(self):
        argv = ex.container_psql("abc", "duovault")
        self.assertEqual(argv[:6],
                         ["docker", "exec", "-i", "--user", "postgres", "abc"])
        self.assertEqual(argv[argv.index("-U") + 1], "duetvault_migrator")
        self.assertEqual(argv[argv.index("-h") + 1], "/var/run/postgresql")
        self.assertIn("ON_ERROR_STOP=1", argv)


class SessionTests(unittest.TestCase):
    """The real pipe handling, with a stand-in for psql."""

    ECHO = ("import sys\n"
            "for line in sys.stdin:\n"
            "    if line.startswith('\\\\warn '):\n"
            "        print(line[6:], end='', file=sys.stderr, flush=True)\n"
            "    elif line.startswith('\\\\echo '):\n"
            "        print(line[6:], end='', flush=True)\n")

    def session(self, program):
        session = ex.Session([sys.executable, "-c", program])
        self.addCleanup(session.close)
        return session

    def test_rows_and_messages(self):
        session = self.session(
            "import sys\n"
            "print('a|b', flush=True)\n"
            "print('psql: noise\\nWARNING:  25001: nested\\nLOCATION:  x',"
            " file=sys.stderr, flush=True)\n" + self.ECHO)
        self.assertEqual(session.exchange("SELECT 1;"),
                         (["a|b"], [("WARNING", "25001", "nested")]))
        self.assertEqual(session.send("SELECT 1;"), [])

    def test_warning_outside_a_migration_file_is_refused(self):
        session = self.session(
            "import sys\nprint('WARNING:  01000: odd', file=sys.stderr,"
            " flush=True)\n" + self.ECHO)
        with self.assertRaises(ex.UnexpectedMessageError):
            session.send("SELECT 1;")

    def test_error_codes(self):
        def end(line, code):
            return ("import sys\nsys.stdin.readline()\n"
                    "print('x' * 200000, file=sys.stderr)\n"
                    "print(%r, file=sys.stderr)\nsys.exit(%d)" % (line, code))

        with self.assertRaisesRegex(ex.StatementError, "42601: syntax"):
            self.session(end("ERROR:  42601: syntax", 3)).send("x")
        with self.assertRaises(ex.StatementError) as caught:
            self.session(end("ERROR:  23505: " + SECRET, 3)).send("x")
        self.assertNotIn("hunter2", str(caught.exception))
        for line, code in (("FATAL:  57P01: terminating", 2),
                           ("ERROR:  42601: syntax", 137),
                           ("ERROR:  42601: syntax", 0), ("", 3)):
            with self.subTest(line=line, code=code):
                with self.assertRaises(ex.ConnectionLostError):
                    self.session(end(line, code)).send("x")

    def test_missing_client(self):
        with self.assertRaises(ex.ConnectError):
            ex.Session(["/nonexistent/psql"])

    def test_child_environment_is_an_allowlist(self):
        with mock.patch.dict(os.environ, {
                "PGPASSWORD": "hunter2", "PGHOST": "remote",
                "PGOPTIONS": "-c x=y", "POSTGRES_PASSWORD": "hunter2",
                "DOCKER_HOST": "unix:///x"}):
            session = self.session(
                "import os\nprint(','.join(sorted(os.environ)), flush=True)\n"
                + self.ECHO)
        names = set(session.send("x")[0].split(","))
        self.assertIn("DOCKER_HOST", names)
        # Python and macOS add their own LC_CTYPE/__CF names.
        self.assertFalse({n for n in names if n.startswith(("PG", "POSTGRES"))})


if __name__ == "__main__":
    unittest.main()
