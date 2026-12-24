#!/usr/bin/env python3
"""Tests for migration_runner.py (stdlib unittest, temp dirs only).

Run: python3 -m unittest backend.db.test_migration_runner
 or: python3 backend/db/test_migration_runner.py
No database, socket or credential is involved anywhere.
"""

import ast
import contextlib
import hashlib
import io
import json
import os
import signal
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import migration_runner as mr

VALID = b"-- a migration\nBEGIN;\nSELECT 1;\nCOMMIT;\n"


def write(directory, name, data=VALID):
    path = Path(directory) / name
    path.write_bytes(data)
    return path


def applied_for(migration, **overrides):
    row = {
        "version": migration.version,
        "name": migration.name,
        "sha256": migration.sha256,
    }
    row.update(overrides)
    return mr.AppliedMigration(**row)


@contextlib.contextmanager
def no_hang(seconds=5):
    """Fail (instead of hanging the suite) if a FIFO open blocks."""
    def handler(signum, frame):
        raise TimeoutError("operation hung (FIFO open blocked?)")
    previous = signal.signal(signal.SIGALRM, handler)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


class DiscoveryTests(unittest.TestCase):
    def test_real_migrations_are_contiguous_0001_to_0032(self):
        directory = Path(__file__).resolve().parent / "migrations"
        files = mr.discover_migrations(directory)
        self.assertEqual([f.version for f in files], list(range(1, 33)))
        self.assertEqual(files[0].name, "0001_foundation.sql")
        self.assertEqual(files[-1].name,
                         "0032_device_registry_last_operation_axes.sql")
        for migration in files:
            self.assertRegex(migration.sha256, r"^[0-9a-f]{64}$")
            self.assertGreater(migration.size_bytes, 0)

    def test_numeric_order_and_checksums(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "0002_second.sql")
            write(tmp, "0001_first.sql", b"BEGIN;\nSELECT 2;\nCOMMIT;\n")
            files = mr.discover_migrations(tmp)
            self.assertEqual([f.version for f in files], [1, 2])
            self.assertEqual(
                files[0].sha256,
                hashlib.sha256(b"BEGIN;\nSELECT 2;\nCOMMIT;\n").hexdigest())

    def test_gap_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "0001_first.sql")
            write(tmp, "0003_third.sql")
            with self.assertRaises(mr.VersionGapError):
                mr.discover_migrations(tmp)

    def test_duplicate_version_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "0001_first.sql")
            write(tmp, "0001_again.sql")
            with self.assertRaises(mr.DuplicateVersionError):
                mr.discover_migrations(tmp)

    def test_zero_version_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "0000_roles.sql")
            write(tmp, "0001_first.sql")
            with self.assertRaises(mr.ZeroVersionError):
                mr.discover_migrations(tmp)

    def test_not_starting_at_0001_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "0002_second.sql")
            with self.assertRaises(mr.MissingFirstVersionError):
                mr.discover_migrations(tmp)

    def test_empty_directory_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(mr.MissingFirstVersionError):
                mr.discover_migrations(tmp)

    def test_bad_sql_names_fail(self):
        for name in ("1_first.sql", "00001_first.sql", "0001_First.sql",
                     "0001-first.sql", "0001__first.sql", "0001_.sql",
                     "first.sql", "0001_first.SQL"):
            with tempfile.TemporaryDirectory() as tmp:
                write(tmp, name)
                with self.assertRaises(
                        (mr.InvalidMigrationNameError,
                         mr.UnexpectedEntryError), msg=name):
                    mr.discover_migrations(tmp)

    def test_non_sql_entry_and_subdirectory_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "0001_first.sql")
            write(tmp, "README.md", b"hi\n")
            with self.assertRaises(mr.UnexpectedEntryError):
                mr.discover_migrations(tmp)
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "0001_first.sql")
            (Path(tmp) / "nested").mkdir()
            write(Path(tmp) / "nested", "0002_second.sql")
            with self.assertRaises(mr.UnexpectedEntryError):
                mr.discover_migrations(tmp)

    def test_symlink_file_and_directory_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = write(tmp, "0001_first.sql")
            os.symlink(target, Path(tmp) / "0002_second.sql")
            with self.assertRaises(mr.SymlinkMigrationError):
                mr.discover_migrations(tmp)
        with tempfile.TemporaryDirectory() as tmp:
            real = Path(tmp) / "real"
            real.mkdir()
            write(real, "0001_first.sql")
            link = Path(tmp) / "link"
            os.symlink(real, link)
            with self.assertRaises(mr.SymlinkMigrationError):
                mr.discover_migrations(link)

    def test_parent_symlink_is_documented_residual(self):
        # F5: only the migrations directory itself and its entries
        # must not be symlinks; a symlinked parent component of the
        # operator-supplied path is a documented residual (the G1
        # executor must resolve and pin the directory).
        with tempfile.TemporaryDirectory() as tmp:
            real = Path(tmp) / "real"
            (real / "migrations").mkdir(parents=True)
            write(real / "migrations", "0001_first.sql")
            link = Path(tmp) / "link"
            os.symlink(real, link)
            files = mr.discover_migrations(link / "migrations")
            self.assertEqual([f.version for f in files], [1])

    def test_fifo_entry_fails_without_hanging(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "0001_first.sql")
            os.mkfifo(Path(tmp) / "0002_second.sql")
            with no_hang(), self.assertRaises(mr.UnexpectedEntryError):
                mr.discover_migrations(tmp)
            # Direct read path (entry swapped after listing): the
            # O_NONBLOCK open must not block, fstat rejects it.
            with no_hang(), self.assertRaises(mr.UnexpectedEntryError):
                mr._read_regular_file(Path(tmp) / "0002_second.sql",
                                      "0002_second.sql")

    def test_filename_with_trailing_newline_fails(self):
        # $ in a regex matches before a trailing newline; the name
        # check must not (fullmatch).
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "0001_first.sql\n")
            with self.assertRaises(mr.UnexpectedEntryError):
                mr.discover_migrations(tmp)
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "0001_first\n.sql")
            with self.assertRaises(mr.InvalidMigrationNameError):
                mr.discover_migrations(tmp)

    def test_missing_directory_is_io_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(mr.MigrationIOError):
                mr.discover_migrations(Path(tmp) / "nope")


class ValidateFileBytesTests(unittest.TestCase):
    def validate(self, data, name="0001_first.sql"):
        return mr.validate_file_bytes(name, data)

    def test_valid_returns_raw_sha256(self):
        self.assertEqual(self.validate(VALID),
                         hashlib.sha256(VALID).hexdigest())

    def test_plpgsql_end_inside_dollar_quote_is_allowed(self):
        data = (b"BEGIN;\nCREATE FUNCTION app.f() RETURNS void AS $$\n"
                b"BEGIN\n    PERFORM 1;\nEND;\n$$ LANGUAGE plpgsql;\n"
                b"COMMIT;\n")
        self.validate(data)

    def test_each_envelope_violation_is_distinct(self):
        cases = [
            (b"", mr.EmptyMigrationFileError),
            (b"\xef\xbb\xbf" + VALID, mr.BomError),
            (VALID.replace(b"\n", b"\r\n"), mr.CarriageReturnError),
            (VALID.replace(b"SELECT", b"SEL\x00ECT"), mr.NulByteError),
            (b"BEGIN;\nSELECT '\xff';\nCOMMIT;\n", mr.InvalidUtf8Error),
            (VALID.rstrip(b"\n"), mr.MissingFinalNewlineError),
            (b"SELECT 1;\nCOMMIT;\n", mr.BeginCountError),
            (b"BEGIN;\nBEGIN;\nSELECT 1;\nCOMMIT;\n", mr.BeginCountError),
            (b"BEGIN;\nSELECT 1;\n", mr.CommitCountError),
            (b"BEGIN;\nSELECT 1;\nCOMMIT;\nCOMMIT;\n",
             mr.CommitCountError),
            (b"BEGIN;\nSELECT 1;\nCOMMIT;\n-- trailing\n",
             mr.CommitNotLastError),
            (b"BEGIN;\nSELECT 1;\nROLLBACK;\nCOMMIT;\n",
             mr.RollbackForbiddenError),
            (b"BEGIN;\nSELECT 1;\nEND;\nCOMMIT;\n",
             mr.EndStatementForbiddenError),
            (b"BEGIN;\n\\echo hi\nCOMMIT;\n", mr.PsqlMetaCommandError),
            (b"BEGIN WORK;\nSELECT 1;\nCOMMIT;\n",
             mr.ForbiddenTransactionControlError),
            (b"BEGIN;\nSELECT 1;\nCOMMIT WORK;\n",
             mr.ForbiddenTransactionControlError),
        ]
        for data, error in cases:
            with self.assertRaises(error, msg=repr(data)):
                self.validate(data)

    def test_transaction_control_bypass_spellings_are_rejected(self):
        # Reviewer F1 regressions: every spelling that used to slip
        # past the envelope must fail closed.
        cases = [
            # (a) END with ';' split onto the next line
            (b"BEGIN;\nSELECT 1;\nEND\n;\nCOMMIT;\n",
             mr.EndStatementForbiddenError),
            (b"BEGIN;\nSELECT 1;\nEND\nWORK;\nCOMMIT;\n",
             mr.EndStatementForbiddenError),
            # (b) block-comment prefix hiding COMMIT mid-file
            (b"BEGIN;\n/*x*/ COMMIT;\nSELECT 1;\nCOMMIT;\n",
             mr.ForbiddenTransactionControlError),
            (b"BEGIN;\n/*x\ny*/ COMMIT;\nCOMMIT;\n",
             mr.ForbiddenTransactionControlError),
            # (c) START TRANSACTION mid-line / split / comment prefix
            (b"BEGIN;\nSELECT 1; START TRANSACTION;\nCOMMIT;\n",
             mr.ForbiddenTransactionControlError),
            (b"BEGIN;\nSTART\nTRANSACTION;\nCOMMIT;\n",
             mr.ForbiddenTransactionControlError),
            (b"BEGIN;\n/*x*/ START TRANSACTION;\nCOMMIT;\n",
             mr.ForbiddenTransactionControlError),
            # (d) ABORT with ';' split onto the next line
            (b"BEGIN;\nABORT\n;\nCOMMIT;\n",
             mr.RollbackForbiddenError),
            (b"BEGIN;\nSELECT 1; ABORT;\nCOMMIT;\n",
             mr.RollbackForbiddenError),
            (b"BEGIN;\n/*x*/ ABORT WORK;\nCOMMIT;\n",
             mr.RollbackForbiddenError),
            # (e) dollar quote never closed at EOF
            (b"BEGIN;\nDO $$\nBEGIN\nEND;\nCOMMIT;\n",
             mr.UnterminatedDollarQuoteError),
            (b"BEGIN;\nDO $func$\nBEGIN\nEND;\n$$;\nCOMMIT;\n",
             mr.UnterminatedDollarQuoteError),
            # other variants at statement position
            (b"BEGIN;\nSELECT 1; BEGIN READ ONLY;\nCOMMIT;\n",
             mr.ForbiddenTransactionControlError),
            (b"BEGIN;\nCOMMIT AND CHAIN;\nCOMMIT;\n",
             mr.ForbiddenTransactionControlError),
            (b"BEGIN\n;\nSELECT 1;\nCOMMIT;\n",
             mr.ForbiddenTransactionControlError),
            (b"BEGIN;\nSELECT 1;\nCOMMIT\n;\n",
             mr.ForbiddenTransactionControlError),
            # COMMIT/ABORT inside a dollar-quoted body, any spelling
            (b"BEGIN;\nDO $$\nBEGIN\nCOMMIT;\nEND;\n$$;\nCOMMIT;\n",
             mr.ForbiddenTransactionControlError),
            (b"BEGIN;\nDO $$\nBEGIN\n/*x*/ COMMIT;\nEND;\n$$;\n"
             b"COMMIT;\n",
             mr.ForbiddenTransactionControlError),
            (b"BEGIN;\nDO $$\nBEGIN\nCOMMIT\n;\nEND;\n$$;\nCOMMIT;\n",
             mr.ForbiddenTransactionControlError),
            (b"BEGIN;\nDO $$\nBEGIN\nABORT;\nEND;\n$$;\nCOMMIT;\n",
             mr.RollbackForbiddenError),
        ]
        for data, error in cases:
            with self.subTest(data=data):
                with self.assertRaises(error):
                    self.validate(data)

    def test_begin_commit_inside_dollar_or_comment_are_not_counted(self):
        # (f) BEGIN; only inside a dollar-quoted body: no envelope
        # BEGIN at top level.
        with self.assertRaises(mr.BeginCountError):
            self.validate(
                b"DO $$\nBEGIN;\nEND;\n$$;\nCOMMIT;\n")
        # (g) BEGIN; only inside a block comment (incl. nested).
        with self.assertRaises(mr.BeginCountError):
            self.validate(b"/*\nBEGIN;\n*/\nSELECT 1;\nCOMMIT;\n")
        with self.assertRaises(mr.BeginCountError):
            self.validate(
                b"/* outer /* inner */\nBEGIN;\n*/\nCOMMIT;\n")
        # COMMIT; only inside a block comment.
        with self.assertRaises(mr.CommitCountError):
            self.validate(b"BEGIN;\nSELECT 1;\n/*\nCOMMIT;\n*/\n")
        # A $$ inside a comment/string opens nothing, and BEGIN;
        # inside a string is not an envelope line.
        with self.assertRaises(mr.BeginCountError):
            self.validate(
                b"-- $$\nSELECT 'BEGIN;';\nCOMMIT;\n")

    def test_legitimate_forms_still_pass(self):
        # END; and BEGIN; inside a plpgsql body are block structure
        # (BEGIN; there is not counted as a second envelope BEGIN).
        self.validate(
            b"BEGIN;\nDO $$\nBEGIN;\nPERFORM 1;\nEND;\n$$;\n"
            b"COMMIT;\n")
        # Tagged dollar quote.
        self.validate(
            b"BEGIN;\nCREATE FUNCTION app.f() RETURNS void AS $func$\n"
            b"BEGIN\n    PERFORM 1;\nEND;\n$func$ LANGUAGE plpgsql;\n"
            b"COMMIT;\n")
        # COMMIT; inside a block comment does not count and does
        # not forbid; neither do keyword mentions in comments or
        # string literals.
        self.validate(
            b"BEGIN;\n/*\nCOMMIT;\n*/\n-- start transaction, abort\n"
            b"SELECT 'start transaction';\nCOMMIT;\n")
        # CASE ... END alone on a line in top-level code (the real
        # migrations have this in CHECK constraints).
        self.validate(
            b"BEGIN;\nSELECT CASE WHEN x THEN 1\nEND\nFROM t;\n"
            b"COMMIT;\n")
        # 'commit;' in a line comment is not transaction control.
        self.validate(
            b"BEGIN;\n-- present by commit; without this\n"
            b"SELECT 1;\nCOMMIT;\n")

    def test_checksum_changes_with_any_byte_including_comment(self):
        changed_comment = VALID.replace(b"a migration", b"a migratioo")
        changed_code = VALID.replace(b"SELECT 1", b"SELECT 2")
        self.assertNotEqual(self.validate(VALID),
                            self.validate(changed_comment))
        self.assertNotEqual(self.validate(VALID),
                            self.validate(changed_code))

    def test_rename_keeps_checksum_but_is_name_drift_in_plan(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "0001_renamed.sql")
            files = mr.discover_migrations(tmp)
        self.assertEqual(files[0].sha256,
                         hashlib.sha256(VALID).hexdigest())
        applied = [mr.AppliedMigration(1, "0001_original.sql",
                                       files[0].sha256)]
        with self.assertRaises(mr.AppliedNameMismatchError):
            mr.plan_migrations(files, applied)


class SecurityEnvelopeRegressionTests(unittest.TestCase):
    """Security BLOCK regressions: envelope bypasses that broke
    atomicity (control-char whitespace, identifier '$' phase
    confusion, two-phase commit) plus the secondary findings."""

    def validate(self, data, name="0001_first.sql"):
        return mr.validate_file_bytes(name, data)

    def test_c0_controls_before_txn_keywords_are_rejected(self):
        # \f is whitespace to PostgreSQL, \v too from PG17: both
        # used to slip a real END;/COMMIT; past the [ \t]* anchor.
        for data in (
                b"BEGIN;\nSELECT 1;\n\x0cEND;\nSELECT 2;\nCOMMIT;\n",
                b"BEGIN;\nSELECT 1;\n\x0bCOMMIT;\nSELECT 2;\nCOMMIT;\n",
                b"BEGIN;\n\x0cABORT;\nCOMMIT;\n",
                b"BEGIN;\nSELECT 1;\x0cEND;\nCOMMIT;\n",
                # Any other C0 control, anywhere (string/comment too).
                b"BEGIN;\nSELECT '\x01';\nCOMMIT;\n",
                b"BEGIN;\n-- \x0e\nSELECT 1;\nCOMMIT;\n",
                b"BEGIN;\nSELECT 1;\x1f\nCOMMIT;\n"):
            with self.subTest(data=data):
                with self.assertRaises(mr.ControlCharacterError):
                    self.validate(data)
        # Tab stays allowed.
        self.validate(b"BEGIN;\n\tSELECT 1;\nCOMMIT;\n")

    def test_identifier_dollar_does_not_open_dollar_quote(self):
        # a$$ / a$fn$ is one identifier to PostgreSQL; the lexer
        # used to open a dollar quote there and mask the END;
        # between it and the next real delimiter as body text.
        for data in (
                b"BEGIN;\nSELECT 1 AS a$$;\nEND;\nSELECT $$x$$;\n"
                b"SELECT 2 AS b$$;\nCOMMIT;\n",
                b"BEGIN;\nSELECT 1 AS a$fn$;\nEND;\n"
                b"SELECT $fn$x$fn$;\nSELECT 2 AS b$fn$;\nCOMMIT;\n",
                # Unicode identifier character before the '$$'.
                "BEGIN;\nSELECT 1 AS é$$;\nEND;\nSELECT $$x$$;\n"
                "SELECT 2 AS b$$;\nCOMMIT;\n".encode("utf-8")):
            with self.subTest(data=data):
                with self.assertRaises(mr.EndStatementForbiddenError):
                    self.validate(data)
        # Same phase confusion inside a DO body hiding COMMIT;.
        with self.assertRaises(mr.ForbiddenTransactionControlError):
            self.validate(
                b"BEGIN;\nDO $$\nBEGIN\n"
                b"PERFORM (SELECT 1 AS a$inner$);\nCOMMIT;\n"
                b"PERFORM $inner$x$inner$;\n"
                b"PERFORM (SELECT 2 AS b$inner$);\n"
                b"END;\n$$;\nCOMMIT;\n")
        # The identifier itself is legitimate without the END;.
        self.validate(
            b"BEGIN;\nSELECT 1 AS a$$;\nSELECT $$x$$;\nCOMMIT;\n")
        # A Unicode dollar tag is a real dollar quote.
        self.validate("BEGIN;\nSELECT $é$x$é$;\nCOMMIT;\n"
                      .encode("utf-8"))

    def test_two_phase_commit_is_rejected_everywhere(self):
        cases = [
            b"BEGIN;\nPREPARE TRANSACTION 'x';\nCOMMIT;\n",
            b"BEGIN;\nprepare\ntransaction 'x';\nCOMMIT;\n",
            b"BEGIN;\nPREPARE /*x*/ TRANSACTION 'x';\nCOMMIT;\n",
            b"BEGIN;\nSELECT 1; COMMIT PREPARED 'x';\nCOMMIT;\n",
            b"BEGIN;\nCOMMIT\nPREPARED 'x';\nCOMMIT;\n",
            b"BEGIN;\nDO $$\nBEGIN\nPREPARE TRANSACTION 'x';\n"
            b"END;\n$$;\nCOMMIT;\n",
            b"BEGIN;\nDO $$\nBEGIN\nCOMMIT PREPARED 'x';\n"
            b"END;\n$$;\nCOMMIT;\n",
        ]
        for data in cases:
            with self.subTest(data=data):
                with self.assertRaises(
                        mr.TwoPhaseCommitForbiddenError):
                    self.validate(data)
        # ROLLBACK PREPARED hits the anywhere-ROLLBACK rule first.
        with self.assertRaises(mr.RollbackForbiddenError):
            self.validate(
                b"BEGIN;\nROLLBACK PREPARED 'x';\nCOMMIT;\n")
        # A prepared statement and comment/string mentions pass.
        self.validate(b"BEGIN;\nPREPARE stmt AS SELECT 1;\nCOMMIT;\n")
        self.validate(
            b"BEGIN;\n-- commit prepared, prepare transaction\n"
            b"SELECT 'prepare transaction';\nCOMMIT;\n")

    def test_session_state_statements_are_rejected(self):
        cases = [
            b"BEGIN;\nSELECT pg_advisory_unlock_all();\nCOMMIT;\n",
            b"BEGIN;\nSELECT pg_catalog.pg_advisory_unlock(1);\n"
            b"COMMIT;\n",
            # Quoted identifier / comment mention: raw-text scan.
            b'BEGIN;\nSELECT "pg_advisory_unlock_all"();\nCOMMIT;\n',
            b"BEGIN;\n-- pg_advisory_unlock_all\nSELECT 1;\nCOMMIT;\n",
            b"BEGIN;\nSET ROLE duetvault_app;\nCOMMIT;\n",
            b"BEGIN;\nset local role none;\nCOMMIT;\n",
            b"BEGIN;\nSET SESSION AUTHORIZATION duetvault_app;\n"
            b"COMMIT;\n",
            b"BEGIN;\nRESET ALL;\nCOMMIT;\n",
            b"BEGIN;\nRESET ROLE;\nCOMMIT;\n",
            b"BEGIN;\nDISCARD ALL;\nCOMMIT;\n",
            b"BEGIN;\nCOPY t FROM STDIN;\nCOMMIT;\n",
            b"BEGIN;\nCOPY t TO PROGRAM 'id';\nCOMMIT;\n",
            b"BEGIN;\nCOPY t FROM '/tmp/x';\nCOMMIT;\n",
            # Inside a DO body too.
            b"BEGIN;\nDO $$\nBEGIN\nSET ROLE duetvault_app;\n"
            b"END;\n$$;\nCOMMIT;\n",
            b"BEGIN;\nDO $$\nBEGIN\nCOPY t FROM STDIN;\n"
            b"END;\n$$;\nCOMMIT;\n",
        ]
        for data in cases:
            with self.subTest(data=data):
                with self.assertRaises(
                        mr.ForbiddenSessionStatementError):
                    self.validate(data)
        # Mentions in comments/strings stay allowed (0019 mentions
        # SET ROLE in comments; discovery of the real files is the
        # standing proof).
        self.validate(
            b"BEGIN;\n-- SET ROLE duetvault_owner, RESET ALL\n"
            b"SELECT 'copy t from stdin';\nCOMMIT;\n")

    def test_backslash_in_code_context_is_rejected(self):
        for data in (b"BEGIN;\nSELECT 1; \\! id\nCOMMIT;\n",
                     b"BEGIN;\nSELECT 1;\\connect other\nCOMMIT;\n"):
            with self.subTest(data=data):
                with self.assertRaises(mr.PsqlMetaCommandError):
                    self.validate(data)
        # Backslash in a string literal / comment / dollar body
        # string is not a meta-command.
        self.validate(b"BEGIN;\nSELECT '\\x00'::bytea;\nCOMMIT;\n")
        self.validate(b"BEGIN;\nSELECT 1; -- \\! id\nCOMMIT;\n")
        self.validate(
            b"BEGIN;\nDO $$\nBEGIN\nPERFORM '\\d';\nEND;\n$$;\n"
            b"COMMIT;\n")

    def test_migration_size_cap_is_two_mib(self):
        self.assertEqual(mr.MAX_MIGRATION_BYTES, 2 * 1024 * 1024)
        data = b"BEGIN;\n--" + b"x" * mr.MAX_MIGRATION_BYTES \
            + b"\nCOMMIT;\n"
        with self.assertRaises(mr.MigrationTooLargeError):
            self.validate(data)

    def test_catalog_fact_type_confusion_fails_closed(self):
        files = (mr.MigrationFile(1, "0001_first.sql", "a" * 64),)
        for state, app in ((0, 1), ("false", "true"), (0.0, 1.0),
                           ([], [1]), (False, 1), (0, True)):
            with self.subTest(state=state, app=app):
                with self.assertRaises(mr.InvalidAppliedStateError):
                    mr.plan_migrations(
                        files, [], state_table_exists=state,
                        app_schema_exists=app)
                with self.assertRaises(mr.InvalidAppliedStateError):
                    mr.assert_no_baseline(state, app, 0)
        with self.assertRaises(mr.InvalidAppliedStateError):
            mr.assert_no_baseline(False, True, "0")
        # Real booleans keep their meaning.
        with self.assertRaises(mr.BaselineForbiddenError):
            mr.plan_migrations(files, [], state_table_exists=False,
                               app_schema_exists=True)

    def test_applied_json_content_is_never_echoed(self):
        secret = "s3cr3t-value-12345"
        documents = [
            '{"applied_migrations": [], "%s": 1}' % secret,
            '[{"version": 1, "name": "0001_first.sql",'
            ' "sha256": "%s", "%s": 1}]' % ("a" * 64, secret),
            '{"applied_migrations": [], "applied_migrations": [],'
            ' "%s": 1}' % secret,
            '[{"version": 1, "name": "%s", "sha256": "%s"}]'
            % (secret, "a" * 64),
            '[{"version": 1, "name": "0001_first.sql",'
            ' "sha256": "%s"}]' % secret,
            '[{"version": "%s", "name": "0001_first.sql",'
            ' "sha256": "%s"}]' % (secret, "a" * 64),
        ]
        for text in documents:
            with self.subTest(text=text):
                with self.assertRaises(
                        mr.InvalidAppliedStateError) as caught:
                    mr.parse_applied_json(text)
                self.assertNotIn(secret, str(caught.exception))
        # And through the CLI into stderr.
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp) / "migrations"
            directory.mkdir()
            write(directory, "0001_first.sql")
            export = Path(tmp) / "applied.json"
            export.write_text(
                '{"applied_migrations": [], "%s": 1}' % secret)
            stdout, stderr = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout), \
                    contextlib.redirect_stderr(stderr):
                code = mr.main(
                    ["verify", "--migrations-dir", str(directory),
                     "--applied-json", str(export)])
            self.assertEqual(code, mr.EXIT_INVALID)
            self.assertNotIn(secret, stderr.getvalue())

    def test_empty_cli_option_values_are_usage_errors(self):
        for argv in (["--applied-json="], ["--migrations-dir="],
                     ["plan", "--applied-json="],
                     ["verify", "--applied-json="],
                     ["verify", "--migrations-dir=",
                      "--applied-json", "x.json"]):
            stdout, stderr = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout), \
                    contextlib.redirect_stderr(stderr):
                code = mr.main(argv)
            self.assertEqual(code, mr.EXIT_USAGE, msg=str(argv))
            self.assertEqual(stdout.getvalue(), "")


class PlanTests(unittest.TestCase):
    def setUp(self):
        self.files = tuple(
            mr.MigrationFile(version, "%04d_step_%d.sql" % (version, version),
                             "%064x" % version)
            for version in (1, 2, 3))

    def test_exact_prefix_leaves_pending(self):
        plan = mr.plan_migrations(
            self.files, [applied_for(self.files[0]),
                         applied_for(self.files[1])])
        self.assertEqual([f.version for f in plan.applied_files], [1, 2])
        self.assertEqual([f.version for f in plan.pending], [3])

    def test_all_applied_leaves_empty_pending(self):
        plan = mr.plan_migrations(
            self.files, [applied_for(f) for f in self.files])
        self.assertEqual(plan.pending, ())

    def test_nothing_applied_leaves_everything_pending(self):
        plan = mr.plan_migrations(self.files, [])
        self.assertEqual(len(plan.pending), 3)

    def test_checksum_drift_fails(self):
        applied = [applied_for(self.files[0], sha256="f" * 64)]
        with self.assertRaises(mr.ChecksumDriftError):
            mr.plan_migrations(self.files, applied)

    def test_missing_applied_file_fails(self):
        applied = [applied_for(f) for f in self.files]
        applied.append(mr.AppliedMigration(4, "0004_step_4.sql",
                                           "%064x" % 4))
        with self.assertRaises(mr.MissingAppliedFileError):
            mr.plan_migrations(self.files, applied)

    def test_unknown_applied_name_fails(self):
        applied = [mr.AppliedMigration(1, "0001_unknown.sql",
                                       self.files[0].sha256)]
        with self.assertRaises(mr.AppliedNameMismatchError):
            mr.plan_migrations(self.files, applied)

    def test_non_prefix_applied_fails(self):
        for applied in ([applied_for(self.files[1])],
                        [applied_for(self.files[0]),
                         applied_for(self.files[2])],
                        [applied_for(self.files[1]),
                         applied_for(self.files[0])]):
            with self.assertRaises(mr.NonPrefixAppliedError):
                mr.plan_migrations(self.files, applied)

    def test_duplicate_applied_fails(self):
        applied = [applied_for(self.files[0]), applied_for(self.files[0])]
        with self.assertRaises(mr.DuplicateAppliedMigrationError):
            mr.plan_migrations(self.files, applied)

    def test_invalid_file_sequence_fails(self):
        with self.assertRaises(mr.InvalidMigrationSetError):
            mr.plan_migrations(self.files[1:], [])
        with self.assertRaises(mr.InvalidMigrationSetError):
            mr.plan_migrations(list(reversed(self.files)), [])

    def test_baseline_is_forbidden(self):
        with self.assertRaises(mr.BaselineForbiddenError):
            mr.plan_migrations(self.files, [], state_table_exists=False,
                               app_schema_exists=True)
        with self.assertRaises(mr.InconsistentStateError):
            mr.plan_migrations(self.files, [applied_for(self.files[0])],
                               state_table_exists=False,
                               app_schema_exists=False)
        # Fresh database and resumed fresh database both plan fine.
        mr.plan_migrations(self.files, [], state_table_exists=False,
                           app_schema_exists=False)
        mr.plan_migrations(self.files, [], state_table_exists=True,
                           app_schema_exists=False)

    def test_migration_schema_fact_is_inconsistent_state(self):
        # Schema migration present, state table absent: never
        # completed by creating the missing half.
        with self.assertRaises(mr.InconsistentStateError):
            mr.plan_migrations(self.files, [],
                               state_table_exists=False,
                               app_schema_exists=False,
                               migration_schema_exists=True)
        with self.assertRaises(mr.InconsistentStateError):
            mr.assert_no_baseline(False, False, 0,
                                  migration_schema_exists=True)
        # State table reported without its schema is likewise
        # inconsistent, even with a full-looking applied prefix.
        with self.assertRaises(mr.InconsistentStateError):
            mr.plan_migrations(
                self.files,
                [applied_for(f) for f in self.files],
                state_table_exists=True, app_schema_exists=True,
                migration_schema_exists=False)
        # The only creation shape (all three facts False, applied
        # empty) and the resume shape both plan fine; the executor
        # still runs STATE_INVENTORY_ASSERT_SQL before trusting
        # rows in the resume shape.
        mr.plan_migrations(self.files, [], state_table_exists=False,
                           app_schema_exists=False,
                           migration_schema_exists=False)
        mr.plan_migrations(self.files, [], state_table_exists=True,
                           app_schema_exists=False,
                           migration_schema_exists=True)
        # Type confusion on the third fact fails closed too.
        for bad in (0, 1, "false", "true", [], [1]):
            with self.subTest(migration_schema_exists=bad):
                with self.assertRaises(mr.InvalidAppliedStateError):
                    mr.plan_migrations(
                        self.files, [], state_table_exists=False,
                        app_schema_exists=False,
                        migration_schema_exists=bad)

    def test_state_and_app_with_empty_ledger_is_inconsistent(self):
        # app can only exist after 0001 committed with its state
        # row: state + app + empty ledger is planted/truncated
        # state, never a resume.  With and without the
        # migration-schema fact, and via assert_no_baseline.
        for kwargs in (
                {"state_table_exists": True,
                 "app_schema_exists": True,
                 "migration_schema_exists": True},
                {"state_table_exists": True,
                 "app_schema_exists": True}):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(
                        mr.InconsistentStateError) as caught:
                    mr.plan_migrations(self.files, [], **kwargs)
                self.assertEqual(caught.exception.code,
                                 "inconsistent_state")
        for args, kwargs in (
                ((True, True, 0),
                 {"migration_schema_exists": True}),
                ((True, True, 0), {})):
            with self.assertRaises(
                    mr.InconsistentStateError) as caught:
                mr.assert_no_baseline(*args, **kwargs)
            self.assertEqual(caught.exception.code,
                             "inconsistent_state")
        # Resume shape: state present, app absent, ledger empty
        # plans with every version pending.
        plan = mr.plan_migrations(
            self.files, [], state_table_exists=True,
            app_schema_exists=False, migration_schema_exists=True)
        self.assertEqual(plan.applied, ())
        self.assertEqual([f.version for f in plan.pending], [1, 2, 3])
        # State + app with a real prefix plans the rest; with the
        # full ledger pending is empty.
        plan = mr.plan_migrations(
            self.files, [applied_for(self.files[0])],
            state_table_exists=True, app_schema_exists=True,
            migration_schema_exists=True)
        self.assertEqual([f.version for f in plan.pending], [2, 3])
        plan = mr.plan_migrations(
            self.files, [applied_for(f) for f in self.files],
            state_table_exists=True, app_schema_exists=True,
            migration_schema_exists=True)
        self.assertEqual(plan.pending, ())
        # Fresh shape plans everything pending.
        plan = mr.plan_migrations(
            self.files, [], state_table_exists=False,
            app_schema_exists=False, migration_schema_exists=False)
        self.assertEqual([f.version for f in plan.pending], [1, 2, 3])
        # App without state stays its own error, not inconsistent.
        with self.assertRaises(mr.BaselineForbiddenError) as caught:
            mr.plan_migrations(self.files, [],
                               state_table_exists=False,
                               app_schema_exists=True)
        self.assertEqual(caught.exception.code, "baseline_forbidden")
        self.assertNotIsInstance(caught.exception,
                                 mr.InconsistentStateError)


class ContractConstantTests(unittest.TestCase):
    def test_advisory_lock_key_derivation_is_pinned(self):
        digest = hashlib.sha256(
            b"duetvault:migration-runner:v1").digest()
        derived = int.from_bytes(digest[:8], "big", signed=True)
        self.assertEqual(mr.ADVISORY_LOCK_KEY, derived)
        self.assertEqual(mr.ADVISORY_LOCK_KEY, 2276133293282926388)
        joined = "\n".join(mr.SESSION_SETUP_STATEMENTS)
        self.assertIn("pg_try_advisory_lock(2276133293282926388)", joined)
        self.assertNotIn("pg_advisory_lock",
                         joined.replace("pg_try_advisory_lock", ""))

    def test_session_setup_contract(self):
        joined = "\n".join(mr.SESSION_SETUP_STATEMENTS)
        self.assertIn("session_user <> 'duetvault_migrator'", joined)
        self.assertIn("SET ROLE duetvault_owner;", joined)
        self.assertIn("SET search_path TO '';", joined)
        self.assertIn("SET TimeZone TO 'UTC';", joined)
        self.assertIn("client_encoding') <> 'UTF8'", joined)
        self.assertIn("session_replication_role') <> 'origin'", joined)
        # Verify-only settings are never SET.
        self.assertNotIn("SET client_encoding", joined)
        self.assertNotIn("SET session_replication_role", joined)

    def test_state_schema_ddl_contract(self):
        # Exact frozen DDL: created under SET ROLE
        # duetvault_owner, so no AUTHORIZATION / ALTER OWNER
        # restatement, no GRANT to anyone, and state never in
        # public/app.  Backslash-A/backslash-z anchors, not
        # caret/dollar: dollar can match before a trailing
        # newline in PostgreSQL regexes.
        expected = (
            "CREATE SCHEMA migration;\n"
            "REVOKE ALL ON SCHEMA migration FROM PUBLIC;\n"
            "CREATE TABLE migration.applied_migrations (\n"
            "    version integer NOT NULL,\n"
            "    name text NOT NULL,\n"
            "    sha256 text NOT NULL,\n"
            "    applied_at timestamptz NOT NULL "
            "DEFAULT clock_timestamp(),\n"
            "    CONSTRAINT pk_applied_migrations "
            "PRIMARY KEY (version),\n"
            "    CONSTRAINT ck_applied_migrations_version "
            "CHECK (version >= 1),\n"
            "    CONSTRAINT ck_applied_migrations_name\n"
            "        CHECK (name ~ "
            "'\\A[0-9]{4}_[a-z0-9]+(_[a-z0-9]+)*\\.sql\\Z'),\n"
            "    CONSTRAINT ck_applied_migrations_sha256\n"
            "        CHECK (sha256 ~ '\\A[0-9a-f]{64}\\Z')\n"
            ");\n"
            "REVOKE ALL ON TABLE migration.applied_migrations "
            "FROM PUBLIC;\n"
        )
        self.assertEqual(mr.STATE_SCHEMA_DDL, expected)
        self.assertNotIn("GRANT", mr.STATE_SCHEMA_DDL)
        self.assertNotIn("public.", mr.STATE_SCHEMA_DDL)
        self.assertNotIn("app.", mr.STATE_SCHEMA_DDL)
        self.assertNotIn("AUTHORIZATION", mr.STATE_SCHEMA_DDL)
        self.assertNotIn("OWNER TO", mr.STATE_SCHEMA_DDL)

    def test_state_inventory_assert_contract(self):
        # Frozen executor contract: run under the advisory lock
        # before reading/trusting any state row, every run the
        # state table exists (resume included). Exact 0019 state
        # inventory, raise-only: no row read (count/name/checksum
        # are the plan's job), no INSERT/GRANT/REVOKE/DDL, no
        # credential. Hash-pinned so loosening it is a reviewed
        # change here and in check_static.py.
        sql = mr.STATE_INVENTORY_ASSERT_SQL
        self.assertEqual(
            hashlib.sha256(sql.encode()).hexdigest(),
            "5dacf381f186604ac03825e11ec1b1c28cd5a2d36f4db71b6a"
            "3dbf025e696554")
        self.assertTrue(sql.startswith("DO $$\n"))
        self.assertTrue(sql.endswith("END\n$$;\n"))
        self.assertEqual(sql.count("inconsistent_state"), 5)
        # Fresh shape passes for the creation gate; schema/table
        # xor raises.
        self.assertIn("migration_schema_oid IS NULL\n"
                      "        AND state_table_oid IS NULL THEN\n"
                      "        RETURN;", sql)
        self.assertIn("migration_schema_oid IS NULL\n"
                      "        OR state_table_oid IS NULL THEN",
                      sql)
        for marker in (
                "ARRAY['applied_migrations']",
                "ARRAY['pk_applied_migrations']",
                "relowner <> owner_oid",
                "nspowner = owner_oid",
                "a.grantee <> owner_oid",
                "a.grantor <> owner_oid",
                "'1:version:integer:true:-'",
                "pg_get_constraintdef(con.oid)",
                "'clock_timestamp()'",
                "t.tgrelid = state_table_oid",
                "rw.ev_class = state_table_oid",
                "p.polrelid = state_table_oid",
                "inh.inhparent = state_table_oid",
                "con.confrelid = state_table_oid",
                "se.stxrelid = state_table_oid",
                "pr.prrelid = state_table_oid",
                "pnnspid = migration_schema_oid",
                "puballtables",
                "pg_event_trigger",
                "pg_subscription",
                "relkind NOT IN ('r', 'i')",
        ):
            self.assertIn(marker, sql)
        lowered = sql.lower()
        self.assertNotIn("from migration.applied_migrations",
                         lowered)
        for forbidden in ("insert", "update", "delete", "grant ",
                          "revoke", "create ", "alter ", "drop ",
                          "truncate", "copy", "password",
                          "credential"):
            self.assertNotIn(forbidden, lowered)

    def test_build_apply_steps_shape(self):
        migration = mr.MigrationFile(7, "0007_step.sql", "a" * 64)
        steps = mr.build_apply_steps(migration)
        self.assertEqual([s.kind for s in steps],
                         ["begin", "insert_state",
                          "send_migration_verbatim", "verify_state"])
        self.assertEqual(steps[0].sql, "BEGIN;")
        self.assertIn("VALUES ($1, $2, $3)", steps[1].sql)
        self.assertEqual(steps[1].parameters,
                         (7, "0007_step.sql", "a" * 64))
        self.assertIsNone(steps[2].sql)
        self.assertEqual(steps[2].source_name, "0007_step.sql")
        self.assertEqual(steps[2].source_sha256, "a" * 64)
        self.assertEqual(steps[3].parameters, (7,))


class GrandfatherPreflightTests(unittest.TestCase):
    """G1 grandfather count: pure evaluator + exact SQL shape.

    The SQL is data only (nothing executes it here, no
    PostgreSQL 17 evidence yet -- that residual stays open).
    The whole SQL string is pinned by exact equality below:
    any change at all -- negating a predicate, wrapping one
    in ``(...)=false``, shifting ``min(begun_at)`` by an
    interval, appending a tail ``WHERE``/``OR true``,
    swapping the two reauth or kind tests between branches,
    flipping the backup reauth test to IS NULL, turning an
    AND into OR, dropping one axis, dropping the candidate
    join -- turns the suite red instead of failing open at
    G1.  Substring/count pins alone cannot do that: a
    negated or shifted predicate still contains the pinned
    substring, and a swap preserves every whole-SQL count.
    The per-FILTER-branch tests after the exact pin stay as
    the readable explanation of which predicate belongs to
    which branch; they are not the only guard.
    """

    PENDING_AXES = (
        "pending_id",
        "pending_fingerprint_digest",
        "pending_platform_digest",
        "pending_digest_version",
    )
    PROMOTE_AXES = (
        "snapshot_sequence",
        "begin_operation_id",
        "complete_operation_id",
        "manifest_digest",
        "restore_completed_at",
        "latest_complete_sequence",
        "writing_present",
        "newer_complete_all_unusable",
    )

    def filter_branches(self):
        """Split the count SQL into its two FILTER branches.

        Returns ``(enroll, backup, tail)``: the predicate text
        of the ``count(*) FILTER (...)`` aliased
        ``grandfather_enroll_count``, the same for
        ``grandfather_backup_promote_count``, and everything
        after the second alias (the FROM/JOIN tail).  The
        split itself is pinned: exactly two FILTERs, the
        enroll alias closing the first and the backup alias
        closing the second, in that order -- so a predicate
        can only be credited to the branch whose alias it
        actually feeds, never to the SQL as a whole.
        """
        sql = mr.GRANDFATHER_PREFLIGHT_COUNT_SQL
        enroll_alias = ") AS grandfather_enroll_count,"
        backup_alias = ") AS grandfather_backup_promote_count"
        self.assertEqual(sql.count("count(*) FILTER ("), 2)
        self.assertEqual(sql.count(enroll_alias), 1)
        self.assertEqual(sql.count(backup_alias), 1)
        first, rest = sql.split("count(*) FILTER (", 1)
        self.assertEqual(first, "SELECT\n    ")
        enroll, rest = rest.split(enroll_alias, 1)
        between, rest = rest.split("count(*) FILTER (", 1)
        self.assertEqual(between, "\n    ")
        backup, tail = rest.split(backup_alias, 1)
        return enroll, backup, tail

    def assert_branch_predicates(self, branch, predicates):
        """Pin one branch: exact predicates, order, connectors.

        Each expected predicate occurs exactly once, in the
        listed order, and the branch is their plain
        conjunction: one ``AND`` between consecutive
        predicates and no ``OR`` anywhere, so weakening a
        single AND to OR (or dropping/duplicating a
        predicate) cannot stay green.
        """
        positions = []
        for predicate in predicates:
            self.assertEqual(branch.count(predicate), 1,
                             msg=predicate)
            positions.append(branch.index(predicate))
        self.assertEqual(positions, sorted(positions))
        self.assertEqual(branch.count(" AND "),
                         len(predicates) - 1)
        self.assertEqual(branch.count(" OR "), 0)

    def axis_predicates(self, axes):
        return ["head.last_operation_%s IS NULL" % axis
                for axis in axes]

    def test_evaluator_zero_zero_passes(self):
        self.assertIsNone(
            mr.evaluate_grandfather_preflight_counts(0, 0))

    def test_evaluator_nonempty_raises_stable_code_with_counts(self):
        for enroll, backup in ((1, 0), (0, 1), (3, 5)):
            with self.subTest(enroll=enroll, backup=backup):
                with self.assertRaises(
                        mr.GrandfatherPreflightNonemptyError) as caught:
                    mr.evaluate_grandfather_preflight_counts(
                        enroll, backup)
                self.assertEqual(
                    caught.exception.code,
                    "grandfather_preflight_nonempty")
                message = str(caught.exception)
                self.assertIn("enroll_count=%d" % enroll, message)
                self.assertIn(
                    "backup_promote_count=%d" % backup, message)

    def test_evaluator_invalid_count_each_position(self):
        class IntSubclass(int):
            pass

        for bad in (True, False, 1.0, "0", None, -1, IntSubclass(0)):
            for args in ((bad, 0), (0, bad)):
                with self.subTest(args=args):
                    with self.assertRaises(
                            mr.GrandfatherPreflightInvalidCountError
                    ) as caught:
                        mr.evaluate_grandfather_preflight_counts(*args)
                    self.assertEqual(
                        caught.exception.code,
                        "grandfather_preflight_invalid_count")
                    self.assertNotIsInstance(
                        caught.exception,
                        mr.GrandfatherPreflightNonemptyError)
        # A malformed count is judged before a non-empty one:
        # it must never hide behind the other branch.
        with self.assertRaises(
                mr.GrandfatherPreflightInvalidCountError):
            mr.evaluate_grandfather_preflight_counts(1, "0")
        with self.assertRaises(
                mr.GrandfatherPreflightInvalidCountError):
            mr.evaluate_grandfather_preflight_counts(None, 1)

    def test_count_sql_exact_whole_string(self):
        # Exact equality, character for character -- not a
        # substring, count or normalized comparison.  This is
        # the pin that makes every mutation red, including
        # ones that keep every pinned substring present:
        # ``WHERE NOT kind = 'enroll'``, ``AND NOT
        # candidate.enrolled_at >= (subquery)``, ``min(begun_at)
        # + interval '365 days'``, a tail ``WHERE generation >
        # 1000000``, ``OR true`` on the join, and ``(pending_id
        # IS NULL) = false``.  Changing the SQL is a reviewed
        # change: update this literal in the same commit and
        # re-justify the predicate, never loosen this assert.
        self.assertEqual(
            mr.GRANDFATHER_PREFLIGHT_COUNT_SQL,
            """\
SELECT
    count(*) FILTER (
        WHERE head.last_operation_kind = 'enroll'
            AND head.last_operation_pending_id IS NULL
            AND head.last_operation_pending_fingerprint_digest IS NULL
            AND head.last_operation_pending_platform_digest IS NULL
            AND head.last_operation_pending_digest_version IS NULL
            AND head.last_operation_snapshot_sequence IS NULL
            AND head.last_operation_begin_operation_id IS NULL
            AND head.last_operation_complete_operation_id IS NULL
            AND head.last_operation_manifest_digest IS NULL
            AND head.last_operation_restore_completed_at IS NULL
            AND head.last_operation_latest_complete_sequence IS NULL
            AND head.last_operation_writing_present IS NULL
            AND head.last_operation_newer_complete_all_unusable IS NULL
            AND head.last_operation_reauth_method IS NULL
            AND candidate.enrolled_at >= (
                SELECT min(begun_at)
                FROM app.account_pending_device_begin_refs
                WHERE account_id = head.account_id)
    ) AS grandfather_enroll_count,
    count(*) FILTER (
        WHERE head.last_operation_kind = 'promote'
            AND head.last_operation_transfer_path = 'backup_restore'
            AND head.last_operation_snapshot_sequence IS NULL
            AND head.last_operation_begin_operation_id IS NULL
            AND head.last_operation_complete_operation_id IS NULL
            AND head.last_operation_manifest_digest IS NULL
            AND head.last_operation_restore_completed_at IS NULL
            AND head.last_operation_latest_complete_sequence IS NULL
            AND head.last_operation_writing_present IS NULL
            AND head.last_operation_newer_complete_all_unusable IS NULL
            AND head.last_operation_pending_id IS NULL
            AND head.last_operation_pending_fingerprint_digest IS NULL
            AND head.last_operation_pending_platform_digest IS NULL
            AND head.last_operation_pending_digest_version IS NULL
            AND head.last_operation_reauth_method = 'recovery_key'
    ) AS grandfather_backup_promote_count
FROM app.account_device_registries AS head
LEFT JOIN app.account_devices AS candidate
    ON candidate.account_id = head.account_id
    AND candidate.device_id = head.last_operation_target_device_id;
""")

    def test_count_sql_is_one_readonly_select_two_counts(self):
        sql = mr.GRANDFATHER_PREFLIGHT_COUNT_SQL
        stripped = sql.strip()
        # One SELECT statement; the second SELECT keyword is
        # the prescribed scalar min(begun_at) subquery.
        self.assertTrue(stripped.startswith("SELECT\n"))
        self.assertTrue(stripped.endswith(";"))
        self.assertEqual(sql.count(";"), 1)
        self.assertEqual(sql.count("SELECT"), 2)
        self.assertEqual(sql.count("count(*) FILTER ("), 2)
        self.assertIn("AS grandfather_enroll_count", sql)
        self.assertIn("AS grandfather_backup_promote_count", sql)
        # No parameters; the only returned columns are the two
        # count aliases, never an account/device identifier.
        self.assertNotIn("$", sql)
        self.assertEqual(sql.count(" AS grandfather_"), 2)
        self.assertNotRegex(sql, r"\b(account_id|device_id)\s+AS\b")
        # Schema-qualified throughout, so search_path='' works.
        self.assertIn("\nFROM app.account_device_registries AS head",
                      sql)
        self.assertIn(
            "\nLEFT JOIN app.account_devices AS candidate", sql)
        self.assertIn(
            "FROM app.account_pending_device_begin_refs", sql)
        lowered = sql.lower()
        for forbidden in ("insert", "update", "delete", "grant",
                          "revoke", "create", "alter", "drop",
                          "truncate", "copy"):
            self.assertNotRegex(
                lowered, r"\b%s\b" % forbidden, msg=forbidden)

    def test_count_sql_enroll_branch_predicates_exact(self):
        enroll, backup, _tail = self.filter_branches()
        # The enroll FILTER itself -- not the SQL overall --
        # carries kind 'enroll', all twelve axes IS NULL
        # (four pending plus eight promote cross-axis, so a
        # partial/cross-axis non-NULL head is not counted),
        # reauth IS NULL and the candidate condition, as one
        # conjunction.  Swapping kind or reauth with the
        # backup branch, or weakening an AND to OR, breaks
        # this branch even though whole-SQL counts survive.
        self.assert_branch_predicates(enroll, [
            "head.last_operation_kind = 'enroll'",
        ] + self.axis_predicates(self.PENDING_AXES)
            + self.axis_predicates(self.PROMOTE_AXES) + [
            "head.last_operation_reauth_method IS NULL",
            "candidate.enrolled_at >= (",
        ])
        # Nothing from the backup branch leaks into enroll:
        # no promote kind, no transfer path, no recovery_key.
        for absent in ("head.last_operation_kind = 'promote'",
                       "head.last_operation_transfer_path",
                       "'backup_restore'",
                       "head.last_operation_reauth_method"
                       " = 'recovery_key'"):
            self.assertNotIn(absent, enroll)
        # No status/generation/method/actor filter may hide a
        # grandfather head from either branch.
        for absent in ("status", "generation",
                       "enrollment_method", "actor"):
            self.assertNotIn(absent, enroll)
            self.assertNotIn(absent, backup)

    def test_count_sql_backup_branch_predicates_exact(self):
        _enroll, backup, _tail = self.filter_branches()
        # The backup FILTER itself carries kind 'promote',
        # transfer 'backup_restore', all twelve axes IS NULL
        # (eight promote plus four pending cross-axis) and
        # reauth exactly 'recovery_key' -- never IS NULL,
        # which would count this branch as zero forever
        # (fail-open), and never the enroll branch's reauth
        # or kind swapped in.
        self.assert_branch_predicates(backup, [
            "head.last_operation_kind = 'promote'",
            "head.last_operation_transfer_path"
            " = 'backup_restore'",
        ] + self.axis_predicates(self.PROMOTE_AXES)
            + self.axis_predicates(self.PENDING_AXES) + [
            "head.last_operation_reauth_method"
            " = 'recovery_key'",
        ])
        # Nothing from the enroll branch leaks into backup:
        # no enroll kind, no reauth IS NULL, and the
        # candidate condition belongs to enroll only.
        for absent in ("head.last_operation_kind = 'enroll'",
                       "head.last_operation_reauth_method IS NULL",
                       "candidate",
                       "enrolled_at",
                       "account_pending_device_begin_refs"):
            self.assertNotIn(absent, backup)

    def test_count_sql_candidate_join_and_refs_exact(self):
        enroll, _backup, tail = self.filter_branches()
        # Candidate joins on account AND target device, in
        # the FROM/JOIN tail after both FILTERs: an absent
        # candidate or another account's device row leaves
        # enrolled_at NULL and is not counted.
        self.assertEqual(
            tail.count(
                "ON candidate.account_id = head.account_id"), 1)
        self.assertEqual(
            tail.count(
                "AND candidate.device_id"
                " = head.last_operation_target_device_id"),
            1)
        # Non-legacy-provable, inside the enroll branch only:
        # enrolled_at at or after the earliest begin ref of
        # the same account, timestamptz compared directly --
        # no flooring/truncation, and the refs subquery
        # touches only account_id/begun_at.
        self.assertEqual(enroll.count("SELECT min(begun_at)"), 1)
        self.assertEqual(enroll.count("begun_at"), 1)
        self.assertEqual(
            enroll.count(
                "FROM app.account_pending_device_begin_refs"), 1)
        self.assertEqual(
            enroll.count("WHERE account_id = head.account_id"), 1)
        lowered = enroll.lower()
        for forbidden in ("floor", "date_trunc", "extract"):
            self.assertNotIn(forbidden, lowered)


class AppliedJsonTests(unittest.TestCase):
    def test_bare_list_and_object_shapes(self):
        row = {"version": 1, "name": "0001_first.sql",
               "sha256": "a" * 64}
        state = mr.parse_applied_json(json.dumps([row]))
        self.assertEqual(len(state.migrations), 1)
        state = mr.parse_applied_json(json.dumps({
            "applied_migrations": [row],
            "state_table_exists": True,
            "app_schema_exists": True,
        }))
        self.assertTrue(state.state_table_exists)
        self.assertTrue(state.app_schema_exists)

    def test_malformed_exports_are_rejected(self):
        bad = [
            "not json",
            "{}",
            '{"applied_migrations": [], "extra": 1}',
            '[{"version": true, "name": "0001_first.sql",'
            ' "sha256": "%s"}]' % ("a" * 64),
            '[{"version": 1, "name": "0001_first.sql"}]',
            '[{"version": 1, "name": "0001_first.sql",'
            ' "sha256": "%s", "password": "x"}]' % ("a" * 64),
            '{"applied_migrations": [], "applied_migrations": []}',
            '{"applied_migrations": [], "state_table_exists": "yes"}',
            '{"applied_migrations": [], "state_table_exists": null}',
        ]
        for text in bad:
            with self.assertRaises(mr.InvalidAppliedStateError, msg=text):
                mr.parse_applied_json(text)


    def test_lone_surrogates_are_invalid_applied_state(self):
        # \ud800 escape in JSON text, in applied_at and in a key,
        # plus an actual lone surrogate character in the input.
        row = ('[{"version": 1, "name": "0001_first.sql",'
               ' "sha256": "%s", "applied_at": "\\ud800"}]'
               % ("a" * 64))
        with self.assertRaises(mr.InvalidAppliedStateError):
            mr.parse_applied_json(row)
        with self.assertRaises(mr.InvalidAppliedStateError):
            mr.parse_applied_json('{"applied_migrations": [],'
                                  ' "\\ud800": 1}')
        with self.assertRaises(mr.InvalidAppliedStateError):
            mr.parse_applied_json("[\"\\ud800\"]")
        with self.assertRaises(mr.InvalidAppliedStateError):
            mr.parse_applied_json("[]\ud800")
        with self.assertRaises(mr.InvalidAppliedStateError):
            mr.AppliedMigration(1, "0001_first.sql", "a" * 64,
                                applied_at="\ud800")

    def test_applied_at_null_is_rejected_but_absent_is_fine(self):
        # The state-table column is NOT NULL, so an explicit null is
        # not a value an export can carry; omitting the key is the
        # way to say "unknown" (dataclass default None stays valid).
        row = {"version": 1, "name": "0001_first.sql",
               "sha256": "a" * 64, "applied_at": None}
        with self.assertRaises(mr.InvalidAppliedStateError):
            mr.parse_applied_json(json.dumps([row]))
        del row["applied_at"]
        state = mr.parse_applied_json(json.dumps([row]))
        self.assertIsNone(state.migrations[0].applied_at)
        row["applied_at"] = "2026-12-21T00:00:00Z"
        state = mr.parse_applied_json(json.dumps([row]))
        self.assertEqual(state.migrations[0].applied_at,
                         "2026-12-21T00:00:00Z")

    def test_applied_json_size_cap_is_one_mib(self):
        self.assertEqual(mr.MAX_APPLIED_JSON_BYTES, 1024 * 1024)
        oversized = "[" + " " * mr.MAX_APPLIED_JSON_BYTES + "]"
        with self.assertRaises(mr.InvalidAppliedStateError):
            mr.parse_applied_json(oversized)
        with tempfile.TemporaryDirectory() as tmp:
            export = Path(tmp) / "applied.json"
            export.write_bytes(oversized.encode("utf-8"))
            with self.assertRaises(mr.InvalidAppliedStateError):
                mr.load_applied_json(export)

    def test_load_applied_json_directory_is_io_error(self):
        # Pointing --applied-json at a directory is an IO error
        # (exit 4, like a missing file), not a malformed export.
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(mr.MigrationIOError):
                mr.load_applied_json(Path(tmp))

    def test_load_applied_json_fifo_fails_without_hanging(self):
        with tempfile.TemporaryDirectory() as tmp:
            fifo = Path(tmp) / "applied.json"
            os.mkfifo(fifo)
            with no_hang(), self.assertRaises(
                    mr.InvalidAppliedStateError):
                mr.load_applied_json(fifo)


class NameShaNewlineTests(unittest.TestCase):
    """F2: a trailing newline must not pass name/sha256 checks."""

    def test_dataclasses_reject_trailing_newline(self):
        with self.assertRaises(mr.InvalidMigrationFileError):
            mr.MigrationFile(1, "0001_first.sql\n", "a" * 64)
        with self.assertRaises(mr.InvalidMigrationFileError):
            mr.MigrationFile(1, "0001_first.sql", "a" * 64 + "\n")
        with self.assertRaises(mr.InvalidAppliedStateError):
            mr.AppliedMigration(1, "0001_first.sql\n", "a" * 64)
        with self.assertRaises(mr.InvalidAppliedStateError):
            mr.AppliedMigration(1, "0001_first.sql", "a" * 64 + "\n")

    def test_validate_file_bytes_rejects_name_with_newline(self):
        with self.assertRaises(mr.InvalidMigrationNameError):
            mr.validate_file_bytes("0001_first.sql\n", VALID)

    def test_parse_applied_json_rejects_trailing_newline(self):
        for row in ({"version": 1, "name": "0001_first.sql\n",
                     "sha256": "a" * 64},
                    {"version": 1, "name": "0001_first.sql",
                     "sha256": "a" * 64 + "\n"}):
            with self.assertRaises(mr.InvalidAppliedStateError):
                mr.parse_applied_json(json.dumps([row]))


class CliTests(unittest.TestCase):
    def run_cli(self, argv):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), \
                contextlib.redirect_stderr(stderr):
            code = mr.main(argv)
        return code, stdout.getvalue(), stderr.getvalue()

    def make_migrations(self, tmp):
        # Migrations live in their own directory: the applied-state
        # export must not sit inside it (discovery rejects it there).
        directory = Path(tmp) / "migrations"
        directory.mkdir()
        write(directory, "0001_first.sql")
        write(directory, "0002_second.sql")
        return mr.discover_migrations(directory)

    def test_plan_is_the_default_and_json_is_deterministic(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.make_migrations(tmp)
            code1, out1, _ = self.run_cli(["--migrations-dir", str(Path(tmp) / "migrations")])
            code2, out2, _ = self.run_cli(
                ["plan", "--migrations-dir", str(Path(tmp) / "migrations")])
            self.assertEqual((code1, code2), (mr.EXIT_OK, mr.EXIT_OK))
            self.assertEqual(out1, out2)
            document = json.loads(out1)
            self.assertEqual(document["command"], "plan")
            self.assertEqual(document["pending_count"], 2)
            self.assertEqual(document["guarantee"], "none")
            self.assertNotIn("SELECT 1", out1)

    def test_verify_against_applied_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            files = self.make_migrations(tmp)
            export = Path(tmp) / "applied.json"
            export.write_text(json.dumps({
                "applied_migrations": [{
                    "version": 1,
                    "name": files[0].name,
                    "sha256": files[0].sha256,
                    "applied_at": "2026-12-21T00:00:00Z",
                }],
                "state_table_exists": True,
                "app_schema_exists": True,
            }))
            code, out, _ = self.run_cli(
                ["verify", "--migrations-dir", str(Path(tmp) / "migrations"),
                 "--applied-json", str(export)])
            self.assertEqual(code, mr.EXIT_OK)
            document = json.loads(out)
            self.assertEqual(document["applied_count"], 1)
            self.assertEqual(document["pending_count"], 1)

    def test_credentials_dsn_and_unknown_args_are_usage_errors(self):
        for argv in (["--password=secret"], ["--password", "secret"],
                     ["--dsn=postgres://user:secret@host/db"],
                     ["--database-url=postgres://host/db"],
                     ["--bogus"], ["apply"], ["down"], ["--force"],
                     ["verify"]):
            code, out, err = self.run_cli(argv)
            self.assertEqual(code, mr.EXIT_USAGE, msg=str(argv))
            self.assertNotIn("secret", err)
            self.assertEqual(out, "")

    def test_user_supplied_paths_are_never_echoed(self):
        # F3: a DSN typed into a path option must not land in
        # stderr via an IO/symlink error message.
        secret = "postgres://user:secret@host/db"
        with tempfile.TemporaryDirectory() as tmp:
            self.make_migrations(tmp)
            migrations = str(Path(tmp) / "migrations")
            cases = [
                (["verify", "--migrations-dir", migrations,
                  "--applied-json", secret], mr.EXIT_IO),
                (["plan", "--migrations-dir", secret], mr.EXIT_IO),
            ]
            # Symlink variants with the secret in the path name.
            export = Path(tmp) / "applied.json"
            export.write_text("[]")
            link = Path(tmp) / ("link-" + secret.replace("/", "_"))
            os.symlink(export, link)
            cases.append(
                (["verify", "--migrations-dir", migrations,
                  "--applied-json", str(link)], mr.EXIT_INVALID))
            dir_link = Path(tmp) / ("dirlink-" + secret.replace("/", "_"))
            os.symlink(Path(tmp) / "migrations", dir_link)
            cases.append(
                (["plan", "--migrations-dir", str(dir_link)],
                 mr.EXIT_INVALID))
            for argv, expected in cases:
                code, out, err = self.run_cli(argv)
                self.assertEqual(code, expected, msg=str(argv))
                self.assertNotIn("secret", err, msg=str(argv))
                self.assertNotIn(secret, err, msg=str(argv))
        # Direct API errors do not echo the path either.
        with self.assertRaises(mr.MigrationIOError) as caught:
            mr.load_applied_json(secret)
        self.assertNotIn("secret", str(caught.exception))
        with self.assertRaises(mr.MigrationIOError) as caught:
            mr.discover_migrations(secret)
        self.assertNotIn("secret", str(caught.exception))

    def test_repeated_options_are_usage_errors(self):
        secret = "postgres://user:secret@host/db"
        for argv in (
                ["--migrations-dir", "a", "--migrations-dir", secret],
                ["--migrations-dir=a", "--migrations-dir=" + secret],
                ["verify", "--applied-json", "a",
                 "--applied-json", secret]):
            code, out, err = self.run_cli(argv)
            self.assertEqual(code, mr.EXIT_USAGE, msg=str(argv))
            self.assertNotIn("secret", err, msg=str(argv))
            self.assertEqual(out, "")

    def test_exit_codes_distinguish_drift_io_and_invalid(self):
        with tempfile.TemporaryDirectory() as tmp:
            files = self.make_migrations(tmp)
            export = Path(tmp) / "applied.json"
            export.write_text(json.dumps([{
                "version": 1, "name": files[0].name,
                "sha256": "f" * 64}]))
            code, _, err = self.run_cli(
                ["verify", "--migrations-dir", str(Path(tmp) / "migrations"),
                 "--applied-json", str(export)])
            self.assertEqual(code, mr.EXIT_DRIFT)
            self.assertIn("checksum_drift", err)

            code, _, _ = self.run_cli(
                ["verify", "--migrations-dir", str(Path(tmp) / "migrations"),
                 "--applied-json", str(Path(tmp) / "missing.json")])
            self.assertEqual(code, mr.EXIT_IO)

            code, _, _ = self.run_cli(
                ["plan", "--migrations-dir", str(Path(tmp) / "missing")])
            self.assertEqual(code, mr.EXIT_IO)

            code, _, _ = self.run_cli(
                ["verify", "--migrations-dir",
                 str(Path(tmp) / "migrations"),
                 "--applied-json", tmp])
            self.assertEqual(code, mr.EXIT_IO)

            write(Path(tmp) / "migrations", "0003_bad.sql", b"SELECT 1;\n")
            code, _, _ = self.run_cli(["plan", "--migrations-dir", str(Path(tmp) / "migrations")])
            self.assertEqual(code, mr.EXIT_INVALID)

    def test_baseline_export_is_drift(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.make_migrations(tmp)
            export = Path(tmp) / "applied.json"
            export.write_text(json.dumps({
                "applied_migrations": [],
                "state_table_exists": False,
                "app_schema_exists": True,
            }))
            code, _, err = self.run_cli(
                ["verify", "--migrations-dir", str(Path(tmp) / "migrations"),
                 "--applied-json", str(export)])
            self.assertEqual(code, mr.EXIT_DRIFT)
            self.assertIn("baseline_forbidden", err)

    def test_empty_ledger_with_state_and_app_export_is_drift(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.make_migrations(tmp)
            export = Path(tmp) / "applied.json"
            export.write_text(json.dumps({
                "applied_migrations": [],
                "state_table_exists": True,
                "app_schema_exists": True,
            }))
            code, out, err = self.run_cli(
                ["verify", "--migrations-dir",
                 str(Path(tmp) / "migrations"),
                 "--applied-json", str(export)])
            self.assertEqual(code, mr.EXIT_DRIFT)
            self.assertIn("inconsistent_state", err)
            self.assertEqual(out, "")


class StdlibOnlyTests(unittest.TestCase):
    def test_runner_imports_only_stdlib_and_no_socket_or_driver(self):
        source = (Path(__file__).resolve().parent
                  / "migration_runner.py").read_text()
        tree = ast.parse(source)
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".")[0]
                                for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertLessEqual(imported, sys.stdlib_module_names)
        for forbidden in ("socket", "ssl", "urllib", "http", "subprocess",
                          "psycopg", "psycopg2", "asyncpg", "pg8000"):
            self.assertNotIn(forbidden, imported)


if __name__ == "__main__":
    unittest.main()
