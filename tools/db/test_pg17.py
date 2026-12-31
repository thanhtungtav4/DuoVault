#!/usr/bin/env python3
"""Fresh, network-isolated PG17 integration fixture. No input DSN or external database."""
import base64
import contextlib
import os
import secrets
from pathlib import Path
import queue
import re
import subprocess
import sys
import threading
import time
import uuid

DB = Path(__file__).resolve().parents[2] / "backend" / "db"
sys.path.insert(0, str(DB))
import account_ticket_history_order_checks  # noqa: E402
import db_roles_checks  # noqa: E402
import executor_checks  # noqa: E402
import login_checks  # noqa: E402
import lock_privilege_checks  # noqa: E402
import notification_claim_checks  # noqa: E402
import projection_checks  # noqa: E402
import space_owner_checks  # noqa: E402
import migration_runner as runner  # noqa: E402

DATABASE = "duetvault_fixture"
IMAGE = "postgres:17"
MIGRATOR = "duetvault_migrator"
# The fixture lagged the chain at 22 while slices 0023 and 0024
# landed; slice 0025 bumped it to 25, slice 0026 to 26 and
# slice 0027 bumps it to 27, slice 0028 (audit-only, no
# net catalog change) to 28, slice 0029 (validator
# repair, no net catalog change) to 29, slice 0030
# (validator repair, no net catalog change) to 30 and
# slice 0031 (device registry recovery revoke, an ALTER
# plus function-replace slice with no net table, function,
# index or trigger change) to 31 and slice 0032 (device
# registry last operation axes, an ALTER plus
# function-replace slice beside its twelve axis columns
# and two constraints, no net table, function, index or
# trigger change) to the chain end (0032) so
# a fresh apply proves the whole chain again. Catalog totals below move
# with it: 0023/0024 add five tables, seven functions,
# fourteen indexes (explicit plus PK/unique constraint
# indexes) and ten triggers, 0025 is an ALTER slice with no
# net table, function, index or trigger change, 0026 adds one
# table, one function, three indexes (explicit begun index
# plus PK and unique constraint indexes) and two triggers
# beside its ten pending slot columns, 0027 is an ALTER
# slice with no net table, function, index or trigger change
# beside its one canceller column, 0028 is an audit-only
# slice with no net table, function, index or trigger change
# at all, 0029 replaces one function body in place with
# no net table, function, index or trigger change either,
# 0030 likewise replaces one function body in place,
# 0031 replaces one matrix constraint and one function
# body in place, and 0032 adds twelve nullable axis
# columns and two constraints and replaces the matrix
# constraint and two function bodies in place, so every
# catalog total below stays exact.
# No assertion is loosened:
# every total stays an exact equality, and the ACL/catalog
# checks grow to cover the 0023-0032 objects. Before 0025
# applies, the plant checks below apply the chain to 0024,
# plant one definition drift at a time on the four 0025
# target tables inside a transaction with the 0025 state row
# inserted, and require the 0025 preflight to reject it;
# before 0026 applies they likewise plant drift on the two
# 0026 target tables, its pinned functions, a pre-existing
# begin-reference table and the owner default privileges in
# schema app (an auto-grant to the worker role and excess app
# privileges, which would otherwise land on the new table at
# CREATE time) with the 0026 state row inserted, and require
# the 0026 preflight to reject it; before 0027 applies they
# likewise plant drift on its one target table, its pinned
# functions, a pre-existing canceller column and the owner
# default privileges in schema app with the 0027 state row
# inserted, and require the 0027 preflight to reject it;
# before 0028 applies they likewise plant one ACL or
# inventory drift at a time on the 0020-0024 objects it
# audits (excess worker, app, PUBLIC, migrator and
# pg_read_all_data table entries, a grantable app entry,
# worker function and row-type entries, a column ACL, a
# default-privileges auto-grant, a revoked legitimate app
# grant, a revoked owner entry, a planted sequence, a
# renamed target table, a view and a security-definer
# function granted to the worker role, an extra table,
# index and trigger, a rewrite rule, a row-security policy,
# an inheritance child, two same-ACL-profile tables swapped
# by name, a target table dropped and recreated empty
# under the same name and grants, a FOR TABLES IN SCHEMA
# publication, a view and a security-definer function in
# schema migration, a disabled guard trigger, a dropped
# column, a fresh non-system schema, a standalone
# composite type, a foreign key retargeted at a same-name
# fake table in schema migration and an external foreign
# key from a same-name referencing table in schema
# migration) with the 0028 state
# row inserted, and require the 0028 audit to reject it; the
# transactional plants roll back, except the FOR TABLES IN
# SCHEMA publication, which only a superuser can create, so
# the disposable container admin plants it committed and the
# fixture drops it in a finally block (see ADMIN_PLANTS);
# before 0029 applies they likewise plant
# one drift at a time on the objects it pins -- the
# validator it replaces and guard_fail (body, ACL, overload),
# the guard functions and triggers of the three relay
# tables (a disabled meter or record guard is the byte
# budget and session window bypass), their relacl, column
# ACL, constraints, columns, row security, policy, rule,
# extra trigger, inheritance and foreign key, a row already
# sitting in a relay table, the schema migration and state
# ACLs, extra objects in app and migration, a sequence,
# a disabled or initially immediate constraint trigger and
# the owner default privileges in schema app -- with the
# 0029 state row inserted, and require the 0029 preflight
# to reject it; each plant rolls back. Before 0030 applies
# one exact genesis bundle (account, account operation
# ledger genesis and genesis lock head) is committed and
# stands for the rest of the fixture (the one committed
# shape the slice 0020 validator admitted, so the clean
# 0030 apply proves its preflight accepts a genesis head
# and not only empty tables; the ledger genesis is what
# passes validate_account_ledger at COMMIT, and every
# later row-plant count carries the seed as the baseline
# of one account, one lock head, one ledger head and one
# ledger entry), one valid lock
# transition bundle is forced immediate under the
# slice 0020 body and must error on the queued operation
# snapshot (the defect itself), and the 0030 plants
# likewise plant one drift at a time on the objects it
# pins -- the validator it replaces and guard_fail (body,
# ACL, overload), the guard functions and triggers of the
# three lock tables, their relacl, column ACL,
# constraints, columns, row security, policy, rule, extra
# trigger, inheritance and foreign key, an operation row,
# a history row, a non-genesis head row, a genesis head
# row planted past its disabled-then-reenabled guard with
# its created instant one second off its account created
# instant (validator-valid, so only the preflight
# account-instant equality can reject it) beside the
# seeded genesis head, and the seeded account created
# instant nulled past its dropped NOT NULL and its
# disabled-then-reenabled guard (no insert queues a
# deferred validator, so only the null-safe preflight
# comparison can reject it; a plain <> would pass on the
# null result), the schema migration and state
# ACLs, extra objects in app and migration, a sequence,
# a disabled or initially immediate constraint trigger and
# the owner default privileges in schema app -- with the
# 0030 state row inserted, and require the 0030 preflight
# to reject it; each plant rolls back, so the clean apply
# that follows proves the unplanted catalog and the seeded
# genesis head pass. After
# the clean apply, real canceller row plants (two accepted
# counterparts, two null-axis rows rejected by kind_values
# by name) run inside one transaction that rolls back, and
# relay row plants force the replaced validator immediate
# inside transactions that roll back: the genesis ledger
# snapshot (under the slice 0024 body it errored on
# NEW.transfer_id, a field the head row does not carry, so
# its success is the regression proof of the repair), one
# valid admission bundle judged at its commit state, and
# the same bundle with the meter withheld, which the
# record snapshot must reject; and lock row plants force
# the replaced lock validator immediate inside
# transactions that roll back: a genesis head, one valid
# lock transition bundle judged at its commit state
# (under the slice 0020 body its queued operation snapshot
# errored on NEW.last_operation_id, a field the operation
# row does not carry, so its success is the regression
# proof of the repair), the initiate bundle with its
# history row, and the same bundles with the operation row
# and the history row withheld, an initiate-cancel-
# reinitiate bundle whose first initiate history row alone
# is withheld (the final pending head and its retained
# history pass the current-head check, so only the
# per-snapshot initiate history demand can reject it)
# plus a history DELETE snapshot, which the replaced
# validator must reject. Before 0031 applies, the
# recovery-key revoke of the primary by an active
# secondary must fail the slice 0002 matrix CHECK by name
# (the defect itself), and the 0031 plants likewise plant
# one drift at a time on the objects it pins -- the
# validator it replaces, the two guard functions and
# guard_fail (body, ACL, overload), their triggers, the
# three target tables' relacl, type and column ACL,
# constraints (the matrix widened, left unvalidated and a
# leftover _0031 constraint beside it), columns, row
# security, policy, rule, extra trigger, inheritance and
# foreign key, a recovery-key revoke head row planted past
# the dropped old matrix, the schema migration and state
# ACLs, extra objects in app and migration, a sequence, a
# disabled or initially immediate constraint trigger and
# the owner default privileges in schema app -- with the
# 0031 state row inserted, and require the 0031 preflight
# to reject it; each plant rolls back, so the clean apply
# that follows proves the unplanted catalog passes. After
# the clean apply, device registry row plants run inside
# transactions that roll back: the recovery-key revoke of
# the primary by the active secondary and the password
# revoke of the secondary accepted at their commit state,
# the recovery-key revoke of the secondary rejected by
# the widened matrix CHECK by name and by the replaced
# validator alone with the matrix dropped inside the
# plant, a revoked actor rejected by the head guard, and
# a self actor, a null actor and was_primary false beside
# the primary target each rejected by the matrix CHECK by
# name. Before 0032 applies, one grandfather enroll bundle
# is committed and stands for the rest of the fixture, the
# first pending begin on a genesis head must fail the
# slice 0031 matrix CHECK by name (the defect itself), and
# the 0032 plants likewise plant one drift at a time on
# the objects it pins with the 0032 state row inserted and
# require the 0032 preflight to reject it; each plant
# rolls back, so the clean apply that follows proves the
# unplanted catalog and the grandfather head pass; the
# plants include a trusted enrollment approved by a
# secondary device, recorded through the old matrix and
# guard, which only the new preflight ban stands against
# before the widened matrix validates. After the clean
# apply, device registry axes row plants run inside
# transactions that roll back: the first begin on a
# genesis head, the full-axis trusted and recovery
# enrollments, the full-axis backup-restore promote, a
# begin transition on the grandfather head, a begin after
# a full-axis enrollment in a later second and a cancel
# after that enrollment in a later second still accepted
# at their commit state, a partial axis set, a biometric
# backup-restore promote, a writing snapshot and a stale
# restore completion rejected by the widened matrix CHECK
# by name (the partial and stale plants with the head
# guard disabled inside the plant, isolating the matrix
# from the guard rejection that would otherwise fire
# first), and a trusted actor off the primary pointer
# rejected by the head guard.
# Slice 0033 (email OTP login) adds four tables, one
# function, twelve indexes and one trigger; its plants and row
# checks are in login_checks.py. Slice 0034 replaces six
# functions in place, no inventory or ACL changes.
LAST_MIGRATION = 74
# Fire every queued deferred constraint trigger, then return to
# deferred mode: a planted row must pass the validators before a
# later check can claim to be what rejects it, and PostgreSQL
# refuses ALTER TABLE on a table with pending trigger events.
DRAIN_CONSTRAINTS = ("SET CONSTRAINTS ALL IMMEDIATE;\n"
                     "SET CONSTRAINTS ALL DEFERRED;")
FACTS = """SELECT to_regnamespace('migration') IS NOT NULL,
    to_regclass('migration.applied_migrations') IS NOT NULL,
    to_regnamespace('app') IS NOT NULL;"""


def require(ok, detail):
    if not ok:
        raise RuntimeError(detail)


def docker(*args, **kwargs):
    return subprocess.run(["docker", *args], check=True, **kwargs)


@contextlib.contextmanager
def fixture(loopback_password=None):
    # Default fixture stays network-isolated. Only explicit native Rust
    # readiness tests may bind a random host-loopback port with SCRAM;
    # no host 5432, no volumes, no external DSN.
    network = ["--network", "none"]
    auth = ["-e", "POSTGRES_HOST_AUTH_METHOD=trust"]
    if loopback_password is not None:
        network = ["--network", "bridge", "--publish", "127.0.0.1::5432"]
        auth = ["-e", f"POSTGRES_PASSWORD={loopback_password}",
                "-e", "POSTGRES_HOST_AUTH_METHOD=scram-sha-256",
                "-e", "POSTGRES_INITDB_ARGS=--auth-local=trust --auth-host=scram-sha-256"]
    cid = docker("run", "--detach", "--rm", *network,
                 "--tmpfs", "/var/lib/postgresql/data:rw,size=384m",
                 "-e", f"POSTGRES_DB={DATABASE}", *auth,
                 IMAGE, capture_output=True, text=True).stdout.strip()
    try:
        for _ in range(60):
            result = subprocess.run(["docker", "exec", cid, "pg_isready", "-q",
                                     "-h", "127.0.0.1", "-U", "postgres", "-d", DATABASE])
            if result.returncode == 0:
                break
            time.sleep(1)
        else:
            raise RuntimeError("fresh PG17 did not become ready")
        yield cid
    finally:
        docker("stop", "-t", "3", cid, stdout=subprocess.DEVNULL)


def psql(cid, user, on_error_stop=True):
    return ["docker", "exec", "-i", cid, "psql", "-XqAt",
            "-v", f"ON_ERROR_STOP={1 if on_error_stop else 0}",
            "-v", "SHOW_CONTEXT=errors", "-P", "pager=off", "-U", user, "-d", DATABASE]


class Session:
    def __init__(self, cid, on_error_stop=True, user=MIGRATOR):
        self.proc = subprocess.Popen(psql(cid, user, on_error_stop),
                                     stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE,
                                     stderr=None if on_error_stop
                                     else subprocess.PIPE,
                                     encoding="utf-8")
        # ERROR lines of the last send, only when errors do not
        # stop psql; otherwise stderr is inherited as before.
        self.errors = []
        if self.proc.stderr is not None:
            # Drained by a thread: a long error context must not
            # fill the pipe and block psql before its marker.
            self.stderr_lines = queue.SimpleQueue()
            threading.Thread(target=self.drain_stderr, daemon=True).start()

    def drain_stderr(self):
        with self.proc.stderr as stream:
            for raw in stream:
                self.stderr_lines.put(raw)
        self.stderr_lines.put(None)

    def send(self, query):
        marker = "dot_fixture_" + uuid.uuid4().hex
        warn = "" if self.proc.stderr is None else "\n\\warn " + marker
        self.proc.stdin.write(query + warn + "\n\\echo " + marker + "\n")
        self.proc.stdin.flush()
        rows = []
        for raw in self.proc.stdout:
            row = raw.rstrip("\n")
            if row == marker:
                self.read_errors(marker)
                return rows
            rows.append(row)
        self.read_errors(marker)
        raise RuntimeError(f"psql stopped: {self.proc.wait()}")

    def read_errors(self, marker):
        # stdout and stderr are separate streams through docker
        # exec with no mutual order, so stderr carries the marker
        # too. Everything but the marker is still shown.
        self.errors = []
        if self.proc.stderr is None:
            return
        for raw in iter(self.stderr_lines.get, None):
            if raw.rstrip("\n") == marker:
                return
            sys.stderr.write(raw)
            if raw.startswith("ERROR:"):
                self.errors.append(raw.removeprefix("ERROR:").strip())

    def bind(self, sql, params):
        # These command arguments are solely decimal version / runner-validated
        # ASCII filename / hex digest. PG17 psql sends them as wire parameters.
        for p in params:
            require(str(p).isascii() and all(c.isalnum() or c in "._" for c in str(p)),
                    "unexpected manifest parameter")
        return self.send(sql.removesuffix(";") + "\n\\bind " +
                         " ".join(str(p) for p in params) + "\n\\g")

    def close(self):
        self.proc.stdin.close()
        self.proc.stdout.close()
        self.proc.wait(timeout=10)


def plan(s):
    files = runner.discover_migrations(DB / "migrations")
    (facts,) = s.send(FACTS)
    parts = facts.split("|")
    require(len(parts) == 3 and all(v in ("t", "f") for v in parts), "catalog facts")
    schema, state, app = (v == "t" for v in parts)
    if not state:
        # Pre-read gate only when no state table exists (fresh
        # creation shape, baseline_forbidden, or migration schema
        # without its table).  Never pass a placeholder applied
        # count of 0 for an existing state table before reading
        # its rows: state + app + 0 is inconsistent_state, so a
        # placeholder would condemn a healthy ledger.  When state
        # exists, the inventory assert runs first, rows are read,
        # and plan_migrations checks the real row count.
        runner.assert_no_baseline(state, app, 0,
                                  migration_schema_exists=schema)
    if not any((schema, state, app)):
        s.send("BEGIN;\n" + runner.STATE_SCHEMA_DDL + "\nCOMMIT;")
        return plan(s)
    s.send(runner.STATE_INVENTORY_ASSERT_SQL)
    applied = []
    for row in s.send(runner.STATE_READ_STATEMENT):
        v, n, h, at = row.split("|")
        applied.append(runner.AppliedMigration(int(v), n, h, at))
    return runner.plan_migrations(files, applied, state_table_exists=state,
                                  app_schema_exists=app, migration_schema_exists=schema)


def run(cid, expected_pending, final=True):
    with contextlib.closing(Session(cid)) as s:
        s.send("\n".join(runner.SESSION_SETUP_STATEMENTS))
        pending = plan(s).pending
        require([m.version for m in pending][:len(expected_pending)]
                == list(expected_pending)
                and (not final
                     or [m.version for m in pending]
                     == list(expected_pending)),
                "unexpected pending migrations")
        pending = pending[:len(expected_pending)]
        for m in pending:
            begin, insert, source, verify = runner.build_apply_steps(m)
            s.send("\n".join(runner.SESSION_SETUP_STATEMENTS[:-1]))
            s.send(begin.sql)
            s.bind(insert.sql, insert.parameters)
            data = (DB / "migrations" / source.source_name).read_bytes()
            require(runner.validate_file_bytes(m.name, data) == source.source_sha256, m.name)
            # gexec sends this single result as one unmodified simple-query
            # message, including the file's own BEGIN/COMMIT. No psql splitting.
            b64 = base64.b64encode(data).decode("ascii")
            print(f"applying {m.name}", flush=True)
            s.send(f"SELECT convert_from(decode('{b64}', 'base64'),'UTF8')\n\\gexec")
            rows = s.bind(verify.sql, verify.parameters)
            require(rows == [f"{m.version}|{m.name}|{m.sha256}"], "post-commit row mismatch")
        complete = plan(s)
        if not final:
            # Stopped before the last migration so the plant
            # checks can prove its preflight rejects definition
            # drift; the ledger and pending set stay exact.
            applied_count = max(expected_pending)
            require(len(complete.applied) == applied_count
                    and [m.version for m in complete.pending]
                    == list(range(applied_count + 1,
                                  LAST_MIGRATION + 1)),
                    "pre-plant ledger mismatch")
            require(s.send(runner.ADVISORY_UNLOCK_STATEMENT) == ["t"], "unlock failed")
            print(f"applied now={len(pending)}; exact ledger={applied_count}; "
                  f"pending={applied_count + 1} for plant checks", flush=True)
            return
        require(len(complete.applied) == LAST_MIGRATION and not complete.pending, "ledger mismatch")
        # Final catalog/grants, not just 19 success messages.
        stats = s.send("""SELECT count(*),
            count(*) FILTER (WHERE has_table_privilege('duetvault_app',oid,'SELECT')),
            count(*) FILTER (WHERE has_table_privilege('duetvault_app',oid,'INSERT'))
            FROM pg_class WHERE relnamespace='app'::regnamespace AND relkind='r';""")
        require(stats == ["118|118|116"], "table inventory or app grants mismatch")
        require(s.send("""SELECT count(*) FROM pg_proc
            WHERE pronamespace='app'::regnamespace;""") == ["223"], "function inventory")
        require(s.send("""SELECT has_schema_privilege('duetvault_app','migration','USAGE'),
            has_schema_privilege('duetvault_worker','migration','USAGE');""") == ["f|f"],
                "unexpected migration-schema grants")
        require(s.send("""SELECT
            (SELECT count(*) FROM pg_class
                WHERE relnamespace='app'::regnamespace AND relkind='i'),
            (SELECT count(*) FROM pg_trigger AS t
                JOIN pg_class AS c ON c.oid=t.tgrelid
                WHERE c.relnamespace='app'::regnamespace AND NOT t.tgisinternal);""")
            == ["289|283"], "index or user-trigger inventory mismatch")
        check_append_acl(cid, s)
        require(s.send("""SELECT relname,relowner='duetvault_owner'::regrole,
            has_table_privilege('duetvault_app',oid,'SELECT'),
            has_table_privilege('duetvault_app',oid,'INSERT'),
            has_table_privilege('duetvault_app',oid,'UPDATE'),
            has_table_privilege('duetvault_app',oid,'DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN'),
            has_table_privilege('duetvault_worker',oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN'),
            has_table_privilege('public',oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN')
            FROM pg_class WHERE relnamespace='app'::regnamespace
                AND relname IN ('space_upload_object_registry','space_fixture_write_tickets','space_upload_operation_refs','space_upload_cleanup_backoffs')
            ORDER BY relname COLLATE "C";""")==[
            "space_fixture_write_tickets|t|t|t|t|f|f|f",
            "space_upload_cleanup_backoffs|t|t|t|t|f|f|f",
            "space_upload_object_registry|t|t|t|t|f|f|f",
            "space_upload_operation_refs|t|t|t|f|f|f|f",
        ],"0051 fixture upload ACL")
        require(s.send("""SELECT relname,relowner='duetvault_owner'::regrole,
            has_table_privilege('duetvault_app',oid,'SELECT'),
            has_table_privilege('duetvault_app',oid,'INSERT'),
            has_table_privilege('duetvault_app',oid,'UPDATE'),
            has_table_privilege('duetvault_app',oid,'DELETE'),
            has_table_privilege('duetvault_app',oid,'TRUNCATE,REFERENCES,TRIGGER,MAINTAIN'),
            has_table_privilege('duetvault_worker',oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN'),
            has_table_privilege('public',oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN')
            FROM pg_class WHERE relnamespace='app'::regnamespace AND relname IN
              ('space_fixture_account_read_cuts','space_fixture_read_revocation_debts','space_fixture_read_bindings','space_fixture_read_challenges','space_fixture_read_progress','space_fixture_read_permits')
            ORDER BY relname COLLATE "C";""")==[
            "space_fixture_account_read_cuts|t|t|t|f|f|f|f|f",
            "space_fixture_read_bindings|t|t|t|f|t|f|f|f",
            "space_fixture_read_challenges|t|t|t|t|t|f|f|f",
            "space_fixture_read_permits|t|t|t|t|t|f|f|f",
            "space_fixture_read_progress|t|t|t|t|t|f|f|f",
            "space_fixture_read_revocation_debts|t|t|t|f|f|f|f|f",
        ], "0052 fixture read cut and scoped purge ACL")
        require(s.send("""SELECT relname,relowner='duetvault_owner'::regrole,
            has_table_privilege('duetvault_app',oid,'SELECT,INSERT'),
            has_table_privilege('duetvault_app',oid,'UPDATE'),
            has_table_privilege('duetvault_app',oid,'DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN'),
            has_table_privilege('duetvault_worker',oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN'),
            has_table_privilege('public',oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN')
            FROM pg_class WHERE relnamespace='app'::regnamespace
                AND relname IN ('space_fixture_lifecycle_refs','space_fixture_system_departure_refs','space_item_operation_refs',
                'space_fixture_deletion_jobs','space_fixture_notice_receipts','space_fixture_security_fences','space_fixture_transfer_refs')
            ORDER BY relname COLLATE "C";""")==[
            "space_fixture_deletion_jobs|t|t|t|f|f|f",
            "space_fixture_lifecycle_refs|t|t|f|f|f|f",
            "space_fixture_notice_receipts|t|t|f|f|f|f",
            "space_fixture_security_fences|t|t|f|f|f|f",
            "space_fixture_system_departure_refs|t|t|f|f|f|f",
            "space_fixture_transfer_refs|t|t|f|f|f|f",
            "space_item_operation_refs|t|t|f|f|f|f",
        ],"0053 fixture lifecycle ACL")
        require(s.send("""SELECT relname,relowner='duetvault_owner'::regrole,
            has_table_privilege('duetvault_app',oid,'SELECT,INSERT'),
            has_table_privilege('duetvault_app',oid,'UPDATE'),
            has_table_privilege('duetvault_app',oid,'DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN'),
            has_table_privilege('duetvault_worker',oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN'),
            has_table_privilege('public',oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN')
            FROM pg_class WHERE relnamespace='app'::regnamespace
                AND relname IN ('space_fixture_object_ids','space_fixture_transfer_runs','space_fixture_transfer_objects')
            ORDER BY relname COLLATE "C";""")==[
            "space_fixture_object_ids|t|t|f|f|f|f",
            "space_fixture_transfer_objects|t|t|t|f|f|f",
            "space_fixture_transfer_runs|t|t|t|f|f|f",
        ],"0054 fixture transfer ACL")
        require(s.send("""SELECT relname,relowner='duetvault_owner'::regrole,
            has_table_privilege('duetvault_app',oid,'SELECT'),has_table_privilege('duetvault_app',oid,'INSERT'),
            has_table_privilege('duetvault_app',oid,'UPDATE'),has_table_privilege('duetvault_app',oid,'DELETE'),
            has_table_privilege('duetvault_app',oid,'TRUNCATE,REFERENCES,TRIGGER,MAINTAIN'),
            has_table_privilege('duetvault_worker',oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN'),
            has_table_privilege('public',oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN')
            FROM pg_class WHERE relnamespace='app'::regnamespace AND relname IN
              ('space_fixture_deletion_episodes','space_fixture_deletion_escalations','space_upload_fence_witnesses')
            ORDER BY relname COLLATE "C";""")==[
            "space_fixture_deletion_episodes|t|t|t|f|f|f|f|f",
            "space_fixture_deletion_escalations|t|t|t|f|f|f|f|f",
            "space_upload_fence_witnesses|t|t|t|t|t|f|f|f",
        ], "Work8 exact audit receipt and ephemeral fence ACL")
        require(s.send("""SELECT pg_catalog.format_type(a.atttypid,a.atttypmod),a.attnotnull,a.atthasdef
            FROM pg_catalog.pg_attribute a WHERE a.attrelid='app.space_fixture_transfer_runs'::regclass
            AND a.attname='genesis_txid' AND NOT a.attisdropped;""")==["xid8|f|f"],
            "0060 historical run genesis provenance nullable and no default")
        projection_checks.check_catalog(DB, s, version=LAST_MIGRATION)
        print("catalog: 118 app tables; 223 functions; 289 indexes; 283 user triggers; exact ACL/catalog; state schema private",
              flush=True)
        require(s.send(runner.ADVISORY_UNLOCK_STATEMENT) == ["t"], "unlock failed")
        print(f"applied now={len(pending)}; exact ledger={LAST_MIGRATION}; pending=0", flush=True)


def check_append_acl(cid, s):
    """Check the newly added objects separately from the historical total."""
    rows = s.send("""SELECT relname,
            relowner = 'duetvault_owner'::regrole,
            has_table_privilege('duetvault_app',oid,'UPDATE'),
            has_table_privilege('duetvault_app',oid,'DELETE'),
            has_table_privilege('duetvault_app',oid,'TRUNCATE, REFERENCES, TRIGGER, MAINTAIN'),
            has_table_privilege('duetvault_worker',oid,'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER, MAINTAIN'),
            has_table_privilege('public',oid,'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER, MAINTAIN'),
            NOT EXISTS (SELECT 1 FROM aclexplode(nullif(relacl, '{}'::aclitem[])) AS acl
                WHERE acl.grantor <> relowner OR acl.is_grantable
                    OR acl.grantee NOT IN (relowner, 'duetvault_app'::regrole))
        FROM pg_class
        WHERE relnamespace='app'::regnamespace AND relkind='r'
          AND relname IN ('account_locks', 'account_lock_operations',
                'account_unlock_initiate_history', 'account_recovery_key_attempts',
                'account_recovery_key_attempt_refs', 'account_otp_defences', 'account_otp_defence_refs',
                'account_vault_transfers', 'account_vault_transfer_operations',
                'account_relay_admissions', 'account_relay_admission_ledgers',
                'account_relay_admission_meters',
                'account_pending_device_begin_refs')
        ORDER BY relname COLLATE "C";""")
    require(rows == [
        "account_lock_operations|t|f|f|f|f|f|t",
        "account_locks|t|t|f|f|f|f|t",
        "account_otp_defence_refs|t|f|f|f|f|f|t",
        "account_otp_defences|t|t|f|f|f|f|t",
        "account_pending_device_begin_refs|t|f|f|f|f|f|t",
        "account_recovery_key_attempt_refs|t|f|f|f|f|f|t",
        "account_recovery_key_attempts|t|t|f|f|f|f|t",
        "account_relay_admission_ledgers|t|t|f|f|f|f|t",
        "account_relay_admission_meters|t|t|f|f|f|f|t",
        "account_relay_admissions|t|f|f|f|f|f|t",
        "account_unlock_initiate_history|t|f|t|f|f|f|t",
        "account_vault_transfer_operations|t|f|f|f|f|f|t",
        "account_vault_transfers|t|t|f|f|f|f|t",
    ], "0020-0027 table ownership or grants mismatch: " + repr(rows))
    funcs = s.send("""SELECT proname,
            proowner = 'duetvault_owner'::regrole,
            has_function_privilege('duetvault_app',oid,'EXECUTE'),
            has_function_privilege('duetvault_worker',oid,'EXECUTE'),
            has_function_privilege('public',oid,'EXECUTE'),
            NOT EXISTS (SELECT 1 FROM aclexplode(nullif(proacl, '{}'::aclitem[])) AS acl
                WHERE acl.grantor <> proowner OR acl.is_grantable OR acl.grantee <> proowner)
        FROM pg_proc WHERE pronamespace='app'::regnamespace AND pronargs=0
            AND proname IN ('guard_account_locks', 'guard_account_lock_operations',
                'guard_account_unlock_initiate_history', 'validate_account_lock',
                'guard_account_recovery_key_attempts', 'guard_account_recovery_key_attempt_refs',
                'validate_account_recovery_key_attempts', 'guard_account_otp_defences',
                'guard_account_otp_defence_refs', 'validate_account_otp_defences',
                'guard_account_vault_transfers', 'guard_account_vault_transfer_operations',
                'validate_account_vault_transfers',
                'guard_account_relay_admission_ledgers', 'guard_account_relay_admissions',
                'guard_account_relay_admission_meters', 'validate_account_relay_admissions',
                'guard_account_pending_device_begin_refs')
        ORDER BY proname COLLATE "C";""")
    require(funcs == [f"{name}|t|f|f|f|t" for name in (
        "guard_account_lock_operations", "guard_account_locks",
        "guard_account_otp_defence_refs", "guard_account_otp_defences",
        "guard_account_pending_device_begin_refs",
        "guard_account_recovery_key_attempt_refs", "guard_account_recovery_key_attempts",
        "guard_account_relay_admission_ledgers", "guard_account_relay_admission_meters",
        "guard_account_relay_admissions", "guard_account_unlock_initiate_history",
        "guard_account_vault_transfer_operations", "guard_account_vault_transfers",
        "validate_account_lock", "validate_account_otp_defences",
        "validate_account_recovery_key_attempts", "validate_account_relay_admissions",
        "validate_account_vault_transfers",
    )], "0020-0027 function ownership or grants mismatch: " + repr(funcs))
    check_0025_catalog(s)
    check_0026_catalog(s)
    check_0027_catalog(s)
    check_0028_catalog(s)
    check_0029_row_plants(cid, s)
    check_0030_row_plants(cid, s)
    check_0031_row_plants(cid, s)
    check_0032_catalog(s)
    check_0032_row_plants(cid, s)


def check_0028_catalog(s):
    """Slice 0028 audit end state: the 24 row and array types
    keep a null typacl, whose effective ACL is the built-in
    default alone (USAGE for the owner and for PUBLIC, not
    grantable), no column ACL on the 12 tables, no sequence or
    domain in schema app, TOAST owner with null relacl, the
    exact exploded default-privilege rows for the four
    roles, no view, materialized view, partitioned table
    or index, foreign table or standalone composite type
    and no security-definer function in schema app,
    migration or public, no non-system schema outside the
    three, schema public owned by pg_database_owner, no
    rewrite rule, policy, inheritance link or publication
    membership (explicit, by schema or all-tables) over
    the 12 tables, no dropped column on them, their exact
    181 live columns and 24 user triggers all enabled with
    no WHEN clause, and the 20 foreign keys (both sides
    ordinary tables in schema app, referenced namespace
    and relkind included) with 56 internal triggers
    behind them."""
    types = s.send("""SELECT typname,
            typowner = 'duetvault_owner'::regrole,
            typacl IS NULL,
            (SELECT count(*) FROM aclexplode(
                acldefault('T', typowner))) = 2,
            NOT EXISTS (SELECT 1 FROM aclexplode(
                    acldefault('T', typowner)) AS acl
                WHERE acl.grantee NOT IN (0, typowner)
                    OR acl.grantor <> typowner
                    OR acl.privilege_type <> 'USAGE'
                    OR acl.is_grantable)
        FROM pg_type
        WHERE typnamespace = 'app'::regnamespace
          AND typname IN (
            'account_locks', '_account_locks',
            'account_lock_operations',
            '_account_lock_operations',
            'account_unlock_initiate_history',
            '_account_unlock_initiate_history',
            'account_recovery_key_attempts',
            '_account_recovery_key_attempts',
            'account_recovery_key_attempt_refs',
            '_account_recovery_key_attempt_refs',
            'account_otp_defences', '_account_otp_defences',
            'account_otp_defence_refs',
            '_account_otp_defence_refs',
            'account_vault_transfers',
            '_account_vault_transfers',
            'account_vault_transfer_operations',
            '_account_vault_transfer_operations',
            'account_relay_admissions',
            '_account_relay_admissions',
            'account_relay_admission_ledgers',
            '_account_relay_admission_ledgers',
            'account_relay_admission_meters',
            '_account_relay_admission_meters')
        ORDER BY typname COLLATE "C";""")
    require(len(types) == 24
            and all(row.endswith("|t|t|t|t") for row in types),
            "0028 row/array typacl mismatch: " + repr(types))
    require(s.send("""SELECT count(*) FROM pg_attribute AS a
        JOIN pg_class AS c ON c.oid = a.attrelid
        WHERE c.relnamespace = 'app'::regnamespace
          AND c.relkind = 'r' AND a.attnum > 0
          AND a.attacl IS NOT NULL
          AND c.relname IN (
            'account_locks', 'account_lock_operations',
            'account_unlock_initiate_history',
            'account_recovery_key_attempts',
            'account_recovery_key_attempt_refs',
            'account_otp_defences', 'account_otp_defence_refs',
            'account_vault_transfers',
            'account_vault_transfer_operations',
            'account_relay_admissions',
            'account_relay_admission_ledgers',
            'account_relay_admission_meters');""") == ["0"],
            "0028 column attacl present")
    require(s.send("""SELECT
            (SELECT count(*) FROM pg_class
                WHERE relnamespace = 'app'::regnamespace
                    AND relkind = 'S'),
            (SELECT count(*) FROM pg_type
                WHERE typnamespace = 'app'::regnamespace
                    AND typtype = 'd'),
            (SELECT count(*) FROM pg_class AS c
                JOIN pg_class AS tc
                    ON tc.oid = c.reltoastrelid
                WHERE c.relnamespace = 'app'::regnamespace
                    AND c.relkind = 'r'
                    AND c.relname IN (
                        'account_locks',
                        'account_lock_operations',
                        'account_unlock_initiate_history',
                        'account_recovery_key_attempts',
                        'account_recovery_key_attempt_refs',
                        'account_otp_defences',
                        'account_otp_defence_refs',
                        'account_vault_transfers',
                        'account_vault_transfer_operations',
                        'account_relay_admissions',
                        'account_relay_admission_ledgers',
                        'account_relay_admission_meters')
                    AND (tc.relkind <> 't'
                        OR tc.relowner
                            <> 'duetvault_owner'::regrole
                        OR tc.relacl IS NOT NULL));""")
            == ["0|0|0"],
            "0028 sequence, domain or TOAST drift present")
    require(s.send("""SELECT
            (SELECT count(*) FROM pg_class
                WHERE relnamespace = 'app'::regnamespace
                    AND relkind IN ('v', 'm', 'p', 'f')),
            (SELECT count(*) FROM pg_proc
                WHERE pronamespace = 'app'::regnamespace
                    AND prosecdef),
            (SELECT count(*) FROM pg_rewrite AS rw
                JOIN pg_class AS c ON c.oid = rw.ev_class
                WHERE c.relnamespace = 'app'::regnamespace
                    AND rw.rulename <> '_RETURN'),
            (SELECT count(*) FROM pg_policy AS pol
                JOIN pg_class AS c ON c.oid = pol.polrelid
                WHERE c.relnamespace = 'app'::regnamespace
                    AND c.relname IN (
                        'account_locks',
                        'account_lock_operations',
                        'account_unlock_initiate_history',
                        'account_recovery_key_attempts',
                        'account_recovery_key_attempt_refs',
                        'account_otp_defences',
                        'account_otp_defence_refs',
                        'account_vault_transfers',
                        'account_vault_transfer_operations',
                        'account_relay_admissions',
                        'account_relay_admission_ledgers',
                        'account_relay_admission_meters')),
            (SELECT count(*) FROM pg_inherits AS inh
                JOIN pg_class AS c
                    ON c.oid IN (inh.inhrelid, inh.inhparent)
                WHERE c.relnamespace = 'app'::regnamespace
                    AND c.relname IN (
                        'account_locks',
                        'account_lock_operations',
                        'account_unlock_initiate_history',
                        'account_recovery_key_attempts',
                        'account_recovery_key_attempt_refs',
                        'account_otp_defences',
                        'account_otp_defence_refs',
                        'account_vault_transfers',
                        'account_vault_transfer_operations',
                        'account_relay_admissions',
                        'account_relay_admission_ledgers',
                        'account_relay_admission_meters')),
            (SELECT count(*) FROM pg_publication_rel AS pr
                JOIN pg_class AS c ON c.oid = pr.prrelid
                WHERE c.relnamespace = 'app'::regnamespace
                    AND c.relname IN (
                        'account_locks',
                        'account_lock_operations',
                        'account_unlock_initiate_history',
                        'account_recovery_key_attempts',
                        'account_recovery_key_attempt_refs',
                        'account_otp_defences',
                        'account_otp_defence_refs',
                        'account_vault_transfers',
                        'account_vault_transfer_operations',
                        'account_relay_admissions',
                        'account_relay_admission_ledgers',
                        'account_relay_admission_meters')),
            (SELECT count(*) FROM pg_publication
                WHERE puballtables),
            (SELECT count(*) FROM pg_attribute AS a
                JOIN pg_class AS c ON c.oid = a.attrelid
                WHERE c.relnamespace = 'app'::regnamespace
                    AND c.relkind = 'r' AND a.attnum > 0
                    AND NOT a.attisdropped
                    AND c.relname IN (
                        'account_locks',
                        'account_lock_operations',
                        'account_unlock_initiate_history',
                        'account_recovery_key_attempts',
                        'account_recovery_key_attempt_refs',
                        'account_otp_defences',
                        'account_otp_defence_refs',
                        'account_vault_transfers',
                        'account_vault_transfer_operations',
                        'account_relay_admissions',
                        'account_relay_admission_ledgers',
                        'account_relay_admission_meters')),
            (SELECT count(*) FROM pg_trigger AS t
                JOIN pg_class AS c ON c.oid = t.tgrelid
                WHERE c.relnamespace = 'app'::regnamespace
                    AND NOT t.tgisinternal
                    AND c.relname IN (
                        'account_locks',
                        'account_lock_operations',
                        'account_unlock_initiate_history',
                        'account_recovery_key_attempts',
                        'account_recovery_key_attempt_refs',
                        'account_otp_defences',
                        'account_otp_defence_refs',
                        'account_vault_transfers',
                        'account_vault_transfer_operations',
                        'account_relay_admissions',
                        'account_relay_admission_ledgers',
                        'account_relay_admission_meters')),
            (SELECT count(*) FROM pg_publication_namespace
                WHERE pnnspid IN ('app'::regnamespace,
                    'migration'::regnamespace,
                    'public'::regnamespace)),
            (SELECT count(*) FROM pg_namespace
                WHERE nspname NOT IN ('app', 'migration',
                        'public', 'pg_catalog',
                        'information_schema', 'pg_toast')
                    AND left(nspname, 8) <> 'pg_temp_'
                    AND left(nspname, 14)
                        <> 'pg_toast_temp_'),
            (SELECT count(*) FROM pg_namespace
                WHERE nspname = 'public'
                    AND nspowner = 'pg_database_owner'
                        ::regrole),
            (SELECT count(*) FROM pg_class
                WHERE relnamespace IN ('app'::regnamespace,
                        'migration'::regnamespace,
                        'public'::regnamespace)
                    AND relkind IN ('I', 'c')),
            (SELECT count(*) FROM pg_proc
                WHERE pronamespace IN ('migration'
                        ::regnamespace,
                        'public'::regnamespace)
                    AND prosecdef),
            (SELECT count(*) FROM pg_attribute AS a
                JOIN pg_class AS c ON c.oid = a.attrelid
                WHERE c.relnamespace = 'app'::regnamespace
                    AND a.attnum > 0 AND a.attisdropped
                    AND c.relname IN (
                        'account_locks',
                        'account_lock_operations',
                        'account_unlock_initiate_history',
                        'account_recovery_key_attempts',
                        'account_recovery_key_attempt_refs',
                        'account_otp_defences',
                        'account_otp_defence_refs',
                        'account_vault_transfers',
                        'account_vault_transfer_operations',
                        'account_relay_admissions',
                        'account_relay_admission_ledgers',
                        'account_relay_admission_meters')),
            (SELECT count(*) FROM pg_trigger AS t
                JOIN pg_class AS c ON c.oid = t.tgrelid
                WHERE c.relnamespace = 'app'::regnamespace
                    AND NOT t.tgisinternal
                    AND c.relname IN (
                        'account_locks',
                        'account_lock_operations',
                        'account_unlock_initiate_history',
                        'account_recovery_key_attempts',
                        'account_recovery_key_attempt_refs',
                        'account_otp_defences',
                        'account_otp_defence_refs',
                        'account_vault_transfers',
                        'account_vault_transfer_operations',
                        'account_relay_admissions',
                        'account_relay_admission_ledgers',
                        'account_relay_admission_meters')
                    AND (t.tgenabled <> 'O'
                        OR t.tgqual IS NOT NULL
                        OR t.tgattr::text <> ''
                        OR t.tgnargs <> 0)),
            (SELECT count(*) FROM pg_constraint AS con
                JOIN pg_class AS c ON c.oid = con.conrelid
                JOIN pg_class AS rc ON rc.oid = con.confrelid
                WHERE con.contype = 'f'
                    AND c.relnamespace = 'app'::regnamespace
                    AND c.relkind = 'r'
                    AND rc.relnamespace = 'app'::regnamespace
                    AND rc.relkind = 'r'
                    AND c.relname IN (
                        'account_locks',
                        'account_lock_operations',
                        'account_unlock_initiate_history',
                        'account_recovery_key_attempts',
                        'account_recovery_key_attempt_refs',
                        'account_otp_defences',
                        'account_otp_defence_refs',
                        'account_vault_transfers',
                        'account_vault_transfer_operations',
                        'account_relay_admissions',
                        'account_relay_admission_ledgers',
                        'account_relay_admission_meters')),
            (SELECT count(*) FROM pg_trigger AS t
                JOIN pg_class AS c ON c.oid = t.tgrelid
                WHERE c.relnamespace = 'app'::regnamespace
                    AND t.tgisinternal
                    AND c.relname IN (
                        'account_locks',
                        'account_lock_operations',
                        'account_unlock_initiate_history',
                        'account_recovery_key_attempts',
                        'account_recovery_key_attempt_refs',
                        'account_otp_defences',
                        'account_otp_defence_refs',
                        'account_vault_transfers',
                        'account_vault_transfer_operations',
                        'account_relay_admissions',
                        'account_relay_admission_ledgers',
                        'account_relay_admission_meters'));""")
            # 56 internal triggers up to 0032, plus the two that the
            # 0033 foreign key puts on account_otp_defence_refs.
            # 0040 adds one user guard and two referenced-side FK
            # triggers on account_relay_admission_meters; 0042 adds
            # one deferred meter/attempt validator. Exact pins.
            # 0044 adds one immutable legacy expiry provenance column.
            # 0046 adds exactly one conditional deferred trigger on
            # account_vault_transfers; fingerprint pins its full predicate.
            # 0052 adds exactly the conditional account lock source-cut
            # trigger; full fingerprint pins its predicate and body.
            # 0065 adds precisely two referenced-side internal FK
            # triggers on account_lock_operations. All other measured
            # 18-axis counts remain unchanged.
            == ["0|0|0|0|0|0|0|182|29|0|0|1|0|0|0|3|20|62"],
            "0028 inventory, indirect-access or deep "
            "identity drift present")
    require(s.send("""SELECT count(*),
            count(*) FILTER (WHERE a.grantee
                = 'duetvault_owner'::regrole
                AND a.grantor = 'duetvault_owner'::regrole
                AND NOT a.is_grantable)
        FROM pg_default_acl AS d
        CROSS JOIN LATERAL aclexplode(
            nullif(d.defaclacl, '{}'::aclitem[])) AS a
        WHERE d.defaclrole IN (
            'duetvault_owner'::regrole,
            'duetvault_migrator'::regrole,
            'duetvault_app'::regrole,
            'duetvault_worker'::regrole);""") == ["2|2"],
            "0028 pg_default_acl exploded rows mismatch")
    # What those rows are for: a function or type the owner adds
    # later starts closed to PUBLIC, so to app and worker too.
    s.send("BEGIN;")
    s.send("CREATE FUNCTION app.future_function() RETURNS void "
           "LANGUAGE plpgsql SET search_path = '' "
           "AS $$\nBEGIN\nEND;\n$$;")
    s.send("CREATE TYPE app.future_type AS ENUM ('planted');")
    future = s.send("""SELECT r.rolname,
            has_function_privilege(
                r.oid, 'app.future_function()', 'EXECUTE'),
            has_type_privilege(r.oid, 'app.future_type', 'USAGE')
        FROM pg_roles AS r
        WHERE r.rolname IN ('duetvault_app', 'duetvault_worker')
        ORDER BY r.rolname COLLATE "C";""")
    s.send("ROLLBACK;")
    require(future == ["duetvault_app|f|f",
                       "duetvault_worker|f|f"],
            "a future owner function or type starts open: "
            + repr(future))


def check_0025_catalog(s):
    """Slice 0025 ALTER end state: exact columns, constraints,
    dedupe key and replaced-function ACL, nothing left _0025."""
    cols = s.send("""SELECT c.relname || '.' || a.attname || ':' || ty.typname
        FROM pg_attribute AS a
        JOIN pg_class AS c ON c.oid = a.attrelid
        JOIN pg_type AS ty ON ty.oid = a.atttypid
        WHERE c.relnamespace = 'app'::regnamespace
          AND a.attnum > 0 AND NOT a.attisdropped
          AND NOT a.attnotnull AND NOT a.atthasdef
          AND a.attidentity = '' AND a.attgenerated = ''
          AND (c.relname, a.attname) IN (
            ('account_audit_log_entries', 'recovery_purpose'),
            ('account_audit_log_entries', 'recovery_consecutive_failures'),
            ('account_audit_log_entries', 'recovery_attempt_expired'),
            ('account_audit_log_entries', 'recovery_previous_consecutive_failures'),
            ('account_audit_log_entries', 'recovery_key_version'),
            ('account_audit_log_entries', 'otp_purpose'),
            ('account_audit_log_entries', 'otp_suppressed_burns'),
            ('account_audit_log_entries', 'otp_attempt_expired'),
            ('account_audit_log_entries', 'otp_previous_failed_attempts'),
            ('account_audit_log_entries', 'account_lock_reason'),
            ('account_audit_log_entries', 'account_lock_authority'),
            ('account_audit_logs', 'last_operation_recovery_purpose'),
            ('account_audit_logs', 'last_operation_recovery_consecutive_failures'),
            ('account_audit_logs', 'last_operation_recovery_attempt_expired'),
            ('account_audit_logs', 'last_operation_recovery_previous_consecutive_failures'),
            ('account_audit_logs', 'last_operation_recovery_key_version'),
            ('account_audit_logs', 'last_operation_otp_purpose'),
            ('account_audit_logs', 'last_operation_otp_suppressed_burns'),
            ('account_audit_logs', 'last_operation_otp_attempt_expired'),
            ('account_audit_logs', 'last_operation_otp_previous_failed_attempts'),
            ('account_audit_logs', 'last_operation_account_lock_reason'),
            ('account_audit_logs', 'last_operation_account_lock_authority'),
            ('notification_deliveries', 'kind_recovery_consecutive_failures'),
            ('notification_deliveries', 'kind_otp_purpose'),
            ('notification_deliveries', 'kind_otp_suppressed_burns'),
            ('notification_deliveries', 'kind_account_lock_phase'))
        ORDER BY (c.relname || '.' || a.attname || ':' || ty.typname)
            COLLATE "C";""")
    require(cols == [
        "account_audit_log_entries.account_lock_authority:text",
        "account_audit_log_entries.account_lock_reason:text",
        "account_audit_log_entries.otp_attempt_expired:bool",
        "account_audit_log_entries.otp_previous_failed_attempts:int8",
        "account_audit_log_entries.otp_purpose:text",
        "account_audit_log_entries.otp_suppressed_burns:int8",
        "account_audit_log_entries.recovery_attempt_expired:bool",
        "account_audit_log_entries.recovery_consecutive_failures:int8",
        "account_audit_log_entries.recovery_key_version:int8",
        "account_audit_log_entries.recovery_previous_consecutive_failures:int8",
        "account_audit_log_entries.recovery_purpose:text",
        "account_audit_logs.last_operation_account_lock_authority:text",
        "account_audit_logs.last_operation_account_lock_reason:text",
        "account_audit_logs.last_operation_otp_attempt_expired:bool",
        "account_audit_logs.last_operation_otp_previous_failed_attempts:int8",
        "account_audit_logs.last_operation_otp_purpose:text",
        "account_audit_logs.last_operation_otp_suppressed_burns:int8",
        "account_audit_logs.last_operation_recovery_attempt_expired:bool",
        "account_audit_logs.last_operation_recovery_consecutive_failures:int8",
        "account_audit_logs.last_operation_recovery_key_version:int8",
        "account_audit_logs.last_operation_recovery_previous_consecutive_failures:int8",
        "account_audit_logs.last_operation_recovery_purpose:text",
        "notification_deliveries.kind_account_lock_phase:text",
        "notification_deliveries.kind_otp_purpose:text",
        "notification_deliveries.kind_otp_suppressed_burns:int8",
        "notification_deliveries.kind_recovery_consecutive_failures:int8",
    ], "0025 payload columns mismatch: " + repr(cols))
    cons = s.send("""SELECT conname FROM pg_constraint AS con
        JOIN pg_class AS c ON c.oid = con.conrelid
        WHERE c.relnamespace = 'app'::regnamespace
          AND con.convalidated
          AND conname IN (
            'ck_account_audit_log_entries_source_kind',
            'ck_account_audit_log_entries_kind',
            'ck_account_audit_log_entries_sub_axes',
            'ck_account_audit_log_entries_axes_matrix',
            'ck_account_audit_log_entries_value_sets',
            'ck_account_audit_log_entries_value_bounds',
            'ck_account_audit_logs_operation_source_kind',
            'ck_account_audit_logs_operation_entry_kind',
            'ck_account_audit_logs_operation_sub_axes',
            'ck_account_audit_logs_operation_matrix',
            'ck_account_audit_logs_operation_value_sets',
            'ck_account_audit_logs_operation_value_bounds',
            'ck_notification_deliveries_closed_sets',
            'ck_notification_deliveries_kind_matrix',
            'ck_notification_deliveries_kind_values')
        ORDER BY conname COLLATE "C";""")
    require(cons == [
        "ck_account_audit_log_entries_axes_matrix",
        "ck_account_audit_log_entries_kind",
        "ck_account_audit_log_entries_source_kind",
        "ck_account_audit_log_entries_sub_axes",
        "ck_account_audit_log_entries_value_bounds",
        "ck_account_audit_log_entries_value_sets",
        "ck_account_audit_logs_operation_entry_kind",
        "ck_account_audit_logs_operation_matrix",
        "ck_account_audit_logs_operation_source_kind",
        "ck_account_audit_logs_operation_sub_axes",
        "ck_account_audit_logs_operation_value_bounds",
        "ck_account_audit_logs_operation_value_sets",
        "ck_notification_deliveries_closed_sets",
        "ck_notification_deliveries_kind_matrix",
        "ck_notification_deliveries_kind_values",
    ], "0025 validated constraints mismatch: " + repr(cons))
    require(s.send("""SELECT count(*) FROM pg_constraint AS con
        JOIN pg_class AS c ON c.oid = con.conrelid
        WHERE c.relnamespace = 'app'::regnamespace
          AND conname LIKE '%\\_0025';""") == ["0"],
        "0025 constraint name left behind")
    dedupe = s.send("""SELECT array_agg(a.attname::text ORDER BY k.ord)
        FROM pg_index AS ix
        JOIN pg_class AS ic ON ic.oid = ix.indexrelid
        JOIN pg_class AS t ON t.oid = ix.indrelid
        CROSS JOIN LATERAL unnest(
            string_to_array(ix.indkey::text, ' ')::integer[])
            WITH ORDINALITY AS k(attnum, ord)
        JOIN pg_attribute AS a
            ON a.attrelid = t.oid AND a.attnum = k.attnum
        WHERE ic.relnamespace = 'app'::regnamespace
          AND ic.relname = 'uq_notification_deliveries_dedupe'
          AND ix.indisunique AND ix.indnullsnotdistinct
          AND ix.indpred IS NULL AND ix.indexprs IS NULL;""")
    require(dedupe == ["{source_kind,source_operation_id,notify_target,"
                        "variant_kind,subkind,kind_subject_device_id,"
                        "kind_from_device_id,kind_to_device_id,"
                        "kind_primary_device_id,kind_to_identity_id,"
                        "closure_outcome,kind_recovery_consecutive_failures,"
                        "kind_otp_purpose,kind_otp_suppressed_burns,"
                        "kind_account_lock_phase,"
                        "kind_pending_cancelled_by,recipient_kind,"
                        "recipient_account_id,recipient_device_id,"
                        "recipient_identity_id,recipient_closure_id}"],
            "0025/0027 dedupe index mismatch: " + repr(dedupe))
    funcs = s.send("""SELECT proname,
            proowner = 'duetvault_owner'::regrole,
            has_function_privilege('public', oid, 'EXECUTE')
        FROM pg_proc WHERE pronamespace = 'app'::regnamespace
          AND pronargs = 0 AND proname IN (
            'guard_account_audit_logs', 'guard_account_audit_log_entries',
            'validate_account_audit_log', 'guard_notification_deliveries')
        ORDER BY proname COLLATE "C";""")
    require(funcs == [f"{name}|t|f" for name in (
        "guard_account_audit_log_entries", "guard_account_audit_logs",
        "guard_notification_deliveries", "validate_account_audit_log",
    )], "0025 replaced function ACL mismatch: " + repr(funcs))


# One planted definition drift per case, each on a 0025 target
# table or a pinned function/schema, applied as the owner
# inside a transaction that also carries the 0025 state row.
# The 0025 file must fail its preflight (the transaction stays
# aborted, so the probe after the file returns no row); the
# plant then rolls back and the ledger must still hold exactly
# the 24 applied rows. A plant that itself fails to apply is
# caught by the 'planted' probe before the file is sent, so a
# broken plant cannot masquerade as a preflight rejection.
PLANTS_0025 = [
    ("check constraint definition widened",
     "ALTER TABLE app.account_audit_logs "
     "DROP CONSTRAINT ck_account_audit_logs_phase;\n"
     "ALTER TABLE app.account_audit_logs "
     "ADD CONSTRAINT ck_account_audit_logs_phase CHECK "
     "(phase IN ('open', 'closed', 'finished', 'deleted', "
     "'planted'));"),
    ("check constraint not validated",
     "ALTER TABLE app.account_audit_logs "
     "DROP CONSTRAINT ck_account_audit_logs_phase;\n"
     "ALTER TABLE app.account_audit_logs "
     "ADD CONSTRAINT ck_account_audit_logs_phase CHECK "
     "(phase IN ('open', 'closed', 'finished', 'deleted')) "
     "NOT VALID;"),
    ("foreign key delete action changed",
     "ALTER TABLE app.account_audit_logs "
     "DROP CONSTRAINT fk_account_audit_logs_account;\n"
     "ALTER TABLE app.account_audit_logs "
     "ADD CONSTRAINT fk_account_audit_logs_account "
     "FOREIGN KEY (account_id) REFERENCES app.accounts "
     "(account_id) ON DELETE CASCADE ON UPDATE NO ACTION;"),
    ("unique constraint key columns changed",
     "ALTER TABLE app.notification_delivery_undeleted_refs "
     "DROP CONSTRAINT uq_notification_delivery_undeleted_refs_key;\n"
     "ALTER TABLE app.notification_delivery_undeleted_refs "
     "ADD CONSTRAINT uq_notification_delivery_undeleted_refs_key "
     "UNIQUE NULLS NOT DISTINCT (delivery_id, ref_kind);"),
    ("index ordering option changed",
     "DROP INDEX app.ix_notification_deliveries_claim_expiry;\n"
     "CREATE INDEX ix_notification_deliveries_claim_expiry "
     "ON app.notification_deliveries (claim_expires_at DESC) "
     "WHERE state_kind = 'claimed';"),
    ("index predicate narrowed",
     "DROP INDEX app.ix_notification_deliveries_due;\n"
     "CREATE INDEX ix_notification_deliveries_due "
     "ON app.notification_deliveries "
     "(next_attempt_at, delivery_id) "
     "WHERE state_kind = 'pending';"),
    ("index opclass and collation changed",
     "DROP INDEX app.uq_notification_deliveries_dedupe;\n"
     "CREATE UNIQUE INDEX uq_notification_deliveries_dedupe "
     "ON app.notification_deliveries ("
     "source_kind text_pattern_ops, source_operation_id, "
     "notify_target, variant_kind, subkind, "
     "kind_subject_device_id, kind_from_device_id, "
     "kind_to_device_id, kind_primary_device_id, "
     "kind_to_identity_id, closure_outcome, recipient_kind, "
     "recipient_account_id, recipient_device_id, "
     "recipient_identity_id, recipient_closure_id) "
     "NULLS NOT DISTINCT;"),
    ("index expression planted",
     "DROP INDEX app.ix_notification_deliveries_claim_expiry;\n"
     "CREATE INDEX ix_notification_deliveries_claim_expiry "
     "ON app.notification_deliveries "
     "((lower(state_kind))) "
     "WHERE state_kind = 'claimed';"),
    ("trigger timing narrowed",
     "DROP TRIGGER trg_account_audit_logs_guard "
     "ON app.account_audit_logs;\n"
     "CREATE TRIGGER trg_account_audit_logs_guard "
     "BEFORE INSERT ON app.account_audit_logs "
     "FOR EACH ROW EXECUTE FUNCTION "
     "app.guard_account_audit_logs();"),
    # The mixed INSERT/UPDATE/DELETE trigger cannot refer to NEW
    # or OLD here. A constant still creates a non-null tgqual.
    ("trigger when clause planted",
     "DROP TRIGGER trg_account_audit_logs_guard "
     "ON app.account_audit_logs;\n"
     "CREATE TRIGGER trg_account_audit_logs_guard "
     "BEFORE INSERT OR UPDATE OR DELETE "
     "ON app.account_audit_logs FOR EACH ROW "
     "WHEN (false) "
     "EXECUTE FUNCTION app.guard_account_audit_logs();"),
    ("trigger update-of column planted",
     "DROP TRIGGER trg_account_audit_logs_guard "
     "ON app.account_audit_logs;\n"
     "CREATE TRIGGER trg_account_audit_logs_guard "
     "BEFORE INSERT OR UPDATE OF phase OR DELETE "
     "ON app.account_audit_logs FOR EACH ROW "
     "EXECUTE FUNCTION app.guard_account_audit_logs();"),
    ("constraint trigger initially immediate",
     "DROP TRIGGER trg_account_audit_logs_valid "
     "ON app.account_audit_logs;\n"
     "CREATE CONSTRAINT TRIGGER trg_account_audit_logs_valid "
     "AFTER INSERT OR UPDATE ON app.account_audit_logs "
     "DEFERRABLE INITIALLY IMMEDIATE FOR EACH ROW "
     "EXECUTE FUNCTION app.validate_account_audit_log();"),
    ("guard_fail body replaced",
     "CREATE OR REPLACE FUNCTION app.guard_fail() "
     "RETURNS void LANGUAGE plpgsql SET search_path = '' "
     "AS $$\nBEGIN\n"
     "    RAISE EXCEPTION 'planted' USING ERRCODE = '55000';\n"
     "END;\n$$;"),
    ("table acl widened",
     "GRANT DELETE ON app.account_audit_logs "
     "TO duetvault_worker;"),
    ("column acl planted",
     "GRANT SELECT (phase) ON app.account_audit_logs "
     "TO duetvault_worker;"),
    ("schema acl widened",
     "GRANT CREATE ON SCHEMA app TO duetvault_worker;"),
    ("function acl widened",
     "GRANT EXECUTE ON FUNCTION "
     "app.guard_account_audit_logs() TO duetvault_app;"),
    ("rewrite rule planted",
     "CREATE RULE planted_rule AS ON INSERT "
     "TO app.account_audit_logs DO INSTEAD NOTHING;"),
    ("column collation changed",
     "ALTER TABLE app.account_audit_log_entries "
     "ALTER COLUMN enrollment_method TYPE text "
     "COLLATE \"C\";"),
    ("check constraint column cast to text with quoted "
     "integer planted",
     "ALTER TABLE app.account_audit_logs "
     "DROP CONSTRAINT ck_account_audit_logs_policy;\n"
     "ALTER TABLE app.account_audit_logs "
     "ADD CONSTRAINT ck_account_audit_logs_policy CHECK "
     "(max_tracked_entries::text >= '1' "
     "AND max_tracked_entries <= 50000 "
     "AND retention_seconds BETWEEN 1 AND 31536000);"),
    ("check constraint column cast to date planted",
     "ALTER TABLE app.account_audit_logs "
     "DROP CONSTRAINT ck_account_audit_logs_last_occurred;\n"
     "ALTER TABLE app.account_audit_logs "
     "ADD CONSTRAINT ck_account_audit_logs_last_occurred "
     "CHECK (last_occurred_at::date >= created_at::date);"),
    # timestamptz::date alone is session-timezone dependent and
    # PostgreSQL rejects it in an index predicate before preflight.
    ("index predicate cast planted",
     "DROP INDEX app.ix_notification_deliveries_claim_expiry;\n"
     "CREATE INDEX ix_notification_deliveries_claim_expiry "
     "ON app.notification_deliveries (claim_expires_at) "
     "WHERE (claim_expires_at AT TIME ZONE 'UTC')::date "
     "IS NOT NULL;"),
    ("validate_notification_delivery body replaced",
     "CREATE OR REPLACE FUNCTION "
     "app.validate_notification_delivery() "
     "RETURNS trigger LANGUAGE plpgsql SET search_path = '' "
     "AS $$\nBEGIN\n"
     "    RAISE EXCEPTION 'planted' USING ERRCODE = '55000';\n"
     "END;\n$$;"),
    ("guard_notification_delivery_undeleted_refs body "
     "replaced",
     "CREATE OR REPLACE FUNCTION "
     "app.guard_notification_delivery_undeleted_refs() "
     "RETURNS trigger LANGUAGE plpgsql SET search_path = '' "
     "AS $$\nBEGIN\n"
     "    RAISE EXCEPTION 'planted' USING ERRCODE = '55000';\n"
     "END;\n$$;"),
    ("validate_notification_delivery acl widened",
     "GRANT EXECUTE ON FUNCTION "
     "app.validate_notification_delivery() "
     "TO duetvault_app;"),
    ("guard_notification_delivery_undeleted_refs acl widened",
     "GRANT EXECUTE ON FUNCTION "
     "app.guard_notification_delivery_undeleted_refs() "
     "TO duetvault_worker;"),
    ("column domain app.text planted",
     "CREATE DOMAIN app.text AS text;\n"
     "ALTER TABLE app.account_audit_logs "
     "ALTER COLUMN phase TYPE app.text;"),
    ("dropped column planted",
     "ALTER TABLE app.notification_delivery_undeleted_refs "
     "ADD COLUMN planted_axis text;\n"
     "ALTER TABLE app.notification_delivery_undeleted_refs "
     "DROP COLUMN planted_axis;"),
    ("referenced primary key swapped for unique constraint "
     "under the same pk_ name",
     "ALTER TABLE app.spaces "
     "DROP CONSTRAINT pk_spaces CASCADE;\n"
     "ALTER TABLE app.spaces "
     "ADD CONSTRAINT pk_spaces UNIQUE (space_id);\n"
     "ALTER TABLE app.notification_deliveries "
     "ADD CONSTRAINT fk_notification_deliveries_context_space "
     "FOREIGN KEY (context_space_id) "
     "REFERENCES app.spaces (space_id) "
     "ON DELETE RESTRICT ON UPDATE NO ACTION;\n"
     "ALTER TABLE app.notification_delivery_undeleted_refs "
     "ADD CONSTRAINT "
     "fk_notification_delivery_undeleted_refs_space "
     "FOREIGN KEY (ref_space_id) "
     "REFERENCES app.spaces (space_id) "
     "ON DELETE RESTRICT ON UPDATE NO ACTION;"),
]

def check_0026_catalog(s):
    """Final catalog retains every slice 0026 pending slot axis
    and validated constraint, plus the exact 0065 immutable system
    cancellation source; nothing left _0026. Prefix preflight
    fingerprints still test the historical unmodified shape."""
    cols = s.send("""SELECT a.attname || ':' || ty.typname
        FROM pg_attribute AS a
        JOIN pg_class AS c ON c.oid = a.attrelid
        JOIN pg_type AS ty ON ty.oid = a.atttypid
        WHERE c.relnamespace = 'app'::regnamespace
          AND c.relname = 'account_device_registries'
          AND a.attnum > 0 AND NOT a.attisdropped
          AND NOT a.attnotnull AND NOT a.atthasdef
          AND a.attidentity = '' AND a.attgenerated = ''
          AND a.attname LIKE 'pending\\_%'
        ORDER BY a.attnum;""")
    require(cols == [
        "pending_id:uuid",
        "pending_candidate_device_id:uuid",
        "pending_fingerprint_digest:bytea",
        "pending_platform_digest:bytea",
        "pending_digest_version:int8",
        "pending_status:text",
        "pending_created_at:timestamptz",
        "pending_expires_at:timestamptz",
        "pending_terminal_at:timestamptz",
        "pending_cancelled_by_device_id:uuid",
        "pending_cancelled_by_account_lock_operation_id:uuid",
    ], "0026/0065 final pending slot columns mismatch: " + repr(cols))
    cons = s.send("""SELECT conname FROM pg_constraint AS con
        JOIN pg_class AS c ON c.oid = con.conrelid
        WHERE c.relnamespace = 'app'::regnamespace
          AND con.convalidated
          AND conname IN (
            'ck_account_device_registries_pending_ids',
            'ck_account_device_registries_pending_status',
            'ck_account_device_registries_pending_matrix',
            'ck_account_device_registries_pending_whole_seconds',
            'pk_account_pending_device_begin_refs',
            'fk_account_pending_device_begin_refs_head',
            'uq_account_pending_device_begin_refs_generation',
            'ck_account_pending_device_begin_refs_ids',
            'ck_account_pending_device_begin_refs_generation',
            'ck_account_pending_device_begin_refs_whole_seconds',
            'fk_device_registry_pending_lock_source')
        ORDER BY conname COLLATE "C";""")
    require(cons == [
        "ck_account_device_registries_pending_ids",
        "ck_account_device_registries_pending_matrix",
        "ck_account_device_registries_pending_status",
        "ck_account_device_registries_pending_whole_seconds",
        "ck_account_pending_device_begin_refs_generation",
        "ck_account_pending_device_begin_refs_ids",
        "ck_account_pending_device_begin_refs_whole_seconds",
        "fk_account_pending_device_begin_refs_head",
        "fk_device_registry_pending_lock_source",
        "pk_account_pending_device_begin_refs",
        "uq_account_pending_device_begin_refs_generation",
    ], "0026/0065 final validated constraints mismatch: " + repr(cons))
    require(s.send("""SELECT convalidated,contype,confdeltype,confupdtype,
        (SELECT array_agg(a.attname::text ORDER BY k.ord)
         FROM unnest(conkey) WITH ORDINALITY AS k(attnum,ord)
         JOIN pg_attribute a ON a.attrelid=conrelid AND a.attnum=k.attnum),
        (SELECT array_agg(a.attname::text ORDER BY k.ord)
         FROM unnest(confkey) WITH ORDINALITY AS k(attnum,ord)
         JOIN pg_attribute a ON a.attrelid=confrelid AND a.attnum=k.attnum)
        FROM pg_constraint
        WHERE conrelid='app.account_device_registries'::regclass
          AND confrelid='app.account_lock_operations'::regclass
          AND conname='fk_device_registry_pending_lock_source';""") ==
        ["t|f|r|a|{account_id,pending_cancelled_by_account_lock_operation_id}|{account_id,operation_id}"],
        "0065 exact validated pending cancellation source FK")
    require(s.send("""SELECT count(*) FROM pg_constraint AS con
        JOIN pg_class AS c ON c.oid = con.conrelid
        WHERE c.relnamespace = 'app'::regnamespace
          AND conname LIKE '%\\_0026';""") == ["0"],
        "0026 constraint name left behind")
    ref_cols = s.send("""SELECT a.attname || ':' || ty.typname
            || ':' || a.attnotnull
        FROM pg_attribute AS a
        JOIN pg_class AS c ON c.oid = a.attrelid
        JOIN pg_type AS ty ON ty.oid = a.atttypid
        WHERE c.relnamespace = 'app'::regnamespace
          AND c.relname = 'account_pending_device_begin_refs'
          AND a.attnum > 0 AND NOT a.attisdropped
          AND NOT a.atthasdef
        ORDER BY a.attnum;""")
    require(ref_cols == [
        "account_id:uuid:true",
        "pending_id:uuid:true",
        "begun_at:timestamptz:true",
        "resulting_generation:int8:true",
    ], "0026 begin reference columns mismatch: " + repr(ref_cols))
    begun = s.send("""SELECT array_agg(a.attname::text ORDER BY k.ord)
        FROM pg_index AS ix
        JOIN pg_class AS ic ON ic.oid = ix.indexrelid
        JOIN pg_class AS t ON t.oid = ix.indrelid
        CROSS JOIN LATERAL unnest(
            string_to_array(ix.indkey::text, ' ')::integer[])
            WITH ORDINALITY AS k(attnum, ord)
        JOIN pg_attribute AS a
            ON a.attrelid = t.oid AND a.attnum = k.attnum
        WHERE ic.relnamespace = 'app'::regnamespace
          AND ic.relname
              = 'ix_account_pending_device_begin_refs_begun'
          AND NOT ix.indisunique
          AND ix.indpred IS NULL AND ix.indexprs IS NULL;""")
    require(begun == ["{account_id,begun_at}"],
            "0026 begun index mismatch: " + repr(begun))
    funcs = s.send("""SELECT proname,
            proowner = 'duetvault_owner'::regrole,
            has_function_privilege('public', oid, 'EXECUTE')
        FROM pg_proc WHERE pronamespace = 'app'::regnamespace
          AND pronargs = 0 AND proname IN (
            'guard_account_device_registries',
            'guard_account_devices',
            'guard_account_pending_device_begin_refs',
            'validate_account_device_registry')
        ORDER BY proname COLLATE "C";""")
    require(funcs == [f"{name}|t|f" for name in (
        "guard_account_device_registries", "guard_account_devices",
        "guard_account_pending_device_begin_refs",
        "validate_account_device_registry",
    )], "0026 function ACL mismatch: " + repr(funcs))


# One planted definition drift per case, each on a 0026 target
# table, a pinned function, a pre-existing pending object or
# the owner default privileges in schema app, applied as the
# owner inside a transaction that also carries the 0026 state
# row, exactly as the 0025 plants above. The two
# default-privilege plants are the auto-grants a drifted
# pg_default_acl row would apply to the begin references at
# CREATE time (worker SELECT, excess app UPDATE); the 0026
# preflight pins the exact slice 0019 default-privilege rows
# for the four roles, so both must reject before any CREATE.
PLANTS_0026 = [
    ("check constraint definition widened",
     "ALTER TABLE app.account_device_registries "
     "DROP CONSTRAINT ck_account_device_registries_generation;\n"
     "ALTER TABLE app.account_device_registries "
     "ADD CONSTRAINT ck_account_device_registries_generation "
     "CHECK (generation BETWEEN 0 AND 1000000000);"),
    ("check constraint not validated",
     "ALTER TABLE app.account_devices "
     "DROP CONSTRAINT ck_account_devices_status;\n"
     "ALTER TABLE app.account_devices "
     "ADD CONSTRAINT ck_account_devices_status "
     "CHECK (status IN ('active', 'revoked')) NOT VALID;"),
    ("check constraint column cast to text with quoted "
     "integer planted",
     "ALTER TABLE app.account_device_registries "
     "DROP CONSTRAINT ck_account_device_registries_generation;\n"
     "ALTER TABLE app.account_device_registries "
     "ADD CONSTRAINT ck_account_device_registries_generation "
     "CHECK (generation::text >= '1' "
     "AND generation <= 1000000000);"),
    ("foreign key delete action changed",
     "ALTER TABLE app.account_devices "
     "DROP CONSTRAINT fk_account_devices_registry;\n"
     "ALTER TABLE app.account_devices "
     "ADD CONSTRAINT fk_account_devices_registry "
     "FOREIGN KEY (account_id) "
     "REFERENCES app.account_device_registries (account_id) "
     "ON DELETE CASCADE ON UPDATE NO ACTION;"),
    ("unique constraint key columns changed",
     "ALTER TABLE app.account_devices "
     "DROP CONSTRAINT uq_account_devices_device_id;\n"
     "ALTER TABLE app.account_devices "
     "ADD CONSTRAINT uq_account_devices_device_id "
     "UNIQUE (account_id, device_id);"),
    ("index predicate narrowed",
     "DROP INDEX app.ix_account_devices_active;\n"
     "CREATE INDEX ix_account_devices_active "
     "ON app.account_devices (account_id, device_id) "
     "WHERE status = 'revoked';"),
    ("index ordering option changed",
     "DROP INDEX app.ix_account_devices_enrolled;\n"
     "CREATE INDEX ix_account_devices_enrolled "
     "ON app.account_devices "
     "(account_id, enrolled_at DESC, device_id);"),
    ("index expression planted",
     "DROP INDEX app.ix_account_devices_active;\n"
     "CREATE INDEX ix_account_devices_active "
     "ON app.account_devices ((lower(status)));"),
    ("trigger timing narrowed",
     "DROP TRIGGER trg_account_device_registries_guard "
     "ON app.account_device_registries;\n"
     "CREATE TRIGGER trg_account_device_registries_guard "
     "BEFORE INSERT ON app.account_device_registries "
     "FOR EACH ROW EXECUTE FUNCTION "
     "app.guard_account_device_registries();"),
    # The mixed INSERT/UPDATE/DELETE trigger cannot refer to NEW
    # or OLD here. A constant still creates a non-null tgqual.
    ("trigger when clause planted",
     "DROP TRIGGER trg_account_devices_guard "
     "ON app.account_devices;\n"
     "CREATE TRIGGER trg_account_devices_guard "
     "BEFORE INSERT OR UPDATE OR DELETE "
     "ON app.account_devices FOR EACH ROW "
     "WHEN (false) "
     "EXECUTE FUNCTION app.guard_account_devices();"),
    ("constraint trigger initially immediate",
     "DROP TRIGGER trg_account_devices_valid "
     "ON app.account_devices;\n"
     "CREATE CONSTRAINT TRIGGER trg_account_devices_valid "
     "AFTER INSERT OR UPDATE ON app.account_devices "
     "DEFERRABLE INITIALLY IMMEDIATE FOR EACH ROW "
     "EXECUTE FUNCTION app.validate_account_device_registry();"),
    ("guard_fail body replaced",
     "CREATE OR REPLACE FUNCTION app.guard_fail() "
     "RETURNS void LANGUAGE plpgsql SET search_path = '' "
     "AS $$\nBEGIN\n"
     "    RAISE EXCEPTION 'planted' USING ERRCODE = '55000';\n"
     "END;\n$$;"),
    ("guard_account_device_registries body replaced",
     "CREATE OR REPLACE FUNCTION "
     "app.guard_account_device_registries() "
     "RETURNS trigger LANGUAGE plpgsql SET search_path = '' "
     "AS $$\nBEGIN\n"
     "    RAISE EXCEPTION 'planted' USING ERRCODE = '55000';\n"
     "END;\n$$;"),
    ("validate_account_device_registry body replaced",
     "CREATE OR REPLACE FUNCTION "
     "app.validate_account_device_registry() "
     "RETURNS trigger LANGUAGE plpgsql SET search_path = '' "
     "AS $$\nBEGIN\n"
     "    RAISE EXCEPTION 'planted' USING ERRCODE = '55000';\n"
     "END;\n$$;"),
    ("table acl widened",
     "GRANT DELETE ON app.account_device_registries "
     "TO duetvault_worker;"),
    ("column acl planted",
     "GRANT SELECT (generation) "
     "ON app.account_device_registries TO duetvault_worker;"),
    ("schema acl widened",
     "GRANT CREATE ON SCHEMA app TO duetvault_worker;"),
    ("function acl widened",
     "GRANT EXECUTE ON FUNCTION app.guard_account_devices() "
     "TO duetvault_app;"),
    ("rewrite rule planted",
     "CREATE RULE planted_rule AS ON INSERT "
     "TO app.account_devices DO INSTEAD NOTHING;"),
    ("column collation changed",
     "ALTER TABLE app.account_device_registries "
     "ALTER COLUMN last_operation_kind TYPE text "
     "COLLATE \"C\";"),
    ("column domain app.text planted",
     "CREATE DOMAIN app.text AS text;\n"
     "ALTER TABLE app.account_device_registries "
     "ALTER COLUMN last_operation_kind TYPE app.text;"),
    ("dropped column planted",
     "ALTER TABLE app.account_devices "
     "ADD COLUMN planted_axis text;\n"
     "ALTER TABLE app.account_devices "
     "DROP COLUMN planted_axis;"),
    ("begin reference table pre-exists",
     "CREATE TABLE app.account_pending_device_begin_refs "
     "(account_id uuid);"),
    ("pending column pre-exists",
     "ALTER TABLE app.account_device_registries "
     "ADD COLUMN pending_id uuid;"),
    ("default privileges grant worker select on tables",
     "ALTER DEFAULT PRIVILEGES FOR ROLE duetvault_owner "
     "IN SCHEMA app GRANT SELECT ON TABLES "
     "TO duetvault_worker;"),
    ("default privileges grant app update on tables",
     "ALTER DEFAULT PRIVILEGES FOR ROLE duetvault_owner "
     "IN SCHEMA app GRANT UPDATE ON TABLES "
     "TO duetvault_app;"),
    ("referenced primary key swapped for unique constraint "
     "under the same pk_ name",
     "ALTER TABLE app.accounts "
     "DROP CONSTRAINT pk_accounts CASCADE;\n"
     "ALTER TABLE app.accounts "
     "ADD CONSTRAINT pk_accounts UNIQUE (account_id);\n"
     "ALTER TABLE app.account_device_registries "
     "ADD CONSTRAINT fk_account_device_registries_account "
     "FOREIGN KEY (account_id) "
     "REFERENCES app.accounts (account_id) "
     "ON DELETE RESTRICT ON UPDATE NO ACTION;"),
]


def check_0027_catalog(s):
    """Slice 0027 ALTER end state: exact canceller column,
    validated canonical constraints, dedupe key with the
    canceller axis and replaced-guard ACL, nothing _0027."""
    cols = s.send("""SELECT a.attname || ':' || ty.typname
        FROM pg_attribute AS a
        JOIN pg_class AS c ON c.oid = a.attrelid
        JOIN pg_type AS ty ON ty.oid = a.atttypid
        WHERE c.relnamespace = 'app'::regnamespace
          AND c.relname = 'notification_deliveries'
          AND a.attnum > 0 AND NOT a.attisdropped
          AND NOT a.attnotnull AND NOT a.atthasdef
          AND a.attidentity = '' AND a.attgenerated = ''
          AND a.attname = 'kind_pending_cancelled_by'
        ORDER BY a.attnum;""")
    require(cols == ["kind_pending_cancelled_by:text"],
            "0027 canceller column mismatch: " + repr(cols))
    cons = s.send("""SELECT conname FROM pg_constraint AS con
        JOIN pg_class AS c ON c.oid = con.conrelid
        WHERE c.relnamespace = 'app'::regnamespace
          AND con.convalidated
          AND conname IN (
            'ck_notification_deliveries_closed_sets',
            'ck_notification_deliveries_kind_matrix',
            'ck_notification_deliveries_kind_values')
        ORDER BY conname COLLATE "C";""")
    require(cons == [
        "ck_notification_deliveries_closed_sets",
        "ck_notification_deliveries_kind_matrix",
        "ck_notification_deliveries_kind_values",
    ], "0027 validated constraints mismatch: " + repr(cons))
    require(s.send("""SELECT count(*) FROM pg_constraint AS con
        JOIN pg_class AS c ON c.oid = con.conrelid
        WHERE c.relnamespace = 'app'::regnamespace
          AND conname LIKE '%\\_0027';""") == ["0"],
        "0027 constraint name left behind")
    dedupe = s.send("""SELECT array_agg(a.attname::text ORDER BY k.ord)
        FROM pg_index AS ix
        JOIN pg_class AS ic ON ic.oid = ix.indexrelid
        JOIN pg_class AS t ON t.oid = ix.indrelid
        CROSS JOIN LATERAL unnest(
            string_to_array(ix.indkey::text, ' ')::integer[])
            WITH ORDINALITY AS k(attnum, ord)
        JOIN pg_attribute AS a
            ON a.attrelid = t.oid AND a.attnum = k.attnum
        WHERE ic.relnamespace = 'app'::regnamespace
          AND ic.relname = 'uq_notification_deliveries_dedupe'
          AND ix.indisunique AND ix.indnullsnotdistinct
          AND ix.indpred IS NULL AND ix.indexprs IS NULL;""")
    require(dedupe == ["{source_kind,source_operation_id,notify_target,"
                        "variant_kind,subkind,kind_subject_device_id,"
                        "kind_from_device_id,kind_to_device_id,"
                        "kind_primary_device_id,kind_to_identity_id,"
                        "closure_outcome,kind_recovery_consecutive_failures,"
                        "kind_otp_purpose,kind_otp_suppressed_burns,"
                        "kind_account_lock_phase,kind_pending_cancelled_by,"
                        "recipient_kind,recipient_account_id,"
                        "recipient_device_id,recipient_identity_id,"
                        "recipient_closure_id}"],
            "0027 dedupe index mismatch: " + repr(dedupe))
    funcs = s.send("""SELECT proname,
            proowner = 'duetvault_owner'::regrole,
            has_function_privilege('public', oid, 'EXECUTE'),
            has_function_privilege('duetvault_worker', oid, 'EXECUTE')
        FROM pg_proc WHERE pronamespace = 'app'::regnamespace
          AND pronargs = 0
          AND proname = 'guard_notification_deliveries'
        ORDER BY proname COLLATE "C";""")
    require(funcs == ["guard_notification_deliveries|t|f|f"],
            "0027 replaced guard ACL mismatch: " + repr(funcs))
    check_0027_canceller_row_plants(s)


# Real-row plants for the 0027 canceller axis, run after the
# clean apply inside one transaction that always rolls back.
# The two positive controls are the exact counterparts of the
# two rejected rows (pending_cancelled carrying candidate,
# lifecycle with a null variant and a null canceller), so a
# rejection below is the canceller axis alone, not some other
# shape error: each rejected insert must fail on
# ck_notification_deliveries_kind_values by name. Without the
# IS TRUE wrap around kind_values both rejected rows evaluate
# that check to null -- pending_cancelled with a null
# canceller, and a null variant carrying candidate -- and a
# bare CHECK would admit them. The parent account and space
# rows satisfy the immediate guards and foreign keys; the
# rollback means deferred bundle validators never fire, so
# what is proven here is the immediate CHECK, guard and FK
# behaviour of real rows, nothing about a committable bundle.
# Not the seeded 0030 account, which stands when these run.
_ACCOUNT_0027 = "13131313-1313-4131-8131-131313131313"
_SPACE_0027 = "22222222-2222-4222-8222-222222222222"
_IDENTITY_0027 = "33333333-3333-4333-8333-333333333333"
_CANDIDATE_0027 = "44444444-4444-4444-8444-444444444444"
_INSTANT_0027 = ("pg_catalog.date_trunc('second', "
                 "pg_catalog.statement_timestamp())")


def _0027_delivery_insert(delivery, source_operation, source,
                          target, variant, subkind, subject,
                          context_kind, context_space,
                          context_account, canceller):
    def lit(value):
        return "NULL" if value is None else f"'{value}'"

    instant = _INSTANT_0027
    return f"""INSERT INTO app.notification_deliveries (
        delivery_id, source_kind, source_operation_id,
        notify_target, variant_kind, subkind,
        kind_subject_device_id, recipient_kind,
        recipient_account_id, recipient_identity_id,
        context_kind, context_space_id, context_account_id,
        policy_max_attempts, policy_initial_backoff_seconds,
        policy_max_backoff_seconds, policy_jitter_percent,
        policy_claim_ttl_seconds,
        policy_max_delivery_age_seconds,
        policy_terminal_retention_seconds, occurred_at,
        created_at, state_kind, attempt_count, next_attempt_at,
        generation, kind_pending_cancelled_by)
    VALUES ('{delivery}', '{source}', '{source_operation}',
        {lit(target)}, {lit(variant)}, {lit(subkind)},
        {lit(subject)}, 'email_identity',
        '{_ACCOUNT_0027}',
        '{_IDENTITY_0027}',
        '{context_kind}', {lit(context_space)},
        {lit(context_account)}, 3, 10, 100, 10, 30, 86400,
        86400, {instant}, {instant}, 'pending', 0, {instant},
        1, {lit(canceller)});"""


ROW_PLANTS_0027_ACCEPTED = [
    ("pending_cancelled with candidate canceller accepted",
     _0027_delivery_insert(
         "55555555-5555-4555-8555-555555555555",
         "99999999-9999-4999-8999-999999999999",
         "pending_device", None, "pending_cancelled", None,
         _CANDIDATE_0027, "account", None, _ACCOUNT_0027,
         "candidate")),
    ("lifecycle null variant with null canceller accepted",
     _0027_delivery_insert(
         "66666666-6666-4666-8666-666666666666",
         "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
         "lifecycle", "owner", None, "delete_requested",
         None, "space", _SPACE_0027, None, None)),
]
ROW_PLANTS_0027_REJECTED = [
    ("pending_cancelled with null canceller rejected",
     _0027_delivery_insert(
         "77777777-7777-4777-8777-777777777777",
         "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
         "pending_device", None, "pending_cancelled", None,
         _CANDIDATE_0027, "account", None, _ACCOUNT_0027,
         None)),
    ("lifecycle null variant with candidate canceller "
     "rejected",
     _0027_delivery_insert(
         "88888888-8888-4888-8888-888888888888",
         "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
         "lifecycle", "owner", None, "delete_requested",
         None, "space", _SPACE_0027, None, "candidate")),
]


def check_0027_canceller_row_plants(s):
    instant = _INSTANT_0027
    s.send("BEGIN;")
    s.send(f"""INSERT INTO app.accounts (
        account_id, generation, created_at)
    VALUES ('{_ACCOUNT_0027}', 1, {instant});""")
    s.send(f"""INSERT INTO app.spaces (
        space_id, owner_account_id, generation, epoch,
        policy_version, membership_version, manifest_version,
        created_at, updated_at)
    VALUES ('{_SPACE_0027}', '{_ACCOUNT_0027}', 1, 1, 1, 1,
        1, {instant}, {instant});""")
    for label, insert in ROW_PLANTS_0027_ACCEPTED:
        print(f"row plant check: {label}", flush=True)
        s.send(insert)
    for label, insert in ROW_PLANTS_0027_REJECTED:
        print(f"row plant check: {label}", flush=True)
        s.send(f"""DO $$
DECLARE
    violated text;
BEGIN
    BEGIN
        {insert}
        RAISE EXCEPTION '0027 canceller row plant accepted';
    EXCEPTION WHEN check_violation THEN
        GET STACKED DIAGNOSTICS violated = CONSTRAINT_NAME;
        IF violated <>
            'ck_notification_deliveries_kind_values' THEN
            RAISE;
        END IF;
    END;
END
$$;""")
    require(s.send(
        "SELECT count(*) FROM app.notification_deliveries;")
        == ["2"], "0027 canceller row plants left a row behind")
    s.send("ROLLBACK;")
    require(s.send(
        "SELECT (SELECT count(*) FROM app.accounts), "
        "(SELECT count(*) FROM app.spaces), "
        "(SELECT count(*) FROM app.notification_deliveries);")
        == ["2|0|0"],
        "0027 canceller row plants did not roll back clean")
    print("row plant checks: 2 canceller rows accepted, "
          "2 null-axis rows rejected by kind_values, "
          "rolled back", flush=True)


# One planted definition drift per case, each on the 0027
# target table, a pinned function, a pre-existing canceller
# column or the owner default privileges in schema app,
# applied as the owner inside a transaction that also carries
# the 0027 state row, exactly as the 0025/0026 plants above.
# The two default-privilege plants are the auto-grants a
# drifted pg_default_acl row would apply at CREATE time
# (worker SELECT, excess app UPDATE); the 0027 preflight pins
# the exact slice 0019 default-privilege rows for the four
# roles, so both must reject before any ALTER.
PLANTS_0027 = [
    ("check constraint definition widened",
     "ALTER TABLE app.notification_deliveries "
     "DROP CONSTRAINT ck_notification_deliveries_closed_sets;\n"
     "ALTER TABLE app.notification_deliveries "
     "ADD CONSTRAINT ck_notification_deliveries_closed_sets "
     "CHECK (source_kind IN ('lifecycle', 'planted'));"),
    ("check constraint not validated",
     "ALTER TABLE app.notification_deliveries "
     "DROP CONSTRAINT ck_notification_deliveries_kind_values;\n"
     "ALTER TABLE app.notification_deliveries "
     "ADD CONSTRAINT ck_notification_deliveries_kind_values "
     "CHECK (kind_account_lock_phase IS NULL OR "
     "kind_account_lock_phase IN ('locked', "
     "'unlock_initiated', 'unlock_cancelled', "
     "'unlock_effectuated')) NOT VALID;"),
    ("foreign key delete action changed",
     "ALTER TABLE app.notification_deliveries "
     "DROP CONSTRAINT fk_notification_deliveries_context_account;\n"
     "ALTER TABLE app.notification_deliveries "
     "ADD CONSTRAINT fk_notification_deliveries_context_account "
     "FOREIGN KEY (context_account_id) REFERENCES app.accounts "
     "(account_id) ON DELETE CASCADE ON UPDATE NO ACTION;"),
    ("dedupe index opclass and collation changed",
     "DROP INDEX app.uq_notification_deliveries_dedupe;\n"
     "CREATE UNIQUE INDEX uq_notification_deliveries_dedupe "
     "ON app.notification_deliveries ("
     "source_kind text_pattern_ops, source_operation_id, "
     "notify_target, variant_kind, subkind, "
     "kind_subject_device_id, kind_from_device_id, "
     "kind_to_device_id, kind_primary_device_id, "
     "kind_to_identity_id, closure_outcome, "
     "kind_recovery_consecutive_failures, kind_otp_purpose, "
     "kind_otp_suppressed_burns, kind_account_lock_phase, "
     "recipient_kind, recipient_account_id, "
     "recipient_device_id, recipient_identity_id, "
     "recipient_closure_id) NULLS NOT DISTINCT;"),
    ("index ordering option changed",
     "DROP INDEX app.ix_notification_deliveries_claim_expiry;\n"
     "CREATE INDEX ix_notification_deliveries_claim_expiry "
     "ON app.notification_deliveries (claim_expires_at DESC) "
     "WHERE state_kind = 'claimed';"),
    ("trigger timing narrowed",
     "DROP TRIGGER trg_notification_deliveries_guard "
     "ON app.notification_deliveries;\n"
     "CREATE TRIGGER trg_notification_deliveries_guard "
     "BEFORE INSERT ON app.notification_deliveries "
     "FOR EACH ROW EXECUTE FUNCTION "
     "app.guard_notification_deliveries();"),
    ("constraint trigger initially immediate",
     "DROP TRIGGER trg_notification_deliveries_valid "
     "ON app.notification_deliveries;\n"
     "CREATE CONSTRAINT TRIGGER trg_notification_deliveries_valid "
     "AFTER INSERT OR UPDATE ON app.notification_deliveries "
     "DEFERRABLE INITIALLY IMMEDIATE FOR EACH ROW "
     "EXECUTE FUNCTION app.validate_notification_delivery();"),
    ("guard_notification_deliveries body replaced",
     "CREATE OR REPLACE FUNCTION "
     "app.guard_notification_deliveries() "
     "RETURNS trigger LANGUAGE plpgsql SET search_path = '' "
     "AS $$\nBEGIN\n"
     "    RAISE EXCEPTION 'planted' USING ERRCODE = '55000';\n"
     "END;\n$$;"),
    ("validate_notification_delivery body replaced",
     "CREATE OR REPLACE FUNCTION "
     "app.validate_notification_delivery() "
     "RETURNS trigger LANGUAGE plpgsql SET search_path = '' "
     "AS $$\nBEGIN\n"
     "    RAISE EXCEPTION 'planted' USING ERRCODE = '55000';\n"
     "END;\n$$;"),
    ("guard_notification_delivery_undeleted_refs body "
     "replaced",
     "CREATE OR REPLACE FUNCTION "
     "app.guard_notification_delivery_undeleted_refs() "
     "RETURNS trigger LANGUAGE plpgsql SET search_path = '' "
     "AS $$\nBEGIN\n"
     "    RAISE EXCEPTION 'planted' USING ERRCODE = '55000';\n"
     "END;\n$$;"),
    ("table acl widened",
     "GRANT DELETE ON app.notification_deliveries "
     "TO duetvault_worker;"),
    ("column acl planted",
     "GRANT SELECT (source_kind) "
     "ON app.notification_deliveries TO duetvault_worker;"),
    ("function acl widened",
     "GRANT EXECUTE ON FUNCTION "
     "app.guard_notification_deliveries() TO duetvault_worker;"),
    ("rewrite rule planted",
     "CREATE RULE planted_rule AS ON INSERT "
     "TO app.notification_deliveries DO INSTEAD NOTHING;"),
    ("column collation changed",
     "ALTER TABLE app.notification_deliveries "
     "ALTER COLUMN source_kind TYPE text "
     "COLLATE \"C\";"),
    ("canceller column pre-exists",
     "ALTER TABLE app.notification_deliveries "
     "ADD COLUMN kind_pending_cancelled_by text;"),
    ("default privileges grant worker select on tables",
     "ALTER DEFAULT PRIVILEGES FOR ROLE duetvault_owner "
     "IN SCHEMA app GRANT SELECT ON TABLES "
     "TO duetvault_worker;"),
    ("default privileges grant app update on tables",
     "ALTER DEFAULT PRIVILEGES FOR ROLE duetvault_owner "
     "IN SCHEMA app GRANT UPDATE ON TABLES "
     "TO duetvault_app;"),
    ("referenced primary key swapped for unique constraint "
     "under the same pk_ name",
     "ALTER TABLE app.spaces "
     "DROP CONSTRAINT pk_spaces CASCADE;\n"
     "ALTER TABLE app.spaces "
     "ADD CONSTRAINT pk_spaces UNIQUE (space_id);\n"
     "ALTER TABLE app.notification_deliveries "
     "ADD CONSTRAINT fk_notification_deliveries_context_space "
     "FOREIGN KEY (context_space_id) "
     "REFERENCES app.spaces (space_id) "
     "ON DELETE RESTRICT ON UPDATE NO ACTION;"),
]



# One planted ACL drift per case on the 0020-0024 objects
# slice 0028 audits, applied as the owner inside a transaction
# that also carries the 0028 state row, exactly as the
# 0025/0026/0027 plants above, except the one ADMIN_PLANTS
# entry below. The audit is read-only and
# fail-closed: every excess entry (worker, app, PUBLIC,
# migrator, pg_read_all_data, grantable, function, row type,
# column, default-privileges), every missing legitimate entry
# (revoked app grant, revoked owner entry), the planted
# sequence, the renamed target table, the view and
# security-definer function granted to the worker role, the
# extra table, index and trigger, the rewrite rule, the
# row-security policy, the inheritance child, the two
# same-ACL-profile tables swapped by name, the target
# table dropped and recreated empty under the same name and
# grants, the FOR TABLES IN SCHEMA publication (not
# plantable from the owner session: that form requires a
# superuser, the owner CREATE entry on the database that
# slice 0019 pins is not enough, and the migrator and owner
# roles are NOSUPERUSER, so the disposable container admin
# plants it committed through ADMIN_PLANTS below and the
# fixture drops it in a finally block; it does not roll
# back with the other plants), the view and
# security-definer function planted in schema migration
# (the owner owns that schema too), the disabled guard
# trigger, the add-then-drop column, the fresh non-system
# schema (the same database CREATE entry), the standalone
# composite type, the foreign key retargeted at a fake
# migration.accounts (same referenced name, wrong schema:
# the referenced-namespace pin is what rejects it, the
# internal-trigger count stays 56) and the external
# foreign key from a fake migration.account_locks (same
# referencing name, wrong schema) must reject, the
# transactional plants rolling back and the admin
# publication dropped in finally, each leaving the exact
# 27-row ledger.
PLANTS_0028 = [
    ("worker select on table",
     "GRANT SELECT ON app.account_locks "
     "TO duetvault_worker;"),
    ("app delete excess on table",
     "GRANT DELETE ON app.account_locks TO duetvault_app;"),
    ("app select with grant option",
     "GRANT SELECT ON app.account_lock_operations "
     "TO duetvault_app WITH GRANT OPTION;"),
    ("public select on table",
     "GRANT SELECT ON app.account_locks TO PUBLIC;"),
    ("migrator select on table",
     "GRANT SELECT ON app.account_locks "
     "TO duetvault_migrator;"),
    ("pg_read_all_data select on table",
     "GRANT SELECT ON app.account_locks "
     "TO pg_read_all_data;"),
    ("worker execute on function",
     "GRANT EXECUTE ON FUNCTION app.guard_account_locks() "
     "TO duetvault_worker;"),
    ("worker usage on row type",
     "GRANT USAGE ON TYPE app.account_locks "
     "TO duetvault_worker;"),
    ("column acl planted",
     "GRANT SELECT (account_id) ON app.account_locks "
     "TO duetvault_worker;"),
    ("default privileges grant worker select on tables",
     "ALTER DEFAULT PRIVILEGES FOR ROLE duetvault_owner "
     "IN SCHEMA app GRANT SELECT ON TABLES "
     "TO duetvault_worker;"),
    ("legitimate app grant revoked",
     "REVOKE SELECT ON app.account_locks "
     "FROM duetvault_app;"),
    ("owner entry revoked",
     "REVOKE MAINTAIN ON app.account_locks "
     "FROM duetvault_owner;"),
    ("sequence planted in app",
     "CREATE SEQUENCE app.planted_seq;"),
    ("target table renamed",
     "ALTER TABLE app.account_locks "
     "RENAME TO account_locks_planted;"),
    ("view granted to worker",
     "CREATE VIEW app.planted_view AS "
     "SELECT account_id FROM app.account_locks; "
     "GRANT SELECT ON app.planted_view "
     "TO duetvault_worker;"),
    ("security definer function granted to worker",
     "CREATE FUNCTION app.planted_secdef() "
     "RETURNS bigint LANGUAGE sql SECURITY DEFINER "
     "SET search_path = '' AS $$ SELECT count(*) "
     "FROM app.account_locks $$; "
     "GRANT EXECUTE ON FUNCTION app.planted_secdef() "
     "TO duetvault_worker;"),
    ("extra table planted in app",
     "CREATE TABLE app.planted_extra "
     "(account_id uuid NOT NULL);"),
    ("extra index planted in app",
     "CREATE INDEX planted_idx "
     "ON app.account_locks (state_kind);"),
    ("extra trigger planted on target table",
     "CREATE TRIGGER planted_trg BEFORE INSERT "
     "ON app.account_locks FOR EACH ROW "
     "EXECUTE FUNCTION app.guard_account_locks();"),
    ("rewrite rule planted on target table",
     "CREATE RULE planted_rule AS ON INSERT "
     "TO app.account_locks DO INSTEAD NOTHING;"),
    ("row security policy planted on target table",
     "CREATE POLICY planted_policy "
     "ON app.account_locks USING (true);"),
    ("inheritance child planted under target table",
     "CREATE TABLE app.planted_child () "
     "INHERITS (app.account_locks);"),
    ("same acl profile tables swapped by name",
     "ALTER TABLE app.account_lock_operations "
     "RENAME TO planted_swap_tmp; "
     "ALTER TABLE app.account_vault_transfer_operations "
     "RENAME TO account_lock_operations; "
     "ALTER TABLE app.planted_swap_tmp "
     "RENAME TO account_vault_transfer_operations;"),
    ("target table dropped and recreated empty",
     "DROP TABLE app.account_unlock_initiate_history; "
     "CREATE TABLE app.account_unlock_initiate_history "
     "(account_id uuid NOT NULL, "
     "operation_id uuid NOT NULL, "
     "initiated_at timestamptz NOT NULL); "
     "GRANT SELECT, INSERT, DELETE "
     "ON app.account_unlock_initiate_history "
     "TO duetvault_app;"),
    ("publication for tables in schema app",
     "CREATE PUBLICATION planted_pub "
     "FOR TABLES IN SCHEMA app;"),
    ("view planted in migration schema",
     "CREATE VIEW migration.planted_view AS "
     "SELECT account_id FROM app.account_locks; "
     "GRANT SELECT ON migration.planted_view "
     "TO duetvault_worker;"),
    ("security definer function in migration schema",
     "CREATE FUNCTION migration.planted_secdef() "
     "RETURNS bigint LANGUAGE sql SECURITY DEFINER "
     "SET search_path = '' AS $$ SELECT count(*) "
     "FROM app.account_locks $$; "
     "GRANT EXECUTE ON FUNCTION "
     "migration.planted_secdef() TO duetvault_worker;"),
    ("guard trigger disabled",
     "ALTER TABLE app.account_locks "
     "DISABLE TRIGGER trg_account_locks_guard;"),
    ("column added then dropped",
     "ALTER TABLE app.account_locks "
     "ADD COLUMN planted_col integer; "
     "ALTER TABLE app.account_locks "
     "DROP COLUMN planted_col;"),
    ("fresh non-system schema planted",
     "CREATE SCHEMA planted_schema;"),
    ("standalone composite type planted",
     "CREATE TYPE app.planted_composite "
     "AS (account_id uuid);"),
    ("foreign key retargeted at migration.accounts",
     "CREATE TABLE migration.accounts "
     "(account_id uuid NOT NULL, "
     "CONSTRAINT pk_planted_accounts "
     "PRIMARY KEY (account_id)); "
     "ALTER TABLE app.account_locks "
     "DROP CONSTRAINT fk_account_locks_account; "
     "ALTER TABLE app.account_locks "
     "ADD CONSTRAINT fk_account_locks_account "
     "FOREIGN KEY (account_id) "
     "REFERENCES migration.accounts (account_id) "
     "ON DELETE RESTRICT ON UPDATE NO ACTION;"),
    ("external foreign key name collision in migration",
     "CREATE TABLE migration.account_locks "
     "(account_id uuid NOT NULL, "
     "CONSTRAINT fk_planted_external "
     "FOREIGN KEY (account_id) "
     "REFERENCES app.account_locks (account_id) "
     "ON DELETE RESTRICT ON UPDATE NO ACTION);"),
]


# The one plant the migrator/owner session cannot plant:
# CREATE PUBLICATION ... FOR TABLES IN SCHEMA requires a
# superuser, and both roles are NOSUPERUSER, so this entry
# is planted committed by the disposable container admin
# (one-shot psql as postgres, the fixture container's own
# --network none --rm tmpfs admin; no other credential and
# no grant to any fixture role) and dropped in a finally
# block by check_admin_publication_plant, while the
# migration itself still runs in the migrator/owner
# session. The pin is exact -- this dict, this key, this
# SQL string -- and check_fixture_shape plus the plant
# runner both require the PLANTS_0028 entry to match it
# character for character, so no other SQL can be routed
# through the admin path by editing the plant list alone.
ADMIN_PLANTS = {
    (28, "publication for tables in schema app"): (
        "CREATE PUBLICATION planted_pub "
        "FOR TABLES IN SCHEMA app;"),
}


# One planted drift per case on the objects slice 0029 pins,
# applied as the owner inside a transaction that also carries
# the 0029 state row, exactly as the 0025/0026/0027/0028
# plants above. guard_fail, the three guard functions and
# the replaced validator are pinned by full pg_proc profile
# and body digest with no same-name overload, their exact
# proacl and return types, the three tables by exact
# relacl, type ACL, columns and definition hashes, all six
# user triggers by exact profile with constraint identity,
# the exact schema app inventories, no extra migration or
# public object, no event trigger, the three tables empty
# and the exact slice 0019 default-privilege rows, so every
# plant must reject before the CREATE OR REPLACE runs.
PLANTS_0029 = [
    ("validator body replaced trivial",
     "CREATE OR REPLACE FUNCTION "
     "app.validate_account_relay_admissions() "
     "RETURNS trigger LANGUAGE plpgsql SET search_path = '' "
     "AS $$\nBEGIN\n    RETURN NULL;\nEND;\n$$;"),
    ("guard_fail body drifted",
     "CREATE OR REPLACE FUNCTION app.guard_fail() "
     "RETURNS void LANGUAGE plpgsql SET search_path = '' "
     "AS $$\nBEGIN\n"
     "    RAISE EXCEPTION 'planted' USING ERRCODE = '55000';\n"
     "END;\n$$;"),
    ("public execute on validator",
     "GRANT EXECUTE ON FUNCTION "
     "app.validate_account_relay_admissions() TO PUBLIC;"),
    ("worker execute on validator",
     "GRANT EXECUTE ON FUNCTION "
     "app.validate_account_relay_admissions() "
     "TO duetvault_worker;"),
    ("validator overload planted",
     "CREATE FUNCTION "
     "app.validate_account_relay_admissions(integer) "
     "RETURNS void LANGUAGE plpgsql SET search_path = '' "
     "AS $$\nBEGIN\n    RETURN;\nEND;\n$$;"),
    ("ledger constraint trigger disabled",
     "ALTER TABLE app.account_relay_admission_ledgers "
     "DISABLE TRIGGER "
     "trg_account_relay_admission_ledgers_valid;"),
    ("meter constraint trigger initially immediate",
     "DROP TRIGGER trg_account_relay_admission_meters_valid "
     "ON app.account_relay_admission_meters;\n"
     "CREATE CONSTRAINT TRIGGER "
     "trg_account_relay_admission_meters_valid "
     "AFTER INSERT OR UPDATE "
     "ON app.account_relay_admission_meters "
     "DEFERRABLE INITIALLY IMMEDIATE FOR EACH ROW "
     "EXECUTE FUNCTION "
     "app.validate_account_relay_admissions();"),
    ("default privileges grant worker select on tables",
     "ALTER DEFAULT PRIVILEGES FOR ROLE duetvault_owner "
     "IN SCHEMA app GRANT SELECT ON TABLES "
     "TO duetvault_worker;"),
    # Guard functions and triggers of the three tables.
    ("meter guard trigger disabled",
     "ALTER TABLE app.account_relay_admission_meters "
     "DISABLE TRIGGER "
     "trg_account_relay_admission_meters_guard;"),
    ("record guard trigger disabled",
     "ALTER TABLE app.account_relay_admissions "
     "DISABLE TRIGGER trg_account_relay_admissions_guard;"),
    ("meter guard body replaced trivial",
     "CREATE OR REPLACE FUNCTION "
     "app.guard_account_relay_admission_meters() "
     "RETURNS trigger LANGUAGE plpgsql SET search_path = '' "
     "AS $$\nBEGIN\n    RETURN NEW;\nEND;\n$$;"),
    ("record guard body replaced trivial",
     "CREATE OR REPLACE FUNCTION "
     "app.guard_account_relay_admissions() "
     "RETURNS trigger LANGUAGE plpgsql SET search_path = '' "
     "AS $$\nBEGIN\n    RETURN NEW;\nEND;\n$$;"),
    ("meter guard overload planted",
     "CREATE FUNCTION "
     "app.guard_account_relay_admission_meters(integer) "
     "RETURNS void LANGUAGE plpgsql SET search_path = '' "
     "AS $$\nBEGIN\n    RETURN;\nEND;\n$$;"),
    ("worker execute on meter guard",
     "GRANT EXECUTE ON FUNCTION "
     "app.guard_account_relay_admission_meters() "
     "TO duetvault_worker;"),
    ("guard trigger recreated without delete",
     "DROP TRIGGER trg_account_relay_admission_meters_guard "
     "ON app.account_relay_admission_meters;\n"
     "CREATE TRIGGER trg_account_relay_admission_meters_guard "
     "BEFORE INSERT OR UPDATE "
     "ON app.account_relay_admission_meters "
     "FOR EACH ROW EXECUTE FUNCTION "
     "app.guard_account_relay_admission_meters();"),
    ("guard trigger recreated update of column",
     "DROP TRIGGER trg_account_relay_admissions_guard "
     "ON app.account_relay_admissions;\n"
     "CREATE TRIGGER trg_account_relay_admissions_guard "
     "BEFORE INSERT OR UPDATE OF admitted_at OR DELETE "
     "ON app.account_relay_admissions "
     "FOR EACH ROW EXECUTE FUNCTION "
     "app.guard_account_relay_admissions();"),
    # Tables: ACL, constraints, columns, RLS, indirect paths.
    ("worker select on meters",
     "GRANT SELECT ON TABLE "
     "app.account_relay_admission_meters "
     "TO duetvault_worker;"),
    ("app delete on admission records",
     "GRANT DELETE ON TABLE app.account_relay_admissions "
     "TO duetvault_app;"),
    ("worker column select on used bytes",
     "GRANT SELECT (used_bytes) ON TABLE "
     "app.account_relay_admission_meters "
     "TO duetvault_worker;"),
    ("check constraint definition widened",
     "ALTER TABLE app.account_relay_admission_ledgers "
     "DROP CONSTRAINT "
     "ck_account_relay_admission_ledgers_generation;\n"
     "ALTER TABLE app.account_relay_admission_ledgers "
     "ADD CONSTRAINT "
     "ck_account_relay_admission_ledgers_generation "
     "CHECK (generation BETWEEN 0 AND 1000000000);"),
    ("column added to meters",
     "ALTER TABLE app.account_relay_admission_meters "
     "ADD COLUMN planted_axis bigint;"),
    ("row security enabled on ledgers",
     "ALTER TABLE app.account_relay_admission_ledgers "
     "ENABLE ROW LEVEL SECURITY;"),
    ("policy planted on ledgers",
     "CREATE POLICY planted_policy "
     "ON app.account_relay_admission_ledgers "
     "USING (true);"),
    ("rewrite rule planted on records",
     "CREATE RULE planted_rule AS ON INSERT "
     "TO app.account_relay_admissions "
     "DO INSTEAD NOTHING;"),
    ("extra trigger planted on meters",
     "CREATE TRIGGER trg_planted_extra "
     "BEFORE INSERT ON app.account_relay_admission_meters "
     "FOR EACH ROW EXECUTE FUNCTION "
     "app.guard_account_relay_admission_meters();"),
    ("inheritance child planted under records",
     "CREATE TABLE app.planted_child () "
     "INHERITS (app.account_relay_admissions);"),
    ("meter foreign key dropped",
     "ALTER TABLE app.account_relay_admission_meters "
     "DROP CONSTRAINT "
     "fk_account_relay_admission_meters_admission;"),
    ("row planted in ledgers",
     "INSERT INTO app.accounts "
     "(account_id, generation, created_at) VALUES "
     "('55555555-5555-4555-8555-555555555555', 1, "
     "pg_catalog.date_trunc('second', "
     "pg_catalog.statement_timestamp()));\n"
     "INSERT INTO app.account_relay_admission_ledgers "
     "(account_id, last_observed_at, "
     "active_store_forward_transfer_id, generation) VALUES "
     "('55555555-5555-4555-8555-555555555555', NULL, NULL, 1);"),
    # Migration schema, state, extra objects, event trigger.
    ("worker usage on migration schema",
     "GRANT USAGE ON SCHEMA migration "
     "TO duetvault_worker;"),
    ("worker select on state table",
     "GRANT SELECT ON TABLE migration.applied_migrations "
     "TO duetvault_worker;"),
    ("extra table planted in app",
     "CREATE TABLE app.planted_extra "
     "(planted_id uuid NOT NULL);"),
    ("extra function planted in app",
     "CREATE FUNCTION app.planted_extra() "
     "RETURNS void LANGUAGE plpgsql SET search_path = '' "
     "AS $$\nBEGIN\nEND;\n$$;"),
    ("table planted in migration",
     "CREATE TABLE migration.planted_extra "
     "(planted_id uuid NOT NULL);"),
    # An event trigger itself needs a superuser to plant,
    # which the owner session rightly is not; the sequence
    # plant covers the same no-extra-object preflight block
    # from the owner session, and the event-trigger ban
    # stays pinned statically.
    ("sequence planted in app",
     "CREATE SEQUENCE app.planted_seq;"),
]


_ACCOUNT_0029 = "55555555-5555-4555-8555-555555555555"


def _0029_bundle_statements(with_meter):
    """One valid realtime admission bundle in protocol
    order: account, operation ledger and device registry
    genesis, the pending begin and full-axis enroll of
    the destination device, the paired realtime transfer,
    the relay head genesis, the admission record, its byte
    meter (unless withheld) and the head CAS to generation
    2 at the admitted instant. Every guard of the touched
    tables judges its own write; the relay constraint
    triggers judge the bundle at its commit state when the
    caller forces them immediate."""
    instant = _INSTANT_0031
    account = _ACCOUNT_0029
    source = "66666666-6666-4666-8666-666666666666"
    destination = "77777777-7777-4777-8777-777777777777"
    transfer = "88888888-8888-4888-8888-888888888888"
    pending = "99999999-9999-4999-8999-999999999998"
    # The destination enroll is the full slice 0032
    # protocol: operation ledger genesis, registry genesis,
    # the pending begin with its begin reference, then the
    # enroll head write carrying the four enroll axes exact
    # from the consumed slot, so the bundle also proves the
    # widened matrix and validator admit it.
    statements = [
        f"""INSERT INTO app.accounts (
        account_id, generation, created_at)
    VALUES ('{account}', 1, {instant});""",
        f"""INSERT INTO app.account_operation_ledgers (
        account_id, generation, entry_count, next_sequence,
        max_tracked_entries, created_at, updated_at)
    VALUES ('{account}', 2, 1, 2, 200000, {instant},
        {instant});""",
        _0031_ledger_entry(
            account,
            "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaab", 1,
            "create", "created", "NULL"),
        f"""INSERT INTO app.account_device_registries (
        account_id, primary_device_id, generation,
        created_at, last_event_at)
    VALUES ('{account}', '{source}', 1, {instant},
        {instant});""",
        f"""INSERT INTO app.account_devices (
        account_id, device_id, status, enrolled_at,
        revoked_at)
    VALUES ('{account}', '{source}', 'active', {instant},
        NULL);""",
        f"""UPDATE app.account_device_registries
    SET generation = 2, last_event_at = {instant},
        pending_id = '{pending}',
        pending_candidate_device_id = '{destination}',
        pending_fingerprint_digest = pg_catalog.decode(
            '02020202020202020202020202020202'
            '02020202020202020202020202020202', 'hex'),
        pending_platform_digest = pg_catalog.decode(
            '03030303030303030303030303030303'
            '03030303030303030303030303030303', 'hex'),
        pending_digest_version = 1,
        pending_status = 'pending',
        pending_created_at = {instant},
        pending_expires_at = {instant}
            + interval '900 seconds'
    WHERE account_id = '{account}';""",
        f"""INSERT INTO app.account_pending_device_begin_refs (
        account_id, pending_id, begun_at,
        resulting_generation)
    VALUES ('{account}', '{pending}', {instant}, 2);""",
        f"""UPDATE app.account_device_registries
    SET generation = 3, last_event_at = {instant},
        last_operation_id =
            'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
        last_operation_kind = 'enroll',
        last_operation_recorded_at = {instant},
        last_operation_resulting_primary_device_id =
            '{source}',
        last_operation_target_device_id = '{destination}',
        last_operation_from_device_id = NULL,
        last_operation_actor_device_id = '{source}',
        last_operation_enrollment_method =
            'trusted_device_approval',
        last_operation_reauth_method = 'vault_password',
        last_operation_transfer_path = NULL,
        last_operation_was_primary = NULL,
        last_operation_vault_snapshot_id = NULL,
        last_operation_pending_id = '{pending}',
        last_operation_pending_fingerprint_digest
            = pg_catalog.decode(
            '02020202020202020202020202020202'
            '02020202020202020202020202020202', 'hex'),
        last_operation_pending_platform_digest
            = pg_catalog.decode(
            '03030303030303030303030303030303'
            '03030303030303030303030303030303', 'hex'),
        last_operation_pending_digest_version = 1,
        pending_status = 'consumed',
        pending_terminal_at = {instant}
    WHERE account_id = '{account}';""",
        f"""INSERT INTO app.account_devices (
        account_id, device_id, status, enrolled_at,
        revoked_at)
    VALUES ('{account}', '{destination}', 'active',
        {instant}, NULL);""",
        _0031_ledger_entry(
            account,
            "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", 2,
            "enroll", "enrolled", 3),
        _0031_ledger_head_update(account, 3, 2),
        f"""INSERT INTO app.account_vault_transfers (
        account_id, transfer_id, source_device_id,
        destination_device_id, channel, vault_snapshot_id,
        total_bytes, declared_vault_ciphertext_bytes,
        manifest_digest, relay_consent, cellular_allowed,
        method, pairing_ttl_secs, relay_session_ttl_secs,
        store_forward_retention_secs,
        received_verified_ttl_secs,
        promote_cancellation_window_secs, phase,
        relay_cleanup, sent_bytes, received_bytes,
        created_at, pairing_deadline, relay_deadline,
        generation, last_event_at, last_operation_id,
        last_operation_kind, last_operation_actor_device_id)
    VALUES ('{account}', '{transfer}', '{source}',
        '{destination}', 'realtime_relay',
        '99999999-9999-4999-8999-999999999999', 1000, 1000,
        pg_catalog.decode(
            '01010101010101010101010101010101'
            '01010101010101010101010101010101', 'hex'),
        true, false, 'vault_password', 900, 3600, 604800,
        3600, 60, 'paired', 'not_required', 0, 0, {instant},
        {instant} + interval '900 seconds',
        {instant} + interval '3600 seconds', 1, {instant},
        'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb', 'create',
        '{source}');""",
        f"""INSERT INTO app.account_relay_admission_ledgers (
        account_id, last_observed_at,
        active_store_forward_transfer_id, generation)
    VALUES ('{account}', NULL, NULL, 1);""",
        f"""INSERT INTO app.account_relay_admissions (
        account_id, transfer_id, admitted_at)
    VALUES ('{account}', '{transfer}', {instant});""",
    ]
    if with_meter:
        statements.append(
            f"""INSERT INTO app.account_relay_admission_meters (
        account_id, transfer_id, used_bytes, generation)
    VALUES ('{account}', '{transfer}', 0, 1);""")
    statements.append(
        f"""UPDATE app.account_relay_admission_ledgers
    SET last_observed_at = {instant}, generation = 2
    WHERE account_id = '{account}';""")
    return statements


def check_0029_row_plants(cid, s):
    """Regression row plants for the slice 0029 repair, run
    after the clean apply inside transactions that roll
    back, against the seeded 0030 genesis baseline of one
    committed account. First the genesis head alone, its
    queued snapshot forced immediate: under the slice 0024
    body the validator read NEW.transfer_id in its main
    OR-chain, a field the head row does not carry, and
    this snapshot
    errored instead of judging the bundle, so no admission
    bundle could commit; under the replaced body it must
    succeed. Then one valid realtime admission bundle
    (account, devices, paired transfer, head genesis,
    record, meter, head CAS) with all three relay
    constraint triggers forced immediate, the commit-state
    judgment a real commit would make. Then the same
    bundle with the meter withheld, on a session without
    ON_ERROR_STOP, which the record snapshot must reject
    when forced immediate. The main session runs with
    ON_ERROR_STOP, so an error there stops the fixture
    instead of passing silently."""
    instant = _INSTANT_0027
    s.send("BEGIN;")
    s.send(f"""INSERT INTO app.accounts (
        account_id, generation, created_at)
    VALUES ('{_ACCOUNT_0029}', 1, {instant});""")
    s.send(f"""INSERT INTO app.account_relay_admission_ledgers (
        account_id, last_observed_at,
        active_store_forward_transfer_id, generation)
    VALUES ('{_ACCOUNT_0029}', NULL, NULL, 1);""")
    s.send("SET CONSTRAINTS "
           "app.trg_account_relay_admission_ledgers_valid "
           "IMMEDIATE;")
    require(s.send(
        "SELECT count(*) FROM "
        "app.account_relay_admission_ledgers;") == ["1"],
        "0029 genesis row plant left no ledger row behind")
    s.send("ROLLBACK;")
    require(s.send(
        "SELECT (SELECT count(*) FROM app.accounts), "
        "(SELECT count(*) FROM "
        "app.account_relay_admission_ledgers);")
        == ["2|0"],
        "0029 genesis row plant did not roll back clean")
    print("row plant checks: genesis ledger snapshot "
          "accepted by the replaced validator, rolled back",
          flush=True)
    s.send("BEGIN;")
    for statement in _0029_bundle_statements(with_meter=True):
        s.send(statement)
    s.send("SET CONSTRAINTS "
           "app.trg_account_relay_admission_ledgers_valid, "
           "app.trg_account_relay_admissions_valid, "
           "app.trg_account_relay_admission_meters_valid "
           "IMMEDIATE;")
    require(s.send(
        "SELECT (SELECT generation FROM "
        "app.account_relay_admission_ledgers), "
        "(SELECT count(*) FROM app.account_relay_admissions), "
        "(SELECT count(*) FROM "
        "app.account_relay_admission_meters);")
        == ["2|1|1"],
        "0029 valid bundle row plant state mismatch")
    s.send("ROLLBACK;")
    require(s.send(
        "SELECT (SELECT count(*) FROM app.accounts), "
        "(SELECT count(*) FROM "
        "app.account_relay_admission_ledgers), "
        "(SELECT count(*) FROM app.account_relay_admissions), "
        "(SELECT count(*) FROM "
        "app.account_relay_admission_meters);")
        == ["2|0|0|0"],
        "0029 valid bundle row plant did not roll back clean")
    print("row plant checks: valid admission bundle "
          "accepted at its commit state, rolled back",
          flush=True)
    with contextlib.closing(
            Session(cid, on_error_stop=False)) as rejected:
        rejected.send("SET ROLE duetvault_owner;")
        rejected.send("SET search_path = '';")
        rejected.send("BEGIN;")
        for statement in _0029_bundle_statements(
                with_meter=False):
            rejected.send(statement)
        require(rejected.send("SELECT 'planted';")
                == ["planted"],
                "0029 record-without-meter plant itself failed")
        rejected.send(
            "SET CONSTRAINTS "
            "app.trg_account_relay_admissions_valid "
            "IMMEDIATE;")
        probe = rejected.send("SELECT 'applied';")
        rejected.send("ROLLBACK;")
        require(probe == [],
                "0029 validator accepted a record "
                "without its meter")
        require(rejected.send(
            "SELECT (SELECT count(*) FROM app.accounts), "
            "(SELECT count(*) FROM "
            "app.account_relay_admissions);") == ["2|0"],
            "0029 record-without-meter plant left state "
            "behind")
    print("row plant checks: record without its meter "
          "rejected by the replaced validator, rolled back",
          flush=True)


_ACCOUNT_0030_SEED = "11111111-1111-4111-8111-111111111111"
_ACCOUNT_0030 = "22222222-2222-4222-8222-222222222222"
_ACCOUNT_0030_PLANT = "34343434-3434-4343-8343-343434343434"
_ACCOUNT_0030_OLD = "12121212-1212-4121-8121-121212121212"
_LOCK_0030 = "33333333-3333-4333-8333-333333333333"
_LOCK_OPERATION_0030 = "44444444-4444-4444-8444-444444444444"
_INITIATE_OPERATION_0030 = "66666666-6666-4666-8666-666666666666"
_LEDGER_OPERATION_0030 = "56565656-5656-4565-8565-565656565656"
_CANCEL_OPERATION_0030 = "77777777-7777-4777-8777-777777777777"
_SECOND_INITIATE_OPERATION_0030 = (
    "88888888-8888-4888-8888-888888888888")
# One instant per bundle transaction: the genesis guard
# demands the head created instant equal the account
# created instant exact, so the bundle statements must not
# each read their own statement clock across a second
# boundary. Every caller runs the bundle inside BEGIN.
_INSTANT_0030 = ("pg_catalog.date_trunc('second', "
                 "pg_catalog.transaction_timestamp())")


def _0030_operation_statement(account, operation, kind,
                              reason, resulting_state,
                              generation):
    """One exact account_lock_operations row at the bundle
    instant: the one lock, recovery-key authority, no actor
    device, lock_epoch 1. reason is the SQL literal the
    head axis carries ('precautionary' or NULL)."""
    return f"""INSERT INTO app.account_lock_operations (
        account_id, operation_id, operation_kind, lock_id,
        reason, authority, actor_device_id, occurred_at,
        resulting_state_kind, resulting_lock_epoch,
        resulting_generation)
    VALUES ('{account}', '{operation}', '{kind}',
        '{_LOCK_0030}', {reason}, 'recovery_key', NULL,
        {_INSTANT_0030}, '{resulting_state}', 1,
        {generation});"""


def _0030_history_statement(account, operation):
    """One exact initiate history row at the bundle
    instant."""
    return f"""INSERT INTO app.account_unlock_initiate_history (
        account_id, operation_id, initiated_at)
    VALUES ('{account}', '{operation}', {_INSTANT_0030});"""


def _0030_initiate_head_statement(account, operation,
                                  generation):
    """Head CAS to unlock_pending at the bundle instant,
    deadline exactly 86400 seconds after it, recovery-key
    initiator, the initiate operation as last operation."""
    instant = _INSTANT_0030
    return f"""UPDATE app.account_locks
    SET state_kind = 'unlock_pending',
        unlock_initiated_at = {instant},
        unlock_deadline = {instant}
            + interval '86400 seconds',
        unlock_initiator_kind = 'recovery_key',
        unlock_initiator_device_id = NULL,
        generation = {generation}, last_event_at = {instant},
        last_operation_id = '{operation}',
        last_operation_kind = 'unlock_initiated',
        last_operation_lock_id = '{_LOCK_0030}',
        last_operation_reason = NULL,
        last_operation_authority = 'recovery_key',
        last_operation_actor_device_id = NULL
    WHERE account_id = '{account}';"""


def _0030_genesis_statements(account, lock_instant=None):
    """Account, its exact account operation ledger genesis
    and its exact genesis lock head, the one bundle the
    slice 0020 validator admitted: lock generation 1,
    lock_epoch 0, unlocked, every episode, pending and last
    operation axis null, created and event instants equal
    to the account created instant. The ledger genesis
    (head generation 2, entry_count 1, next_sequence 2,
    created and updated instants equal to the bundle
    instant, one sequence 1 entry with a nonzero 32-byte
    fingerprint recorded at the same instant) is part of
    every bundle: the deferred validate_account_ledger
    snapshot queued by the account insert judges the
    bundle at COMMIT, so a bundle without it could never
    commit, and the operation, history and non-genesis
    preflight plants would be rejected by the ledger
    validator instead of the genesis-only emptiness they
    exist to prove. lock_instant overrides only the head
    created and event instants, for the one preflight
    plant that stands a genesis-shaped head off its
    account created instant past a disabled guard."""
    instant = _INSTANT_0030
    if lock_instant is None:
        lock_instant = instant
    return [
        f"""INSERT INTO app.accounts (
        account_id, generation, created_at)
    VALUES ('{account}', 1, {instant});""",
        f"""INSERT INTO app.account_operation_ledgers (
        account_id, generation, entry_count, next_sequence,
        max_tracked_entries, created_at, updated_at)
    VALUES ('{account}', 2, 1, 2, 200000, {instant},
        {instant});""",
        f"""INSERT INTO app.account_operation_ledger_entries (
        account_id, operation_id, sequence, fingerprint,
        family, kind, outcome, resulting_generation,
        recorded_at)
    VALUES ('{account}', '{_LEDGER_OPERATION_0030}', 1,
        pg_catalog.decode(
            '01010101010101010101010101010101'
            '01010101010101010101010101010101', 'hex'),
        'account_creation', 'create', 'created', NULL,
        {instant});""",
        f"""INSERT INTO app.account_locks (
        account_id, state_kind, lock_id, locked_at,
        lock_reason, lock_authority, lock_actor_device_id,
        unlock_initiated_at, unlock_deadline,
        unlock_initiator_kind, unlock_initiator_device_id,
        lock_epoch, generation, created_at, last_event_at,
        last_operation_id, last_operation_kind,
        last_operation_lock_id, last_operation_reason,
        last_operation_authority,
        last_operation_actor_device_id)
    VALUES ('{account}', 'unlocked', NULL, NULL, NULL, NULL,
        NULL, NULL, NULL, NULL, NULL, 0, 1, {lock_instant},
        {lock_instant}, NULL, NULL, NULL, NULL, NULL, NULL);""",
    ]


def _0030_lock_statements(account, with_operation=True):
    """Genesis, then the lock transition bundle in protocol
    order: head CAS to locked at generation 2, lock_epoch 1,
    recovery-key authority, then its exact operation row
    (unless withheld for the negative plant)."""
    instant = _INSTANT_0030
    statements = _0030_genesis_statements(account)
    statements.append(
        f"""UPDATE app.account_locks
    SET state_kind = 'locked', lock_id = '{_LOCK_0030}',
        locked_at = {instant},
        lock_reason = 'precautionary',
        lock_authority = 'recovery_key',
        lock_actor_device_id = NULL, lock_epoch = 1,
        generation = 2, last_event_at = {instant},
        last_operation_id = '{_LOCK_OPERATION_0030}',
        last_operation_kind = 'locked',
        last_operation_lock_id = '{_LOCK_0030}',
        last_operation_reason = 'precautionary',
        last_operation_authority = 'recovery_key',
        last_operation_actor_device_id = NULL
    WHERE account_id = '{account}';""")
    if with_operation:
        statements.append(_0030_operation_statement(
            account, _LOCK_OPERATION_0030, "locked",
            "'precautionary'", "locked", 2))
    return statements


def _0030_initiate_statements(account, with_history=True):
    """The lock bundle, then the initiate-unlock bundle:
    head CAS to unlock_pending at generation 3 with the
    deadline exactly 86400 seconds after the initiated
    instant, its exact operation row and its exact history
    row (unless the history row is withheld for the
    negative plant)."""
    statements = _0030_lock_statements(account)
    statements.append(_0030_initiate_head_statement(
        account, _INITIATE_OPERATION_0030, 3))
    statements.append(_0030_operation_statement(
        account, _INITIATE_OPERATION_0030,
        "unlock_initiated", "NULL", "unlock_pending", 3))
    if with_history:
        statements.append(_0030_history_statement(
            account, _INITIATE_OPERATION_0030))
    return statements


def _0030_per_snapshot_history_statements(account):
    """Initiate with its history row withheld, cancel, then
    initiate again with only the second history row kept,
    all at the one bundle instant. The final head is
    unlock_pending at generation 5 retaining exactly its
    own initiate history row, so the current-head judgment
    passes it; the queued first initiate snapshot alone
    demands the withheld first history row, and the second
    initiate operation at the same instant is no retention
    prune proof, so only the per-snapshot initiate history
    demand can reject the bundle. That isolation is the
    point: the plain withheld-history bundle beside it is
    also rejected by the current-head pending rule."""
    instant = _INSTANT_0030
    statements = _0030_initiate_statements(
        account, with_history=False)
    statements.append(
        f"""UPDATE app.account_locks
    SET state_kind = 'locked',
        unlock_initiated_at = NULL, unlock_deadline = NULL,
        unlock_initiator_kind = NULL,
        unlock_initiator_device_id = NULL,
        generation = 4, last_event_at = {instant},
        last_operation_id = '{_CANCEL_OPERATION_0030}',
        last_operation_kind = 'unlock_cancelled',
        last_operation_lock_id = '{_LOCK_0030}',
        last_operation_reason = 'precautionary',
        last_operation_authority = 'recovery_key',
        last_operation_actor_device_id = NULL
    WHERE account_id = '{account}';""")
    statements.append(_0030_operation_statement(
        account, _CANCEL_OPERATION_0030,
        "unlock_cancelled", "'precautionary'", "locked", 4))
    statements.append(_0030_initiate_head_statement(
        account, _SECOND_INITIATE_OPERATION_0030, 5))
    statements.append(_0030_operation_statement(
        account, _SECOND_INITIATE_OPERATION_0030,
        "unlock_initiated", "NULL", "unlock_pending", 5))
    statements.append(_0030_history_statement(
        account, _SECOND_INITIATE_OPERATION_0030))
    return statements


# One planted drift per case on the objects slice 0030 pins,
# applied as the owner inside a transaction that also carries
# the 0030 state row, exactly as the 0025-0029 plants above,
# with the seeded genesis head standing throughout.
# guard_fail, the three guard functions and the replaced
# validator are pinned by full pg_proc profile and body
# digest with no same-name overload, their exact proacl and
# return types, the three tables by exact relacl, type ACL,
# columns and definition hashes, all six user triggers by
# exact profile with constraint identity, the exact schema
# app inventories, no extra migration or public object, no
# sequence, the genesis-only committed shape and the
# exact slice 0019 default-privilege rows, so every plant
# must reject before the CREATE OR REPLACE runs.
PLANTS_0030 = [
    ("validator body replaced trivial",
     "CREATE OR REPLACE FUNCTION "
     "app.validate_account_lock() "
     "RETURNS trigger LANGUAGE plpgsql SET search_path = '' "
     "AS $$\nBEGIN\n    RETURN NULL;\nEND;\n$$;"),
    ("guard_fail body drifted",
     "CREATE OR REPLACE FUNCTION app.guard_fail() "
     "RETURNS void LANGUAGE plpgsql SET search_path = '' "
     "AS $$\nBEGIN\n"
     "    RAISE EXCEPTION 'planted' USING ERRCODE = '55000';\n"
     "END;\n$$;"),
    ("public execute on validator",
     "GRANT EXECUTE ON FUNCTION "
     "app.validate_account_lock() TO PUBLIC;"),
    ("worker execute on validator",
     "GRANT EXECUTE ON FUNCTION "
     "app.validate_account_lock() "
     "TO duetvault_worker;"),
    ("validator overload planted",
     "CREATE FUNCTION "
     "app.validate_account_lock(integer) "
     "RETURNS void LANGUAGE plpgsql SET search_path = '' "
     "AS $$\nBEGIN\n    RETURN;\nEND;\n$$;"),
    ("head constraint trigger disabled",
     "ALTER TABLE app.account_locks "
     "DISABLE TRIGGER "
     "trg_account_locks_valid;"),
    ("history constraint trigger initially immediate",
     "DROP TRIGGER "
     "trg_account_unlock_initiate_history_valid "
     "ON app.account_unlock_initiate_history;\n"
     "CREATE CONSTRAINT TRIGGER "
     "trg_account_unlock_initiate_history_valid "
     "AFTER INSERT OR DELETE "
     "ON app.account_unlock_initiate_history "
     "DEFERRABLE INITIALLY IMMEDIATE FOR EACH ROW "
     "EXECUTE FUNCTION "
     "app.validate_account_lock();"),
    ("default privileges grant worker select on tables",
     "ALTER DEFAULT PRIVILEGES FOR ROLE duetvault_owner "
     "IN SCHEMA app GRANT SELECT ON TABLES "
     "TO duetvault_worker;"),
    # Guard functions and triggers of the three tables.
    ("head guard trigger disabled",
     "ALTER TABLE app.account_locks "
     "DISABLE TRIGGER trg_account_locks_guard;"),
    ("operations guard trigger disabled",
     "ALTER TABLE app.account_lock_operations "
     "DISABLE TRIGGER trg_account_lock_operations_guard;"),
    ("head guard body replaced trivial",
     "CREATE OR REPLACE FUNCTION "
     "app.guard_account_locks() "
     "RETURNS trigger LANGUAGE plpgsql SET search_path = '' "
     "AS $$\nBEGIN\n    RETURN NEW;\nEND;\n$$;"),
    ("history guard body replaced trivial",
     "CREATE OR REPLACE FUNCTION "
     "app.guard_account_unlock_initiate_history() "
     "RETURNS trigger LANGUAGE plpgsql SET search_path = '' "
     "AS $$\nBEGIN\n    RETURN NEW;\nEND;\n$$;"),
    ("head guard overload planted",
     "CREATE FUNCTION "
     "app.guard_account_locks(integer) "
     "RETURNS void LANGUAGE plpgsql SET search_path = '' "
     "AS $$\nBEGIN\n    RETURN;\nEND;\n$$;"),
    ("worker execute on head guard",
     "GRANT EXECUTE ON FUNCTION "
     "app.guard_account_locks() "
     "TO duetvault_worker;"),
    ("guard trigger recreated without delete",
     "DROP TRIGGER trg_account_lock_operations_guard "
     "ON app.account_lock_operations;\n"
     "CREATE TRIGGER trg_account_lock_operations_guard "
     "BEFORE INSERT OR UPDATE "
     "ON app.account_lock_operations "
     "FOR EACH ROW EXECUTE FUNCTION "
     "app.guard_account_lock_operations();"),
    ("guard trigger recreated update of column",
     "DROP TRIGGER "
     "trg_account_unlock_initiate_history_guard "
     "ON app.account_unlock_initiate_history;\n"
     "CREATE TRIGGER "
     "trg_account_unlock_initiate_history_guard "
     "BEFORE INSERT OR UPDATE OF initiated_at OR DELETE "
     "ON app.account_unlock_initiate_history "
     "FOR EACH ROW EXECUTE FUNCTION "
     "app.guard_account_unlock_initiate_history();"),
    # Tables: ACL, constraints, columns, RLS, indirect paths.
    ("worker select on operations",
     "GRANT SELECT ON TABLE "
     "app.account_lock_operations "
     "TO duetvault_worker;"),
    ("app delete on operations",
     "GRANT DELETE ON TABLE app.account_lock_operations "
     "TO duetvault_app;"),
    ("worker column select on state kind",
     "GRANT SELECT (state_kind) ON TABLE "
     "app.account_locks "
     "TO duetvault_worker;"),
    ("check constraint definition widened",
     "ALTER TABLE app.account_locks "
     "DROP CONSTRAINT "
     "ck_account_locks_generation;\n"
     "ALTER TABLE app.account_locks "
     "ADD CONSTRAINT "
     "ck_account_locks_generation "
     "CHECK (generation BETWEEN 0 AND 1000000000);"),
    ("column added to history",
     "ALTER TABLE app.account_unlock_initiate_history "
     "ADD COLUMN planted_axis bigint;"),
    ("row security enabled on head",
     "ALTER TABLE app.account_locks "
     "ENABLE ROW LEVEL SECURITY;"),
    ("policy planted on head",
     "CREATE POLICY planted_policy "
     "ON app.account_locks "
     "USING (true);"),
    ("rewrite rule planted on operations",
     "CREATE RULE planted_rule AS ON INSERT "
     "TO app.account_lock_operations "
     "DO INSTEAD NOTHING;"),
    ("extra trigger planted on history",
     "CREATE TRIGGER trg_planted_extra "
     "BEFORE INSERT ON app.account_unlock_initiate_history "
     "FOR EACH ROW EXECUTE FUNCTION "
     "app.guard_account_unlock_initiate_history();"),
    ("inheritance child planted under operations",
     "CREATE TABLE app.planted_child () "
     "INHERITS (app.account_lock_operations);"),
    ("history foreign key dropped",
     "ALTER TABLE app.account_unlock_initiate_history "
     "DROP CONSTRAINT "
     "fk_account_unlock_initiate_history_operation;"),
    # Genesis-only committed shape: the seeded genesis head
    # stands, so each plant adds the one row shape the old
    # body could never have committed. Each plant bundle
    # carries its account operation ledger genesis, so the
    # rejection is the preflight emptiness, not the
    # deferred ledger validator at COMMIT. The last two
    # plants isolate the preflight account-instant
    # equality, the slice 0020 genesis guard demand. The
    # first is genesis-shaped and validator-valid (a genesis
    # snapshot carries no operation and the retained
    # history is empty, so the replaced validator would
    # pass it at COMMIT) with only its created and event
    # instants one second off the account created instant,
    # planted past the head guard disabled for the insert
    # and re-enabled before the file runs, so neither the
    # guard nor the trigger-profile pin covers it. The
    # second drops the NOT NULL on accounts.created_at,
    # disables the account guard, nulls the seeded account
    # created instant and re-enables the guard: the update
    # queues no deferred validator (the account ledger
    # constraint trigger is insert-only and no lock row is
    # touched), the accounts column shape is outside the
    # three pinned tables, and a plain <> comparison would
    # yield null and pass, so only the null-safe
    # IS DISTINCT FROM disjunct can reject it.
    ("operation row planted",
     "\n".join(_0030_lock_statements(_ACCOUNT_0030_PLANT))),
    ("history row planted",
     "\n".join(_0030_initiate_statements(_ACCOUNT_0030_PLANT))),
    ("non-genesis head planted",
     "\n".join(_0030_lock_statements(
         _ACCOUNT_0030_PLANT, with_operation=False))),
    ("genesis head off account created instant planted",
     "ALTER TABLE app.account_locks "
     "DISABLE TRIGGER trg_account_locks_guard;\n"
     + "\n".join(_0030_genesis_statements(
         _ACCOUNT_0030_PLANT,
         lock_instant=f"{_INSTANT_0030} "
                      "+ interval '1 second'"))
     # Running the deferred validators here proves the row
     # passes them, and ALTER TABLE needs the queue empty.
     + f"\n{DRAIN_CONSTRAINTS}\n"
       "ALTER TABLE app.account_locks "
       "ENABLE TRIGGER trg_account_locks_guard;"),
    ("genesis account created instant null planted",
     "ALTER TABLE app.accounts "
     "ALTER COLUMN created_at DROP NOT NULL;\n"
     "ALTER TABLE app.accounts "
     "DISABLE TRIGGER trg_accounts_guard;\n"
     f"UPDATE app.accounts SET created_at = NULL "
     f"WHERE account_id = '{_ACCOUNT_0030_SEED}';\n"
     "ALTER TABLE app.accounts "
     "ENABLE TRIGGER trg_accounts_guard;"),
    # Migration schema, state, extra objects, event trigger.
    ("worker usage on migration schema",
     "GRANT USAGE ON SCHEMA migration "
     "TO duetvault_worker;"),
    ("worker select on state table",
     "GRANT SELECT ON TABLE migration.applied_migrations "
     "TO duetvault_worker;"),
    ("extra table planted in app",
     "CREATE TABLE app.planted_extra "
     "(planted_id uuid NOT NULL);"),
    ("extra function planted in app",
     "CREATE FUNCTION app.planted_extra() "
     "RETURNS void LANGUAGE plpgsql SET search_path = '' "
     "AS $$\nBEGIN\nEND;\n$$;"),
    ("table planted in migration",
     "CREATE TABLE migration.planted_extra "
     "(planted_id uuid NOT NULL);"),
    # An event trigger itself needs a superuser to plant,
    # which the owner session rightly is not; the sequence
    # plant covers the same no-extra-object preflight block
    # from the owner session, and the event-trigger ban
    # stays pinned statically.
    ("sequence planted in app",
     "CREATE SEQUENCE app.planted_seq;"),
]


def seed_0030_genesis_head(cid):
    """Commit one exact genesis bundle (account, account
    operation ledger genesis, genesis lock head) before
    slice 0030 applies, so the clean apply proves the
    preflight accepts the one committed shape the slice
    0020 body admitted instead of only proving it on empty
    tables; the ledger genesis is what lets the bundle
    pass validate_account_ledger at COMMIT. The rows stand
    for the rest of the fixture; every later row-plant
    count carries them as the baseline of one account, one
    lock head, one ledger head and one ledger entry."""
    with contextlib.closing(Session(cid)) as s:
        s.send("SET ROLE duetvault_owner;")
        s.send("SET search_path = '';")
        s.send("BEGIN;")
        for statement in _0030_genesis_statements(
                _ACCOUNT_0030_SEED):
            s.send(statement)
        s.send("COMMIT;")
        require(s.send(
            "SELECT (SELECT count(*) FROM app.account_locks "
            "WHERE generation = 1 AND lock_epoch = 0 "
            "AND state_kind = 'unlocked' "
            "AND last_operation_id IS NULL), "
            "(SELECT count(*) FROM "
            "app.account_operation_ledgers "
            "WHERE generation = 2 AND entry_count = 1 "
            "AND next_sequence = 2 "
            "AND created_at = updated_at), "
            "(SELECT count(*) FROM "
            "app.account_operation_ledger_entries "
            "WHERE sequence = 1);") == ["1|1|1"],
            "0030 genesis seed did not commit exact")
    print("seed checks: genesis lock head committed under "
          "the slice 0020 validator, standing for the 0030 "
          "preflight", flush=True)


def check_0030_old_body_plant(cid):
    """The defect itself, before slice 0030 applies: one
    valid lock transition bundle under the slice 0020 body,
    its queued operation snapshot forced immediate. The
    operation row carries no last_operation field for the
    AND-guarded per-snapshot IFs to read, so the snapshot
    must error instead of judging the bundle; the whole
    bundle rolls back and only the seeded genesis head
    remains."""
    with contextlib.closing(
            Session(cid, on_error_stop=False)) as rejected:
        rejected.send("SET ROLE duetvault_owner;")
        rejected.send("SET search_path = '';")
        rejected.send("BEGIN;")
        for statement in _0030_lock_statements(
                _ACCOUNT_0030_OLD):
            rejected.send(statement)
        require(rejected.send("SELECT 'planted';")
                == ["planted"],
                "0030 old-body plant itself failed")
        rejected.send(
            "SET CONSTRAINTS "
            "app.trg_account_lock_operations_valid "
            "IMMEDIATE;")
        probe = rejected.send("SELECT 'applied';")
        rejected.send("ROLLBACK;")
        require(probe == [],
                "slice 0020 validator accepted a lock "
                "transition bundle")
        require(rejected.send(
            "SELECT (SELECT count(*) FROM app.accounts), "
            "(SELECT count(*) FROM app.account_locks), "
            "(SELECT count(*) FROM "
            "app.account_lock_operations), "
            "(SELECT count(*) FROM "
            "app.account_operation_ledgers), "
            "(SELECT count(*) FROM "
            "app.account_operation_ledger_entries);")
            == ["1|1|0|1|1"],
            "0030 old-body plant left state behind")
    print("row plant checks: lock transition bundle "
          "rejected under the slice 0020 validator, "
          "rolled back", flush=True)


def check_0030_row_plants(cid, s):
    """Regression row plants for the slice 0030 repair, run
    after the clean apply inside transactions that roll
    back, against the seeded genesis baseline of one
    account, one lock head, one ledger head and one
    ledger entry. First a second genesis bundle
    alone, its queued snapshot forced immediate. Then one
    valid lock transition bundle (genesis, head CAS,
    operation row) with all three lock constraint triggers
    forced immediate: under the slice 0020 body the queued
    operation snapshot errored on NEW.last_operation_id, a
    field the operation row does not carry, so no lock
    transition could commit; under the replaced body it
    must succeed, which is the regression proof. Then the
    initiate bundle with its history row judged at its
    commit state. Then the same bundles with the operation
    row and the history row withheld, which the queued
    head snapshot must reject, an initiate-cancel-
    reinitiate bundle with only the first initiate history
    row withheld, which the final pending head passes at
    the current-head check so only the per-snapshot
    initiate history demand can reject it, and a history
    DELETE
    snapshot (guard disabled inside the plant transaction
    only, because the retention floor rightly keeps every
    fixture-reachable history row undeletable) which the
    current-head check must reject. The main session runs
    with ON_ERROR_STOP, so an error there stops the fixture
    instead of passing silently."""
    s.send("BEGIN;")
    for statement in _0030_genesis_statements(_ACCOUNT_0030):
        s.send(statement)
    s.send("SET CONSTRAINTS "
           "app.trg_account_locks_valid "
           "IMMEDIATE;")
    require(s.send(
        "SELECT (SELECT count(*) FROM app.account_locks), "
        "(SELECT count(*) FROM "
        "app.account_operation_ledgers), "
        "(SELECT count(*) FROM "
        "app.account_operation_ledger_entries);")
        == ["2|3|4"],
        "0030 genesis row plant left no head row behind")
    s.send("ROLLBACK;")
    require(s.send(
        "SELECT (SELECT count(*) FROM app.accounts), "
        "(SELECT count(*) FROM app.account_locks), "
        "(SELECT count(*) FROM "
        "app.account_operation_ledgers), "
        "(SELECT count(*) FROM "
        "app.account_operation_ledger_entries);")
        == ["2|1|2|3"],
        "0030 genesis row plant did not roll back clean")
    print("row plant checks: genesis lock head accepted "
          "by the replaced validator, rolled back",
          flush=True)
    s.send("BEGIN;")
    for statement in _0030_lock_statements(_ACCOUNT_0030):
        s.send(statement)
    s.send("SET CONSTRAINTS "
           "app.trg_account_locks_valid, "
           "app.trg_account_lock_operations_valid, "
           "app.trg_account_unlock_initiate_history_valid "
           "IMMEDIATE;")
    require(s.send(
        "SELECT (SELECT generation FROM app.account_locks "
        f"WHERE account_id = '{_ACCOUNT_0030}'), "
        "(SELECT count(*) FROM app.account_lock_operations), "
        "(SELECT count(*) FROM "
        "app.account_unlock_initiate_history), "
        "(SELECT count(*) FROM "
        "app.account_operation_ledgers), "
        "(SELECT count(*) FROM "
        "app.account_operation_ledger_entries);")
        == ["2|1|0|3|4"],
        "0030 valid lock bundle row plant state mismatch")
    s.send("ROLLBACK;")
    require(s.send(
        "SELECT (SELECT count(*) FROM app.accounts), "
        "(SELECT count(*) FROM app.account_locks), "
        "(SELECT count(*) FROM app.account_lock_operations), "
        "(SELECT count(*) FROM "
        "app.account_operation_ledgers), "
        "(SELECT count(*) FROM "
        "app.account_operation_ledger_entries);")
        == ["2|1|0|2|3"],
        "0030 valid lock bundle row plant did not roll "
        "back clean")
    print("row plant checks: valid lock transition bundle "
          "accepted at its commit state, rolled back",
          flush=True)
    s.send("BEGIN;")
    for statement in _0030_initiate_statements(_ACCOUNT_0030):
        s.send(statement)
    s.send("SET CONSTRAINTS "
           "app.trg_account_locks_valid, "
           "app.trg_account_lock_operations_valid, "
           "app.trg_account_unlock_initiate_history_valid "
           "IMMEDIATE;")
    require(s.send(
        "SELECT (SELECT generation FROM app.account_locks "
        f"WHERE account_id = '{_ACCOUNT_0030}'), "
        "(SELECT count(*) FROM app.account_lock_operations), "
        "(SELECT count(*) FROM "
        "app.account_unlock_initiate_history), "
        "(SELECT count(*) FROM "
        "app.account_operation_ledgers), "
        "(SELECT count(*) FROM "
        "app.account_operation_ledger_entries);")
        == ["3|2|1|3|4"],
        "0030 initiate bundle row plant state mismatch")
    s.send("ROLLBACK;")
    require(s.send(
        "SELECT (SELECT count(*) FROM app.accounts), "
        "(SELECT count(*) FROM app.account_locks), "
        "(SELECT count(*) FROM app.account_lock_operations), "
        "(SELECT count(*) FROM "
        "app.account_unlock_initiate_history), "
        "(SELECT count(*) FROM "
        "app.account_operation_ledgers), "
        "(SELECT count(*) FROM "
        "app.account_operation_ledger_entries);")
        == ["2|1|0|0|2|3"],
        "0030 initiate bundle row plant did not roll "
        "back clean")
    print("row plant checks: initiate bundle with history "
          "accepted at its commit state, rolled back",
          flush=True)
    for label, statements, trigger in (
            ("lock bundle without its operation row",
             _0030_lock_statements(
                 _ACCOUNT_0030, with_operation=False),
             "app.trg_account_locks_valid"),
            ("initiate bundle without its history row",
             _0030_initiate_statements(
                 _ACCOUNT_0030, with_history=False),
             "app.trg_account_locks_valid"),
            ("initiate-cancel-reinitiate bundle without its "
             "first history row",
             _0030_per_snapshot_history_statements(
                 _ACCOUNT_0030),
             "app.trg_account_locks_valid")):
        with contextlib.closing(
                Session(cid, on_error_stop=False)) as rejected:
            rejected.send("SET ROLE duetvault_owner;")
            rejected.send("SET search_path = '';")
            rejected.send("BEGIN;")
            for statement in statements:
                rejected.send(statement)
            require(rejected.send("SELECT 'planted';")
                    == ["planted"],
                    f"0030 {label} plant itself failed")
            rejected.send(
                f"SET CONSTRAINTS {trigger} IMMEDIATE;")
            probe = rejected.send("SELECT 'applied';")
            rejected.send("ROLLBACK;")
            require(probe == [],
                    f"0030 validator accepted a {label}")
            require(rejected.send(
                "SELECT (SELECT count(*) FROM app.accounts), "
                "(SELECT count(*) FROM app.account_locks), "
                "(SELECT count(*) FROM "
                "app.account_lock_operations), "
                "(SELECT count(*) FROM "
                "app.account_unlock_initiate_history), "
                "(SELECT count(*) FROM "
                "app.account_operation_ledgers), "
                "(SELECT count(*) FROM "
                "app.account_operation_ledger_entries);")
                == ["2|1|0|0|2|3"],
                f"0030 {label} plant left state behind")
        print(f"row plant checks: {label} rejected by the "
              "replaced validator, rolled back", flush=True)
    with contextlib.closing(
            Session(cid, on_error_stop=False)) as rejected:
        rejected.send("SET ROLE duetvault_owner;")
        rejected.send("SET search_path = '';")
        rejected.send("BEGIN;")
        for statement in _0030_initiate_statements(
                _ACCOUNT_0030):
            rejected.send(statement)
        rejected.send(
            "SET CONSTRAINTS "
            "app.trg_account_locks_valid, "
            "app.trg_account_lock_operations_valid, "
            "app.trg_account_unlock_initiate_history_valid "
            "IMMEDIATE;")
        require(rejected.send("SELECT 'planted';")
                == ["planted"],
                "0030 history delete plant itself failed")
        rejected.send(
            "ALTER TABLE app.account_unlock_initiate_history "
            "DISABLE TRIGGER "
            "trg_account_unlock_initiate_history_guard;")
        rejected.send(
            "DELETE FROM app.account_unlock_initiate_history "
            f"WHERE account_id = '{_ACCOUNT_0030}';")
        probe = rejected.send("SELECT 'applied';")
        rejected.send("ROLLBACK;")
        require(probe == [],
                "0030 validator accepted a history delete "
                "that strands the pending head")
        require(rejected.send(
            "SELECT (SELECT count(*) FROM app.accounts), "
            "(SELECT count(*) FROM app.account_locks), "
            "(SELECT count(*) FROM "
            "app.account_unlock_initiate_history), "
            "(SELECT count(*) FROM "
            "app.account_operation_ledgers), "
            "(SELECT count(*) FROM "
            "app.account_operation_ledger_entries);")
            == ["2|1|0|2|3"],
            "0030 history delete plant left state behind")
    print("row plant checks: history delete snapshot "
          "rejected by the replaced validator, rolled back",
          flush=True)


_ACCOUNT_0031 = "12121212-1212-4121-8121-121212121212"
_PRIMARY_0031 = "23232323-2323-4232-8232-232323232323"
_SECONDARY_0031 = "34343434-3434-4343-8343-343434343434"
_PENDING_0031 = "45454545-4545-4454-8454-454545454545"
_LEDGER_OPERATION_0031 = "56565656-5656-4565-8565-565656565656"
_ENROLL_OPERATION_0031 = "67676767-6767-4676-8676-676767676767"
_REVOKE_OPERATION_0031 = "78787878-7878-4787-8787-787878787878"
_SECOND_REVOKE_OPERATION_0031 = (
    "89898989-8989-4898-8898-898989898989")
# One instant per bundle transaction, as slice 0030: the
# genesis guard demands the head created instant equal the
# account created instant exact, and every operation axis
# carries the same recorded instant, so the bundle
# statements must not each read their own statement clock
# across a second boundary. Every caller runs the bundle
# inside BEGIN.
_INSTANT_0031 = ("pg_catalog.date_trunc('second', "
                 "pg_catalog.transaction_timestamp())")


def _0031_ledger_entry(account, operation, sequence, kind,
                       outcome, resulting_generation):
    return f"""INSERT INTO app.account_operation_ledger_entries (
        account_id, operation_id, sequence, fingerprint,
        family, kind, outcome, resulting_generation,
        recorded_at)
    VALUES ('{account}', '{operation}', {sequence},
        pg_catalog.decode(
            '01010101010101010101010101010101'
            '01010101010101010101010101010101', 'hex'),
        'device', '{kind}', '{outcome}',
        {resulting_generation}, {_INSTANT_0031});"""


def _0031_ledger_head_update(account, generation, entry_count):
    return f"""UPDATE app.account_operation_ledgers
    SET generation = {generation},
        entry_count = {entry_count},
        next_sequence = {entry_count + 1},
        updated_at = {_INSTANT_0031}
    WHERE account_id = '{account}';"""


def _0031_genesis_statements(account):
    """Account, its exact account operation ledger genesis,
    the genesis registry head and its single active primary
    entry, all at the bundle instant."""
    instant = _INSTANT_0031
    return [
        f"""INSERT INTO app.accounts (
        account_id, generation, created_at)
    VALUES ('{account}', 1, {instant});""",
        f"""INSERT INTO app.account_operation_ledgers (
        account_id, generation, entry_count, next_sequence,
        max_tracked_entries, created_at, updated_at)
    VALUES ('{account}', 2, 1, 2, 200000, {instant},
        {instant});""",
        _0031_ledger_entry(
            account, _LEDGER_OPERATION_0031, 1,
            "create", "created", "NULL"),
        f"""INSERT INTO app.account_device_registries (
        account_id, primary_device_id, generation,
        created_at, last_event_at,
        last_operation_id, last_operation_kind,
        last_operation_recorded_at,
        last_operation_resulting_primary_device_id,
        last_operation_target_device_id,
        last_operation_from_device_id,
        last_operation_actor_device_id,
        last_operation_enrollment_method,
        last_operation_reauth_method,
        last_operation_transfer_path,
        last_operation_was_primary,
        last_operation_vault_snapshot_id,
        pending_id, pending_candidate_device_id,
        pending_fingerprint_digest, pending_platform_digest,
        pending_digest_version, pending_status,
        pending_created_at, pending_expires_at,
        pending_terminal_at, pending_cancelled_by_device_id)
    VALUES ('{account}', '{_PRIMARY_0031}', 1, {instant},
        {instant}, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
        NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
        NULL, NULL, NULL, NULL, NULL, NULL);""",
        f"""INSERT INTO app.account_devices (
        account_id, device_id, status, enrolled_at,
        revoked_at)
    VALUES ('{account}', '{_PRIMARY_0031}', 'active',
        {instant}, NULL);""",
    ]


def _0031_enroll_statements(account, with_axes=False):
    """Genesis, then the pending begin (head generation 2
    plus its begin reference) and the enroll bundle (head
    generation 3 consuming the slot, the secondary entry,
    its ledger entry and the ledger head step), the
    secondary approved by the primary. With axes (the
    slice 0032 end state) the enroll head write also
    records the vault-password reauth and the four enroll
    axes exact from the consumed slot, the promote axes
    null; without them it is the grandfather shape the
    pre-0032 matrix admits."""
    instant = _INSTANT_0031
    if with_axes:
        reauth = "'vault_password'"
        axes = f""",
        last_operation_pending_id = '{_PENDING_0031}',
        last_operation_pending_fingerprint_digest
            = pg_catalog.decode(
            '02020202020202020202020202020202'
            '02020202020202020202020202020202', 'hex'),
        last_operation_pending_platform_digest
            = pg_catalog.decode(
            '03030303030303030303030303030303'
            '03030303030303030303030303030303', 'hex'),
        last_operation_pending_digest_version = 1,
        last_operation_snapshot_sequence = NULL,
        last_operation_begin_operation_id = NULL,
        last_operation_complete_operation_id = NULL,
        last_operation_manifest_digest = NULL,
        last_operation_restore_completed_at = NULL,
        last_operation_latest_complete_sequence = NULL,
        last_operation_writing_present = NULL,
        last_operation_newer_complete_all_unusable = NULL"""
    else:
        reauth = "NULL"
        axes = ""
    statements = _0031_genesis_statements(account)
    statements += [
        f"""UPDATE app.account_device_registries
    SET generation = 2, last_event_at = {instant},
        pending_id = '{_PENDING_0031}',
        pending_candidate_device_id = '{_SECONDARY_0031}',
        pending_fingerprint_digest = pg_catalog.decode(
            '02020202020202020202020202020202'
            '02020202020202020202020202020202', 'hex'),
        pending_platform_digest = pg_catalog.decode(
            '03030303030303030303030303030303'
            '03030303030303030303030303030303', 'hex'),
        pending_digest_version = 1,
        pending_status = 'pending',
        pending_created_at = {instant},
        pending_expires_at = {instant}
            + interval '900 seconds',
        pending_terminal_at = NULL,
        pending_cancelled_by_device_id = NULL
    WHERE account_id = '{account}';""",
        f"""INSERT INTO app.account_pending_device_begin_refs (
        account_id, pending_id, begun_at,
        resulting_generation)
    VALUES ('{account}', '{_PENDING_0031}', {instant}, 2);""",
        f"""UPDATE app.account_device_registries
    SET generation = 3, last_event_at = {instant},
        last_operation_id = '{_ENROLL_OPERATION_0031}',
        last_operation_kind = 'enroll',
        last_operation_recorded_at = {instant},
        last_operation_resulting_primary_device_id
            = '{_PRIMARY_0031}',
        last_operation_target_device_id
            = '{_SECONDARY_0031}',
        last_operation_from_device_id = NULL,
        last_operation_actor_device_id = '{_PRIMARY_0031}',
        last_operation_enrollment_method
            = 'trusted_device_approval',
        last_operation_reauth_method = {reauth},
        last_operation_transfer_path = NULL,
        last_operation_was_primary = NULL,
        last_operation_vault_snapshot_id = NULL{axes},
        pending_status = 'consumed',
        pending_terminal_at = {instant}
    WHERE account_id = '{account}';""",
        f"""INSERT INTO app.account_devices (
        account_id, device_id, status, enrolled_at,
        revoked_at)
    VALUES ('{account}', '{_SECONDARY_0031}', 'active',
        {instant}, NULL);""",
        _0031_ledger_entry(
            account, _ENROLL_OPERATION_0031, 2,
            "enroll", "enrolled", 3),
        _0031_ledger_head_update(account, 3, 2),
    ]
    return statements


_AXES_NULL_0032 = """,
        last_operation_pending_id = NULL,
        last_operation_pending_fingerprint_digest = NULL,
        last_operation_pending_platform_digest = NULL,
        last_operation_pending_digest_version = NULL,
        last_operation_snapshot_sequence = NULL,
        last_operation_begin_operation_id = NULL,
        last_operation_complete_operation_id = NULL,
        last_operation_manifest_digest = NULL,
        last_operation_restore_completed_at = NULL,
        last_operation_latest_complete_sequence = NULL,
        last_operation_writing_present = NULL,
        last_operation_newer_complete_all_unusable = NULL"""


def _0031_revoke_head_statement(account, operation, target,
                                actor, reauth, was_primary,
                                generation, with_axes=False):
    actor_sql = f"'{actor}'" if actor else "NULL"
    axes = _AXES_NULL_0032 if with_axes else ""
    return f"""UPDATE app.account_device_registries
    SET generation = {generation},
        last_event_at = {_INSTANT_0031},
        last_operation_id = '{operation}',
        last_operation_kind = 'revoke',
        last_operation_recorded_at = {_INSTANT_0031},
        last_operation_resulting_primary_device_id
            = '{_PRIMARY_0031}',
        last_operation_target_device_id = '{target}',
        last_operation_from_device_id = NULL,
        last_operation_actor_device_id = {actor_sql},
        last_operation_enrollment_method = NULL,
        last_operation_reauth_method = '{reauth}',
        last_operation_transfer_path = NULL,
        last_operation_was_primary = {was_primary},
        last_operation_vault_snapshot_id = NULL{axes}
    WHERE account_id = '{account}';"""


def _0031_revoke_statements(account, target, actor, reauth,
                            was_primary, with_axes=False):
    """The enroll bundle, then one revoke bundle at head
    generation 4: head write, entry transition, ledger
    entry and ledger head step, in protocol order."""
    statements = _0031_enroll_statements(
        account, with_axes=with_axes)
    statements += [
        _0031_revoke_head_statement(
            account, _REVOKE_OPERATION_0031, target, actor,
            reauth, was_primary, 4, with_axes=with_axes),
        f"""UPDATE app.account_devices
    SET status = 'revoked', revoked_at = {_INSTANT_0031}
    WHERE account_id = '{account}'
        AND device_id = '{target}';""",
        _0031_ledger_entry(
            account, _REVOKE_OPERATION_0031, 3,
            "revoke", "revoked", 4),
        _0031_ledger_head_update(account, 4, 3),
    ]
    return statements


def _0031_matrix_reject_statement(account, operation, target,
                                  actor, reauth, was_primary,
                                  generation=4,
                                  with_axes=False):
    """The revoke head write alone inside a DO block that
    passes only when the matrix CHECK itself rejects it by
    name, so a guard rejection or an accepted write cannot
    masquerade as the matrix rejection."""
    head = _0031_revoke_head_statement(
        account, operation, target, actor, reauth,
        was_primary, generation, with_axes=with_axes)
    return f"""DO $$
DECLARE
    constraint_name text;
BEGIN
    BEGIN
{head}
        RAISE EXCEPTION 'recovery revoke accepted';
    EXCEPTION WHEN check_violation THEN
        GET STACKED DIAGNOSTICS
            constraint_name = CONSTRAINT_NAME;
        IF constraint_name <>
            'ck_account_device_registries_last_operation_matrix'
        THEN
            RAISE;
        END IF;
    END;
END;
$$;"""


# One planted drift per case on the objects slice 0031 pins,
# applied as the owner inside a transaction that also carries
# the 0031 state row, exactly as the 0025-0030 plants above,
# with the seeded genesis lock head standing throughout.
# guard_fail, the two guard functions and the replaced
# validator are pinned by full pg_proc profile and body
# digest with no same-name overload, their exact proacl and
# return types, the three tables by exact relacl, type ACL,
# columns and definition hashes, all seven user triggers by
# exact profile with constraint identity, the old matrix
# constraint validated with its slice 0002 definition hash
# and no _0031 constraint standing, the exact schema app
# inventories, no extra migration or public object, no
# sequence, no committed recovery-key revoke head row and
# the exact slice 0019 default-privilege rows, so every
# plant must reject before the ALTER sequence runs.
PLANTS_0031 = [
    ("validator body replaced trivial",
     "CREATE OR REPLACE FUNCTION "
     "app.validate_account_device_registry() "
     "RETURNS trigger LANGUAGE plpgsql SET search_path = '' "
     "AS $$\nBEGIN\n    RETURN NULL;\nEND;\n$$;"),
    ("guard_fail body drifted",
     "CREATE OR REPLACE FUNCTION app.guard_fail() "
     "RETURNS void LANGUAGE plpgsql SET search_path = '' "
     "AS $$\nBEGIN\n"
     "    RAISE EXCEPTION 'planted' USING ERRCODE = '55000';\n"
     "END;\n$$;"),
    ("public execute on validator",
     "GRANT EXECUTE ON FUNCTION "
     "app.validate_account_device_registry() TO PUBLIC;"),
    ("worker execute on validator",
     "GRANT EXECUTE ON FUNCTION "
     "app.validate_account_device_registry() "
     "TO duetvault_worker;"),
    ("validator overload planted",
     "CREATE FUNCTION "
     "app.validate_account_device_registry(integer) "
     "RETURNS void LANGUAGE plpgsql SET search_path = '' "
     "AS $$\nBEGIN\n    RETURN;\nEND;\n$$;"),
    ("head constraint trigger disabled",
     "ALTER TABLE app.account_device_registries "
     "DISABLE TRIGGER "
     "trg_account_device_registries_valid;"),
    ("entry constraint trigger initially immediate",
     "DROP TRIGGER "
     "trg_account_devices_valid "
     "ON app.account_devices;\n"
     "CREATE CONSTRAINT TRIGGER "
     "trg_account_devices_valid "
     "AFTER INSERT OR UPDATE "
     "ON app.account_devices "
     "DEFERRABLE INITIALLY IMMEDIATE FOR EACH ROW "
     "EXECUTE FUNCTION "
     "app.validate_account_device_registry();"),
    ("default privileges grant worker select on tables",
     "ALTER DEFAULT PRIVILEGES FOR ROLE duetvault_owner "
     "IN SCHEMA app GRANT SELECT ON TABLES "
     "TO duetvault_worker;"),
    # Guard functions and triggers of the three tables.
    ("head guard trigger disabled",
     "ALTER TABLE app.account_device_registries "
     "DISABLE TRIGGER trg_account_device_registries_guard;"),
    ("entry guard trigger disabled",
     "ALTER TABLE app.account_devices "
     "DISABLE TRIGGER trg_account_devices_guard;"),
    ("head guard body replaced trivial",
     "CREATE OR REPLACE FUNCTION "
     "app.guard_account_device_registries() "
     "RETURNS trigger LANGUAGE plpgsql SET search_path = '' "
     "AS $$\nBEGIN\n    RETURN NEW;\nEND;\n$$;"),
    ("entry guard body replaced trivial",
     "CREATE OR REPLACE FUNCTION "
     "app.guard_account_devices() "
     "RETURNS trigger LANGUAGE plpgsql SET search_path = '' "
     "AS $$\nBEGIN\n    RETURN NEW;\nEND;\n$$;"),
    ("head guard overload planted",
     "CREATE FUNCTION "
     "app.guard_account_device_registries(integer) "
     "RETURNS void LANGUAGE plpgsql SET search_path = '' "
     "AS $$\nBEGIN\n    RETURN;\nEND;\n$$;"),
    ("worker execute on head guard",
     "GRANT EXECUTE ON FUNCTION "
     "app.guard_account_device_registries() "
     "TO duetvault_worker;"),
    ("guard trigger recreated without delete",
     "DROP TRIGGER trg_account_devices_guard "
     "ON app.account_devices;\n"
     "CREATE TRIGGER trg_account_devices_guard "
     "BEFORE INSERT OR UPDATE "
     "ON app.account_devices "
     "FOR EACH ROW EXECUTE FUNCTION "
     "app.guard_account_devices();"),
    ("guard trigger recreated update of column",
     "DROP TRIGGER trg_account_device_registries_guard "
     "ON app.account_device_registries;\n"
     "CREATE TRIGGER trg_account_device_registries_guard "
     "BEFORE INSERT OR UPDATE OF generation OR DELETE "
     "ON app.account_device_registries "
     "FOR EACH ROW EXECUTE FUNCTION "
     "app.guard_account_device_registries();"),
    # Tables: ACL, constraints, columns, RLS, indirect paths.
    ("worker select on entries",
     "GRANT SELECT ON TABLE "
     "app.account_devices "
     "TO duetvault_worker;"),
    ("app delete on ledger entries",
     "GRANT DELETE ON TABLE "
     "app.account_operation_ledger_entries "
     "TO duetvault_app;"),
    ("worker column select on primary device",
     "GRANT SELECT (primary_device_id) ON TABLE "
     "app.account_device_registries "
     "TO duetvault_worker;"),
    ("worker usage on entry row type",
     "GRANT USAGE ON TYPE app.account_devices "
     "TO duetvault_worker;"),
    ("check constraint definition widened",
     "ALTER TABLE app.account_device_registries "
     "DROP CONSTRAINT "
     "ck_account_device_registries_generation;\n"
     "ALTER TABLE app.account_device_registries "
     "ADD CONSTRAINT "
     "ck_account_device_registries_generation "
     "CHECK (generation BETWEEN 0 AND 1000000000);"),
    ("matrix constraint definition widened",
     "ALTER TABLE app.account_device_registries "
     "DROP CONSTRAINT "
     "ck_account_device_registries_last_operation_matrix;\n"
     "ALTER TABLE app.account_device_registries "
     "ADD CONSTRAINT "
     "ck_account_device_registries_last_operation_matrix "
     "CHECK (true);"),
    ("matrix constraint not validated",
     "ALTER TABLE app.account_device_registries "
     "DROP CONSTRAINT "
     "ck_account_device_registries_last_operation_matrix;\n"
     "ALTER TABLE app.account_device_registries "
     "ADD CONSTRAINT "
     "ck_account_device_registries_last_operation_matrix "
     "CHECK (true) NOT VALID;"),
    ("leftover 0031 constraint planted",
     "ALTER TABLE app.account_device_registries "
     "ADD CONSTRAINT "
     "ck_account_device_registries"
     "_last_operation_matrix_0031 "
     "CHECK (true) NOT VALID;"),
    ("column added to entries",
     "ALTER TABLE app.account_devices "
     "ADD COLUMN planted_axis bigint;"),
    ("row security enabled on head",
     "ALTER TABLE app.account_device_registries "
     "ENABLE ROW LEVEL SECURITY;"),
    ("policy planted on head",
     "CREATE POLICY planted_policy "
     "ON app.account_device_registries "
     "USING (true);"),
    ("rewrite rule planted on entries",
     "CREATE RULE planted_rule AS ON INSERT "
     "TO app.account_devices "
     "DO INSTEAD NOTHING;"),
    ("extra trigger planted on ledger entries",
     "CREATE TRIGGER trg_planted_extra "
     "BEFORE INSERT ON app.account_operation_ledger_entries "
     "FOR EACH ROW EXECUTE FUNCTION "
     "app.guard_account_operation_ledger_entries();"),
    ("inheritance child planted under entries",
     "CREATE TABLE app.planted_child () "
     "INHERITS (app.account_devices);"),
    ("entry foreign key dropped",
     "ALTER TABLE app.account_devices "
     "DROP CONSTRAINT "
     "fk_account_devices_registry;"),
    # Committed-state shape: a recovery-key revoke head row
    # planted past the dropped old matrix (the definition
    # hash and the committed-state ban both stand against
    # it; the old matrix itself would have rejected the
    # head write, which the old-matrix plant before this
    # slice proves separately).
    ("recovery revoke head row planted",
     "ALTER TABLE app.account_device_registries "
     "DROP CONSTRAINT "
     "ck_account_device_registries_last_operation_matrix;\n"
     + "\n".join(_0031_revoke_statements(
         _ACCOUNT_0031, _PRIMARY_0031, _SECONDARY_0031,
         "recovery_key", "true"))),
    # Migration schema, state, extra objects, event trigger.
    ("worker usage on migration schema",
     "GRANT USAGE ON SCHEMA migration "
     "TO duetvault_worker;"),
    ("worker select on state table",
     "GRANT SELECT ON TABLE migration.applied_migrations "
     "TO duetvault_worker;"),
    ("extra table planted in app",
     "CREATE TABLE app.planted_extra "
     "(planted_id uuid NOT NULL);"),
    ("extra function planted in app",
     "CREATE FUNCTION app.planted_extra() "
     "RETURNS void LANGUAGE plpgsql SET search_path = '' "
     "AS $$\nBEGIN\nEND;\n$$;"),
    ("table planted in migration",
     "CREATE TABLE migration.planted_extra "
     "(planted_id uuid NOT NULL);"),
    # An event trigger itself needs a superuser to plant,
    # which the owner session rightly is not; the sequence
    # plant covers the same no-extra-object preflight block
    # from the owner session, and the event-trigger ban
    # stays pinned statically.
    ("sequence planted in app",
     "CREATE SEQUENCE app.planted_seq;"),
]


def check_0031_old_matrix_plant(cid):
    """The defect itself, before slice 0031 applies: the
    enroll bundle stands, then the recovery-key revoke of
    the primary by the active secondary is attempted at the
    head write and must fail the slice 0002 matrix CHECK by
    name; the whole bundle rolls back and no registry row
    remains beside the seeded genesis lock head."""
    with contextlib.closing(
            Session(cid, on_error_stop=False)) as rejected:
        rejected.send("SET ROLE duetvault_owner;")
        rejected.send("SET search_path = '';")
        rejected.send("BEGIN;")
        # The first pending begin on a genesis head is
        # itself rejected by the slice 0002 matrix (the
        # defect slice 0032 repairs), so the enroll bundle
        # is planted past the dropped matrix and the exact
        # constraint restored before the revoke attempt.
        definition = rejected.send(
            "SELECT pg_get_constraintdef(oid) "
            "FROM pg_constraint WHERE conname = "
            "'ck_account_device_registries"
            "_last_operation_matrix';")[0]
        rejected.send(
            "ALTER TABLE app.account_device_registries "
            "DROP CONSTRAINT "
            "ck_account_device_registries"
            "_last_operation_matrix;")
        for statement in _0031_enroll_statements(
                _ACCOUNT_0031):
            rejected.send(statement)
        # The deferred validators accept the bundle, and
        # ALTER TABLE needs their queue empty.
        rejected.send(DRAIN_CONSTRAINTS)
        rejected.send(
            "ALTER TABLE app.account_device_registries "
            "ADD CONSTRAINT "
            "ck_account_device_registries"
            "_last_operation_matrix "
            + definition + " NOT VALID;")
        rejected.send(
            "ALTER TABLE app.account_device_registries "
            "VALIDATE CONSTRAINT "
            "ck_account_device_registries"
            "_last_operation_matrix;")
        rejected.send(_0031_matrix_reject_statement(
            _ACCOUNT_0031, _REVOKE_OPERATION_0031,
            _PRIMARY_0031, _SECONDARY_0031,
            "recovery_key", "true"))
        require(rejected.send("SELECT 'matrix-rejected';")
                == ["matrix-rejected"],
                "slice 0002 matrix accepted a recovery-key "
                "revoke of the primary")
        rejected.send("ROLLBACK;")
        require(rejected.send(
            "SELECT (SELECT count(*) FROM app.accounts), "
            "(SELECT count(*) FROM "
            "app.account_device_registries), "
            "(SELECT count(*) FROM app.account_devices);")
            == ["1|0|0"],
            "0031 old-matrix plant left state behind")
    print("row plant checks: recovery-key revoke of the "
          "primary rejected by the slice 0002 matrix CHECK, "
          "rolled back", flush=True)


def check_0031_row_plants(cid, s):
    """Regression row plants for the slice 0031 repair, run
    after the clean apply inside transactions that roll
    back, against the seeded genesis baseline of one
    account and no registry row. The recovery-key revoke of
    the primary by the active secondary and the password
    revoke of the secondary are accepted at their commit
    state with the validator forced immediate; the
    recovery-key revoke of the secondary is rejected by the
    widened matrix CHECK by name and, with the matrix
    dropped inside the plant transaction, by the replaced
    validator alone; a revoked actor is rejected by the
    head guard, and a self actor, a null actor and
    was_primary false beside the primary target are each
    rejected by the matrix CHECK by name."""
    for label, target, actor, reauth, was_primary, state in (
            ("recovery-key revoke of the primary by the "
             "active secondary",
             _PRIMARY_0031, _SECONDARY_0031,
             "recovery_key", "true", "revoked|active"),
            ("password revoke of the secondary",
             _SECONDARY_0031, _PRIMARY_0031,
             "vault_password", "false", "active|revoked")):
        s.send("BEGIN;")
        for statement in _0031_revoke_statements(
                _ACCOUNT_0031, target, actor, reauth,
                was_primary, with_axes=True):
            s.send(statement)
        s.send("SET CONSTRAINTS "
               "app.trg_account_device_registries_valid, "
               "app.trg_account_devices_valid, "
               "app.trg_account_pending_device_begin_refs_valid "
               "IMMEDIATE;")
        require(s.send(
            "SELECT (SELECT generation FROM "
            "app.account_device_registries "
            f"WHERE account_id = '{_ACCOUNT_0031}'), "
            "(SELECT status FROM app.account_devices "
            f"WHERE account_id = '{_ACCOUNT_0031}' "
            f"AND device_id = '{_PRIMARY_0031}'), "
            "(SELECT status FROM app.account_devices "
            f"WHERE account_id = '{_ACCOUNT_0031}' "
            f"AND device_id = '{_SECONDARY_0031}'), "
            "(SELECT count(*) FROM "
            "app.account_operation_ledger_entries "
            f"WHERE account_id = '{_ACCOUNT_0031}');")
            == ["4|" + state + "|3"],
            f"0031 {label} row plant state mismatch")
        s.send("ROLLBACK;")
        require(s.send(
            "SELECT (SELECT count(*) FROM app.accounts), "
            "(SELECT count(*) FROM "
            "app.account_device_registries), "
            "(SELECT count(*) FROM app.account_devices);")
            == ["2|1|2"],
            f"0031 {label} row plant did not roll back clean")
        print(f"row plant checks: {label} accepted at its "
              "commit state, rolled back", flush=True)
    for label, target, actor, reauth, was_primary in (
            ("recovery-key revoke of the secondary",
             _SECONDARY_0031, _PRIMARY_0031,
             "recovery_key", "false"),
            ("self revoke of the primary",
             _PRIMARY_0031, _PRIMARY_0031,
             "recovery_key", "true"),
            ("actorless revoke of the primary",
             _PRIMARY_0031, None,
             "recovery_key", "true"),
            ("recovery-key revoke of the primary with "
             "was_primary false",
             _PRIMARY_0031, _SECONDARY_0031,
             "recovery_key", "false")):
        with contextlib.closing(
                Session(cid, on_error_stop=False)) as rejected:
            rejected.send("SET ROLE duetvault_owner;")
            rejected.send("SET search_path = '';")
            rejected.send("BEGIN;")
            for statement in _0031_enroll_statements(
                    _ACCOUNT_0031, with_axes=True):
                rejected.send(statement)
            rejected.send(_0031_matrix_reject_statement(
                _ACCOUNT_0031, _REVOKE_OPERATION_0031,
                target, actor, reauth, was_primary,
                with_axes=True))
            require(rejected.send("SELECT 'matrix-rejected';")
                    == ["matrix-rejected"],
                    f"0031 widened matrix accepted a {label}")
            rejected.send("ROLLBACK;")
            require(rejected.send(
                "SELECT (SELECT count(*) FROM app.accounts), "
                "(SELECT count(*) FROM "
                "app.account_device_registries), "
                "(SELECT count(*) FROM app.account_devices);")
                == ["2|1|2"],
                f"0031 {label} plant left state behind")
        print(f"row plant checks: {label} rejected by the "
              "widened matrix CHECK, rolled back", flush=True)
    # Validator-only variant: the matrix dropped inside the
    # plant transaction, so only the replaced validator's
    # revoke reauth hunk can reject the recovery-key revoke
    # of the secondary at its commit state.
    with contextlib.closing(
            Session(cid, on_error_stop=False)) as rejected:
        rejected.send("SET ROLE duetvault_owner;")
        rejected.send("SET search_path = '';")
        rejected.send("BEGIN;")
        rejected.send(
            "ALTER TABLE app.account_device_registries "
            "DROP CONSTRAINT "
            "ck_account_device_registries"
            "_last_operation_matrix;")
        for statement in _0031_revoke_statements(
                _ACCOUNT_0031, _SECONDARY_0031,
                _PRIMARY_0031, "recovery_key", "false",
                with_axes=True):
            rejected.send(statement)
        require(rejected.send("SELECT 'planted';")
                == ["planted"],
                "0031 validator-only plant itself failed")
        rejected.send(
            "SET CONSTRAINTS "
            "app.trg_account_device_registries_valid, "
            "app.trg_account_devices_valid IMMEDIATE;")
        probe = rejected.send("SELECT 'applied';")
        rejected.send("ROLLBACK;")
        require(probe == [],
                "0031 validator accepted a recovery-key "
                "revoke of the secondary")
        require(rejected.send(
            "SELECT (SELECT count(*) FROM app.accounts), "
            "(SELECT count(*) FROM "
            "app.account_device_registries), "
            "(SELECT count(*) FROM app.account_devices);")
            == ["2|1|2"],
            "0031 validator-only plant left state behind")
    print("row plant checks: recovery-key revoke of the "
          "secondary rejected by the replaced validator "
          "alone, rolled back", flush=True)
    # Revoked actor: the secondary is revoked first, then
    # presents the recovery key against the primary; the
    # head guard's active-actor demand must reject it.
    with contextlib.closing(
            Session(cid, on_error_stop=False)) as rejected:
        rejected.send("SET ROLE duetvault_owner;")
        rejected.send("SET search_path = '';")
        rejected.send("BEGIN;")
        for statement in _0031_revoke_statements(
                _ACCOUNT_0031, _SECONDARY_0031,
                _PRIMARY_0031, "vault_password", "false",
                with_axes=True):
            rejected.send(statement)
        head = _0031_revoke_head_statement(
            _ACCOUNT_0031, _SECOND_REVOKE_OPERATION_0031,
            _PRIMARY_0031, _SECONDARY_0031,
            "recovery_key", "true", 5, with_axes=True)
        rejected.send(f"""DO $$
BEGIN
    BEGIN
{head}
        RAISE EXCEPTION 'revoked actor accepted';
    EXCEPTION WHEN SQLSTATE '55000' THEN
        NULL;
    END;
END;
$$;""")
        require(rejected.send("SELECT 'guard-rejected';")
                == ["guard-rejected"],
                "0031 head guard accepted a revoked actor")
        rejected.send("ROLLBACK;")
        require(rejected.send(
            "SELECT (SELECT count(*) FROM app.accounts), "
            "(SELECT count(*) FROM "
            "app.account_device_registries), "
            "(SELECT count(*) FROM app.account_devices);")
            == ["2|1|2"],
            "0031 revoked actor plant left state behind")
    print("row plant checks: recovery-key revoke by a "
          "revoked actor rejected by the head guard, "
          "rolled back", flush=True)



_ACCOUNT_0032_SEED = "12121212-1212-4121-8121-121212121213"
# Device ids are unique across accounts, and the seed stays
# committed while later plants reuse the 0031 pair, so the seed
# owns its own two devices.
_PRIMARY_0032_SEED = "23232323-2323-4232-8232-232323232325"
_SECONDARY_0032_SEED = "34343434-3434-4343-8343-343434343436"
_ACCOUNT_0032 = "23232323-2323-4232-8232-232323232324"
_PROMOTE_OPERATION_0032 = "34343434-3434-4343-8343-343434343435"
_SNAPSHOT_0032 = "45454545-4545-4454-8454-454545454546"
_BEGIN_OPERATION_0032 = "56565656-5656-4565-8565-565656565657"
_COMPLETE_OPERATION_0032 = "67676767-6767-4676-8676-676767676768"
_THIRD_0032 = "78787878-7878-4787-8787-787878787879"
_PENDING_0032 = "89898989-8989-4898-8898-898989898990"
_SECOND_ENROLL_OPERATION_0032 = (
    "90909090-9090-4909-8909-909090909091")


def _0032_begin_statements(account, generation, offset_secs):
    """Pending begin of the third device at the bundle
    instant plus the given offset, head write plus its
    begin reference, every recorded axis kept exact."""
    instant = _INSTANT_0031
    return [
        f"""UPDATE app.account_device_registries
    SET generation = {generation},
        last_event_at = {instant}
            + interval '{offset_secs} seconds',
        pending_id = '{_PENDING_0032}',
        pending_candidate_device_id = '{_THIRD_0032}',
        pending_fingerprint_digest = pg_catalog.decode(
            '06060606060606060606060606060606'
            '06060606060606060606060606060606', 'hex'),
        pending_platform_digest = pg_catalog.decode(
            '07070707070707070707070707070707'
            '07070707070707070707070707070707', 'hex'),
        pending_digest_version = 1,
        pending_status = 'pending',
        pending_created_at = {instant}
            + interval '{offset_secs} seconds',
        pending_expires_at = {instant}
            + interval '{offset_secs + 900} seconds',
        pending_terminal_at = NULL,
        pending_cancelled_by_device_id = NULL
    WHERE account_id = '{account}';""",
        f"""INSERT INTO app.account_pending_device_begin_refs (
        account_id, pending_id, begun_at,
        resulting_generation)
    VALUES ('{account}', '{_PENDING_0032}',
        {instant} + interval '{offset_secs} seconds',
        {generation});""",
    ]


def _0032_cancel_statement(account, generation, offset_secs):
    """Cancel of the pending third-device slot by the
    primary at the bundle instant plus the given offset,
    every recorded axis kept exact."""
    instant = _INSTANT_0031
    return f"""UPDATE app.account_device_registries
    SET generation = {generation},
        last_event_at = {instant}
            + interval '{offset_secs} seconds',
        pending_status = 'cancelled',
        pending_terminal_at = {instant}
            + interval '{offset_secs} seconds',
        pending_cancelled_by_device_id = '{_PRIMARY_0031}'
    WHERE account_id = '{account}';"""


def _0032_recovery_enroll_statements(account):
    """The full-axis enroll bundle with the recovery key
    in place of the trusted approval: no actor, no reauth,
    the four pending axes exact from the consumed slot."""
    statements = _0031_enroll_statements(
        account, with_axes=True)
    head = statements[-4]
    head = head.replace(
        f"last_operation_actor_device_id = '{_PRIMARY_0031}'",
        "last_operation_actor_device_id = NULL")
    head = head.replace(
        "= 'trusted_device_approval',", "= 'recovery_key',")
    head = head.replace(
        "last_operation_reauth_method = 'vault_password',",
        "last_operation_reauth_method = NULL,")
    statements[-4] = head
    return statements


def _0032_secondary_actor_enroll_statements():
    """On the committed grandfather enroll head, a begin and
    a grandfather enroll of the third device approved by the
    secondary: the old matrix, guard and validator all admit
    a secondary approver, the domain never does. The seeded
    head is the base because the old matrix rejects the
    first begin of any new account, and the bundle stands at
    the seeded head's own instant because that matrix ties
    the last event to the last operation."""
    account = _ACCOUNT_0032_SEED
    instant = ("(SELECT last_event_at "
               "FROM app.account_device_registries "
               f"WHERE account_id = '{account}')")
    statements = _0032_begin_statements(account, 4, 0)
    statements += [
        f"""UPDATE app.account_device_registries
    SET generation = 5, last_event_at = {instant},
        last_operation_id
            = '{_SECOND_ENROLL_OPERATION_0032}',
        last_operation_kind = 'enroll',
        last_operation_recorded_at = {instant},
        last_operation_resulting_primary_device_id
            = '{_PRIMARY_0032_SEED}',
        last_operation_target_device_id = '{_THIRD_0032}',
        last_operation_from_device_id = NULL,
        last_operation_actor_device_id
            = '{_SECONDARY_0032_SEED}',
        last_operation_enrollment_method
            = 'trusted_device_approval',
        last_operation_reauth_method = NULL,
        last_operation_transfer_path = NULL,
        last_operation_was_primary = NULL,
        last_operation_vault_snapshot_id = NULL,
        pending_status = 'consumed',
        pending_terminal_at = {instant}
    WHERE account_id = '{account}';""",
        f"""INSERT INTO app.account_devices (
        account_id, device_id, status, enrolled_at,
        revoked_at)
    VALUES ('{account}', '{_THIRD_0032}', 'active',
        {instant}, NULL);""",
        _0031_ledger_entry(
            account, _SECOND_ENROLL_OPERATION_0032, 3,
            "enroll", "enrolled", 5),
        # The begin records no ledger entry, so the ledger is
        # one generation behind the device head.
        _0031_ledger_head_update(account, 4, 3),
    ]
    return [statement.replace(_INSTANT_0031, instant)
            for statement in statements]


def _0032_promote_head_statement(account, reauth,
                                 restore_offset_secs=0,
                                 writing="false",
                                 generation=5):
    """Backup-restore promote head write at generation 5
    over the full-axis enroll plus recovery-revoke bundle:
    primary pointer moves to the secondary, every promote
    axis full, restore completed at the bundle instant
    plus the given offset."""
    instant = _INSTANT_0031
    return f"""UPDATE app.account_device_registries
    SET generation = {generation},
        last_event_at = {instant},
        primary_device_id = '{_SECONDARY_0031}',
        last_operation_id = '{_PROMOTE_OPERATION_0032}',
        last_operation_kind = 'promote',
        last_operation_recorded_at = {instant},
        last_operation_resulting_primary_device_id
            = '{_SECONDARY_0031}',
        last_operation_target_device_id
            = '{_SECONDARY_0031}',
        last_operation_from_device_id = '{_PRIMARY_0031}',
        last_operation_actor_device_id = NULL,
        last_operation_enrollment_method = NULL,
        last_operation_reauth_method = '{reauth}',
        last_operation_transfer_path = 'backup_restore',
        last_operation_was_primary = NULL,
        last_operation_vault_snapshot_id
            = '{_SNAPSHOT_0032}',
        last_operation_pending_id = NULL,
        last_operation_pending_fingerprint_digest = NULL,
        last_operation_pending_platform_digest = NULL,
        last_operation_pending_digest_version = NULL,
        last_operation_snapshot_sequence = 5,
        last_operation_begin_operation_id
            = '{_BEGIN_OPERATION_0032}',
        last_operation_complete_operation_id
            = '{_COMPLETE_OPERATION_0032}',
        last_operation_manifest_digest = pg_catalog.decode(
            '04040404040404040404040404040404'
            '04040404040404040404040404040404', 'hex'),
        last_operation_restore_completed_at = {instant}
            + interval '{restore_offset_secs} seconds',
        last_operation_latest_complete_sequence = 5,
        last_operation_writing_present = {writing},
        last_operation_newer_complete_all_unusable = false
    WHERE account_id = '{account}';"""


def _0032_promote_statements(account, reauth="vault_password",
                              restore_offset_secs=0,
                              writing="false"):
    """Full-axis enroll, recovery-key revoke of the primary,
    then the full-axis backup-restore promote bundle at
    head generation 5 with its ledger entry and head step,
    in protocol order."""
    statements = _0031_revoke_statements(
        account, _PRIMARY_0031, _SECONDARY_0031,
        "recovery_key", "true", with_axes=True)
    statements += [
        _0032_promote_head_statement(
            account, reauth, restore_offset_secs, writing),
        _0031_ledger_entry(
            account, _PROMOTE_OPERATION_0032, 4,
            "promote", "promoted", 5),
        _0031_ledger_head_update(account, 5, 4),
    ]
    return statements


def _0032_matrix_reject_do(head, label):
    """One head write inside a DO block that passes only
    when the matrix CHECK itself rejects it by name."""
    return f"""DO $$
DECLARE
    constraint_name text;
BEGIN
    BEGIN
{head}
        RAISE EXCEPTION '{label} accepted';
    EXCEPTION WHEN check_violation THEN
        GET STACKED DIAGNOSTICS
            constraint_name = CONSTRAINT_NAME;
        IF constraint_name <>
            'ck_account_device_registries_last_operation_matrix'
        THEN
            RAISE;
        END IF;
    END;
END;
$$;"""


# One planted drift per case on the objects slice 0032 pins,
# applied as the owner inside a transaction that also carries
# the 0032 state row, exactly as the 0031 plants above, with
# the seeded grandfather enroll head standing throughout.
# guard_fail, the two guard functions and the replaced
# validator are pinned by full pg_proc profile and body
# digest with no same-name overload, their exact proacl and
# return types, the three tables by exact relacl, type ACL,
# columns (head 27 columns, 12 check constraints) and
# definition hashes, all seven user triggers by exact
# profile with constraint identity, the old matrix
# constraint validated with its slice 0031 definition hash
# and no _0032 constraint standing, the exact schema app
# inventories, no extra migration or public object, no
# sequence, no committed null-kind head past genesis, no
# backup-restore promote recording a vault-password
# reauth, no trusted enrollment actor apart from the
# resulting primary and the exact slice 0019
# default-privilege rows, so every plant must reject
# before the ALTER sequence runs.
PLANTS_0032 = [
    (label.replace("0031", "0032"),
     plant.replace("_0031", "_0032"))
    for label, plant in PLANTS_0031
    if label not in ("recovery revoke head row planted",)
] + [
    # Committed-state shape: two impossible head rows
    # planted past the dropped old matrix (the definition
    # hash and the committed-state bans both stand against
    # them; the old matrix itself would have rejected each
    # head write, which the old-matrix plant before this
    # slice proves for the first begin), and one trusted
    # enrollment approved by a secondary device recorded
    # through the old matrix and guard with nothing dropped
    # or disabled, against which the preflight actor ban
    # stands before the widened matrix validates.
    ("null kind head past genesis planted",
     "ALTER TABLE app.account_device_registries "
     "DROP CONSTRAINT "
     "ck_account_device_registries_last_operation_matrix;\n"
     "ALTER TABLE app.account_device_registries "
     "DISABLE TRIGGER trg_account_device_registries_guard;\n"
     + "\n".join(_0031_genesis_statements(_ACCOUNT_0032))
     # A complete pending slot, so only the null kind past
     # genesis is wrong with this head.
     + "\n" + "\n".join(
         _0032_begin_statements(_ACCOUNT_0032, 2, 0))),
    ("backup vault reauth head row planted",
     "ALTER TABLE app.account_device_registries "
     "DROP CONSTRAINT "
     "ck_account_device_registries_last_operation_matrix;\n"
     + "\n".join(_0031_revoke_statements(
         _ACCOUNT_0032, _PRIMARY_0031, _SECONDARY_0031,
         "recovery_key", "true"))
     + f"\nUPDATE app.account_device_registries\n"
     f"    SET generation = 5,\n"
     f"        primary_device_id = '{_SECONDARY_0031}',\n"
     f"        last_operation_id"
     f" = '{_PROMOTE_OPERATION_0032}',\n"
     f"        last_operation_kind = 'promote',\n"
     f"        last_operation_resulting_primary_device_id"
     f" = '{_SECONDARY_0031}',\n"
     f"        last_operation_target_device_id"
     f" = '{_SECONDARY_0031}',\n"
     f"        last_operation_from_device_id"
     f" = '{_PRIMARY_0031}',\n"
     f"        last_operation_actor_device_id = NULL,\n"
     f"        last_operation_reauth_method"
     f" = 'vault_password',\n"
     f"        last_operation_transfer_path"
     f" = 'backup_restore',\n"
     f"        last_operation_was_primary = NULL,\n"
     f"        last_operation_vault_snapshot_id"
     f" = '{_SNAPSHOT_0032}'\n"
     f"    WHERE account_id = '{_ACCOUNT_0032}';"),
    ("trusted secondary actor head row planted",
     "\n".join(_0032_secondary_actor_enroll_statements())
     # Not only the CHECK and the guard: the deferred
     # validators accept the secondary approver too.
     + "\n" + DRAIN_CONSTRAINTS),
]


def seed_0032_grandfather_head(cid):
    """Commit one grandfather enroll bundle (genesis, begin,
    trusted enroll with every axis absent under the slice
    0031 matrix) before slice 0032 applies, so the clean
    apply proves the widened matrix validates the committed
    pre-axes shape instead of only empty tables. The rows
    stand for the rest of the fixture; every later row-plant
    count carries them as the baseline of two accounts, one
    registry head, two device entries, two operation ledger
    heads and three ledger entries beside the seeded lock
    head."""
    with contextlib.closing(Session(cid)) as s:
        s.send("SET ROLE duetvault_owner;")
        s.send("SET search_path = '';")
        s.send("BEGIN;")
        # The first pending begin on a genesis head is
        # itself rejected by the slice 0031 matrix (the
        # defect slice 0032 repairs), so the grandfather
        # bundle is planted past the dropped matrix and the
        # exact constraint restored and validated over it
        # before the seed commits: the committed head is
        # exactly the pre-axes shape production rows carry.
        definition = s.send(
            "SELECT pg_get_constraintdef(oid) "
            "FROM pg_constraint WHERE conname = "
            "'ck_account_device_registries"
            "_last_operation_matrix';")[0]
        s.send(
            "ALTER TABLE app.account_device_registries "
            "DROP CONSTRAINT "
            "ck_account_device_registries"
            "_last_operation_matrix;")
        for statement in _0031_enroll_statements(
                _ACCOUNT_0032_SEED):
            s.send(statement
                   .replace(_PRIMARY_0031, _PRIMARY_0032_SEED)
                   .replace(_SECONDARY_0031,
                            _SECONDARY_0032_SEED))
        # The deferred validators accept the bundle, and
        # ALTER TABLE needs their queue empty.
        s.send(DRAIN_CONSTRAINTS)
        s.send(
            "ALTER TABLE app.account_device_registries "
            "ADD CONSTRAINT "
            "ck_account_device_registries"
            "_last_operation_matrix "
            + definition + " NOT VALID;")
        s.send(
            "ALTER TABLE app.account_device_registries "
            "VALIDATE CONSTRAINT "
            "ck_account_device_registries"
            "_last_operation_matrix;")
        s.send("COMMIT;")
        require(s.send(
            "SELECT (SELECT count(*) FROM app.accounts), "
            "(SELECT count(*) FROM "
            "app.account_device_registries), "
            "(SELECT count(*) FROM app.account_devices), "
            "(SELECT count(*) FROM "
            "app.account_operation_ledger_entries);")
            == ["2|1|2|3"],
            "0032 grandfather seed did not commit exact")
    print("seed checks: grandfather enroll head committed "
          "under the slice 0031 matrix, standing for the "
          "0032 preflight", flush=True)


def check_0032_old_matrix_plant(cid):
    """The defect itself, before slice 0032 applies: the
    genesis bundle stands, then the first pending begin on
    the genesis head (generation 2, no recorded operation,
    a pending slot) is attempted at the head write and must
    fail the slice 0031 matrix CHECK by name; the whole
    bundle rolls back and only the seeded heads remain."""
    instant = _INSTANT_0031
    begin_head = f"""UPDATE app.account_device_registries
    SET generation = 2, last_event_at = {instant},
        pending_id = '{_PENDING_0031}',
        pending_candidate_device_id = '{_SECONDARY_0031}',
        pending_fingerprint_digest = pg_catalog.decode(
            '02020202020202020202020202020202'
            '02020202020202020202020202020202', 'hex'),
        pending_platform_digest = pg_catalog.decode(
            '03030303030303030303030303030303'
            '03030303030303030303030303030303', 'hex'),
        pending_digest_version = 1,
        pending_status = 'pending',
        pending_created_at = {instant},
        pending_expires_at = {instant}
            + interval '900 seconds',
        pending_terminal_at = NULL,
        pending_cancelled_by_device_id = NULL
    WHERE account_id = '{_ACCOUNT_0032}';"""
    with contextlib.closing(
            Session(cid, on_error_stop=False)) as rejected:
        rejected.send("SET ROLE duetvault_owner;")
        rejected.send("SET search_path = '';")
        rejected.send("BEGIN;")
        for statement in _0031_genesis_statements(
                _ACCOUNT_0032):
            rejected.send(statement)
        rejected.send(_0032_matrix_reject_do(
            begin_head, "first begin"))
        require(rejected.send("SELECT 'matrix-rejected';")
                == ["matrix-rejected"],
                "slice 0031 matrix accepted the first begin "
                "on a genesis head")
        rejected.send("ROLLBACK;")
        require(rejected.send(
            "SELECT (SELECT count(*) FROM app.accounts), "
            "(SELECT count(*) FROM "
            "app.account_device_registries), "
            "(SELECT count(*) FROM app.account_devices);")
            == ["2|1|2"],
            "0032 old-matrix plant left state behind")
    print("row plant checks: first pending begin on a "
          "genesis head rejected by the slice 0031 matrix "
          "CHECK, rolled back", flush=True)


def check_0032_catalog(s):
    """Final catalog: the slice 0032 head plus one validated 0065
    nullable source axis (40 columns), with the original twelve
    axis columns nullable and default-free in attnum
    order, 14 validated check constraints under their
    canonical names, nothing left _0032, and both replaced
    functions owner-only."""
    cols = s.send("""SELECT a.attname || ':' || ty.typname
        FROM pg_attribute AS a
        JOIN pg_class AS c ON c.oid = a.attrelid
        JOIN pg_type AS ty ON ty.oid = a.atttypid
        WHERE c.relnamespace = 'app'::regnamespace
          AND c.relname = 'account_device_registries'
          AND a.attnum > 0 AND NOT a.attisdropped
          AND NOT a.attnotnull AND NOT a.atthasdef
          AND a.attidentity = '' AND a.attgenerated = ''
          AND a.attname LIKE 'last\\_operation\\_%'
          AND a.attname NOT IN (
            'last_operation_id', 'last_operation_kind',
            'last_operation_recorded_at',
            'last_operation_resulting_primary_device_id',
            'last_operation_target_device_id',
            'last_operation_from_device_id',
            'last_operation_actor_device_id',
            'last_operation_enrollment_method',
            'last_operation_reauth_method',
            'last_operation_transfer_path',
            'last_operation_was_primary',
            'last_operation_vault_snapshot_id')
        ORDER BY a.attnum;""")
    require(cols == [
        "last_operation_pending_id:uuid",
        "last_operation_pending_fingerprint_digest:bytea",
        "last_operation_pending_platform_digest:bytea",
        "last_operation_pending_digest_version:int8",
        "last_operation_snapshot_sequence:int8",
        "last_operation_begin_operation_id:uuid",
        "last_operation_complete_operation_id:uuid",
        "last_operation_manifest_digest:bytea",
        "last_operation_restore_completed_at:timestamptz",
        "last_operation_latest_complete_sequence:int8",
        "last_operation_writing_present:bool",
        "last_operation_newer_complete_all_unusable:bool",
    ], "0032 axis columns mismatch: " + repr(cols))
    require(s.send("""SELECT relnatts, relchecks
        FROM pg_class
        WHERE relnamespace = 'app'::regnamespace
          AND relname = 'account_device_registries';""")
            == ["40|14"],
            "0032/0065 final head shape is not exactly 40 columns, "
            "14 check constraints")
    cons = s.send("""SELECT conname FROM pg_constraint AS con
        JOIN pg_class AS c ON c.oid = con.conrelid
        WHERE c.relnamespace = 'app'::regnamespace
          AND c.relname = 'account_device_registries'
          AND con.contype = 'c' AND con.convalidated
        ORDER BY conname COLLATE "C";""")
    require(len(cons) == 14 and all(
        name in cons for name in (
            "ck_account_device_registries"
            "_last_operation_matrix",
            "ck_account_device_registries"
            "_last_operation_ids",
            "ck_account_device_registries"
            "_last_operation_whole_seconds")),
        "0032 validated check constraints mismatch: "
        + repr(cons))
    require(s.send("""SELECT count(*) FROM pg_constraint AS con
        JOIN pg_class AS c ON c.oid = con.conrelid
        WHERE c.relnamespace = 'app'::regnamespace
          AND conname LIKE '%\\_0032';""") == ["0"],
        "0032 constraint name left behind")
    funcs = s.send("""SELECT proname,
            proowner = 'duetvault_owner'::regrole,
            has_function_privilege('public', oid, 'EXECUTE'),
            has_function_privilege(
                'duetvault_worker', oid, 'EXECUTE')
        FROM pg_proc WHERE pronamespace = 'app'::regnamespace
          AND pronargs = 0 AND proname IN (
            'guard_account_device_registries',
            'validate_account_device_registry')
        ORDER BY proname COLLATE "C";""")
    require(funcs == [f"{name}|t|f|f" for name in (
        "guard_account_device_registries",
        "validate_account_device_registry",
    )], "0032 function ACL mismatch: " + repr(funcs))
    # The seeded grandfather head survived the apply with
    # every axis null.
    require(s.send(
        "SELECT count(*) FROM app.account_device_registries "
        f"WHERE account_id = '{_ACCOUNT_0032_SEED}' "
        "AND last_operation_kind = 'enroll' "
        "AND last_operation_pending_id IS NULL "
        "AND last_operation_snapshot_sequence IS NULL "
        "AND last_operation_restore_completed_at IS NULL;")
        == ["1"],
        "0032 grandfather seed axes are not null")


def check_0032_row_plants(cid, s):
    """Regression row plants for the slice 0032 repair, run
    after the clean apply inside transactions that roll
    back, against the seeded grandfather baseline. The first
    begin on a genesis head, the full-axis trusted and
    recovery enrollments, the full-axis backup-restore
    promote, a begin transition on the grandfather head, a
    begin after a full-axis enrollment in a later second
    and a cancel after that enrollment in a later second
    still are accepted at their commit state with the
    validator forced immediate; a partial axis set, a
    backup-restore promote with biometric reauth, a
    writing snapshot present and a stale restore
    completion are each rejected by the widened matrix
    CHECK by name, the partial and stale plants with the
    head guard disabled inside the plant so the matrix
    rejection is isolated from the guard rejection that
    fires first, and a trusted enroll actor off the
    primary pointer is rejected by the head guard."""
    instant = _INSTANT_0031
    accepted = [
        ("first pending begin on a genesis head",
         _0031_genesis_statements(_ACCOUNT_0032) + [
             f"""UPDATE app.account_device_registries
    SET generation = 2, last_event_at = {instant},
        pending_id = '{_PENDING_0031}',
        pending_candidate_device_id = '{_SECONDARY_0031}',
        pending_fingerprint_digest = pg_catalog.decode(
            '02020202020202020202020202020202'
            '02020202020202020202020202020202', 'hex'),
        pending_platform_digest = pg_catalog.decode(
            '03030303030303030303030303030303'
            '03030303030303030303030303030303', 'hex'),
        pending_digest_version = 1,
        pending_status = 'pending',
        pending_created_at = {instant},
        pending_expires_at = {instant}
            + interval '900 seconds'
    WHERE account_id = '{_ACCOUNT_0032}';""",
             f"""INSERT INTO app.account_pending_device_begin_refs (
        account_id, pending_id, begun_at,
        resulting_generation)
    VALUES ('{_ACCOUNT_0032}', '{_PENDING_0031}',
        {instant}, 2);""",
         ], "2", _ACCOUNT_0032),
        ("full-axis trusted enroll",
         _0031_enroll_statements(_ACCOUNT_0032,
                                 with_axes=True), "3",
         _ACCOUNT_0032),
        ("full-axis recovery enroll",
         _0032_recovery_enroll_statements(_ACCOUNT_0032),
         "3", _ACCOUNT_0032),
        ("full-axis backup-restore promote",
         _0032_promote_statements(_ACCOUNT_0032), "5",
         _ACCOUNT_0032),
        ("begin after full-axis enroll in a later second",
         _0031_enroll_statements(_ACCOUNT_0032,
                                 with_axes=True)
         + _0032_begin_statements(_ACCOUNT_0032, 4, 10),
         "4", _ACCOUNT_0032),
        ("cancel after full-axis enroll in a later second",
         _0031_enroll_statements(_ACCOUNT_0032,
                                 with_axes=True)
         + _0032_begin_statements(_ACCOUNT_0032, 4, 10)
         + [_0032_cancel_statement(_ACCOUNT_0032, 5, 20)],
         "5", _ACCOUNT_0032),
        ("begin transition on the grandfather head",
         _0032_begin_statements(_ACCOUNT_0032_SEED, 4, 10),
         "4", _ACCOUNT_0032_SEED),
    ]
    for label, statements, generation, account in accepted:
        s.send("BEGIN;")
        for statement in statements:
            s.send(statement)
        s.send("SET CONSTRAINTS "
               "app.trg_account_device_registries_valid, "
               "app.trg_account_devices_valid, "
               "app.trg_account_pending_device_begin_refs_valid "
               "IMMEDIATE;")
        require(s.send(
            "SELECT generation FROM "
            "app.account_device_registries "
            f"WHERE account_id = '{account}';")
            == [generation],
            f"0032 {label} row plant state mismatch")
        s.send("ROLLBACK;")
        require(s.send(
            "SELECT (SELECT count(*) FROM app.accounts), "
            "(SELECT count(*) FROM "
            "app.account_device_registries), "
            "(SELECT count(*) FROM app.account_devices);")
            == ["2|1|2"],
            f"0032 {label} row plant did not roll back clean")
        print(f"row plant checks: {label} accepted at its "
              "commit state, rolled back", flush=True)
    # Matrix rejections by name at the head write. The
    # partial axis set and the stale restore completion
    # also fail the head guard (recorded axes exact from
    # the consumed slot, restore no earlier than the
    # source revocation) and the BEFORE trigger fires
    # before the CHECK, so those two plants disable the
    # guard trigger inside the plant transaction to
    # isolate the matrix-by-name proof; the rollback
    # restores it.
    enroll = _0031_enroll_statements(_ACCOUNT_0032,
                                     with_axes=True)
    partial_head = enroll[-4].replace(
        "last_operation_pending_digest_version = 1",
        "last_operation_pending_digest_version = NULL")
    matrix_cases = [
        ("partial enroll axis set", enroll[:-4],
         partial_head, True),
        ("backup-restore promote with biometric reauth",
         _0031_revoke_statements(
             _ACCOUNT_0032, _PRIMARY_0031, _SECONDARY_0031,
             "recovery_key", "true", with_axes=True),
         _0032_promote_head_statement(
             _ACCOUNT_0032, "biometric_current_set"), False),
        ("backup-restore promote with a writing snapshot",
         _0031_revoke_statements(
             _ACCOUNT_0032, _PRIMARY_0031, _SECONDARY_0031,
             "recovery_key", "true", with_axes=True),
         _0032_promote_head_statement(
             _ACCOUNT_0032, "vault_password",
             writing="true"), False),
        ("backup-restore promote with a stale restore",
         _0031_revoke_statements(
             _ACCOUNT_0032, _PRIMARY_0031, _SECONDARY_0031,
             "recovery_key", "true", with_axes=True),
         _0032_promote_head_statement(
             _ACCOUNT_0032, "vault_password",
             restore_offset_secs=-2592000), True),
    ]
    for label, statements, head, isolate_guard in \
            matrix_cases:
        with contextlib.closing(
                Session(cid, on_error_stop=False)) as rejected:
            rejected.send("SET ROLE duetvault_owner;")
            rejected.send("SET search_path = '';")
            rejected.send("BEGIN;")
            for statement in statements:
                rejected.send(statement)
            if isolate_guard:
                rejected.send(DRAIN_CONSTRAINTS)
                rejected.send(
                    "ALTER TABLE "
                    "app.account_device_registries "
                    "DISABLE TRIGGER "
                    "trg_account_device_registries_guard;")
            rejected.send(_0032_matrix_reject_do(head, label))
            require(rejected.send("SELECT 'matrix-rejected';")
                    == ["matrix-rejected"],
                    f"0032 widened matrix accepted a {label}")
            rejected.send("ROLLBACK;")
            require(rejected.send(
                "SELECT (SELECT count(*) FROM app.accounts), "
                "(SELECT count(*) FROM "
                "app.account_device_registries), "
                "(SELECT count(*) FROM app.account_devices);")
                == ["2|1|2"],
                f"0032 {label} plant left state behind")
        print(f"row plant checks: {label} rejected by the "
              "widened matrix CHECK, rolled back", flush=True)
    # Trusted actor off the primary pointer: the matrix
    # pins the actor to the resulting primary and the head
    # guard demands the prior primary exact, the guard
    # firing first at the head write.
    with contextlib.closing(
            Session(cid, on_error_stop=False)) as rejected:
        rejected.send("SET ROLE duetvault_owner;")
        rejected.send("SET search_path = '';")
        rejected.send("BEGIN;")
        for statement in enroll[:-4]:
            rejected.send(statement)
        head = enroll[-4].replace(
            f"last_operation_actor_device_id = '{_PRIMARY_0031}'",
            f"last_operation_actor_device_id = '{_THIRD_0032}'")
        rejected.send(f"""DO $$
BEGIN
    BEGIN
{head}
        RAISE EXCEPTION 'wrong actor accepted';
    EXCEPTION WHEN SQLSTATE '55000' THEN
        NULL;
    END;
END;
$$;""")
        require(rejected.send("SELECT 'guard-rejected';")
                == ["guard-rejected"],
                "0032 head guard accepted a trusted actor off "
                "the primary pointer")
        rejected.send("ROLLBACK;")
        require(rejected.send(
            "SELECT (SELECT count(*) FROM app.accounts), "
            "(SELECT count(*) FROM "
            "app.account_device_registries), "
            "(SELECT count(*) FROM app.account_devices);")
            == ["2|1|2"],
            "0032 wrong actor plant left state behind")
    print("row plant checks: trusted enroll actor off the "
          "primary pointer rejected by the head guard, "
          "rolled back", flush=True)


def check_0034_null_reauth(cid):
    """0032 head CHECK admits NULL but the real registry validator rejects it."""
    for null in (False, True):
        statements = _0031_enroll_statements(_ACCOUNT_0032, with_axes=True)
        if null:
            original = statements[-4]
            statements[-4] = original.replace(
                "last_operation_reauth_method = 'vault_password',",
                "last_operation_reauth_method = NULL,")
            require(statements[-4] != original, "0034 null reauth plant did not mutate")
        with contextlib.closing(Session(cid, on_error_stop=False, user="postgres")) as s:
            lock_privilege_checks.checked(s, "\\set VERBOSITY verbose")
            lock_privilege_checks.checked(s,
                "BEGIN; SET LOCAL ROLE duetvault_app; SET LOCAL search_path = '';")
            for stmt in statements:
                lock_privilege_checks.checked(s, stmt)
            # Every row including the altered head was accepted; the
            # validator, not an immediate CHECK or guard, must refuse.
            s.send("SET CONSTRAINTS app.trg_account_device_registries_valid, "
                   "app.trg_account_devices_valid, "
                   "app.trg_account_pending_device_begin_refs_valid IMMEDIATE;")
            if null:
                require(any("55000" in err for err in s.errors),
                        "0034 actual null reauth bundle passed registry validators")
            else:
                require(not s.errors, "0034 valid trusted enroll control rejected")
            lock_privilege_checks.checked(s, "ROLLBACK;")
    print("0034 null reauth: head accepts; registry validator rejects, control passes",
          flush=True)


def check_fixture_shape():
    # Fail closed before Docker starts if the fixture lags the
    # migration chain again (it sat at 22 while 0023-0025
    # landed) or if a plant inventory silently shrinks or
    # duplicates a label: the docs state 29 plants for 0025,
    # 27 for 0026, 19 preflight plants for 0027 plus its two
    # accepted and two rejected canceller row plants, 33
    # ACL and inventory plants for 0028, 34 preflight
    # plants for 0029 plus its genesis, valid bundle and
    # record-without-meter regression row plants, and 38
    # preflight plants for 0030 plus its seeded genesis
    # head, old-body transition error plant and genesis,
    # lock bundle, initiate bundle, withheld-operation,
    # withheld-history, per-snapshot-history and
    # history-delete row plants, and 38 preflight plants
    # for 0031 plus its old-matrix recovery-revoke
    # rejection plant and recovery-revoke-primary,
    # password-revoke-secondary, recovery-revoke-secondary
    # (matrix and validator-only), revoked-actor, self,
    # null-actor and was_primary-false row plants, and 40
    # preflight plants for 0032 plus its seeded grandfather
    # enroll head, old-matrix first-begin rejection plant
    # and first-begin, full-axis trusted and recovery
    # enroll, full-axis backup-restore promote, grandfather
    # begin transition, begin and cancel after a full-axis
    # enroll in later seconds, partial-axis, biometric
    # backup, writing-snapshot, stale-restore and
    # wrong-actor row plants, and a dropped plant would
    # otherwise only change the printed count at the end of a
    # green run.
    files = runner.discover_migrations(DB / "migrations")
    require(files[-1].version == LAST_MIGRATION == 74,
            "fixture LAST_MIGRATION lags the migration chain")
    labels = [label for label, _plant in PLANTS_0025]
    require(len(labels) == 29 and len(set(labels)) == 29,
            "0025 plant inventory shrank or duplicated a label")
    labels = [label for label, _plant in PLANTS_0026]
    require(len(labels) == 27 and len(set(labels)) == 27,
            "0026 plant inventory shrank or duplicated a label")
    labels = [label for label, _plant in PLANTS_0027]
    require(len(labels) == 19 and len(set(labels)) == 19,
            "0027 plant inventory shrank or duplicated a label")
    labels = [label for label, _plant in PLANTS_0028]
    require(len(labels) == 33 and len(set(labels)) == 33,
            "0028 plant inventory shrank or duplicated "
            "a label")
    # Fail closed on the admin route: exactly the one pinned
    # (version, label) -> SQL entry, and the plant list entry
    # carrying that label must hold the pinned SQL string.
    require(ADMIN_PLANTS == {
        (28, "publication for tables in schema app"):
            "CREATE PUBLICATION planted_pub "
            "FOR TABLES IN SCHEMA app;"},
            "admin plant pin drifted")
    require([plant for label, plant in PLANTS_0028
             if label == "publication for tables in schema app"]
            == [ADMIN_PLANTS[
                (28, "publication for tables in schema app")]],
            "admin plant SQL does not match its pin")
    labels = [label for label, _plant in PLANTS_0029]
    require(len(labels) == 34 and len(set(labels)) == 34,
            "0029 plant inventory shrank or duplicated "
            "a label")
    labels = [label for label, _plant in PLANTS_0030]
    require(len(labels) == 38 and len(set(labels)) == 38,
            "0030 plant inventory shrank or duplicated "
            "a label")
    labels = [label for label, _plant in PLANTS_0031]
    require(len(labels) == 38 and len(set(labels)) == 38,
            "0031 plant inventory shrank or duplicated "
            "a label")
    labels = [label for label, _plant in PLANTS_0032]
    require(len(labels) == 40 and len(set(labels)) == 40,
            "0032 plant inventory shrank or duplicated "
            "a label")
    labels = [label for label, _plant in login_checks.PLANTS_0033]
    require(len(labels) == 7 and len(set(labels)) == 7,
            "0033 plant inventory shrank or duplicated a label")
    labels = [label for label, _plant in lock_privilege_checks.PLANTS_0034]
    require(len(labels) == 5 and len(set(labels)) == 5,
            "0034 plant inventory shrank or duplicated a label")
    labels = [label for label, _insert
              in ROW_PLANTS_0027_ACCEPTED
              + ROW_PLANTS_0027_REJECTED]
    require(len(ROW_PLANTS_0027_ACCEPTED) == 2
            and len(ROW_PLANTS_0027_REJECTED) == 2
            and len(set(labels)) == 4,
            "0027 row plant inventory shrank or duplicated "
            "a label")


def preflight_message(name, data):
    # Every slice from 0019 on raises one generic message from
    # all its preflight asserts. Read it from the migration
    # itself so a reworded slice cannot leave a stale copy here,
    # and fail closed if a slice carries none or several.
    messages = set(re.findall(r"'(duetvault [^'\n]* preflight failed)'",
                              data.decode("utf-8")))
    require(len(messages) == 1,
            f"{name}: expected one preflight message, found {sorted(messages)}")
    return messages.pop()


def send_planted_migration(s, b64):
    # Returns (errors raised by the migration, probe rows). The
    # errors are taken before the probe, whose own
    # aborted-transaction error replaces them. psql's
    # LAST_ERROR_MESSAGE is not usable: \gexec blanks it.
    s.send(f"SELECT convert_from(decode('{b64}', 'base64'),'UTF8')\n\\gexec")
    errors = s.errors
    return errors, s.send("SELECT 'applied';")


def require_preflight_rejection(version, label, expected, errors, probe):
    require(probe == [],
            f"{version:04d} preflight accepted plant: {label}")
    require(errors == [expected],
            f"{version:04d} plant rejected by something other than its "
            f"preflight: {label}: expected {expected!r}, got {errors!r}")


def check_admin_publication_plant(cid, s, version, label,
                                  plant, insert, b64, expected):
    # The ADMIN_PLANTS entry, planted committed by the
    # disposable container admin because FOR TABLES IN
    # SCHEMA requires a superuser. It cannot roll back with
    # the migrator transaction, so cleanup is an explicit
    # admin DROP in finally, entered only after the CREATE
    # has succeeded; the migration still runs in the
    # migrator/owner session s, exactly as for every other
    # plant, and the rejection and ledger checks run only
    # after cleanup has verified the publication and its
    # namespace row are gone.
    require(ADMIN_PLANTS.get((version, label)) == plant,
            f"admin plant SQL does not match its pin: {label}")
    require(s.send("""SELECT count(*) FROM pg_publication
            WHERE pubname = 'planted_pub';""") == ["0"],
            "planted_pub already exists before admin plant")
    subprocess.run(
        [*psql(cid, "postgres", on_error_stop=True),
         "-c", plant], check=True)
    errors = probe = None
    try:
        require(s.send("""SELECT
                (SELECT count(*) FROM pg_publication
                    WHERE pubname = 'planted_pub'),
                (SELECT count(*) FROM pg_publication
                    WHERE pubname = 'planted_pub'
                      AND pubowner = 'postgres'::regrole
                      AND NOT puballtables),
                (SELECT count(*)
                    FROM pg_publication_namespace AS pn
                    JOIN pg_publication AS p
                      ON p.oid = pn.pnpubid
                    WHERE p.pubname = 'planted_pub'
                      AND pn.pnnspid
                          = 'app'::regnamespace),
                (SELECT count(*)
                    FROM pg_publication_namespace AS pn
                    JOIN pg_publication AS p
                      ON p.oid = pn.pnpubid
                    WHERE p.pubname = 'planted_pub');""")
                == ["1|1|1|1"],
                "admin plant publication shape mismatch")
        s.send("BEGIN;")
        s.bind(insert.sql, insert.parameters)
        require(s.send("SELECT 'planted';") == ["planted"],
                f"plant itself failed: {label}")
        errors, probe = send_planted_migration(s, b64)
    finally:
        try:
            s.send("ROLLBACK;")
        finally:
            subprocess.run(
                [*psql(cid, "postgres", on_error_stop=True),
                 "-c", "DROP PUBLICATION planted_pub;"],
                check=True)
            require(s.send("""SELECT
                    (SELECT count(*) FROM pg_publication
                        WHERE pubname = 'planted_pub'),
                    (SELECT count(*)
                        FROM pg_publication_namespace
                        WHERE pnnspid
                            = 'app'::regnamespace);""")
                    == ["0|0"],
                    "admin plant cleanup left publication or "
                    "namespace row behind")
    require_preflight_rejection(version, label, expected, errors, probe)
    require(s.send(
        "SELECT count(*) FROM migration.applied_migrations;")
        == [str(version - 1)],
        f"plant left state behind: {label}")


def check_preflight_plants(cid, version, plants):
    files = runner.discover_migrations(DB / "migrations")
    migration = [m for m in files if m.version == version][0]
    _begin, insert, source, _verify = runner.build_apply_steps(migration)
    data = (DB / "migrations" / source.source_name).read_bytes()
    require(runner.validate_file_bytes(migration.name, data)
            == source.source_sha256, migration.name)
    b64 = base64.b64encode(data).decode("ascii")
    expected = preflight_message(migration.name, data)
    with contextlib.closing(Session(cid, on_error_stop=False)) as s:
        s.send("\n".join(runner.SESSION_SETUP_STATEMENTS))
        for label, plant in plants:
            print(f"plant check: {label}", flush=True)
            if (version, label) in ADMIN_PLANTS:
                check_admin_publication_plant(
                    cid, s, version, label, plant, insert, b64, expected)
                continue
            s.send("BEGIN;")
            s.send(plant)
            s.bind(insert.sql, insert.parameters)
            require(s.send("SELECT 'planted';") == ["planted"],
                    f"plant itself failed: {label}")
            errors, probe = send_planted_migration(s, b64)
            s.send("ROLLBACK;")
            require_preflight_rejection(version, label, expected, errors, probe)
            require(s.send(
                "SELECT count(*) FROM migration.applied_migrations;")
                == [str(version - 1)],
                f"plant left state behind: {label}")
        require(s.send(runner.ADVISORY_UNLOCK_STATEMENT) == ["t"],
                "unlock failed")
    admin = sum(1 for label, _plant in plants
                if (version, label) in ADMIN_PLANTS)
    if admin:
        print(f"plant checks: {len(plants)} definition drifts "
              f"rejected by the {version:04d} preflight, "
              f"{len(plants) - admin} rolled back and {admin} "
              "admin plant committed then dropped in finally",
              flush=True)
    else:
        print(f"plant checks: {len(plants)} definition drifts "
              f"rejected by the {version:04d} preflight, each "
              "rolled back", flush=True)


def main():
    check_fixture_shape()
    print(f"Python {sys.version.split()[0]}", flush=True)
    docker("version", "--format", "Docker client={{.Client.Version}} server={{.Server.Version}}")
    import native_test_guard
    native_test_guard.run_apply_lanes(Path(__file__).resolve(), apply_lanes().keys())


def fresh_apply():
    with fixture() as cid:
        docker("image", "inspect", IMAGE, "--format", "{{json .RepoDigests}}")
        cmd = psql(cid, "postgres")
        version = subprocess.check_output([*cmd, "-c", "SHOW server_version_num;"], text=True)
        require(170000 <= int(version) < 180000, "PG major must be 17")
        subprocess.run([*cmd, "-c", "SELECT version();"], check=True)
        subprocess.run([*cmd, "-f", "-"], input=(DB / "bootstrap/0000_roles.sql").read_bytes(),
                       check=True)
        print("bootstrap 0000 applied separately", flush=True)
        run(cid, range(1, 25), final=False)
        check_preflight_plants(cid, 25, PLANTS_0025)
        run(cid, [25], final=False)
        check_preflight_plants(cid, 26, PLANTS_0026)
        run(cid, [26], final=False)
        check_preflight_plants(cid, 27, PLANTS_0027)
        run(cid, [27], final=False)
        check_preflight_plants(cid, 28, PLANTS_0028)
        run(cid, [28], final=False)
        check_preflight_plants(cid, 29, PLANTS_0029)
        run(cid, [29], final=False)
        seed_0030_genesis_head(cid)
        check_0030_old_body_plant(cid)
        check_preflight_plants(cid, 30, PLANTS_0030)
        run(cid, [30], final=False)
        check_0031_old_matrix_plant(cid)
        check_preflight_plants(cid, 31, PLANTS_0031)
        run(cid, [31], final=False)
        seed_0032_grandfather_head(cid)
        check_0032_old_matrix_plant(cid)
        check_preflight_plants(cid, 32, PLANTS_0032)
        run(cid, [32], final=False)
        check_preflight_plants(cid, 33, login_checks.PLANTS_0033)
        run(cid, [33], final=False)
        check_0034_null_reauth(cid)
        def role_session():
            return Session(cid, on_error_stop=False, user="postgres")
        lock_privilege_checks.check_roles(role_session, _0031_genesis_statements, before=True)
        lock_privilege_checks.check_worker(role_session, _0031_genesis_statements, before=True)
        check_preflight_plants(cid, 34, lock_privilege_checks.PLANTS_0034)
        run(cid, [34], final=False)
        lock_privilege_checks.check_roles(role_session, _0031_genesis_statements, before=False)
        lock_privilege_checks.check_worker(role_session, _0031_genesis_statements, before=False)
        run(cid, [35], final=False)
        check_preflight_plants(cid, 36, [
            ("0036 old cap definition drift", "ALTER TABLE app.auth_rate_limits DROP CONSTRAINT ck_auth_rate_limits_axis_cap; ALTER TABLE app.auth_rate_limits ADD CONSTRAINT ck_auth_rate_limits_axis_cap CHECK (true);"),
            ("0036 old cap not validated", "ALTER TABLE app.auth_rate_limits DROP CONSTRAINT ck_auth_rate_limits_axis_cap; ALTER TABLE app.auth_rate_limits ADD CONSTRAINT ck_auth_rate_limits_axis_cap CHECK (false) NOT VALID;"),
        ])
        run(cid, [36], final=False)
        check_preflight_plants(cid, 37, [
            ("0037 old function body drift", "CREATE OR REPLACE FUNCTION app.guard_notification_deliveries() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$ BEGIN RETURN NEW; END $$;"),
            ("0037 extra worker execute", "GRANT EXECUTE ON FUNCTION app.guard_notification_deliveries() TO duetvault_worker;"),
            ("0037 disabled guard", "ALTER TABLE app.notification_deliveries DISABLE TRIGGER trg_notification_deliveries_guard;"),
        ])
        run(cid, [37], final=False)
        check_preflight_plants(cid, 38, [
            ("0038 source ACL drift", "GRANT SELECT ON app.account_closures TO duetvault_worker;"),
            ("0038 source index drift", "CREATE INDEX planted_projection_index ON app.account_email_changes(account_id);"),
            ("0038 source guard drift", "ALTER TABLE app.account_email_changes DISABLE TRIGGER trg_account_email_changes_guard;"),
            ("0038 audit guard drift", "CREATE OR REPLACE FUNCTION app.guard_fail() RETURNS void LANGUAGE plpgsql SET search_path='' AS $$ BEGIN END; $$;"),
        ])
        run(cid, [38], final=False)
        check_preflight_plants(cid, 39, [
            ("0039 worker projection write drift", "GRANT UPDATE (eligible) ON app.notification_eligibility TO duetvault_worker;"),
            ("0039 projection guard drift", "ALTER TABLE app.notification_eligibility DISABLE TRIGGER trg_notification_eligibility_guard;"),
            ("0039 claim guard drift", "CREATE OR REPLACE FUNCTION app.guard_notification_deliveries() RETURNS trigger LANGUAGE plpgsql SET search_path='' AS $$ BEGIN RETURN NEW; END $$;"),
        ])
        run(cid, [39], final=False)
        check_preflight_plants(cid, 40, [
            ("0040 old meter guard drift", "ALTER TABLE app.account_relay_admission_meters DISABLE TRIGGER trg_account_relay_admission_meters_guard;"),
            ("0040 old ACL drift", "GRANT UPDATE ON app.account_relay_admissions TO duetvault_app;"),
        ])
        run(cid, [40], final=False)
        check_preflight_plants(cid, 41, [
            ("0041 old capacity guard drift", "ALTER TABLE app.relay_storage_budget DISABLE TRIGGER trg_relay_storage_budget_guard;"),
            ("0041 old budget ACL drift", "GRANT UPDATE (limit_bytes) ON app.relay_storage_budget TO duetvault_app;"),
        ])
        run(cid, [41], final=False)
        check_preflight_plants(cid, 42, [
            ("0042 old layout guard drift", "ALTER TABLE app.relay_upload_packages DISABLE TRIGGER trg_relay_upload_packages_guard;"),
            ("0042 old meter guard drift", "ALTER TABLE app.account_relay_admission_meters DISABLE TRIGGER trg_relay_storage_meter_guard;"),
        ])
        run(cid, [42], final=False)
        check_preflight_plants(cid, 43, [
            ("0043 old attempt guard drift", "ALTER TABLE app.relay_upload_attempts DISABLE TRIGGER trg_relay_upload_attempts_guard;"),
            ("0043 old layout ACL drift", "GRANT UPDATE ON app.relay_upload_objects TO duetvault_app;"),
        ])
        run(cid, [43], final=False)
        check_preflight_plants(cid, 44, [
            ("0044 old transfer guard drift", "ALTER TABLE app.account_vault_transfers DISABLE TRIGGER trg_account_vault_transfers_guard;"),
            ("0044 old allowance ACL drift", "GRANT INSERT ON app.relay_egress_allowances TO duetvault_app;"),
        ])
        run(cid, [44], final=False)
        check_preflight_plants(cid,45,[("0045 allowance ACL drift", "GRANT INSERT ON app.relay_egress_allowances TO duetvault_worker;")])
        run(cid, [45], final=False)
        check_preflight_plants(cid,46,[("0046 old directive constraint drift", "ALTER TABLE app.account_device_directive_entries DROP CONSTRAINT ck_account_device_directive_entries_axes_matrix;")])
        run(cid, [46], final=False)
        check_preflight_plants(cid,47,[("0047 session ACL drift", "GRANT UPDATE ON app.account_auth_sessions TO duetvault_worker;")])
        run(cid, [47], final=False)
        check_preflight_plants(cid,48,[("0048 old rate-limit ACL drift", "GRANT INSERT ON app.auth_rate_limits TO duetvault_worker;")])
        run(cid, [48], final=False)
        check_preflight_plants(cid,49,[("0049 old invite ACL drift", "GRANT UPDATE ON app.space_invites TO duetvault_worker;")])
        run(cid, [49], final=False)
        check_preflight_plants(cid,50,[("0050 old membership ACL drift", "GRANT UPDATE ON app.space_memberships TO duetvault_worker;")])
        run(cid, [50], final=False)
        check_preflight_plants(cid,51,[("0051 prior upload ACL drift","GRANT UPDATE ON app.space_item_uploads TO duetvault_worker;")])
        run(cid,[51],final=False)
        check_preflight_plants(cid,52,[("0052 prior registry ACL drift","GRANT UPDATE ON app.space_upload_object_registry TO duetvault_worker;")])
        run(cid,[52],final=False)
        check_preflight_plants(cid,53,[("0053 prior read binding ACL drift","GRANT UPDATE ON app.space_fixture_read_bindings TO duetvault_worker;")])
        run(cid,[53],final=False)
        check_preflight_plants(cid,54,[("0054 prior lifecycle/security ACL drift","GRANT UPDATE ON app.space_fixture_security_fences TO duetvault_worker;")])
        run(cid,[54],final=False)
        check_preflight_plants(cid,55,[("0055 prior transfer object ACL drift","GRANT UPDATE ON app.space_fixture_transfer_objects TO duetvault_worker;")])
        run(cid,[55],final=False)
        check_preflight_plants(cid,56,[("0056 prior transfer ACL drift","GRANT UPDATE ON app.space_fixture_transfer_runs TO duetvault_worker;")])
        run(cid,[56],final=False)
        check_preflight_plants(cid,57,[("0057 prior delete-mode ACL drift","GRANT UPDATE ON app.space_fixture_delete_mode_refs TO duetvault_worker;")])
        run(cid,[57],final=False)
        check_preflight_plants(cid,58,[("0058 prior migration ACL drift","GRANT UPDATE ON app.space_fixture_cloud_migration_runs TO duetvault_worker;")])
        run(cid,[58],final=False)
        check_preflight_plants(cid,59,[("0059 prior failure receipt ACL drift","GRANT UPDATE ON app.space_fixture_provider_failure_receipts TO duetvault_worker;")])
        run(cid,[59],final=False)
        check_preflight_plants(cid,60,[("0060 prior extension proof ACL drift","GRANT UPDATE ON app.space_fixture_extension_proof_uses TO duetvault_worker;")])
        run(cid,[60],final=False)
        check_preflight_plants(cid,61,[("0061 prior upload ACL drift","GRANT UPDATE ON app.space_item_uploads TO duetvault_worker;")])
        run(cid,[61],final=False)
        check_preflight_plants(cid,62,[("0062 prior epoch function ACL drift","GRANT EXECUTE ON FUNCTION app.space_fixture_upload_account_current(uuid) TO duetvault_worker;")])
        run(cid,[62],final=False)
        check_preflight_plants(cid,63,[("0063 prior receipt ACL drift","GRANT UPDATE ON app.account_ticket_cut_expiry_receipts TO duetvault_worker;")])
        run(cid,[63],final=False)
        check_preflight_plants(cid,64,[("0064 prior mark ACL drift","GRANT UPDATE ON app.account_access_ticket_revocation_marks TO duetvault_worker;")])
        run(cid,[64],final=False)
        check_preflight_plants(cid,65,[("0065 prior lock-source ACL drift","GRANT UPDATE ON app.account_lock_operations TO duetvault_worker;")])
        run(cid,[65],final=False)
        check_preflight_plants(cid,66,[("0066 prior lock-source ACL drift","GRANT SELECT ON app.account_lock_operations TO duetvault_worker;")])
        run(cid,[66],final=False)
        check_preflight_plants(cid,67,[("0067 prior cut batch ACL drift","GRANT UPDATE ON app.account_ticket_cut_drain_batches TO duetvault_worker;")])
        run(cid,[67],final=False)
        check_preflight_plants(cid,68,[("0068 prior cut batch ACL drift","GRANT UPDATE ON app.account_ticket_cut_drain_batches TO duetvault_worker;")])
        run(cid,[68],final=False)
        check_preflight_plants(cid,69,[("0069 prior retry journal ACL drift","GRANT UPDATE ON app.account_ticket_cut_retry_attempts TO duetvault_worker;")])
        run(cid,[69],final=False)
        check_preflight_plants(cid,70,[("0070 prior retry ACL drift","GRANT UPDATE ON app.account_ticket_cut_retry_attempts TO duetvault_worker;")])
        run(cid,[70],final=False)
        check_preflight_plants(cid,71,[("0071 prior read guard ACL drift","GRANT EXECUTE ON FUNCTION app.space_fixture_view_account_current(uuid) TO duetvault_worker;")])
        run(cid,[71],final=False)
        check_preflight_plants(cid,72,[("0072 prior expiry guard ACL drift","GRANT EXECUTE ON FUNCTION app.space_fixture_expiry_deadline(uuid) TO duetvault_worker;")])
        run(cid,[72],final=False)
        check_preflight_plants(cid,73,[("0073 prior quota guard ACL drift","GRANT EXECUTE ON FUNCTION app.guard_account_quota_ledgers() TO duetvault_worker;")])
        run(cid,[73],final=False)
        check_preflight_plants(cid,74,[("0074 prior notification guard ACL drift","GRANT EXECUTE ON FUNCTION app.guard_notification_deliveries() TO duetvault_worker;")])
        run(cid,[74])
        run(cid, ())
        with contextlib.closing(Session(cid,user="duetvault_app")) as history_session:
            account_ticket_history_order_checks.check(DB / "migrations", history_session)
        login_checks.check(lambda user: psql(cid, user))
        executor_checks.check_seeded(cid, DATABASE)
        # Real COMMIT cases leave fake rows by design. Run after the older
        # fixture's exact row-count assertions and before disposable teardown.
        space_owner_checks.check(role_session, _0031_genesis_statements, _PRIMARY_0031,
                                 require_verified_owner_composite=True)
        space_owner_checks.check_fingerprint(role_session)
    legacy_account_cut_upgrade_rejected()
    typed_account_cut_fence_checks()


def legacy_account_cut_upgrade_rejected(kinds=("unaffected", "locked", "unlock_pending", "closed")):
    """Existing prefix60 synthetic history must be preserved, not rewritten.
    Structural head bundles exercise historical schema only (not the native
    account authority, unlock or closure adapters).
    """
    for kind in kinds:
        with fixture() as cid:
            cmd = psql(cid, "postgres")
            version = int(subprocess.check_output([*cmd, "-c", "SHOW server_version_num;"], text=True))
            require(170000 <= version < 180000, "PG major must be 17")
            subprocess.run([*cmd, "-f", "-"], input=(DB / "bootstrap/0000_roles.sql").read_bytes(), check=True)
            run(cid, range(1, 61), final=False)
            db = login_checks.Db(lambda user: psql(cid, user))
            account, email, _ = login_checks.seed_account(db)
            other, _, _ = login_checks.seed_account(db)
            # login seed is intentionally OTP-only. Add the exact closure
            # genesis rows (account-created instant), as in session_store.rs.
            db.ok(f"""INSERT INTO app.account_closures(account_id,generation,created_at,last_event_at,state_kind,task_kind)
                     SELECT account_id,1,created_at,created_at,'active','not_required'
                     FROM app.accounts WHERE account_id IN ('{account}','{other}');""")
            if kind in ("locked", "unlock_pending"):
                # Only the historical, schema-valid head and operation rows;
                # no invocation of any unlock authority, and no epoch change
                # back to unlocked. Pending has the real 86400-second deadline.
                bundle = _0030_lock_statements(account)[-2:]
                db.ok("BEGIN;\n" + "\n".join(bundle) + "\nCOMMIT;")
                if kind == "unlock_pending":
                    bundle = [
                        _0030_initiate_head_statement(account, _INITIATE_OPERATION_0030, 3),
                        _0030_operation_statement(account, _INITIATE_OPERATION_0030,
                                                  "unlock_initiated", "NULL", "unlock_pending", 3),
                        _0030_history_statement(account, _INITIATE_OPERATION_0030),
                    ]
                    db.ok("BEGIN;\n" + "\n".join(bundle) + "\nCOMMIT;")
            elif kind == "closed":
                # Structural history following the existing closed-account
                # fixture; not a native closure path. No backup/cloud resources.
                op, closure, device = (str(uuid.uuid4()) for _ in range(3))
                instant = _INSTANT_0030
                close_bundle = f"""BEGIN;
                    INSERT INTO app.account_operation_ledger_entries(account_id,operation_id,sequence,
                      fingerprint,family,kind,outcome,resulting_generation,recorded_at)
                    VALUES('{account}','{op}',2,decode(repeat('03',32),'hex'),
                      'account_closure','confirm_closure','closed',2,{instant});
                    UPDATE app.account_operation_ledgers SET generation=3,entry_count=2,
                      next_sequence=3,updated_at={instant} WHERE account_id='{account}';
                    UPDATE app.account_closures SET state_kind='closed',closure_id='{closure}',
                      closed_at={instant},deletion_deadline={instant}+interval '2592000 seconds',
                      generation=2,last_event_at={instant},last_operation_id='{op}',
                      last_operation_kind='confirm_closure',last_operation_device_id='{device}',
                      last_operation_method='vault_password',last_operation_contact_identity_id='{email}'
                      WHERE account_id='{account}';
                    INSERT INTO app.account_closure_obligations(account_id,item_kind,backup_disposition,
                      status_kind,completed_kind)
                    VALUES('{account}','backup','no_backup','completed','no_backup');
                    COMMIT;"""
                subprocess.run(psql(cid, "duetvault_app"), input=close_bundle, text=True,
                               stdout=subprocess.DEVNULL, check=True)
            # Snapshot whole historical rows, including unrelated account
            # heads and journal rows; deterministic ordering, no secrets.
            def snapshot():
                tables = ("accounts", "account_locks", "account_closures", "account_lock_operations",
                          "account_unlock_initiate_history", "account_closure_obligations",
                          "account_operation_ledgers", "account_operation_ledger_entries",
                          "space_fixture_account_read_cuts")
                return [db.ok(f"SELECT row_to_json(t)::text FROM app.{table} t "
                              f"WHERE account_id IN ('{account}','{other}') ORDER BY 1;")
                        for table in tables]

            before = snapshot()
            require(db.ok(f"SELECT count(*) FROM app.space_fixture_account_read_cuts WHERE account_id='{account}'")
                    == (["0"] if kind == "unaffected" else ["1"]), "prefix60 cut witness missing")
            if kind == "closed":
                require(db.ok(f"""SELECT c.source_kind,c.mark_kind,c.source_generation,
                    a.state_kind,a.last_operation_id=c.source_operation_id
                    FROM app.space_fixture_account_read_cuts c JOIN app.account_closures a USING(account_id)
                    WHERE c.account_id='{account}';""") == ["closure|account|2|closed|t"],
                    "prefix60 exact closure source mismatch")
            elif kind != "unaffected":
                require(db.ok(f"""SELECT c.source_kind,c.mark_kind,c.source_generation,c.lock_epoch,
                    a.state_kind,c.source_operation_id=o.operation_id
                    FROM app.space_fixture_account_read_cuts c JOIN app.account_locks a USING(account_id)
                    JOIN app.account_lock_operations o ON (o.account_id,o.operation_id)=(c.account_id,c.source_operation_id)
                    WHERE c.account_id='{account}';""") == [f"lock|account|2|1|{kind}|t"],
                    "prefix60 exact lock source mismatch")

            run(cid, [61], final=False)
            require(snapshot() == before, "0061 changed historical source/state")
            if kind == "unaffected":
                run(cid, [62], final=False)
                with contextlib.closing(Session(cid)) as session:
                    session.send("\n".join(runner.SESSION_SETUP_STATEMENTS))
                    complete = plan(session)
                    require(len(complete.applied) == 62 and [m.version for m in complete.pending] == list(range(63,LAST_MIGRATION+1)),
                            "prefix60 upgrade reconnect ledger mismatch")
                    require(session.send(runner.ADVISORY_UNLOCK_STATEMENT) == ["t"],
                            "prefix60 reconnect advisory unlock failed")
                require(snapshot() == before, "unaffected upgrade changed state")
                require(db.ok("SELECT count(*) FROM app.account_ticket_cut_obligations;") == ["0"],
                        "unaffected upgrade invented obligation")
                with contextlib.closing(Session(cid, user="duetvault_app")) as session:
                    projection_checks.check_catalog(DB, session, version=62)
                    require(session.send("""SELECT relname,relowner='duetvault_owner'::regrole,
                         has_table_privilege('duetvault_app',oid,'SELECT'),
                         has_table_privilege('duetvault_app',oid,'INSERT'),
                         has_table_privilege('duetvault_app',oid,'UPDATE,DELETE'),
                         has_table_privilege('duetvault_worker',oid,'SELECT,INSERT,UPDATE,DELETE'),
                         has_table_privilege('public',oid,'SELECT,INSERT,UPDATE,DELETE')
                        FROM pg_class WHERE oid IN ('app.account_ticket_cut_obligations'::regclass,
                          'app.account_ticket_cut_expiry_receipts'::regclass) ORDER BY relname;""")
                        == ["account_ticket_cut_expiry_receipts|t|t|t|f|f|f",
                            "account_ticket_cut_obligations|t|t|t|f|f|f"],
                        "0062 exact obligation/receipt owner and ACL")
                print("0062 prefix60 unaffected: apply/reconnect, unchanged history/catalog/ACL", flush=True)
                continue

            migration = next(m for m in runner.discover_migrations(DB / "migrations") if m.version == 62)
            _begin, insert, source, _verify = runner.build_apply_steps(migration)
            data = (DB / "migrations" / source.source_name).read_bytes()
            require(runner.validate_file_bytes(migration.name, data) == source.source_sha256, migration.name)
            with contextlib.closing(Session(cid, on_error_stop=False)) as s:
                s.send("\n".join(runner.SESSION_SETUP_STATEMENTS))
                s.send("BEGIN;")
                s.bind(insert.sql, insert.parameters)
                errors, probe = send_planted_migration(s, base64.b64encode(data).decode("ascii"))
                s.send("ROLLBACK;")
                require_preflight_rejection(62, f"committed prefix60 {kind} account cut",
                                            preflight_message(migration.name, data), errors, probe)
                require(s.send("SELECT count(*) FROM migration.applied_migrations;") == ["61"],
                        "0062 legacy refusal changed migration ledger")
                require(s.send("SELECT to_regclass('app.account_ticket_cut_obligations') IS NULL,"
                               "to_regclass('app.account_ticket_cut_expiry_receipts') IS NULL;") == ["t|t"],
                        "0062 legacy refusal left obligation or receipt tables")
                require(s.send(runner.ADVISORY_UNLOCK_STATEMENT) == ["t"], "advisory lock release failed")
            require(snapshot() == before, "0062 legacy refusal changed source/state/history")
            print(f"0062 committed prefix60 legacy {kind}: refusal, history and ledger unchanged",
                  flush=True)


def typed_account_cut_fence_checks():
    """Exercise exact old/new mark rows in disposable PG17.
    The account-head bundles are structural legacy fixtures, not a native
    lock adapter. No unlock/closure operation or synthetic receipt.
    """
    with fixture() as cid:
        cmd = psql(cid, "postgres")
        subprocess.run([*cmd, "-f", "-"], input=(DB / "bootstrap/0000_roles.sql").read_bytes(), check=True)
        run(cid, range(1, 63), final=False)
        db = login_checks.Db(lambda user: psql(cid, user))
        instant = _INSTANT_0030

        def ticket_genesis(account):
            db.ok(f"""BEGIN; INSERT INTO app.account_access_tickets
                (account_id,generation,next_sequence,created_at,last_event_at,
                 policy_ttl_secs,policy_max_range_bytes,policy_max_outstanding_per_device_space,
                 policy_max_outstanding_per_account,policy_max_issued_per_minute,
                 policy_post_revocation_max_bytes_per_device_space,policy_post_revocation_max_bytes_per_account)
                VALUES('{account}',1,1,{instant},{instant},90,67108864,4,20,60,268435456,1342177280);
                COMMIT;""")

        def mark_bundle(account, *, typed, cutoff=0, generation=2, source=None, source_lock=True):
            op = _LOCK_OPERATION_0030
            prefix = "\n".join(_0030_lock_statements(account)[-2:]) if source_lock else ""
            if typed:
                columns = "account_cut_source_kind,account_cut_source_operation_id,account_cut_source_generation,account_cut_lock_epoch,account_cut_sequence"
                values = f"'lock','{source or op}',{generation},1,{cutoff}"
            else:
                columns = "fence_epoch,fence_policy_version,fence_membership_version,fence_manifest_version,fence_state_version"
                values = "1,1,1,1,1"
            return f"""BEGIN;
                {prefix}
                UPDATE app.account_access_tickets SET generation=2,next_sequence=2,
                    last_event_at={instant},last_mutation_kind='mark_revocation',
                    last_mutation_operation_id='{op}',last_mutation_sequence=1
                    WHERE account_id='{account}';
                INSERT INTO app.account_access_ticket_revocation_marks
                   (account_id,sequence,operation_id,scope_kind,recorded_at,{columns})
                   VALUES('{account}',1,'{op}','account',{instant},{values});
                INSERT INTO app.account_access_ticket_refs(account_id,operation_id)
                    VALUES('{account}','{op}');
                COMMIT;"""

        legacy, _, _ = login_checks.seed_account(db)
        ticket_genesis(legacy)
        db.ok(mark_bundle(legacy, typed=False))
        old = db.ok(f"""SELECT fence_epoch,fence_policy_version,fence_membership_version,
                     fence_manifest_version,fence_state_version,recorded_at,operation_id
                   FROM app.account_access_ticket_revocation_marks WHERE account_id='{legacy}';""")
        require(len(old)==1 and old[0].startswith("1|1|1|1|1|"), "missing original legacy mark")
        run(cid,[63],final=False)
        require(db.ok(f"""SELECT fence_epoch,fence_policy_version,fence_membership_version,
                     fence_manifest_version,fence_state_version,recorded_at,operation_id
                   FROM app.account_access_ticket_revocation_marks WHERE account_id='{legacy}';""")==old,
                "0063 changed historical fingerprint")
        require(db.ok(f"""SELECT num_nonnulls(account_cut_source_kind,account_cut_source_operation_id,
                    account_cut_source_generation,account_cut_lock_epoch,account_cut_sequence)
                    FROM app.account_access_ticket_revocation_marks WHERE account_id='{legacy}';""")==["0"],
                "0063 invented legacy cutoff")

        account, _, _ = login_checks.seed_account(db)
        ticket_genesis(account)
        for label, args in (
            ("new legacy refused", {"typed":False}),
            ("wrong source refused", {"typed":True,"source":str(uuid.uuid4())}),
            ("wrong generation refused", {"typed":True,"generation":3}),
            ("wrong cutoff refused", {"typed":True,"cutoff":1}),
        ):
            db.refused(label,mark_bundle(account,**args),"55000")
            require(db.ok(f"""SELECT generation,next_sequence,
                     (SELECT count(*) FROM app.account_ticket_cut_obligations WHERE account_id='{account}'),
                     (SELECT count(*) FROM app.account_access_ticket_revocation_marks WHERE account_id='{account}')
                    FROM app.account_access_tickets WHERE account_id='{account}';""")==["1|1|0|0"],
                    "refused typed mark partially applied")
        db.ok(mark_bundle(account, typed=True))
        require(db.ok(f"""SELECT sequence,account_cut_source_kind,account_cut_source_operation_id=operation_id,
                account_cut_source_generation,account_cut_lock_epoch,account_cut_sequence,
                num_nonnulls(fence_epoch,fence_policy_version,fence_membership_version,
                    fence_manifest_version,fence_state_version)
                FROM app.account_access_ticket_revocation_marks WHERE account_id='{account}';""")
                ==["1|lock|t|2|1|0|0"],"typed exact marker mismatch")
        late, _, _ = login_checks.seed_account(db)
        ticket_genesis(late)
        db.ok("BEGIN;\n"+"\n".join(_0030_lock_statements(late)[-2:])+"\nCOMMIT;")
        db.refused("late committed source refused",mark_bundle(late,typed=True,source_lock=False),"55000")
        require(db.ok(f"""SELECT generation,next_sequence,
                 (SELECT count(*) FROM app.account_ticket_cut_obligations WHERE account_id='{late}'),
                 (SELECT count(*) FROM app.account_access_ticket_revocation_marks WHERE account_id='{late}')
                FROM app.account_access_tickets WHERE account_id='{late}';""")==["1|1|1|0"],
                "late mark mutated existing obligation")
        print("0063 old mark retained, exact source accepted and 5 negative bundles rolled back",flush=True)


def historical_owner():
    # The original 0035 membership/slot-only owner composite was valid
    # before the new 0054 verified lifecycle/storage publication guard.
    # Exercise its unchanged historical positive at exact prefix52 in an
    # independent disposable cluster, and the final negative above. The
    # actual Work8 native transfer tests provide the final verified positive.
    with fixture() as cid:
        cmd = psql(cid, "postgres")
        subprocess.run([*cmd, "-f", "-"], input=(DB / "bootstrap/0000_roles.sql").read_bytes(), check=True)
        run(cid, range(1, 53), final=False)
        def historical_owner_session():
            return Session(cid, on_error_stop=False, user="postgres")
        with contextlib.closing(Session(cid)) as historical_catalog:
            historical_catalog.send("\n".join(runner.SESSION_SETUP_STATEMENTS))
            projection_checks.check_catalog(DB, historical_catalog, version=52)
        space_owner_checks.check(historical_owner_session, _0031_genesis_statements, _PRIMARY_0031)
        # The app-role runtime fingerprint still runs against final54 above;
        # its compiled pin must never be compared to a historical prefix.


def check_executor():
    # The product executor, from an empty cluster of its own.
    with fixture() as cid:
        executor_checks.check(cid, DATABASE, psql(cid, "postgres"))
    print("executor checks: all passed", flush=True)


def check_historical_claims():
    # Old notification claims at exact 0038 -> 0039; do not backfill.
    with fixture() as cid:
        cmd = psql(cid, "postgres")
        version = int(subprocess.check_output([*cmd, "-c", "SHOW server_version_num;"], text=True))
        require(170000 <= version < 180000, "PG major must be 17")
        subprocess.run([*cmd, "-f", "-"], input=(DB / "bootstrap/0000_roles.sql").read_bytes(), check=True)
        run(cid, range(1, 39), final=False)
        def role_session():
            return Session(cid, on_error_stop=False, user="postgres")
        lock_privilege_checks.check_notification_xmin(role_session, _0031_genesis_statements)
        notification_claim_checks.check(role_session)
        sql = "SELECT delivery_id,state_kind,generation,attempt_count FROM app.notification_deliveries ORDER BY delivery_id;"
        with contextlib.closing(Session(cid,user="duetvault_worker")) as s:
            before = s.send(sql)
            require(bool(before) and any("|claimed|" in row for row in before), "historic fixture contains no committed claim")
        run(cid, [39], final=False)
        with contextlib.closing(Session(cid,user="duetvault_worker")) as s:
            require(s.send(sql) == before, "0039 historic rows changed")
            require(s.send("SELECT count(*) FROM app.notification_deliveries WHERE last_claim_projection_version IS NOT NULL;") == ["0"], "historic claim fence backfilled")
            require(s.send("SELECT count(*) FROM app.notification_eligibility;") == ["0"], "historic eligibility backfilled")
        with contextlib.closing(Session(cid)) as s:
            s.send("SET ROLE duetvault_owner; SET search_path='';")
            projection_checks.check_catalog(DB, s)
        print("0039 original historical notification assertions preserved; apply leaves rows/NULL fences unchanged", flush=True)


def relay_wipe_tests():
    import relay_wipe_checks
    relay_wipe_checks.run(sys.modules[__name__])


def apply_lanes():
    # All eleven pre-existing independent fixtures; each invokes fixture()
    # internally. Keep the fresh migration/preflight chain and historical
    # 0038 -> 0039 no-backfill sequence intact. No shared cluster/role/port.
    return {
        "fresh-chain": fresh_apply,
        "executor": check_executor,
        "relay-egress": relay_egress_tests,
        "historical-owner": historical_owner,
        "historical-claims": check_historical_claims,
        "relay-capacity": relay_capacity_tests,
        "relay-layout": relay_layout_tests,
        "relay-attempt": relay_attempt_tests,
        "relay-allowance": relay_allowance_tests,
        "relay-wipe": relay_wipe_tests,
        "db-roles": db_roles_only,
    }


def db_roles_only():
    with fixture() as cid:
        cmd = psql(cid, "postgres")
        version = subprocess.check_output([*cmd, "-c", "SHOW server_version_num;"], text=True)
        require(170000 <= int(version) < 180000, "PG major must be 17")
        subprocess.run([*cmd, "-f", "-"], input=(DB / "bootstrap/0000_roles.sql").read_bytes(),
                       check=True)
        db_roles_checks.check(cid, DATABASE, psql)
        run(cid, range(1, 19), final=False)
        db_roles_checks.check_pre_grants(cid, DATABASE, psql)
        run(cid, range(19, LAST_MIGRATION + 1), final=False)
        db_roles_checks.check_migrated(cid, DATABASE, psql)


@contextlib.contextmanager
def checked_native_fixture(*, drift, worker):
    """Independent PG17 cluster and random credentials for one native lane."""
    admin_password = secrets.token_hex(16)
    app_password = secrets.token_hex(16)
    worker_password = secrets.token_hex(16) if worker else None
    with fixture(loopback_password=admin_password) as cid:
        version = subprocess.check_output([*psql(cid, "postgres"), "-c", "SHOW server_version_num;"], text=True)
        require(170000 <= int(version) < 180000, "PG major must be 17")
        subprocess.run([*psql(cid, "postgres"), "-f", "-"],
                       input=(DB / "bootstrap/0000_roles.sql").read_bytes(), check=True)
        run(cid, range(1, LAST_MIGRATION + 1), final=False)
        setup = (f"ALTER ROLE duetvault_app PASSWORD '{app_password}';\n"
                 + (f"ALTER ROLE duetvault_worker PASSWORD '{worker_password}';\n" if worker else ""))
        if drift:
            setup += (f"CREATE DATABASE {DATABASE}_drift TEMPLATE {DATABASE};\n"
                      f"REVOKE ALL ON DATABASE {DATABASE}_drift FROM PUBLIC;\n"
                      f"GRANT CONNECT ON DATABASE {DATABASE}_drift TO duetvault_app, duetvault_worker, duetvault_migrator;\n"
                      f"GRANT CREATE ON DATABASE {DATABASE}_drift TO duetvault_owner;\n")
        subprocess.run([*psql(cid, "postgres"), "-f", "-"], text=True, check=True,
                       input=setup, stdout=subprocess.DEVNULL)
        address = docker("port", cid, "5432/tcp", capture_output=True, text=True).stdout.strip()
        require(re.fullmatch(r"127\.0\.0\.1:[0-9]+", address) is not None, "unsafe test listener")
        port = int(address.rsplit(":", 1)[1])
        require(port != 5432 and 0 < port < 65536, "unsafe test port")
        env = {k: v for k, v in os.environ.items() if not k.startswith("PG")
               and not k.startswith("DOT_READER_FIXTURE_") and not k.startswith("DOT_FIXTURE_RELAY_")
               and not k.startswith("DOT_RELAY_HTTP_CRASH_")
               and k not in ("WORKER_DATABASE_URL", "DUETVAULT_TEST_PG17_WORKER_URL")}
        env.update({"RUST_TEST_THREADS": "1", "CARGO_TERM_COLOR": "never",
                    "DUETVAULT_TEST_PG17_ADMIN_URL": f"postgres://postgres:{admin_password}@{address}/{DATABASE}?sslmode=disable",
                    "DUETVAULT_TEST_PG17_APP_URL": f"postgres://duetvault_app:{app_password}@{address}/{DATABASE}?sslmode=disable"})
        if worker:
            env["DUETVAULT_TEST_PG17_WORKER_URL"] = f"postgres://duetvault_worker:{worker_password}@{address}/{DATABASE}?sslmode=disable"
        yield env


def ready_drift_only(all_tests=False, login_service_only=False, seed_only=False, session_rate_only=False, worker_only=False, worker_expiry_only=False, projection_only=False, claim_fence_only=False, relay_admission_only=False, relay_http_only=False, device_registry_only=False, space_only=False, upload_only=False, read_only=False, peer_host_only=False, peer_upload_host_only=False, peer_exchange_host_only=False):
    if all_tests:
        import native_test_guard
        return native_test_guard.run_full(checked_native_fixture, DB.parents[1])
    # Targeted developer invocations retain their existing filters; the full
    # CI path always uses the independently checked runner above.
    worker = worker_only or worker_expiry_only or projection_only or claim_fence_only
    with checked_native_fixture(drift=True, worker=worker) as native_env:
        env = {k: v for k, v in native_env.items() if k != "DUETVAULT_TEST_PG17_WORKER_URL"}
        if peer_host_only or peer_upload_host_only or peer_exchange_host_only:
            # Explicit native host binary only; no external DSN, no work in a
            # normal full CI run, and no success when the test did not run.
            host = Path(env.get("DUETVAULT_PEER_UPLOAD_HOST_BIN" if peer_upload_host_only or peer_exchange_host_only else "DUETVAULT_PEER_HOST_BIN", ""))
            require(host.is_file() and host.name == ("dev-peer-upload-host" if peer_upload_host_only or peer_exchange_host_only else "dev-peer-metadata-host"), "missing explicit peer host binary")
            name = "dev_peer_native_fixture::" + ("actual_two_host_encrypted_image_exchange" if peer_exchange_host_only else "actual_host_encrypted_image_upload" if peer_upload_host_only else "actual_two_host_metadata_sessions")
            result = subprocess.run(["cargo", "test", "-p", "duovault-app", "--lib", "--locked", "--offline",
                                     name, "--", "--ignored", "--exact", "--nocapture"], cwd=DB.parents[1], env=env,
                                    text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            print(result.stdout, flush=True)
            require(result.returncode == 0 and result.stdout.count(f"test {name} ...") == 1
                    and re.search(r"^test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured;", result.stdout, re.M),
                    "peer host test did not run exactly once and pass")
            return 0
        args = ["cargo", "test", "-p", "duovault-postgres", "--test", "pg17", "--locked", "--offline",
                "space_read_fixture::" if read_only else "space_upload_fixture::" if upload_only else "space_fixture::" if space_only else "device_registry::" if device_registry_only else "relay_admission::" if relay_admission_only else "claim_fence::" if claim_fence_only else "otp_effects::projection_" if projection_only else "worker_expiry::" if worker_expiry_only else "worker_store::" if worker_only else
                "rate_limit::" if session_rate_only else "readiness_detects_every_kind_of_schema_drift"]
        if not login_service_only and not seed_only and not relay_http_only:
            result = subprocess.run(args, cwd=DB.parents[1], env=native_env).returncode
            if result or (not session_rate_only and not device_registry_only and not space_only and not upload_only and not read_only):
                return result
        if read_only:
            import native_test_guard
            env["DOT_FIXTURE_READ_CHILD_BIN"] = str(native_test_guard.build_read_child(env, DB.parents[1]))
            read_args = ["cargo", "test", "-p", "duovault-app", "--lib", "--locked",
                         "--offline", "dev_read_http::", "--", "--nocapture"]
            return subprocess.run(read_args, cwd=DB.parents[1], env=env).returncode
        if upload_only:
            upload_args = ["cargo", "test", "-p", "duovault-app", "--lib", "--locked",
                           "--offline", "dev_upload_http::", "--", "--nocapture"]
            return subprocess.run(upload_args, cwd=DB.parents[1], env=env).returncode
        if space_only:
            space_args = ["cargo", "test", "-p", "duovault-app", "--lib", "--locked",
                          "--offline", "dev_space_http::fixture::", "--", "--nocapture"]
            return subprocess.run(space_args, cwd=DB.parents[1], env=env).returncode
        if device_registry_only:
            device_args = ["cargo", "test", "-p", "duovault-app", "--lib", "--locked",
                           "--offline", "dev_device_registry_http::fixture::", "--", "--nocapture"]
            return subprocess.run(device_args, cwd=DB.parents[1], env=env).returncode
        if relay_http_only:
            relay_args = ["cargo", "test", "-p", "duovault-app", "--lib", "--locked",
                          "--offline", "dev_relay_http::fixture::", "--", "--nocapture"]
            return subprocess.run(relay_args, cwd=DB.parents[1], env=env).returncode
        # Explicit ignored test, run only in this disposable PG17 fixture.
        login_args = ["cargo", "test", "-p", "duovault-app", "--lib", "--locked",
                      "--offline", "dev_login_", "--", "--ignored", "--nocapture"]
        if not seed_only:
            result = subprocess.run(login_args, cwd=DB.parents[1], env=env).returncode
            if result or login_service_only or session_rate_only:
                return result
        seed_args = ["cargo", "test", "-p", "duovault-app", "--features", "dev-seed",
                     "--test", "dev_seed_pg17", "--locked", "--offline", "--", "--include-ignored"]
        return subprocess.run(seed_args, cwd=DB.parents[1], env=env).returncode


def relay_fixture_pair(s,total=1000,pairing_ttl=900,admit=True,received_ttl=3600,promote_window=60):
    # Reuse real 0029 enrollment pattern, adding both 0023 immutable
    # create references before commit. No disabled validators.
    statements = _0029_bundle_statements(with_meter=True)
    old = re.findall(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", "\n".join(statements))
    ids = {value: str(uuid.uuid4()) for value in set(old)}
    account = ids[_ACCOUNT_0029]
    transfer = ids["88888888-8888-4888-8888-888888888888"]
    operation = ids["bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"]
    lock_privilege_checks.checked(s, "BEGIN; SET LOCAL search_path='';")
    for i, stmt in enumerate(statements):
        for src,dst in ids.items():
            stmt = stmt.replace(src,dst)
        if "INSERT INTO app.account_vault_transfers" in stmt:
            stmt = stmt.replace("'realtime_relay'", "'store_and_forward'").replace(f"{_INSTANT_0031} + interval '3600 seconds', 1", "NULL, 1").replace(", 1000, 1000,", f", {total}, {total},")
            stmt=stmt.replace("'vault_password', 900, 3600",f"'vault_password', {pairing_ttl}, 3600").replace(f"{_INSTANT_0031} + interval '900 seconds'",f"{_INSTANT_0031} + interval '{pairing_ttl} seconds'")
            stmt=stmt.replace("3600, 60, 'paired'",f"{received_ttl}, {promote_window}, 'paired'")
            lock_privilege_checks.checked(s,stmt)
            lock_privilege_checks.checked(s,f"INSERT INTO app.account_vault_transfer_operations VALUES('{account}','{operation}','{transfer}','create',1,{_INSTANT_0031});")
            lock_privilege_checks.checked(s,f"INSERT INTO app.account_operation_ledger_entries(account_id,operation_id,sequence,fingerprint,family,kind,outcome,resulting_generation,recorded_at) VALUES('{account}','{operation}',3,decode(repeat('04',32),'hex'),'vault_transfer','create','applied',1,{_INSTANT_0031});")
            lock_privilege_checks.checked(s,_0031_ledger_head_update(account,4,3))
            continue
        if not admit and ("INSERT INTO app.account_relay_admissions" in stmt or "INSERT INTO app.account_relay_admission_meters" in stmt or i == len(statements)-1):
            continue
        if i == len(statements)-1:
            stmt = stmt.replace("generation = 2",f"active_store_forward_transfer_id='{transfer}', generation = 2")
        lock_privilege_checks.checked(s,stmt)
    lock_privilege_checks.checked(s,"COMMIT;")
    return account,transfer


def relay_capacity_tests():
    """Real role/transaction checks for global capacity; no real config/data."""
    with fixture() as cid:
        cmd = psql(cid, "postgres")
        version = subprocess.check_output([*cmd, "-c", "SHOW server_version_num;"], text=True)
        require(170000 <= int(version) < 180000, "PG major must be 17")
        subprocess.run([*cmd, "-f", "-"], input=(DB / "bootstrap/0000_roles.sql").read_bytes(), check=True)
        run(cid, range(1, 41), final=False)
        with contextlib.closing(Session(cid, user="duetvault_app")) as s:
            s.send("SET search_path='';")
            print("0040 real PG17 fingerprint:", s.send(projection_checks.fingerprint_sql(DB)), flush=True)
            projection_checks.check_catalog(DB, s, version=40)
            require(s.send("SELECT count(*) FROM app.relay_storage_budget;") == ["0"], "0040 preseeded budget")
            require(s.send("""SELECT has_table_privilege('duetvault_app','app.relay_storage_budget','INSERT'),
                has_column_privilege('duetvault_app','app.relay_storage_budget','limit_bytes','UPDATE'),
                has_column_privilege('duetvault_app','app.relay_storage_budget','reserved_bytes','UPDATE'),
                has_table_privilege('duetvault_worker','app.relay_storage_budget','SELECT'),
                has_table_privilege('duetvault_worker','app.relay_storage_reservations','SELECT');""") == ["f|f|t|f|f"], "0040 capacity ACL")

        with contextlib.closing(Session(cid, user="duetvault_app", on_error_stop=False)) as a, contextlib.closing(Session(cid, user="duetvault_app", on_error_stop=False)) as b:
            for session in (a,b):
                lock_privilege_checks.checked(session,"\\set VERBOSITY verbose")
            first = relay_fixture_pair(a)
            second = relay_fixture_pair(b)
            def reserve(session, pair, amount):
                account,transfer=pair
                return session.send(f"INSERT INTO app.relay_storage_reservations VALUES('{account}','{transfer}',{amount},'reserved',1);")
            lock_privilege_checks.checked(a,"BEGIN;")
            reserve(a,first,60)
            require(any("55000" in err for err in a.errors),"missing budget accepted")
            lock_privilege_checks.checked(a,"ROLLBACK;")
            with contextlib.closing(Session(cid,user="postgres")) as owner:
                owner.send("SET ROLE duetvault_owner; INSERT INTO app.relay_storage_budget VALUES(true,100,10,0,1);")
            def begin(session):
                lock_privilege_checks.checked(session,"BEGIN;")
            def increment(session, amount):
                lock_privilege_checks.checked(session,f"UPDATE app.relay_storage_budget SET reserved_bytes=reserved_bytes+{amount},generation=generation+1 WHERE singleton;")
            begin(a)
            reserve(a,first,101)
            require(any("55000" in err for err in a.errors),"one byte over global cap allowed")
            lock_privilege_checks.checked(a,"ROLLBACK;")
            begin(a)
            reserve(a,first,60)
            require(not a.errors,"valid reservation rejected")
            increment(a,60)
            begin(b)
            bidder_pid = int(b.send("SELECT pg_backend_pid();")[0])
            owner_pid = int(a.send("SELECT pg_backend_pid();")[0])
            result = queue.SimpleQueue()
            started=threading.Event()
            def competitor():
                started.set()
                try:
                    reserve(b,second,60)
                    result.put(list(b.errors))
                except BaseException as exc:
                    result.put(exc)
            thread=threading.Thread(target=competitor)
            thread.start()
            require(started.wait(2),"competitor did not start")
            until = time.monotonic() + 2
            observed_wait = False
            while time.monotonic() < until:
                observed_wait = a.send(f"SELECT {owner_pid}=ANY(pg_blocking_pids({bidder_pid}));") == ["t"]
                if observed_wait or not result.empty():
                    break
                time.sleep(0.02)
            require(observed_wait and result.empty(),"global capacity did not serialize competitor")
            lock_privilege_checks.checked(a,"COMMIT;")
            thread.join(10)
            require(not thread.is_alive(),"capacity waiter stuck")
            errors=result.get()
            require(isinstance(errors,list) and any("55000" in err for err in errors),"concurrent overbooking allowed")
            lock_privilege_checks.checked(b,"ROLLBACK;")
            begin(b)
            reserve(b,second,40)
            require(not b.errors,"exact remaining cap rejected")
            increment(b,40)
            lock_privilege_checks.checked(b,"COMMIT;")
            require(a.send("SELECT reserved_bytes,generation FROM app.relay_storage_budget;")==["100|3"],"capacity counter not exact")
            begin(a)
            a.send(f"UPDATE app.relay_storage_reservations SET state='released',generation=2 WHERE account_id='{first[0]}' AND transfer_id='{first[1]}';")
            require(any("55000" in err for err in a.errors),"release before cleanup accepted")
            lock_privilege_checks.checked(a,"ROLLBACK;")
            # Ingress counts attempted wire bytes, not physical allocation.
            lock_privilege_checks.checked(a,f"UPDATE app.account_relay_admission_meters SET used_bytes=61,generation=2 WHERE account_id='{first[0]}' AND transfer_id='{first[1]}';")
            require(a.send(f"SELECT used_bytes,generation FROM app.account_relay_admission_meters WHERE account_id='{first[0]}' AND transfer_id='{first[1]}';")==["61|2"],"retry wire bytes incorrectly bounded by disk allocation")
            a.send("UPDATE app.relay_storage_budget SET limit_bytes=200,generation=generation+1 WHERE singleton;")
            require(any("42501" in err for err in a.errors),"app changed storage limit")
            with contextlib.closing(Session(cid,user="postgres",on_error_stop=False)) as owner:
                lock_privilege_checks.checked(owner,"SET ROLE duetvault_owner;")
                lock_privilege_checks.checked(owner,"\\set VERBOSITY verbose")
                owner.send("UPDATE app.relay_storage_budget SET limit_bytes=99,generation=generation+1 WHERE singleton;")
                require(any("55000" in err for err in owner.errors),"owner underfunded storage")
                lock_privilege_checks.checked(owner,"UPDATE app.relay_storage_budget SET limit_bytes=120,pg_margin_bytes=11,generation=generation+1 WHERE singleton;")
                require(owner.send("SELECT limit_bytes,pg_margin_bytes,reserved_bytes,generation FROM app.relay_storage_budget;")==["120|11|100|4"],"owner resize changed reservations")
                lock_privilege_checks.checked(owner,"UPDATE app.relay_storage_budget SET limit_bytes=100,generation=generation+1 WHERE singleton;")
            # Standalone counter decrease cannot commit without reservation release.
            begin(a)
            increment(a,-1)
            a.send("COMMIT;")
            require(any("55000" in err for err in a.errors),"unbundled counter drift committed")
            require(a.send("SELECT reserved_bytes,generation FROM app.relay_storage_budget;")==["100|5"],"rejected update changed global counter")
            # A terminal cancellation of a paired transfer with zero durable
            # payload (not_required) still needs the app's separate absence
            # proof; in this SQL fixture no file was ever created. Commit the
            # genuine 0023 operation reference and 0024 slot release together.
            account,transfer = second
            operation = str(uuid.uuid4())
            begin(b)
            lock_privilege_checks.checked(b,f"UPDATE app.account_vault_transfers SET phase='cancelled',generation=2,last_event_at={_INSTANT_0031},last_operation_id='{operation}',last_operation_kind='cancel',last_operation_reason='user_cancelled',last_operation_actor_device_id=source_device_id WHERE account_id='{account}' AND transfer_id='{transfer}';")
            lock_privilege_checks.checked(b,f"INSERT INTO app.account_vault_transfer_operations VALUES('{account}','{operation}','{transfer}','cancel',2,{_INSTANT_0031});")
            lock_privilege_checks.checked(b,f"INSERT INTO app.account_operation_ledger_entries(account_id,operation_id,sequence,fingerprint,family,kind,outcome,resulting_generation,recorded_at) VALUES('{account}','{operation}',4,decode(repeat('05',32),'hex'),'vault_transfer','cancel','applied',2,{_INSTANT_0031});")
            lock_privilege_checks.checked(b,_0031_ledger_head_update(account,5,4))
            lock_privilege_checks.checked(b,f"UPDATE app.account_relay_admission_ledgers SET active_store_forward_transfer_id=NULL,generation=3 WHERE account_id='{account}';")
            lock_privilege_checks.checked(b,f"UPDATE app.relay_storage_reservations SET state='released',generation=2 WHERE account_id='{account}' AND transfer_id='{transfer}';")
            increment(b,-40)
            lock_privilege_checks.checked(b,"COMMIT;")
        with contextlib.closing(Session(cid,user="duetvault_app",on_error_stop=False)) as reopened:
            lock_privilege_checks.checked(reopened,"\\set VERBOSITY verbose")
            require(reopened.send("SELECT reserved_bytes,generation FROM app.relay_storage_budget;")==["60|6"],"terminal capacity release lost after reconnect")
            require(reopened.send(f"SELECT state,generation FROM app.relay_storage_reservations WHERE account_id='{account}' AND transfer_id='{transfer}';")==["released|2"],"released reservation lost")
            reopened.send(f"UPDATE app.account_relay_admission_meters SET used_bytes=1,generation=2 WHERE account_id='{account}' AND transfer_id='{transfer}';")
            require(any("55000" in err for err in reopened.errors),"released meter allowed another spend")
            reopened.send(f"UPDATE app.relay_storage_reservations SET state='reserved',generation=1 WHERE account_id='{account}' AND transfer_id='{transfer}';")
            require(any("55000" in err for err in reopened.errors),"released capacity reactivated")
            reopened.send(f"UPDATE app.relay_storage_reservations SET state='released',generation=2 WHERE account_id='{account}' AND transfer_id='{transfer}';")
            require(any("55000" in err for err in reopened.errors),"released capacity released twice")
            require(reopened.send("SELECT reserved_bytes,generation FROM app.relay_storage_budget;")==["60|6"],"denied writes changed capacity")
        print("0040 real capacity checks: role ACL/empty config, cap+1, observed two-account lock, exact cap, cleanup precondition, separate wire meter, owner resize, atomic sum, terminal release/reconnect, no reactivation/double release",flush=True)


def relay_layout_tests():
    """Immutable fake layout through the real PG17 app role and guards."""
    with fixture() as cid:
        cmd=psql(cid,"postgres")
        version=subprocess.check_output([*cmd,"-c","SHOW server_version_num;"],text=True)
        require(170000<=int(version)<180000,"PG major must be 17")
        subprocess.run([*cmd,"-f","-"],input=(DB/"bootstrap/0000_roles.sql").read_bytes(),check=True)
        run(cid,range(1,42),final=False)
        with contextlib.closing(Session(cid,user="duetvault_app",on_error_stop=False)) as app:
            lock_privilege_checks.checked(app,"\\set VERBOSITY sqlstate")
            lock_privilege_checks.checked(app,"SET search_path='';")
            print("0041 real PG17 fingerprint:",app.send(projection_checks.fingerprint_sql(DB)),flush=True)
            projection_checks.check_catalog(DB,app,version=41)
            require(app.send("SELECT count(*) FROM app.relay_upload_layout_limits;")==["0"],"0041 seeded layout policy")
            require(app.send("""SELECT has_table_privilege('duetvault_app','app.relay_upload_layout_limits','INSERT'),
                has_table_privilege('duetvault_app','app.relay_upload_layout_limits','UPDATE'),
                has_table_privilege('duetvault_app','app.relay_upload_packages','INSERT'),
                has_table_privilege('duetvault_app','app.relay_upload_packages','UPDATE,DELETE'),
                has_table_privilege('duetvault_app','app.relay_upload_objects','INSERT'),
                has_table_privilege('duetvault_app','app.relay_upload_objects','UPDATE,DELETE'),
                has_table_privilege('duetvault_worker','app.relay_upload_objects','SELECT');""")==["f|f|t|f|t|f|f"],"0041 exact layout ACL")
            first=relay_fixture_pair(app); second=relay_fixture_pair(app)
            with contextlib.closing(Session(cid,user="postgres")) as owner:
                owner.send("SET ROLE duetvault_owner; INSERT INTO app.relay_storage_budget VALUES(true,10000,100,0,1);")
            for (account,transfer),allocation in [(first,2000),(second,1000)]:
                lock_privilege_checks.checked(app,"BEGIN;")
                lock_privilege_checks.checked(app,f"INSERT INTO app.relay_storage_reservations VALUES('{account}','{transfer}',{allocation},'reserved',1);")
                lock_privilege_checks.checked(app,f"UPDATE app.relay_storage_budget SET reserved_bytes=reserved_bytes+{allocation},generation=generation+1 WHERE singleton;")
                lock_privilege_checks.checked(app,"COMMIT;")
            def package(pair, total=1000,objects=2,parts=5,chunk=256,attempts=12,inodes=7,egress_metadata=0):
                account,transfer=pair
                return f"INSERT INTO app.relay_upload_packages VALUES('{account}','{transfer}',{total},{objects},{parts},{chunk},{attempts},{inodes},{egress_metadata});"
            def obj(pair,kind,size,ordinal,object_id=None):
                account,transfer=pair
                id=object_id or str(uuid.uuid4())
                return f"INSERT INTO app.relay_upload_objects VALUES('{account}','{transfer}','{id}','{kind}',{size},decode(repeat('01',32),'hex'),{ordinal});"
            def reject(statement,state="55000"):
                lock_privilege_checks.checked(app,"BEGIN;")
                app.send(statement)
                require(any(state in e for e in app.errors),"0041 invalid statement accepted")
                lock_privilege_checks.checked(app,"ROLLBACK;")
            reject(package(first)) # no explicit layout config
            with contextlib.closing(Session(cid,user="postgres")) as owner:
                owner.send("SET ROLE duetvault_owner; INSERT INTO app.relay_upload_layout_limits VALUES(true,256,3,8,12,1,1,1);")
            reject("UPDATE app.relay_upload_layout_limits SET chunk_bytes=128;","42501")
            for stmt in (package(first,total=1001),package(first,chunk=128),package(first,objects=4),package(first,parts=9),package(first,inodes=6),package(first,attempts=13),package(first,egress_metadata=800),package(second)):
                reject(stmt)
            # Missing object and wrong exact byte/part sums must fail at the
            # deferred validator, not merely an immediate CHECK.
            for pkg,objects in [(package(first),[]),
                (package(first),[obj(first,"key_package",100,1),obj(first,"ciphertext_file",901,2)]),
                (package(first,parts=4),[obj(first,"key_package",100,1),obj(first,"ciphertext_file",900,2)]),
                (package(first),[obj(first,"ciphertext_file",100,1),obj(first,"ciphertext_file",900,2)])]:
                lock_privilege_checks.checked(app,"BEGIN;")
                lock_privilege_checks.checked(app,pkg)
                for statement in objects:
                    lock_privilege_checks.checked(app,statement)
                app.send("COMMIT;")
                require(any("55000" in e for e in app.errors),"0041 incomplete package committed")
                require(app.send("SELECT count(*) FROM app.relay_upload_packages;")==["0"],"invalid package survived rollback")
            lock_privilege_checks.checked(app,"BEGIN;")
            lock_privilege_checks.checked(app,package(first))
            lock_privilege_checks.checked(app,obj(first,"key_package",100,1))
            app.send(obj(first,"key_package",900,2))
            require(any("23505" in e for e in app.errors),"0041 second key package accepted")
            lock_privilege_checks.checked(app,"ROLLBACK;")
            for ordinal,code in [(1,"23505"),(3,"55000"),(0,"23514")]:
                lock_privilege_checks.checked(app,"BEGIN;")
                lock_privilege_checks.checked(app,package(first))
                lock_privilege_checks.checked(app,obj(first,"key_package",100,1))
                app.send(obj(first,"ciphertext_file",900,ordinal))
                require(any(code in e for e in app.errors),"invalid ordinal accepted")
                lock_privilege_checks.checked(app,"ROLLBACK;")
            lock_privilege_checks.checked(app,"BEGIN;")
            lock_privilege_checks.checked(app,package(first))
            lock_privilege_checks.checked(app,obj(first,"key_package",100,1))
            lock_privilege_checks.checked(app,obj(first,"ciphertext_file",900,2))
            lock_privilege_checks.checked(app,"SET CONSTRAINTS app.trg_relay_upload_packages_valid IMMEDIATE;")
            app.send(obj(first,"ciphertext_file",1,3))
            require(any("55000" in e for e in app.errors),"appended object after immediate validation")
            lock_privilege_checks.checked(app,"ROLLBACK;")
            lock_privilege_checks.checked(app,"BEGIN;")
            lock_privilege_checks.checked(app,package(first))
            lock_privilege_checks.checked(app,obj(first,"key_package",100,1))
            lock_privilege_checks.checked(app,obj(first,"ciphertext_file",900,2))
            lock_privilege_checks.checked(app,"COMMIT;")
            # Parent is immutable and no later transaction may append a child.
            reject(obj(first,"ciphertext_file",1,3))
            reject("UPDATE app.relay_upload_packages SET total_bytes=1001;","42501")
            reject("DELETE FROM app.relay_upload_objects;","42501")
        with contextlib.closing(Session(cid,user="duetvault_worker",on_error_stop=False)) as worker:
            lock_privilege_checks.checked(worker,"\\set VERBOSITY sqlstate")
            worker.send("SELECT count(*) FROM app.relay_upload_objects;")
            require(any("42501" in e for e in worker.errors),"worker can read layout")
        with contextlib.closing(Session(cid,user="duetvault_app")) as reopened:
            require(reopened.send("SELECT total_bytes,object_count,part_count,chunk_bytes,attempt_limit,allocated_inodes FROM app.relay_upload_packages;")==["1000|2|5|256|12|7"],"durable layout lost or changed")
            require(reopened.send("SELECT count(*),sum(expected_bytes),count(*) FILTER(WHERE kind='key_package') FROM app.relay_upload_objects;")==["2|1000|1"],"durable objects lost or changed")
        # A large immutable declaration must run precisely one deferred
        # aggregate on its parent, with bounded ordinals on each child.
        with contextlib.closing(Session(cid,user="duetvault_app",on_error_stop=False)) as app:
            lock_privilege_checks.checked(app,"\\set VERBOSITY sqlstate")
            n=8000
            large=relay_fixture_pair(app,total=n)
            with contextlib.closing(Session(cid,user="postgres")) as owner:
                owner.send("SET ROLE duetvault_owner; UPDATE app.relay_storage_budget SET limit_bytes=100000,generation=generation+1 WHERE singleton; UPDATE app.relay_upload_layout_limits SET max_objects=8000,max_parts=8000,max_attempts=8000 WHERE singleton;")
            account,transfer=large
            allocation=n+256+3*n
            require(app.send("SELECT count(*) FROM pg_trigger WHERE tgrelid IN ('app.relay_upload_packages'::regclass,'app.relay_upload_objects'::regclass) AND tgdeferrable AND NOT tgisinternal;")==["1"],"0041 repeated deferred aggregate")
            lock_privilege_checks.checked(app,"BEGIN;")
            lock_privilege_checks.checked(app,f"INSERT INTO app.relay_storage_reservations VALUES('{account}','{transfer}',{allocation},'reserved',1);")
            lock_privilege_checks.checked(app,f"UPDATE app.relay_storage_budget SET reserved_bytes=reserved_bytes+{allocation},generation=generation+1 WHERE singleton;")
            lock_privilege_checks.checked(app,package(large,total=n,objects=n,parts=n,attempts=n,inodes=n+2))
            started=time.monotonic()
            lock_privilege_checks.checked(app,f"INSERT INTO app.relay_upload_objects SELECT '{account}'::uuid,'{transfer}'::uuid,pg_catalog.gen_random_uuid(),CASE WHEN i=1 THEN 'key_package' ELSE 'ciphertext_file' END,1,decode(repeat('01',32),'hex'),i FROM generate_series(1,{n}) AS i;")
            inserted=time.monotonic()-started
            started=time.monotonic()
            lock_privilege_checks.checked(app,"COMMIT;")
            committed=time.monotonic()-started
            require(app.send(f"SELECT count(*),sum(expected_bytes),min(ordinal),max(ordinal),count(*) FILTER(WHERE kind='key_package') FROM app.relay_upload_objects WHERE account_id='{account}' AND transfer_id='{transfer}';")==[f"{n}|{n}|1|{n}|1"],"large layout exact inventory")
            print(f"0041 large fake package: {n} objects; insert={inserted:.3f}s; commit={committed:.3f}s; one deferred parent aggregate",flush=True)
        print("0041 real layout checks: owner-only config/ACL, exact authority and resource bounds, deferred byte/count/key invariants, one key, same-tx child fence, immutable rows/reconnect",flush=True)


def relay_attempt_tests():
    """Real PG17 durable attempt and prefix checks, synthetic fixtures only."""
    with fixture() as cid:
        cmd=psql(cid,"postgres")
        version=subprocess.check_output([*cmd,"-c","SHOW server_version_num;"],text=True)
        require(170000<=int(version)<180000,"PG major must be 17")
        subprocess.run([*cmd,"-f","-"],input=(DB/"bootstrap/0000_roles.sql").read_bytes(),check=True)
        run(cid,range(1,43),final=False)
        with contextlib.closing(Session(cid,user="duetvault_app",on_error_stop=False)) as a, contextlib.closing(Session(cid,user="duetvault_app",on_error_stop=False)) as b:
            for app in (a,b):
                lock_privilege_checks.checked(app,"\\set VERBOSITY sqlstate")
                lock_privilege_checks.checked(app,"SET search_path='';")
            print("0042 real PG17 fingerprint:",a.send(projection_checks.fingerprint_sql(DB)),flush=True)
            projection_checks.check_catalog(DB,a,version=42)
            require(a.send("SELECT has_table_privilege('duetvault_app','app.relay_upload_attempts','DELETE'), has_column_privilege('duetvault_app','app.relay_upload_attempts','reserved_bytes','UPDATE'), has_column_privilege('duetvault_app','app.relay_upload_attempts','state','UPDATE'), has_table_privilege('duetvault_worker','app.relay_upload_attempts','SELECT');")==["f|f|t|f"],"0042 attempt ACL")
            account,transfer=relay_fixture_pair(a)
            with contextlib.closing(Session(cid,user="postgres")) as owner:
                owner.send("SET ROLE duetvault_owner; INSERT INTO app.relay_storage_budget VALUES(true,10000,100,0,1); INSERT INTO app.relay_upload_layout_limits VALUES(true,256,3,5,5,1,1,1);")
            key=str(uuid.uuid4()); file=str(uuid.uuid4()); part=str(uuid.uuid4()); filepart=str(uuid.uuid4())
            initial=str(uuid.uuid4()); retry=str(uuid.uuid4()); fileattempt=str(uuid.uuid4()); competing=str(uuid.uuid4()); fence=str(uuid.uuid4())
            def checked(app,sql): return lock_privilege_checks.checked(app,sql)
            def begin(app): checked(app,"BEGIN;")
            def reject(app,sql,state="55000"):
                app.send(sql)
                require(any(state in e for e in app.errors),"0042 invalid statement accepted: expected SQLSTATE "+state)
            def meter(app,used,generation): checked(app,f"UPDATE app.account_relay_admission_meters SET used_bytes={used},generation={generation} WHERE account_id='{account}' AND transfer_id='{transfer}';")
            def add_part(app,pid,oid,offset,length): checked(app,f"INSERT INTO app.relay_upload_parts VALUES('{account}','{transfer}','{pid}','{oid}',{offset},{length},decode(repeat('05',32),'hex'),'pending',1);")
            def attempt_sql(pid,aid,length,kind): return f"INSERT INTO app.relay_upload_attempts VALUES('{account}','{transfer}','{pid}','{aid}','{fence}',{length},'{kind}','reserved',1);"
            def attempt_state(app,aid,state): checked(app,f"UPDATE app.relay_upload_attempts SET state='{state}',generation=2 WHERE account_id='{account}' AND transfer_id='{transfer}' AND attempt_id='{aid}';")
            def state(app): return app.send(f"SELECT used_bytes::text,generation FROM app.account_relay_admission_meters WHERE account_id='{account}' AND transfer_id='{transfer}';")
            def operation(app,kind,phase,generation,seq,ledger_generation,reason="NULL"):
                oid=str(uuid.uuid4())
                checked(app,f"UPDATE app.account_vault_transfers SET phase='{phase}',generation={generation},last_event_at={_INSTANT_0031},last_operation_id='{oid}',last_operation_kind='{kind}',last_operation_reason={reason},last_operation_actor_device_id=source_device_id WHERE account_id='{account}' AND transfer_id='{transfer}';")
                checked(app,f"INSERT INTO app.account_vault_transfer_operations VALUES('{account}','{oid}','{transfer}','{kind}',{generation},{_INSTANT_0031});")
                checked(app,f"INSERT INTO app.account_operation_ledger_entries(account_id,operation_id,sequence,fingerprint,family,kind,outcome,resulting_generation,recorded_at) VALUES('{account}','{oid}',{seq},decode(repeat('06',32),'hex'),'vault_transfer','{kind}','applied',{generation},{_INSTANT_0031});")
                checked(app,_0031_ledger_head_update(account,ledger_generation,seq))
            begin(a)
            checked(a,f"INSERT INTO app.relay_storage_reservations VALUES('{account}','{transfer}',2000,'reserved',1);")
            checked(a,"UPDATE app.relay_storage_budget SET reserved_bytes=2000,generation=2 WHERE singleton;")
            checked(a,f"INSERT INTO app.relay_upload_packages VALUES('{account}','{transfer}',1000,2,5,256,5,7);")
            checked(a,f"INSERT INTO app.relay_upload_objects VALUES('{account}','{transfer}','{key}','key_package',100,decode(repeat('01',32),'hex'),1),('{account}','{transfer}','{file}','ciphertext_file',900,decode(repeat('01',32),'hex'),2);")
            operation(a,"begin_transfer","transferring",2,4,5)
            checked(a,f"INSERT INTO app.relay_upload_progress VALUES('{account}','{transfer}','{key}',0,1,NULL),('{account}','{transfer}','{file}',0,1,NULL);")
            checked(a,"COMMIT;")
            begin(a);meter(a,100,2);reject(a,"COMMIT;");require(state(a)==["0|1"],"unbundled spend committed")
            begin(a);add_part(a,part,key,0,100);reject(a,"COMMIT;")
            require(a.send("SELECT count(*) FROM app.relay_upload_parts;")==["0"],"part without attempt committed")
            begin(a);add_part(a,part,key,0,100);checked(a,attempt_sql(part,initial,100,"initial"));reject(a,"COMMIT;")
            require(state(a)==["0|1"],"unmetered attempt committed")
            begin(a);add_part(a,part,key,0,100);reject(a,attempt_sql(part,initial,100,"retry"));checked(a,"ROLLBACK;")
            begin(a);add_part(a,part,key,0,100);checked(a,attempt_sql(part,initial,100,"initial"));meter(a,100,2);checked(a,"COMMIT;")
            begin(a);attempt_state(a,initial,"aborted");checked(a,"COMMIT;")
            require(state(a)==["100|2"],"aborted reservation refunded")
            begin(a);checked(a,attempt_sql(part,retry,100,"retry"));meter(a,200,3);checked(a,"COMMIT;")
            begin(a);attempt_state(a,retry,"committed");reject(a,"COMMIT;")
            require(state(a)==["200|3"],"failed outcome changed spent meter")
            begin(a);attempt_state(a,retry,"committed")
            checked(a,f"UPDATE app.relay_upload_parts SET state='committed',generation=2 WHERE account_id='{account}' AND transfer_id='{transfer}' AND part_id='{part}';")
            checked(a,f"UPDATE app.relay_upload_progress SET committed_bytes=100,generation=2,last_part_id='{part}' WHERE account_id='{account}' AND transfer_id='{transfer}' AND object_id='{key}';")
            checked(a,"COMMIT;")
            require(a.send(f"SELECT committed_bytes,generation FROM app.relay_upload_progress WHERE object_id='{key}';")==["100|2"],"commit did not advance exact prefix")
            begin(a);reject(a,attempt_sql(part,str(uuid.uuid4()),100,"retry"));checked(a,"ROLLBACK;")
            begin(a);reject(a,f"INSERT INTO app.relay_upload_parts VALUES('{account}','{transfer}','{filepart}','{file}',256,256,decode(repeat('05',32),'hex'),'pending',1);");checked(a,"ROLLBACK;")
            # Two real connections contend for one pending writer; wait is
            # observed in PostgreSQL, not inferred from a timed delay alone.
            begin(a);add_part(a,filepart,file,0,256);checked(a,attempt_sql(filepart,fileattempt,256,"initial"));meter(a,456,4)
            begin(b);pid=int(b.send("SELECT pg_backend_pid();")[0]);owner=int(a.send("SELECT pg_backend_pid();")[0]);result=queue.SimpleQueue()
            def contender():
                try:
                    b.send(attempt_sql(filepart,competing,256,"retry"));result.put(list(b.errors))
                except BaseException as exc: result.put(exc)
            thread=threading.Thread(target=contender);thread.start();until=time.monotonic()+2;waited=False
            while time.monotonic()<until:
                waited=a.send(f"SELECT {owner}=ANY(pg_blocking_pids({pid}));")==["t"]
                if waited or not result.empty():break
                time.sleep(.02)
            require(waited and result.empty(),"0042 missing writer serialization")
            checked(a,"COMMIT;");thread.join(10);require(not thread.is_alive(),"writer waiter stuck")
            errors=result.get();require(isinstance(errors,list) and any("23505" in e for e in errors),"second reserved writer accepted")
            checked(b,"ROLLBACK;")
            require(state(a)==["456|4"],"contender consumed meter")
            # Fake operational attempt limit exactly five. Repeated aborted
            # attempts consume budget, and a sixth is rejected before mint.
            newer=str(uuid.uuid4()); newest=str(uuid.uuid4())
            begin(a);attempt_state(a,fileattempt,"aborted");checked(a,"COMMIT;")
            begin(a);checked(a,attempt_sql(filepart,newer,256,"retry"));meter(a,712,5);checked(a,"COMMIT;")
            begin(a);attempt_state(a,newer,"aborted");checked(a,"COMMIT;")
            begin(a);checked(a,attempt_sql(filepart,newest,256,"retry"));meter(a,968,6);checked(a,"COMMIT;")
            begin(a);reject(a,attempt_sql(filepart,str(uuid.uuid4()),256,"retry"));checked(a,"ROLLBACK;")
            require(state(a)==["968|6"],"attempt limit denial changed meter")
            # Cancel real transfer and release admission slot; synthetic
            # fixture has no physical file despite journal spends. 0040 would
            # allow terminal not_required, but 0042 denies outstanding writer.
            begin(a);operation(a,"cancel","cancelled",3,5,6,"'user_cancelled'")
            checked(a,f"UPDATE app.account_relay_admission_ledgers SET active_store_forward_transfer_id=NULL,generation=3 WHERE account_id='{account}';")
            checked(a,"COMMIT;")
            begin(a);reject(a,f"UPDATE app.relay_storage_reservations SET state='released',generation=2 WHERE account_id='{account}' AND transfer_id='{transfer}';");checked(a,"ROLLBACK;")
            begin(a);attempt_state(a,newest,"aborted")
            checked(a,f"UPDATE app.relay_storage_reservations SET state='released',generation=2 WHERE account_id='{account}' AND transfer_id='{transfer}';")
            checked(a,"UPDATE app.relay_storage_budget SET reserved_bytes=0,generation=3 WHERE singleton;");checked(a,"COMMIT;")
            require(state(a)==["968|6"],"cleanup refunded ingress")
        with contextlib.closing(Session(cid,user="duetvault_app")) as reopened:
            require(reopened.send("SELECT reserved_bytes,generation FROM app.relay_storage_budget;")==["0|3"],"release lost after reconnect")
            require(reopened.send("SELECT count(*),sum(reserved_bytes),count(*) FILTER(WHERE state='aborted') FROM app.relay_upload_attempts;")==["5|968|4"],"attempt history lost")
            require(reopened.send("SELECT count(*) FROM app.relay_upload_parts WHERE state='committed';")==["1"],"prefix commit history lost")
        with contextlib.closing(Session(cid,user="duetvault_worker",on_error_stop=False)) as worker:
            lock_privilege_checks.checked(worker,"\\set VERBOSITY sqlstate")
            worker.send("SELECT count(*) FROM app.relay_upload_attempts;")
            require(any("42501" in e for e in worker.errors),"worker can read journal")
        # Cross-slice regression from #99: the fifth 256-byte attempt
        # consumes 1280 wire bytes while the real layout needs only 1268
        # physical bytes. Preserve the 0024 cap and the five-attempt limit.
        with contextlib.closing(Session(cid,user="duetvault_app",on_error_stop=False)) as a:
            lock_privilege_checks.checked(a,"\\set VERBOSITY sqlstate")
            account,transfer=relay_fixture_pair(a)
            key=str(uuid.uuid4());file=str(uuid.uuid4());part=str(uuid.uuid4());fence=str(uuid.uuid4())
            begin(a)
            checked(a,f"INSERT INTO app.relay_storage_reservations VALUES('{account}','{transfer}',1268,'reserved',1);")
            checked(a,"UPDATE app.relay_storage_budget SET reserved_bytes=1268,generation=generation+1 WHERE singleton;")
            checked(a,f"INSERT INTO app.relay_upload_packages VALUES('{account}','{transfer}',1000,2,5,256,5,7,0);")
            checked(a,f"INSERT INTO app.relay_upload_objects VALUES('{account}','{transfer}','{key}','key_package',100,decode(repeat('01',32),'hex'),1),('{account}','{transfer}','{file}','ciphertext_file',900,decode(repeat('01',32),'hex'),2);")
            operation(a,"begin_transfer","transferring",2,4,5)
            checked(a,f"INSERT INTO app.relay_upload_progress VALUES('{account}','{transfer}','{key}',0,1,NULL),('{account}','{transfer}','{file}',0,1,NULL);")
            checked(a,"COMMIT;")
            for i in range(1,6):
                aid=str(uuid.uuid4())
                begin(a)
                if i==1: add_part(a,part,file,0,256)
                checked(a,attempt_sql(part,aid,256,"initial" if i==1 else "retry"))
                meter(a,i*256,i+1)
                checked(a,"COMMIT;")
                begin(a)
                attempt_state(a,aid,"aborted" if i<5 else "committed")
                if i==5:
                    checked(a,f"UPDATE app.relay_upload_parts SET state='committed',generation=2 WHERE account_id='{account}' AND transfer_id='{transfer}' AND part_id='{part}';")
                    checked(a,f"UPDATE app.relay_upload_progress SET committed_bytes=256,generation=2,last_part_id='{part}' WHERE account_id='{account}' AND transfer_id='{transfer}' AND object_id='{file}';")
                checked(a,"COMMIT;")
                require(state(a)==[f"{i*256}|{i+1}"],"wire retry was refunded or disk-capped")
            require(a.send(f"SELECT allocation_bytes FROM app.relay_storage_reservations WHERE account_id='{account}' AND transfer_id='{transfer}';")==["1268"],"disk reservation changed with retries")
            begin(a);reject(a,attempt_sql(part,str(uuid.uuid4()),256,"retry"));checked(a,"ROLLBACK;")
            require(state(a)==["1280|6"],"sixth denied attempt mutated meter")
        with contextlib.closing(Session(cid,user="duetvault_app")) as reopened:
            require(state(reopened)==["1280|6"],"wire retry spend lost on reconnect")
            require(reopened.send(f"SELECT count(*),sum(reserved_bytes),count(*) FILTER(WHERE state='aborted') FROM app.relay_upload_attempts WHERE account_id='{account}' AND transfer_id='{transfer}';")==["5|1280|4"],"wire retry history drift")
            require(reopened.send(f"SELECT committed_bytes FROM app.relay_upload_progress WHERE object_id='{file}';")==["256"],"fifth attempt did not commit prefix")
        print("0042 cross-slice retry regression: 5x256 wire=1280 > 1268 physical, fifth committed, no refund, exact reconnect",flush=True)
        print("0042 real attempt journal: atomic meter/attempt, no refund, retry classification, exact prefix, observed two-session writer lock, attempt-limit boundary, terminal drain gate, worker ACL and reconnect",flush=True)


def relay_egress_smoke():
    """Draft PG17 apply and exact observed catalog, fake disposable DB only."""
    with fixture() as cid:
        cmd=psql(cid,"postgres")
        version=subprocess.check_output([*cmd,"-c","SHOW server_version_num;"],text=True)
        require(170000<=int(version)<180000,"PG major must be 17")
        subprocess.run([*cmd,"-f","-"],input=(DB/"bootstrap/0000_roles.sql").read_bytes(),check=True)
        run(cid,range(1,44),final=False)
        with contextlib.closing(Session(cid,user="duetvault_app")) as s:
            print("0043 real PG17 fingerprint:",s.send(projection_checks.fingerprint_sql(DB)),flush=True)
            print("0043 inventory:",s.send("SELECT count(*),count(*) FILTER(WHERE has_table_privilege('duetvault_app',oid,'SELECT')),count(*) FILTER(WHERE has_table_privilege('duetvault_app',oid,'INSERT')) FROM pg_class WHERE relnamespace='app'::regnamespace AND relkind='r';"),s.send("SELECT count(*) FROM pg_proc WHERE pronamespace='app'::regnamespace;"),s.send("SELECT (SELECT count(*) FROM pg_class WHERE relnamespace='app'::regnamespace AND relkind='i'),(SELECT count(*) FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid WHERE c.relnamespace='app'::regnamespace AND NOT t.tgisinternal);"),flush=True)
            require(s.send("SELECT count(*) FROM app.relay_egress_allowances;")==["0"],"0043 seeded policy")
            require(s.send("SELECT has_table_privilege('duetvault_app','app.relay_egress_allowances','INSERT'),has_table_privilege('duetvault_worker','app.relay_egress_readers','SELECT');")==["f|f"],"0043 allowance or worker ACL")

def relay_egress_tests():
    """Real role/transaction egress checks; fake provisioned policy, no route/PoP."""
    with fixture() as cid:
        cmd=psql(cid,"postgres")
        require(170000<=int(subprocess.check_output([*cmd,"-c","SHOW server_version_num;"],text=True))<180000,"PG major must be 17")
        subprocess.run([*cmd,"-f","-"],input=(DB / "bootstrap/0000_roles.sql").read_bytes(),check=True)
        run(cid,range(1,44),final=False)
        with contextlib.closing(Session(cid,user="duetvault_app",on_error_stop=False)) as a, contextlib.closing(Session(cid,user="duetvault_app",on_error_stop=False)) as b:
            def checked(s,sql): return lock_privilege_checks.checked(s,sql)
            def reject(s,sql,code="55000"):
                s.send(sql);require(any(code in err for err in s.errors),"0043 invalid statement accepted: expected SQLSTATE "+code)
            def begin(s): checked(s,"BEGIN;")
            for app in (a,b):
                checked(app,"\\set VERBOSITY sqlstate");checked(app,"SET search_path='';")
            with contextlib.closing(Session(cid,user="postgres")) as owner:
                owner.send("SET ROLE duetvault_owner; INSERT INTO app.relay_storage_budget VALUES(true,10000,100,0,1); INSERT INTO app.relay_upload_layout_limits VALUES(true,256,2,5,5,1,1,1);")
            def op(s,pair,kind,phase,generation,seq,ledger_generation,extra="",actor="source_device_id",instant=_INSTANT_0031):
                account,transfer=pair;oid=str(uuid.uuid4())
                checked(s,f"UPDATE app.account_vault_transfers SET phase='{phase}',generation={generation},last_event_at={instant},last_operation_id='{oid}',last_operation_kind='{kind}',last_operation_actor_device_id={actor}{extra} WHERE account_id='{account}' AND transfer_id='{transfer}';")
                checked(s,f"INSERT INTO app.account_vault_transfer_operations VALUES('{account}','{oid}','{transfer}','{kind}',{generation},{instant});")
                checked(s,f"INSERT INTO app.account_operation_ledger_entries(account_id,operation_id,sequence,fingerprint,family,kind,outcome,resulting_generation,recorded_at) VALUES('{account}','{oid}',{seq},decode(repeat('06',32),'hex'),'vault_transfer','{kind}','applied',{generation},{instant});")
                checked(s,_0031_ledger_head_update(account,ledger_generation,seq).replace(_INSTANT_0031,instant))
            def fixture_stored(s,cto02=False):
                pair=relay_fixture_pair(s,pairing_ttl=3 if cto02 else 900); account,transfer=pair; key=str(uuid.uuid4());f=str(uuid.uuid4())
                begin(s)
                allocation,attempts,metadata=(1500,26,104) if cto02 else (1308,5,40)
                checked(s,f"INSERT INTO app.relay_storage_reservations VALUES('{account}','{transfer}',{allocation},'reserved',1);")
                checked(s,f"UPDATE app.relay_storage_budget SET reserved_bytes=reserved_bytes+{allocation},generation=generation+1 WHERE singleton;")
                checked(s,f"INSERT INTO app.relay_upload_packages VALUES('{account}','{transfer}',1000,2,5,256,{attempts},7,{metadata});")
                checked(s,f"INSERT INTO app.relay_upload_objects VALUES('{account}','{transfer}','{key}','key_package',1,decode(repeat('01',32),'hex'),1),('{account}','{transfer}','{f}','ciphertext_file',999,decode(repeat('01',32),'hex'),2);")
                op(s,pair,"begin_transfer","transferring",2,4,5)
                checked(s,f"INSERT INTO app.relay_upload_progress VALUES('{account}','{transfer}','{key}',0,1,NULL),('{account}','{transfer}','{f}',0,1,NULL);")
                checked(s,"COMMIT;")
                if cto02:
                    # Pairing has elapsed, but upload is still open; use real
                    # clock and real commit rather than forged time.
                    checked(s,"SELECT pg_sleep(4.2);")
                    require(s.send(f"SELECT clock_timestamp()>=pairing_deadline AND clock_timestamp()<created_at+interval '86400 seconds' FROM app.account_vault_transfers WHERE account_id='{account}' AND transfer_id='{transfer}';")==["t"],"pairing/24h axes not separated")
                wire=0
                for i,(obj,offset,length,prefix_gen) in enumerate([(key,0,1,2),(f,0,256,2),(f,256,256,3),(f,512,256,4),(f,768,231,5)],start=2):
                    part,attempt,fence=(str(uuid.uuid4()) for _ in range(3));wire+=length
                    begin(s);checked(s,f"INSERT INTO app.relay_upload_parts VALUES('{account}','{transfer}','{part}','{obj}',{offset},{length},decode(repeat('05',32),'hex'),'pending',1);")
                    checked(s,f"INSERT INTO app.relay_upload_attempts VALUES('{account}','{transfer}','{part}','{attempt}','{fence}',{length},'initial','reserved',1);")
                    checked(s,f"UPDATE app.account_relay_admission_meters SET used_bytes={wire},generation={i} WHERE account_id='{account}' AND transfer_id='{transfer}';");checked(s,"COMMIT;")
                    begin(s);checked(s,f"UPDATE app.relay_upload_attempts SET state='committed',generation=2 WHERE account_id='{account}' AND transfer_id='{transfer}' AND attempt_id='{attempt}';")
                    checked(s,f"UPDATE app.relay_upload_parts SET state='committed',generation=2 WHERE account_id='{account}' AND transfer_id='{transfer}' AND part_id='{part}';")
                    checked(s,f"UPDATE app.relay_upload_progress SET committed_bytes={offset+length},generation={prefix_gen},last_part_id='{part}' WHERE account_id='{account}' AND transfer_id='{transfer}' AND object_id='{obj}';");checked(s,"COMMIT;")
                begin(s);op(s,pair,"report_progress","transferring",3,5,6,",sent_bytes=1000");checked(s,"COMMIT;")
                begin(s);op(s,pair,"mark_stored","stored_on_relay",4,6,7,f",stored_at={_INSTANT_0031},retention_deadline={_INSTANT_0031}+interval '604800 seconds'");checked(s,"COMMIT;")
                return pair,key,f
            def allowance(pair,limit,requests,metadata=4):
                account,transfer=pair
                return f"INSERT INTO app.relay_egress_allowances VALUES('{account}','{transfer}',{limit},5,{requests},{metadata});"
            def init_meter(s,pair):
                checked(s,f"INSERT INTO app.relay_egress_meters VALUES('{pair[0]}','{pair[1]}',0,1);")
            def meter(s,pair,used,generation): checked(s,f"UPDATE app.relay_egress_meters SET used_bytes={used},generation={generation} WHERE account_id='{pair[0]}' AND transfer_id='{pair[1]}';")
            def reader(pair,obj,rid,fence,length,off=0,lease=5):
                return f"INSERT INTO app.relay_egress_readers(account_id,transfer_id,request_id,object_id,owner_fence,offset_bytes,range_bytes,lease_until,state,generation) VALUES('{pair[0]}','{pair[1]}','{rid}','{obj}','{fence}',{off},{length},date_trunc('second',clock_timestamp())+interval '{lease} seconds','reserved',1);"
            def finish(s,pair,rid,state): checked(s,f"UPDATE app.relay_egress_readers SET state='{state}',generation=2 WHERE account_id='{pair[0]}' AND transfer_id='{pair[1]}' AND request_id='{rid}';")
            def spent(s,pair): return s.send(f"SELECT used_bytes,generation FROM app.relay_egress_meters WHERE account_id='{pair[0]}' AND transfer_id='{pair[1]}';")
            def new_reader(s,pair,obj,length,off,used,generation,lease=5):
                rid,fence=str(uuid.uuid4()),str(uuid.uuid4());begin(s);checked(s,reader(pair,obj,rid,fence,length,off,lease));meter(s,pair,used,generation);checked(s,"COMMIT;");return rid,fence
            def expired_cas(s,pair,rid,fence):
                # SQL-only synthetic fixture: no physical files or socket. The
                # composition slice must acquire actual exclusive owner/drain
                # before calling this exact old-fence expiry CAS.
                return s.send(f"UPDATE app.relay_egress_readers SET state='aborted',generation=2 WHERE account_id='{pair[0]}' AND transfer_id='{pair[1]}' AND request_id='{rid}' AND owner_fence='{fence}' AND generation=1 AND state='reserved' AND lease_until<=clock_timestamp() RETURNING state;")
            pair,key,f=fixture_stored(a)
            reject(a,f"INSERT INTO app.relay_egress_meters VALUES('{pair[0]}','{pair[1]}',0,1);")
            reject(a,allowance(pair,1255,7),"42501")
            with contextlib.closing(Session(cid,user="postgres",on_error_stop=False)) as owner:
                checked(owner,"SET ROLE duetvault_owner;");checked(owner,"\\set VERBOSITY sqlstate")
                for invalid in [allowance(pair,999,7),allowance(pair,1255,4),allowance(pair,1255,11)]:reject(owner,invalid)
                checked(owner,allowance(pair,1255,7))
            init_meter(a,pair)
            rid,fence=str(uuid.uuid4()),str(uuid.uuid4())
            for length,off,lease in [(1,0,5),(256,1,5),(999,0,5),(232,768,5),(256,0,6)]:
                begin(a);reject(a,reader(pair,f,rid,fence,length,off,lease));checked(a,"ROLLBACK;")
            begin(a);meter(a,pair,1,2);reject(a,"COMMIT;");require(spent(a,pair)==["0|1"],"unbundled egress spent")
            begin(a);checked(a,reader(pair,f,rid,fence,256));reject(a,"COMMIT;");require(spent(a,pair)==["0|1"],"unmetered reader committed")
            begin(a);checked(a,reader(pair,f,rid,fence,256));meter(a,pair,256,2)
            begin(b);pid=int(b.send("SELECT pg_backend_pid();")[0]);owner=int(a.send("SELECT pg_backend_pid();")[0]);result=queue.SimpleQueue()
            def contender():
                try:b.send(reader(pair,f,str(uuid.uuid4()),str(uuid.uuid4()),256));result.put(list(b.errors))
                except BaseException as exc:result.put(exc)
            thread=threading.Thread(target=contender);thread.start();until=time.monotonic()+2;waited=False
            while time.monotonic()<until:
                waited=a.send(f"SELECT {owner}=ANY(pg_blocking_pids({pid}));")==["t"]
                if waited or not result.empty():break
                time.sleep(.02)
            require(waited and result.empty(),"0043 reader did not contend on meter")
            checked(a,"COMMIT;");thread.join(10);require(not thread.is_alive(),"reader waiter stuck")
            errors=result.get();require(isinstance(errors,list) and any("23505" in e for e in errors),"second reader admitted")
            checked(b,"ROLLBACK;");require(spent(a,pair)==["256|2"],"reader race charged wrong")
            require(expired_cas(a,pair,rid,fence)==[],"unexpired reader reclaimed")
            checked(a,"SELECT pg_sleep(5.2);")
            reject(a,f"UPDATE app.relay_egress_readers SET state='completed',generation=2 WHERE request_id='{rid}';")
            require(expired_cas(a,pair,rid,str(uuid.uuid4()))==[],"wrong fence reclaimed")
            require(expired_cas(a,pair,rid,fence)==["aborted"],"expired exact reader not reclaimed")
            require(expired_cas(a,pair,rid,fence)==[],"reader reclaimed twice")
            require(spent(a,pair)==["256|2"],"abort refunded egress")
            for i,off in enumerate((0,256,512),start=2):
                r,_=new_reader(a,pair,f,256,off,i*256,i+1);finish(a,pair,r,"completed")
            r,_=new_reader(a,pair,f,231,768,1255,6);finish(a,pair,r,"completed")
            begin(a);checked(a,reader(pair,key,str(uuid.uuid4()),str(uuid.uuid4()),1));reject(a,f"UPDATE app.relay_egress_meters SET used_bytes=1256,generation=7 WHERE account_id='{pair[0]}' AND transfer_id='{pair[1]}';");checked(a,"ROLLBACK;")
            require(spent(a,pair)==["1255|6"],"egress cap+1 changed meter")
            second,k,_=fixture_stored(a)
            second_key=k
            with contextlib.closing(Session(cid,user="postgres")) as owner:
                owner.send("SET ROLE duetvault_owner; "+allowance(second,2000,5))
            init_meter(a,second)
            for i in range(1,6):
                rr,_=new_reader(a,second,k,1,0,i,i+1);finish(a,second,rr,"completed")
            begin(a);reject(a,reader(second,k,str(uuid.uuid4()),str(uuid.uuid4()),1));checked(a,"ROLLBACK;")
            require(spent(a,second)==["5|6"],"request-count cap changed meter despite byte headroom")
            third,k,_=fixture_stored(a)
            with contextlib.closing(Session(cid,user="postgres")) as owner:owner.send("SET ROLE duetvault_owner; "+allowance(third,2000,5))
            init_meter(a,third);rr,_=new_reader(a,third,k,1,0,1,2)
            account,transfer=third
            begin(a);op(a,third,"cancel","cancelled",5,7,8,",relay_cleanup='pending',last_operation_reason='user_cancelled'");checked(a,f"UPDATE app.account_relay_admission_ledgers SET active_store_forward_transfer_id=NULL,generation=3 WHERE account_id='{account}';");checked(a,"COMMIT;")
            begin(a);op(a,third,"confirm_relay_cleanup","cancelled",6,8,9,",relay_cleanup='confirmed',last_operation_reason=NULL","NULL");checked(a,"COMMIT;")
            begin(a);reject(a,f"UPDATE app.relay_storage_reservations SET state='released',generation=2 WHERE account_id='{account}' AND transfer_id='{transfer}';");checked(a,"ROLLBACK;")
            finish(a,third,rr,"aborted");require(spent(a,third)==["1|2"],"terminal drain refunded egress")
            begin(a);checked(a,f"UPDATE app.relay_storage_reservations SET state='released',generation=2 WHERE account_id='{account}' AND transfer_id='{transfer}';");checked(a,"UPDATE app.relay_storage_budget SET reserved_bytes=reserved_bytes-1308,generation=generation+1 WHERE singleton;");checked(a,"COMMIT;")
            require(a.send(f"SELECT used_bytes,generation FROM app.account_relay_admission_meters WHERE account_id='{account}' AND transfer_id='{transfer}';")==["1000|6"],"egress changed ingress")
            # A real pre-0044 zero-byte upload expired at its old pairing
            # deadline. Upgrade must not revive it or refund its admission.
            legacy_expired=relay_fixture_pair(a,pairing_ttl=3)
            la,lt=legacy_expired
            begin(a);op(a,legacy_expired,"begin_transfer","transferring",2,4,5);checked(a,"COMMIT;")
            checked(a,"SELECT pg_sleep(4.2);")
            begin(a);op(a,legacy_expired,"observe_time","expired",3,5,6,actor="NULL")
            checked(a,f"UPDATE app.account_relay_admission_ledgers SET active_store_forward_transfer_id=NULL,generation=3 WHERE account_id='{la}';");checked(a,"COMMIT;")
        with contextlib.closing(Session(cid,user="duetvault_app")) as reopened:
            require(spent(reopened,pair)==["1255|6"] and spent(reopened,second)==["5|6"] and spent(reopened,third)==["1|2"],"egress lost across reconnect")
            require(reopened.send("SELECT count(*),sum(range_bytes) FROM app.relay_egress_readers;")==["11|1261"],"egress history lost")
        with contextlib.closing(Session(cid,user="duetvault_worker",on_error_stop=False)) as worker:
            worker.send("\\set VERBOSITY sqlstate");worker.send("SELECT count(*) FROM app.relay_egress_readers;")
            require(any("42501" in e for e in worker.errors),"worker can read egress")
        print("0043 real fake egress: owner allowance/metadata floor, exact chunk grid and tail, separate request/byte cap+1, concurrent reader lock, expired exact fence CAS, no refund, terminal drain gate and reconnect",flush=True)

        # Upgrade populated 0043 state, preserving all old bytes, reader and
        # operation history (including exact exhausted old allowances).
        tables=("account_vault_transfers","account_relay_admission_ledgers",
                "account_relay_admissions","account_relay_admission_meters",
                "relay_storage_budget","relay_storage_reservations","relay_upload_packages",
                "relay_upload_objects","relay_upload_progress","relay_upload_parts",
                "relay_upload_attempts","relay_egress_allowances","relay_egress_meters","relay_egress_readers")
        def snap(s):
            return {table:s.send("SELECT (to_jsonb(t)-'legacy_upload_expiry'-'egress_request_metadata_bytes')::text FROM app."+table+" t ORDER BY 1;") for table in tables}
        with contextlib.closing(Session(cid,user="duetvault_app")) as old:
            before=snap(old)
        # Final fresh-only check_append_acl contains zero-row plants; do
        # not invoke it on deliberately populated history. Reconnect and
        # assert the same ledger and full catalog independently.
        run(cid,[44],final=False)
        with contextlib.closing(Session(cid)) as migrated:
            migrated.send("\n".join(runner.SESSION_SETUP_STATEMENTS))
            complete=plan(migrated)
            require(len(complete.applied)==44 and [m.version for m in complete.pending]==list(range(45,LAST_MIGRATION+1)),"0044 upgrade reconnect pending")
            projection_checks.check_catalog(DB,migrated,version=44)
        with contextlib.closing(Session(cid,user="duetvault_app",on_error_stop=False)) as app:
            checked(app,"\\set VERBOSITY sqlstate")
            require(snap(app)==before,"0044 modified legacy history/counters")
            require(app.send("SELECT count(*) FROM app.account_vault_transfers WHERE NOT legacy_upload_expiry;")==["0"],"legacy marker missing")
            require(app.send("SELECT count(*) FROM app.relay_upload_packages WHERE egress_request_metadata_bytes IS NOT NULL;")==["0"],"legacy metadata invented")
            require(app.send(f"SELECT phase,legacy_upload_expiry FROM app.account_vault_transfers WHERE account_id='{la}' AND transfer_id='{lt}';")==["expired|t"],"legacy expired transfer revived")
            require(app.send(f"SELECT count(*) FROM app.account_relay_admissions WHERE account_id='{la}' AND transfer_id='{lt}';")==["1"],"legacy expiry refunded session")
            # No wider replacement of historical allowances; exhausted old
            # package still denied and exact state unchanged.
            begin(app);reject(app,reader(second,second_key,str(uuid.uuid4()),str(uuid.uuid4()),1));checked(app,"ROLLBACK;")
            require(spent(app,second)==["5|6"],"historic count or meter reset")
            with contextlib.closing(Session(cid,user="postgres")) as owner:
                owner.send("SET ROLE duetvault_owner; UPDATE app.relay_upload_layout_limits SET max_attempts=26,egress_request_metadata_bytes=4 WHERE singleton;")
            fresh,short,large=fixture_stored(app,cto02=True)
            account,transfer=fresh
            require(app.send(f"SELECT legacy_upload_expiry,stored_at>=pairing_deadline FROM app.account_vault_transfers WHERE account_id='{account}' AND transfer_id='{transfer}';")==["f|t"],"new upload did not survive pairing")
            require(app.send(f"SELECT attempt_limit,egress_metadata_reserved_bytes,egress_request_metadata_bytes FROM app.relay_upload_packages WHERE account_id='{account}' AND transfer_id='{transfer}';")==["26|104|4"],"new attempts/metadata policy")
            def cto_allow(limit, count, lease, unit):
                return f"INSERT INTO app.relay_egress_allowances VALUES('{account}','{transfer}',{limit},{lease},{count},{unit});"
            reject(app,cto_allow(16779216,26,60,4),"42501")
            with contextlib.closing(Session(cid,user="postgres",on_error_stop=False)) as owner:
                checked(owner,"SET ROLE duetvault_owner;");checked(owner,"\\set VERBOSITY sqlstate")
                for limit,count,lease,unit in [(16779215,26,60,4),(16779217,26,60,4),(16779216,25,60,4),(16779216,27,60,4),(16779216,26,59,4),(16779216,26,61,4),(16779216,26,60,3)]:
                    reject(owner,cto_allow(limit,count,lease,unit))
                checked(owner,cto_allow(16779216,26,60,4))
            init_meter(app,fresh)
            begin(app);reject(app,reader(fresh,short,str(uuid.uuid4()),str(uuid.uuid4()),1,lease=61));checked(app,"ROLLBACK;")
            for i in range(1,27):
                rr,fence=new_reader(app,fresh,short,1,0,i,i+1,lease=60 if i==1 else 5);finish(app,fresh,rr,"completed")
            begin(app);reject(app,reader(fresh,short,str(uuid.uuid4()),str(uuid.uuid4()),1));checked(app,"ROLLBACK;")
            require(spent(app,fresh)==["26|27"],"CTO-02 request cap+1 changed count")
            # Actual 0024 guard at maximum declaration and wire edge, with
            # no package/route; the independently tested 0042 journal still
            # charges every actual reservation and prevents a meter shortcut.
            maxpair=relay_fixture_pair(app,total=5368709120)
            ma,mt=maxpair
            checked(app,f"UPDATE app.account_relay_admission_meters SET used_bytes=6219313971,generation=2 WHERE account_id='{ma}' AND transfer_id='{mt}';")
            reject(app,f"UPDATE app.account_relay_admission_meters SET used_bytes=6219313972,generation=3 WHERE account_id='{ma}' AND transfer_id='{mt}';")
            require(app.send(f"SELECT used_bytes::text,generation FROM app.account_relay_admission_meters WHERE account_id='{ma}' AND transfer_id='{mt}';")==["6219313971|2"],"CTO-02 max wire edge")
            # New app rows cannot stamp themselves as legacy.
            reject(app,f"UPDATE app.account_vault_transfers SET legacy_upload_expiry=true WHERE account_id='{ma}' AND transfer_id='{mt}';")

            def partial_pair(future=False):
                pair=relay_fixture_pair(app);account,transfer=pair
                obj,pid,aid,fence=(str(uuid.uuid4()) for _ in range(4))
                begin(app)
                checked(app,f"INSERT INTO app.relay_storage_reservations VALUES('{account}','{transfer}',1500,'reserved',1);")
                checked(app,"UPDATE app.relay_storage_budget SET reserved_bytes=reserved_bytes+1500,generation=generation+1 WHERE singleton;")
                checked(app,f"INSERT INTO app.relay_upload_packages VALUES('{account}','{transfer}',1000,1,4,256,24,6,96);")
                checked(app,f"INSERT INTO app.relay_upload_objects VALUES('{account}','{transfer}','{obj}','key_package',1000,decode(repeat('01',32),'hex'),1);")
                op(app,pair,"begin_transfer","transferring",2,4,5,instant=f"({_INSTANT_0031}+interval '20 seconds')" if future else _INSTANT_0031)
                if future:
                    # Future event is within legacy event acceptance window,
                    # but real upload wall clock must fail closed until it
                    # reaches that committed authority watermark.
                    checked(app,"COMMIT;")
                    reject(app,f"INSERT INTO app.relay_upload_progress VALUES('{account}','{transfer}','{obj}',0,1,NULL);")
                    require(app.send(f"SELECT count(*) FROM app.relay_upload_progress WHERE account_id='{account}' AND transfer_id='{transfer}';")==["0"],"rollback created progress")
                    return pair,obj,pid,aid,fence
                checked(app,f"INSERT INTO app.relay_upload_progress VALUES('{account}','{transfer}','{obj}',0,1,NULL);")
                checked(app,"COMMIT;")
                return pair,obj,pid,aid,fence

            # Real late pairing: backdated event cannot admit/begin or
            # allocate storage on a paired but stale transfer.
            late_unadmitted=relay_fixture_pair(app,pairing_ttl=3,admit=False)
            ua,ut=late_unadmitted
            late_admitted=relay_fixture_pair(app,pairing_ttl=3)
            aa,at=late_admitted
            checked(app,"SELECT pg_sleep(4.2);")
            reject(app,f"INSERT INTO app.account_relay_admissions VALUES('{ua}','{ut}',(SELECT created_at FROM app.account_vault_transfers WHERE account_id='{ua}' AND transfer_id='{ut}'));")
            require(app.send(f"SELECT count(*) FROM app.account_relay_admissions WHERE account_id='{ua}' AND transfer_id='{ut}';")==["0"],"backdated admission committed")
            lid=str(uuid.uuid4())
            reject(app,f"UPDATE app.account_vault_transfers SET phase='transferring',generation=2,last_event_at=created_at,last_operation_id='{lid}',last_operation_kind='begin_transfer',last_operation_actor_device_id=source_device_id WHERE account_id='{aa}' AND transfer_id='{at}';")
            reject(app,f"INSERT INTO app.relay_storage_reservations VALUES('{aa}','{at}',1500,'reserved',1);")
            require(app.send(f"SELECT phase,generation FROM app.account_vault_transfers WHERE account_id='{aa}' AND transfer_id='{at}';")==["paired|1"],"backdated begin committed")

            partial_pair(future=True)
            counted,obj,pid,aid,fence=partial_pair()
            ca,ct=counted
            for n in range(1,25):
                aid=str(uuid.uuid4());kind="initial" if n==1 else "retry"
                begin(app)
                if n==1:
                    checked(app,f"INSERT INTO app.relay_upload_parts VALUES('{ca}','{ct}','{pid}','{obj}',0,256,decode(repeat('05',32),'hex'),'pending',1);")
                checked(app,f"INSERT INTO app.relay_upload_attempts VALUES('{ca}','{ct}','{pid}','{aid}','{fence}',256,'{kind}','reserved',1);")
                checked(app,f"UPDATE app.account_relay_admission_meters SET used_bytes={n*256},generation={n+1} WHERE account_id='{ca}' AND transfer_id='{ct}';");checked(app,"COMMIT;")
                checked(app,f"UPDATE app.relay_upload_attempts SET state='aborted',generation=2 WHERE account_id='{ca}' AND transfer_id='{ct}' AND attempt_id='{aid}';")
            begin(app);reject(app,f"INSERT INTO app.relay_upload_attempts VALUES('{ca}','{ct}','{pid}','{uuid.uuid4()}','{fence}',256,'retry','reserved',1);");checked(app,"ROLLBACK;")
            require(app.send(f"SELECT used_bytes::text,generation FROM app.account_relay_admission_meters WHERE account_id='{ca}' AND transfer_id='{ct}';")==["6144|25"],"attempt 25 changed wire meter")
            timed,obj,pid,aid,fence=partial_pair()
            ta,tt=timed
            # Synthetic historical timestamps in this owned disposable
            # fixture only, not a bypass in migrations or test operation.
            # Keep CHECK constraints in force, restore all triggers before
            # any app operation. This avoids changing the user's clock or
            # waiting 24 hours to exercise the real database clock.
            with contextlib.closing(Session(cid,user="postgres")) as owner:
                owner.send("SET ROLE duetvault_owner; BEGIN; ALTER TABLE app.account_vault_transfers DISABLE TRIGGER USER;")
                owner.send(f"""UPDATE app.account_vault_transfers
                    SET created_at=date_trunc('second',transaction_timestamp())-interval '86394 seconds',
                        pairing_deadline=date_trunc('second',transaction_timestamp())-interval '85494 seconds',
                        last_event_at=date_trunc('second',transaction_timestamp())-interval '86393 seconds'
                    WHERE account_id='{ta}' AND transfer_id='{tt}';""")
                owner.send("ALTER TABLE app.account_vault_transfers ENABLE TRIGGER USER; COMMIT;")
                require(owner.send("SELECT count(*) FROM pg_trigger WHERE tgrelid='app.account_vault_transfers'::regclass AND NOT tgisinternal AND tgenabled<>'O';")==["0"],"fixture left a trigger disabled")
            # Before deadline, a real reserve and its wire meter commit.
            begin(app)
            checked(app,f"INSERT INTO app.relay_upload_parts VALUES('{ta}','{tt}','{pid}','{obj}',0,256,decode(repeat('05',32),'hex'),'pending',1);")
            checked(app,f"INSERT INTO app.relay_upload_attempts VALUES('{ta}','{tt}','{pid}','{aid}','{fence}',256,'initial','reserved',1);")
            checked(app,f"UPDATE app.account_relay_admission_meters SET used_bytes=256,generation=2 WHERE account_id='{ta}' AND transfer_id='{tt}';")
            checked(app,"COMMIT;")
            # A waiter begins before expiry and blocks on the transfer
            # row. Fresh DB clock after lock wait must reject commit;
            # transaction_timestamp would incorrectly pass.
            with contextlib.closing(Session(cid,user="duetvault_app",on_error_stop=False)) as waiter:
                checked(waiter,"\\set VERBOSITY sqlstate")
                begin(app)
                checked(app,f"SELECT transfer_id FROM app.account_vault_transfers WHERE account_id='{ta}' AND transfer_id='{tt}' FOR UPDATE;")
                begin(waiter);wpid=int(waiter.send("SELECT pg_backend_pid();")[0]);holder=int(app.send("SELECT pg_backend_pid();")[0]);out=queue.SimpleQueue()
                def commit_waiter():
                    try:
                        waiter.send(f"UPDATE app.relay_upload_attempts SET state='committed',generation=2 WHERE account_id='{ta}' AND transfer_id='{tt}' AND attempt_id='{aid}';")
                        out.put(list(waiter.errors))
                    except BaseException as exc: out.put(exc)
                thread=threading.Thread(target=commit_waiter);thread.start()
                until=time.monotonic()+2;blocked=False
                while time.monotonic()<until:
                    blocked=app.send(f"SELECT {holder}=ANY(pg_blocking_pids({wpid}));")==["t"]
                    if blocked or not out.empty():break
                    time.sleep(.02)
                require(blocked and out.empty(),"late commit did not wait for transfer lock")
                checked(app,f"SELECT pg_sleep(greatest(0,extract(epoch FROM ((SELECT created_at+interval '86400 seconds' FROM app.account_vault_transfers WHERE account_id='{ta}' AND transfer_id='{tt}')-clock_timestamp())))+.1);")
                checked(app,"COMMIT;")
                thread.join(10);require(not thread.is_alive(),"late commit waiter stuck")
                errors=out.get();require(isinstance(errors,list) and any("55000" in e for e in errors),"commit survived expired deadline after lock wait")
                checked(waiter,"ROLLBACK;")
            # Abort remains a cleanup path; no refund. Reject new reserve
            # while the old transfer phase deliberately remains transferring.
            checked(app,f"UPDATE app.relay_upload_attempts SET state='aborted',generation=2 WHERE account_id='{ta}' AND transfer_id='{tt}' AND attempt_id='{aid}';")
            begin(app)
            reject(app,f"INSERT INTO app.relay_upload_attempts VALUES('{ta}','{tt}','{pid}','{uuid.uuid4()}','{fence}',256,'retry','reserved',1);")
            checked(app,"ROLLBACK;")
            require(app.send(f"SELECT phase FROM app.account_vault_transfers WHERE account_id='{ta}' AND transfer_id='{tt}';")==["transferring"],"expiry scheduler accidentally advanced fixture")
            require(app.send(f"SELECT used_bytes::text,generation FROM app.account_relay_admission_meters WHERE account_id='{ta}' AND transfer_id='{tt}';")==["256|2"],"expiry abort refunded wire")

        print("0044 populated upgrade/reconnect: legacy rows and counters exact, new 24h upload past pairing, owner formula ±1, 26 short-tail requests and +1 denied, maximum ingress ±1, 24 upload attempts +1 rejected, clock rollback and lock-wait past deadline",flush=True)
        # Apply the two append-only slices to all populated relay histories
        # above; neither policy migration may mutate counters or old rows.
        exact_tables=tables+("account_vault_transfer_operations","account_operation_ledger_entries","account_device_directive_ledgers","account_device_directive_entries")
        def exact_snapshot(s):
            return {table:s.send("SELECT to_jsonb(t)::text FROM app."+table+" t ORDER BY 1;") for table in exact_tables}
        with contextlib.closing(Session(cid,user="duetvault_app")) as existing:
            before_45=exact_snapshot(existing)
        run(cid,[45,46],final=False)
        with contextlib.closing(Session(cid)) as migrated:
            migrated.send("\n".join(runner.SESSION_SETUP_STATEMENTS))
            completed=plan(migrated)
            require(len(completed.applied)==46 and [m.version for m in completed.pending]==list(range(47,LAST_MIGRATION+1)),"0046 populated reconnect pending")
            projection_checks.check_catalog(DB,migrated,version=46)
        with contextlib.closing(Session(cid,user="duetvault_app")) as existing:
            require(exact_snapshot(existing)==before_45,"0045/0046 modified relay history/counters")
        # A real pre-0047 OTP session must remain exactly unchanged and
        # must not acquire a device binding from its provisional UUID.
        login_db=login_checks.Db(lambda user: psql(cid,user))
        account,email,_=login_checks.seed_account(login_db)
        old_session=str(uuid.uuid4())
        (fixed_now,)=login_db.ok(f"SELECT {login_checks.NOW};")
        login_db.ok(login_checks.session(account,email,session_id=f"'{old_session}'").replace(login_checks.NOW,f"'{fixed_now}'::timestamptz"))
        old_session_sql=f"SELECT to_jsonb(s)::text FROM app.account_auth_sessions s WHERE session_id='{old_session}';"
        old_session_snapshot=login_db.ok(old_session_sql)
        require(len(old_session_snapshot)==1,"0047 upgrade OTP session fixture missing")
        with contextlib.closing(Session(cid,user="duetvault_app")) as existing:
            before_47=exact_snapshot(existing)
        run(cid,[47],final=False)
        require(login_db.ok(old_session_sql)==old_session_snapshot,"0047 changed historical OTP session")
        with contextlib.closing(Session(cid)) as migrated:
            migrated.send("\n".join(runner.SESSION_SETUP_STATEMENTS))
            completed=plan(migrated)
            require(len(completed.applied)==47 and [m.version for m in completed.pending]==list(range(48,LAST_MIGRATION+1)),"0047 populated reconnect pending")
            projection_checks.check_catalog(DB,migrated,version=47)
        with contextlib.closing(Session(cid,user="duetvault_app")) as existing:
            require(exact_snapshot(existing)==before_47,"0047 modified relay history/counters")
            require(existing.send("SELECT (SELECT count(*) FROM app.account_auth_session_device_bindings),(SELECT count(*) FROM app.account_pending_device_session_bindings);")==["0|0"],"0047 inferred historical binding")
        (fixed_rate_now,)=login_db.ok(f"SELECT {login_checks.NOW};")
        login_db.ok(login_checks.limit().replace(login_checks.NOW,f"'{fixed_rate_now}'::timestamptz"))
        old_rate_sql="SELECT to_jsonb(r)::text FROM app.auth_rate_limits r ORDER BY 1;"
        old_rates=login_db.ok(old_rate_sql)
        require(bool(old_rates),"0048 populated rate limit fixture missing")
        run(cid,[48],final=False)
        require(login_db.ok(old_rate_sql)==old_rates,"0048 modified historical rate limits")
        require(login_db.ok(old_session_sql)==old_session_snapshot,"0048 changed historical OTP session")
        with contextlib.closing(Session(cid)) as migrated:
            migrated.send("\n".join(runner.SESSION_SETUP_STATEMENTS))
            completed=plan(migrated)
            require(len(completed.applied)==48 and [m.version for m in completed.pending]==list(range(49,LAST_MIGRATION+1)),"0048 populated reconnect pending")
            projection_checks.check_catalog(DB,migrated,version=48)
        run(cid,[49],final=False)
        require(login_db.ok(old_rate_sql)==old_rates and login_db.ok(old_session_sql)==old_session_snapshot,"0049 modified historical authentication rows")
        with contextlib.closing(Session(cid)) as migrated:
            migrated.send("\n".join(runner.SESSION_SETUP_STATEMENTS))
            completed=plan(migrated)
            require(len(completed.applied)==49 and [m.version for m in completed.pending]==list(range(50,LAST_MIGRATION+1)),"0049 populated reconnect pending")
            projection_checks.check_catalog(DB,migrated,version=49)
        run(cid,[50],final=False)
        require(login_db.ok(old_rate_sql)==old_rates and login_db.ok(old_session_sql)==old_session_snapshot,"0050 modified historical authentication rows")
        with contextlib.closing(Session(cid)) as migrated:
            migrated.send("\n".join(runner.SESSION_SETUP_STATEMENTS))
            completed=plan(migrated)
            require(len(completed.applied)==50 and [m.version for m in completed.pending]==list(range(51,LAST_MIGRATION+1)),"0050 populated reconnect pending")
            projection_checks.check_catalog(DB,migrated,version=50)
        with contextlib.closing(Session(cid,user="duetvault_app")) as existing:
            require(existing.send("SELECT count(*) FROM app.space_membership_operation_refs;")==["0"],"0050 inferred historical operation targets")
        run(cid,[51],final=False)
        with contextlib.closing(Session(cid)) as migrated:
            migrated.send("\n".join(runner.SESSION_SETUP_STATEMENTS))
            completed=plan(migrated)
            require(len(completed.applied)==51 and [m.version for m in completed.pending]==list(range(52,LAST_MIGRATION+1)),"0051 populated reconnect")
            projection_checks.check_catalog(DB,migrated,version=51)
        with contextlib.closing(Session(cid,user="duetvault_app")) as existing:
            require(existing.send("SELECT (SELECT count(*) FROM app.space_upload_object_registry),(SELECT count(*) FROM app.space_fixture_write_tickets),(SELECT count(*) FROM app.space_upload_operation_refs);")==["0|0|0"],"0051 inferred historical objects")
        run(cid,[52],final=False)
        with contextlib.closing(Session(cid)) as migrated:
            migrated.send("\n".join(runner.SESSION_SETUP_STATEMENTS))
            completed=plan(migrated)
            require(len(completed.applied)==52 and [m.version for m in completed.pending]==list(range(53,LAST_MIGRATION+1)),"0052 populated reconnect")
            projection_checks.check_catalog(DB,migrated,version=52)
        with contextlib.closing(Session(cid,user="duetvault_app")) as existing:
            require(existing.send("SELECT (SELECT count(*) FROM app.space_fixture_view_sessions),(SELECT count(*) FROM app.space_fixture_read_bindings),(SELECT count(*) FROM app.space_fixture_read_challenges),(SELECT count(*) FROM app.space_fixture_read_progress),(SELECT count(*) FROM app.space_fixture_read_permits),(SELECT count(*) FROM app.space_fixture_read_key_epoch),(SELECT count(*) FROM app.space_fixture_account_read_cuts),(SELECT count(*) FROM app.space_fixture_read_revocation_debts);")==["0|0|0|0|0|0|0|0"],"0052 inferred historical read facts")
        run(cid,[53],final=False)
        with contextlib.closing(Session(cid)) as migrated:
            migrated.send("\n".join(runner.SESSION_SETUP_STATEMENTS))
            completed=plan(migrated)
            require(len(completed.applied)==53 and [m.version for m in completed.pending]==list(range(54,LAST_MIGRATION+1)),"0053 populated reconnect")
            projection_checks.check_catalog(DB,migrated,version=53)
        with contextlib.closing(Session(cid,user="duetvault_app")) as existing:
            require(existing.send("SELECT (SELECT count(*) FROM app.space_fixture_lifecycle_refs),(SELECT count(*) FROM app.space_fixture_system_departure_refs),(SELECT count(*) FROM app.space_item_operation_refs),(SELECT count(*) FROM app.space_fixture_deletion_jobs),(SELECT count(*) FROM app.space_fixture_notice_receipts),(SELECT count(*) FROM app.space_fixture_security_fences),(SELECT count(*) FROM app.space_fixture_transfer_refs),(SELECT count(*) FROM app.space_fixture_deletion_episodes),(SELECT count(*) FROM app.space_fixture_deletion_escalations);")==["0|0|0|0|0|0|0|0|0"],"0053 inferred historical state")
        run(cid,[54],final=False)
        with contextlib.closing(Session(cid)) as migrated:
            migrated.send("\n".join(runner.SESSION_SETUP_STATEMENTS))
            completed=plan(migrated)
            require(len(completed.applied)==54 and [m.version for m in completed.pending]==list(range(55,LAST_MIGRATION+1)),"0054 populated reconnect")
            projection_checks.check_catalog(DB,migrated,version=54)
        with contextlib.closing(Session(cid,user="duetvault_app")) as existing:
            require(existing.send("SELECT (SELECT count(*) FROM app.space_fixture_transfer_runs),(SELECT count(*) FROM app.space_fixture_transfer_objects),(SELECT count(*) FROM app.space_upload_fence_witnesses),NOT EXISTS((SELECT object_id FROM app.space_upload_object_registry EXCEPT SELECT object_id FROM app.space_fixture_object_ids WHERE origin='upload') UNION ALL (SELECT object_id FROM app.space_fixture_object_ids EXCEPT SELECT object_id FROM app.space_upload_object_registry));")==["0|0|0|t"],"0054 inferred transfer state or incorrect historical object identity backfill")
        for version in range(55,LAST_MIGRATION+1):
            run(cid,[version],final=False)
            with contextlib.closing(Session(cid)) as migrated:
                migrated.send("\n".join(runner.SESSION_SETUP_STATEMENTS))
                completed=plan(migrated)
                require(len(completed.applied)==version and [m.version for m in completed.pending]==list(range(version+1,LAST_MIGRATION+1)),"followup populated reconnect")
                projection_checks.check_catalog(DB,migrated,version=version)
            if version == 55:
                with contextlib.closing(Session(cid,user="duetvault_app")) as existing:
                    require(existing.send("SELECT (SELECT count(*) FROM app.space_fixture_transfer_runs),(SELECT count(*) FROM app.space_fixture_transfer_objects),(SELECT count(*) FROM app.space_upload_fence_witnesses),NOT EXISTS((SELECT object_id FROM app.space_upload_object_registry EXCEPT SELECT object_id FROM app.space_fixture_object_ids WHERE origin='upload') UNION ALL (SELECT object_id FROM app.space_fixture_object_ids EXCEPT SELECT object_id FROM app.space_upload_object_registry));")==["0|0|0|t"],"0055 altered historical transfer/object facts")
        with contextlib.closing(Session(cid,user="duetvault_app")) as existing:
            require(existing.send("SELECT (SELECT count(*) FROM app.space_fixture_delete_mode_refs),(SELECT count(*) FROM app.space_fixture_cloud_migration_runs),(SELECT count(*) FROM app.space_fixture_cloud_migration_objects),(SELECT count(*) FROM app.space_fixture_provider_failure_receipts),(SELECT count(*) FROM app.space_fixture_expiry_observations),(SELECT count(*) FROM app.space_fixture_expiry_extensions),(SELECT count(*) FROM app.space_fixture_extension_proof_uses);")==["0|0|0|0|0|0|0"],"followup inferred historical state")
        print("0045–0069 populated upgrade: exact existing relay rows/counters, refs and directives; historical OTP session/rate limits unchanged, no inferred historical device/read/deletion/security/transfer binding; exact historical object identity backfill; reconnect no pending",flush=True)

def relay_allowance_tests():
    """0045 real app grant; every rejected bundle rolls back without spend."""
    with fixture() as cid:
        cmd=psql(cid,"postgres")
        require(170000<=int(subprocess.check_output([*cmd,"-c","SHOW server_version_num;"],text=True))<180000,"PG major must be 17")
        subprocess.run([*cmd,"-f","-"],input=(DB / "bootstrap/0000_roles.sql").read_bytes(),check=True)
        run(cid,range(1,LAST_MIGRATION+1),final=False)
        with contextlib.closing(Session(cid,user="duetvault_app",on_error_stop=False)) as app,contextlib.closing(Session(cid,user="postgres")) as owner:
            def checked(sql): return lock_privilege_checks.checked(app,sql)
            def reject(sql,code="55000"):
                app.send(sql);require(any(code in e for e in app.errors),"0045 expected SQLSTATE "+code)
            checked("\\set VERBOSITY sqlstate");checked("SET search_path='';")
            owner.send("SET ROLE duetvault_owner; INSERT INTO app.relay_storage_budget VALUES(true,10000,100,0,1); INSERT INTO app.relay_upload_layout_limits VALUES(true,1000,1,1,18,1,1,1,4);")
            require(app.send("SELECT has_table_privilege('duetvault_app','app.relay_egress_allowances','INSERT'),has_table_privilege('duetvault_app','app.relay_egress_allowances','UPDATE'),has_table_privilege('duetvault_app','app.relay_egress_allowances','DELETE'),has_table_privilege('duetvault_worker','app.relay_egress_allowances','INSERT'),has_table_privilege('public','app.relay_egress_allowances','INSERT');")==["t|f|f|f|f"],"0045 exact ACL")
            a,t=relay_fixture_pair(app,admit=False)
            def allowance(a,t,limit=16779216,lease=60,count=18,unit=4):
                return f"INSERT INTO app.relay_egress_allowances VALUES('{a}','{t}',{limit},{lease},{count},{unit});"
            def bundle(a,t):
                checked("BEGIN;")
                checked(f"INSERT INTO app.account_relay_admissions VALUES('{a}','{t}',{_INSTANT_0031});")
                checked(f"INSERT INTO app.account_relay_admission_meters VALUES('{a}','{t}',0,1);")
                checked(f"UPDATE app.account_relay_admission_ledgers SET active_store_forward_transfer_id='{t}',last_observed_at={_INSTANT_0031},generation=2 WHERE account_id='{a}';")
                checked(f"INSERT INTO app.relay_storage_reservations VALUES('{a}','{t}',2100,'reserved',1);")
                checked("UPDATE app.relay_storage_budget SET reserved_bytes=reserved_bytes+2100,generation=generation+1 WHERE singleton;")
                checked(f"INSERT INTO app.relay_upload_packages VALUES('{a}','{t}',1000,1,1,1000,18,3,72);")
                checked(f"INSERT INTO app.relay_upload_objects VALUES('{a}','{t}','{uuid.uuid4()}','key_package',1000,decode(repeat('01',32),'hex'),1);")
            reject(allowance(a,t)) # no admission/reservation/package
            for args in [(16779215,60,18,4),(16779217,60,18,4),(16779216,61,18,4),(16779216,59,18,4),(16779216,60,19,4),(16779216,60,17,4),(16779216,60,18,5),(16779216,60,18,3)]:
                bundle(a,t);reject(allowance(a,t,*args));checked("ROLLBACK;")
                require(app.send("SELECT reserved_bytes FROM app.relay_storage_budget;")==["0"],"rejected allowance leaked budget")
            bundle(a,t);checked(allowance(a,t));checked("COMMIT;")
            require(app.send(f"SELECT limit_bytes,max_reader_lease_secs,max_requests,request_metadata_bytes FROM app.relay_egress_allowances WHERE account_id='{a}' AND transfer_id='{t}';")==["16779216|60|18|4"],"exact allowance missing")
            reject(allowance(a,t));reject(f"UPDATE app.relay_egress_allowances SET limit_bytes=1 WHERE account_id='{a}';","42501");reject(f"DELETE FROM app.relay_egress_allowances WHERE account_id='{a}';","42501")
            b,u=relay_fixture_pair(app,admit=False);bundle(b,u);checked("COMMIT;");reject(allowance(b,u)) # late app provisioning denied
            require(app.send("SELECT count(*) FROM app.relay_egress_allowances;")==["1"],"late/duplicate allowance inserted")
        with contextlib.closing(Session(cid,user="duetvault_worker",on_error_stop=False)) as worker:
            lock_privilege_checks.checked(worker,"\\set VERBOSITY sqlstate");worker.send(allowance(a,t));require(any("42501" in e for e in worker.errors),"worker can insert allowance")
        print("0045 allowance: exact app insert, missing package, ±byte/count/lease/metadata, rollback, late and duplicate insert, update/delete/worker denial",flush=True)


def relay_cto02_smoke(version=None):
    with fixture() as cid:
        cmd=psql(cid,"postgres")
        require(170000<=int(subprocess.check_output([*cmd,"-c","SHOW server_version_num;"],text=True))<180000,"PG major must be 17")
        subprocess.run([*cmd,"-f","-"],input=(DB / "bootstrap/0000_roles.sql").read_bytes(),check=True)
        run(cid,range(1,(version or LAST_MIGRATION)+1),final=False)
        with contextlib.closing(Session(cid,user="duetvault_app")) as s:
            print("latest real PG17 fingerprint:",s.send(projection_checks.fingerprint_sql(DB)),flush=True)
            print("0044 inventory:",s.send("SELECT count(*),count(*) FILTER(WHERE has_table_privilege('duetvault_app',oid,'SELECT')),count(*) FILTER(WHERE has_table_privilege('duetvault_app',oid,'INSERT')) FROM pg_class WHERE relnamespace='app'::regnamespace AND relkind='r';"),s.send("SELECT count(*) FROM pg_proc WHERE pronamespace='app'::regnamespace;"),s.send("SELECT (SELECT count(*) FROM pg_class WHERE relnamespace='app'::regnamespace AND relkind='i'),(SELECT count(*) FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid WHERE c.relnamespace='app'::regnamespace AND NOT t.tgisinternal);"),flush=True)

if __name__ == "__main__":
    if sys.argv[1:] == ["--relay-egress-benchmark"]:
        import relay_egress_benchmark
        relay_egress_benchmark.run(sys.modules[__name__])
        sys.exit(0)
    if sys.argv[1:] == ["--relay-wipe-tests"]:
        import relay_wipe_checks
        relay_wipe_checks.run(sys.modules[__name__])
        sys.exit(0)
    if sys.argv[1:] == ["--relay-allowance-tests"]:
        relay_allowance_tests()
        sys.exit(0)
    if sys.argv[1:] == ["--relay-allowance-smoke"]:
        relay_cto02_smoke(45)
        sys.exit(0)
    if sys.argv[1:] == ["--relay-cto02-smoke"]:
        relay_cto02_smoke()
        sys.exit(0)
    if sys.argv[1:] == ["--relay-egress-tests"]:
        relay_egress_tests()
        sys.exit(0)
    if sys.argv[1:] == ["--relay-egress-smoke"]:
        relay_egress_smoke()
        sys.exit(0)
    if sys.argv[1:] == ["--relay-attempt-tests"]:
        relay_attempt_tests()
        sys.exit(0)
    if sys.argv[1:] == ["--relay-layout-tests"]:
        relay_layout_tests()
        sys.exit(0)
    if sys.argv[1:] == ["--relay-capacity-tests"]:
        relay_capacity_tests()
        sys.exit(0)
    if sys.argv[1:] == ["--db-roles-only"]:
        db_roles_only()
        sys.exit(0)
    if sys.argv[1:] == ["--ready-drift-only"]:
        sys.exit(ready_drift_only())
    if sys.argv[1:] in (["--login-issue-tests"], ["--login-service-tests"]):
        sys.exit(ready_drift_only(login_service_only=True))
    if sys.argv[1:] == ["--session-rate-tests"]:
        sys.exit(ready_drift_only(session_rate_only=True))
    if sys.argv[1:] == ["--dev-seed-tests"]:
        sys.exit(ready_drift_only(seed_only=True))
    if sys.argv[1:] == ["--worker-store-tests"]:
        sys.exit(ready_drift_only(worker_only=True))
    if sys.argv[1:] == ["--projection-tests"]:
        sys.exit(ready_drift_only(projection_only=True))
    if sys.argv[1:] == ["--worker-expiry-tests"]:
        sys.exit(ready_drift_only(worker_expiry_only=True))
    if sys.argv[1:] == ["--claim-fence-tests"]:
        sys.exit(ready_drift_only(claim_fence_only=True))
    if sys.argv[1:] == ["--relay-http-tests"]:
        sys.exit(ready_drift_only(relay_http_only=True))
    if sys.argv[1:] == ["--read-tests"]:
        sys.exit(ready_drift_only(read_only=True))
    if sys.argv[1:] == ["--peer-exchange-host-tests"]:
        sys.exit(ready_drift_only(peer_exchange_host_only=True))
    if sys.argv[1:] == ["--peer-upload-host-tests"]:
        sys.exit(ready_drift_only(peer_upload_host_only=True))
    if sys.argv[1:] == ["--peer-host-tests"]:
        sys.exit(ready_drift_only(peer_host_only=True))
    if sys.argv[1:] == ["--upload-tests"]:
        sys.exit(ready_drift_only(upload_only=True))
    if sys.argv[1:] == ["--space-tests"]:
        sys.exit(ready_drift_only(space_only=True))
    if sys.argv[1:] == ["--device-registry-tests"]:
        sys.exit(ready_drift_only(device_registry_only=True))
    if sys.argv[1:] == ["--relay-admission-tests"]:
        sys.exit(ready_drift_only(relay_admission_only=True))
    if sys.argv[1:2] == ["--apply-lane"]:
        require(len(sys.argv) == 3, "exactly one apply lane required")
        lanes = apply_lanes()
        require(sys.argv[2] in lanes, "unknown apply lane")
        lanes[sys.argv[2]]()
        print(f"PG17 APPLY LANE CHECKED: {sys.argv[2]}", flush=True)
        sys.exit(0)
    if sys.argv[1:] == ["--postgres-tests"]:
        sys.exit(ready_drift_only(all_tests=True))
    main()
