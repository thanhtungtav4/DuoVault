#!/usr/bin/env python3
"""Fresh, network-isolated PG17 integration fixture. No input DSN or external database."""
import base64
import contextlib
from pathlib import Path
import subprocess
import sys
import time
import uuid

DB = Path(__file__).resolve().parents[2] / "backend" / "db"
sys.path.insert(0, str(DB))
import migration_runner as runner  # noqa: E402

DATABASE = "duetvault_fixture"
IMAGE = "postgres:17"
MIGRATOR = "duetvault_migrator"
FACTS = """SELECT to_regnamespace('migration') IS NOT NULL,
    to_regclass('migration.applied_migrations') IS NOT NULL,
    to_regnamespace('app') IS NOT NULL;"""


def require(ok, detail):
    if not ok:
        raise RuntimeError(detail)


def docker(*args, **kwargs):
    return subprocess.run(["docker", *args], check=True, **kwargs)


@contextlib.contextmanager
def fixture():
    # No host port, disk volume, DSN or credential. Only the new container's
    # local socket is used; loopback readiness excludes the temporary init server.
    cid = docker("run", "--detach", "--rm", "--network", "none",
                 "--tmpfs", "/var/lib/postgresql/data:rw,size=384m",
                 "-e", f"POSTGRES_DB={DATABASE}", "-e", "POSTGRES_HOST_AUTH_METHOD=trust",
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


def psql(cid, user):
    return ["docker", "exec", "-i", cid, "psql", "-XqAt", "-v", "ON_ERROR_STOP=1",
            "-v", "SHOW_CONTEXT=errors", "-P", "pager=off", "-U", user, "-d", DATABASE]


class Session:
    def __init__(self, cid):
        self.proc = subprocess.Popen(psql(cid, MIGRATOR), stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, encoding="utf-8")

    def send(self, query):
        marker = "dot_fixture_" + uuid.uuid4().hex
        self.proc.stdin.write(query + "\n\\echo " + marker + "\n")
        self.proc.stdin.flush()
        rows = []
        for raw in self.proc.stdout:
            row = raw.rstrip("\n")
            if row == marker:
                return rows
            rows.append(row)
        raise RuntimeError(f"psql stopped: {self.proc.wait()}")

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
    runner.assert_no_baseline(state, app, 0, migration_schema_exists=schema)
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


def run(cid, expected_pending):
    with contextlib.closing(Session(cid)) as s:
        s.send("\n".join(runner.SESSION_SETUP_STATEMENTS))
        pending = plan(s).pending
        require([m.version for m in pending] == list(expected_pending),
                "unexpected pending migrations")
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
        require(len(complete.applied) == 19 and not complete.pending, "ledger mismatch")
        # Final catalog/grants, not just 19 success messages.
        stats = s.send("""SELECT count(*),
            count(*) FILTER (WHERE has_table_privilege('duetvault_app',oid,'SELECT')),
            count(*) FILTER (WHERE has_table_privilege('duetvault_app',oid,'INSERT'))
            FROM pg_class WHERE relnamespace='app'::regnamespace AND relkind='r';""")
        require(stats == ["46|46|46"], "table inventory or app grants mismatch")
        require(s.send("""SELECT count(*) FROM pg_proc
            WHERE pronamespace='app'::regnamespace;""") == ["69"], "function inventory")
        require(s.send("""SELECT has_schema_privilege('duetvault_app','migration','USAGE'),
            has_schema_privilege('duetvault_worker','migration','USAGE');""") == ["f|f"],
                "unexpected migration-schema grants")
        print("catalog: 46 app tables; 69 functions; state schema private", flush=True)
        require(s.send(runner.ADVISORY_UNLOCK_STATEMENT) == ["t"], "unlock failed")
        print(f"applied now={len(pending)}; exact ledger=19; pending=0", flush=True)


def main():
    print(f"Python {sys.version.split()[0]}", flush=True)
    docker("version", "--format", "Docker client={{.Client.Version}} server={{.Server.Version}}")
    with fixture() as cid:
        docker("image", "inspect", IMAGE, "--format", "{{json .RepoDigests}}")
        cmd = psql(cid, "postgres")
        version = subprocess.check_output([*cmd, "-c", "SHOW server_version_num;"], text=True)
        require(170000 <= int(version) < 180000, "PG major must be 17")
        subprocess.run([*cmd, "-c", "SELECT version();"], check=True)
        subprocess.run([*cmd, "-f", "-"], input=(DB / "bootstrap/0000_roles.sql").read_bytes(),
                       check=True)
        print("bootstrap 0000 applied separately", flush=True)
        run(cid, range(1, 20))
        run(cid, ())


if __name__ == "__main__":
    main()
