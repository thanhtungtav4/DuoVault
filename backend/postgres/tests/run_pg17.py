#!/usr/bin/env python3
"""Run the PostgreSQL 17 integration tests of duovault-postgres.

Creates a throwaway cluster in a private temporary directory, applies the
role bootstrap and the whole migration chain through the plan and steps of
backend/db/migration_runner.py, runs `cargo test`, then removes everything.
The cluster listens on 127.0.0.1 only, with passwords generated per run.

    python3 backend/postgres/tests/run_pg17.py --bindir /path/to/pg17/bin
"""
import argparse
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import uuid

ROOT = Path(__file__).resolve().parents[3]
DB = ROOT / "backend" / "db"
sys.path.insert(0, str(DB))
import migration_runner as runner  # noqa: E402

DATABASE = "duetvault_test"
ADMIN = "postgres"


class Psql:
    """One pinned migrator session, as the runner's contract requires."""

    def __init__(self, command):
        self.proc = subprocess.Popen(command, stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, encoding="utf-8")

    def send(self, sql):
        marker = "done_" + uuid.uuid4().hex
        self.proc.stdin.write(f"{sql}\n\\echo {marker}\n")
        self.proc.stdin.flush()
        rows = []
        for line in self.proc.stdout:
            if line.rstrip("\n") == marker:
                return rows
            rows.append(line.rstrip("\n"))
        raise RuntimeError("psql stopped: a statement failed")

    def bind(self, sql, parameters):
        # Version, validated file name or hex digest only.
        if not all(c.isalnum() or c in "._"
                   for p in parameters for c in str(p)):
            raise RuntimeError("unexpected migration parameter")
        return self.send(sql.rstrip().removesuffix(";") + "\n\\bind "
                         + " ".join(map(str, parameters)) + "\n\\g")

    def close(self):
        self.proc.stdin.close()
        self.proc.wait(timeout=30)


def migrate(session):
    files = runner.discover_migrations(DB / "migrations")
    plan = runner.plan_migrations(files, [], state_table_exists=False,
                                  app_schema_exists=False,
                                  migration_schema_exists=False)
    session.send("\n".join(runner.SESSION_SETUP_STATEMENTS))
    session.send(f"BEGIN;\n{runner.STATE_SCHEMA_DDL}\nCOMMIT;")
    session.send(runner.STATE_INVENTORY_ASSERT_SQL)
    for migration in plan.pending:
        begin, insert, source, verify = runner.build_apply_steps(migration)
        # The last setup statement takes the lock this session still holds.
        session.send("\n".join(runner.SESSION_SETUP_STATEMENTS[:-1]))
        session.send(begin.sql)
        session.bind(insert.sql, insert.parameters)
        data = (DB / "migrations" / source.source_name).read_bytes()
        if runner.validate_file_bytes(migration.name, data) != migration.sha256:
            raise RuntimeError(f"{migration.name} changed while applying")
        # \gexec sends the file as one message, as the contract demands.
        session.send(f"SELECT convert_from('\\x{data.hex()}'::bytea, 'UTF8')"
                     "\n\\gexec")
        rows = session.bind(verify.sql, verify.parameters)
        if rows != [f"{migration.version}|{migration.name}|{migration.sha256}"]:
            raise RuntimeError(f"{migration.name} was not recorded")
    return len(plan.pending)


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--bindir", required=True, type=Path,
                        help="directory with the PostgreSQL 17 programs")
    parser.add_argument("cargo_args", nargs="*",
                        help="extra arguments for cargo test, after --")
    args = parser.parse_args()
    bindir = args.bindir.resolve()
    version = subprocess.run([bindir / "postgres", "--version"], check=True,
                             capture_output=True, text=True).stdout.strip()
    if " 17." not in version:
        parser.error(f"need PostgreSQL 17, found: {version}")

    # /tmp keeps the socket path under the 103-byte limit on macOS.
    work = Path(tempfile.mkdtemp(prefix="dv-pg17-", dir="/tmp"))
    data, port = work / "data", free_port()
    env = {k: v for k, v in os.environ.items() if not k.startswith("PG")
           and k not in ("WORKER_DATABASE_URL", "DUETVAULT_TEST_PG17_WORKER_URL")}
    started = False

    def tool(name, *arguments, **kwargs):
        return subprocess.run([bindir / name, *arguments], check=True,
                              env=env, **kwargs)

    def psql(user, database):
        return [str(bindir / "psql"), "-XqAt", "-v", "ON_ERROR_STOP=1",
                "-v", "SHOW_CONTEXT=errors", "-h", str(work),
                "-p", str(port), "-U", user, "-d", database]

    try:
        tool("initdb", "-D", data, "-U", ADMIN, "--encoding=UTF8",
             "--locale=C", "--auth-local=trust",
             "--auth-host=scram-sha-256", stdout=subprocess.DEVNULL)
        tool("pg_ctl", "-D", data, "-l", work / "server.log", "-w", "-o",
             f"-c listen_addresses=127.0.0.1 -c port={port} "
             f"-c unix_socket_directories={work} -c fsync=off", "start",
             stdout=subprocess.DEVNULL)
        started = True
        subprocess.run(psql(ADMIN, "postgres"), check=True, env=env, text=True,
                       input=f"CREATE DATABASE {DATABASE};")
        bootstrap = (DB / "bootstrap" / "0000_roles.sql").read_text("utf-8")
        subprocess.run(psql(ADMIN, DATABASE), check=True, env=env, text=True,
                       input=bootstrap)
        session = Psql(psql("duetvault_migrator", DATABASE))
        try:
            applied = migrate(session)
        finally:
            session.close()
        print(f"{version}: applied {applied} migrations", flush=True)

        # A copy the schema-drift test may alter; no session is open now.
        subprocess.run(psql(ADMIN, "postgres"), check=True, env=env, text=True,
                       input=f"CREATE DATABASE {DATABASE}_drift "
                             f"TEMPLATE {DATABASE};"
                             f"REVOKE ALL ON DATABASE {DATABASE}_drift FROM PUBLIC;"
                             f"GRANT CONNECT ON DATABASE {DATABASE}_drift TO duetvault_app, duetvault_worker, duetvault_migrator;"
                             f"GRANT CREATE ON DATABASE {DATABASE}_drift TO duetvault_owner;")
        passwords = {role: secrets.token_hex(16)
                     for role in (ADMIN, "duetvault_app", "duetvault_worker")}
        subprocess.run(psql(ADMIN, DATABASE), check=True, env=env, text=True,
                       input="".join(f"ALTER ROLE {r} PASSWORD '{p}';\n"
                                     for r, p in passwords.items()))

        def url(role):
            return (f"postgres://{role}:{passwords[role]}"
                    f"@127.0.0.1:{port}/{DATABASE}?sslmode=disable")

        return subprocess.run(
            ["cargo", "test", "-p", "duovault-postgres", "--test", "pg17",
             *args.cargo_args], cwd=ROOT,
            env={**env, "RUST_TEST_THREADS": "1",
                 "DUETVAULT_TEST_PG17_ADMIN_URL": url(ADMIN),
                 "DUETVAULT_TEST_PG17_APP_URL": url("duetvault_app"),
                 "DUETVAULT_TEST_PG17_WORKER_URL": url("duetvault_worker")},
        ).returncode
    except (subprocess.CalledProcessError, RuntimeError):
        log = work / "server.log"
        if log.exists():
            print(log.read_text("utf-8", "replace")[-4000:], file=sys.stderr)
        raise
    finally:
        if started:
            subprocess.run([bindir / "pg_ctl", "-D", data, "-m", "immediate",
                            "-w", "stop"], env=env, stdout=subprocess.DEVNULL)
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
