"""Actual db-roles.sh regression in a disposable, network-isolated PG17."""
import os
import secrets
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "infra/compose/postgres/db-roles.sh"
SECOND = "duetvault_unbootstrapped_fixture"


def require(ok, detail):
    if not ok:
        raise RuntimeError(detail)


def harness(cid, psql):
    admin = psql(cid, "postgres")
    def query(sql):
        return subprocess.check_output([*admin, "-c", sql], text=True).strip()

    def password_digest():
        return query("SELECT rolpassword FROM pg_authid WHERE rolname='duetvault_app'")

    def run_roles(target, password):
        # Credentials are test-only, never logged. Env values supplied to
        # docker exec; stdout/stderr captured and checked for leaks.
        result = subprocess.run(
            ["docker", "exec", "-i", "-e", "POSTGRES_USER=postgres",
             "-e", f"POSTGRES_DB={target}", "-e", "DUETVAULT_APP_PASSWORD",
             cid, "bash", "-s"], input=SCRIPT.read_bytes(),
            env={**os.environ, "DUETVAULT_APP_PASSWORD": password},
            capture_output=True,
        )
        output = result.stdout + result.stderr
        require(password.encode() not in output,
                "role script leaked fake password")
        return result.returncode

    return admin, password_digest, run_roles


def check(cid, database, psql):
    admin, password_digest, run_roles = harness(cid, psql)
    old, new = secrets.token_hex(32), secrets.token_hex(32)
    require(old != new, "fake passwords must differ")
    require(run_roles(database, old) == 0, "bootstrapped target rejected")
    before = password_digest()
    require(bool(before), "initial password hash missing")
    subprocess.run([*admin, "-c", f"CREATE DATABASE {SECOND};"], check=True,
                   stdout=subprocess.DEVNULL)
    code = run_roles(SECOND, new)
    changed = password_digest() != before
    print(f"db-roles second unbootstrapped target: exit={code}, password_changed={changed}",
          flush=True)
    require(code != 0 and not changed,
            "db-roles changed global app password on unbootstrapped second database")
    require(run_roles(database, new) == 0, "valid original database rotation rejected")
    require(password_digest() != before, "valid original rotation did not change password")
    print("db-roles original bootstrapped database: rotation accepted", flush=True)


def check_pre_grants(cid, database, psql):
    _, password_digest, run_roles = harness(cid, psql)
    before = password_digest()
    require(run_roles(database, secrets.token_hex(32)) == 0,
            "valid pre-0019 database rejected")
    require(password_digest() != before, "pre-0019 password not rotated")
    print("db-roles pre-0019 Owner-only schema ACL: rotation accepted", flush=True)


def check_migrated(cid, database, psql):
    admin, password_digest, run_roles = harness(cid, psql)
    password = secrets.token_hex(32)
    before = password_digest()
    require(run_roles(database, password) == 0, "migrated target rejected")
    require(password_digest() != before, "migrated rotation did not change password")
    drifts = [
        ("worker bypass RLS", "ALTER ROLE duetvault_worker BYPASSRLS",
         "ALTER ROLE duetvault_worker NOBYPASSRLS"),
        ("owner LOGIN", "ALTER ROLE duetvault_owner LOGIN", "ALTER ROLE duetvault_owner NOLOGIN"),
        ("extra membership", "GRANT duetvault_owner TO duetvault_worker WITH INHERIT FALSE, SET TRUE, ADMIN FALSE",
         "REVOKE duetvault_owner FROM duetvault_worker"),
        ("role search_path", "ALTER ROLE duetvault_worker SET search_path = public",
         "ALTER ROLE duetvault_worker SET search_path = ''"),
        ("database role search_path", f"ALTER ROLE duetvault_app IN DATABASE {database} SET search_path = public",
         f"ALTER ROLE duetvault_app IN DATABASE {database} RESET search_path"),
        ("database TEMP", f"GRANT TEMP ON DATABASE {database} TO duetvault_app",
         f"REVOKE TEMP ON DATABASE {database} FROM duetvault_app"),
        ("database PUBLIC CONNECT", f"GRANT CONNECT ON DATABASE {database} TO PUBLIC",
         f"REVOKE CONNECT ON DATABASE {database} FROM PUBLIC"),
        ("public schema USAGE", "GRANT USAGE ON SCHEMA public TO duetvault_app",
         "REVOKE USAGE ON SCHEMA public FROM duetvault_app"),
        ("app schema CREATE", "GRANT CREATE ON SCHEMA app TO duetvault_app",
         "REVOKE CREATE ON SCHEMA app FROM duetvault_app"),
        ("missing app schema USAGE", "REVOKE USAGE ON SCHEMA app FROM duetvault_worker",
         "GRANT USAGE ON SCHEMA app TO duetvault_worker"),
        ("migration schema USAGE", "GRANT USAGE ON SCHEMA migration TO duetvault_app",
         "REVOKE USAGE ON SCHEMA migration FROM duetvault_app"),
    ]
    for name, plant, cleanup in drifts:
        subprocess.run([*admin, "-c", plant], check=True, stdout=subprocess.DEVNULL)
        try:
            before = password_digest()
            code = run_roles(database, secrets.token_hex(32))
            unchanged = password_digest() == before
            require(code != 0 and unchanged, f"db-roles {name}: password reset on drift")
            print(f"db-roles {name}: refused before password change", flush=True)
        finally:
            subprocess.run([*admin, "-c", cleanup], check=True, stdout=subprocess.DEVNULL)
    before = password_digest()
    require(run_roles(database, secrets.token_hex(32)) == 0,
            "clean migrated target after rollback/revert rejected")
    require(password_digest() != before, "clean migrated target failed rotation")
    print(f"db-roles {len(drifts)} drift controls plus clean migrated rotation passed", flush=True)
