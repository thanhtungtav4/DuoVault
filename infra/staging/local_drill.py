#!/usr/bin/env python3
"""Disposable LOCAL native Compose + encrypted PostgreSQL restore drill, fake data only.

Uses prebuilt local tags, not registry pull/digest evidence. Never uses staging
project name, DNS, ACME or real keys. Deletes only its own random project.
"""
import argparse
import difflib
import json
import hashlib
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import tarfile
import time

import backup
import physical_backup
import staging


def need(ok, detail):
    if not ok:
        raise RuntimeError(detail)


def good(detail):
    print("PASS " + detail, flush=True)


def local_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def main(image_prefix, architecture="arm64"):
    # No arbitrary build, pull or live project. Names and credentials are fixture-only.
    project = "duetvault-staging-check-" + secrets.token_hex(6)
    env = staging.pinned_environment(staging.profile(architecture))
    values = {key: ("postgres" if key == "PG_IMAGE" else "caddy" if key == "CADDY_IMAGE" else "local/" + key.lower())
              + "@sha256:" + str(i + 1) * 64 for i, key in enumerate(sorted(staging.IMAGES))}
    values.update(POSTGRES_PASSWORD=secrets.token_urlsafe(36), DUETVAULT_APP_PASSWORD=secrets.token_urlsafe(36))
    env.update(values)
    staging.verify_config(env)
    good("production-shaped digest/architecture/feature/memory/network guards")
    staging.verify_daemon(env)
    local = {"postgres": "postgres:17.12", "caddy": "caddy:2.11.9"}
    local.update({svc: image_prefix + "-" + svc + ":local" for svc in ("app", "token-broker", "proxy", "relay")})
    ids = {}
    for service, image in local.items():
        data = staging.run(["docker", "image", "inspect", "--format", "{{.Os}}|{{.Architecture}}|{{.Id}}", image], env, True).strip()
        need(re.fullmatch(r"linux\|" + architecture + r"\|sha256:[a-f0-9]{64}", data), f"{service} image architecture mismatch")
        ids[service] = data.split("|")[-1]
        print(f"LOCAL image {service}: {ids[service]}", flush=True)
    # Short Unix-socket path is required by GnuPG on macOS.
    with tempfile.TemporaryDirectory(prefix="dvstg-", dir="/tmp") as temp:
        tmp = Path(temp)
        os.chmod(tmp, 0o700)
        config = json.loads(staging.compose(env, "config", "--format", "json", capture=True))
        config["name"] = project
        for key in ("volumes", "networks"):
            for name, value in config[key].items():
                need(not value.get("external"), "unexpected external resource")
                value["name"] = project + "_" + name
        for svc, value in config["services"].items():
            value["image"] = local[svc]
        https, http = local_port(), local_port()
        while https == http:
            http = local_port()
        config["services"]["caddy"]["ports"] = [
            {"target": 80, "published": str(http), "host_ip": "127.0.0.1", "protocol": "tcp"},
            {"target": 443, "published": str(https), "host_ip": "127.0.0.1", "protocol": "tcp"}]
        caddy = tmp / "Caddyfile"
        caddy.write_text((staging.HERE / "Caddyfile").read_text().replace(".nttung.dev {", ".nttung.dev {\n    tls internal"))
        for volume in config["services"]["caddy"]["volumes"]:
            if volume["target"] == "/etc/caddy/Caddyfile":
                volume["source"] = str(caddy)
        compose_file = tmp / "compose.json"
        compose_file.write_text(json.dumps(config))
        compose_file.chmod(0o600)
        base = ["docker", "compose", "--project-name", project, "--env-file", "/dev/null", "--file", str(compose_file)]
        def compose(*args, capture=False):
            return staging.run(base + list(args), env, capture)
        def docker(*args, capture=False):
            return staging.run(["docker", *args], env, capture)
        need(not any(docker(*args, capture=True).strip() for args in (
            ("ps", "-aq", "--filter", "label=com.docker.compose.project=" + project),
            ("volume", "ls", "-q", "--filter", "label=com.docker.compose.project=" + project),
            ("network", "ls", "-q", "--filter", "label=com.docker.compose.project=" + project))), "test project collision")
        restore_id = None
        restore_volume = None
        def pg(cid, sql):
            return docker("exec", "--user", "postgres", cid, "psql", "-XqAtw", "-v", "ON_ERROR_STOP=1", "-U", "duovault", "-d", "duovault", "-c", sql, capture=True).strip()
        def migrate(cid, action):
            out = staging.run([sys.executable, str(staging.ROOT / "backend/db/migration_executor.py"), action,
                       "--container", cid, "--database", "duovault"], env, True)
            if action == "plan":
                need(re.search(r"applied=\d+ pending=0\b", out), "migration plan not settled")
            return out
        try:
            compose("up", "-d", "--no-build", "--pull", "never", "--wait", "--wait-timeout", "120", "postgres")
            source = compose("ps", "-q", "postgres", capture=True).strip()
            need(re.fullmatch(r"[0-9a-f]{12,64}", source), "source not unique")
            need(pg(source, "SHOW server_version_num")[:2] == "17", "not PostgreSQL 17")
            migrate(source, "apply")
            ledger = migrate(source, "plan")
            print(ledger.strip().splitlines()[-1], flush=True)
            compose("up", "-d", "--no-build", "--pull", "never", "--wait", "--wait-timeout", "120")
            # Runtime image identity, exact memory and network membership, no backend port.
            for name, service in config["services"].items():
                cid = compose("ps", "-q", name, capture=True).strip()
                details = json.loads(docker("inspect", cid, capture=True))[0]
                need(details["Image"] == ids[name] and details["HostConfig"]["Memory"] == int(service["mem_limit"]), "runtime image or memory mismatch")
                need(set(details["NetworkSettings"]["Networks"]) == {project + "_" + n for n in service["networks"]}, "network mismatch")
                bindings = details["HostConfig"]["PortBindings"] or {}
                need((not bindings) if name != "caddy" else set(bindings) == {"80/tcp", "443/tcp"}, "exposed backend or missing Caddy ports")
                if name == "caddy":
                    need(all(b["HostIp"] == "127.0.0.1" for items in bindings.values() for b in items), "test Caddy not loopback only")
                if name == "app":
                    app_env = set(details["Config"]["Env"])
                    need({"APP_ENV=staging", "LOGIN_ENABLED=false", "RELAY_ENABLED=false"} <= app_env, "staging flags not off")
            for n in ("edge", "broker", "db"):
                need(docker("network", "inspect", "--format", "{{.Internal}}", project + "_" + n, capture=True).strip() == "true", "private network not internal")
            good("six actual ARM64 containers, limits, internal networks and loopback-only Caddy")
            caddy_id = compose("ps", "-q", "caddy", capture=True).strip()
            ca = tmp / "root.crt"
            for _ in range(30):
                result = subprocess.run(["docker", "cp", caddy_id + ":/data/caddy/pki/authorities/local/root.crt", str(ca)], env=env, capture_output=True)
                if result.returncode == 0:
                    break
                time.sleep(1)
            need(ca.is_file(), "local CA not initialized")
            def curl(host, path, status):
                result = subprocess.run(["curl", "--silent", "--show-error", "--max-time", "8", "--noproxy", "*", "--cacert", str(ca),
                                 "--resolve", f"{host}:{https}:127.0.0.1", "--write-out", "\n%{http_code}",
                                 f"https://{host}:{https}{path}"], env=env, check=True, capture_output=True, text=True).stdout
                body, code = result.rsplit("\n", 1)
                need(code == str(status), "unexpected HTTPS status for " + path)
                return body
            api, app = "staging-api.duetvault.nttung.dev", "staging-app.duetvault.nttung.dev"
            for attempt in range(30):
                try:
                    need(json.loads(curl(api, "/v1/ready", 200))["service"] == "app", "readiness identity")
                    break
                except (RuntimeError, subprocess.SubprocessError):
                    if attempt == 29:
                        raise
                    time.sleep(2)
            for host, path, svc in ((api, "/v1/health", "app"), (app, "/v1/health", "app"),
                                    (api, "/proxy/v1/health", "proxy"), (api, "/relay/v1/health", "relay")):
                need(json.loads(curl(host, path, 200))["service"] == svc, "service identity mismatch")
            for path in ("/token-broker/v1/health", "/v1/auth/otp/requests", "/v1/auth/otp/verifications", "/v1/session"):
                curl(api, path, 404)
            good("verified local CA TLS both exact hosts; app/proxy/relay health, DB readiness, private/disabled routes")
            # A harmless fake rate-limit row demonstrates data, not just schema, survives restore.
            tag = "ab" * 32
            sql = ("WITH tick AS (SELECT clock_timestamp() AS t) INSERT INTO app.auth_rate_limits "
                   "(axis,key_tag,hits,last_hit_at) SELECT 'session_ip',decode('" + tag + "','hex'),ARRAY[t],t FROM tick")
            pg(source, sql)
            sentinel_sql = "SELECT axis || '|' || encode(key_tag,'hex') || '|' || last_hit_at::text FROM app.auth_rate_limits WHERE key_tag=decode('" + tag + "','hex')"
            sentinel = pg(source, sentinel_sql)
            need(sentinel.startswith("session_ip|" + tag + "|"), "fake sentinel missing")
            # Avoid running the full stack and a second database during drill.
            compose("stop", "app", "token-broker", "proxy", "relay", "caddy")
            private, public, archives = (tmp / n for n in ("drill-private-key", "drill-public-key", "encrypted-backups"))
            for path in (private, public, archives):
                path.mkdir(mode=0o700)
            gpg = ["gpg", "--no-options", "--homedir", str(private), "--batch", "--no-tty", "--pinentry-mode", "loopback", "--passphrase", ""]
            subprocess.run(gpg + ["--quick-generate-key", "Synthetic DuetVault DRILL <drill@example.invalid>", "rsa2048", "sign", "1d"], env=env, check=True, capture_output=True)
            listing = subprocess.run(gpg + ["--with-colons", "--list-keys"], env=env, check=True, capture_output=True, text=True).stdout
            recipient = next(line.split(":")[9] for line in listing.splitlines() if line.startswith("fpr:"))
            subprocess.run(gpg + ["--quick-add-key", recipient, "rsa2048", "encr", "1d"], env=env, check=True, capture_output=True)
            public_bytes = subprocess.run(gpg + ["--export", recipient], env=env, check=True, capture_output=True).stdout
            subprocess.run(["gpg", "--no-options", "--homedir", str(public), "--batch", "--import"], input=public_bytes, env=env, check=True, capture_output=True)
            public_secret = subprocess.run(["gpg", "--no-options", "--homedir", str(public), "--batch", "--with-colons", "--list-secret-keys"], env=env, check=True, capture_output=True, text=True).stdout
            need(not any(line.startswith("sec:") for line in public_secret.splitlines()), "private key leaked into backup keyring")
            archive = physical_backup.physical_save(source, env, archives, public, recipient)
            need(archive.stat().st_mode & 0o077 == 0 and archive.read_bytes()[:5] != b"PGDMP", "backup plaintext or nonprivate")
            good("real pg_basebackup streamed to public-recipient GPG, ciphertext-only atomic archive")
            broken = archives / "truncated.pgbase.tar.gpg"
            data = archive.read_bytes()
            broken.write_bytes(data[:len(data)//2]); broken.chmod(0o600)
            for attempted, keyring in ((archive, public), (broken, private)):
                try:
                    physical_backup.restore_new(env, attempted, keyring, local["postgres"], hashlib.sha256(attempted.read_bytes()).hexdigest(), architecture)
                    raise RuntimeError("invalid archive/key accepted")
                except (ValueError, subprocess.CalledProcessError, tarfile.TarError):
                    pass
            good("wrong key/truncated ciphertext rejected before creating restore target")
            try:
                physical_backup.restore_new(env, archive, private, local["postgres"], "0" * 64, architecture)
                raise RuntimeError("incorrect trusted digest accepted")
            except ValueError:
                pass
            restore_id, restore_volume = physical_backup.restore_new(env, archive, private, local["postgres"], hashlib.sha256(data).hexdigest(), architecture)
            for _ in range(90):
                if subprocess.run(["docker", "exec", restore_id, "pg_isready", "-h", "127.0.0.1", "-U", "duovault", "-d", "duovault"], env=env, capture_output=True).returncode == 0:
                    break
                time.sleep(1)
            restored_ledger = migrate(restore_id, "plan")
            need(restored_ledger.strip().splitlines()[-1] == ledger.strip().splitlines()[-1], "restored ledger mismatch")
            need(pg(restore_id, sentinel_sql) == sentinel, "data sentinel mismatch")
            def schema(cid):
                result = docker("exec", "--user", "postgres", cid, "pg_dump", "-w", "-U", "duovault", "-d", "duovault", "--schema-only", capture=True)
                return "\n".join(line for line in result.splitlines() if not line.startswith(("\\restrict ", "\\unrestrict ")))
            original_schema, restored_schema = schema(source), schema(restore_id)
            if original_schema != restored_schema:
                for line in list(difflib.unified_diff(original_schema.splitlines(), restored_schema.splitlines(), fromfile="source schema", tofile="restored schema", n=2))[:100]:
                    print(line, flush=True)
                raise RuntimeError("schema/ACL dump mismatch")
            role_sql = "SELECT rolname || '|' || rolsuper::text || '|' || rolcanlogin::text || '|' || rolbypassrls::text FROM pg_roles WHERE rolname LIKE 'duetvault_%' ORDER BY rolname"
            need(pg(source, role_sql) == pg(restore_id, role_sql), "role properties mismatch")
            # Actual app readiness uses the exact catalog fingerprint. Extract the
            # same fixed SQL from the release (Rust string literal), never alter it.
            rust = (staging.ROOT / "backend/postgres/src/schema.rs").read_text()
            literal = re.search(r'const SCHEMA_FINGERPRINT_SQL: &str = ("(?:[^"\\]|\\.)*");', rust, re.S).group(1)
            # Rust allows literal line breaks and backslash-newline continuation;
            # JSON decodes the remaining quoted escape sequences without eval.
            fingerprint_sql = json.loads(literal.replace("\\\n", "").replace("\n", "\\n"))
            expected = re.search(r'EXPECTED_SCHEMA_SHA256: &str =\s*"([a-f0-9]{64})"', rust).group(1)
            need(pg(source, "SET search_path=''; " + fingerprint_sql) == expected and
                 pg(restore_id, "SET search_path=''; " + fingerprint_sql) == expected, "canonical readiness fingerprint differs")
            good("physical restore to fresh PG17: migration ledger, fake row, exact schema/ACL, role properties and readiness fingerprint identical")
        finally:
            for keyring in (tmp / "drill-private-key", tmp / "drill-public-key"):
                if keyring.is_dir():
                    subprocess.run(["gpgconf", "--homedir", str(keyring), "--kill", "gpg-agent"], env=env, capture_output=True)
            if restore_id and re.fullmatch(r"[0-9a-f]{12,64}", restore_id):
                docker("rm", "-f", "-v", restore_id)
            if restore_volume:
                docker("volume", "rm", restore_volume)
            compose("down", "--volumes")
            good("removed only fixture-owned disposable project and restore container")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image-prefix", required=True, help="locally built native image tag prefix, no pull")
    parser.add_argument("--architecture", choices=sorted(staging.ARCHITECTURES), default="arm64")
    args = parser.parse_args()
    if not re.fullmatch(r"duetvault-staging-local-[a-f0-9]{7,40}", args.image_prefix):
        sys.exit("Only explicit local staging fixture image prefix accepted")
    main(args.image_prefix, args.architecture)
