#!/usr/bin/env python3
"""Staging-only operator entrypoint; no network or destructive work by default."""
import argparse
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import urllib.error
import urllib.request

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
PROJECT = "duetvault-staging"
IMAGES = {"PG_IMAGE", "CADDY_IMAGE", "APP_IMAGE", "BROKER_IMAGE", "PROXY_IMAGE", "RELAY_IMAGE"}
PASSWORDS = {"POSTGRES_PASSWORD", "DUETVAULT_APP_PASSWORD"}
SERVICES = {"postgres", "app", "token-broker", "proxy", "relay", "caddy"}
IMAGE = re.compile(r"[a-z0-9][a-z0-9._/-]*@sha256:[0-9a-f]{64}\Z")


def require(condition, detail):
    if not condition:
        raise ValueError(detail)


def read_config(path):
    path = Path(path).absolute()
    require(not path.resolve().is_relative_to(ROOT), "configuration must be outside the checkout")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "r", encoding="ascii") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                and info.st_mode & 0o077 == 0 and info.st_size <= 8192,
                "configuration must be owned by operator, regular, mode 0600")
        lines = stream.read().splitlines()
    values = {}
    for line in lines:
        if not line or line.startswith("#"):
            continue
        key, sep, value = line.partition("=")
        require(sep and key in IMAGES | PASSWORDS and key not in values,
                "unknown, duplicate or malformed configuration entry")
        values[key] = value
    require(values.keys() == IMAGES | PASSWORDS, "configuration incomplete")
    for key in IMAGES:
        require(IMAGE.fullmatch(values[key]) and len(values[key]) <= 256,
                f"{key} must name an immutable image digest")
    require(values["PG_IMAGE"].split("@")[0] in {"postgres", "docker.io/library/postgres"},
            "PG_IMAGE must name the official PostgreSQL image")
    require(values["CADDY_IMAGE"].split("@")[0] in {"caddy", "docker.io/library/caddy"},
            "CADDY_IMAGE must name the official Caddy image")
    for key in PASSWORDS:
        require(re.fullmatch(r"[A-Za-z0-9_-]{32,128}", values[key]),
                f"{key} must be 32–128 URL-safe characters")
    require(len(set(values[k] for k in PASSWORDS)) == 2, "DB passwords must differ")
    require(len(set(values[k] for k in IMAGES)) == len(IMAGES), "image references must differ")
    return values


def run(args, env, capture=False, **kwargs):
    return subprocess.run(args, env=env, check=True, text=True,
                          capture_output=capture, **kwargs).stdout


def pinned_environment(values):
    # No inherited Docker, Compose, app or build overrides; Docker context must
    # resolve to a local Unix socket before any mutation or inspection of objects.
    env = {k: os.environ[k] for k in ("PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL") if k in os.environ}
    endpoint = run(["docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"], env, True).strip()
    require(re.fullmatch(r"unix:///[^\x00-\x20\x7f]+", endpoint), "Docker endpoint must be a local Unix socket")
    env["DOCKER_HOST"] = endpoint
    env.update(values)
    return env


def compose(env, *args, capture=False):
    return run(["docker", "compose", "--project-name", PROJECT, "--env-file", "/dev/null",
                "--file", str(HERE / "compose.yml"), *args], env, capture)


def verify_config(env):
    config = json.loads(compose(env, "config", "--format", "json", capture=True))
    services = config["services"]
    require(set(services) == SERVICES, "unexpected service inventory")
    for name, service in services.items():
        require("build" not in service and IMAGE.fullmatch(service["image"])
                and service["platform"] == "linux/arm64", "all services must be immutable ARM64 images")
        require(not service.get("privileged") and not service.get("network_mode"), "privileged or host networking forbidden")
        require(name == "caddy" or not service.get("ports"), "only Caddy may publish ports")
    require(all(int(s["mem_limit"]) > 0 and float(s["cpus"]) > 0 for s in services.values()), "every service needs CPU and memory limits")
    require(sum(int(s["mem_limit"]) for s in services.values()) <= 3 * 1024**3, "service RAM budget exceeded")
    require(sum(float(s["cpus"]) for s in services.values()) <= 2.0, "service CPU budget exceeded")
    require(all(s.get("logging", {}).get("options", {}).get("max-size") == "10m" and
                s["logging"]["options"].get("max-file") == "3" for s in services.values()), "bounded logs required")
    require(all(not v.get("external") for v in config["volumes"].values()), "external volumes forbidden")
    require(set(services["app"]["environment"][k] for k in ("LOGIN_ENABLED", "RELAY_ENABLED")) == {"false"}
            and services["app"]["environment"]["APP_ENV"] == "staging", "staging feature gate mismatch")
    ports = services["caddy"]["ports"]
    require(len(ports) == 2 and {(str(p["published"]), int(p["target"]), p["protocol"]) for p in ports} ==
            {("80", 80, "tcp"), ("443", 443, "tcp")}, "Caddy ports must be TCP 80/443")
    require(set(config["networks"]) == {"edge", "broker", "db", "wan"} and
            all(config["networks"][n].get("internal") for n in ("edge", "broker", "db")), "private networks required")
    expected_networks = {"postgres": {"db"}, "app": {"edge", "broker", "db"}, "token-broker": {"broker"},
                         "proxy": {"edge", "broker"}, "relay": {"edge"}, "caddy": {"edge", "wan"}}
    require(all(set(s["networks"]) == expected_networks[n] for n, s in services.items()), "staging network membership mismatch")


def postgres_container(env):
    identity = compose(env, "ps", "-q", "postgres", capture=True).strip()
    require(re.fullmatch(r"[0-9a-f]{12,64}", identity), "need exactly one staging PostgreSQL container")
    actual = run(["docker", "inspect", "--format", '{{index .Config.Labels "com.docker.compose.project"}}|{{index .Config.Labels "com.docker.compose.service"}}|{{.State.Health.Status}}', identity], env, True).strip()
    require(actual == f"{PROJECT}|postgres|healthy", "staging PostgreSQL must be healthy")
    return identity


def migrate(env, action):
    run([sys.executable, str(ROOT / "backend/db/migration_executor.py"), action,
         "--container", postgres_container(env), "--database", "duovault"], env)


def smoke():
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    api = "https://staging-api.duetvault.nttung.dev"
    app = "https://staging-app.duetvault.nttung.dev"
    for base, path, service in ((api, "/v1/health", "app"), (app, "/v1/health", "app"),
                                (api, "/proxy/v1/health", "proxy"), (api, "/relay/v1/health", "relay")):
        with opener.open(base + path, timeout=10) as response:
            data = json.load(response)
            require(response.status == 200 and data.get("service") == service, "health identity mismatch")
    with opener.open(api + "/v1/ready", timeout=10) as response:
        require(response.status == 200, "database readiness failed")
    for path in ("/token-broker/v1/health", "/v1/auth/otp/requests",
                 "/v1/auth/otp/verifications", "/v1/session"):
        try:
            with opener.open(api + path, timeout=10):
                raise ValueError("unexpected public route")
        except urllib.error.HTTPError as error:
            require(error.code == 404, "unexpected route response")
    print("staging smoke: TLS, service identity, readiness, private/disabled routes OK")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--confirm-backup", action="store_true", help="operator confirmation of verified pre-change backup when reusing an existing volume")
    parser.add_argument("action", choices=("validate", "pull", "plan", "up", "smoke", "down"), default="validate", nargs="?")
    args = parser.parse_args()
    env = pinned_environment(read_config(args.config))
    verify_config(env)
    if args.action == "validate":
        print("staging configuration valid; no services started")
    elif args.action == "pull":
        require(run(["docker", "info", "--format", "{{.Architecture}}"], env, True).strip() in {"aarch64", "arm64"}, "ARM64 host required")
        compose(env, "pull")
    elif args.action == "up":
        require(run(["docker", "info", "--format", "{{.Architecture}}"], env, True).strip() in {"aarch64", "arm64"}, "ARM64 host required")
        volume = PROJECT + "_pgdata"
        volumes = run(["docker", "volume", "ls", "--format", "{{.Name}}"], env, True).splitlines()
        if volume in volumes:
            owner = run(["docker", "volume", "inspect", "--format", '{{index .Labels "com.docker.compose.project"}}', volume], env, True).strip()
            require(owner == PROJECT, "existing volume belongs to a different project")
            require(args.confirm_backup, "existing volume requires operator-confirmed pre-change backup")
            # Never migrate while an old or incompatible app is serving.
            compose(env, "stop", "caddy", "app", "token-broker", "proxy", "relay")
        # Never build or pull implicitly. Initial bootstrap before app readiness.
        compose(env, "up", "-d", "--no-build", "--pull", "never", "--wait", "postgres")
        migrate(env, "apply")
        migrate(env, "plan")
        compose(env, "up", "-d", "--no-build", "--pull", "never", "--wait")
    elif args.action == "plan":
        migrate(env, "plan")
    elif args.action == "smoke":
        smoke()
    elif args.action == "down":
        compose(env, "down")  # intentionally no --volumes


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError, urllib.error.URLError):
        # Never print config values, compose rendered JSON, URL credentials,
        # process environment or captured subprocess stderr.
        print("staging action refused or failed; check operator prerequisites and redacted service status", file=sys.stderr)
        sys.exit(1)
