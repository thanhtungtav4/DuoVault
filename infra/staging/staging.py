#!/usr/bin/env python3
"""Staging-only operator entrypoint; no network or destructive work by default."""
import argparse
import json
import os
from pathlib import Path
import re
import stat
import shutil
import subprocess
import sys
import urllib.error
import urllib.request

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
PROJECT = "duetvault-staging"
IMAGES = {"PG_IMAGE", "CADDY_IMAGE", "APP_IMAGE", "BROKER_IMAGE", "PROXY_IMAGE", "RELAY_IMAGE"}
PASSWORDS = {"POSTGRES_PASSWORD", "DUETVAULT_APP_PASSWORD"}
HOSTS = {"STAGING_API_HOST", "STAGING_APP_HOST"}
SERVICES = {"postgres", "app", "token-broker", "proxy", "relay", "caddy"}
IMAGE = re.compile(r"[a-z0-9][a-z0-9._/-]*@sha256:[0-9a-f]{64}\Z")
ARCHITECTURES = {"arm64", "amd64"}
ARCH_ALIASES = {"arm64": {"arm64", "aarch64"}, "amd64": {"amd64", "x86_64"}}
# Provisional caps, not measured capacity. No feature or security gate changes.
MEMORY_MIB = {"arm64": {"postgres": 1024, "app": 512, "token-broker": 256, "proxy": 384, "relay": 384, "caddy": 192},
              "amd64": {"postgres": 576, "app": 256, "token-broker": 128, "proxy": 128, "relay": 128, "caddy": 128}}
IMAGE_KEYS = {"postgres": "PG_IMAGE", "app": "APP_IMAGE", "token-broker": "BROKER_IMAGE", "proxy": "PROXY_IMAGE", "relay": "RELAY_IMAGE", "caddy": "CADDY_IMAGE"}


def require(condition, detail):
    if not condition:
        raise ValueError(detail)


def read_config(path, local_images=None):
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
        require(sep and key in IMAGES | PASSWORDS | HOSTS and key not in values,
                "unknown, duplicate or malformed configuration entry")
        values[key] = value
    return validate_config(values, local_images)


def validate_config(values, local_images=None):
    require(values.keys() in (IMAGES | PASSWORDS, IMAGES | PASSWORDS | HOSTS), "configuration incomplete")
    if HOSTS <= values.keys():
        for key in HOSTS:
            host = values[key]
            require(len(host) <= 253 and re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?", host), "invalid staging DNS hostname")
        api_prefix, api_suffix = values["STAGING_API_HOST"].split(".", 1)
        app_prefix, app_suffix = values["STAGING_APP_HOST"].split(".", 1)
        require(api_prefix == "staging-api" and app_prefix == "staging-app" and api_suffix == app_suffix,
                "expected separate staging-api/staging-app sibling hostnames")
    for key in IMAGES:
        if local_images is not None and key in local_images:
            require(IMAGE.fullmatch(values[key]) and values[key] == local_images[key], f"{key} does not match trusted artifact receipt")
            continue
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



def architecture(env):
    arch = env.get("STAGING_ARCH", "arm64")
    require(arch in ARCHITECTURES, "unsupported staging architecture")
    return arch


def profile(arch):
    require(arch in ARCHITECTURES, "unsupported staging architecture")
    result = {"STAGING_ARCH": arch}
    result.update({"STAGING_MEM_" + svc.upper().replace("-", "_"): str(mib) + "m"
                   for svc, mib in MEMORY_MIB[arch].items()})
    result.update(STAGING_PG_SHM="128m" if arch == "amd64" else "256m",
                  STAGING_PG_SHARED="128MB" if arch == "amd64" else "256MB",
                  STAGING_PG_MAINTENANCE="32MB" if arch == "amd64" else "64MB")
    return result


def verify_daemon(env):
    arch = architecture(env)
    observed = run(["docker", "info", "--format", "{{.OSType}}|{{.Architecture}}"], env, True).strip().split("|")
    require(len(observed) == 2 and observed[0] == "linux" and observed[1] in ARCH_ALIASES[arch], "Docker daemon architecture mismatch")


def verify_image(env, image):
    identity = run(["docker", "image", "inspect", "--format", "{{.Os}}|{{.Architecture}}", image], env, True).strip()
    require(identity == "linux|" + architecture(env), "image architecture or identity mismatch")


def verify_images(env):
    for key in IMAGE_KEYS.values():
        verify_image(env, env[key])



def version_tuple(value):
    # Debian/Ubuntu package revisions include internal '-' and '~'; accept
    # only structured tokens, not arbitrary whitespace or command fragments.
    match = re.fullmatch(r"v?(\d+)\.(\d+)\.(\d+)(?:[-+][A-Za-z0-9]+(?:[.+~-][A-Za-z0-9]+)*)?", value)
    require(match is not None, "invalid Docker/Compose version")
    return tuple(int(part) for part in match.groups())


def verify_update_ports(env, listeners):
    # The only acceptable occupied public ports belong to the currently
    # running staging Caddy. Fail closed if ownership cannot be proven.
    ids = set()
    for port in (80, 443):
        published = run(["docker", "ps", "-q", "--filter", f"publish={port}/tcp"], env, True).splitlines()
        require(len(published) == 1 and re.fullmatch(r"[0-9a-f]{12,64}", published[0]), "update needs exact Caddy publication")
        ids.add(published[0])
    require(len(ids) == 1, "update ports belong to different containers")
    inspected = json.loads(run(["docker", "inspect", next(iter(ids))], env, True))
    require(len(inspected) == 1, "ambiguous update Caddy identity")
    container = inspected[0]
    labels = container["Config"]["Labels"]
    require(labels.get("com.docker.compose.project") == PROJECT and labels.get("com.docker.compose.service") == "caddy"
            and container["State"]["Running"], "update port owner is not running staging Caddy")
    ports = container["NetworkSettings"]["Ports"]
    require(set(ports) == {"80/tcp", "443/tcp"} and all(ports[f"{port}/tcp"] and
            all(p["HostPort"] == str(port) for p in ports[f"{port}/tcp"]) for port in (80, 443)), "unexpected Caddy port binding")
    ips = {net[key] for net in container["NetworkSettings"]["Networks"].values()
           for key in ("IPAddress", "GlobalIPv6Address") if net.get(key)}
    # NAT-only publication can have no listening process. Where docker-proxy
    # listens, inspect its exact per-port/container endpoint, not merely name.
    for line in listeners.splitlines():
        fields = line.split()
        require(len(fields) >= 6, "unparseable listener ownership")
        port = fields[3].rsplit(":", 1)[-1]
        found = re.findall(r'\("docker-proxy",pid=(\d+),fd=\d+\)', line)
        require(port in {"80", "443"} and len(found) == 1, "foreign or unproven port listener")
        argv = Path(f"/proc/{found[0]}/cmdline").read_bytes().decode("ascii").rstrip("\0").split("\0")
        def arg(name):
            at = argv.index(name) if name in argv else len(argv)
            return argv[at + 1] if at + 1 < len(argv) else None
        require(Path(argv[0]).name == "docker-proxy" and arg("-proto") == "tcp"
                and arg("-host-port") == port and arg("-container-port") == port
                and arg("-container-ip") in ips, "listener is not staging Caddy proxy")



def verify_ufw_status(text):
    # The ordinary staging profile has exactly six explicit inbound TCP
    # allows (both families), deny-by-default incoming/routed. Do not infer
    # protocols from bare ports, app profiles, ranges or unparsed rows.
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    require(len(lines) >= 6 and lines[0] == "Status: active", "UFW must be active")
    require(re.fullmatch(r"Logging: (?:off|on \((?:low|medium|high|full)\))", lines[1]) is not None, "unknown UFW logging status")
    require(lines[2] == "Default: deny (incoming), allow (outgoing), deny (routed)", "UFW incoming default must deny")
    require(lines[3] == "New profiles: skip" and re.fullmatch(r"To\s+Action\s+From", lines[4])
            and re.fullmatch(r"-+\s+-+\s+-+", lines[5]), "unknown UFW status layout")
    seen = set()
    for line in lines[6:]:
        match = re.fullmatch(r"(22|80|443)/tcp(\s+\(v6\))?\s+ALLOW\s+IN\s+Anywhere(\s+\(v6\))?", line)
        require(match is not None and bool(match[2]) == bool(match[3]), "unexpected UFW rule")
        rule = (int(match[1]), bool(match[2]))
        require(rule not in seen, "duplicate UFW rule")
        seen.add(rule)
    require(seen == {(port, v6) for port in (22, 80, 443) for v6 in (False, True)}, "missing required UFW TCP rule")


def preflight(env, update=False):
    """Read-only ordinary Ubuntu host inspection. No sudo, installs or writes.

    Run as an operator with access to the local daemon and read-only sshd/UFW
    status; unavailable evidence denies. Ports must be free on initial deploy.
    Existing-instance updates require separate operator handling (12B).
    """
    arch = architecture(env)
    require(arch == "amd64", "ordinary-host preflight is for amd64 staging")
    os_release = dict(line.split("=", 1) for line in Path("/etc/os-release").read_text().splitlines() if "=" in line)
    require(os_release.get("ID", "").strip('"') == "ubuntu" and os_release.get("VERSION_ID", "").strip('"') == "24.04", "Ubuntu 24.04 required")
    require(run(["uname", "-m"], env, True).strip() in ARCH_ALIASES[arch], "host architecture mismatch")
    verify_daemon(env)
    require(version_tuple(run(["docker", "version", "--format", "{{.Server.Version}}"], env, True).strip()) >= (20, 10, 0), "Docker version unsupported")
    require(version_tuple(run(["docker", "compose", "version", "--short"], env, True).strip())[0] == 2, "Compose v2 required")
    verify_ufw_status(run(["ufw", "status", "verbose"], dict(env, LC_ALL="C"), True))
    ssh = dict(line.split(None, 1) for line in run(["sshd", "-T"], env, True).splitlines() if " " in line)
    require(ssh.get("passwordauthentication") == "no" and ssh.get("kbdinteractiveauthentication") == "no"
            and ssh.get("permitrootlogin") in {"no", "prohibit-password", "without-password"}, "password SSH not disabled")
    meminfo = Path("/proc/meminfo").read_text()
    total = re.search(r"^MemTotal:\s+(\d+) kB$", meminfo, re.MULTILINE)
    available = re.search(r"^MemAvailable:\s+(\d+) kB$", meminfo, re.MULTILINE)
    require(total is not None and available is not None and int(total[1]) >= 1800 * 1024
            and (update or int(available[1]) >= sum(MEMORY_MIB[arch].values()) * 1024), "insufficient staging memory")
    require(shutil.disk_usage("/var/lib/docker").free >= 20 * 1024**3, "insufficient staging disk")
    if update:
        listeners = run(["ss", "-H", "-ltnp", "( sport = :80 or sport = :443 )"], env, True)
        verify_update_ports(env, listeners)
    else:
        require(not run(["ss", "-H", "-ltn", "( sport = :80 or sport = :443 )"], env, True).strip(), "staging TCP ports occupied")
    print("ordinary staging host read-only prerequisites valid; resource sizing remains unmeasured")


def compose(env, *args, capture=False):
    clean = dict(env)
    clean["STAGING_CADDYFILE"] = str(HERE / ("Caddyfile.operator" if HOSTS <= env.keys() else "Caddyfile"))
    return run(["docker", "compose", "--project-name", PROJECT, "--env-file", "/dev/null",
                "--file", str(HERE / "compose.yml"), *args], clean, capture)


def verify_config(env):
    config = json.loads(compose(env, "config", "--format", "json", capture=True))
    services = config["services"]
    arch = architecture(env)
    require(set(services) == SERVICES, "unexpected service inventory")
    for name, service in services.items():
        require("build" not in service and IMAGE.fullmatch(service["image"])
                and service["platform"] == "linux/" + arch and service["image"] == env[IMAGE_KEYS[name]], "immutable image or platform mismatch")
        require(not service.get("privileged") and not service.get("network_mode"), "privileged or host networking forbidden")
        require(name == "caddy" or not service.get("ports"), "only Caddy may publish ports")
    require(all(int(s["mem_limit"]) > 0 and float(s["cpus"]) > 0 for s in services.values()), "every service needs CPU and memory limits")
    require(sum(int(s["mem_limit"]) for s in services.values()) <= (1400 if arch == "amd64" else 3072) * 1024**2, "service RAM budget exceeded")
    require(all(int(s["mem_limit"]) == MEMORY_MIB[arch][name] * 1024**2 for name, s in services.items()), "service memory profile mismatch")
    require(sum(float(s["cpus"]) for s in services.values()) <= 2.0, "service CPU budget exceeded")
    require(all(s.get("logging", {}).get("options", {}).get("max-size") == "10m" and
                s["logging"]["options"].get("max-file") == "3" for s in services.values()), "bounded logs required")
    require(all(not v.get("external") for v in config["volumes"].values()), "external volumes forbidden")
    require(set(services["app"]["environment"][k] for k in ("LOGIN_ENABLED", "RELAY_ENABLED")) == {"false"}
            and services["app"]["environment"]["APP_ENV"] == "staging", "staging feature gate mismatch")
    if HOSTS <= env.keys():
        caddy = services["caddy"]
        require(all(caddy.get("environment", {}).get(key) == env[key] for key in HOSTS), "Caddy staging hosts mismatch")
        mounts = [v for v in caddy["volumes"] if v.get("target") == "/etc/caddy/Caddyfile"]
        require(len(mounts) == 1 and mounts[0].get("source") == str(HERE / "Caddyfile.operator")
                and mounts[0].get("read_only") is True, "Caddy configured-host binding mismatch")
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
    image = run(["docker", "inspect", "--format", "{{.Image}}", identity], env, True).strip()
    require(re.fullmatch(r"sha256:[a-f0-9]{64}", image), "PostgreSQL image identity invalid")
    verify_image(env, image)
    configured = run(["docker", "image", "inspect", "--format", "{{.Id}}", env["PG_IMAGE"]], env, True).strip()
    require(configured == image, "PostgreSQL container does not match configured pinned image")
    return identity


def migrate(env, action):
    run([sys.executable, str(ROOT / "backend/db/migration_executor.py"), action,
         "--container", postgres_container(env), "--database", "duovault"], env)


def smoke(env=None):
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    api = "https://staging-api.duetvault.nttung.dev"
    app = "https://staging-app.duetvault.nttung.dev"
    if env and HOSTS <= env.keys():
        api = "https://" + env["STAGING_API_HOST"]
        app = "https://" + env["STAGING_APP_HOST"]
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
    parser.add_argument("--config", type=Path)
    parser.add_argument("--artifact-record", type=Path, help="independently trusted AMD64 artifact record")
    parser.add_argument("--architecture", choices=sorted(ARCHITECTURES), default="arm64")
    parser.add_argument("--update", action="store_true", help="preflight/up existing running staging instance only")
    parser.add_argument("--confirm-backup", action="store_true", help="operator confirmation of verified pre-change backup when reusing an existing volume")
    parser.add_argument("action", choices=("validate", "preflight", "pull", "plan", "up", "smoke", "down"), default="validate", nargs="?")
    args = parser.parse_args()
    if args.action == "preflight":
        preflight(pinned_environment(profile(args.architecture)), args.update)
        return
    require(args.config is not None, "external configuration required")
    local_images = None
    if args.architecture == "amd64":
        import artifact_delivery
        require(args.artifact_record is not None, "trusted artifact record required")
        env = pinned_environment(profile(args.architecture))
        source = artifact_delivery.checkout_commit(env)
        record = artifact_delivery.read_record(args.artifact_record, source, args.architecture)
        local_images = artifact_delivery.validate_record(record, source, args.architecture)
    else:
        require(args.artifact_record is None, "artifact record is AMD64 only")
    env = pinned_environment(dict(read_config(args.config, local_images), **profile(args.architecture)))
    verify_config(env)
    if args.action == "validate":
        print("staging configuration valid; no services started")
    elif args.action == "pull":
        verify_daemon(env)
        if args.architecture == "amd64":
            # Only the two official, separately pinned bases may be pulled.
            compose(env, "pull", "postgres", "caddy")
            for key in ("PG_IMAGE", "CADDY_IMAGE"):
                verify_image(env, env[key])
        else:
            compose(env, "pull")
            verify_images(env)
    elif args.action == "up":
        verify_daemon(env)
        require(not args.update or (args.architecture == "amd64" and args.confirm_backup), "update requires confirmed backup")
        if args.architecture == "amd64":
            preflight(env, args.update)
        verify_images(env)
        if args.architecture == "amd64":
            artifact_delivery.verify_loaded_bundle(env, record)
        volume = PROJECT + "_pgdata"
        volumes = run(["docker", "volume", "ls", "--format", "{{.Name}}"], env, True).splitlines()
        if volume in volumes:
            owner = run(["docker", "volume", "inspect", "--format", '{{index .Labels "com.docker.compose.project"}}', volume], env, True).strip()
            require(owner == PROJECT, "existing volume belongs to a different project")
            require(args.confirm_backup, "existing volume requires operator-confirmed pre-change backup")
            # Never migrate while an old or incompatible app is serving.
            compose(env, "stop", "caddy", "app", "token-broker", "proxy", "relay")
            if args.architecture == "amd64" and args.update:
                compose(env, "stop", "postgres")
                preflight(env)  # all public ports free and full headroom before restart
        else:
            require(not args.update, "update requires existing staging volume")
        # Never build or pull implicitly. Initial bootstrap before app readiness.
        compose(env, "up", "-d", "--no-build", "--pull", "never", "--wait", "postgres")
        migrate(env, "apply")
        migrate(env, "plan")
        compose(env, "up", "-d", "--no-build", "--pull", "never", "--wait")
    elif args.action == "plan":
        verify_daemon(env)
        migrate(env, "plan")
    elif args.action == "smoke":
        smoke(env)
    elif args.action == "down":
        verify_daemon(env)
        compose(env, "down")  # intentionally no --volumes


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError, urllib.error.URLError):
        # Never print config values, compose rendered JSON, URL credentials,
        # process environment or captured subprocess stderr.
        print("staging action refused or failed; check operator prerequisites and redacted service status", file=sys.stderr)
        sys.exit(1)
