#!/usr/bin/env python3
"""Operator-only first staging install helpers; safe offline config generation."""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.request

import artifact_delivery
import staging

ID = re.compile(r"[0-9a-f]{12,64}\Z")
INSPECT = ('{"id":{{json .Id}},"labels":{{json .Config.Labels}},"state":{{json .State}},'
           '"ports":{{json .NetworkSettings.Ports}},"restart":{{json .RestartCount}},'
           '"memory_limit":{{json .HostConfig.Memory}}}')
POLL_SECONDS = 5
SAMPLES = 12


def atomic_config(path, values):
    path = Path(path).absolute()
    staging.require(not path.resolve().is_relative_to(staging.ROOT), "configuration outside checkout required")
    staging.require(path.name not in ("", ".", ".."), "invalid configuration filename")
    parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    temp = ".staging-config-" + secrets.token_hex(16)
    created = False
    try:
        info = os.fstat(parent)
        staging.require(info.st_uid == os.geteuid() and not info.st_mode & 0o077, "private operator directory required")
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=parent)
        created = True
        with os.fdopen(fd, "w", encoding="ascii") as stream:
            stream.write("".join(f"{key}={value}\n" for key, value in sorted(values.items())))
            stream.flush()
            os.fsync(stream.fileno())
        # Atomic no-replace publish even if the destination appeared during
        # generation. Never open/truncate an existing file or symlink.
        os.link(temp, path.name, src_dir_fd=parent, dst_dir_fd=parent, follow_symlinks=False)
        os.fsync(parent)
    finally:
        if created:
            os.unlink(temp, dir_fd=parent)
            os.fsync(parent)
        os.close(parent)


def generate(path, record, source, pg_image, caddy_image, api_host, app_host):
    images = artifact_delivery.validate_record(record, source, "amd64")
    values = dict(images, PG_IMAGE=pg_image, CADDY_IMAGE=caddy_image,
                  STAGING_API_HOST=api_host, STAGING_APP_HOST=app_host,
                  POSTGRES_PASSWORD=secrets.token_urlsafe(48), DUETVAULT_APP_PASSWORD=secrets.token_urlsafe(48))
    staging.validate_config(values, images)
    atomic_config(path, values)


def configured_env(config, artifact_record):
    bootstrap = staging.pinned_environment(staging.profile("amd64"))
    source = artifact_delivery.checkout_commit(bootstrap)
    record = artifact_delivery.read_record(artifact_record, source, "amd64")
    images = artifact_delivery.validate_record(record, source, "amd64")
    values = staging.read_config(config, images)
    staging.require(staging.HOSTS <= values.keys(), "explicit approved staging hostnames required")
    env = staging.pinned_environment(dict(values, **staging.profile("amd64")))
    staging.verify_config(env)
    staging.verify_daemon(env)
    return env


def project_containers(env, *, running=True):
    ids = staging.run(["docker", "ps", "-aq", "--filter", f"label=com.docker.compose.project={staging.PROJECT}"], env, True, timeout=10).splitlines()
    staging.require(len(ids) <= len(staging.SERVICES) and len(ids) == len(set(ids)) and all(ID.fullmatch(cid) for cid in ids), "unexpected staging container inventory")
    result = {}
    for cid in ids:
        item = json.loads(staging.run(["docker", "inspect", "--format", INSPECT, cid], env, True, timeout=10))
        labels = item["labels"]
        service = labels.get("com.docker.compose.service")
        staging.require(labels.get("com.docker.compose.project") == staging.PROJECT and service in staging.SERVICES and service not in result
                        and ID.fullmatch(item["id"]) and item["id"].startswith(cid), "unexpected staging container identity")
        ports = item["ports"] or {}
        published = {p: bindings for p, bindings in ports.items() if bindings}
        if service == "caddy" and running:
            staging.require(set(published) == {"80/tcp", "443/tcp"} and all(all(b["HostPort"] == p.split("/")[0] for b in bindings) for p, bindings in published.items()), "unexpected edge publications")
        elif service != "caddy":
            staging.require(not published, "backend port published")
        if running:
            state = item["state"]
            staging.require(state["Running"] and not state["OOMKilled"] and int(item["memory_limit"]) == staging.MEMORY_MIB["amd64"][service] * 1024**2, "staging service not running or memory cap mismatch")
            # Caddy image has no Docker healthcheck. Its HTTPS probes below
            # prove edge service rather than inventing a Docker healthy state.
            if service != "caddy" or state.get("Health"):
                staging.require(state.get("Health", {}).get("Status") == "healthy", "staging service unhealthy")
        result[service] = item
    staging.require(not running or set(result) == staging.SERVICES, "missing staging service")
    return result


def verify_host_listeners(output):
    for line in output.splitlines():
        fields = line.split()
        staging.require(len(fields) >= 6 and fields[0] in {"tcp", "udp"}, "unknown listener format")
        host, sep, port = fields[4].rpartition(":")
        staging.require(sep and port.isdigit(), "invalid listener endpoint")
        host = host.strip("[]").split("%", 1)[0]
        if host != "*" and ipaddress.ip_address(host).is_loopback:
            continue
        staging.require(fields[0] == "tcp" and int(port) in {22, 80, 443}, "unexpected non-loopback listener")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def opener():
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())


def health_probe(env, client, key, path, service=None):
    with client.open("https://" + env[key] + path, timeout=5) as response:
        staging.require(response.status == 200, "staging HTTPS probe failed")
        data = response.read(65537)
        staging.require(len(data) <= 65536, "oversize health response")
        if service is not None:
            staging.require(json.loads(data).get("service") == service, "staging health identity mismatch")


def denied_probe(env, client, path, data=None):
    request = urllib.request.Request("https://" + env["STAGING_API_HOST"] + path, data=data,
                                     headers={"Content-Type": "application/json"} if data else {})
    try:
        with client.open(request, timeout=5):
            raise ValueError("unexpected public staging route")
    except urllib.error.HTTPError as error:
        try:
            staging.require(error.code == 404, "staging disabled route did not deny")
        finally:
            error.close()


def smoke(env):
    project_containers(env)
    verify_host_listeners(staging.run(["ss", "-H", "-lntu"], env, True, timeout=10))
    client = opener()
    for key, path, service in (("STAGING_API_HOST", "/v1/health", "app"), ("STAGING_APP_HOST", "/v1/health", "app"),
                               ("STAGING_API_HOST", "/proxy/v1/health", "proxy"), ("STAGING_API_HOST", "/relay/v1/health", "relay"),
                               ("STAGING_API_HOST", "/v1/ready", None)):
        health_probe(env, client, key, path, service)
    # Negative synthetic login only: login is intentionally disabled, no OTP
    # is requested/sent successfully and no real address or token is used.
    denied_probe(env, client, "/v1/auth/otp/requests", b'{"email":"fixture@example.invalid"}')
    for path in ("/v1/auth/otp/verifications", "/v1/session", "/token-broker/v1/health", "/v1/dev/devices/list", "/v1/dev/spaces"):
        denied_probe(env, client, path)
    print("staging smoke: six services, verified HTTPS, readiness, denied synthetic login/dev routes and listener inventory OK")


def cgroup_sample(item):
    pid = int(item["state"]["Pid"])
    staging.require(pid > 0, "missing container process")
    value = Path(f"/proc/{pid}/cgroup").read_text().splitlines()
    matches = [line.removeprefix("0::") for line in value if line.startswith("0::/")]
    staging.require(len(matches) == 1, "unified cgroup v2 required")
    base = Path("/sys/fs/cgroup")
    path = (base / matches[0].lstrip("/")).resolve()
    staging.require(path.is_relative_to(base) and path.name in {item["id"], "docker-" + item["id"] + ".scope"}, "unproven container cgroup")
    def counters(name):
        return {key: int(count) for key, count in (line.split() for line in (path / name).read_text().splitlines())}
    events = counters("memory.events")
    # cgroup anon is anonymous resident memory, not sum of individual RSS.
    # Process VmRSS sampled across cgroup tasks is separately labelled; shared
    # pages can double count, and disappearing processes mark sample partial.
    rss = 0
    partial = False
    for process in (path / "cgroup.procs").read_text().splitlines():
        staging.require(process.isdigit(), "invalid cgroup process")
        try:
            membership = Path(f"/proc/{process}/cgroup").read_text().splitlines()
            if "0::" + matches[0] not in membership:
                partial = True
                continue
            status = Path(f"/proc/{process}/status").read_text()
            match = re.search(r"^VmRSS:\s+(\d+) kB$", status, re.MULTILINE)
            if match is None:
                partial = True
                continue
            rss += int(match[1]) * 1024
        except FileNotFoundError:
            partial = True
    return {"current_bytes": int((path / "memory.current").read_text()), "cgroup_peak_bytes": int((path / "memory.peak").read_text()),
            "anon_bytes": counters("memory.stat")["anon"], "sampled_rss_bytes": rss, "rss_partial": partial,
            "oom": events["oom"], "oom_kill": events["oom_kill"]}


def host_sample():
    data = Path("/proc/meminfo").read_text()
    values = {}
    for key in ("MemAvailable", "SwapTotal", "SwapFree"):
        match = re.search(rf"^{key}:\s+(\d+) kB$", data, re.MULTILINE)
        staging.require(match is not None, "host memory metric unavailable")
        values[key + "_bytes"] = int(match[1]) * 1024
    values["docker_disk_free_bytes"] = shutil.disk_usage("/var/lib/docker").free
    return values


def measure(env):
    client = opener()
    initial = project_containers(env)
    baseline = {name: cgroup_sample(item) for name, item in initial.items()}
    records = []
    start = time.monotonic()
    for index in range(SAMPLES):
        # One verified read-only request per five-second sample, no concurrent
        # requests, OTP, real content, or stress test. ~60s on healthy host.
        health_probe(env, client, "STAGING_API_HOST" if index % 2 == 0 else "STAGING_APP_HOST", "/v1/health", "app")
        current = project_containers(env)
        for service, item in current.items():
            staging.require(item["id"] == initial[service]["id"] and item["restart"] == initial[service]["restart"], "container restarted during sample")
        records.append({"sample": index + 1, "elapsed_seconds": round(time.monotonic() - start, 3),
                        "host": host_sample(), "services": {name: cgroup_sample(item) for name, item in current.items()}})
        staging.require(time.monotonic() - start <= SAMPLES * POLL_SECONDS + 15, "measurement exceeded bounded sample window")
        remaining = start + (index + 1) * POLL_SECONDS - time.monotonic()
        if remaining > 0:
            time.sleep(remaining)
    for name in initial:
        first = baseline[name]
        staging.require(all(row["services"][name]["oom"] == first["oom"] and row["services"][name]["oom_kill"] == first["oom_kill"] for row in records), "OOM event during sample")
    print(json.dumps({"sample_seconds": round(time.monotonic() - start, 3), "baseline": baseline, "samples": records}, sort_keys=True))


def remove(env, confirm):
    staging.require(confirm == staging.PROJECT, "explicit staging project confirmation required")
    project_containers(env, running=False)
    # No --volumes, --rmi, prune, arbitrary path or project. Preserve data,
    # backups, receipt, config and images for reviewed rollback.
    staging.compose(env, "down")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    generate_cmd = actions.add_parser("generate")
    for name in ("config", "artifact-record", "pg-image", "caddy-image", "api-host", "app-host"):
        generate_cmd.add_argument("--" + name, required=True)
    for name in ("smoke", "measure", "remove"):
        cmd = actions.add_parser(name)
        cmd.add_argument("--config", required=True)
        cmd.add_argument("--artifact-record", required=True)
        if name == "remove":
            cmd.add_argument("--confirm-project", required=True)
    args = parser.parse_args()
    if args.action == "generate":
        env = {k: os.environ[k] for k in ("PATH", "HOME", "LANG", "LC_ALL") if k in os.environ}
        source = artifact_delivery.checkout_commit(env)
        record = artifact_delivery.read_record(args.artifact_record, source, "amd64")
        generate(args.config, record, source, args.pg_image, args.caddy_image, args.api_host, args.app_host)
        print("private staging configuration created (values not printed)")
    else:
        env = configured_env(args.config, args.artifact_record)
        if args.action == "smoke":
            smoke(env)
        elif args.action == "measure":
            measure(env)
        else:
            remove(env, args.confirm_project)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError, urllib.error.URLError):
        sys.exit("staging first-install action refused or failed; no private values printed")
