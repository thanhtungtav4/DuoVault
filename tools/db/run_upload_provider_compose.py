"""Run Work6 against actual disposable Compose fake provider and Docker PG17.

The app and broker are real loopback TCP fixture servers from the exact Rust
test; only the fake provider runs in its separate Compose container. Never
loads project .env credentials, attaches to a product stack or publishes
beyond a random 127.0.0.1 port.
"""
import argparse
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import uuid

ROOT = Path(__file__).resolve().parents[2]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--no-build", action="store_true",
                        help="use previously built local dev provider image")
    args = parser.parse_args()
    project = "dv-upload-fixture-" + uuid.uuid4().hex[:12]
    prefix = ["docker", "compose", "--env-file", "/dev/null",
              "-p", project, "-f", str(ROOT / "infra/compose/docker-compose.upload-test.yml")]
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("DEV_", "DOT_FIXTURE_UPLOAD_", "PG", "DUETVAULT_TEST_", "COMPOSE_"))
           and k not in ("DATABASE_URL", "WORKER_DATABASE_URL", "DOCKER_HOST", "DOCKER_CONTEXT")}
    # No remote Docker daemon or context, even if caller exported one.
    context = subprocess.check_output(["docker", "context", "show"], env=env, text=True).strip()
    endpoints = json.loads(subprocess.check_output(
        ["docker", "context", "inspect", context], env=env))
    if (len(endpoints) != 1
            or not endpoints[0]["Endpoints"]["docker"]["Host"].startswith(("unix:///", "npipe://"))):
        raise RuntimeError("local Docker daemon required for disposable upload fixture")
    write, delete = secrets.token_hex(32), secrets.token_hex(32)
    env.update(DEV_FAKE_PROVIDER_WRITE_TOKEN=write, DEV_FAKE_PROVIDER_DELETE_TOKEN=delete)
    config = json.loads(subprocess.check_output([*prefix, "config", "--format", "json"], env=env))
    if set(config["services"]) != {"fake-provider"}:
        raise RuntimeError("unexpected Compose fixture service")
    service = config["services"]["fake-provider"]
    if (set(service["networks"]) != {"fake-storage"} or config["networks"]["fake-storage"].get("external", False)
            or any("DATABASE" in key for key in service["environment"])
            or any(port.get("host_ip") != "127.0.0.1" for port in service["ports"])):
        raise RuntimeError("unsafe Compose fixture capability")
    try:
        if not args.no_build:
            subprocess.run([*prefix, "build"], env=env, cwd=ROOT, check=True)
        subprocess.run([*prefix, "up", "--detach", "--wait", "--no-build"], env=env, cwd=ROOT, check=True)
        address = subprocess.check_output([*prefix, "port", "fake-provider", "8080"], env=env, text=True).strip()
        match = re.fullmatch(r"127\.0\.0\.1:(\d+)", address)
        if not match or not 1 <= int(match.group(1)) <= 65535:
            raise RuntimeError(f"unsafe fixture publish address: {address!r}")
        container = subprocess.check_output([*prefix, "ps", "-q", "fake-provider"], env=env, text=True).strip()
        image = subprocess.check_output(["docker", "inspect", "--format", "{{.Image}}", container], env=env, text=True).strip()
        print(f"Fake provider healthy: disposable Compose project, loopback-only, image {image}", flush=True)
        # Native test runner also creates a fresh isolated PG17 container;
        # broker's internal API receives only ephemeral fixture facts.
        test_env = {**env, "DOT_FIXTURE_UPLOAD_COMPOSE": "1",
                    "DOT_FIXTURE_UPLOAD_PROVIDER_ADDR": address,
                    "DOT_FIXTURE_UPLOAD_WRITE_TOKEN": write,
                    "DOT_FIXTURE_UPLOAD_DELETE_TOKEN": delete}
        subprocess.run([sys.executable, "-Bu", "tools/db/test_pg17.py", "--upload-tests"],
                       env=test_env, cwd=ROOT, check=True)
        print("Compose provider + TCP app/broker + real PG17 journey passed", flush=True)
    finally:
        subprocess.run([*prefix, "down", "--volumes", "--remove-orphans"],
                       env=env, cwd=ROOT, check=True)


if __name__ == "__main__":
    main()
