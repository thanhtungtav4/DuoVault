#!/usr/bin/env python3
"""Bằng chứng G0/D9: dựng sạch toàn backend bằng Docker Compose rồi kiểm tra.

    python3 infra/scripts/g0_stack_check.py [--summary FILE]

Giữ khóa độc quyền xuyên suốt lượt chạy; dev.sh up/down/clean/db-roles khác sẽ bị từ
chối. Kernel nhả khóa khi mọi FD giữ khóa đóng, kể cả sau SIGKILL. Chỉ lượt đã
giữ khóa từ lúc xác nhận project trống mới được dọn; nếu chết bất ngờ, lượt
sau dừng lại và hướng dẫn dọn thủ công sau khi kiểm tra.

Thứ tự: up từ volume trống, smoke, /v1/ready phải là 503 khi chưa có schema,
áp migration, /v1/ready phải là 200, down rồi up lại trên cùng volume, mọi
thứ vẫn đúng. Cuối cùng xóa project duetvault-dev do chính lượt này tạo.

Từ chối chạy nếu project đã có container, volume hoặc network: không xóa dữ liệu của
người khác. Chỉ dữ liệu giả. Migration được xem và áp bằng đúng lệnh vận hành
db-migrate.sh; sổ migration được đọc lại bằng đường riêng của fixture PG17.
"""

import argparse
import contextlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[2]
DEV = str(ROOT / "infra" / "scripts" / "dev.sh")
MIGRATE = str(ROOT / "infra" / "scripts" / "db-migrate.sh")
PROJECT = "duetvault-dev"
READY = "http://127.0.0.1:18080/v1/ready"
SERVICES = {"postgres", "app", "token-broker", "proxy", "relay", "caddy", "mailpit"}

sys.path.insert(0, str(ROOT / "tools" / "db"))
import test_pg17 as pg17  # noqa: E402
import g0_stack_lock  # noqa: E402

# Đọc sổ migration bằng Session/plan của fixture PG17, trên CSDL của Compose.
pg17.DATABASE = "duovault"

results = []


def passed(text):
    results.append(text)
    print(f"g0: PASS {text}", flush=True)


def require(ok, text):
    if not ok:
        raise RuntimeError(text)


def out(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True, cwd=ROOT).stdout.strip()


def pin_daemon():
    # Đồng bộ với COMPOSE_ENV_UNSET của dev.sh. Ghim DOCKER_HOST cho cả
    # lệnh docker trực tiếp, diagnostics và Session PG17 (cũng gọi docker).
    for name in (
        "POSTGRES_PASSWORD", "DUETVAULT_APP_PASSWORD", "SITE_ADDRESS", "RUST_LOG",
        "DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG",
        "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH", "DOCKER_TLS",
        "COMPOSE_PROJECT_NAME", "COMPOSE_FILE", "COMPOSE_ENV_FILES",
        "COMPOSE_DISABLE_ENV_FILE", "COMPOSE_PROFILES", "COMPOSE_PATH_SEPARATOR",
        "BUILDX_BUILDER", "BUILDX_CONFIG", "BUILDKIT_HOST", "COMPOSE_BAKE",
        "CONTAINER_HOST", "CONTAINER_CONNECTION", "PODMAN_COMPOSE_PROVIDER",
        "DUETVAULT_STACK_EXPECTED_ENDPOINT",
    ):
        os.environ.pop(name, None)
    # db-migrate.sh chỉ hỗ trợ unix socket; từ chối trước up nếu không thể
    # kiểm tra hết luồng. Không strip khoảng trắng của endpoint ngoài newline.
    endpoint = subprocess.run(
        ["docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"],
        check=True, capture_output=True, text=True, cwd=ROOT,
    ).stdout.rstrip("\n")
    require(re.fullmatch(r"unix:///[^\x00-\x1f\x7f ](?:[^\x00-\x1f\x7f]*[^\x00-\x1f\x7f ])?", endpoint),
            "docker context đang chọn không phải unix socket local")
    os.environ["DOCKER_HOST"] = endpoint
    # dev.sh/db-migrate.sh tự kiểm và ghim context; chỉ cho đi tiếp khi
    # khớp endpoint này. Context đổi giữa chừng => fail closed, không clean nhầm.
    os.environ["DUETVAULT_STACK_EXPECTED_ENDPOINT"] = endpoint


def dev(*args):
    env = os.environ.copy()
    env.pop("DUETVAULT_STACK_LOCK_INTERNAL", None)
    env["DUETVAULT_STACK_LOCK_FD"] = str(_run_lock.fileno())
    subprocess.run(["bash", DEV, *args], check=True, cwd=ROOT, env=env,
                   pass_fds=(_run_lock.fileno(),))


def migrate(command, applied, pending):
    # Không giữ stderr: lý do từ chối phải hiện ra log.
    text = subprocess.run(["bash", MIGRATE, PROJECT, command], check=True, cwd=ROOT,
                          stdout=subprocess.PIPE, text=True).stdout.strip()
    print(text, flush=True)
    expected = f"migration-executor: applied={applied} pending={pending}"
    require(text.splitlines()[-1] == expected, f"db-migrate {command}: cần '{expected}'")


def project_objects(kind):
    label = f"label=com.docker.compose.project={PROJECT}"
    args = ["docker", kind, "ls", "-q", "--filter", label]
    return out(*(args + ["-a"] if kind == "container" else args)).split()


def project_inventory():
    return [item for kind in ("container", "volume", "network")
            for item in project_objects(kind)]


def containers():
    rows = {}
    for cid in project_objects("container"):
        info = json.loads(out("docker", "container", "inspect", cid))[0]
        rows[info["Config"]["Labels"]["com.docker.compose.service"]] = info
    require(set(rows) == SERVICES, f"service lệch: {sorted(rows)}")
    return rows


def ready_status():
    try:
        with urllib.request.urlopen(READY, timeout=5) as response:
            return response.status
    except urllib.error.HTTPError as error:
        return error.code


def wait_ready(expected):
    # /v1/ready giữ kết quả một lúc ngắn, nên chờ thay vì hỏi đúng một lần.
    status = None
    for _ in range(30):
        status = ready_status()
        if status == expected:
            return
        time.sleep(1)
    raise RuntimeError(f"/v1/ready trả {status}, cần {expected}")


def check_ports(rows):
    published = {(service, binding["HostIp"])
                 for service, info in rows.items()
                 for bindings in info["NetworkSettings"]["Ports"].values()
                 for binding in bindings or []}
    require({ip for _, ip in published} == {"127.0.0.1"}, f"cổng mở ngoài localhost: {published}")
    require({service for service, _ in published} == {"caddy", "mailpit"},
            f"service không được mở cổng: {published}")


def require_nothing_pending(postgres):
    with contextlib.closing(pg17.Session(postgres)) as session:
        session.send("\n".join(pg17.runner.SESSION_SETUP_STATEMENTS))
        plan = pg17.plan(session)
    require(len(plan.applied) == pg17.LAST_MIGRATION and not plan.pending,
            f"sổ migration lệch: {len(plan.applied)} đã áp, {len(plan.pending)} còn chờ")


def check():
    dev("up")
    dev("smoke")
    rows = containers()
    passed("dựng từ volume trống; bảy service healthy; smoke đạt")
    check_ports(rows)
    passed("chỉ caddy và mailpit mở cổng, chỉ trên 127.0.0.1")

    wait_ready(503)
    passed("GET /v1/ready = 503 khi chưa có schema")
    postgres = rows["postgres"]["Id"]
    last = pg17.LAST_MIGRATION
    migrate("plan", 0, last)
    migrate("apply", last, 0)
    migrate("apply", last, 0)
    require_nothing_pending(postgres)
    passed(f"db-migrate.sh: plan báo {last} đang chờ, áp {last} migration, chạy lại 0 pending")
    wait_ready(200)
    passed("GET /v1/ready = 200 sau migration, app dùng login duetvault_app")

    dev("down")
    require(not project_objects("container"), "down còn sót container")
    dev("up")
    dev("smoke")
    rows = containers()
    require_nothing_pending(rows["postgres"]["Id"])
    wait_ready(200)
    passed("down rồi up trên cùng volume: 0 pending, smoke đạt, /v1/ready = 200")
    return rows


def facts(rows):
    images = [f"{service}: {info['Config']['Image']} {info['Image']}"
              for service, info in sorted(rows.items())]
    return [
        f"commit: {out('git', 'rev-parse', 'HEAD')}",
        f"cây làm việc sạch: {'không' if out('git', 'status', '--porcelain') else 'có'}",
        f"máy: {platform.system()} {platform.machine()}",
        "docker: " + out("docker", "version", "--format",
                         "{{.Server.Version}} {{.Server.Os}}/{{.Server.Arch}}"),
        "compose: " + out("docker", "compose", "version", "--short"),
        *images,
    ]


_run_lock = None


def cleanup_owned():
    """Dọn chỉ khi lượt này đã giữ khóa từ project trống tới thời điểm này."""
    try:
        project_inventory()
    except Exception as error:
        raise RuntimeError("không kiểm kê được tài nguyên còn lại; không gọi clean. "
                           f"Sau khi kiểm tra không có phiên khác, chạy '{DEV} clean --yes'") from error
    # Project ban đầu rỗng và khóa chưa từng nhả; mọi lệnh dev.sh tạo tài
    # nguyên trong đoạn này đều thuộc lượt checker. Phải kiểm kê thành công
    # trước khi gọi lệnh xóa; không dùng ID làm bằng chứng ownership.
    result = subprocess.run(["bash", DEV, "clean", "--yes"], cwd=ROOT,
                            env={**{key: value for key, value in os.environ.items()
                                    if key != "DUETVAULT_STACK_LOCK_INTERNAL"},
                                 "DUETVAULT_STACK_LOCK_FD": str(_run_lock.fileno())},
                            pass_fds=(_run_lock.fileno(),), check=False)
    try:
        leftovers = project_inventory()
    except Exception:
        leftovers = ["không kiểm kê được sau clean"]
    if result.returncode or leftovers:
        raise RuntimeError(f"không dọn được tài nguyên còn lại: {leftovers}; "
                           f"sau khi xác nhận không có phiên khác, chạy '{DEV} clean --yes'")
    passed("clean xóa hết container, volume và network do lượt này tạo")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--summary", type=Path, help="ghi thêm bản tóm tắt Markdown vào file này")
    args = parser.parse_args()

    global _run_lock
    try:
        _run_lock = g0_stack_lock.acquire()
    except g0_stack_lock.LockBusy:
        sys.exit("g0: project duetvault-dev đang được phiên khác sử dụng; "
                 "không dọn gì; tài nguyên chưa được kiểm kê. Đợi phiên đó xong, "
                 f"kiểm tra rồi chạy '{DEV} clean --yes' nếu cần dọn.")
    with _run_lock:
        try:
            pin_daemon()
            existing = project_inventory()
        except Exception as error:
            sys.exit(f"g0: không kiểm kê được tài nguyên của {PROJECT}; không dọn gì. "
                     f"Kiểm tra rồi chạy '{DEV} clean --yes' nếu cần dọn. ({error})")
        if existing:
            sys.exit(f"g0: project {PROJECT} đã có tài nguyên {existing}; "
                     "không dọn vì quyền sở hữu chưa được chứng minh. Sau khi "
                     f"kiểm tra không có phiên khác, chạy '{DEV} clean --yes' nếu cần.")
        started = time.monotonic()
        try:
            lines = facts(check())
        except BaseException:
            label = f"label=com.docker.compose.project={PROJECT}"
            try:
                subprocess.run(["docker", "ps", "-a", "--filter", label], check=False)
                for cid in project_objects("container"):
                    subprocess.run(["docker", "logs", "--tail", "40", cid], check=False)
            except BaseException as inventory_error:
                print(f"g0: không kiểm kê được container còn lại: {inventory_error}",
                      file=sys.stderr, flush=True)
            try:
                cleanup_owned()
            except BaseException as cleanup_error:
                print(f"g0: {cleanup_error}", file=sys.stderr, flush=True)
            raise
        cleanup_owned()

    lines.append(f"thời gian: {time.monotonic() - started:.0f} giây")
    report = "\n".join(["### G0: toàn backend bằng Docker Compose", "",
                        *(f"- PASS {text}" for text in results), "",
                        *(f"- `{line}`" for line in lines), ""])
    print(report, flush=True)
    if args.summary:
        with args.summary.open("a", encoding="utf-8") as file:
            file.write(report)


if __name__ == "__main__":
    main()
