#!/usr/bin/env python3
"""Bằng chứng G0/D9: dựng sạch toàn backend bằng Docker Compose rồi kiểm tra.

    python3 infra/scripts/g0_stack_check.py [--summary FILE]

Thứ tự: up từ volume trống, smoke, /v1/ready phải là 503 khi chưa có schema,
áp migration, /v1/ready phải là 200, down rồi up lại trên cùng volume, mọi
thứ vẫn đúng. Cuối cùng xóa project duetvault-dev do chính lượt này tạo.

Từ chối chạy nếu project đã có container hoặc volume: không xóa dữ liệu của
người khác. Chỉ dữ liệu giả. Migration được xem và áp bằng đúng lệnh vận hành
db-migrate.sh; sổ migration được đọc lại bằng đường riêng của fixture PG17.
"""

import argparse
import contextlib
import json
from pathlib import Path
import platform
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


def dev(*args):
    subprocess.run(["bash", DEV, *args], check=True, cwd=ROOT)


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


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--summary", type=Path, help="ghi thêm bản tóm tắt Markdown vào file này")
    args = parser.parse_args()

    if project_objects("container") or project_objects("volume"):
        sys.exit(f"g0: project {PROJECT} đã có container hoặc volume; tự kiểm tra rồi chạy "
                 "'infra/scripts/dev.sh clean --yes' nếu không cần nữa")
    started = time.monotonic()
    try:
        lines = facts(check())
    except BaseException:
        label = f"label=com.docker.compose.project={PROJECT}"
        subprocess.run(["docker", "ps", "-a", "--filter", label], check=False)
        for cid in project_objects("container"):
            subprocess.run(["docker", "logs", "--tail", "40", cid], check=False)
        raise
    finally:
        dev("clean", "--yes")
    require(not project_objects("container") and not project_objects("volume"), "clean còn sót")
    passed("clean xóa hết container và volume của project")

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
