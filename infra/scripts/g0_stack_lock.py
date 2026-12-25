#!/usr/bin/env python3
"""Khóa các lệnh thay đổi stack dev để checker và dev.sh không đua nhau."""

import fcntl
import os
from pathlib import Path
import subprocess
import sys

# Stable across shells that choose different TMPDIR values, isolated per user.
LOCK_FILE = Path(f"/tmp/duetvault-dev-stack-{os.getuid()}.lock")


class LockBusy(RuntimeError):
    """Một lượt thao tác stack dev khác đang giữ khóa."""


def acquire():
    descriptor = os.open(LOCK_FILE, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    lock = os.fdopen(descriptor, "a+")
    try:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError as error:
        lock.close()
        raise LockBusy from error
    return lock


def verify_inherited():
    # flock trên cùng open-file description; FD từ một lượt khác bị từ chối.
    descriptor = int(os.environ.get("DUETVAULT_STACK_LOCK_FD", ""))
    stat = os.fstat(descriptor)
    path_stat = LOCK_FILE.stat()
    if (stat.st_dev, stat.st_ino) != (path_stat.st_dev, path_stat.st_ino):
        raise OSError("FD không trỏ tới file khóa")
    fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
    return descriptor


def checked_inherited():
    try:
        return verify_inherited()
    except BlockingIOError:
        print("dev.sh: stack duetvault-dev đang được một lượt khác sử dụng; "
              "đợi lượt đó kết thúc rồi chạy lại", file=sys.stderr)
    except (ValueError, OSError):
        print("stack lock: FD nội bộ không hợp lệ; từ chối lệnh", file=sys.stderr)
    raise SystemExit(1)


def run_locked(command):
    inherited = os.environ.get("DUETVAULT_STACK_LOCK_FD")
    if inherited is not None:
        descriptor = checked_inherited()
        env = os.environ.copy()
        env["DUETVAULT_STACK_LOCK_INTERNAL"] = "1"
        return subprocess.call(command, env=env, pass_fds=(descriptor,))

    try:
        lock = acquire()
    except LockBusy:
        print("dev.sh: stack duetvault-dev đang được một lượt khác sử dụng; "
              "đợi lượt đó kết thúc rồi chạy lại", file=sys.stderr)
        return 1
    with lock:
        env = os.environ.copy()
        env["DUETVAULT_STACK_LOCK_FD"] = str(lock.fileno())
        env["DUETVAULT_STACK_LOCK_INTERNAL"] = "1"
        return subprocess.call(command, env=env, pass_fds=(lock.fileno(),))


if __name__ == "__main__":
    if sys.argv[1:] == ["--verify-inherited"]:
        checked_inherited()
        raise SystemExit(0)
    if len(sys.argv) < 3 or sys.argv[1] != "--run":
        raise SystemExit("cách dùng: g0_stack_lock.py --run COMMAND [ARGS...]")
    raise SystemExit(run_locked(sys.argv[2:]))
