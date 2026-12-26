#!/usr/bin/env python3
"""Test luồng sở hữu G0 bằng flock thật trên file tạm và Docker giả."""

import contextlib
import io
import json
import os
from pathlib import Path
import select
import subprocess
import sys
import unittest
from unittest import mock

import g0_stack_check as checker
import g0_stack_lock as lock
from test_infra_guards import Tree, UNIX_ENDPOINT


FAKE_DOCKER = r'''#!/usr/bin/env python3
import fcntl
import json
import os
from pathlib import Path
import sys

args = sys.argv[1:]
state_file = Path(os.environ["FAKE_STATE"])
state = json.loads(state_file.read_text())
host = os.environ.get("DOCKER_HOST")
entry = {"args": args, "host": host, "context": os.environ.get("DOCKER_CONTEXT"),
         "docker_config": os.environ.get("DOCKER_CONFIG"),
         "tls": [os.environ.get(name) for name in
                 ("DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH", "DOCKER_TLS")]}
if args[:2] == ["context", "inspect"]:
    print(("ctx-test " if ".Name" in args[-1] else "") + os.environ["FAKE_ENDPOINT"])
elif args == ["compose", "version"]:
    pass
elif args[:1] == ["-H"] and args[2:3] == ["compose"]:
    endpoint = args[1]
    entry["endpoint"] = endpoint
    if "config" in args:
        print('{"name": "duetvault-dev"}')
    elif "up" in args:
        owner = os.environ.get("FAKE_OWNER", "checker")
        state["volume"].append(owner + "-volume")
        state["container"].append(owner + "-container")
    elif args[-2:] == ["down", "-v"]:
        entry["removed"] = state["volume"][:]
        with open(os.environ["FAKE_LOCK_FILE"], "a+") as handle:
            try:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                entry["lock_busy"] = False
            except BlockingIOError:
                entry["lock_busy"] = True
        state = {kind: [] for kind in state}
elif args[:2] in (["container", "ls"], ["volume", "ls"], ["network", "ls"]):
    if os.environ.get("FAKE_INVENTORY_FAIL") == args[0]:
        entry["inventory_failed"] = True
    else:
        print("\n".join(state[args[0]]))
state_file.write_text(json.dumps(state))
with open(os.environ["FAKE_LOG"], "a") as log:
    log.write(json.dumps(entry) + "\n")
if entry.get("inventory_failed"):
    sys.exit(1)
'''


class G0StackCheckTest(unittest.TestCase):
    def setUp(self):
        self.tree = Tree(self, fake_standalone=False)
        docker = self.tree.fakebin / "docker"
        docker.write_text(FAKE_DOCKER)
        docker.chmod(0o755)
        self.state_file = self.tree.root / "state.json"
        self.set_state()
        self.env = self.tree.environment(
            FAKE_STATE=str(self.state_file), FAKE_LOCK_FILE=str(self.tree.lock_file),
            PYTHONDONTWRITEBYTECODE="1",
            DOCKER_CONFIG="/fake/poison",
            DOCKER_TLS_VERIFY="1", DOCKER_CERT_PATH="/fake/cert", DOCKER_TLS="1",
        )
        self.stdout = io.StringIO()
        self.stderr = io.StringIO()
        self.enterContext(mock.patch.object(lock, "LOCK_FILE", self.tree.lock_file))
        self.enterContext(mock.patch.object(checker, "ROOT", self.tree.root))
        self.enterContext(mock.patch.object(checker, "DEV", str(self.tree.script)))
        self.enterContext(mock.patch.object(checker, "results", []))
        self.enterContext(mock.patch.object(sys, "argv", ["g0_stack_check.py"]))
        self.enterContext(mock.patch.dict(os.environ, self.env, clear=True))
        self.enterContext(contextlib.redirect_stdout(self.stdout))
        self.enterContext(contextlib.redirect_stderr(self.stderr))

    def set_state(self, **values):
        self.state_file.write_text(json.dumps(
            {kind: values.get(kind, []) for kind in ("container", "volume", "network")}))

    def state(self):
        return json.loads(self.state_file.read_text())

    def clean_calls(self):
        return [row for row in self.tree.entries() if row["args"][-2:] == ["down", "-v"]]

    def main(self, check):
        # Không chạy HTTP, SMTP hoặc migration thật; main, inventory, dev.sh và
        # flock vẫn chạy thật, Docker duy nhất trên PATH là fake ở Tree.
        with mock.patch.object(checker, "check", side_effect=check), \
             mock.patch.object(checker, "facts", return_value=[]):
            checker.main()

    def test_busy_checker_never_cleans(self):
        with lock.acquire():
            with self.assertRaises(SystemExit) as error:
                self.main(lambda: self.fail("check không được chạy"))
        self.assertNotEqual(error.exception.code, 0)
        self.assertEqual(self.tree.entries(), [])
        self.assertEqual(self.clean_calls(), [])

    def test_existing_container_volume_or_network_never_cleans(self):
        for kind in ("container", "volume", "network"):
            with self.subTest(kind=kind):
                self.set_state(**{kind: ["foreign-resource"]})
                with self.assertRaises(SystemExit) as error:
                    self.main(lambda: self.fail("check không được chạy"))
                self.assertNotEqual(error.exception.code, 0)
                self.assertIn("foreign-resource", str(error.exception))
                self.assertEqual(self.state()[kind], ["foreign-resource"])
                self.assertEqual(self.clean_calls(), [])

    def test_initial_inventory_failure_never_runs_check_or_clean(self):
        os.environ["FAKE_INVENTORY_FAIL"] = "volume"
        with self.assertRaises(SystemExit) as error:
            self.main(lambda: self.fail("check không được chạy"))
        self.assertIn("clean --yes", str(error.exception))
        self.assertEqual(self.clean_calls(), [])

    def test_remote_context_rejected_before_inventory(self):
        os.environ["FAKE_ENDPOINT"] = "ssh://poison.invalid"
        with self.assertRaises(SystemExit) as error:
            self.main(lambda: self.fail("check không được chạy"))
        self.assertIn("không phải unix socket local", str(error.exception))
        self.assertEqual([row["args"][:2] for row in self.tree.entries()],
                         [["context", "inspect"]])

    def test_competing_up_and_db_roles_after_empty_inventory(self):
        attempts = []

        def check():
            # Phiên khác cùng worktree, ngay SAU inventory trống. Fake up
            # tạo volume mang tên foreign nếu nó lọt được qua khóa.
            for command in ("up", "db-roles"):
                result = self.tree.run([command], FAKE_STATE=str(self.state_file),
                                       FAKE_LOCK_FILE=str(self.tree.lock_file),
                                       FAKE_OWNER="foreign")
                attempts.append(result.returncode)
            checker.dev("up")

        self.main(check)
        clean = self.clean_calls()
        self.assertEqual(len(clean), 1)
        # HEAD cũ đỏ: clean đã xóa foreign-volume do phiên khác tạo.
        self.assertNotIn("foreign-volume", clean[0]["removed"],
                         f"phiên khác có kết quả {attempts}; clean={clean}")
        self.assertTrue(all(code != 0 for code in attempts), attempts)
        self.assertEqual(clean[0]["removed"], ["checker-volume"])
        self.assertTrue(clean[0]["lock_busy"])

    def test_error_and_interrupt_clean_once_under_lock_and_preserve_original(self):
        for original in (RuntimeError("synthetic failure"), KeyboardInterrupt()):
            with self.subTest(error=type(original).__name__):
                self.tree.log.unlink(missing_ok=True)

                def check():
                    checker.dev("up")
                    raise original

                with self.assertRaises(type(original)) as caught:
                    self.main(check)
                self.assertIs(caught.exception, original)
                calls = self.clean_calls()
                self.assertEqual(len(calls), 1)
                self.assertTrue(calls[0]["lock_busy"])
                self.assertEqual(calls[0]["removed"], ["checker-volume"])
                self.assertEqual(self.state()["volume"], [])

    def test_failed_inventory_before_cleanup_never_cleans(self):
        def check():
            checker.dev("up")
            os.environ["FAKE_INVENTORY_FAIL"] = "volume"
            raise RuntimeError("original failure")

        with self.assertRaisesRegex(RuntimeError, "original failure"):
            self.main(check)
        self.assertEqual(self.clean_calls(), [])
        self.assertEqual(self.state()["volume"], ["checker-volume"])
        self.assertIn("clean --yes", self.stderr.getvalue())
        self.assertIn("không kiểm kê được", self.stderr.getvalue())

    def test_successful_check_but_failed_inventory_never_cleans(self):
        def check():
            checker.dev("up")
            os.environ["FAKE_INVENTORY_FAIL"] = "network"

        with self.assertRaisesRegex(RuntimeError, "clean --yes"):
            self.main(check)
        self.assertEqual(self.clean_calls(), [])
        self.assertEqual(self.state()["volume"], ["checker-volume"])

    def test_sigkill_releases_lock_and_next_checker_refuses_orphan(self):
        # SIGKILL chỉ tiến trình Python giả riêng, không đụng Docker/process thật.
        script = (
            "import sys,time; from pathlib import Path; "
            "sys.path.insert(0, sys.argv[1]); import g0_stack_lock as lock; "
            "lock.LOCK_FILE=Path(sys.argv[2]); held=lock.acquire(); "
            "print('locked',flush=True); time.sleep(60)"
        )
        proc = subprocess.Popen(
            [sys.executable, "-c", script, str(Path(lock.__file__).parent),
             str(self.tree.lock_file)], stdout=subprocess.PIPE, text=True,
        )
        try:
            self.assertTrue(select.select([proc.stdout], [], [], 5)[0])
            self.assertEqual(proc.stdout.readline().strip(), "locked")
            self.set_state(volume=["orphan"])
            with self.assertRaises(SystemExit):
                self.main(lambda: self.fail("busy checker"))
        finally:
            proc.kill()
            proc.wait(timeout=5)
            proc.stdout.close()
        self.assertEqual(proc.returncode, -9)
        with self.assertRaises(SystemExit) as error:
            self.main(lambda: self.fail("orphan checker"))
        self.assertIn("orphan", str(error.exception))
        self.assertEqual(self.clean_calls(), [])
        self.assertEqual(self.state()["volume"], ["orphan"])

    def test_checker_and_dev_use_same_local_endpoint_not_poison_host(self):
        def check():
            checker.dev("up")
            checker.out("docker", "version")
            checker.project_objects("container")
            # Lỗi giữa chừng kiểm cả diagnostics và cleanup.
            raise RuntimeError("fake failure")

        with self.assertRaisesRegex(RuntimeError, "fake failure"):
            self.main(check)
        calls = self.tree.entries()
        direct = [row for row in calls if row["args"][:1] not in (["context"], ["-H"], ["compose"])]
        self.assertTrue(direct)
        for row in calls:
            self.assertIsNone(row["context"], row)
            self.assertIsNone(row["docker_config"], row)
            self.assertEqual(row["tls"], [None, None, None], row)
            if row["args"][:1] == ["context"] or row["args"] == ["compose", "version"]:
                self.assertIsNone(row["host"], row)
            elif row["args"][:1] == ["-H"]:
                self.assertEqual(row["endpoint"], UNIX_ENDPOINT, row)
                self.assertIsNone(row["host"], row)
            else:
                self.assertEqual(row["host"], UNIX_ENDPOINT, row)
        self.assertEqual(len(self.clean_calls()), 1)

    def test_context_changed_after_inventory_refuses_cleanup_on_other_daemon(self):
        def check():
            checker.dev("up")
            os.environ["FAKE_ENDPOINT"] = "unix:///other-fake/docker.sock"

        with self.assertRaisesRegex(RuntimeError, "không dọn được"):
            self.main(check)
        self.assertEqual(self.clean_calls(), [])
        self.assertEqual(self.state()["volume"], ["checker-volume"])

    def test_internal_flag_without_fd_does_not_bypass_lock(self):
        with lock.acquire():
            result = self.tree.run(["db-roles"], DUETVAULT_STACK_LOCK_INTERNAL="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.tree.entries(), [])


if __name__ == "__main__":
    unittest.main()
