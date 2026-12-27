"""Synthetic controls for wrapper ownership/cleanup; never run Docker or emulator here."""
import contextlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import dev_mobile_otp_check as mobile


HOSTED = {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted", "RUNNER_OS": "Linux"}
PREVIOUS = b"FAKE_FIXTURE_ONLY=1\n"


class MobileOtpOwnershipTest(unittest.TestCase):
    def test_nonhost_refuses_before_lock(self):
        with patch.dict(os.environ, {}, clear=True), patch.object(mobile.g.g0_stack_lock, "acquire") as lock:
            with self.assertRaisesRegex(RuntimeError, "hosted Linux only"):
                mobile.main()
            lock.assert_not_called()

    def test_existing_env_refused_before_lock(self):
        with tempfile.TemporaryDirectory() as work, patch.dict(os.environ, HOSTED, clear=True):
            envfile = Path(work) / ".env.dev"
            envfile.write_bytes(PREVIOUS)
            with patch.object(mobile.login, "ENVFILE", envfile), patch.object(mobile.g.g0_stack_lock, "acquire") as lock:
                with self.assertRaisesRegex(RuntimeError, "fresh env required"):
                    mobile.main()
                lock.assert_not_called()
                self.assertEqual(envfile.read_bytes(), PREVIOUS)

    def test_env_created_before_lock_refused_without_touching_it(self):
        with tempfile.TemporaryDirectory() as work, patch.dict(os.environ, HOSTED, clear=True):
            envfile = Path(work) / ".env.dev"
            def acquire():
                envfile.write_bytes(PREVIOUS)
                return tempfile.TemporaryFile()
            with patch.object(mobile.login, "ENVFILE", envfile), patch.object(mobile.g, "_run_lock", None), \
                    patch.object(mobile.g.g0_stack_lock, "acquire", side_effect=acquire), \
                    patch.object(mobile.g, "pin_daemon") as pin:
                with self.assertRaisesRegex(RuntimeError, "fresh env required under lock"):
                    mobile.main()
                pin.assert_not_called()
                self.assertEqual(envfile.read_bytes(), PREVIOUS)

    def test_existing_project_refuses_without_cleanup(self):
        with tempfile.TemporaryDirectory() as work, patch.dict(os.environ, HOSTED, clear=True):
            envfile = Path(work) / ".env.dev"
            with contextlib.ExitStack() as stack:
                stack.enter_context(patch.object(mobile.login, "ENVFILE", envfile))
                stack.enter_context(patch.object(mobile.g, "_run_lock", None))
                stack.enter_context(patch.object(mobile.g.g0_stack_lock, "acquire", side_effect=tempfile.TemporaryFile))
                stack.enter_context(patch.object(mobile.g, "pin_daemon"))
                stack.enter_context(patch.object(mobile.g, "project_inventory", return_value=["preexisting"]))
                setup = stack.enter_context(patch.object(mobile.g, "check"))
                cleanup = stack.enter_context(patch.object(mobile.g, "cleanup_owned"))
                with self.assertRaisesRegex(RuntimeError, "existing project untouched"):
                    mobile.main()
                setup.assert_not_called()
                cleanup.assert_not_called()

    def test_success_and_failure_restore_and_clean_only_owned(self):
        for mode in ("success", "child-fails", "cleanup-fails", "bad-db-proof", "database-changed"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as work, patch.dict(os.environ, HOSTED, clear=True):
                envfile = Path(work) / ".env.dev"
                def check():
                    envfile.write_bytes(PREVIOUS)
                    return {"app": {"Image": "fake-image"}}
                def run(cmd, *, cwd, env, pass_fds, check):
                    self.assertEqual(cmd, ["bash", str(mobile.g.ROOT / "tools/mobile/verify_android_runtime.sh"), "--dev-otp-evidence"])
                    self.assertEqual(cwd, mobile.g.ROOT)
                    self.assertEqual(env["DUETVAULT_STACK_LOCK_FD"], str(pass_fds[0]))
                    os.fstat(pass_fds[0])
                    self.assertTrue(check)
                    self.assertEqual(envfile.read_bytes(), PREVIOUS + b"LOGIN_ENABLED=true\n")
                    if mode == "child-fails":
                        raise subprocess.CalledProcessError(1, cmd)
                def cleanup():
                    self.assertEqual(envfile.read_bytes(), PREVIOUS)
                    if mode == "cleanup-fails":
                        raise RuntimeError("synthetic cleanup failure")
                with contextlib.ExitStack() as stack:
                    for target, name, kwargs in (
                        (mobile.login, "ENVFILE", {"new": envfile}),
                        (mobile.g, "_run_lock", {"new": None}),
                        (mobile.g.g0_stack_lock, "acquire", {"side_effect": tempfile.TemporaryFile}),
                        (mobile.g, "pin_daemon", {}), (mobile.g, "project_inventory", {"return_value": []}),
                        (mobile.g, "check", {"side_effect": check}),
                        (mobile.login, "check_release_image", {}), (mobile.login, "exchange", {"return_value": (404, {}, b"", 0)}),
                        (mobile.g, "dev", {}), (mobile.g, "wait_ready", {}),
                        (mobile.login, "messages", {"return_value": []}), (mobile.g, "passed", {}),
                        (mobile.g, "containers", {"side_effect": [{"postgres": {"Id": "fake-pg"}}, {"postgres": {"Id": "other-pg" if mode == "database-changed" else "fake-pg"}}]}),
                        (mobile.login, "sql", {"side_effect": ["1|0", "1|0|1" if mode == "bad-db-proof" else "1|1|0"]}),
                    ):
                        stack.enter_context(patch.object(target, name, **kwargs))
                    report = stack.enter_context(patch("builtins.print"))
                    child = stack.enter_context(patch.object(mobile.subprocess, "run", side_effect=run))
                    clean = stack.enter_context(patch.object(mobile.g, "cleanup_owned", side_effect=cleanup))
                    if mode == "child-fails":
                        with self.assertRaises(subprocess.CalledProcessError):
                            mobile.main()
                    elif mode == "cleanup-fails":
                        with self.assertRaisesRegex(RuntimeError, "synthetic cleanup failure"):
                            mobile.main()
                    elif mode == "bad-db-proof":
                        with self.assertRaisesRegex(RuntimeError, "expected one signed-out OTP-only session"):
                            mobile.main()
                    elif mode == "database-changed":
                        with self.assertRaisesRegex(RuntimeError, "database changed"):
                            mobile.main()
                    else:
                        mobile.main()
                    if mode == "success":
                        report.assert_called_once()
                    else:
                        report.assert_not_called()
                    child.assert_called_once()
                    clean.assert_called_once()
                    if mode == "cleanup-fails":
                        self.assertEqual(envfile.read_bytes(), PREVIOUS)
                    else:
                        self.assertFalse(envfile.exists())


if __name__ == "__main__":
    unittest.main()
