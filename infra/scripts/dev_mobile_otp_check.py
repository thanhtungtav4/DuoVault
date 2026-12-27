#!/usr/bin/env python3
"""Hosted-only Android OTP evidence against a fresh owned local stack, fake data only."""
import os
import subprocess
import time

import dev_login_check as login
import g0_stack_check as g


# Count only; never export IDs, digests, tokens or mail contents.
BEFORE = "SELECT (SELECT count(*) FROM app.accounts), count(*) FROM app.account_auth_sessions;"
AFTER = ("""SELECT count(*), count(*) FILTER (WHERE level = 'otp_only' AND revoke_reason = 'signed_out' AND revoked_at IS NOT NULL),
    count(*) FILTER (WHERE revoked_at IS NULL) FROM app.account_auth_sessions;""")


def main():
    g.require(os.environ.get("GITHUB_ACTIONS") == "true" and
              os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted" and
              os.environ.get("RUNNER_OS") == "Linux", "hosted Linux only")
    g.require(not login.ENVFILE.exists() and not login.ENVFILE.is_symlink(), "fresh env required")
    with g.g0_stack_lock.acquire() as lock:
        g._run_lock = lock
        # Repeat under the lock: never take ownership of an env created while waiting.
        g.require(not login.ENVFILE.exists() and not login.ENVFILE.is_symlink(), "fresh env required under lock")
        g.pin_daemon()
        g.require(not g.project_inventory(), "existing project untouched")
        start = time.monotonic()
        try:
            rows = g.check()
            login.check_release_image(rows["app"]["Image"])
            status, _, _, _ = login.exchange("POST", login.REQUEST,
                payload={"email": "off@example.test", "installation_id": "00000000-0000-4000-8000-000000000001"})
            g.require(status == 404, "route not default-off")
            g.require(login.ENVFILE.is_file() and not login.ENVFILE.is_symlink(), "owned env missing or invalid")
            previous = login.ENVFILE.read_bytes()
            g.require(b"LOGIN_ENABLED=" not in previous, "unexpected flag")
            login.ENVFILE.write_bytes(previous + b"LOGIN_ENABLED=true\n")
            try:
                g.dev("up")
                g.wait_ready(200)
                g.dev("seed", "mobile-otp@example.test")
                g.require(not login.messages("mobile-otp@example.test"), "fake mailbox not fresh")
                postgres = g.containers()["postgres"]["Id"]
                g.require(login.sql(postgres, BEFORE) == "1|0", "expected exactly one fake account and no sessions")
                # Fixed command, no arbitrary executable/argument supplied by caller. Only this owned lock.
                env = {**os.environ, "DUETVAULT_STACK_LOCK_FD": str(lock.fileno())}
                subprocess.run(["bash", str(g.ROOT / "tools/mobile/verify_android_runtime.sh"), "--dev-otp-evidence"],
                               cwd=g.ROOT, env=env, pass_fds=(lock.fileno(),), check=True)
                g.require(g.containers()["postgres"]["Id"] == postgres, "database changed during native test")
                g.require(login.sql(postgres, AFTER) == "1|1|0", "expected one signed-out OTP-only session and no live sessions")
                g.passed("Android connected suite and native OTP fixture passed; PG17 persisted exactly one signed-out OTP-only session, fake only")
            finally:
                login.ENVFILE.write_bytes(previous)
        finally:
            g.cleanup_owned()
            if not login.ENVFILE.is_symlink() and login.ENVFILE.is_file():
                login.ENVFILE.unlink()
        print(f"Android native dev OTP evidence: PASS ({time.monotonic()-start:.0f}s), no gate/AC claim", flush=True)


if __name__ == "__main__":
    main()
