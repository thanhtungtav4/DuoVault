"""Run the actual PG17 build scripts with isolated, synthetic environments."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
FIXTURE_ENV = "DUETVAULT_TEST_PG17_ADMIN_URL"
# Deliberately not a credential, URL, or real database value.
MARKER = "synthetic-fixture-env-marker"
CFG = "cargo::rustc-cfg=pg17_tests"
CONTROL_DIRECTIVES = {
    "cargo::rustc-check-cfg=cfg(pg17_tests)",
    "cargo::rerun-if-changed=build.rs",
    f"cargo::rerun-if-env-changed={FIXTURE_ENV}",
}


class ReleasePg17FixtureEnvironment(unittest.TestCase):
    def test_build_scripts_reject_release_fixture_environment(self):
        rustc = shutil.which("rustc")
        self.assertIsNotNone(rustc, "an already installed rustc is required")
        # Never pass this process's actual fixture value to a compiler or child.
        base = os.environ.copy()
        base.pop(FIXTURE_ENV, None)
        base.pop("PROFILE", None)
        base["RUST_BACKTRACE"] = "0"
        cases = (
            ("release", None, True, False),
            ("release", MARKER, False, False),
            ("release", "", False, False),
            ("debug", None, True, False),
            ("debug", MARKER, True, True),
            ("debug", "", True, True),
            (None, MARKER, True, True),
        )
        # cwd is outside the repo: no Cargo invocation, rustup override from
        # rust-toolchain.toml, target build, database, network, or dependency.
        with tempfile.TemporaryDirectory(prefix="duovault-build-guard-") as temp:
            for crate in ("app", "domain", "postgres"):
                executable = Path(temp) / f"{crate}-build"
                source = ROOT / "backend" / crate / "build.rs"
                compiled = subprocess.run(
                    [rustc, "--edition=2024", str(source), "-o", str(executable)],
                    cwd=temp, env=base, capture_output=True, text=True, timeout=30,
                )
                self.assertEqual(compiled.returncode, 0, f"{crate}: {compiled.stderr}")
                for profile, value, should_succeed, should_enable in cases:
                    with self.subTest(crate=crate, profile=profile, present=value is not None, empty=value == ""):
                        env = base.copy()
                        if profile is not None:
                            env["PROFILE"] = profile
                        if value is not None:
                            env[FIXTURE_ENV] = value
                        result = subprocess.run(
                            [str(executable)], cwd=temp, env=env,
                            capture_output=True, text=True, timeout=5,
                        )
                        self.assertNotIn(MARKER, result.stdout + result.stderr)
                        self.assertEqual(result.returncode == 0, should_succeed)
                        directives = result.stdout.splitlines()
                        self.assertEqual(directives.count(CFG), int(should_enable))
                        if should_succeed:
                            self.assertEqual(set(directives), CONTROL_DIRECTIVES | ({CFG} if should_enable else set()))
                        else:
                            self.assertIn(FIXTURE_ENV, result.stderr)
                            self.assertIn("release", result.stderr)


if __name__ == "__main__":
    unittest.main()
