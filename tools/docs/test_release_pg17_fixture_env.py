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


    def test_cargo_custom_release_profile_rejects_fixture_environment(self):
        cargo = shutil.which("cargo")
        self.assertIsNotNone(cargo, "an already installed cargo is required")
        base = os.environ.copy()
        base.pop(FIXTURE_ENV, None)
        # Let Cargo set PROFILE itself, including for the custom profile.
        base.pop("PROFILE", None)
        base["RUST_BACKTRACE"] = "0"
        base["CARGO_INCREMENTAL"] = "0"
        with tempfile.TemporaryDirectory(prefix="duovault-release-profile-") as temp:
            root = Path(temp)
            base["CARGO_TARGET_DIR"] = str(root / "target")
            for crate in ("app", "domain", "postgres"):
                package = root / crate
                (package / "src").mkdir(parents=True)
                shutil.copyfile(ROOT / "backend" / crate / "build.rs", package / "build.rs")
                (package / "Cargo.toml").write_text(
                    "[package]\n"
                    f'name = "fixture-guard-{crate}"\n'
                    'version = "0.0.0"\n'
                    'edition = "2024"\n'
                    "publish = false\n"
                    "[profile.custom-release]\n"
                    'inherits = "release"\n',
                    encoding="utf-8",
                )
                (package / "src" / "lib.rs").write_text(
                    '#[cfg(pg17_tests)]\ncompile_error!("unexpected fixture cfg");\n',
                    encoding="utf-8",
                )
                # No dependency, upstream source, network, database or shared
                # build target. Reuse Cargo's cache to exercise env-change reruns.
                for value in (None, MARKER, "", None):
                    with self.subTest(crate=crate, present=value is not None, empty=value == ""):
                        env = base.copy()
                        if value is not None:
                            env[FIXTURE_ENV] = value
                        result = subprocess.run(
                            [cargo, "check", "--profile", "custom-release", "--offline", "--quiet", "--color", "never"],
                            cwd=package, env=env, capture_output=True, text=True, timeout=30,
                        )
                        output = result.stdout + result.stderr
                        self.assertNotIn(MARKER, output)
                        self.assertEqual(result.returncode == 0, value is None, output)
                        if value is not None:
                            # This must be the actual build-script guard, not a
                            # compiler or fixture failure for unrelated reasons.
                            self.assertIn(f"{FIXTURE_ENV} is forbidden in release builds", result.stderr)
                            self.assertNotIn("unexpected fixture cfg", result.stderr)


if __name__ == "__main__":
    unittest.main()
