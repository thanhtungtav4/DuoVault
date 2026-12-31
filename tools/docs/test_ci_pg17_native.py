"""Keep the real PostgreSQL native test step on every real apply path."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


class PostgresNativeCI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        ci = (ROOT / '.github/workflows/ci.yml').read_text()
        cls.pg = ci.split('\n  pg17:\n', 1)[1]
        cls.apply = cls.pg.split('      - name: Apply bootstrap and migrations', 1)[1].split('      - name: Install pinned toolchain', 1)[0]
        cls.native = cls.pg.split('      - name: Run native Rust integration tests', 1)[1].split('      - name: Skip PostgreSQL 17', 1)[0]

    def test_real_apply_controls_native_test(self):
        self.assertIn('id: pg17_apply', self.apply)
        self.assertIn('tools/db/test_pg17.py 2>&1 | tee "$apply_log"', self.apply)
        self.assertIn('tools/db/native_test_guard.py --apply-receipt "$apply_log"', self.apply)
        self.assertLess(self.apply.index('tools/db/test_pg17.py 2>&1 | tee'), self.apply.index('--apply-receipt'))
        self.assertIn('set -euo pipefail', self.apply)
        self.assertIn("if: success() && steps.pg17_apply.outcome == 'success'", self.native)
        self.assertIn('tools/db/test_pg17.py --postgres-tests 2>&1 | tee "$log"', self.native)
        self.assertIn('set -euo pipefail', self.native)
        self.assertNotIn('continue-on-error', self.native)
        self.assertIn('cargo fetch --locked', self.pg)
        self.assertNotIn('DUETVAULT_TEST_PG17_ADMIN_URL:', self.pg)

    def test_native_dependency_paths_trigger(self):
        paths = self.pg.split('            db:\n', 1)[1].split('\n\n', 1)[0]
        for pattern in ('Cargo.toml', 'Cargo.lock', '.cargo/**', 'rust-toolchain',
                        'rust-toolchain.toml', 'backend/domain/**', 'backend/contracts/**',
                        'backend/runtime/**', 'backend/postgres/**', 'backend/db/**', 'tools/db/**'):
            with self.subTest(pattern=pattern):
                self.assertIn(f"- '{pattern}'", paths)

    def test_native_receipt_guard_rejects_bypassed_or_invalid_runs(self):
        # CI must run the guard's identity/partition unit tests, the actual
        # native runner, and the independent final receipt check, in order.
        unit = "tools/db -p test_native_test_guard.py"
        run = 'tools/db/test_pg17.py --postgres-tests 2>&1 | tee "$log"'
        receipt = 'tools/db/native_test_guard.py --receipt "$log"'
        self.assertIn(unit, self.native)
        self.assertIn(receipt, self.native)
        self.assertLess(self.native.index(unit), self.native.index(run))
        self.assertLess(self.native.index(run), self.native.index(receipt))
        self.assertNotIn("grep -Ec", self.native)
        valid = "PG17 NATIVE CHECKED: 58 PostgreSQL + 12 app + 4 seed + 22 postgres-lib; exact listed names once, zero failed/ignored"
        bad = ["", "test result: ok. 55 passed; 0 failed; 0 ignored; 0 measured; 3 filtered out;",
               valid.replace("58 PostgreSQL", "0 PostgreSQL"),
               valid.replace("12 app", "0 app"), valid.replace("22 postgres-lib", "0 postgres-lib"),
               valid.replace(" + 22 postgres-lib", ""),
               valid.replace("zero failed", "one failed"), valid + "\n" + valid]
        with tempfile.TemporaryDirectory() as work:
            log = Path(work) / "native.log"
            for contents in [valid, *bad]:
                with self.subTest(contents=contents):
                    log.write_text(contents + "\n", encoding="utf-8")
                    result = subprocess.run([sys.executable, "-B", str(ROOT / "tools/db/native_test_guard.py"),
                                             "--receipt", str(log)], capture_output=True, text=True)
                    self.assertEqual(result.returncode == 0, contents == valid)
