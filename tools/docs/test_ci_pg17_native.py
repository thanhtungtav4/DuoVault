"""Keep the real PostgreSQL native test step on every real apply path."""
from pathlib import Path
import re
import subprocess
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
        self.assertIn('tools/db/test_pg17.py\n', self.apply)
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

    def test_native_summary_guard_rejects_zero_or_skipped_tests(self):
        pattern = re.search(r"grep -Ec '([^']+)'", self.native).group(1)
        good = ['test result: ok. 10 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;',
                'test result: ok. 11 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;']
        bad = ['test result: ok. 0 passed; 0 failed; 10 ignored; 0 measured; 0 filtered out;',
               'test result: ok. 9 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out;',
               'test result: ok. 10 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out;',
               'test result: FAILED. 10 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out;',
               'test result: ok. 10 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out;']
        for line in good + bad:
            with self.subTest(line=line):
                result = subprocess.run(['grep', '-Ec', pattern], text=True, input=line+'\n', capture_output=True)
                self.assertEqual(result.returncode, 0 if line in good else 1)
                self.assertEqual(result.stdout.strip(), '1' if line in good else '0')
