"""Regression controls for CI check selection and consumed path coverage."""
from pathlib import Path
import re
import unittest

from resolve_ci_checks import resolve

ROOT = Path(__file__).resolve().parents[2]


class CiCheckSelection(unittest.TestCase):
    def test_pr_uses_only_exact_boolean_outputs_when_complete(self):
        for rust in ("true", "false"):
            for android in ("true", "false"):
                self.assertEqual(resolve("pull_request", "2999", rust, android), (rust, android))

    def test_truncated_pr_and_non_pr_force_both(self):
        self.assertEqual(resolve("pull_request", "3000", "false", "false"), ("true", "true"))
        for event in ("push", "workflow_dispatch"):
            self.assertEqual(resolve(event, "", "", ""), ("true", "true"))

    def test_unknown_output_or_count_rejected_not_skipped(self):
        for count in ("", "-1", "1.5", " 10", "NaN"):
            with self.assertRaises(ValueError):
                resolve("pull_request", count, "false", "false")
        for output in ("", "False", "FALSE", "unknown", "false\nandroid=false"):
            for rust, android in ((output, "false"), ("false", output)):
                with self.assertRaises(ValueError):
                    resolve("pull_request", "1", rust, android)
        with self.assertRaises(ValueError):
            resolve("unexpected", "", "", "")

    def test_consumed_files_trigger_their_own_checks(self):
        ci = (ROOT / ".github/workflows/ci.yml").read_text()
        def paths(name):
            match = re.search(rf"(?m)^\s+{name}:\s*\n((?:\s+- '[^']+'\n)+)", ci)
            self.assertIsNotNone(match, name)
            return set(re.findall(r"- '([^']+)'", match.group(1)))
        self.assertIn("tools/mobile/**", paths("android"))
        self.assertIn("backend/postgres/**", paths("db"))
        self.assertIn("infra/compose/postgres/**", paths("db"))
        self.assertIn("tools/docs/resolve_ci_checks.py", paths("rust"))
        self.assertIn("tools/docs/resolve_ci_checks.py", paths("android"))
        self.assertIn("steps.effective.outputs.rust", ci)
        self.assertIn("steps.effective.outputs.android", ci)
        self.assertFalse((ROOT / ".github/workflows/demo-ui-smoke.yml").exists())


if __name__ == "__main__":
    unittest.main()
