"""Fake reports prove the evidence guard rejects missing, skipped or duplicate cases."""
import json
import tempfile
import unittest
from pathlib import Path
import xml.etree.ElementTree as ET

from check_runtime_results import ANDROID_REQUIRED, check_android, check_ios


class RuntimeResultsTest(unittest.TestCase):
    def test_android_required_cases_all_pass(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work)
            root = ET.Element("testsuite")
            for cls, name in sorted(ANDROID_REQUIRED):
                ET.SubElement(root, "testcase", classname=cls, name=name)
            ET.ElementTree(root).write(path / "report.xml")
            self.assertEqual(check_android(path), len(ANDROID_REQUIRED))

    def test_android_missing_duplicate_failed_skipped_or_no_xml(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work)
            with self.assertRaises(ValueError):
                check_android(path)
            for mode in ("missing", "duplicate", "failure", "error", "skipped", "missing-identity", "suite-error"):
                with self.subTest(mode=mode):
                    root = ET.Element("testsuite")
                    for cls, name in sorted(ANDROID_REQUIRED):
                        ET.SubElement(root, "testcase", classname=cls, name=name)
                    first = root[0]
                    if mode == "missing":
                        root.remove(first)
                    elif mode == "duplicate":
                        ET.SubElement(root, "testcase", attrib=first.attrib)
                    elif mode == "missing-identity":
                        first.attrib.pop("name")
                    elif mode == "suite-error":
                        root.set("errors", "1")
                    else:
                        ET.SubElement(first, mode)
                    ET.ElementTree(root).write(path / "report.xml")
                    with self.assertRaises(ValueError):
                        check_android(path)

    def test_ios_requires_executed_pass_counts(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "summary.json"
            good = {"totalTestCount": 2, "passedTests": 2, "failedTests": 0, "skippedTests": 0,
                    "expectedFailures": 0, "result": "Passed"}
            path.write_text(json.dumps(good))
            self.assertEqual(check_ios(path, 2), 2)
            for change in ({"totalTestCount": 0, "passedTests": 0}, {"passedTests": 1}, {"failedTests": 1},
                           {"skippedTests": 1}, {"expectedFailures": 1}, {"result": "Failed"},
                           {"totalTestCount": "2"}, {"skippedTests": None}):
                with self.subTest(change=change):
                    path.write_text(json.dumps(good | change))
                    with self.assertRaises(ValueError):
                        check_ios(path, 2)


if __name__ == "__main__":
    unittest.main()
