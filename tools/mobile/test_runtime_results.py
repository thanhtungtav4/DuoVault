"""Fake reports prove the evidence guard rejects missing, skipped or duplicate cases."""
import json
import tempfile
import unittest
from pathlib import Path
import xml.etree.ElementTree as ET

from check_runtime_results import ANDROID_DEV_VAULT, ANDROID_NATIVE_OTP, ANDROID_REQUIRED, check_android, check_ios


class RuntimeResultsTest(unittest.TestCase):
    def test_android_required_cases_all_pass(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work)
            root = ET.Element("testsuite")
            for cls, name in sorted(ANDROID_REQUIRED):
                ET.SubElement(root, "testcase", classname=cls, name=name)
            ET.ElementTree(root).write(path / "report.xml")
            self.assertEqual(check_android(path), len(ANDROID_REQUIRED))

    def test_native_otp_requires_original_suite_and_extra_case(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work)
            root = ET.Element("testsuite")
            for cls, name in sorted(ANDROID_REQUIRED):
                ET.SubElement(root, "testcase", classname=cls, name=name)
            report = path / "report.xml"
            ET.ElementTree(root).write(report)
            self.assertEqual(check_android(path), len(ANDROID_REQUIRED))
            with self.assertRaises(ValueError):
                check_android(path, require_native_otp=True)
            cls, name = ANDROID_NATIVE_OTP
            native = ET.SubElement(root, "testcase", classname=cls, name=name)
            ET.ElementTree(root).write(report)
            self.assertEqual(check_android(path, require_native_otp=True), len(ANDROID_REQUIRED) + 1)
            with self.assertRaises(ValueError):
                check_android(path)
            ET.SubElement(native, "skipped")
            ET.ElementTree(root).write(report)
            with self.assertRaises(ValueError):
                check_android(path, require_native_otp=True)
            native.remove(native[0])
            root.remove(root[0])
            ET.ElementTree(root).write(report)
            with self.assertRaises(ValueError):
                check_android(path, require_native_otp=True)

    def test_dev_vault_cases_are_required_only_when_asked(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work)
            root = ET.Element("testsuite")
            for cls, name in sorted(ANDROID_REQUIRED | ANDROID_DEV_VAULT):
                ET.SubElement(root, "testcase", classname=cls, name=name)
            report = path / "report.xml"
            ET.ElementTree(root).write(report)
            expected = len(ANDROID_REQUIRED) + len(ANDROID_DEV_VAULT)
            self.assertEqual(check_android(path, require_dev_vault=True), expected)
            with self.assertRaises(ValueError):
                check_android(path)
            vault_case = next(case for case in root if "devvault" in case.get("classname"))
            root.remove(vault_case)
            ET.ElementTree(root).write(report)
            with self.assertRaises(ValueError):
                check_android(path, require_dev_vault=True)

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
