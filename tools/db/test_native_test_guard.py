import unittest
from unittest.mock import patch
import subprocess
from native_test_guard import names_from_list, verify_run, verify_partition, checked_run, list_tests, verify_receipt, expected_app_cases


class NativeGuardTest(unittest.TestCase):
    names = frozenset({"groups::one", "groups::two", "other::three"})

    def list_text(self, names):
        return "\n".join(f"{name}: test" for name in names) + f"\n\n{len(names)} tests, 0 benchmarks\n"

    def run_text(self, names, *, count=None, filtered=None, failed=0, ignored=0, status="ok"):
        count = len(names) if count is None else count
        filtered = len(self.names) - count if filtered is None else filtered
        records = "\n".join(f"test {name} ... {status}" for name in names)
        return f"running {count} tests\n{records}\ntest result: ok. {count} passed; {failed} failed; {ignored} ignored; 0 measured; {filtered} filtered out; finished in 0.01s\n"

    def test_exact_split_including_one_case(self):
        expected = names_from_list(self.list_text(sorted(self.names)))
        first = frozenset({"groups::one", "groups::two"})
        second = expected - first
        got = [verify_run(self.run_text(sorted(group)), group, len(expected)) for group in (first, second)]
        verify_partition(expected, got, "native")

    def test_list_rejects_empty_duplicate_truncated_benchmark_or_multiple_summary(self):
        bad = ["0 tests, 0 benchmarks\n", self.list_text(["x", "x"]), "x: test\n2 tests, 0 benchmarks\n",
               "x: test\n1 test, 1 benchmark\n", self.list_text(["x"]) + "1 test, 0 benchmarks\n", "x: test\n"]
        for value in bad:
            with self.subTest(value=value), self.assertRaises(RuntimeError):
                names_from_list(value)

    def test_guard_rejects_missed_duplicate_unexpected_even_with_same_count(self):
        for actual in (["groups::one", "groups::one", "other::three"], ["groups::one", "groups::two", "unexpected"], ["groups::one", "groups::two"]):
            with self.subTest(actual=actual), self.assertRaises(RuntimeError):
                verify_run(self.run_text(actual, count=3), self.names, 3)

    def test_guard_fails_nonzero_failed_ignored_wrong_filtered_or_non_ok_result(self):
        for change in ({"failed": 1}, {"ignored": 1}, {"filtered": 1}, {"status": "FAILED"}, {"status": "ignored"}, {"count": 0}):
            with self.subTest(change=change), self.assertRaises(RuntimeError):
                verify_run(self.run_text(sorted(self.names), **change), self.names, 3)

    def test_guard_fails_missing_duplicate_or_mixed_summaries(self):
        clean = self.run_text(sorted(self.names))
        for value in (clean.split("test result:")[0], clean + clean, clean + "test result: FAILED. 0 passed\n", clean.replace("running 3 tests", "running 2 tests"), clean + "test x ... ???\n"):
            with self.subTest(value=value), self.assertRaises(RuntimeError):
                verify_run(value, self.names, 3)

    def test_exit_status_cannot_be_hidden_by_valid_output(self):
        expected = frozenset({"groups::one"})
        result = subprocess.CompletedProcess([], 1, self.run_text(["groups::one"], filtered=0))
        with patch("native_test_guard.subprocess.run", return_value=result):
            with self.assertRaises(RuntimeError):
                checked_run("fixture", [], expected, 1, {}, None, "failure")
        with patch("native_test_guard.subprocess.run", return_value=subprocess.CompletedProcess([], 1, self.list_text(["groups::one"]))):
            with self.assertRaises(RuntimeError):
                list_tests("fixture", [], {}, None)

    def test_ci_receipt_cannot_be_missing_forged_or_duplicated(self):
        valid = "PG17 NATIVE CHECKED: 58 PostgreSQL + 12 app + 4 seed; exact listed names once, zero failed/ignored"
        self.assertEqual(verify_receipt("noise\n" + valid + "\n"), (58, 12, 4))
        for bad in ("", "test result: ok. 55 passed; 0 failed; 0 ignored", valid + "\n" + valid,
                    valid.replace("58", "9"), valid.replace("12 app", "0 app"), valid.replace("zero failed", "one failed")):
            with self.subTest(bad=bad), self.assertRaises(RuntimeError):
                verify_receipt(bad)

    def test_app_targets_are_independent_of_shard_filter_results(self):
        names = frozenset({"dev_device_registry_http::fixture::device", "dev_relay_http::fixture::relay",
                           "dev_space_http::fixture::space", "dev_upload_http::journey", "dev_read_http::journey", "dev_login_service::native",
                           "dev_login_service::unit", "regular::unit"})
        ignored = frozenset({"dev_login_service::native"})
        expected = expected_app_cases(names, ignored)
        self.assertEqual(expected, names - {"dev_login_service::unit", "regular::unit"})
        for omitted in ("dev_space_http::fixture::space", "dev_upload_http::journey", "dev_read_http::journey"):
            with self.assertRaises(RuntimeError):
                verify_partition(expected, [expected - {omitted}], "app")


    def test_peer_host_requires_explicit_ignored_named_case(self):
        for name in ("dev_peer_native_fixture::actual_host_encrypted_image_upload",
                     "dev_peer_native_fixture::actual_two_host_encrypted_image_exchange"):
            self.assertEqual(expected_app_cases({name}, {name}), frozenset())
            with self.assertRaises(RuntimeError):
                expected_app_cases({name}, set())
        with self.assertRaises(RuntimeError):
            expected_app_cases({"dev_peer_native_fixture::unknown"}, {"dev_peer_native_fixture::unknown"})

    def test_partition_catches_overlap_even_if_union_matches_and_missing(self):
        for runs in ((self.names, {"groups::one"}), ({"groups::one"}, {"groups::two"}), (self.names, {"unexpected"})):
            with self.subTest(runs=runs), self.assertRaises(RuntimeError):
                verify_partition(self.names, runs, "native")


if __name__ == "__main__":
    unittest.main()
