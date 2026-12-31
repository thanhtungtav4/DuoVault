import unittest
from contextlib import redirect_stdout
from io import StringIO
import threading
from collections import Counter
from unittest.mock import patch
import subprocess
import native_test_guard as guard
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from native_test_guard import names_from_list, verify_run, verify_partition, checked_run, list_tests, verify_receipt, expected_app_cases, build_lifecycle_child, build_transfer_child, app_clean_env, lifecycle_clean_env, work8_native_groups, WORK8_NATIVE_PREFIXES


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

    def test_postgres_lib_fails_if_required_bind_probe_is_absent_or_not_executed(self):
        required = guard.POSTGRES_FIXTURE_LIB_REQUIRED
        bind = "space_fixture_lifecycle_last::tests::v3_actual_pg_bind_all_same_type_pairs"
        self.assertIn(bind, required)
        listed = required | {"ordinary::unit"}
        self.assertEqual(guard.expected_postgres_lib_cases(listed), listed)
        for missing in (frozenset(), *(listed - {name} for name in required)):
            with self.subTest(missing=missing), self.assertRaises(RuntimeError):
                guard.expected_postgres_lib_cases(missing)
        # Even when --list is intact, a runner that reports only other tests
        # (or falsely claims their count includes the V3 probe) must be red.
        with patch("native_test_guard.subprocess.run", return_value=subprocess.CompletedProcess(
            [], 0, self.run_text(sorted(listed - {bind}), count=len(listed), filtered=0)
        )):
            with self.assertRaises(RuntimeError):
                guard.run_postgres_lib("fixture", listed, {}, None)
        with patch("native_test_guard.subprocess.run", return_value=subprocess.CompletedProcess(
            [], 0, self.run_text(sorted(listed), filtered=0)
        )):
            self.assertEqual(guard.run_postgres_lib("fixture", listed, {}, None), listed)

    def test_ci_receipt_cannot_be_missing_forged_or_duplicated(self):
        valid = "PG17 NATIVE CHECKED: 58 PostgreSQL + 12 app + 4 seed + 22 postgres-lib; exact listed names once, zero failed/ignored"
        self.assertEqual(verify_receipt("noise\n" + valid + "\n"), (58, 12, 4, 22))
        for bad in ("", "test result: ok. 55 passed; 0 failed; 0 ignored", valid + "\n" + valid,
                    valid.replace("58", "9"), valid.replace("12 app", "0 app"), valid.replace("22 postgres-lib", "0 postgres-lib"),
                    valid.replace(" + 22 postgres-lib", ""), valid.replace("zero failed", "one failed")):
            with self.subTest(bad=bad), self.assertRaises(RuntimeError):
                verify_receipt(bad)

    def test_app_targets_are_independent_of_shard_filter_results(self):
        names = frozenset({"dev_device_registry_http::fixture::device", "dev_relay_http::fixture::relay",
                           "dev_space_http::fixture::space", "dev_upload_http::journey", "dev_read_http::journey", "dev_lifecycle_http::journey", "dev_transfer_http::journey", "dev_cloud_migration_http::journey", "dev_login_service::native",
                           "dev_login_service::unit", "regular::unit"})
        ignored = frozenset({"dev_login_service::native"})
        expected = expected_app_cases(names, ignored)
        self.assertEqual(expected, names - {"dev_login_service::unit", "regular::unit"})
        for omitted in ("dev_space_http::fixture::space", "dev_upload_http::journey", "dev_read_http::journey", "dev_lifecycle_http::journey", "dev_transfer_http::journey", "dev_cloud_migration_http::journey"):
            with self.assertRaises(RuntimeError):
                verify_partition(expected, [expected - {omitted}], "app")


    def test_work8_exact_shards_disjoint_and_complete(self):
        names = frozenset({prefix + "one" for prefix in WORK8_NATIVE_PREFIXES.values()} |
                          {"ordinary::unit", "space_fixture::existing"})
        groups = work8_native_groups(names)
        expected = names - {"ordinary::unit", "space_fixture::existing"}
        self.assertEqual(set(groups), {"item-deletion", "upload-fence", "lifecycle",
                                       "system-departure", "transfer", "notice", "security-fallback", "delete-mode", "provider-failure", "transfer-clock", "cloud-migration", "extension", "extension-guard"})
        verify_partition(expected, [cases for _, cases in groups.values()], "work8")
        for label, (options, cases) in groups.items():
            self.assertEqual(options, [WORK8_NATIVE_PREFIXES[label]])
            self.assertEqual(cases, {WORK8_NATIVE_PREFIXES[label] + "one"})
        with self.assertRaises(RuntimeError):
            verify_partition(expected, [cases for label, (_, cases) in groups.items() if label != "notice"], "work8")

    def test_retry_rest_selector_has_own_exact_read_partition(self):
        retry = frozenset(guard.F6_RETRY_PREFIX + suffix for suffix in (
            "exhausted_failure_restarts_cooldown",
            "two_exhausted_sources_rotate_and_persist_rest",
            "rest_ignores_settled_and_quarantined_sources"))
        ordinary = frozenset({guard.READ_NATIVE_PREFIX + "account_cut::existing",
                              guard.READ_NATIVE_PREFIX + "purge::ordinary"})
        owner = frozenset({guard.K_OWNER_PREFIX + "1_owner_locked", guard.K_OWNER_PREFIX + "2_nonread"})
        expected = retry | ordinary | owner | {guard.READ_RETENTION, guard.K_RECEIPT}
        groups = guard.read_native_groups(expected | {"unrelated::test"})
        self.assertEqual(groups["read-retention"], ([guard.READ_RETENTION, "--exact"], {guard.READ_RETENTION}))
        self.assertEqual(groups["read"], ([guard.READ_NATIVE_PREFIX, "--skip", guard.READ_RETENTION,
                                          "--skip", guard.F6_RETRY_PREFIX, "--skip", guard.K_OWNER_PREFIX], ordinary))
        self.assertEqual(groups["retry-rest"], ([guard.F6_RETRY_PREFIX], retry))
        self.assertEqual(groups["owner-cut-receipt"], ([guard.K_RECEIPT, "--exact"], {guard.K_RECEIPT}))
        self.assertEqual(groups["owner-cut"], ([guard.K_OWNER_PREFIX, "--skip", guard.K_RECEIPT], owner))
        cases = [names for _, names in groups.values()]
        verify_partition(expected, cases, "read")
        with self.assertRaises(RuntimeError):
            verify_partition(expected, cases[:-1], "missing retry-rest")
        with self.assertRaises(RuntimeError):
            verify_partition(expected, [*cases, retry], "duplicated retry-rest")

    def test_lifecycle_child_exact_artifact_and_env_scrub(self):
        dirty = {"DOT_FIXTURE_LIFECYCLE_CHILD_BIN": "bad", "DOT_FIXTURE_LIFECYCLE_DELETE_TOKEN": "bad", "DOT_FIXTURE_TRANSFER_CHILD_BIN": "bad", "DOT_FIXTURE_TRANSFER_SOURCE_READ": "bad",
                 "DOT_FIXTURE_READ_CHILD_BIN": "bad", "DOT_FIXTURE_UPLOAD_TEST": "bad",
                 "DUETVAULT_TEST_PG17_WORKER_URL": "bad", "KEEP": "yes"}
        self.assertEqual(lifecycle_clean_env(dirty), {k: v for k, v in dirty.items() if not k.startswith(("DOT_FIXTURE_LIFECYCLE_", "DOT_FIXTURE_TRANSFER_"))})
        self.assertEqual(app_clean_env(dirty), {"KEEP": "yes"})
        with TemporaryDirectory() as tmp:
            executable = Path(tmp) / "fixture"
            executable.touch()
            artifact = {"reason": "compiler-artifact", "target": {"name": "duovault-dev-lifecycle-worker", "kind": ["bin"]},
                        "executable": str(executable)}
            valid = json.dumps(artifact)
            with patch("native_test_guard.subprocess.run", return_value=subprocess.CompletedProcess([], 0, valid)) as run:
                self.assertEqual(build_lifecycle_child({}, None), executable.resolve())
                self.assertIn("dev-lifecycle-worker", run.call_args.args[0])
                self.assertIn("--locked", run.call_args.args[0])
                self.assertIn("--offline", run.call_args.args[0])
            transfer = json.dumps({**artifact, "target": {"name": "duovault-dev-transfer-worker", "kind": ["bin"]}})
            with patch("native_test_guard.subprocess.run", return_value=subprocess.CompletedProcess([], 0, transfer)) as run:
                self.assertEqual(build_transfer_child({}, None), executable.resolve())
                self.assertIn("dev-transfer", run.call_args.args[0])
            with patch("native_test_guard.subprocess.run", return_value=subprocess.CompletedProcess([], 0, valid)):
                with self.assertRaises(RuntimeError):
                    build_transfer_child({}, None)
            invalid = [("", 0), (valid, 1), (valid + "\n" + valid, 0),
                       (json.dumps({**artifact, "executable": "relative"}), 0),
                       (json.dumps({**artifact, "executable": str(executable) + "missing"}), 0),
                       (json.dumps({**artifact, "target": {"name": "duovault-dev-lifecycle-worker", "kind": ["lib"]}}), 0)]
            for output, code in invalid:
                with self.subTest(output=output, code=code), patch("native_test_guard.subprocess.run", return_value=subprocess.CompletedProcess([], code, output)), self.assertRaises(RuntimeError):
                    build_lifecycle_child({}, None)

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


class ApplyGuardTest(unittest.TestCase):
    def test_exact_disposable_lane_inventory_and_bounded_concurrency(self):
        import test_pg17
        self.assertEqual(tuple(test_pg17.apply_lanes()), guard.APPLY_LANES)
        self.assertEqual(guard.APPLY_WORKERS, 3)
        self.assertEqual(guard.NATIVE_WORKERS, 4)
        lock = threading.Lock()
        barrier = threading.Barrier(guard.APPLY_WORKERS, timeout=5)
        active, peak, started = 0, 0, []
        def fake_run(command, **kwargs):
            nonlocal active, peak
            self.assertEqual(command[-2], "--apply-lane")
            label = command[-1]
            with lock:
                active += 1
                peak = max(active, peak)
                started.append(label)
                first_wave = len(started) <= guard.APPLY_WORKERS
            if first_wave:
                barrier.wait()
            with lock:
                active -= 1
            return subprocess.CompletedProcess(command, 0, guard.APPLY_LANE_PREFIX + label + "\n")
        out = StringIO()
        with patch.object(guard.subprocess, "run", side_effect=fake_run), redirect_stdout(out):
            guard.run_apply_lanes(Path("fake-fixture"), test_pg17.apply_lanes().keys())
        guard.verify_apply_receipt(out.getvalue())
        self.assertEqual(Counter(started), Counter(guard.APPLY_LANES))
        self.assertEqual(peak, guard.APPLY_WORKERS)
        self.assertEqual(active, 0)

    def test_registration_rejects_missing_duplicate_unexpected_before_start(self):
        for lanes in (guard.APPLY_LANES[:-1], (*guard.APPLY_LANES, guard.APPLY_LANES[0]),
                      (*guard.APPLY_LANES[:-1], "unexpected")):
            with self.subTest(lanes=lanes), patch.object(guard.subprocess, "run") as run, self.assertRaises(RuntimeError):
                guard.run_apply_lanes(Path("fake-fixture"), lanes)
            run.assert_not_called()

    def test_exit_and_receipt_fail_closed(self):
        for code, output in ((1, "valid"), (0, ""), (0, "duplicate"), (0, "wrong")):
            def fake_run(command, **kwargs):
                label = command[-1]
                valid = guard.APPLY_LANE_PREFIX + label + "\n"
                if label != guard.APPLY_LANES[0]:
                    return subprocess.CompletedProcess(command, 0, valid)
                value = {"valid": valid, "": "", "duplicate": valid * 2,
                         "wrong": guard.APPLY_LANE_PREFIX + guard.APPLY_LANES[-1] + "\n"}[output]
                return subprocess.CompletedProcess(command, code, value)
            out = StringIO()
            with self.subTest(code=code, output=output), patch.object(guard.subprocess, "run", side_effect=fake_run), \
                 redirect_stdout(out), self.assertRaises(RuntimeError):
                guard.run_apply_lanes(Path("fake-fixture"), guard.APPLY_LANES)
            self.assertNotIn(guard.APPLY_RECEIPT, out.getvalue())

    def test_independent_apply_receipt_rejects_missing_duplicate_unknown(self):
        lines = [guard.APPLY_LANE_PREFIX + label for label in guard.APPLY_LANES]
        final = guard.APPLY_RECEIPT
        guard.verify_apply_receipt("\n".join([*lines, final]))
        for bad in ([final], [*lines[:-1], final], [*lines, lines[0], final],
                    [*lines[:-1], guard.APPLY_LANE_PREFIX + "unknown", final], [*lines], [*lines, final, final]):
            with self.subTest(bad=bad), self.assertRaises(RuntimeError):
                guard.verify_apply_receipt("\n".join(bad))


if __name__ == "__main__":
    unittest.main()
