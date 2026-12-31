"""Fail-closed libtest evidence for the disposable PostgreSQL integration runner.

Compare exact test identities, not grepped success totals. Invoke the same
compiled executable for listing and every execution; capture per-run output so
parallel shards cannot mix or accidentally count a different target's cases.
"""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
from pathlib import Path
import re
import subprocess
import sys
import time
import threading


LIST_TEST = re.compile(r"^([^\n]+): test$")
LIST_SUMMARY = re.compile(r"^(\d+) tests?, (\d+) benchmarks?$")
RUNNING = re.compile(r"^running (\d+) tests?$")
RESULT = re.compile(r"^test (.+) \.\.\. (ok|FAILED|ignored(?:, .*)?)$")
SUMMARY = re.compile(r"^test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored; (\d+) measured; (\d+) filtered out; finished in [0-9.]+s$")


def require(condition, message):
    if not condition:
        raise RuntimeError(f"native test evidence: {message}")


def names_from_list(output):
    lines = output.splitlines()
    names = [m.group(1) for line in lines if (m := LIST_TEST.fullmatch(line))]
    summaries = [m.groups() for line in lines if (m := LIST_SUMMARY.fullmatch(line))]
    require(len(summaries) == 1, "missing or duplicate --list summary")
    count, benchmarks = map(int, summaries[0])
    require(count > 0 and benchmarks == 0 and count == len(names), "empty, benchmark or incomplete --list")
    require(len(set(names)) == len(names), "duplicate test name in --list")
    return frozenset(names)


def verify_run(output, expected, total):
    """Return exact successful names; refuse any mismatch, even exit code zero."""
    lines = output.splitlines()
    starts = [int(m.group(1)) for line in lines if (m := RUNNING.fullmatch(line))]
    summaries = [m.groups() for line in lines if (m := SUMMARY.fullmatch(line))]
    require(bool(expected) and total >= len(expected), "empty/invalid expected test set")
    require(starts == [len(expected)], "missing, duplicate or wrong running count")
    require(len(summaries) == 1, "missing or duplicate successful summary")
    require(tuple(map(int, summaries[0])) == (len(expected), 0, 0, 0, total - len(expected)),
            "summary does not match list (passed/failed/ignored/measured/filtered)")
    # Reject any additional summary (including FAILED) or malformed result line.
    require(sum(line.startswith("test result:") for line in lines) == 1, "multiple test summaries")
    results = [m.groups() for line in lines if (m := RESULT.fullmatch(line))]
    require(sum(line.startswith("test ") and not line.startswith("test result:") for line in lines) == len(results),
            "unrecognized test result line")
    require(all(status == "ok" for _, status in results), "non-successful test result")
    counts = Counter(name for name, _ in results)
    require(counts == Counter(expected), "missing, unexpected or duplicate executed test names")
    return frozenset(counts)


def verify_partition(expected, runs, label):
    """A union alone is insufficient: require every name exactly once."""
    counts = Counter(name for run in runs for name in run)
    require(bool(expected) and counts == Counter(expected), f"{label}: shards omit, repeat or add tests")


# Independently registered fixture-only lib tests. They disappear from the
# ordinary workspace build, so deriving the expectation solely from --list
# would allow a missing cfg or test to pass silently.
POSTGRES_FIXTURE_LIB_REQUIRED = frozenset({
    "account_cut_journal::tests::generic_failures_never_classify_as_debt_or_success",
    "account_cut_worker::tests::only_closed_transient_causes",
    "space_fixture_lifecycle_last::tests::projection_assignment_inventory_has_unique_column_and_bind_per_position",
    "space_fixture_lifecycle_last::tests::v3_actual_pg_bind_all_same_type_pairs",
    "space_fixture_lifecycle_last::tests::all_lifecycle_kind_parameter_and_outcome_pairs_are_closed",
    "space_fixture_lifecycle_last::tests::readiness_and_commit_project_every_value_and_clear_other_parameters",
})


def expected_postgres_lib_cases(names):
    require(POSTGRES_FIXTURE_LIB_REQUIRED <= names, "missing required PostgreSQL fixture lib tests")
    return frozenset(names)


def run_postgres_lib(binary, names, env, cwd):
    expected = expected_postgres_lib_cases(names)
    return checked_run(binary, [], expected, len(names), env, cwd, "postgres-lib")


RECEIPT = re.compile(r"^PG17 NATIVE CHECKED: ([0-9]+) PostgreSQL \+ ([0-9]+) app \+ ([0-9]+) seed \+ ([0-9]+) postgres-lib; exact listed names once, zero failed/ignored$")


def verify_receipt(output):
    # Separate CI check: accidentally bypassing run_full must not go green.
    candidates = [line for line in output.splitlines() if line.startswith("PG17 NATIVE CHECKED:")]
    require(len(candidates) == 1, "missing or duplicate final checked receipt")
    match = RECEIPT.fullmatch(candidates[0])
    require(match is not None, "malformed final checked receipt")
    postgres, app, seed, lib = map(int, match.groups())
    require(postgres >= 10 and app > 0 and seed > 0 and lib >= len(POSTGRES_FIXTURE_LIB_REQUIRED),
            "empty or too-small checked suite receipt")
    return postgres, app, seed, lib


# Independent historical SQL fixtures, in measured-cost priority order. The
# dispatcher in test_pg17.py is checked against this independent inventory.
APPLY_LANES = ("fresh-chain", "executor", "relay-egress", "historical-owner",
               "historical-claims", "relay-capacity", "relay-layout", "relay-attempt",
               "relay-allowance", "relay-wipe", "db-roles")
APPLY_WORKERS = 3
NATIVE_WORKERS = 4
APPLY_LANE_PREFIX = "PG17 APPLY LANE CHECKED: "
APPLY_RECEIPT = "PG17 APPLY CHECKED: eleven independent fixture groups, exact lanes once"
LOG_LOCK = threading.Lock()


def verify_apply_lane(label, output):
    require(label in APPLY_LANES, "unknown migration fixture lane")
    found = [line for line in output.splitlines() if line.startswith(APPLY_LANE_PREFIX)]
    require(found == [APPLY_LANE_PREFIX + label], f"{label}: missing, duplicate or wrong migration fixture receipt")
    return label


def verify_apply_receipt(output):
    lanes = [line.removeprefix(APPLY_LANE_PREFIX) for line in output.splitlines() if line.startswith(APPLY_LANE_PREFIX)]
    require(Counter(lanes) == Counter(APPLY_LANES), "missing, duplicate or unexpected migration fixture lane")
    found = [line for line in output.splitlines() if line.startswith("PG17 APPLY CHECKED:")]
    require(found == [APPLY_RECEIPT], "missing or duplicate final migration fixture receipt")


def timed(label, function, *args):
    start = time.monotonic()
    with LOG_LOCK:
        print(f"PG17 lane start: {label}", flush=True)
    try:
        return function(*args)
    finally:
        with LOG_LOCK:
            print(f"PG17 lane elapsed: {label} {time.monotonic() - start:.2f}s (includes setup/cleanup)", flush=True)


def run_apply_lanes(script, registered):
    require(Counter(registered) == Counter(APPLY_LANES), "migration fixture registration mismatch")
    def run_lane(label):
        # Separate processes keep the legacy fixture globals and role drift
        # isolated, not merely separate sessions. Each function retains its
        # original disposable Docker fixture and finally cleanup.
        result = subprocess.run([sys.executable, "-Bu", str(script), "--apply-lane", label],
                                text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        with LOG_LOCK:
            print(f"\n--- migration fixture group: {label} ---\n{result.stdout}", flush=True)
        require(result.returncode == 0, f"{label}: migration fixture exited nonzero")
        return verify_apply_lane(label, result.stdout)
    with ThreadPoolExecutor(max_workers=APPLY_WORKERS) as pool:
        pending = [pool.submit(timed, "apply/" + label, run_lane, label) for label in APPLY_LANES]
        finished = [future.result() for future in as_completed(pending)]
    require(Counter(finished) == Counter(APPLY_LANES), "migration fixture execution mismatch")
    print(APPLY_RECEIPT, flush=True)


def build_binary(cargo_args, target, env, cwd):
    # `--no-run` identifies the executable in Cargo's machine-readable output.
    # Build once with pg17_tests enabled, then run that exact executable on
    # independent disposable clusters (Cargo locks won't serialize test runs).
    command = ["cargo", "test", *cargo_args, "--locked", "--offline", "--no-run", "--message-format=json"]
    result = subprocess.run(command, cwd=cwd, env=env, text=True, stdout=subprocess.PIPE, check=False)
    executables = []
    for line in result.stdout.splitlines():
        data = json.loads(line)
        if data.get("reason") == "compiler-message":
            rendered = data.get("message", {}).get("rendered")
            if rendered:
                print(rendered, end="", flush=True)
        if (data.get("reason") == "compiler-artifact" and data.get("target", {}).get("name") == target
                and data.get("profile", {}).get("test") and data.get("executable")):
            executables.append(Path(data["executable"]))
    require(result.returncode == 0 and len(executables) == 1 and executables[0].is_file(),
            f"cannot identify exactly one built test executable for {target}")
    return executables[0]


def build_read_child(env, cwd):
    command = ["cargo", "build", "-p", "duovault-proxy", "--bin", "duovault-dev-read-fixture",
               "--features", "dev-read", "--locked", "--offline", "--message-format=json"]
    result = subprocess.run(command, cwd=cwd, env=env, text=True, stdout=subprocess.PIPE, check=False)
    executables = []
    for line in result.stdout.splitlines():
        data = json.loads(line)
        if data.get("reason") == "compiler-message":
            rendered = data.get("message", {}).get("rendered")
            if rendered:
                print(rendered, end="", flush=True)
        if (data.get("reason") == "compiler-artifact" and data.get("target", {}).get("name") == "duovault-dev-read-fixture"
                and data.get("executable")):
            executables.append(Path(data["executable"]).resolve())
    require(result.returncode == 0 and len(executables) == 1 and executables[0].is_file(), "missing exact dev-read child executable")
    return executables[0]


def build_fixture_child(env, cwd, target, feature):
    command = ["cargo", "build", "-p", "duovault-token-broker", "--bin", target,
               "--features", feature, "--locked", "--offline", "--message-format=json"]
    result = subprocess.run(command, cwd=cwd, env=env, text=True, stdout=subprocess.PIPE, check=False)
    executables = []
    for line in result.stdout.splitlines():
        data = json.loads(line)
        if data.get("reason") == "compiler-message":
            rendered = data.get("message", {}).get("rendered")
            if rendered:
                print(rendered, end="", flush=True)
        if (data.get("reason") == "compiler-artifact" and data.get("target", {}).get("name") == target
                and data.get("target", {}).get("kind") == ["bin"] and data.get("executable")):
            path = Path(data["executable"])
            require(path.is_absolute(), f"{target}: child executable must be absolute")
            executables.append(path.resolve())
    require(result.returncode == 0 and len(executables) == 1 and executables[0].is_file(),
            f"missing exact {target} child executable")
    return executables[0]


def build_lifecycle_child(env, cwd):
    return build_fixture_child(env, cwd, "duovault-dev-lifecycle-worker", "dev-lifecycle-worker")

def build_transfer_child(env, cwd):
    return build_fixture_child(env, cwd, "duovault-dev-transfer-worker", "dev-transfer")


def lifecycle_clean_env(env):
    return {k: v for k, v in env.items() if not k.startswith(("DOT_FIXTURE_LIFECYCLE_", "DOT_FIXTURE_TRANSFER_"))}


def app_clean_env(env):
    return {k: v for k, v in lifecycle_clean_env(env).items()
            if k != "DUETVAULT_TEST_PG17_WORKER_URL"
            and not k.startswith(("DOT_FIXTURE_UPLOAD_", "DOT_FIXTURE_READ_"))}


# Every Work8 group uses a separate cluster: lifecycle/provider fixtures can
# create cleanup work or revoke devices, and global role setup is not shared
# with the existing core drift/relay groups.
WORK8_NATIVE_PREFIXES = {
    "transfer-clock": "space_transfer_clock_fixture::",
    "item-deletion": "space_item_deletion_fixture::",
    "upload-fence": "space_upload_fence_fixture::",
    "lifecycle": "space_lifecycle_fixture::",
    "system-departure": "space_system_departure_fixture::",
    "transfer": "space_transfer_fixture::",
    "notice": "space_notice_fixture::",
    "security-fallback": "space_security_fallback_fixture::",
    "delete-mode": "space_delete_mode_fixture::",
    "provider-failure": "space_provider_failure_fixture::",
    "cloud-migration": "space_cloud_migration_fixture::",
    "extension": "space_extension_fixture::",
    "extension-guard": "space_expiry_extension_guard_fixture::",
}


def work8_native_groups(native_names):
    return {label: ([prefix], frozenset(n for n in native_names if n.startswith(prefix)))
            for label, prefix in WORK8_NATIVE_PREFIXES.items()}


# Retry-rest tests exercise a cluster-wide selector. Unrelated pending
# synthetic sources from other read cases must not enter their queue.
READ_NATIVE_PREFIX = "space_read_fixture::"
READ_RETENTION = READ_NATIVE_PREFIX + "purge::real_over_three_hundred_issues_keep_bounded_ticket_and_sidecar_rows"
F6_RETRY_PREFIX = READ_NATIVE_PREFIX + "account_cut::f6_"
K_OWNER_PREFIX = READ_NATIVE_PREFIX + "owner_debt::k"
K_RECEIPT = READ_NATIVE_PREFIX + "owner_debt::k1_a_owner_receipt_waits_for_member_windows"


def read_native_groups(native_names):
    return {
        "read-retention": ([READ_RETENTION, "--exact"], frozenset({READ_RETENTION})),
        "read": ([READ_NATIVE_PREFIX, "--skip", READ_RETENTION, "--skip", F6_RETRY_PREFIX, "--skip", K_OWNER_PREFIX],
                 frozenset(n for n in native_names if n.startswith(READ_NATIVE_PREFIX)
                           and n != READ_RETENTION and not n.startswith((F6_RETRY_PREFIX,K_OWNER_PREFIX)))),
        "retry-rest": ([F6_RETRY_PREFIX],
                       frozenset(n for n in native_names if n.startswith(F6_RETRY_PREFIX))),
        "owner-cut-receipt": ([K_RECEIPT, "--exact"], frozenset({K_RECEIPT})),
        "owner-cut": ([K_OWNER_PREFIX, "--skip", K_RECEIPT],
                      frozenset(n for n in native_names if n.startswith(K_OWNER_PREFIX) and n != K_RECEIPT)),
    }


def list_tests(binary, options, env, cwd):
    result = subprocess.run([str(binary), *options, "--list", "--color", "never"], cwd=cwd, env=env,
                            text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    require(result.returncode == 0, "--list exited nonzero")
    return names_from_list(result.stdout)


def checked_run(binary, options, expected, total, env, cwd, label):
    result = subprocess.run([str(binary), *options, "--color", "never", "--test-threads", "1"], cwd=cwd, env=env,
                            text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    # The fixture tests use captured output, not --nocapture (which could
    # interleave arbitrary prints with the libtest result for a case).
    with LOG_LOCK:
        print(f"\n--- native group: {label} ---\n{result.stdout}", flush=True)
    require(result.returncode == 0, f"{label}: executable exited nonzero")
    return verify_run(result.stdout, expected, total)


def expected_app_cases(app_names, ignored_app):
    require(ignored_app <= app_names, "unknown ignored app test")
    # Host evidence requires an explicitly built Swift executable; only these
    # named ignored cases are excluded from normal full-CI receipt.
    peer_host = {"dev_peer_native_fixture::actual_two_host_metadata_sessions",
                 "dev_peer_native_fixture::actual_host_encrypted_image_upload",
                 "dev_peer_native_fixture::actual_two_host_encrypted_image_exchange"}
    require({n for n in app_names if n.startswith("dev_peer_native_fixture::")} <= peer_host,
            "unknown native peer host case")
    require((app_names & peer_host) <= ignored_app, "peer host fixture must be opt-in ignored")
    http_prefixes = ("dev_device_registry_http::fixture::", "dev_relay_http::fixture::",
                     "dev_space_http::fixture::", "dev_upload_http::", "dev_read_http::", "dev_lifecycle_http::", "dev_transfer_http::", "dev_cloud_migration_http::")
    return frozenset(n for n in app_names if n.startswith(http_prefixes)
                     or (n in ignored_app and n.startswith("dev_login_")))


def run_full(make_env, cwd):
    """Use separate clusters for shards, since role drift is cluster-global."""
    with make_env(drift=True, worker=True) as fixture_env:
        build_env = lifecycle_clean_env(fixture_env)
        # build.rs uses existence of the isolated fixture env to enable the
        # native test module. No test credential is printed or placed on argv.
        native = build_binary(["-p", "duovault-postgres", "--test", "pg17"], "pg17", build_env, cwd)
        postgres_lib = build_binary(["-p", "duovault-postgres", "--lib"], "duovault_postgres", build_env, cwd)
        app_build_env = app_clean_env(build_env)
        read_child = build_read_child(app_build_env, cwd)
        lifecycle_child = build_lifecycle_child(app_build_env, cwd)
        transfer_child = build_transfer_child(app_build_env, cwd)
        app = build_binary(["-p", "duovault-app", "--lib"], "duovault_app", app_build_env, cwd)
        seed = build_binary(["-p", "duovault-app", "--features", "dev-seed", "--test", "dev_seed_pg17"],
                            "dev_seed_pg17", app_build_env, cwd)
        native_names = list_tests(native, [], build_env, cwd)
        lib_names = expected_postgres_lib_cases(list_tests(postgres_lib, [], build_env, cwd))
        require(len(native_names) >= 10, "native list below historical minimum of ten")
        app_names = list_tests(app, [], app_build_env, cwd)
        seed_names = list_tests(seed, ["--include-ignored"], app_build_env, cwd)
        # Partition every native name exactly once. The historical challenge
        # expiry case waits ~311 real PG seconds on its own newly seeded
        # accounts; run it in a separate cluster parallel to the remaining
        # OTP checks. Do not shorten any time bounds. Role/ACL drift remains
        # cluster-isolated, not merely in another database.
        prefixes = ("otp_effects::", "relay_admission::", "device_registry::", "space_fixture::", "space_upload_fixture::", "space_read_fixture::", *WORK8_NATIVE_PREFIXES.values())
        expiry = "otp_effects::otp_second_issue_after_real_challenge_expiry"
        native_groups = {
            "core": (sum((["--skip", p] for p in prefixes), []),
                     frozenset(n for n in native_names if not n.startswith(prefixes))),
            "otp-expiry": ([expiry, "--exact"], frozenset({expiry})),
            "otp": ([prefixes[0], "--skip", expiry], frozenset(n for n in native_names if n.startswith(prefixes[0]) and n != expiry)),
            "relay": ([prefixes[1]], frozenset(n for n in native_names if n.startswith(prefixes[1]))),
            "device": ([prefixes[2]], frozenset(n for n in native_names if n.startswith(prefixes[2]))),
            "space": ([prefixes[3]], frozenset(n for n in native_names if n.startswith(prefixes[3]))),
            "upload": ([prefixes[4]], frozenset(n for n in native_names if n.startswith(prefixes[4]))),
        }
        native_groups.update(read_native_groups(native_names))
        native_groups.update(work8_native_groups(native_names))
        verify_partition(native_names, [expected for _, expected in native_groups.values()], "native listed groups")
        for label, (options, expected) in native_groups.items():
            require(expected and list_tests(native, options, build_env, cwd) == expected, f"{label}: filter/list mismatch")
        app_groups = {
            "device-http": ["dev_device_registry_http::fixture::"],
            "relay-http": ["dev_relay_http::fixture::"],
            "space-http": ["dev_space_http::fixture::"],
            "upload-http": ["dev_upload_http::"],
            "read-http": ["dev_read_http::"],
            "lifecycle-http": ["dev_lifecycle_http::"],
            "transfer-http": ["dev_transfer_http::"],
            "cloud-migration-http": ["dev_cloud_migration_http::"],
            "login": ["dev_login_", "--ignored"],
        }
        app_expected = {label: list_tests(app, opts, app_build_env, cwd) for label, opts in app_groups.items()}
        require(all(names <= app_names for names in app_expected.values()), "unknown app listed names")
        # Derive the target set independently of the executable filters.
        # Dev login native tests are opt-in ignored tests; the explicit HTTP
        # fixture modules must account for every listed identity.
        ignored_app = list_tests(app, ["--ignored"], app_build_env, cwd)
        expected_app = expected_app_cases(app_names, ignored_app)
        verify_partition(expected_app, app_expected.values(), "app listed groups")

        def native_lane(label, env):
            options, expected = native_groups[label]
            return checked_run(native, options, expected, len(native_names), lifecycle_clean_env(env), cwd, label)

        def core_lane():
            # SELECT-only V3 bind probe and in-memory unit cases share the
            # pristine core fixture before the role/ACL drift tests. No new
            # cluster or worker slot, and no overlapping use of this cluster.
            lib_done = run_postgres_lib(postgres_lib, lib_names, build_env, cwd)
            return native_lane("core", build_env), lib_done

        def app_lane(label, env):
            # Native worker secret and optional external Compose fixture
            # variables never enter full CI app/seed tests.
            clean = app_clean_env(env)
            if label == "read-http":
                clean["DOT_FIXTURE_READ_CHILD_BIN"] = str(read_child)
            if label == "lifecycle-http":
                clean["DOT_FIXTURE_LIFECYCLE_CHILD_BIN"] = str(lifecycle_child)
            if label == "transfer-http":
                clean["DOT_FIXTURE_TRANSFER_CHILD_BIN"] = str(transfer_child)
            return checked_run(app, app_groups[label], app_expected[label], len(app_names), clean, cwd, label)

        def isolated(label, app_label=None):
            with make_env(drift=False, worker=True) as env:
                native_done = native_lane(label, env)
                app_done = app_lane(app_label, env) if app_label else frozenset()
                return native_done, app_done

        def isolated_app(label):
            with make_env(drift=False, worker=False) as env:
                return app_lane(label, env)

        def login_seed():
            with make_env(drift=False, worker=False) as env:
                login = app_lane("login", env)
                seed_done = checked_run(seed, ["--include-ignored"], seed_names, len(seed_names), env, cwd, "seed")
                return login, seed_done

        # Each worker is a separate disposable PG17 cluster with its own
        # random loopback port and credentials. Only the core uses the drift
        # clone. Device native + HTTP share their dedicated pristine lineage;
        # relay runs preserve the original native -> HTTP ordering. Space
        # and upload touch relay setup during device revocation; each has
        # its own separate disposable cluster.
        # Queue long real-wall-clock lanes first; unlike a main-thread core
        # plus three workers, all four slots can be reused after core ends.
        # Only one lane uses the prebuilt drift fixture; all others own
        # separate disposable clusters. No Cargo compilation is concurrent.
        with ThreadPoolExecutor(max_workers=NATIVE_WORKERS) as pool:
            core_future = pool.submit(timed, "native/core+postgres-lib", core_lane)
            expiry_future = pool.submit(timed, "native/otp-expiry", isolated, "otp-expiry")
            retention_future = pool.submit(timed, "native/read-retention", isolated, "read-retention")
            read_future = pool.submit(timed, "native/read+http", isolated, "read", "read-http")
            retry_rest_future = pool.submit(timed, "native/retry-rest", isolated, "retry-rest")
            owner_receipt_future = pool.submit(timed, "native/owner-cut-receipt", isolated, "owner-cut-receipt")
            owner_cut_future = pool.submit(timed, "native/owner-cut", isolated, "owner-cut")
            otp_future = pool.submit(timed, "native/otp", isolated, "otp")
            # Real 120-second transfer lease negative gets an early isolated slot.
            clock_future = pool.submit(timed, "native/transfer-clock", isolated, "transfer-clock")
            upload_future = pool.submit(timed, "native/upload+http", isolated, "upload", "upload-http")
            relay_future = pool.submit(timed, "native/relay+http", isolated, "relay", "relay-http")
            login_future = pool.submit(timed, "native/login+seed", login_seed)
            device_future = pool.submit(timed, "native/device+http", isolated, "device", "device-http")
            space_future = pool.submit(timed, "native/space+http", isolated, "space", "space-http")
            work8_futures = {"transfer-clock": clock_future, **{label: pool.submit(timed, "native/" + label, isolated, label) for label in WORK8_NATIVE_PREFIXES if label != "transfer-clock"}}
            lifecycle_http_future = pool.submit(timed, "native/lifecycle-http", isolated_app, "lifecycle-http")
            transfer_http_future = pool.submit(timed, "native/transfer-http", isolated_app, "transfer-http")
            cloud_migration_http_future = pool.submit(timed, "native/cloud-migration-http", isolated_app, "cloud-migration-http")
            core_done, lib_done = core_future.result()
            expiry_done, _ = expiry_future.result()
            otp_done, _ = otp_future.result()
            relay_done, relay_http_done = relay_future.result()
            device_done, device_http_done = device_future.result()
            space_done, space_http_done = space_future.result()
            upload_done, upload_http_done = upload_future.result()
            read_done, read_http_done = read_future.result()
            work8_done = [future.result()[0] for future in work8_futures.values()]
            lifecycle_http_done = lifecycle_http_future.result()
            transfer_http_done = transfer_http_future.result()
            cloud_migration_http_done = cloud_migration_http_future.result()
            retention_done, _ = retention_future.result()
            retry_rest_done, _ = retry_rest_future.result()
            owner_receipt_done, _ = owner_receipt_future.result()
            owner_cut_done, _ = owner_cut_future.result()
            login_done, seed_done = login_future.result()
        verify_partition(native_names, [core_done, expiry_done, otp_done, relay_done, device_done, space_done, upload_done, read_done, retention_done, retry_rest_done, owner_receipt_done, owner_cut_done, *work8_done], "executed native")
        verify_partition(lib_names, [lib_done], "executed postgres-lib")
        verify_partition(expected_app, [device_http_done, relay_http_done, space_http_done, upload_http_done, read_http_done, lifecycle_http_done, transfer_http_done, cloud_migration_http_done, login_done], "executed app")
        verify_partition(seed_names, [seed_done], "executed seed")
        print(f"PG17 NATIVE CHECKED: {len(native_names)} PostgreSQL + {len(expected_app)} app + {len(seed_names)} seed + {len(lib_names)} postgres-lib; exact listed names once, zero failed/ignored", flush=True)
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] not in {"--receipt", "--apply-receipt"}:
        raise SystemExit("usage: native_test_guard.py (--receipt|--apply-receipt) LOG")
    verifier = verify_receipt if sys.argv[1] == "--receipt" else verify_apply_receipt
    verifier(Path(sys.argv[2]).read_text(encoding="utf-8"))
