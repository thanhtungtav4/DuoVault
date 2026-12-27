#!/usr/bin/env python3
"""Guard tests cho infra/scripts/dev.sh, compose và .dockerignore (P0/P1).

Phần dev.sh hoàn toàn fake: dev.sh được copy vào cây tạm, docker/docker-compose là
script giả ghi log argv và trả endpoint theo biến môi trường, PATH là
symlink farm không chứa docker thật. Không daemon nào bị chạm, không
lệnh dọn thật nào chạy. Phần compose dùng `docker compose config` thật,
lệnh chỉ render phía client, không cần daemon.
"""

import json
import os
import re
import shutil
import subprocess
import tempfile
import tomllib
import unittest
from unittest import mock
from pathlib import Path
from urllib.parse import urlsplit

import g0_stack_lock

REPO = Path(__file__).resolve().parents[2]
DEV_SH = REPO / "infra" / "scripts" / "dev.sh"
MIGRATE_SH = REPO / "infra" / "scripts" / "db-migrate.sh"
STACK_LOCK_PY = REPO / "infra" / "scripts" / "g0_stack_lock.py"
BASH = shutil.which("bash") or "/bin/bash"

UNIX_ENDPOINT = "unix:///tmp/duetvault-fake/docker.sock"
UNIX_SPACE_ENDPOINT = "unix:///tmp/duetvault fake dir/docker.sock"
NPIPE_ENDPOINT = "npipe:////./pipe/dockerDesktopLinuxEngine"

# Biến môi trường "độc" đặt sẵn khi chạy dev.sh: fake ghi lại giá trị của
# từng biến trong môi trường của lệnh gọi. Probe/inspect phải thấy tất cả
# đã bị unset; lệnh compose phải thấy BUILDX_BUILDER/COMPOSE_BAKE bị ghi
# đè bằng giá trị ghim local (PINNED_COMPOSE_ENV), còn lại unset.
DIGEST_KEYS = tuple(f"DEV_DIGEST_KEY_{name}" for name in (
    "EMAIL_LOOKUP", "OTP_CODE", "SESSION_TOKEN", "LOGIN_REQUEST", "RATE_LIMIT"))

POISON_ENV = {
    "DOCKER_HOST": "ssh://poison.invalid",
    "DOCKER_CONTEXT": "poison",
    "BUILDX_BUILDER": "poison",
    "BUILDX_CONFIG": "/tmp/poison-buildx-config",
    "BUILDKIT_HOST": "tcp://poison.invalid:1234",
    "COMPOSE_BAKE": "true",
    "CONTAINER_HOST": "ssh://poison.invalid",
    "CONTAINER_CONNECTION": "poison",
    "PODMAN_COMPOSE_PROVIDER": "poison",
    "POSTGRES_PASSWORD": "poison",
    "DUETVAULT_APP_PASSWORD": "poison",
    "LOGIN_ENABLED": "true",
    **dict.fromkeys(DIGEST_KEYS, "poison"),
}

# Giá trị dev.sh phải ghim tường minh cho mọi lệnh compose (build local).
PINNED_COMPOSE_ENV = {
    "BUILDX_BUILDER": "default",
    "COMPOSE_BAKE": "false",
}

FAKE_SOURCE = '''#!/usr/bin/env python3
import json
import os
import sys

prog = sys.argv[0]
args = sys.argv[1:]
env_seen = {k: os.environ.get(k) for k in %r}
with open(os.environ["FAKE_LOG"], "a", encoding="utf-8") as fh:
    fh.write(json.dumps({"prog": prog, "args": args, "env": env_seen}) + "\\n")

base = os.path.basename(prog)
if base.startswith("docker-compose"):
    if "config" in args:
        print(json.dumps({"name": os.environ.get(
            "FAKE_CONFIG_NAME", "duetvault-dev")}))
    sys.exit(0)

# docker CLI giả
if args == ["compose", "version"]:
    sys.exit(1 if os.environ.get("FAKE_PLUGIN_FAIL") else 0)
if args[:2] == ["context", "inspect"]:
    if os.environ.get("FAKE_INSPECT_FAIL"):
        sys.exit(1)
    name = os.environ.get("FAKE_CONTEXT", "ctx-test")
    endpoint = os.environ.get("FAKE_ENDPOINT", "")
    print(f"{name} {endpoint}")
    sys.exit(0)
if "config" in args:
    print(json.dumps({"name": os.environ.get(
        "FAKE_CONFIG_NAME", "duetvault-dev")}))
if "ps" in args and "--format" in args:
    services = ["postgres", "app", "token-broker", "proxy", "relay",
                "caddy", "mailpit"]
    print(json.dumps([{"Service": s, "State": "running",
                       "Health": "healthy"} for s in services]))
if "exec" in args:
    print(os.environ.get("FAKE_SELECT_ONE", "1"))
sys.exit(0)
''' % (sorted(POISON_ENV),)

# curl giả cho smoke: trả health JSON theo service suy từ URL.
# FAKE_CURL_MODE=evil-fail: body độc không qua validate (ESC + newline
# giả mạo log). evil-pass: body qua validate status/service nhưng vẫn
# kèm payload độc ở đuôi — cả hai đều không được lọt ra stdout/stderr.
FAKE_CURL_SOURCE = '''#!/usr/bin/env python3
import json
import os
import sys

url = sys.argv[-1]
service = "proxy" if "/proxy/" in url else "relay" if "/relay/" in url else "app"
evil = "\\x1b[31mEVIL\\nFAKE-LOG-LINE"
mode = os.environ.get("FAKE_CURL_MODE", "")
if mode == "evil-fail":
    sys.stdout.write(evil + "\\n")
elif mode == "evil-pass":
    body = json.dumps({"status": "ok", "service": service},
                      separators=(",", ":"))
    sys.stdout.write(body + evil + "\\n")
else:
    print(json.dumps({"status": "ok", "service": service}, separators=(",", ":")))
'''

# Công cụ hệ thống dev.sh cần trên PATH (farm symlink, loại docker thật).
FARM_TOOLS = [
    "env", "dirname", "tr", "cmp", "sed", "head", "tail", "chmod",
    "openssl", "od", "grep", "python3", "basename", "cat", "bash",
]


class Tree:
    """Cây tạm chứa bản copy dev.sh + fake provider + PATH farm."""

    def __init__(self, test, fake_docker=True, fake_standalone=True):
        self.root = Path(tempfile.mkdtemp(prefix="duetvault-infra-guard-"))
        test.addCleanup(shutil.rmtree, self.root, ignore_errors=True)

        scripts = self.root / "infra" / "scripts"
        compose_dir = self.root / "infra" / "compose"
        scripts.mkdir(parents=True)
        compose_dir.mkdir(parents=True)
        self.script = scripts / "dev.sh"
        shutil.copyfile(DEV_SH, self.script)
        # Chỉ thay đường dẫn trong bản sao test, tuyệt đối không khóa stack thật.
        self.lock_file = self.root / "stack.lock"
        lock_source = STACK_LOCK_PY.read_text()
        original = 'LOCK_FILE = Path(f"/tmp/duetvault-dev-stack-{os.getuid()}.lock")'
        assert lock_source.count(original) == 1
        (scripts / "g0_stack_lock.py").write_text(
            lock_source.replace(original, f"LOCK_FILE = Path({str(self.lock_file)!r})"))
        (compose_dir / "docker-compose.yml").write_text("services: {}\n")
        (compose_dir / "docker-compose.dev.yml").write_text("services: {}\n")
        (compose_dir / "docker-compose.seed.yml").write_text("services: {}\n")
        self.env_file = compose_dir / ".env.dev"

        self.fakebin = self.root / "fakebin"
        self.fakebin.mkdir()
        curl = self.fakebin / "curl"
        curl.write_text(FAKE_CURL_SOURCE)
        curl.chmod(0o755)
        if fake_docker:
            self._write_fake(self.fakebin / "docker")
        if fake_standalone:
            self._write_fake(self.fakebin / "docker-compose")

        self.pathbin = self.root / "pathbin"
        self.pathbin.mkdir()
        for tool in FARM_TOOLS:
            real = shutil.which(tool)
            if real:
                (self.pathbin / tool).symlink_to(real)
        # Farm không được chứa docker thật dưới bất kỳ dạng nào.
        for name in ("docker", "docker-compose", "podman", "podman-compose"):
            assert not (self.pathbin / name).exists(), name

        self.log = self.root / "fake.log"

    @staticmethod
    def _write_fake(path):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(FAKE_SOURCE)
        path.chmod(0o755)
        return path

    def extra_fake(self, name):
        """Fake provider ở thư mục riêng (cho DUETVAULT_COMPOSE dạng path)."""
        return self._write_fake(self.root / "bin2" / name)

    def environment(self, endpoint=UNIX_ENDPOINT, path_dirs=None, **env_extra):
        if path_dirs is None:
            path_dirs = [self.fakebin, self.pathbin]
        env = {
            "PATH": os.pathsep.join(str(p) for p in path_dirs),
            "HOME": str(self.root),
            "FAKE_LOG": str(self.log),
            "FAKE_CONTEXT": "ctx-test",
            "FAKE_ENDPOINT": endpoint,
            **POISON_ENV,
        }
        env.update(env_extra)
        return env

    def run(self, args, endpoint=UNIX_ENDPOINT, path_dirs=None, **env_extra):
        return subprocess.run(
            [BASH, str(self.script), *args],
            env=self.environment(endpoint, path_dirs, **env_extra),
            capture_output=True, text=True, timeout=60,
        )

    def entries(self):
        if not self.log.exists():
            return []
        return [json.loads(line) for line in
                self.log.read_text(encoding="utf-8").splitlines() if line.strip()]


def is_probe(entry):
    """Lệnh không chạm daemon: probe version hoặc context inspect."""
    if Path(entry["prog"]).name != "docker":
        return False
    return entry["args"] == ["compose", "version"] or \
        entry["args"][:2] == ["context", "inspect"]


def compose_entries(entries):
    return [e for e in entries if not is_probe(e)]


def assert_env_neutralized(test, entries):
    """Poison env bị vô hiệu ở mọi lệnh fake nhận được.

    Probe/inspect (không build): mọi biến độc phải bị unset. Lệnh
    compose: BUILDX_BUILDER/COMPOSE_BAKE phải là giá trị ghim local
    (ghi đè poison), mọi biến độc còn lại (gồm BUILDX_CONFIG) unset.
    """
    test.assertTrue(entries, "phải có lệnh fake được gọi")
    for entry in entries:
        expected = {key: None for key in POISON_ENV}
        if not is_probe(entry):
            expected.update(PINNED_COMPOSE_ENV)
        test.assertEqual(entry["env"], expected,
                         f"env không đúng kỳ vọng cho lệnh: {entry}")


class EndpointGuardTest(unittest.TestCase):
    def assert_rejected_before_compose(self, tree, result, endpoint):
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        entries = tree.entries()
        if entries:
            assert_env_neutralized(self, entries)
        self.assertEqual(compose_entries(entries), [],
                         f"không được gọi compose chạm daemon: {entries}")
        self.assertFalse(tree.env_file.exists(),
                         ".env.dev không được sinh khi endpoint bị từ chối")
        if endpoint:
            self.assertNotIn(endpoint, result.stderr,
                             "không in endpoint đầy đủ ra thông báo")

    def test_remote_or_invalid_endpoints_rejected(self):
        cases = [
            ("ssh", "ssh://user@remote.invalid", {}),
            ("tcp-localhost", "tcp://127.0.0.1:2375", {}),
            ("tcp-remote", "tcp://10.0.0.5:2375", {}),
            ("https", "https://remote.invalid:2376", {}),
            ("fd", "fd://3", {}),
            ("empty", "", {}),
            ("garbage", "khong-phai-endpoint", {}),
            ("inspect-fail", UNIX_ENDPOINT, {"FAKE_INSPECT_FAIL": "1"}),
        ]
        for label, endpoint, extra in cases:
            for cmd in (["clean", "--yes"], ["up"], ["down"]):
                with self.subTest(case=label, cmd=cmd[0]):
                    tree = Tree(self)
                    result = tree.run(cmd, endpoint=endpoint, **extra)
                    self.assert_rejected_before_compose(tree, result, endpoint)
                    if label not in ("inspect-fail",):
                        self.assertIn("ctx-test", result.stderr)
                        self.assertIn("docker context use <context-local>",
                                      result.stderr)
                    if "://" in endpoint and label != "inspect-fail":
                        scheme = endpoint.split("://", 1)[0]
                        self.assertIn(f"scheme: {scheme}", result.stderr)

    def assert_pinned(self, entries, endpoint, kind):
        # Cả probe/inspect lẫn lệnh compose: poison env bị vô hiệu,
        # builder/bake ghim local ở lệnh compose.
        assert_env_neutralized(self, entries)
        pinned = compose_entries(entries)
        self.assertTrue(pinned, "phải có lệnh compose")
        for entry in pinned:
            self.assertEqual(entry["args"][:2], ["-H", endpoint],
                             f"-H phải ghim đúng endpoint ở đầu argv: {entry}")
            if kind == "plugin":
                self.assertEqual(entry["args"][2], "compose", entry)
        return pinned

    def test_local_endpoints_accepted_and_pinned(self):
        for label, endpoint in [
            ("unix", UNIX_ENDPOINT),
            ("npipe", NPIPE_ENDPOINT),
            ("unix-space", UNIX_SPACE_ENDPOINT),
        ]:
            with self.subTest(case=label):
                tree = Tree(self)
                result = tree.run(["clean", "--yes"], endpoint=endpoint)
                self.assertEqual(result.returncode, 0,
                                 result.stdout + result.stderr)
                pinned = self.assert_pinned(tree.entries(), endpoint, "plugin")
                verbs = [e["args"] for e in pinned]
                config_at = next(i for i, a in enumerate(verbs) if "config" in a)
                down_at = next(i for i, a in enumerate(verbs)
                               if a[-2:] == ["down", "-v"])
                self.assertLess(config_at, down_at,
                                "config kiểm tên project phải trước down -v")
                self.assertTrue(tree.env_file.exists())

                for cmd in (["up"], ["down"]):
                    tree2 = Tree(self)
                    result2 = tree2.run(cmd, endpoint=endpoint)
                    self.assertEqual(result2.returncode, 0,
                                     result2.stdout + result2.stderr)
                    self.assert_pinned(tree2.entries(), endpoint, "plugin")


class StackConcurrencyGuardTest(unittest.TestCase):
    def test_second_dev_up_after_checker_lock_is_refused_without_cleanup(self):
        tree = Tree(self)
        with mock.patch.object(g0_stack_lock, "LOCK_FILE", tree.lock_file):
            with g0_stack_lock.acquire():
                result = tree.run(["up"])

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("đang được một lượt khác sử dụng", result.stderr)
        entries = tree.entries()
        self.assertEqual(compose_entries(entries), [],
                         f"up/clean/down -v không được tới Compose: {entries}")


class ProviderClassificationTest(unittest.TestCase):
    def test_override_plugin_path_accepted_and_pinned(self):
        tree = Tree(self)
        docker = tree.extra_fake("docker")
        result = tree.run(["clean", "--yes"],
                          DUETVAULT_COMPOSE=f"{docker} compose")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        entries = tree.entries()
        assert_env_neutralized(self, entries)
        # Override không probe version; inspect + compose đều qua đúng binary.
        self.assertNotIn(["compose", "version"],
                         [e["args"] for e in entries])
        for entry in entries:
            self.assertEqual(entry["prog"], str(docker), entry)
        pinned = compose_entries(entries)
        for entry in pinned:
            self.assertEqual(entry["args"][:3],
                             ["-H", UNIX_ENDPOINT, "compose"], entry)

    def test_override_standalone_path_accepted_and_pinned(self):
        tree = Tree(self)
        standalone = tree.extra_fake("docker-compose")
        result = tree.run(["clean", "--yes"],
                          DUETVAULT_COMPOSE=str(standalone))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        entries = tree.entries()
        assert_env_neutralized(self, entries)
        pinned = compose_entries(entries)
        self.assertTrue(pinned)
        for entry in pinned:
            self.assertEqual(entry["prog"], str(standalone), entry)
            self.assertEqual(entry["args"][:2], ["-H", UNIX_ENDPOINT], entry)
        inspect = [e for e in entries if e["args"][:2] == ["context", "inspect"]]
        self.assertEqual(len(inspect), 1)
        self.assertEqual(Path(inspect[0]["prog"]).name, "docker")

    def test_override_rejected_forms_call_nothing(self):
        tree0 = Tree(self)
        standalone = tree0.extra_fake("docker-compose")
        forms = [
            "docker --context remote compose",
            "podman compose",
            "podman-compose",
            "/bin/true",
            "wrapper compose",
            "docker-compose --context remote",
            f"{standalone} extra",
            "docker compose extra",
        ]
        for form in forms:
            with self.subTest(form=form):
                tree = Tree(self)
                result = tree.run(["clean", "--yes"], DUETVAULT_COMPOSE=form)
                self.assertNotEqual(result.returncode, 0,
                                    result.stdout + result.stderr)
                self.assertEqual(tree.entries(), [],
                                 "dạng bị từ chối không được gọi lệnh nào")
                self.assertFalse(tree.env_file.exists())

    def test_standalone_without_docker_cli_rejected(self):
        # Override standalone, PATH không có docker CLI.
        tree = Tree(self)
        standalone = tree.extra_fake("docker-compose")
        result = tree.run(["clean", "--yes"],
                          path_dirs=[tree.pathbin],
                          DUETVAULT_COMPOSE=str(standalone))
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(tree.entries(), [])
        self.assertFalse(tree.env_file.exists())

        # Tự dò: chỉ có docker-compose trên PATH, không có docker CLI.
        tree2 = Tree(self, fake_docker=False)
        result2 = tree2.run(["up"])
        self.assertNotEqual(result2.returncode, 0,
                            result2.stdout + result2.stderr)
        self.assertEqual(compose_entries(tree2.entries()), [])
        self.assertFalse(tree2.env_file.exists())

    def test_auto_standalone_when_plugin_missing(self):
        tree = Tree(self)
        result = tree.run(["down"], FAKE_PLUGIN_FAIL="1")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        assert_env_neutralized(self, tree.entries())
        pinned = compose_entries(tree.entries())
        self.assertTrue(pinned)
        for entry in pinned:
            self.assertEqual(Path(entry["prog"]).name, "docker-compose", entry)
            self.assertEqual(entry["args"][:2], ["-H", UNIX_ENDPOINT], entry)

    def test_no_provider_rejected_podman_unsupported(self):
        tree = Tree(self, fake_docker=False, fake_standalone=False)
        result = tree.run(["up"])
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("podman", result.stderr.lower())
        self.assertFalse(tree.env_file.exists())


class EnvFileTest(unittest.TestCase):
    """.env.dev phải có hai mật khẩu CSDL khác nhau, không bao giờ in ra."""

    ADMIN = "0f1e2d3c4b5a69788796a5b4c3d2e1f0123456789abcdef00fedcba987654321"

    @staticmethod
    def values(tree):
        return dict(line.split("=", 1) for line in
                    tree.env_file.read_text().splitlines())

    def test_generated_passwords_distinct_and_not_logged(self):
        tree = Tree(self)
        result = tree.run(["up"])
        self.assertEqual(result.returncode, 0, result.stderr)
        values = self.values(tree)
        passwords = [values["POSTGRES_PASSWORD"],
                     values["DUETVAULT_APP_PASSWORD"]]
        keys = [values[key] for key in DIGEST_KEYS]
        self.assertEqual(len(set(passwords + [key[2:] for key in keys])), 7)
        for key in keys:
            self.assertRegex(key, r"^1:[0-9a-f]{64}$")
            self.assertNotIn(key[2:], result.stdout + result.stderr)
        self.assertEqual(tree.env_file.stat().st_mode & 0o777, 0o600)
        for password in passwords:
            self.assertRegex(password, r"^[0-9a-f]{64}$")
            self.assertNotIn(password, result.stdout + result.stderr)

    def test_env_file_from_before_role_split_is_upgraded(self):
        tree = Tree(self)
        old = f"POSTGRES_PASSWORD={self.ADMIN}\nSITE_ADDRESS=:80\nRUST_LOG=info\n"
        tree.env_file.write_text(old)
        self.assertEqual(tree.run(["down"]).returncode, 0)
        upgraded = tree.env_file.read_text()
        self.assertTrue(upgraded.startswith(old), "giữ nguyên mật khẩu admin")
        self.assertRegex(upgraded[len(old):],
                         r"^DUETVAULT_APP_PASSWORD=[0-9a-f]{64}\n")
        self.assertEqual(set(self.values(tree)), {
            "POSTGRES_PASSWORD", "DUETVAULT_APP_PASSWORD", "SITE_ADDRESS",
            "RUST_LOG", *DIGEST_KEYS})
        self.assertEqual(tree.run(["down"]).returncode, 0)
        self.assertEqual(tree.env_file.read_text(), upgraded)

    def test_digest_keys_are_stable_and_invalid_sets_refused(self):
        tree = Tree(self)
        self.assertEqual(tree.run(["up"]).returncode, 0)
        original = tree.env_file.read_text()
        values = self.values(tree)
        self.assertEqual(tree.run(["down"]).returncode, 0)
        self.assertEqual(tree.env_file.read_text(), original)
        first, second = DIGEST_KEYS[:2]
        for changed in (
            original.replace(f"{first}={values[first]}\n", ""),
            original + f"{first}={values[first]}\n",
            original.replace(f"{first}={values[first]}", f"{first}={values[second]}"),
            original.replace(f"{first}={values[first]}", f"{first}=2:{values[first][2:]}"),
            original.replace(f"{first}={values[first]}", f"{first}={values[first]} "),
            original + "LOGIN_ENABLED=yes\n",
            original + "LOGIN_ENABLED=true\nLOGIN_ENABLED=false\n",
        ):
            with self.subTest(case=changed.count("\n")):
                fresh = Tree(self)
                fresh.env_file.write_text(changed)
                result = fresh.run(["up"])
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(compose_entries(fresh.entries()), [])
                self.assertEqual(fresh.env_file.read_text(), changed)
                for value in values.values():
                    if len(value) >= 64:
                        self.assertNotIn(value, result.stdout + result.stderr)

    def test_bad_app_password_rejected_before_compose(self):
        admin = f"POSTGRES_PASSWORD={self.ADMIN}\n"
        for label, line in [
            ("same-as-admin", f"DUETVAULT_APP_PASSWORD={self.ADMIN}\n"),
            ("empty", "DUETVAULT_APP_PASSWORD=\n"),
            ("weak", f"DUETVAULT_APP_PASSWORD={'a' * 64}\n"),
            ("duplicate", f"DUETVAULT_APP_PASSWORD={self.ADMIN[::-1]}\n" * 2),
        ]:
            with self.subTest(case=label):
                tree = Tree(self)
                tree.env_file.write_text(admin + line)
                self.assertNotEqual(tree.run(["up"]).returncode, 0)
                self.assertEqual(compose_entries(tree.entries()), [])

    def test_seed_refuses_real_email_disabled_login_and_remote_endpoint(self):
        for args, endpoint in [
            (["seed", "someone@example.invalid"], UNIX_ENDPOINT),
            (["seed", "tester@example.test"], UNIX_ENDPOINT),
            (["seed", "tester@example.test"], "ssh://fake-host"),
        ]:
            with self.subTest(args=args, endpoint=endpoint):
                tree = Tree(self)
                self.assertNotEqual(tree.run(args, endpoint=endpoint).returncode, 0)
                self.assertEqual(compose_entries(tree.entries()), [])

    def test_seed_only_runs_fixed_dev_override_after_explicit_enablement(self):
        tree = Tree(self)
        self.assertEqual(tree.run(["up"]).returncode, 0)
        with tree.env_file.open("a") as env:
            env.write("LOGIN_ENABLED=true\n")
        result = tree.run(["seed", "tester@example.test"])
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = [e["args"] for e in compose_entries(tree.entries())]
        self.assertTrue(calls[-1][-8].endswith("docker-compose.seed.yml"))
        self.assertEqual(calls[-1][-7:], [
            "run", "--rm", "--build", "--no-deps", "--env",
            "DEV_SEED_EMAIL=tester@example.test", "dev-seed"
        ])

    def test_db_roles_runs_script_in_postgres_container(self):
        tree = Tree(self)
        result = tree.run(["db-roles"])
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = [e["args"] for e in compose_entries(tree.entries())]
        self.assertEqual(calls[0][-3:], ["up", "-d", "postgres"])
        self.assertEqual(calls[1][-6:],
                         ["exec", "-T", "postgres", "bash",
                          ROLE_SCRIPT_TARGET, "--wait"])


class DbMigrateTest(unittest.TestCase):
    """db-migrate.sh chỉ chọn container rồi giao cho executor."""

    FAKE = """#!/bin/bash
printf '%s\\n' "${0##*/} host=${DOCKER_HOST:-} $*" >>"$FAKE_LOG"
case "$1" in
  context) printf '%s\\n' "$FAKE_ENDPOINT" ;;
  ps) printf '%b' "$FAKE_PS" ;;
esac
"""

    def run_script(self, *args, endpoint=UNIX_ENDPOINT, ps="abc123\\n", **env_extra):
        root = Path(tempfile.mkdtemp(prefix="duetvault-migrate-guard-"))
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        for name in ("docker", "python3"):
            (root / name).write_text(self.FAKE)
            (root / name).chmod(0o755)
        (root / "dirname").symlink_to(shutil.which("dirname"))
        log = root / "log"
        log.touch()
        result = subprocess.run(
            [BASH, str(MIGRATE_SH), *args], capture_output=True, text=True,
            timeout=60, env={"PATH": str(root), "FAKE_LOG": str(log),
                             "FAKE_ENDPOINT": endpoint, "FAKE_PS": ps,
                             **POISON_ENV, **env_extra})
        calls = log.read_text().splitlines()
        return result, [c for c in calls if c.startswith("docker")], \
            [c for c in calls if c.startswith("python3")]

    def test_hands_the_healthy_postgres_container_to_the_executor(self):
        for args, command in ((["duetvault-dev"], "plan"),
                              (["duovault", "plan"], "plan"),
                              (["duovault", "apply"], "apply")):
            with self.subTest(args=args):
                result, docker, executor = self.run_script(*args)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertTrue(docker[0].startswith("docker host= context"))
                self.assertIn(f"compose.project={args[0]} ", docker[1])
                self.assertIn("compose.service=postgres", docker[1])
                self.assertIn("health=healthy", docker[1])
                self.assertEqual(len(executor), 1)
                self.assertTrue(executor[0].startswith(
                    f"python3 host={UNIX_ENDPOINT} "))
                self.assertTrue(executor[0].endswith(
                    f"/backend/db/migration_executor.py {command} "
                    "--container abc123 --database duovault"), executor[0])

    def test_checker_context_mismatch_refuses_before_ps(self):
        result, docker, executor = self.run_script(
            "duetvault-dev", "apply", DUETVAULT_STACK_EXPECTED_ENDPOINT="unix:///other.sock")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(len(docker), 1)
        self.assertIn("context inspect", docker[0])
        self.assertEqual(executor, [])

    def test_refusals_never_reach_the_executor(self):
        for args, options in (
                ([], {}), (["other"], {}), (["duovault", "down"], {}),
                (["duovault", "apply", "--force"], {}),
                (["duovault"], {"endpoint": "ssh://root@remote.invalid"}),
                (["duovault"], {"endpoint": "tcp://127.0.0.1:2375"}),
                (["duovault"], {"ps": ""}),
                (["duovault"], {"ps": "abc\\ndef\\n"})):
            with self.subTest(args=args, options=options):
                result, _docker, executor = self.run_script(*args, **options)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(executor, [])
                self.assertNotIn("remote.invalid", result.stderr)


ROLE_SCRIPT_TARGET = "/docker-entrypoint-initdb.d/10-db-roles.sh"
COMPOSE_DIR = REPO / "infra" / "compose"
BASE = ("docker-compose.yml",)
DEV = ("docker-compose.yml", "docker-compose.dev.yml")
ADMIN_PASSWORD = "sentinel-admin-password"
APP_PASSWORD = "sentinel-app-password"

# Ai được tới service nhạy cảm (chung ít nhất một mạng).
ALLOWED_PEERS = {
    "token-broker": {"app", "proxy"},
    "postgres": {"app"},
}
# Cần ra Internet: ACME (caddy), provider cloud/OCI Vault/email (còn lại).
NEEDS_EGRESS = ("app", "token-broker", "proxy", "relay", "caddy")


def compose_config(files, directory=COMPOSE_DIR, **values):
    """Chạy `docker compose config` thật; không chạm daemon."""
    argv = ["docker", "compose", "--project-directory", str(directory),
            "--env-file", os.devnull]
    for name in files:
        argv += ["-f", str(directory / name)]
    env = {k: os.environ[k] for k in ("PATH", "HOME") if k in os.environ}
    return subprocess.run([*argv, "config", "--format", "json"],
                          env={**env, **values},
                          capture_output=True, text=True, timeout=60)


def network_peers(config, target):
    """Service chung mạng với target, hoặc mượn network namespace."""
    services = config["services"]
    nets = set(services[target].get("networks") or {})
    return {name for name, service in services.items() if name != target
            and (nets & set(service.get("networks") or {})
                 or service.get("network_mode"))}


def database_role_violations(config):
    found = []
    services = config["services"]
    admin = services["postgres"]["environment"]["POSTGRES_USER"]
    for name, service in services.items():
        if name == "postgres":
            continue
        for key, value in (service.get("environment") or {}).items():
            if ADMIN_PASSWORD in str(value):
                found.append(f"{name}.{key} chứa mật khẩu admin")
            if "://" in str(value) and urlsplit(str(value)).username == admin:
                found.append(f"{name}.{key} đăng nhập bằng superuser")
    url = urlsplit(services["app"]["environment"].get("DATABASE_URL", ""))
    if (url.username, url.password) != ("duetvault_app", APP_PASSWORD):
        found.append("app.DATABASE_URL không dùng login duetvault_app "
                     "với mật khẩu riêng")
    if url.query != "sslmode=disable":
        found.append("app.DATABASE_URL phải khai sslmode=disable rõ ràng cho dev hiện tại")
    return found


def network_violations(config):
    found = []
    services = config["services"]
    for target, allowed in ALLOWED_PEERS.items():
        peers = network_peers(config, target)
        if peers != allowed:
            found.append(f"{target}: tới được từ {sorted(peers)}, "
                         f"chỉ cho {sorted(allowed)}")
        if services[target].get("ports"):
            found.append(f"{target}: publish cổng ra host")
    for name in ("app", "proxy", "relay"):
        if "caddy" not in network_peers(config, name):
            found.append(f"caddy không tới được {name}")
    for name in NEEDS_EGRESS:
        nets = services[name].get("networks") or {}
        if all(config["networks"][net].get("internal") for net in nets):
            found.append(f"{name}: không có đường ra Internet")
    return found


class ComposeGuardTest(unittest.TestCase):
    """App dùng login ít quyền; caddy/relay không tới broker/postgres."""

    @classmethod
    def setUpClass(cls):
        probe = shutil.which("docker") and subprocess.run(
            ["docker", "compose", "version"], capture_output=True, timeout=60)
        if not probe or probe.returncode != 0:
            # CI phải có Compose: bỏ qua lặng lẽ là mất guard.
            if os.environ.get("CI"):
                raise RuntimeError("CI thiếu docker compose")
            raise unittest.SkipTest("không có docker compose để render")

    def render(self, files, directory=COMPOSE_DIR):
        result = compose_config(files, directory,
                                POSTGRES_PASSWORD=ADMIN_PASSWORD,
                                DUETVAULT_APP_PASSWORD=APP_PASSWORD)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def render_mutated(self, replacements):
        """Render bản copy của compose gốc sau khi thay chuỗi."""
        directory = Path(tempfile.mkdtemp(prefix="duetvault-compose-guard-"))
        self.addCleanup(shutil.rmtree, directory, ignore_errors=True)
        text = (COMPOSE_DIR / BASE[0]).read_text(encoding="utf-8")
        for old, new in replacements:
            self.assertIn(old, text, "chuỗi cần đột biến không còn")
            text = text.replace(old, new)
        (directory / BASE[0]).write_text(text, encoding="utf-8")
        return self.render(BASE, directory)

    def test_app_uses_least_privilege_login(self):
        for files in (BASE, DEV):
            with self.subTest(files=files):
                self.assertEqual(
                    database_role_violations(self.render(files)), [])

    def test_networks_isolate_broker_and_postgres(self):
        for files in (BASE, DEV):
            with self.subTest(files=files):
                config = self.render(files)
                self.assertEqual(network_violations(config), [])
                self.assertTrue(config["networks"]["db"].get("internal"))

    def test_mailpit_and_login_are_dev_only(self):
        base = self.render(BASE)
        self.assertNotIn("mailpit", base["services"])
        self.assertTrue(all(key not in base["services"]["app"]["environment"] for key in DIGEST_KEYS))
        dev = self.render(DEV)
        self.assertEqual(network_peers(dev, "mailpit"), {"app"})
        self.assertEqual(dev["services"]["app"]["environment"]["LOGIN_ENABLED"], "false")
        self.assertEqual(dev["services"]["app"]["environment"]["APP_ENV"], "dev")
        self.assertEqual(set(dev["services"]["mailpit"]["networks"]), {"mail"})
        for key in DIGEST_KEYS:
            self.assertIn(key, dev["services"]["app"]["environment"])
            self.assertTrue(all(key not in (svc.get("environment") or {})
                                for name, svc in dev["services"].items() if name != "app"))
        for port in dev["services"]["mailpit"]["ports"]:
            self.assertEqual(port["host_ip"], "127.0.0.1")

    def test_dev_login_network_only_caddy_and_app(self):
        base = self.render(BASE)
        self.assertNotIn("login", base["networks"])
        dev = self.render(DEV)
        self.assertTrue(dev["networks"]["login"]["internal"])
        self.assertEqual({name for name, svc in dev["services"].items()
                          if "login" in (svc.get("networks") or {})}, {"caddy", "app"})
        self.assertEqual(dev["services"]["caddy"]["networks"]["login"]["ipv4_address"], "172.30.254.2")
        self.assertEqual(dev["services"]["app"]["networks"]["login"]["ipv4_address"], "172.30.254.3")
        self.assertIn("app-login", dev["services"]["app"]["networks"]["login"]["aliases"])
        caddy = (REPO / "infra" / "compose" / "Caddyfile.dev").read_text()
        self.assertIn("header_up X-DuetVault-Client-IP {remote_host}", caddy)
        self.assertIn("reverse_proxy app-login:8080", caddy)

    def test_healthcheck_command_has_no_password_material(self):
        config = self.render_mutated([])
        postgres = config["services"]["postgres"]
        self.assertEqual(postgres["healthcheck"]["test"], ["CMD", "/duetvault/db-healthcheck.sh"])
        mounts = postgres["volumes"]
        self.assertTrue(any(v.get("target") == "/duetvault/db-healthcheck.sh" and v.get("read_only") for v in mounts))
        for mode in ("prefer", "allow", "require"):
            with self.subTest(mode=mode):
                self.assertTrue(database_role_violations(self.render_mutated([("sslmode=disable", f"sslmode={mode}")])))

    def test_role_check_catches_superuser_url(self):
        app_url = "duetvault_app:${DUETVAULT_APP_PASSWORD:?đặt " \
            "DUETVAULT_APP_PASSWORD trong .env}@"
        for label, url in [
            ("old-config", "duovault:${POSTGRES_PASSWORD}@"),
            ("shared-password", "duetvault_app:${POSTGRES_PASSWORD}@"),
        ]:
            with self.subTest(case=label):
                config = self.render_mutated([(app_url, url)])
                self.assertTrue(database_role_violations(config))

    def test_network_check_catches_regressions(self):
        one_network = [(f"networks: [{nets}]", "networks: [edge]")
                       for nets in ("db", "edge, broker, db", "edge, broker",
                                    "broker")]
        cases = [
            ("old-config-one-network", one_network,
             ["token-broker", "postgres"]),
            ("relay-on-broker",
             [("PACKAGE: duovault-relay }\n    networks: [edge]",
               "PACKAGE: duovault-relay }\n    networks: [edge, broker]")],
             ["token-broker"]),
            ("broker-without-egress",
             [("  broker:\n  db:", "  broker:\n    internal: true\n  db:")],
             ["token-broker"]),
        ]
        for label, replacements, expected in cases:
            with self.subTest(case=label):
                found = network_violations(self.render_mutated(replacements))
                self.assertEqual([v.split(":")[0] for v in found], expected,
                                 found)

    def test_missing_or_empty_password_fails(self):
        both = {"POSTGRES_PASSWORD": ADMIN_PASSWORD,
                "DUETVAULT_APP_PASSWORD": APP_PASSWORD}
        for name in both:
            for label, values in [
                ("missing", {k: v for k, v in both.items() if k != name}),
                ("empty", {**both, name: ""}),
            ]:
                with self.subTest(name=name, case=label):
                    result = compose_config(BASE, **values)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(name, result.stderr)

    def test_postgres_mounts_bootstrap_and_role_script(self):
        for files in (BASE, DEV):
            with self.subTest(files=files):
                mounts = {m["target"]: m for m in
                          self.render(files)["services"]["postgres"]["volumes"]}
                for target in ("/duetvault/0000_roles.sql", ROLE_SCRIPT_TARGET):
                    self.assertTrue(Path(mounts[target]["source"]).is_file())
                    self.assertTrue(mounts[target]["read_only"])


class EnvExampleTest(unittest.TestCase):
    def test_passwords_are_present_and_empty(self):
        lines = (COMPOSE_DIR / ".env.example").read_text().splitlines()
        for name in ("POSTGRES_PASSWORD", "DUETVAULT_APP_PASSWORD"):
            self.assertIn(f"{name}=", lines,
                          f"{name} phải có và để trống để Compose báo lỗi")


class HealthcheckScriptTest(unittest.TestCase):
    def test_fake_psql_receives_password_in_environment_only(self):
        script = REPO / "infra/compose/postgres/db-healthcheck.sh"
        with tempfile.TemporaryDirectory() as directory:
            psql = Path(directory) / "psql"
            psql.write_text("#!" + shutil.which("python3") + "\n" + 'import os, sys\nexpected = os.environ["EXPECTED_TEST_PASSWORD"]\nassert os.environ["PGPASSWORD"] == expected\nassert os.environ["PGCONNECT_TIMEOUT"] == "2"\nassert os.environ["PGSSLMODE"] == "disable"\nassert sys.argv[1:] == ["-XqAtw", "-h", "postgres", "-U", "duetvault_app", "-d", "duovault", "-c", "SELECT 1"]\nassert all(expected not in arg for arg in sys.argv)\nprint("1")\n', encoding="utf-8")
            psql.chmod(0o755)
            env = {"PATH": directory + os.pathsep + os.environ["PATH"],
                   "DUETVAULT_APP_PASSWORD": APP_PASSWORD,
                   "EXPECTED_TEST_PASSWORD": APP_PASSWORD}
            result = subprocess.run([str(script)], env=env, text=True, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, "1\n")
            self.assertNotIn(APP_PASSWORD, result.stdout + result.stderr)
            env.pop("DUETVAULT_APP_PASSWORD")
            missing = subprocess.run([str(script)], env=env, text=True, capture_output=True)
            self.assertNotEqual(missing.returncode, 0)
            self.assertNotIn(APP_PASSWORD, missing.stdout + missing.stderr)

    def test_g0_paths_follow_workspace_build_inputs_on_pr_and_push(self):
        workflow = (REPO / ".github/workflows/g0-stack.yml").read_text()
        on = workflow.split("workflow_dispatch:", 1)[0]
        for path in ("Cargo.toml", "Cargo.lock", "core/**", "spikes/**", ".cargo/**", "rust-toolchain.toml", "backend/**", "infra/**", "tools/db/**"):
            self.assertEqual(on.count(f"- '{path}'"), 2, path)


class RoleScriptTest(unittest.TestCase):
    """db-roles.sh với psql giả ghi argv/stdin; không có PostgreSQL thật."""

    ADMIN = "a" * 40
    APP = "b" * 40

    def run_script(self, roles="0", app=APP):
        root = Path(tempfile.mkdtemp(prefix="duetvault-role-guard-"))
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        psql = root / "psql"
        psql.write_text(
            '#!/bin/sh\necho "$@" >>"$FAKE_LOG"\n'
            'case "$*" in *count*) echo "$FAKE_ROLES";; *-f*) ;;'
            ' *) cat >>"$FAKE_LOG";; esac\n')
        psql.chmod(0o755)
        log = root / "log"
        result = subprocess.run(
            [BASH, str(COMPOSE_DIR / "postgres" / "db-roles.sh")],
            env={"PATH": f"{root}:/usr/bin:/bin", "FAKE_LOG": str(log),
                 "FAKE_ROLES": roles, "POSTGRES_USER": "admin",
                 "POSTGRES_DB": "db", "POSTGRES_PASSWORD": self.ADMIN,
                 "DUETVAULT_APP_PASSWORD": app},
            capture_output=True, text=True, timeout=60)
        seen = log.read_text() if log.exists() else ""
        for secret in (self.ADMIN, self.APP):
            self.assertNotIn(secret, seen + result.stdout + result.stderr)
        return result.returncode, seen

    def test_bootstrap_only_when_no_role_exists(self):
        for roles, bootstrapped in (("0", True), ("4", False)):
            with self.subTest(roles=roles):
                code, seen = self.run_script(roles)
                self.assertEqual(code, 0)
                self.assertEqual("0000_roles.sql" in seen, bootstrapped)
                self.assertIn("ALTER ROLE duetvault_app PASSWORD", seen)

    def test_existing_roles_read_only_catalog_checks_before_password(self):
        code, seen = self.run_script("4")
        self.assertEqual(code, 0)
        alter = seen.index("ALTER ROLE duetvault_app PASSWORD")
        for marker in ("pg_catalog.pg_database", "pg_catalog.pg_namespace",
                       "pg_catalog.pg_db_role_setting", "pg_catalog.pg_auth_members",
                       "duetvault bootstrap role/settings mismatch",
                       "duetvault bootstrap database ACL mismatch",
                       "duetvault bootstrap schema ACL mismatch"):
            self.assertIn(marker, seen)
            self.assertLess(seen.index(marker), alter)
        self.assertNotIn("0000_roles.sql", seen)

    def test_partial_roles_refused(self):
        code, seen = self.run_script("3")
        self.assertNotEqual(code, 0)
        self.assertNotIn("ALTER ROLE", seen)
        self.assertNotIn("0000_roles.sql", seen)

    def test_bad_app_password_refused_before_psql(self):
        for app in ("", "change-me", self.ADMIN, "x" * 40 + "@host"):
            with self.subTest(app=app):
                code, seen = self.run_script(app=app)
                self.assertNotEqual(code, 0)
                self.assertEqual(seen, "")


class LogInjectionTest(unittest.TestCase):
    """Giá trị từ daemon/compose in ra log phải qua sanitize_for_log."""

    EVIL = "\x1b[31mEVIL\nFAKE-LOG-LINE"

    def assert_sanitized(self, result):
        self.assertNotEqual(result.returncode, 0,
                            result.stdout + result.stderr)
        self.assertNotIn("\x1b", result.stderr)
        self.assertNotIn("EVIL", result.stderr)
        self.assertNotIn("FAKE-LOG-LINE", result.stderr)
        self.assertIn("(không rõ)", result.stderr)

    def test_context_name_sanitized(self):
        tree = Tree(self)
        result = tree.run(["up"], endpoint="ssh://user@remote.invalid",
                          FAKE_CONTEXT=self.EVIL)
        self.assert_sanitized(result)

    def test_rendered_project_name_sanitized_and_clean_refused(self):
        tree = Tree(self)
        result = tree.run(["clean", "--yes"], FAKE_CONFIG_NAME=self.EVIL)
        self.assert_sanitized(result)
        verbs = [e["args"] for e in compose_entries(tree.entries())]
        self.assertFalse(any(a[-2:] == ["down", "-v"] for a in verbs),
                         f"không được down -v khi tên project lạ: {verbs}")

    def test_smoke_select_one_sanitized(self):
        # Smoke fake tới được bước psql: curl giả trả health OK, ps giả
        # trả đủ service running/healthy, exec giả trả giá trị độc.
        tree = Tree(self)
        result = tree.run(["smoke"], FAKE_SELECT_ONE=self.EVIL)
        self.assert_sanitized(result)
        assert_env_neutralized(self, tree.entries())

    def assert_no_evil_leak(self, result):
        combined = result.stdout + result.stderr
        self.assertNotIn("\x1b", combined)
        self.assertNotIn("EVIL", combined)
        self.assertNotIn("FAKE-LOG-LINE", combined)

    def test_smoke_health_evil_body_failing_validation_not_echoed(self):
        # Body độc không qua validate: dev.sh phải FAIL mà không in raw
        # body (trước đây echo body trước grep nên ESC/newline lọt log).
        tree = Tree(self)
        result = tree.run(["smoke"], FAKE_CURL_MODE="evil-fail")
        self.assertNotEqual(result.returncode, 0,
                            result.stdout + result.stderr)
        self.assert_no_evil_leak(result)
        self.assertIn("smoke: FAIL GET http://127.0.0.1:18080/v1/health",
                      result.stderr)
        assert_env_neutralized(self, tree.entries())

    def test_smoke_health_evil_body_passing_validation_not_echoed(self):
        # Body qua validate status/service nhưng kèm payload độc ở đuôi:
        # chỉ dạng canonical tự dựng được in. FAKE_SELECT_ONE độc dừng
        # smoke ở bước psql (trước Mailpit) và cũng phải bị sanitize.
        tree = Tree(self)
        result = tree.run(["smoke"], FAKE_CURL_MODE="evil-pass",
                          FAKE_SELECT_ONE=self.EVIL)
        self.assertNotEqual(result.returncode, 0,
                            result.stdout + result.stderr)
        self.assert_no_evil_leak(result)
        for service in ("app", "proxy", "relay"):
            self.assertIn(
                f'-> {{"status":"ok","service":"{service}"}}',
                result.stdout)
        assert_env_neutralized(self, tree.entries())


class DockerignoreGuardTest(unittest.TestCase):
    """Mô phỏng subset pattern .dockerignore theo ngữ nghĩa Docker.

    Hỗ trợ: * (không vượt /), ? (một ký tự khác /), ** (vượt /, khớp 0+
    thành phần), character class [...] kiểu Go filepath.Match (kể cả
    khoảng a-z và phủ định [^...]; dùng cho biến thể hoa/thường như
    [Ee][Nn][Vv]), !negation, dir/ và pattern khớp thư mục cha thì loại
    cả cây con; pattern sau thắng pattern trước. Pattern ngoài subset
    (kể cả character class hỏng) làm test fail để buộc cập nhật mô
    phỏng thay vì lặng lẽ hiểu sai ngữ nghĩa Docker.
    """

    SUBSET = re.compile(
        r"^(!)?([A-Za-z0-9._*?\[\]\^-]+(?:/[A-Za-z0-9._*?\[\]\^-]+)*/?)$")

    def load_rules(self):
        rules = []
        for raw in (REPO / ".dockerignore").read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            match = self.SUBSET.match(line)
            self.assertIsNotNone(
                match, f"pattern ngoài subset mô phỏng được: {line!r}")
            negated = bool(match.group(1))
            pattern = match.group(2)
            try:
                compiled = self._compile(pattern)
            except ValueError as exc:
                self.fail(f"pattern hỏng, mô phỏng từ chối: {line!r}: {exc}")
            rules.append((negated, compiled))
        return rules

    @staticmethod
    def _compile_class(part, start):
        """Dịch character class [...] tại part[start] sang regex.

        Trả (regex, chỉ số ngay sau ']'). Ngữ nghĩa Go filepath.Match:
        [abc], [a-z], [^abc]; ']' ngay sau '[' hoặc '[^' là ký tự
        thường, '-' ở đầu/cuối là ký tự thường. Class rỗng, thiếu ']'
        hoặc khoảng đảo ngược (z-a) là pattern hỏng.
        """
        i = start + 1
        negated = i < len(part) and part[i] == "^"
        if negated:
            i += 1
        body_start = i
        if i < len(part) and part[i] == "]":
            i += 1
        while i < len(part) and part[i] != "]":
            i += 1
        if i >= len(part):
            raise ValueError("character class thiếu ']'")
        body = part[body_start:i]
        if not body:
            raise ValueError("character class rỗng")
        # Dịch từng ký tự/khoảng, escape ký tự đặc biệt của regex;
        # '-' chỉ giữ nguyên khi nằm giữa hai ký tự (khoảng).
        translated = ""
        j = 0
        while j < len(body):
            if j + 2 < len(body) and body[j + 1] == "-":
                lo, hi = body[j], body[j + 2]
                if ord(lo) > ord(hi):
                    raise ValueError(f"khoảng đảo ngược {lo}-{hi}")
                translated += f"{re.escape(lo)}-{re.escape(hi)}"
                j += 3
            else:
                translated += re.escape(body[j])
                j += 1
        # Class phủ định vẫn không được khớp '/' (không vượt thành phần).
        if negated:
            return f"[^{translated}/]", i + 1
        return f"[{translated}]", i + 1

    @classmethod
    def _compile_part(cls, part):
        regex = ""
        i = 0
        while i < len(part):
            char = part[i]
            if char == "*":
                regex += r"[^/]*"
                i += 1
            elif char == "?":
                regex += r"[^/]"
                i += 1
            elif char == "[":
                class_regex, i = cls._compile_class(part, i)
                regex += class_regex
            elif char in "]^":
                raise ValueError(f"ký tự {char!r} ngoài character class")
            else:
                regex += re.escape(char)
                i += 1
        return regex

    @classmethod
    def _compile(cls, pattern):
        pattern = pattern.rstrip("/")
        parts = pattern.split("/")
        regex = ""
        for i, part in enumerate(parts):
            last = i == len(parts) - 1
            if part == "**":
                # ** khớp 0+ thành phần; "**/x" khớp cả "x" ở gốc.
                regex += r"(?:[^/]+/)*" if not last else r".*"
            else:
                regex += cls._compile_part(part)
                if not last:
                    regex += "/"
        return re.compile(f"^{regex}$")

    def included(self, rules, path):
        state = True
        # Pattern khớp path hoặc bất kỳ thư mục cha nào của path đều áp
        # dụng (loại thư mục là loại cả cây con; * khớp thành phần gốc).
        prefixes = ["/".join(path.split("/")[:i + 1])
                    for i in range(len(path.split("/")))]
        for negated, regex in rules:
            if any(regex.match(prefix) for prefix in prefixes):
                state = negated
        return state

    def test_every_workspace_member_in_context(self):
        rules = self.load_rules()
        with open(REPO / "Cargo.toml", "rb") as fh:
            members = tomllib.load(fh)["workspace"]["members"]
        self.assertTrue(members)
        self.assertTrue(self.included(rules, "Cargo.toml"))
        for member in members:
            with self.subTest(member=member):
                self.assertTrue(
                    self.included(rules, f"{member}/Cargo.toml"),
                    f"{member}/Cargo.toml phải vào build context")
                sources = [name for name in ("lib.rs", "main.rs")
                           if (REPO / member / "src" / name).exists()]
                self.assertTrue(sources, f"{member} thiếu src/lib.rs|main.rs")
                for name in sources:
                    self.assertTrue(
                        self.included(rules, f"{member}/src/{name}"),
                        f"{member}/src/{name} phải vào build context")

    def test_unrelated_and_test_vectors_excluded(self):
        rules = self.load_rules()
        for path in ("core/test-vectors/README.md", ".env", "README.md"):
            with self.subTest(path=path):
                self.assertFalse(self.included(rules, path),
                                 f"{path} phải bị loại khỏi build context")

    def test_secrets_and_artifacts_in_reincluded_trees_excluded(self):
        rules = self.load_rules()
        excluded = [
            "backend/.env",
            "backend/app/.env.local",
            "spikes/s11/.env",
            "spikes/s11/.env.example",
            # Denylist canonical bổ sung (Security recheck BLOCK 2).
            "backend/.envrc",
            "backend/prod.env",
            "core/.env-backup",
            "backend/credentials",
            "backend/aws_credentials",
            "backend/credentials.json",
            "backend/.npmrc",
            "core/.netrc",
            "spikes/s11/.pypirc",
            "backend/cert.p12",
            "backend/cert.pfx",
            "backend/keystore.jks",
            "backend/release.keystore",
            "backend/key.ppk",
            "core/vault.kdbx",
            "core/id_rsa",
            "core/id_rsa.pub",
            "backend/app/id_ed25519",
            "core/id_ecdsa",
            "core/id_ecdsa.pub",
            "backend/id_dsa",
            "backend/app/tls/server.key",
            "core/certs/ca.pem",
            "backend/db/dump.sql",
            "backend/app/target/release/duovault-app",
            "core/target/debug/libduovault_core.rlib",
            "spikes/s10/target",
            # Biến thể hoa/thường (character class, khớp Docker phân
            # biệt hoa/thường nên pattern thường không chặn được).
            "backend/.ENV",
            "backend/.Env.Local",
            "backend/PROD.ENV",
            "backend/SERVER.KEY",
            "core/CA.PEM",
            "backend/ID_RSA",
            "backend/Dump.sql",
            "backend/db/DUMP.SQL",
            "backend/TARGET/x",
            "core/Target/debug/libduovault_core.rlib",
        ]
        for path in excluded:
            with self.subTest(path=path):
                self.assertFalse(
                    self.included(rules, path),
                    f"{path} phải bị loại khỏi build context")

    def test_source_lookalikes_not_excluded(self):
        # Pattern secret hẹp có chủ đích: file nguồn/migration tên gần
        # giống secret vẫn phải vào build context.
        rules = self.load_rules()
        included = [
            "backend/db/migrations/0001_foundation.sql",
            "backend/db/migrations/0021_account_recovery_key_attempts.sql",
            "backend/app/src/target.rs",
            "backend/app/src/key.rs",
            "backend/app/src/env.rs",
            "backend/app/src/credentials.rs",
            "spikes/s11/src/passkey.rs",
        ]
        for path in included:
            with self.subTest(path=path):
                self.assertTrue(
                    self.included(rules, path),
                    f"{path} không được bị loại nhầm khỏi build context")

    def test_no_tracked_source_in_reincluded_trees_excluded(self):
        # Pattern secret không được loại nhầm file nguồn tracked cần cho
        # build (trừ core/test-vectors/ loại có chủ đích).
        git = shutil.which("git")
        if not git:
            self.skipTest("không có git để liệt kê file tracked")
        proc = subprocess.run(
            [git, "-C", str(REPO), "ls-files", "core", "backend", "spikes"],
            capture_output=True, text=True, timeout=60)
        if proc.returncode != 0:
            self.skipTest("git ls-files lỗi (không phải checkout git?)")
        rules = self.load_rules()
        tracked = [line for line in proc.stdout.splitlines() if line]
        self.assertTrue(tracked)
        wrongly = [path for path in tracked
                   if not path.startswith("core/test-vectors/")
                   and not self.included(rules, path)]
        self.assertEqual(wrongly, [],
                         "file tracked bị loại nhầm khỏi build context")


if __name__ == "__main__":
    unittest.main()
