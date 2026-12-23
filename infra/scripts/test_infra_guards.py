#!/usr/bin/env python3
"""Guard tests cho infra/scripts/dev.sh và .dockerignore (P0/P1).

Hoàn toàn fake: dev.sh được copy vào cây tạm, docker/docker-compose là
script giả ghi log argv và trả endpoint theo biến môi trường, PATH là
symlink farm không chứa docker thật. Không daemon nào bị chạm, không
lệnh dọn thật nào chạy.
"""

import json
import os
import re
import shutil
import subprocess
import tempfile
import tomllib
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
DEV_SH = REPO / "infra" / "scripts" / "dev.sh"
BASH = shutil.which("bash") or "/bin/bash"

UNIX_ENDPOINT = "unix:///tmp/duetvault-fake/docker.sock"
UNIX_SPACE_ENDPOINT = "unix:///tmp/duetvault fake dir/docker.sock"
NPIPE_ENDPOINT = "npipe:////./pipe/dockerDesktopLinuxEngine"

# Biến môi trường "độc" đặt sẵn khi chạy dev.sh: fake ghi lại biến nào còn
# sót trong môi trường của lệnh gọi, test khẳng định tất cả đã bị unset.
POISON_ENV = {
    "DOCKER_HOST": "ssh://poison.invalid",
    "DOCKER_CONTEXT": "poison",
    "BUILDX_BUILDER": "poison",
    "BUILDKIT_HOST": "tcp://poison.invalid:1234",
    "COMPOSE_BAKE": "true",
    "CONTAINER_HOST": "ssh://poison.invalid",
    "CONTAINER_CONNECTION": "poison",
    "PODMAN_COMPOSE_PROVIDER": "poison",
}

FAKE_SOURCE = '''#!/usr/bin/env python3
import json
import os
import sys

prog = sys.argv[0]
args = sys.argv[1:]
poison = [k for k in %r if k in os.environ]
with open(os.environ["FAKE_LOG"], "a", encoding="utf-8") as fh:
    fh.write(json.dumps({"prog": prog, "args": args, "poison": poison}) + "\\n")

base = os.path.basename(prog)
if base.startswith("docker-compose"):
    if "config" in args:
        print(json.dumps({"name": "duetvault-dev"}))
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
    print(json.dumps({"name": "duetvault-dev"}))
sys.exit(0)
''' % (sorted(POISON_ENV),)

# Công cụ hệ thống dev.sh cần trên PATH (farm symlink, loại docker thật).
FARM_TOOLS = [
    "env", "dirname", "tr", "cmp", "sed", "head", "tail", "chmod",
    "openssl", "od", "grep", "python3", "basename", "cat",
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
        (compose_dir / "docker-compose.yml").write_text("services: {}\n")
        (compose_dir / "docker-compose.dev.yml").write_text("services: {}\n")
        self.env_file = compose_dir / ".env.dev"

        self.fakebin = self.root / "fakebin"
        self.fakebin.mkdir()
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

    def run(self, args, endpoint=UNIX_ENDPOINT, path_dirs=None, **env_extra):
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
        return subprocess.run(
            [BASH, str(self.script), *args],
            env=env, capture_output=True, text=True, timeout=60,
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


class EndpointGuardTest(unittest.TestCase):
    def assert_rejected_before_compose(self, tree, result, endpoint):
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        entries = tree.entries()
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
        pinned = compose_entries(entries)
        self.assertTrue(pinned, "phải có lệnh compose")
        for entry in pinned:
            self.assertEqual(entry["args"][:2], ["-H", endpoint],
                             f"-H phải ghim đúng endpoint ở đầu argv: {entry}")
            if kind == "plugin":
                self.assertEqual(entry["args"][2], "compose", entry)
            self.assertEqual(entry["poison"], [],
                             f"biến độc phải bị unset: {entry}")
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


class ProviderClassificationTest(unittest.TestCase):
    def test_override_plugin_path_accepted_and_pinned(self):
        tree = Tree(self)
        docker = tree.extra_fake("docker")
        result = tree.run(["clean", "--yes"],
                          DUETVAULT_COMPOSE=f"{docker} compose")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        entries = tree.entries()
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


class DockerignoreGuardTest(unittest.TestCase):
    """Mô phỏng subset pattern .dockerignore: *, !path, !dir/, dir/.

    Pattern ngoài subset làm test fail để buộc cập nhật mô phỏng thay vì
    lặng lẽ hiểu sai ngữ nghĩa Docker.
    """

    SUBSET = re.compile(
        r"^(!)?(\*|[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*/?)$")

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
            rules.append((negated, pattern))
        return rules

    @staticmethod
    def matches(pattern, path):
        if pattern == "*":
            return True  # * không vượt /: khớp thành phần cấp gốc của path
        if pattern.endswith("/"):
            directory = pattern[:-1]
            return path == directory or path.startswith(directory + "/")
        return path == pattern

    def included(self, rules, path):
        state = True
        for negated, pattern in rules:
            if self.matches(pattern, path):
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


if __name__ == "__main__":
    unittest.main()
