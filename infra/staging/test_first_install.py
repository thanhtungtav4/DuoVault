"""Offline synthetic Work13 fixtures; no real Docker/HTTP/uninstall."""
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, MagicMock
import urllib.error

import artifact_delivery
import first_install as install
import staging

SOURCE = "a" * 40


def record():
    return {"source_commit": SOURCE, "architecture": "amd64", "artifacts": {
        pkg: {"archive_sha256": str(i) * 64, "manifest_digest": "sha256:" + str(i + 4) * 64,
              "config_digest": "sha256:" + chr(97 + i) * 64}
        for i, pkg in enumerate(artifact_delivery.PACKAGES, 1)}}


class ConfigGenerationTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name); self.root.chmod(0o700)
        self.path = self.root / "config.env"
        self.args = (record(), SOURCE, "postgres@sha256:" + "a" * 64, "caddy@sha256:" + "b" * 64,
                     "staging-api.example.invalid", "staging-app.example.invalid")

    def test_create_private_no_output_and_no_overwrite(self):
        output = io.StringIO()
        with redirect_stdout(output):
            install.generate(self.path, *self.args)
        self.assertEqual(output.getvalue(), "")
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        images = artifact_delivery.validate_record(self.args[0], SOURCE, "amd64")
        values = staging.read_config(self.path, images)
        self.assertEqual(values["STAGING_API_HOST"], self.args[-2])
        self.assertNotEqual(values["POSTGRES_PASSWORD"], values["DUETVAULT_APP_PASSWORD"])
        self.assertGreaterEqual(len(values["POSTGRES_PASSWORD"]), 64)
        before = self.path.read_bytes()
        with self.assertRaises(FileExistsError):
            install.generate(self.path, *self.args)
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(list(self.root.iterdir()), [self.path])

    def test_symlink_invalid_host_and_unsafe_directory_refused(self):
        target = self.root / "existing"; target.write_bytes(b"fixture")
        self.path.symlink_to(target)
        with self.assertRaises(FileExistsError):
            install.generate(self.path, *self.args)
        self.assertEqual(target.read_bytes(), b"fixture")
        self.path.unlink()
        for host in ("https://example.invalid", "staging-api.example.invalid/path", "localhost", "staging-api.example.invalid:443", self.args[-1]):
            with self.subTest(host=host), self.assertRaises(ValueError):
                install.generate(self.path, *self.args[:-2], host, self.args[-1])
            self.assertFalse(self.path.exists())
        self.root.chmod(0o755)
        with self.assertRaises(ValueError):
            install.generate(self.path, *self.args)
        self.root.chmod(0o700)

    def test_atomic_publish_failure_cleans_temp(self):
        with patch.object(install.os, "link", side_effect=OSError("synthetic failure")), self.assertRaises(OSError):
            install.generate(self.path, *self.args)
        self.assertEqual(list(self.root.iterdir()), [])


class SmokeAndMeasureTest(unittest.TestCase):
    env = dict(staging.profile("amd64"), STAGING_API_HOST="staging-api.example.invalid", STAGING_APP_HOST="staging-app.example.invalid")

    def containers(self):
        return {service: {"id": str(i) * 64, "labels": {"com.docker.compose.project": staging.PROJECT,
                        "com.docker.compose.service": service}, "state": {"Running": True, "OOMKilled": False, "Pid": i,
                        "Health": {"Status": "healthy"}}, "ports": {"80/tcp": [{"HostPort": "80"}], "443/tcp": [{"HostPort": "443"}]} if service == "caddy" else {},
                        "restart": 0, "memory_limit": staging.MEMORY_MIB["amd64"][service] * 1024**2}
                for i, service in enumerate(sorted(staging.SERVICES), 1)}

    def test_exact_project_health_and_publications(self):
        containers = self.containers()
        def run(args, *unused, **kwargs):
            if args[:2] == ["docker", "ps"]:
                return "\n".join(item["id"] for item in containers.values())
            return json.dumps(next(item for item in containers.values() if item["id"] == args[-1]))
        with patch.object(staging, "run", side_effect=run):
            self.assertEqual(install.project_containers(self.env), containers)
            containers["app"]["ports"] = {"8080/tcp": [{"HostPort": "8080"}]}
            with self.assertRaises(ValueError):
                install.project_containers(self.env)
            containers["app"]["ports"] = {}
            containers["app"]["state"]["Health"]["Status"] = "unhealthy"
            with self.assertRaises(ValueError):
                install.project_containers(self.env)

    def test_listener_inventory(self):
        # Wildcard bind only expected TCP ports; synthetic loopback is safe.
        install.verify_host_listeners("tcp LISTEN 0 128 *:22 *:*\ntcp LISTEN 0 128 [::]:443 [::]:*\n")
        for line in ("tcp LISTEN 0 128 *:8080 *:*", "udp UNCONN 0 0 *:443 *:*", "unknown"):
            with self.assertRaises(ValueError):
                install.verify_host_listeners(line)

    def test_smoke_config_host_and_denied_synthetic_login(self):
        client = MagicMock()
        seen = []
        def request(req, timeout):
            url = req if isinstance(req, str) else req.full_url
            seen.append((url, None if isinstance(req, str) else req.data))
            if url.endswith(("/v1/health", "/v1/ready")) and "/token-broker/" not in url:
                service = "proxy" if "/proxy/" in url else "relay" if "/relay/" in url else "app"
                res = MagicMock(); res.__enter__.return_value = res; res.status = 200
                res.read.return_value = json.dumps({"service": service}).encode(); return res
            raise urllib.error.HTTPError(url, 404, "denied", None, None)
        client.open.side_effect = request
        with patch.object(install, "project_containers"), patch.object(staging, "run", return_value=""), patch.object(install, "opener", return_value=client), redirect_stdout(io.StringIO()):
            install.smoke(self.env)
        self.assertIn(("https://staging-app.example.invalid/v1/health", None), seen)
        self.assertIn(("https://staging-api.example.invalid/v1/auth/otp/requests", b'{"email":"fixture@example.invalid"}'), seen)
        self.assertIn(("https://staging-api.example.invalid/v1/dev/devices/list", None), seen)
        self.assertTrue(all(url.startswith("https://staging-api.example.invalid/") or url.startswith("https://staging-app.example.invalid/") for url, _ in seen))

    def test_cgroup_and_host_metrics_fake_proc_inventory(self):
        item = self.containers()["app"]
        pid = item["state"]["Pid"]
        suffix = f"/system.slice/docker-{item['id']}.scope"
        root = "/sys/fs/cgroup" + suffix
        files = {f"/proc/{pid}/cgroup": "0::" + suffix + "\n", root + "/memory.events": "oom 0\noom_kill 0\n",
                 root + "/cgroup.procs": "123\n", "/proc/123/cgroup": "0::" + suffix + "\n", "/proc/123/status": "VmRSS: 512 kB\n",
                 root + "/memory.current": "1000\n", root + "/memory.peak": "2000\n", root + "/memory.stat": "anon 800\n",
                 "/proc/meminfo": "MemAvailable: 1500 kB\nSwapTotal: 100 kB\nSwapFree: 80 kB\n"}
        def read(path):
            if str(path) not in files:
                raise FileNotFoundError(str(path))
            return files[str(path)]
        with patch.object(Path, "read_text", read), patch.object(install.shutil, "disk_usage", return_value=type("Usage", (), {"free": 4096})()):
            metric = install.cgroup_sample(item)
            self.assertEqual(metric["sampled_rss_bytes"], 512 * 1024)
            self.assertEqual(metric["cgroup_peak_bytes"], 2000)
            self.assertFalse(metric["rss_partial"])
            self.assertEqual(install.host_sample()["SwapFree_bytes"], 80 * 1024)
            del files["/proc/123/status"]
            self.assertTrue(install.cgroup_sample(item)["rss_partial"])
            files[f"/proc/{pid}/cgroup"] = "0::/different.scope\n"
            with self.assertRaisesRegex(ValueError, "unproven container cgroup"):
                install.cgroup_sample(item)

    def test_measure_bounded_samples_and_oom_refusal(self):
        containers = self.containers()
        output = io.StringIO()
        metric = {"current_bytes": 1, "cgroup_peak_bytes": 2, "anon_bytes": 1, "sampled_rss_bytes": 1, "rss_partial": False, "oom": 0, "oom_kill": 0}
        with patch.object(install, "SAMPLES", 2), patch.object(install, "project_containers", return_value=containers), \
             patch.object(install, "opener"), patch.object(install, "health_probe") as probe, patch.object(install, "cgroup_sample", return_value=metric), \
             patch.object(install, "host_sample", return_value={"MemAvailable_bytes": 1}), patch.object(install.time, "sleep"), redirect_stdout(output):
            install.measure(self.env)
        self.assertEqual(probe.call_count, 2)
        self.assertEqual(len(json.loads(output.getvalue())["samples"]), 2)
        metrics = [metric] * len(containers) + [dict(metric, oom_kill=1)] * len(containers)
        with patch.object(install, "SAMPLES", 1), patch.object(install, "project_containers", return_value=containers), \
             patch.object(install, "opener"), patch.object(install, "health_probe"), patch.object(install, "cgroup_sample", side_effect=metrics), \
             patch.object(install, "host_sample", return_value={}), patch.object(install.time, "sleep"), self.assertRaisesRegex(ValueError, "OOM event"):
            install.measure(self.env)

    def test_remove_operator_scope_no_volumes_or_images(self):
        with patch.object(install, "project_containers") as verify, patch.object(staging, "compose") as compose:
            with self.assertRaises(ValueError):
                install.remove(self.env, "other-project")
            verify.assert_not_called(); compose.assert_not_called()
            install.remove(self.env, staging.PROJECT)
            verify.assert_called_once_with(self.env, running=False)
            compose.assert_called_once_with(self.env, "down")
        with patch.object(install, "project_containers", side_effect=ValueError("foreign")), patch.object(staging, "compose") as compose, self.assertRaises(ValueError):
            install.remove(self.env, staging.PROJECT)
        compose.assert_not_called()
