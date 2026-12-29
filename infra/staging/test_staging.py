"""Local guard tests: no Docker lifecycle, DNS, registry or real credentials."""
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import backup
import physical_backup
import staging
import verify_oci


def values():
    result = {key: ("postgres" if key == "PG_IMAGE" else "caddy" if key == "CADDY_IMAGE" else "local/" + key.lower())
              + "@sha256:" + str(i + 1) * 64 for i, key in enumerate(sorted(staging.IMAGES))}
    result.update(POSTGRES_PASSWORD="x" * 32, DUETVAULT_APP_PASSWORD="y" * 32)
    return result


class ConfigTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "fixture.env"

    def write(self, data=None, extra="", mode=0o600):
        self.path.write_text("\n".join(f"{k}={v}" for k, v in (data or values()).items()) + "\n" + extra)
        self.path.chmod(mode)

    def test_exact_config(self):
        self.write(); self.assertEqual(staging.read_config(self.path), values())

    def test_wrong_mode(self):
        self.write(mode=0o644)
        with self.assertRaises(ValueError):
            staging.read_config(self.path)

    def test_symlink(self):
        self.write()
        link = self.path.with_name("link")
        link.symlink_to(self.path)
        with self.assertRaises(OSError):
            staging.read_config(link)

    def test_duplicate_or_unknown(self):
        for extra in ("PG_IMAGE=postgres:latest\n", "COMPOSE_FILE=/tmp/other\n", "bad\n"):
            with self.subTest(extra=extra):
                self.write(extra=extra)
                with self.assertRaises(ValueError):
                    staging.read_config(self.path)

    def test_wrong_digest_and_password(self):
        for key, value in (("APP_IMAGE", "local/app:latest"), ("PG_IMAGE", "untrusted/pg@sha256:" + "a"*64),
                           ("DUETVAULT_APP_PASSWORD", "x"*32), ("POSTGRES_PASSWORD", "short"), ("POSTGRES_PASSWORD", "a:"*20)):
            with self.subTest(key=key):
                self.write(dict(values(), **{key: value}))
                with self.assertRaises(ValueError):
                    staging.read_config(self.path)

    @patch.object(staging, "run", return_value="ssh://elsewhere")
    def test_remote_context_refused(self, _):
        with self.assertRaises(ValueError):
            staging.pinned_environment(values())

    @patch.object(staging, "run", return_value="unix:///tmp/socket")
    def test_ambient_compose_and_docker_overrides_scrubbed(self, mock):
        with patch.dict(os.environ, {"DOCKER_HOST": "tcp://unexpected", "COMPOSE_FILE": "inject", "APP_ENV": "production"}):
            env = staging.pinned_environment(values())
        for key in ("COMPOSE_FILE", "APP_ENV"):
            self.assertNotIn(key, env)
        self.assertEqual(env["DOCKER_HOST"], "unix:///tmp/socket")


class ArchitectureTest(unittest.TestCase):
    def config(self, arch):
        env = dict(values(), **staging.profile(arch))
        networks = {"postgres": ["db"], "app": ["edge", "broker", "db"], "token-broker": ["broker"],
                    "proxy": ["edge", "broker"], "relay": ["edge"], "caddy": ["edge", "wan"]}
        services = {name: {"image": env[staging.IMAGE_KEYS[name]], "platform": "linux/" + arch,
                           "mem_limit": mib * 1024**2, "cpus": 0.1, "networks": networks[name],
                           "logging": {"options": {"max-size": "10m", "max-file": "3"}}}
                    for name, mib in staging.MEMORY_MIB[arch].items()}
        services["app"]["environment"] = {"LOGIN_ENABLED": "false", "RELAY_ENABLED": "false", "APP_ENV": "staging"}
        services["caddy"]["ports"] = [{"published": str(p), "target": p, "protocol": "tcp"} for p in (80, 443)]
        return env, {"services": services, "volumes": {}, "networks": {k: {"internal": k != "wan"} for k in ("db", "edge", "broker", "wan")}}

    def test_profile_bounds_and_reciprocal_platform_refusal(self):
        self.assertEqual(staging.architecture({}), "arm64")
        self.assertEqual(sum(staging.MEMORY_MIB["arm64"].values()), 2752)
        self.assertLessEqual(sum(staging.MEMORY_MIB["amd64"].values()), 1400)
        for arch, other in (("arm64", "amd64"), ("amd64", "arm64")):
            env, config = self.config(arch)
            with patch.object(staging, "compose", side_effect=lambda *a, **k: json.dumps(config)):
                staging.verify_config(env)
                config["services"]["app"]["platform"] = "linux/" + other
                with self.assertRaisesRegex(ValueError, "platform mismatch"):
                    staging.verify_config(env)
                config["services"]["app"]["platform"] = "linux/" + arch
                config["services"]["app"]["mem_limit"] = 4096 * 1024**2
                with self.assertRaisesRegex(ValueError, "RAM budget"):
                    staging.verify_config(env)
        with self.assertRaises(ValueError):
            staging.profile("unknown")

    def test_daemon_and_image_architecture(self):
        for arch, uname, other in (("arm64", "aarch64", "amd64"), ("amd64", "x86_64", "arm64")):
            env = staging.profile(arch)
            with patch.object(staging, "run", return_value="linux|" + uname):
                staging.verify_daemon(env)
            with patch.object(staging, "run", return_value="linux|" + arch):
                staging.verify_image(env, "fixture")
            with patch.object(staging, "run", return_value="linux|" + other):
                with self.assertRaises(ValueError):
                    staging.verify_daemon(env)
                with self.assertRaises(ValueError):
                    staging.verify_image(env, "fixture")
            with patch.object(staging, "run", return_value="windows|" + arch), self.assertRaises(ValueError):
                staging.verify_daemon(env)

    def test_restore_refuses_wrong_backup_arch_before_docker(self):
        for arch, other in (("arm64", "amd64"), ("amd64", "arm64")):
            with patch.object(staging, "run") as docker, self.assertRaisesRegex(ValueError, "backup architecture mismatch"):
                physical_backup.restore_new(staging.profile(arch), "unused", "unused", "unused", "0" * 64, other)
            docker.assert_not_called()

    def test_restore_refuses_wrong_image_before_run_or_volume(self):
        for arch, other, machine in (("arm64", "amd64", "aarch64"), ("amd64", "arm64", "x86_64")):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp); root.chmod(0o700)
                archive = root / "fixture.pgbase.tar.gpg"
                data = b"synthetic ciphertext"; archive.write_bytes(data); archive.chmod(0o600)
                reader = unittest.mock.MagicMock()
                reader.__enter__.return_value = reader
                reader.wait.return_value = 0
                with patch.object(physical_backup.subprocess, "Popen", return_value=reader), \
                     patch.object(physical_backup, "validate_tar"), \
                     patch.object(staging, "run", side_effect=["linux|" + machine, "linux|" + other]) as run:
                    with self.assertRaisesRegex(ValueError, "image architecture or identity mismatch"):
                        physical_backup.restore_new(staging.profile(arch), archive, root, "fixture", hashlib.sha256(data).hexdigest(), arch)
                    self.assertEqual([call.args[0][:3] for call in run.call_args_list],
                                     [["docker", "info", "--format"], ["docker", "image", "inspect"]])

    def test_amd64_workflow_is_manual_native_archive_only(self):
        workflow = (staging.ROOT / ".github/workflows/staging-amd64-artifacts.yml").read_text()
        for required in ("workflow_dispatch:", "runs-on: ubuntu-24.04\n", 'test "$(uname -m)" = x86_64',
                         "--platform linux/amd64", "type=oci,name=duetvault.invalid/$PACKAGE:$GITHUB_SHA,dest=", "verify_oci.py --architecture amd64", "actions/upload-artifact@"):
            self.assertIn(required, workflow)
        for forbidden in ("packages: write", "--push", "docker login", "push:", "pull_request:", "workflow_run:"):
            self.assertNotIn(forbidden, workflow)

    def test_version_ubuntu_suffix_and_malformed(self):
        self.assertEqual(staging.version_tuple("2.40.3+ds1-0ubuntu1~24.04.1"), (2, 40, 3))
        self.assertEqual(staging.version_tuple("29.1.3+ds1-0ubuntu1~24.04.1"), (29, 1, 3))
        for invalid in ("", "2.40", "2.40.3+", "2.40.3+ds1~~24", "2.40.3;echo", "2.40.3 garbage"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                staging.version_tuple(invalid)

    def test_update_ports_exact_caddy_and_proxy_ownership(self):
        env = staging.profile("amd64")
        cid = "a" * 12
        container = {"Config": {"Labels": {"com.docker.compose.project": staging.PROJECT, "com.docker.compose.service": "caddy"}},
                     "State": {"Running": True}, "NetworkSettings": {"Ports": {"80/tcp": [{"HostPort": "80"}], "443/tcp": [{"HostPort": "443"}]},
                     "Networks": {"edge": {"IPAddress": "fixture-ip"}}}}
        def run(cmd, *args):
            if cmd[:2] == ["docker", "ps"]:
                return cid
            if cmd == ["docker", "inspect", cid]:
                return json.dumps([container])
            self.fail("unexpected read-only command")
        line = 'LISTEN 0 4096 fixture:80 fixture:* users:(("docker-proxy",pid=7,fd=4))'
        argv = b"/usr/bin/docker-proxy\0-proto\0tcp\0-host-port\080\0-container-port\080\0-container-ip\0fixture-ip\0"
        with patch.object(staging, "run", side_effect=run), patch.object(Path, "read_bytes", return_value=argv):
            staging.verify_update_ports(env, "")  # Docker NAT without listening proxy
            staging.verify_update_ports(env, line)
            with self.assertRaisesRegex(ValueError, "foreign"):
                staging.verify_update_ports(env, line.replace("docker-proxy", "foreign"))
            container["Config"]["Labels"]["com.docker.compose.project"] = "foreign"
            with self.assertRaisesRegex(ValueError, "not running staging Caddy"):
                staging.verify_update_ports(env, "")

    def test_read_only_preflight_and_negative_controls(self):
        good_ufw = "\n".join(("Status: active", "Logging: on (low)", "Default: deny (incoming), allow (outgoing), deny (routed)",
                              "New profiles: skip", "", "To Action From", "-- ------ ----",
                              "22/tcp ALLOW IN Anywhere", "80/tcp ALLOW IN Anywhere", "443/tcp ALLOW IN Anywhere",
                              "22/tcp (v6) ALLOW IN Anywhere (v6)", "80/tcp (v6) ALLOW IN Anywhere (v6)", "443/tcp (v6) ALLOW IN Anywhere (v6)"))
        responses = {("uname", "-m"): "x86_64", ("docker", "info", "--format", "{{.OSType}}|{{.Architecture}}"): "linux|x86_64",
                     ("docker", "version", "--format", "{{.Server.Version}}"): "29.1.3", ("docker", "compose", "version", "--short"): "2.40.3+ds1-0ubuntu1~24.04.1",
                     ("ufw", "status"): good_ufw, ("ufw", "status", "verbose"): good_ufw,
                     ("sshd", "-T"): "passwordauthentication no\nkbdinteractiveauthentication no\npermitrootlogin prohibit-password",
                     ("ss", "-H", "-ltn", "( sport = :80 or sport = :443 )"): ""}
        files = {"/etc/os-release": 'ID=ubuntu\nVERSION_ID="24.04"\n', "/proc/meminfo": "MemTotal: 2014208 kB\nMemAvailable: 1650000 kB\n"}
        env = staging.profile("amd64")
        with patch.object(staging, "run", side_effect=lambda cmd, *a, **k: responses[tuple(cmd)]), \
             patch.object(Path, "read_text", lambda self: files[str(self)]), \
             patch.object(staging.shutil, "disk_usage", return_value=type("Usage", (), {"free": 35 * 1024**3})()):
            staging.preflight(env)
            for command, invalid in ((('uname', '-m'), 'aarch64'), (('ufw', 'status', 'verbose'), 'Status: inactive'),
                                     (('sshd', '-T'), 'passwordauthentication yes'),
                                     (('docker', 'info', '--format', '{{.OSType}}|{{.Architecture}}'), 'linux|arm64'),
                                     (('docker', 'compose', 'version', '--short'), '1.29.2'),
                                     (('ss', '-H', '-ltn', '( sport = :80 or sport = :443 )'), 'listener')):
                valid = responses[command]
                responses[command] = invalid
                with self.subTest(command=command), self.assertRaises(ValueError):
                    staging.preflight(env)
                responses[command] = valid
            for bad in (good_ufw.replace("deny (incoming)", "allow (incoming)"),
                        good_ufw.replace("443/tcp (v6) ALLOW IN Anywhere (v6)", ""),
                        good_ufw + "\n8080/tcp ALLOW IN Anywhere",
                        good_ufw + "\n8080/tcp (v6) ALLOW IN Anywhere (v6)",
                        good_ufw + "\nAnywhere ALLOW IN Anywhere",
                        good_ufw + "\n22:443/tcp ALLOW IN Anywhere",
                        good_ufw + "\n443/udp ALLOW IN Anywhere",
                        good_ufw + "\nOpenSSH ALLOW IN Anywhere",
                        good_ufw.replace("22/tcp ALLOW IN Anywhere", "22 ALLOW IN Anywhere"),
                        good_ufw.replace("22/tcp (v6) ALLOW IN Anywhere (v6)", "22/tcp (v6) ALLOW IN Anywhere"),
                        good_ufw + "\n22/tcp ALLOW IN Anywhere",
                        good_ufw + "\nunknown rule"):
                responses[("ufw", "status")] = responses[("ufw", "status", "verbose")] = bad
                with self.subTest(ufw=bad.splitlines()[-1]), self.assertRaises(ValueError):
                    staging.preflight(env)
            responses[("ufw", "status")] = responses[("ufw", "status", "verbose")] = good_ufw
            files["/proc/meminfo"] = "MemTotal: 2014208 kB\nMemAvailable: 800000 kB\n"
            with self.assertRaisesRegex(ValueError, "memory"):
                staging.preflight(env)
            responses[("ss", "-H", "-ltnp", "( sport = :80 or sport = :443 )")] = "synthetic owned listener"
            with patch.object(staging, "verify_update_ports") as owner_check:
                staging.preflight(env, update=True)
                owner_check.assert_called_once_with(env, "synthetic owned listener")
            with self.assertRaisesRegex(ValueError, "memory"):
                staging.preflight(env)  # cold post-stop recheck remains necessary


class ArchiveTest(unittest.TestCase):
    def create(self, path, architecture="arm64", corrupt=False, manifest_arch=None):
        blobs = {}
        def store(data, kind):
            digest = hashlib.sha256(data).hexdigest()
            blobs["blobs/sha256/" + digest] = data
            return {"mediaType": kind, "size": len(data), "digest": "sha256:" + digest}
        cfg = store(json.dumps({"architecture": architecture, "os": "linux"}).encode(), "application/vnd.oci.image.config.v1+json")
        layer = store(b"fixture bytes", "application/vnd.oci.image.layer.v1.tar")
        manifest = store(json.dumps({"schemaVersion": 2, "config": cfg, "layers": [layer]}).encode(), "application/vnd.oci.image.manifest.v1+json")
        if corrupt:
            blobs["blobs/sha256/" + layer["digest"][7:]] = b"fixture byteX"
        if manifest_arch is not None:
            manifest["platform"] = {"architecture": manifest_arch, "os": "linux"}
        blobs["index.json"] = json.dumps({"schemaVersion": 2, "manifests": [manifest]}).encode()
        with tarfile.open(path, "w") as archive:
            for name, data in blobs.items():
                item = tarfile.TarInfo(name); item.size = len(data)
                archive.addfile(item, io.BytesIO(data))
        return manifest["digest"]

    def test_verified_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "x.tar"
            expected = self.create(p)
            self.assertEqual(expected, verify_oci.verify(p))

    def test_cli_rejects_buildx_metadata_digest_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "fixture.tar"
            expected = self.create(archive)
            meta = Path(tmp) / "meta.json"
            for digest, code in ((expected, 0), ("sha256:" + "0" * 64, 1)):
                meta.write_text(json.dumps({"containerimage.digest": digest}))
                result = subprocess.run([sys.executable, str(staging.HERE / "verify_oci.py"), str(archive), str(meta)], capture_output=True)
                self.assertEqual(result.returncode, code)

    def test_both_architectures_and_manifest_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "fixture.tar"
            for arch, other in (("arm64", "amd64"), ("amd64", "arm64")):
                expected = self.create(archive, arch, manifest_arch=arch)
                self.assertEqual(expected, verify_oci.verify(archive, arch))
                with self.assertRaises(ValueError):
                    verify_oci.verify(archive, other)
                self.create(archive, arch, manifest_arch=other)
                with self.assertRaisesRegex(ValueError, "manifest platform"):
                    verify_oci.verify(archive, arch)
                self.create(archive, arch, corrupt=True, manifest_arch=arch)
                with self.assertRaisesRegex(ValueError, "digest mismatch"):
                    verify_oci.verify(archive, arch)

    def test_bad_arch_or_tampered_layer(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "x.tar"
            for arch, corrupt in (("amd64", False), ("arm64", True)):
                self.create(p, arch, corrupt)
                with self.assertRaises(ValueError):
                    verify_oci.verify(p)


class BackupTest(unittest.TestCase):
    def test_pipeline_failure_on_either_side(self):
        env = dict(os.environ)
        for first, second in ((1, 0), (0, 1)):
            with self.subTest(first=first, second=second), self.assertRaises(ValueError):
                backup.pipe([sys.executable, "-c", f"raise SystemExit({first})"],
                            [sys.executable, "-c", f"import sys; sys.stdin.read(); raise SystemExit({second})"], env)

    def test_partial_archive_not_published(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(backup, "pipe", side_effect=ValueError("synthetic failure")), \
             patch.object(backup.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, stdout="")):
            root = Path(tmp); os.chmod(root, 0o700)
            with self.assertRaises(ValueError):
                backup.encrypt({}, root, root, "A"*40, source=["fixture"])
            self.assertEqual(list(root.iterdir()), [])

    def test_backup_keyring_with_secret_refused(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(backup.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, stdout="sec:fixture")):
            root = Path(tmp); os.chmod(root, 0o700)
            with self.assertRaises(ValueError):
                backup.encrypt({}, root, root, "A"*40, source=["fixture"])
            self.assertEqual(list(root.iterdir()), [])

    def test_ciphertext_digest_mismatch_before_docker(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(staging, "run") as docker:
            root = Path(tmp); os.chmod(root, 0o700)
            archive = root / "fixture.pgbase.tar.gpg"
            archive.write_bytes(b"not trusted ciphertext"); archive.chmod(0o600)
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                physical_backup.restore_new({}, archive, root, "unused", "0" * 64)
            docker.assert_not_called()


class PhysicalArchiveTest(unittest.TestCase):
    def make(self, extra=None, major=b"17\n", manifest=True):
        stream = io.BytesIO()
        entries = [("PG_VERSION", major), ("backup_label", b"fixture")]
        if manifest:
            entries.append(("backup_manifest", b"fixture"))
        with tarfile.open(fileobj=stream, mode="w") as archive:
            for name, data in entries:
                item = tarfile.TarInfo(name); item.size = len(data)
                archive.addfile(item, io.BytesIO(data))
            if extra is not None:
                archive.addfile(extra, io.BytesIO(b""))
        stream.seek(0)
        return stream

    def test_valid_tar_metadata(self):
        physical_backup.validate_tar(self.make())

    def test_reject_unsafe_paths_links_duplicates(self):
        extras = [tarfile.TarInfo("../escape"), tarfile.TarInfo("/absolute"), tarfile.TarInfo("PG_VERSION")]
        for kind in (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.FIFOTYPE):
            entry = tarfile.TarInfo("unsafe"); entry.type = kind; entry.linkname = "outside"; extras.append(entry)
        for extra in extras:
            with self.subTest(name=extra.name, kind=extra.type), self.assertRaises(ValueError):
                physical_backup.validate_tar(self.make(extra=extra))

    def test_reject_non17_and_missing_manifest(self):
        for raw in (self.make(major=b"16\n"), self.make(manifest=False)):
            with self.assertRaises(ValueError):
                physical_backup.validate_tar(raw)


class HostTest(unittest.TestCase):
    def test_dry_run_no_apply_and_broad_cidr_rejected(self):
        script = str(staging.HERE / "bootstrap-host.sh")
        good = subprocess.run(["bash", script, "--admin", "ubuntu", "--ssh-cidr", "192.0.2.9/32"], capture_output=True, text=True)
        self.assertEqual(good.returncode, 0); self.assertIn("DRY RUN", good.stdout)
        bad = subprocess.run(["bash", script, "--admin", "ubuntu", "--ssh-cidr", "0.0.0.0/0"], capture_output=True)
        self.assertNotEqual(bad.returncode, 0)


if __name__ == "__main__":
    unittest.main()
