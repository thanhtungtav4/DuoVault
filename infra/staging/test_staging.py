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


class ArchiveTest(unittest.TestCase):
    def create(self, path, architecture="arm64", corrupt=False):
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
