"""Synthetic OCI receipts and mocked Docker only; no SSH or image load."""
import hashlib
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import artifact_delivery as delivery
import physical_backup
import staging
import test_staging

SOURCE = "a" * 40


class DeliveryTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.root.chmod(0o700)
        self.artifacts = {}
        for package in delivery.PACKAGES:
            path = self.root / (package + ".oci.tar")
            self.build(path, package)
            with path.open("rb") as handle:
                self.artifacts[package] = delivery.receipt(handle, "amd64")
        self.record = {"source_commit": SOURCE, "architecture": "amd64", "artifacts": self.artifacts}
        self.env = staging.profile("amd64")

    def build(self, path, package, arch="amd64", extra=None):
        blobs = {}
        def store(payload):
            digest = hashlib.sha256(payload).hexdigest()
            blobs["blobs/sha256/" + digest] = payload
            return {"digest": "sha256:" + digest, "size": len(payload)}
        config = store(json.dumps({"architecture": arch, "os": "linux", "fixture": package}).encode())
        layer = store(package.encode())
        manifest = store(json.dumps({"config": config, "layers": [layer]}).encode())
        manifest["platform"] = {"architecture": arch, "os": "linux"}
        blobs["index.json"] = json.dumps({"manifests": [manifest]}).encode()
        with tarfile.open(path, "w") as archive:
            for name, data in blobs.items():
                item = tarfile.TarInfo(name); item.size = len(data)
                archive.addfile(item, io.BytesIO(data))
            if extra is not None:
                archive.addfile(extra)
        path.chmod(0o600)

    def test_complete_verified_load_exact_ids_no_network(self):
        calls = []
        verified = delivery.validate_record(self.record, SOURCE, "amd64")
        def run(args, env, capture, **kwargs):
            calls.append(args)
            if args[:2] == ["docker", "info"]:
                return "linux|x86_64"
            if args == ["docker", "image", "load"]:
                self.assertIn("stdin", kwargs)
                self.assertNotEqual(kwargs["stdin"].read(512), b"")
                return "opaque load output"
            if args[:3] == ["docker", "image", "inspect"]:
                package = args[-1].split("/")[-1].split("@")[0]
                return json.dumps([{"Os": "linux", "Architecture": "amd64", "Id": self.artifacts[package]["config_digest"], "RepoDigests": [args[-1]]}])
            self.fail("unexpected command")
        with patch.object(staging, "run", side_effect=run):
            self.assertEqual(delivery.load_bundle(self.env, self.root, self.record, SOURCE), verified)
        self.assertEqual(calls.count(["docker", "image", "load"]), 4)
        self.assertEqual(len(calls), 9)

    def test_tamper_wrong_arch_extra_member_before_any_docker(self):
        package = next(reversed(delivery.PACKAGES))
        path = self.root / (package + ".oci.tar")
        for arch, extra in (("arm64", None), ("amd64", tarfile.TarInfo("../unexpected")), ("amd64", None)):
            self.build(path, package + "changed", arch, extra)
            with patch.object(staging, "run") as run, self.assertRaises(ValueError):
                delivery.load_bundle(self.env, self.root, self.record, SOURCE)
            run.assert_not_called()

    def test_loaded_image_identity_and_daemon_wrong_arch_refused(self):
        with patch.object(staging, "run", return_value="linux|aarch64") as run, self.assertRaises(ValueError):
            delivery.load_bundle(self.env, self.root, self.record, SOURCE)
        self.assertEqual(run.call_count, 1)
        package = next(iter(delivery.PACKAGES))
        facts = self.artifacts[package]
        ref = delivery.REPOSITORY + package + "@" + facts["manifest_digest"]
        for image in ({"Os": "linux", "Architecture": "amd64", "Id": "sha256:" + "0" * 64, "RepoDigests": [ref]},
                      {"Os": "linux", "Architecture": "amd64", "Id": facts["config_digest"], "RepoTags": ["tag-only"], "RepoDigests": []},
                      {"Os": "linux", "Architecture": "arm64", "Id": facts["config_digest"], "RepoDigests": [ref]}):
            with patch.object(staging, "run", side_effect=["linux|x86_64", "loaded", json.dumps([image])]) as run, self.assertRaises(ValueError):
                delivery.load_bundle(self.env, self.root, self.record, SOURCE)
            self.assertEqual(run.call_count, 3)

    def test_wrong_source_arch_missing_duplicate_and_config_id(self):
        with self.assertRaises(ValueError):
            delivery.validate_record(self.record, "b" * 40, "amd64")
        with self.assertRaises(ValueError):
            delivery.validate_record(self.record, SOURCE, "arm64")
        missing = dict(self.artifacts); missing.pop(next(iter(missing)))
        with self.assertRaises(ValueError):
            delivery.validate_record(dict(self.record, artifacts=missing), SOURCE, "amd64")
        duplicate = dict(self.artifacts); a, b = list(duplicate)[:2]; duplicate[b] = duplicate[a]
        with self.assertRaises(ValueError):
            delivery.validate_record(dict(self.record, artifacts=duplicate), SOURCE, "amd64")
        path = self.root / "operator.json"; path.write_text(json.dumps(self.record)); path.chmod(0o600)
        self.assertEqual(delivery.read_record(path, SOURCE, "amd64"), self.record)
        local = delivery.validate_record(self.record, SOURCE, "amd64")
        cfg = self.root / "config.env"
        data = dict(test_staging.values(), **local)
        cfg.write_text("\n".join(f"{key}={value}" for key, value in data.items())); cfg.chmod(0o600)
        self.assertEqual(staging.read_config(cfg, local), data)
        data["APP_IMAGE"] = "duetvault.invalid/duetvault-app@sha256:" + "0" * 64
        cfg.write_text("\n".join(f"{key}={value}" for key, value in data.items()))
        with self.assertRaises(ValueError):
            staging.read_config(cfg, local)

    def test_trusted_backup_record_exact_arch_image_digest(self):
        image = "postgres@sha256:" + "a" * 64
        sha = "b" * 64
        archive = self.root / "fixture.pgbase.tar.gpg"
        record = physical_backup.backup_record(archive, image, "amd64", SOURCE, sha)
        path = self.root / "backup.json"; path.write_text(json.dumps(record)); path.chmod(0o600)
        self.assertEqual(physical_backup.verify_backup_record(path, archive, image, "amd64", sha), record)
        for candidate_image, arch, candidate_sha in ((image, "arm64", sha), (image, "amd64", "c" * 64),
                                                     ("postgres@sha256:" + "c" * 64, "amd64", sha)):
            with self.assertRaises(ValueError):
                physical_backup.verify_backup_record(path, archive, candidate_image, arch, candidate_sha)
