"""Synthetic OCI receipts and mocked Docker only; no SSH or image load."""
import hashlib
import io
import json
import shutil
import subprocess
import sys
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

    def build(self, path, package, arch="amd64", extra=None, large_json=None, pax=False):
        blobs = {}
        def store(payload):
            digest = hashlib.sha256(payload).hexdigest()
            blobs["blobs/sha256/" + digest] = payload
            return {"digest": "sha256:" + digest, "size": len(payload)}
        def json_data(kind, value):
            if large_json == kind:
                value["fixture_padding"] = "x" * 1024
            return json.dumps(value).encode()
        config = store(json_data("config", {"architecture": arch, "os": "linux", "fixture": package}))
        layer = store(package.encode())
        manifest = store(json_data("manifest", {"config": config, "layers": [layer]}))
        manifest["platform"] = {"architecture": arch, "os": "linux"}
        blobs["index.json"] = json_data("index", {"manifests": [manifest]})
        with tarfile.open(path, "w") as archive:
            for name, data in blobs.items():
                item = tarfile.TarInfo(name); item.size = len(data)
                if pax:
                    item.pax_headers = {"mtime": "1234.5"}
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

    def test_containerd_and_classic_image_inspect_contract(self):
        package = next(iter(delivery.PACKAGES)); facts = self.artifacts[package]
        ref = delivery.REPOSITORY + package + "@" + facts["manifest_digest"]
        base = {"Os": "linux", "Architecture": "amd64", "RepoDigests": [ref]}
        accepted = [dict(base, Id=facts["manifest_digest"], Descriptor={"digest": facts["manifest_digest"]}),
                    dict(base, Id=facts["config_digest"]), dict(base, Id=facts["config_digest"], Descriptor=None)]
        rejected = [dict(base, Id=facts["manifest_digest"]),
                    dict(base, Id=facts["config_digest"], Descriptor={"digest": facts["manifest_digest"]}),
                    dict(base, Id=facts["manifest_digest"], Descriptor={"digest": facts["config_digest"]}),
                    dict(base, Id=facts["manifest_digest"], Descriptor={}),
                    dict(base, Id=facts["manifest_digest"], Descriptor={"digest": facts["manifest_digest"]}, RepoDigests=[ref + "other"]),
                    dict(base, Id=facts["manifest_digest"], Descriptor={"digest": facts["manifest_digest"]}, RepoDigests=ref),
                    dict(base, Id=facts["manifest_digest"], Descriptor={"digest": facts["manifest_digest"]}, Architecture="arm64"),
                    dict(base, Id="sha256:" + "0" * 64)]
        for image in accepted:
            with self.subTest(accepted=image), patch.object(staging, "run", return_value=json.dumps([image])):
                delivery.verify_loaded_image(self.env, package, facts)
        for image in rejected:
            with self.subTest(rejected=image), patch.object(staging, "run", return_value=json.dumps([image])), self.assertRaises(ValueError):
                delivery.verify_loaded_image(self.env, package, facts)

    def test_tamper_wrong_arch_extra_member_before_any_docker(self):
        package = next(reversed(delivery.PACKAGES))
        path = self.root / (package + ".oci.tar")
        for arch, extra in (("arm64", None), ("amd64", tarfile.TarInfo("../unexpected")), ("amd64", None)):
            self.build(path, package + "changed", arch, extra)
            with patch.object(staging, "run") as run, self.assertRaises(ValueError):
                delivery.load_bundle(self.env, self.root, self.record, SOURCE)
            run.assert_not_called()

    def test_trusted_hash_checked_before_tar_parse_and_docker(self):
        package = next(iter(delivery.PACKAGES))
        facts = dict(self.artifacts[package], archive_sha256="0" * 64)
        changed = dict(self.artifacts, **{package: facts})
        with patch.object(delivery.verify_oci, "inspect", side_effect=AssertionError("parsed before trusted hash")) as inspect, \
             patch.object(staging, "run") as docker, self.assertRaises(ValueError):
            delivery.load_bundle(self.env, self.root, dict(self.record, artifacts=changed), SOURCE)
        inspect.assert_not_called(); docker.assert_not_called()

    def test_archive_limits_before_docker(self):
        # Patch only thresholds; tiny valid fixtures exercise refusal without
        # allocating large files or invoking Docker.
        for name, limit in (("MAX_ARCHIVE_BYTES", 512), ("MAX_MEMBERS", 3), ("MAX_JSON_BYTES", 16)):
            with self.subTest(limit=name), patch.object(delivery.verify_oci, name, limit, create=True), \
                 patch.object(staging, "run") as docker, self.assertRaises(ValueError):
                delivery.load_bundle(self.env, self.root, self.record, SOURCE)
            docker.assert_not_called()

    def test_each_json_limit_independently_before_docker(self):
        package = next(iter(delivery.PACKAGES)); path = self.root / (package + ".oci.tar")
        for kind in ("index", "manifest", "config"):
            self.build(path, package, large_json=kind)
            with path.open("rb") as handle:
                facts = delivery.receipt(handle, "amd64")
            record = dict(self.record, artifacts=dict(self.artifacts, **{package: facts}))
            with self.subTest(kind=kind), patch.object(delivery.verify_oci, "MAX_JSON_BYTES", 512), \
                 patch.object(staging, "run") as docker, self.assertRaisesRegex(ValueError, "OCI JSON size exceeded"):
                delivery.load_bundle(self.env, self.root, record, SOURCE)
            docker.assert_not_called()

    def test_bounded_pax_timestamp_export(self):
        package = next(iter(delivery.PACKAGES)); path = self.root / (package + ".oci.tar")
        self.build(path, package, pax=True)
        with path.open("rb") as handle:
            facts = delivery.receipt(handle, "amd64")
        record = dict(self.record, artifacts=dict(self.artifacts, **{package: facts}))
        with patch.object(delivery.verify_oci, "MAX_PAX_BYTES", 4), patch.object(staging, "run") as docker, \
             self.assertRaisesRegex(ValueError, "PAX metadata too large"):
            delivery.load_bundle(self.env, self.root, record, SOURCE)
        docker.assert_not_called()

    def test_size_bound_before_tar_parser(self):
        with patch.object(delivery.verify_oci, "MAX_ARCHIVE_BYTES", 512), \
             patch.object(delivery.verify_oci, "inspect") as inspect, patch.object(staging, "run") as docker, \
             self.assertRaisesRegex(ValueError, "archive size"):
            delivery.load_bundle(self.env, self.root, self.record, SOURCE)
        inspect.assert_not_called(); docker.assert_not_called()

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

    def workflow_artifact(self):
        root = self.root / "workflow-artifact"; root.mkdir(mode=0o700)
        for package, facts in self.artifacts.items():
            parent = root / package; parent.mkdir(mode=0o700)
            archive = parent / (package + ".oci.tar")
            shutil.copyfile(self.root / archive.name, archive); archive.chmod(0o600)
            records = {package + ".receipt.json": json.dumps(dict(facts, source_commit=SOURCE, architecture="amd64", package=package)),
                       package + ".metadata.json": json.dumps({"containerimage.digest": facts["manifest_digest"], "containerimage.config.digest": facts["config_digest"]}),
                       package + ".digest.txt": facts["manifest_digest"] + "\n",
                       "archive.sha256": facts["archive_sha256"] + "  " + archive.name + "\n"}
            for name, value in records.items():
                file = parent / name; file.write_text(value); file.chmod(0o600)
        return root

    def test_assemble_one_workflow_artifact_exact_receipts(self):
        root = self.workflow_artifact()
        with patch.object(staging, "run") as docker:
            self.assertEqual(delivery.assemble_record(root, SOURCE), self.record)
            docker.assert_not_called()
        result = subprocess.run([sys.executable, "-B", str(staging.HERE / "artifact_delivery.py"), "assemble",
                                 "--directory", str(root), "--source", SOURCE], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), self.record)

    def test_assemble_refuses_tampered_receipt_metadata_archive_and_inventory(self):
        root = self.workflow_artifact()
        package = next(iter(delivery.PACKAGES)); parent = root / package
        raw = parent / (package + ".receipt.json")
        metadata = parent / (package + ".metadata.json")
        digest = parent / (package + ".digest.txt")
        sha = parent / "archive.sha256"
        for path, replacement in ((raw, json.dumps(dict(json.loads(raw.read_text()), source_commit="b" * 40))),
                                  (raw, json.dumps(dict(json.loads(raw.read_text()), package="duovault-wrong"))),
                                  (raw, json.dumps(dict(json.loads(raw.read_text()), architecture="arm64"))),
                                  (metadata, json.dumps(dict(json.loads(metadata.read_text()), **{"containerimage.config.digest": "sha256:" + "0" * 64}))),
                                  (digest, "sha256:" + "0" * 64 + "\n"),
                                  (sha, "0" * 64 + "  " + package + ".oci.tar\n")):
            original = path.read_text(); path.write_text(replacement)
            with self.subTest(path=path.name), patch.object(staging, "run") as docker, self.assertRaises(ValueError):
                delivery.assemble_record(root, SOURCE)
            docker.assert_not_called(); path.write_text(original)
        archive = parent / (package + ".oci.tar")
        self.build(archive, package + "tampered")
        with self.assertRaises(ValueError):
            delivery.assemble_record(root, SOURCE)
        shutil.copyfile(self.root / archive.name, archive)
        extra = parent / "unexpected"; extra.write_text("fake")
        with self.assertRaises(ValueError):
            delivery.assemble_record(root, SOURCE)
        extra.unlink(); digest.unlink()
        with self.assertRaises(ValueError):
            delivery.assemble_record(root, SOURCE)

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
