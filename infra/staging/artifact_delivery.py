#!/usr/bin/env python3
"""Verify/receive staging OCI artifacts on the local machine; never uses SSH."""
import argparse
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tarfile

import staging
import verify_oci

PACKAGES = {"duovault-app": "APP_IMAGE", "duovault-token-broker": "BROKER_IMAGE",
            "duovault-proxy": "PROXY_IMAGE", "duovault-relay": "RELAY_IMAGE"}
DIGEST = re.compile(r"sha256:[a-f0-9]{64}\Z")
SHA = re.compile(r"[a-f0-9]{64}\Z")
COMMIT = re.compile(r"[a-f0-9]{40}\Z")
# Reserved non-resolving name: a local receipt namespace, never a registry.
REPOSITORY = "duetvault.invalid/"


def private_file(path):
    path = Path(path).absolute()
    staging.require(not path.resolve().is_relative_to(staging.ROOT), "artifact file must be outside checkout")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    handle = os.fdopen(fd, "rb")
    try:
        info = os.fstat(handle.fileno())
        staging.require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                        and not info.st_mode & 0o077 and info.st_size > 0, "private regular artifact required")
        return handle
    except BaseException:
        handle.close()
        raise


def hash_archive(handle):
    size = verify_oci.archive_size(handle)
    handle.seek(0)
    hashed = hashlib.sha256()
    remaining = size
    while remaining:
        chunk = handle.read(min(remaining, 1024 * 1024))
        staging.require(bool(chunk), "artifact shortened during hash")
        hashed.update(chunk)
        remaining -= len(chunk)
    staging.require(not handle.read(1), "artifact grew during hash")
    handle.seek(0)
    return hashed.hexdigest()


def file_state(handle):
    info = os.fstat(handle.fileno())
    return info.st_size, info.st_mtime_ns, info.st_ctime_ns


def receipt(handle, arch, expected_sha256=None):
    before = file_state(handle)
    sha = hash_archive(handle)
    staging.require(expected_sha256 is None or sha == expected_sha256, "trusted archive SHA mismatch")
    staging.require(before == file_state(handle), "artifact changed during hash")
    result = verify_oci.inspect(handle, arch, strict=True)
    handle.seek(0)
    staging.require(before == file_state(handle), "artifact changed during verification")
    return dict(result, archive_sha256=sha)


def validate_record(record, source, arch):
    staging.require(COMMIT.fullmatch(source) and arch == "amd64", "explicit amd64 source commit required")
    staging.require(set(record) == {"source_commit", "architecture", "artifacts"}
                    and record["source_commit"] == source and record["architecture"] == arch, "artifact record source or arch mismatch")
    artifacts = record["artifacts"]
    staging.require(set(artifacts) == PACKAGES.keys(), "incomplete artifact inventory")
    for facts in artifacts.values():
        staging.require(set(facts) == {"archive_sha256", "manifest_digest", "config_digest"}
                        and SHA.fullmatch(facts["archive_sha256"]) and DIGEST.fullmatch(facts["manifest_digest"])
                        and DIGEST.fullmatch(facts["config_digest"]), "invalid artifact receipt")
    for key in ("archive_sha256", "manifest_digest", "config_digest"):
        staging.require(len({facts[key] for facts in artifacts.values()}) == len(PACKAGES), "duplicate image receipt")
    return {PACKAGES[pkg]: REPOSITORY + pkg + "@" + facts["manifest_digest"] for pkg, facts in artifacts.items()}


def read_record(path, source, arch):
    record = json.loads(read_small(path, 8192))
    validate_record(record, source, arch)
    return record



def read_small(path, limit=65536):
    with private_file(path) as handle:
        staging.require(os.fstat(handle.fileno()).st_size <= limit, "receipt metadata too large")
        data = handle.read(limit + 1)
        staging.require(len(data) <= limit, "receipt metadata too large")
    return data


def assemble_record(directory, source):
    """Verify the one workflow artifact's four named subdirectories.

    This is consistency checking, not source authentication. Operator must
    obtain the artifact through the independently authenticated workflow.
    """
    staging.require(COMMIT.fullmatch(source), "exact source commit required")
    root = Path(directory).absolute()
    staging.require(root.is_dir() and not root.is_symlink() and set(p.name for p in root.iterdir()) == PACKAGES.keys(),
                    "unexpected artifact inventory")
    artifacts = {}
    for package in PACKAGES:
        parent = root / package
        expected_names = {package + suffix for suffix in (".oci.tar", ".metadata.json", ".digest.txt", ".receipt.json")} | {"archive.sha256"}
        staging.require(parent.is_dir() and not parent.is_symlink() and set(p.name for p in parent.iterdir()) == expected_names,
                        "unexpected package artifact inventory")
        raw = json.loads(read_small(parent / (package + ".receipt.json"), 8192))
        staging.require(set(raw) == {"source_commit", "architecture", "package", "archive_sha256", "manifest_digest", "config_digest"}
                        and raw["source_commit"] == source and raw["architecture"] == "amd64" and raw["package"] == package,
                        "package receipt source, architecture or name mismatch")
        with private_file(parent / (package + ".oci.tar")) as handle:
            facts = receipt(handle, "amd64", raw["archive_sha256"])
        staging.require(all(raw[key] == value for key, value in facts.items()), "package receipt does not match verified archive")
        metadata = json.loads(read_small(parent / (package + ".metadata.json")))
        staging.require(metadata.get("containerimage.digest") == facts["manifest_digest"]
                        and metadata.get("containerimage.config.digest") == facts["config_digest"], "build metadata mismatch")
        staging.require(read_small(parent / (package + ".digest.txt"), 8192) == (facts["manifest_digest"] + "\n").encode("ascii"),
                        "manifest digest receipt mismatch")
        staging.require(read_small(parent / "archive.sha256", 8192) == (facts["archive_sha256"] + "  " + package + ".oci.tar\n").encode("ascii"),
                        "archive SHA receipt mismatch")
        artifacts[package] = facts
    record = {"source_commit": source, "architecture": "amd64", "artifacts": artifacts}
    validate_record(record, source, "amd64")
    return record


def checkout_commit(env):
    source = staging.run(["git", "-C", str(staging.ROOT), "rev-parse", "HEAD"], env, True).strip()
    staging.require(COMMIT.fullmatch(source), "invalid checkout commit")
    return source



def verify_loaded_image(env, package, facts):
    reference = REPOSITORY + package + "@" + facts["manifest_digest"]
    # Inspect the exact digest reference, not a mutable tag or config ID.
    result = json.loads(staging.run(["docker", "image", "inspect", reference], env, True))
    staging.require(len(result) == 1, "ambiguous loaded image reference")
    image = result[0]
    descriptor = image.get("Descriptor")
    if descriptor is None:
        # Classic image store reports the OCI config digest as Id.
        identity_ok = image["Id"] == facts["config_digest"]
    else:
        # Containerd image store reports the OCI manifest digest as Id.
        # The verified manifest already binds the config digest. Do not
        # fall back to the classic form if a descriptor is present.
        identity_ok = (isinstance(descriptor, dict)
                       and image["Id"] == descriptor.get("digest") == facts["manifest_digest"])
    refs = image.get("RepoDigests")
    staging.require(image["Os"] == "linux" and image["Architecture"] == staging.architecture(env)
                    and identity_ok and isinstance(refs, list) and reference in refs,
                    "loaded image reference, architecture or digest mismatch")


def verify_loaded_bundle(env, record):
    for package, facts in record["artifacts"].items():
        verify_loaded_image(env, package, facts)


def load_bundle(env, directory, record, source):
    arch = staging.architecture(env)
    expected = validate_record(record, source, arch)
    directory = Path(directory).absolute()
    info = directory.stat()
    staging.require(not directory.is_symlink() and info.st_uid == os.geteuid() and stat.S_ISDIR(info.st_mode)
                    and not info.st_mode & 0o077, "private artifact directory required")
    # Complete verification of ALL artifacts before the first image mutation.
    with ExitStack() as stack:
        handles = {}
        for package in PACKAGES:
            handle = stack.enter_context(private_file(directory / (package + ".oci.tar")))
            staging.require(receipt(handle, arch, record["artifacts"][package]["archive_sha256"]) == record["artifacts"][package], "artifact receipt mismatch")
            handles[package] = (handle, file_state(handle))
        staging.verify_daemon(env)
        for package, (handle, before) in handles.items():
            staging.require(before == file_state(handle), "artifact changed before load")
            handle.seek(0)
            # Docker load consumes the already-verified open descriptor, not a
            # filename looked up again. No tag, network pull or container run.
            staging.run(["docker", "image", "load"], env, True, stdin=handle)
            staging.require(before == file_state(handle) and receipt(handle, arch, record["artifacts"][package]["archive_sha256"]) == record["artifacts"][package], "artifact changed during load")
            verify_loaded_image(env, package, record["artifacts"][package])
    return expected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    make = sub.add_parser("receipt", help="derive one CI artifact receipt, not a trust decision")
    make.add_argument("--archive", required=True, type=Path)
    make.add_argument("--metadata", required=True, type=Path)
    make.add_argument("--package", choices=sorted(PACKAGES), required=True)
    make.add_argument("--source", required=True)
    assemble = sub.add_parser("assemble", help="verify four receipts in one authenticated workflow artifact")
    assemble.add_argument("--directory", required=True, type=Path)
    assemble.add_argument("--source", required=True)
    receive = sub.add_parser("load", help="operator-only verified local image load")
    receive.add_argument("--directory", required=True, type=Path)
    receive.add_argument("--trusted-record", required=True, type=Path)
    args = parser.parse_args()
    if args.action == "receipt":
        staging.require(COMMIT.fullmatch(args.source), "exact source commit required")
        # CI artifact source is generated in checkout; output is not a trusted
        # record until operator checks the authenticated workflow/source.
        with args.archive.open("rb") as handle:
            facts = receipt(handle, "amd64")
        with args.metadata.open("rb") as metadata_file:
            size = os.fstat(metadata_file.fileno()).st_size
            staging.require(0 < size <= 65536, "build metadata too large")
            metadata = json.loads(verify_oci.bounded_json(metadata_file, size))
        staging.require(metadata.get("containerimage.digest") == facts["manifest_digest"]
                        and metadata.get("containerimage.config.digest") == facts["config_digest"], "build metadata mismatch")
        print(json.dumps({"source_commit": args.source, "architecture": "amd64", "package": args.package, **facts}, sort_keys=True))
    elif args.action == "assemble":
        print(json.dumps(assemble_record(args.directory, args.source), sort_keys=True))
    else:
        env = staging.pinned_environment(staging.profile("amd64"))
        source = checkout_commit(env)
        record = read_record(args.trusted_record, source, "amd64")
        images = load_bundle(env, args.directory, record, source)
        for key, image in sorted(images.items()):
            print(f"{key}={image}")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError, AttributeError, OSError, subprocess.SubprocessError, tarfile.TarError):
        sys.exit("artifact receipt/load refused or failed; no deployment performed")
