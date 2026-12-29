#!/usr/bin/env python3
"""Encrypted physical PostgreSQL 17 base backup and isolated restore drill.

Physical backup preserves exact PostgreSQL catalog representation and role state;
logical pg_restore reparses CHECK expressions and can fail DuetVault readiness.
No tablespaces, no WAL streaming to separate destination, no online cutover.
"""
import argparse
import hashlib
import hmac
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import stat
import subprocess
import sys
import tarfile

import backup
import staging

PGDATA = "/var/lib/postgresql/data"


def physical_save(container, env, outdir, keyring, recipient):
    # pg_basebackup tar to stdout with WAL fetched into the same archive;
    # no extra tablespaces supported. A failed/missing WAL backup is rejected.
    staging.require(re.fullmatch(r"[0-9a-f]{12,64}", container), "source container must be explicit")
    staging.verify_daemon(env)
    image = staging.run(["docker", "inspect", "--format", "{{.Image}}", container], env, True).strip()
    staging.require(re.fullmatch(r"sha256:[a-f0-9]{64}", image), "source image identity invalid")
    staging.verify_image(env, image)
    info = staging.run(["docker", "exec", "--user", "postgres", container, "psql", "-XqAtw", "-U", "duovault", "-d", "duovault", "-c",
        "SELECT current_setting('server_version_num')::int / 10000 = 17 AND NOT EXISTS (SELECT 1 FROM pg_tablespace WHERE spcname NOT IN ('pg_default','pg_global'))"], env, True).strip()
    staging.require(info == "t", "physical backup requires PG17 without tablespaces")
    source = ["docker", "exec", "--user", "postgres", container, "pg_basebackup",
              "-w", "-U", "duovault", "-Ft", "-D", "-", "-X", "fetch", "--manifest-checksums=SHA256"]
    return backup.encrypt(env, outdir, keyring, recipient, source=source)


def validate_tar(stream):
    seen = set()
    has_manifest = False
    with tarfile.open(fileobj=stream, mode="r|*") as archive:
        for item in archive:
            name = PurePosixPath(item.name)
            if name.is_absolute() or ".." in name.parts or str(name) in seen or not (item.isfile() or item.isdir()):
                raise ValueError("unsupported base backup tar member")
            seen.add(str(name))
            if str(name) in {"PG_VERSION", "backup_label", "backup_manifest"}:
                staging.require(item.isfile(), "expected regular base-backup metadata")
            if str(name) == "PG_VERSION":
                staging.require(item.size <= 16 and archive.extractfile(item).read() == b"17\n", "backup PG major must be 17")
            has_manifest |= str(name) == "backup_manifest"
    # Tar parser can stop before end; drain for GPG final integrity status.
    while stream.read(1024 * 1024):
        pass
    staging.require(has_manifest and {"PG_VERSION", "backup_label"} <= seen, "physical backup manifest/label missing")


def digest_file(handle):
    digest = hashlib.sha256()
    for chunk in iter(lambda: handle.read(1024 * 1024), b""):
        digest.update(chunk)
    return digest.hexdigest()


def restore_new(env, archive, keyring, image, expected_sha256, backup_architecture="arm64"):
    """Creates its own random, isolated empty volume; never touches an existing database."""
    staging.require(re.fullmatch(r"[a-f0-9]{64}", expected_sha256), "trusted ciphertext SHA-256 required")
    staging.require(backup_architecture == staging.architecture(env), "backup architecture mismatch")
    archive = Path(archive).absolute()
    backup.private_directory(archive.parent)
    staging.require(archive.name.endswith(".pgbase.tar.gpg"), "physical encrypted archive required")
    decrypt = ["gpg", "--no-options", "--homedir", str(backup.private_directory(keyring)), "--batch", "--no-tty", "--decrypt"]
    fd = os.open(archive, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as handle:
        initial = os.fstat(handle.fileno())
        staging.require(stat.S_ISREG(initial.st_mode) and initial.st_uid == os.geteuid()
                        and not initial.st_mode & 0o077 and initial.st_size > 0, "private regular archive required")
        def unchanged():
            st = os.fstat(handle.fileno())
            return (st.st_size, st.st_mtime_ns, st.st_ctime_ns) == (initial.st_size, initial.st_mtime_ns, initial.st_ctime_ns)
        staging.require(hmac.compare_digest(digest_file(handle), expected_sha256) and unchanged(), "ciphertext digest mismatch")
        handle.seek(0)
        with subprocess.Popen(decrypt, env=env, stdin=handle, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as reader:
            try:
                validate_tar(reader.stdout)
            finally:
                reader.stdout.close()
            staging.require(reader.wait() == 0, "ciphertext authentication failed")
        staging.require(unchanged(), "archive changed during authentication")
        handle.seek(0)
        staging.verify_daemon(env)
        staging.verify_image(env, image)
        version = staging.run(["docker", "run", "--rm", "--pull", "never", "--network", "none", "--entrypoint", "postgres", image, "--version"], env, True).strip()
        staging.require(re.match(r"^postgres \(PostgreSQL\) 17(?:\.|$)", version), "restore image must use PostgreSQL 17")
        name = "duetvault-physical-drill-" + secrets.token_hex(8)
        # Never accept a caller-selected volume/container. No published ports.
        exists = staging.run(["docker", "volume", "ls", "-q"], env, True).splitlines()
        staging.require(name not in exists, "restore volume collision")
        label = "com.duetvault.restore-drill.id=" + name
        staging.require(staging.run(["docker", "volume", "create", "--label", label, name], env, True).strip() == name,
                        "restore volume create mismatch")
        owned = staging.run(["docker", "volume", "inspect", "--format", '{{index .Labels "com.duetvault.restore-drill.id"}}', name], env, True).strip()
        staging.require(owned == name, "restore volume ownership mismatch")
        mount = f"type=volume,source={name},target={PGDATA}"
        base = ["docker", "run", "--rm", "--pull", "never", "--network", "none", "--mount", mount]
        cid = None
        try:
            # Prepare only this newly created empty volume, then extract as the
            # unprivileged PostgreSQL user with read-only rootfs and no caps.
            staging.run(base + ["--entrypoint", "/bin/sh", image, "-ec",
                'test -z "$(ls -A /var/lib/postgresql/data)"; chown postgres:postgres /var/lib/postgresql/data; chmod 700 /var/lib/postgresql/data'], env)
            extract = base + ["-i", "--read-only", "--user", "postgres", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
                "--entrypoint", "/bin/sh", image, "-ec",
                'umask 077; tar --no-same-owner --no-same-permissions -xf - -C /var/lib/postgresql/data; pg_verifybackup /var/lib/postgresql/data >&2']
            backup.pipe(decrypt, extract, env, input_file=handle)
            staging.require(unchanged(), "archive changed during restore")
            cid = staging.run(["docker", "run", "-d", "--pull", "never", "--name", name,
                "--label", label, "--network", "none", "--memory", staging.profile(staging.architecture(env))["STAGING_MEM_POSTGRES"], "--cpus", "0.5",
                "--mount", mount, image], env, True).strip()
            staging.require(re.fullmatch(r"[0-9a-f]{12,64}", cid), "restore container identity invalid")
            return cid, name
        except BaseException:
            # Docker can create a container even when start fails. Locate only
            # the fixture carrying this exact random ownership label.
            created = staging.run(["docker", "ps", "-aq", "--filter", "label=" + label], env, True).splitlines()
            for failed in created:
                if re.fullmatch(r"[0-9a-f]{12,64}", failed):
                    staging.run(["docker", "rm", "-f", failed], env)
            if staging.run(["docker", "volume", "inspect", "--format", '{{index .Labels "com.duetvault.restore-drill.id"}}', name], env, True).strip() == name:
                staging.run(["docker", "volume", "rm", name], env)
            raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest="action", required=True)
    save = subs.add_parser("save")
    save.add_argument("--config", required=True)
    save.add_argument("--architecture", choices=sorted(staging.ARCHITECTURES), default="arm64")
    save.add_argument("--out", required=True)
    save.add_argument("--keyring", required=True)
    save.add_argument("--recipient", required=True)
    restore = subs.add_parser("restore-drill")
    restore.add_argument("--archive", required=True)
    restore.add_argument("--architecture", choices=sorted(staging.ARCHITECTURES), default="arm64")
    restore.add_argument("--backup-architecture", choices=sorted(staging.ARCHITECTURES), default="arm64", help="architecture from independently trusted backup record")
    restore.add_argument("--keyring", required=True)
    restore.add_argument("--image", required=True)
    restore.add_argument("--sha256", required=True, help="expected ciphertext SHA-256 from independently trusted operator record")
    args = parser.parse_args()
    if args.action == "save":
        env = staging.pinned_environment(dict(staging.read_config(args.config), **staging.profile(args.architecture)))
        staging.verify_config(env)
        archive = physical_save(staging.postgres_container(env), env, args.out, args.keyring, args.recipient)
        with archive.open("rb") as handle:
            print("Ciphertext SHA-256:", digest_file(handle))
        print("Archive:", archive)
        print("Backup architecture:", args.architecture)
    else:
        staging.require(staging.IMAGE.fullmatch(args.image) and args.image.split("@")[0] in {"postgres", "docker.io/library/postgres"}, "official pinned PG image required")
        env = staging.pinned_environment(staging.profile(args.architecture))
        cid, volume = restore_new(env, args.archive, args.keyring, args.image, args.sha256, args.backup_architecture)
        print("Disposable isolated restore container:", cid)
        print("Owned restore volume:", volume)
        print("Verify migration ledger, fingerprint, data and roles before accepting. No cutover.")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.SubprocessError, tarfile.TarError):
        print("physical backup/restore refused or failed; no plaintext archive was created", file=sys.stderr)
        sys.exit(1)
