#!/usr/bin/env python3
"""Private streaming/atomic ciphertext helpers for physical_backup.py."""
import datetime as dt
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

import staging


def private_directory(path):
    p = Path(path).absolute()
    st = p.lstat()
    staging.require(stat.S_ISDIR(st.st_mode) and st.st_uid == os.geteuid()
                    and not st.st_mode & 0o077 and not p.resolve().is_relative_to(staging.ROOT),
                    "directory must be private and outside the checkout")
    return p


def fingerprint(value):
    staging.require(re.fullmatch(r"[A-F0-9]{40}|[A-F0-9]{64}", value), "full verified recipient fingerprint required")
    return value


def pipe(first, second, env, target=None, input_file=None):
    """No plaintext on disk; both pipeline statuses must succeed."""
    with subprocess.Popen(first, env=env, stdin=input_file, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as reader:
        try:
            with subprocess.Popen(second, env=env, stdin=reader.stdout, stdout=target or subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL) as writer:
                reader.stdout.close()
                result = writer.wait()
        finally:
            if reader.stdout and not reader.stdout.closed:
                reader.stdout.close()
        source = reader.wait()
    staging.require(source == 0 and result == 0, "backup/restore pipeline failed")


def encrypt(env, outdir, keyring, recipient, *, source):
    outdir = private_directory(outdir)
    keyring = private_directory(keyring)
    recipient = fingerprint(recipient)
    listing = subprocess.run(["gpg", "--no-options", "--homedir", str(keyring), "--batch", "--with-colons", "--list-secret-keys"],
                             env=env, check=True, capture_output=True, text=True).stdout
    staging.require(not any(line.startswith("sec:") for line in listing.splitlines()), "backup keyring must not contain private keys")
    # The keyring must contain the recipient's verified public key; the
    # private key is deliberately not required on staging.
    encrypt_cmd = ["gpg", "--no-options", "--homedir", str(keyring), "--batch", "--no-tty", "--trust-model", "always",
                   "--recipient", recipient, "--encrypt", "--output", "-"]
    name = "duetvault-staging-" + dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ") + ".pgbase.tar.gpg"
    final = outdir / name
    fd, prefix = tempfile.mkstemp(prefix=".encrypted-", dir=outdir)
    try:
        with os.fdopen(fd, "wb") as handle:
            pipe(source, encrypt_cmd, env, handle)
            handle.flush()
            os.fsync(handle.fileno())
        # Atomic no-clobber publication. Never delete existing backups.
        os.link(prefix, final)
        os.unlink(prefix)
        dfd = os.open(outdir, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    finally:
        if os.path.exists(prefix):
            os.unlink(prefix)
    return final


if __name__ == "__main__":
    raise SystemExit("Use physical_backup.py; logical restore cannot preserve the exact catalog fingerprint.")
