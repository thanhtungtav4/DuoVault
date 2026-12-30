#!/usr/bin/env python3
"""Synthetic digest regression fixture. Reuse the independent v1 generator.

No real keys, new cryptographic implementation, or change to the v1 vectors.
"""
import json
import sys
from pathlib import Path

from generate_vault_crypto_v1 import encrypt_file, file_context, pattern

HERE = Path(__file__).parent


def generate():
    vector = json.loads((HERE / "vault-crypto-v1.json").read_text())
    context = file_context(bytes.fromhex(vector["vault_scope"]), b"\x12" * 16, 1, 1)
    good = bytes.fromhex(vector["vault_object"])
    # New independent salt and nonce prefix, exact test-only key/context,
    # same plaintext length but different contents and ciphertext digest.
    alternate = encrypt_file(2, 16, context, pattern(0, 32), pattern(71, 32),
                             pattern(103, 19), b"synthetic-alt")
    assert alternate != good and len(alternate) == len(good)
    return {
        "check-digest-backup.bin": bytes.fromhex(vector["backup"]["head"]),
        "check-digest-good.bin": good,
        "check-digest-other.bin": alternate,
    }


if __name__ == "__main__":
    for name, data in generate().items():
        path = HERE / name
        if sys.argv[1:] == ["--check"]:
            assert path.read_bytes() == data, name
        elif not sys.argv[1:]:
            path.write_bytes(data)
        else:
            raise SystemExit("usage: generate_check_digest_fixture.py [--check]")
        print(name + ": match")
