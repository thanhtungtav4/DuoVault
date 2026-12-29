#!/usr/bin/env python3
"""Synthetic epoch-transition vectors; no Rust calls, no old vector changes.

Use the independent Python candidate-format primitives. Fixed keys are test
patterns only. This covers new object and key-tree context, not publication,
credential authority, anchor formats or crash recovery.
"""
import json
import sys
from pathlib import Path

from generate_vault_crypto_v1 import (
    VAULT, encrypt_file, file_context, pattern, scope, seal, sha256, u32,
)

OUTPUT = Path(__file__).with_name("vault-rotation-v1.json")


def generate():
    content = b"DUETVAULT-SYNTHETIC-ROTATION"
    metadata = b"fake metadata only"
    vault_id = pattern(10, 16)
    generations = []
    for index, epoch in enumerate((5, 6)):
        where = scope(VAULT, vault_id, epoch)
        file_id = pattern(30 + index * 20, 16)
        context = file_context(where, file_id, 1, 1)
        vmk = pattern(60 + index * 32, 32)
        dek = pattern(130 + index * 32, 32)
        metadata_key = pattern(200 + index * 32, 32)
        salt = pattern(28 + index, 32)
        prefix = pattern(80 + index, 19)
        encrypted = encrypt_file(index + 1, 16, context, dek, salt, prefix, content)
        wrapped = seal(vmk, 1, where, file_id, 1, b"\x01", dek,
                       pattern(2 + index, 32), pattern(4 + index, 24))
        wrapped_metadata = seal(vmk, 2, where, vault_id, epoch, b"", metadata_key,
                                pattern(7 + index, 32), pattern(9 + index, 24))
        sealed_metadata = seal(
            metadata_key, 3, where, file_id, 1, b"\x01",
            (u32(len(metadata)) + metadata).ljust(256, b"\0"),
            pattern(12 + index, 32), pattern(14 + index, 24),
        )
        generations.append({
            "epoch": epoch, "file_id": file_id.hex(), "vmk": vmk.hex(),
            "dek": dek.hex(), "metadata_key": metadata_key.hex(),
            "ciphertext": encrypted.hex(), "encrypted_len": len(encrypted),
            "encrypted_sha256": sha256(encrypted).hex(),
            "wrapped_file_key": wrapped.hex(), "wrapped_metadata_key": wrapped_metadata.hex(),
            "sealed_metadata": sealed_metadata.hex(),
        })
    return {
        "note": "Synthetic fixed material; not a rotation publication protocol.",
        "vault_id": vault_id.hex(), "content": content.hex(), "metadata": metadata.hex(),
        "generations": generations,
    }


def main():
    text = json.dumps(generate(), indent=2) + "\n"
    if sys.argv[1:] == ["--check"]:
        if OUTPUT.read_text(encoding="utf-8") != text:
            sys.exit(f"{OUTPUT.name}: mismatch")
        print(f"{OUTPUT.name}: matches independent Python generation")
    elif not sys.argv[1:]:
        OUTPUT.write_text(text, encoding="utf-8")
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
