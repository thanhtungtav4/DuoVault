#!/usr/bin/env python3
"""Independent Python/Rust protocol comparison, NOT published KATs.

Reuse the existing v1 reference implementation; no new cryptographic
implementation or wire format. Only synthetic public test inputs.
"""

import json
import sys
from pathlib import Path

from generate_vault_crypto_v1 import (
    AESGCM,
    check_published_xwing,
    derive_kem_public,
    hpke_export,
    hpke_seal,
    pattern,
    u32,
    xchacha_seal,
)

OUTPUT = Path(__file__).with_name("protocol-cross-comparison.json")


def generate():
    ikm, randomness = pattern(0x20, 32), pattern(0x80, 64)
    public = derive_kem_public(ikm)
    info, plaintext = b"synthetic HPKE context", b"synthetic payload"
    enc, sealed = hpke_seal(public, info, plaintext, randomness)
    export_enc, exported = hpke_export(public, info, randomness)
    assert export_enc == enc
    hpke = {
        "suite": "XWingDraft06/HKDF-SHA256/ChaCha20Poly1305/Base",
        "ikm": ikm.hex(),
        "public": public.hex(),
        "info": info.hex(),
        "plaintext": plaintext.hex(),
        "enc": enc.hex(),
        "sealed": sealed.hex(),
        "exported": exported.hex(),
    }

    stream = []
    for name, prefix_len, seal in (
        ("AES-256-GCM", 7, lambda k, n, p, a: AESGCM(k).encrypt(n, p, a)),
        ("XChaCha20-Poly1305", 19, xchacha_seal),
    ):
        key, prefix = pattern(0x21, 32), pattern(0x71, prefix_len)
        records = []
        for counter, final, payload in (
            (0, False, b"first"),
            (1, False, b"second"),
            (0x01020304, True, b""),
        ):
            aad = b"synthetic STREAM record " + u32(counter)
            # Same original STREAM-BE32 nonce mapping as encrypt_file().
            nonce = prefix + u32(counter) + bytes([final])
            records.append({
                "counter": counter,
                "final": final,
                "aad": aad.hex(),
                "plaintext": payload.hex(),
                "sealed": seal(key, nonce, payload, aad).hex(),
            })
        stream.append({
            "suite": name,
            "key": key.hex(),
            "prefix": prefix.hex(),
            "records": records,
        })
    return {"hpke": hpke, "stream_be32": stream}


def main():
    # Existing component KAT from X-Wing draft-06, not a full HPKE KAT.
    check_published_xwing()
    text = json.dumps(generate(), indent=2) + "\n"
    if sys.argv[1:] == ["--check"]:
        if OUTPUT.read_text(encoding="utf-8") != text:
            sys.exit(f"{OUTPUT.name}: Python cross-comparison differs")
        print(f"{OUTPUT.name}: Python cross-comparison matches")
    elif not sys.argv[1:]:
        OUTPUT.write_text(text, encoding="utf-8")
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
