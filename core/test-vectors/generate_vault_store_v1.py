#!/usr/bin/env python3
"""Sinh lại vault-store-v1.json: tệp `keys` (`DVKR`) của kho két, không gọi mã Rust.

Bố cục viết lại từ docs/design-notes/vault-store.md. Các khe lấy từ
vault-crypto-v1.json, vốn cũng do một bản cài đặt Python độc lập sinh ra.
Mọi khóa ở đây là mẫu đếm, chỉ để kiểm thử.

    python3 core/test-vectors/generate_vault_store_v1.py --check

Cần gói `cryptography` như generate_vault_crypto_v1.py.
"""

import json
import sys
from pathlib import Path

from generate_vault_crypto_v1 import VAULT, begin, pattern, scope, seal, sha256, u32, u64

HERE = Path(__file__).parent
OUTPUT = HERE / "vault-store-v1.json"
METADATA_KEY, METADATA = 2, 3


def key_ring(vault_id, epoch, metadata_key, slots):
    body = begin(b"DVKR", 1) + vault_id + u64(epoch) + metadata_key
    for version, sealed in slots:
        body += u64(version) + u32(len(sealed)) + sealed
    return body + sha256(body)


def generate():
    crypto = json.loads((HERE / "vault-crypto-v1.json").read_text(encoding="utf-8"))
    boxes = {box["name"]: box for box in crypto["sealed"]}
    vault_id, epoch = b"\x09" * 16, 1
    vault = scope(VAULT, vault_id, epoch)
    vault_key = bytes.fromhex(crypto["password"]["vault_key"])

    metadata_key = pattern(0x90, 32)
    wrapped = seal(
        vault_key, METADATA_KEY, vault, vault_id, epoch, b"", metadata_key,
        pattern(0x31, 32), pattern(0x41, 24),
    )
    file_id = b"\x13" * 16
    # Như `metadata` của vault-crypto-v1: nội dung có độ dài đứng trước, đệm tới 256.
    name = "két giả.jpg".encode()
    plain = u32(len(name)) + name
    metadata = seal(
        metadata_key, METADATA, vault, file_id, 1, b"\x01", plain.ljust(256, b"\0"),
        pattern(0x51, 32), pattern(0x61, 24),
    )

    device = (boxes["device_slot"]["version"], bytes.fromhex(boxes["device_slot"]["sealed"]))
    password = (crypto["password"]["slot_version"], bytes.fromhex(crypto["password"]["slot"]))
    recovery = (boxes["recovery_slot"]["version"], bytes.fromhex(boxes["recovery_slot"]["sealed"]))
    return {
        "format_version": crypto["format_version"],
        "note": "Khóa là mẫu đếm, chỉ dùng cho kiểm thử.",
        "vault_scope": vault.hex(),
        "password": crypto["password"]["password"],
        "recovery": crypto["recovery"]["display"],
        "device_id": boxes["device_slot"]["subject"],
        "device_wrap_key": boxes["device_slot"]["key"],
        "file_id": file_id.hex(),
        "metadata": metadata.hex(),
        "metadata_plaintext": name.hex(),
        "key_rings": [
            {
                "name": "all_slots",
                "versions": [device[0], password[0], recovery[0]],
                "ring": key_ring(vault_id, epoch, wrapped, [device, password, recovery]).hex(),
            },
            {
                # Gỡ khe thiết bị: phiên bản vẫn tăng, độ dài 0.
                "name": "device_slot_removed",
                "versions": [2, password[0], recovery[0]],
                "ring": key_ring(vault_id, epoch, wrapped, [(2, b""), password, recovery]).hex(),
            },
        ],
    }


def main():
    text = json.dumps(generate(), ensure_ascii=False, indent=2) + "\n"
    if sys.argv[1:] == ["--check"]:
        if OUTPUT.read_text(encoding="utf-8") != text:
            sys.exit(f"{OUTPUT.name} khác bản sinh lại từ đặc tả")
        print(f"{OUTPUT.name}: khớp")
    elif not sys.argv[1:]:
        OUTPUT.write_text(text, encoding="utf-8")
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
