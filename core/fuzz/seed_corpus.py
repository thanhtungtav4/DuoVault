#!/usr/bin/env python3
"""Generate only fake public vector corpus; no artifacts are checked in."""
import argparse
import json
from pathlib import Path

parser = argparse.ArgumentParser()
parser.add_argument("destination", type=Path)
args = parser.parse_args()
root = Path(__file__).resolve().parents[1]
v = json.loads((root / "test-vectors/vault-crypto-v1.json").read_text())

def emit(target, name, data):
    directory = args.destination / target
    directory.mkdir(parents=True, exist_ok=True)
    (directory / name).write_bytes(data)

def seed(target, tag, name, text):
    emit(target, name, bytes([tag]) + bytes.fromhex(text))

for tag, name, text in [(0,"anchor",v["anchor"]),(1,"identity",v["devices"][0]["public"]),(2,"terms",v["transfer"]["terms"]),(4,"backup",v["backup"]["head"]),(5,"offer",v["transfer"]["offer"])]:
    seed("parser",tag,name,text)
emit("parser","recovery_text",b"\x03"+v["recovery"]["display"].encode())
sealed = {x["name"]:x["sealed"] for x in v["sealed"]}
for tag, name, text in [(0,"recovery",sealed["recovery_slot"]),(1,"device",sealed["device_slot"]),(2,"device_identity",sealed["device_identity"]),(3,"backup",v["backup"]["head"]),(4,"password",v["password"]["slot"]),(5,"object",v["vault_object"])]:
    seed("unseal",tag,name,text)
# High-bit structured seeds start with the actual authenticated vault entry.
emit("unseal","wrapped_file",b"\x86")
emit("unseal","metadata",b"\x87")
for i,m in enumerate(v["manifests"]): seed("manifest",0,f"signed_{i}",m["manifest"])
emit("manifest","structured",b"\x01\x05\x08")
emit("manifest","duplicate",b"\x03")
for name, data in {"first": [4,0,0], "advance":[0,1,0], "replay":[1,1,0], "rollback":[1,0,0], "fork":[1,3,0], "gap":[0,2,0], "through_link":[0,2,0,1], "wrong_scope":[0,1,2], "epoch_floor":[0,1,1],"unanchored_link":[4,2,0,1]}.items():
    emit("rollback",name,bytes(data))
# Gói có phần ngẫu nhiên: corpus chỉ mang chỉ dẫn sửa (xem `edited` trong src/lib.rs).
for suffix, edits in [("", b""), ("_one_bit", b"\0\0\0\1")]:
    emit("grant", "one_bit" if edits else "intact", b"\0" + edits)
    for tag, name in enumerate(["qr", "first", "reply", "final", "package", "receipt", "incoming"]):
        emit("transfer", name + suffix, bytes([tag]) + edits)
# Tệp khóa của két, bỏ mã băm cuối: target tự tính lại.
for ring in json.loads((root / "test-vectors/vault-store-v1.json").read_text())["key_rings"]:
    emit("ring", ring["name"], bytes.fromhex(ring["ring"])[:-32])
