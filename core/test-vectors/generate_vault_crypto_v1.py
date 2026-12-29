#!/usr/bin/env python3
"""Sinh lại vault-crypto-v1.json từ đặc tả, không gọi mã Rust.

Mục đích là một bản cài đặt thứ hai: hai bên cùng ra một chuỗi byte thì đặc tả
trong docs/design-notes/vault-crypto-v1-candidate.md đủ rõ và Rust làm đúng.
Mọi khóa ở đây là mẫu đếm. Mã này chỉ để kiểm thử, không hằng thời gian.

    python3 core/test-vectors/generate_vault_crypto_v1.py --check

Cần gói `cryptography` từ 44 (Argon2id) dựng với OpenSSL 3.2 trở lên.
"""

import hashlib
import hmac
import json
import struct
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

OUTPUT = Path(__file__).with_name("vault-crypto-v1.json")
VERSION = 0x8001
VAULT, SPACE = 1, 2


def u16(n):
    return n.to_bytes(2, "big")


def u32(n):
    return n.to_bytes(4, "big")


def u64(n):
    return n.to_bytes(8, "big")


def sha256(*parts):
    return hashlib.sha256(b"".join(parts)).digest()


def pattern(start, length):
    """Khóa/salt mẫu: các byte đếm tăng dần từ `start`."""
    return bytes((start + i) & 0xFF for i in range(length))


def begin(magic, suite):
    return magic + u16(VERSION) + u16(suite)


# --- HKDF-SHA256 (RFC 5869) và HChaCha20 ---------------------------------


def extract(salt, ikm):
    return hmac.digest(salt or bytes(32), ikm, "sha256")


def expand(prk, info, length):
    out = block = b""
    counter = 1
    while len(out) < length:
        block = hmac.digest(prk, block + info + bytes([counter]), "sha256")
        out += block
        counter += 1
    return out[:length]


def quarter(s, a, b, c, d):
    for x, y, z, r in ((a, b, d, 16), (c, d, b, 12), (a, b, d, 8), (c, d, b, 7)):
        s[x] = (s[x] + s[y]) & 0xFFFFFFFF
        v = s[z] ^ s[x]
        s[z] = ((v << r) | (v >> (32 - r))) & 0xFFFFFFFF


def hchacha20(key, nonce16):
    s = list(struct.unpack("<16I", b"expand 32-byte k" + key + nonce16))
    for _ in range(10):
        quarter(s, 0, 4, 8, 12)
        quarter(s, 1, 5, 9, 13)
        quarter(s, 2, 6, 10, 14)
        quarter(s, 3, 7, 11, 15)
        quarter(s, 0, 5, 10, 15)
        quarter(s, 1, 6, 11, 12)
        quarter(s, 2, 7, 8, 13)
        quarter(s, 3, 4, 9, 14)
    return struct.pack("<8I", *s[:4], *s[12:])


def xchacha_seal(key, nonce24, plaintext, aad):
    subkey = hchacha20(key, nonce24[:16])
    return ChaCha20Poly1305(subkey).encrypt(bytes(4) + nonce24[16:], plaintext, aad)


# --- ML-KEM-768 (FIPS 203) và X-Wing (draft-connolly-cfrg-xwing-kem-06) ---

Q, N, K = 3329, 256, 3


def bitrev7(i):
    return int(f"{i:07b}"[::-1], 2)


ZETAS = [pow(17, bitrev7(i), Q) for i in range(128)]
GAMMAS = [pow(17, 2 * bitrev7(i) + 1, Q) for i in range(128)]


def ntt(f):
    f, i, length = list(f), 1, 128
    while length >= 2:
        for start in range(0, N, 2 * length):
            for j in range(start, start + length):
                t = ZETAS[i] * f[j + length] % Q
                f[j], f[j + length] = (f[j] + t) % Q, (f[j] - t) % Q
            i += 1
        length //= 2
    return f


def ntt_inverse(f):
    f, i, length = list(f), 127, 2
    while length <= 128:
        for start in range(0, N, 2 * length):
            for j in range(start, start + length):
                t = f[j]
                f[j] = (t + f[j + length]) % Q
                f[j + length] = ZETAS[i] * (f[j + length] - t) % Q
            i -= 1
        length *= 2
    return [x * 3303 % Q for x in f]


def multiply(f, g):
    out = []
    for i in range(128):
        a0, a1, b0, b1 = f[2 * i], f[2 * i + 1], g[2 * i], g[2 * i + 1]
        out += [(a0 * b0 + a1 * b1 * GAMMAS[i]) % Q, (a0 * b1 + a1 * b0) % Q]
    return out


def add(f, g):
    return [(a + b) % Q for a, b in zip(f, g)]


def dot(row, column):
    total = [0] * N
    for f, g in zip(row, column):
        total = add(total, multiply(f, g))
    return total


def pack(values, bits):
    return sum(v << (bits * i) for i, v in enumerate(values)).to_bytes(32 * bits, "little")


def unpack(data, bits):
    n = int.from_bytes(data, "little")
    return [n >> (bits * i) & ((1 << bits) - 1) for i in range(N)]


def compress(f, bits):
    return [((x << (bits + 1)) + Q) // (2 * Q) % (1 << bits) for x in f]


def sample_uniform(rho, j, i):
    stream = hashlib.shake_128(rho + bytes([j, i])).digest(3 * 800)
    out = []
    for a, b, c in zip(*[iter(stream)] * 3):
        for d in (a + 256 * (b % 16), b // 16 + 16 * c):
            if d < Q and len(out) < N:
                out.append(d)
    assert len(out) == N
    return out


def sample_noise(seed, counter):  # eta = 2
    n = int.from_bytes(hashlib.shake_256(seed + bytes([counter])).digest(128), "little")
    bit = lambda k: n >> k & 1  # noqa: E731
    return [
        (bit(4 * i) + bit(4 * i + 1) - bit(4 * i + 2) - bit(4 * i + 3)) % Q for i in range(N)
    ]


def matrix(rho):
    return [[sample_uniform(rho, j, i) for j in range(K)] for i in range(K)]


def mlkem_public(d):
    g = hashlib.sha3_512(d + bytes([K])).digest()
    rho, sigma = g[:32], g[32:]
    s = [ntt(sample_noise(sigma, i)) for i in range(K)]
    e = [ntt(sample_noise(sigma, K + i)) for i in range(K)]
    t = [add(dot(row, s), noise) for row, noise in zip(matrix(rho), e)]
    return b"".join(pack(f, 12) for f in t) + rho


def mlkem_encapsulate(public, m):
    g = hashlib.sha3_512(m + hashlib.sha3_256(public).digest()).digest()
    shared, r = g[:32], g[32:]
    t = [unpack(public[384 * i : 384 * (i + 1)], 12) for i in range(K)]
    a = matrix(public[1152:])
    y = [ntt(sample_noise(r, i)) for i in range(K)]
    e1 = [sample_noise(r, K + i) for i in range(K)]
    e2 = sample_noise(r, 2 * K)
    u = [add(ntt_inverse(dot([a[j][i] for j in range(K)], y)), e1[i]) for i in range(K)]
    mu = [bit * 1665 for bit in unpack(m, 1)]
    v = add(add(ntt_inverse(dot(t, y)), e2), mu)
    ciphertext = b"".join(pack(compress(f, 10), 10) for f in u) + pack(compress(v, 4), 4)
    return shared, ciphertext


def x25519_public(secret):
    key = X25519PrivateKey.from_private_bytes(secret).public_key()
    return key.public_bytes(Encoding.Raw, PublicFormat.Raw)


def x25519(secret, public):
    key = X25519PrivateKey.from_private_bytes(secret)
    return key.exchange(X25519PublicKey.from_public_bytes(public))


def xwing_public(seed):
    expanded = hashlib.shake_256(seed).digest(96)
    return mlkem_public(expanded[:32]) + x25519_public(expanded[64:])


def xwing_encapsulate(public, randomness):
    mlkem, curve = public[:1184], public[1184:]
    shared_m, ciphertext_m = mlkem_encapsulate(mlkem, randomness[:32])
    ephemeral = randomness[32:]
    ciphertext_x = x25519_public(ephemeral)
    shared_x = x25519(ephemeral, curve)
    shared = hashlib.sha3_256(shared_m + shared_x + ciphertext_x + curve + b"\\.//^\\").digest()
    return shared, ciphertext_m + ciphertext_x


# --- HPKE (RFC 9180) Base, KDF HKDF-SHA256, AEAD ChaCha20-Poly1305 --------

KEM_ID, KDF_ID, AEAD_ID = 0x647A, 0x0001, 0x0003
HPKE_SUITE = b"HPKE" + u16(KEM_ID) + u16(KDF_ID) + u16(AEAD_ID)


def derive_kem_public(ikm):
    """DeriveKeyPair của draft-ietf-hpke-pq: SHAKE256.LabeledDerive."""
    label = b"DeriveKeyPair"
    suite = b"KEM" + u16(KEM_ID)
    message = ikm + b"HPKE-v1" + suite + u16(len(label)) + label + u16(32)
    return xwing_public(hashlib.shake_256(message).digest(32))


def labeled_extract(salt, label, ikm):
    return extract(salt, b"HPKE-v1" + HPKE_SUITE + label + ikm)


def labeled_expand(prk, label, info, length):
    return expand(prk, u16(length) + b"HPKE-v1" + HPKE_SUITE + label + info, length)


def hpke_context(public, info, randomness):
    shared, encapsulated = xwing_encapsulate(public, randomness)
    context = (
        b"\0"
        + labeled_extract(b"", b"psk_id_hash", b"")
        + labeled_extract(b"", b"info_hash", info)
    )
    return encapsulated, labeled_extract(shared, b"secret", b""), context


def hpke_export(public, info, randomness):
    """SendExport với exporter_context rỗng, 32 byte."""
    encapsulated, secret, context = hpke_context(public, info, randomness)
    exporter = labeled_expand(secret, b"exp", context, 32)
    return encapsulated, labeled_expand(exporter, b"sec", b"", 32)


def hpke_seal(public, info, plaintext, randomness):
    encapsulated, secret, context = hpke_context(public, info, randomness)
    key = labeled_expand(secret, b"key", context, 32)
    nonce = labeled_expand(secret, b"base_nonce", context, 12)
    return encapsulated, ChaCha20Poly1305(key).encrypt(nonce, plaintext, b"")


# --- Noise_NNpsk0_25519_ChaChaPoly_SHA256 (Noise rev 34) ------------------


class Noise:
    """Hai bên dùng chung một trạng thái: sau tin 1 và tin 2 chúng bằng nhau."""

    def __init__(self, prologue, psk):
        self.h = self.ck = sha256(b"Noise_NNpsk0_25519_ChaChaPoly_SHA256")
        self.mix_hash(prologue)
        self.ck, temp, self.k = self.hkdf(psk, 3)
        self.mix_hash(temp)
        self.n = 0

    def hkdf(self, ikm, count):
        okm = expand(extract(self.ck, ikm), b"", 32 * count)
        return [okm[i : i + 32] for i in range(0, len(okm), 32)]

    def mix_hash(self, data):
        self.h = sha256(self.h, data)

    def mix_key(self, ikm):
        self.ck, self.k = self.hkdf(ikm, 2)
        self.n = 0

    def message(self, ephemeral_public, shared=None, payload=b""):
        """Token e (chế độ psk trộn cả vào khóa), tùy chọn ee, rồi nội dung."""
        self.mix_hash(ephemeral_public)
        self.mix_key(ephemeral_public)
        if shared is not None:
            self.mix_key(shared)
        sealed = noise_encrypt(self.k, self.n, payload, self.h)
        self.mix_hash(sealed)
        self.n += 1
        return ephemeral_public + sealed

    def split(self):
        return self.hkdf(b"", 2)


def noise_encrypt(key, counter, plaintext, aad):
    nonce = bytes(4) + counter.to_bytes(8, "little")
    return ChaCha20Poly1305(key).encrypt(nonce, plaintext, aad)


# --- Định dạng DuetVault --------------------------------------------------


def scope(kind, container, epoch):
    return bytes([kind]) + container + u64(epoch)


def file_context(where, file_id, version, kind):
    return where + file_id + u64(version) + bytes([kind])


def padme(length):
    e = length.bit_length() - 1
    s = e.bit_length()
    mask = (1 << (e - s)) - 1
    return (length + mask) & ~mask


def content(length):
    return bytes((i * 31 ^ i >> 8 ^ i >> 16) & 0xFF for i in range(length))


def encrypt_file(suite, chunk_log2, context, key, salt, prefix, plaintext):
    prefix_len = {1: 7, 2: 19}[suite]
    fields = begin(b"DVFC", suite) + bytes([chunk_log2, 0]) + context
    fields += salt + prefix[:prefix_len].ljust(19, b"\0")
    okm = expand(extract(salt, key), b"duetvault/file/v1/key\0" + fields, 64)
    header = fields + okm[32:]
    inner = u64(len(plaintext)) + plaintext
    inner = inner.ljust(padme(len(inner)), b"\0")
    size = 1 << chunk_log2
    chunks = [inner[i : i + size] for i in range(0, len(inner), size)]
    aad = b"duetvault/file/v1/chunk\0" + header
    out = header
    for index, chunk in enumerate(chunks):
        nonce = prefix[:prefix_len] + u32(index) + bytes([index == len(chunks) - 1])
        if suite == 1:
            out += AESGCM(okm[:32]).encrypt(nonce, chunk, aad)
        else:
            out += xchacha_seal(okm[:32], nonce, chunk, aad)
    return out


def seal(key, purpose, where, subject, version, bound, plaintext, salt, nonce):
    fields = begin(b"DVSB", 1) + bytes([purpose]) + where + subject + u64(version) + salt + nonce
    info = b"duetvault/sealed/v1/key\0" + fields + u64(len(bound)) + bound
    okm = expand(extract(salt, key), info, 64)
    header = fields + okm[32:]
    return header + xchacha_seal(okm[:32], nonce, plaintext, b"duetvault/sealed/v1/box\0" + header)


def recovery_display(key):
    data = key + sha256(b"duetvault/recovery-key/v1/checksum\0", key)[:3]
    number = int.from_bytes(data, "big")
    alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
    text = "".join(alphabet[number >> (5 * i) & 31] for i in reversed(range(56)))
    return "-".join(text[i : i + 4] for i in range(0, 56, 4))


class Device:
    def __init__(self, device_id, signing_seed, kem_seed):
        self.id, self.signing_seed, self.kem_seed = device_id, signing_seed, kem_seed
        self.signing = Ed25519PrivateKey.from_private_bytes(signing_seed)
        self.kem_public = derive_kem_public(kem_seed)
        verifying = self.signing.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.public = begin(b"DVPK", 1) + device_id + verifying + self.kem_public
        self.fingerprint = sha256(b"duetvault/device/v1/fingerprint\0", self.public)


def grant(granter, recipient, where, membership_version, key, randomness):
    header = begin(b"DVGR", 1) + where + u64(membership_version)
    header += granter.id + recipient.id + recipient.fingerprint
    info = b"duetvault/grant/v1/hpke\0" + header
    encapsulated, sealed = hpke_seal(recipient.kem_public, info, key, randomness)
    signed = header + encapsulated + sealed
    return signed + granter.signing.sign(b"duetvault/grant/v1/sign\0" + signed)


def manifest(signer, where, sequence, policy, membership, created_at, previous, entries):
    body = b"".join(entries)
    head = begin(b"DVMF", 1) + where + u64(sequence) + u64(policy) + u64(membership)
    head += u64(created_at) + previous + signer.id + u32(len(entries))
    head += sha256(b"duetvault/manifest/v1/entries\0", body)
    signature = signer.signing.sign(b"duetvault/manifest/v1/sign\0" + head)
    return head + signature + body, sha256(b"duetvault/manifest/v1/head\0", head)


def move_vault(source, destination, vault, vault_key, wrapped_metadata, signed, head_hash, total):
    """Python đóng vai máy cũ; Rust đóng vai máy mới với khóa tạm cố định."""
    p = b"duetvault/pairing/v1/"
    transfer_id, expires_at = b"\x05" * 16, 1_800_000_900
    qr_secret, kem_seed = pattern(0x12, 32), pattern(0x13, 32)
    kem_public = derive_kem_public(kem_seed)
    code_nonce = pattern(0x1C, 32)
    offer = begin(b"DVPO", 1) + transfer_id + u64(expires_at) + sha256(p + b"commit\0", code_nonce)
    offer += destination.public + kem_public
    offer += destination.signing.sign(p + b"offer\0" + offer)
    offer_hash = sha256(p + b"offer-hash\0", offer)
    qr = begin(b"DVQR", 1) + transfer_id + offer_hash + qr_secret

    encapsulated, shared = hpke_export(kem_public, p + b"kem\0" + offer_hash, pattern(0x14, 64))
    psk = expand(extract(qr_secret, shared), p + b"psk\0" + offer_hash + encapsulated, 32)
    noise = Noise(p + b"prologue\0" + offer_hash + encapsulated, psk)
    ephemeral, reply_ephemeral = pattern(0x15, 32), pattern(0x16, 32)
    first = begin(b"DVP1", 1) + encapsulated + noise.message(x25519_public(ephemeral))
    reply_public = x25519_public(reply_ephemeral)
    reply = begin(b"DVP2", 1) + noise.message(
        reply_public, x25519(ephemeral, reply_public), code_nonce
    )
    number = int.from_bytes(sha256(p + b"code\0", offer_hash + first + code_nonce)[:8], "big")
    number %= 100_000_000
    code = f"{number // 10_000:04} {number % 10_000:04}"

    anchor = begin(b"DVAN", 1) + vault + u64(1) + u64(1) + u64(1) + head_hash
    terms = begin(b"DVTT", 1) + transfer_id + noise.h + destination.fingerprint + anchor
    terms += u32(1) + u64(total)
    transfer_key = pattern(0x17, 32)
    body = transfer_key + terms + source.public
    body += source.signing.sign(p + b"source\0" + noise.h + body)
    final = begin(b"DVP3", 1) + noise_encrypt(noise.split()[0], 0, body, b"")
    package = seal(
        transfer_key,
        8,
        vault,
        transfer_id,
        1,
        terms,
        vault_key + wrapped_metadata + source.public + signed,
        pattern(0x18, 32),
        pattern(0x19, 24),
    )
    receipt = begin(b"DVRC", 1) + sha256(b"duetvault/transfer/v1/terms\0", terms)
    receipt += destination.signing.sign(b"duetvault/transfer/v1/receipt\0" + receipt)
    return {
        "transfer_id": transfer_id.hex(),
        "expires_at": expires_at,
        "qr_secret": qr_secret.hex(),
        "code_nonce": code_nonce.hex(),
        "offer_kem_seed": kem_seed.hex(),
        "reply_ephemeral": reply_ephemeral.hex(),
        "offer": offer.hex(),
        "qr": qr.hex(),
        "first": first.hex(),
        "reply": reply.hex(),
        "code": code,
        "final": final.hex(),
        "terms": terms.hex(),
        "package": package.hex(),
        "receipt": receipt.hex(),
    }


def backup(vault, vault_key, version, created_at, password, recovery, content_bytes):
    header = begin(b"DVBK", 1) + vault + u64(version) + u64(created_at)
    header += u64(password[0]) + u64(recovery[0]) + password[1] + recovery[1]
    return header + seal(
        vault_key,
        10,
        vault,
        vault[1:17],
        version,
        header,
        content_bytes,
        pattern(0x1A, 32),
        pattern(0x1B, 24),
    )


def generate():
    vault = scope(VAULT, b"\x09" * 16, 1)
    space = scope(SPACE, b"\x07" * 16, 3)
    container_key = pattern(0x40, 32)
    file_key = pattern(0x00, 32)
    file_id = b"\x11" * 16
    context = file_context(space, file_id, 2, 1)

    files = []
    for suite in (1, 2):
        for chunk_log2, length in ((16, 0), (16, 13), (16, 65536), (16, 200_000), (17, 140_000)):
            salt, prefix = pattern(0x80 + length % 7, 32), pattern(0xC0 + suite, 19)
            data = encrypt_file(
                suite, chunk_log2, context, file_key, salt, prefix, content(length)
            )
            case = {
                "suite": suite,
                "chunk_log2": chunk_log2,
                "content_len": length,
                "key": file_key.hex(),
                "salt": salt.hex(),
                "nonce_prefix": prefix.hex(),
                "encrypted_len": len(data),
                "encrypted_sha256": sha256(data).hex(),
                "header": data[:143].hex(),
            }
            if length < 100:
                case["encrypted"] = data.hex()
            files.append(case)

    sealed = []

    def box(name, key, purpose, where, subject, version, bound, plaintext):
        salt, nonce = pattern(0x10 * purpose, 32), pattern(0x10 * purpose + 5, 24)
        data = seal(key, purpose, where, subject, version, bound, plaintext, salt, nonce)
        sealed.append(
            {
                "name": name,
                "key": key.hex(),
                "purpose": purpose,
                "subject": subject.hex(),
                "version": version,
                "bound": bound.hex(),
                "plaintext": plaintext.hex(),
                "salt": salt.hex(),
                "nonce": nonce.hex(),
                "sealed": data.hex(),
            }
        )
        return data

    owner = Device(b"\x01" * 16, pattern(0x21, 32), pattern(0x31, 32))
    member = Device(b"\x02" * 16, pattern(0x22, 32), pattern(0x32, 32))
    vault_key, wrap_key, metadata_key = pattern(0x50, 32), pattern(0x60, 32), pattern(0x70, 32)
    recovery_key = pattern(0xA0, 32)
    vault_id = vault[1:17]

    wrapped_file = box("file_key", container_key, 1, space, file_id, 2, b"\x01", file_key)
    box("metadata_key", container_key, 2, space, space[1:17], 3, b"", metadata_key)
    name = "ảnh giả.jpg".encode()
    padded = (u32(len(name)) + name).ljust(256, b"\0")
    metadata = box("metadata", metadata_key, 3, space, file_id, 2, b"\x01", padded)
    recovery_slot = box("recovery_slot", recovery_key, 5, vault, vault_id, 4, b"", vault_key)
    box("device_slot", wrap_key, 6, vault, owner.id, 1, b"", vault_key)
    identity = owner.signing_seed + owner.kem_seed + owner.kem_public
    box("device_identity", wrap_key, 7, scope(VAULT, owner.id, 1), owner.id, 1, b"", identity)

    password, cost, salt = "tiếng Việt giả", (19456, 2, 1), pattern(0xB0, 16)
    header = begin(b"DVPS", 1) + b"".join(map(u32, cost)) + salt
    kek = Argon2id(
        salt=salt, length=32, iterations=cost[1], lanes=cost[2], memory_cost=cost[0]
    ).derive(password.encode())
    password_slot = header + seal(
        kek, 4, vault, vault_id, 6, header, vault_key, pattern(0x41, 32), pattern(0x46, 24)
    )

    data = encrypt_file(1, 16, context, file_key, pattern(1, 32), pattern(2, 19), content(13))
    entry = context + u64(len(data)) + sha256(data) + wrapped_file + u32(len(metadata)) + metadata
    first, first_hash = manifest(owner, space, 1, 5, 6, 1_800_000_000, bytes(32), [entry])
    second, second_hash = manifest(owner, space, 2, 5, 7, 1_800_000_060, first_hash, [])
    anchor = begin(b"DVAN", 1) + space + u64(2) + u64(5) + u64(7) + second_hash

    vault_file = file_context(vault, b"\x12" * 16, 1, 1)
    vault_object = encrypt_file(
        2, 16, vault_file, file_key, pattern(3, 32), pattern(4, 19), content(13)
    )
    wrapped_file = seal(
        vault_key, 1, vault, b"\x12" * 16, 1, b"\x01", file_key, pattern(5, 32), pattern(6, 24)
    )
    wrapped_metadata = seal(
        vault_key, 2, vault, vault_id, 1, b"", metadata_key, pattern(7, 32), pattern(8, 24)
    )
    metadata = seal(
        metadata_key, 3, vault, b"\x12" * 16, 1, b"\x01", padded, pattern(9, 32), pattern(10, 24)
    )
    entry = vault_file + u64(len(vault_object)) + sha256(vault_object) + wrapped_file
    entry += u32(len(metadata)) + metadata
    signed, signed_hash = manifest(owner, vault, 1, 1, 1, 1_800_000_000, bytes(32), [entry])
    move = move_vault(
        owner,
        member,
        vault,
        vault_key,
        wrapped_metadata,
        signed,
        signed_hash,
        len(vault_object),
    )
    saved = backup(
        vault,
        vault_key,
        9,
        1_800_000_120,
        (6, password_slot),
        (4, recovery_slot),
        wrapped_metadata + owner.public + signed,
    )

    return {
        "format_version": VERSION,
        "note": "Khóa là mẫu đếm, chỉ dùng cho kiểm thử. Nội dung: byte thứ i là "
        "(31*i ^ i>>8 ^ i>>16) mod 256.",
        "space_scope": space.hex(),
        "vault_scope": vault.hex(),
        "file_context": context.hex(),
        "files": files,
        "sealed": sealed,
        "recovery": {"key": recovery_key.hex(), "display": recovery_display(recovery_key)},
        "password": {
            "password": password,
            "slot_version": 6,
            "slot": password_slot.hex(),
            "vault_key": vault_key.hex(),
        },
        "devices": [
            {
                "id": d.id.hex(),
                "signing_seed": d.signing_seed.hex(),
                "kem_seed": d.kem_seed.hex(),
                "public": d.public.hex(),
                "fingerprint": d.fingerprint.hex(),
            }
            for d in (owner, member)
        ],
        "grant": {
            "space_key": container_key.hex(),
            "membership_version": 8,
            "grant": grant(owner, member, space, 8, container_key, pattern(0xD0, 64)).hex(),
        },
        "manifests": [
            {"manifest": first.hex(), "head_hash": first_hash.hex()},
            {"manifest": second.hex(), "head_hash": second_hash.hex()},
        ],
        "anchor": anchor.hex(),
        "vault_object": vault_object.hex(),
        "transfer": move,
        "backup": {"version": 9, "created_at": 1_800_000_120, "head": saved.hex()},
    }


def check_published_xwing():
    """Vector đầu của draft-connolly-cfrg-xwing-kem-06, phụ lục C.

    Hạt giống là 96 byte đầu của SHAKE128 rỗng. Neo phần tự viết của tệp này (và
    qua nó là Rust, vốn phải ra cùng byte) vào một nguồn ngoài dự án."""
    stream = hashlib.shake_128(b"").digest(96)
    shared, _ = xwing_encapsulate(xwing_public(stream[:32]), stream[32:])
    expected = "d2df0522128f09dd8e2c92b1e905c793d8f57a54c3da25861f10bf4ca613e384"
    if shared.hex() != expected:
        sys.exit("X-Wing khác vector công bố")


def main():
    check_published_xwing()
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
