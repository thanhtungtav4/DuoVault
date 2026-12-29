# Vector kiểm thử

Vector cho mọi primitive và định dạng (spec §4.3, §14.1; security-rules §1.10). Cùng một bộ vector chạy trên Rust, iOS và Android.

Vector của định dạng v1 chính thức được thêm ở Giai đoạn 2 (cổng G2).

## Ứng viên v1, chạy trên Rust, iOS và Android

`vault-crypto-v1.json` dùng cho `core/vault-crypto` ([đặc tả](../../docs/design-notes/vault-crypto-v1-candidate.md)). Tệp do `generate_vault_crypto_v1.py` sinh ra, một bản cài đặt Python không gọi mã Rust; không sửa tay. Khóa đều là mẫu đếm.

```bash
python3 core/test-vectors/generate_vault_crypto_v1.py --check
```

`vault-store-v1.json` là tệp `keys` (`DVKR`) của `core/vault-store` ([ghi chú](../../docs/design-notes/vault-store.md)), do `generate_vault_store_v1.py` ghép từ các khe của tệp trên. Hai ca: đủ ba khe, và đã gỡ khe thiết bị.

Workflow `core-crypto-mobile` chạy bộ này trên iOS simulator và Android emulator.

`external-primitives.json` là vector công bố (RFC, bản nháp IETF) cho từng thuật toán mà lõi dùng, gõ lại từ nguồn ghi trong tệp; không sinh từ mã của dự án.

Job Rust của CI chạy `--check` cho mọi bộ sinh; `requirements.txt` ghim gói Python theo mã băm.

## Chỉ server, chỉ chạy trên Rust

Hàm băm có khóa của server không có trong bản di động (ADR-0014, Q6), nên hai tệp này không chạy trên iOS/Android. Ngoại lệ này đã ghi ở security-rules §1 mục 10 (CTO chốt 26/12/2026).

| Tệp | Nội dung |
|---|---|
| `rfc4231-hmac-sha256.json` | Bảy ca HMAC-SHA-256 của RFC 4231 §4; ca 5 cắt còn 128 bit |
| `server-digest-v1.json` | Cách tách miền và ghép trường của `core/server-digest`, tính độc lập bằng `hmac` của Python. Khóa là mẫu đếm, không dùng ở đâu khác |

Synthetic signed-digest regression: `generate_check_digest_fixture.py --check` checks the separate tiny backup/object files derived from the existing public v1 fixture using its independent generator; the alternate object is authenticated with the same synthetic context/key and distinct salt/prefix but does not match the signed digest. No production data or original vector changes.
