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

### Vector giao thức bên ngoài và đối chiếu chéo

- `external-noise.json`: **vector liên vận công bố**, đúng một record
  `Noise_NNpsk0_25519_ChaChaPoly_SHA256` của bản cài đặt Haskell độc lập
  [Cacophony, commit 8ee9d41e34a1a596cfa3ab12aa4069ff87dc1247](https://github.com/haskell-cryptography/cacophony/blob/8ee9d41e34a1a596cfa3ab12aa4069ff87dc1247/vectors/cacophony.txt)
  ([record nguồn](https://raw.githubusercontent.com/haskell-cryptography/cacophony/8ee9d41/vectors/cacophony.txt),
  dòng 9002–9037 tính từ 0). Đối chiếu mọi trường JSON của record nguồn
  với bản mirror [Snow 0.10.3, commit 5916408bb44b1039dcaeb40cea08fd56fc0265b7](https://github.com/mcginty/snow/blob/5916408bb44b1039dcaeb40cea08fd56fc0265b7/tests/vectors/cacophony.txt),
  trong cache crate đã ghim; cả hai record bằng nhau. SHA-256 của record
  canonical JSON (sort keys, không whitespace):
  `5bd5afa1e9b1e4a7b13c56415f3cb57e9b43cf56c8f360dba8f5eef6ea8fab14`;
  SHA-256 của toàn bộ mirror:
  `3bde7c09a6f349ee11c825c50fcc02649f8f02a47c857a459206b357f9386cae`.
  Không tính được SHA-256 toàn tệp upstream qua mạng tại máy Mac;
  không đồng nhất mã băm toàn tệp mirror với upstream. Bản tệp được lưu
  ở đây SHA-256
  `ffdaca65088ee5f25df0e494e0f1b62ea515b2a8a53322413275e4fb87e78e99`.
  Nguồn định nghĩa protocol: [Noise Framework revision 34](https://noiseprotocol.org/noise.html).
  Test trực tiếp Snow, hai thông điệp handshake, bốn thông điệp transport
  xen kẽ, handshake hash hai phía. Đây không phải vector của lớp DVP1/DVP2/DVP3;
  lớp định dạng đã có test độc lập trong `vault-crypto-v1.json`.

- `protocol-cross-comparison.json`: **đối chiếu chéo, không phải vector công bố/KAT**.
  Chưa tìm được vector công bố khớp đầy đủ HPKE Base + XWingDraft06
  (KEM 0x647a) + HKDF-SHA256 (0x0001) + ChaCha20Poly1305 (0x0003).
  [RFC 9180](https://www.rfc-editor.org/rfc/rfc9180.html) Appendix A không dùng
  X-Wing; [draft-ietf-hpke-pq-05](https://datatracker.ietf.org/doc/html/draft-ietf-hpke-pq-05)
  dùng bộ PQ khác, không thay thế suite thực tế. Vector [draft-connolly-cfrg-xwing-kem-06
  Appendix C](https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem-06#appendix-C)
  được kiểm bởi hàm hiện có `check_published_xwing` (KEM, không phải toàn HPKE).
  Chưa tìm được vector độc lập công bố khớp STREAM-BE32 cho cả hai AEAD
  AES-256-GCM, XChaCha20-Poly1305. Nguồn thiết kế
  [STREAM, IACR ePrint 2015/189](https://eprint.iacr.org/2015/189.pdf);
  quy ước counter BE32 + byte cờ cuối của thư viện đang dùng
  [aead-stream 0.6.0, commit f042e9cf40b5a5c32f87a52e346e9be1e058bc43](https://github.com/RustCrypto/AEADs/blob/f042e9cf40b5a5c32f87a52e346e9be1e058bc43/aead-stream/src/lib.rs).
  Không lấy test của cùng thư viện làm bằng chứng độc lập.
  Tệp này dùng lại hàm của `generate_vault_crypto_v1.py` (gốc baea8c6,
  SHA-256 `68a9bcf59751f8b3dd005fc29e0b548a44138c23e6c471fe3345a1582d3482e8`),
  không gọi Rust, chạy xác nhận bằng cryptography 51.0.1/OpenSSL 4.1.1.
  Bộ sinh `generate_protocol_cross_comparison.py` SHA-256
  `a216d24713c2f0c445309c23049297effd2abff0863580b3a417855c40fce65d`.
  Tệp kết quả SHA-256
  `858e480dd18c1fc98c0341d63280b2a09355ea0b17cf7bbf1b537e04addb0da8`.
  Test dùng constructor HPKE thực tế để đối chiếu public key, mở bản mã
  Python và exporter; STREAM dùng trực tiếp hai StreamBE32 thực tế với
  các record độc lập có counter/cờ cuối/AAD. Đây là so sánh primitive
  bổ sung, không chứng minh toàn bộ giao thức hay khóa định dạng.

Cả hai tệp là dữ liệu giả công khai, được nhúng trong các unit test
`protocol_vectors` từ cùng một nguồn trên host và mobile. Runner
`tools/mobile/verify_core_crypto.sh` phải thấy cả bốn test mới thực sự đạt
trên emulator/simulator; biên dịch host không thay được bằng chứng mobile.

```bash
python3 -B core/test-vectors/generate_protocol_cross_comparison.py --check
cargo test --locked --offline -p duovault-vault-crypto --lib protocol_vectors
```

## Chỉ server, chỉ chạy trên Rust

Hàm băm có khóa của server không có trong bản di động (ADR-0014, Q6), nên hai tệp này không chạy trên iOS/Android. Ngoại lệ này đã ghi ở security-rules §1 mục 10 (CTO chốt 26/12/2026).

| Tệp | Nội dung |
|---|---|
| `rfc4231-hmac-sha256.json` | Bảy ca HMAC-SHA-256 của RFC 4231 §4; ca 5 cắt còn 128 bit |
| `server-digest-v1.json` | Cách tách miền và ghép trường của `core/server-digest`, tính độc lập bằng `hmac` của Python. Khóa là mẫu đếm, không dùng ở đâu khác |

Synthetic signed-digest regression: `generate_check_digest_fixture.py --check` checks the separate tiny backup/object files derived from the existing public v1 fixture using its independent generator; the alternate object is authenticated with the same synthetic context/key and distinct salt/prefix but does not match the signed digest. No production data or original vector changes.
