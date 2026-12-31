# H5 — phạm vi vật liệu nghi lộ: kỳ vọng trước chạy

Đề xuất/kiểm thử trên core ứng viên, base `18bb643`, dữ liệu hoàn toàn giả.
Không khóa codec, không đóng G2/H5/H6. H5/CTO F3 ở
[security-rules](../standards/security-rules.md) mục 11 và
[quyết định CTO](../process/cto-decisions-2026-12-20.md) mục 7: khi nghi lộ
áp hợp các chiều chặt nhất; không đợi chứng minh đã lộ. Khi nói “không mở”,
đòi không đọc được **bytes thật dưới context đúng của đích**, không chỉ
đổi context của cùng blob để tạo lỗi sớm. Có ciphertext/slot/grant đã giữ
lại trong mỗi giả định; không suy quyền server/online từ khả năng offline.

## Bảng kỳ vọng viết trước khi chạy

| Vật liệu nghi lộ (độc lập) | Phạm vi phải mở/khả năng có thể làm | Không được suy ra hoặc phải từ chối | Đối chứng |
| --- | --- | --- | --- |
| Seed ký thiết bị Ed25519 | Chữ ký dưới signing identity bị lộ; có thể tạo chữ ký/catalog/grant mới với key do người ký chọn nơi caller vẫn tin key cũ. | Không giải HPKE tới KEM key độc lập, VMK, DEK, ciphertext; không ký dưới identity khác. Không chứng minh server cấp quyền cho chữ ký giả sau cut. | Source signature/manifest và grant thật; signer-only vs KEM-only cùng recipient. |
| Seed KEM X-Wing của thiết bị | Mở các grant **đã được mã hóa tới cùng KEM**, bao gồm epoch cũ hoặc mới nếu được cấp cho cùng KEM; mở file qua epoch key đó. | Grant đến KEM khác, epoch/space không có grant, private signing seed hoặc VMK độc lập. | Đổi context/fingerprint là lớp API; so secret thực của HPKE với đúng target header, không coi API từ chối nhầm scope là proof cô lập raw key. |
| Khóa bọc hardware DeviceWrapKey | Mở sealed device identity và mọi VMK slot đúng key đã giữ; nếu state chuyển được bọc dưới key đó thì cũng mở state. | Không mở các blob thật mã hóa dưới khóa wrap độc lập, VMK/vault/epoch mới không có slot tương ứng. Không tuyên bố hardware attestation. | Cùng vật liệu tái dùng ở scope khác có thể mở slot của scope đó; khác key phải không. |
| Space epoch key | Tất cả DEK/metadata được bọc dưới key ở đúng space/epoch, cả hai file/thumbnail. | Epoch trước/sau bằng key mới độc lập, space khác, VMK và file không thuộc key đã lộ. | Cùng một plaintext, các scope và object khác nhau; re-label raw key theo context đích vẫn không mở ciphertext dưới key độc lập. |
| DEK file | Exact tệp đã mã hóa với DEK, dù bản cũ được đối phương giữ; bản bọc lại DEK cũ vẫn mở nội dung cũ. | Tệp/phiên bản/epoch được mã hóa bằng DEK mới; không tự suy container/metadata key, tệp khác. | Cả hai suite; rewrap-vs-rotate với cùng plaintext, đúng context đích; không coi purge cục bộ xóa bản copy ngoài. |
| VMK | Mọi DEK/metadata và backup body dưới VMK đó, bản đã giữ trong cùng generation kể cả rewrap credential. | Vault khác/space key độc lập/VMK mới sau rotation; không suy mật khẩu gốc hoặc recovery key. | Mã hóa lại thật + fresh ID, VMK và DEK mới; bản cũ kẻ khác giữ vẫn đọc được bằng vật liệu cũ. |
| Mật khẩu két | Mọi slot/backup được tạo bằng đúng mật khẩu (bao gồm vault khác nếu tái dùng mật khẩu, kể cả salt khác). | Slot password khác, recovery/device-wrap/space key độc lập; đổi mật khẩu không thu hồi VMK/DEK đã giải. | Cũ/mới và vault khác, same-password reuse control. |
| Recovery key | Mọi slot/backup đã tạo với đúng recovery key, kể cả bản trước rotation và scope khác nếu key tái dùng. | Recovery key khác, password/hardware key độc lập, VMK/DEK generation mới nếu không có slot mới bọc cùng secret. | Đi qua RecoveryKey API thật và ciphertext. |
| Khóa bọc sao lưu | Nếu có vật liệu riêng: mở backup/body/VMK được bọc dưới nó, không backup khác khóa. **Base hiện mã `backup::create/open` dùng VMK trực tiếp cho Backup body**, chưa có kiểu independent BackupWrapKey: test VMK-as-backup-wrap, báo thiếu primitive riêng. | Không giả bằng một thuật toán mới hoặc khẳng định độc lập chưa được hiện thực. | Đúng backup body/trust scope, wrong independent VMK và bản cũ giữ lại. |
| Bí mật QR | Có thể scan đúng offer còn hạn và khởi tạo phiên của mình; biết QR không chứng minh identity người gửi. | Không tự mở honest reply/final/package từ phiên có ephemeral khác, offer/vault khác; không suy chứng minh xác suất SAS 8 chữ số. | Hai scan một offer, honest reply của scan A không nhận bởi B; đúng A có control. |
| Khóa phiên ghép đôi | Nếu giữ transport state đúng phiên: mở final mang package key; nếu package key lộ: mở package đúng session, VMK/DEK bên trong kéo theo dữ liệu dưới các khóa đó. | Phiên độc lập dù cùng transfer ID/vault, package khóa khác; không suy đọc vault khác trừ key reuse. Snow không xuất raw transport secret: test possession of actual state, không claim raw extraction/erasure. | Noise thực và package reader thực, hai phiên độc lập; ghi rõ phạm vi tái sử dụng VMK sau khi pack. |

Kỳ vọng F3: nghi lộ khóa nào cũng khóa ngay, không đọc/ghi/cấp khóa mới; thu
hồi trước phân phối. Đối với DEK/VMK-wrap có thể mở, không được chỉ rewrap;
phải xoay epoch/DEK & VMK nếu phù hợp, mã hóa lại, purge verified mọi
phiên bản/marker/multipart/cách ly/thumbnail/backup (hoặc giữ Locked).
Từng bằng chứng thiếu hoặc out-of-order giữ khóa; timer không có cạnh mở.
Chỉ đạt `ReadyForPolicyReview` (vẫn Locked) khi đủ chứng cứ; không viết luồng
unlock. Hai lựa chọn chính sách cần Smith quyết định sau thẩm định: một là
mặc định full reencrypt mọi ca nghi lộ VMK/DEK/wrap; hai là ngoại lệ rewrap
chỉ với chứng minh G2 độc lập DEK chưa thể tiếp cận (hardware/attestation hoặc
không tồn tại bản wrapped tương ứng). Không tự cấp ngoại lệ thứ hai. Chứng cứ phải gắn định danh ca hiện tại và đủ
cho từng scope liên quan; chỉ một scope có proof không đủ, evidence ca cũ
không được dùng lại sau suspicion mới. Scope hoặc generation không biết thì
không tiến tới review readiness.

Kết quả/giới hạn sẽ bổ sung sau; đây là bảng dự kiến, chưa phải verdict.

## Kết quả nguyên mẫu (31/12, sau bảng kỳ vọng)

Kiểm trực tiếp mã base thật với vật liệu giả, không tự viết lại thuật toán:

- `h5_space_epoch_and_dek_matrix`: hai suite thực, 6 container (3 epoch
  cùng space, space khác, 2 vault), 3 đối tượng original/thumbnail/optimized
  mỗi container. 72 cặp container material × target, 648 cặp DEK × target;
  với raw key bị lộ, re-label sang **đúng scope đích** vẫn không mở key
  độc lập. File mới cùng ID/version tăng có DEK độc lập (test riêng).
- `h5_signing_seed_and_kem_seed_have_distinct_blast_radius`: actual Ed25519
  ký được dưới signing key bị lộ, nhưng KEM khác không giải grant. Raw
  KEM key giải đúng các grant được cấp cho nó (ba epoch và space khác),
  không giải grant recipient khác; full API kiểm fingerprint cả hai key
  là điều kiện riêng và không phải chứng minh raw secret confinement.
  KEM-only không ký được dưới signer đã tin. Signing-only có thể ký grant
  cho material tự chọn mà verifier crypto chấp nhận nếu vẫn tin signer;
  material đó không mở genuine data. Quyền online/history phải từ caller.
- `h5_password_recovery_and_hardware_wrappers_actual_slots`: slot thật,
  VMK/metadata/DEK mở tới bytes; password/recovery/device-wrap cũ không
  mở slot độc lập mới. Credential tái dùng cùng vật liệu thì mở cả vault
  khác nếu có đúng slot. Hardware wrap lộ mở sealed identity và các VMK
  slot tương ứng; scope public không cứu một key bị tái sử dụng. Không
  suy hardware non-exportability từ thử nghiệm trên RAM.
- `h5_backup_body_uses_vmk_and_retained_old_slots_still_open`: body được
  bọc bởi VMK thật (không có backup KEK độc lập). VMK đã giữ mở body cả
  trước và sau rewrap credential; recovery/password cũ mở backup cũ khi
  không có floor. Mốc floor độc lập từ chối restore cũ nhưng không thu hồi
  plaintext/ciphertext đã nằm trong tay người biết key.
- `h5_rewrap_only_keeps_captured_dek_readable_rotation_does_not`: rewrap
  DEK cũ sang VMK mới **cùng epoch** không cứu ciphertext, còn raw DEK đã
  mở vẫn đọc byte cũ; gọi `file::rotation::reencrypt` thật sinh ID/epoch/DEK
  mới, hai suite, old DEK không mở new ciphertext ngay cả đúng context mới.
  `vault-store/tests/h5_exposure.rs` tái hiện trên Store thật với 2 file:
  `set_password/set_recovery` giữ object bytes; `Store.rotate` đổi epoch/ID,
  credential mới, đọc nội dung chính xác; old DEK không mở object mới,
  new DEK không mở object cũ; old backups cần replacement và bản copy cũ
  giữ ngoài Store vẫn đọc được. Chỉ kiểm local namespace cleanup, không
  tuyên bố purge cloud/backup/multipart hoặc erasure đã thực hiện.
- `h5_copied_qr_does_not_open_honest_transport`: QR copy khởi tạo được scan
  khác thật, nhưng scan đó không mở reply của honest scan; QR không khớp
  offer độc lập. Live Noise `TransportState` đúng phiên giải final; state
  của phiên khác (cùng transfer ID, vault) không giải được. Tiêu hao đúng
  transport state chỉ là possession capability trong test, không suy raw
  traffic-secret export, RAM erasure/forward secrecy hoặc SAS xác suất.
- `h5_package_key_is_session_specific_but_recovers_vmk_material`: package
  key thực giải package đúng session; raw key đúng nhưng terms/phiên mới
  dùng key độc lập không mở package khác/other vault. Key mở package cho
  VMK nên đọc mọi object tương ứng; không suy quyền promote/commit.
  Sealed incoming state đọc được bằng raw hardware wrap đúng, wrap khác
  bị chối. Giữ toàn bộ vật liệu/bytes trong fixture giả, không log raw key.

### Phát hiện T2 / khác biệt với kỳ vọng chính sách

1. **Không có backup-wrap key độc lập trong ứng viên.** `backup.rs:44-74,152-160`
   bọc body trực tiếp bằng VMK. Vì vậy VMK và vật liệu bọc VMK có blast radius
   cùng backup đã giữ. Cần quyết định G2 nếu muốn key backup thực sự độc lập;
   bài thử không dựng key format mới. Chứng cứ real `Backup::open` ở test
   `h5_backup_exposure.rs`.
2. **Authenticated incoming state transfer-ID mismatch**: `transfer.rs:252-264`
   mở DVSB theo label `transfer` truyền vào rồi parse Terms, nhưng không so
   `terms.transfer()` với ID label. Characterization `h5_transfer_exposure.rs`
   dùng đúng wrap key giả đã giả định lộ; reader nhận state có mismatch và
   mở được package gốc của terms đó. Phạm vi là khi đã sở hữu raw device-wrap
   material; không có bằng chứng bypass online, cross-account, app promotion
   hay remote authorization. Cần review riêng để ràng buộc inner transfer ID
   và expected scope. V1 bên dưới sửa guard transfer-ID, đổi characterization
   thành regression từ chối; giới hạn fingerprint được ghi riêng.
3. Reuse credential/VMK/epoch key hoặc bản copy ngoài không tự mất khả năng
   đọc khi label, slot version, metadata hoặc mốc local đổi. Chủ vật liệu
   raw có thể dùng context thật, vì vậy isolation giữa hai vault/epoch yêu
   cầu key thực sự độc lập. Test đúng context mới chứ không chỉ mismatch
   của scope metadata. Không khẳng định mật mã phá được bởi credential cũ
   khi key mới độc lập; bản ciphertext/mật khẩu cũ vẫn đọc được offline.

### Model F3, không phải luồng mở khóa

`core/vault-crypto/tests/h5_decision.rs` model pure, mỗi bit là chứng cứ
đã được kiểm độc lập (lock audit/fence, proxy+relay zero-new-byte; revoke
scope/device/session/grant/no fresh distribution; rotate độc lập; purge
verified versions/delete markers/multipart/quarantine/backup/thumbnail/
optimized và cảnh báo khoảng trống sàn; confirm independent head/fence/
sequence + reauth, không unresolved debt, audit). Default khi có thể lộ
DEK/wrap là full reencrypt; QR-only yêu cầu phiên mới/trusted, không giả
khóa cả một vault nếu chỉ QR được copy; nếu package/session key có thể đã
lộ thì hợp cùng mức VMK. Không tự dùng ngoại lệ phần cứng, không giảm mức
H5 khi mất máy. Thêm suspicion reset progress. Các event sai thứ tự bị bỏ
qua, không giữ proof chờ để tự mở. `ReadyForPolicyReview` vẫn không đọc/ghi/
phân phối; chưa có production unlock/proxy/relay/DB integration.

Vét cạn 4.095 nonempty material subsets × 6 phase × 784 event/proof
patterns (bao gồm missing/unknown) = 19.262.880 ca; tất cả 120 hoán vị
5 bước cho mỗi subset = 491.400 thứ tự. Chỉ thứ tự đủ bằng chứng đến
review readiness; time, rewrap-only, unlock, distribute không mở quyền.
16 negative mutations vào **model test-only** ban đầu fail assertion; không sửa
crypto/domain production. Bổ sung ScopedCase dùng case ID và tập 3 scope
trừu tượng: 120.960 tổ hợp scope/phase/proof/current-or-stale-ID xanh.
Thiếu proof của bất kỳ scope nào, thừa scope, wrong ID, unknown scope hoặc
case counter overflow giữ Locked; suspicion mới reset chứng cứ. Đây là
contract finite, không phải triển khai chứng cứ thật. 7/7 scoped mutant
đỏ assertion (stale case, unknown case, thiếu scope/bit proof, scope thừa,
không advance ID, mất union scope); tổng 23/23 negative controls F3/scoped
không có build-error hoặc test giả xanh. Nguồn model gốc phục hồi chính xác. Cần thẩm định chính sách A/B đã nêu trước chạy;
không suy rằng kiểm online đã chạy ở server.

### Kiểm kê reader định dạng và coverage tại base 18bb643

“Fuzz” là target có coverage-guided harness trong `core/fuzz`, không phải
khẳng định ngẫu nhiên chạy dài đã được thực hiện. Các property có sẵn được
giữ nguyên, không tính là property mới. Inner authenticated reader cần
input được xác thực để không bị cổng AEAD/signature chặn trước khi tới parser.

| Reader / định dạng | Fuzz target có sẵn | Property trực tiếp / bổ sung và giới hạn |
| --- | --- | --- |
| `codec::Reader` / header magic, version, suite, bounds | gián tiếp từ mọi format | `seeded_codec_checks_magic_versions_truncation_and_untrusted_lengths` cũ. |
| `ids::Scope::decode`, IDs, `file::FileContext::decode` | gián tiếp DVFC, DVMF, DVGR, DVAN, DVSB | **mới** proptest 512 case typed fields, zero ID/epoch, closed kind, canonical roundtrip; version object chỉ là u64 structural, không chứng minh quyền nghiệp vụ. |
| `Secret::from_slice`, `ContainerKey::from_slice`, `DeviceWrapKey::from_hardware` | gián tiếp qua unseal/slot | **mới** proptest 512 raw lengths, exact 32 bytes, không in key; độ dài không proof entropy. |
| `file::Header::decode`, `EncryptedFile::open/read_at/verify_all`, padding/PADME | `unseal` tag 5; parser fixture file | Cũ property ciphertext/padding, **mới** 263 header candidate + 263 authenticated chunk inner mỗi suite (1.052), exact canonical encoded fields/length/zero padding, correct target. |
| `sealed::open` DVSB FileKey, MetadataKey, Metadata | `unseal` 6/7 file-wrap+metadata; wrapped metadata key gián tiếp backup/vault | `keys` byte-by-byte tamper/truncate cũ, **mới** 263 authenticated metadata inner roundtrip/canonical padding; không coi cổng AEAD là coverage inner. |
| `slots::open_with_password` DVPS, `PasswordCost`, password input | `unseal` 4 với argon bounds và fixture | Cũ parser arbitrary, cost bounds, NFC and tamper tests. Không benchmark G3. |
| `RecoveryKey::from_display`, recovery/device slot | `parser` 3; `unseal` 0/1 | Cũ recovery text property, byte mutation, exact slot version; H5 actual material test. |
| `DeviceIdentity::open` DVSB identity | `unseal` 2 | **mới** 263 authenticated inner mutation/canonical property, derives KEM public exact; holder wrap key có thể thay signing material. |
| `DevicePublicKeys::from_bytes` DVPK; `GrantHeader::decode`, `accept_grant` DVGR | `parser` 1, `grant` | Cũ `seeded_unsigned_grant_header_roundtrips`, structured public key and authenticated grant tests; H5 signing/KEM separation. |
| `Manifest::open`, `Head::decode`, `Entry::decode` DVMF; `Anchor::from_bytes` DVAN | `manifest`, `rollback`, `parser` 0 | Cũ `seeded_unsigned_manifest_fields_roundtrip`, anchors canonical and graph oracle. |
| `Backup::read/open_with_password/open_with_recovery_key` DVBK | `parser` 4; `unseal` 3 | Cũ arbitrary/mutated backup and password path, H5 actual body exposure; structural read != authentication. |
| `Vault::decode` inner metadata wrapper, signer, manifest | gián tiếp transfer/backup; không inner libFuzzer direct | Cũ `seeded_authenticated_vault_inner_reader_roundtrips`. |
| `PairingOffer` DVPO, `SourcePairing::scan` DVQR/DVPO; `respond` DVP1, `read_reply` DVP2, `DestinationPairing::receive` DVP3, `confirm` | `parser` 5, `transfer` QR/first/reply/final | Cũ typed positive control, tamper, real handshake/nonce/domain tests; H5 true transport-state control. Noise library internals không là reader của core; không claim mọi authenticated malformed Noise state covered. |
| `Terms::from_bytes` DVTT; `Terms::verify_receipt` DVRC | `parser` 2, `transfer` receipt | Cũ structured/modified samples. |
| `IncomingTransfer::open_package`, `IncomingTransfer::open` DVSB | `transfer` package/incoming | Cũ tamper, plus inner Vault property. **mới** 263 authenticated incoming inner mutation canonical, transfer ID binding regression, scope exposure. |
| `KeyRing::decode` DVKR (vault-store) | `ring` biên dịch chính source riêng | Cũ seeded ring body/checksum property. |
| `TrustRecord::from_bytes` DVTR + `TrustState::decode` | **chưa** target độc lập | **mới** 526 seeded deterministic mutation trên committed/prepared, canonical roundtrip và monotonic invariants; record không có MAC, external secure store trust là điều kiện. |
| `Pair::read`/`read_all`, `LockedVault::open`, `Store::open`, `Restore` | đi qua DVKR/DVTR/DVMF/DVFC, không format parser mới | Existing real I/O, crash/fault/rollback; H5 Store tested. |
| `vault-dev::metadata::decode`, `platform::load_identity` record 48 byte, `vault::from_hex` | không coverage-guided riêng | Existing `seeded_metadata_reader_roundtrips`, platform key-record property, canonical ID property. Đây là metadata/dev adapter, không wire chuẩn. `scan_disk` byte reader/digest, không format mới. |
| `server-digest::DigestTag::from_stored`, `DigestKey::new`, `KeyVersion::new` | không target riêng | Existing `seeded_digest_inputs_preserve_length_and_authentication_boundaries`, HMAC vectors. Không thêm dependency. |
| `duovault-core` session / limits, `uniffi-bindgen` tooling | không handwritten candidate byte format | Session stub luôn Locked; generated binding/library parsers ngoài phạm vi handwritten inventory. |

Các gap có reader riêng đã có property mới hoặc property có sẵn như trên;
không tự thêm coverage-guided engine/dependency. Seed replay chỉ là phát lại
corpus có sẵn, không claim coverage-guided fuzz chạy dài hay ASan. Chưa
chứng minh source trust, secure hardware, production integration, memory
compromise/erasure, thống kê SAS, hoặc release gate G2.

Seed replay chạy offline trên Mac: 44 seed typed, 176 lần replay/mutation,
1.260 finite rollback graph paths; 2 test pass, không tải/chạy libFuzzer engine.


### V1: ràng buộc trạng thái nhận với phiên yêu cầu

Chỉ `IncomingTransfer::open` so ID phiên bên trong `Terms` với ID độc lập
người gọi truyền. Không đổi bytes, API, hoặc thiết kế khóa. Fingerprint
đích 32 byte là hash của DevicePublicKeys (gồm DeviceId, signing, KEM),
không phải DeviceId 16 byte mà DeviceWrapKey lưu. AAD bên ngoài đã gắn
DeviceId; đây không phải bằng chứng fingerprint. Khi có caller thật và
DevicePublicKeys đã xác thực, caller cần so `terms.destination()` với
`public.fingerprint()`; hiện không có caller thật trong vault-store,
vault-dev, Android, iOS. Không thiết kế API mới trong V1, không suy ra
fingerprint từ DeviceId. Không khẳng định chống mất wrap key.

Rà các đường đọc/mở trong core (tên hàm cố định, vị trí ở base e942d28):

| Đường | ID/context nguồn độc lập và trường nội bộ | Kết quả |
|---|---|---|
| vault-crypto/transfer.rs:252 IncomingTransfer::open | transfer ID trong label và Terms.transfer | V1 thêm so trực tiếp; fingerprint đích thiếu từ caller, nêu trên |
| vault-crypto/transfer.rs:267 IncomingTransfer::open_package | Terms được giữ từ phiên vs terms suy lại từ Vault | So toàn Terms; Vault::assemble so scope |
| vault-crypto/pairing.rs:270 DestinationPairing::receive | phiên, transcript, recipient fingerprint từ identity | So cả ba, và source khác device đích |
| vault-crypto/sealed.rs:140 sealed::open | Label độc lập vs purpose/scope/subject/version header | So đủ; AEAD/commitment xác thực label/body |
| vault-crypto/file.rs:579 EncryptedFile::open | FileContext độc lập vs header.context | So trực tiếp cả context |
| vault-crypto/keys.rs:198 MetadataKey::open | FileContext/Scope vs label header | So qua file_label/sealed::open; body không mang ID lặp |
| vault-crypto/slots.rs:126,237,304 open_* | Scope, slot version, device ID vs label header | So qua sealed::open; plaintext là raw key, không ID lặp |
| vault-crypto/grant.rs:176 DeviceIdentity::open | device ID từ wrap vs label | So qua sealed::open; nội dung không có device ID độc lập; identity dựng lại từ seed + device |
| vault-crypto/backup.rs:92,152 Backup::read/open | Vault ID độc lập vs scope.id; version/header vs label | So trực tiếp ID, version floor; Vault::assemble so scope |
| vault-crypto/manifest.rs:403 Manifest::open | Scope độc lập vs signed head scope | So same_container + epoch floor, anchor links; cho phép epoch cao hơn theo API |
| vault-store/store.rs:132,252,1136 LockedVault::open/open_with/Catalog::open | marker độc lập vs ring/catalog scope/epoch | load_candidate + trusted floor; Catalog so scope chính xác; read-only nếu thiếu marker |
| vault-store/store.rs:777 Store::open | FileId vs catalog entry + FileContext | lookup và EncryptedFile::open so context |
| vault-store/restore.rs:104 Restore::begin | Manifest anchor độc lập và mỗi entry scope | restore_preflight và so từng entry; không có ID phiên nhận trong restore API |
| vault-store/disk.rs:141 StdDisk::open | đường dẫn thư mục, không phải ID giao thức | Không áp dụng |

Các parser không nhận ID dự kiến chỉ giải mã giá trị tự mô tả, không thể
coi parsing là xác thực ngữ cảnh; caller phải so ở boundary. Bảng này là
kiểm đọc mã, không phải chứng minh mọi caller/authority runtime.
