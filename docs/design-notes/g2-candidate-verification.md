# Kiểm chứng bổ sung ứng viên G2 (việc 11)

**Phạm vi:** dữ liệu giả, ứng viên `0x8001`; không quyết định thuật toán hoặc
định dạng bản phát hành, không nâng AC, không ký/tick G2. Chuẩn bị cho Claude,
Ember và người thẩm định độc lập. [ADR-0011](../adr/0011-dinh-dang-v1.md) vẫn có
trạng thái đề xuất.


## Tình trạng chạy lại trên nhánh tích hợp O (30/12/2026)

Tamarin 1.12.0, Maude 3.5.1, 120 s/ca, derivation 60 s, strict warning,
3 GiB/prover; theory nguyên và dạng chiếu được ghi riêng.

| Phạm vi | Kết quả thực tế O | Giới hạn |
| --- | --- | --- |
| Hai theory nguyên, 31 lemma + 25 mutant | 5/56 đúng: `former_old_grant_reachable`, `grant_context_matches_trusted_snapshot`, `pairing_accept_once`, `pairing_deadline_event`, `destructive_requires_independent_anchor`; 51 timeout, 0 verdict ngược | INCOMPLETE (5/31 positive, 1/11 witness, 0/25 mutant); không cộng bằng chứng chiếu |
| Issuance slice 4aa077a | 1 verified + 1 falsified | Phép chiếu hẹp, Claude đã rà; Ember chưa rà độc lập |
| Acceptance projection | 1/2 (pair_reusable falsified; grant_authenticity timeout) | Chỉ trace chẩn đoán |
| Supplemental membership theory | 4/15 (3/9 lemma, 1/6 mutant); 11 timeout | Riêng mô hình C, không phải G2 nguyên |
| Supplemental existence schedules | 8/9 (2 witness, 6 mutant; witness re-add timeout) | Chỉ trace có thật; witness bound trước đây riêng |
| H3 exact existence schedules | 4/4 mutant falsified | Chỉ trace lift, không positive mới |
| Structural checks | 15 verifier trước O2; 6 giữ lại sau thu gọn | Không phải verdict |

Lượt cũ `--projected` 14/56 gồm 13 verdict mô hình tách và 1 lemma
Manifest không đổi; không phải 14 chứng minh trực tiếp theory nguyên.
Workspace O 4266 passed, 0 failed, 62 opt-in ignored; 22 receipt tests,
clippy/fmt, cargo deny offline và ba generator đều đạt. G2 chưa đóng,
H1 production chưa xử lý. Không khóa định dạng.

## Một lệnh tái hiện

Ở máy đã có Rust 1.90, các dependency Rust theo `Cargo.lock` trong cache, Python
và gói `cryptography` của hai generator (đã có từ các PR ứng viên):

```bash
bash tools/core/verify_g2_candidate.sh host
```

Lệnh kiểm hash/byte vector từ hai generator độc lập bằng `--check`, không
ghi lại JSON, kiểm các phép biến đổi mô hình (không gọi prover), chạy toàn bộ bài thử của
ba crate ứng viên (`vault-crypto`, `vault-store`, `vault-dev`) cùng
`duovault-core` và `server-digest`. Gồm vector, kiểm parser, mô hình mất điện
và hệ tệp thật; hiện phiên bản tool, SHA nền và trạng thái worktree. Lệnh không
cài dependency. `host` không thay cho runtime mobile hoặc prover.

- iOS, khi đã có runtime và simulator UUID đang boot:
  `bash tools/core/verify_g2_candidate.sh ios UUID`.
- Android, trên Linux đã có NDK API29, emulator x86_64 đang chạy,
  `DUETVAULT_ADB`, `ANDROID_SERIAL`, target Rust tương ứng:
  `bash tools/core/verify_g2_candidate.sh android`. Dùng runner hiện có.
- Mô hình, chỉ khi máy đã có Tamarin:
  `bash tools/core/verify_g2_candidate.sh formal`. Chạy từng lemma (31, gồm
  11 reachable sau thay đổi B5 v1.23) của hai mô hình nguyên bản, rồi dựng và chạy 25 mutant trong
  thư mục tạm. Runner từ chối khi inventory lệch. Bất kỳ verdict thiếu, không rõ, báo lỗi
  wellformedness, timeout hoặc không đúng kỳ vọng đều thất bại. Sử dụng
  `--quit-on-warning` theo [Tamarin manual](https://tamarin-prover.com/manual/master/book/003_example.html).
  Có thể chạy riêng phần mô hình trên máy đã có binary: `python3 tools/core/verify_candidate_models.py --jobs 2 --timeout 120 --derivation-timeout 60 --log-dir /tmp/duovault-model-logs`. Giữ từng log, đọc trace
  thực tế và review giả định; không tự ký cổng. `--only NAME` chỉ dùng chẩn đoán
  một tập con; ngay cả khi đúng mọi verdict đã chọn, nó trả PARTIAL (exit 2).
  Chỉ kiểm edit/cấu trúc runner
  mà không có prover: `python3 tools/core/verify_candidate_models.py --check`.

Cả hai runner native hiện có đòi từng tên vector trong log, không tính
compile thành thực thi. `core-crypto-mobile` cũng theo dõi thay đổi helper
parser mới. Kiểm tại máy Mac: Rust target iOS simulator đã cài, nhưng
`DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer xcrun simctl list
runtimes` và danh sách device đều rỗng. Android SDK chỉ có build-tools,
platform-tools, platforms và licenses; không có NDK/emulator đã sẵn sàng.
Trên Mac chưa có Tamarin/cargo-fuzz/nightly; không cài thêm mobile runtime.
Tamarin/Maude đã chạy ở máy cloud tạm riêng, xem kết quả bên dưới.

## Kết quả kiểm cục bộ (28/12/2026)

- Lệnh `host`: 203 bài Rust đạt, 0 lỗi/bỏ qua; hai generator vector
  độc lập kiểm byte/hash không đổi. Workspace Rust: 4.117 đạt, 0 lỗi,
  62 bài bỏ qua theo cấu hình mặc định (không tính vào bằng chứng PG17).
- Clippy workspace, 58 kiểm tài liệu, kiểm diff và secret scan đều đạt.
- `python3 tools/core/verify_candidate_models.py --check` chỉ kiểm cấu trúc 2 mô hình, 17 mutation và parser
  verdict; chạy prover trả **UNRUN** vì không có `tamarin-prover`.
  Không có bằng chứng thực thi vector trên iOS/Android trong lát này.
- Đây là checkpoint cục bộ trên nền `8b38da9`, chưa có CI head cuối sau
  khi nhập main; tất cả kết quả phải được phân biệt với review/gate.

## Campaign property mở rộng (28/12/2026, lần 2)

```bash
bash tools/core/verify_g2_candidate.sh fuzz
```

Lệnh chạy lại host trước (203 đạt, 0 lỗi/bỏ qua, hai generator byte/hash không đổi),
sau đó chạy `parsers` với 2 seed decimal cố định `4731097720302642891`,
`16534678711065414217`, mỗi seed 6 nhóm × 10.000 ca, tổng **120.000 ca sinh
được yêu cầu**. Cả hai lượt 9/9 test đạt, 0 lỗi/bỏ qua (147,83s và 172,14s).
Không phát hiện panic/assertion sai ở các lượt đó. CI mặc định vẫn giữ 2.000
ca/nhóm; thử trực tiếp với 1.999 ca hoặc seed không hợp lệ đều đỏ (exit 101).
Đây không phải coverage-guided fuzz; số ca không phải số nhánh hay số đầu vào
độc nhất, và mutation không đổi byte có thể không đi vào assertion. Còn cần
engine fuzz dài theo đặc tả; chưa chạy cargo-fuzz/nightly, không claim hoàn tất G2.

## Replay harness chuẩn bị coverage-guided (28/12/2026, lần 3)

Chủ dự án giới hạn chạy fuzz **chỉ Mac**, không chuyển source ra máy khác;
không tải/cài engine nặng khi dung lượng trống giảm, tôn trọng công việc đang
chạy. `cargo-fuzz`/nightly và cache `libfuzzer-sys` chưa có trên Mac. Do đó chỉ
chạy stable Rust offline, không claim coverage-guided/ASan.

```bash
bash tools/core/replay_fuzz_seeds.sh
```

Bốn hàm `parser`, `unseal`, `manifest`, `rollback` dùng chung với wrapper chuẩn
bị libFuzzer; 28 seed độc lập sinh từ vector giả (đối chiếu byte Python/Rust),
112 lượt seed/mutation bounded. Oracle rollback hữu hạn 5 anchor × 4 head × 3
scope floor × 21 đường 0–2 links = 1.260 lượt. Cả 2 test đạt, 0 lỗi/bỏ qua,
thời gian body 0,20s trên Mac. Clippy target với `-D warnings`, format và metadata
locked đạt. Kiểm âm xác thực một-bit chỉ dùng
mẫu giả đã xác định; không nới kiểm crypto hoặc thay luật wire. KDF dùng cost
mẫu giả đã biết, không tải tùy ý từ input. Lệnh offline giữ root lock, 1 build job,
tự dọn corpus temp. Đây chỉ là seed replay/kiểm graph, không đo số branch/mutation
engine, sanitizer hay device runtime. [ADR-0017](../adr/0017-coverage-guided-fuzz-tooling.md)
là đề xuất test-only; manifest cargo-fuzz chưa kích hoạt, chưa có lock riêng được
xác minh. Không cài thêm tooling, không đưa dependency vào graph app.

## Fuzz có dẫn hướng độ phủ (29/12/2026)

`bash tools/core/fuzz.sh` thay phần "chưa chạy" ở trên: libFuzzer trên Rust 1.90, 7 target
gồm cả DVGR, DVQR/DVP1–3, gói chuyển két, DVRC và DVKR mà harness trước chưa có. Kiểm âm: cho bộ
đọc DVKR nhận byte thừa, hoặc cho hàm kiểm chữ ký luôn đạt, thì target tương ứng đều
báo lỗi. Phạm vi và giới hạn: [core/fuzz](../../core/fuzz/README.md).

## Bề mặt parser

Sáu nhóm proptest đã có, mỗi nhóm 2.000 ca, dùng seed cố định
`0x7d26a0b4653291e5`; seed ứng viên tạo lại bằng dữ liệu giả. Helper không dùng
để tạo khóa, 263 ca mỗi seed (6 đoạn cắt, nối 1 byte, 256 biến đổi cấu trúc và
byte bất kỳ). Test unsigned không giả định mọi biến đổi phải lỗi: nếu đọc
thành công, mã hóa lại phải đúng từng byte, trừ cách viết mã khôi phục được
chuẩn hóa theo thiết kế. Các API xác thực có positive control cùng ngữ cảnh
và từ chối biến đổi. Không bỏ panic bằng `catch_unwind` và không nới assert.

| Bề mặt | Ca bổ sung hoặc đã có |
|---|---|
| codec (khung magic/version/suite) | Seed đúng, cắt mọi byte của seed ngắn, chiều dài khai `u32::MAX`/`usize::MAX`, canonical round-trip; suite do từng định dạng kiểm |
| DVFC (header, scope/file context, nội dung AEAD và kích thước) | `parsers.rs`, `file.rs`: byte bất kỳ, mẫu biến đổi, cắt và nối, biên khúc |
| DVSB (bọc khóa tệp/metadata, payload metadata, khe device/recovery, identity và incoming transfer) | Mỗi mục đích dùng seed đúng của chính nó; phần bọc mật khẩu còn ca riêng bên dưới |
| DVPS / Recovery Kit | `keys.rs`: tham số quá nhỏ/quá lớn, sai mật khẩu/phiên bản; proptest byte bất kỳ không cấp phát theo nội dung khai; seed chuỗi hiển thị và chuẩn hóa |
| DVPK | Mẫu có dạng đúng, byte bất kỳ, canonical round-trip; khóa KEM hỏng bị từ chối khi đọc (F6) |
| DVGR | Chữ ký/envelope biến đổi; trực tiếp đọc header chưa xác thực, canonical round-trip |
| DVMF, phần đầu có chữ ký, entry và DVAN | Mẫu ký, phần đầu ký, trường chưa xác thực, canonical round-trip riêng phần đầu/mục/mốc |
| DVQR, DVPO, DVP1/2/3 | Byte bất kỳ/đổi lời mời; ca mới ghép đúng state one-shot rồi đổi tin; secret QR đổi thì holder không nhận tin |
| DVTT, DVRC, gói chuyển két và trạng thái máy nhận | Terms canonical; receipt và gói biến đổi; seal/load state mutant; parser Vault bên trong hộp được gọi trực tiếp với byte giả |
| DVBK | Byte ngẫu nhiên/mẫu đổi, đọc/khôi phục qua Recovery Kit; vector mở bằng cả hai khe |
| DVKR | Ca thay từng byte và cắt; biến đổi body rồi tính lại checksum để đi qua reader trường, canonical round-trip |
| Dev-only metadata / photo ID / bản ghi DeviceKey 48 byte | Metadata và ID canonical round-trip; fake platform, bản ghi sai từ chối; không chạm Keychain/Keystore thật |
| `core/src/limits` và `server-digest` | Lật từng bit quanh trần độ dài, mọi u16 version vẫn fail-closed; corpus key/tag/version, mọi tag bị sửa từ chối. Không truyền khóa thật, không thay constant-time verify. |

Đây là **kiểm fuzz giới hạn theo corpus và property**, không phải coverage-guided
fuzz dài, không xác nhận mọi nhánh đã được phủ. Corpus còn dùng dữ liệu tạo mới
ngẫu nhiên cho vật liệu mã hóa giả, nên vị trí/kiểu biến đổi lặp lại nhưng
ciphertext không nhất thiết giống nhau. Phần fuzz có dẫn hướng là mục riêng ở trên.

## Mô hình và kiểm âm (kết quả chưa đầy đủ)

Theo bản nháp Ember `proverif-fuzz-tinh-chat-an-toan.md` tại `d59ca52`,
Tamarin được chọn vì có linear state và thứ tự sự kiện. Hai bản trước B5 v1.23
đã chạy bằng prover; kết quả **INCOMPLETE**, không suy ra tính chất đúng
từ việc kiểm cấu trúc hoặc kết quả timeout. Hai mô hình có lemma reachable riêng
để chống kết luận rỗng. `--check` xác nhận 17 thao tác mutation được neo duy
nhất, lemma được tham chiếu có thật và fixture của bộ đọc verdict từ chối
kết quả thiếu/mơ hồ; đó không phải kiểm chứng mô hình.

| Tính chất nháp Ember | Mô hình / kiểm âm được chuẩn bị (xem kết quả chạy riêng) |
|---|---|
| P1 | Khóa chuyển bí mật cả khi QR bị copy; trace copy muộn. Control lộ khóa chuyển kiểm bộ chứng minh phát hiện leak. Không mô hình việc bỏ độc lập QR/PSK trong X-Wing/Noise lý tưởng. |
| P2–P4 | Cam kết nonce, transcript, phiên kết thúc sau so mã tượng trưng + đúng sender; control bỏ bước xác nhận. Không chứng minh xác suất/code grinding hay từng biến thể tráo transcript riêng. |
| P5 | Điều khoản cùng sender signature; control hạ cả mã hóa kênh và chữ ký để actor có khóa kênh sửa điều khoản. Không suy ra mạng phá được kênh bình thường. |
| P6–P7 | State dùng một lần, linear expiry event tranh với accept; control giữ state/slot để retry hoặc bỏ slot. Chưa mô hình số phút cụ thể, chỉ thứ tự event. |
| G1 | Chữ ký issuer đã đối chiếu; control bỏ chữ ký. |
| G2–G3 | Snapshot space/epoch/membership, recipient và scope; hai space có thể cùng cặp device và version ban đầu. Control bỏ kiểm epoch/membership hoặc scope; chưa có control độc lập sai recipient vì ideal encryption tới recipient cũng ràng buộc nó. |
| G4–G5 / E7 | Bí mật khóa epoch mới khi bên ngoài giữ private key và DEK cũ; cấp cho endpoint cũ trước thu hồi có trace, sau thu hồi không cấp; control gửi khóa rõ hay giữ eligibility. Chưa mô hình nhiều lần rotation hoặc bound byte/lease. |
| G6 | Mốc membership và epoch cũ không hồi sinh quyền; không phát minh field hạn dùng grant trên wire. Hạn cụ thể cần review spec/API. |
| E1 | DEK mới và nội dung mới; control dùng DEK cũ. |
| E2–E5 | `candidate-manifest.spthy`: một bước liên kết head, snapshot hiện hành, chữ ký/băm nội dung, về mốc cũ, signer đã thu hồi, hai head cùng seq thực sự có chữ ký. Control bỏ liên kết/mốc, phép kiểm hash, bỏ kiểm epoch, giữ signer đã thu hồi hoặc không consume anchor khi thấy fork. |
| E6 | FirstSeen không làm destructive trước khi có mốc qua kênh độc lập; control cho phép FirstSeen làm ngay. |

`candidate-boundaries.spthy` diễn tả giao thức ghép cặp công khai có chữ ký,
cam kết nonce rồi tin 1/tin 2; QR và so code dùng symbol. KEM/Noise/HKDF/HPKE
là primitive lý tưởng. Danh sách thiết bị tin cậy, mã được người dùng đối
chiếu, snapshot phiên bản đáng tin là các giả định tường minh, không chứng
minh tính đúng của Rust hay xác suất dò mã 8 chữ số. Mô hình grant dùng
**khớp đúng** membership snapshot; API ứng viên hiện chỉ yêu cầu không thấp
hơn mốc dương; đối chiếu chính xác với snapshot authority phải được tầng
gọi làm, chưa được chứng minh. Không giả định thu hồi xóa khóa cũ.

`candidate-manifest.spthy` dùng một anchor tuyến tính, hàm successor tượng
trưng, không mô hình lưu bền mốc, nhiều link thiếu hay số thứ tự cụ thể.
Ở phiên bản trước B5 v1.23, fork đóng băng khi quan sát xung đột có chữ ký;
quy tắc đó đã được thay ở checkpoint B5 bên dưới. Không có tính công bằng
mạng (server vẫn có thể giấu nhánh); một thành viên đang có quyền vẫn có thể
ký dữ liệu xấu. Đường FirstSeen độc lập với anchor cũ. Không chứng minh
quyền cấp/reauth, secure storage, UI đối chiếu hay backend race ngoài mô
hình. Chưa có đủ 17 counterexample control nên không claim bắt được tấn công;
những control còn thiếu/ghép nhiều giả định ở bảng trên phải được Ember và
người thẩm định đánh giá. Không chạy CI prover mặc định hay thêm dependency
chưa duyệt.

### Lần chạy prover tạm riêng, 28/12/2026

Linux x86_64, dữ liệu symbolic giả, không backend/khóa thật. Dùng binary release
chính thức [Tamarin 1.12.0](https://github.com/tamarin-prover/tamarin-prover/releases/tag/1.12.0)
(`201be06f469e47cff554df6ca93db8366fc2c69d70c61fcbd1370a1074b469c6`)
và [Maude 3.5.1](https://github.com/maude-lang/Maude/releases/tag/Maude3.5.1)
(`72ed1ca87e3b3d0dfc6ee1436baf154bf04c45ff97d521bec040c5e8dfc8f92c`)
cho archive Linux chính thức, SHA256 đối chiếu metadata release. Không thêm
dependency dự án, cài hệ thống hoặc workflow mặc định; binary nằm thư mục tạm.

Checkpoint `3bf9705` đỏ thật: formula `epoch_reachable` có biến thời điểm chưa
được guarded và derivation check timeout mặc định. Đưa biến existential vào
cùng quantifier; không đổi mệnh đề. Hai theory load/translate và qua derivation
check với timeout 60s và `--quit-on-warning`; chạy toàn theory mỗi lượt 180s
không ra verdict. Dùng từng lemma riêng, không nhận exit 0 thay cho proof.
Một lemma manifest cần chiến lược `[use_induction]`, không đổi rule/giả định.
Mutant kiểm FirstSeen được sửa để giữ cả đường hợp lệ, tránh model âm tự
mất producer và bị từ chối trước khi tìm trace.

Kết quả symbolic quan sát được (không phải xác nhận Rust, wire hay G2):

| Lemma | Verdict / steps |
|---|---|
| `former_old_grant_reachable` | verified / 8 (exists-trace) |
| `grant_context_matches_trusted_snapshot` | verified / 2 |
| `pairing_accept_once` | verified / 10 |
| `pairing_deadline_event` | verified / 4 |
| `destructive_requires_independent_anchor` | verified / 9 (induction) |

Tổng **5/25 lemma** có verdict verified, còn 20 incomplete; 1/8 witness
reachable đạt. Chạy riêng 42/42 ca (85s/ca, derivation check 60s, 4 process):
4 lemma verified, 21 chưa có verdict (timeout hoặc process bị kill). Lần induction
riêng bổ sung lemma thứ 5. Đã thử 17/17 mutant, **0/17 counterexample được chấp nhận**:
15 timeout, 2 bị strict warning; sửa mutant FirstSeen rồi retry vẫn không ra
verdict (timeout/heap cap). Các thử witness tường minh không làm thay đổi rule,
nhưng cũng timeout/hết heap. Chỉ có một witness reachable; các property pairing,
epoch và client chưa đủ kiểm non-vacuity. Không đánh dấu model đạt hoặc G2.

Chạy lại bằng runner cuối, chọn đúng năm lemma trong bảng (`--jobs 2 --timeout
120 --derivation-timeout 60 --log-dir ... --only ...`): **5/5 đúng verdict**,
exit 2 PARTIAL. Ca mutation chẩn đoán với budget cố ý ngắn (12s, derivation 6s)
cho exit 1 INCOMPLETE (0/1); không tính thành counterexample. Guard inventory
cũng đỏ khi đổi tên một lemma reachable. SHA256 input của lần chạy cuối:

- boundaries `c3e2dcae8bb2f3b4f432995693b08e1b71b208dcbf983f49eaf30c1017c4c8cd`
- manifest `1f569d62ba5f3692d055e2367fd5ec0311671b3ad7fc3387c98d8ae92ca4760a`
- runner `40807df9d8d44e3305c8b585785385f05a9698e7d4d02fc5fa4b044bcc2cc6be`

Không chạy ProVerif. Tiếp theo cần tìm chiến lược proof có thể kiểm lại, giới hạn
state-space bằng lập luận sound được review (không đơn giản hóa mệnh đề hoặc
bỏ giả định để lấy xanh), chạy đủ witness và 17 counterexample thực tế. Tài nguyên
cloud hữu hạn; không tắt derivation check hoặc dùng timeout làm verdict. Chưa
coverage-guided fuzz và chưa chạy vector native iOS/Android ở lát này.

## Đo quy mô cục bộ (chỉ catalog trong bộ nhớ)

`cargo run --locked -p duovault-vault-crypto --example manifest_scale` tạo
đúng 10.000 và `MAX_ENTRIES` (100.000) mục giả, ký một manifest rồi mở và
kiểm đúng số mục. Debug Rust 1.90, macOS ARM64, 28/12/2026:

| Mục | Byte manifest | Tạo entry | Ký | Mở/kiểm |
|---:|---:|---:|---:|---:|
| 10.000 | 7.060.213 | 2.930 ms | 8 ms | 12 ms |
| 100.000 | 70.600.213 | 29.158 ms | 96 ms | 127 ms |

Mỗi entry có payload thử 1 byte và metadata giả; đây chỉ là 1 lần đo host,
không đại diện dung lượng ảnh thực, không đo bộ nhớ đỉnh, pin, fsync, margin
store hoặc tốc độ máy thật G3. Không lấy các số này làm giới hạn UX.

## Nợ từ các review

| Nợ | Trạng thái của lát này |
|---|---|
| PR 91 F3 Argon2id | Trần đọc tạm hạ còn 256 MiB/4 lượt/4 làn; thông số chốt theo điện thoại thật ở G3. |
| PR 91 F4 / B-S1 | `accept_grant` yêu cầu đúng Scope (ID + epoch), mốc membership dương tối thiểu; từ chối epoch cũ/mới lệch, version cũ và mốc 0 kể cả chữ ký hợp lệ. Manifest từ chối thấp hơn epoch floor kể cả FirstSeen; anchor đã có kiểm sequence/epoch/policy/membership. Không đổi wire, vector độc lập vẫn kiểm. Nguồn snapshot/neo độc lập, kiểm membership hiện hành chính xác, và chính sách replay khe/app trước phát hành vẫn cần review. |
| PR 91 F6 | Đã kiểm khóa KEM khi đọc DVPK bằng cách đóng gói thử qua thư viện, không tự viết phép kiểm. |
| PR 91 F7 | Giữ layout ID ứng viên; quyết định bản gốc/tối ưu/thumbnail và ID cần review khi nối space thật. |
| PR 91 F8 + vault-store nợ 7 | Đã sửa: job Rust của CI chạy lại các generator, gói Python ghim theo mã băm (ADR-0019). |
| PR 92 so mã, retry, receipt và backup slot | Vẫn cần UI/authority, rate-limit, deadline, receipt sau store settled và thử mở khe lúc tạo; không tự chốt UX hoặc protocol. |
| Vault-store nợ 1, 2 | Migration tài liệu chưa thành implementation vì layout chưa khóa; xử lý đĩa đầy và file dự trữ cần review cơ chế, chưa hứa xóa ảnh. |
| Vault-store nợ 3, 4, 5 | Đã đo catalog 10k/100k trong bộ nhớ host như bảng trên. Margin 16/8 MiB, page cache, directory fsync cần benchmark/thiết bị thật; model disk không phải power-loss vật lý. |
| Vault-store nợ 6 | **Sửa ordering trong candidate**: persist tên `.sync` ở thư mục trước khi sync tệp; regression model khi bước ghi lỗi và mọi cleanup lỗi. Chưa chứng minh hệ tệp/flash của máy thật. |
| Vault-store nợ 8 | App release, xóa ảnh gốc và migration hoàn chỉnh chưa nối; không claim sẵn sàng phát hành. |

Chi tiết phát hiện cần review nội bộ trong cuộc trò chuyện điều phối. Không
đưa dữ liệu, khóa, ID thật hoặc mô tả khai thác lên issue/PR công khai.

### Diagnostic projection of the original theories (29/12; static only)

At the historical checkpoint fb7c3b5, the original
`candidate-boundaries.spthy` and `candidate-manifest.spthy` remained
byte-exact to the previous prover input hashes above. The later B5 model
change is recorded separately below. The runner can generate a temporary projection of the
first theory: nine pairing rules / seven lemmas (two witnesses), and six
grant+rotation rules / eight lemmas (two witnesses). The complete manifest
theory at that checkpoint stayed unchanged: ten rules / ten lemmas
(four witnesses). No original rule, restriction, builtin or formula is rewritten. A projection
has only a distinct theory name and the chosen contiguous original protocol
section. The original combined theory is retained and remains the default.

Why consider this partition? Pairing and Space authority use disjoint
linear/persistent state and action facts, independent fresh keys and
names, distinct tagged message formats, and share only adversarial
network facts and Equality. The projected preamble preserves both the
Equality restriction and the original cryptographic builtins. In the
original model neither group hands private keys or trusted state to the
other. The intended projection argument is that foreign independent
fresh/public material and attacker-supplied opaque terms can be simulated
by adversary-chosen values in the relevant group, preserving equality and
the cryptographic equations of its relevant trace. This is a review
obligation, not a verified compositional theorem. The projection does not
prove protocols with shared real identity keys or interdependent authority
outside the original abstraction. Grant and epoch rotation remain together
because original-key exposure, grant issuance/acceptance, eligibility and
fresh epoch secrecy must share the same state. Manifest anchor/fork and
first-seen stay together because they share the trusted signer/witness
path.

The runner pins original theory hashes, reconstructs the original
partition byte-for-byte, validates each rule inventory and original
formula body including quantifiers and witness kind, and checks all 17
negative-control anchors in both modes. The weakened comparison fixture
preserves the normal comparison producer; an alternate producer exists
only in that negative-control theory. Structural checks reject the old
missing-producer form and an accidental formula edit. These fixtures
are not counterexample traces. Raw proof logs are never overwritten, and
each job reports the actual model SHA-256.

On a machine with the reviewed prover already installed, the projection
is an explicitly **partial** diagnostic run:

```bash
python3 tools/core/verify_candidate_models.py --check --projected
python3 tools/core/verify_candidate_models.py --projected --jobs 2 --timeout 120 --derivation-timeout 60 --log-dir ./fresh-projection-logs
```

The first command only checks source structure. The second uses the
same strict derivation/wellformedness and explicit named verdict checks
as full mode. Even if every projected expected result is observed, its
exit status is 2 (PARTIAL). Missing verdict, warning, actual falsification
of a safety lemma or timeout is not a pass. Each diagnostic subset also
remains partial. Do not count an original safety theorem as proved solely
from a smaller state space. Check critical original combined-theory
secrecy/authenticity and ultimately the full original campaign, comparing
projected verdicts and witnesses rather than interpreting them as proof of
composition. A useful original-theory cross-check set is
`pairing_package_key_secrecy`, `pairing_exact_terms`,
`grant_authenticity`, `fresh_epoch_key_and_dek_secrecy`,
`fresh_epoch_data_secrecy` and the two honest pairing/epoch witnesses.
Any actual falsified original lemma is a finding for private review, not
a reason to narrow its formula.

Projected inputs (generated without altering original source):
- pairing `7bd08aa69513782b353ba82c28f2792dae916ebab2d67520d52b716ecdc97015`
- grant/rotation `135a6f45003fef3a9eb8ac8cb25cacfce9278516cd474dcbabf465721cb6f25c`
- manifest `1f569d62ba5f3692d055e2367fd5ec0311671b3ad7fc3387c98d8ae92ca4760a`

Static `--check` and `--check --projected` completed successfully on
the Mac at fb7c3b5. No Tamarin/Maude runtime was downloaded or executed
for that checkpoint. Previous prover evidence remains 5/25 original lemmas,
1/8 witnesses and 0/17 accepted mutant counterexamples. No new formal
verdict, independent approval or G2 promotion.


### B5 v1.23 — server commit receipt evidence (static-only, 29/12)

This revision follows spec 1.23 and CTO B5 in main ec2e374. All 25
previous formula bodies are byte-exact (including the existing
`no_silent_fork`, independent-anchor, signer and revocation formulas).
The meaning of the existing fork event is now the specifically required
server-verified receipt pair, rather than contradictory device heads.
The old actual prover results above apply to the earlier input, not to
the updated model. No production implementation, signer algorithm,
serialized receipt layout or G2 gate is asserted here.

The manifest theory has two separate linear axes. Devices propose signed
manifest heads, and the client still checks its existing anchor,
successor/link, signature, content hash and current snapshot. A normal
server commit consumes the current commitment and checks the proposed
manifest version/previous digest before advancing the independently
allocated server commit sequence and fence. A retry can replay the
identical signed receipt; a competing proposal for the already committed
manifest version cannot cause an ordinary second commit at that version.
A separate explicitly exceptional server-equivocation rule issues two
genuinely signed receipts for one commit sequence. The signing key is
not assumed leaked to the network.

The symbolic receipt is purpose-tagged and binds account, space, server
commit sequence, chain hash, manifest digest and fence (epoch, policy,
membership, manifest version, state version). The verifier requires both
signatures under the authoritative key at that account/space/sequence,
and different full commitment values. Same-receipt replay is not
contradiction. One server key may be used in different scopes so context
checks are not vacuous solely through fresh keys. Authority for that
sequence is an explicit trusted model fact created by receipt issuance.
Key rotation, verification of real historical key provenance, persistence,
real database atomicity, report rate limits/dedupe and emergency-lane
behavior are not proved by this model. Freeze consumes ordinary server
authority and the client Anchor and advances server sequence/state fence;
it models stopping ordinary commits, anchored head observations and
ordinary destructive operations, not all production Frozen transitions
or access paths. Independent confirmation is necessary but not sufficient
authorization for destruction; even a previously NewAnchored client must
hold existing ServerActive at the ordinary destructive event. The Frozen
transition consumes that authority. Emergency destructive paths are
outside this model.

Same-device re-sign/retry and two currently authorized devices proposing
different heads can report their proposals without freezing; new witnesses
require a later ordinary server receipt. The latter uses the existing
modeled former endpoint while still eligible (its private key is known
to the adversary); this does not claim its content is honest. The later
receipt is a continuation witness, not a claim that the concurrent
member's particular proposal was selected for commit. The existing
fork witness is retained and a second explicit witness requires both
actual receipt issuance events and verified Frozen evidence. The
independent anchor channel remains an ideal authenticated independent
observation, not simply trusting a server receipt received from the
network. Its trusted source fact is now restricted to a committed
manifest head rather than every device proposal. The original destructive
theorem is unchanged; its witness must still be demonstrated rather than
presumed from the stronger premise.

Inventory: **31 lemmas (11 witnesses, 20 all-traces), 25 mutant
controls** across the same two full theories. Pairing/Grant-Rotation
projections remain byte-exact; full Manifest is now 15 rules / 16 lemmas,
including 7 witnesses. New witnesses:
`receipt_pair_reachable`, `device_proposal_report_reachable`,
`concurrent_device_report_reachable`. New safety lemmas:
`frozen_requires_conflicting_server_receipts`,
`freeze_stops_server_commits`,
`freeze_stops_destructive_new_client`. Eight added negative-control cases
cover proposal-only freezing, receipt signature, authorized key, scope,
sequence, identical receipt replay, retained ordinary server authority,
and a new-client destructive bypass retaining a previously anchored state
after freeze. Existing control for failure to consume the client anchor
is kept. Every mutant preserves the original lemma text and the
legitimate producer path. Static edit correctness is not a counterexample.

New manifest SHA256:
`1d9f658c62433b4e861b7c0d8cf7e2b16832e883ece1e9e8bf5edef7ab140c24`.
Boundaries SHA256 unchanged. `--check` and `--check --projected`
run only structural inventories, formula checks, source hashes and
mutation/parser fixtures. Full mode remains strict derivation checking
and explicit named verdicts; projected mode remains PARTIAL even with
all expected verdicts. There is **no new actual prover verdict** at this
checkpoint; Tamarin/Maude installation approval is still pending.

### Comparison-control proof on Mac (29/12)

Claude's projected run at 3e6d5e1 had 10/31 completed positive
lemma verdicts (3/11 witnesses) and 3/25 completed negative traces;
42 cases timed out, one comparison mutant failed strict wellformedness:
its alternate producer had a six-argument instead of seven-argument
ready fact. Longer attempts at pair reuse and grant authenticity hit
the 3 GiB heap cap, not a verdict. These remain incomplete findings.

The comparison mutant now retains every premise/conclusion of the
normal comparison rule; only the alternate action/label differs.
The structural guard compares the complete two rules and specifically
rejects the previous arity regression. With the locally approved
Tamarin 1.12.0 and Maude 3.5.1, the targeted repaired projection
returned an actual falsified trace (14 proof steps), model hash
`89d99dca102c9bafa641a89b0b44660794ac53f0b938c65948f75c823732349f`.
Command:

```bash
python3 tools/core/verify_candidate_models.py --projected --jobs 1 --timeout 120 --derivation-timeout 60 --log-dir ./fresh-comparison-log --only pair_comparison_bypassed
```

Exit 2, PARTIAL, as required for a diagnostic subset/projection.
No base formula/model or normal comparison rule changed. This adds
one actual expected negative trace to the historical diagnostic record,
not a complete campaign or a G2 verdict.

### Issuance counterexample projection (29/12, independent review pending)

The local diagnostic `tools/core/verify_issuance_projection.py` is generated
from the SHA-pinned Boundaries source and exact Space projection. It
does not modify either original theory, any original formula, the full
campaign, or any registered mutation. The only proof target is the
unchanged universal `grant_never_issued_to_revoked_endpoint`; the original
`former_old_grant_reachable` witness is retained in the diagnostic but
was not re-run here. No result from this script counts as an original
campaign pass. In particular it does not prove any acceptance or secrecy
lemma.

**Counterexample preservation argument to review:**

1. In the full Boundaries theory, every step of `Space_Devices`,
   `Space_Setup`, `Issue_Grant`, `Issue_Former_Grant` and
   `Rotate_After_Revoke` has no network input. These five rules produce
   all issuance/revocation events. Pairing has disjoint local state
   fact names, and its network outputs cannot enable these five rules.
   `Accept_Grant` consumes and reproduces exactly the same linear
   `MemberCurrent` fact, has no `Out`, and emits neither target event.
   Delete the pairing and acceptance steps and the now unnecessary
   intruder deductions. Each retained protocol step remains enabled:
   its local pre-state is unaffected by the deleted steps, and its
   original fresh values remain pairwise fresh after deletion. Keep
   the same substitutions and order of retained steps. The shared
   Equality restriction is unchanged; erasing events cannot create
   a violation of it. This embeds every full violation's
   `Revoked(s,e,r)@i` and `GrantIssued(s,e,m,r,k)@j`, with `i < j`,
   into the issuance-only trace, preserving all values and relative
   time order.
2. Forget the output facts only after the above projection. None of
   the five rules has `In`; the target and retained witness observe
   only protocol actions, never adversary `K`. Therefore deleting
   the five explicit output conclusions and the two exact let blocks
   used solely to form outgoing grants cannot affect the local
   transitions, freshness, action labels, or the selected violation.
   All original authority/eligibility/rotation facts survive.
3. The final witness slice is *not* a general trace-equivalence claim.
   Falsity of this exact universal formula has a witness consisting
   of one selected issued grant j and one earlier revocation i, with
   matching s,e,r. In the network-erased theory both grant-issuing
   rules are state stutters: even FormerEligible is reproduced.
   Erase **every other issuing step**; the chosen i and j and all
   other local-state transitions are unchanged. In the sliced theory
   add one fresh-space-scoped linear observation token in Space_Setup,
   and consume it at either grant producer without reproducing it.
   The original fresh space identifier is produced once per Setup;
   each issuance requires SpaceCurrent for that scope. Since the
   constructed trace contains only the chosen issuance, its token
   is available. No bound on spaces, device setups, rotation or
   other rule instances is introduced. This establishes the
   direction needed for a universal safety proof: every original
   violation induces a slice violation. The reverse direction embeds
   a slice trace into the network-erased trace by ignoring the token,
   restores the original outputs at retained steps and uses the same
   original rule instances, with no required pairing or acceptance
   step. This also applies to the registered eligibility-preserving
   negative mutation; there is still one post-revoke grant witness.
   The original old-former-grant existential witness likewise needs
   only one retained issuance, but no witness result is claimed here.

The runner checks exact source hashes; rule/action/formula inventory,
the byte-exact Accept_Grant stutter, absence of retained In premises,
all five output edits and two output-only lets, absence of K in the
network-erased target/witness, exact stutter rule bodies for both issuers,
exact reversibility of the three observation-token edits, and commutation
with the registered negative mutation. Eight intentionally unsafe
projections are refused. It does not add [sources] or [reuse], disable
derivation checks, or weaken the actual model. Review the proof
preservation argument independently before accepting any original
theorem consequence.

Actual Mac Tamarin 1.12.0 / Maude 3.5.1, two jobs maximum, per-case
120 s / derivation 60 s, strict warnings:

```bash
python3 -B tools/core/verify_issuance_projection.py --jobs 2 --timeout 120 --derivation-timeout 60 --log-dir ./logs-issuance-projection-r1 --only issuance --only grant_after_revocation
python3 -B tools/core/verify_issuance_projection.py --jobs 2 --timeout 120 --derivation-timeout 60 --log-dir ./logs-issuance-state-projection-r1 --only state_issuance --only state_grant_after_revocation
python3 -B tools/core/verify_issuance_projection.py --jobs 2 --timeout 120 --derivation-timeout 60 --log-dir ./logs-issuance-witness-slice-r1 --only slice_issuance --only slice_grant_after_revocation
```

| Diagnostic | Exact-result status |
| --- | --- |
| issuance | timeout120, no verdict |
| grant_after_revocation | falsified, 16 steps (82.73 s) |
| state_issuance | timeout120, no verdict |
| state_grant_after_revocation | falsified, 16 steps (51.90 s) |
| slice_issuance | verified, 21 steps (0.84 s) |
| slice_grant_after_revocation | falsified, 10 steps (1.27 s) |

Each completed verdict passed Tamarin's wellformedness checks. Final
pair exit 2 PARTIAL; the two earlier pairs exited 1 due to timeout. This
is one promising projection proof plus the corresponding genuine
mutation traces, **not** a new base-campaign verdict. The slice has a
one-observed-grant token specifically for the counterexample argument,
not a bound proposed for the cryptographic protocol. Full G2 remains
INCOMPLETE. Existing 31 original lemmas, 11 witnesses, and 25 negative
controls remain unchanged.

### Supplemental multiple revocation and re-add model (29/12)

`core/models/candidate-membership-revocation.spthy` is a separate
symbolic authorization-state model, not a replacement for either
original model or proof of production cryptography, storage/DB
authority, transport, clocks or enrollment. Each space starts with a
fresh space identity and a linear current epoch/membership pair. Each
logical member has a current device head and an explicit durable
MemberDevice state. Multiple members are fresh and unbounded.
Add/revoke/re-add each publish fresh epoch and membership versions.
Revocation rewrites the **retained** device record from active to
revoked, rather than simply consuming an eligibility capability.
Re-add checks the current old device is revoked, keeps that record
and creates a fresh device and head for the same logical member.
Issuance matches the record regardless of its status, and explicitly
checks active state and both current axes before binding device, epoch
and membership in the GrantIssued event. Requests select independently
from published epoch and membership values, so replay or mixed old/current
values remain possible and neither guard is vacuous because of the
other. This corrects an initial uncommitted design that selected
old pairs only; its incomplete early run is obsolete, not evidence.

The separate runner `tools/core/verify_membership_revocation.py`
pins the exact full supplemental source, 9 formulas (3 witnesses,
6 safety) and six independent controls, keeping formulas and rule
inventories exact. Controls ignore grant status, repeat-revoke status,
re-add prior status, fresh device identity, requested epoch or
requested membership, respectively. Three positive witnesses require
two distinct logical members/device identities revoked in the same
space; grant on an old device followed by revoke, re-add, grant on
the distinct new current device, then revoke of that new device; and
two former members in one space followed by re-add and a grant on
the new current head. Each safety control is a negative counterpart,
not an assertion that an absent event is a completed proof.

The additional `tools/core/verify_membership_witness_schedule.py`
is **existence-only**. It guides search by choosing a finite schedule
of exact existing transitions per space. Each copied step has identical
state premises, fresh values, equality checks, actions and outputs,
plus one private linear schedule token; setup initializes the token.
The reverse trace map removes that token and replaces step-specific
rule names by their exact originating rule, verified byte-for-byte by
the runner. Every resulting transition therefore embeds in the full
corresponding (original or exact mutated) supplemental model with the
same target event terms/order. This is a restricted submodel; not
every full trace follows the schedule, and no general full-to-schedule
mapping is claimed. A found existential witness or falsifying trace
can therefore establish existence in the full model, but a verified
universal property or absent counterexample in this restricted model
says nothing about full safety. The runner allows only exact
exists-trace witnesses and expected-falsified registered controls;
it explicitly refuses universal safety schedules. No artificial
bound or omitted transition is introduced into the full model; original
G2 models and lemmas remain byte-identical.

Report supplemental direct and existence-diagnostic results separately
from all prior G2 counts and projection reviews.

#### Supplemental checkpoint: actual initial evidence

Corrected model SHA033c5a1744d4690f2968a2f1e27a6a25fac8780cea21543746b15b90c1d0cde3.
The obsolete paired-snapshot draft completed no verdict before its own
runner was stopped (first witness timeout). On the corrected model,
three full supplemental safety proofs completed directly:
`grant_checks_current_epoch` (2 steps),
`grant_checks_current_membership` (2 steps) and
`readd_changes_device` (62 steps).
The remaining direct state safety runs are separate.

Existence-only schedule diagnostics produced all three requested
witnesses: two distinct revoked members (14 steps), two former members
plus re-add/new-device grant (23 steps), and old grant/revoke/re-add/new
grant/new revoke (32 steps). The third timed out in the initial generic
schedule and was retried with a strictly narrower existence-only token
carrying the already-selected member/device and current published
epoch/membership, matching those values on the two grant steps. Exact
rule-copy reversal checks still pass, so the resulting trace embeds
without token in the unchanged supplemental model. The more restrictive
schedule is not a full-to-schedule map and cannot prove safety.
All six distinct registered mutants produced actual falsifying traces
(status ignored grant 12, repeat revoke 14, re-add status 7, re-add
old-device reuse 10, stale epoch 8, stale membership 8 steps). These
mutant-existence results also lift by removing the token. They are
supplemental model evidence and are not additional original G2 proofs.

For the remaining supplemental state safety properties a separate
structural review argument: each device identity is created only by
fresh Add or ReAdd, and a fresh identity cannot equal any old device.
Starting with exactly one active record per new device, Revoke requires
active and replaces it with revoked; Issue stutters the same record;
ReAdd requires the revoked current head, returns the old revoked
record and adds only a fresh different device. Thus in the base model
old identity never returns to active (induction over transitions),
repeat revoke cannot match active, and a record with revoked state
can only have originated at an earlier Revoke. Distinguish this review
argument from actual completed direct Tamarin safety proofs.

### Acceptance counterexample projections (C3, diagnostics only)

`tools/core/verify_acceptance_projection.py` pins the same original
models, exact split, formula bodies, original verifier checks and
network outputs. For `grant_authenticity` and
`reject_prior_epoch_after_rotation` (and exact registered mutants
`grant_unsigned`, `grant_epoch_membership_ignored`), a hypothetical
counterexample requires one chosen GrantAccepted event. All other
Accept_Grant rules consume/reproduce precisely MemberCurrent, without
Out or state mutation. Erasing their input and action steps therefore
does not remove any output or enabling state; every retained transition,
including all grant issuance and rotations, keeps event values and
order. Authenticity's absence of an earlier matching GrantIssued
remains true in this image since all GrantIssued actions are retained.
For rejection, both the earlier Rotated event and accepted old epoch
terms are retained. Adding a linear token per fresh Space_Setup and
consuming once at the chosen Accept is sufficient to preserve that
counterexample; erase other accept steps worldwide. No bound on
setup, issuance, rotation or cryptographic computation. Conversely
forget the added token and every retained step is the exact original
or exact mutated rule, with the same verifier and messages. This
is a property-specific violation-preserving transformation, not a
general trace equivalence.

For `pair_reusable` and the exact `pairing_accept_once` formula, a
violation requires two distinct PairAccepted timepoints for the same
sid. Erase other Pair_Receive steps and retain those two. The reusable
mutant returns both PairMayReceive and PairLive, hence erasure is an
input-only state stutter. The original Receive consumes these facts;
erasing an unused such step leaves additional positive facts, and
no other rule has a negative premise or uses absence of them.
There is no Out or new freshness, and all message producers and
derivations needed by retained inputs remain. Restriction checks on
the retained receive actions are unchanged. Two tokens created with
each fresh Pair_Setup are enough for the two selected receive steps;
no bound on other pairing sessions/steps. Reverse: ignoring token
facts yields precisely the original or registered mutant transition.
This claim only preserves counterexamples of the exact once formula;
not other pairing properties. All original models remain unchanged,
and mutation commutes with the token transformation. Static checks
refuse unreviewed target and changed original sources. Actual
diagnostic run is separate from full-campaign counts.

Important acceptance-projection qualification: the initial C3 variants
use the pinned Pairing/Space split. Unlike the prior issuance-only
projection, the selected rules **do** read network input; disjoint state
fact names alone are insufficient to establish disjoint attacker
knowledge. These split+token experiments therefore require an additional
independent knowledge-erasure argument before any positive proof can
be lifted. A negative trace can still embed by using only retained
protocol transitions when their network inputs are derived from that
subset. To avoid any reliance on the split for universal targets, the
runner also generates full-theory token variants: both original
sections' complete protocol rules and network outputs are preserved,
and only the exact token additions in the selected acceptance rule and
setup differ. The previous counterexample map applies directly to
these full-theory variants. Their target/witness formula and registered
mutants commute exactly with the transformation; no claim for unrun
variants.

A separate pairing-reuse existence-only schedule uses exact mutated
Pair_Setup, Scan, Respond, CheckReply, Compare, Send, Receive, Receive
rules with a private session/phase token. The two Receive copies are
the actual registered reusable mutant; no altered signature, expiry
or cryptographic guard. Other rule copies keep all network outputs,
freshness, state and action values. A found counterexample in this
schedule lifts to the full mutant by erasing token and restoring exact
rule names, because omitted rules (including the other protocol
section) are optional and no hidden external input is added. This
subset/existence diagnostic does not establish safety when no trace is
found. It is not the full-to-slice equivalence argument.

The three remaining direct supplemental state safety cases
(`grant_uses_active_device`, `device_revoked_once`,
`readd_requires_prior_revocation`) all timed out at 120s. Thus the
supplemental full-model direct safety count is 3/6; the separate
existence-only diagnostics give 3/3 witnesses and 6/6 mutation traces.
Manual state induction argument remains above and is not counted
as a prover verdict.

**C3 actual strict run (29/12):** one prover, 3 GB/2-core wrapper,
120s/target, 60s derivation timeout, no disabled checks:

```sh
python3 -B tools/core/verify_acceptance_projection.py --jobs 1 --timeout 120 --derivation-timeout 60 --log-dir ./logs-acceptance-projection-r1 --only grant_authenticity --only grant_unsigned --only reject_prior_epoch_after_rotation --only grant_epoch_membership_ignored --only pair_reusable
```

Exact split+token grant_authenticity, grant_unsigned,
reject_prior_epoch_after_rotation and grant_epoch_membership_ignored
all timeout120 (derivation checks ended, source saturation completed
after open-chain cap; no final proof summary). Pair_reusable **falsified,
20 steps, 72.96s**, strict completed trace. Exit1 overall (1/5 expected
diagnostic verdicts). This negative trace embeds in the full registered
mutant by keeping the exact retained pairing and intruder transitions
and deleting the two-token observation facts; omitted Space protocol
rules are optional, and no additional network knowledge was assumed
by the smaller model. The broader two-way split-preservation claim
remains separate/unreviewed; only the found counterexample is recorded.
Full-theory token variants and additional pairing guided handshake are
prepared/static-checked but not executed; do not count them. Original
source, formulas, derivation checks and 25 registered mutant inventory
unchanged. No further prover runs while the higher-priority build runs.

#### Result table (categories deliberately separate)

| Scope | Positive/witness | Mutants | Status |
| --- | --- | --- | --- |
| Historical projected campaign (B5) | 10/31 including 3/11 witnesses: 9 split Boundary and 1 unchanged Manifest | 4/25 expected traces (split Pairing) | Incomplete; do not count split variants as full Boundary proofs |
| Narrow issuance projection 4aa077a, Claude reviewed | 1 verified | 1 falsified | Reviewed for this scope only, Ember review pending; separate from originals |
| Historical acceptance diagnostics | 0 new positive | 1 pairing-reuse falsifying trace | 6 Manifest and 4 grant/epoch cases timed out; pairing trace lifts but remains unreviewed |
| Supplemental full model (separate C) | 3/6 direct safety verified; other 3 timeout | Not completed directly | Not G2 original |
| Supplemental existence-only schedules | 3/3 witness traces | 6/6 falsifying traces | Restricted trace embedding, not a safety proof; not G2 original |

No full-original proof tally increased by the last three rows. The first row is a historical projected-mode result, not 14 direct original-theory verdicts.

### H3 proof-search work (30/12, G2 still incomplete)

The retained `tools/core/verify_h3_witness_schedules.py` uses private
linear phase tokens to copy exact registered rule/mutant steps. Removing
the tokens and restoring rule names reverses the copy; all original
premises, Fr, In/Out, signature/authority/fence checks and event terms
remain. A found existential/falsifying trace embeds in the full registered
theory; no opposite map is claimed, no universal safety from absence.
O reran grant_unsigned, grant_epoch_membership_ignored,
receipt_signature_ignored_bound and receipt_replay_treated_as_conflict_bound:
4/4 expected negative traces, no new positive proof. Prior exact trace
maps remain pending independent review.

The other experiments (induction, source-origin/KU helper, ranking,
deterministic grant dedup, automatic sources, receipt projections and
public-pair aggregate) did not produce a completed security verdict.
Source precomputation at limits 10 and 20 produced identical raw and
refined 26 source cases / 231 partial deconstructions. Signature-input
matching was rejected by strict derivation; the O invocation also refused
execution without the explicit rejection-only opt-in (not a verdict).
Larger heap/time or unknown assumptions are not evidence. O2 removes
these exploratory tools from the integration branch; exact source/history
remains in the local original model branch at 4b0165a. No proof is lost.
Next use smaller independent protocol theories with explicit assumptions
and composition obligations, not more heuristics on the same large theory.

### Integration scope (Việc O)

The receipt design test is described separately in
[server commit receipt](server-commit-receipt.md). The symbolic B5
theory uses an abstract commitment and ideal historical key fact.
The Rust receipt probe distinguishes content commitment, issuance
metadata and signed receipt identity and models the exact live fence
and CAS, but only under `cfg(test)`. Neither is a refinement proof
of the other or of the production Rust/DB/API/storage. In particular,
the candidate does not yet consume verified receipt authority, so H1
remains open (see the threat model).
No conclusion about production H1, G2, wire format or AC follows
from integrating these model sources.

The historical B5 campaign command at 3e6d5e1 used `--projected`.
The raw logs identify Pairing Projection and Grant Rotation Projection
for nine of the ten positive verdicts and Pairing Projection for four
negative traces (including the repaired comparison control run). Only
`destructive_requires_independent_anchor` used the unchanged Manifest
theory in that campaign. This distinction corrects the older shorthand
“14 direct” in coordination notes; no independent two-way split
review or full Boundary proof is inferred. Earlier pre-B5 results
remain historical on their own inputs.

Historical counts above refer to the exact respective source hashes
and invocations, not to a cumulative pass. Structural checks only
validate inventory, transformations and refusal fixtures. A strict
timeout, exhausted budget/heap, derivation warning, unrun helper or
missing named verdict remains incomplete. Existence-only schedules
can contribute actual trace evidence in their stated scope, not
universal safety. Independent review of the trace maps and actual
production authority remains necessary.
