# Kiểm chứng bổ sung ứng viên G2 (việc 11)

**Phạm vi:** dữ liệu giả, ứng viên `0x8001`; không quyết định thuật toán hoặc
định dạng bản phát hành, không nâng AC, không ký/tick G2. Chuẩn bị cho Claude,
Ember và người thẩm định độc lập. [ADR-0011](../adr/0011-dinh-dang-v1.md) vẫn có
trạng thái đề xuất.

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
  `bash tools/core/verify_g2_candidate.sh formal`. Chạy từng lemma (25, gồm
  8 reachable) của hai mô hình nguyên bản, rồi dựng và chạy 17 mutant trong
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
| DVPK | Mẫu có dạng đúng, byte bất kỳ, canonical round-trip; kiểm KEM còn F6, không claim đã đóng |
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
ciphertext không nhất thiết giống nhau. Fuzz dài chưa chạy vì
`cargo-fuzz`/nightly engine chưa có, và cần review tooling nếu thêm.

## Mô hình và kiểm âm (kết quả chưa đầy đủ)

Theo bản nháp Ember `proverif-fuzz-tinh-chat-an-toan.md` tại `d59ca52`,
Tamarin được chọn vì có linear state và thứ tự sự kiện. Cả hai bản dưới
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
Fork chỉ đóng băng khi quan sát xung đột có chữ ký, không có tính công bằng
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
| PR 91 F3 Argon2id | Giữ ứng viên, chưa chốt trần hay thông số. Cần đo điện thoại thật G3. |
| PR 91 F4 / B-S1 | `accept_grant` yêu cầu đúng Scope (ID + epoch), mốc membership dương tối thiểu; từ chối epoch cũ/mới lệch, version cũ và mốc 0 kể cả chữ ký hợp lệ. Manifest từ chối thấp hơn epoch floor kể cả FirstSeen; anchor đã có kiểm sequence/epoch/policy/membership. Không đổi wire, vector độc lập vẫn kiểm. Nguồn snapshot/neo độc lập, kiểm membership hiện hành chính xác, và chính sách replay khe/app trước phát hành vẫn cần review. |
| PR 91 F6 | Corpus DVPK mở rộng; validation KEM theo thư viện/đặc tả ứng viên chưa xử lý, cần review G2, không tự triển khai primitive. |
| PR 91 F7 | Giữ layout ID ứng viên; quyết định bản gốc/tối ưu/thumbnail và ID cần review khi nối space thật. |
| PR 91 F8 + vault-store nợ 7 | Hai generator đã kiểm được bằng một lệnh local. CI chưa cài `cryptography`: đề xuất ADR 0017+ nếu thêm runtime test dependency ghim phiên bản/hash sau phê duyệt; chưa thêm package hoặc workflow cài đặt. |
| PR 92 so mã, retry, receipt và backup slot | Vẫn cần UI/authority, rate-limit, deadline, receipt sau store settled và thử mở khe lúc tạo; không tự chốt UX hoặc protocol. |
| Vault-store nợ 1, 2 | Migration tài liệu chưa thành implementation vì layout chưa khóa; xử lý đĩa đầy và file dự trữ cần review cơ chế, chưa hứa xóa ảnh. |
| Vault-store nợ 3, 4, 5 | Đã đo catalog 10k/100k trong bộ nhớ host như bảng trên. Margin 16/8 MiB, page cache, directory fsync cần benchmark/thiết bị thật; model disk không phải power-loss vật lý. |
| Vault-store nợ 6 | **Sửa ordering trong candidate**: persist tên `.sync` ở thư mục trước khi sync tệp; regression model khi bước ghi lỗi và mọi cleanup lỗi. Chưa chứng minh hệ tệp/flash của máy thật. |
| Vault-store nợ 8 | App release, xóa ảnh gốc và migration hoàn chỉnh chưa nối; không claim sẵn sàng phát hành. |

Chi tiết phát hiện cần review nội bộ trong cuộc trò chuyện điều phối. Không
đưa dữ liệu, khóa, ID thật hoặc mô tả khai thác lên issue/PR công khai.
