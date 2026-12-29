# Việc 10: app hai người dùng thử (đang triển khai)

Căn cứ `dot-backlog` và nháp Ember `app-hai-nguoi-luong-man-hinh-trang-thai-loi.md`
ở `d59ca52`. Chỉ dữ liệu giả, Debug simulator / emulator; không phải luồng
phát hành, không nâng AC/G2. Tầng giao diện không thay thế quyền server.

## Bước đầu: thiết bị và danh sách Space

- OTP vẫn chỉ là `otp_only`; không tự nâng quyền hoặc mở két. ID của máy dùng
  để đối chiếu snapshot **phải** do adapter độc lập xác minh binding phiên/
  thiết bị (fixture ở test), không lấy installation UUID, trường client tự
  khai hoặc bản thân danh sách thiết bị làm bằng chứng.
- Dùng đúng hai route `POST /v1/dev/devices/list`, `POST /v1/dev/spaces/list`
  từ việc 4/5. Mỗi request chỉ chọn operation cố định; không có body, file,
  khóa, tên người dùng hoặc URL tùy ý. Chỉ đọc Space sau khi list thiết bị có
  đúng máy đã bind, active, và đúng một primary active; cả hai snapshot kiểm
  trùng ID, định dạng, kích thước. Reply 200, JSON, `Cache-Control: no-store`
  bắt buộc. Mọi lỗi quyền/format/network generic. Không cache hoặc log JSON.
- `DevPeerState` là reducer metadata tạm, không phải nguồn quyền: OTP không
  có danh sách; trạng thái thiếu snapshot/đang kiểm/denied/closed không có
  hành động. Phân biệt primary/secondary, owner/member, Locked; khóa hoặc
  loại bỏ qua logout/background/deny phải xóa snapshot và hủy mọi completion
  cũ. Không suy diễn mất quyền tức thời trong lúc offline. Danh sách hành
  động là trần hiển thị (không phải xác nhận đã có member, invite, quota hay
  reauth để thực thi); thao tác thực tế còn phải hỏi server.
- Chưa có transport production hay fixture proof trong app: interface đọc
  chỉ nhận enum, test adapter phải ghép proof độc lập vào từng operation. App
  executable thường hiện tại cố ý deny việc 4/5; không được đổi sang mint proof
  từ OTP/header. Test hai bên sau này dùng harness chỉ tồn tại khi build test,
  xác thực OTP thật qua Mailpit/PG17 giả, bind hai actor server-side, ánh xạ
  capability dùng riêng từng session/operation; không nhận ID/quyền từ app.
  Route dev fixture cần no-store kể cả error (việc 5 đã bổ sung; kiểm việc 4
  khi nối harness), body giới hạn và transport loopback/bridge cố định.
- Release marker `DevPeer`/`devpeer.` được scanner kiểm; iOS source loại hẳn
  khỏi Release đồng thời có guard simulator Debug; Android source `debug`.
  Flag host test Swift chỉ có hiệu lực trên macOS và không cho thiết bị thật.

## Tiếp theo / không chứng minh bằng mock

Nối danh sách vào màn hình theo nháp Ember, thực hiện tạo/mời/nhận/xác nhận/rời/
thu hồi qua fixture HTTP thực; chờ giao thức việc 5 ổn để có input, output rõ
và chuẩn xác. Việc 6/7 cung cấp provider giả, upload/manifest, lease và vé đọc;
khi đó app mới gửi/nhận ciphertext qua `core/` và không gửi bản rõ. Chưa có
preview media hoặc key provisioning ở lát đầu. Không hiển thị lời hứa thu hồi
nội dung đã xem; ràng buộc phiên xem và hạn vé do server. Không có simulator,
emulator đã chạy tại Mac này; cần hai session/runtime thật và artifact scan
head cuối. Test host và compile test APK không phải runtime hoặc E2E.

## Checkpoint cục bộ 28/12/2026

- Swift macOS host XCTest: 9/9 (reducer + read contract, transport giả chỉ
  trong test). Không gọi simulator hoặc server. Android JVM: 8/8; Android
  platform codec 2 ca đã compile cùng test APK, chưa chạy emulator.
- Build Android Release và scan artifact thật đạt; 5 scanner test âm/dương
  đạt, gồm marker DevPeer. Chưa build/scan iOS artifact head cuối.
- Không có request media, key grant, invitation mutation hay native HTTP
  round-trip trong checkpoint này; chưa phải kết thúc việc 10.

## Checkpoint TCP thực trên host (28/12/2026, nền việc 5 `42eba1b`)

`bash tools/mobile/verify_peer_metadata_host.sh` dựng đúng Swift metadata client
trên macOS, chạy test riêng được đánh dấu ignored mặc định bằng PG17 runner
`--peer-host-tests`. Test app server tạo 3 tài khoản giả, gọi OTP issue/verify
service thật và lấy session đã lưu, mail code chỉ lấy trong test process
(không Mailpit/native HTTP OTP). Bind thiết bị bằng assertion fixture riêng;
capability đọc ngẫu nhiên mỗi actor chỉ giữ ở server/test process. Route đọc
thiết bị/Space có no-store; capability chỉ list, dùng cho revoke đều bị từ
chối. 3 thời điểm pending, accepted, revoked: Swift thật qua TCP loopback
đọc 2 snapshot actor và 2 denial controls mỗi lần. 1/1 test PG17.12 đạt;
12 native + TCP Space và 3 native + 2 device HTTP regression, clippy fixture
đạt. Không media, không bản rõ, **chưa có** OTP HTTP/Mailpit cho hai app, iOS
simulator hoặc Android runtime, trao đổi ảnh, lease/PoP thật, hay G2 proof.
Normal executable vẫn deny fixture proof; runner/harness chỉ tồn tại test.

## Android opt-in metadata fixture (chuẩn bị)

`tools/mobile/verify_peer_metadata_android.sh` dùng cùng Rust/PG17 fixture khi
có emulator API29 x86_64 sở hữu rõ (`ANDROID_SERIAL`, `DUETVAULT_PEER_AVD_NAME`),
không tự tạo runtime/chấp nhận license, từ chối máy thật hoặc AVD khác. Runner
chỉ cài debug + test sau kiểm sở hữu; fake capability truyền qua stdin ADB vào
cache riêng, xóa sau đọc/lỗi, không đưa argv/log hoặc APK thường. Kotlin dùng
`DevPeerReadClient` và Android JSON codec thật, loopback emulator bridge cố
định, cap 32 KiB, không body, không redirect, hai actor + denial controls cùng
fixture như Swift. Test APK opt-in compile đạt, class có ở test APK opt-in và
vắng mặt trong APK test mặc định; 3 launcher guard unit đạt. **UNRUN runtime** vì
Mac chưa có emulator, không suy ra app Android đã nối mạng. Việc trao đổi ảnh
còn phụ thuộc việc 6/7; chưa chứng minh ảnh, key provisioning hay plaintext
capture đầy đủ.


## Checkpoint upload ảnh giả trên host (nền việc 6 `954737c`)

`tools/mobile/verify_peer_upload_host.sh` dựng thư viện UniFFI riêng với feature
`peer-upload-fixture` (mặc định tắt). Core tạo bitmap giả cố định 16×16 trong
RAM, dùng `FileEncryptor` thật và khóa file ngẫu nhiên, xác thực Space/epoch/object;
Swift chỉ nhận ciphertext và SHA-256 ciphertext. Core kiểm giải mã đúng bitmap,
tag xác thực file lỗi và sai context đều bị từ chối; không xuất khóa/bản rõ.
Host Swift chỉ có transport loopback cứng, nằm ngoài tất cả target app; không
có proof fixture hoặc transport này trong executable thường. PG17 dựng lại OTP
service thật với fake mail trong test process, bind device bằng fixture riêng;
OTP không cấp quyền. Host chạy reserve, issue, một PUT ciphertext, complete và
commit qua TCP app/broker/provider giả; proof sai, commit sớm, replay PUT đều
bị từ chối, retry commit đúng được chấp nhận. Test chặn BMP/sentinel bản rõ ở
mọi body loopback app/broker, ghi digest/kích thước ciphertext và đối chiếu
object, quota, upload đã commit trên PG17. Không log ID, khóa hoặc nội dung.

Kiểm cục bộ: metadata TCP host 1/1 và upload TCP host 1/1 (ledger 51,
0 failed/ignored trong từng runner opt-in), native receipt guard 10/10,
core fixture unit + clippy và app test-cfg clippy đạt, Cargo.lock không đổi.
Android JVM 63/63, compile instrumentation opt-in, Release APK thực build và
scan không có marker dev; Python mobile 15/15.

Đây là **host candidate evidence**, một actor upload; không phải cặp app chạy
trên simulator/emulator, không claim production device PoP, provisioning khóa
giữa hai người, manifest mã hóa hoặc giải mã phía người nhận. Work7 cần cung
cấp download/lease trước khi nối luồng nhận ảnh. Feature này không thay core
release hay định dạng; release scanner tiếp tục cấm marker DevPeer. Không nâng
G2/AC hoặc tick release gate.

## Checkpoint hai actor trao đổi ảnh giả qua read fixture (nền việc 7 `497bdf4`)

`tools/mobile/verify_peer_upload_host.sh --exchange` tạo PG17 riêng ledger 52,
hai tài khoản/device giả độc lập, hai OTP session có thật từ service (fake mail
code chỉ ở test process), bind fixture riêng, tạo Space và confirm membership
bằng giao dịch thật. Không tự tạo trust từ OTP. Một executable Swift macOS
host chạy hai key holder Rust độc lập qua UniFFI: mỗi identity có keypair mới,
recipient pin public key owner trực tiếp từ fixture và đúng device ID. Owner
sinh container/file key, tạo grant HPKE/chữ ký bằng primitive core hiện có, bọc
file key; Swift chỉ truyền grant và wrapped key dạng opaque, ciphertext,
digest và public identity, **không** nhận raw secret hay plaintext từ FFI.
Recipient kiểm chính xác Space/epoch/object và membership version dương hiện
tại trước khi unwrap; API Work7 chưa có chữ ký hàm accept_grant của Work11 nên
adapter kiểm lại scope/version sau khi xác thực grant, trước mọi use/unwrap.
Không đổi thuật toán hoặc wire format. Test core từ chối đúng chữ ký nhưng sai
version cũ/mới/0, epoch khác, thiết bị khác, owner key thay thế cùng ID, grant
hoặc wrapped key bị sửa, và ciphertext bị sửa.

Owner upload thực bằng Work6 TCP app/broker vào cùng provider read-capable
Work7. Recipient dùng **credential khác**, lease → vé đọc → challenge → proxy
→ broker → provider, bad proof burn chỉ challenge, lấy challenge mới, nhận
chính xác ciphertext đã upload, recipient tự mở và so với BMP giả trong Rust.
Replay bị từ chối. Owner thực hiện revoke membership trong DB sau khi vé đã
completed; member không lấy lease mới. App/broker upload và app/proxy/broker/
provider read-side ingress đều kiểm body bounded, cấm BMP/sentinel bản rõ;
provider ghi đúng một PUT có header ciphertext ứng viên, đối chiếu digest và
size với committed row, quota used và một read ticket completed. Exact
host exchange test đạt, không dùng dữ liệu thật, net ngoài loopback hoặc
production executable. Không log ID, bí mật hay nội dung ảnh.

Giới hạn: hai actor/session/keypair độc lập nhưng cùng **một host Swift test
process**, không phải hai app iOS/Android chạy runtime. Grant truyền opaque
trong RAM giữa hai host key holder, không có API durable grant delivery,
manifest sync/anchor persistence hoặc real device PoP. Revocation chứng minh
đường cấp quyền mới bị từ chối; không hứa xóa ảnh/khóa đã nhận. Không claim
production crypto, G2, AC hay gate. Các app vẫn cần triển khai UI/provision/
transport production và test hai thiết bị/simulator khi môi trường có runtime.

Kiểm checkpoint: ba runner host riêng metadata/upload/exchange đều 1/1, 0
failed/ignored, ledger 52; exchange cuối 1.59s test body. Core fixture 2/2 +
strict clippy, app test-cfg strict clippy, native guard 10/10, locked metadata.
Work6 native upload 13/13 và app TCP upload 1/1. Android JVM 63/63, compile
instrumentation opt-in, Release APK thực scan đạt; iOS generic physical SDK
Release build/scan đạt, binding default không có symbol owner/recipient/grant
fixture. Không chạy runtime iOS/Android.

## Checkpoint Kotlin/JNA JVM host độc lập

`tools/mobile/verify_peer_exchange_jvm.sh` dựng binding Kotlin UniFFI từ đúng
Rust feature opt-in `peer-upload-fixture`, dùng compiler Kotlin 2.1.0 và JNA
5.19.1 đã có trong Gradle cache local; Gson chỉ thuộc chương trình host test,
không thêm dependency app. Thiếu cache/JDK17 thì dừng, không tải dependency
hoặc runtime. Compiler chạy `-Werror`; host kiểm JNA nạp đúng dylib được dựng
cho candidate, không dùng library giả hoặc stale. Không có source này trong
target Android; fixture binary wrapper nhận fake capability qua env sạch từ
Rust test, không có proof trên argv/log. Không redirect, không proxy ngoài,
loopback cứng, request/reply có giới hạn và no-store.

Cùng PG17 ledger 52 fixture với Swift: hai tài khoản/session/device thật từ
OTP service + bind fixture riêng, hai key holder Rust qua Kotlin/JNA. Owner
upload ảnh giả ciphertext qua Work6, recipient accept grant HPKE/chữ ký + file
key wrapped, lấy lease/ticket/challenge qua Work7 actual proxy/broker/provider,
kiểm bytes nhận đúng ciphertext và Rust recipient giải mã/xác thực BMP giả.
Không plaintext/secret qua JNA, chỉ ciphertext/digest/public identity/grant &
wrapped key. Bad proof burn, challenge mới, replay denied, revoke member và
fresh lease denied; cùng capture ingress, committed bytes/digest và đúng một
provider PUT. Final Kotlin/JNA native host **1/1**, 0 failed/ignored (2.19s
test body), độc lập với Swift host. Default generated Kotlin binding không có
các symbol DevPeerFixture. Inherited Work7 trên 9d14397: native read 6/6
(100.85s) và actual TCP read + real proxy SIGKILL/restart 2/2 (102.92s), 0
failed/ignored. Full vault-dev feature suite 23/23, strict clippy đạt.

Đây là JVM macOS host, **không** phải Android VM, Android Keystore, thiết bị
hay emulator. Không nâng AC/G2/gate. Hai key holder cùng host process; grant
opaque truyền trong RAM, không có durable app-facing grant API. Cần runtime
Android/iOS thật, UI, production PoP/provision/manifest sync theo các phần kế
hoạch trước khi claim hai app trao đổi ảnh.


## Bổ sung kiểm soát host sau review Ember

Các marker dev peer và tên entry trong APK/IPA phải bị từ chối ngay cả khi R8
đổi tên class; regression dùng DEX tổng hợp R8 thực, không claim chạy Android.
Launcher Android ghi file riêng staging, hardlink không ghi đè, luôn thử dọn
(staging và đúng inode của config) trong finally kể cả ADB timeout. Emulator
vẫn được kiểm danh tính trước cleanup; mất kết nối hoàn toàn thì không thể
khẳng định đã dọn trên máy. Dylib feature-only Swift/JVM chỉ dựng trong thư
mục tạm riêng, kể cả khi caller dùng cache Cargo chung cho test DB. Capture
body kiểm mọi đoạn marker liên tiếp từ 8 byte và header BMP giả ở mọi offset;
không phải bộ phân loại plaintext tổng quát.

Test host có hai Space/tài khoản tách biệt: thu hồi member giữ ân hạn H1 cho
vé đọc đã cấp, không mint từ lease cũ, charge đúng phạm vi đọc; thu hồi device
cắt ngay cả khi membership còn nguyên. Trường hợp device dùng session OTP
riêng và enrollment do primary xác nhận theo fixture domain thật, giữ khoảng
chờ OTP 60 giây và lấy giờ DB mới sau các transaction. Thử lease chưa từng
mint và vé đã có challenge trước revoke, kỳ vọng không mint, không challenge
mới, proxy từ chối 0 byte, session revoked và không charge/egress mới. Không
nới luật H1, không đưa fake proof vào executable thường. Bằng chứng runtime
hai app và production key distribution vẫn chưa có.

Biên nhận local correction trên PG17 ledger 52: Swift host 1/1 (hai hành
trình, 64.33s) và Kotlin/JNA host 1/1 (hai hành trình, 65.39s), cả hai 0
failed/ignored; khoảng 61s là chờ OTP theo giờ DB thật. Cả hai kiểm charge H1
bằng ciphertext size, device cut 0 byte/charge, đúng một vé revoke và ba lease
revoke, session revoke đúng lý do; mỗi hành trình dùng actor/Space riêng.
Python mobile 23/23, synthetic R8 regression và timeout/partial write/
replacement cleanup; capture unit red trước/green sau bằng rustc test nhỏ;
hai script fixture target failure red trước/green sau. Strict app clippy với
cfg test PG17 đạt; dylib chỉ ở thư mục tạm, xác minh cả hai đã được dọn. Không
có emulator/simulator hoặc production runtime evidence mới.

## Tích hợp main sau PR 115

Merge thật với main `5fe470b` (tree đúng `0f025e9`); giữ nguyên migration 0051,
0052, fingerprint catalog 52 `624bd7fcb5aee53b41b8e3e289c4c2bd7a890839ba81f4c9bd04e7ff6296be0d`
và bộ điều khiển socket deadline. Host observer chỉ là feature của dev-dependency
app test, thấy body đã giới hạn 4096 byte trước parse; không thêm router hoặc
quyền đọc. Host lấy manifest_version qua API fixture đã xác thực (deny với
proof sai), refresh sau complete, giữ exact commit version khi retry; kiểm
ACK Finish sau mất phản hồi đã commit theo đúng Work7. H1 member grace và
hard device cut vẫn là hai hành trình độc lập.

Swift host trên PG17 mới: 1/1, hai hành trình, 64.38s, 0 failed/ignored;
feature dylib trong thư mục tạm đã dọn. Đây là host-only, không phải runtime iOS.

Kotlin rerun ban đầu đã tìm ra lỗi fixture qua ranh giới giây: quota genesis
không cùng `accounts.created_at` bị guard 0006 từ chối đúng (SQLSTATE 55000).
Không đổi luật/SQL guard: quota genesis đọc đúng instant đã lưu của account,
cloud creation và assertion/OTP riêng vẫn dùng clock DB mới. Hành trình hard
revoke cố ý đợi qua ranh giới giây DB trước genesis fixture; readiness và
fingerprint catalog được kiểm trực tiếp trước mỗi hành trình. Kotlin/JNA
rerun mới đạt 1/1 (hai hành trình), 66.36s, 0 failed/ignored, cả hai ghi đúng
`624bd7fcb5aee53b41b8e3e289c4c2bd7a890839ba81f4c9bd04e7ff6296be0d` và thư
mục dylib feature đã dọn.

Swift host rerun sau cùng trên fixture đã sửa: 1/1 (hai hành trình độc lập),
64.12s, 0 failed/ignored; cả hai kiểm readiness và catalog đúng
`624bd7fcb5aee53b41b8e3e289c4c2bd7a890839ba81f4c9bd04e7ff6296be0d`. Swift
metadata host 1/1 (1.57s), 0 failed/ignored. Hai host exchange thực thử
manifest authority + exact Finish retry, H1 read charge đúng ciphertext size,
hard device revoke cắt lease/ticket/session và không egress mới. Không claim
xóa key/ảnh đã cấp cho người nhận hay hai app chạy trên thiết bị thật.

Local checks trên code cuối: strict app PG17 test-cfg clippy, proxy all-feature
clippy + 34/34 tests (bao gồm child TCP thực và raw socket deadline), core
feature opt-in 28/28, 0 failed/ignored; artifact feature trong temp đã dọn.
Static DB 6.719 checks + 2.901 mutation fixtures, migration runner 75/75,
native receipt guard 10/10, Docs 60/60, mobile Python 29/29. Android JVM 63/63
(8 peer tests), debug/release lint, scan hai APK Release (thường và bật cờ
Debug) đạt, instrumentation opt-in compile-only. iOS unsigned generic
iphoneos SDK Release build + scan đạt; default Swift/Kotlin bindings không
có symbol DevPeerFixture. Không có simulator runtime trên máy, không nâng
AC/G2/gate. Migration 0051/0052, catalog pin và raw socket owner giống main.
