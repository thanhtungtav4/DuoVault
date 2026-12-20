# Quy tắc bảo mật và mật mã khi viết code

Các quy tắc ở đây là **bắt buộc** và ưu tiên hơn [coding-standards.md](coding-standards.md). Thiết kế gốc nằm ở spec §4 (đặc biệt §4.3a); tài liệu này biến thiết kế đó thành luật cho người viết code và người review. Thiết kế mật mã đang ở mức *[Đề xuất]*, chốt ở cổng G2 sau thẩm định độc lập.

Vi phạm quy tắc “PHẢI/CẤM” là lý do đủ để từ chối PR.

## 1. Mật mã

1. **CẤM tự cài đặt thuật toán** (mã hóa, băm, KDF, chữ ký, KEM, giao thức). Chỉ dùng thư viện trong danh sách được duyệt ở ADR-0006 (ví dụ `aws-lc-rs`, `libcrux`, RustCrypto, `hpke-rs`, `snow`). Thêm thư viện mới cần ADR.
2. **CẤM tự ghép chế độ mã hóa.** Nội dung dùng STREAM qua thư viện có sẵn; không tự tạo nonce, tự cắt khúc, tự nối tag.
3. **Toàn bộ mật mã nằm trong `core/`.** App Swift/Kotlin và backend chỉ gọi API cấp cao của lõi (`encrypt_file`, `wrap_key_for_member`…); không gọi CryptoKit, `javax.crypto` hay crate mật mã trực tiếp, trừ thao tác với khóa phần cứng (Secure Enclave / Keystore) qua lớp bọc đã review.
4. **Ngẫu nhiên** chỉ lấy từ CSPRNG của hệ điều hành qua thư viện (`getrandom`/`OsRng`). CẤM `rand::thread_rng` cho khóa, `Math.random`, `arc4random_uniform` cho bí mật.
5. **So sánh bí mật** (tag, token, mã OTP, hash) dùng hàm thời gian hằng (`subtle::ConstantTimeEq` hoặc tương đương).
6. **Một DEK chỉ mã hóa một bản rõ.** Sửa, nén lại hay tạo phiên bản mới của tệp đều sinh DEK mới. CẤM mã hóa lại nội dung khác bằng DEK cũ (với AES-GCM, dùng lại khóa + nonce làm lộ dữ liệu). Nonce khúc chỉ do thư viện STREAM sinh (ADR-0006).
7. **Dữ liệu liên kết (AAD)** mỗi khúc PHẢI gồm phiên bản định dạng, mã thuật toán, ID tệp, ID két/space, epoch (spec §4.3a).
8. **Mọi định dạng có số phiên bản và mã thuật toán.** Trình đọc từ chối phiên bản lạ và mã thuật toán không nằm trong danh sách cho phép; không “thử giải mã đại”.
9. **Đổi định dạng là thay đổi phá tương thích:** cần vector kiểm thử mới, giữ khả năng đọc dữ liệu cũ, 2 người duyệt (CONTRIBUTING §5), và cập nhật đặc tả định dạng.
10. **Vector kiểm thử** cho mọi primitive và định dạng nằm trong `core/test-vectors/`, chạy trên Rust, iOS và Android. Không merge thay đổi mật mã nếu vector chưa qua trên cả ba.
11. **Fuzz** mọi parser định dạng (tệp, manifest, gói sao lưu, gói chuyển két, vé). Lỗi fuzz tìm được thành test hồi quy.

## 2. Khóa và bí mật trong bộ nhớ

1. Kiểu chứa khóa PHẢI bọc trong `secrecy::SecretBox`/`Zeroizing` (Rust); không `Clone`, không `Debug`/`Display` in ra giá trị, không `Serialize` ngoài hàm bọc khóa chính thức.
2. Giữ bí mật trong bộ nhớ ngắn nhất có thể; xóa (zeroize) ngay khi dùng xong và khi két bị khóa.
3. Bí mật vượt qua FFI sang Swift/Kotlin chỉ khi bắt buộc (ví dụ khóa khôi phục hiển thị một lần); bên app xóa bộ đệm sau khi dùng.
4. **CẤM ghi bản rõ ra đĩa**, kể cả tệp tạm, cache ảnh thu nhỏ, cache trình phát. Trình phát nhận khúc đã giải mã trong bộ nhớ.
5. Khóa phần cứng: dùng Secure Enclave / Android Keystore (ưu tiên StrongBox), yêu cầu sinh trắc học, mất hiệu lực khi thêm sinh trắc học mới (spec §4.3a).

## 3. Server không bao giờ thấy bản rõ

1. Backend, `proxy`, `relay` chỉ xử lý ciphertext và siêu dữ liệu tối thiểu. CẤM thêm endpoint nhận ảnh/video rõ, khóa két, mật khẩu két, khóa khôi phục.
2. CẤM xử lý nội dung phía server (nén, tạo ảnh thu nhỏ, nhận diện). Mọi việc đó làm trên máy (ADR-0007).
3. Tên đối tượng trên cloud là ngẫu nhiên; kích thước đã được đệm (Padmé) trước khi mã hóa.
4. Refresh token của provider chỉ `token-broker` giải mã được (khóa trong OCI Vault). CẤM API trả refresh token ra ngoài; CẤM ghi token vào log hay CSDL dạng rõ.

## 4. Log, metric, báo lỗi

CẤM đưa vào log, trace, metric, Sentry, analytics:

- khóa, nonce, token, mã OTP, mật khẩu, khóa khôi phục, chữ ký, vé truy cập;
- tên tệp, chú thích, album, EXIF, vị trí, ảnh chụp màn hình;
- email, số điện thoại, tên hiển thị (dùng ID nội bộ ngẫu nhiên thay thế);
- nội dung request/response body.

Được phép: ID nội bộ, mã lỗi, độ trễ, kích thước đã đệm, phiên bản app/định dạng.

- Bộ lọc dữ liệu của Sentry/OpenTelemetry PHẢI bật ở cả app và server, và có test (AC-69).
- Quan hệ chia sẻ và thời điểm truy cập là dữ liệu nhạy cảm: lưu theo thời hạn trong data map (spec §4.2).

## 5. Xác thực, phiên, quyền

Số chuẩn ở mục này lấy spec §14.2 và quyết định CTO 20/12/2026; lệch thì quyết định CTO thắng và sửa cả hai cùng PR. Kỹ thuật/chính sách do Ember CTO duyệt/ghi nhận; chi tiền/pháp lý/phát hành thuộc Smith.

1. Mọi yêu cầu API từ app được ký bằng khóa thiết bị và có chống phát lại (spec §4.4). Khóa thiết bị **P-256 là ứng viên** proof-of-possession, chốt G1/G2; ký manifest/gói Ed25519 là **đề xuất G2**, ký vé Ed25519/PASETO là **ứng viên ADR G1** — ba chỗ tách bạch, không chỗ nào bắt buộc suy ra chỗ kia.
2. Kiểm tra quyền **ở server** cho mọi thao tác, dựa trên ma trận quyền trong `domain`; app chỉ ẩn nút, không thay thế kiểm tra. Broker tự kiểm chủ/space/đối tượng/thao tác/đích cho từng vé, không tin client; vé đọc không thành quyền xóa.
3. **Reauth:** thao tác nhạy cảm (đổi email, xóa tài khoản/space/tệp, thu hồi thành viên/thiết bị, đổi cấu hình, chuyển chủ, ngắt/kết nối cloud, chuyển két/promote, tắt/đổi đích sao lưu, thêm thiết bị, xuất két) yêu cầu reauth **5 phút, một lần, gắn account + device + operation + target, không batch nhiều đích**, bằng thiết bị tin cậy + mật khẩu két hoặc sinh trắc học. **OTP không đủ** cho thao tác nhạy cảm hoặc cấp khóa. Ngoại lệ đổi email mất email cũ: **sinh trắc học không đủ**, bắt buộc thiết bị tin cậy + mật khẩu két hoặc khóa khôi phục + OTP email mới. Ma trận reauth đầy đủ thao tác × thiết bị × phương thức chốt ở **G1**; hiện code (`sensitive_action.rs`) đóng **9 thao tác chỉ máy chính** là mặc định tạm fail-closed — `DeleteAccount`, `DeleteSpace`, `DeleteItem`, `RevokeMember`, `ChangeSpaceConfiguration`, `TransferOwnership`, `DisconnectCloud`, `TransferVault`, `DisableBackup` — CẤM suy ra thao tác/thiết bị/phương thức ngoài 9 thao tác đó đã được phép; ma trận đầy đủ vẫn chốt ở G1. Theo code hiện tại `RevokeDevice` và `ChangeEmail` còn email cũ được phép mọi thiết bị tin cậy; kết nối cloud mới, đổi đích sao lưu, thêm thiết bị, xuất két chưa có enum/cổng trong `sensitive_action.rs` — residual cần bổ sung quyết định CTO/ma trận G1 (cto-decisions mục 16 #22), CẤM suy ra đã được phép.
4. **OTP/assertion/grant:** OTP 10 phút, tối đa 5 lần thử, gửi lại sau 60 giây; trần độc lập từng chiều email đích ≤5, tài khoản ≤5, thiết bị ≤5, IP ≤20 challenge/giờ; challenge mới hủy challenge cũ cùng tài khoản/email + mục đích + đích; assertion sau OTP ≤10 phút. Assertion provider/cloud ≤15 phút, grant nhạy cảm ≤5 phút, cả hai ràng buộc account + device + operation + target + audience + nonce, dùng một lần; grant kế thừa reauth (không lâu/mạnh/rộng hơn reauth, reauth hết hạn/bị thu hồi thì grant vô hiệu). Giờ server quyết mọi thời hạn; dung sai đồng hồ máy ±2 phút chỉ hiển thị/cảnh báo. Pepper/entropy OTP chốt G2 (B-S3), không tự đặt số khác spec §14.2.
5. **Thêm thiết bị/tạo space:** thêm thiết bị chỉ máy chính phê duyệt + reauth hoặc đường khôi phục; OTP/passkey chỉ xác thực, không cấp khóa. Đối chiếu fingerprint khóa công khai + nền tảng trước phê duyệt, pending 15 phút một lần, tối đa 3 lần thêm thành công/24 giờ (cảnh báo khi 2), trần 10 thiết bị tin cậy. Tạo space chỉ máy chính; thiết bị phụ không tạo space, không thu hồi/xác nhận thành viên.
6. **Vé truy cập (`contracts`) — bất biến, không bắt buộc Ed25519:** vé hiệu lực ≤90 giây, một lần dùng, tối đa 64 MiB, gắn space/đối tượng/thao tác/khoảng byte/thiết bị/epoch/policy; vé đọc CẤM dùng để ghi/xóa, retry phải xin vé mới. Định dạng/thuật toán ký vé (Ed25519/PASETO ứng viên) chốt bằng ADR G1; dịch vụ nhận vé kiểm tra chữ ký, hạn, phạm vi và proof-of-possession trước khi làm gì khác. Trần server thực thi mọi thao tác: 4 vé outstanding/thiết bị/space + 20/tài khoản + cấp ≤60/phút/tài khoản; prefetch chỉ đối tượng đang xem + đoạn kế tiếp.
7. **Proof-of-possession và thu hồi:** mỗi request/range PHẢI chứng minh giữ khóa thiết bị bằng chữ ký trên canonical payload (domain separation + phiên bản) ràng buộc ticket ID, method, space, object, range byte, body hash, audience, thời điểm + challenge; server giữ replay cache theo thiết bị (thiết bị + ticket ID + challenge/nonce) ít nhất tới khi vé hết hạn theo giờ server; replay cache này và bộ đếm byte hậu-thu-hồi 256 MiB/thiết bị/space PHẢI là trạng thái dùng chung nguyên tử giữa mọi instance/vùng proxy (hoặc vé gắn một instance/vùng, instance khác từ chối), ngoài hai trạng thái đó proxy CẤM lưu trạng thái nghiệp vụ khác. Replay, sai/thiếu bất kỳ trường nào, hoặc vé sao chép sang máy khác đều PHẢI bị từ chối. Thu hồi chặn cấp vé/lease mới ngay; lease 5 phút refresh 50% giờ server, phiên khóa ≤5 phút; vé đọc cũ sống ≤90 giây, proxy đếm byte hậu-thu-hồi và cắt ở 256 MiB/thiết bị/space; **CẤM quảng bá thu hồi tức thời**. Vé đọc **KHÔNG** kiểm thu hồi online từng request ở proxy; nếu G1/G2 đổi ngữ nghĩa này phải sửa số độ trễ và ghi hệ quả hiệu năng/điểm lỗi trong cùng PR.
8. **Vé phá hủy, fence, cách ly epoch:** vé xóa/ghi đè PHẢI kiểm online epoch/policy/membership/manifest tại thời điểm thực thi hoặc commit qua CAS manifest bắt buộc; không kiểm được/CAS thất bại thì fail-closed, CẤM xóa/ghi đè chỉ bằng vé cấp trước. Mọi commit CAS theo fence (`epoch`, `policy_version`, `membership_version`, `manifest_version`); lệch thì từ chối hoặc cách ly, không trộn một phần. Cách ly epoch cũ TTL ≤7 ngày, quota 100%, không đọc được, chỉ promote sau mã hóa lại DEK mới trên thiết bị tin cậy + xác minh + fence hiện tại; CẤM promote nguyên trạng ciphertext epoch cũ.
9. **Quota/suất/sổ khi viết code:** quota byte canonical, free 5 GiB = 5.368.709.120 byte ciphertext sau đệm, buffer FR-09a mặc định 2 GiB, đặt chỗ TTL 24 giờ tính ngay, trần phụ thành viên 25%, recovery/DeletePending 100% hạn 30 ngày + đường thoát kiểm toán, di chuyển miễn tính trùng có điều kiện TTL 7 ngày một lần chạy đóng băng ghi, suất owned 1/joined 3 cách đếm spec §10. Sổ/nhật ký/tombstone theo chính sách đích spec §4.4 (trần bản ghi/byte, hạn mức phụ 10%/25%, cảnh báo 80% checkpoint/compaction/archival, làn khẩn cấp 5%, tombstone HMAC 180 ngày, epoch/checkpoint ≥365 ngày). **CẢNH BÁO: code hiện tại KHÔNG hỗ trợ làn khẩn cấp, operation ledger đầy chặn mọi ghi kể cả khẩn cấp; CẤM nối production hoặc khẳng định hỗ trợ** tới khi triển khai + kiểm chứng kiểm thử trên code thật.
10. **Domain/môi trường:** cookie production **và staging** `__Host-` host-only `Secure` `Path=/`, CẤM thuộc tính `Domain`; RP ID đúng host production, staging RP ID `staging-app.duetvault.nttung.dev`; sender production `mail.duetvault.nttung.dev`/staging `staging-mail.duetvault.nttung.dev` SPF/DKIM/DMARC strict `aspf=s; adkim=s` (policy `p=` DMARC chưa chốt trong CTO, bổ sung quarantine/reject kèm `sp=`/`pct=` nếu dùng trước beta thật, CTO quyết sau; staging mail chỉ gửi allowlist địa chỉ thử + đánh dấu staging cần CTO chốt trước beta thật, chưa khẳng định đã chốt — cto-decisions mục 16 #23); CAA/DNSSEC/registrar lock+MFA, gỡ DNS trước thả IP. Beta dữ liệu giả = staging một VPS được; beta thật = production tách compartment + host/kernel riêng trước mở, CẤM waiver một VPS cho dữ liệu thật; cổng phát hiện dữ liệu thật trong staging phải khóa/di trú/xóa khi phát hiện.
11. Rate limit cho OTP (trần độc lập ở trên), đăng nhập, lời mời, ghép cặp, proxy, relay, cấp vé và mọi endpoint không cần xác thực; không để lộ email có tồn tại hay không qua lỗi/thời gian phản hồi.

## 6. Phụ thuộc và chuỗi cung ứng

- Ghim phiên bản (`Cargo.lock`, `Package.resolved`, Gradle version catalog + lockfile).
- `cargo deny`, `cargo audit`, Dependabot bật cho mọi hệ sinh thái; SBOM (Syft) cho mỗi bản phát hành.
- Phụ thuộc mới trong `core/` hoặc `token-broker/` cần người duyệt bảo mật.
- Build phát hành chỉ từ CI, có ký; không phát hành từ máy cá nhân.

## 7. Bí mật của dự án

- CẤM commit bí mật: khóa API, chứng chỉ, khóa ký app, `.env`, tệp cấu hình chứa mật khẩu. `.gitignore` đã chặn `.env`; dùng `.env.example` với giá trị giả.
- Bí mật vận hành ở OCI Vault; khóa ký app ở GitHub Environments có duyệt.
- Dữ liệu thử là dữ liệu giả. CẤM dùng ảnh, email, số điện thoại thật của bất kỳ ai trong test, mockup, ảnh chụp màn hình PR.
- Lỡ commit bí mật: thu hồi/xoay khóa ngay rồi mới dọn lịch sử — xóa commit không làm khóa an toàn trở lại.

## 8. Checklist review cho PR có ảnh hưởng bảo mật

- [ ] Không tự cài đặt hay tự ghép primitive.
- [ ] Bí mật được bọc, không in ra, được xóa sau khi dùng.
- [ ] Không có đường ghi bản rõ ra đĩa hay gửi lên server.
- [ ] Log/trace/báo lỗi không chứa dữ liệu ở mục 4.
- [ ] Định dạng có phiên bản; trình đọc từ chối đầu vào lạ; có vector và fuzz.
- [ ] Quyền được kiểm ở server; thao tác nhạy cảm có xác thực lại.
- [ ] Phụ thuộc mới đã được duyệt và ghim.
